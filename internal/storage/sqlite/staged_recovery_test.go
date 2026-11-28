package sqlite

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/audit/staging"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

func openLoggedStore(t *testing.T, logger *slog.Logger) *Store {
	t.Helper()
	store, err := OpenWithLogger(context.Background(), filepath.Join(t.TempDir(), "audit.db"), logger)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// lockedLog collects the store's log lines, written by its writer goroutine.
type lockedLog struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (log *lockedLog) Write(data []byte) (int, error) {
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.text.Write(data)
}

func (log *lockedLog) String() string {
	log.mu.Lock()
	defer log.mu.Unlock()
	return log.text.String()
}

// stagedFileHolder stands for the staged chunks of a failed final commit as
// the session hands them to the store: StagedChunks yields the chunks that
// could be read, ReleaseStaged removes the staging file.
type stagedFileHolder struct {
	storage.ChunkList
	readable storage.ChunkList
	stager   *staging.Stager
	auditID  string
	released *atomic.Bool
}

func (holder stagedFileHolder) StagedChunks() storage.ChunkSource { return holder.readable }

func (holder stagedFileHolder) ReleaseStaged() {
	holder.released.Store(true)
	holder.stager.Discard(holder.auditID)
}

func sealStagedChunk(t *testing.T, cipher security.Cipher, auditID, stage string, seq int64) BodyChunk {
	t.Helper()
	plaintext := bytes.Repeat([]byte{byte('a' + seq)}, 10)
	aad, err := security.AAD(auditID, "body_chunk_v2", stage, strconv.FormatInt(seq, 10), storage.ChunkCompressionNone)
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := cipher.Encrypt(aad, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return BodyChunk{AuditID: auditID, Stage: stage, Seq: seq, Offset: seq * 10, PlaintextLength: 10, EncodedLength: 10,
		ObservedAtNS: 100 + seq, Compression: storage.ChunkCompressionNone, DataEnc: encrypted}
}

// The writer's recovery of a failed final commit keeps the staging file when
// it could not place every staged chunk, as the start-up import would, and
// the next start keeps it as .orphan; chunks it leaves out because a
// duplicate borrows its source's or the database has them do not keep it.
func TestRecoveryKeepsStagingFileOfChunksNotRestored(t *testing.T) {
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x5a}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	stage := func(id, name string) HTTPStage {
		return HTTPStage{AuditID: id, Stage: name, State: StageStateStreaming, Proto: "HTTP/1.1", Method: "POST", Host: "proxy.example.com", StartedAtNS: 2}
	}
	body := func(id, name, source string) BodyStream {
		return BodyStream{AuditID: id, Stage: name, SourceStage: source, State: StageStateStreaming, RetentionState: RetentionPending}
	}
	for _, test := range []struct {
		name       string
		checkpoint func(id string) AuditCheckpoint
		// staged are the chunks in the file; unreadable are the indexes the
		// holder cannot read.
		staged     func(id string) []BodyChunk
		unreadable map[int]bool
		reason     string // "" when the file is released
		stored     int
	}{
		{name: "no body row", reason: "no_body_row",
			checkpoint: func(id string) AuditCheckpoint {
				return AuditCheckpoint{AuditID: id, CaptureVersion: 1, Stages: []HTTPStage{stage(id, StageRequestReceived), stage(id, StageResponseReceived)}}
			},
			staged: func(id string) []BodyChunk {
				return []BodyChunk{sealStagedChunk(t, cipher, id, StageResponseReceived, 0), sealStagedChunk(t, cipher, id, StageResponseReceived, 1)}
			}},
		{name: "gap", reason: "discontinuous_chunks", unreadable: map[int]bool{1: true}, stored: 1,
			checkpoint: func(id string) AuditCheckpoint {
				return AuditCheckpoint{AuditID: id, CaptureVersion: 1, Stages: []HTTPStage{stage(id, StageRequestReceived), stage(id, StageResponseReceived)},
					Bodies: []BodyStream{body(id, StageResponseReceived, StageResponseReceived)}}
			},
			staged: func(id string) []BodyChunk {
				return []BodyChunk{sealStagedChunk(t, cipher, id, StageResponseReceived, 0), sealStagedChunk(t, cipher, id, StageResponseReceived, 1),
					sealStagedChunk(t, cipher, id, StageResponseReceived, 2)}
			}},
		{name: "borrowed and already stored", stored: 2,
			checkpoint: func(id string) AuditCheckpoint {
				return AuditCheckpoint{AuditID: id, CaptureVersion: 1, Stages: []HTTPStage{stage(id, StageRequestReceived), stage(id, StageRequestSent)},
					Bodies: []BodyStream{body(id, StageRequestReceived, StageRequestReceived), body(id, StageRequestSent, StageRequestReceived)},
					Chunks: storage.ChunkList{sealStagedChunk(t, cipher, id, StageRequestReceived, 0)}}
			},
			staged: func(id string) []BodyChunk {
				return []BodyChunk{sealStagedChunk(t, cipher, id, StageRequestReceived, 0), sealStagedChunk(t, cipher, id, StageRequestReceived, 1),
					sealStagedChunk(t, cipher, id, StageRequestSent, 0)}
			}},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.Background()
			logs := &lockedLog{}
			store := openLoggedStore(t, slog.New(slog.NewJSONHandler(logs, nil)))
			id := "apx_recover_" + strings.ReplaceAll(test.name, " ", "_")
			if err := store.BeginAudit(ctx, testAudit(id)); err != nil {
				t.Fatal(err)
			}
			if err := store.Checkpoint(ctx, test.checkpoint(id)); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Join(t.TempDir(), "staging")
			quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
			stager, err := staging.Open(dir, cipher, staging.Options{Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			holder := stagedFileHolder{stager: stager, auditID: id, released: &atomic.Bool{}}
			for index, chunk := range test.staged(id) {
				if _, err := stager.Stage(chunk); err != nil {
					t.Fatal(err)
				}
				holder.ChunkList = append(holder.ChunkList, chunk)
				if !test.unreadable[index] {
					holder.readable = append(holder.readable, chunk)
				}
			}
			stager.Flush()
			stager.Keep(id)

			// The final commit failed for good: the store remembers the
			// outcome with the staged chunks, and its writer recovers it.
			finish := AuditFinish{AuditID: id, EndedAtNS: 5, ForwardStatus: ForwardCompleted, CaptureStatus: CaptureComplete, ParseStatus: ParsePending}
			store.rememberFailedWrite(writeRequest{kind: writeFinishAudit, data: &finish}, 0)
			store.holdStaged(id, holder)
			store.recoveryWake <- struct{}{}
			// Logged after the staging file was released or kept.
			for deadline := time.Now().Add(recoveryWait); !strings.Contains(logs.String(), `"msg":"audit capture recovery completed"`); {
				if time.Now().After(deadline) {
					t.Fatalf("recovery did not finish: %s", logs.String())
				}
				time.Sleep(5 * time.Millisecond)
			}
			snapshot, err := store.Snapshot(ctx, id)
			if err != nil || snapshot.Audit.EndedAtNS == nil || snapshot.Audit.CaptureStatus != CaptureFailed || len(snapshot.Chunks) != test.stored {
				t.Fatalf("audit %+v with %d chunks, want %d: %v", snapshot.Audit, len(snapshot.Chunks), test.stored, err)
			}
			_, statErr := os.Stat(filepath.Join(dir, id+staging.Suffix))
			notRecovered := strings.Contains(logs.String(), `"msg":"audit staged chunks not recovered"`)
			if test.reason == "" {
				if !holder.released.Load() || statErr == nil || notRecovered {
					t.Fatalf("released %v, file %v, logs %s", holder.released.Load(), statErr, logs.String())
				}
			} else if holder.released.Load() || statErr != nil || !notRecovered || !strings.Contains(logs.String(), `"reason":"`+test.reason+`"`) {
				t.Fatalf("released %v, file %v, logs %s", holder.released.Load(), statErr, logs.String())
			}
			_ = stager.Close()

			// The next start keeps the file as .orphan.
			fresh, err := staging.Open(dir, cipher, staging.Options{Logger: quiet})
			if err != nil {
				t.Fatal(err)
			}
			defer fresh.Close()
			report, err := fresh.Import(ctx, store)
			if err != nil {
				t.Fatal(err)
			}
			if test.reason == "" {
				if report.Files != 0 {
					t.Fatalf("import %+v", report)
				}
				return
			}
			if report.Orphaned != 1 || report.Inserted != 0 {
				t.Fatalf("import %+v", report)
			}
			if _, err := os.Stat(filepath.Join(dir, id+staging.OrphanSuffix)); err != nil {
				t.Fatalf("not kept as .orphan: %v", err)
			}
		})
	}
}
