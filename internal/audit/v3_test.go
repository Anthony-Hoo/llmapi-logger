package audit_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"llmapi-logger/internal/audit"
	"llmapi-logger/internal/audit/staging"
	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/routing"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

type fakeV3Store struct {
	mu               sync.Mutex
	begins           []storage.AuditRecord
	checkpoints      []storage.AuditCheckpoint
	commits          []storage.AuditCommit
	commitChunks     [][]storage.BodyChunk
	cafCalls         []storage.CommitAndFinalize
	cafChunks        [][]storage.BodyChunk
	cafErr           error
	commitErr        error
	gaps             []storage.AuditGap
}

func (s *fakeV3Store) Healthy() bool              { return true }
func (s *fakeV3Store) SupportsUnifiedWrite() bool { return true }
func (s *fakeV3Store) SupportsHeaderBlock() bool  { return true }
func (s *fakeV3Store) SupportsCaptureV3() bool    { return true }
func (s *fakeV3Store) SupportsZSTD() bool         { return true }

func (s *fakeV3Store) BeginAudit(_ context.Context, rec storage.AuditRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.begins = append(s.begins, rec)
	return nil
}

func (s *fakeV3Store) Checkpoint(_ context.Context, cp storage.AuditCheckpoint) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.checkpoints = append(s.checkpoints, cp)
	return nil
}

func (s *fakeV3Store) CommitAudit(_ context.Context, commit storage.AuditCommit) (storage.AuditFinish, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var chunks []storage.BodyChunk
	if commit.Chunks != nil {
		if err := commit.Chunks.Each(func(c storage.BodyChunk) error {
			chunks = append(chunks, c)
			return nil
		}); err != nil {
			return storage.AuditFinish{}, err
		}
	}
	s.commits = append(s.commits, commit)
	s.commitChunks = append(s.commitChunks, chunks)
	if s.commitErr != nil {
		return storage.AuditFinish{}, s.commitErr
	}
	return commit.Finish, nil
}

func (s *fakeV3Store) CommitAndFinalizeAudit(_ context.Context, req storage.CommitAndFinalize) (storage.AuditFinish, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var chunks []storage.BodyChunk
	if req.Chunks != nil {
		if err := req.Chunks.Each(func(c storage.BodyChunk) error {
			chunks = append(chunks, c)
			return nil
		}); err != nil {
			return storage.AuditFinish{}, err
		}
	}
	s.cafCalls = append(s.cafCalls, req)
	s.cafChunks = append(s.cafChunks, chunks)
	if s.cafErr != nil {
		return storage.AuditFinish{}, s.cafErr
	}
	return req.Finish, nil
}

func (s *fakeV3Store) InsertAuditGaps(_ context.Context, gaps []storage.AuditGap) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gaps = append(s.gaps, gaps...)
	return nil
}

func newV3Cipher(t *testing.T) security.Cipher {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	c, err := security.NewAESGCM(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func runV3Exchange(t *testing.T, mgr *audit.Manager, reqBody, respBody []byte, statusCode int) *audit.Session {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, "http://proxy.example/v1/messages?beta=1", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "codex-cli/1.0")
	req.ContentLength = int64(len(reqBody))

	match := routing.Match{RouteID: "anthropic-messages", Parser: "anthropic.messages"}
	sess, err := mgr.Begin(context.Background(), req, match)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	// Read inbound request body.
	gotReq, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatalf("read request_received: %v", err)
	}
	_ = req.Body.Close()
	if !bytes.Equal(gotReq, reqBody) {
		t.Fatalf("request_received mismatch")
	}

	// Simulate outbound request_sent.
	outReq, _ := http.NewRequest(http.MethodPost, "http://upstream.example/v1/messages?beta=1", bytes.NewReader(reqBody))
	outReq.Header = req.Header.Clone()
	outReq.ContentLength = int64(len(reqBody))
	sess.WrapRequestSent(outReq)
	_, _ = io.ReadAll(outReq.Body)
	_ = outReq.Body.Close()

	// Simulate response_received and response_sent.
	resp := &http.Response{
		StatusCode:    statusCode,
		Proto:         "HTTP/1.1",
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		ContentLength: int64(len(respBody)),
		Body:          io.NopCloser(bytes.NewReader(respBody)),
	}
	sess.WrapResponseReceived(resp)
	gotResp, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response_received: %v", err)
	}
	_ = resp.Body.Close()

	rec := httptest.NewRecorder()
	rw := sess.WrapResponseWriter(rec, req)
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(statusCode)
	_, _ = rw.Write(gotResp)
	if err := sess.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return sess
}

func TestV3InlineFastPathNormal2xx(t *testing.T) {
	store := &fakeV3Store{}
	cipher := newV3Cipher(t)
	mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{
		Now: func() time.Time { return time.Unix(1_700_000_000, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}

	var postCommitMeta *storage.AnalysisAuditMeta
	mgr.SetInlineFinalizer(func(_ context.Context, auditRec storage.ParserAudit, ev *handover.Evidence) audit.InlineResult {
		if ev == nil || ev.CaptureVersion != storage.CaptureVersion3 {
			t.Errorf("expected v3 inline evidence, got %+v", ev)
		}
		return audit.InlineResult{
			OK: true,
			ParsedAudit: storage.ParsedAudit{
				Result: storage.ParsedResult{
					AuditID:       auditRec.AuditID,
					ParserName:    auditRec.ParserName,
					ParserVersion: "1",
					Status:        storage.ParseOK,
				},
				Turn: &auditmodel.PreparedTurn{
					AuditID:        auditRec.AuditID,
					Protocol:       auditRec.Protocol,
					ParserName:     auditRec.ParserName,
					RequestLayout:  auditmodel.LayoutMarkerEnvelope,
					ResponseLayout: auditmodel.LayoutMarkerEnvelope,
					CreatedAtNS:    1_700_000_000_000_000_001,
				},
			},
			PostCommit: func(meta storage.AnalysisAuditMeta) {
				cp := meta
				postCommitMeta = &cp
			},
		}
	})

	reqBody := []byte(`{"model":"claude-3","messages":[{"role":"user","content":"hello world"}]}`)
	respBody := []byte(`{"id":"msg_1","content":[{"type":"text","text":"hi there"}]}`)
	sess := runV3Exchange(t, mgr, reqBody, respBody, http.StatusOK)

	if len(store.begins) != 1 {
		t.Fatalf("begins = %d, want 1", len(store.begins))
	}
	begin := store.begins[0]
	if begin.CaptureVersion != storage.CaptureVersion3 || begin.Inbound != nil || begin.RequestURIEnc != nil || len(begin.UserAgentEnc) == 0 {
		t.Fatalf("unexpected slim v3 BeginAudit: version=%d inbound=%v uri=%v uaLen=%d", begin.CaptureVersion, begin.Inbound, begin.RequestURIEnc, len(begin.UserAgentEnc))
	}
	if len(store.checkpoints) != 0 {
		t.Fatalf("expected 0 mid-flight checkpoints on v3, got %d", len(store.checkpoints))
	}
	if len(store.commits) != 0 || len(store.cafCalls) != 1 {
		t.Fatalf("commits=%d cafCalls=%d, want 0 and 1", len(store.commits), len(store.cafCalls))
	}
	if len(store.cafChunks[0]) != 0 {
		t.Fatalf("normal 2xx inline commit must write 0 raw body_chunks, got %d", len(store.cafChunks[0]))
	}
	caf := store.cafCalls[0]
	meta, err := captureblock.DecodeMeta(begin.AuditID, begin.StartedAtNS, caf.CaptureBlock.MetaBin)
	if err != nil {
		t.Fatalf("DecodeMeta: %v", err)
	}
	if len(meta.Stages) != 4 || len(meta.Bodies) != 4 {
		t.Fatalf("stages=%d bodies=%d, want 4 and 4", len(meta.Stages), len(meta.Bodies))
	}
	for _, b := range meta.Bodies {
		if b.RetentionState != storage.RetentionMetadata || b.StoredLength != 0 || b.ChunkCount != 0 {
			t.Fatalf("expected metadata retention with 0 stored bytes on %s, got %+v", b.Stage, b)
		}
	}
	uri, stages, err := captureblock.OpenHeadersAndURI(cipher, begin.AuditID, caf.CaptureBlock.SealedComp, caf.CaptureBlock.SealedLen, caf.CaptureBlock.SealedEnc)
	if err != nil {
		t.Fatalf("OpenHeadersAndURI: %v", err)
	}
	if string(uri) != "/v1/messages?beta=1" || len(stages) != 4 {
		t.Fatalf("decoded uri=%q stages=%d", string(uri), len(stages))
	}
	summary, ok := sess.Terminal()
	if !ok {
		t.Fatalf("missing TerminalSummary")
	}
	if postCommitMeta == nil || postCommitMeta.AuditID != summary.AuditID {
		t.Fatalf("expected PostCommit with AuditID=%s, got %+v", summary.AuditID, postCommitMeta)
	}
}

func TestV3InlineFastPathAbnormal500RetainsResponseOnly(t *testing.T) {
	store := &fakeV3Store{}
	cipher := newV3Cipher(t)
	mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetInlineFinalizer(func(_ context.Context, auditRec storage.ParserAudit, _ *handover.Evidence) audit.InlineResult {
		return audit.InlineResult{
			OK: true,
			ParsedAudit: storage.ParsedAudit{
				Result: storage.ParsedResult{
					AuditID:       auditRec.AuditID,
					ParserName:    auditRec.ParserName,
					ParserVersion: "1",
					Status:        storage.ParseOK,
				},
				Turn: &auditmodel.PreparedTurn{
					AuditID:        auditRec.AuditID,
					Protocol:       auditRec.Protocol,
					ParserName:     auditRec.ParserName,
					RequestLayout:  auditmodel.LayoutMarkerEnvelope,
					ResponseLayout: auditmodel.LayoutMarkerEnvelope,
					CreatedAtNS:    1_700_000_000_000_000_002,
				},
			},
		}
	})

	reqBody := bytes.Repeat([]byte(`{"role":"user","content":"request payload"}`), 40)
	respBody := bytes.Repeat([]byte(`{"error":{"type":"server_error","message":"upstream overloaded"}}`), 40)
	runV3Exchange(t, mgr, reqBody, respBody, http.StatusInternalServerError)

	if len(store.cafCalls) != 1 {
		t.Fatalf("cafCalls = %d, want 1", len(store.cafCalls))
	}
	chunks := store.cafChunks[0]
	if len(chunks) == 0 {
		t.Fatalf("expected retained response chunks on 500")
	}
	for _, ch := range chunks {
		if ch.Stage != storage.StageResponseReceived {
			t.Fatalf("unexpected chunk stage %s (request side must be released on 500)", ch.Stage)
		}
		if ch.Compression != bodycodec.CompressionZSTD {
			t.Fatalf("expected zstd compression on compressible chunk, got %q", ch.Compression)
		}
	}
	meta, err := captureblock.DecodeMeta(store.begins[0].AuditID, store.begins[0].StartedAtNS, store.cafCalls[0].CaptureBlock.MetaBin)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range meta.Bodies {
		if b.Stage == storage.StageRequestReceived || b.Stage == storage.StageRequestSent {
			if b.RetentionState != storage.RetentionMetadata || b.StoredLength != 0 {
				t.Fatalf("expected request stage %s released on 500, got %+v", b.Stage, b)
			}
		} else {
			if b.RetentionState != storage.RetentionFull || b.StoredLength != int64(len(respBody)) {
				t.Fatalf("expected response stage %s retained on 500, got %+v", b.Stage, b)
			}
		}
	}
}

func TestV3FallbackCommitAndHandover(t *testing.T) {
	store := &fakeV3Store{}
	cipher := newV3Cipher(t)
	mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetInlineFinalizer(func(_ context.Context, _ storage.ParserAudit, _ *handover.Evidence) audit.InlineResult {
		return audit.InlineResult{OK: false}
	})
	var handed handover.Job
	mgr.SetHandover(func(job handover.Job) bool {
		handed = job
		return true
	})

	reqBody := bytes.Repeat([]byte("fallback-request-"), 64)
	respBody := bytes.Repeat([]byte("fallback-response-"), 64)
	runV3Exchange(t, mgr, reqBody, respBody, http.StatusOK)

	if len(store.cafCalls) != 0 || len(store.commits) != 1 {
		t.Fatalf("cafCalls=%d commits=%d, want 0 and 1", len(store.cafCalls), len(store.commits))
	}
	if store.commits[0].CaptureBlock == nil || store.commits[0].CaptureVersion != storage.CaptureVersion3 {
		t.Fatalf("expected v3 CaptureBlock on fallback commit")
	}
	if handed.Evidence == nil || handed.Evidence.CaptureVersion != storage.CaptureVersion3 {
		t.Fatalf("expected v3 handover evidence, got %+v", handed.Evidence)
	}
	if handed.Release != nil {
		handed.Release()
	}
}

func TestV3StagedBorrowR1NoDoubleSpillAndDivergence(t *testing.T) {
	// R.1 #11: pre-reading request_received beyond StageBytes spills source
	// chunks to disk; request_sent reading the identical body must verify by
	// chunk SHA-256 and borrow with ZERO additional spills on request_sent.
	t.Run("equal_body_no_extra_spill", func(t *testing.T) {
		store := &fakeV3Store{}
		cipher := newV3Cipher(t)
		stager, err := staging.Open(filepath.Join(t.TempDir(), "staging"), cipher, staging.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer stager.Close()

		// StageBytes = 1 MiB, body = 2.5 MiB -> forces multiple spills on request_received.
		mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{
			StageBytes:  1 << 20,
			GlobalBytes: 4 << 20,
			Stager:      stager,
		})
		if err != nil {
			t.Fatal(err)
		}
		payload := bytes.Repeat([]byte("0123456789abcdef"), 160<<10) // 2.5 MiB
		runV3Exchange(t, mgr, payload, []byte(`{"ok":true}`), http.StatusOK)

		if len(store.commits) != 1 {
			t.Fatalf("commits = %d, want 1", len(store.commits))
		}
		meta, err := captureblock.DecodeMeta(store.begins[0].AuditID, store.begins[0].StartedAtNS, store.commits[0].CaptureBlock.MetaBin)
		if err != nil {
			t.Fatal(err)
		}
		wantHash := sha256.Sum256(payload)
		var reqSent storage.BodyStream
		for _, b := range meta.Bodies {
			if b.Stage == storage.StageRequestSent {
				reqSent = b
			}
		}
		if reqSent.SourceStage != storage.StageRequestReceived {
			errStr := ""
			if reqSent.ErrorCode != nil {
				errStr = *reqSent.ErrorCode
			}
			t.Fatalf("request_sent should merge into request_received after R.1 #11 staged borrow, got SourceStage=%q state=%q err=%q obs=%d stored=%d", reqSent.SourceStage, reqSent.State, errStr, reqSent.ObservedLength, reqSent.StoredLength)
		}
		if !bytes.Equal(reqSent.SHA256, wantHash[:]) {
			t.Fatalf("request_sent SHA-256 mismatch")
		}
		for _, ch := range store.commitChunks[0] {
			if ch.Stage == storage.StageRequestSent {
				t.Fatalf("unexpected own chunk written for merged request_sent")
			}
		}
	})

	t.Run("diverged_inside_spilled_chunk_exact_hash", func(t *testing.T) {
		store := &fakeV3Store{}
		cipher := newV3Cipher(t)
		stager, err := staging.Open(filepath.Join(t.TempDir(), "staging"), cipher, staging.Options{})
		if err != nil {
			t.Fatal(err)
		}
		defer stager.Close()

		mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{
			StageBytes:  1 << 20,
			GlobalBytes: 4 << 20,
			Stager:      stager,
		})
		if err != nil {
			t.Fatal(err)
		}
		orig := bytes.Repeat([]byte("abcdefghijklmnop"), 160<<10) // 2.5 MiB
		modified := bytes.Clone(orig)
		modified[1000] = 'Z' // flip 1 byte inside first spilled chunk

		req, _ := http.NewRequest(http.MethodPost, "http://proxy.example/v1/messages", bytes.NewReader(orig))
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = int64(len(orig))
		sess, err := mgr.Begin(context.Background(), req, routing.Match{RouteID: "r", Parser: "anthropic.messages"})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()

		outReq, _ := http.NewRequest(http.MethodPost, "http://upstream.example/v1/messages", bytes.NewReader(modified))
		outReq.Header = req.Header.Clone()
		outReq.ContentLength = int64(len(modified))
		sess.WrapRequestSent(outReq)
		_, _ = io.ReadAll(outReq.Body)
		_ = outReq.Body.Close()

		if err := sess.Finish(); err != nil {
			t.Fatal(err)
		}
		meta, err := captureblock.DecodeMeta(store.begins[0].AuditID, store.begins[0].StartedAtNS, store.commits[0].CaptureBlock.MetaBin)
		if err != nil {
			t.Fatal(err)
		}
		wantOrig := sha256.Sum256(orig)
		wantMod := sha256.Sum256(modified)
		for _, b := range meta.Bodies {
			switch b.Stage {
			case storage.StageRequestReceived:
				if !bytes.Equal(b.SHA256, wantOrig[:]) {
					t.Fatalf("request_received hash mismatch")
				}
			case storage.StageRequestSent:
				if b.SourceStage != storage.StageRequestSent {
					t.Fatalf("diverged request_sent must not merge, got SourceStage=%q", b.SourceStage)
				}
				if !bytes.Equal(b.SHA256, wantMod[:]) {
					t.Fatalf("diverged request_sent hash mismatch")
				}
				if b.ErrorCode == nil || !strings.Contains(*b.ErrorCode, "body_stage_mismatch") {
					t.Fatalf("expected body_stage_mismatch, got %v", b.ErrorCode)
				}
			}
		}
	})
}

func TestV3AvailableModeDefersBeginAudit(t *testing.T) {
	store := &fakeV3Store{}
	cipher := newV3Cipher(t)
	mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeAvailable, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetInlineFinalizer(func(_ context.Context, auditRec storage.ParserAudit, _ *handover.Evidence) audit.InlineResult {
		return audit.InlineResult{
			OK: true,
			ParsedAudit: storage.ParsedAudit{
				Result: storage.ParsedResult{
					AuditID:       auditRec.AuditID,
					ParserName:    auditRec.ParserName,
					ParserVersion: "1",
					Status:        storage.ParseOK,
				},
				Turn: &auditmodel.PreparedTurn{
					AuditID:        auditRec.AuditID,
					Protocol:       auditRec.Protocol,
					ParserName:     auditRec.ParserName,
					RequestLayout:  auditmodel.LayoutMarkerEnvelope,
					ResponseLayout: auditmodel.LayoutMarkerEnvelope,
					CreatedAtNS:    1_700_000_000_000_000_003,
				},
			},
		}
	})

	runV3Exchange(t, mgr, []byte(`{"model":"claude-3","messages":[{"role":"user","content":"hi"}]}`), []byte(`{"id":"msg_1","content":[{"type":"text","text":"ok"}]}`), http.StatusOK)

	if len(store.begins) != 0 {
		t.Fatalf("expected 0 BeginAudit calls for fast available-mode v3 request, got %d", len(store.begins))
	}
	if len(store.cafCalls) != 1 {
		t.Fatalf("expected 1 CommitAndFinalizeAudit call, got %d", len(store.cafCalls))
	}
}

func TestV3RejectedAuditRetainsFullRaw(t *testing.T) {
	store := &fakeV3Store{}
	cipher := newV3Cipher(t)
	mgr, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeStrict, slog.New(slog.NewTextHandler(io.Discard, nil)), audit.Options{})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"claude-3","messages":[{"role":"user","content":"blocked"}]}`)
	req, _ := http.NewRequest(http.MethodPost, "http://proxy.example/v1/messages", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	sess, err := mgr.Begin(context.Background(), req, routing.Match{RouteID: "r", Parser: "anthropic.messages"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.ReadAll(req.Body)
	_ = req.Body.Close()
	sess.MarkRejected(http.StatusForbidden, "content_policy", "blocked_keyword")
	if err := sess.Finish(); err != nil {
		t.Fatal(err)
	}
	if len(store.commits) != 1 || store.commits[0].Finish.ParseStatus != storage.ParseSkipped {
		t.Fatalf("expected 1 skipped CommitAudit, got %d", len(store.commits))
	}
	meta, err := captureblock.DecodeMeta(store.begins[0].AuditID, store.begins[0].StartedAtNS, store.commits[0].CaptureBlock.MetaBin)
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Bodies) != 1 || meta.Bodies[0].RetentionState != storage.RetentionFull {
		t.Fatalf("rejected v3 audit must set retention_state=full, got %+v", meta.Bodies)
	}
}
