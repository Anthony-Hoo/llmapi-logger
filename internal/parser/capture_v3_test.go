package parser

import (
	"bytes"
	"context"
	"crypto/sha256"
	"net/http"
	"strconv"
	"testing"

	"llmapi-logger/internal/bodycodec"
	"llmapi-logger/internal/captureblock"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

type v3EvidenceTestStore struct {
	Store
	stages       map[string]storage.ParserStage
	chunks       map[string][]storage.BodyChunk
	headerSource storage.HeaderSource
}

func (s *v3EvidenceTestStore) LoadParserStage(_ context.Context, _, stageName string) (storage.ParserStage, error) {
	return s.stages[stageName], nil
}

func (s *v3EvidenceTestStore) ReadParserChunks(_ context.Context, _, stageName string, afterSeq int64, limit int) ([]storage.BodyChunk, error) {
	var out []storage.BodyChunk
	for _, ch := range s.chunks[stageName] {
		if ch.Seq > afterSeq {
			out = append(out, ch)
			if len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (s *v3EvidenceTestStore) LoadParserHeaderSource(_ context.Context, _ string, _ []string) (storage.HeaderSource, error) {
	return s.headerSource, nil
}

func TestCaptureV3LoadsContentHeadersZstdBodyAndAllowlistedHeaders(t *testing.T) {
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x5a}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	const auditID = "apx_v3_evidence_test"

	reqPlain := bytes.Repeat([]byte(`{"model":"claude-3","messages":[{"role":"user","content":"hello"}]}`), 8)
	reqHash := sha256.Sum256(reqPlain)
	comp, encoded, err := bodycodec.EncodeAdaptiveTyped(reqPlain, "application/json")
	if err != nil {
		t.Fatal(err)
	}
	aad, err := security.AAD(auditID, "body_chunk_v2", storage.StageRequestReceived, strconv.FormatInt(0, 10), comp)
	if err != nil {
		t.Fatal(err)
	}
	encChunk, err := cipher.Encrypt(aad, encoded)
	if err != nil {
		t.Fatal(err)
	}

	reqHeaders := http.Header{
		"Content-Type":  []string{"application/json"},
		"User-Agent":    []string{"codex-cli/2.0"},
		"Authorization": []string{"Bearer secret-should-not-leak"},
	}
	stages := []headerblock.Stage{
		{Name: storage.StageRequestReceived, Headers: headerblock.Snapshot(reqHeaders)},
		{Name: storage.StageResponseReceived, Headers: headerblock.Snapshot(http.Header{"Content-Type": []string{"text/event-stream"}})},
	}
	sealedComp, sealedLen, sealedEnc, err := captureblock.SealHeadersAndURI(cipher, auditID, []byte("/v1/messages"), stages)
	if err != nil {
		t.Fatal(err)
	}

	ct := "application/json"
	store := &v3EvidenceTestStore{
		stages: map[string]storage.ParserStage{
			storage.StageRequestReceived: {
				CaptureVersion: storage.CaptureVersion3,
				ContentType:    &ct,
				Body: &storage.BodyStream{
					AuditID:        auditID,
					Stage:          storage.StageRequestReceived,
					SourceStage:    storage.StageRequestReceived,
					ObservedLength: int64(len(reqPlain)),
					StoredLength:   int64(len(reqPlain)),
					SHA256:         reqHash[:],
					HashComplete:   true,
					EOFSeen:        true,
					State:          storage.StageStateComplete,
					RetentionState: storage.RetentionPending,
					ChunkCount:     1,
				},
			},
		},
		chunks: map[string][]storage.BodyChunk{
			storage.StageRequestReceived: {{
				AuditID:         auditID,
				Stage:           storage.StageRequestReceived,
				Seq:             0,
				Offset:          0,
				PlaintextLength: len(reqPlain),
				EncodedLength:   len(encoded),
				ObservedAtNS:    100,
				Compression:     comp,
				DataEnc:         encChunk,
			}},
		},
		headerSource: storage.HeaderSource{
			CaptureVersion: storage.CaptureVersion3,
			CaptureBlock: &storage.CaptureBlock{
				SealedComp: sealedComp,
				SealedLen:  sealedLen,
				SealedEnc:  sealedEnc,
			},
			StageSet: []string{storage.StageRequestReceived, storage.StageResponseReceived},
		},
	}

	w := &Worker{cipher: cipher, store: store}
	body, _, err := w.loadBody(context.Background(), auditID, storage.StageRequestReceived)
	if err != nil {
		t.Fatalf("loadBody v3: %v", err)
	}
	if !body.Present || !body.Complete || body.ContentType != "application/json" || !bytes.Equal(body.Data, reqPlain) {
		t.Fatalf("unexpected v3 body: present=%v complete=%v ct=%q len=%d", body.Present, body.Complete, body.ContentType, len(body.Data))
	}

	gotHeaders, err := w.loadRequestHeaders(context.Background(), auditID, []string{"user-agent"})
	if err != nil {
		t.Fatalf("loadRequestHeaders v3: %v", err)
	}
	if got := gotHeaders.Get("User-Agent"); got != "codex-cli/2.0" {
		t.Fatalf("User-Agent = %q, want codex-cli/2.0", got)
	}
	if gotHeaders.Get("Authorization") != "" {
		t.Fatalf("non-allowlisted Authorization leaked into parser headers")
	}

	// Stage-set mismatch must fail integrity check on v3 just like v2.
	store.headerSource.StageSet = []string{storage.StageRequestReceived}
	if _, err := w.loadRequestHeaders(context.Background(), auditID, []string{"user-agent"}); err == nil {
		t.Fatal("expected integrity error on v3 stage-set mismatch")
	}
}
