package parser_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/auditmodel"
	"llmapi-logger/internal/headerblock"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/builtin"
	"llmapi-logger/internal/parser/handover"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

func testInlineEvidence(t *testing.T, reqBody, respBody, respCT string, status int, reqHeaders []headerblock.Field) *handover.Evidence {
	t.Helper()
	reqSum := sha256.Sum256([]byte(reqBody))
	respSum := sha256.Sum256([]byte(respBody))
	headers := append([]headerblock.Field{
		{Name: "Content-Type", Values: [][]byte{[]byte("application/json")}},
	}, reqHeaders...)
	return &handover.Evidence{
		CaptureVersion: storage.CaptureVersion2,
		Request: handover.Stage{
			Present: true,
			Headers: headers,
			Body: &storage.BodyStream{
				ObservedLength: int64(len(reqBody)),
				StoredLength:   int64(len(reqBody)),
				SHA256:         reqSum[:],
				HashComplete:   true,
				EOFSeen:        true,
				State:          storage.StageStateComplete,
			},
			Chunks: []handover.Chunk{{Seq: 0, Offset: 0, Data: []byte(reqBody)}},
		},
		Response: handover.Stage{
			Present:    true,
			StatusCode: &status,
			Headers:    []headerblock.Field{{Name: "Content-Type", Values: [][]byte{[]byte(respCT)}}},
			Body: &storage.BodyStream{
				ObservedLength: int64(len(respBody)),
				StoredLength:   int64(len(respBody)),
				SHA256:         respSum[:],
				HashComplete:   true,
				EOFSeen:        true,
				State:          storage.StageStateComplete,
			},
			Chunks: []handover.Chunk{{Seq: 0, Offset: 0, Data: []byte(respBody)}},
		},
	}
}

func TestInlineParseAndNormalizeVerifiedTurnAndMetaCache(t *testing.T) {
	t.Parallel()
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x33}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	reqBody := `{"model":"gpt-example","messages":[{"role":"user","content":"hello world"}],"tools":[{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}]}`
	respBody := `{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"gpt-example","choices":[{"index":0,"message":{"role":"assistant","content":"hi there"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`
	uaBytes := []byte("example-agent/1.0")
	ev := testInlineEvidence(t, reqBody, respBody, "application/json", http.StatusOK, []headerblock.Field{
		{Name: "User-Agent", Values: [][]byte{uaBytes}},
	})
	audit := storage.ParserAudit{
		AuditID:    "inline-1",
		Protocol:   "openai",
		Path:       "/v1/chat/completions",
		ParserName: "openai.chat_completions",
	}

	outcome := parser.InlineParseAndNormalize(context.Background(), audit, ev, parser.InlineOptions{
		Registry:        builtin.Registry(),
		Cipher:          cipher,
		HeaderAllowlist: []string{"user-agent"},
	})
	if outcome.Fallback {
		t.Fatalf("expected inline success, got fallback err=%v", outcome.FallbackErr)
	}
	if outcome.ParsedAudit.Turn == nil {
		t.Fatal("expected non-nil prepared turn")
	}
	if outcome.ParsedAudit.Result.Status != parser.StatusOK {
		t.Fatalf("status = %s", outcome.ParsedAudit.Result.Status)
	}
	if outcome.ParsedAudit.Result.ParsedJSONEnc != nil {
		t.Fatalf("verified inline turn must omit parsed_json_enc, got %d bytes", len(outcome.ParsedAudit.Result.ParsedJSONEnc))
	}
	if outcome.Result.Exchange == nil || outcome.Result.Exchange.RequestRoot == nil || outcome.Result.Exchange.ResponseRoot == nil {
		t.Fatal("expected shared ParsedExchange DOM")
	}
	if got := outcome.Input.Headers.Get("User-Agent"); got != "example-agent/1.0" {
		t.Fatalf("header = %q", got)
	}
	// Non-destructive guarantee: evidence header slice must remain intact.
	if string(uaBytes) != "example-agent/1.0" {
		t.Fatalf("evidence header bytes were mutated: %q", uaBytes)
	}

	// Second call with MetaLookup cache hits reuses objects with Reused=true.
	contentMeta := make(map[string]auditmodel.StoredContentMeta, len(outcome.ParsedAudit.Turn.Objects))
	for _, obj := range outcome.ParsedAudit.Turn.Objects {
		contentMeta[string(obj.Hash)] = auditmodel.StoredContentMeta{
			Hash:            obj.Hash,
			SemanticHash:    obj.SemanticHash,
			Kind:            obj.Kind,
			Compression:     obj.Compression,
			PlaintextLength: obj.PlaintextLength,
			EncodedLength:   obj.EncodedLength,
			DataDigest:      obj.DataDigest,
		}
	}
	outcome2 := parser.InlineParseAndNormalize(context.Background(), audit, ev, parser.InlineOptions{
		Registry: builtin.Registry(),
		Cipher:   cipher,
		MetaLookup: func(ch, _ [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
			return contentMeta, nil, nil
		},
	})
	if outcome2.Fallback || outcome2.ParsedAudit.Turn == nil {
		t.Fatalf("expected inline cache-hit success, got fallback=%v err=%v", outcome2.Fallback, outcome2.FallbackErr)
	}
	reusedCount := 0
	for _, obj := range outcome2.ParsedAudit.Turn.Objects {
		if obj.Reused && obj.DataEnc == nil {
			reusedCount++
		}
	}
	if reusedCount != len(outcome2.ParsedAudit.Turn.Objects) {
		t.Fatalf("reused = %d / %d", reusedCount, len(outcome2.ParsedAudit.Turn.Objects))
	}
}

type panicInlineParser struct{}

func (panicInlineParser) Name() string    { return "test.panic" }
func (panicInlineParser) Version() string { return "1" }
func (panicInlineParser) Parse(context.Context, parser.Input) parser.Result {
	return parser.Result{Status: parser.StatusOK, RequestModel: "m"}
}
func (panicInlineParser) NormalizeAudit(context.Context, parser.Input, parser.Result) (auditmodel.Turn, error) {
	panic("synthetic inline panic")
}

func TestInlineParseAndNormalizeFallbacksPreserveEvidence(t *testing.T) {
	t.Parallel()
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x34}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	uaBytes := []byte("keep-intact/1.0")
	ev := testInlineEvidence(t, `not-json`, `not-json`, "application/json", http.StatusBadGateway, []headerblock.Field{
		{Name: "User-Agent", Values: [][]byte{uaBytes}},
	})
	audit := storage.ParserAudit{
		AuditID:    "inline-fallback",
		Protocol:   "openai",
		Path:       "/v1/chat/completions",
		ParserName: "openai.chat_completions",
	}

	// Malformed request -> Fallback=true, evidence intact.
	out := parser.InlineParseAndNormalize(context.Background(), audit, ev, parser.InlineOptions{
		Registry:        builtin.Registry(),
		Cipher:          cipher,
		HeaderAllowlist: []string{"user-agent"},
	})
	if !out.Fallback {
		t.Fatal("expected fallback on invalid JSON request")
	}
	if string(uaBytes) != "keep-intact/1.0" {
		t.Fatalf("evidence header mutated on fallback: %q", uaBytes)
	}

	// Abnormal 502 with valid request JSON -> verified request-only inline turn!
	evAbnormal := testInlineEvidence(t, `{"model":"m","messages":[{"role":"user","content":"hi"}]}`, `not-json`, "application/json", http.StatusBadGateway, []headerblock.Field{
		{Name: "User-Agent", Values: [][]byte{uaBytes}},
	})
	outAbnormal := parser.InlineParseAndNormalize(context.Background(), audit, evAbnormal, parser.InlineOptions{
		Registry:        builtin.Registry(),
		Cipher:          cipher,
		HeaderAllowlist: []string{"user-agent"},
	})
	if outAbnormal.Fallback || outAbnormal.ParsedAudit.Turn == nil || outAbnormal.ParsedAudit.Turn.ResponseLayout != auditmodel.LayoutNone {
		t.Fatalf("expected request-only inline turn on 502 with valid request, got fallback=%v err=%v turn=%+v", outAbnormal.Fallback, outAbnormal.FallbackErr, outAbnormal.ParsedAudit.Turn)
	}

	// Panic recovery -> Fallback=true with ErrInlinePanic.
	panicAudit := audit
	panicAudit.ParserName = "test.panic"
	outPanic := parser.InlineParseAndNormalize(context.Background(), panicAudit, ev, parser.InlineOptions{
		Parsers: map[string]parser.Parser{"test.panic": panicInlineParser{}},
		Cipher:  cipher,
	})
	if !outPanic.Fallback || !errors.Is(outPanic.FallbackErr, parser.ErrInlinePanic) {
		t.Fatalf("expected panic fallback, got fallback=%v err=%v", outPanic.Fallback, outPanic.FallbackErr)
	}

	// Already-canceled context -> Fallback=true with context.Canceled.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	outCanceled := parser.InlineParseAndNormalize(canceledCtx, audit, ev, parser.InlineOptions{
		Registry: builtin.Registry(),
		Cipher:   cipher,
	})
	if !outCanceled.Fallback || !errors.Is(outCanceled.FallbackErr, context.Canceled) {
		t.Fatalf("expected canceled fallback, got fallback=%v err=%v", outCanceled.Fallback, outCanceled.FallbackErr)
	}
}

type parallelTestStore struct {
	mu           sync.Mutex
	audits       map[string]storage.ParserAudit
	savedOrder   []string
	savedCh      chan storage.ParsedAudit
	metaLookups  atomic.Int64
	supportZSTD  bool
}

func (s *parallelTestStore) ResetProcessingParses(context.Context) error { return nil }
func (s *parallelTestStore) ListPendingParseIDs(context.Context, int) ([]string, error) {
	return nil, nil
}
func (s *parallelTestStore) LoadParserAudit(_ context.Context, id string) (storage.ParserAudit, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.audits[id], nil
}
func (s *parallelTestStore) ClaimPendingParse(context.Context, string) (bool, error) {
	return true, nil
}
func (s *parallelTestStore) ReleaseProcessingParse(context.Context, string) error { return nil }
func (s *parallelTestStore) LoadParserStage(context.Context, string, string) (storage.ParserStage, error) {
	return storage.ParserStage{}, nil
}
func (s *parallelTestStore) ReadParserChunks(context.Context, string, string, int64, int) ([]storage.BodyChunk, error) {
	return nil, nil
}
func (s *parallelTestStore) LoadParserHeaderSource(context.Context, string, []string) (storage.HeaderSource, error) {
	return storage.HeaderSource{}, nil
}
func (s *parallelTestStore) SaveParsedResult(_ context.Context, res storage.ParsedResult) error {
	return s.SaveParsedAudit(context.Background(), storage.ParsedAudit{Result: res})
}
func (s *parallelTestStore) SaveParsedAudit(_ context.Context, audit storage.ParsedAudit) error {
	s.mu.Lock()
	s.savedOrder = append(s.savedOrder, audit.Result.AuditID)
	s.mu.Unlock()
	s.savedCh <- audit
	return nil
}
func (s *parallelTestStore) LookupAuditObjectMeta(_ context.Context, _, _ [][]byte) (map[string]auditmodel.StoredContentMeta, map[string]auditmodel.StoredBinaryMeta, error) {
	s.metaLookups.Add(1)
	return nil, nil, nil
}

type slowOrderedParser struct {
	base    parser.Parser
	inUse   atomic.Int64
	maxSeen atomic.Int64
	slowID  string
}

func (p *slowOrderedParser) Name() string    { return p.base.Name() }
func (p *slowOrderedParser) Version() string { return p.base.Version() }
func (p *slowOrderedParser) Parse(ctx context.Context, in parser.Input) parser.Result {
	cur := p.inUse.Add(1)
	for {
		prev := p.maxSeen.Load()
		if cur <= prev || p.maxSeen.CompareAndSwap(prev, cur) {
			break
		}
	}
	defer p.inUse.Add(-1)
	if in.AuditID == p.slowID {
		time.Sleep(60 * time.Millisecond)
	} else {
		time.Sleep(10 * time.Millisecond)
	}
	return p.base.Parse(ctx, in)
}
func (p *slowOrderedParser) NormalizeAudit(ctx context.Context, in parser.Input, res parser.Result) (auditmodel.Turn, error) {
	return p.base.(parser.AuditNormalizer).NormalizeAudit(ctx, in, res)
}

type analyzerRecorder struct {
	ch chan insights.Input
}

func (r *analyzerRecorder) AnalyzeAudit(_ context.Context, in insights.Input) error {
	r.ch <- in
	return nil
}

func TestParallelWorkerRunsConcurrentlyAndCommitsInFIFOOrder(t *testing.T) {
	t.Parallel()
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x35}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	chatAdapter, ok := builtin.Registry().Lookup("openai.chat_completions")
	if !ok {
		t.Fatal("missing chat adapter")
	}
	wrapped := &slowOrderedParser{base: chatAdapter.Parser, slowID: "job-0"}
	store := &parallelTestStore{
		audits:      map[string]storage.ParserAudit{},
		savedCh:     make(chan storage.ParsedAudit, 8),
		supportZSTD: true,
	}
	worker, err := parser.NewWorker(store, cipher, []parser.Parser{wrapped}, nil)
	if err != nil {
		t.Fatal(err)
	}
	worker.SetConcurrency(4)
	rec := &analyzerRecorder{ch: make(chan insights.Input, 8)}
	worker.SetAnalyzer(rec)
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer worker.Close()

	reqBody := `{"model":"gpt-example","messages":[{"role":"user","content":"` + string(bytes.Repeat([]byte("synthetic "), 40)) + `"}]}`
	respBody := `{"id":"chatcmpl-p","object":"chat.completion","created":1,"model":"gpt-example","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`

	wantOrder := []string{"job-0", "job-1", "job-2", "job-3"}
	for _, id := range wantOrder {
		audit := storage.ParserAudit{AuditID: id, Protocol: "openai", Path: "/v1/chat/completions", ParserName: "openai.chat_completions"}
		ev := testInlineEvidence(t, reqBody, respBody, "application/json", http.StatusOK, nil)
		if !worker.Submit(parser.FinalizeJob{Audit: audit, Evidence: ev}) {
			t.Fatalf("submit %s refused", id)
		}
	}

	var firstSaved storage.ParsedAudit
	for i := range wantOrder {
		select {
		case saved := <-store.savedCh:
			if i == 0 {
				firstSaved = saved
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for job %d", i)
		}
		select {
		case in := <-rec.ch:
			if in.RequestRoot == nil || in.ResponseRoot == nil || !in.SkipResponseReparse {
				t.Fatalf("analyzer did not receive shared DOM for %s", in.AuditID)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for analysis %d", i)
		}
	}

	store.mu.Lock()
	gotOrder := append([]string(nil), store.savedOrder...)
	store.mu.Unlock()
	if len(gotOrder) != len(wantOrder) {
		t.Fatalf("saved order = %v, want %v", gotOrder, wantOrder)
	}
	for i := range wantOrder {
		if gotOrder[i] != wantOrder[i] {
			t.Fatalf("FIFO commit violated: got %v, want %v", gotOrder, wantOrder)
		}
	}
	if wrapped.maxSeen.Load() < 2 {
		t.Fatalf("expected parallel execution across CPU workers, max concurrent = %d", wrapped.maxSeen.Load())
	}
	if store.metaLookups.Load() != int64(len(wantOrder)) {
		t.Fatalf("expected ObjectMetaStore lookup per turn, got %d", store.metaLookups.Load())
	}
	// Verify Zstd compression was used for ObjectMetaStore and ParsedJSONEnc is nil.
	if firstSaved.Result.ParsedJSONEnc != nil {
		t.Fatal("expected nil ParsedJSONEnc for verified turn")
	}
	sawZSTD := false
	for _, obj := range firstSaved.Turn.Objects {
		if obj.Compression == auditmodel.CompressionZSTDJ1 || obj.Compression == auditmodel.CompressionZSTD {
			sawZSTD = true
		}
	}
	if !sawZSTD {
		t.Fatal("expected zstd_j1 compression on ObjectMetaStore turn")
	}

	// Test SubmitAnalyzed fast-path handoff.
	ev := testInlineEvidence(t, reqBody, respBody, "application/json", http.StatusOK, nil)
	inlineAudit := storage.ParserAudit{AuditID: "inline-analyzed", Protocol: "openai", Path: "/v1/chat/completions", ParserName: "openai.chat_completions"}
	out := parser.InlineParseAndNormalize(context.Background(), inlineAudit, ev, parser.InlineOptions{
		Registry: builtin.Registry(),
		Cipher:   cipher,
	})
	if out.Fallback {
		t.Fatalf("inline failed: %v", out.FallbackErr)
	}
	if !worker.SubmitAnalyzed(inlineAudit, out.Input, out.Result, out.ParsedAudit.Result.Status) {
		t.Fatal("SubmitAnalyzed refused")
	}
	select {
	case in := <-rec.ch:
		if in.AuditID != "inline-analyzed" || in.RequestRoot == nil || !in.SkipResponseReparse {
			t.Fatalf("unexpected analyzed input: id=%s root=%v skip=%v", in.AuditID, in.RequestRoot != nil, in.SkipResponseReparse)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for SubmitAnalyzed")
	}
}
