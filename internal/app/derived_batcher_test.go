package app

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/audit"
	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/parser"
	"llmapi-logger/internal/parser/builtin"
	"llmapi-logger/internal/routing"
	"llmapi-logger/internal/security"
	"llmapi-logger/internal/storage"
)

type fakeBatchRuntimeStore struct {
	runtimeStore
	mu             sync.Mutex
	analysisBatch  [][]storage.AnalysisRow
	analysisSingle []storage.AnalysisRow
	projectBatch   [][]storage.ProjectIdentityRow
	projectSingle  []storage.ProjectIdentityRow
	failAnalysis   atomic.Bool
	failProject    atomic.Bool
	blockFirst     chan struct{}
	releaseFirst   chan struct{}
}

func (s *fakeBatchRuntimeStore) SaveAnalysis(_ context.Context, row storage.AnalysisRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.analysisSingle = append(s.analysisSingle, row)
	return nil
}

func (s *fakeBatchRuntimeStore) SaveAnalysisBatch(_ context.Context, rows []storage.AnalysisRow) error {
	if s.blockFirst != nil {
		select {
		case s.blockFirst <- struct{}{}:
			<-s.releaseFirst
		default:
		}
	}
	if s.failAnalysis.Load() {
		return errors.New("injected batch failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]storage.AnalysisRow(nil), rows...)
	s.analysisBatch = append(s.analysisBatch, cp)
	return nil
}

func (s *fakeBatchRuntimeStore) SaveProjectIdentity(_ context.Context, row storage.ProjectIdentityRow) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.projectSingle = append(s.projectSingle, row)
	return nil
}

func (s *fakeBatchRuntimeStore) SaveProjectIdentityBatch(_ context.Context, rows []storage.ProjectIdentityRow) error {
	if s.failProject.Load() {
		return errors.New("injected project batch failure")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := append([]storage.ProjectIdentityRow(nil), rows...)
	s.projectBatch = append(s.projectBatch, cp)
	return nil
}

func TestDerivedBatcherCoalescesDeduplicatesAndDrainsOnClose(t *testing.T) {
	store := &fakeBatchRuntimeStore{
		blockFirst:   make(chan struct{}, 1),
		releaseFirst: make(chan struct{}),
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := newDerivedBatcher(store, logger)
	if b == nil {
		t.Fatal("expected non-nil derivedBatcher")
	}

	// First enqueue triggers the worker and blocks inside SaveAnalysisBatch so
	// subsequent enqueues coalesce into a single batch.
	if err := b.enqueueAnalysis(context.Background(), storage.AnalysisRow{AuditID: "a-0"}); err != nil {
		t.Fatal(err)
	}
	<-store.blockFirst
	for _, id := range []string{"a-1", "a-2", "a-1", "a-3"} {
		if err := b.enqueueAnalysis(context.Background(), storage.AnalysisRow{AuditID: id, AnalysisVersion: 2}); err != nil {
			t.Fatal(err)
		}
	}
	if b.Pending() < 4 {
		t.Fatalf("expected Pending >= 4 while flushing, got %d", b.Pending())
	}
	close(store.releaseFirst)

	for _, id := range []string{"p-1", "p-2", "p-1"} {
		if err := b.enqueueProject(context.Background(), storage.ProjectIdentityRow{AuditID: id}); err != nil {
			t.Fatal(err)
		}
	}

	b.Close()
	if b.Pending() != 0 {
		t.Fatalf("expected Pending == 0 after Close, got %d", b.Pending())
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.analysisBatch) != 2 {
		t.Fatalf("expected 2 analysis batches (first + coalesced), got %d", len(store.analysisBatch))
	}
	if len(store.analysisBatch[1]) != 3 {
		t.Fatalf("expected deduplicated batch of 3 unique AuditIDs, got %d", len(store.analysisBatch[1]))
	}
	totalProj := 0
	for _, batch := range store.projectBatch {
		totalProj += len(batch)
	}
	if totalProj == 0 {
		t.Fatal("expected project identity batches to flush before Close returned")
	}
}

func TestDerivedBatcherFallsBackToSingleRowOnBatchError(t *testing.T) {
	store := &fakeBatchRuntimeStore{}
	store.failAnalysis.Store(true)
	store.failProject.Store(true)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := newDerivedBatcher(store, logger)

	_ = b.enqueueAnalysis(context.Background(), storage.AnalysisRow{AuditID: "err-a1"})
	_ = b.enqueueProject(context.Background(), storage.ProjectIdentityRow{AuditID: "err-p1"})
	b.Close()

	store.mu.Lock()
	defer store.mu.Unlock()
	if len(store.analysisSingle) != 1 || store.analysisSingle[0].AuditID != "err-a1" {
		t.Fatalf("expected single-row analysis fallback, got %+v", store.analysisSingle)
	}
	if len(store.projectSingle) != 1 || store.projectSingle[0].AuditID != "err-p1" {
		t.Fatalf("expected single-row project fallback, got %+v", store.projectSingle)
	}
}

type fakeInlineV3Store struct {
	runtimeStore
	mu          sync.Mutex
	finalized   []storage.CommitAndFinalize
	prunedHook  func()
	prunedCalls atomic.Int32
}

func (s *fakeInlineV3Store) Healthy() bool                    { return true }
func (s *fakeInlineV3Store) SupportsUnifiedWrite() bool       { return true }
func (s *fakeInlineV3Store) SupportsHeaderBlock() bool        { return true }
func (s *fakeInlineV3Store) SupportsCaptureV3() bool          { return true }
func (s *fakeInlineV3Store) SupportsZSTD() bool               { return true }
func (s *fakeInlineV3Store) ResetProcessingParses(context.Context) error { return nil }
func (s *fakeInlineV3Store) ListPendingParseIDs(context.Context, int) ([]string, error) {
	return nil, nil
}
func (s *fakeInlineV3Store) BeginAudit(context.Context, storage.AuditRecord) error     { return nil }
func (s *fakeInlineV3Store) Checkpoint(context.Context, storage.AuditCheckpoint) error { return nil }
func (s *fakeInlineV3Store) InsertAuditGaps(context.Context, []storage.AuditGap) error { return nil }
func (s *fakeInlineV3Store) CommitAudit(_ context.Context, commit storage.AuditCommit) (storage.AuditFinish, error) {
	return commit.Finish, nil
}
func (s *fakeInlineV3Store) CommitAndFinalizeAudit(_ context.Context, cf storage.CommitAndFinalize) (storage.AuditFinish, error) {
	s.mu.Lock()
	s.finalized = append(s.finalized, cf)
	s.mu.Unlock()
	finish := cf.Finish
	if cf.Parsed != nil && cf.Parsed.Result.Status != "" {
		finish.ParseStatus = cf.Parsed.Result.Status
	}
	return finish, nil
}
func (s *fakeInlineV3Store) SetOnAnalysisPruned(fn func()) {
	s.mu.Lock()
	s.prunedHook = fn
	s.mu.Unlock()
}

type blockingAppAnalyzer struct {
	entered chan string
	unblock chan struct{}
	done    chan string
}

func (a *blockingAppAnalyzer) AnalyzeAudit(_ context.Context, in insights.Input) error {
	select {
	case a.entered <- in.AuditID:
	default:
	}
	<-a.unblock
	select {
	case a.done <- in.AuditID:
	default:
	}
	return nil
}

func driveV3Exchange(t *testing.T, manager *audit.Manager, reqBody, respBody, userAgent string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://example.com/v1/chat/completions", strings.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", userAgent)
	match := routing.Match{
		RouteID: "openai-chat",
		Parser:  "openai.chat_completions",
	}
	session, err := manager.Begin(context.Background(), req, match)
	if err != nil {
		t.Fatalf("Begin: %v", err)
	}
	// Wrap outbound stage over the same observed request body and drain it.
	outReq := req.Clone(context.Background())
	outReq.Body = req.Body
	session.WrapRequestSent(outReq)
	if _, err := io.ReadAll(outReq.Body); err != nil {
		t.Fatalf("read request body: %v", err)
	}
	_ = outReq.Body.Close()

	resp := &http.Response{
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		Header:        http.Header{"Content-Type": []string{"application/json"}},
		ContentLength: int64(len(respBody)),
		Body:          io.NopCloser(strings.NewReader(respBody)),
		Request:       outReq,
	}
	session.WrapResponseReceived(resp)
	rec := httptest.NewRecorder()
	rw := session.WrapResponseWriter(rec, req)
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(http.StatusOK)
	if _, err := io.Copy(rw, resp.Body); err != nil {
		t.Fatalf("copy response body: %v", err)
	}
	_ = resp.Body.Close()

	if err := session.Finish(); err != nil {
		t.Fatalf("Finish: %v", err)
	}
}

func TestInlineFinalizerChargesMemoryBudgetAndFallsBackOnPressure(t *testing.T) {
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x55}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := &fakeInlineV3Store{}

	reqBody := `{"model":"gpt-example","messages":[{"role":"user","content":"` + strings.Repeat("hello ", 40) + `"}]}`
	respBody := `{"id":"chatcmpl-budget","object":"chat.completion","created":1,"model":"gpt-example","choices":[{"index":0,"message":{"role":"assistant","content":"` + strings.Repeat("world ", 40) + `"},"finish_reason":"stop"}]}`
	userAgent := "test-agent/" + strings.Repeat("x", 2048)

	const globalBudget = int64(1 << 20)
	manager, err := audit.NewManagerWithOptions(store, cipher, nil, audit.ModeAvailable, logger, audit.Options{
		StageBytes:  globalBudget,
		GlobalBytes: globalBudget,
	})
	if err != nil {
		t.Fatal(err)
	}

	worker, err := parser.NewWorker(store, cipher, builtin.All(), logger)
	if err != nil {
		t.Fatal(err)
	}
	analyzer := &blockingAppAnalyzer{
		entered: make(chan string, 4),
		unblock: make(chan struct{}),
		done:    make(chan string, 4),
	}
	worker.SetHeaderAllowlist([]string{"user-agent"})
	worker.SetAnalyzer(analyzer)
	if err := worker.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() {
		select {
		case <-analyzer.unblock:
		default:
			close(analyzer.unblock)
		}
		worker.Close()
	}()

	installInlineFinalizer(manager, store, cipher, worker, logger)

	// Exchange 1: succeeds inline and queues its analyzed payload into worker,
	// charging audit.memory.global_bytes while blocked in analyzer.
	driveV3Exchange(t, manager, reqBody, respBody, userAgent)
	select {
	case <-analyzer.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("analyzer did not start first inline payload")
	}

	inUseAfterFirst := manager.MemoryInUse()
	if inUseAfterFirst <= 0 {
		t.Fatalf("expected queued inline analysis payload to charge MemoryInUse > 0, got %d", inUseAfterFirst)
	}
	if inUseAfterFirst > globalBudget {
		t.Fatalf("MemoryInUse %d exceeded globalBudget %d", inUseAfterFirst, globalBudget)
	}

	// Simulate concurrent pressure leaving room for Exchange 2's 4-stage body
	// capture (2*(req+resp)) so inline CommitAndFinalizeAudit succeeds, while
	// leaving insufficient headroom for a second queued analysis payload
	// (2*(req+resp) + allowlisted header bytes).
	captureNeed := int64(2 * (len(reqBody) + len(respBody)))
	pressureBytes := globalBudget - inUseAfterFirst - (captureNeed + 256)
	if !manager.ReserveMemory(pressureBytes) {
		t.Fatalf("failed to reserve simulated pressure bytes (%d)", pressureBytes)
	}

	// Exchange 2: commits via CommitAndFinalizeAudit without blocking, sees
	// budget exhaustion in PostCommit, and drops plaintext cleanly to backfill.
	driveV3Exchange(t, manager, reqBody, respBody, userAgent)
	if got, want := manager.MemoryInUse(), inUseAfterFirst+pressureBytes; got != want {
		t.Fatalf("expected second exchange under budget pressure to drop plaintext without extra charge: got %d, want %d", got, want)
	}
	store.mu.Lock()
	finalizedCount := len(store.finalized)
	store.mu.Unlock()
	if finalizedCount != 2 {
		t.Fatalf("expected both exchanges to commit via CommitAndFinalizeAudit, got %d", finalizedCount)
	}

	// Release simulated pressure and unblock analyzer: Exchange 1 completes
	// and releases its exact memory charge back to zero; Exchange 2 was
	// dropped to backfill, not queued.
	manager.ReleaseMemory(pressureBytes)
	close(analyzer.unblock)
	select {
	case <-analyzer.done:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for first analyzer job to finish")
	}
	worker.Close()
	if got := manager.MemoryInUse(); got != 0 {
		t.Fatalf("expected MemoryInUse == 0 after inline analysis drained, got %d", got)
	}
	select {
	case unexpected := <-analyzer.done:
		t.Fatalf("unexpected second inline analysis executed despite budget exhaustion: %s", unexpected)
	default:
	}
}

func TestInstallInsightsWiresPruneCallbackToLinkCache(t *testing.T) {
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x66}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	fingerprints, err := security.NewAnalysisFingerprinter(bytes.Repeat([]byte{0x66}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	store := &fakeInlineV3Store{}
	worker, err := parser.NewWorker(store, cipher, builtin.All(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer worker.Close()

	if err := installInsights(worker, store, nil, cipher, insights.DefaultVocabulary(), fingerprints); err != nil {
		t.Fatalf("installInsights: %v", err)
	}
	store.mu.Lock()
	hook := store.prunedHook
	store.mu.Unlock()
	if hook == nil {
		t.Fatal("expected installInsights to register SetOnAnalysisPruned callback on store")
	}
	// Invoking the registered invalidation hook must succeed cleanly.
	hook()
}
