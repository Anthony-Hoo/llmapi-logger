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

type fkCheckingAnalysisStore struct {
	runtimeStore
	mu           sync.Mutex
	meta         map[string]storage.AnalysisAuditMeta
	rows         map[string]storage.AnalysisRow
	objects      map[string]storage.AnalysisDetailObject
	failAll      atomic.Bool
	blockFirst   chan struct{}
	releaseFirst chan struct{}
	fkErrors     atomic.Int32
}

func newFKCheckingAnalysisStore() *fkCheckingAnalysisStore {
	return &fkCheckingAnalysisStore{
		meta:    make(map[string]storage.AnalysisAuditMeta),
		rows:    make(map[string]storage.AnalysisRow),
		objects: make(map[string]storage.AnalysisDetailObject),
	}
}

func (s *fkCheckingAnalysisStore) LoadAnalysisAuditMeta(_ context.Context, auditID string) (storage.AnalysisAuditMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.meta[auditID]
	if !ok {
		return storage.AnalysisAuditMeta{}, errors.New("missing meta")
	}
	return m, nil
}

func (s *fkCheckingAnalysisStore) LatestAgentRootFPR(context.Context, []byte, []byte, string) ([]byte, error) {
	return nil, nil
}

func (s *fkCheckingAnalysisStore) HasEarlierAnalysisStep(_ context.Context, sessionID string, _ []byte, startedAtNS int64, excludeID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.rows {
		if r.AuditID != excludeID && r.AnalysisSessionID != nil && *r.AnalysisSessionID == sessionID {
			if m, ok := s.meta[r.AuditID]; ok && m.StartedAtNS < startedAtNS {
				return true, nil
			}
		}
	}
	return false, nil
}

func (s *fkCheckingAnalysisStore) ListAnalysisPrevCandidates(_ context.Context, sessionID string, _ []byte, startedAtNS int64, excludeID string, limit int) ([]storage.AnalysisLinkCandidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []storage.AnalysisLinkCandidate
	for _, r := range s.rows {
		if r.AuditID == excludeID || r.AnalysisSessionID == nil || *r.AnalysisSessionID != sessionID {
			continue
		}
		m := s.meta[r.AuditID]
		if m.StartedAtNS >= startedAtNS {
			continue
		}
		out = append(out, storage.AnalysisLinkCandidate{
			AuditID:             r.AuditID,
			StartedAtNS:         m.StartedAtNS,
			AnalysisVersion:     r.AnalysisVersion,
			Model:               r.Model,
			SystemFPR:           r.SystemFPR,
			ToolsFPR:            r.ToolsFPR,
			EstimateTotal:       r.EstSystem + r.EstTools + r.EstUser + r.EstInjected + r.EstAssistant + r.EstReasoning + r.EstToolResult + r.EstMedia,
			AgentParentFPR:      r.AgentParentFPR,
			AgentRootFPR:        r.AgentRootFPR,
			AgentLinkSource:     r.AgentLinkSource,
			AgentLinkConfidence: r.AgentLinkConfidence,
			DetailEnc:           r.DetailEnc,
		})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *fkCheckingAnalysisStore) MatchSpawnHints(context.Context, [][]byte, []byte, int64, int64, string) ([]storage.SpawnHintMatch, error) {
	return nil, nil
}

func (s *fkCheckingAnalysisStore) LoadAnalysisDetailChain(_ context.Context, root []byte, limit int) ([]storage.AnalysisDetailObject, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var chain []storage.AnalysisDetailObject
	cur := root
	for len(cur) > 0 && (limit <= 0 || len(chain) < limit) {
		obj, ok := s.objects[string(cur)]
		if !ok {
			return nil, errors.New("missing analysis_detail_objects node")
		}
		chain = append(chain, obj)
		cur = obj.ParentHash
	}
	return chain, nil
}

func (s *fkCheckingAnalysisStore) ExistingAnalysisDetailObjects(_ context.Context, hashes [][]byte) (map[string]bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := make(map[string]bool, len(hashes))
	for _, h := range hashes {
		if _, ok := s.objects[string(h)]; ok {
			found[string(h)] = true
		}
	}
	return found, nil
}

func (s *fkCheckingAnalysisStore) saveRowLocked(row storage.AnalysisRow) error {
	// Enforce the same foreign key invariants as PostgreSQL: every ParentHash
	// and DetailRoot must already exist in analysis_detail_objects or be
	// inserted alongside this row in topological order.
	staged := make(map[string]storage.AnalysisDetailObject, len(row.DetailObjects))
	for _, obj := range row.DetailObjects {
		if len(obj.ParentHash) > 0 {
			_, inDB := s.objects[string(obj.ParentHash)]
			_, inStaged := staged[string(obj.ParentHash)]
			if !inDB && !inStaged {
				s.fkErrors.Add(1)
				return errors.New("foreign key violation on analysis_detail_objects parent_hash")
			}
		}
		staged[string(obj.Hash)] = obj
	}
	if len(row.DetailRoot) > 0 {
		_, inDB := s.objects[string(row.DetailRoot)]
		_, inStaged := staged[string(row.DetailRoot)]
		if !inDB && !inStaged {
			s.fkErrors.Add(1)
			return errors.New("foreign key violation on audit_analysis detail_root")
		}
	}
	for k, obj := range staged {
		s.objects[k] = obj
	}
	s.rows[row.AuditID] = row
	return nil
}

func (s *fkCheckingAnalysisStore) SaveAnalysis(_ context.Context, row storage.AnalysisRow) error {
	if s.failAll.Load() {
		return errors.New("transient db unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveRowLocked(row)
}

func (s *fkCheckingAnalysisStore) SaveAnalysisBatch(_ context.Context, rows []storage.AnalysisRow) error {
	if s.blockFirst != nil {
		select {
		case s.blockFirst <- struct{}{}:
			<-s.releaseFirst
		default:
		}
	}
	if s.failAll.Load() {
		return errors.New("transient db unavailable")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, row := range rows {
		if err := s.saveRowLocked(row); err != nil {
			return err
		}
	}
	return nil
}

func TestDerivedBatcherInvalidatesLinkCacheOnAsyncPersistFailure(t *testing.T) {
	cipher, err := security.NewAESGCM(bytes.Repeat([]byte{0x77}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	fp, err := security.NewAnalysisFingerprinter(bytes.Repeat([]byte{0x77}, security.KeySize))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Scenario A: Turn 1 enqueues and populates MemoryLinkCache before its
	// async batch + per-row fallback fails. Cache must be invalidated so Turn 2
	// after DB recovery does NOT omit unpersisted detail objects or chain onto
	// an unpersisted DetailRoot.
	store := newFKCheckingAnalysisStore()
	store.blockFirst = make(chan struct{}, 1)
	store.releaseFirst = make(chan struct{})
	apiKeyFPR := bytes.Repeat([]byte{0xAA}, 32)
	store.meta["turn-1"] = storage.AnalysisAuditMeta{AuditID: "turn-1", StartedAtNS: 1000, APIKeyFPR: apiKeyFPR}
	store.meta["turn-2"] = storage.AnalysisAuditMeta{AuditID: "turn-2", StartedAtNS: 2000, APIKeyFPR: apiKeyFPR}

	batcher := newDerivedBatcher(store, logger)
	if batcher == nil {
		t.Fatal("expected non-nil batcher")
	}
	defer batcher.Close()

	linkCache := insights.NewMemoryLinkCache(0, 0, 0)
	batcher.SetOnAnalysisPersistFailed(linkCache.InvalidateAll)
	wrappedCache := batcher.wrapLinkCache(linkCache)

	runner, err := insights.NewRunner(wrapAnalysisStore(store, batcher), cipher, insights.DefaultVocabulary(), fp)
	if err != nil {
		t.Fatal(err)
	}
	runner.SetLinkCache(wrappedCache)

	req1 := []byte(`{"model":"gpt-example","messages":[{"role":"system","content":"You are a helpful coding assistant."},{"role":"user","content":"` + strings.Repeat("turn1-context ", 30) + `"}]}`)
	resp1 := []byte(`{"id":"r1","choices":[{"message":{"role":"assistant","content":"turn1-reply"},"finish_reason":"stop"}]}`)
	headers := http.Header{
		"User-Agent":   []string{"claude-code/1.0"},
		"X-Session-Id": []string{"sess-batch-fail-test"},
	}

	// Inject failure while holding the first flush open so Turn 1 returns from
	// AnalyzeAudit and populates linkCache BEFORE the failure lands.
	store.failAll.Store(true)
	if err := runner.AnalyzeAudit(context.Background(), insights.Input{
		AuditID:          "turn-1",
		Protocol:         "openai",
		Endpoint:         "chat_completions",
		Request:          req1,
		RequestComplete:  true,
		Response:         resp1,
		ResponseComplete: true,
		Headers:          headers,
		RequestModel:     "gpt-example",
		ResponseModel:    "gpt-example",
	}); err != nil {
		t.Fatalf("Turn 1 AnalyzeAudit: %v", err)
	}
	<-store.blockFirst

	// Release the blocked flush so both batch and per-row fallback fail.
	close(store.releaseFirst)
	deadline := time.Now().Add(5 * time.Second)
	for batcher.Pending() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for failed batch flush to finish")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Verify Turn 1 was NOT persisted.
	store.mu.Lock()
	if len(store.rows) != 0 || len(store.objects) != 0 {
		store.mu.Unlock()
		t.Fatalf("expected 0 persisted rows/objects after failure, got rows=%d objects=%d", len(store.rows), len(store.objects))
	}
	store.mu.Unlock()

	// Storage recovers: Turn 2 builds on Turn 1's transcript. Because Turn 1's
	// async failure invalidated linkCache, Turn 2 must emit all required detail
	// objects fresh (no FK violations against unpersisted Turn 1 nodes).
	store.failAll.Store(false)
	req2 := []byte(`{"model":"gpt-example","messages":[{"role":"system","content":"You are a helpful coding assistant."},{"role":"user","content":"` + strings.Repeat("turn1-context ", 30) + `"},{"role":"assistant","content":"turn1-reply"},{"role":"user","content":"follow-up question"}]}`)
	resp2 := []byte(`{"id":"r2","choices":[{"message":{"role":"assistant","content":"turn2-reply"},"finish_reason":"stop"}]}`)
	if err := runner.AnalyzeAudit(context.Background(), insights.Input{
		AuditID:          "turn-2",
		Protocol:         "openai",
		Endpoint:         "chat_completions",
		Request:          req2,
		RequestComplete:  true,
		Response:         resp2,
		ResponseComplete: true,
		Headers:          headers,
		RequestModel:     "gpt-example",
		ResponseModel:    "gpt-example",
	}); err != nil {
		t.Fatalf("Turn 2 AnalyzeAudit: %v", err)
	}

	deadline = time.Now().Add(5 * time.Second)
	for batcher.Pending() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for Turn 2 flush to finish")
		}
		time.Sleep(5 * time.Millisecond)
	}

	if gotFK := store.fkErrors.Load(); gotFK != 0 {
		t.Fatalf("expected 0 FK errors after cache invalidation on async failure, got %d", gotFK)
	}
	store.mu.Lock()
	row2, ok := store.rows["turn-2"]
	objCount := len(store.objects)
	store.mu.Unlock()
	if !ok {
		t.Fatal("expected Turn 2 to persist cleanly after DB recovery")
	}
	if len(row2.DetailRoot) == 0 || objCount == 0 {
		t.Fatalf("expected Turn 2 to persist compact detail objects, root=%d objects=%d", len(row2.DetailRoot), objCount)
	}

	// Scenario B: Race where async flush fails BEFORE Runner records the row
	// into wrappedCache. Epoch guard must reject the stale cache writes so
	// linkCache cannot be re-poisoned after invalidation.
	store.failAll.Store(true)
	if err := batcher.enqueueAnalysis(context.Background(), storage.AnalysisRow{AuditID: "race-turn"}); err != nil {
		t.Fatalf("enqueueAnalysis: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for batcher.Pending() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for race-turn failure")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Simulate Runner arriving at lines 181-198 AFTER the async flush already
	// failed and invalidated linkCache.
	staleHash := bytes.Repeat([]byte{0xDE}, 32)
	wrappedCache.WarmSessionSteps(apiKeyFPR, "race-sess", []insights.CachedStep{{Candidate: storage.AnalysisLinkCandidate{AuditID: "race-turn"}}}, false)
	wrappedCache.RecordSessionStep(apiKeyFPR, "race-sess", insights.CachedStep{Candidate: storage.AnalysisLinkCandidate{AuditID: "race-turn"}})
	wrappedCache.RecordAgentRootFPR(apiKeyFPR, bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32))
	wrappedCache.RecordDetailObjects([][]byte{staleHash})

	if linkCache.HasDetailObject(staleHash) {
		t.Fatal("epoch guard failed: stale detail object hash re-poisoned linkCache after async failure")
	}
	if _, _, warmed := linkCache.GetSessionSteps(apiKeyFPR, "race-sess"); warmed {
		t.Fatal("epoch guard failed: stale session step re-poisoned linkCache after async failure")
	}
	if _, ok := linkCache.GetAgentRootFPR(apiKeyFPR, bytes.Repeat([]byte{0x11}, 32)); ok {
		t.Fatal("epoch guard failed: stale agent root re-poisoned linkCache after async failure")
	}
}
