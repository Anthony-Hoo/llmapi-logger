package app

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"llmapi-logger/internal/insights"
	"llmapi-logger/internal/storage"
)

const (
	derivedBatchQueueCapacity = 4096
	derivedBatchMaxSize       = 128
	derivedBatchFlushTimeout  = 30 * time.Second
)

type analysisBatchStore interface {
	SaveAnalysisBatch(context.Context, []storage.AnalysisRow) error
}

type projectIdentityBatchStore interface {
	SaveProjectIdentityBatch(context.Context, []storage.ProjectIdentityRow) error
}

// derivedBatcher decouples derived insights and org-report project identity
// persistence from single-row writes by coalescing queued rows into bulk
// SaveAnalysisBatch / SaveProjectIdentityBatch calls.
//
// Leader-follower flushing writes immediately with zero idle delay when a
// single row arrives, and batches up to derivedBatchMaxSize rows under load.
// Close drains every queued row synchronously before the underlying store is
// closed.
type derivedBatcher struct {
	analysisSingle  func(context.Context, storage.AnalysisRow) error
	analysisBatch   func(context.Context, []storage.AnalysisRow) error
	projectSingle   func(context.Context, storage.ProjectIdentityRow) error
	projectBatch    func(context.Context, []storage.ProjectIdentityRow) error
	logger          *slog.Logger

	analysisCh chan storage.AnalysisRow
	projectCh  chan storage.ProjectIdentityRow

	pending atomic.Int64
	mu      sync.RWMutex
	closed  bool
	wg      sync.WaitGroup

	cacheMu                 sync.RWMutex
	analysisFailEpoch       uint64
	lastAnalysisSaveEpoch   atomic.Uint64
	onAnalysisPersistFailed func([]string)
	onProjectPersistFailed  func([]string)
}

func newDerivedBatcher(store runtimeStore, logger *slog.Logger) *derivedBatcher {
	if store == nil {
		return nil
	}
	if logger == nil {
		logger = slog.Default()
	}
	b := &derivedBatcher{
		analysisSingle: store.SaveAnalysis,
		logger:         logger,
	}
	if batcher, ok := store.(analysisBatchStore); ok {
		b.analysisBatch = batcher.SaveAnalysisBatch
		b.analysisCh = make(chan storage.AnalysisRow, derivedBatchQueueCapacity)
		b.wg.Add(1)
		go b.runAnalysisLoop()
	}
	if projStore, ok := store.(insights.ProjectStore); ok {
		b.projectSingle = projStore.SaveProjectIdentity
		if batcher, ok := store.(projectIdentityBatchStore); ok {
			b.projectBatch = batcher.SaveProjectIdentityBatch
			b.projectCh = make(chan storage.ProjectIdentityRow, derivedBatchQueueCapacity)
			b.wg.Add(1)
			go b.runProjectLoop()
		}
	}
	if b.analysisCh == nil && b.projectCh == nil {
		return nil
	}
	return b
}

// Pending returns the number of derived analysis and project-identity rows
// queued or actively flushing.
func (b *derivedBatcher) Pending() int {
	if b == nil {
		return 0
	}
	n := b.pending.Load()
	if n < 0 {
		return 0
	}
	return int(n)
}

// Close closes the batcher queues and waits until every queued row has been
// persisted to storage. Safe to call on nil or more than once.
func (b *derivedBatcher) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	if b.analysisCh != nil {
		close(b.analysisCh)
	}
	if b.projectCh != nil {
		close(b.projectCh)
	}
	b.mu.Unlock()
	b.wg.Wait()
}

// SetOnAnalysisPersistFailed registers an optional callback (typically
// MemoryLinkCache.InvalidateAll plus parser.Worker.RequeueAnalysis) invoked
// with the unpersisted audit IDs whenever an asynchronous analysis batch and
// its per-row fallback fail. The callback runs while the batcher's cache-epoch
// lock is held and must not re-enter the batcher.
func (b *derivedBatcher) SetOnAnalysisPersistFailed(fn func([]string)) {
	if b == nil {
		return
	}
	b.cacheMu.Lock()
	b.onAnalysisPersistFailed = fn
	b.cacheMu.Unlock()
}

// SetOnProjectPersistFailed registers an optional callback (typically
// parser.Worker.RequeueProjectIdentity) invoked with the unpersisted audit IDs
// whenever an asynchronous project-identity batch and its per-row fallback fail.
func (b *derivedBatcher) SetOnProjectPersistFailed(fn func([]string)) {
	if b == nil {
		return
	}
	b.cacheMu.Lock()
	b.onProjectPersistFailed = fn
	b.cacheMu.Unlock()
}

func (b *derivedBatcher) notifyAnalysisPersistFailed(auditIDs []string) {
	if b == nil {
		return
	}
	b.cacheMu.Lock()
	b.analysisFailEpoch++
	fn := b.onAnalysisPersistFailed
	if fn != nil {
		fn(auditIDs)
	}
	b.cacheMu.Unlock()
}

func (b *derivedBatcher) notifyProjectPersistFailed(auditIDs []string) {
	if b == nil || len(auditIDs) == 0 {
		return
	}
	b.cacheMu.RLock()
	fn := b.onProjectPersistFailed
	b.cacheMu.RUnlock()
	if fn != nil {
		fn(auditIDs)
	}
}

// wrapLinkCache returns a LinkCache view synchronized with asynchronous
// analysis persistence failures: if a queued flush fails between SaveAnalysis
// returning nil and Runner recording the row into cache, the stale record calls
// are skipped so the cache cannot be re-poisoned after invalidation.
func (b *derivedBatcher) wrapLinkCache(base insights.LinkCache) insights.LinkCache {
	if b == nil || base == nil {
		return base
	}
	return &batchAwareLinkCache{batcher: b, base: base}
}

type batchAwareLinkCache struct {
	batcher *derivedBatcher
	base    insights.LinkCache
}

func (c *batchAwareLinkCache) GetSessionSteps(apiKeyFPR []byte, sessionID string) ([]insights.CachedStep, bool, bool) {
	return c.base.GetSessionSteps(apiKeyFPR, sessionID)
}

func (c *batchAwareLinkCache) WarmSessionSteps(apiKeyFPR []byte, sessionID string, steps []insights.CachedStep, hasOlderInDB bool) {
	c.batcher.cacheMu.RLock()
	if c.batcher.analysisFailEpoch == c.batcher.lastAnalysisSaveEpoch.Load() {
		c.base.WarmSessionSteps(apiKeyFPR, sessionID, steps, hasOlderInDB)
	}
	c.batcher.cacheMu.RUnlock()
}

func (c *batchAwareLinkCache) RecordSessionStep(apiKeyFPR []byte, sessionID string, step insights.CachedStep) {
	c.batcher.cacheMu.RLock()
	if c.batcher.analysisFailEpoch == c.batcher.lastAnalysisSaveEpoch.Load() {
		c.base.RecordSessionStep(apiKeyFPR, sessionID, step)
	}
	c.batcher.cacheMu.RUnlock()
}

func (c *batchAwareLinkCache) GetAgentRootFPR(apiKeyFPR, nodeFPR []byte) ([]byte, bool) {
	return c.base.GetAgentRootFPR(apiKeyFPR, nodeFPR)
}

func (c *batchAwareLinkCache) RecordAgentRootFPR(apiKeyFPR, nodeFPR, rootFPR []byte) {
	c.batcher.cacheMu.RLock()
	if c.batcher.analysisFailEpoch == c.batcher.lastAnalysisSaveEpoch.Load() {
		c.base.RecordAgentRootFPR(apiKeyFPR, nodeFPR, rootFPR)
	}
	c.batcher.cacheMu.RUnlock()
}

func (c *batchAwareLinkCache) HasDetailObject(hash []byte) bool {
	return c.base.HasDetailObject(hash)
}

func (c *batchAwareLinkCache) RecordDetailObjects(hashes [][]byte) {
	c.batcher.cacheMu.RLock()
	if c.batcher.analysisFailEpoch == c.batcher.lastAnalysisSaveEpoch.Load() {
		c.base.RecordDetailObjects(hashes)
	}
	c.batcher.cacheMu.RUnlock()
}

func (c *batchAwareLinkCache) InvalidateAll() {
	c.batcher.cacheMu.Lock()
	c.batcher.analysisFailEpoch++
	c.base.InvalidateAll()
	c.batcher.cacheMu.Unlock()
}

func (b *derivedBatcher) enqueueAnalysis(ctx context.Context, row storage.AnalysisRow) error {
	if b == nil || b.analysisCh == nil {
		return b.analysisSingle(ctx, row)
	}
	b.cacheMu.RLock()
	epoch := b.analysisFailEpoch
	b.cacheMu.RUnlock()
	b.lastAnalysisSaveEpoch.Store(epoch)

	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return b.analysisSingle(ctx, row)
	}
	select {
	case b.analysisCh <- row:
		b.pending.Add(1)
		b.mu.RUnlock()
		return nil
	default:
		b.mu.RUnlock()
		// Backpressure: when the async queue is full, persist synchronously so
		// derived rows are never silently dropped.
		return b.analysisSingle(ctx, row)
	}
}

func (b *derivedBatcher) enqueueProject(ctx context.Context, row storage.ProjectIdentityRow) error {
	if b == nil || b.projectCh == nil {
		return b.projectSingle(ctx, row)
	}
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return b.projectSingle(ctx, row)
	}
	select {
	case b.projectCh <- row:
		b.pending.Add(1)
		b.mu.RUnlock()
		return nil
	default:
		b.mu.RUnlock()
		return b.projectSingle(ctx, row)
	}
}

func (b *derivedBatcher) runAnalysisLoop() {
	defer b.wg.Done()
	batch := make([]storage.AnalysisRow, 0, derivedBatchMaxSize)
	for first := range b.analysisCh {
		batch = append(batch[:0], first)
		for len(batch) < derivedBatchMaxSize {
			select {
			case next, ok := <-b.analysisCh:
				if !ok {
					goto flush
				}
				batch = append(batch, next)
			default:
				goto flush
			}
		}
	flush:
		drained := int64(len(batch))
		b.flushAnalysisBatch(dedupeAnalysisBatch(batch))
		b.pending.Add(-drained)
	}
}

func (b *derivedBatcher) flushAnalysisBatch(rows []storage.AnalysisRow) {
	ctx, cancel := context.WithTimeout(context.Background(), derivedBatchFlushTimeout)
	defer cancel()
	if err := b.analysisBatch(ctx, rows); err == nil {
		return
	}
	// Fall back to per-row persistence so one bad row cannot discard the rest
	// of the batch. Any unpersisted row must invalidate the in-memory insights
	// link cache immediately and re-register with the backfill worker so
	// subsequent turns do not omit unpersisted detail objects or strand the
	// audit behind the backfill watermark.
	for _, row := range rows {
		if err := b.analysisSingle(ctx, row); err != nil {
			b.notifyAnalysisPersistFailed([]string{row.AuditID})
			b.logger.Warn("insights batch save failed",
				"audit_id", row.AuditID,
				"error_code", "analysis_batch_save_failed",
				"storage_error", storage.ErrorClass(err),
			)
		}
	}
}

func (b *derivedBatcher) runProjectLoop() {
	defer b.wg.Done()
	batch := make([]storage.ProjectIdentityRow, 0, derivedBatchMaxSize)
	for first := range b.projectCh {
		batch = append(batch[:0], first)
		for len(batch) < derivedBatchMaxSize {
			select {
			case next, ok := <-b.projectCh:
				if !ok {
					goto flush
				}
				batch = append(batch, next)
			default:
				goto flush
			}
		}
	flush:
		drained := int64(len(batch))
		b.flushProjectBatch(dedupeProjectBatch(batch))
		b.pending.Add(-drained)
	}
}

func (b *derivedBatcher) flushProjectBatch(rows []storage.ProjectIdentityRow) {
	ctx, cancel := context.WithTimeout(context.Background(), derivedBatchFlushTimeout)
	defer cancel()
	if err := b.projectBatch(ctx, rows); err == nil {
		return
	}
	var failedIDs []string
	for _, row := range rows {
		if err := b.projectSingle(ctx, row); err != nil {
			failedIDs = append(failedIDs, row.AuditID)
			b.logger.Warn("project identity batch save failed",
				"audit_id", row.AuditID,
				"error_code", "project_identity_batch_save_failed",
				"storage_error", storage.ErrorClass(err),
			)
		}
	}
	if len(failedIDs) > 0 {
		b.notifyProjectPersistFailed(failedIDs)
	}
}

// dedupeAnalysisBatch keeps the latest row for each AuditID in order so
// PostgreSQL INSERT ... ON CONFLICT (audit_id) DO UPDATE never sees duplicate
// keys within a single UNNEST statement. When multiple rows share an AuditID,
// DetailObjects from earlier discarded rows are merged ahead of the retained
// row's DetailObjects (deduplicated by Hash, preserving topological parent
// order) so nodes already published to MemoryLinkCache by an earlier enqueue
// are never lost.
func dedupeAnalysisBatch(rows []storage.AnalysisRow) []storage.AnalysisRow {
	if len(rows) <= 1 {
		return rows
	}
	lastIdx := make(map[string]int, len(rows))
	for i, row := range rows {
		lastIdx[row.AuditID] = i
	}
	if len(lastIdx) == len(rows) {
		return rows
	}
	var earlierObjs map[string][]storage.AnalysisDetailObject
	for i, row := range rows {
		if lastIdx[row.AuditID] != i && len(row.DetailObjects) > 0 {
			if earlierObjs == nil {
				earlierObjs = make(map[string][]storage.AnalysisDetailObject)
			}
			earlierObjs[row.AuditID] = append(earlierObjs[row.AuditID], row.DetailObjects...)
		}
	}
	out := make([]storage.AnalysisRow, 0, len(lastIdx))
	for i, row := range rows {
		if lastIdx[row.AuditID] != i {
			continue
		}
		if prev := earlierObjs[row.AuditID]; len(prev) > 0 {
			merged := make([]storage.AnalysisDetailObject, 0, len(prev)+len(row.DetailObjects))
			seen := make(map[string]struct{}, len(prev)+len(row.DetailObjects))
			for _, obj := range prev {
				k := string(obj.Hash)
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				merged = append(merged, obj)
			}
			for _, obj := range row.DetailObjects {
				k := string(obj.Hash)
				if _, dup := seen[k]; dup {
					continue
				}
				seen[k] = struct{}{}
				merged = append(merged, obj)
			}
			row.DetailObjects = merged
		}
		out = append(out, row)
	}
	return out
}

func dedupeProjectBatch(rows []storage.ProjectIdentityRow) []storage.ProjectIdentityRow {
	if len(rows) <= 1 {
		return rows
	}
	lastIdx := make(map[string]int, len(rows))
	for i, row := range rows {
		lastIdx[row.AuditID] = i
	}
	if len(lastIdx) == len(rows) {
		return rows
	}
	out := make([]storage.ProjectIdentityRow, 0, len(lastIdx))
	for i, row := range rows {
		if lastIdx[row.AuditID] == i {
			out = append(out, row)
		}
	}
	return out
}

type batchedAnalysisStore struct {
	insights.RunnerStore
	batcher *derivedBatcher
}

func (s batchedAnalysisStore) SaveAnalysis(ctx context.Context, row storage.AnalysisRow) error {
	return s.batcher.enqueueAnalysis(ctx, row)
}

type batchedCompactAnalysisStore struct {
	batchedAnalysisStore
	insights.CompactDetailStore
}

func wrapAnalysisStore(store runtimeStore, batcher *derivedBatcher) insights.RunnerStore {
	if batcher == nil || batcher.analysisCh == nil {
		return store
	}
	base := batchedAnalysisStore{RunnerStore: store, batcher: batcher}
	if compact, ok := store.(insights.CompactDetailStore); ok {
		return batchedCompactAnalysisStore{batchedAnalysisStore: base, CompactDetailStore: compact}
	}
	return base
}

type batchedProjectStore struct {
	insights.ProjectStore
	batcher *derivedBatcher
}

func (s batchedProjectStore) SaveProjectIdentity(ctx context.Context, row storage.ProjectIdentityRow) error {
	return s.batcher.enqueueProject(ctx, row)
}

func wrapProjectStore(store insights.ProjectStore, batcher *derivedBatcher) insights.ProjectStore {
	if batcher == nil || batcher.projectCh == nil {
		return store
	}
	return batchedProjectStore{ProjectStore: store, batcher: batcher}
}
