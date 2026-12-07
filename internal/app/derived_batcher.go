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

func (b *derivedBatcher) enqueueAnalysis(ctx context.Context, row storage.AnalysisRow) error {
	if b == nil || b.analysisCh == nil {
		return b.analysisSingle(ctx, row)
	}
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
	// of the batch.
	for _, row := range rows {
		if err := b.analysisSingle(ctx, row); err != nil {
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
	for _, row := range rows {
		if err := b.projectSingle(ctx, row); err != nil {
			b.logger.Warn("project identity batch save failed",
				"audit_id", row.AuditID,
				"error_code", "project_identity_batch_save_failed",
				"storage_error", storage.ErrorClass(err),
			)
		}
	}
}

// dedupeAnalysisBatch keeps the latest row for each AuditID in order so
// PostgreSQL INSERT ... ON CONFLICT (audit_id) DO UPDATE never sees duplicate
// keys within a single UNNEST statement.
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
	out := make([]storage.AnalysisRow, 0, len(lastIdx))
	for i, row := range rows {
		if lastIdx[row.AuditID] == i {
			out = append(out, row)
		}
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
