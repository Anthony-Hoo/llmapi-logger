package app

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"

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
