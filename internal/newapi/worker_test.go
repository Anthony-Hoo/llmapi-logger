package newapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"llmapi-logger/internal/storage/sqlite"
)

func TestCallerWorkerRetriesDelayedLogAndResolves(t *testing.T) {
	store := &fakeCallerStore{pending: []sqlite.CallerLookup{{AuditID: "audit-1", RequestID: "req-1"}}}
	lookup := &fakeIdentityLookup{results: []lookupResult{
		{},
		{found: true, record: RequestLog{RequestID: "req-1", UserID: 7, Username: "alice", TokenID: 42, TokenName: "codex", Complete: true}},
	}}
	worker, err := NewWorker(store, lookup, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(10, 0)
	worker.now = func() time.Time { return base }
	worker.process(context.Background(), store.pending[0])
	if len(store.retries) != 1 || store.retries[0].Attempts != 1 || store.retries[0].NextAttemptAtNS == nil {
		t.Fatalf("retries = %+v", store.retries)
	}
	item := store.pending[0]
	item.Attempts = 1
	worker.process(context.Background(), item)
	if len(store.links) != 1 || store.links[0].NewAPIUserID != 7 || store.links[0].NewAPITokenID != 42 || store.links[0].Attempts != 2 {
		t.Fatalf("links = %+v", store.links)
	}
	// No status was recorded for the audit, so an error-only log is final.
	if store.links[0].BillingState != sqlite.BillingUnbilled || store.links[0].Quota != nil {
		t.Fatalf("billing = %+v", store.links[0])
	}
}

func TestCallerWorkerStopsAfterBoundedAttempts(t *testing.T) {
	store := &fakeCallerStore{}
	worker, _ := NewWorker(store, &fakeIdentityLookup{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	worker.now = func() time.Time { return time.Unix(20, 0) }
	worker.process(context.Background(), sqlite.CallerLookup{AuditID: "audit", RequestID: "req", Attempts: len(retryDelays)})
	if len(store.retries) != 1 || store.retries[0].Attempts != len(retryDelays)+1 || store.retries[0].NextAttemptAtNS != nil {
		t.Fatalf("terminal retry = %+v", store.retries)
	}
}

func TestCallerWorkerUsesFinalThirtySecondRetry(t *testing.T) {
	store := &fakeCallerStore{}
	worker, _ := NewWorker(store, &fakeIdentityLookup{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base := time.Unix(25, 0)
	worker.now = func() time.Time { return base }
	worker.process(context.Background(), sqlite.CallerLookup{
		AuditID: "audit", RequestID: "req", Attempts: len(retryDelays) - 1,
	})
	if len(store.retries) != 1 || store.retries[0].Attempts != len(retryDelays) || store.retries[0].NextAttemptAtNS == nil {
		t.Fatalf("final scheduled retry = %+v", store.retries)
	}
	want := base.Add(30 * time.Second).UnixNano()
	if *store.retries[0].NextAttemptAtNS != want {
		t.Fatalf("next attempt = %d, want %d", *store.retries[0].NextAttemptAtNS, want)
	}
}

func TestCallerWorkerPersistsRetryForLookupError(t *testing.T) {
	store := &fakeCallerStore{}
	lookup := &fakeIdentityLookup{results: []lookupResult{{err: errors.New("temporary")}}}
	worker, _ := NewWorker(store, lookup, slog.New(slog.NewTextHandler(io.Discard, nil)))
	worker.now = func() time.Time { return time.Unix(30, 0) }
	worker.process(context.Background(), sqlite.CallerLookup{AuditID: "audit", RequestID: "req"})
	if len(store.retries) != 1 || store.retries[0].NextAttemptAtNS == nil {
		t.Fatalf("retry = %+v", store.retries)
	}
}

type lookupResult struct {
	record RequestLog
	found  bool
	err    error
}

type fakeIdentityLookup struct {
	mu           sync.Mutex
	results      []lookupResult
	quotaPerUnit float64 // 0: not read yet
	calls        []string
}

func (lookup *fakeIdentityLookup) LookupRequest(_ context.Context, requestID string) (RequestLog, bool, error) {
	lookup.mu.Lock()
	defer lookup.mu.Unlock()
	lookup.calls = append(lookup.calls, requestID)
	if len(lookup.results) == 0 {
		return RequestLog{}, false, nil
	}
	result := lookup.results[0]
	lookup.results = lookup.results[1:]
	return result.record, result.found, result.err
}

func (lookup *fakeIdentityLookup) EnsureQuotaPerUnit(context.Context) (float64, bool) {
	lookup.mu.Lock()
	defer lookup.mu.Unlock()
	return lookup.quotaPerUnit, lookup.quotaPerUnit > 0
}

type fakeCallerStore struct {
	mu        sync.Mutex
	pending   []sqlite.CallerLookup
	links     []sqlite.TokenLink
	retries   []sqlite.CallerRetry
	unchecked []sqlite.BillingBackfillItem
	updates   []sqlite.BillingUpdate
	events    []string
}

func (store *fakeCallerStore) NextBillingBackfill(context.Context) (sqlite.BillingBackfillItem, bool, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.events = append(store.events, "backfill")
	if len(store.unchecked) == 0 {
		return sqlite.BillingBackfillItem{}, false, nil
	}
	return store.unchecked[0], true, nil
}

func (store *fakeCallerStore) UpdateTokenLinkBilling(_ context.Context, update sqlite.BillingUpdate) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.updates = append(store.updates, update)
	if len(store.unchecked) == 0 || store.unchecked[0].AuditID != update.AuditID {
		return errors.New("not unchecked")
	}
	if update.State == sqlite.BillingUnchecked {
		store.unchecked[0].Attempts = update.Attempts
	} else {
		store.unchecked = store.unchecked[1:]
	}
	return nil
}

func (store *fakeCallerStore) ListDueCallerLookups(context.Context, int64, int) ([]sqlite.CallerLookup, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.events = append(store.events, "scan")
	return append([]sqlite.CallerLookup(nil), store.pending...), nil
}

func (store *fakeCallerStore) UpsertTokenLink(_ context.Context, link sqlite.TokenLink) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.links = append(store.links, link)
	return nil
}

func (store *fakeCallerStore) RetryCallerLookup(_ context.Context, retry sqlite.CallerRetry) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.retries = append(store.retries, retry)
	return nil
}

type fakeBatchCallerStore struct {
	fakeCallerStore
	batches  [][]sqlite.TokenLink
	batchErr error
}

func (store *fakeBatchCallerStore) UpsertTokenLinkBatch(_ context.Context, links []sqlite.TokenLink) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.batchErr != nil {
		return store.batchErr
	}
	cp := append([]sqlite.TokenLink(nil), links...)
	store.batches = append(store.batches, cp)
	return nil
}

func TestCallerWorkerBatchesTokenLinksAndFallsBackOnError(t *testing.T) {
	t.Run("single_batch_upsert", func(t *testing.T) {
		store := &fakeBatchCallerStore{
			fakeCallerStore: fakeCallerStore{
				pending: []sqlite.CallerLookup{
					{AuditID: "a-1", RequestID: "req-1"},
					{AuditID: "a-2", RequestID: "req-2"},
					{AuditID: "a-3", RequestID: "req-3"},
				},
			},
		}
		lookup := &fakeIdentityLookup{results: []lookupResult{
			{found: true, record: RequestLog{RequestID: "req-1", UserID: 1, Username: "u1", TokenID: 10, TokenName: "t1", Complete: true}},
			{found: false},
			{found: true, record: RequestLog{RequestID: "req-3", UserID: 3, Username: "u3", TokenID: 30, TokenName: "t3", Complete: true}},
		}}
		worker, err := NewWorker(store, lookup, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		worker.now = func() time.Time { return time.Unix(100, 0) }
		worker.scan(context.Background())

		if len(store.batches) != 1 || len(store.batches[0]) != 2 {
			t.Fatalf("expected 1 batch of 2 links, got %+v", store.batches)
		}
		if len(store.links) != 0 {
			t.Fatalf("expected 0 per-row upserts on batch success, got %d", len(store.links))
		}
		if len(store.retries) != 1 || store.retries[0].AuditID != "a-2" {
			t.Fatalf("expected 1 retry for a-2, got %+v", store.retries)
		}
	})

	t.Run("fallback_to_per_row_on_batch_error", func(t *testing.T) {
		store := &fakeBatchCallerStore{
			fakeCallerStore: fakeCallerStore{
				pending: []sqlite.CallerLookup{
					{AuditID: "a-1", RequestID: "req-1"},
					{AuditID: "a-2", RequestID: "req-2"},
				},
			},
			batchErr: errors.New("batch rejected"),
		}
		lookup := &fakeIdentityLookup{results: []lookupResult{
			{found: true, record: RequestLog{RequestID: "req-1", UserID: 1, Username: "u1", TokenID: 10, TokenName: "t1", Complete: true}},
			{found: true, record: RequestLog{RequestID: "req-2", UserID: 2, Username: "u2", TokenID: 20, TokenName: "t2", Complete: true}},
		}}
		worker, err := NewWorker(store, lookup, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		worker.now = func() time.Time { return time.Unix(100, 0) }
		worker.scan(context.Background())

		if len(store.links) != 2 {
			t.Fatalf("expected 2 per-row fallback upserts, got %d", len(store.links))
		}
	})
}
