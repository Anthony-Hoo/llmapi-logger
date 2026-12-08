package postgres

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// cancelAtObservation cancels a real context the nth time its Done channel is
// requested. database/sql looks at Done before it hands a statement to the
// driver and pgconn looks again before it sends anything, so sweeping n places
// the cancellation before, between and after those checks without relying on
// scheduler timing.
type cancelAtObservation struct {
	context.Context
	cancel context.CancelFunc
	seen   atomic.Int32
	at     int32
}

func (ctx *cancelAtObservation) Done() <-chan struct{} {
	if ctx.seen.Add(1) == ctx.at {
		ctx.cancel()
	}
	return ctx.Context.Done()
}

// A policy write whose deadline fires at any point of its transaction must
// report that deadline, and must leave the pinned writer session, its ownership
// lock and later audit writes untouched. pgx reports a context that is already
// done when a statement reaches it as driver.ErrBadConn, which is how a
// cancellation landing between the two checks used to surface from SAVEPOINT.
func TestPolicyCancellationAtEveryContextCheckKeepsWriterSession(t *testing.T) {
	store, _ := openTestStore(t)
	background := context.Background()
	backend := writerBackendPID(t, store)

	const maxObservations = 64
	cancelled := 0
	for at := int32(0); ; at++ {
		if at > maxObservations {
			t.Fatalf("policy write still observed its context after %d checks", maxObservations)
		}
		inner, cancel := context.WithCancel(background)
		operation := &cancelAtObservation{Context: inner, cancel: cancel, at: at}
		if at == 0 {
			cancel() // expired after admission, before the writer starts it
		}
		request := writeRequest{
			kind:   writeCreateContentPolicyRule,
			data:   policyRulePointer(contentPolicyTestRule(0, fmt.Sprintf("cancel-%d", at), 100)),
			policy: &policyWrite{ctx: operation},
			ack:    make(chan error, 1),
		}
		if err := store.submitAsync(background, request); err != nil {
			t.Fatal(err)
		}
		var err error
		select {
		case err = <-request.ack:
		case <-time.After(storeWait):
			t.Fatalf("at=%d: policy write hung", at)
		}
		fired := operation.Err() != nil
		cancel()

		if errors.Is(err, driver.ErrBadConn) {
			t.Fatalf("at=%d: cancellation surfaced as a connection failure: %v", at, err)
		}
		if fired && !errors.Is(err, context.Canceled) {
			t.Fatalf("at=%d: err=%v, want context.Canceled", at, err)
		}
		if !fired && err != nil {
			t.Fatalf("at=%d: uncancelled policy write failed: %v", at, err)
		}

		if store.fenced.Load() {
			t.Fatalf("at=%d: writer fenced after policy cancellation", at)
		}
		if now := writerBackendPID(t, store); now != backend {
			t.Fatalf("at=%d: writer backend changed from %d to %d", at, backend, now)
		}
		var locks int
		if err := store.readerDB.QueryRowContext(background,
			`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid = $1`, backend).Scan(&locks); err != nil {
			t.Fatal(err)
		}
		if locks != 1 {
			t.Fatalf("at=%d: writer session holds %d advisory locks, want 1", at, locks)
		}
		if err := store.BeginAudit(background, testAudit(fmt.Sprintf("after-policy-cancel-%d", at))); err != nil {
			t.Fatalf("at=%d: audit write after policy cancellation: %v", at, err)
		}

		if !fired {
			// The sweep has moved past every context check of the transaction.
			break
		}
		cancelled++
	}
	if cancelled < 3 {
		t.Fatalf("only %d cancellation points exercised", cancelled)
	}
	assertTableCount(t, store.readerDB, "content_policy_rules", 1)
	assertTableCount(t, store.readerDB, "audit_records", cancelled+1)
}

func writerBackendPID(t *testing.T, store *Store) int {
	t.Helper()
	var pid int
	if err := store.writerConn.QueryRowContext(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}
