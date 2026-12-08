package postgres

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"llmapi-logger/internal/contentpolicy"
)

// cancelAtObservation cancels a real context the nth time its Done channel is
// requested. database/sql looks at Done before it hands a statement to the
// driver and pgconn looks again before it sends anything, so sweeping n places
// the cancellation before, between and after those checks without relying on
// scheduler timing.
//
// That only holds while every Done call is made by the writer goroutine. A
// statement run through Exec satisfies it. One that returns rows does not:
// database/sql starts a goroutine per Rows that asks for Done whenever it is
// scheduled, possibly after the transaction has committed. The swept
// operations therefore use Exec only.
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
// cancellation landing between the two checks used to surface from the
// savepoint statements around the operation.
func TestPolicyCancellationAtEveryContextCheckKeepsWriterSession(t *testing.T) {
	store, _ := openTestStore(t)
	background := context.Background()
	backend := writerBackendPID(t, store)
	audits := 0

	created, err := store.CreateContentPolicyRule(background, contentPolicyTestRule(0, "initial", 100))
	if err != nil {
		t.Fatal(err)
	}
	ruleName := func() string {
		t.Helper()
		var name string
		if err := store.readerDB.QueryRowContext(background,
			`SELECT name FROM content_policy_rules WHERE id = $1`, created.ID).Scan(&name); err != nil {
			t.Fatal(err)
		}
		return name
	}

	run := func(name string, at int32, request writeRequest, operation context.Context) error {
		request.policy = &policyWrite{ctx: operation}
		request.ack = make(chan error, 1)
		if err := store.submitAsync(background, request); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-request.ack:
			return err
		case <-time.After(storeWait):
			t.Fatalf("%s at=%d: policy write hung", name, at)
			return nil
		}
	}

	// sweep repeats one policy write, cancelling it one context check later each
	// time, until a run finishes without reaching its cancellation point.
	// renames reports whether a committed run stores its label as the rule name.
	sweep := func(name string, uncancelled error, renames bool, build func(label string) writeRequest) {
		const maxObservations = 64
		cancelled := 0
		for at := int32(0); ; at++ {
			if at > maxObservations {
				t.Fatalf("%s: still observed its context after %d checks", name, maxObservations)
			}
			// pgx drops a cached statement when it fails, and preparing it again
			// adds context checks. An uncancelled run first puts the statement
			// back, so every swept run makes the same checks in the same order.
			warm := fmt.Sprintf("%s-warm-%d", name, at)
			if err := run(name, at, build(warm), background); !errors.Is(err, uncancelled) {
				t.Fatalf("%s at=%d: warm-up policy write: err=%v, want %v", name, at, err, uncancelled)
			}
			inner, cancel := context.WithCancel(background)
			operation := &cancelAtObservation{Context: inner, cancel: cancel, at: at}
			if at == 0 {
				cancel() // expired after admission, before the writer starts it
			}
			swept := fmt.Sprintf("%s-cancel-%d", name, at)
			err := run(name, at, build(swept), operation)
			fired := operation.Err() != nil
			cancel()

			if errors.Is(err, driver.ErrBadConn) {
				t.Fatalf("%s at=%d: cancellation surfaced as a connection failure: %v", name, at, err)
			}
			if fired && !errors.Is(err, context.Canceled) {
				t.Fatalf("%s at=%d: err=%v, want context.Canceled", name, at, err)
			}
			if !fired && !errors.Is(err, uncancelled) {
				t.Fatalf("%s at=%d: uncancelled policy write: err=%v, want %v", name, at, err, uncancelled)
			}
			if renames {
				// A cancelled write is rolled back; an uncancelled one commits.
				want := swept
				if fired {
					want = warm
				}
				if got := ruleName(); got != want {
					t.Fatalf("%s at=%d: rule name %q, want %q", name, at, got, want)
				}
			}

			if store.fenced.Load() {
				t.Fatalf("%s at=%d: writer fenced after policy cancellation", name, at)
			}
			if now := writerBackendPID(t, store); now != backend {
				t.Fatalf("%s at=%d: writer backend changed from %d to %d", name, at, backend, now)
			}
			var locks int
			if err := store.readerDB.QueryRowContext(background,
				`SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND granted AND pid = $1`, backend).Scan(&locks); err != nil {
				t.Fatal(err)
			}
			if locks != 1 {
				t.Fatalf("%s at=%d: writer session holds %d advisory locks, want 1", name, at, locks)
			}
			audits++
			if err := store.BeginAudit(background, testAudit(fmt.Sprintf("after-%s-%d", name, at))); err != nil {
				t.Fatalf("%s at=%d: audit write after policy cancellation: %v", name, at, err)
			}

			if !fired {
				// The sweep has moved past every context check of the transaction.
				// A shorter run here would mean earlier runs took another path and
				// the sweep skipped the checks of this one.
				if seen := operation.seen.Load(); seen != at-1 {
					t.Fatalf("%s: uncancelled run made %d context checks, sweep expected %d", name, seen, at-1)
				}
				break
			}
			cancelled++
		}
		if cancelled < 3 {
			t.Fatalf("%s: only %d cancellation points exercised", name, cancelled)
		}
	}

	// Commits when it is not cancelled: SAVEPOINT, UPDATE, RELEASE.
	sweep("update", nil, true, func(label string) writeRequest {
		rule := contentPolicyTestRule(created.ID, label, 200)
		return writeRequest{kind: writeUpdateContentPolicyRule, data: rule}
	})
	// Deleting a missing rule is isolated: SAVEPOINT, DELETE, ROLLBACK TO, RELEASE.
	sweep("delete-missing", contentpolicy.ErrNotFound, false, func(string) writeRequest {
		return writeRequest{kind: writeDeleteContentPolicyRule, data: int64(1) << 40}
	})

	assertTableCount(t, store.readerDB, "content_policy_rules", 1)
	assertTableCount(t, store.readerDB, "audit_records", audits)
}

func writerBackendPID(t *testing.T, store *Store) int {
	t.Helper()
	var pid int
	if err := store.writerConn.QueryRowContext(context.Background(), `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}
