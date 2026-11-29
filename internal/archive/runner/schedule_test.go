package runner

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"llmapi-logger/internal/storage"
)

// H.1: the next run is today's run_at in the configured zone, or
// tomorrow's once it has passed.
func TestUntilNextRunUsesTheConfiguredZone(t *testing.T) {
	h := newHarness(t)
	shanghai, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	h.options.Location = shanghai
	h.options.RunAt = "03:00"
	// 18:30 UTC is 02:30 in Shanghai: half an hour to go.
	h.clock.now = time.Date(2026, 11, 27, 18, 30, 0, 0, time.UTC)
	if wait := h.runner().untilNextRun(); wait != 30*time.Minute {
		t.Fatalf("wait %v", wait)
	}
	// 19:00 UTC is 03:00 there: the run time itself waits a whole day.
	h.clock.now = time.Date(2026, 11, 27, 19, 0, 0, 0, time.UTC)
	if wait := h.runner().untilNextRun(); wait != 24*time.Hour {
		t.Fatalf("wait %v", wait)
	}
}

// H.1 across daylight saving time: each run is followed by the next day's
// run_at, never by a second run the same day. On the spring-forward date
// run_at does not exist and time.Date shifts it; the shift must not carry into
// the following day.
func TestUntilNextRunAcrossDaylightSavingTime(t *testing.T) {
	newYork, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Skipf("time zone database unavailable: %v", err)
	}
	for _, test := range []struct {
		name  string
		runAt string
		from  time.Time
		want  []string
	}{
		{"spring forward", "02:30", time.Date(2026, 3, 7, 12, 0, 0, 0, newYork),
			[]string{"2026-03-08 01:30 EST", "2026-03-09 02:30 EDT", "2026-03-10 02:30 EDT"}},
		{"spring forward after the shifted time", "02:30", time.Date(2026, 3, 8, 1, 45, 0, 0, newYork),
			[]string{"2026-03-09 02:30 EDT", "2026-03-10 02:30 EDT"}},
		{"fall back", "01:30", time.Date(2026, 10, 31, 12, 0, 0, 0, newYork),
			[]string{"2026-11-01 01:30 EDT", "2026-11-02 01:30 EST", "2026-11-03 01:30 EST"}},
		{"fall back after the transition", "02:30", time.Date(2026, 10, 31, 12, 0, 0, 0, newYork),
			[]string{"2026-11-01 02:30 EST", "2026-11-02 02:30 EST"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.options.Location = newYork
			h.options.RunAt = test.runAt
			h.clock.now = test.from
			runner := h.runner()
			var got []string
			for range test.want {
				next := h.clock.now.Add(runner.untilNextRun())
				got = append(got, next.In(newYork).Format("2006-01-02 15:04 MST"))
				// The run takes five minutes; the next wait is computed then.
				h.clock.now = next.Add(5 * time.Minute)
			}
			if strings.Join(got, ", ") != strings.Join(test.want, ", ") {
				t.Fatalf("runs %v, want %v", got, test.want)
			}
		})
	}
}

// H.1, P item 2: a start runs at once when there was never a completed run
// or the last one started more than a day ago, not otherwise.
func TestCatchUp(t *testing.T) {
	h := newHarness(t)
	runner := h.runner()
	ctx := context.Background()
	if !runner.catchUpDue(ctx) {
		t.Fatal("no completed run: catch-up expected")
	}
	h.store.runs = append(h.store.runs, &storage.ArchiveRun{RunID: "r1", Status: storage.ArchiveRunCompleted, StartedAtNS: h.clock.Now().Add(-23 * time.Hour).UnixNano()})
	if runner.catchUpDue(ctx) {
		t.Fatal("a run 23 hours ago: no catch-up expected")
	}
	h.store.runs[0].StartedAtNS = h.clock.Now().Add(-25 * time.Hour).UnixNano()
	if !runner.catchUpDue(ctx) {
		t.Fatal("a run 25 hours ago: catch-up expected")
	}
	// A failed run does not count as the last completed one.
	h.store.runs = append(h.store.runs, &storage.ArchiveRun{RunID: "r2", Status: storage.ArchiveRunFailed, StartedAtNS: h.clock.Now().UnixNano()})
	if !runner.catchUpDue(ctx) {
		t.Fatal("only a failed run since: catch-up expected")
	}
}

// H.4: a failed run is tried again after the retry delay until one
// completes or the next try would start past the run deadline.
func TestFailedRunsAreRetriedWithinTheDeadline(t *testing.T) {
	h := newHarness(t)
	h.options.Now = time.Now
	h.options.RetryDelay = 20 * time.Millisecond
	h.options.RunDeadline = 100 * time.Millisecond
	h.addTurnless("only", protocolChat, baseTimeNS)
	h.store.fail["OpenSnapshot"] = errors.New("reader unavailable")
	runner := h.runner()
	started := time.Now()
	runner.runDay(context.Background())
	elapsed := time.Since(started)
	failed := 0
	for _, run := range h.store.runs {
		if run.Status == storage.ArchiveRunFailed {
			failed++
		}
	}
	// At least one retry, and none started past the deadline (100 ms / 20 ms
	// allows at most five runs, however slow the timers are).
	if failed < 2 || failed > 5 || elapsed > 2*time.Second {
		t.Fatalf("%d failed runs in %v", failed, elapsed)
	}

	// Once the failure clears, the next try completes and the day ends.
	h.store.runs = nil
	h.options.RunDeadline = time.Minute
	runner = h.runner()
	go func() {
		time.Sleep(30 * time.Millisecond)
		h.store.mu.Lock()
		delete(h.store.fail, "OpenSnapshot")
		h.store.mu.Unlock()
	}()
	runner.runDay(context.Background())
	last := h.store.runs[len(h.store.runs)-1]
	if last.Status != storage.ArchiveRunCompleted {
		t.Fatalf("last run %s", last.Status)
	}
}

// Start runs the catch-up at once and Close stops the schedule.
func TestStartRunsTheCatchUpAndCloseStops(t *testing.T) {
	h := newHarness(t)
	h.addTurnless("only", protocolChat, baseTimeNS)
	runner := h.runner()
	runner.Start(context.Background())
	deadline := time.Now().Add(5 * time.Second)
	for {
		h.store.mu.Lock()
		completed := len(h.store.runs) > 0 && h.store.runs[0].Status == storage.ArchiveRunCompleted
		h.store.mu.Unlock()
		if completed {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no catch-up run")
		}
		time.Sleep(10 * time.Millisecond)
	}
	runner.Close()
	runner.Close()
	h.requireEachOnce("only")
}
