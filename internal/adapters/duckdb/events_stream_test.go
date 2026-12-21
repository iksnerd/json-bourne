package duckdb

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

// Characterisation of Events: what it returns, in what order, which duplicate wins,
// how it treats the window edges and a ts shared by many rows, and when it reports
// that the store changed under it. Written against the per-page implementation and
// kept green across the single-pass one.

const tieSize = 7 // rows per timestamp; 2000 % 7 != 0, so page edges split a tie group

func tieEvents(at time.Time, from, to int, tag string) []core.Event {
	evs := make([]core.Event, 0, to-from)
	for i := from; i < to; i++ {
		evs = append(evs, core.Event{
			Time:   at.Add(time.Duration(i/tieSize) * time.Millisecond),
			Source: "example.com",
			Kind:   "request",
			Fields: map[string]any{"i": float64(i), "run": tag},
			Raw:    []byte(fmt.Sprintf(`{"synthetic_id":%d}`, i)),
		})
	}
	return evs
}

func readWin(t *testing.T, s *Store, from, to time.Time) []core.Event {
	t.Helper()
	return collect(t, s.Events(context.Background(), core.Window{From: from, To: to}))
}

// Two overlapping runs, more than two pages, ties straddling every page edge: every
// document once, ordered by (ts, run, position), the later run winning the overlap.
func TestEventsStreamOrderTiesAndWinners(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	const n = 5000
	a := tieEvents(at, 0, n, "a")
	a[10].Returners = []string{"x", "y"}
	b := tieEvents(at, 3000, n+1500, "b")
	b[10].Returners = []string{"y", "z"} // doc 3010 is in both runs
	if err := s.SaveEvents(ctx, "run-a", seq(a...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond) // run-b is created later, so it wins the overlap
	if err := s.SaveEvents(ctx, "run-b", seq(b...)); err != nil {
		t.Fatal(err)
	}
	got := readWin(t, s, at.Add(-time.Second), at.Add(time.Hour))
	if len(got) != n+1500 {
		t.Fatalf("got %d events, want %d distinct", len(got), n+1500)
	}
	for k, e := range got {
		i := int(e.Fields["i"].(float64))
		wantRun := "a"
		if i >= 3000 {
			wantRun = "b" // the later run wins every shared document
		}
		if e.Fields["run"] != wantRun {
			t.Fatalf("event %d (doc %d) came from run %v, want %v", k, i, e.Fields["run"], wantRun)
		}
		// Ties: within one ts, run-a rows (position order) precede run-b rows.
		if k > 0 {
			p := got[k-1]
			if e.Time.Before(p.Time) {
				t.Fatalf("event %d is earlier than event %d", k, k-1)
			}
			if e.Time.Equal(p.Time) {
				pi := int(p.Fields["i"].(float64))
				if p.Fields["run"] == e.Fields["run"] && pi >= i {
					t.Fatalf("tie out of position order: doc %d before doc %d", pi, i)
				}
				if p.Fields["run"] == "b" && e.Fields["run"] == "a" {
					t.Fatalf("tie out of run order at doc %d", i)
				}
			}
		}
	}
	// Every document id appears exactly once.
	seen := map[int]bool{}
	for _, e := range got {
		i := int(e.Fields["i"].(float64))
		if seen[i] {
			t.Fatalf("doc %d returned twice", i)
		}
		seen[i] = true
	}
	// Returners are the union over every stored run, sorted, on the winner.
	for _, e := range got {
		if int(e.Fields["i"].(float64)) == 10 && !slices.Equal(e.Returners, []string{"example.com", "x", "y"}) {
			t.Fatalf("doc 10 returners %v", e.Returners)
		}
	}
}

// The overlapping document 3010 carries returners from both runs.
func TestEventsStreamReturnersUnionAcrossRuns(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	a := tieEvents(at, 0, 3000, "a")
	b := tieEvents(at, 0, 3000, "b")
	a[2500].Returners = []string{"x", "y"}
	b[2500].Returners = []string{"y", "z"}
	if err := s.SaveEvents(ctx, "run-a", seq(a...)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := s.SaveEvents(ctx, "run-b", seq(b...)); err != nil {
		t.Fatal(err)
	}
	got := readWin(t, s, at.Add(-time.Second), at.Add(time.Hour))
	if len(got) != 3000 {
		t.Fatalf("got %d, want 3000", len(got))
	}
	e := got[2500]
	if e.Fields["i"] != float64(2500) || e.Fields["run"] != "b" || !slices.Equal(e.Returners, []string{"example.com", "x", "y", "z"}) {
		t.Fatalf("doc 2500 = run %v returners %v, want run b and [example.com x y z]", e.Fields["run"], e.Returners)
	}
}

func TestEventsStreamWindowEdgesAndEmpty(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	// 2500 events, one per millisecond: more than a page, with known first and last ts.
	evs := make([]core.Event, 2500)
	for i := range evs {
		evs[i] = core.Event{Time: at.Add(time.Duration(i) * time.Millisecond), Source: "example.com", Kind: "request",
			Raw: []byte(fmt.Sprintf(`{"synthetic_id":%d}`, i))}
	}
	if err := s.SaveEvents(ctx, "r", seq(evs...)); err != nil {
		t.Fatal(err)
	}
	last := at.Add(2499 * time.Millisecond)
	// [From, To): From is in, To is out.
	if got := readWin(t, s, at, last); len(got) != 2499 || !got[0].Time.Equal(at) || !got[2498].Time.Equal(last.Add(-time.Millisecond)) {
		t.Fatalf("[first,last) returned %d events", len(got))
	}
	if got := readWin(t, s, at, last.Add(time.Millisecond)); len(got) != 2500 {
		t.Fatalf("[first,last+1ms) returned %d events, want 2500", len(got))
	}
	if got := readWin(t, s, at.Add(time.Millisecond), last.Add(time.Millisecond)); len(got) != 2499 {
		t.Fatalf("(first,last] returned %d events", len(got))
	}
	// Empty and inverted windows return nothing and no error.
	if got := readWin(t, s, at.Add(time.Hour), at.Add(2*time.Hour)); len(got) != 0 {
		t.Fatalf("empty window returned %d", len(got))
	}
	if got := readWin(t, s, at, at); len(got) != 0 {
		t.Fatalf("zero-width window returned %d", len(got))
	}
	if got := readWin(t, s, last, at); len(got) != 0 {
		t.Fatalf("inverted window returned %d", len(got))
	}
}

// A write that does not touch the window, or one that lands while a read fits one
// page, is not an error; one that changes a multi-page window is.
func TestEventsStreamChangeDetection(t *testing.T) {
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	win := core.Window{From: at.Add(-time.Second), To: at.Add(time.Hour)}
	setup := func(t *testing.T, n int) *Store {
		s := openTest(t)
		if err := s.SaveEvents(ctx, "r1", seq(tieEvents(at, 0, n, "a")...)); err != nil {
			t.Fatal(err)
		}
		return s
	}
	t.Run("unrelated write mid-read is fine", func(t *testing.T) {
		s := setup(t, 4500)
		outside := tieEvents(at.Add(48*time.Hour), 0, 5, "z")
		n := 0
		for _, err := range s.Events(ctx, win) {
			if err != nil {
				t.Fatalf("unrelated write reported %v", err)
			}
			n++
			if n == 100 {
				if err := s.SaveEvents(ctx, "other", seq(outside...)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if n != 4500 {
			t.Fatalf("read %d, want 4500", n)
		}
	})
	t.Run("single-page read is not fingerprinted", func(t *testing.T) {
		s := setup(t, 100)
		n := 0
		for _, err := range s.Events(ctx, win) {
			if err != nil {
				t.Fatalf("single page reported %v", err)
			}
			n++
			if n == 1 {
				if err := s.SaveEvents(ctx, "r2", seq(tieEvents(at, 0, 100, "b")...)); err != nil {
					t.Fatal(err)
				}
			}
		}
	})
	t.Run("a shrinking re-save mid-read is detected", func(t *testing.T) {
		s := setup(t, 4500)
		n := 0
		var readErr error
		for _, err := range s.Events(ctx, win) {
			if err != nil {
				readErr = err
				break
			}
			n++
			if n == 10 {
				if err := s.SaveEvents(ctx, "r1", seq(tieEvents(at, 0, 4000, "a")...)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !errors.Is(readErr, core.ErrEvidenceChanged) {
			t.Fatalf("error %v after %d events, want ErrEvidenceChanged", readErr, n)
		}
	})
	t.Run("a growing save mid-read is detected", func(t *testing.T) {
		s := setup(t, 4500)
		n := 0
		var readErr error
		for _, err := range s.Events(ctx, win) {
			if err != nil {
				readErr = err
				break
			}
			n++
			if n == 3000 {
				if err := s.SaveEvents(ctx, "r2", seq(tieEvents(at, 9000, 9100, "b")...)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if !errors.Is(readErr, core.ErrEvidenceChanged) {
			t.Fatalf("error %v after %d events, want ErrEvidenceChanged", readErr, n)
		}
	})
	t.Run("a consumer may query the store while iterating", func(t *testing.T) {
		s := setup(t, 4500)
		n := 0
		for _, err := range s.Events(ctx, win) {
			if err != nil {
				t.Fatal(err)
			}
			n++
			if n%1000 == 0 {
				if _, err := s.Stats(); err != nil {
					t.Fatal(err)
				}
			}
		}
		if n != 4500 {
			t.Fatalf("read %d", n)
		}
	})
	t.Run("two readers interleave", func(t *testing.T) {
		s := setup(t, 4500)
		next, stop := iterPull(s.Events(ctx, win))
		defer stop()
		inner := 0
		for i := 0; i < 2500; i++ {
			if _, err, ok := next(); !ok || err != nil {
				t.Fatalf("outer stopped at %d: %v", i, err)
			}
			if i%1000 == 0 {
				for _, err := range s.Events(ctx, win) {
					if err != nil {
						t.Fatal(err)
					}
					inner++
				}
			}
		}
		if inner != 3*4500 {
			t.Fatalf("inner readers read %d, want %d", inner, 3*4500)
		}
	})
}

func iterPull(it iter.Seq2[core.Event, error]) (func() (core.Event, error, bool), func()) {
	next, stop := iter.Pull2(it)
	return func() (core.Event, error, bool) { e, err, ok := next(); return e, err, ok }, stop
}

func scratchTables(t *testing.T, s *Store) int {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM duckdb_tables() WHERE temporary AND table_name LIKE 'jb_events_%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The scratch table never outlives the read: finished, abandoned half way, or failed.
func TestEventsStreamLeavesNoScratchTable(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := s.SaveEvents(ctx, "r", seq(tieEvents(at, 0, 4500, "a")...)); err != nil {
		t.Fatal(err)
	}
	win := core.Window{From: at.Add(-time.Second), To: at.Add(time.Hour)}
	readWin(t, s, win.From, win.To)
	for range s.Events(ctx, win) {
		break
	}
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for range s.Events(cctx, win) {
		cancel()
		break
	}
	if n := scratchTables(t, s); n != 0 {
		t.Fatalf("%d scratch tables left behind", n)
	}
}

// A read-only handle, the one every detector uses, can read: the scratch table lives in
// the connection's temporary catalog, not in the file.
func TestEventsStreamOnReadOnlyHandle(t *testing.T) {
	path := t.TempDir() + "/ro.duckdb"
	rw, err := Open(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rw.Migrate(); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	if err := rw.SaveEvents(context.Background(), "r", seq(tieEvents(at, 0, 4500, "a")...)); err != nil {
		t.Fatal(err)
	}
	if err := rw.Close(); err != nil {
		t.Fatal(err)
	}
	ro, err := Open(path, true)
	if err != nil {
		t.Fatal(err)
	}
	defer ro.Close()
	if got := readWin(t, ro, at.Add(-time.Second), at.Add(time.Hour)); len(got) != 4500 {
		t.Fatalf("read-only handle read %d, want 4500", len(got))
	}
	if _, err := ro.db.Exec(`DELETE FROM events`); err == nil {
		t.Fatal("the read-only handle accepted a DELETE")
	}
}
