package duckdb

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

// syntheticEvents builds n distinct events with fake clients and paths. Four events
// share each timestamp, so the keyset cursor has ties to straddle.
func syntheticEvents(at time.Time, from, to int) []core.Event {
	evs := make([]core.Event, 0, to-from)
	for i := from; i < to; i++ {
		evs = append(evs, core.Event{
			Time:   at.Add(time.Duration(i/4) * time.Millisecond),
			Source: "example.com",
			Kind:   "request",
			Fields: map[string]any{"client": fmt.Sprintf("c%d", i%977), "path": fmt.Sprintf("/item/%d", i%313), "status": float64(200 + i%3)},
			Raw:    []byte(fmt.Sprintf(`{"synthetic_id":%d}`, i)),
		})
	}
	return evs
}

// BenchmarkEvents reads a window of N distinct events, half of them stored twice under
// two runs, so the dedupe has work to do.
func BenchmarkEvents(b *testing.B) {
	for _, n := range []int{20_000, 100_000, 400_000} {
		b.Run(fmt.Sprintf("N=%d", n), func(b *testing.B) {
			s, err := Open(b.TempDir()+"/bench.duckdb", false)
			if err != nil {
				b.Fatal(err)
			}
			b.Cleanup(func() { s.Close() })
			if _, err := s.Migrate(); err != nil {
				b.Fatal(err)
			}
			ctx := context.Background()
			at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			if err := s.SaveEvents(ctx, "run-a", seq(syntheticEvents(at, 0, n)...)); err != nil {
				b.Fatal(err)
			}
			if err := s.SaveEvents(ctx, "run-b", seq(syntheticEvents(at, n/2, n+n/2)...)); err != nil {
				b.Fatal(err)
			}
			w := core.Window{From: at.Add(-time.Second), To: at.Add(24 * time.Hour)}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				got := 0
				for _, err := range s.Events(ctx, w) {
					if err != nil {
						b.Fatal(err)
					}
					got++
				}
				if got != n+n/2 {
					b.Fatalf("read %d events, want %d", got, n+n/2)
				}
			}
		})
	}
}
