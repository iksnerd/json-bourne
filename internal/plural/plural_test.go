package plural

import "testing"

func TestCount(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{0, "0 requests"},
		{1, "1 request"},
		{2, "2 requests"},
		{-1, "-1 requests"},
		{1000, "1000 requests"},
	} {
		if got := Count(tc.n, "request", "requests"); got != tc.want {
			t.Errorf("Count(%d) = %q, want %q", tc.n, got, tc.want)
		}
	}
	if got := Count(1, "distinct key", "distinct keys"); got != "1 distinct key" {
		t.Errorf("a phrase noun: %q", got)
	}
}

func TestCountInt64(t *testing.T) {
	if got := Count(int64(1), "event", "events"); got != "1 event" {
		t.Errorf("int64 1: %q", got)
	}
	if got := Count(int64(3), "event", "events"); got != "3 events" {
		t.Errorf("int64 3: %q", got)
	}
}
