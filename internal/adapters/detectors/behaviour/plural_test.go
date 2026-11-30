package behaviour

import (
	"testing"
)

// A count of one takes the singular noun: "1 time from 1 distinct key", never
// "1 time(s) from 1 distinct key(s)".
func TestRareSummaryNounsAgreeWithTheirCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		evs  []ev
		want string
	}{
		{"one", []ev{{key: c1, path: "/oauth/device/code", method: "POST", n: 1}},
			`rare action "device-code" occurred 1 time (new, none in the preceding window) from 1 distinct key`},
		{"many", []ev{{key: c1, path: "/oauth/device/code", method: "POST", n: 2}, {key: "198.51.100.8", path: "/oauth/device/code", method: "POST", n: 1}},
			`rare action "device-code" occurred 3 times (new, none in the preceding window) from 2 distinct keys`},
		{"one unkeyed", []ev{{key: c1, path: "/oauth/device/code", method: "POST", n: 1}, {noKey: true, path: "/oauth/device/code", method: "POST", n: 1}},
			`rare action "device-code" occurred 2 times (new, none in the preceding window) from 1 distinct key, 1 event with no key`},
		{"many unkeyed", []ev{{noKey: true, path: "/oauth/device/code", method: "POST", n: 2}},
			`rare action "device-code" occurred 2 times (new, none in the preceding window) from 0 distinct keys, 2 events with no key`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := events(win, append([]ev{noise()}, tc.evs...)...)
			fs, err := detect(t, cfg(), cur, events(win.Previous(), noise()))
			if err != nil || len(fs) != 1 {
				t.Fatalf("findings %+v, err %v", fs, err)
			}
			if fs[0].Summary != tc.want {
				t.Errorf("summary\n got %q\nwant %q", fs[0].Summary, tc.want)
			}
		})
	}
}

func TestCommonSummaryNounAgreesWithTheKeyCount(t *testing.T) {
	// tokenTraffic puts every failure on one key.
	fs, err := detect(t, cfg(), events(win, tokenTraffic(50, 450)...), events(win.Previous(), tokenTraffic(90, 10)...))
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings %+v, err %v", fs, err)
	}
	want := `failure share of common action "token" rose from 10.0% (10/100) to 90.0% (450/500); failures from 1 distinct key`
	if fs[0].Summary != want {
		t.Errorf("summary\n got %q\nwant %q", fs[0].Summary, want)
	}
	two := append(tokenTraffic(50, 225), ev{key: "203.0.113.12", path: "/oauth/token", method: "POST", status: 401, n: 225})
	fs, err = detect(t, cfg(), events(win, two...), events(win.Previous(), tokenTraffic(90, 10)...))
	if err != nil || len(fs) != 1 {
		t.Fatalf("findings %+v, err %v", fs, err)
	}
	if want := "failures from 2 distinct keys"; len(fs[0].Summary) < len(want) || fs[0].Summary[len(fs[0].Summary)-len(want):] != want {
		t.Errorf("summary %q, want it to end with %q", fs[0].Summary, want)
	}
}
