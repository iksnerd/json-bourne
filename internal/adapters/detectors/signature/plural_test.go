package signature

import (
	"strings"
	"testing"
)

// A count of one takes the singular noun: "1 request from 1 distinct key", never
// "1 requests from 1 distinct keys".
func TestSummaryNounsAgreeWithTheirCounts(t *testing.T) {
	for _, tc := range []struct {
		name string
		evs  []ev
		want string
	}{
		{"one", []ev{{ip: addrA, marker: "m"}}, "was sent on 1 request from 1 distinct key (0 with no usable key)"},
		{"many", []ev{{ip: addrA, marker: "m"}, {ip: addrB, marker: "m", at: 1}}, "was sent on 2 requests from 2 distinct keys (0 with no usable key)"},
		{"no key", []ev{{marker: "m"}, {marker: "m", at: 1}}, "was sent on 2 requests from 0 distinct keys (2 with no usable key)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, err := run(t, presentCfg(), events(tc.evs...))
			if err != nil || len(fs) != 1 {
				t.Fatalf("findings %+v, err %v", fs, err)
			}
			if !strings.Contains(fs[0].Summary, tc.want) {
				t.Errorf("summary %q\nwant it to contain %q", fs[0].Summary, tc.want)
			}
		})
	}
}
