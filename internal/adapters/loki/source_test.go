package loki

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/iksnerd/json-bourne/internal/core"
)

const secretToken = "tok-s3cr3t-value-0123456789"

// fakeEntry is one entry of the fake Loki's data.
type fakeEntry struct {
	labels map[string]string
	ts     int64
	line   string
}

// fakeLoki mimics query_range as measured in RFC 0020: start inclusive, end exclusive,
// the earliest `limit` entries across all matching streams, returned grouped by stream.
type fakeLoki struct {
	t       *testing.T
	entries []fakeEntry
	// hook, when set, answers instead of the data (a failure to simulate).
	hook func(w http.ResponseWriter, r *http.Request) bool

	mu       sync.Mutex
	requests []*http.Request
	queries  []string
}

func (f *fakeLoki) serve() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.Clone(context.Background()))
		f.queries = append(f.queries, r.URL.Query().Get("query"))
		f.mu.Unlock()
		if f.hook != nil && f.hook(w, r) {
			return
		}
		q := r.URL.Query()
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		contains := ""
		if i := strings.Index(q.Get("query"), "|= \""); i >= 0 {
			contains = strings.Trim(q.Get("query")[i+4:], `"`)
		}
		var res []*regexp.Regexp
		for _, m := range regexp.MustCompile(`\|~ "((?:[^"\\]|\\.)*)"`).FindAllStringSubmatch(q.Get("query"), -1) {
			res = append(res, regexp.MustCompile(strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(m[1])))
		}
		var in []fakeEntry
		for _, e := range f.entries {
			if e.ts >= start && e.ts < end && strings.Contains(e.line, contains) && matchAll(res, e.line) {
				in = append(in, e)
			}
		}
		sort.SliceStable(in, func(i, j int) bool { return in[i].ts < in[j].ts })
		if len(in) > limit {
			in = in[:limit]
		}
		// Group by stream, as Loki does, so the flattened page is not in time order.
		groups := map[string][]fakeEntry{}
		var order []string
		for _, e := range in {
			k := fmt.Sprint(e.labels)
			if _, ok := groups[k]; !ok {
				order = append(order, k)
			}
			groups[k] = append(groups[k], e)
		}
		var result []any
		for _, k := range order {
			var vals [][]string
			for _, e := range groups[k] {
				vals = append(vals, []string{strconv.FormatInt(e.ts, 10), e.line})
			}
			result = append(result, map[string]any{"stream": groups[k][0].labels, "values": vals})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": result}})
	}))
}

func matchAll(res []*regexp.Regexp, line string) bool {
	for _, re := range res {
		if !re.MatchString(line) {
			return false
		}
	}
	return true
}

var t0 = time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)

func win(from, to time.Time) core.Window { return core.Window{From: from, To: to} }

func newSource(url string, mod func(*Source)) *Source {
	s := &Source{
		Client:   New(url, secretToken, "", nil),
		Selector: map[string]string{"app": "ingress"},
		PageSize: 100,
	}
	if mod != nil {
		mod(s)
	}
	return s
}

func drain(s *Source, w core.Window) ([]core.Event, error) {
	var evs []core.Event
	for ev, err := range s.Fetch(context.Background(), w) {
		if err != nil {
			return evs, err
		}
		evs = append(evs, ev)
	}
	return evs, nil
}

func twoStreams(n int) []fakeEntry {
	var out []fakeEntry
	for i := 0; i < n; i++ {
		lb := map[string]string{"app": "ingress", "pod": "a"}
		if i%2 == 1 {
			lb = map[string]string{"app": "ingress", "pod": "b"}
		}
		out = append(out, fakeEntry{lb, t0.Add(time.Duration(i) * time.Second).UnixNano(), "line " + strconv.Itoa(i)})
	}
	return out
}

// Read-only: every request is a GET to the one route, with the query in the URL and no body.
func TestOnlyGetToQueryRange(t *testing.T) {
	f := &fakeLoki{t: t, entries: twoStreams(250)}
	srv := f.serve()
	defer srv.Close()
	s := newSource(srv.URL+"/api/datasources/proxy/uid/abc", func(s *Source) {
		s.Client = New(srv.URL+"/api/datasources/proxy/uid/abc", secretToken, "team-a", []string{"abc"})
	})
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 250 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	if len(f.requests) < 3 {
		t.Fatalf("only %d requests: paging did not run", len(f.requests))
	}
	for _, r := range f.requests {
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		if r.URL.Path != "/api/datasources/proxy/uid/abc/loki/api/v1/query_range" {
			t.Errorf("path %s", r.URL.Path)
		}
		if r.ContentLength > 0 {
			t.Errorf("request has a body")
		}
		if r.Header.Get("Authorization") != "Bearer "+secretToken || r.Header.Get("X-Scope-OrgID") != "team-a" {
			t.Errorf("headers: %v", r.Header)
		}
		if r.URL.Query().Get("direction") != "forward" {
			t.Errorf("direction %q", r.URL.Query().Get("direction"))
		}
	}
}

func TestWindowIsHalfOpenAndEveryEntryComesOnce(t *testing.T) {
	f := &fakeLoki{t: t, entries: twoStreams(250)}
	srv := f.serve()
	defer srv.Close()
	// [t0+10s, t0+20s) holds the entries 10..19: the start is in, the end is out.
	evs, err := drain(newSource(srv.URL, nil), win(t0.Add(10*time.Second), t0.Add(20*time.Second)))
	if err != nil || len(evs) != 10 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	// Across pages: all 250 once, none twice, keys unique.
	evs, err = drain(newSource(srv.URL, nil), win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 250 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
	keys := map[string]bool{}
	for _, e := range evs {
		if keys[e.DocKey] {
			t.Fatalf("document %s yielded twice", e.DocKey)
		}
		keys[e.DocKey] = true
		if e.Source != "loki:app=ingress" || !strings.HasPrefix(e.DocKey, "loki:") {
			t.Fatalf("event %+v", e)
		}
	}
}

// A page that ends in a timestamp shared by entries that did not fit is not lost: the next
// request starts at that timestamp, inclusive.
func TestTieAcrossPageBoundaryIsNeitherLostNorDoubled(t *testing.T) {
	var es []fakeEntry
	for i := 0; i < 30; i++ {
		// 3 entries per second, so a page of 10 ends inside a second.
		es = append(es, fakeEntry{map[string]string{"app": "ingress", "pod": strconv.Itoa(i % 3)}, t0.Add(time.Duration(i/3) * time.Second).UnixNano(), "l" + strconv.Itoa(i)})
	}
	f := &fakeLoki{t: t, entries: es}
	srv := f.serve()
	defer srv.Close()
	evs, err := drain(newSource(srv.URL, func(s *Source) { s.PageSize = 10 }), win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 30 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
}

// A full page whose entries share the cursor timestamp cannot advance: an error, never a skip or a loop.
func TestNoProgressPageFails(t *testing.T) {
	var es []fakeEntry
	for i := 0; i < 20; i++ {
		es = append(es, fakeEntry{map[string]string{"app": "ingress", "pod": strconv.Itoa(i)}, t0.UnixNano(), "same"})
	}
	f := &fakeLoki{t: t, entries: es}
	srv := f.serve()
	defer srv.Close()
	s := newSource(srv.URL, func(s *Source) { s.PageSize = 10 })
	_, err := drain(s, win(t0, t0.Add(time.Hour)))
	if err == nil || !strings.Contains(err.Error(), "cannot page past") {
		t.Fatalf("err = %v", err)
	}
	if n := len(f.requests); n != 1 {
		t.Fatalf("%d requests: the fetch looped", n)
	}
	// A page_size that holds them all works.
	evs, err := drain(newSource(srv.URL, func(s *Source) { s.PageSize = 100 }), win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 20 {
		t.Fatalf("got %d events, err %v", len(evs), err)
	}
}

func TestEmptyWindowIsNoRecordsNotSuccess(t *testing.T) {
	f := &fakeLoki{t: t}
	srv := f.serve()
	defer srv.Close()
	s := newSource(srv.URL, nil)
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) || len(evs) != 0 {
		t.Fatalf("err = %v, events %d", err, len(evs))
	}
	if len(f.requests) != 1 {
		t.Fatalf("an unfiltered empty window sent %d requests", len(f.requests))
	}
}

func TestFilteredEmptyWindowProbesTheSelector(t *testing.T) {
	// Alive: the selector has lines, the filter matches none.
	f := &fakeLoki{t: t, entries: twoStreams(5)}
	srv := f.serve()
	s := newSource(srv.URL, func(s *Source) { s.Contains = []string{"/login"} })
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	srv.Close()
	if err != nil || len(evs) != 0 || !s.Liveness().Probed {
		t.Fatalf("err %v events %d liveness %+v", err, len(evs), s.Liveness())
	}
	if last := f.queries[len(f.queries)-1]; strings.Contains(last, "|=") {
		t.Fatalf("the probe kept the filter: %s", last)
	}
	if got := f.requests[len(f.requests)-1].URL.Query().Get("limit"); got != "1" {
		t.Fatalf("probe limit %q", got)
	}
	// Dead: nothing at all in the window is no_records.
	f2 := &fakeLoki{t: t}
	srv2 := f2.serve()
	defer srv2.Close()
	s2 := newSource(srv2.URL, func(s *Source) { s.Contains = []string{"/login"} })
	_, err = drain(s2, win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) || s2.Liveness().Probed {
		t.Fatalf("err %v liveness %+v", err, s2.Liveness())
	}
	// A failing probe is an error, never a quiet answer.
	f3 := &fakeLoki{t: t, entries: twoStreams(5)}
	f3.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.Contains(r.URL.Query().Get("query"), "|=") {
			w.WriteHeader(500)
			return true
		}
		return false
	}
	srv3 := f3.serve()
	defer srv3.Close()
	_, err = drain(newSource(srv3.URL, func(s *Source) { s.Contains = []string{"/login"} }), win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrSourceUnavailable) || errors.Is(err, core.ErrNoRecords) {
		t.Fatalf("err = %v", err)
	}
}

// Every failure is an error that wraps ErrSourceUnavailable; none reads as an empty window.
func TestFailureIsNeverAnEmptyResult(t *testing.T) {
	json200 := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	}
	cases := map[string]func(w http.ResponseWriter, r *http.Request){
		"401": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) },
		"403": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) },
		"429": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(429) },
		"400": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(400); fmt.Fprint(w, "limit > max_entries") },
		"500": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"html 200": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html>login</html>")
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) },
		"not json": func(w http.ResponseWriter, r *http.Request) { json200(w, "not json") },
		"matrix": func(w http.ResponseWriter, r *http.Request) {
			json200(w, `{"status":"success","data":{"resultType":"matrix","result":[]}}`)
		},
		"status error": func(w http.ResponseWriter, r *http.Request) {
			json200(w, `{"status":"error","data":{"resultType":"streams","result":[]}}`)
		},
		"bad timestamp": func(w http.ResponseWriter, r *http.Request) {
			json200(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{},"values":[["x","l"]]}]}}`)
		},
		"short entry": func(w http.ResponseWriter, r *http.Request) {
			json200(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{},"values":[["1"]]}]}}`)
		},
		"outside window": func(w http.ResponseWriter, r *http.Request) {
			json200(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{},"values":[["1","l"]]}]}}`)
		},
		"empty body": func(w http.ResponseWriter, r *http.Request) { w.Header().Set("Content-Type", "application/json") },
		"reflected token": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			fmt.Fprint(w, r.Header.Get("Authorization"))
		},
	}
	for name, h := range cases {
		t.Run(name, func(t *testing.T) {
			f := &fakeLoki{t: t, hook: func(w http.ResponseWriter, r *http.Request) bool { h(w, r); return true }}
			srv := f.serve()
			defer srv.Close()
			evs, err := drain(newSource(srv.URL, nil), win(t0, t0.Add(time.Hour)))
			if len(evs) != 0 {
				t.Fatalf("events from a failure: %d", len(evs))
			}
			if !errors.Is(err, core.ErrSourceUnavailable) || errors.Is(err, core.ErrNoRecords) {
				t.Fatalf("err = %v", err)
			}
			for _, leak := range []string{secretToken, "<html>", "max_entries"} {
				if strings.Contains(err.Error(), leak) {
					t.Fatalf("error leaks %q: %v", leak, err)
				}
			}
		})
	}
}

func TestConnectionFailureIsUnavailable(t *testing.T) {
	f := &fakeLoki{t: t}
	srv := f.serve()
	url := srv.URL
	srv.Close()
	_, err := drain(newSource(url, nil), win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrSourceUnavailable) || strings.Contains(err.Error(), secretToken) {
		t.Fatalf("err = %v", err)
	}
}

func TestTokenNeverPrinted(t *testing.T) {
	c := New("https://loki.example.com", secretToken, "t", nil)
	s := &Source{Client: c, Selector: map[string]string{"a": "b"}}
	for _, f := range []string{"%v", "%+v", "%#v", "%s"} {
		for _, v := range []any{c, s, *c} {
			if out := fmt.Sprintf(f, v); strings.Contains(out, secretToken) {
				t.Fatalf("format %s of %T leaked the token: %s", f, v, out)
			}
		}
	}
}

// Scope stop: a url that names a data source outside the allowlist sends nothing at all.
func TestDatasourceOutsideAllowlistSendsNothing(t *testing.T) {
	f := &fakeLoki{t: t, entries: twoStreams(3)}
	srv := f.serve()
	defer srv.Close()
	for name, tc := range map[string]struct {
		path  string
		allow []string
	}{
		"other uid":          {"/api/datasources/proxy/uid/prod", []string{"dev"}},
		"empty list":         {"/api/datasources/proxy/uid/dev", nil},
		"list but no uid":    {"", []string{"dev"}},
		"two uids":           {"/api/datasources/proxy/uid/dev/api/datasources/proxy/uid/prod", []string{"dev"}},
		"escaped separator":  {"/api/datasources/proxy/uid/dev%2f..%2fprod", []string{"dev"}},
		"dotdot":             {"/api/datasources/proxy/uid/dev/../../uid/prod", []string{"dev"}},
		"id route not uid":   {"/api/datasources/proxy/3", []string{"dev"}},
		"uid with bad chars": {"/api/datasources/proxy/uid/dev;x", []string{"dev"}},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSource(srv.URL, func(s *Source) { s.Client = New(srv.URL+tc.path, secretToken, "", tc.allow) })
			evs, err := drain(s, win(t0, t0.Add(time.Hour)))
			if len(evs) != 0 || !errors.Is(err, core.ErrSourceUnavailable) {
				t.Fatalf("events %d err %v", len(evs), err)
			}
		})
	}
	if n := len(f.requests); n != 0 {
		t.Fatalf("%d requests reached the server", n)
	}
	// The allowed one goes through.
	s := newSource(srv.URL, func(s *Source) {
		s.Client = New(srv.URL+"/api/datasources/proxy/uid/dev", secretToken, "", []string{"dev"})
	})
	if evs, err := drain(s, win(t0, t0.Add(time.Hour))); err != nil || len(evs) != 3 {
		t.Fatalf("allowed uid: %d events, err %v", len(evs), err)
	}
}

func TestCleartextToNonLoopbackIsRefusedBeforeAnyRequest(t *testing.T) {
	for _, u := range []string{"http://loki.example.com", "http://10.0.0.5:3100", "https://user:pw@loki.example.com", "ftp://x"} {
		c := New(u, secretToken, "", nil)
		_, err := c.queryRange(context.Background(), "{a=\"b\"}", 0, 1, 1)
		if !errors.Is(err, core.ErrSourceUnavailable) {
			t.Fatalf("%s: err = %v", u, err)
		}
		if strings.Contains(err.Error(), secretToken) || strings.Contains(err.Error(), "pw@") {
			t.Fatalf("%s: error leaks a credential: %v", u, err)
		}
	}
}

// Identity: stable on a re-read, and two identical lines at different nanoseconds differ.
func TestDocumentIdentity(t *testing.T) {
	lb := map[string]string{"app": "ingress", "pod": "a"}
	base := DocKey(lb, 1000, "GET /")
	if base != DocKey(map[string]string{"pod": "a", "app": "ingress"}, 1000, "GET /") {
		t.Fatal("label order changed the key")
	}
	for name, other := range map[string]string{
		"ns +1":       DocKey(lb, 1001, "GET /"),
		"line":        DocKey(lb, 1000, "GET /x"),
		"label value": DocKey(map[string]string{"app": "ingress", "pod": "b"}, 1000, "GET /"),
		"label name":  DocKey(map[string]string{"app": "ingress", "pdo": "a"}, 1000, "GET /"),
		"framing":     DocKey(map[string]string{"app": "ingress", "pod": "a", "x": ""}, 1000, "GET /"),
		"shifted":     DocKey(map[string]string{"app": "ingress", "pod": "a"}, 100, "0GET /"),
	} {
		if other == base {
			t.Errorf("%s did not change the key", name)
		}
	}
	f := &fakeLoki{t: t, entries: []fakeEntry{
		{lb, 5000, "same line"}, {lb, 5001, "same line"}, {lb, 5001, "same line"}, // the last two are one document
	}}
	srv := f.serve()
	defer srv.Close()
	w := win(time.Unix(0, 0), time.Unix(1, 0))
	first, err := drain(newSource(srv.URL, nil), w)
	if err != nil || len(first) != 2 {
		t.Fatalf("got %d events, err %v", len(first), err)
	}
	if first[0].DocKey == first[1].DocKey {
		t.Fatal("identical lines at different ns share a key")
	}
	again, _ := drain(newSource(srv.URL, nil), w)
	if len(again) != 2 || again[0].DocKey != first[0].DocKey || again[1].DocKey != first[1].DocKey {
		t.Fatal("a re-read changed the identity")
	}
}

func TestMapperUnparsableIsCountedAndMapperErrorStops(t *testing.T) {
	f := &fakeLoki{t: t, entries: twoStreams(10)}
	srv := f.serve()
	defer srv.Close()
	odd := func(doc map[string]any) (core.Event, error) {
		if strings.HasSuffix(doc["message"].(string), "3") {
			return core.Event{}, fmt.Errorf("%w: odd", ErrUnparsable)
		}
		return DefaultMap(doc)
	}
	s := newSource(srv.URL, func(s *Source) { s.Map = odd })
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 9 || s.Unparsable() != 1 || s.Stats().Fetched != 9 {
		t.Fatalf("events %d err %v stats %+v", len(evs), err, s.Stats())
	}
	allBad := func(map[string]any) (core.Event, error) { return core.Event{}, ErrUnparsable }
	_, err = drain(newSource(srv.URL, func(s *Source) { s.Map = allBad }), win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) {
		t.Fatalf("err = %v", err)
	}
	hard := func(map[string]any) (core.Event, error) { return core.Event{}, errors.New("boom") }
	_, err = drain(newSource(srv.URL, func(s *Source) { s.Map = hard }), win(t0, t0.Add(time.Hour)))
	if err == nil || errors.Is(err, core.ErrNoRecords) {
		t.Fatalf("err = %v", err)
	}
}

func TestRawDocumentCarriesLabelsAndLine(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{{map[string]string{"app": "ingress", "env": "dev"}, t0.UnixNano() + 7, "hello"}}}
	srv := f.serve()
	defer srv.Close()
	evs, err := drain(newSource(srv.URL, nil), win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 1 {
		t.Fatalf("%v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(evs[0].Raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["message"] != "hello" || doc["label.env"] != "dev" || doc["@timestamp"] != "2026-11-01T10:00:00.000000007Z" {
		t.Fatalf("raw = %s", evs[0].Raw)
	}
	if !evs[0].Time.Equal(t0.Add(7)) {
		t.Fatalf("time = %v", evs[0].Time)
	}
}

func TestCancelledContextStops(t *testing.T) {
	f := &fakeLoki{t: t, entries: twoStreams(5)}
	srv := f.serve()
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var got error
	for _, err := range newSource(srv.URL, nil).Fetch(ctx, win(t0, t0.Add(time.Hour))) {
		got = err
	}
	if !errors.Is(got, context.Canceled) {
		t.Fatalf("err = %v", got)
	}
}

func TestBuildQueryQuotesValues(t *testing.T) {
	got := BuildQuery(map[string]string{"b": `x"y\z`, "a": "1"}, nil, []string{`/login" or {x="y"}`})
	want := `{a="1",b="x\"y\\z"} |= "/login\" or {x=\"y\"}"`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestBuildQueryWritesRegexMatchersAfterEqualityOnes(t *testing.T) {
	got := BuildQuery(
		map[string]string{"namespace": "ingress-nginx", "app": "x"},
		map[string]string{"pod": `external-ingress-nginx-controller-.*`, "container": `a|b`},
		[]string{"/login"})
	want := `{app="x",namespace="ingress-nginx",container=~"a|b",pod=~"external-ingress-nginx-controller-.*"} |= "/login"`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

// Each regex is one LogQL string whatever it holds: a quote, a backslash, a brace, a
// newline. The expected text is written by hand, not by quote().
func TestBuildQueryRegexCorpus(t *testing.T) {
	for _, c := range []struct{ re, want string }{
		{`a.*`, `"a.*"`},
		{`a\.b`, `"a\\.b"`},
		{`say "hi"`, `"say \"hi\""`},
		{`x"} or {y=~".*`, `"x\"} or {y=~\".*"`},
		{`end\`, `"end\\"`},
		{`\"`, `"\\\""`},
		{`a}b{c`, `"a}b{c"`},
		{"a\nb", `"a\x0ab"`},
		{"a\x00b", `"a\x00b"`},
		{`a\nb`, `"a\\nb"`},
	} {
		got := BuildQuery(map[string]string{"app": "x"}, map[string]string{"pod": c.re}, nil)
		want := `{app="x",pod=~` + c.want + `}`
		if got != want {
			t.Errorf("regex %q:\n got  %s\n want %s", c.re, got, want)
		}
	}
}

func TestDefaultLabelIncludesRegexMatchers(t *testing.T) {
	sel := map[string]string{"namespace": "ingress-nginx"}
	a := DefaultLabel(sel, map[string]string{"pod": "ext-.*"})
	b := DefaultLabel(sel, map[string]string{"pod": "int-.*"})
	if a != "loki:namespace=ingress-nginx,pod=~ext-.*" || a == b {
		t.Fatalf("labels %q and %q", a, b)
	}
	if got := DefaultLabel(sel, nil); got != "loki:namespace=ingress-nginx" {
		t.Fatalf("label without a regex changed: %q", got)
	}
}

func TestFetchSendsTheRegexQueryAndTheProbeKeepsIt(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{{labels: map[string]string{"app": "ingress"}, ts: t0.UnixNano() + 1, line: "hello"}}}
	srv := f.serve()
	defer srv.Close()
	s := newSource(srv.URL, func(s *Source) {
		s.SelectorRegex = map[string]string{"pod": `ext-[a-z]+-\d"`}
		s.Contains = []string{"nomatch"}
	})
	if _, err := drain(s, win(t0, t0.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	want := []string{
		`{app="ingress",pod=~"ext-[a-z]+-\\d\""} |= "nomatch"`,
		`{app="ingress",pod=~"ext-[a-z]+-\\d\""}`,
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queries) != 2 || f.queries[0] != want[0] || f.queries[1] != want[1] {
		t.Fatalf("queries %q\nwant    %q", f.queries, want)
	}
}

// unquoteLogQL reads one LogQL double-quoted string at q[i] and returns its value and the
// index after it. It fails on anything the writer must not produce.
func unquoteLogQL(t *testing.T, q string, i int) (string, int) {
	t.Helper()
	if i >= len(q) || q[i] != '"' {
		t.Fatalf("no string at %d in %q", i, q)
	}
	var b strings.Builder
	for i++; i < len(q); i++ {
		switch c := q[i]; {
		case c == '"':
			return b.String(), i + 1
		case c == '\\' && i+1 < len(q) && (q[i+1] == '\\' || q[i+1] == '"'):
			b.WriteByte(q[i+1])
			i++
		case c == '\\' && i+3 < len(q) && q[i+1] == 'x':
			n, err := strconv.ParseUint(q[i+2:i+4], 16, 8)
			if err != nil {
				t.Fatalf("bad escape in %q", q)
			}
			b.WriteByte(byte(n))
			i += 3
		case c == '\\' || c < 0x20 || c == 0x7f:
			t.Fatalf("raw control or lone backslash at %d in %q", i, q)
		default:
			b.WriteByte(c)
		}
	}
	t.Fatalf("string not closed in %q", q)
	return "", 0
}

func FuzzBuildQueryNeverEscapesTheString(f *testing.F) {
	for _, s := range []string{"", `"`, `\`, `\"`, "a\nb", `" } |= "x`, "\x00", `x"} or {y=~".*`, `a\.b`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		q := quote(v)
		// Walk the quoted text: the string must end exactly at the last byte.
		inEsc, end := false, -1
		for i := 1; i < len(q); i++ {
			switch {
			case inEsc:
				inEsc = false
			case q[i] == '\\':
				inEsc = true
			case q[i] == '"':
				end = i
			}
			if end >= 0 {
				break
			}
		}
		if q[0] != '"' || end != len(q)-1 {
			t.Fatalf("quote(%q) = %s ends the string early", v, q)
		}
		if !utf8.ValidString(v) {
			return // config values come from YAML, which is valid UTF-8; the writer substitutes U+FFFD
		}
		// The same text as an equality value, a regex and a line filter: the query has
		// exactly the three matchers and the filter, and each reads back as v.
		full := BuildQuery(map[string]string{"a": v}, map[string]string{"b": v}, []string{v})
		i := 0
		expect := func(lit string) {
			if !strings.HasPrefix(full[i:], lit) {
				t.Fatalf("query %q: want %q at %d", full, lit, i)
			}
			i += len(lit)
		}
		var got string
		expect(`{a=`)
		got, i = unquoteLogQL(t, full, i)
		if got != v {
			t.Fatalf("equality value read back as %q, want %q", got, v)
		}
		expect(`,b=~`)
		got, i = unquoteLogQL(t, full, i)
		if got != v {
			t.Fatalf("regex read back as %q, want %q", got, v)
		}
		expect(`} |= `)
		got, i = unquoteLogQL(t, full, i)
		if got != v || i != len(full) {
			t.Fatalf("filter read back as %q (end %d of %d), want %q", got, i, len(full), v)
		}
		// Folded: the filter is one string that reads back as (?i) and the quoted phrase,
		// compiles, and matches the phrase itself.
		fold := BuildQueryFold(map[string]string{"a": "x"}, nil, []string{v}, true)
		j := strings.Index(fold, "} |~ ")
		if j < 0 {
			t.Fatalf("no regex filter in %q", fold)
		}
		got, end2 := unquoteLogQL(t, fold, j+5)
		if end2 != len(fold) || got != "(?i)"+regexp.QuoteMeta(v) {
			t.Fatalf("folded filter read back as %q (end %d of %d), want %q", got, end2, len(fold), "(?i)"+regexp.QuoteMeta(v))
		}
		re, err := regexp.Compile(got)
		if err != nil || !re.MatchString(v) {
			t.Fatalf("folded filter %q: err %v, does not match its own phrase %q", got, err, v)
		}
	})
}

func TestDatasourceUID(t *testing.T) {
	uid, ok, err := DatasourceUID("https://g.example.com/api/datasources/proxy/uid/abc-1_x")
	if uid != "abc-1_x" || !ok || err != nil {
		t.Fatalf("%q %v %v", uid, ok, err)
	}
	if _, ok, err := DatasourceUID("https://loki.example.com"); ok || err != nil {
		t.Fatalf("a Loki root: %v %v", ok, err)
	}
	for _, bad := range []string{
		"https://g/api/datasources/proxy/uid/",
		"https://g/api/datasources/proxy/uid/a%2fb",
		"https://g/api/datasources/proxy/uid/a/../b",
		"https://g/api/datasources/proxy/3",
	} {
		if _, _, err := DatasourceUID(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// lookbackEntry is one line `ago` before t0+1h, the end of the window the quiet tests use.
func lookbackEntry(ago time.Duration) fakeEntry {
	return fakeEntry{labels: map[string]string{"app": "ingress"}, ts: t0.Add(time.Hour - ago).UnixNano(), line: "hello"}
}

func quietSource(url string, mod func(*Source)) *Source {
	return newSource(url, func(s *Source) {
		s.EmptyIsQuiet = true
		if mod != nil {
			mod(s)
		}
	})
}

// Opted in, an empty window whose selector had an entry in the lookback is quiet: no
// error, no events, Probed. The probe is the same selector, limit 1, ending at the window's end.
func TestQuietLiveSelectorIsQuiet(t *testing.T) {
	// The only entry is 3 h before the window's end: inside the 24 h default, outside the window [t0, t0+1h)?
	// It sits at t0-2h, so the window itself is empty.
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(3 * time.Hour)}}
	srv := f.serve()
	defer srv.Close()
	s := quietSource(srv.URL, nil)
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 0 || !s.Liveness().Probed {
		t.Fatalf("err %v events %d liveness %+v", err, len(evs), s.Liveness())
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.requests) != 2 {
		t.Fatalf("%d requests, want the window and one probe", len(f.requests))
	}
	q := f.requests[1].URL.Query()
	wantStart := strconv.FormatInt(t0.Add(time.Hour-DefaultQuietLookback).UnixNano(), 10)
	if q.Get("limit") != "1" || q.Get("start") != wantStart || q.Get("end") != strconv.FormatInt(t0.Add(time.Hour).UnixNano(), 10) || q.Get("query") != `{app="ingress"}` {
		t.Fatalf("probe %v", q)
	}
}

// The selector is dead: nothing in the lookback. Never clean.
func TestQuietDeadSelectorStaysNoRecords(t *testing.T) {
	// One entry 25 h before the window's end: outside the 24 h lookback, so it must not count.
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(25 * time.Hour)}}
	srv := f.serve()
	defer srv.Close()
	s := quietSource(srv.URL, nil)
	_, err := drain(s, win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) || s.Liveness().Probed {
		t.Fatalf("err %v liveness %+v", err, s.Liveness())
	}
	// And one at 23 h: inside, quiet.
	f2 := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(23 * time.Hour)}}
	srv2 := f2.serve()
	defer srv2.Close()
	if _, err := drain(quietSource(srv2.URL, nil), win(t0, t0.Add(time.Hour))); err != nil {
		t.Fatalf("23 h inside the lookback: %v", err)
	}
}

func TestQuietLookbackIsConfigurable(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(3 * time.Hour)}}
	srv := f.serve()
	defer srv.Close()
	_, err := drain(quietSource(srv.URL, func(s *Source) { s.QuietLookback = 2 * time.Hour }), win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) {
		t.Fatalf("a 2 h lookback saw an entry from 3 h ago: %v", err)
	}
	_, err = drain(quietSource(srv.URL, func(s *Source) { s.QuietLookback = 4 * time.Hour }), win(t0, t0.Add(time.Hour)))
	if err != nil {
		t.Fatalf("a 4 h lookback: %v", err)
	}
}

// A probe that fails is an error that is not an empty answer.
func TestQuietFailedLivenessIsAnErrorNotQuiet(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(3 * time.Hour)}}
	f.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Query().Get("limit") == "1" {
			w.WriteHeader(500)
			return true
		}
		return false
	}
	srv := f.serve()
	defer srv.Close()
	s := quietSource(srv.URL, nil)
	_, err := drain(s, win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrSourceUnavailable) || errors.Is(err, core.ErrNoRecords) || s.Liveness().Probed {
		t.Fatalf("err %v liveness %+v", err, s.Liveness())
	}
}

// Without the opt-in a live selector with an empty window is still no_records, and no probe is sent.
func TestQuietIsOffByDefault(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(3 * time.Hour)}}
	srv := f.serve()
	defer srv.Close()
	_, err := drain(newSource(srv.URL, nil), win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) || len(f.requests) != 1 {
		t.Fatalf("err %v, %d requests", err, len(f.requests))
	}
}

// Entries in the window are returned as events and nothing is probed.
func TestQuietDoesNotProbeWhenThereAreEntries(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(30 * time.Minute)}}
	srv := f.serve()
	defer srv.Close()
	evs, err := drain(quietSource(srv.URL, nil), win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 1 || len(f.requests) != 1 {
		t.Fatalf("err %v events %d requests %d", err, len(evs), len(f.requests))
	}
}

// Lines the mapper refuses are a mapper problem, not a quiet window.
func TestQuietDoesNotHideUnparsableLines(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(30 * time.Minute)}}
	srv := f.serve()
	defer srv.Close()
	s := quietSource(srv.URL, func(s *Source) {
		s.Map = func(map[string]any) (core.Event, error) { return core.Event{}, ErrUnparsable }
	})
	_, err := drain(s, win(t0, t0.Add(time.Hour)))
	if !errors.Is(err, core.ErrNoRecords) {
		t.Fatalf("err %v", err)
	}
}

// With a line filter the same-window probe runs first; if it finds nothing, the lookback decides.
func TestQuietWithContainsFallsBackToTheLookback(t *testing.T) {
	f := &fakeLoki{t: t, entries: []fakeEntry{lookbackEntry(3 * time.Hour)}}
	srv := f.serve()
	defer srv.Close()
	s := quietSource(srv.URL, func(s *Source) { s.Contains = []string{"/login"} })
	evs, err := drain(s, win(t0, t0.Add(time.Hour)))
	if err != nil || len(evs) != 0 || !s.Liveness().Probed || len(f.requests) != 3 {
		t.Fatalf("err %v events %d liveness %+v requests %d", err, len(evs), s.Liveness(), len(f.requests))
	}
}

// Hand-written expectations: the phrase is quoted for RE2, then quoted for LogQL, so a
// metacharacter, a backslash and a double quote each survive both layers.
func TestBuildQueryFoldCorpus(t *testing.T) {
	for _, c := range []struct{ phrase, want string }{
		{`/login`, `"(?i)/login"`},
		{`say "hi"`, `"(?i)say \"hi\""`},
		{`a\b`, `"(?i)a\\\\b"`},
		{`a.b`, `"(?i)a\\.b"`},
		{`x+y?(z)[w]{1}|^$*`, `"(?i)x\\+y\\?\\(z\\)\\[w\\]\\{1\\}\\|\\^\\$\\*"`},
		{`end"\`, `"(?i)end\"\\\\"`},
	} {
		got := BuildQueryFold(map[string]string{"app": "x"}, nil, []string{c.phrase}, true)
		want := `{app="x"} |~ ` + c.want
		if got != want {
			t.Errorf("phrase %q:\n got  %s\n want %s", c.phrase, got, want)
		}
	}
}

// The semantics, not only the text: what the filter's regex accepts is the phrase in any
// case and nothing else, for phrases full of metacharacters.
func TestBuildQueryFoldMatchesAnyCaseOfTheLiteralPhrase(t *testing.T) {
	for _, phrase := range []string{`/Login`, `say "Hi"`, `a\b`, `a.b`, `x+y?(z)[w]{1}|^$*`, `end"\`, `a|b`} {
		q := BuildQueryFold(map[string]string{"app": "x"}, nil, []string{phrase}, true)
		i := strings.Index(q, `|~ `)
		lit, end := unquoteLogQL(t, q, i+3)
		if end != len(q) {
			t.Fatalf("%q: trailing text in %s", phrase, q)
		}
		re, err := regexp.Compile(lit)
		if err != nil {
			t.Fatalf("%q: %v", phrase, err)
		}
		for _, in := range []string{phrase, strings.ToUpper(phrase), strings.ToLower(phrase), "xx" + phrase + "yy"} {
			if !re.MatchString(in) {
				t.Errorf("%q: regex %q does not match %q", phrase, lit, in)
			}
		}
		for _, in := range []string{"", "zzz", strings.ReplaceAll(phrase, "a", "q")} {
			if in != phrase && re.MatchString(in) {
				t.Errorf("%q: regex %q wrongly matches %q", phrase, lit, in)
			}
		}
	}
}

func TestBuildQueryFoldAndsEveryPhrase(t *testing.T) {
	got := BuildQueryFold(map[string]string{"app": "x"}, map[string]string{"pod": "p-.*"}, []string{"/login", "Fail"}, true)
	want := `{app="x",pod=~"p-.*"} |~ "(?i)/login" |~ "(?i)Fail"`
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestBuildQueryFoldOffIsTheSubstringFilter(t *testing.T) {
	got := BuildQueryFold(map[string]string{"app": "x"}, nil, []string{"/login", "Fail"}, false)
	if got != `{app="x"} |= "/login" |= "Fail"` || got != BuildQuery(map[string]string{"app": "x"}, nil, []string{"/login", "Fail"}) {
		t.Fatalf("got %s", got)
	}
}

// End to end through Fetch: the folded source reads a differently cased line, and every
// phrase still has to match; the default source reads neither.
func TestFoldFetchMatchesOtherCasesAndStillAnds(t *testing.T) {
	lab := map[string]string{"app": "ingress"}
	f := &fakeLoki{t: t, entries: []fakeEntry{
		{labels: lab, ts: t0.UnixNano() + 1, line: "POST /LOGIN failed"},
		{labels: lab, ts: t0.UnixNano() + 2, line: "POST /login ok"},
		{labels: lab, ts: t0.UnixNano() + 3, line: "GET /LoGiN FAILED"},
	}}
	srv := f.serve()
	defer srv.Close()
	w := win(t0, t0.Add(time.Hour))
	evs, err := drain(newSource(srv.URL, func(s *Source) { s.Contains = []string{"/login", "failed"}; s.FoldContains = true }), w)
	if err != nil || len(evs) != 2 {
		t.Fatalf("folded: err %v events %d", err, len(evs))
	}
	// Default is a case-sensitive substring: no line holds both lowercase phrases, so
	// nothing is returned (the empty answer is the same-window probe's).
	if evs, err := drain(newSource(srv.URL, func(s *Source) { s.Contains = []string{"/login", "failed"} }), w); err != nil || len(evs) != 0 {
		t.Fatalf("default: err %v events %d", err, len(evs))
	}
}
