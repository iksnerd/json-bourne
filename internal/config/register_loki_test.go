package config

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/adapters/loki"
	"github.com/iksnerd/json-bourne/internal/core"
)

const lokiHead = `
sources:
  - type: loki
`

const lokiTail = `
detectors:
  - type: authspike
    key_field: client_ip
    status_field: status
store:
  path: /tmp/jb-test.duckdb
`

const lokiGrafana = `    url: https://grafana.example.com/api/datasources/proxy/uid/abc123
    token_env: GRAFANA_SERVICE_ACCOUNT_TOKEN
    datasource_uids: [abc123]
    selector: {app: ingress-nginx, env: prod}
    contains: ["/login"]
    mapper: nginx_ingress
    page_size: 500
`

func lokiCfg(body string) string { return lokiHead + body + lokiTail }

func TestLokiParsesBuildsAndNamesItself(t *testing.T) {
	f, err := Parse([]byte(lokiCfg(lokiGrafana)))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := f.Build(envOf(map[string]string{"GRAFANA_SERVICE_ACCOUNT_TOKEN": secret}))
	if err != nil {
		t.Fatal(err)
	}
	src, ok := rt.Sources[0].(*loki.Source)
	if !ok || src.Name() != "loki:app=ingress-nginx,env=prod" || src.PageSize != 500 || len(src.Contains) != 1 || src.Map == nil {
		t.Fatalf("source %#v", rt.Sources[0])
	}
	for _, v := range []string{fmt.Sprintf("%v", src.Client), fmt.Sprintf("%+v", src), fmt.Sprintf("%#v", src.Client)} {
		if strings.Contains(v, secret) {
			t.Fatalf("token printed: %s", v)
		}
	}
}

func TestLokiRefusals(t *testing.T) {
	good := map[string]string{
		"url": "https://grafana.example.com/api/datasources/proxy/uid/abc123", "token": "token_env: GRAFANA_SERVICE_ACCOUNT_TOKEN",
		"uids": "datasource_uids: [abc123]", "sel": "selector: {app: x}",
	}
	build := func(over map[string]string, extra string) string {
		m := map[string]string{}
		for k, v := range good {
			m[k] = v
		}
		for k, v := range over {
			m[k] = v
		}
		var b strings.Builder
		b.WriteString("    url: " + m["url"] + "\n")
		for _, k := range []string{"token", "uids", "sel"} {
			if m[k] != "" {
				b.WriteString("    " + m[k] + "\n")
			}
		}
		return lokiCfg(b.String() + extra)
	}
	if _, err := Parse([]byte(build(nil, ""))); err != nil {
		t.Fatalf("the base config must parse: %v", err)
	}
	cases := map[string]struct {
		over  map[string]string
		extra string
		want  string
	}{
		"uid outside the list":    {map[string]string{"uids": "datasource_uids: [other]"}, "", "not in datasource_uids"},
		"proxy without a list":    {map[string]string{"uids": ""}, "", "datasource_uids is required"},
		"list without a uid":      {map[string]string{"url": "https://loki.example.com", "token": ""}, "", "guard nothing"},
		"proxy without a token":   {map[string]string{"token": ""}, "", "needs token_env"},
		"two uids in the url":     {map[string]string{"url": "https://g.example.com/api/datasources/proxy/uid/abc123/api/datasources/proxy/uid/x"}, "", "exactly one"},
		"dotdot in the url":       {map[string]string{"url": "https://g.example.com/api/datasources/proxy/uid/abc123/../x"}, "", "'..'"},
		"http non loopback":       {map[string]string{"url": "http://loki.example.com", "token": "", "uids": ""}, "", "https"},
		"userinfo":                {map[string]string{"url": "https://u:p@loki.example.com", "token": "", "uids": ""}, "", "credentials"},
		"query string":            {map[string]string{"url": "https://loki.example.com?x=1", "token": "", "uids": ""}, "", "query string"},
		"pasted token":            {map[string]string{"token": "token_env: glsa_abc123"}, "", "never the token"},
		"no selector":             {map[string]string{"sel": ""}, "", "selector needs"},
		"bad label name":          {map[string]string{"sel": `selector: {"a-b": x}`}, "", "label name"},
		"empty selector value":    {map[string]string{"sel": `selector: {app: ""}`}, "", "selector.app"},
		"control in value":        {map[string]string{"sel": `selector: {app: "a\nb"}`}, "", "control"},
		"too many contains":       {nil, "    contains: [a,b,c,d,e,f,g,h,i]\n", "at most 8"},
		"empty contains":          {nil, "    contains: []\n", "empty list"},
		"control in contains":     {nil, "    contains: [\"a\\u0007\"]\n", "control"},
		"multi tenant":            {nil, "    tenant: a|b\n", "multi-tenant"},
		"page size too big":       {nil, "    page_size: 5001\n", "page_size"},
		"unknown key":             {nil, "    logql: '{a=~\".+\"}'\n", "logql"},
		"unknown mapper":          {nil, "    mapper: nope\n", "unknown mapper"},
		"mapper_config on plain":  {nil, "    mapper_config: {a: 1}\n", "mapper_config"},
		"bad name":                {nil, "    name: Has/Slash\n", "name must match"},
		"uid not a uid":           {map[string]string{"uids": "datasource_uids: [\"a b\"]"}, "", "data source UID"},
		"regex alone":             {map[string]string{"sel": `selector_regex: {pod: "ext-.*"}`}, "", "selector_regex alone is refused"},
		"bad regex":               {nil, "    selector_regex: {pod: \"ext-(\"}\n", "RE2"},
		"lookahead is not RE2":    {nil, "    selector_regex: {pod: \"(?=x)y\"}\n", "RE2"},
		"regex too long":          {nil, "    selector_regex: {pod: \"" + strings.Repeat("a", 513) + "\"}\n", "1-512"},
		"empty regex":             {nil, "    selector_regex: {pod: \"\"}\n", "selector_regex.pod"},
		"regex bad name":          {nil, "    selector_regex: {\"a-b\": x}\n", "label name"},
		"regex control char":      {nil, "    selector_regex: {pod: \"a\\nb\"}\n", "control"},
		"label in both":           {nil, "    selector_regex: {app: \"x.*\"}\n", "one matcher per label"},
		"lookback without opt in": {nil, "    quiet_lookback: 24h\n", "quiet_lookback needs empty_is_quiet"},
		"lookback not a duration": {nil, "    empty_is_quiet: true\n    quiet_lookback: soon\n", "quiet_lookback"},
		"lookback too short":      {nil, "    empty_is_quiet: true\n    quiet_lookback: 30s\n", "quiet_lookback"},
		"lookback too long":       {nil, "    empty_is_quiet: true\n    quiet_lookback: 8d\n", "quiet_lookback"},
		"fold without contains":   {nil, "    contains_fold: true\n", "contains_fold needs contains"},
		"too many matchers":       {nil, "    selector_regex: {a1: x, a2: x, a3: x, a4: x, a5: x, a6: x, a7: x, a8: x}\n", "at most 8"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(build(c.over, c.extra)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
}

func TestLokiTokenNotSetIsNamedNeverPrinted(t *testing.T) {
	f, err := Parse([]byte(lokiCfg(lokiGrafana)))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []Env{envOf(nil), envOf(map[string]string{"GRAFANA_SERVICE_ACCOUNT_TOKEN": ""})} {
		_, err = f.Build(env)
		if err == nil || !strings.Contains(err.Error(), "GRAFANA_SERVICE_ACCOUNT_TOKEN") || !strings.Contains(err.Error(), "is not set") {
			t.Fatalf("err = %v", err)
		}
	}
}

func TestLokiWithoutATokenBuildsForALokiRoot(t *testing.T) {
	f, err := Parse([]byte(lokiCfg("    url: http://127.0.0.1:3100\n    selector: {app: x}\n")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Build(envOf(nil)); err != nil {
		t.Fatal(err)
	}
}

// A Loki source cannot count, so a detector that needs a count refuses it at load, by name.
func TestLokiRefusesEmptyIsQuietAndHistory(t *testing.T) {
	src := "    url: https://loki.example.com\n    name: lk\n    selector: {app: x}\n    contains: [a]\n"
	for name, det := range map[string]string{
		"empty_is_quiet": "  - type: authspike\n    key_field: client_ip\n    status_field: status\n    empty_is_quiet: true\n",
		"history":        "  - type: newkey\n    key_field: client_ip\n    path_field: path\n    sensitive_paths: [/admin/]\n    min_hits: 3\n    history: {lookback: 168h, min_events: 50, max_candidates: 50}\n",
	} {
		_, err := Parse([]byte(lokiHead + src + "detectors:\n" + det + "store:\n  path: /tmp/jb-test.duckdb\n"))
		if err == nil || !strings.Contains(err.Error(), `"lk"`) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestLokiCannotBeSearched(t *testing.T) {
	f, err := Parse([]byte(lokiCfg("    url: https://loki.example.com\n    selector: {app: x}\n")))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.WithSearch([]string{"x"}, ""); err == nil || !strings.Contains(err.Error(), "cannot be searched") {
		t.Fatalf("err = %v", err)
	}
}

func TestLokiDescribeAndServicesCarryNamesNeverValues(t *testing.T) {
	f, err := Parse([]byte(lokiCfg(lokiGrafana)))
	if err != nil {
		t.Fatal(err)
	}
	d := f.Describe().Sources[0]
	if d.Type != "loki" || d.CredentialEnv != "GRAFANA_SERVICE_ACCOUNT_TOKEN" || d.URL != "https://grafana.example.com/api/datasources/proxy/uid/abc123" {
		t.Fatalf("%+v", d)
	}
	svc := f.Services()[0]
	if svc.Type != "loki" || len(svc.EnvVars) != 1 || svc.Host != "grafana.example.com:443" || !strings.Contains(svc.Leaves, "GET only") {
		t.Fatalf("%+v", svc)
	}
}

// End to end through the config: a built source reads a fake Loki, with the mapper
// translated, the token sent, and only GET to the one route.
func TestLokiEndToEndThroughConfig(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	var methods []string
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		methods = append(methods, r.Method+" "+r.URL.Path)
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		good := `203.0.113.7 - - [01/Nov/2026:10:00:00 +0000] "POST /login HTTP/1.1" 401 10 "-" "curl/8" 1 [x] [] 0 1 0.1 [up] [] 1 1 0.1 401 id`
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": []any{
			map[string]any{"stream": map[string]string{"app": "ingress"}, "values": [][]string{
				{fmt.Sprint(t0.UnixNano()), good},
				{fmt.Sprint(t0.UnixNano() + 1), "not an access line"},
			}},
		}}})
	}))
	defer srv.Close()
	f, err := Parse([]byte(lokiCfg("    url: " + srv.URL + "/api/datasources/proxy/uid/dev\n    token_env: GRAFANA_SERVICE_ACCOUNT_TOKEN\n    datasource_uids: [dev]\n    selector: {app: ingress}\n    mapper: nginx_ingress\n")))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := f.Build(envOf(map[string]string{"GRAFANA_SERVICE_ACCOUNT_TOKEN": secret}))
	if err != nil {
		t.Fatal(err)
	}
	src := rt.Sources[0]
	var evs []core.Event
	for ev, err := range src.Fetch(context.Background(), core.Window{From: t0, To: t0.Add(time.Hour)}) {
		if err != nil {
			t.Fatal(err)
		}
		evs = append(evs, ev)
	}
	if len(evs) != 1 || evs[0].Fields["path"] != "/login" || evs[0].Fields["status"] != 401 {
		t.Fatalf("events %+v", evs)
	}
	if src.(core.ParseCounter).Unparsable() != 1 {
		t.Fatal("the unparsable line was not counted (error type not translated)")
	}
	if auth != "Bearer "+secret {
		t.Fatalf("auth header %q", auth)
	}
	if len(methods) != 1 || methods[0] != "GET /api/datasources/proxy/uid/dev/loki/api/v1/query_range" {
		t.Fatalf("requests %v", methods)
	}
}

func TestValidStoredLabelAcceptsALokiDefault(t *testing.T) {
	for _, l := range []string{"loki:app=ingress-nginx,env=prod", "loki:lk", "kibana:logs-*"} {
		if !ValidStoredLabel(l) {
			t.Errorf("%q refused", l)
		}
	}
	for _, l := range []string{"loki:a b", "loki:" + strings.Repeat("x", 300)} {
		if ValidStoredLabel(l) {
			t.Errorf("%q accepted", l)
		}
	}
}

const lokiRegexBody = `    url: http://127.0.0.1:%s
    selector: {namespace: ingress-nginx}
    selector_regex: {pod: 'external-ingress-nginx-controller-.*'}
    contains: ["/login"]
`

func TestLokiSelectorRegexBuildsNamesAndQueries(t *testing.T) {
	t0 := time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.Query().Get("query"))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"status":"success","data":{"resultType":"streams","result":[{"stream":{"pod":"x"},"values":[["`+fmt.Sprint(t0.UnixNano()+1)+`","a /login line"]]}]}}`)
	}))
	defer srv.Close()
	port := srv.URL[strings.LastIndex(srv.URL, ":")+1:]
	f, err := Parse([]byte(lokiCfg(fmt.Sprintf(lokiRegexBody, port))))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := f.Build(envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	src := rt.Sources[0]
	if want := "loki:namespace=ingress-nginx,pod=~external-ingress-nginx-controller-.*"; src.Name() != want {
		t.Fatalf("name %q, want %q", src.Name(), want)
	}
	for _, err := range src.Fetch(context.Background(), core.Window{From: t0, To: t0.Add(time.Hour)}) {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := `{namespace="ingress-nginx",pod=~"external-ingress-nginx-controller-.*"} |= "/login"`
	if len(queries) != 1 || queries[0] != want {
		t.Fatalf("queries %q, want %q", queries, want)
	}
	if opts := f.Describe(); !strings.Contains(fmt.Sprint(opts), "selector_regex") {
		t.Fatalf("describe lacks selector_regex: %v", opts)
	}
}

func TestLokiTwoSourcesWithDifferentRegexesDoNotShareALabel(t *testing.T) {
	body := func(re string) string {
		return "    url: https://loki.example.com\n    selector: {namespace: ingress-nginx}\n    selector_regex: {pod: '" + re + "'}\n"
	}
	a, err := Parse([]byte(lokiCfg(body("external-.*"))))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(lokiCfg(body("internal-.*"))))
	if err != nil {
		t.Fatal(err)
	}
	ra, _ := a.Build(envOf(nil))
	rb, _ := b.Build(envOf(nil))
	if ra.Sources[0].Name() == rb.Sources[0].Name() {
		t.Fatalf("same label %q", ra.Sources[0].Name())
	}
}

const lokiQuietDetector = "detectors:\n  - type: authspike\n    key_field: client_ip\n    status_field: status\n    empty_is_quiet: true\nstore:\n  path: /tmp/jb-test.duckdb\n"

func TestLokiQuietAndFoldKeysReachTheSource(t *testing.T) {
	body := "    url: http://127.0.0.1:3100\n    selector: {app: x}\n    contains: [Login]\n    contains_fold: true\n    empty_is_quiet: true\n    quiet_lookback: 2d\n"
	f, err := Parse([]byte(lokiHead + body + lokiQuietDetector))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := f.Build(envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	src := rt.Sources[0].(*loki.Source)
	if !src.FoldContains || !src.EmptyIsQuiet || src.QuietLookback != 48*time.Hour {
		t.Fatalf("fold %v quiet %v lookback %v", src.FoldContains, src.EmptyIsQuiet, src.QuietLookback)
	}
	// Defaults: nothing on, zero lookback (the adapter applies its own default).
	f, err = Parse([]byte(lokiCfg("    url: http://127.0.0.1:3100\n    selector: {app: x}\n")))
	if err != nil {
		t.Fatal(err)
	}
	rt, err = f.Build(envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	src = rt.Sources[0].(*loki.Source)
	if src.FoldContains || src.EmptyIsQuiet || src.QuietLookback != 0 {
		t.Fatalf("defaults changed: %+v", src)
	}
}

// A detector's empty_is_quiet is accepted over a loki source that opted in, and refused,
// naming the source and the key, over one that did not.
func TestLokiDetectorEmptyIsQuietNeedsTheSourceOptIn(t *testing.T) {
	base := "    url: https://loki.example.com\n    name: lk\n    selector: {app: x}\n"
	if _, err := Parse([]byte(lokiHead + base + "    empty_is_quiet: true\n" + lokiQuietDetector)); err != nil {
		t.Fatalf("opted in: %v", err)
	}
	_, err := Parse([]byte(lokiHead + base + lokiQuietDetector))
	if err == nil || !strings.Contains(err.Error(), `"lk"`) || !strings.Contains(err.Error(), "empty_is_quiet: true") {
		t.Fatalf("not opted in: %v", err)
	}
}

// The opt-in does not lift the refusal of newkey history: that needs a count.
func TestLokiHistoryStaysRefusedWithQuietOptIn(t *testing.T) {
	src := "    url: https://loki.example.com\n    name: lk\n    selector: {app: x}\n    empty_is_quiet: true\n"
	det := "  - type: newkey\n    key_field: client_ip\n    path_field: path\n    sensitive_paths: [/admin/]\n    min_hits: 3\n    empty_is_quiet: true\n    history: {lookback: 168h, min_events: 50, max_candidates: 50}\n"
	_, err := Parse([]byte(lokiHead + src + "detectors:\n" + det + "store:\n  path: /tmp/jb-test.duckdb\n"))
	if err == nil || !strings.Contains(err.Error(), `"lk"`) || !strings.Contains(err.Error(), "history") {
		t.Fatalf("err = %v", err)
	}
}
