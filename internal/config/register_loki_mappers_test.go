package config

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/adapters/kibana"
	"github.com/iksnerd/json-bourne/internal/core"
)

// The tests here prove the mappers that let a Loki source read what the Kibana source
// reads (docs/config/mappers.md, "On a Loki source"): a fake Loki serves synthetic lines,
// a source is built from YAML, and its events are compared with what the Kibana mapper
// makes of the same text. Documentation-range addresses, made-up tokens only.

const (
	cri        = "2026-12-01T10:00:00.000000001Z stdout F "
	criPartial = "2026-12-01T10:00:00.000000001Z stdout P "
)

// lokiLines serves the given lines as one stream, one nanosecond apart, and returns the
// built source for the YAML source body.
func lokiRun(t *testing.T, sourceBody string, lines []string) ([]core.Event, core.Source, error) {
	t.Helper()
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		vals := make([][]string, len(lines))
		for i, l := range lines {
			vals[i] = []string{fmt.Sprint(t0.UnixNano() + int64(i)), l}
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": []any{
			map[string]any{"stream": map[string]string{"namespace": "x"}, "values": vals},
		}}})
	}))
	t.Cleanup(srv.Close)
	cfg := "sources:\n  - type: loki\n    url: " + srv.URL + "\n    selector: {namespace: x}\n" + sourceBody + lokiTail
	f, err := Parse([]byte(cfg))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := f.Build(envOf(nil))
	if err != nil {
		t.Fatal(err)
	}
	src := rt.Sources[0]
	var evs []core.Event
	for ev, err := range src.Fetch(context.Background(), core.Window{From: t0, To: t0.Add(time.Hour)}) {
		if err != nil {
			return evs, src, err
		}
		evs = append(evs, ev)
	}
	return evs, src, nil
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func kcMessage(typ string, rest string) string {
	return `type="` + typ + `", realmId="r-1", realmName="example", clientId="web-example", userId="u-1", ipAddress="203.0.113.9"` + rest
}

// Family 1: Keycloak in Loki is `<time> stdout F {json envelope}`, and the envelope's
// message is the text Kibana indexes. cri_unwrap + keycloak gives the Kibana output.
func TestLokiKeycloakThroughCRIUnwrapEqualsTheKibanaMapper(t *testing.T) {
	failMsg := kcMessage("LOGIN_ERROR", `, error="invalid_user_credentials", email="user@example.test"`)
	okMsg := kcMessage("LOGIN", `, username="alice"`)
	env := func(msg string) string {
		b, _ := json.Marshal(map[string]any{"level": "WARN", "logger": "org.keycloak.events", "message": msg, "authorization": "Bearer made-up-envelope-token"})
		return cri + string(b)
	}
	lines := []string{
		env(failMsg),
		env(okMsg),
		criPartial + string(mustJSON(map[string]any{"message": okMsg})), // a fragment of a longer line: counted, never mapped
		cri + `{"message":"a JVM line, not an event"}`,                  // an envelope that is not a Keycloak line
		cri + `plain text, no envelope`,                                 // not an envelope
	}
	evs, src, err := lokiRun(t, "    mapper: cri_unwrap\n    mapper_config: {inner: keycloak, envelope_field: message}\n", lines)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(evs), evs)
	}
	for i, msg := range []string{failMsg, okMsg} {
		direct, err := kibana.KeycloakMap(map[string]any{"@timestamp": evs[i].Time.UTC().Format(time.RFC3339Nano), "message": msg})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(evs[i].Fields, direct.Fields) {
			t.Errorf("event %d differs from the Kibana mapper:\n loki   %#v\n kibana %#v", i, evs[i].Fields, direct.Fields)
		}
	}
	f := evs[0].Fields
	if f["event_type"] != "LOGIN_ERROR" || f["outcome"] != "error" || f["client_ip"] != "203.0.113.9" ||
		f["client_id"] != "web-example" || f["user_id"] != "u-1" || f["email_domain"] != "example.test" ||
		f["error"] != "invalid_user_credentials" || f["realm"] != "example" {
		t.Errorf("fields %#v", f)
	}
	if n := src.(core.ParseCounter).Unparsable(); n != 3 {
		t.Errorf("unparsable = %d, want 3 (fragment, wrong envelope text, no envelope)", n)
	}
	// What is stored: the unwrapped document. The envelope's other members are not.
	for _, ev := range evs {
		if strings.Contains(string(ev.Raw), "made-up-envelope-token") || strings.Contains(string(ev.Raw), "stdout") {
			t.Errorf("Raw kept the prefix or an envelope member: %s", ev.Raw)
		}
	}
}

// A detector reading the mapper's fields works over the unwrapped line.
func TestLokiKeycloakEndToEndFeedsADetector(t *testing.T) {
	var lines []string
	for i := 0; i < 5; i++ {
		b, _ := json.Marshal(map[string]any{"message": kcMessage("LOGIN_ERROR", `, error="invalid_user_credentials"`)})
		lines = append(lines, cri+string(b))
	}
	evs, _, err := lokiRun(t, "    mapper: cri_unwrap\n    mapper_config: {inner: keycloak, envelope_field: message}\n", lines)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 5 {
		t.Fatalf("got %d events", len(evs))
	}
	for _, ev := range evs {
		if ev.Fields["client_ip"] != "203.0.113.9" || ev.Fields["outcome"] != "error" {
			t.Fatalf("%v", ev.Fields)
		}
	}
}

const nginxLine = `203.0.113.7 - - [01/Dec/2026:10:00:00 +0000] "POST /login?token=made-up-query-token HTTP/1.1" 401 10 "-" "curl/8" 1 [x] [] 0 1 0.1 [up] [] 1 1 0.1 401 id`

// Family 2a: the ingress-nginx lines are plain, so nginx_ingress works on a Loki source
// unchanged.
func TestLokiIngressPlainLineUsesNginxIngressUnchanged(t *testing.T) {
	evs, src, err := lokiRun(t, "    mapper: nginx_ingress\n", []string{nginxLine, "not an access line"})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 {
		t.Fatalf("got %d events", len(evs))
	}
	direct, err := kibana.NginxIngressMap(map[string]any{"@timestamp": evs[0].Time.UTC().Format(time.RFC3339Nano), "message": nginxLine})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"client_ip": "203.0.113.7", "method": "POST", "path": "/login", "status": 401, "user_agent": "curl/8"}
	if !reflect.DeepEqual(evs[0].Fields, want) || !reflect.DeepEqual(evs[0].Fields, direct.Fields) {
		t.Errorf("fields %#v, kibana %#v, want %#v", evs[0].Fields, direct.Fields, want)
	}
	if src.(core.ParseCounter).Unparsable() != 1 {
		t.Error("the non-access line was not counted")
	}
}

// Family 2b: the infra nginx-gateway lines carry the CRI prefix. nginx_ingress alone
// refuses them (counted, never silent); cri_unwrap in front of it reads them.
func TestLokiGatewayLineWithCRIPrefix(t *testing.T) {
	line := cri + nginxLine
	evs, src, err := lokiRun(t, "    mapper: nginx_ingress\n", []string{line})
	if err == nil || len(evs) != 0 || src.(core.ParseCounter).Unparsable() != 1 {
		t.Fatalf("nginx_ingress alone must not read a prefixed line: events %d, err %v", len(evs), err)
	}
	evs, src, err = lokiRun(t, "    mapper: cri_unwrap\n    mapper_config: {inner: nginx_ingress}\n", []string{line, criPartial + nginxLine, nginxLine})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("got %d events, want the prefixed and the plain line", len(evs))
	}
	for _, ev := range evs {
		if ev.Fields["client_ip"] != "203.0.113.7" || ev.Fields["status"] != 401 || ev.Fields["path"] != "/login" {
			t.Errorf("fields %#v", ev.Fields)
		}
	}
	if src.(core.ParseCounter).Unparsable() != 1 {
		t.Errorf("unparsable = %d, want 1 (the partial line)", src.(core.ParseCounter).Unparsable())
	}
}

const jsonLineCfg = `    mapper: json_line
    mapper_config:
      fields:
        client_ip: client_ip
        method: request.method
        path: request.uri
        user_agent: request.headers.user-agent
        status: response.status
        level: log.level
        log_message: message
`

// Family 3: APISIX, BOS (ECS) and .NET lines are JSON per line. json_line lifts the named
// paths; a made-up authorization header and a subscription key in the URL reach no field
// and not Raw.
func TestLokiJSONLinesThroughJSONLine(t *testing.T) {
	const tok, key = "made-up-bearer-token-0001", "made-up-subscription-key-0002"
	apisix, _ := json.Marshal(map[string]any{
		"client_ip": "198.51.100.7",
		"request": map[string]any{
			"method": "GET", "uri": "/v1/example/items?subscription-key=" + key,
			"headers": map[string]any{"user-agent": "ExampleAgent/1.0", "authorization": "Bearer " + tok},
		},
		"response": map[string]any{"status": 200},
	})
	ecs, _ := json.Marshal(map[string]any{"@timestamp": "2026-12-01T10:00:00Z", "log.level": "Error", "message": "payment 42 failed", "authorization": "Bearer " + tok})
	lines := []string{string(apisix), string(ecs), "plain text, not JSON", `{"unrelated":1}`}
	evs, src, err := lokiRun(t, jsonLineCfg, lines)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 2 {
		t.Fatalf("got %d events: %+v", len(evs), evs)
	}
	want := map[string]any{"client_ip": "198.51.100.7", "method": "GET", "path": "/v1/example/items", "user_agent": "ExampleAgent/1.0", "status": 200}
	if !reflect.DeepEqual(evs[0].Fields, want) {
		t.Errorf("apisix fields %#v, want %#v", evs[0].Fields, want)
	}
	if !reflect.DeepEqual(evs[1].Fields, map[string]any{"level": "Error", "log_message": "payment 42 failed"}) {
		t.Errorf("ecs fields %#v", evs[1].Fields)
	}
	for _, ev := range evs {
		all := fmt.Sprint(ev.Fields) + string(ev.Raw)
		if strings.Contains(all, tok) || strings.Contains(all, key) || strings.Contains(strings.ToLower(all), "authorization") {
			t.Errorf("a secret reached the event: %s", all)
		}
	}
	if n := src.(core.ParseCounter).Unparsable(); n != 2 {
		t.Errorf("unparsable = %d, want 2 (text, and a record with none of the paths)", n)
	}
}

// json_line behind cri_unwrap: an application whose JSON line carries a CRI prefix.
func TestLokiJSONLineBehindACRIPrefix(t *testing.T) {
	line := cri + `{"client_ip":"198.51.100.8","response":{"status":503}}`
	evs, _, err := lokiRun(t, `    mapper: cri_unwrap
    mapper_config:
      inner: json_line
      inner_config: {fields: {client_ip: client_ip, status: response.status}}
`, []string{line})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || evs[0].Fields["client_ip"] != "198.51.100.8" || evs[0].Fields["status"] != 503 {
		t.Fatalf("%+v", evs)
	}
}

func TestLokiMapperConfigRefusals(t *testing.T) {
	src := func(extra string) string {
		return lokiHead + "    url: https://loki.example.com\n    selector: {app: x}\n" + extra + lokiTail
	}
	for name, c := range map[string]struct{ body, want string }{
		"json_line without fields":    {"    mapper: json_line\n", "fields is required"},
		"json_line credential path":   {"    mapper: json_line\n    mapper_config: {fields: {h: request.headers.authorization}}\n", "credential"},
		"json_line unknown key":       {"    mapper: json_line\n    mapper_config: {fields: {a: b}, xpath: 1}\n", "xpath"},
		"cri_unwrap without config":   {"    mapper: cri_unwrap\n", "mapper_config is required"},
		"cri_unwrap without inner":    {"    mapper: cri_unwrap\n    mapper_config: {envelope_field: message}\n", "inner is required"},
		"cri_unwrap inner unknown":    {"    mapper: cri_unwrap\n    mapper_config: {inner: nope}\n", "unknown mapper"},
		"cri_unwrap inner itself":     {"    mapper: cri_unwrap\n    mapper_config: {inner: cri_unwrap}\n", "not allowed"},
		"cri_unwrap inner plugin":     {"    mapper: cri_unwrap\n    mapper_config: {inner: plugin:acme.kv}\n", "not allowed"},
		"cri_unwrap inner takes none": {"    mapper: cri_unwrap\n    mapper_config: {inner: keycloak, inner_config: {a: 1}}\n", "takes none"},
		"cri_unwrap unknown key":      {"    mapper: cri_unwrap\n    mapper_config: {inner: keycloak, envelope: message}\n", "envelope"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(src(c.body)))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
		})
	}
	if _, err := Parse([]byte(src("    mapper: cri_unwrap\n    mapper_config: {inner: keycloak, envelope_field: message}\n"))); err != nil {
		t.Fatalf("a valid cri_unwrap config was refused: %v", err)
	}
}

// A detector that reads a field the json_line config does not lift is refused at load,
// instead of staying quiet whatever the log holds.
func TestLokiJSONLineFieldNotLiftedIsRefused(t *testing.T) {
	cfg := lokiHead + "    url: https://loki.example.com\n    selector: {app: x}\n    mapper: json_line\n    mapper_config: {fields: {client_ip: client_ip}}\n" +
		"detectors:\n  - type: signature\n    field: probe_marker\n    present: true\n    key_field: client_ip\n    path_field: path\nstore:\n  path: /tmp/jb-test.duckdb\n"
	_, err := Parse([]byte(cfg))
	if err == nil || !strings.Contains(err.Error(), "never emitted") {
		t.Fatalf("err = %v", err)
	}
}
