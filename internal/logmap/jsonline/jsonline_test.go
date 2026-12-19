package jsonline

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

var testConfig = Config{Fields: map[string]string{
	"client_ip":   "client_ip",
	"method":      "request.method",
	"path":        "request.uri",
	"user_agent":  "request.headers.user-agent",
	"status":      "response.status",
	"level":       "log.level",
	"log_message": "message",
}}

func mapper(t testing.TB) *Mapper {
	t.Helper()
	m, err := New(testConfig)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// The corpus is the contract. Each NAME.in.json is a document, each NAME.want.json is
// one of {"time","fields"}, {"unparsable":true} or {"bad_time":true}.
type want struct {
	Time       string         `json:"time"`
	Fields     map[string]any `json:"fields"`
	Unparsable bool           `json:"unparsable"`
	BadTime    bool           `json:"bad_time"`
}

func TestCorpus(t *testing.T) {
	ins, err := filepath.Glob("testdata/corpus/*.in.json")
	if err != nil || len(ins) < 25 {
		t.Fatalf("corpus not found or too small: %d files, err %v", len(ins), err)
	}
	m := mapper(t)
	for _, in := range ins {
		name := strings.TrimSuffix(filepath.Base(in), ".in.json")
		t.Run(name, func(t *testing.T) {
			doc, err := os.ReadFile(in)
			if err != nil {
				t.Fatal(err)
			}
			wb, err := os.ReadFile(strings.TrimSuffix(in, ".in.json") + ".want.json")
			if err != nil {
				t.Fatal(err)
			}
			var w want
			if err := json.Unmarshal(wb, &w); err != nil {
				t.Fatal(err)
			}
			ev, err := m.Map(doc)
			switch {
			case w.Unparsable:
				if !errors.Is(err, ErrUnparsable) {
					t.Fatalf("err = %v, want ErrUnparsable (event %v)", err, ev.Fields)
				}
				if ev.Fields != nil {
					t.Errorf("an unparsable document returned fields: %v", ev.Fields)
				}
			case w.BadTime:
				if !errors.Is(err, ErrBadTime) || errors.Is(err, ErrUnparsable) {
					t.Fatalf("err = %v, want ErrBadTime and not ErrUnparsable", err)
				}
			default:
				if err != nil {
					t.Fatal(err)
				}
				wt, perr := time.Parse(time.RFC3339Nano, w.Time)
				if perr != nil {
					t.Fatal(perr)
				}
				if !ev.Time.Equal(wt) {
					t.Errorf("time = %v, want %v", ev.Time, wt)
				}
				// A JSON round trip gives the expected side the types the mapper emits
				// (numbers as float64), so compare through the same lens.
				var got map[string]any
				b, _ := json.Marshal(ev.Fields)
				_ = json.Unmarshal(b, &got)
				if !reflect.DeepEqual(got, w.Fields) {
					t.Errorf("fields = %#v\nwant     %#v", got, w.Fields)
				}
				if s, ok := ev.Fields["status"]; ok {
					if _, isInt := s.(int); !isInt {
						t.Errorf("status is %T, want int", s)
					}
				}
				if !json.Valid(ev.Raw) {
					t.Errorf("Raw is not JSON: %q", ev.Raw)
				}
			}
		})
	}
}

// Mapping is deterministic.
func TestCorpusIsDeterministic(t *testing.T) {
	m := mapper(t)
	ins, _ := filepath.Glob("testdata/corpus/*.in.json")
	for _, in := range ins {
		doc, _ := os.ReadFile(in)
		a, ea := m.Map(doc)
		b, eb := m.Map(doc)
		if (ea == nil) != (eb == nil) || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: two runs differ", filepath.Base(in))
		}
	}
}

// The safety rule: a value the config did not ask for never reaches a field or Raw,
// whatever the record holds. Sentinels make a leak greppable.
func TestSecretsNeverReachFieldsOrRaw(t *testing.T) {
	const s1, s2, s3, s4 = "sentinel-bearer-1", "sentinel-subkey-2", "sentinel-body-3", "sentinel-cookie-4"
	rec := map[string]any{
		"client_ip": "198.51.100.7",
		"request": map[string]any{
			"method": "GET",
			"uri":    "/v1/example/items?subscription-key=" + s2,
			"headers": map[string]any{
				"user-agent":    "ExampleAgent/1.0",
				"authorization": "Bearer " + s1,
				"cookie":        "sid=" + s4,
			},
			"body": s3,
		},
		"response": map[string]any{"status": 200},
	}
	msg, _ := json.Marshal(rec)
	doc, _ := json.Marshal(map[string]any{"@timestamp": "2026-12-01T10:00:00Z", "message": string(msg)})
	ev, err := mapper(t).Map(doc)
	if err != nil {
		t.Fatal(err)
	}
	all := fmt.Sprint(ev.Fields) + string(ev.Raw)
	for _, s := range []string{s1, s2, s3, s4} {
		if strings.Contains(all, s) {
			t.Errorf("sentinel %q leaked into the event: %s", s, all)
		}
	}
	if ev.Fields["path"] != "/v1/example/items" || ev.Fields["user_agent"] != "ExampleAgent/1.0" {
		t.Errorf("the lifted fields are wrong: %v", ev.Fields)
	}
	if strings.Contains(string(ev.Raw), "authorization") || strings.Contains(string(ev.Raw), "cookie") {
		t.Errorf("Raw kept a member of the record: %s", ev.Raw)
	}
}

// A path through a credential member is refused when the config is built, so an operator
// cannot lift one by mistake.
func TestCredentialPathsAreRefused(t *testing.T) {
	for _, p := range []string{
		"request.headers.authorization", "request.headers.Cookie", "x.session.id", "access_token",
		"headers.x-api-key", "headers.x-apikey", "a.private", "client_secret", "user.password", "csrf", "jwt",
	} {
		_, err := New(Config{Fields: map[string]string{"marker": p}})
		if err == nil || !strings.Contains(err.Error(), "credential") {
			t.Errorf("path %q: err = %v, want a credential refusal", p, err)
		}
	}
}

func TestConfigRefusals(t *testing.T) {
	for name, c := range map[string]Config{
		"no fields":      {},
		"bad field name": {Fields: map[string]string{"Client-IP": "a"}},
		"empty path":     {Fields: map[string]string{"a": ""}},
		"empty segment":  {Fields: map[string]string{"a": "b..c"}},
		"too deep":       {Fields: map[string]string{"a": "1.2.3.4.5.6.7.8.9"}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig(map[string]any{"fields": map[string]any{"a": "b"}, "extra": 1}); err == nil {
		t.Error("an unknown key was accepted")
	}
}

func TestFieldsListsTheConfiguredNames(t *testing.T) {
	got := mapper(t).Fields()
	want := []string{"client_ip", "level", "log_message", "method", "path", "status", "user_agent"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Fields = %v, want %v", got, want)
	}
}

func FuzzMap(f *testing.F) {
	f.Add([]byte(`{"@timestamp":"2026-12-01T10:00:00Z","message":"{\"client_ip\":\"198.51.100.7\"}"}`))
	m := mapper(f)
	f.Fuzz(func(t *testing.T, doc []byte) {
		ev, err := m.Map(doc)
		if err != nil && !errors.Is(err, ErrUnparsable) && !errors.Is(err, ErrBadTime) {
			t.Fatalf("unexpected error kind: %v", err)
		}
		if err == nil && !json.Valid(ev.Raw) {
			t.Fatalf("Raw is not JSON: %q", ev.Raw)
		}
	})
}
