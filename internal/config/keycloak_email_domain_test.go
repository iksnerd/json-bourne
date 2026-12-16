package config

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

// The keycloak mapper's derived email_domain is a domain, not an address: a keyed detector may
// group by it with no hash_keys, and the guard on personal fields is not weakened to allow it.
func TestEmailDomainIsNotAPersonalKeyFieldButEmailStillIs(t *testing.T) {
	for _, det := range []string{"behaviour", "newkey"} {
		body := behaviourOK
		if det == "newkey" {
			body = newkeyOK
		}
		domain := strings.Replace(body, "key_field: client_ip", "key_field: email_domain", 1)
		if _, err := Parse([]byte(kibanaHead + domain)); err != nil {
			t.Errorf("%s with key_field email_domain: %v", det, err)
		}
		email := strings.Replace(body, "key_field: client_ip", "key_field: email", 1)
		if _, err := Parse([]byte(kibanaHead + email)); err == nil || !strings.Contains(err.Error(), "hash_keys") {
			t.Errorf("%s with key_field email: err = %v, want a refusal that names hash_keys", det, err)
		}
	}
}

// YAML -> kibana source with the keycloak mapper -> behaviour keyed by email_domain. Three
// registrations on one domain fire; three on three domains, two on one domain, and three on a
// listed provider do not; no finding carries a local part. Everything is synthetic.
func TestKeycloakRegistrationsGroupedByEmailDomain(t *testing.T) {
	cur := core.Window{From: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC), To: time.Date(2026, 12, 16, 12, 10, 0, 0, time.UTC)}
	reg := func(addrs ...string) []string {
		var out []string
		for _, a := range addrs {
			out = append(out, fmt.Sprintf(`type="REGISTER", realmName="demo", clientId="web-app", ipAddress="203.0.113.9", email="%s", username="%s"`, a, a))
		}
		return out
	}
	run := func(t *testing.T, msgs []string) []core.Finding {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var hits []map[string]any
			for i, m := range msgs {
				at := cur.From.Add(time.Duration(i+1) * time.Second)
				hits = append(hits, map[string]any{"_index": "kc", "_id": fmt.Sprint(i),
					"_source": map[string]any{"@timestamp": at.Format(time.RFC3339), "message": m},
					"sort":    []any{at.UnixMilli()}})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"rawResponse": map[string]any{"hits": map[string]any{
				"total": map[string]any{"value": len(hits)}, "hits": hits}}})
		}))
		defer srv.Close()
		y := fmt.Sprintf(`
sources:
  - type: kibana
    name: kc
    url: %s
    api_key_env: JB_KIBANA_API_KEY
    index: keycloak-example-*
    mapper: keycloak
detectors:
  - type: behaviour
    name: kc-domain-burst
    sources: [kc]
    key_field: email_domain
    path_field: event_type
    ignore_keys: [mail.example]
    actions:
      - name: domain-burst
        class: rare
        min_events: 3
        min_events_per_key: 3
        min_severity: activity
        path_pattern: 'REGISTER'
`, srv.URL)
		f, err := Parse([]byte(y))
		if err != nil {
			t.Fatal(err)
		}
		rt, err := f.Build(envOf(map[string]string{"JB_KIBANA_API_KEY": secret}))
		if err != nil {
			t.Fatal(err)
		}
		src := rt.Sources[0]
		rd := readerOf(func(ctx context.Context, w core.Window) iter.Seq2[core.Event, error] { return src.Fetch(ctx, w) })
		empty := readerOf(func(ctx context.Context, w core.Window) iter.Seq2[core.Event, error] {
			return func(yield func(core.Event, error) bool) {}
		})
		fs, err := rt.Detectors[0].Detect(context.Background(), rd, empty, cur)
		if errors.Is(err, core.ErrNoRecords) {
			return nil // every event was ignored: nothing to report, and said so
		}
		if err != nil {
			t.Fatalf("Detect: %v", err)
		}
		return fs
	}

	fs := run(t, reg("zq-one@Burst.example.com", "zq-two@burst.example.com", "zq-three@burst.example.com"))
	if len(fs) != 1 {
		t.Fatalf("three registrations on one domain: %d findings %+v, want 1", len(fs), fs)
	}
	b, _ := json.Marshal(fs)
	if !strings.Contains(string(b), "burst.example.com") {
		t.Errorf("finding does not name the domain: %s", b)
	}
	if strings.Contains(string(b), "zq-") {
		t.Errorf("finding leaks a local part: %s", b)
	}
	for name, msgs := range map[string][]string{
		"three domains":    reg("zq-a@one.example.com", "zq-b@two.example.com", "zq-c@three.example.com"),
		"two on a domain":  reg("zq-a@burst.example.com", "zq-b@burst.example.com"),
		"listed provider":  reg("zq-a@mail.example", "zq-b@mail.example", "zq-c@mail.example"),
		"no address shape": reg("zq-a", "zq-b", "zq-c"),
	} {
		if fs := run(t, msgs); len(fs) != 0 {
			t.Errorf("%s: %d findings %+v, want none", name, len(fs), fs)
		}
	}
}
