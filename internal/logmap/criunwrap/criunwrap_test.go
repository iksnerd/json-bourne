package criunwrap

import (
	"errors"
	"strings"
	"testing"
)

const ts = "2026-12-01T10:00:00.123456789Z"

func TestStripPrefix(t *testing.T) {
	for name, c := range map[string]struct {
		in       string
		want     string
		stripped bool
	}{
		"stdout full":          {ts + " stdout F hello world", "hello world", true},
		"stderr full":          {ts + " stderr F x", "x", true},
		"offset time":          {"2026-12-01T12:00:00+02:00 stdout F x", "x", true},
		"no prefix":            {"203.0.113.7 - - [x] \"GET / HTTP/1.1\" 200", "203.0.113.7 - - [x] \"GET / HTTP/1.1\" 200", false},
		"time but no stream":   {ts + " hello F x", ts + " hello F x", false},
		"unknown flag":         {ts + " stdout X x", ts + " stdout X x", false},
		"two spaces":           {ts + "  stdout F x", ts + "  stdout F x", false},
		"not a time":           {"yesterday stdout F x", "yesterday stdout F x", false},
		"empty":                {"", "", false},
		"prefix only is empty": {ts + " stdout F ", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			got, stripped, err := StripPrefix(c.in)
			if err != nil || got != c.want || stripped != c.stripped {
				t.Fatalf("got (%q, %v, %v), want (%q, %v)", got, stripped, err, c.want, c.stripped)
			}
		})
	}
}

func TestPartialLineIsUnparsableNotPassedOn(t *testing.T) {
	_, err := Unwrap(ts+" stdout P half a line", "")
	if !errors.Is(err, ErrUnparsable) {
		t.Fatalf("err = %v, want ErrUnparsable", err)
	}
}

func TestUnwrapEnvelope(t *testing.T) {
	inner := `type="LOGIN_ERROR", clientId="c1"`
	env := `{"level":"WARN","message":"type=\"LOGIN_ERROR\", clientId=\"c1\"","secret_member":"envelope-only-value"}`
	got, err := Unwrap(ts+" stdout F "+env, "message")
	if err != nil || got != inner {
		t.Fatalf("got (%q, %v), want %q", got, err, inner)
	}
	// Without the prefix the envelope still unwraps.
	if got, err := Unwrap(env, "message"); err != nil || got != inner {
		t.Fatalf("no prefix: got (%q, %v)", got, err)
	}
	// With no envelope_field, only the prefix goes and the text is returned as it is.
	if got, err := Unwrap(ts+" stdout F "+env, ""); err != nil || got != env {
		t.Fatalf("no envelope: got (%q, %v)", got, err)
	}
}

func TestUnwrapRefusals(t *testing.T) {
	for name, c := range map[string]struct{ in, field string }{
		"not json":              {ts + " stdout F type=LOGIN_ERROR", "message"},
		"json but an array":     {`["message"]`, "message"},
		"member missing":        {`{"msg":"x"}`, "message"},
		"member not text":       {`{"message":{"a":1}}`, "message"},
		"member is null":        {`{"message":null}`, "message"},
		"text over the limit":   {strings.Repeat("a", MaxTextBytes+1), ""},
		"member over the limit": {`{"message":"` + strings.Repeat("a", MaxTextBytes+1) + `"}`, "message"},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Unwrap(c.in, c.field); !errors.Is(err, ErrUnparsable) || got != "" {
				t.Fatalf("got (%q, %v), want ErrUnparsable", got, err)
			}
		})
	}
	// The limit is exact: MaxTextBytes is accepted.
	if _, err := Unwrap(strings.Repeat("a", MaxTextBytes), ""); err != nil {
		t.Fatalf("text of exactly the limit refused: %v", err)
	}
}

func FuzzUnwrap(f *testing.F) {
	f.Add(ts+" stdout F {\"message\":\"x\"}", "message")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, line, field string) {
		got, err := Unwrap(line, field)
		if err != nil && !errors.Is(err, ErrUnparsable) {
			t.Fatalf("error that is not ErrUnparsable: %v", err)
		}
		if err == nil && len(got) > MaxTextBytes {
			t.Fatalf("returned %d bytes", len(got))
		}
	})
}
