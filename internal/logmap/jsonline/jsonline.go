// Package jsonline maps one JSON-per-line log record to one core.Event by lifting
// named paths into event fields.
//
// It is a pure function of the document bytes and a Config: no I/O, no clock, no global
// state, standard library, internal/core and the credential-name list of
// internal/logmap/requestdump only.
//
// The document is a log record with an RFC 3339 "@timestamp" (the time the log store gave
// the line) and a "message" that holds one JSON object, the application's own record
// (an API gateway access log, an ECS line of a .NET service).
//
// Rules, each of which answers a way this log can mislead or leak:
//
//   - Only what the Config names is lifted. A path is a dotted path; each segment is an
//     object member. An ECS record that writes "log.level" as one flat member is found too.
//     Every other member of the record, headers included, stays out of the event.
//   - A path with a credential-bearing segment (auth, cookie, token, secret, password,
//     session, api-key, ... the list of requestdump.Denied) is refused when the Config is
//     built, whatever the operator writes.
//   - What the event keeps in Raw is the time and the lifted fields, not the record. A
//     record can carry a secret in any member (an authorization header, a subscription
//     key in a URL query) and a name list cannot find a secret in a free text value, so
//     nothing outside the lifted fields is stored.
//   - Fields with a meaning are typed, never guessed: client_ip (an address, canonical
//     form), status (an integer from 100 to 599, a JSON number or numeric text), method
//     (upper-case letters), path and referer (query string and fragment removed: one-time
//     codes and keys travel there), user_agent (cut to MaxUserAgentBytes at a rune boundary).
//     A value of the wrong type or shape is omitted; the event is kept and the field is
//     absent. Any other field takes a string, a number or a boolean, as text.
//   - A record that is not a JSON object, or in which none of the configured paths holds a
//     value, is unparsable and counted, so a selector that matches the wrong stream cannot
//     look like a quiet one. A record with some paths missing keeps the fields it has,
//     as the request_dump mapper does for a missing header.
//   - Input is hostile: sizes are bounded, parsing is linear, nothing panics.
package jsonline

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/iksnerd/json-bourne/internal/core"
	"github.com/iksnerd/json-bourne/internal/logmap/requestdump"
)

// Limits. A record over a limit is unparsable, never clipped (user_agent excepted, see the
// package comment). A single value over MaxValueBytes is omitted, not cut into a
// different value.
const (
	MaxDocBytes       = 256 << 10
	MaxMessageBytes   = 64 << 10
	MaxValueBytes     = 1024
	MaxUserAgentBytes = 512
	MaxFields         = 32
	MaxPathSegments   = 8
	MaxPathBytes      = 256
	MaxStatusBytes    = 3
)

var (
	// ErrUnparsable marks a record that is not what the Config reads. The caller counts it
	// and goes on.
	ErrUnparsable = errors.New("jsonline: document does not parse")
	// ErrBadTime marks a document with no usable @timestamp, a fault in the document set;
	// the caller stops.
	ErrBadTime = errors.New("jsonline: bad or missing @timestamp")
)

func unparsable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnparsable, fmt.Sprintf(format, a...))
}

// Config names the paths to lift: event field name to dotted path.
type Config struct {
	Fields map[string]string `json:"fields"`
}

// Mapper is a Config that has been checked.
type Mapper struct {
	fields map[string][]string // event field -> path segments
	names  []string            // sorted field names
}

func fieldOK(s string) bool {
	if s == "" || len(s) > 64 || s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// New checks c.
func New(c Config) (*Mapper, error) {
	if len(c.Fields) == 0 {
		return nil, errors.New("jsonline: mapper_config.fields is required: a map of event field to dotted path, for example {client_ip: client_ip, status: response.status}")
	}
	if len(c.Fields) > MaxFields {
		return nil, fmt.Errorf("jsonline: fields has %d entries, at most %d", len(c.Fields), MaxFields)
	}
	m := &Mapper{fields: map[string][]string{}}
	for f, p := range c.Fields {
		if !fieldOK(f) {
			return nil, fmt.Errorf("jsonline: field %q must match ^[a-z][a-z0-9_]{0,63}$", f)
		}
		if len(p) == 0 || len(p) > MaxPathBytes {
			return nil, fmt.Errorf("jsonline: fields.%s: the path must be 1 to %d bytes", f, MaxPathBytes)
		}
		segs := strings.Split(p, ".")
		if len(segs) > MaxPathSegments {
			return nil, fmt.Errorf("jsonline: fields.%s: the path has %d segments, at most %d", f, len(segs), MaxPathSegments)
		}
		for _, s := range segs {
			if s == "" || !printable(s) {
				return nil, fmt.Errorf("jsonline: fields.%s: %q is not a path (empty segment or control character)", f, p)
			}
			if requestdump.Denied(s) {
				return nil, fmt.Errorf("jsonline: fields.%s: segment %q looks like a credential or session member and is never lifted", f, s)
			}
		}
		m.fields[f] = segs
		m.names = append(m.names, f)
	}
	sort.Strings(m.names)
	return m, nil
}

// Fields lists the event field names this mapper can emit.
func (m *Mapper) Fields() []string { return append([]string(nil), m.names...) }

// ParseConfig decodes a plain-data map (the YAML mapper_config) strictly: an unknown key
// is an error.
func ParseConfig(raw map[string]any) (Config, error) {
	var c Config
	if raw == nil {
		return c, nil
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return c, fmt.Errorf("jsonline: config is not plain data: %v", err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return Config{}, fmt.Errorf("jsonline: mapper_config: %v", err)
	}
	return c, nil
}

// Map turns the JSON bytes of one document into an event. Time is @timestamp; Fields are
// the lifted values; Raw is {"@timestamp":...,"fields":{...}}: see the package comment.
func (m *Mapper) Map(doc []byte) (core.Event, error) {
	if len(doc) > MaxDocBytes {
		return core.Event{}, unparsable("document is %d bytes, limit %d", len(doc), MaxDocBytes)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc, &obj); err != nil || obj == nil {
		return core.Event{}, unparsable("not a JSON object")
	}
	var ts string
	if len(obj["@timestamp"]) == 0 || json.Unmarshal(obj["@timestamp"], &ts) != nil {
		return core.Event{}, ErrBadTime
	}
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return core.Event{}, ErrBadTime
	}
	var msg string
	if len(obj["message"]) == 0 || json.Unmarshal(obj["message"], &msg) != nil {
		return core.Event{}, unparsable("no text field %q", "message")
	}
	if len(msg) > MaxMessageBytes {
		return core.Event{}, unparsable("message is %d bytes, limit %d", len(msg), MaxMessageBytes)
	}
	var rec map[string]any
	dec := json.NewDecoder(strings.NewReader(msg))
	dec.UseNumber()
	if err := dec.Decode(&rec); err != nil || rec == nil {
		return core.Event{}, unparsable("message is not one JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return core.Event{}, unparsable("message has text after the JSON object")
	}

	f := map[string]any{}
	present := 0
	for _, name := range m.names {
		v, ok := lookup(rec, m.fields[name])
		if !ok {
			continue
		}
		present++
		if val, ok := shape(name, v); ok {
			f[name] = val
		}
	}
	if present == 0 {
		return core.Event{}, unparsable("none of the %d configured paths holds a value", len(m.names))
	}
	rawF, _ := json.Marshal(f) // sorted keys; the values are strings and ints
	rawTS, _ := json.Marshal(ts)
	raw := append(append(append([]byte(`{"@timestamp":`), rawTS...), `,"fields":`...), rawF...)
	raw = append(raw, '}')
	return core.Event{Time: t, Fields: f, Raw: raw}, nil
}

// lookup finds the value at a dotted path. At each level the longest run of segments that
// is one member name wins ("log.level" flat, then log -> level), which reads an ECS record
// in either form.
func lookup(obj map[string]any, segs []string) (any, bool) {
	for n := len(segs); n >= 1; n-- {
		v, ok := obj[strings.Join(segs[:n], ".")]
		if !ok {
			continue
		}
		if n == len(segs) {
			return v, true
		}
		if sub, ok := v.(map[string]any); ok {
			if r, ok := lookup(sub, segs[n:]); ok {
				return r, true
			}
		}
	}
	return nil, false
}

// shape types one lifted value by the name of its field.
func shape(name string, v any) (any, bool) {
	switch name {
	case "status":
		var s string
		switch x := v.(type) {
		case json.Number:
			s = x.String()
		case string:
			s = strings.TrimSpace(x)
		default:
			return nil, false
		}
		if len(s) != MaxStatusBytes {
			return nil, false
		}
		n, err := strconv.Atoi(s)
		if err != nil || n < 100 || n > 599 {
			return nil, false
		}
		return n, true
	case "client_ip":
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			return nil, false
		}
		return ip.Unmap().String(), true
	case "method":
		s, ok := v.(string)
		if !ok || s == "" || len(s) > 16 {
			return nil, false
		}
		for i := 0; i < len(s); i++ {
			if s[i] < 'A' || s[i] > 'Z' {
				return nil, false
			}
		}
		return s, true
	case "path", "referer":
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		if i := strings.IndexAny(s, "?#"); i >= 0 {
			s = s[:i]
		}
		if s == "" || len(s) > 2048 || !printable(s) {
			return nil, false
		}
		return s, true
	case "user_agent":
		s, ok := v.(string)
		if !ok {
			return nil, false
		}
		s = strings.TrimSpace(s)
		if s == "" || !printable(s) {
			return nil, false
		}
		if len(s) > MaxUserAgentBytes {
			s = s[:MaxUserAgentBytes]
			for len(s) > 0 && !utf8.ValidString(s) {
				s = s[:len(s)-1]
			}
		}
		return s, true
	}
	var s string
	switch x := v.(type) {
	case string:
		s = x
	case json.Number:
		s = x.String()
	case bool:
		s = strconv.FormatBool(x)
	default:
		return nil, false // an object or a list is not a value to carry
	}
	if s == "" || len(s) > MaxValueBytes || !printableText(s) {
		return nil, false
	}
	return s, true
}

// printable reports whether s has no control character.
func printable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' || s[i] == 0x7f {
			return false
		}
	}
	return true
}

// printableText is printable that also allows a line break (a free-text message).
func printableText(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' || s[i] == 0x7f {
			return false
		}
	}
	return true
}
