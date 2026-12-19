// Package criunwrap takes the log text out of a container-runtime line.
//
// A container runtime (containerd, CRI-O) writes each line of a container's output as
//
//	<RFC 3339 time> <stdout|stderr> <F|P> <text>
//
// and a log shipper that reads those files without removing the prefix hands the whole
// thing to Loki. The text is then often a JSON envelope of the application's own logger
// (`{"message":"type=\"LOGIN_ERROR\", ...","level":"WARN"}`) around the line a mapper
// reads. Unwrap removes the prefix and, when asked, the envelope. It is a pure function
// of its arguments: no I/O, no clock, no global state, standard library only.
//
// Rules, each of which answers a way this line can mislead:
//
//   - The prefix is removed only in its exact shape (a parsable time, stdout or stderr,
//     F or P, single spaces). Text that merely starts like one is returned unchanged, so a
//     line without a prefix passes through and nothing is guessed.
//   - A partial line (flag P) is a fragment of a longer line. Mapping it would put the
//     wrong value in a field, so it is unparsable, never passed on.
//   - The envelope field is read only when the text is a JSON object holding that member as
//     a string. Anything else is unparsable. Every other member of the envelope is dropped
//     and returned to nobody: it can hold request data a mapper was not asked to read.
//   - A text over MaxTextBytes is unparsable, never cut.
package criunwrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// MaxTextBytes bounds the text read (a line over it is unparsable).
const MaxTextBytes = 64 << 10

// ErrUnparsable marks a line that cannot be unwrapped. The caller counts it and goes on.
var ErrUnparsable = errors.New("criunwrap: line does not unwrap")

func unparsable(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrUnparsable, fmt.Sprintf(format, a...))
}

// StripPrefix removes a CRI prefix when the line starts with one in its exact shape. It
// reports whether it did. A partial line is an error.
func StripPrefix(line string) (string, bool, error) {
	i := strings.IndexByte(line, ' ')
	if i <= 0 {
		return line, false, nil
	}
	if _, err := time.Parse(time.RFC3339Nano, line[:i]); err != nil {
		return line, false, nil
	}
	rest := line[i+1:]
	var stream string
	switch {
	case strings.HasPrefix(rest, "stdout "):
		stream = "stdout "
	case strings.HasPrefix(rest, "stderr "):
		stream = "stderr "
	default:
		return line, false, nil
	}
	rest = rest[len(stream):]
	if len(rest) < 2 || rest[1] != ' ' || (rest[0] != 'F' && rest[0] != 'P') {
		return line, false, nil
	}
	if rest[0] == 'P' {
		return "", true, unparsable("partial line (flag P): a fragment is not mapped")
	}
	return rest[2:], true, nil
}

// Unwrap returns the text a mapper should read: line without its CRI prefix (if it has
// one) and, when envelopeField is not empty, the string member of that name of the JSON
// object that remains. With an empty envelopeField the text is returned as it is.
func Unwrap(line, envelopeField string) (string, error) {
	text, _, err := StripPrefix(line)
	if err != nil {
		return "", err
	}
	if len(text) > MaxTextBytes {
		return "", unparsable("text is %d bytes, limit %d", len(text), MaxTextBytes)
	}
	if envelopeField == "" {
		return text, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &obj); err != nil || obj == nil {
		return "", unparsable("text is not a JSON object")
	}
	raw, ok := obj[envelopeField]
	if !ok {
		return "", unparsable("envelope has no member %q", envelopeField)
	}
	var inner string
	if err := json.Unmarshal(raw, &inner); err != nil || string(bytes.TrimSpace(raw)) == "null" {
		return "", unparsable("envelope member %q is not text", envelopeField)
	}
	if len(inner) > MaxTextBytes {
		return "", unparsable("envelope member %q is %d bytes, limit %d", envelopeField, len(inner), MaxTextBytes)
	}
	return inner, nil
}
