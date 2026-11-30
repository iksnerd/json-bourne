// Package plural writes a count and its noun so the two agree: "1 request",
// "2 requests", "0 requests". It is shared by the detectors' finding summaries and
// depends on the standard library alone.
package plural

import "strconv"

// Integer is any signed integer type a count is held in.
type Integer interface {
	~int | ~int8 | ~int16 | ~int32 | ~int64
}

// Count returns n followed by one when n is 1 and by many otherwise.
func Count[T Integer](n T, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(int64(n), 10) + " " + many
}
