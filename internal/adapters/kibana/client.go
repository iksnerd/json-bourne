// Package kibana is a read-only core.Source backed by the Elasticsearch search
// endpoint proxied by Kibana. Only POST /internal/search/es — no writes, ever.
package kibana

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

const (
	// SearchPath is the only Kibana route this client uses. /api/console/proxy
	// can 404 on some Kibana versions; /internal/search/es is what the Kibana UI itself calls.
	SearchPath = "/internal/search/es"
	// MaxWindow caps how many docs we ask for per call. Keep it modest; ES happily
	// returns 10k but the JSON blows up memory and the result is unusable in a terminal.
	MaxWindow = 2000
)

// retryDelays is the wait before each retry of a request that got no answer, so
// a search makes len(retryDelays)+1 attempts. A package variable, with the two
// seams below, so a test does not sleep.
var retryDelays = []time.Duration{250 * time.Millisecond, time.Second}

// retrySleep waits d or until ctx ends, and returns the ctx error in that case.
var retrySleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// retryNotice leaves a trace when a request needed a retry, because the retry
// hides a cause nobody has found yet. It carries the kind of failure and the
// attempt count, never the URL, the key or a body.
var retryNotice = func(msg string) { fmt.Fprintln(os.Stderr, msg) }

// noAnswer reports whether err from http.Client.Do means the request got no
// answer from Kibana, so repeating the read-only search is safe: the connection
// was refused or reset, or it closed before a response header arrived (EOF).
// Not retried: a caller's cancel or deadline (checked before this), a client
// timeout (a slow query; retrying would multiply the load), a TLS or DNS
// failure (configuration, not a blip), and anything after a response started.
func noAnswer(err error) (kind string, ok bool) {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused", true
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset", true
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return "connection closed before a response", true
	}
	return "", false
}

// Client talks to one Kibana instance.
type Client struct {
	URL  string
	key  string // unexported, and redacted by String/GoString, so %+v of a Client never prints it
	HTTP *http.Client
}

// New builds a client with sane timeouts.
func New(url, key string) *Client {
	return &Client{
		URL:  url,
		key:  key,
		HTTP: &http.Client{Timeout: 120 * time.Second},
	}
}

// hit is one returned document. Source is left raw so callers can pull fields
// without us guessing the schema.
type hit struct {
	Index  string
	ID     string
	Source map[string]any
}

// response is the useful subset of an ES search reply.
type response struct {
	Total int64 // index-wide match count, NOT the number of Hits fetched
	Hits  []hit
	Aggs  map[string]any
	// LastSort is the sort cursor of the final hit, for search_after paging.
	// Offset paging (from/size) cannot pass index.max_result_window (10k).
	LastSort []any
}

// search runs a query body against one or more indexes.
//
// The body is passed through untouched — this is deliberate. Every query the team
// has ever needed is an ES DSL fragment; abstracting it away would only mean
// re-discovering the syntax later.
//
// A refused or reset connection is retried (see noAnswer and retryDelays); an HTTP
// status, a decode error and a client timeout are not.
func (c *Client) search(ctx context.Context, index string, body map[string]any) (*response, error) {
	payload, err := json.Marshal(map[string]any{
		"params": map[string]any{
			"index": index,
			"body":  body,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal query: %w", err)
	}

	var resp *http.Response
	attempts := 0
	for {
		attempts++
		resp, err = c.do(ctx, payload)
		if err == nil {
			break
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		var be buildError
		if errors.As(err, &be) {
			return nil, be.error // a malformed URL: not a Kibana outage, as before
		}
		kind, retry := noAnswer(err)
		if !retry || attempts > len(retryDelays) {
			if retry {
				// The key travels in a header, never in the URL, so the url.Error is safe to wrap.
				return nil, fmt.Errorf("%w: kibana request after %d attempts: %w", core.ErrSourceUnavailable, attempts, err)
			}
			return nil, fmt.Errorf("%w: kibana request: %w", core.ErrSourceUnavailable, err)
		}
		retryNotice(fmt.Sprintf("kibana: %s, retrying (attempt %d of %d)", kind, attempts+1, len(retryDelays)+1))
		if err := retrySleep(ctx, retryDelays[attempts-1]); err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, fmt.Errorf("%w: read kibana response: %w", core.ErrSourceUnavailable, err)
	}
	if resp.StatusCode != http.StatusOK {
		// The body is deliberately not echoed: a proxy may reflect request headers.
		return nil, fmt.Errorf("%w: kibana returned HTTP %d", core.ErrSourceUnavailable, resp.StatusCode)
	}

	// Kibana wraps the ES reply in rawResponse; some versions return ES shape directly.
	var wrapper struct {
		RawResponse json.RawMessage `json:"rawResponse"`
	}
	esBody := raw
	if err := json.Unmarshal(raw, &wrapper); err == nil && len(wrapper.RawResponse) > 0 {
		esBody = wrapper.RawResponse
	}

	var es struct {
		Hits struct {
			Total json.RawMessage `json:"total"`
			Hits  []struct {
				Index  string         `json:"_index"`
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
				Sort   []any          `json:"sort"`
			} `json:"hits"`
		} `json:"hits"`
		Aggregations json.RawMessage `json:"aggregations"`
		TimedOut     bool            `json:"timed_out"`
		Shards       struct {
			Failed int `json:"failed"`
		} `json:"_shards"`
	}
	if err := json.Unmarshal(esBody, &es); err != nil {
		return nil, fmt.Errorf("decode kibana response: %w", err)
	}
	// A timed-out search or a failed shard returns what it had, as a normal 200. Counts
	// taken from it are low, so it is an error, never a result. Skipped shards are fine.
	// Neither the body nor the shard failure reasons are echoed.
	if es.TimedOut || es.Shards.Failed > 0 {
		return nil, fmt.Errorf("%w: kibana returned a partial response (timed out: %t, failed shards: %d)",
			core.ErrSourceUnavailable, es.TimedOut, es.Shards.Failed)
	}

	out := &response{}
	// Counts are decoded as exact integers (json.Number), never float64: a count that
	// is not a nonnegative int64 is a malformed reply, not a number to clamp.
	if len(es.Aggregations) > 0 {
		if err := decodeNumbers(es.Aggregations, &out.Aggs); err != nil {
			return nil, fmt.Errorf("decode kibana aggregations: %w", err)
		}
	}
	total, err := totalValue(es.Hits.Total)
	if err != nil {
		return nil, fmt.Errorf("kibana: malformed hits.total: %w", err)
	}
	out.Total = total
	for _, h := range es.Hits.Hits {
		out.Hits = append(out.Hits, hit{Index: h.Index, ID: h.ID, Source: h.Source})
		if len(h.Sort) > 0 {
			out.LastSort = h.Sort
		}
	}
	return out, nil
}

// buildError marks a request that could not be built, which no retry can fix.
type buildError struct{ error }

// do sends one attempt. The body is rebuilt each time, so a retry sends it whole.
func (c *Client) do(ctx context.Context, payload []byte) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URL+SearchPath, bytes.NewReader(payload))
	if err != nil {
		return nil, buildError{err}
	}
	// The four headers below are what Kibana's internal API requires. Missing any
	// one of them returns 400/401 with a misleading message.
	req.Header.Set("Authorization", "ApiKey "+c.key)
	req.Header.Set("kbn-xsrf", "true")
	req.Header.Set("x-elastic-internal-origin", "Kibana")
	req.Header.Set("Content-Type", "application/json")
	return c.HTTP.Do(req)
}

// decodeNumbers decodes raw into v keeping every number as a json.Number.
func decodeNumbers(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}

// parseCount reads a count: a JSON integer from 0 to math.MaxInt64. 1.5, 1e2, a
// negative, a string and a value over int64 are errors; nothing is clamped.
func parseCount(v any) (int64, error) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("count %v is not a number", v)
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("count %q is not a nonnegative integer within int64", n.String())
	}
	if i < 0 {
		return 0, fmt.Errorf("count %d is negative", i)
	}
	return i, nil
}

// totalValue handles both the modern {"value":N} form and the legacy bare number. An
// absent total (track_total_hits false) is 0; a present one that is not a valid count
// is an error.
func totalValue(raw json.RawMessage) (int64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, nil
	}
	var v any
	if err := decodeNumbers(raw, &v); err != nil {
		return 0, err
	}
	if m, ok := v.(map[string]any); ok {
		val, present := m["value"]
		if !present {
			return 0, nil
		}
		return parseCount(val)
	}
	return parseCount(v)
}

// String and GoString redact the credential: a Client reaches logs through %v and %+v.
func (c Client) String() string   { return "kibana.Client{URL:" + c.URL + ", key:<redacted>}" }
func (c Client) GoString() string { return c.String() }
