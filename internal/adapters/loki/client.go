// Package loki is a read-only core.Source backed by Loki's query_range endpoint, reached
// directly or through the data source proxy of a Grafana. It sends one kind of request,
// GET <url>/loki/api/v1/query_range, and nothing else, ever.
package loki

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

const (
	// QueryPath is the only route this client uses, appended to the base url.
	QueryPath = "/loki/api/v1/query_range"
	// MaxPageSize is Loki's default max_entries_limit_per_query. A server with a lower cap
	// answers 400, which is reported as unavailable, never as an empty window.
	MaxPageSize = 5000
	// maxBody bounds one response. A longer one is an error, not a truncated parse.
	maxBody = 64 << 20
)

// proxyUID finds the data source UID in a Grafana proxy base url.
var proxyUID = regexp.MustCompile(`/api/datasources/proxy/uid/([^/]*)`)

// uidPattern is what a data source UID may look like.
var uidPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// DatasourceUID returns the data source UID a base url names through the Grafana proxy
// path. ok is false when the url names none (a Loki root). A url that names the proxy
// path with a UID that does not look like one, or names it twice, is an error.
func DatasourceUID(rawURL string) (uid string, ok bool, err error) {
	u, perr := url.Parse(rawURL)
	if perr != nil {
		return "", false, errors.New("url is not a valid URL")
	}
	p := u.EscapedPath()
	if strings.Contains(p, "%") || strings.Contains(p, "..") {
		return "", false, errors.New("url path must not contain escapes or '..'")
	}
	m := proxyUID.FindAllStringSubmatch(p, -1)
	if len(m) == 0 {
		if strings.Contains(p, "/datasources/") {
			return "", false, errors.New("url names a data source path that is not /api/datasources/proxy/uid/<uid>")
		}
		return "", false, nil
	}
	if len(m) > 1 || !uidPattern.MatchString(m[0][1]) {
		return "", false, errors.New("url must name exactly one data source UID of letters, digits, _ and -")
	}
	return m[0][1], true, nil
}

// Client talks to one Loki, or one Grafana data source proxy, and sends GET only.
type Client struct {
	URL    string
	token  string // unexported and redacted by String/GoString, so %+v never prints it
	tenant string
	// allow lists the data source UIDs a url may name. A url that names a UID outside it
	// is refused before any request is sent.
	allow []string
	HTTP  *http.Client
}

// New builds a client. Grafana and Loki are internal and reached directly, so a proxy
// variable in the environment must not move them. A redirect is never followed: Go
// forwards Authorization to the same host whatever the scheme, so an https-to-http
// redirect would send the token in the clear; the 3xx then fails the status check.
func New(rawURL, token, tenant string, allow []string) *Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	return &Client{
		URL:    strings.TrimRight(rawURL, "/"),
		token:  token,
		tenant: tenant,
		allow:  allow,
		HTTP: &http.Client{
			Timeout:       120 * time.Second,
			Transport:     tr,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// check refuses, before any request, a url that is not https (plain http only to
// loopback), carries credentials, or names a data source outside the allowlist.
func (c *Client) check() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Host == "" {
		return errors.New("loki: url is not an absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("loki: url must carry no credentials, query or fragment")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return errors.New("loki: url must use https (http is allowed for loopback only)")
	}
	uid, ok, err := DatasourceUID(c.URL)
	if err != nil {
		return fmt.Errorf("loki: %w", err)
	}
	if ok {
		for _, a := range c.allow {
			if a == uid {
				return nil
			}
		}
		return fmt.Errorf("loki: data source %q is not in the allowed data source UIDs", uid)
	}
	if len(c.allow) > 0 {
		return errors.New("loki: datasource_uids is set but the url names no data source")
	}
	return nil
}

// entry is one log line with the labels of its stream.
type entry struct {
	Labels map[string]string
	TS     int64 // nanoseconds since the epoch
	Line   string
}

// queryRange sends one GET and returns the entries of every stream, unsorted. Any
// failure is an error wrapping core.ErrSourceUnavailable; a result is never invented.
func (c *Client) queryRange(ctx context.Context, logql string, startNs, endNs int64, limit int) ([]entry, error) {
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%w: %v", core.ErrSourceUnavailable, err)
	}
	q := url.Values{}
	q.Set("query", logql)
	q.Set("start", strconv.FormatInt(startNs, 10))
	q.Set("end", strconv.FormatInt(endNs, 10))
	q.Set("limit", strconv.Itoa(limit))
	q.Set("direction", "forward")
	// http.MethodGet is the only method in this package; there is no parameter to change it.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.URL+QueryPath+"?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("%w: loki: cannot build the request", core.ErrSourceUnavailable)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if c.tenant != "" {
		req.Header.Set("X-Scope-OrgID", c.tenant)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, cerr
		}
		// The token travels in a header and the url carries no credential, so the
		// url.Error is safe to wrap; it holds the request URL, which is the operator's own.
		return nil, fmt.Errorf("%w: loki request: %w", core.ErrSourceUnavailable, err)
	}
	defer resp.Body.Close()
	// The body is deliberately never echoed: a proxy may reflect request headers.
	switch {
	case resp.StatusCode == http.StatusBadRequest:
		return nil, fmt.Errorf("%w: loki refused the request (HTTP 400); check page_size and selector", core.ErrSourceUnavailable)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, fmt.Errorf("%w: loki answered a redirect (HTTP %d), which is not followed", core.ErrSourceUnavailable, resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("%w: loki returned HTTP %d", core.ErrSourceUnavailable, resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		return nil, fmt.Errorf("%w: loki returned a reply that is not JSON (a login page or a gateway in front of it?)", core.ErrSourceUnavailable)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read loki response: %w", core.ErrSourceUnavailable, err)
	}
	if len(raw) > maxBody {
		return nil, fmt.Errorf("%w: loki response is over %d bytes; lower page_size", core.ErrSourceUnavailable, maxBody)
	}
	return decode(raw)
}

func decode(raw []byte) ([]entry, error) {
	var body struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Stream map[string]string   `json:"stream"`
				Values [][]json.RawMessage `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("%w: loki reply is not the query_range shape", core.ErrSourceUnavailable)
	}
	if body.Status != "success" || body.Data.ResultType != "streams" {
		return nil, fmt.Errorf("%w: loki reply is not a successful streams result (resultType %q)", core.ErrSourceUnavailable, body.Data.ResultType)
	}
	var out []entry
	for _, s := range body.Data.Result {
		for _, v := range s.Values {
			// [ "<ns>", "<line>" ] and, on Loki 3, a third element of structured metadata.
			if len(v) < 2 || len(v) > 3 {
				return nil, fmt.Errorf("%w: loki entry is not [timestamp, line]", core.ErrSourceUnavailable)
			}
			var tsText, line string
			if json.Unmarshal(v[0], &tsText) != nil || json.Unmarshal(v[1], &line) != nil {
				return nil, fmt.Errorf("%w: loki entry is not [timestamp, line]", core.ErrSourceUnavailable)
			}
			ts, err := strconv.ParseInt(tsText, 10, 64)
			if err != nil || ts < 0 {
				return nil, fmt.Errorf("%w: loki entry timestamp is not a nanosecond integer", core.ErrSourceUnavailable)
			}
			out = append(out, entry{Labels: s.Stream, TS: ts, Line: line})
		}
	}
	return out, nil
}

// String and GoString redact the credential: a Client reaches logs through %v and %+v.
func (c Client) String() string   { return "loki.Client{URL:" + c.URL + ", token:<redacted>}" }
func (c Client) GoString() string { return c.String() }
