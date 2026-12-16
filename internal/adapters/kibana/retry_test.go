package kibana

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/iksnerd/json-bourne/internal/core"
)

// noWait replaces the retry seams: no sleeping, every wait recorded, every
// notice recorded. The originals come back at the end of the test.
func noWait(t *testing.T) (waits *[]time.Duration, notices *[]string) {
	t.Helper()
	oldSleep, oldNotice := retrySleep, retryNotice
	var w []time.Duration
	var n []string
	retrySleep = func(ctx context.Context, d time.Duration) error {
		w = append(w, d)
		return ctx.Err()
	}
	retryNotice = func(m string) { n = append(n, m) }
	t.Cleanup(func() { retrySleep, retryNotice = oldSleep, oldNotice })
	return &w, &n
}

// refusal is the error net/http hands back for a refused dial, minus the url.Error
// wrapper that http.Client.Do adds itself.
func refusal() error {
	return &net.OpError{Op: "dial", Net: "tcp", Err: &os.SyscallError{Syscall: "connect", Err: syscall.ECONNREFUSED}}
}

type scripted struct {
	calls atomic.Int32
	fail  func(n int) (*http.Response, error) // n is 1-based; nil result means answer normally
	ok    []byte
}

func (s *scripted) RoundTrip(r *http.Request) (*http.Response, error) {
	n := int(s.calls.Add(1))
	if s.fail != nil {
		if resp, err := s.fail(n); resp != nil || err != nil {
			return resp, err
		}
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(s.ok))), Header: http.Header{}, Request: r}, nil
}

func scriptedClient(rt *scripted) *Client {
	c := New("http://kibana.invalid", testKey)
	c.HTTP = &http.Client{Transport: rt}
	return c
}

func status(code int) (*http.Response, error) {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("denied " + testKey)), Header: http.Header{}}, nil
}

func TestTransientRefusalRecovers(t *testing.T) {
	for _, failures := range []int{1, 2} {
		waits, notices := noWait(t)
		rt := &scripted{ok: fixture(t, "page1.json"), fail: func(n int) (*http.Response, error) {
			if n <= failures {
				return nil, refusal()
			}
			return nil, nil
		}}
		resp, err := scriptedClient(rt).search(context.Background(), "logs-example", map[string]any{})
		if err != nil {
			t.Fatalf("%d refusals: err = %v, want a clean result", failures, err)
		}
		if len(resp.Hits) == 0 {
			t.Fatalf("%d refusals: no hits in the recovered result", failures)
		}
		if got := int(rt.calls.Load()); got != failures+1 {
			t.Errorf("%d refusals: %d requests, want %d", failures, got, failures+1)
		}
		if len(*waits) != failures || (*waits)[0] != 250*time.Millisecond {
			t.Errorf("%d refusals: waits = %v", failures, *waits)
		}
		if len(*notices) != failures || !strings.Contains((*notices)[0], "connection refused") {
			t.Errorf("%d refusals: notices = %v", failures, *notices)
		}
	}
}

func TestResetAndEOFAreRetried(t *testing.T) {
	for name, cause := range map[string]error{
		"reset": &net.OpError{Op: "read", Err: &os.SyscallError{Syscall: "read", Err: syscall.ECONNRESET}},
		"eof":   io.EOF,
		"ueof":  io.ErrUnexpectedEOF,
	} {
		noWait(t)
		rt := &scripted{ok: fixture(t, "page1.json"), fail: func(n int) (*http.Response, error) {
			if n == 1 {
				return nil, cause
			}
			return nil, nil
		}}
		if _, err := scriptedClient(rt).search(context.Background(), "i", map[string]any{}); err != nil {
			t.Errorf("%s: err = %v", name, err)
		}
		if rt.calls.Load() != 2 {
			t.Errorf("%s: %d requests, want 2", name, rt.calls.Load())
		}
	}
}

func TestPersistentRefusalIsSourceUnavailableAfterAllAttempts(t *testing.T) {
	noWait(t)
	rt := &scripted{fail: func(int) (*http.Response, error) { return nil, refusal() }}
	_, err := scriptedClient(rt).search(context.Background(), "i", map[string]any{})
	if !errors.Is(err, core.ErrSourceUnavailable) {
		t.Fatalf("err = %v, want ErrSourceUnavailable", err)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("the cause is lost: %v", err)
	}
	if want := len(retryDelays) + 1; int(rt.calls.Load()) != want {
		t.Errorf("%d requests, want %d", rt.calls.Load(), want)
	}
	if !strings.Contains(err.Error(), "after 3 attempts") || strings.Contains(err.Error(), testKey) {
		t.Errorf("error text = %q", err)
	}
}

func TestNoAnswerOnlyIsRetried(t *testing.T) {
	cases := map[string]func(n int) (*http.Response, error){
		"http 500": func(int) (*http.Response, error) { return status(500) },
		"http 401": func(int) (*http.Response, error) { return status(401) },
		"decode": func(int) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("not json")), Header: http.Header{}}, nil
		},
		"other dial error": func(int) (*http.Response, error) {
			return nil, errors.New("x509: certificate signed by unknown authority")
		},
	}
	for name, fail := range cases {
		waits, _ := noWait(t)
		rt := &scripted{fail: fail}
		_, err := scriptedClient(rt).search(context.Background(), "i", map[string]any{})
		if err == nil {
			t.Fatalf("%s: want an error", name)
		}
		if rt.calls.Load() != 1 || len(*waits) != 0 {
			t.Errorf("%s: %d requests, waits %v; want one request and no wait", name, rt.calls.Load(), *waits)
		}
		if strings.Contains(err.Error(), testKey) {
			t.Errorf("%s: key leaked: %v", name, err)
		}
	}
}

func TestClientTimeoutIsNotRetried(t *testing.T) {
	waits, _ := noWait(t)
	rt := &scripted{fail: func(int) (*http.Response, error) { return nil, context.DeadlineExceeded }}
	_, err := scriptedClient(rt).search(context.Background(), "i", map[string]any{})
	if err == nil || rt.calls.Load() != 1 || len(*waits) != 0 {
		t.Errorf("err = %v, %d requests, waits %v", err, rt.calls.Load(), *waits)
	}
}

func TestCancelledContextStopsTheRetryLoop(t *testing.T) {
	// The real sleep, with a long delay: the test fails by timing out if the wait ignores ctx.
	oldDelays, oldNotice := retryDelays, retryNotice
	retryDelays = []time.Duration{time.Hour, time.Hour}
	retryNotice = func(string) {}
	t.Cleanup(func() { retryDelays, retryNotice = oldDelays, oldNotice })

	ctx, cancel := context.WithCancel(context.Background())
	rt := &scripted{fail: func(int) (*http.Response, error) {
		go func() { time.Sleep(20 * time.Millisecond); cancel() }()
		return nil, refusal()
	}}
	done := make(chan error, 1)
	go func() { _, err := scriptedClient(rt).search(ctx, "i", map[string]any{}); done <- err }()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) || errors.Is(err, core.ErrSourceUnavailable) {
			t.Errorf("err = %v, want the ctx error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the retry wait ignored the cancelled context")
	}
	if rt.calls.Load() != 1 {
		t.Errorf("%d requests after cancel, want 1", rt.calls.Load())
	}
}
