package keyorix

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The real admission refusal (server/middleware admissionRefusedBody): 503 with the code
// Overloaded and Retry-After, written before any handler runs.
const overloadedBody = `{"success":false,"error":"Overloaded","message":"The service is temporarily busy. Please retry shortly.","code":503}` + "\n"

const (
	storageUnavailableBody = `{"success":false,"code":503,"error":"storage_unavailable","message":"storage temporarily unavailable, please retry"}`
	partiallyAppliedBody   = `{"success":false,"code":503,"error":"MutationPartiallyApplied","message":"x","details":{"retry_safe":false}}`
	projectOKBody          = `{"success":true,"data":{"id":7,"name":"p"}}`
	projectsOKBody         = `{"success":true,"data":{"projects":[{"id":7,"name":"p"}]}}`
)

type reply struct {
	status     int
	retryAfter string
	body       string
}

// scripted answers with the replies in order, then with the last one's success twin (200 and
// okBody), and records the body of every request it receives.
func scripted(t *testing.T, okBody string, replies ...reply) (*httptest.Server, *atomic.Int32, func() []string) {
	t.Helper()
	var n atomic.Int32
	var mu sync.Mutex
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		mu.Unlock()
		i := int(n.Add(1)) - 1
		if i >= len(replies) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, okBody)
			return
		}
		rp := replies[i]
		if rp.retryAfter != "" {
			w.Header().Set("Retry-After", rp.retryAfter)
		}
		w.WriteHeader(rp.status)
		_, _ = io.WriteString(w, rp.body)
	}))
	t.Cleanup(srv.Close)
	return srv, &n, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), bodies...)
	}
}

// fakeWaits records the waits instead of sleeping and adds no jitter.
func fakeWaits(t *testing.T) *[]time.Duration {
	t.Helper()
	oldSleep, oldJitter := retrySleep, retryJitter
	var got []time.Duration
	retrySleep = func(_ context.Context, d time.Duration) error { got = append(got, d); return nil }
	retryJitter = func(d time.Duration) time.Duration { return d }
	t.Cleanup(func() { retrySleep, retryJitter = oldSleep, oldJitter })
	return &got
}

func newClient(t *testing.T, srv *httptest.Server, opts ...Option) *Client {
	t.Helper()
	c, err := New(srv.URL, "test-token", opts...)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRetry429GETWaitsRetryAfterAndSucceeds(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "2", ""})
	waits := fakeWaits(t)
	ps, err := newClient(t, srv).ListProjects(context.Background())
	if err != nil || len(ps) != 1 || n.Load() != 2 {
		t.Fatalf("projects %v, err %v, %d requests; want 1 project after 2 requests", ps, err, n.Load())
	}
	if len(*waits) != 1 || (*waits)[0] != 2*time.Second {
		t.Fatalf("waits %v, want [2s] (Retry-After is the wait)", *waits)
	}
}

func TestRetry429IsRepeatedForAMutationWithTheSameBody(t *testing.T) {
	srv, n, bodies := scripted(t, projectOKBody, reply{429, "1", ""})
	fakeWaits(t)
	p, err := newClient(t, srv).CreateProject(context.Background(), "p", "d")
	if err != nil || p == nil || p.ID != 7 || n.Load() != 2 {
		t.Fatalf("project %v, err %v, %d requests; want the second answer after 2 requests", p, err, n.Load())
	}
	if got := bodies(); len(got) != 2 || got[0] == "" || got[0] != got[1] {
		t.Fatalf("request bodies %q: the retry must carry the same payload", got)
	}
}

func TestRetry429WithoutRetryAfterNeverBusyLoops(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "", ""}, reply{429, "0", ""})
	waits := fakeWaits(t)
	if _, err := newClient(t, srv).ListProjects(context.Background()); err != nil || n.Load() != 3 {
		t.Fatalf("err %v after %d requests, want success after 3", err, n.Load())
	}
	for _, w := range *waits {
		if w < time.Second {
			t.Fatalf("waits %v: a retry must wait at least 1s", *waits)
		}
	}
}

func TestRetryRetryAfterHTTPDate(t *testing.T) {
	at := time.Now().Add(5 * time.Second).UTC().Format(http.TimeFormat)
	srv, _, _ := scripted(t, projectsOKBody, reply{429, at, ""})
	waits := fakeWaits(t)
	if _, err := newClient(t, srv).ListProjects(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 1 || (*waits)[0] < 3*time.Second || (*waits)[0] > 6*time.Second {
		t.Fatalf("waits %v, want about 5s from the HTTP date", *waits)
	}
}

// TestRetry503Matrix is the case matrix: which 503 is repeated, per kind of request.
func TestRetry503Matrix(t *testing.T) {
	type call func(c *Client) error
	get := func(c *Client) error { _, err := c.ListProjects(context.Background()); return err }
	post := func(c *Client) error { _, err := c.CreateProject(context.Background(), "p", "d"); return err }
	del := func(c *Client) error { _, err := c.DeleteSecretByID(context.Background(), 5); return err }
	cases := []struct {
		name       string
		do         call
		retryAfter string
		body       string
		retried    bool
	}{
		{"GET plain 503 with Retry-After", get, "1", "", true},
		{"GET storage_unavailable", get, "1", storageUnavailableBody, true},
		{"GET Overloaded", get, "1", overloadedBody, true},
		{"GET 503 without Retry-After", get, "", "", false},
		{"GET partly applied is never repeated", get, "1", partiallyAppliedBody, false},
		{"POST Overloaded", post, "1", overloadedBody, true},
		{"DELETE Overloaded", del, "1", overloadedBody, true},
		{"POST Overloaded without Retry-After", post, "", overloadedBody, false},
		{"POST storage_unavailable (commit outcome may be unknown)", post, "1", storageUnavailableBody, false},
		{"DELETE storage_unavailable (commit outcome may be unknown)", del, "1", storageUnavailableBody, false},
		{"POST audit_unavailable", post, "1", auditUnavailableBody, false},
		{"POST partly applied", post, "1", partiallyAppliedBody, false},
		{"POST plain 503", post, "1", "", false},
		{"POST unknown 503 body", post, "1", "upstream unavailable", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, n, _ := scripted(t, projectOKBody, reply{503, tc.retryAfter, tc.body})
			fakeWaits(t)
			err := tc.do(newClient(t, srv))
			want := int32(1)
			if tc.retried {
				want = 2
			}
			if n.Load() != want {
				t.Fatalf("%d requests (err %v), want %d", n.Load(), err, want)
			}
			if !tc.retried {
				var api *APIError
				if !errors.As(err, &api) || api.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("a refused retry must return the 503 as an *APIError, got %v", err)
				}
			}
		})
	}
}

func TestRetryAuditUnavailableStaysTyped(t *testing.T) {
	srv, n, _ := scripted(t, projectOKBody, reply{503, "1", auditUnavailableBody})
	fakeWaits(t)
	_, err := newClient(t, srv).CreateProject(context.Background(), "p", "d")
	var ae *AuditUnavailableError
	if !errors.As(err, &ae) || n.Load() != 1 {
		t.Fatalf("err %v after %d requests, want *AuditUnavailableError after 1", err, n.Load())
	}
}

func TestRetryStopsAfterThreeRetriesAndReturnsTheLastAnswer(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody,
		reply{429, "1", ""}, reply{429, "1", ""}, reply{429, "1", ""}, reply{429, "1", ""}, reply{429, "1", ""})
	waits := fakeWaits(t)
	_, err := newClient(t, srv).ListProjects(context.Background())
	var api *APIError
	if !errors.As(err, &api) || api.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("err %v, want the last 429 as an *APIError", err)
	}
	if n.Load() != 4 || len(*waits) != 3 {
		t.Fatalf("%d requests, waits %v; want 4 requests (1 + 3 retries) and 3 waits", n.Load(), *waits)
	}
}

func TestRetryRefusesToWaitLongerThanOneWaitCap(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "21", ""})
	waits := fakeWaits(t)
	_, err := newClient(t, srv).ListProjects(context.Background())
	if err == nil || n.Load() != 1 || len(*waits) != 0 {
		t.Fatalf("err %v, %d requests, waits %v; want the 429 returned at once", err, n.Load(), *waits)
	}
}

func TestRetryWaitOfExactlyTheCapIsAllowed(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "20", ""})
	waits := fakeWaits(t)
	if _, err := newClient(t, srv).ListProjects(context.Background()); err != nil || n.Load() != 2 {
		t.Fatalf("err %v after %d requests, want success after 2", err, n.Load())
	}
	if len(*waits) != 1 || (*waits)[0] != 20*time.Second {
		t.Fatalf("waits %v, want [20s]", *waits)
	}
}

func TestRetryTotalWaitIsCapped(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "15", ""}, reply{429, "15", ""}, reply{429, "15", ""})
	waits := fakeWaits(t)
	_, err := newClient(t, srv).ListProjects(context.Background())
	if err == nil || n.Load() != 3 || len(*waits) != 2 {
		t.Fatalf("err %v, %d requests, waits %v; want 2 waits of 15s (30s in all), then the 429", err, n.Load(), *waits)
	}
}

func TestRetryJitterOnlyAddsUpToAQuarter(t *testing.T) {
	for range 200 {
		d := retryJitter(10 * time.Second)
		if d < 10*time.Second || d > 12500*time.Millisecond {
			t.Fatalf("jitter gave %s, want [10s, 12.5s]", d)
		}
	}
}

func TestRetryJitterNeverPushesAnAllowedWaitOverTheCap(t *testing.T) {
	old := retryJitter
	retryJitter = func(d time.Duration) time.Duration { return d + d/4 }
	t.Cleanup(func() { retryJitter = old })
	got, ok := retryDelay(http.Header{"Retry-After": {"20"}}, http.StatusTooManyRequests, 0, time.Now())
	if !ok || got != retryMaxWait {
		t.Fatalf("delay %s ok=%v, want %s (clamped)", got, ok, retryMaxWait)
	}
}

func TestRetrySleepEndsWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := retrySleep(ctx, time.Hour); !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Fatalf("sleep returned %v after %s, want context.Canceled at once", err, time.Since(start))
	}
}

func TestRetryWaitEndsWithTheContext(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "1", ""})
	ctx, cancel := context.WithCancel(context.Background())
	old := retrySleep
	retrySleep = func(ctx context.Context, _ time.Duration) error { cancel(); return ctx.Err() }
	t.Cleanup(func() { retrySleep = old })
	_, err := newClient(t, srv).ListProjects(ctx)
	if !errors.Is(err, context.Canceled) || n.Load() != 1 {
		t.Fatalf("err %v after %d requests, want context.Canceled after 1", err, n.Load())
	}
}

// Login and the second-factor call are credential calls: sent once, whatever the answer says.
func TestRetryNeverRepeatsLogin(t *testing.T) {
	for _, status := range []int{429, 503} {
		srv, n, _ := scripted(t, `{}`, reply{status, "1", overloadedBody})
		fakeWaits(t)
		if _, err := Login(context.Background(), srv.URL, "u", "p"); err == nil || n.Load() != 1 {
			t.Fatalf("status %d: err %v after %d requests, want an error after exactly 1", status, err, n.Load())
		}
	}
}

func TestRetrySwitchedOffByOption(t *testing.T) {
	srv, n, _ := scripted(t, projectsOKBody, reply{429, "1", ""})
	waits := fakeWaits(t)
	_, err := newClient(t, srv, WithoutRetry()).ListProjects(context.Background())
	if err == nil || n.Load() != 1 || len(*waits) != 0 {
		t.Fatalf("err %v, %d requests, waits %v; want the 429 returned at once", err, n.Load(), *waits)
	}
}
