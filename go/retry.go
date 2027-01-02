// retry.go -- ADR-142 PR 4. When the server says "not now" (429, or 503 with Retry-After), the
// client waits and sends the request again, a small fixed number of times, instead of failing
// the caller on a busy moment. The rules are those of the command-line client
// (cli/internal/apiclient/retry.go in keyorixhq/keyorix); keep the two in step.
//
// What is repeated is decided by what the server promised, never by hope:
//   - 429 was refused before any work: any method is repeated.
//   - 503 on GET/HEAD/OPTIONS is repeated (a read changes nothing), except the answer that
//     says a mutation was partly applied.
//   - 503 on a request that changes something is repeated only for the admission refusal
//     (`error: Overloaded`, ADR-142), which the server writes before any handler runs.
//     storage_unavailable is NOT among them: the server also answers it when a commit's
//     outcome is unknown, with the same text, so the change may have landed. Nor is
//     audit_unavailable, the partly-applied answer, or anything unknown.
//   - login, MFA, password and other credential calls are never repeated, whatever the answer.
//
// Waiting is bounded (at most 3 retries, one wait of at most 20 s, 30 s in all), honours
// Retry-After as a minimum (seconds or an HTTP date) plus up to 25 % jitter, and ends at once
// when the request's context ends. The final answer, when retries run out or the server asks
// for more than the bounds allow, is returned as any other answer. WithoutRetry switches it off.
package keyorix

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	// retryMaxRetries is how many times a request is sent again after the first answer.
	retryMaxRetries = 3
	// retryMaxWait bounds one wait: a server asking for longer is not waited for.
	retryMaxWait = 20 * time.Second
	// retryMaxTotal bounds all waits of one request together.
	retryMaxTotal = 30 * time.Second
	// retryMinWait is used when the server names no usable wait (429 without Retry-After) and
	// when it names zero, so a retry never becomes a hot loop.
	retryMinWait = time.Second
	// retryPeekBytes bounds how much of a 503 body is read to learn whether it is safe to repeat.
	retryPeekBytes = 16 << 10

	// codeOverloaded is the `error` of the admission refusal: 503 with Retry-After, written
	// before any handler runs.
	codeOverloaded = "Overloaded"
)

// WithoutRetry switches off the wait-and-retry on 429 and 503: every request is sent once and
// the first answer is returned.
func WithoutRetry() Option {
	return func(c *Client) { c.noRetry = true }
}

// retrySleep waits d or until ctx ends; it returns ctx's error in the second case.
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

// retryJitter returns d plus up to a quarter of d, so many clients released by the same
// Retry-After do not come back in the same instant. It never returns less than d.
var retryJitter = func(d time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:]) // never fails since Go 1.24; on a failure the jitter is simply zero
	return d + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(int64(d)/4+1))
}

// do sends req with the client's http.Client and repeats it as the file comment describes.
func (c *Client) do(req *http.Request) (*http.Response, error) {
	if c.noRetry || !requestMayBeRepeated(req) {
		return c.httpClient.Do(req)
	}
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		resp, err := c.httpClient.Do(req)
		if err != nil || resp == nil {
			return resp, err
		}
		if attempt >= retryMaxRetries || !answerMayBeRepeated(req, resp) {
			return resp, nil
		}
		wait, ok := retryDelay(resp.Header, resp.StatusCode, attempt, time.Now())
		if !ok || wait > retryMaxWait || waited+wait > retryMaxTotal {
			return resp, nil
		}
		next, err := rewind(req)
		if err != nil {
			return resp, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, retryPeekBytes)) // let the connection be reused
		_ = resp.Body.Close()
		if err := retrySleep(req.Context(), wait); err != nil {
			return nil, err
		}
		waited += wait
		req = next
	}
}

// rewind returns a fresh copy of req for another send, with a new body when it has one.
func rewind(req *http.Request) (*http.Request, error) {
	next := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return next, nil
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	next.Body = body
	return next, nil
}

// requestMayBeRepeated says whether req may ever be sent twice: never a credential call, and
// never a body that cannot be replayed.
func requestMayBeRepeated(req *http.Request) bool {
	if req.URL == nil {
		return false
	}
	if req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		return false
	}
	p := strings.ToLower(req.URL.Path)
	if strings.Contains(p, "password") || strings.Contains(p, "mfa") || strings.Contains(p, "webauthn") ||
		strings.Contains(p, "passkey") || strings.Contains(p, "stepup") || strings.Contains(p, "recovery-code") {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		switch seg {
		case "login", "logout", "refresh", "setup", "sso", "oidc", "saml", "totp":
			return false
		}
	}
	// Anything else under /auth/ that changes state (tokens, sessions, impersonation) is a
	// credential call too; only reads of it are repeated.
	if strings.Contains(p, "/auth/") && !isSafeMethod(req.Method) {
		return false
	}
	return true
}

func isSafeMethod(m string) bool {
	switch m {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	return false
}

// answerMayBeRepeated applies the rules of the file comment to one answer. For a 503 it reads
// at most retryPeekBytes of the body and puts the bytes back, so the caller still sees it all.
func answerMayBeRepeated(req *http.Request, resp *http.Response) bool {
	switch resp.StatusCode {
	case http.StatusTooManyRequests:
		return true
	case http.StatusServiceUnavailable:
		if resp.Header.Get("Retry-After") == "" {
			return false
		}
	default:
		return false
	}
	code := peekErrorCode(resp)
	if code == "MutationPartiallyApplied" {
		return false
	}
	if isSafeMethod(req.Method) {
		return true
	}
	// storage_unavailable is deliberately absent: for a mutation it can mean "commit outcome
	// unknown", and a replay could duplicate a grant or turn an applied delete into a 404.
	return code == codeOverloaded
}

// peekErrorCode returns the `error` field of a JSON error body, "" for anything else, and
// leaves resp.Body readable from the start.
func peekErrorCode(resp *http.Response) string {
	if resp.Body == nil {
		return ""
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, retryPeekBytes))
	resp.Body = &replayBody{Reader: io.MultiReader(bytes.NewReader(head), resp.Body), closer: resp.Body}
	var b struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(head, &b) != nil {
		return ""
	}
	return b.Error
}

type replayBody struct {
	io.Reader
	closer io.Closer
}

func (r *replayBody) Close() error { return r.closer.Close() }

// retryDelay is how long to wait before retry attempt+1. ok is false when the answer names no
// usable wait and the status is one that requires it (503). Retry-After is a minimum; jitter
// only adds. A 429 without a usable header waits retryMinWait, doubling per attempt. A wait
// over retryMaxWait is returned as it is, so the caller refuses it.
func retryDelay(h http.Header, status, attempt int, now time.Time) (time.Duration, bool) {
	d, named := parseRetryAfter(h.Get("Retry-After"), now)
	if !named {
		if status != http.StatusTooManyRequests {
			return 0, false
		}
		d = retryMinWait << attempt
	}
	if d < retryMinWait {
		d = retryMinWait
	}
	if d > retryMaxWait {
		return d, true
	}
	// Jitter must not turn an allowed wait into a refused one: the server asked for d, and
	// d <= retryMaxWait is within bounds, so the jittered value is clamped to the bound.
	return min(retryJitter(d), retryMaxWait), true
}

// parseRetryAfter reads delta-seconds (1 to 9 digits) or an HTTP date. Anything else is not
// a named wait. A date in the past is a named wait of zero.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if len(v) <= 9 && strings.Trim(v, "0123456789") == "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, false
		}
		return time.Duration(n) * time.Second, true
	}
	at, err := http.ParseTime(v)
	if err != nil {
		return 0, false
	}
	if d := at.Sub(now); d > 0 {
		return d, true
	}
	return 0, true
}
