// Package keyorix provides a Go client for the Keyorix secrets manager API.
//
// Quick start, for a machine identity token (the recommended credential for
// an unattended application — see the README):
//
//	client, err := keyorix.New("https://your-server:8443", "your-machine-token")
//	secret, err := client.GetSecretIn(ctx, "my-project", "production", "db-password")
//
// GetSecretIn/GetSecretByRef resolve and authorize in one round trip and
// need no project/environment-list permission. GetSecretScoped/
// ListSecretsScoped are the alternative when you already have (or want to
// cache) project/environment IDs rather than names.
package keyorix

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const authBearer = "Bearer "

// Client is a Keyorix API client.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	noRetry    bool // WithoutRetry: send every request once (see retry.go)

	// cacheMu guards projectCache/envCache. Populated lazily by
	// resolveProject/resolveEnvironment and never invalidated for the
	// lifetime of the Client — a project/environment rename mid-process is
	// expected to be rare enough that a fresh Client is the right way to
	// pick it up, not a cache-expiry policy.
	cacheMu      sync.RWMutex
	projectCache map[string]uint          // lowercased project name -> ID
	envCache     map[uint]map[string]uint // project ID -> lowercased environment name -> ID
}

// Secret represents a secret returned by the API.
type Secret struct {
	ID          uint      `json:"id"`
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	ProjectID   uint      `json:"project_id"`
	Environment string    `json:"environment_name"`
	CreatedAt   time.Time `json:"created_at"`
	// PurgeAt is the restore deadline of a soft-deleted secret (as listed by
	// ListDeletedSecrets): the instant before which the server will not
	// hard-delete it. nil for a live secret.
	PurgeAt *time.Time `json:"purge_at,omitempty"`
}

// Project represents a Keyorix project.
type Project struct {
	ID          uint      `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
}

// Environment represents an environment scoped to a project.
type Environment struct {
	ID        uint   `json:"id"`
	ProjectID uint   `json:"project_id"`
	Name      string `json:"name"`
}

// SecretValue contains the decrypted value of a secret.
type SecretValue struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// APIError represents a non-2xx response from the Keyorix server. Error()
// deliberately omits the raw response body: it's server-controlled content
// that this SDK's own README quick-start passes straight to log.Fatal(err),
// and an unconditional relay into that path is exactly how untrusted content
// ends up verbatim in application logs. Callers who need the body for their
// own (redacted) logging can read the Body field directly.
type APIError struct {
	StatusCode int
	Body       string
	// Code is the server's stable error code (the error envelope's "error"
	// field, e.g. "SecretSuspended"), or "" when the body carries none.
	Code string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("keyorix: server returned %d", e.StatusCode)
}

// AuthError indicates the server rejected the request as unauthenticated
// (HTTP 401) — a missing, expired, or invalid token. Unwraps to *APIError.
type AuthError struct{ *APIError }

func (e *AuthError) Error() string { return "keyorix: unauthorized — check your token" }
func (e *AuthError) Unwrap() error { return e.APIError }

// ForbiddenError indicates the server rejected the request as unauthorized
// for this token's permissions (HTTP 403). Unwraps to *APIError.
type ForbiddenError struct{ *APIError }

func (e *ForbiddenError) Error() string {
	if e.Code == CodeSecretAccessOutsideSchedule {
		return "keyorix: forbidden — the secret is outside its access schedule"
	}
	return "keyorix: forbidden — token lacks permission for this request"
}
func (e *ForbiddenError) Unwrap() error { return e.APIError }

// NotFoundError indicates the requested resource does not exist on the
// server (HTTP 404). Distinct from the client-side SecretNotFoundError,
// which is raised by name-based resolution before any such request is made.
// Unwraps to *APIError.
type NotFoundError struct{ *APIError }

func (e *NotFoundError) Error() string { return "keyorix: resource not found" }
func (e *NotFoundError) Unwrap() error { return e.APIError }

// Stable error codes the server sends when a secret's own state refuses a value
// read. A read outside the secret's access schedule is a 403 (ForbiddenError with
// this Code); the other three are a 409 (SecretUnavailableError).
const (
	CodeSecretAccessOutsideSchedule = "SecretAccessOutsideSchedule"
	CodeSecretExpired               = "SecretExpired"
	CodeSecretSuspended             = "SecretSuspended"
	CodeSecretMaxReadsExhausted     = "SecretMaxReadsExhausted"
)

// SecretUnavailableError indicates the token may read the secret but the
// secret's own state refuses the value read (HTTP 409): it has expired, is
// suspended, or has used up its max-reads budget. Code says which. Each is
// reversible by an operator. Unwraps to *APIError.
type SecretUnavailableError struct{ *APIError }

func (e *SecretUnavailableError) Error() string {
	switch e.Code {
	case CodeSecretExpired:
		return "keyorix: the secret has expired"
	case CodeSecretSuspended:
		return "keyorix: the secret is suspended"
	default:
		return "keyorix: the secret has reached its maximum number of reads"
	}
}
func (e *SecretUnavailableError) Unwrap() error { return e.APIError }

// CodeConflict is the stable error code the server sends with a 409 when a
// write collides with an existing resource (CreateSecret: the name is taken).
const CodeConflict = "ConflictError"

// SecretAlreadyExistsError is returned by CreateSecret when a live secret of
// that name already exists in the project+environment (HTTP 409, code
// ConflictError). It carries no secret value. Unwraps to *APIError.
type SecretAlreadyExistsError struct{ *APIError }

func (e *SecretAlreadyExistsError) Error() string {
	return "keyorix: a secret with this name already exists in the project and environment"
}
func (e *SecretAlreadyExistsError) Unwrap() error { return e.APIError }

// CodeAuditUnavailable is the stable error code the server sends with a 503 when
// a mutation was refused because its audit row could not be recorded.
const CodeAuditUnavailable = "audit_unavailable"

// AuditUnavailableError indicates the server refused a write (HTTP 503, code
// audit_unavailable) because the audit log could not take the row: nothing was
// changed, and the same request is safe to retry unchanged once the audit log is
// back. The server also sends a Retry-After header; this SDK does not surface
// it as a field, and never repeats this refusal itself. Unwraps to *APIError.
type AuditUnavailableError struct{ *APIError }

func (e *AuditUnavailableError) Error() string {
	return "keyorix: the audit log is unavailable, so the change was refused and nothing was changed — retry later"
}
func (e *AuditUnavailableError) Unwrap() error { return e.APIError }

// errorCode reads the error envelope's "error" field, or "".
func errorCode(body string) string {
	var env struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(body), &env) != nil {
		return ""
	}
	return env.Error
}

// errorForResponse maps a non-2xx HTTP status to a typed error: AuthError
// (401), ForbiddenError (403), NotFoundError (404), SecretUnavailableError (409
// with a secret-state code), AuditUnavailableError (503 audit_unavailable), or the generic APIError
// for anything else. Every request path returns through this so callers can
// rely on errors.As matching consistently, regardless of which method failed.
func errorForResponse(statusCode int, body string) error {
	base := &APIError{StatusCode: statusCode, Body: body, Code: errorCode(body)}
	switch statusCode {
	case http.StatusConflict:
		switch base.Code {
		case CodeSecretExpired, CodeSecretSuspended, CodeSecretMaxReadsExhausted:
			return &SecretUnavailableError{base}
		}
		return base
	case http.StatusUnauthorized:
		return &AuthError{base}
	case http.StatusForbidden:
		return &ForbiddenError{base}
	case http.StatusNotFound:
		return &NotFoundError{base}
	case http.StatusServiceUnavailable:
		if base.Code == CodeAuditUnavailable {
			return &AuditUnavailableError{base}
		}
		return base
	default:
		return base
	}
}

// SecretNotFoundError is returned by GetSecretScoped when no secret in the
// given project+environment scope has the requested name.
type SecretNotFoundError struct {
	Name        string
	ProjectRef  ProjectRef
	Environment EnvironmentRef
}

func (e *SecretNotFoundError) Error() string {
	return fmt.Sprintf("keyorix: secret %q not found in project %s, environment %s", e.Name, e.ProjectRef, e.Environment)
}

// AmbiguousSecretError is returned by GetSecretScoped when more than one
// secret in the given project+environment scope has the requested name.
// GetSecretScoped never guesses which one was meant — IDs lists every match
// so the caller can disambiguate (e.g. via ListSecretsScoped).
type AmbiguousSecretError struct {
	Name        string
	ProjectRef  ProjectRef
	Environment EnvironmentRef
	IDs         []uint
}

func (e *AmbiguousSecretError) Error() string {
	return fmt.Sprintf("keyorix: secret %q is ambiguous in project %s, environment %s: matches IDs %v", e.Name, e.ProjectRef, e.Environment, e.IDs)
}

// ProjectRef identifies a project by name or by numeric ID. Construct one
// with ProjectByName or ProjectByID.
type ProjectRef struct {
	name string
	id   uint
	byID bool
}

// ProjectByName references a project by name, resolved to an ID (and cached)
// on first use.
func ProjectByName(name string) ProjectRef { return ProjectRef{name: name} }

// ProjectByID references a project directly by its numeric ID — no
// resolution round trip is made.
func ProjectByID(id uint) ProjectRef { return ProjectRef{id: id, byID: true} }

func (r ProjectRef) String() string {
	if r.byID {
		return fmt.Sprintf("id=%d", r.id)
	}
	return fmt.Sprintf("name=%q", r.name)
}

// EnvironmentRef identifies an environment (within some project) by name or
// by numeric ID. Construct one with EnvironmentByName or EnvironmentByID.
type EnvironmentRef struct {
	name string
	id   uint
	byID bool
}

// EnvironmentByName references an environment by name, resolved to an ID
// (and cached) on first use — scoped to whatever project it's resolved
// against, since environment names are unique per project, not globally.
func EnvironmentByName(name string) EnvironmentRef { return EnvironmentRef{name: name} }

// EnvironmentByID references an environment directly by its numeric ID — no
// resolution round trip is made.
func EnvironmentByID(id uint) EnvironmentRef { return EnvironmentRef{id: id, byID: true} }

func (r EnvironmentRef) String() string {
	if r.byID {
		return fmt.Sprintf("id=%d", r.id)
	}
	return fmt.Sprintf("name=%q", r.name)
}

// Option configures the client.
type Option func(*Client)

// WithHTTPClient sets a custom HTTP client.
func WithHTTPClient(hc *http.Client) Option {
	return func(c *Client) { c.httpClient = hc }
}

// WithTimeout sets the HTTP timeout.
func WithTimeout(d time.Duration) Option {
	return func(c *Client) { c.httpClient.Timeout = d }
}

// validateServerURL rejects any scheme other than https, and allows http only
// for loopback hosts (localhost/127.0.0.0/8/::1) for local dev. A bearer token
// and every secret value would otherwise be sent/received in cleartext, and an
// unrestricted scheme (e.g. file://) would let a caller-influenced serverURL
// reach something other than an HTTP server entirely.
func validateServerURL(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("keyorix: invalid server URL %q: %w", rawURL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackHost(u.Hostname()) {
			return nil
		}
	}
	return fmt.Errorf("keyorix: server URL %q must use https:// (http:// is only allowed for localhost/loopback)", rawURL)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// New creates a new Keyorix client.
// serverURL is the base URL of your Keyorix server and must use https://
// (http:// is only accepted for localhost/loopback).
// token is a session token obtained via the login endpoint or keyorix CLI.
func New(serverURL, token string, opts ...Option) (*Client, error) {
	if err := validateServerURL(serverURL); err != nil {
		return nil, err
	}
	c := &Client{
		baseURL: strings.TrimRight(serverURL, "/"),
		token:   token,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
	for _, opt := range opts {
		opt(c)
	}
	return c, nil
}

// Login authenticates with username and password and returns a session token.
// Use this to obtain a token programmatically instead of hardcoding one.
// serverURL must use https:// (http:// is only accepted for localhost/loopback).
func Login(ctx context.Context, serverURL, username, password string) (string, error) {
	if err := validateServerURL(serverURL); err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{
		"username": username,
		"password": password,
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/auth/login", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("keyorix: failed to create login request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("keyorix: login request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", errorForResponse(resp.StatusCode, string(respBody))
	}

	return parseSessionResponse(respBody, "login")
}

// MFARequiredError is returned by Login when the password was accepted but the
// account has a second factor, so the server answered with an MFA challenge
// instead of a session. Complete the login with VerifyMFA, passing Challenge
// and a current TOTP (or recovery) code. The challenge is single-use and
// short-lived. Passkey (WebAuthn) completion needs a browser ceremony this SDK
// does not run; WebAuthnAvailable only reports that the account has one.
type MFARequiredError struct {
	// Challenge is the single-use challenge id to pass to VerifyMFA.
	Challenge string
	// TOTPAvailable is true when the account can complete with a TOTP code.
	TOTPAvailable bool
	// WebAuthnAvailable is true when the account has a passkey enrolled.
	WebAuthnAvailable bool
}

func (e *MFARequiredError) Error() string {
	return "keyorix: multi-factor authentication required — complete the login with VerifyMFA"
}

// Methods lists the second factors the account can use: "totp", "webauthn".
func (e *MFARequiredError) Methods() []string {
	var m []string
	if e.TOTPAvailable {
		m = append(m, "totp")
	}
	if e.WebAuthnAvailable {
		m = append(m, "webauthn")
	}
	return m
}

// VerifyMFA completes a password login that returned *MFARequiredError: it
// exchanges the challenge and a TOTP (or recovery) code for a session token.
// A wrong or expired code or challenge is an *AuthError.
func VerifyMFA(ctx context.Context, serverURL, challenge, code string) (string, error) {
	if err := validateServerURL(serverURL); err != nil {
		return "", err
	}
	body, _ := json.Marshal(map[string]string{"mfa_challenge": challenge, "code": code})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+"/auth/mfa/verify", bytes.NewReader(body))
	if err != nil {
		return "", fmt.Errorf("keyorix: failed to create MFA verify request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("keyorix: MFA verify request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return "", errorForResponse(resp.StatusCode, string(respBody))
	}
	return parseSessionResponse(respBody, "MFA verify")
}

// parseSessionResponse reads a 200 login/verify body: a session token, or (login
// only) an MFA challenge as *MFARequiredError.
func parseSessionResponse(respBody []byte, what string) (string, error) {
	var result struct {
		Data struct {
			Token             string `json:"token"`
			MFARequired       bool   `json:"mfa_required"`
			MFAChallenge      string `json:"mfa_challenge"`
			TOTPAvailable     bool   `json:"totp_available"`
			WebAuthnAvailable bool   `json:"webauthn_available"`
		} `json:"data"`
	}
	if err := json.Unmarshal(respBody, &result); err != nil {
		return "", fmt.Errorf("keyorix: failed to parse %s response: %w", what, err)
	}
	if result.Data.Token != "" {
		return result.Data.Token, nil
	}
	if result.Data.MFARequired && result.Data.MFAChallenge != "" {
		return "", &MFARequiredError{
			Challenge:         result.Data.MFAChallenge,
			TOTPAvailable:     result.Data.TOTPAvailable,
			WebAuthnAvailable: result.Data.WebAuthnAvailable,
		}
	}
	return "", fmt.Errorf("keyorix: no token in %s response", what)
}

// GetSecret is deprecated: an environment name is only unique within one
// project, not globally, so scoping by environment alone can silently
// resolve to another project's same-named secret. Removed in
// keyorix-sdks v0.3.0 — this now always returns an error without ever
// contacting the server (no silent fallback to the old, unscoped behavior).
//
// Deprecated: use GetSecretScoped(ctx, name, project, environment) instead.
func (c *Client) GetSecret(_ context.Context, _, _ string) (string, error) {
	return "", fmt.Errorf("keyorix: GetSecret(ctx, name, environment) was removed in keyorix-sdks v0.3.0 (an environment name is only unique within one project, not globally) — use GetSecretScoped(ctx, name, project, environment) instead")
}

// ListSecrets is deprecated: an environment name is only unique within one
// project, not globally, so scoping by environment alone can silently
// return secrets from every project the caller can read. Removed in
// keyorix-sdks v0.3.0 — this now always returns an error without ever
// contacting the server (no silent fallback to the old, unscoped behavior).
//
// Deprecated: use ListSecretsScoped(ctx, project, environment) instead.
func (c *Client) ListSecrets(_ context.Context, _ string) ([]Secret, error) {
	return nil, fmt.Errorf("keyorix: ListSecrets(ctx, environment) was removed in keyorix-sdks v0.3.0 (an environment name is only unique within one project, not globally) — use ListSecretsScoped(ctx, project, environment) instead")
}

// GetSecretScoped returns the plaintext value of the secret named name
// within project+environment. name is matched exactly (case-sensitive)
// among the secrets in that scope.
//
// Returns *SecretNotFoundError if no secret in scope has that name, or
// *AmbiguousSecretError if more than one does — it never guesses.
func (c *Client) GetSecretScoped(ctx context.Context, name string, project ProjectRef, environment EnvironmentRef) (string, error) {
	id, err := c.findSecretID(ctx, name, project, environment)
	if err != nil {
		return "", err
	}
	return c.getSecretValue(ctx, id)
}

// findSecretID resolves the secret named name within project+environment to
// its ID: *SecretNotFoundError if none has that name, *AmbiguousSecretError if
// more than one does.
func (c *Client) findSecretID(ctx context.Context, name string, project ProjectRef, environment EnvironmentRef) (uint, error) {
	secrets, err := c.ListSecretsScoped(ctx, project, environment)
	if err != nil {
		return 0, err
	}

	var matches []Secret
	for _, s := range secrets {
		if s.Name == name {
			matches = append(matches, s)
		}
	}
	switch len(matches) {
	case 0:
		return 0, &SecretNotFoundError{Name: name, ProjectRef: project, Environment: environment}
	case 1:
		return matches[0].ID, nil
	default:
		ids := make([]uint, len(matches))
		for i, m := range matches {
			ids[i] = m.ID
		}
		return 0, &AmbiguousSecretError{Name: name, ProjectRef: project, Environment: environment, IDs: ids}
	}
}

// ListSecretsScoped returns every secret within project+environment visible
// to the authenticated user. project and environment may each be given by
// name (resolved to an ID and cached on this Client) or by ID directly. It
// follows every page the server reports itself, so a scope with more
// secrets than fit on one page (the server defaults to 20) is never
// silently truncated.
func (c *Client) ListSecretsScoped(ctx context.Context, project ProjectRef, environment EnvironmentRef) ([]Secret, error) {
	projectID, err := c.resolveProject(ctx, project)
	if err != nil {
		return nil, err
	}
	envID, err := c.resolveEnvironment(ctx, projectID, environment)
	if err != nil {
		return nil, err
	}

	var all []Secret
	for page := 1; ; page++ {
		endpoint := fmt.Sprintf("%s/api/v1/secrets?project_id=%d&environment_id=%d&page=%d&page_size=100",
			c.baseURL, projectID, envID, page)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
		}
		req.Header.Set("Authorization", authBearer+c.token)

		resp, err := c.do(req)
		if err != nil {
			return nil, fmt.Errorf("keyorix: request failed: %w", err)
		}

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			return nil, errorForResponse(resp.StatusCode, string(body))
		}

		var result struct {
			Data struct {
				Secrets    []Secret `json:"secrets"`
				TotalPages int      `json:"total_pages"`
			} `json:"data"`
		}
		decodeErr := json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("keyorix: failed to parse response: %w", decodeErr)
		}

		all = append(all, result.Data.Secrets...)
		if page >= result.Data.TotalPages {
			break
		}
	}

	return all, nil
}

// ListDeletedSecrets lists a project's soft-deleted (restorable) secrets, newest
// deleted first. Each returned Secret has PurgeAt set: the restore deadline.
// Requires secrets.read at the project scope. The server caps the list at 500.
func (c *Client) ListDeletedSecrets(ctx context.Context, project ProjectRef) ([]Secret, error) {
	projectID, err := c.resolveProject(ctx, project)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/api/v1/projects/%d/secrets/deleted?limit=500", c.baseURL, projectID), nil)
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, string(body))
	}
	var result struct {
		Data struct {
			Deleted []Secret `json:"deleted"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	for i := range result.Data.Deleted {
		result.Data.Deleted[i].ProjectID = projectID
	}
	return result.Data.Deleted, nil
}

// SecretOption customizes CreateSecret.
type SecretOption func(*createSecretRequest)

// WithSecretType sets the secret's type (default "generic").
func WithSecretType(t string) SecretOption {
	return func(r *createSecretRequest) { r.Type = t }
}

// WithSecretDescription sets a free-text note on the secret (metadata only;
// never the value).
func WithSecretDescription(d string) SecretOption {
	return func(r *createSecretRequest) { r.Description = d }
}

// createSecretRequest is the POST /api/v1/secrets body. Its String and
// GoString redact Value, so formatting it with %v/%+v/%#v (or logging it)
// never prints the secret.
type createSecretRequest struct {
	Name          string `json:"name"`
	Value         string `json:"value"`
	ProjectID     uint   `json:"project_id"`
	EnvironmentID uint   `json:"environment_id"`
	Type          string `json:"type"`
	Description   string `json:"description,omitempty"`
}

func (r createSecretRequest) String() string {
	return fmt.Sprintf("createSecretRequest{name=%q, project_id=%d, environment_id=%d, type=%q, value=[REDACTED]}",
		r.Name, r.ProjectID, r.EnvironmentID, r.Type)
}
func (r createSecretRequest) GoString() string { return r.String() }

// updateSecretRequest is the PUT /api/v1/secrets/{id} body. Its String and
// GoString redact Value, so formatting it with %v/%+v/%#v (or logging it)
// never prints the secret.
type updateSecretRequest struct {
	Value string `json:"value"`
}

func (r updateSecretRequest) String() string   { return "updateSecretRequest{value=[REDACTED]}" }
func (r updateSecretRequest) GoString() string { return r.String() }

// redactValue removes every occurrence of value (raw and JSON-escaped) from a
// server response body, so a server that echoes request content in a
// validation message cannot put the secret into APIError.Body.
func redactValue(body, value string) string {
	if value == "" {
		return body
	}
	body = strings.ReplaceAll(body, value, "[REDACTED]")
	if esc, err := json.Marshal(value); err == nil && len(esc) > 2 {
		body = strings.ReplaceAll(body, string(esc[1:len(esc)-1]), "[REDACTED]")
	}
	return body
}

// CreateSecret creates the secret name with value within project+environment,
// via POST /api/v1/secrets, and returns its metadata (never the value). project
// and environment may each be given by name (resolved and cached on this
// Client) or by ID, exactly as for ListSecretsScoped. The type defaults to
// "generic"; see WithSecretType and WithSecretDescription.
//
// Errors map as for every other call: *AuthError (401), *ForbiddenError (403),
// plus *SecretAlreadyExistsError (409) when a live secret of that name already
// exists in the scope. The value is never included in an error's text, and any
// echo of it is stripped from APIError.Body.
func (c *Client) CreateSecret(ctx context.Context, project ProjectRef, environment EnvironmentRef, name, value string, opts ...SecretOption) (*Secret, error) {
	projectID, err := c.resolveProject(ctx, project)
	if err != nil {
		return nil, err
	}
	envID, err := c.resolveEnvironment(ctx, projectID, environment)
	if err != nil {
		return nil, err
	}
	payload := createSecretRequest{Name: name, Value: value, ProjectID: projectID, EnvironmentID: envID, Type: "generic"}
	for _, opt := range opts {
		opt(&payload)
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/secrets", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		err := errorForResponse(resp.StatusCode, redactValue(string(respBody), value))
		var apiErr *APIError
		if resp.StatusCode == http.StatusConflict && errors.As(err, &apiErr) && apiErr.Code == CodeConflict {
			return nil, &SecretAlreadyExistsError{apiErr}
		}
		return nil, err
	}

	var result struct {
		Data Secret `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	return &result.Data, nil
}

// UpdateSecret writes value as a new version of the secret named name within
// project+environment and returns its metadata (never the value). The name is
// resolved as for GetSecretScoped: *SecretNotFoundError if no secret has it,
// *AmbiguousSecretError if several do. See UpdateSecretByID for the request.
func (c *Client) UpdateSecret(ctx context.Context, project ProjectRef, environment EnvironmentRef, name, value string) (*Secret, error) {
	id, err := c.findSecretID(ctx, name, project, environment)
	if err != nil {
		return nil, err
	}
	return c.UpdateSecretByID(ctx, id, value)
}

// UpdateSecretByID writes value as a new version of secret id, via
// PUT /api/v1/secrets/{id}, and returns its metadata (never the value). Earlier
// versions are kept; a read returns the new value. value must not be empty (the
// server ignores an empty value, so nothing would be written).
//
// Errors map as for every other call: *AuthError (401), *ForbiddenError (403,
// the token cannot write this secret), *NotFoundError (404, no such live
// secret, including a soft-deleted one). A 409 under heavy write contention on
// the same secret is a plain *APIError: retry. The value is never included in
// an error's text, and any echo of it is stripped from APIError.Body.
func (c *Client) UpdateSecretByID(ctx context.Context, id uint, value string) (*Secret, error) {
	if value == "" {
		return nil, fmt.Errorf("keyorix: UpdateSecret value must not be empty")
	}
	body, err := json.Marshal(updateSecretRequest{Value: value})
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to encode request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, fmt.Sprintf("%s/api/v1/secrets/%d", c.baseURL, id), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, redactValue(string(respBody), value))
	}
	var result struct {
		Data Secret `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	return &result.Data, nil
}

// DeleteSecret soft-deletes the secret named name within project+environment.
// The name is resolved as for GetSecretScoped. See DeleteSecretByID.
func (c *Client) DeleteSecret(ctx context.Context, project ProjectRef, environment EnvironmentRef, name string) (*time.Time, error) {
	id, err := c.findSecretID(ctx, name, project, environment)
	if err != nil {
		return nil, err
	}
	return c.DeleteSecretByID(ctx, id)
}

// DeleteSecretByID soft-deletes secret id, via DELETE /api/v1/secrets/{id}. The
// secret stops being readable at once but is restorable until the returned
// purge date (ListDeletedSecrets lists it with the same date). The date is nil
// only if the server did not send one; the delete itself still succeeded.
//
// Errors map as for every other call: *AuthError (401), *ForbiddenError (403),
// *NotFoundError (404, no such live secret, so deleting twice fails the second
// time). The server asks for no step-up or MFA for a delete.
func (c *Client) DeleteSecretByID(ctx context.Context, id uint) (*time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/api/v1/secrets/%d", c.baseURL, id), nil)
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, string(respBody))
	}
	// A missing or unparseable header must not turn a completed delete into an error.
	if at, err := time.Parse(time.RFC3339, resp.Header.Get("Keyorix-Purge-At")); err == nil {
		return &at, nil
	}
	return nil, nil
}

// GetSecretIn retrieves the value of secret name within project/environment,
// identified entirely by name. It is a thin wrapper over GetSecretByRef that
// builds the "project/environment/name" reference — a single round trip,
// resolved and authorized server-side, unlike GetSecretScoped (which needs
// up to two extra round trips to resolve a name-based ProjectRef/
// EnvironmentRef, and a project/environment-list permission GetSecretByRef
// does not require). Use GetSecretScoped instead when you already have
// project/environment IDs (ProjectByID/EnvironmentByID resolve with no
// network call at all).
func (c *Client) GetSecretIn(ctx context.Context, project, environment, name string) (string, error) {
	return c.GetSecretByRef(ctx, project+"/"+environment+"/"+name)
}

// GetSecretByRef retrieves a secret's value by its "project/environment/name"
// reference, via GET /api/v1/secrets/value?ref=<ref>. The server resolves and
// authorizes ref against the resolved secret's own scope in one round trip —
// it needs no project/environment-list permission, unlike GetSecretScoped.
// The secret name may itself contain "/"; only the first two "/"-separated
// segments of ref are taken as project and environment.
//
// Returns a *NotFoundError if ref resolves to nothing and the caller holds
// the global permission needed to confirm that; otherwise (including when
// ref resolves to nothing and the caller does NOT hold that permission —
// the server denies without confirming the resource exists, to avoid
// existence enumeration) a *ForbiddenError. A malformed ref (not
// "project/environment/name") or an *AuthError follow the same mapping as
// every other call — see errorForResponse.
func (c *Client) GetSecretByRef(ctx context.Context, ref string) (string, error) {
	endpoint := c.baseURL + "/api/v1/secrets/value?ref=" + url.QueryEscape(ref)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return "", fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", errorForResponse(resp.StatusCode, string(body))
	}

	var result struct {
		Data struct {
			Value string `json:"value"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("keyorix: failed to parse response: %w", err)
	}

	return result.Data.Value, nil
}

// resolveProject resolves ref to a project ID, using (and populating) the
// Client's cache when ref is given by name. An ID ref resolves with no
// network call.
func (c *Client) resolveProject(ctx context.Context, ref ProjectRef) (uint, error) {
	if ref.byID {
		return ref.id, nil
	}
	key := strings.ToLower(ref.name)

	c.cacheMu.RLock()
	if id, ok := c.projectCache[key]; ok {
		c.cacheMu.RUnlock()
		return id, nil
	}
	c.cacheMu.RUnlock()

	projects, err := c.ListProjects(ctx)
	if err != nil {
		return 0, err
	}

	c.cacheMu.Lock()
	if c.projectCache == nil {
		c.projectCache = make(map[string]uint, len(projects))
	}
	for _, p := range projects {
		c.projectCache[strings.ToLower(p.Name)] = p.ID
	}
	id, ok := c.projectCache[key]
	c.cacheMu.Unlock()

	if !ok {
		return 0, fmt.Errorf("keyorix: project %q not found", ref.name)
	}
	return id, nil
}

// resolveEnvironment resolves ref to an environment ID within projectID,
// using (and populating) the Client's per-project cache when ref is given
// by name. An ID ref resolves with no network call.
func (c *Client) resolveEnvironment(ctx context.Context, projectID uint, ref EnvironmentRef) (uint, error) {
	if ref.byID {
		return ref.id, nil
	}
	key := strings.ToLower(ref.name)

	c.cacheMu.RLock()
	if envs, ok := c.envCache[projectID]; ok {
		if id, ok := envs[key]; ok {
			c.cacheMu.RUnlock()
			return id, nil
		}
	}
	c.cacheMu.RUnlock()

	envs, err := c.ListEnvironments(ctx, projectID)
	if err != nil {
		return 0, err
	}

	c.cacheMu.Lock()
	if c.envCache == nil {
		c.envCache = make(map[uint]map[string]uint)
	}
	byName := c.envCache[projectID]
	if byName == nil {
		byName = make(map[string]uint, len(envs))
		c.envCache[projectID] = byName
	}
	for _, e := range envs {
		byName[strings.ToLower(e.Name)] = e.ID
	}
	id, ok := byName[key]
	c.cacheMu.Unlock()

	if !ok {
		return 0, fmt.Errorf("keyorix: environment %q not found in project id=%d", ref.name, projectID)
	}
	return id, nil
}

// getSecretValue fetches the decrypted value for a secret by ID.
func (c *Client) getSecretValue(ctx context.Context, secretID uint) (string, error) {
	endpoint := fmt.Sprintf("%s/api/v1/secrets/%d?include_value=true", c.baseURL, secretID)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return "", fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return "", errorForResponse(resp.StatusCode, string(body))
	}

	var result struct {
		Data struct {
			Value string `json:"value"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", fmt.Errorf("keyorix: failed to parse response: %w", err)
	}

	return result.Data.Value, nil
}

// Health checks if the server is reachable and healthy.
func (c *Client) Health(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/health", nil)
	if err != nil {
		return fmt.Errorf("keyorix: failed to create request: %w", err)
	}

	resp, err := c.do(req)
	if err != nil {
		return fmt.Errorf("keyorix: server unreachable: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("keyorix: server unhealthy (HTTP %d)", resp.StatusCode)
	}
	return nil
}

// ListProjects returns all projects visible to the authenticated user.
func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/v1/projects", nil)
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, string(body))
	}

	var result struct {
		Data struct {
			Projects []Project `json:"projects"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	return result.Data.Projects, nil
}

// CreateProject creates a new project and seeds default environments.
func (c *Client) CreateProject(ctx context.Context, name, description string) (*Project, error) {
	body, _ := json.Marshal(map[string]string{"name": name, "description": description})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/v1/projects", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, string(body))
	}

	var result struct {
		Data Project `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	return &result.Data, nil
}

// ListEnvironments returns all environments for a given project.
func (c *Client) ListEnvironments(ctx context.Context, projectID uint) ([]Environment, error) {
	endpoint := fmt.Sprintf("%s/api/v1/projects/%d/environments", c.baseURL, projectID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("keyorix: failed to create request: %w", err)
	}
	req.Header.Set("Authorization", authBearer+c.token)

	resp, err := c.do(req)
	if err != nil {
		return nil, fmt.Errorf("keyorix: request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, errorForResponse(resp.StatusCode, string(body))
	}

	var result struct {
		Data struct {
			Environments []Environment `json:"environments"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("keyorix: failed to parse response: %w", err)
	}
	return result.Data.Environments, nil
}
