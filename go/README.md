# Go SDK

Official Go SDK for [Keyorix](https://keyorix.com) — lightweight on-premise secrets manager.

## Install

```bash
go get github.com/keyorixhq/keyorix-sdks/go
```

## Quick start

```go
package main

import (
    "context"
    "fmt"
    "log"
    "os"

    keyorix "github.com/keyorixhq/keyorix-sdks/go"
)

func main() {
    ctx := context.Background()

    // Recommended for apps: a machine identity token, not a user password.
    // Issue one via `keyorix machine token issue <name|id>` (or the web
    // UI's Project -> Machine Identities -> Issue Token), then load it
    // from your app's secret store / env var -- never hardcode it.
    client, err := keyorix.New("https://your-server:8443", os.Getenv("KEYORIX_TOKEN"))
    if err != nil {
        log.Fatal(err)
    }

    // A personal access token (PAT) works exactly the same way -- pass it
    // as the token to keyorix.New. Password login (below) is for humans at
    // a terminal, not for baking into an application.
    //
    //   token, err := keyorix.Login(ctx, "https://your-server:8443", "admin", "your-password")
    //   client, err = keyorix.New("https://your-server:8443", token)

    // Get a secret value, identified entirely by name — one round trip,
    // resolved and authorized server-side. No project/environment-list
    // permission required, so this is the shape that works for a machine
    // token scoped to exactly one project.
    dbPassword, err := client.GetSecretIn(ctx, "my-project", "production", "db-password")
    if err != nil {
        log.Fatal(err)
    }
    fmt.Println("DB password:", dbPassword)

    // Already have (or want to cache) project/environment IDs instead of
    // names? Use the *Scoped methods — ProjectByID/EnvironmentByID resolve
    // with no network call at all.
    secrets, err := client.ListSecretsScoped(ctx,
        keyorix.ProjectByName("my-project"), keyorix.EnvironmentByName("production"))
    if err != nil {
        log.Fatal(err)
    }
    for _, s := range secrets {
        fmt.Printf("  %s (%s)\n", s.Name, s.Type)
    }
}
```

## API

### `keyorix.New(serverURL, token string, opts ...Option) (*Client, error)`
Creates a new client. `serverURL` must use `https://` (`http://` is only accepted
for localhost/loopback). `token` can be a machine identity token, a personal
access token (PAT), or a session token — the server accepts all three
identically. For an app running unattended, issue a machine identity token
(`keyorix machine token issue <name|id>`, or the web UI's Project -> Machine
Identities -> Issue Token) and load it from your app's own secret store or
environment — that's the recommended shape, not a user's password.

### `keyorix.Login(ctx, serverURL, username, password string) (string, error)`
Authenticates with a human's username/password and returns a session token.
For interactive use (a developer at a terminal, the CLI's own login flow) —
not for an application's long-running credential.

An account with a second factor (MFA, the server default) gets a challenge
instead of a session: `Login` returns a `*keyorix.MFARequiredError` carrying
`Challenge` and `Methods()` (`"totp"`, `"webauthn"`), never a bare "no token"
error. Complete it with `keyorix.VerifyMFA`:

```go
token, err := keyorix.Login(ctx, url, user, pass)
var mfa *keyorix.MFARequiredError
if errors.As(err, &mfa) {
    token, err = keyorix.VerifyMFA(ctx, url, mfa.Challenge, totpCodeFromUser)
}
```

`VerifyMFA(ctx, serverURL, challenge, code string) (string, error)` takes a TOTP
or recovery code; a wrong or expired code or challenge is an `*AuthError`. A
passkey (WebAuthn) needs a browser ceremony the SDK does not run.

### `client.GetSecretIn(ctx, project, environment, name string) (string, error)`
Returns the plaintext value of secret `name` in `project`/`environment`
(all by name), via a single server-authorized round trip
(`GET /api/v1/secrets/value?ref=project/environment/name`). Needs no
project/environment-list permission, unlike `GetSecretScoped`.

### `client.GetSecretByRef(ctx, ref string) (string, error)`
Same as `GetSecretIn`, but takes one `"project/environment/name"` string (the
name may itself contain `/`) instead of three arguments — `GetSecretIn` is a
thin wrapper around this.

### `client.GetSecretScoped(ctx, name string, project ProjectRef, environment EnvironmentRef) (string, error)`
Returns the plaintext value of a secret by name, within one project's environment.
`name` is matched exactly among the secrets in that scope: zero matches returns
`*SecretNotFoundError`, more than one returns `*AmbiguousSecretError` (listing every
matching ID) — it never guesses. Prefer `GetSecretIn` unless you already have (or
want to cache) project/environment IDs: `GetSecretScoped` costs up to two extra
round trips to resolve a name-based `ProjectRef`/`EnvironmentRef` the first time,
and needs project/environment-list permission to do so.

### `client.ListDeletedSecrets(ctx, project ProjectRef) ([]Secret, error)`
Lists a project's soft-deleted (recycle-bin) secrets, newest deleted first.
Each has `PurgeAt` (`*time.Time`) set: the restore deadline, before which the
server will not hard-delete it. `PurgeAt` is nil on live secrets. Needs server
v0.96.0+.

### `client.UpdateSecret(ctx, project ProjectRef, environment EnvironmentRef, name, value string) (*Secret, error)`
Writes `value` as a **new version** of the secret `name` (the rotation call) and
returns its metadata — never the value. Earlier versions are kept and a read
returns the new value. The name is resolved exactly as for `GetSecretScoped`
(`*SecretNotFoundError` / `*AmbiguousSecretError`; an ambiguous name writes
nothing). `value` must not be empty. Needs `secrets.write` on the secret.
`client.UpdateSecretByID(ctx, id uint, value string)` is the same call when you
already have the ID.

```go
// Rotate a database password, then read it back.
if _, err := client.UpdateSecret(ctx,
    keyorix.ProjectByName("my-project"), keyorix.EnvironmentByName("production"),
    "db-password", newPassword); err != nil {
    log.Fatal(err) // never contains newPassword
}
```

The value is never put in an error's text or in `APIError.Body` (an echo of it
in the server's response is replaced with `[REDACTED]`). Under heavy concurrent writes to the same secret
the server answers 409; that is a plain `*APIError` (`StatusCode` 409): retry.

### `client.DeleteSecret(ctx, project ProjectRef, environment EnvironmentRef, name string) (*time.Time, error)`
Soft-deletes the secret `name`: it stops being readable at once but can be
restored until the returned **purge date**. `ListDeletedSecrets` lists it with
the same date. The date is nil only if the server sent none (the delete still
succeeded). Name resolution is as for `UpdateSecret`; deleting twice fails the
second time with `*NotFoundError`. Needs `secrets.delete` on the secret.
`client.DeleteSecretByID(ctx, id uint)` is the by-ID form. The server asks for
no step-up or MFA for a delete; the SDK adds none.

Both calls return `*ForbiddenError` (403) when the token may not write/delete
that secret and `*NotFoundError` (404) when no live secret has that ID. The
purge date needs server v0.96.0+; on an older server the delete works and the
date is nil.

### `client.ListSecretsScoped(ctx, project ProjectRef, environment EnvironmentRef) ([]Secret, error)`
Returns every secret within one project's environment, following every page
the server reports.

`project`/`environment` are each either `keyorix.ProjectByName("name")` /
`keyorix.EnvironmentByName("name")` (resolved to an ID via the server and cached on
the `Client` for its lifetime) or `keyorix.ProjectByID(id)` / `keyorix.EnvironmentByID(id)`
(no resolution round trip).

### `client.CreateSecret(ctx, project ProjectRef, environment EnvironmentRef, name, value string, opts ...SecretOption) (*Secret, error)`
Creates a secret (`POST /api/v1/secrets`) and returns its metadata, never the
value. `project`/`environment` are given by name or ID exactly as for
`ListSecretsScoped`. The type defaults to `generic`; override it and add a
note with `keyorix.WithSecretType("password")` / `keyorix.WithSecretDescription("...")`.
Needs `secrets.write` in the scope. A name already taken in the scope returns
`*SecretAlreadyExistsError`. The value never appears in an error's text, and any
echo of it by the server is stripped from `APIError.Body`.

```go
secret, err := client.CreateSecret(ctx, keyorix.ProjectByName("my-project"),
    keyorix.EnvironmentByName("production"), "db-password", dbPassword)
```

### `client.Health(ctx) error`
Checks if the server is reachable. Returns nil if healthy.

### Deprecated: `client.GetSecret`/`client.ListSecrets` (environment-only)
Removed in v0.3.0. An environment name is only unique within one project, not
globally, so scoping by environment alone could silently resolve to another
project's same-named secret. These now always return an error without contacting
the server — use `GetSecretScoped`/`ListSecretsScoped` instead.

### Options
```go
client, err := keyorix.New(url, token,
    keyorix.WithTimeout(10 * time.Second),
    keyorix.WithHTTPClient(myHTTPClient),
    keyorix.WithoutRetry(), // optional: see "Busy server" below
)
```

### Busy server: wait and retry

When the server says "not now", the client waits and sends the request again instead of
failing on a busy moment: at most 3 retries, each wait the server's `Retry-After` (a
minimum) plus up to 25 % jitter, one wait at most 20 s and 30 s in all; a longer
`Retry-After` is not waited for and the answer is returned as it is. The wait ends at once
when the `ctx` you passed ends. `WithoutRetry()` sends every request once.

- 429 is repeated for any method: the server refused before doing any work.
- 503 is repeated for a read (`GET`), and for a write only when its code is `Overloaded`
  (the server's admission limit, refused before any handler ran). `storage_unavailable`
  and `audit_unavailable` on a write are returned, not repeated: the change may have landed.
- `Login` and `VerifyMFA` are never repeated.

## Environment variables pattern

```go
token := os.Getenv("KEYORIX_TOKEN")
server := os.Getenv("KEYORIX_SERVER")
if token == "" || server == "" {
    log.Fatal("KEYORIX_TOKEN and KEYORIX_SERVER must be set")
}
client, err := keyorix.New(server, token)
if err != nil {
    log.Fatal(err)
}
```

## Errors

Test with `errors.As`:

- `*keyorix.AuthError` — authentication failure (HTTP 401)
- `*keyorix.ForbiddenError` — token authenticated but not permitted (HTTP 403)
- `*keyorix.NotFoundError` — resource not found (HTTP 404); this is what
  `GetSecretIn`/`GetSecretByRef` return for a missing secret, project or environment
- `*keyorix.SecretNotFoundError` — returned by `GetSecretScoped` when no secret in the scope has that name
- `*keyorix.AmbiguousSecretError` — the name matched more than one secret in scope
- `*keyorix.SecretAlreadyExistsError` — returned by `CreateSecret` when the name is already taken in the scope (HTTP 409)
- `*keyorix.AuditUnavailableError` — a write was refused because the audit log could
  not record it (HTTP 503, code `audit_unavailable`). Nothing was changed, so the same
  request is safe to retry unchanged later. The client does not repeat it itself, and the
  server's `Retry-After` header is not surfaced.
- `*keyorix.APIError` — any other non-2xx response (the typed errors above unwrap to it)

## Requirements

- Go 1.26.2+ (the `go` directive in `go.mod`)
- Keyorix server v0.1.0+

## Compatibility

See [`../COMPATIBILITY.md`](../COMPATIBILITY.md) for the current
known-compatible server versions and per-endpoint coverage — verified by
[`../.github/workflows/contract.yml`](../.github/workflows/contract.yml)
against a real keyorix-server, not asserted by hand.

## License

Apache-2.0 — see the [repository root LICENSE](../LICENSE)
