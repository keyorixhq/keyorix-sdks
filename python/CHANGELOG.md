# Changelog

All notable changes to the Python SDK are documented here.

## v0.4.0 — 2026-12-30

### Added

- `AuditUnavailableError` (subclass of `KeyorixError`, `code` `audit_unavailable`): a write the server refused with 503 because the audit log could not record it. Nothing was changed and the request is safe to retry. Any other 503 stays a plain `KeyorixError`. `Retry-After` is not surfaced.
- `Client.update_secret(project, environment, name, value)` / `update_secret_by_id(secret_id, value)` (`PUT /api/v1/secrets/{id}`): write a new version of a secret, for scripted rotation. `Client.delete_secret(project, environment, name)` / `delete_secret_by_id(secret_id)` (`DELETE /api/v1/secrets/{id}`): soft-delete, returning the purge date (RFC 3339, `None` if the server sent none). Typed errors as elsewhere (`ForbiddenError`, `NotFoundError`, `SecretNotFoundError`, `AmbiguousSecretError`); the value never appears in an exception or in `response_body`; an empty value or a non-int id is refused before any request. The purge date needs server v0.96.0+.
- `Client.create_secret(project, environment, name, value, *, type, description)` creates a secret (`POST /api/v1/secrets`) in a project+environment given by name or ID and returns its metadata. A taken name raises the new `SecretAlreadyExistsError`. The value never appears in an exception message and is stripped from `response_body` if the server echoes it.
- `login` on an account with a second factor (MFA, the server default) now throws/raises/returns a typed MFA-required error carrying the challenge id and the available methods, instead of a generic "no token in login response". Complete it with the new `verifyMfa`/`verify_mfa`/`VerifyMFA` (TOTP or recovery code). Node, Python and Java: the new type extends the auth error `login` already threw, so existing handlers keep working.
- `KeyorixError.code` carries the server's stable error code, and a value read the secret's own state refuses (server ERRMAP-1) is typed: 409 `SecretExpired` / `SecretSuspended` / `SecretMaxReadsExhausted` raises `SecretUnavailableError`; a read outside the secret's access schedule stays `ForbiddenError` (code `SecretAccessOutsideSchedule`) with an accurate message. Messages are local, never the server's body.
- `Secret.purge_at` and `Client.list_deleted_secrets(project)`
  (`GET /api/v1/projects/{id}/secrets/deleted`): the restore deadline of a
  soft-deleted secret. Needs server v0.96.0+.

### Changed

- The client no longer follows HTTP redirects: a 3xx response (including from
  `login`, `verify_mfa` and `health`) is raised as `KeyorixError` with its
  `status_code`, so the `Authorization` header is never re-sent to another
  address.
- `server_url` validation is stricter. URLs with embedded credentials,
  backslashes, whitespace or control characters, an empty or
  invalid port, an IPv6 zone id, or a non-DNS host are rejected, and
  `http://` is accepted only for `localhost`, a dotted-quad `127.x.y.z`
  address or `[::1]` (shorthand forms such as `127.1` are rejected). Error
  messages no longer repeat the URL.
- `Client` rejects a token containing control or non-ASCII characters (for
  example a trailing newline) at construction, with a message that does not
  include the token. A low-level error raised while sending a request is
  re-raised as `KeyorixError` without the underlying message.

## v0.3.0 (never published to a package registry)

### Documentation and tests

- README: the exception list now includes `ForbiddenError` and
  `NotFoundError` (what `get_secret_in`/`get_secret_by_ref` raise for a
  missing secret).
- Contract test: a fresh machine-identity token now expects `list_projects()`
  to succeed with an empty list (keyorix #2780) and `GET /projects/{id}` to
  be 403; a bad token still gives `AuthError`.

### Added

- `Client.get_secret_by_ref(ref)` (`GET /api/v1/secrets/value?ref=project/environment/name`)
  and `Client.get_secret_in(project, environment, name)` (a thin wrapper
  that builds the ref). Both resolve and authorize in a single round trip
  and need no project/environment-list permission, unlike
  `get_secret_scoped` — the shape a machine token scoped to exactly one
  project needs. Errors map through the existing `_error_for_response`
  (`AuthError`/`ForbiddenError`/`NotFoundError`/generic `KeyorixError`),
  reusing the typed errors added below rather than a second error set.

### Fixed

- **`list_secrets_scoped` silently truncated at the server's default page
  size (20).** It never sent `page`/`page_size` at all, so a
  project+environment with more than 20 secrets lost the rest with no
  error. Now follows every page the server reports (`data.total_pages`) at
  `page_size=100`.

### Added

- `ForbiddenError` (403) and `NotFoundError` (404), alongside the existing
  `AuthError` (401) — every request path now raises a typed error
  `isinstance()` can distinguish, instead of one generic `KeyorixError` for
  everything.
- `Client` constructor parameter `ca_file` — path to a PEM file of trusted
  CA certificate(s), for servers using a private/internal CA. No effect on
  plain `http://` (loopback-only) connections.

### Fixed

- **A request timeout raised a bare, undocumented `TimeoutError` instead
  of `KeyorixError`** — Python's socket-level `TimeoutError` (raised by
  `urllib.request.urlopen` on timeout) is not a subclass of
  `urllib.error.URLError`, so it fell through every existing `except
  urllib.error.URLError` handler uncaught. `create_project` didn't even
  catch `URLError`, so a connection failure there leaked unwrapped too.
  Found while adding a contract-test case that actually exercises timeout
  behavior against a real slow server (was an unhandled error, now a
  clean `KeyorixError` — see `test_keyorix_contract.py`). Fixed at every
  request call site.

- **`Secret`/`Project`/`Environment` wire field reads updated to snake_case**
  (`id`, `name`, `project_id`, `created_at`, `description`, `type`), matching
  the server's current response shape since keyorixhq/keyorix#2098 and #2128
  (both merged 2026-09-26). `dict.get(key, default)` was the worst-case
  failure mode of any SDK here — every field of these three types silently
  fell back to its default (`0`/`""`) on `main`, not even a `KeyError`.
  Proven red without this fix / green with it via
  `python/test_keyorix_contract.py` against a real server built from
  keyorix `main`.

### Breaking

- **`get_secret`/`list_secrets` (environment-only) removed.** An environment
  name is only unique within one project, not globally — scoping by
  environment name alone could silently resolve to another project's
  same-named secret. Both now always raise `KeyorixError` without ever
  contacting the server (no silent fallback to the old, unscoped behavior).
  Use the new scoped methods instead.

### Added

- `Client.list_secrets_scoped(project, environment)` and
  `Client.get_secret_scoped(name, project, environment)`, scoped to a
  project + environment via `project_id`/`environment_id` — not the
  `environment` (name) query parameter the server has rejected with 400
  since keyorix [#2013](https://github.com/keyorixhq/keyorix/pull/2013).
  `project`/`environment` accept either a name (resolved to an ID via the
  server and cached on the `Client`) or a numeric ID (no resolution round
  trip).
- `AmbiguousSecretError`, raised by `get_secret_scoped` when a name matches
  more than one secret in scope (`.ids` lists every match) — it never
  guesses which one was meant.

See keyorixhq/keyorix-sdks#35 for the finding this closes.

## v0.2.1 and earlier

Not tracked in this file — see git history.
