# Changelog

All notable changes to the Node.js SDK are documented here.

## v0.4.0 — 2026-12-30

### Added

- `AuditUnavailableError` (extends `KeyorixError`, `errorCode` `audit_unavailable`): a write the server refused with 503 because the audit log could not record it. Nothing was changed and the request is safe to retry. Any other 503 stays a plain `KeyorixError`. `Retry-After` is not surfaced.
- `client.updateSecret(project, environment, name, value)` / `updateSecretById(id, value)` (`PUT /api/v1/secrets/{id}`): write a new version of a secret, for scripted rotation. `client.deleteSecret(project, environment, name)` / `deleteSecretById(id)` (`DELETE /api/v1/secrets/{id}`): soft-delete, resolving `{ purgeAt }` (RFC 3339, `null` if the server sent none). Typed errors as elsewhere (`ForbiddenError`, `NotFoundError`, `SecretNotFoundError`, `AmbiguousSecretError`); the value never appears in an error or in `responseBody`; an empty value or a non-integer id is refused before any request. The purge date needs server v0.96.0+.
- `client.createSecret(project, environment, name, value, opts)` creates a secret (`POST /api/v1/secrets`) in a project+environment given by name or ID and returns its metadata. A taken name throws the new `SecretAlreadyExistsError`. The value never appears in an error message and is stripped from `responseBody` if the server echoes it.
- `login` on an account with a second factor (MFA, the server default) now throws/raises/returns a typed MFA-required error carrying the challenge id and the available methods, instead of a generic "no token in login response". Complete it with the new `verifyMfa`/`verify_mfa`/`VerifyMFA` (TOTP or recovery code). Node, Python and Java: the new type extends the auth error `login` already threw, so existing handlers keep working.
- `KeyorixError.errorCode` carries the server's stable error code, and a value read the secret's own state refuses (server ERRMAP-1) is typed: 409 `SecretExpired` / `SecretSuspended` / `SecretMaxReadsExhausted` throws `SecretUnavailableError`; a read outside the secret's access schedule stays `ForbiddenError` (errorCode `SecretAccessOutsideSchedule`) with an accurate message. Messages are local, never the server's body.
- `purgeAt` on secrets and `client.listDeletedSecrets(project)`
  (`GET /api/v1/projects/{id}/secrets/deleted`): the restore deadline of a
  soft-deleted secret. Needs server v0.96.0+.

### Changed

- `http://` server URLs are accepted only for `localhost`, a canonical
  dotted-quad `127.x.y.z` address or `[::1]`; shorthand loopback forms such as
  `127.1` or `2130706433` are now rejected, as in the Go and Java SDKs.

## v0.3.0 (never published to a package registry)

### Documentation and tests

- README: the error list now includes `ForbiddenError` and `NotFoundError`
  (what `getSecretIn`/`getSecretByRef` throw for a missing secret) and the
  quickstart notes it must run inside an async function.
- Contract test: a fresh machine-identity token now expects `listProjects()`
  to succeed with an empty list (keyorix #2780) and `GET /projects/{id}` to
  be 403; a bad token still gives `AuthError`.

### Added

- `Client.getSecretByRef(ref)` (`GET /api/v1/secrets/value?ref=project/environment/name`)
  and `Client.getSecretIn(project, environment, name)` (a thin wrapper that
  builds the ref). Both resolve and authorize in a single round trip and
  need no project/environment-list permission, unlike `getSecretScoped` —
  the shape a machine token scoped to exactly one project needs. Errors map
  through the existing `errorForResponse` (`AuthError`/`ForbiddenError`/
  `NotFoundError`/generic `KeyorixError`), reusing the typed errors added
  below rather than a second error set.

### Fixed

- **`listSecretsScoped` silently truncated at the server's default page size
  (20).** It never sent `page`/`page_size` at all, so a project+environment
  with more than 20 secrets lost the rest with no error. Now follows every
  page the server reports (`data.total_pages`) at `page_size=100`.

### Added

- `ForbiddenError` (403) and `NotFoundError` (404) exports, alongside the
  existing `AuthError` (401) — every request path now throws a typed error
  `instanceof` can distinguish, instead of one generic `KeyorixError` for
  everything.
- `Client` constructor option `opts.ca` — a PEM CA certificate (or array of
  certificates) to trust, for servers using a private/internal CA. Passed
  straight through to Node's `https.request`; no effect on plain `http://`.

### Fixed

- **`timeout` (default 30s, or the `opts.timeout` override) was silently
  decorative** — Node's `http.request`/`https.request` `timeout` option
  only emits a `'timeout'` event on socket inactivity; it does not abort
  the request by itself. Without a handler, every request against a slow
  or hung server blocked forever regardless of the configured timeout.
  Found while adding a contract-test case that actually exercises timeout
  behavior against a real slow server (was red, now green — see
  `contract-test.js`), not just asserted the configured value. Fixed by
  destroying the request and rejecting with a `KeyorixError` on
  `'timeout'`.

- **`Secret`/`Project`/`Environment` wire field reads updated to snake_case**
  (`id`, `name`, `project_id`, `created_at`, `description`, `type`), matching
  the server's current response shape since keyorixhq/keyorix#2098 and #2128
  (both merged 2026-09-26). Unlike Go, Node has no case-insensitive fallback
  at all — every field of these three types came back `undefined` on
  `main`, silently, with no exception anywhere. Proven red without this fix
  / green with it via `node/contract-test.js` against a real server built
  from keyorix `main`.

### Breaking

- **`getSecret`/`listSecrets` (environment-only) removed.** An environment
  name is only unique within one project, not globally — scoping by
  environment name alone could silently resolve to another project's
  same-named secret. Both now always throw `KeyorixError` without ever
  contacting the server (no silent fallback to the old, unscoped behavior).
  Use the new scoped methods instead.

### Added

- `Client.listSecretsScoped(project, environment)` and
  `Client.getSecretScoped(name, project, environment)`, scoped to a
  project + environment via `project_id`/`environment_id` — not the
  `environment` (name) query parameter the server has rejected with 400
  since keyorix [#2013](https://github.com/keyorixhq/keyorix/pull/2013).
  `project`/`environment` accept either a name (resolved to an ID via the
  server and cached on the `Client`) or a numeric ID (no resolution round
  trip).
- `AmbiguousSecretError`, thrown by `getSecretScoped` when a name matches
  more than one secret in scope (`.ids` lists every match) — it never
  guesses which one was meant.

See keyorixhq/keyorix-sdks#35 for the finding this closes.

## v0.2.1 and earlier

Not tracked in this file — see git history.
