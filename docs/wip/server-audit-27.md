# Server Audit 27

## Status

This is a read of the live server, the website, and `arkfile-client` on 2026-12-14, done while the server contract is being frozen for additional clients (`docs/wip/kotlin-app.md`). Nothing here is implemented. Production at `arkfile.net` has about sixty real accounts. Fixes must be non-destructive: no wipe of users, MFA, files, shares, or billing, and no change that makes a current website or `arkfile-client` binary fail against an updated server. Schema and crypto changes need an in-place path. Rollout stays `test-update.sh` then `prod-update.sh`.

The serious authentication hole is latent. It applies only to accounts whose OPAQUE record has been deleted and flagged for re-registration. Unflagged accounts keep the normal login path. Do not flag production accounts, and do not run OPAQUE server-key rotation, until that hole is closed.

## Already in good shape

These were checked and are not re-opened. Admin routes require a marked admin session over a direct local connection, and Caddy refuses `/api/admin` and `/api/bootstrap`. Normal login still answers unknown usernames with a fake OPAQUE record. Share chunk downloads require a short-lived ticket bound to the caller's entity id. `X-Chunk-Hash` is compared to the bytes received. Download ranges stop at `size_bytes`, so storage padding is not returned as chunk data. Session cookies use the `__Host-` prefix and `SameSite=Strict`. Presenting a rotated refresh token revokes that account's sessions. The process binds `cfg.Server.Host`, and the VPS deploy path writes `HOST=127.0.0.1`.

## 1. Authentication and recovery

### Highest: flagged re-registration replaces the password with no proof

`AdminFlagUserReregistration` and `AdminRotateOpaqueKeys` delete the account's `opaque_user_data` row and set the re-registration flag (`handlers/admin_reregistration.go`, `flagUserForReregistration`). The next `POST /api/opaque/login/response` for that username, from anyone, takes the flagged branch in `OpaqueAuthResponse` and calls `respondAccountRequiresReregistration`. That response is HTTP 409 `account_requires_reregistration`. It includes a signed handoff token, the file count, the Account Key salt, and, when the account owns files, one encrypted filename sample. No password is checked. The login failure counter is not incremented. The flood guard counts only 401 and 404, so this response is not throttled.

`ReregisterFinalize` then replaces `opaque_user_data` with whatever registration record the caller submits and clears the flag. The check that the entered password still decrypts the filename sample lives only in the website (`LoginManager.verifyReregistrationPassword`) and in `arkfile-client` (`verifyReregistrationPassword`). A client that skips that step is accepted. Accounts with no files do not get a sample, so those honest clients skip the check too.

For any flagged username an attacker knows or can guess, they can bind a new OPAQUE password. The real owner can no longer sign in. Existing file ciphertext stays protected, because the Account Key is derived from the old password and is not stored on the server. MFA enrollment is kept, so the attacker still has to pass TOTP, a security key, or a backup code before a full session. If they do, they can delete files, revoke shares, and change contact info. If the account has no second factor yet, the temporary token returned after finalize can enroll one.

Remediation that leaves current sessions and records alone: stop deleting the OPAQUE row at flag time. Keep the old server key available for verification, require a successful OPAQUE login against that record, and only then store the new record and clear the flag in the same authenticated ceremony. The 409 handoff token should not be issued to an unauthenticated caller, and it should not be enough to write `opaque_user_data`. The website and CLI password check can stay as a client-side guard so a mistyped password is caught before the round trip, but the server has to enforce the proof. Honest clients already send the user through password entry. They need a small change to run that proof against the still-valid old record. Unflagged accounts keep logging in as they do now.

### Medium: registration tells the caller whether a username exists

`OpaqueRegisterResponse` returns `Username already registered` when the folded username is already in `users`. The login path was built to avoid that oracle. With the anonymous rate-limit gap in the next section, a caller can walk a name list and learn which production usernames exist. Both clients use this conflict to tell a person to pick another name, so the message should stay for a real registration attempt.

Remediation: keep the conflict response, and apply the per-IP throttle described below to `POST /api/opaque/register/response` before the existence check, counting both conflicts and new registrations. Do not add a delay that depends on whether the name exists.

## 2. Anonymous abuse limits

### Highest: Accept-Language mints a fresh rate-limit identity

Anonymous entity ids are `HMAC(daily key, IP | user-agent bucket | language bucket)` in `logging/entity_id.go`. The user-agent side is a small set of browser families. `acceptLanguageBucket` keeps any primary tag of one to eight letters as its own bucket. `Accept-Language: a` and `Accept-Language: b` are different entity ids on the same IP. That key is what login throttling, the registration success throttle (seven accounts, then a cooldown), the share-failure penalties, the in-memory share-enumeration guard, and the 401/404 flood guard all use.

Share ids are 32 random bytes, so splitting buckets does not make share URLs guessable. It does remove the online throttle on OPAQUE login and on registration, and it lets a scanner rotate the header whenever a flood or enumeration penalty starts. Share tickets are bound to the same entity id, so a client that changes `Accept-Language` between ticket issue and chunk download is rejected. The website and `arkfile-client` send a stable header today. A new HTTP client that sets the header inconsistently will see ticket failures that look like an authentication bug.

There is a second crack in the same helper. For requests that already have a JWT, `GetOrCreateEntityID` tries to recover the username by scanning the Go `%+v` dump of the token for `Username:`. MFA throttling is per user only when that scrape works. Handlers can call `auth.GetUsernameFromToken` directly. The string scrape should not be on the security path.

Remediation, without changing buckets for real browsers: map unknown or over-long language tags to one bucket (`other`), and keep real primary tags such as `en`. Pass the authenticated username into the limiter from the JWT middleware. Leave the daily HMAC rotation in place. After this, a Tor or shared-NAT client still shares a bucket with similar clients, which is the existing privacy tradeoff, and one IP can no longer mint unlimited buckets.

### Medium: share rate limits fail open

`ShareRateLimitMiddleware` and the per-handler `checkRateLimit` calls log a database error and continue the request (`handlers/rate_limiting.go`). A rate-limit table outage, or a forced error against `share_access_attempts`, turns share throttling off while envelopes and tickets still answer. Login and registration limiters fail closed with HTTP 503. Share access should do the same: if the limiter cannot be read, return 503 and `Retry-After`, and keep the one-second timing floor so the error is not a faster oracle than a real share lookup.

### Lower: a download cap is only consumed by chunk 0

`DownloadShareChunk` increments `access_count` only when `chunkIndex == 0`, and the "limit reached" check on that path is also only for chunk 0. Ticket issuance does refuse a new ticket once the cap is reached, and tickets last ten minutes (`crypto.ShareTicketTTL`), so this is not an unlimited complete-file bypass. Inside one live ticket, chunks after the first can be fetched again after the cap is exhausted. Count a download when the ticket is issued, or when chunk 0 succeeds, and apply the same cap to every chunk index once the count is over the limit. A ticket that was issued under the cap should still be allowed to finish that one download.

## 3. Uploads, integrity, and availability

### Highest: request bodies are not capped

`main.go` does not install a body limit. `UploadChunk` enforces a maximum only when `Content-Length` is present and positive. Chunked transfer encoding sets `Content-Length` to -1, and the handler then reads the entire body into memory (`io.ReadAll` in `handlers/uploads.go`). JSON routes use `c.Bind` with the same unbounded read. An unauthenticated client can aim a multi-gigabyte body at login, registration, or share-ticket issuance and exhaust the process. A restart drops in-memory upload hashes and the in-memory enumeration and flood tables.

Remediation: wrap every body in `http.MaxBytesReader` before bind or `ReadAll`. Use a small cap for JSON. A few hundred kilobytes covers OPAQUE messages, envelopes, and tags. Use a cap of the plaintext chunk size plus the 28-byte AES-GCM overhead for `POST /api/uploads/:sessionId/chunks/:chunkNumber`. Check the length after the read, not only the header. Current clients send about 16 MiB plus overhead per chunk and small JSON otherwise, so a cap at that size does not reject real uploads.

### Medium: chunk size is not the canonical 16 MiB, and the stream hash lives only in memory

`CreateUploadSession` replaces `chunk_size` only when it is less than or equal to zero. Any other positive value is stored and becomes `chunk_count` via `CalculateChunkCount`. Each later chunk request may still be as large as the canonical plaintext chunk. A signed-in user can declare a one-byte plaintext chunk against a large `total_size` and create a huge part count, a huge `upload_chunks` table, and a large multipart upload. Completion requires the stored byte sum to equal `padded_size`, and abandoned multipart uploads are aborted about every 30 minutes, so this is a bounded storage and database spike rather than a silent over-quota file. It is still enough to hurt the single process that serves production.

Separately, `streamingHashStates` and `storedBlobHashStates` append each chunk in arrival order. `CompleteUpload` returns 500 with `Hash calculation failed - no streaming state found` if the process restarted mid-upload. The website and `arkfile-client` upload chunks in order, so today's files get a correct `encrypted_stream_sha256sum`. A parallel uploader, which the chunk API allows, would store a hash of arrival order. Replication and later integrity checks would then disagree with the object.

Remediation: reject any `chunk_size` other than `crypto.PlaintextChunkSize()`, and reject a chunk body whose length is not the canonical encrypted chunk length. The last chunk may be shorter, and only by the amount implied by `total_size`. At complete, recompute both hashes by reading the stored parts in chunk-number order when the in-memory state is missing or when any chunk arrived out of order. Per-chunk SHA-256 is already in `upload_chunks`. That keeps a restarted upload finishable for existing clients and gives the next client one server rule.

## 4. Logging and privacy

### Medium: access logs keep full share URLs and usernames

`PrivacyRequestLogger` records `RequestURI` on every request (`handlers/middleware.go`). For `/shared/:id` and `/api/public/shares/:id/...` that is the full share id. `TimingProtectionMiddleware` logs the same path when it pads a fast response. Share handlers themselves log an eight-character prefix. The share id is the unauthenticated capability for the envelope: anyone who can read the journal can fetch the salt and ciphertext and try the share password offline. The database already stores share ids for the operator. The journal is a second copy, and it also ties each id to an entity id and a timestamp.

Routine info logs also include usernames (`Token refreshed for user`, `User logged out`, `Session ended for user`, upload-session cap messages). That is more identity in the journal than the entity-id rule describes. These paths do not write raw IP addresses.

Remediation: log the route template, or the share id truncated to the same eight-character prefix the handlers use, plus status and byte count. Keep full ids out of the timing line. Leave usernames in `security_events` and `user_activity` where the operator needs an investigation trail, and stop repeating them on ordinary info lines. No client change.

### Lower: share envelope and chunk metadata are available before the password

`GetShareEnvelope` and `GetShareDownloadMetadata` return the salt, the envelope ciphertext, `file_id`, encrypted size, and chunk layout to anyone who has the share id. Chunk bytes still require a ticket, which requires the download token from the decrypted envelope. The early metadata response is what lets the recipient derive the share key. It also means a leaked link reveals size before the password is entered, and a share created by a buggy client can embed Argon2id parameters below the floor. The server cannot see those parameters. They are inside the ciphertext. The website and `arkfile-client` both reject a sub-floor KDF after decrypt. The API contract for the next client needs that check stated as mandatory, next to the ticket flow. No change to existing shares.

## 5. Website and arkfile-client

Vault operations otherwise line up: register, login, re-registration, TOTP and security keys, backup-code recovery, upload and download, tags, share create/list/revoke, anonymous receive, export, contact info, credits, manual top-up, Bitcart, and subscriptions. The CLI agent and the browser Account Key cache do the same job on different platforms.

### Medium: dedup caches only the first file-list page

`GET /api/files` is cursor-paginated, default 100, maximum 500 (`handlers/files.go`). `list-files`, `download`, and `export` in `arkfile-client` walk `next_cursor`. The login digest cache does not. The browser calls `GET /api/files` once with no cursor (`client/static/js/src/auth/login.ts`) and decrypts that page into the dedup map. `populateDigestCache` in `cmd/arkfile-client/main.go` requests `limit=1000&offset=0`. The server ignores `offset` and clamps the limit to 500, and that function does not follow `next_cursor`. A vault larger than one page can upload a duplicate of an older file without a warning. Plaintext digests stay on the client either way. The two clients also disagree on how many files they cover: the website stops at the default page of 100, and the CLI agent cache stops at the clamped page of 500.

Remediation: both clients should use the same cursor walk `fetchAllOwnerFiles` already uses, and the CLI should stop sending `offset`. The server can keep ignoring `offset` so old binaries do not break.

### Lower: local integrity tools are not the same set

`arkfile-client backup-manifest` creates and checks `arkbackup-manifest.json` for a folder of bundles. The website has no equivalent. The website's Verify File panel hashes a local file and compares it to an expected digest. The CLI checks that digest at the end of download and has no separate verify command. Someone moving between the two clients does not get the same offline checks. Add a small `arkfile-client verify-file` that reads a path and a digest and prints match or mismatch, with no server call. Add the manifest behavior to the website only if folder backups are part of the web product. Neither change affects stored data.

## Order of work

Do not flag production accounts or rotate OPAQUE server keys until re-registration requires a real password proof. Then cap request bodies, and stop treating `Accept-Language` as an unbounded bucket. Canonical chunk size and hash recomputation can follow in the same upload change so the next client has one rule. Log redaction and the dedup-cache walk are safe to ship with an ordinary `prod-update.sh` and do not change records already stored.
