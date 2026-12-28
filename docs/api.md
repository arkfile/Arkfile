# Arkfile API Reference

This document provides a reference for the Arkfile API. It is intended for developers who wish to integrate their applications with the Arkfile platform.

## Authentication

Arkfile uses JSON Web Tokens (JWT) after OPAQUE authentication and MFA. Tokens should be included in the `Authorization` header of your HTTP request with the `Bearer` scheme.

`Authorization: Bearer <your-jwt-token>`

**Token Lifecycle:**
- **30-minute access tokens**
- **Automatic refresh**: Clients renew at about 25 minutes
- **Revocation on authenticated requests**: `TokenRevocationMiddleware` checks the per-token revocation list and the per-user `user_jwt_revocations` row on each authenticated request
- **User-wide cache**: The per-user revocation timestamp may be cached in-process for up to 30 seconds

Tokens can be obtained by completing the OPAQUE authentication flow via the `/api/opaque/login/*` endpoints, then completing MFA. Arkfile uses a username-based authentication system. Accounts are not keyed by email.

A stolen access token remains subject to its expiry, the login family's six-hour idle limit, and revocation checks. Logout ends the current login family. `POST /api/auth/revoke-all`, admin force-logout, and refresh-token reuse write a user-wide revocation so existing access tokens for the account fail on the next checked request.

## Endpoints

The tables below list every current HTTP endpoint exposed by Arkfile v1.  
`AUTH` column shows whether the request needs an **Access Token**, **MFA Token**, **Admin Token** or is **Public**.

---

### 1 - Configuration (Public)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/config/argon2` | Get Argon2 parameters for client-side crypto | Public |
| GET | `/api/config/password-requirements` | Get password validation requirements | Public |
| GET | `/api/config/chunking` | Get chunking parameters for uploads/downloads | Public |
| GET | `/api/config/file-tags` | Get owner file-tag limits (`maxTagsPerFile`, `maxTagLength`, `maxTagsPerFilterQuery`) | Public |
| GET | `/api/version` | Get application version | Public |

---

### 2 - Authentication & Session

Arkfile uses the OPAQUE PAKE (Password-Authenticated Key Exchange) protocol for secure authentication without transmitting passwords.

#### User Registration (Multi-Step OPAQUE)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/opaque/register/response` | OPAQUE registration step 1 - server response | Public |
| POST | `/api/opaque/register/finalize` | OPAQUE registration step 2 - finalize registration | Public |

The finalize request also carries the client-generated `account_kdf_salt` as canonical base64 for exactly 32 bytes and `account_kdf_profile: 1`. These are public file-key derivation metadata, not OPAQUE inputs, and are stored atomically with the new account.

#### User Login (Multi-Step OPAQUE)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/opaque/login/response` | OPAQUE login step 1 - server response | Public |
| POST | `/api/opaque/login/finalize` | OPAQUE login step 2 - finalize and get tokens | Public |
| POST | `/api/opaque/reregister/response` | OPAQUE re-registration ceremony step 1 (for flagged accounts) | Re-registration handoff token |
| POST | `/api/opaque/reregister/finalize` | OPAQUE re-registration ceremony step 2 (for flagged accounts) | Re-registration handoff token |
| GET | `/api/opaque/health` | Health probe for OPAQUE service | Public |

When an operator has flagged an account for OPAQUE credential rotation, `/api/opaque/login/response` returns HTTP `409` with stable error code `account_requires_reregistration`. The response `data` carries a short-lived `reregistration_token` (audience `arkfile-reregistration`), the authoritative `file_count`, the preserved `account_kdf_salt` and `account_kdf_profile`, and, when the user owns files, a single Account-Key-encrypted `verifier` sample (`file_id`, `owner_username`, `encrypted_filename`, `filename_nonce`). The client confirms the entered password by test-decrypting the verifier with the derived Account Key before completing the ceremony, then re-binds `opaque_user_data` via the `reregister` endpoints and continues into the normal MFA flow. Files, shares, MFA enrollment, account KDF metadata, and settings are preserved.

Admin accounts never receive this response from the public login. A flagged admin on `/api/opaque/login/response` gets the same generic authentication failure as any other bad login, so the public endpoint does not reveal which accounts are admins, and `/api/opaque/reregister/*` refuses admin accounts with HTTP 403. Admins re-register through the admin login below.

#### Admin Login (Multi-Step OPAQUE)

These routes are reachable only over a direct local connection on the server (see Session Management). `arkfile-admin` is the only client.

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/login/response` | Admin OPAQUE login step 1 | Direct local connection |
| POST | `/api/admin/login/finalize` | Admin OPAQUE login step 2 | Direct local connection |
| POST | `/api/admin/reregister/response` | Admin OPAQUE re-registration step 1 (flagged admin accounts) | Marked re-registration handoff token, direct local connection |
| POST | `/api/admin/reregister/finalize` | Admin OPAQUE re-registration step 2 | Marked re-registration handoff token, direct local connection |

When the admin account is flagged, `/api/admin/login/response` returns the same `409 account_requires_reregistration` shape as the user login, with a handoff token marked as an admin login and delivered only in the JSON body. The admin re-registration routes accept only that marked token and only for an account whose `is_admin` flag is set; anything else gets HTTP 403 `reregistration_token_invalid`. Finalize replaces the single OPAQUE record, clears the flag, and returns a marked temporary MFA token, so the second factor completes as a normal admin login.

#### Bootstrap Registration (Initial Admin Setup)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/bootstrap/register/response` | Bootstrap registration step 1 | Public |
| POST | `/api/bootstrap/register/finalize` | Bootstrap registration step 2 | Public |

#### Session Management

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/refresh` | Exchange refresh token for new access token | Refresh Cookie |
| POST | `/api/logout` | End the current login family and clear browser cookies | Access |
| GET | `/api/auth/crypto-metadata` | Get username, public Account Key salt, and KDF profile | Access (approval not required) |

Every completed full login has a server-side family. A family ends after six hours without a user-started authenticated request, or 24 hours after sign-in, whichever comes first. `POST /api/refresh` does not count as activity and returns `session_expires_at`, which stays constant across rotations. Requests and refresh attempts return HTTP 401 with `error` set to `session_idle`, `session_absolute`, or `session_logged_out`. A file upload or download already in progress at 24 hours may continue until it finishes, goes quiet for 30 minutes, or reaches 36 hours from sign-in. `POST /api/logout` ends only the caller's family and clears browser session cookies. Other logins for the same account remain active. Logout remains idempotent when the presented JWT has already been revoked, provided it is still correctly signed and unexpired. A full access token without a `family_id` claim is refused with HTTP 401.

A marked admin login (one that started at `/api/admin/login/*`, bootstrap, or admin re-registration) ends 60 minutes after login or after 15 minutes without an admin request, whichever comes first. The idle end uses the same `session_idle` code; its message names the 15-minute admin limit. A marked token is accepted only over a direct local connection (a loopback peer with no `X-Arkfile-Peer`, `X-Forwarded-For`, `X-Real-IP`, or `Forwarded` header), only from the `Authorization` header, and only on admin routes, the MFA routes `arkfile-admin` uses, `/api/refresh`, and `/api/logout`; other routes refuse it with HTTP 403. Marked logins are never given browser cookies. An unmarked token, including a website or `arkfile-client` login of an admin account, gets HTTP 403 on admin routes. The public proxy answers 404 for `/api/admin`, `/api/admin/*`, and `/api/bootstrap/*`; the Go server answers 403 when one of those requests is not a direct local connection.

#### Token Revocation (Require MFA)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/revoke-token` | Revoke a specific token | MFA |
| POST | `/api/auth/revoke-all` | Revoke all tokens for the user (refresh tokens + active JWTs, immediately) | MFA |

---

### 3 - Multi-Factor Authentication (MFA)

Arkfile requires a second factor for all accounts. Each user may enroll up to **two** methods: one authenticator app (TOTP) and one security key (WebAuthn). At login the user completes OPAQUE authentication, then satisfies **one** enrolled second factor. Every MFA-challenge response includes `mfa_methods` (an array of enrolled factors, including when only one is enrolled). When more than one factor is enrolled, the client shows a method picker.

Security key labels are optional, user-private (encrypted inside `credential_data`), and never exposed to administrators. Backup codes are account-level (10 codes); they are regenerated on first enrollment, factor replacement (path B / reset), admin full reset, and explicit user regenerate -- but **not** when adding the complementary second factor or when removing one factor while another remains.

#### MFA Setup and Management (Require Access or MFA Token)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/mfa/setup` | Initialize TOTP setup for user account | Access or MFA Token |
| POST | `/api/mfa/verify` | Complete TOTP setup by verifying a test code | Access or MFA Token |
| POST | `/api/mfa/webauthn/register/begin` | Start security-key enrollment; returns WebAuthn options and backup codes | Access or MFA Token |
| POST | `/api/mfa/webauthn/register/finish` | Complete security-key enrollment with browser credential JSON | Access or MFA Token |
| GET | `/api/mfa/status` | Check MFA enablement, enrolled methods, and pending setup | Access |
| GET | `/api/mfa/credentials` | List enrolled MFA credentials (includes user-private WebAuthn labels) | Access |
| DELETE | `/api/mfa/credentials/:credential_id` | Remove one enrolled factor; force-logout all sessions | Access |
| PATCH | `/api/mfa/credentials/:credential_id/label` | Update user-private security key label | Access |
| POST | `/api/mfa/backup-codes/regenerate` | Replace all backup codes (explicit user action) | Access |
| POST | `/api/mfa/credentials/totp/add` | Start TOTP enrollment as a second factor (no new backup codes) | Access |
| POST | `/api/mfa/credentials/webauthn/register/begin` | Start security-key enrollment as a second factor | Access |
| POST | `/api/mfa/credentials/webauthn/register/finish` | Complete second-factor security-key enrollment | Access |
| POST | `/api/mfa/reset` | Reset one factor after backup-code recovery (`method_type`: `totp` or `webauthn`) | Full Access or Reset Token |
| POST | `/api/mfa/recover-with-backup-code` | Consume backup code and issue reset token (path B step 1) | MFA Token |

#### MFA Authentication (Require MFA Token)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/mfa/auth` | Complete MFA with TOTP code or emergency backup code (`is_backup: true`) | MFA Token |
| POST | `/api/mfa/webauthn/auth/begin` | Start security-key authentication; returns WebAuthn assertion options | MFA Token |
| POST | `/api/mfa/webauthn/auth/finish` | Complete security-key authentication with browser credential JSON | MFA Token |

**CLI parity (`arkfile-client` / `arkfile-admin`):**

| Command | Purpose |
|---------|---------|
| `setup-mfa [--add-second] [--mfa-method totp\|webauthn] [--label TEXT]` | First enrollment or add complementary second factor |
| `mfa list` | List your enrolled methods (includes WebAuthn labels) |
| `mfa remove --credential-id ID --confirm` | Remove one factor (force-logout) |
| `mfa regenerate-backup-codes --confirm` | Explicit backup code rotation |
| `mfa set-label --credential-id ID --label TEXT` | Rename your security key label |
| `recover-mfa [--method-type totp\|webauthn] [--code CODE]` | Path B factor replacement |
| `login --mfa-method … [--credential-id …]` | Dual-method login picker (interactive if omitted) |
| `arkfile-admin list-user-mfa --username USER` | Admin credential metadata (no labels) |
| `arkfile-admin reset-user-mfa --username USER [--credential-id ID] --confirm` | Full or scoped admin reset |

**WebAuthn request bodies:** `register/finish` and `auth/finish` accept `{ "credential": <PublicKeyCredential JSON from browser> }`.

**OPAQUE / admin login finalize and re-registration complete responses** share one MFA-challenge contract when a second factor is still required:

| Field | Meaning |
|--------|---------|
| `requires_mfa` | Always `true` for this challenge |
| `requires_mfa_setup` | `true` when the account has no completed factor yet |
| `mfa_methods` | Always present as an array. Enrolled factors when setup is complete; `[]` when setup is required |
| `pending_mfa_method` | Present only during setup when an in-progress enrollment exists (`totp` or `webauthn`) |
| `temp_token` | Temporary MFA-tier token for the next enrollment or verification step |

Clients must route from `mfa_methods` (and `pending_mfa_method` for setup). They must not invent a default factor when the list is empty.

#### MFA Authentication Flow

Login always involves two steps:

1. **OPAQUE Authentication**: User performs OPAQUE login via `/api/opaque/login/*` (admins use `/api/admin/login/*`). If a second factor is still required, this returns a temporary MFA token plus the MFA-challenge fields above.

2. **MFA Verification**: User completes one enrolled method -- TOTP via `/api/mfa/auth`, or security key via `/api/mfa/webauthn/auth/begin` then `/api/mfa/webauthn/auth/finish`. Upon success, the server returns the full access token and refresh token.

**Emergency backup code (path A):** POST `/api/mfa/auth` with `is_backup: true` and a 10-character backup code. Issues a full access token without changing the enrolled second factor.

**Re-enroll with backup code (path B):** POST `/api/mfa/recover-with-backup-code` (consumes the code, returns a reset-tier token), then POST `/api/mfa/reset` with that token to receive new enrollment material and fresh backup codes.

---

### 4 - Files

All file operations require TOTP authentication unless otherwise noted.

#### File Listing & Metadata

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/files` | Cursor-paginated owner file list (includes opaque `encrypted_tags` / `tags_nonce` / `tags_revision` when present) | MFA |
| POST | `/api/files/metadata/batch` | Get metadata for multiple files (lightweight; no tags) | MFA |
| GET | `/api/files/:fileId/meta` | Get metadata for a single file (includes tags fields and `tags_revision`) | MFA |
| PUT | `/api/files/:fileId/tags` | Replace opaque owner tags under optimistic concurrency | MFA |
| DELETE | `/api/files/:fileId` | Delete a file | MFA |

`GET /api/files` is newest-first (`upload_date DESC`, then `file_id DESC`) and uses opaque cursor pagination. Query params: `limit` (default 100, max 500) and optional `cursor` (the prior response's `next_cursor`). The response includes `files`, `storage`, `limit`, `returned`, `has_more`, and `next_cursor` (`null` when exhausted). Clients must treat `cursor` / `next_cursor` as opaque. Malformed cursors return HTTP 400 with message `invalid cursor`. Tag filtering remains client-side after decrypt; the server never accepts plaintext tag query params.

Owner file tags are optional client-encrypted organization metadata. `POST /api/uploads/init` accepts optional opaque `encrypted_tags` and `tags_nonce` (both present or both omitted). When non-empty, `encrypted_tags` must be at most 1024 base64 characters and `tags_nonce` must decode to exactly 12 bytes; violations return `invalid_tags`. `PUT /api/files/:fileId/tags` requires `expected_revision` plus both tag fields. A non-empty list sends ciphertext and nonce; removing the final tag sends both fields as empty strings. On success the server increments `tags_revision` and returns the new revision. A stale `expected_revision` returns HTTP 409 with code `tags_revision_conflict` and no refreshed metadata. Official clients may add one tag or a comma-separated list in a single update, while remove/replace stay single-tag; the server cannot inspect plaintext lists. The lightweight `POST /api/files/metadata/batch` endpoint does not include tags.

#### Chunked Uploads

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/uploads/init` | Begin a multi-part upload, returns `sessionId` | MFA |
| POST | `/api/uploads/:sessionId/chunks/:chunkNumber` | Upload numbered chunk | MFA |
| POST | `/api/uploads/:sessionId/complete` | Finish the upload and assemble the file | MFA |
| GET | `/api/uploads/:sessionId/status` | Check upload progress | MFA |
| DELETE | `/api/uploads/:sessionId` | Cancel and discard the upload session | MFA |

Chunk PUT is idempotent for the same `(session, chunk_number, X-Chunk-Hash)`: a replay after a lost response returns HTTP 200 with the stored etag and does not re-append to the streaming hashes or re-upload to storage. A different hash for an already-recorded chunk number returns HTTP 409 with `chunk_hash_conflict`.

Complete is idempotent for the owner of an upload session that already completed: a repeat after a lost response returns HTTP 200 with the stored `file_id`, `storage_id`, `encrypted_stream_sha256`, and the current storage totals, and performs no storage, accounting, or replication work. Any other session status that is not `in_progress` still returns HTTP 400.

Browser and CLI clients retry individual chunk uploads and downloads on transient failures (network errors, HTTP 408/429/5xx) with exponential backoff before aborting that file transfer.

#### Chunked Downloads

All file downloads use the chunked download API. Files are stored and downloaded in encrypted chunks, with each chunk independently encrypted using AES-GCM.

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/files/:fileId/chunks/:chunkIndex` | Download a specific encrypted chunk | MFA |

**Download Flow:**
1. Fetch file metadata via `GET /api/files/:fileId/meta`
2. Download each chunk sequentially (0 to totalChunks-1)
3. Decrypt each chunk using AES-GCM with the FEK
4. Combine decrypted chunks into the final file

Every encrypted content chunk has the same layout: a 12-byte nonce prefix, ciphertext, and a 16-byte authentication tag. The owner FEK envelope is separate encrypted metadata and is not embedded in chunk zero.

#### Backup Export

Export files as self-contained `.arkbackup` version 2 bundles for offline decryption. The bundle begins with magic bytes ARKB and a version field, followed by length-prefixed JSON metadata and the encrypted ciphertext stream matching the stored object. Metadata includes `owner_username`, the public `account_kdf_salt` and `account_kdf_profile`, the owner FEK envelope, encrypted owner metadata, file identifiers, and chunk parameters.

Encrypted owner metadata in the bundle is `encrypted_filename` / `filename_nonce`, `encrypted_sha256sum` / `sha256sum_nonce`, and, when present, `encrypted_tags` / `tags_nonce` and `encrypted_password_hint` / `password_hint_nonce`. The hint pair is opaque Account Key ciphertext (AAD label `encrypted_password_hint`) copied verbatim from the owner's file record; the server never decrypts it. Both hint fields are omitted when no hint was saved, and bundles without them remain valid.

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/files/:fileId/export` | Download `.arkbackup` bundle | JWT + MFA (session cookie or Bearer) |

The export GET is a normal protected route under the full-session MFA stack (JWT, token revocation, approval, full-token, and current-MFA checks). Browsers authenticate with the `__Host-arkfile-token` session cookie, which `CookieTokenMiddleware` copies into the Authorization header; the CLI sends `Authorization: Bearer`. The former `POST /api/files/:fileId/export-token` endpoint and the `?token=` query credential have been removed, so no credential ever appears in a URL.

**Browser export flow:** The per-row Export Backup button refreshes the session and starts a native download through a hidden same-origin anchor; the response's `Content-Disposition` names the file `<file_id>.arkbackup`. Export selected uses the same per-file GET: with the File System Access directory picker it streams each response body into a writable under a readable reserved name (`photo.png.arkbackup`), and without the picker it starts one native download per file. There is no batch endpoint and no server-side archive.

**CLI export flow:** `arkfile-client export --file-id <uuid> [--output PATH]` writes one bundle to an exact path (default `<file-id>.arkbackup`), replacing it only after a complete successful download. Repeatable `--file-id`, `--tags`, or `--all` with `--output-dir DIR` export many files sequentially with the same Bearer GET, naming bundles after decrypted filenames and never replacing existing entries.

**Offline decryption:** `arkfile-client decrypt-blob --bundle <file>.arkbackup --output <file>` decrypts a bundle locally with no server access required. Repeatable `--bundle` or `--bundle-dir DIR` with `--output-dir` restores many bundles, grouped by Account Key with one password entry per group; `--inspect` shows decrypted owner metadata without reading payloads. `--username` is optional; when supplied, it must match every bundle's `owner_username`.

**Local file check:** `arkfile-client verify-file --file PATH --sha256 HEX` streams SHA-256 of a local file and compares it to the expected digest. It takes no password and does not contact the server. A match prints the digest. A mismatch exits non-zero.

**Integrity manifest:** `arkfile-client backup-manifest create|verify --bundle-dir DIR` writes or checks an optional local `arkbackup-manifest.json` listing only each bundle's stored name, `file_id`, bundle version, byte length, and whole-bundle SHA-256. It needs no password and no server.

---

### 5 - File Sharing

File sharing is split into two namespaces:
- **Authenticated endpoints** (`/api/shares`) - for share owners to manage shares
- **Public endpoints** (`/api/public/shares`) - for recipients to access shared files

#### Authenticated Share Management (Require MFA)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/files/:fileId/envelope` | Get file envelope for share creation | MFA |
| POST | `/api/shares` | Create a new share (file_id in body) | MFA |
| GET | `/api/shares` | List shares owned by user | MFA |
| POST | `/api/shares/:id/revoke` | Revoke a share (soft delete) | MFA |

#### Public Share Access (Rate-Limited, No Auth)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/shared/:id` | Share access page (pretty URL) | Public |
| GET | `/api/public/shares/:id/envelope` | Get share envelope (encrypted FEK + metadata) | Public |
| POST | `/api/public/shares/:id/ticket` | Exchange download token for short-lived share ticket | Public |
| GET | `/api/public/shares/:id/metadata` | Get metadata for chunked download | Share ticket |
| GET | `/api/public/shares/:id/chunks/:chunkIndex` | Download a specific encrypted chunk | Share ticket |

**Share Download Flow:**
1. Open `/shared/:id` (or use CLI) and fetch the share envelope from `/api/public/shares/:id/envelope`
2. Decrypt envelope with share password to obtain FEK and Download Token
3. Exchange the Download Token for a short-lived share ticket via `/api/public/shares/:id/ticket`
4. Fetch metadata with `X-Share-Ticket`. The envelope endpoint stays open so the recipient can obtain the salt and ciphertext before deriving the share key. Metadata and chunk downloads require the ticket.
5. Download each chunk sequentially using the share ticket
6. Decrypt each chunk using AES-GCM with the FEK

The Download Token is cryptographically bound to the share via AAD (Additional Authenticated Data), preventing token reuse across different shares. Chunk requests use a short-lived share ticket rather than the static download token. The ticket is bound to the recipient's entity ID and expires in 10 minutes. Clients refresh it and retry a 403.

After decrypting the share envelope, every client must validate the embedded `kdf_params` against the compile-time Argon2id floors before using the derived share key. The algorithm must be `argon2id`, and memory, iterations, parallelism, and derived key length must each be at least the floors in `crypto/argon2id-params.json` (the same floors `crypto.ValidateShareKDFParams` enforces). A missing or weaker parameter block means the envelope is rejected. The server cannot see these parameters because they are inside the encrypted envelope.

---

### 6 - Credits System

#### User Endpoints (Require MFA)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/credits` | Get current user's credit balance | MFA |
| POST | `/api/billing/invoice` | Create a Bitcoin/Monero top-up invoice through Bitcart | MFA |
| GET | `/api/billing/invoice/:invoice_id` | Get the status of one of the user's invoices | MFA |

#### Bitcoin and Monero Invoice Top-Ups (Bitcart)

When `ARKFILE_PAYMENTS_ENABLED=true`, `/api/credits` includes `payments: { enabled, min_top_up, max_top_up }`. `POST /api/billing/invoice` takes `{ "amount_usd": "12.50", "request_id": "<optional UUID>" }` and returns `{ invoice_id, status: "pending", amount_usd_microcents, checkout_url, provider: "bitcart" }`. The amount must be whole cents within the configured range. The request returns 403 when payments are disabled, 409 while the user has an active or trialing subscription or when the same `request_id` is retried, 429 when the user already holds five unpaid (`creating` or `pending`) invoices, and 502 when Bitcart cannot create the invoice or offers an on-chain payment method that requires zero confirmations. Arkfile sends Bitcart only the USD price, the currency, the store id, the notification URL, and `order_id` set to the opaque Arkfile `invoice_id`; it sends no username, email, or redirect URL. Clients open `checkout_url` in a new tab or browser and keep polling the status endpoint.

`GET /api/billing/invoice/:invoice_id` returns the stored invoice. While the invoice is open it also returns `checkout_url`, and the server refreshes the status from Bitcart at most once every 10 seconds per invoice. Local statuses are: `creating` (Arkfile row written, Bitcart call in progress), `pending` (waiting for payment), `confirming` (Bitcart has seen a payment, reported as `paid`, `unconfirmed`, or `confirmed`, but has not marked it `complete`; no balance is credited yet), `paid` (Bitcart `complete`; the balance was credited exactly once), `expired` (Bitcart `expired`), and `failed` (Bitcart `invalid` or `refunded`, or invoice creation failed). Status only moves forward. `paid` never changes. A late Bitcart `complete` on an `expired` or `failed` invoice still credits, because the Bitcart operator can manually mark an expired invoice complete. A `complete` invoice is credited only when Bitcart reports the paid payment method (`payment_id`) and that method required at least one confirmation or was Lightning; otherwise the lookup fails and nothing is credited.

`POST /api/webhooks/bitcart` (public) receives Bitcart instant payment notifications. Bitcart does not sign them, so the body is treated only as a hint: the handler reads `id`, looks up the matching local invoice, then fetches that invoice from the Bitcart API and checks that its id, `order_id`, store id, currency (USD), and USD price all match the stored invoice before applying the status. The status in the notification body is ignored. Unknown invoice ids, already paid invoices, and repeats within 2 seconds get a 200 acknowledgement with no lookup. A Bitcart lookup failure or a field mismatch returns 502 and changes nothing. The server also runs a reconciler every minute, so a lost notification only delays the credit. Each pass checks up to 50 invoices, least recently checked first: every `pending` or `confirming` invoice, plus `expired` or `failed` invoices created in the last 72 hours that were not checked in the last 30 minutes. An open invoice that Bitcart cannot report is closed locally (`pending` to `expired`, `confirming` to `failed`) once it is 48 hours old, and a `creating` invoice older than 15 minutes is marked `failed`.

`GET /api/admin/payments/provider-check` (admin) reads the Bitcart store and checks that the API token is accepted, that the transaction speed is at least 1, that the underpaid percentage is 0, and that the email requirement and anonymous invoice creation are off. It returns `{ provider, passed, checks: [{ name, status, detail }] }` where `status` is `ok`, `warn`, or `fail`, and `passed` is false when any check fails. It returns 403 when payments are disabled. `arkfile-admin payments check` calls it; the server also runs it once at startup and logs any warning or failure.

#### Admin Endpoints (Require Admin Token)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/credits` | Get all users' credits | Admin |
| GET | `/api/admin/credits/:username` | Get specific user's credits | Admin |
| POST | `/api/admin/credits/:username` | Adjust user's credits (add/subtract) | Admin |
| PUT | `/api/admin/credits/:username` | Set user's credits to specific value | Admin |

#### Subscriptions (Require MFA)

When `ARKFILE_SUBSCRIPTIONS_ENABLED=true`, `/api/credits` includes `billing_mode` (`free`, `payg`, or `subscribed`) and a `subscription` object. Paid checkout and portal URLs also require `ARKFILE_SUBSCRIPTION_BRIDGE_ENABLED=true`. Arkfile stores only opaque `checkout_id` and `subscription_ref` values. Processor customer IDs, card data, and usernames never cross to the bridge.

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/subscriptions/plans` | List public subscription plans | MFA |
| GET | `/api/subscriptions/me` | Get the current user's subscription and billing mode | MFA |
| POST | `/api/subscriptions/checkout` | Start paid checkout for `{ "plan_id": "..." }` | MFA |
| POST | `/api/subscriptions/portal` | Start the paid-subscription management portal | MFA |
| POST | `/api/webhooks/subscription-bridge` | Receive HMAC-signed Subscription Bridge callbacks | Public |

`POST /api/subscriptions/checkout` returns `{ checkout_url, checkout_id }`. The browser or CLI opens `checkout_url` on the bridge. The request returns 403 when subscriptions are disabled, 503 when paid checkout is disabled, and 409 when the user already has an active subscription. If the same user already has a pending checkout for that plan, the request returns the existing `checkout_id` with a fresh start URL. A pending checkout for a different plan returns 409 until that checkout expires. `POST /api/subscriptions/portal` returns `{ portal_url }` for a bridge-backed subscription and 400 when there is no paid subscription to manage. Gift subscriptions never call the bridge.

`POST /api/webhooks/subscription-bridge` verifies `Subscription-Bridge-Signature` with the HKDF-derived callback key, rejects bodies larger than 64 KiB, and applies a callback only when `state_version` is newer than the stored version. Duplicate `event_id` values are acknowledged without a second state change. While a subscription is active, trialing, past due, or canceled through period end, `POST /api/billing/invoice` returns 409.

Admin subscription endpoints:

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/subscriptions/plans` | List all plans | Admin |
| POST | `/api/admin/subscriptions/plans` | Create or update a plan | Admin |
| GET | `/api/admin/subscriptions/users/:username` | Show one user's subscription | Admin |
| POST | `/api/admin/subscriptions/users/:username/grant-gift-subscription` | Grant a time-limited gift subscription | Admin |
| POST | `/api/admin/subscriptions/users/:username/cancel-gift-subscription` | End a gift subscription | Admin |
| POST | `/api/admin/subscriptions/users/:username/sync` | Reconcile one paid subscription from the bridge | Admin |
| POST | `/api/admin/subscriptions/reconcile` | Reconcile bridge subscriptions and expire due gifts | Admin |

There is no admin API that cancels a paid bridge subscription locally. Paid cancel happens in the processor portal or processor dashboard; Arkfile learns the result from a bridge callback or reconcile.

---

### 7 - Administration

All admin endpoints require JWT authentication with admin privileges.

#### User Management

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/users` | List all users | Admin |
| GET | `/api/admin/sessions` | List open login sessions. Optional `username` query limits the list to one account | Admin |
| POST | `/api/admin/users/:username/approve` | Approve a pending user | Admin |
| GET | `/api/admin/users/:username/status` | Get user approval status | Admin |
| PUT | `/api/admin/users/:username/storage` | Update user storage limit | Admin |
| POST | `/api/admin/users/:username/revoke` | Revoke a user (sets `is_approved = false`) | Admin |
| DELETE | `/api/admin/users/:username` | Delete user and all associated data | Admin |
| PUT | `/api/admin/users/:username` | Update user properties (`is_admin`, `is_approved`, `storage_limit_bytes`) | Admin |
| POST | `/api/admin/users/:username/force-logout` | Revoke all JWT + refresh tokens for a user | Admin |
| POST | `/api/admin/users/:username/reset-mfa` | Full MFA reset (delete credentials, backup codes, usage logs; force-logout) | Admin + MFA |
| POST | `/api/admin/users/:username/flag-reregistration` | Flag one account for one-time OPAQUE re-registration (deletes OPAQUE record only; force-logout) | Admin + MFA |
| POST | `/api/admin/users/flag-reregistration-all` | Flag every active account for OPAQUE re-registration (full-deployment OPAQUE key rotation) | Admin + MFA |

#### User Inspection (Admin)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/users/:username/files` | List files owned by a user | Admin |
| GET | `/api/admin/users/:username/shares` | List shares owned by a user | Admin |
| GET | `/api/admin/users/:username/contact-info` | View a user's contact information | Admin |

#### File/Share Management (Admin)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| DELETE | `/api/admin/files/:fileId` | Delete a specific file (storage + DB + associated shares) | Admin |
| POST | `/api/admin/shares/:shareId/revoke` | Revoke a specific share | Admin |

#### File Export (Disaster Recovery)

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/files/:fileId/export` | Export any user's `.arkbackup` bundle | Admin |

The admin can export any user's file as an `.arkbackup` bundle for disaster recovery. The admin cannot decrypt the bundle -- it requires the file owner's password.

#### System Monitoring

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/system/status` | Get system status and storage stats | Admin |
| GET | `/api/admin/system/health` | Get system health status | Admin |
| POST | `/api/admin/system/prepare-user-secret-master-rotation` | Issue user-secret rotation mandate | Admin + MFA |
| POST | `/api/admin/system/prepare-envelope-master-rotation` | Issue envelope master key rotation mandate | Admin + MFA |
| POST | `/api/admin/system/rotate-jwt-keys` | Rotate JWT signing keys (new active version, both tiers) | Admin + MFA |
| POST | `/api/admin/system/retire-jwt-key-version` | Retire a superseded JWT signing key version | Admin + MFA |
| POST | `/api/admin/system/rotate-opaque-keys` | Atomic OPAQUE server key rotation (flag all + replace keys + force-logout) | Admin + MFA |
| POST | `/api/admin/system/replace-opaque-keys` | Replace OPAQUE server keys only (requires all accounts flagged first) | Admin + MFA |
| GET | `/api/admin/security/events` | Get security event logs | Admin |

#### Storage Management (Multi-Backend)

These endpoints manage multi-provider storage redundancy. All operations are admin-only. In single-provider mode (no secondary configured), status endpoints still work and report the single provider.

**Provider Status and Sync**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/storage/status` | Get configured providers, file counts, sync status, costs | Admin |
| GET | `/api/admin/storage/sync-status` | Detailed breakdown of file locations and replication gaps | Admin |

`GET /api/admin/storage/status` returns an array of providers with role, stats (total_objects, total_size_bytes), cost info, and per-provider file location counts (active, pending, failed, delete_failed). Also returns aggregate replication status (total_files, fully_replicated, partially_replicated).

`GET /api/admin/storage/sync-status` returns a combination matrix showing how many files exist on each provider combination (on_primary_only, on_secondary_only, on_all_configured, etc.), plus lists of failed and orphaned blob locations.

**Copy Operations (Background Tasks)**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/storage/copy-all` | Copy all files from one provider to another | Admin |
| POST | `/api/admin/storage/copy-user-files` | Copy all files for a specific user between providers | Admin |
| POST | `/api/admin/storage/copy-file` | Copy a single file between providers | Admin |

All copy endpoints return a `task_id` immediately. The copy operation runs in a background goroutine. Use `task-status` to poll progress.

**Request body for `copy-all`:**
```json
{
    "source_provider_id": "seaweedfs-local",
    "destination_provider_id": "wasabi-us-central-1",
    "verify": true,
    "skip_existing": true
}
```

`copy-user-files` adds a `"username"` field. `copy-file` uses `"file_id"` instead of username and does not accept `skip_existing`.

When `verify` is true, the SHA-256 hash computed during the streaming copy is compared against `stored_blob_sha256sum`. Files with NULL hash (uploaded before multi-backend) are copied but not hash-verified.

**Task Management**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/storage/task/:taskId` | Get status and progress of a background task | Admin |
| POST | `/api/admin/storage/cancel-task/:taskId` | Request cancellation of a running task | Admin |

Task status response includes `progress_current`, `progress_total`, `status` (pending/running/completed/failed/canceled), and a `details` JSON object with per-file counts (copied, skipped, failed) and bytes transferred.

**Provider Role Management**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/storage/set-primary` | Promote a secondary provider to primary | Admin |
| POST | `/api/admin/storage/set-secondary` | Promote tertiary or demote primary to secondary | Admin |
| POST | `/api/admin/storage/set-tertiary` | Demote secondary to tertiary | Admin |
| POST | `/api/admin/storage/swap-providers` | Swap primary and secondary roles | Admin |

All role change endpoints accept `{"provider_id": "..."}` (except `swap-providers` which takes an empty body). Both affected providers undergo connectivity verification (1 MB upload, verify, delete) before the change is applied. Role changes persist across server restarts (DB-authoritative).

**Storage Verification**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/storage/verify-storage` | Round-trip connectivity test (upload, verify hash, delete) | Admin |
| POST | `/api/admin/storage/verify-all` | HEAD-check all active file locations across providers | Admin |

`verify-storage` accepts `{"provider_id": "..."}` (defaults to primary if omitted). Updates `last_verified_at` on success.

`verify-all` accepts `{"provider_id": "...", "fix": false, "concurrency": 10}`. Returns a task_id. The background task performs HEAD requests against every active `file_storage_locations` row to confirm S3 objects exist and sizes match. With `fix: true`, missing files are marked with status `"missing"` in the DB.

**Cost Tracking**

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/storage/set-cost` | Set monthly cost per TB for a provider | Admin |

Request: `{"provider_id": "wasabi-us-central-1", "cost_per_tb_cents": 799}` (799 = $7.99/TB/month).

#### Alerts

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin/alerts/summary` | Get storage health warnings and alert counts | Admin |

Returns counts for unreachable providers, replication failures, sync gaps, orphaned blobs, and stale tasks. Called automatically by `arkfile-admin` after login to surface issues immediately.

#### Development/Testing Endpoints

These endpoints are only available when `ADMIN_DEV_TEST_API_ENABLED=true`:

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| POST | `/api/admin/dev-test/users/cleanup` | Clean up test user data | Admin |
| GET | `/api/admin/dev-test/mfa/decrypt-check/:username` | TOTP diagnostic endpoint | Admin |

---

### 8 - Miscellaneous

| Method | Path | Purpose | Auth |
|--------|------|---------|------|
| GET | `/api/admin-contacts` | Returns maintainer contact JSON | Public |
| GET | `/api/oob-payments` | Optional PayNym / BIP47 payment code and Monero address for manual top-ups | Public |

`GET /api/oob-payments` returns `{ configured, paynym, paynym_payment_code, monero_address, admin_contact }`. When nothing is set, `configured` is false and the string fields are empty. Destinations are display-only; operators credit users with `arkfile-admin billing gift` after verifying an on-chain payment.

---

## Error Handling

* 400 Bad Request – invalid request parameters
* 401 Unauthorized – missing or invalid token  
* 403 Forbidden – valid token but insufficient privileges  
* 404 Not Found – resource does not exist  
* 429 Too Many Requests – rate limit exceeded  
* 5xx – internal server errors

All error responses use the structure:

```json
{
  "error": "human-readable message"
}
```

---

## Pagination & Common Query Params

`GET /api/files` uses opaque cursor pagination:

* `?limit=` (default 100, max 500)
* `?cursor=` (omit on the first page; pass `next_cursor` from the previous response)

Example:

```bash
curl -H "Authorization: Bearer $TOK" \
  "https://localhost:8443/api/files?limit=25"

curl -H "Authorization: Bearer $TOK" \
  "https://localhost:8443/api/files?limit=25&cursor=$NEXT_CURSOR"
```

Other list endpoints such as `/api/shares` may still use `limit` / `offset` where documented on those routes.

---

## Versioning

The current API is **v1**.  
Breaking changes will be announced in release notes; clients should pin a minor version via the `X-Arkfile-Version` header when that becomes available in future releases.
