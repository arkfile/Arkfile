# TESTING

## Human Testing Protocol

### Test Scripts

Run from the repository root and stop immediately if any step fails.

Who runs what: scripts that change the deployment or read root-only deployment state (`dev-reset.sh`, `online-integrity-test.sh`) require `sudo`. Every other step runs as your regular user and refuses root. `kotlin-live-interop.sh` also runs as that same user after `e2e-test.sh`. Developer-mode scripts write only under `/tmp/arkfile-*` directories owned by you (mode 700) and never into the repository. `/tmp/arkfile-e2e-test-data` is the single handoff between `e2e-test.sh`, `online-integrity-test.sh` (which only reads it), and `e2e-playwright.sh`; `dev-reset.sh` wipes it and `/tmp/arkfile-integrity-test-data` so every reset starts from clean test state. Playwright traces and screenshots land in `/tmp/arkfile-e2e-test-data/playwright/results` and are kept only when a run fails.

`e2e-playwright.sh` installs Playwright Chromium and Headless Shell into `$HOME/.cache/ms-playwright` when either is missing (`bunx playwright install chromium`, needs network).

1. **All Go unit tests** (no sudo):

```bash
source scripts/setup/build-config.sh && \
export CGO_ENABLED=1 && \
export CGO_CFLAGS="$(cli_fido_cgo_cflags)" && \
export CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PWD")" && \
export GOMAXPROCS="$(get_parallel_jobs)" && \
go test ./... -count=1
```

   To also run Go `-asan` + out-of-tree C ASan/UBSan and OPAQUE cgo fuzzers (no sudo; writes only under `/tmp/arkfile-cgo-sanitizers`):

```bash
bash scripts/testing/test-cgo-sanitizers.sh --fuzz 5s
```

2. **Complete TypeScript checks** (type-check, builds, and unit tests; no sudo):

```bash
bash scripts/testing/test-typescript.sh
```

3. **Crypto benchmarks** (no sudo):

```bash
source scripts/setup/build-config.sh && \
export CGO_ENABLED=1 && \
export CGO_CFLAGS="$(cli_fido_cgo_cflags)" && \
export CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PWD")" && \
export GOMAXPROCS="$(get_parallel_jobs)" && \
go test ./crypto -run '^$' \
  -bench 'Benchmark(Chunk|FEK|DeriveShareKey|ShareEnvelope)' \
  -benchmem -count=3
```

4. **Rebuild/reset the development deployment** (requires Bun 1.3.x already on the host; see `docs/setup.md`):

```bash
sudo bash scripts/dev-reset.sh
```

5. **Offline integrity test** (no sudo):

```bash
bash scripts/testing/offline-integrity-test.sh
```

   The conformance group also runs the Subscription Bridge Protocol v1 fixture suite, pins `subbridge/testdata/protocol-v1.json` by SHA-256, and checks identifier, pairing-root, and canonical auth boundaries. The state group applies a short callback matrix: illegal event/status pairs, stale `state_version`, canceled-then-renewed, and `event_id` reuse with different body bytes. The parsers and kotlin groups run the shared Kotlin JVM fixture, parser, sanitizer, and Go/Kotlin `.arkbackup` interop checks. Those groups need JDK 21.

6. **Primary CLI E2E test** (no sudo):

```bash
bash scripts/testing/e2e-test.sh
```

7. **Online integrity test** (sudo; reads `/tmp/arkfile-e2e-test-data` but does not modify it):

```bash
sudo bash scripts/testing/online-integrity-test.sh
```

   After the privacy canary flows, this script starts the mock Subscription Bridge again and checks the live consumer contract: signed checkout start URL, token field privacy, mock `/v1/start` acceptance, reconcile snapshot agreement with the stored row, fail-closed webhook status codes, and that the pairing root, start token, and callback signature do not appear in post-baseline logs or database deltas.

8. **Playwright E2E test** (no sudo; same user as step 6):

```bash
bash scripts/testing/e2e-playwright.sh
```

9. **Kotlin live interop test** (no sudo; same user as step 6, after e2e):

```bash
bash scripts/testing/kotlin-live-interop.sh
```

   This creates a dedicated user, registers and logs in through the Kotlin shared client, then round-trips account and custom files, a share, and `.arkbackup` bundles with `arkfile-client`. It also checks that the live `/api/config/argon2`, password-requirements, chunking, and file-tags endpoints match the repo parameter files.

The full reset-plus-test sequence for a local dev machine is `sudo bash fdre2e.sh`, which runs `dev-reset.sh` as root and then drops to your user for `e2e-test.sh` and `e2e-playwright.sh`.

The session-lifetime cases use development-only clock-shift endpoints and never wait six or 24 hours. `e2e-test.sh` shifts a normal login beyond the idle limit, verifies that a still-unexpired access token and its refresh token both return `session_idle`, and verifies that arkfile-client removes its session file and clears its agent. It also shifts a normal login past 24 hours and expects `session_absolute`, refuses an unmarked token on `/api/admin/users`, refuses a marked admin token on `/api/files`, and refuses an admin request that carries `X-Arkfile-Peer`. It logs one user in twice from separate `HOME` directories, logs one out, and verifies that the logged-out access token is refused while the other login keeps working; it then refreshes twice and checks that the refresh cookie `Max-Age` stays within the 36-hour ceiling without growing and that `session_expires_at` does not change. An `arkfile-client` command with a locally expired access token refreshes and succeeds, and the agent's cached Account Key follows the new token. For admin sessions it checks refresh before a command, that `arkfile-admin logout` makes the copied access token fail and the copied refresh token return `session_logged_out`, that `force-logout` of the admin's own account revokes its token, and that 15 minutes without an admin request ends the admin login with the admin idle notice. Finally the dev admin flags its own account for re-registration: the public login must give the generic failure, and `arkfile-admin login` must complete the admin re-registration and work on admin routes. This flags one account and does not rotate OPAQUE server keys. Admin commands in the script go through a wrapper that signs the admin in again when the 15-minute or 60-minute limit ends the admin login during a long run. `e2e-playwright.sh` shifts only its own signed family, triggers the visibility refresh, verifies the authentication screen and six-hour notice, verifies Account Key cleanup, and verifies that the notice survives exactly one reload. The Caddy 404 for `/api/admin` and `/api/bootstrap` is checked with a request from outside the server after `test-update.sh`, because `dev-reset.sh` has no Caddy.

### Manual Testing

Web App Browser TypeScript Frontend

1. Registration: OPAQUE and MFA (TOTP and/or HW Security Key)
2. Login with MFA
3. Upload file with Account password
4. Upload file with Custom password
5. List files
6. Tag files
7. Download Account-password-encrypted file, confirm sha256sum matches
7. Download Custom-password-encrypted file, confirm sha256sum matches
8. Share a file, download it from a separate private browser session
9. Revoke the share, and attempt to download it again
10. Export an .arkbackup of a file, use arkfile-client to decrypt locally, check tags
11. Attempt to upload and download a 2GB+ file on Brave (blob download, fallback method) 
12. Export selected into a chosen folder on Chromium, then again on Firefox or Safari (native download fallback); run `decrypt-blob --bundle-dir` on each folder

Command-Line arkfile-client Go Utility

1. Registration: OPAQUE and MFA (TOTP and/or HW Security Key)
2. Login with MFA
3. Upload file with Account password
4. Upload file with Custom password
5. List files
6. Tag files
7. Download Account-password-encrypted file, confirm sha256sum matches
7. Download Custom-password-encrypted file, confirm sha256sum matches
8. Share a file, download it from a separate private browser session
9. Revoke the share, and attempt to download it again
10. Export an .arkbackup of a file, use arkfile-client to decrypt locally, check tags
11. `export --all --output-dir DIR`, `backup-manifest create/verify`, `verify-file --file PATH --sha256 HEX` on a local file, then `decrypt-blob --bundle-dir DIR` on a terminal and enter each custom password after its hint
