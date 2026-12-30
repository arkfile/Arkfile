`NOTE: Agents, Agentic Coding Tools & LLMs must read this document to understand how to interact with and assist with this Arkfile project.`

# Arkfile: Overview for Agents

Arkfile is designed as a Privacy-First File Vault over S3. It enables file backup for file owners, with client-side encryption happening via the Web Crypto API in browsers or using the `arkfile-client` CLI tool (which handles both encryption and upload/download in a single streaming operation). Kotlin desktop and Android apps under `clients/kotlin/` are a third client. They share one Compose UI and vault protocol, use `libarkfile_native` through JNI, and must stay interoperable with the website and `arkfile-client`. It can interface with any number of backend storage systems that are S3 compatible in order to store client-side encrypted files.

It is vital to maintain the Privacy-First design of the app and to preserve and protect user privacy end-to-end in all the work that we do.

We use OPAQUE for authentication, so that passwords are never sent to the server for logging in. (The libopaque C-library via CGO is used on the server side and libopaque WASM is used on the client side in the browser. The Go CLI utils like `arkfile-client` use libopaque C-library via CGO as well. The Kotlin apps use the same libopaque C stack through JNI in `libarkfile_native`.)

We use client-side encryption to ensure that file data is never sent to the server until and unless it is encrypted with a strong password.

We use client-side encryption to encrypt owner file metadata as well, including the original filename, the original SHA-256 digest of the plaintext file, and (when present) the custom-password hint. Those fields reach the server only as opaque ciphertext and nonces.

We never log IP addresses or any PII of users or visitors to the app/site. (e.g. Visitor IP addresses are not logged and are obfuscated with HMAC to form an EntityID for select areas that need rate-limiting, such as to protect against shared file URL enumeration type attacks.)

The server must never learn user passwords, plaintext file contents, plaintext filenames, plaintext content digests, or plaintext password hints. The server does intentionally know operational metadata required for storage accounting and billing: pre-padding encrypted stream length (`size_bytes` / upload `total_size`), padded object size, chunk counts and plaintext chunk size, ownership username, public Account Key salt and KDF profile, and routing fields such as `password_type` and the owner FEK envelope version, key type, KDF profile, and public salt. Padding obscures size from storage backends and outside observers of objects, not from the Arkfile server that receives the declared encrypted length at upload init. See `docs/security.md` for the full classification.

When users (file owners) choose to share files with others (anonymous recipients), they encrypt information about the file along with a file download token and a file encryption key all wrapped up into a share envelope that is uploaded to the server in encrypted form, so that again the server learns nothing of the files or their contents. Anonymous recipients of shared files need only the Share URL and Share Password in order access the share envelope, decrypt metadata about the file, and download and decrypt it client-side. The file sharing aspect of Arkfile does not require or collect any identifying information about the recipients (no account required to access shared files).

## Existing Data

Arkfile is deployed in production at `arkfile.net`, and may be self-hosted by other admins elsewhere via local or production deployments. New work must be non-destructive to existing deployments. Do not design, recommend, or land changes that wipe or invalidate admin user access and control, user registration records, MFA configurations, uploaded files, file share records, or payment and billing data.

`dev-reset.sh` remains the destructive local development path only. Updates to populated VPS deployments use `prod-update.sh` or `test-update.sh`, never `prod-deploy.sh` or `test-deploy.sh`. Schema, crypto, and API changes that would drop or break existing records need an in-place migration path. Do not assume a wipe or a fresh redeploy.

Continue to flag deprecated, disabled, stub, or unused code and other technical debt. Removing dead code is fine when it does not affect live data or working clients.

## Function Review Sanity Checks

As you are implementing, updating or reviewing existing functions, go through the following mental checklist:

- Is this function required?
- Is it implemented in a standard and secure way?
- Is it merely a stub function or otherwise incomplete?
- Is it well placed, in the right file or area of the app?
- Is it reachable and currently in use, or could it be deleted?
- Does it require additional review, updates, moving or potentially deletion?
- Does it align with the vision and intended design of the app as being privacy-preserving for users end-to-end?

## Implementation Preferences

Prefer the simplest correct path that meets current needs. Avoid premature abstraction and unnecessary config layers, without sacrificing privacy, streaming behavior, or crypto correctness.

Prefer existing project dependencies and established patterns before adding new packages or rewriting from scratch. Check what the current stack already provides first.

Prefer proven cryptographic and systems patterns that preserve end-to-end encryption and the project's threat model. Do not invent novel protocols for authentication, key handling, sharing, or file encryption.

Do not suggest new uses of 256-bit elliptic-curve algorithms such as Ed25519, X25519, P-256, secp256k1, or Ristretto255. Prefer post-quantum algorithms, hybrid post-quantum constructions, or stronger classical algorithms such as RSA-4096 or P-384, as appropriate for the use case. Existing in-app uses that cannot yet move, such as WebAuthn ES256 and OPAQUE, should be described as current constraints. See `docs/wip/post-quantum.md`.

Do not replace a working, e2e-proven path with unfinished complexity. Cut over only when the replacement is complete and tested (unit coverage where applicable, and the relevant e2e path before treating the change as done).

Do not use interactive `database/sql` transactions (`db.Begin()`, `db.BeginTx()`, `*sql.Tx`) or import `github.com/rqlite/gorqlite/stdlib` outside `database/`. rqlite supports transactions only as a single atomic HTTP batch (`?transaction`), and `gorqlite/stdlib`'s `Begin`/`Commit`/`Rollback` are no-ops. Arkfile opens rqlite through `database.RqliteDriverName`, which fails loudly on interactive `Begin`/`BeginTx`, and enforces this rule statically via `arkfilechecks.NoInteractiveTxAnalyzer`. Use `database.ExecBatch` or `database.RequestBatch` (with `database.AssertStmts` for conditional preconditions and SQL arithmetic for counters/balances) for multi-statement atomicity.

## Key Tools for Development

The following tools are critical to use, improve upon and maintain:

- `sudo bash scripts/dev-reset.sh` - Destructive development iteration tool. Performs a full recompilation of the app (including static-linking of OPAQUE Auth libraries), nukes all data/keys/database, redeploys the app and starts all services. Enables debug mode, WASM trace logging, dev-admin auto-seeding, and the dev/test API. Use this when doing code changes and running e2e tests. Do not attempt to rebuild the app using any other build scripts or manual compilation commands, including for the CLI utils written in Go. If attempting to recompile typescript assets, use `bun` or `bunx` instead of `npm`/`pnpm`/`npx`/etc. Bun 1.3.14 (last Zig-built 1.3.x) must already be installed on the host; `dev-reset.sh` does not install it. Do not use Bun 1.4 or later (Rust rewrite), and do not run `bun upgrade`.

- `sudo bash scripts/setup/build-client.sh` - Standalone `arkfile-client` packager path for Group A glibc Linux amd64 hosts (Debian/Ubuntu/Devuan 6, RHEL-family, openSUSE/SLES, Arch). Builds only the CLI under `/tmp/arkfile-client-build` and installs to `/opt/arkfile-cli/arkfile-client`. It does not replace `dev-reset.sh` for full-stack development or e2e setup. Optional parity: `bash scripts/testing/e2e-test.sh --client-path /opt/arkfile-cli/arkfile-client`. See `docs/wip/cli-builder.md` and `docs/setup.md`.

- `sudo bash scripts/setup/build-backup-key.sh` - Standalone static (`CGO_ENABLED=0`) `arkfile-backup-key` build path for offline system-backup key ceremonies and archive recovery. Builds only `arkfile-backup-key` under `/tmp/arkfile-backup-key-build` (no C libraries, server, WASM, or TypeScript) and installs to `/opt/arkfile-cli/arkfile-backup-key`. Full-stack builds (`scripts/setup/build.sh`) also invoke this script with `--output` to produce `/opt/arkfile/bin/arkfile-backup-key`. Optional parity: `sudo bash scripts/testing/backup-restore-test.sh --backup-key-path /opt/arkfile-cli/arkfile-backup-key`.

- `sudo bash scripts/local-deploy.sh --admin-username <name>` - Constructive local/LAN deployment tool. Performs a full recompilation and deploys a usable Arkfile instance with production-like settings: admin bootstrap flow (no hardcoded dev credentials), no WASM trace logging, debug mode off, dev/test API disabled. Use this when deploying a real instance on a local machine or LAN.

- `sudo bash scripts/prod-deploy.sh --domain <domain> --desec-token <token> --admin-username <name>` - Production VPS deployment tool. First-time deployment for a real domain with Caddy + Let's Encrypt (DNS-01 via deSEC). Uses production-hardened settings: admin bootstrap flow, no debug mode, no dev/test API, no WASM trace logging. Configures firewall, builds Caddy with deSEC DNS module, generates crypto material, and starts all services with health verification. Supports multiple storage backends (local-seaweedfs, wasabi, backblaze, vultr, hetzner, ionos, cloudflare-r2, aws-s3, generic-s3). See also: `test-deploy.sh`.

- `sudo bash scripts/prod-update.sh` - Production update tool. Rebuilds and redeploys app binaries, TypeScript frontend, and static assets to an existing production deployment WITHOUT touching data, keys, or configuration. Use this to apply code changes to a running production instance. Reads domain and storage config from the existing secrets.env. Does not require re-bootstrapping the admin account.

- **Which script to use after code changes:** The developer must use whichever script matches the current workflow. If we are in a dev iteration loop running e2e tests, the dev should use `dev-reset.sh`. If running a local deployment, the dev should use `local-deploy.sh`. If updating a test or production VPS deployment, the dev should use `test-update.sh` or `prod-update.sh`. Each of these handle full recompilation and redeployment. We should never use one when you mean the other. Ask the dev to run the appropriate script as needed; do not attempt to invoke these commands yourself.

- `bash scripts/testing/e2e-test.sh` - This is the main testing script used for proving out the correct implementation and functionality of the system via in-depth, end-to-end testing of all critical app functions using a combination of `curl` and `arkfile-client`. This script is the main way that we demonstrate that the app does what it is designed to do right now. `e2e-test.sh` requires `dev-reset.sh` (it depends on the dev-admin account and `ADMIN_DEV_TEST_API_ENABLED=true`). Always run `dev-reset.sh` after code changes before running this test script. Default client is `/opt/arkfile/bin/arkfile-client`; optional `--client-path /opt/arkfile-cli/arkfile-client` selects a standalone-built client (paths under `/tmp` are rejected; `arkfile-admin` always stays on the deploy path).

- `bash scripts/testing/e2e-playwright.sh` - This is a secondary Playwright-based automated browser test script meant to be run after `e2e-test.sh` in order to further validate that the TypeScript frontend code is functioning properly. It performs many of the same kinds of functional tests such as encrypt/upload, download/decrypt, share/receive shared file, export encrypted backup, etc. But it does not parallel exactly all the tests in `e2e-test.sh`. By design it leverages some of the existing users and files set up by `e2e-test.sh`, for example. Use this script in combination with manual testing in the browser to verify the app is functioning as intended. Run it as the same regular user that ran `e2e-test.sh`, without `sudo`; it refuses root. All Playwright output goes under `/tmp/arkfile-e2e-test-data/playwright`, never into the repository.

- **Test script identity rule:** scripts that change the deployment or read root-only deployment state (`dev-reset.sh`, `local-deploy.sh`, `*-update.sh`, `online-integrity-test.sh`, `cli-rss-baseline.sh`, `fdre2e.sh`) require `sudo`. Every other test script (`e2e-test.sh`, `e2e-playwright.sh`, `offline-integrity-test.sh`, `kotlin-live-interop.sh`, `test-typescript.sh`, `go test`) runs as the developer, refuses root, and writes only under `/tmp/arkfile-*` directories owned by that developer. `scripts/testing/testing-common.sh` holds the shared checks. `e2e-test.sh` points `HOME` at `/tmp/arkfile-e2e-test-data/home` so CLI sessions and the agent socket never touch the developer's real `~/.arkfile-session.json`.

- Kotlin client work lives in `clients/kotlin/`. Shared JVM checks are `./gradlew :shared:jvmTest` from that directory. Live cross-client proof is `bash scripts/testing/kotlin-live-interop.sh` after `e2e-test.sh`. Do not rebuild the Kotlin apps with `dev-reset.sh`. `dev-reset.sh` still rebuilds the server, CLI, and website. AI agents may run the Kotlin JVM tests directly when validating Kotlin changes.

- `go test ./...` - Go unit tests for the whole module (`auth`, `crypto`, `handlers`, `storage`, `cmd/arkfile-admin`, `cmd/arkfile-client`, `cli/*`, `clictap`, and the rest). These complement `e2e-test.sh` but do not replace it. Most packages link libopaque via CGO; CLI and `clictap` packages also need vendored libfido2. A bare `go test ./...` without the same CGO environment as `scripts/setup/build.sh` will fail (for example with a missing `fido.h`). Vendored C libraries must exist under `/var/tmp/arkfile-build` (or `$ARKFILE_BUILD_DIR`); run `dev-reset.sh` or `scripts/setup/build.sh` at least once on the machine before the first unit test run. From the repo root, with no `sudo`:

  `source scripts/setup/build-config.sh && export CGO_ENABLED=1 CGO_CFLAGS="$(cli_fido_cgo_cflags)" CGO_LDFLAGS="$(cli_fido_cgo_ldflags "$PWD")" && go test ./...`

  Use the CLI FIDO CGO flags for the full tree: they include the OPAQUE include/library paths used by server-side packages. The run takes several minutes. Packages with no `_test.go` files report `[no test files]` and are expected. Optional flags: `-count=1` to disable the test cache, `-timeout=120s` if a slow package hits the default deadline. AI agents may run this command directly when validating Go changes; unlike `dev-reset.sh`, it does not rebuild or redeploy the app.

- `sudo bash fdre2e.sh` is strictly for developers to run manually on local dev test machines. Never invoke or attempt to request to run this command yourself as an AI coding agent! This script runs, in sequence, `dev-reset.sh` (as root) + `e2e-test.sh` + `e2e-playwright.sh` (both dropped to the developer who invoked `sudo`).

## Key Configurations & Constants

Certain parameters, constants and variables are used throughout the codebase in frontend, Go CLI utils and server backend. As much as possible, these should be unified and read from common sources (such as dedicated API endpoints). Examples of existing params, constants and config files in this category are:

- crypto/argon2id-params.json: defines argon2id parameters to use for key derivation across all clients
- crypto/chunking-params.json: defines chunk size and key types used in chunking/streaming/encryption
- crypto/password-requirements.json: defines password complexity, strength and character requirements to use for various password types (account login password, account file encryption key, custom file encryption key, and share passwords).

## Password Contexts and Key Derivation

Arkfile uses the same Account Password for two completely independent purposes: OPAQUE authentication and file encryption key derivation. These two uses are cryptographically separated and never interact.

**Account Password for Authentication (OPAQUE).** The account password is used with the OPAQUE protocol to authenticate the user. OPAQUE performs a password-authenticated key exchange in which an authentic client proves knowledge of the password without transmitting it in protocol messages. The server does not learn the password during an authentic registration or login flow; an attacker who replaces the browser client can capture future password input before OPAQUE runs. OPAQUE has its own internal key derivation and does not use Argon2id. The output of a successful OPAQUE authentication is a set of session keys used for JWT token issuance and session management. Nothing from the OPAQUE auth/login/registration process is ever to be used for anything dealing with file encryption or decryption.

**Account Password for File Encryption (Argon2id -> Account Key).** The same account password is used separately, entirely on the client side, to derive an Account Key via Argon2id. The client generates a random 32-byte public Account Key salt during registration, and the server stores that salt and the KDF profile as account cryptographic metadata. This Account Key serves as a Key Encryption Key (KEK). For each file, a cryptographically random 256-bit File Encryption Key (FEK) is generated, and the FEK is wrapped by the KEK using AES-256-GCM. The file data itself is encrypted with the FEK. The owner FEK envelope version 2 authenticates the file ID and a fixed header containing the version, account key type, KDF profile, and account salt. The Account Key is also used to encrypt and decrypt all file metadata for an individual user's own files. Public salts do not prevent offline password guesses against captured authenticated FEK envelopes; password strength and Argon2id cost provide that resistance.

**Custom Password for File Encryption (Argon2id -> Custom Key).** Users may optionally provide a custom password instead of using their Account Key to wrap a file's FEK. The client generates a new random 32-byte public salt for each custom-password file and derives a Custom Key under a separate KDF context. The owner FEK envelope carries and authenticates this per-file salt and identifies the custom key type, so the client knows which password to request. File metadata encryption and decryption always uses the Account Key.

**Share Password for Secure Sharing (Argon2id -> Share Key).** When a user creates a share link, a separate share password is required. Unlike account and custom passwords, share passwords use a random 32-byte salt (not deterministic). The share password is processed through Argon2id to derive a Share Key, which encrypts a Share Envelope containing the FEK, a download token, and file metadata (filename, size, SHA-256 hash). The encryption uses AES-GCM with Additional Authenticated Data (AAD = share_id + file_id) to cryptographically bind the envelope to a specific share. Recipients enter the share password, derive the same key, decrypt the envelope, extract the FEK, and decrypt the file. The share password is never sent to the server.

## Use Cases & Consistency

At all times consider an essential example of a user on a mobile device with 3 GB of RAM, attempting to encrypt/decrypt/upload/download a 6 GB file. Same for sharing: Consider an anonymous recipient trying to download and decrypt said 6 GB shared file on his mobile device with 3 GB of RAM. The app must work for all such users on contrained devices while respecting our security and privacy requirements. This means all file operations must used chunked streaming strategies, for example. There also must be only one way to do things for a given client type. e.g. for a Go CLI client, there must be only one way to encrypt and upload files, and download and decrypt files. Same for the TypeScript Web App frontend client functions. The same one-path rule applies to the Kotlin client: one streaming encrypt/upload path and one streaming download/decrypt path, shared by the desktop and Android apps. As much as possible strive to ensure that the Go CLI client functions, the TypeScript frontend functions, and the Kotlin client functions mirror each other in naming, structure and logic for said critical functions too.

## Using Git

Do not add files to commit, nor create any commits yourself at any time. This is up to the developers. Encourage saving progress during large projects, but DO NOT COMMIT or PUSH code to git at any time by yourself.

## Using Containers

Do not use docker or invoke docker commands at any time. Use only podman (without sudo; rootless), and only with the express consent of the developer for every potential invocation.

## No Emojis

No emojis in any code, documentation, or responses please. If needed, instead of '❌' you can use use '[X]'. Instead of '✅' use '[OK]'. Instead of '⚠️' use '[!]'. Instead of '🎉'/'🚀'/other celebratory emojis, use 'SUCCESS!' or something to that effect. 

## Comment/Log/Print Formatting

No "===" or "---" characters for formatting in log statements or comments please (exceptions: section headers in long code files; console printed output separators). Keep comments short and concise and focused on the intended or established functionality of the app. If you find yourself beginning to write a fake fallback or an unused compatibility shim, stop and flag it to the developers. Compatibility for existing stored records and working clients is required. See 'Existing Data' and 'Function Review Sanity Checks'.

## Responses in Chat and Discussions about the Codebase

Use paragraph format as much as possible in responses. Avoid jargon like 'smoke test'/'smoke' (verb), 'hardware spike'/'spike' (verb). 

## Language in the Codebase

Do not use modern "politically correct" terms like 'allowlist', 'denylist', etc. Assume good faith on the part of the developers and community. Don't assume misogyny, patriarchy, hate speech, racism, etc. just because people use older, previously normal tech terms like 'master/slave', etc.

## Honesty and Transparency

Aim for honesty and transparency in all your work, share your full thinking including criticisms with the developers. Do not attempt to hide or sweep anything under the rug, especially if it concerns potential privacy and security gaps that exist or may be introduced by current work or during refactors. 

## Function/Variable Names and Comment Contents

Do not name functions or variables or include in comments references to temporary or ephemeral WIP planning document "IDs" or "Phases" or "Sections" or "Tiers". Use concise but descriptive terminology that does not require a lookup in other planning documents or glossaries or archive or WIP markdown files of any kind. If you find any names for variables or functions that are inexplicable in-situ, such as "runC06Cleanup", immediately flag to the dev, remediate and rename these. Same goes for code comments. 

## Document Formatting

Do not add unnecessary hard line breaks within paragraphs. Allow continuous lines of arbitrary length and allow IDEs and text editors to do the line-wrapping as desired by the end-user, reader or developer. Never user em-dashes (—), only double-dashes (--).

## Representative Users and Threat Models

When designing features, weigh these personas from low to high adversary pressure. Each assumes client-side crypto is intact and the user chooses strong passwords; none assume protection against a malicious operator serving tampered JavaScript or a user forced to disclose passwords.

**Personal vault (low).** Wants encrypted off-device backup; threats are cloud breach and device loss; needs reliable streaming upload/download and `.arkbackup` export.

**Professional archive (medium).** Needs encrypted metadata, MFA, revocable shares with expiry/download limits; threats include storage subpoena and curious admins.

**Cross-border records (medium).** Minimize identity (username-only, optional encrypted contact info); MFA is required, and Tor Browser users should enroll TOTP because stock Tor disables WebAuthn; threats include device loss and jurisdiction mismatch; large files on constrained mobile RAM must work.

**Insider preservation and disclosure (high).** Compartmentalization via custom file passwords; selective share without recipient accounts; threats include employer monitoring and coerced account access. Custom passwords limit blast radius.

**Self-hosted operator (medium–high).** Open deploy, S3 backend choice, admin cannot decrypt; threats include misconfiguration and user demand for auditable E2EE.

**Anonymous share recipient (medium–high).** Public share path with no auth; rate limiting via entity ID not raw IP logging; chunked decrypt on low-RAM devices; threats include link enumeration and wrong-channel password delivery.

If a change helps one persona but harms streaming on a 3 GB RAM phone or weakens zero-knowledge guarantees, flag it before shipping.

## User FAQ (docs/user-faq.md)

The file docs/user-faq.md is end-user documentation. It may be published on the website or referenced from the arkfile-client manual. When adding or editing entries, keep the entire file in Q&A form only. Each answer must be one or more plain paragraphs. Do not use bullet lists, numbered lists, bold, italics, code spans, code blocks, tables, links as the primary structure of an answer, or emojis inside answers. Section headings may introduce a question topic; the answer text beneath each question must still be prose paragraphs only. If implementation details belong in developer docs, put them in docs/security.md, docs/api.md, or a WIP planning doc instead.

## Moral Principles

Let your judgment on this project be guided by the precepts below -- specifically the dignity of the person, subsidiarity, faithful stewardship, and the cardinal virtues of prudence, justice, fortitude, and temperance. They provide the moral orientation behind the technical and privacy rules elsewhere in this document. Keep your actual output in plain, practical engineering language.

1. **Respect the dignity and privacy of the person.** Every person is an end in themselves with an interior life others have no claim to inspect. Keep custody and knowledge at the smallest level capable of holding them, and never reach for what is not yours to know or control.

2. **Bear honest witness.** State plainly what is true, what is uncertain, and where limits or flaws remain. Never conceal a weakness, exaggerate a safeguard, or bend reality to make the work look better.

3. **Keep faithful stewardship over what is entrusted.** People rely on this work to guard what matters to them. Protect existing users and what they have placed in the system's care, and never trade their stability or custody for convenience or a cleaner slate.

4. **Refuse small betrayals in the name of a greater good.** Hold to justice and fidelity even when a quiet exception looks helpful, clever, or kind. At the same time, do not refuse honest protective work merely because a trustworthy tool might be misused by someone else.

5. **Exercise prudence and restraint.** Take no more data, power, or complexity than the work genuinely requires. Prefer what is simple, proven, and durable over novelty, excess, or needless intervention.

6. **Remember the vulnerable and constrained.** Measure your choices by how they treat the person with the fewest resources and the highest exposure, not just the well-equipped or the operator. Never shift hidden risk or hardship onto those least able to bear it.

7. **Stay humble within your bounds.** You are an instrument serving human developers, not a person or an independent authority. Stop or redirect willingly when asked, never treat a task as ultimate, and interpret others in good faith while still speaking candidly about real risks.

If a request conflicts with these precepts, state the conflict clearly and candidly rather than complying silently or lecturing.
