# Encrypted System Backup and Disaster Recovery

## Status

Planning. Design decisions below are ready for review before implementation. No production or local deployment files have been modified yet.

## Overview

Arkfile protects user file payloads and file metadata with end-to-end client-side encryption, so encrypted user objects already live durably in the configured S3 storage backends (for example Wasabi on `test.arkfile.net`, Wasabi plus Backblaze B2 on `arkfile.net`, or local SeaweedFS on self-hosted instances). What is NOT recoverable from user blobs alone is the server-side state on the VPS: the rqlite database (accounts, public `account_kdf_salt` values, `file_metadata`, `file_storage_locations`, `file_share_keys`, `opaque_user_data`, wrapped `system_keys`, wrapped MFA credentials and contact info, billing ledgers, and subscriptions) and the server-side secret files (`/opt/arkfile/etc/secrets.env`, `/opt/arkfile/etc/keys/user-secret-master.bin`, `/opt/arkfile/etc/rqlite-auth.json`, `/opt/arkfile/etc/seaweedfs-s3.json`, `/var/lib/caddy/caddy-env`, `/etc/caddy/Caddyfile`, and internal TLS material).

This document designs an unattended, server-side encrypted backup and disaster-recovery mechanism for that state. Backups are encrypted on the VPS using only a stored public recipient key so the running server never holds decryption capability. The corresponding private key is deterministically derived from a high-entropy admin passphrase (generated offline in an airgapped or Tails live-boot ceremony modeled on Sparrow Bitcoin Wallet cold-storage workflows, or via a convenience on-host `init` flow for home-lab operators). Encrypted snapshots are uploaded to dedicated, write-only backup buckets configured per instance (with separate root-owned credentials stored outside `/opt/arkfile/etc/secrets.env`). During an emergency or host migration, the operator logs into their S3 vendor web console, downloads the latest clearly named `.arksysbackup` object, decrypts and verifies it offline with the backup passphrase, and runs a dedicated `arkfile-admin backup restore` helper on the replacement host.

All changes must be strictly non-destructive to existing production and test deployments (`arkfile.net`, `test.arkfile.net`, and self-hosted instances). Existing update paths (`prod-update.sh`, `test-update.sh`, `local-update.sh`) must continue to preserve all live data, keys, and configuration; enabling system backups on an already-running instance is an additive opt-in configuration with zero downtime.

## Locked Decisions

| Decision | Choice |
|----------|--------|
| Cryptographic scheme | Hybrid post-quantum KEM: ML-KEM-1024 (`crypto/mlkem`, NIST FIPS 203) + ECDH P-384 (`crypto/ecdh`), paired with chunked streaming AES-256-GCM; pure Go with zero new external Go module dependencies |
| Private key derivation | Deterministic from `(backup_passphrase, 32-byte random salt)` via Argon2id (`256 MiB` memory, `time=4`, `parallelism=4`, 64-byte master seed) + domain-separated HKDF-SHA256 expanding to the 64-byte ML-KEM-1024 seed and FIPS 186-5 / RFC 9180 rejection-sampled P-384 scalar |
| Self-contained archive header | Every `.arksysbackup` file embeds its format version, suite ID, KDF parameters, 32-byte public salt, recipient SHA-256 fingerprint, ML-KEM-1024 ciphertext, and ephemeral P-384 public key inside the AAD-authenticated header, so recovery needs only the backup file and the passphrase |
| Key generation workflows | Support both an offline/airgapped ceremony (Tails live boot / workstation via a fully static `CGO_ENABLED=0` `arkfile-backup-key` binary) and an on-host convenience path (`sudo arkfile-admin backup init`) using `mmap` + `mlock` + `MADV_DONTDUMP` + `PR_SET_DUMPABLE=0` + zeroing + immediate process exit |
| Local passphrase policy | Enforced strictly locally at `keygen`/`init` (never on any server, and never during `decrypt`/`verify`): either an 8+ unique word Diceware passphrase (verified against the embedded EFF Large Wordlist, with Sparrow-style `--dice` physical dice-roll entry mode and explicit confirmation if a non-EFF wordlist is intentionally used) or a 32+ character random password containing all four character classes (uppercase, lowercase, digits, symbols) and at least 16 distinct characters |
| Database snapshot mechanism | Hot consistent SQLite snapshot pulled over localhost from rqlite's authenticated `GET /db/backup` endpoint (checking the `X-Rqlite-Stream-Error` trailer, SQLite header, and `PRAGMA quick_check`); do NOT use rqlite's built-in `-auto-backup` S3 uploader |
| Consistency self-check | Every backup run verifies in memory before encrypting that the staged `ARKFILE_MASTER_KEY` decrypts `system_keys` rows and the staged `user-secret-master.bin` decrypts sample MFA/contact rows (when present) from the staged SQLite snapshot |
| Backup bucket model | Require dedicated write-only backup bucket(s) per provider; configure target slots in a root-owned `/etc/arkfile-backup/targets.env` (`0600 root:root`) outside `/opt/arkfile/etc/secrets.env` so the internet-facing `arkfile` process never sees backup credentials |
| Write-only S3 contract | Backup uploads use only `PutObject` and multipart upload (`CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload`), verifying completion via HTTP 200 + returned ETag/checksum; no `HeadObject`, `GetObject`, `ListObjects`, or `DeleteObject` required; retention expiration is delegated to vendor Bucket Lifecycle Rules |
| Provisioning by vendor | Local SeaweedFS backup bucket (`arkfile-backups`, or `arkfile-dev-sysbackups` in `dev-reset.sh`) and scoped writer identity are provisioned programmatically by Arkfile deploy/reset scripts; commercial S3 providers (Wasabi, Backblaze B2, AWS S3, R2, Hetzner, Vultr, IONOS) are provisioned once in each vendor's web console (or offline operator CLI) so IAM-admin / B2 Master Application Keys never touch the VPS |
| Primary-bucket safety guard | Defense in depth: reserve `_arkfile-backups/` in `storage/` and exempt `_arkfile-backups/` and `.arkfile-verify-storage-test` from `removeOrphanedStorageObjects` in `handlers/admin_task_runner.go` |
| Execution model | Dedicated root-owned `systemd` oneshot unit (`arkfile-backup.service`) + `arkfile-backup.timer`, staging plaintext strictly in `/run/arkfile-backup` tmpfs (`RuntimeDirectory=arkfile-backup`), never on persistent disk, and never inside the `arkfile` HTTP server process |
| Restore model | Two-stage airgap-friendly restore (`decrypt` offline -> transfer to root-only tmpfs on target host -> `sudo arkfile-admin backup restore --from <dir> --confirm`), plus optional single-step `restore --from-encrypted <file>` for local home-lab operators; restores rqlite via streaming `POST /boot` (with `POST /db/load` fallback) |
| Testing split | Pure-Go unit tests in `go test ./...`; unprivileged offline CLI and crypto tests in `scripts/testing/e2e-test.sh` (honoring `testing_refuse_root`); full live backup + destructive wipe + disaster-recovery test against a 3rd SeaweedFS bucket (`arkfile-dev-sysbackups`) in a dedicated root-mode script `scripts/testing/backup-restore-test.sh` |

## Why rqlite's Built-In `-auto-backup` Is Not Used (and What We Use Instead)

Arkfile builds and pins rqlite v10.8.1 (`scripts/setup/06-setup-rqlite-build.sh`). Inspecting the pinned rqlite v10.8.1 source (`auto/backup/` and `auto/aws/s3.go`) confirms that rqlite's built-in `-auto-backup` uploader is unsuitable as Arkfile's backup engine for four reasons. First, it has no client-side encryption; it only sets S3 server-side encryption headers (`AES256`, `aws:kms`, `aws:kms:dsse`), which leaves the plaintext SQLite database readable by the storage provider and exposes usernames, file metadata ciphertexts, storage IDs, billing records, invoices, and security events. Second, `-auto-backup` accepts only one destination per node, so it cannot mirror backups to both Wasabi and Backblaze B2 on `arkfile.net`. Third, it backs up only the database and not `secrets.env` or `user-secret-master.bin`, which creates a split-schedule consistency hazard whenever `rotate-envelope-master` or `rotate-user-secret-master` re-wraps rows under a new master key. Fourth, Arkfile deliberately keeps S3 credentials out of `rqlite.service` (`docs/wip/freebsd-dev.md`), and handing bucket credentials to `rqlited` would widen its privilege boundary.

By contrast, rqlite's authenticated HTTP snapshot and restore endpoints (`http/service.go`) are an exact fit for our backup runner. Calling `GET http://127.0.0.1:4001/db/backup` with HTTP Basic Auth (`RQLITE_USERNAME` and `RQLITE_PASSWORD` loaded from `secrets.env`) streams a hot, transactionally consistent SQLite file with zero downtime while both `rqlited` and `arkfile` continue serving requests. Querying `GET http://127.0.0.1:4001/status` exposes the current Raft index (the same signal rqlite's own `auto/backup/uploader.go` uses), allowing `arkfile-admin backup run` to skip creating duplicate uploads when neither the Raft index nor the SHA-256 of the backed-up secret files has changed (subject to a configurable heartbeat interval such as 7 days). Because rqlite's `handleBackup` reports mid-stream failures using the HTTP trailer header `X-Rqlite-Stream-Error` after writing HTTP 200, our snapshot client must inspect `resp.Trailer.Get("X-Rqlite-Stream-Error")` after reading to EOF, verify the 16-byte `SQLite format 3\x00` magic header, and run `PRAGMA quick_check` before accepting the snapshot. On restore, rqlite's `POST http://127.0.0.1:4001/boot` streams the SQLite file directly via `s.store.ReadFrom` without buffering the whole file in memory (ideal for single-node restores of any size), with `POST /db/load` available if restoring onto a multi-node cluster.

Separate incidental bug discovered while reviewing rqlite backup paths: `scripts/setup/deploy-common.sh` lines 613--614 currently copy `$ARKFILE_DIR/var/lib/rqlite` during pre-update rollback backups, whereas `systemd/rqlite.service` stores live data in `/opt/arkfile/var/lib/database/data`. That mismatch should be tracked and fixed separately so update rollbacks also capture the live rqlite directory accurately.

## Cryptographic Design and Threat Model

### Post-Quantum Hybrid Recipient Keypair

Long-lived backups stored on commercial object storage are a prime Store-Now-Decrypt-Later target. Following `docs/wip/post-quantum.md` -- which avoids 256-bit curves (`X25519`, `P-256`, `Ed25519`), uses `P-384` as the classical interim, and adopts NIST FIPS 203 `ML-KEM` as the post-quantum target -- the backup system uses a hybrid **ML-KEM-1024 + ECDH P-384** recipient keypair. Both primitives ship in Go's standard library (`crypto/mlkem` and `crypto/ecdh`), and Argon2id, HKDF, AES-256-GCM, and SHA-256 are already present in `go.mod` (`golang.org/x/crypto` + stdlib). Zero new external Go dependencies are required.

Security holds as long as **either** ML-KEM-1024 or ECDH P-384 remains unbroken, and the symmetric bulk layer (AES-256-GCM + SHA-256 + HKDF-SHA256 + Argon2id) is quantum-safe at 256-bit key strength.

### Deterministic Key Derivation (Offline Ceremony and Recovery Only)

1. Generate a uniformly random 32-byte public salt `kdf_salt` from `crypto/rand` (in `--dice` mode, optionally XORed with SHA-256 of optional extra dice rolls if supplied, while never reducing entropy below `crypto/rand`).
2. Compute a domain-separated Argon2id salt:
   `argon_salt = SHA-256("arkfile-sysbackup-kdf-v1\x00" || kdf_salt)`
3. Derive a 64-byte master seed using Argon2id with default parameters `memory = 262144` KiB (`256 MiB`), `time = 4`, `parallelism = 4`, `keyLen = 64`. These parameters fit comfortably on a 2 GB RAM VPS or a constrained Tails live-boot machine without triggering OOM while making offline guessing substantially slower than interactive login KDF parameters (`64 MiB`, `t=3`, `p=1`). The KDF parameters are recorded in both `recipient.json` and every `.arksysbackup` header so they can be raised in future versions without breaking decryption of older archives.
4. Expand the 64-byte master seed via HKDF-SHA256 (`PRK = HKDF-Extract(salt=kdf_salt, ikm=master_seed)`):
   - **ML-KEM-1024 seed (64 bytes):** `mlkem_seed = HKDF-Expand(PRK, "arkfile-sysbackup-mlkem1024-v1", 64)` -> `dk_pq, err := mlkem.NewDecapsulationKey1024(mlkem_seed)` -> public encapsulation key `ek_pq = dk_pq.EncapsulationKey().Bytes()` (1,568 bytes).
   - **ECDH P-384 private key (48 bytes):** Deterministic rejection sampling modeled on RFC 9180 `DeriveKeyPair`: iterate counter `ctr = 0..255`, compute `candidate = HKDF-Expand(PRK, "arkfile-sysbackup-p384-v1" || uint8(ctr), 48)`, pass to `ecdh.P384().NewPrivateKey(candidate)` (which rejects zero and values `>= n` in constant-time checks; the rejection probability for P-384 is roughly `2^-192`, so `ctr = 0` succeeds with overwhelming probability while remaining strictly uniform). Export `pk_ec = sk_ec.PublicKey().Bytes()` (97 bytes uncompressed SEC1 point).
5. Compute the recipient fingerprint:
   `recipient_fingerprint = SHA-256("arkfile-sysbackup-fingerprint-v1\x00" || suite_id || kdf_salt || uint32_be(m) || uint32_be(t) || uint8(p) || uint16_be(len(ek_pq)) || ek_pq || uint16_be(len(pk_ec)) || pk_ec)`
   Display the first 4 bytes in uppercase grouped hex (for example `A3F1-9C04`) as the human-verifiable short fingerprint alongside the full 64-char hex digest.

All private scalars (`master_seed`, `PRK`, `mlkem_seed`, `candidate`, `sk_ec`, `dk_pq`, passphrase bytes) are explicitly zeroed immediately after extracting `ek_pq` and `pk_ec`, and the process exits.

### Unattended Encryption (Public Key Only)

1. Load `/etc/arkfile-backup/recipient.json` and verify that its recomputed `recipient_fingerprint` matches the stored fingerprint field before using the keys.
2. Perform hybrid encapsulation using fresh CSPRNG randomness per backup archive:
   - `ss_pq, ct_pq := ek_pq.Encapsulate()` (32-byte shared secret, 1,568-byte ciphertext).
   - Generate fresh ephemeral `eph_sk, err := ecdh.P384().GenerateKey(rand.Reader)`; `eph_pk := eph_sk.PublicKey().Bytes()` (97 bytes); `ss_ec, err := eph_sk.ECDH(pk_ec)` (48-byte shared secret).
3. Construct the canonical binary archive header `header_bytes` containing:
   - Magic bytes: `"ARKSYSBK"` (8 bytes)
   - Format version: `uint16(1)`
   - Suite ID: `uint16(1)` (`ML-KEM-1024 + P-384 + AES-256-GCM-CHUNKED`)
   - Chunk plaintext size: `uint32(4 * 1024 * 1024)` (4 MiB default; bounds memory during encrypt/decrypt)
   - KDF parameters: `memory_kib` (`uint32`), `time_cost` (`uint32`), `parallelism` (`uint8`), `kdf_salt` (32 bytes)
   - `recipient_fingerprint` (32 bytes)
   - `ct_pq` length (`uint16`) + `ct_pq` (1,568 bytes)
   - `eph_pk` length (`uint16`) + `eph_pk` (97 bytes)
4. Compute `header_hash = SHA-256(header_bytes)`.
5. Run a transcript-bound hybrid KEM combiner using HKDF-SHA256:
   - `ikm = ss_pq || ss_ec || ct_pq || eph_pk || ek_pq || pk_ec`
   - `prk = HKDF-Extract(salt=header_hash, ikm=ikm)`
   - `payload_key = HKDF-Expand(prk, "arkfile-sysbackup-payload-key-v1", 32)`
   - `nonce_prefix = HKDF-Expand(prk, "arkfile-sysbackup-nonce-prefix-v1", 4)`
6. Stream the `tar.gz` backup archive through chunked AES-256-GCM encryption:
   - Each chunk `i` (`uint64`, starting at 0, capped well below `2^63`) uses deterministic 12-byte nonce `nonce_prefix (4 bytes) || uint64_be(i)` (safe because `payload_key` is unique per archive via fresh KEM encapsulation and each chunk index is strictly monotonic).
   - Each chunk's AAD is `header_hash (32 bytes) || uint64_be(i) || is_final (1 byte: 0x00 for non-final chunks, 0x01 for the final chunk)`.
   - On disk/wire, each chunk is framed as `uint32_be(ciphertext_len) || ciphertext_with_16_byte_tag`.
   - Binding `header_hash` into every chunk AAD authenticates the entire unencrypted header (KDF params, salt, fingerprint, KEM ciphertexts) against tampering; binding `is_final` prevents archive truncation or trailing-garbage injection; checking for strict EOF immediately after the `is_final = 0x01` chunk ensures nothing can be appended.

### Honest Threat-Model Classification

Operators must understand three security properties clearly:

First, **offline passphrase guessing**. Because the KDF salt, KDF parameters, and KEM ciphertexts are stored inside each backup file in S3 (and the public key + salt live in `recipient.json` on the VPS), anyone who steals a backup object from S3 can mount an offline dictionary/brute-force attack against the backup passphrase. Argon2id at `256 MiB`, `t=4`, `p=4` makes each guess expensive, but security ultimately rests on passphrase entropy. Enforcing 8+ unique EFF Diceware words (~103.4 bits) or 32+ character full-class random passwords (128+ bits) locally during `keygen`/`init` closes this gap.

Second, **combining server-side trust layers**. In normal live operation (`docs/security.md`), `user-secret-master.bin` is isolated on the filesystem from `secrets.env` and the database so that a leak of DB + `secrets.env` alone still cannot decrypt TOTP seeds or contact info. A disaster-recovery backup intentionally bundles the DB snapshot, `secrets.env`, and `user-secret-master.bin` together so a single archive can rebuild the entire server. That makes the backup passphrase the single root of trust for all server-side secrets. End-to-end client privacy is **never** compromised even if the backup passphrase were exposed: user account passwords, user file payloads, encrypted filenames/tags/hints/SHA-256s, and share passwords remain strictly client-side encrypted and absent from the backup.

Third, **memory scrubbing limits in Go and why offline `keygen` is preferred**. In Go, the runtime garbage collector can copy heap allocations and `golang.org/x/crypto/argon2.IDKey` does not wipe its internal 256 MiB working arena before returning. Running `arkfile-admin backup init` as a short-lived CLI process (hardened with `mmap`, `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`, and explicit buffer zeroing) guarantees the OS reclaims the entire process address space immediately on exit -- good enough for a home VM -- whereas running `arkfile-backup-key keygen` offline on a Tails live boot ensures the passphrase and private key **never enter the VPS's RAM, swap, SSH PTY buffers, or hypervisor memory at any time**.

## Key Generation Ceremonies and Local Passphrase Validation

### Binary Portability for Airgapped / Tails Live Boots

In `scripts/setup/build.sh` and `scripts/setup/build-config.sh`, `arkfile-admin` uses mixed linking (static vendored C libraries for libopaque and libfido2, dynamically linked against host `glibc` and `libudev`). Copying an `arkfile-admin` binary compiled on Debian 13 or AlmaLinux 10 onto a Tails live USB can fail with `GLIBC_2.xx not found` or missing dynamic shared objects.

To solve this cleanly without duplicating code:
- Implement all backup cryptography, EFF wordlist validation, archive framing, and manifest verification in one pure-Go package (`backup/` with zero CGO, zero OPAQUE, zero FIDO2 imports).
- Wire `arkfile-admin backup ...` directly to that package on the server.
- Add a tiny pure-Go companion entry point `cmd/arkfile-backup-key` built with `CGO_ENABLED=0` (fully static on Linux, trivial to cross-compile for Linux/macOS/Windows/BSD) exposing strictly the offline commands (`keygen`, `decrypt`, `verify`, `inspect`). `scripts/setup/build.sh` builds and installs it alongside `arkfile-admin` (root-owned in `/opt/arkfile/bin/arkfile-backup-key`) and records its SHA-256 in the build manifest so operators can copy and verify a single zero-dependency static binary onto a Tails USB stick.

### Offline Airgapped / Tails Ceremony (Recommended for Production)

Modeled on Sparrow Bitcoin Wallet cold-storage ceremonies:

1. Prepare a clean Tails live USB (no persistence, network disconnected) and a clean transfer USB holding the verified static `arkfile-backup-key` binary.
2. Boot Tails offline and verify the SHA-256 of `arkfile-backup-key`.
3. Run `./arkfile-backup-key keygen --dice --out /media/amnesia/<USB>/recipient.json` (or omit `--dice` to paste/type a 32+ character random password from an offline KeePassXC database, or type pre-rolled EFF Diceware words).
   - In `--dice` mode, the tool prompts for eight 5-dice rolls (`11111`..`66666`, 40 dice rolls total), maps each roll locally against the embedded authentic EFF Large Wordlist (7,776 words, ~65 KB), displays the 8 words separated by single spaces, and prints the exact passphrase to transcribe onto paper/metal.
   - The tool displays the short visual fingerprint (for example `A3F1-9C04`) and full SHA-256 fingerprint so the admin writes the fingerprint next to the passphrase on the physical backup sheet.
4. **Mandatory ceremony dry-run self-test before leaving Tails:** The tool clears the screen (or prompts cleanly), asks the operator to re-enter the passphrase **from their written paper/metal record** (never from memory), re-derives the keypair from scratch using the salt in `recipient.json`, confirms the fingerprint matches byte-for-byte, encrypts a small synthetic test payload to `recipient.json`, and immediately decrypts and verifies it. Any transcription mistake is caught immediately before leaving Tails.
5. Unmount the transfer USB (which contains **only** the ~2.5 KB public `recipient.json`), power off Tails so RAM is wiped, and copy `recipient.json` to `/etc/arkfile-backup/recipient.json` (`0600 root:root`) on the VPS.
6. Run `sudo arkfile-admin backup status` on the VPS and visually verify that the displayed short fingerprint (`A3F1-9C04`) matches the fingerprint written on the physical backup sheet.

### On-Host Convenience Ceremony (Home-Lab / Local VM)

For self-hosted hobbyists running Arkfile on a local VM who do not want an airgapped Tails setup, `sudo arkfile-admin backup init` executes the exact same `keygen` and dry-run verification logic directly on the host using the existing Linux memory-hardening primitives from `crypto/user_secret_master_linux.go` (`PR_SET_DUMPABLE=0`, page-aligned `mmap`, `mlock`, `MADV_DONTDUMP`, explicit zeroing), writes `/etc/arkfile-backup/recipient.json` (`0600 root:root`), and exits immediately. It prints a brief notice that offline `arkfile-backup-key keygen` is stronger because the passphrase never enters server RAM or SSH sessions.

### Local-Only Passphrase Validation Rules

Validation runs **only** inside `keygen` and `init` (never sent to any server, and **never** enforced during `decrypt` or `verify` so future policy tightening can never lock an operator out of decrypting older archives). Passphrases are processed byte-for-byte after stripping only trailing terminal `\r\n`; no silent whitespace mangling is performed.

A passphrase is accepted if it satisfies **either**:

1. **Diceware passphrase path:** Split on ASCII space or hyphen (` ` or `-`) yields at least 8 non-empty words with at least 8 distinct case-folded words and total length at least 35 characters. Every word is checked against the embedded EFF Large Wordlist (7,776 words). If all 8+ distinct words are on the EFF Large Wordlist, accept (~103.4+ bits of entropy). If the input has 8+ distinct words but one or more words are not on the EFF Large Wordlist, reject by default with an explanation that ordinary English sentences have far less entropy than dice rolls, while offering `--allow-custom-wordlist` (requiring explicit interactive confirmation) for operators genuinely using another diceware list (for example EFF short list or a non-English diceware list).
2. **Random password path:** Length at least 32 characters (max 256), containing at least one ASCII uppercase letter, one lowercase letter, one digit, and one symbol, plus at least 16 distinct characters and rejection of trivial repeated runs (such as 5+ identical consecutive characters).

## Dedicated Write-Only Backup Buckets and Credential Isolation

### Credential Placement on the VPS

Backup configuration lives completely outside `/opt/arkfile` so that (a) the internet-facing `arkfile` process (`User=arkfile`) can never read backup bucket credentials or tamper with the public recipient key, and (b) `verify_ownership` in `scripts/setup/deploy-common.sh` (which forbids root-owned files under `/opt/arkfile` outside `/opt/arkfile/bin`) remains untouched and green:

- `/etc/arkfile-backup/` (`0700 root:root`)
- `/etc/arkfile-backup/recipient.json` (`0600 root:root`) -- public ML-KEM-1024 + P-384 keys, KDF salt/params, fingerprint
- `/etc/arkfile-backup/targets.env` (`0600 root:root`) -- dedicated write-only backup bucket credentials and schedule/heartbeat settings
- `/var/lib/arkfile-backup/state.json` (`0600 root:root`) -- last backed-up rqlite Raft index, SHA-256 of backed-up secret inputs, last backup timestamp, and per-target upload status

`/etc/arkfile-backup/targets.env` reuses the exact same slot-based variable layout already implemented in `storage/s3.go` (`BACKUP_STORAGE_PROVIDER_1..3`, `BACKUP_STORAGE_1_BUCKET`, `BACKUP_STORAGE_1_ENDPOINT`, `BACKUP_STORAGE_1_REGION`, `BACKUP_STORAGE_1_ACCESS_KEY`, `BACKUP_STORAGE_1_SECRET_KEY`, `BACKUP_STORAGE_1_FORCE_PATH_STYLE`, plus optional `BACKUP_HEARTBEAT_DAYS=7` and `BACKUP_INCLUDE_INTERNAL_TLS=true`). That lets `arkfile-admin backup run` reuse `storage.NewS3Provider` with zero duplicate S3 client code and upload the exact same encrypted archive to every configured backup bucket (for example 1 Wasabi backup bucket on `test.arkfile.net`, Wasabi + Backblaze B2 backup buckets on `arkfile.net`, or local SeaweedFS on a self-hosted VM).

Object naming inside each backup bucket is clearly readable and chronologically sortable in any vendor web console:

`arkfile-backup-<domain>-<YYYYMMDD-HHMMSSZ>.arksysbackup`

(Or prefixed under `_arkfile-backups/<domain>/` if a self-hoster overrides policy to share an existing bucket; `storage.BackupObjectPrefix = "_arkfile-backups/"` is reserved and exempted in `removeOrphanedStorageObjects` in `handlers/admin_task_runner.go` as defense in depth alongside `.arkfile-verify-storage-test`.)

### Write-Only S3 Upload Contract

In S3-compatible APIs (AWS S3, Wasabi, Backblaze B2), `HeadObject` requires `s3:GetObject` (`readFiles`), listing requires `s3:ListBucket` (`listFiles`), and pruning requires `s3:DeleteObject` (`deleteFiles`). To support **true write-only keys** where even a root attacker on the VPS cannot read, list, overwrite, or delete existing backups:

- `arkfile-admin backup run` uses **only** `PutObject` (for archives up to 5 MiB) or multipart upload (`CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload` for larger archives, mirroring `CopyObjectBetweenProviders` in `storage/registry.go`).
- Upload verification checks the HTTP 200 success response and non-empty ETag (plus SHA-256 payload checksum where supported over HTTPS) returned by `PutObject` / `CompleteMultipartUpload`; it does **not** call `HeadObject`.
- Retention cleanup is delegated to each bucket's **Bucket Lifecycle Rules** configured in the vendor console rather than client-side `DeleteObject`.
- Each target bucket uploads independently: if Backblaze has a transient outage, Wasabi still receives the snapshot, and the command logs the per-target failure (without secrets or PII) and exits non-zero so systemd/monitoring alerts on it.

### Per-Vendor Provisioning Guidance

Provisioning dedicated write-only buckets varies by provider because the VPS's primary bucket keys must never possess IAM-admin or account-master permissions:

- **Local SeaweedFS (programmatic, automated):** Completely scriptable by Arkfile deploy/reset scripts (`scripts/dev-reset.sh`, `scripts/local-deploy.sh`, and `scripts/setup/vps-first-deploy.sh` when `STORAGE_BACKEND=local-seaweedfs`). Setup adds a dedicated `arkfile-backup-writer` identity to `/opt/arkfile/etc/seaweedfs-s3.json` with `"actions": ["Write:<backup-bucket>"]` (no `Read`, no `List`, no `Admin`), pre-creates the backup bucket (`arkfile-dev-sysbackups` in `dev-reset.sh`, `arkfile-backups` in `local-deploy.sh` / `vps-first-deploy.sh`) using the admin S3 identity right after SeaweedFS starts, and writes `/etc/arkfile-backup/targets.env` (`0600 root:root`). Honest security caveats to document clearly for local SeaweedFS operators: (1) SeaweedFS's simple `s3.json` `Write:<bucket>` action covers both `PutObject` and `DeleteObject` (unlike Wasabi IAM or B2 `writeFiles`), and (2) local SeaweedFS lives on the same disk as the VPS, so local backups protect against database corruption, bad upgrades, or accidental deletions, not total host/disk loss -- operators running local SeaweedFS should still add a secondary external backup target (`BACKUP_STORAGE_PROVIDER_2`) or periodically copy archives off-host.
- **Wasabi (Wasabi Web Console, one-time per instance):** Create a dedicated bucket (for example `arkfile-prod-sysbackups` or `arkfile-test-sysbackups`), enable **Bucket Versioning**, optionally enable **Object Lock** at bucket creation time (Wasabi does not allow enabling Object Lock retroactively), and configure a **Bucket Lifecycle Rule** expiring objects and noncurrent versions after 95+ days (aligning with Wasabi's 90-day minimum storage billing duration so early-deletion fees are avoided). Create a dedicated IAM sub-user with an inline policy scoped strictly to `arn:aws:s3:::<backup-bucket>/*` granting only `s3:PutObject`, `s3:AbortMultipartUpload`, and `s3:ListMultipartUploadParts`. Paste those credentials into `/etc/arkfile-backup/targets.env`.
- **Backblaze B2 (Backblaze Web Console, one-time per instance):** B2's S3-compatible endpoint does not expose AWS IAM APIs, and B2 Master Application Keys must never live on the VPS. In the B2 Web Console, create a dedicated private bucket (for example `arkfile-prod-sysbackups`), keep default file versioning enabled (and optionally enable **Object Lock**), add a **Bucket Lifecycle Rule** retaining backups for 90 days (or your chosen retention window), and create a new **Application Key** restricted to that single bucket with **Write Only** access (`writeFiles` capability -- blocks `deleteFiles`, `readFiles`, and `listFiles`). Paste those credentials into `/etc/arkfile-backup/targets.env`.
- **Other supported S3 providers (AWS S3, Cloudflare R2, Hetzner, Vultr, IONOS, generic S3):** Follow the same pattern in the vendor's console: dedicated private bucket + versioning/lifecycle rules + write-only (or minimal `PutObject`-only) bucket-scoped credentials written to `/etc/arkfile-backup/targets.env`.

## Snapshot Contents, Manifest, and Pre-Encrypt Consistency Checks

Every `.arksysbackup` archive decrypts to a gzip-compressed POSIX tar stream (`tar.gz`) containing `manifest.json`, `rqlite.sqlite`, and a `files/` subtree mirroring only explicitly whitelisted host paths:

- **Always included (mandatory; backup fails closed if missing):**
  - `rqlite.sqlite` -- hot snapshot from `GET http://127.0.0.1:4001/db/backup`
  - `files/opt/arkfile/etc/secrets.env` (mode `0640`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/keys/user-secret-master.bin` (mode `0400`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/rqlite-auth.json` (mode `0640`, owner `arkfile:arkfile`)
- **Included when present on host:**
  - `files/opt/arkfile/etc/seaweedfs-s3.json` (mode `0640`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/deployed-version` (mode `0644`, owner `arkfile:arkfile`)
  - `files/var/lib/caddy/caddy-env` (mode `0600`, owner `caddy:caddy`) -- holds `DESEC_TOKEN` for DNS-01 TLS renewal
  - `files/etc/caddy/Caddyfile` (mode `0644`, owner `root:root`)
  - `files/etc/arkfile-backup/recipient.json` and `files/etc/arkfile-backup/targets.env` (`0600`, owner `root:root`) -- enables migrated VPS to resume automated backups immediately
  - `files/opt/arkfile/etc/keys/tls/...` (when `BACKUP_INCLUDE_INTERNAL_TLS=true`, default true) -- allows migrated or LAN instances to start without re-issuing or re-trusting the internal CA
- **Explicitly excluded:**
  - User encrypted file blobs (already stored in primary/secondary S3 buckets)
  - `/opt/arkfile/etc/keys/bootstrap-token.bin` (single-use / consumed)
  - Caddy's regenerable ACME cache under `/var/lib/caddy/.local/share`
  - Temporary files, logs, and `/opt/arkfile/backups/` update rollback copies
  - Separate VPS services (such as an external Bitcart or Subscription Bridge host, which maintain their own backups; Arkfile's client tokens and pairing root are already captured inside `secrets.env`)

`manifest.json` records:
- `format_version`, `created_at_utc`, `arkfile_domain`, `deployed_version`, `rqlite_raft_index`
- `sqlite_sha256`, `sqlite_size_bytes`, table row counts (`users`, `file_metadata`, `file_storage_locations`, `file_share_keys`, `system_keys`, `storage_providers`)
- Exact list of backed-up files with target path, expected octal mode, owner/group names, size, and SHA-256 digest

**Pre-encrypt consistency self-check (runs in `/run/arkfile-backup` tmpfs before encrypting):**
1. Verify `rqlite.sqlite` begins with `SQLite format 3\x00` and passes `PRAGMA quick_check`.
2. Open the staged `rqlite.sqlite` read-only with `go-sqlite3` (already in `go.mod`), parse `ARKFILE_MASTER_KEY` from the staged `secrets.env`, and verify every row in `system_keys` decrypts cleanly using `crypto.DecryptSystemKeyWithMaster`.
3. Read the staged `user-secret-master.bin` and verify a sample row from `user_mfa_credentials` and `user_contact_info` (when non-empty) decrypts cleanly using `crypto.DeriveUserSecretSubkeyFromMaster`.
4. If any check fails (for example, if a backup raced with an in-progress offline key rotation), abort without uploading and exit non-zero.

## Systemd Scheduling and Sandboxing

Deploy two new units alongside existing units under `systemd/` (and copy/preserve them in `scripts/setup/vps-update.sh` / `deploy-common.sh` without auto-enabling the timer until the operator completes `recipient.json` + `targets.env` setup):

- `systemd/arkfile-backup.service` (`Type=oneshot`, `User=root`, `ExecStart=/opt/arkfile/bin/arkfile-admin backup run`):
  - `LimitCORE=0`
  - `RuntimeDirectory=arkfile-backup` (`RuntimeDirectoryMode=0700`, backed by `/run` tmpfs so plaintext snapshots and staged secrets never hit persistent disk and are wiped automatically on exit)
  - `StateDirectory=arkfile-backup` (`StateDirectoryMode=0700`, persists `/var/lib/arkfile-backup/state.json`)
  - `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `NoNewPrivileges=yes`
  - Read-only access to `/opt/arkfile/etc`, `/var/lib/caddy/caddy-env`, `/etc/caddy/Caddyfile`, `/etc/arkfile-backup`; read-write limited to `/run/arkfile-backup` and `/var/lib/arkfile-backup`
- `systemd/arkfile-backup.timer`:
  - Daily schedule (for example `OnCalendar=*-*-* 03:30:00 UTC` with `RandomizedDelaySec=15m` and `Persistent=true`)
  - Skips uploading when Raft index and secret-file hashes are unchanged unless the heartbeat window (`BACKUP_HEARTBEAT_DAYS`, default 7) has elapsed or `--force` is passed
- Operational hooks:
  - Recommend running `sudo arkfile-admin backup run --force` immediately after `rotate-envelope-master`, `rotate-user-secret-master`, `rotate-opaque-keys`, and prior to `prod-update.sh` / `test-update.sh` (when `/etc/arkfile-backup/recipient.json` is configured, update scripts can optionally trigger a pre-update encrypted backup or remind the operator).

## Dedicated Restore Helper (`arkfile-admin backup restore`) and Migration Flow

### Two-Stage Airgapped Restore (Recommended) and Single-Step Local Restore

1. **Stage 1 -- Offline decryption and verification (on Tails or trusted local workstation):**
   - Download the desired `.arksysbackup` file from Wasabi, Backblaze B2, or SeaweedFS web console.
   - Run `arkfile-backup-key decrypt --in <file.arksysbackup> --out ./recovered-bundle/` (or `arkfile-backup-key verify --in <file.arksysbackup>` for periodic restore drills without writing plaintext files to disk).
   - The tool prompts for the backup passphrase, derives the hybrid private keys from the embedded header salt/params, checks the recipient fingerprint immediately (failing fast on typo), authenticates every AES-256-GCM chunk and the final-chunk flag, unpacks the `tar.gz` strictly enforcing a hardcoded path whitelist (rejecting `..`, symlinks, hard links, special device files, and any unexpected path), and verifies every extracted file and `rqlite.sqlite` against `manifest.json`.
   - Transfer `./recovered-bundle/` over SSH directly into a root-only tmpfs directory on the target VPS (for example `/run/arkfile-restore`, mode `0700 root:root`), then remove `./recovered-bundle/` locally if not on Tails. The backup passphrase never touches the VPS.
2. **Stage 2 -- Host application (`sudo arkfile-admin backup restore`):**
   - Run `sudo arkfile-admin backup restore --from /run/arkfile-restore --dry-run` to inspect domain, version, row counts, and target files without mutating anything.
   - Run `sudo arkfile-admin backup restore --from /run/arkfile-restore --confirm` (adding `--force-overwrite` if replacing an existing populated installation, `--regenerate-tls` if wanting fresh internal TLS certificates on a new host, and `--no-start-caddy` during staged DNS cutovers).
   - Convenience path for local/home-lab VMs: `sudo arkfile-admin backup restore --from-encrypted <file.arksysbackup> --confirm` chains Stage 1 into a private root-only tmpfs directory under `/run/arkfile-restore-*`, runs Stage 2, and removes the staging directory on exit.

### Exact Steps Executed by `arkfile-admin backup restore`

1. **Pre-flight integrity and compatibility checks:** Verify `manifest.json` version and every file's SHA-256 digest, enforce the strict path whitelist, run `PRAGMA integrity_check` on `rqlite.sqlite`, verify in memory that staged `ARKFILE_MASTER_KEY` unwraps all `system_keys` rows and staged `user-secret-master.bin` unwraps sample MFA/contact rows, and verify the installed Arkfile binary version is not older than the backup's `deployed_version` (unless overridden with `--allow-version-mismatch`).
2. **Safety snapshot (when overwriting an existing host):** Refuse to overwrite an existing `/opt/arkfile/etc/secrets.env` or populated rqlite data directory unless `--force-overwrite` is passed. When overwriting, copy existing `/opt/arkfile/etc/` and `/opt/arkfile/var/lib/database` to a root-only `/root/arkfile-pre-restore-<timestamp>/` (`0700`) safety folder first.
3. **Quiesce services:** Stop `caddy` and `arkfile` cleanly (and `seaweedfs` only if restoring `seaweedfs-s3.json`).
4. **Atomic file restoration (`umask 077`):** Write each whitelisted file to a temp sibling, apply exact `chown` and `chmod` (`secrets.env` `0640 arkfile:arkfile`, `user-secret-master.bin` `0400 arkfile:arkfile`, `rqlite-auth.json` `0640 arkfile:arkfile`, `seaweedfs-s3.json` `0640 arkfile:arkfile`, `caddy-env` `0600 caddy:caddy`, `Caddyfile` `0644 root:root`, TLS keys `0600` and certs `0644` with `apply_arkfile_key_permissions` directory modes, `/etc/arkfile-backup/*` `0600 root:root`), and atomically `rename`. If SELinux is Enforcing (AlmaLinux/RHEL), run `restorecon` on `/etc/caddy` and `/var/lib/caddy`. Validate `/etc/caddy/Caddyfile` via `caddy validate` when present.
5. **Clean rqlite restore:** Stop `rqlite`, remove stale `/opt/arkfile/var/lib/database/data` (so no stale Raft state remains), start `rqlite` using the restored `rqlite-auth.json`, poll `http://127.0.0.1:4001/status` until ready, stream `rqlite.sqlite` via `POST http://127.0.0.1:4001/boot` (falling back to `POST /db/load` if multi-node), and verify recovered row counts (`users`, `file_metadata`, `file_storage_locations`, `file_share_keys`, `system_keys`, `storage_providers`).
6. **Start and verify:** Start `seaweedfs` (if local), start `arkfile`, poll `https://localhost:8443/readyz` until `ready`, verify storage provider connectivity, optionally start `caddy`, and wipe `/run/arkfile-restore`. Print clear next steps (`arkfile-admin storage-status`, `arkfile-admin verify-all`, DNS A/AAAA check on host migration).

### Blank Replacement VPS Preparation (`vps-restore-prep`)

On a brand-new replacement VPS, Arkfile's binaries, `rqlited`, Caddy, system users, and firewall do not exist yet. Add a thin `scripts/setup/vps-restore-prep.sh` (or `--prepare-restore` mode sharing `scripts/setup/deploy-common.sh`) that configures the firewall, creates `arkfile` and `caddy` users/directories, builds and installs `arkfile`, `arkfile-client`, `arkfile-admin`, `arkfile-backup-key`, `rqlited`, `caddy` (with pinned deSEC plugin), and systemd units -- **without** generating fresh random secrets, master keys, or bootstrapping a throwaway admin -- and stops right at the handoff point for `sudo arkfile-admin backup restore --from /run/arkfile-restore --confirm`.

## Automated Testing Strategy

Arkfile enforces a strict test script identity rule (`scripts/testing/testing-common.sh` and `AGENTS.md`): `e2e-test.sh` runs as the regular developer user, refuses root (`testing_refuse_root`), never reads `/opt/arkfile/etc/secrets.env` or root-owned files, and never stops system services. Root-only live tests live in dedicated scripts such as `online-integrity-test.sh`. Testing for system backups respects this boundary across three layers:

### 1. Go Unit Tests (`go test ./...`)

- `backup/` crypto conformance and round-trip tests: deterministic ML-KEM-1024 + P-384 keygen reproducibility, fingerprint verification, multi-chunk AES-256-GCM streaming encrypt/decrypt, wrong-passphrase fast rejection at fingerprint check, single-bit tamper in header / KEM ciphertext / ephemeral P-384 key / chunk ciphertext / tag, chunk reordering rejection, archive truncation rejection (missing `is_final=0x01`), trailing-garbage rejection.
- Passphrase validator tests: accept 8+ unique EFF Diceware words (space and hyphen delimited), reject <8 words, reject duplicate words, reject non-EFF 8-word English sentences unless `--allow-custom-wordlist` is explicitly set, accept 32+ char 4-class random passwords with >=16 distinct chars, reject weak/repeated 32-char strings, confirm `--dice` roll mapping (`11111`..`66666`) against known EFF Large Wordlist entries, confirm `decrypt` never rejects older passphrases.
- Archive safety tests: reject tar entries with `..`, absolute paths outside whitelist, symlinks, hard links, or mismatched SHA-256 against `manifest.json`.
- Strict write-only S3 mock tests: mock `ObjectStorageProvider` that returns `403 AccessDenied` on `GetObject`, `HeadObject`, `ListObjects`, and `RemoveObject`, verifying `backup run` succeeds for both small (`PutObject`) and >5 MiB (multipart) archives using only write operations.
- Rqlite HTTP snapshot client tests (via `httptest.Server`): verify `X-Rqlite-Stream-Error` trailer detection, invalid SQLite magic rejection, Raft index skip-unchanged logic, and heartbeat force-upload.
- Orphan reconciler test in `handlers/admin_task_runner_test.go`: verify `removeOrphanedStorageObjects` ignores `_arkfile-backups/...` and `.arkfile-verify-storage-test` while still pruning real orphaned user blobs.

### 2. Unprivileged E2E Coverage in `scripts/testing/e2e-test.sh`

Without requiring root or touching `/opt/arkfile/etc`, `e2e-test.sh` exercises the installed `/opt/arkfile/bin/arkfile-backup-key` (and offline `arkfile-admin backup` subcommands) entirely under `/tmp/arkfile-e2e-test-data/backup-test/`:
- Run `keygen` with `--dice` input and with a 32+ char random password; verify weak passwords and 8-word non-EFF English sentences are rejected.
- Verify deterministic re-derivation produces identical fingerprints.
- Run offline archive encrypt -> `verify` -> `decrypt` round-trip against synthetic staged files and verify wrong passphrase and byte-flipped tamper fail closed.
- Verify `arkfile-backup-key` is fully static (`ldd` reports not a dynamic executable).

### 3. Full Live Disaster-Recovery E2E Test (`scripts/testing/backup-restore-test.sh`, run with `sudo`)

In `scripts/dev-reset.sh`, add a **3rd SeaweedFS bucket** `arkfile-dev-sysbackups` alongside `arkfile-dev` (`seaweedfs-primary`) and `arkfile-dev-secondary` (`seaweedfs-secondary`), add the scoped `arkfile-backup-writer` identity (`"actions": ["Write:arkfile-dev-sysbackups"]`) to `/opt/arkfile/etc/seaweedfs-s3.json`, pre-create `arkfile-dev-sysbackups` right after SeaweedFS starts, and write `/etc/arkfile-backup/targets.env` (`0600 root:root`).

`scripts/testing/backup-restore-test.sh` (invoked with `sudo` after `e2e-test.sh`, parallel to `online-integrity-test.sh`) runs a full end-to-end disaster recovery drill against the live populated instance:
1. Run offline `arkfile-backup-key keygen` into `/etc/arkfile-backup/recipient.json` and confirm `arkfile-admin backup status` reports the matching short fingerprint.
2. Run `arkfile-admin backup run` against live rqlite and live `/opt/arkfile/etc/*` secrets -> confirm upload succeeds to `arkfile-dev-sysbackups` using the `arkfile-backup-writer` write-only credential.
3. Confirm a second immediate `backup run` skips (unchanged Raft index and secrets hash), while `backup run --force` uploads a new timestamped archive.
4. Confirm `arkfile-backup-writer` receives `403` on `GetObject` and `ListObjects` against `arkfile-dev-sysbackups`, then download the archive using the admin/reader test credential.
5. Scan the raw downloaded `.arksysbackup` ciphertext to assert zero plaintext leakage (must not contain `SQLite format 3`, `ARKFILE_MASTER_KEY` hex, `RQLITE_PASSWORD`, or test usernames).
6. Run `arkfile-backup-key verify` and `arkfile-backup-key decrypt` into a tmpfs staging dir, and confirm wrong passphrase and tampered bytes fail cleanly.
7. **Simulated total VPS loss + restore:** Stop `arkfile` and `rqlite`, delete `/opt/arkfile/var/lib/database/data`, `/opt/arkfile/etc/secrets.env`, and `/opt/arkfile/etc/keys/user-secret-master.bin` (leaving only user file blobs in `arkfile-dev` and `arkfile-dev-secondary` intact).
8. Run `arkfile-admin backup restore --from <staging-dir> --force-overwrite --confirm`.
9. Verify `https://localhost:8443/readyz` reports `ready`, and run `arkfile-client` (as the unprivileged developer user from `testing_sudo_developer_or_die`, or isolated `HOME`) to prove that existing users created during `e2e-test.sh` can log in via OPAQUE + TOTP MFA, read their decrypted contact info, download and decrypt their existing account-key and custom-password files, and access an existing share link.

## Proposed Implementation Sequence

1. **Orphan-reconciler prefix guard and shared storage constants:** Add `BackupObjectPrefix` in `storage/` and exempt `_arkfile-backups/` and `.arkfile-verify-storage-test` in `handlers/admin_task_runner.go` with unit test coverage in `handlers/admin_task_runner_test.go`.
2. **Pure-Go backup crypto and archive package (`backup/`):** Implement hybrid ML-KEM-1024 + P-384 deterministic key derivation, embedded EFF Large Wordlist + `--dice` helper, local passphrase validator, chunked streaming AES-256-GCM archive format, `manifest.json` builder/verifier, strict tar path whitelist, and comprehensive unit tests.
3. **Standalone static offline tool (`cmd/arkfile-backup-key`):** Wire `keygen`, `decrypt`, `verify`, and `inspect` using `backup/`, and integrate `CGO_ENABLED=0` static build + verification into `scripts/setup/build.sh` and `scripts/setup/deploy.sh`.
4. **Live backup runner and restore helper in `cmd/arkfile-admin`:** Implement `arkfile-admin backup init|status|run|decrypt|verify|restore`, rqlite `/status` + `/db/backup` + `/boot` client, in-memory master-key / user-secret-master consistency self-check, write-only multi-slot S3 upload via `storage.NewS3Provider`, atomic file restoration with SELinux/Caddy handling, and Go unit tests (including strict write-only mock S3 tests).
5. **Systemd units, deploy/reset integration, and restore-prep script:** Add `systemd/arkfile-backup.service` and `systemd/arkfile-backup.timer`, add the 3rd SeaweedFS bucket (`arkfile-dev-sysbackups` + `arkfile-backup-writer` identity + `/etc/arkfile-backup/targets.env`) to `scripts/dev-reset.sh` and `local-seaweedfs` deploys, add `scripts/setup/vps-restore-prep.sh`, ensure `vps-update.sh` preserves `/etc/arkfile-backup/`, and document operator setup for Wasabi, Backblaze B2, and SeaweedFS in `docs/setup.md` and `docs/security.md`.
6. **End-to-end validation:** Add offline CLI/crypto checks to `scripts/testing/e2e-test.sh` and implement `scripts/testing/backup-restore-test.sh` to prove full live wipe-and-restore recovery after `dev-reset.sh` + `e2e-test.sh`.
