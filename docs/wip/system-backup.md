# Encrypted System Backup and Disaster Recovery

## Status

Planning. Cleanly split into **Phase 1 (Server-Local Weekly Encrypted Backups)** and **Phase 2 (Remote Dedicated Write-Only S3 Bucket Backups)**. No production or local deployment files have been modified yet. Note for implementation: Phase 1 / Phase 2 labels belong strictly in this planning document and must never appear in Go package names, function/variable names, CLI flags, or code comments.

## Overview

Arkfile protects user file payloads and file metadata with end-to-end client-side encryption, so encrypted user objects already live durably in the configured S3 storage backends (for example Wasabi on `test.arkfile.net`, Wasabi plus Backblaze B2 on `arkfile.net`, or local SeaweedFS on self-hosted instances). What is NOT recoverable from user blobs alone is the server-side state on the VPS: the rqlite database (accounts, public `account_kdf_salt` values, `file_metadata`, `file_storage_locations`, `file_share_keys`, `opaque_user_data`, wrapped `system_keys`, wrapped MFA credentials and contact info, billing ledgers, and subscriptions) and the server-side secret files (`/opt/arkfile/etc/secrets.env`, `/opt/arkfile/etc/keys/user-secret-master.bin`, `/opt/arkfile/etc/rqlite-auth.json`, `/opt/arkfile/etc/seaweedfs-s3.json`, `/var/lib/caddy/caddy-env`, `/etc/caddy/Caddyfile`, and internal TLS material).

This plan defines an unattended, server-side encrypted backup and disaster-recovery mechanism delivered in two clean phases that share the exact same `.arksysbackup` binary format, cryptographic core, key-generation ceremony, snapshot capture logic, and `arkfile-admin backup restore` tooling:

- **Phase 1 (Server-Local Weekly Backups):** Encrypts the atomic rqlite + secrets archive on the VPS to a stored public recipient key once a week (after verifying sufficient free disk space on both tmpfs staging and the backup filesystem), keeps the 3 newest valid backups locally under `/var/backups/arkfile/` with `.sha256` sidecars, and allows the admin to pull them off-host over `scp`/`sftp` to another machine they control. No cloud bucket setup, IAM policies, or extra S3 credentials are required on the VPS.
- **Phase 2 (Remote Write-Only S3 Bucket Backups):** Additive extension that pushes the exact same `.arksysbackup` archive to one or more dedicated, write-only S3 backup buckets (Wasabi, Backblaze B2, local/remote SeaweedFS, or other S3-compatible providers) using root-owned credentials stored separately in `/etc/arkfile-backup/targets.env`, delegating retention expiration to vendor Bucket Lifecycle Rules.

All work in both phases must be strictly non-destructive to existing production and test deployments (`arkfile.net`, `test.arkfile.net`, and self-hosted instances). Existing update paths (`prod-update.sh`, `test-update.sh`, `local-update.sh`) must continue to preserve all live data, keys, and configuration; enabling system backups on an already-running instance is an additive opt-in configuration with zero downtime.

---

## Shared Foundation (Applies to Both Phase 1 and Phase 2)

Everything in this section is built once in Phase 1 and reused unchanged by Phase 2 so there is only one backup archive format, one cryptographic implementation, one snapshot pipeline, and one restore helper.

### Locked Shared Decisions

| Decision | Choice |
|----------|--------|
| Cryptographic scheme | Hybrid post-quantum KEM: ML-KEM-1024 (`crypto/mlkem`, NIST FIPS 203) + ECDH P-384 (`crypto/ecdh`), paired with chunked streaming AES-256-GCM; pure Go with zero new external Go module dependencies |
| Private key derivation | Deterministic from `(backup_passphrase, 32-byte random salt)` via Argon2id (`256 MiB` memory, `time=4`, `parallelism=4`, 64-byte master seed) + domain-separated HKDF-SHA256 expanding to the 64-byte ML-KEM-1024 seed and FIPS 186-5 / RFC 9180 rejection-sampled P-384 scalar |
| Self-contained archive header | Every `.arksysbackup` file embeds its format version, suite ID, KDF parameters, 32-byte public salt, recipient SHA-256 fingerprint, ML-KEM-1024 ciphertext, and ephemeral P-384 public key inside the AAD-authenticated header, so recovery needs only the backup file and the passphrase |
| Key generation workflows | Support both an offline/airgapped ceremony (Tails live boot / workstation via a fully static `CGO_ENABLED=0` `arkfile-backup-key` binary) and an on-host convenience path (`sudo arkfile-admin backup init`) using `mmap` + `mlock` + `MADV_DONTDUMP` + `PR_SET_DUMPABLE=0` + zeroing + immediate process exit |
| Local passphrase policy | Enforced strictly locally at `keygen`/`init` (never on any server, and never during `decrypt`/`verify`): either an 8+ unique word Diceware passphrase (verified against the embedded EFF Large Wordlist, with Sparrow-style `--dice` physical dice-roll entry mode and explicit confirmation if a non-EFF wordlist is intentionally used) or a 32+ character random password containing all four character classes (uppercase, lowercase, digits, symbols) and at least 16 distinct characters |
| Database snapshot mechanism | Hot consistent SQLite snapshot pulled over localhost from rqlite's authenticated `GET /db/backup` endpoint (checking the `X-Rqlite-Stream-Error` trailer, SQLite header, and `PRAGMA quick_check`); do NOT use rqlite's built-in `-auto-backup` S3 uploader |
| Consistency self-check | Every backup run verifies in memory before encrypting that the staged `ARKFILE_MASTER_KEY` decrypts every `system_keys` row and the staged `user-secret-master.bin` decrypts sample MFA/contact rows (when present) from the staged SQLite snapshot |
| Archive naming | `arkfile-backup-<domain>-<YYYYMMDD-HHMMSSZ>.arksysbackup` (paired with `.sha256` sidecar for local storage) |
| Restore model | Two-stage airgap-friendly restore (`decrypt` offline -> transfer to root-only tmpfs on target host -> `sudo arkfile-admin backup restore --from <dir> --confirm`), plus optional single-step `restore --from-encrypted <file>` for local home-lab operators; restores rqlite via streaming `POST /boot` (with `POST /db/load` fallback) |

### Why rqlite's Built-In `-auto-backup` Is Not Used (and What We Use Instead)

Arkfile builds and pins rqlite v10.8.1 (`scripts/setup/06-setup-rqlite-build.sh`). Inspecting the pinned rqlite v10.8.1 source (`auto/backup/` and `auto/aws/s3.go`) confirms that rqlite's built-in `-auto-backup` uploader is unsuitable as Arkfile's backup engine for four reasons. First, it has no client-side encryption; it only sets S3 server-side encryption headers (`AES256`, `aws:kms`, `aws:kms:dsse`), which leaves the plaintext SQLite database readable by the storage provider and exposes usernames, file metadata ciphertexts, storage IDs, billing records, invoices, and security events. Second, `-auto-backup` accepts only one destination per node, so it cannot mirror backups to multiple destinations. Third, it backs up only the database and not `secrets.env` or `user-secret-master.bin`, which creates a split-schedule consistency hazard whenever `rotate-envelope-master` or `rotate-user-secret-master` re-wraps rows under a new master key. Fourth, Arkfile deliberately keeps S3 credentials out of `rqlite.service` (`docs/wip/freebsd-dev.md`), and handing bucket credentials to `rqlited` would widen its privilege boundary.

By contrast, rqlite's authenticated HTTP snapshot and restore endpoints (`http/service.go`) are an exact fit for our backup runner. Calling `GET http://127.0.0.1:4001/db/backup` with HTTP Basic Auth (`RQLITE_USERNAME` and `RQLITE_PASSWORD` loaded from `secrets.env`) streams a hot, transactionally consistent SQLite file with zero downtime while both `rqlited` and `arkfile` continue serving requests. Querying `GET http://127.0.0.1:4001/status` exposes the current Raft index (the same signal rqlite's own `auto/backup/uploader.go` uses) so backup state can record the exact Raft index captured. Because rqlite's `handleBackup` reports mid-stream failures using the HTTP trailer header `X-Rqlite-Stream-Error` after writing HTTP 200, our snapshot client must inspect `resp.Trailer.Get("X-Rqlite-Stream-Error")` after reading to EOF, verify the 16-byte `SQLite format 3\x00` magic header, and run `PRAGMA quick_check` before accepting the snapshot. On restore, rqlite's `POST http://127.0.0.1:4001/boot` streams the SQLite file directly via `s.store.ReadFrom` without buffering the whole file in memory (ideal for single-node restores of any size), with `POST /db/load` available if restoring onto a multi-node cluster.

Separate incidental bug noted while reviewing rqlite backup paths: `scripts/setup/deploy-common.sh` lines 483--487 and 613--614 currently copy and restore `$ARKFILE_DIR/var/lib/rqlite` during pre-update rollback backups, whereas `systemd/rqlite.service` stores live data in `/opt/arkfile/var/lib/database/data`. This path mismatch will be fixed alongside Phase 1 so update rollbacks also capture and restore the live rqlite directory accurately.

### Cryptographic Design and Wire Format

Long-lived encrypted backups are a prime Store-Now-Decrypt-Later target. Following `docs/wip/post-quantum.md` -- which avoids 256-bit curves (`X25519`, `P-256`, `Ed25519`), uses `P-384` as the classical interim, and adopts NIST FIPS 203 `ML-KEM` as the post-quantum target -- the backup system uses a hybrid **ML-KEM-1024 + ECDH P-384** recipient keypair. Both primitives ship in Go's standard library (`crypto/mlkem` and `crypto/ecdh`), and Argon2id, HKDF, AES-256-GCM, and SHA-256 are already present in `go.mod` (`golang.org/x/crypto` + stdlib). Zero new external Go dependencies are required. Security holds as long as either ML-KEM-1024 or ECDH P-384 remains unbroken, and the symmetric bulk layer (AES-256-GCM + SHA-256 + HKDF-SHA256 + Argon2id) is quantum-safe at 256-bit key strength.

**Deterministic Key Derivation (Offline Ceremony and Recovery Only):**

1. Generate a uniformly random 32-byte public salt `kdf_salt` from `crypto/rand`.
2. Compute a domain-separated Argon2id salt: `argon_salt = SHA-256("arkfile-sysbackup-kdf-v1\x00" || kdf_salt)`.
3. Derive a 64-byte master seed using Argon2id with default parameters `memory = 262144` KiB (`256 MiB`), `time = 4`, `parallelism = 4`, `keyLen = 64`. These parameters fit comfortably on a 2 GB RAM VPS or a constrained Tails live-boot machine without triggering OOM while making offline guessing substantially slower than interactive login KDF parameters (`64 MiB`, `t=3`, `p=1`). The KDF parameters are recorded in both `recipient.json` and every `.arksysbackup` header so they can be raised in future versions without breaking decryption of older archives.
4. Expand the 64-byte master seed via HKDF-SHA256 (`PRK = HKDF-Extract(salt=kdf_salt, ikm=master_seed)`):
   - **ML-KEM-1024 seed (64 bytes):** `mlkem_seed = HKDF-Expand(PRK, "arkfile-sysbackup-mlkem1024-v1", 64)` -> `dk_pq, err := mlkem.NewDecapsulationKey1024(mlkem_seed)` -> public encapsulation key `ek_pq = dk_pq.EncapsulationKey().Bytes()` (1,568 bytes).
   - **ECDH P-384 private key (48 bytes):** Deterministic rejection sampling modeled on RFC 9180 `DeriveKeyPair`: iterate counter `ctr = 0..255`, compute `candidate = HKDF-Expand(PRK, "arkfile-sysbackup-p384-v1" || uint8(ctr), 48)`, pass to `ecdh.P384().NewPrivateKey(candidate)`. Export `pk_ec = sk_ec.PublicKey().Bytes()` (97 bytes uncompressed SEC1 point).
5. Compute the recipient fingerprint: `recipient_fingerprint = SHA-256("arkfile-sysbackup-fingerprint-v1\x00" || suite_id || kdf_salt || uint32_be(m) || uint32_be(t) || uint8(p) || uint16_be(len(ek_pq)) || ek_pq || uint16_be(len(pk_ec)) || pk_ec)`. Display the first 4 bytes in uppercase grouped hex (for example `A3F1-9C04`) as the human-verifiable short fingerprint alongside the full 64-char hex digest.

All private scalars (`master_seed`, `PRK`, `mlkem_seed`, `candidate`, `sk_ec`, `dk_pq`, passphrase bytes) are explicitly zeroed immediately after extracting `ek_pq` and `pk_ec`, and the process exits.

**Unattended Encryption (Public Key Only):**

1. Load `/etc/arkfile-backup/recipient.json` and verify that its recomputed `recipient_fingerprint` matches the stored fingerprint field before using the keys.
2. Perform hybrid encapsulation using fresh CSPRNG randomness per backup archive: `ss_pq, ct_pq := ek_pq.Encapsulate()` (32-byte shared secret, 1,568-byte ciphertext) and fresh ephemeral `eph_sk, err := ecdh.P384().GenerateKey(rand.Reader)` with `eph_pk := eph_sk.PublicKey().Bytes()` (97 bytes) and `ss_ec, err := eph_sk.ECDH(pk_ec)` (48-byte shared secret).
3. Construct the canonical binary archive header `header_bytes`: magic `"ARKSYSBK"` (8 bytes), format version `uint16(1)`, suite ID `uint16(1)`, chunk plaintext size `uint32(4 * 1024 * 1024)` (4 MiB), KDF parameters (`memory_kib` `uint32`, `time_cost` `uint32`, `parallelism` `uint8`, `kdf_salt` 32 bytes), `recipient_fingerprint` (32 bytes), `uint16(len(ct_pq)) || ct_pq`, and `uint16(len(eph_pk)) || eph_pk`.
4. Compute `header_hash = SHA-256(header_bytes)`.
5. Run a transcript-bound hybrid KEM combiner using HKDF-SHA256: `ikm = ss_pq || ss_ec || ct_pq || eph_pk || ek_pq || pk_ec`, `prk = HKDF-Extract(salt=header_hash, ikm=ikm)`, `payload_key = HKDF-Expand(prk, "arkfile-sysbackup-payload-key-v1", 32)`, `nonce_prefix = HKDF-Expand(prk, "arkfile-sysbackup-nonce-prefix-v1", 4)`.
6. Stream the `tar.gz` backup archive through chunked AES-256-GCM encryption. Each chunk `i` (`uint64`, starting at 0) uses deterministic 12-byte nonce `nonce_prefix (4 bytes) || uint64_be(i)` and AAD `header_hash (32 bytes) || uint64_be(i) || is_final (1 byte: 0x00 for non-final chunks, 0x01 for the final chunk)`, framed as `uint32_be(ciphertext_len) || ciphertext_with_16_byte_tag`. Binding `header_hash` into every chunk AAD authenticates the entire unencrypted header against tampering; binding `is_final` and asserting strict EOF after the final chunk prevents truncation or trailing-garbage injection.

### Honest Threat-Model Classification

Three security properties must remain transparent to operators:

First, **offline passphrase guessing**. Because the KDF salt, KDF parameters, and KEM ciphertexts live inside every `.arksysbackup` file (and the public key + salt live in `recipient.json`), anyone who obtains a backup file can run an offline brute-force attack against the backup passphrase. Argon2id at `256 MiB`, `t=4`, `p=4` slows each guess substantially, but security ultimately depends on passphrase entropy. Enforcing 8+ unique EFF Diceware words (~103.4 bits) or 32+ character full-class random passwords (128+ bits) locally during `keygen`/`init` addresses this directly.

Second, **combining server-side trust layers**. In normal live operation (`docs/security.md`), `user-secret-master.bin` is isolated on the filesystem from `secrets.env` and the database so a leak of DB + `secrets.env` alone still cannot decrypt TOTP seeds or contact info. A disaster-recovery backup intentionally bundles the DB snapshot, `secrets.env`, and `user-secret-master.bin` together so one archive can rebuild the entire server, making the backup passphrase the single root of trust for all server-side secrets. End-to-end client privacy is **never** compromised even if the backup passphrase were exposed: user account passwords, user file payloads, encrypted filenames/tags/hints/SHA-256s, and share passwords remain strictly client-side encrypted and absent from the backup.

Third, **memory scrubbing limits in Go and why offline `keygen` is preferred**. In Go, the garbage collector can move heap allocations and `golang.org/x/crypto/argon2.IDKey` does not wipe its internal 256 MiB working arena before returning. Running `arkfile-admin backup init` as a short-lived CLI process hardened with `mmap`, `mlock`, `MADV_DONTDUMP`, `PR_SET_DUMPABLE=0`, and explicit buffer zeroing ensures the OS reclaims the entire address space immediately on exit (appropriate for a local VM), whereas running `arkfile-backup-key keygen` offline on a Tails live boot ensures the passphrase and private key never enter the VPS's RAM, swap, SSH PTY buffers, or hypervisor memory at any time.

### Key Generation Ceremonies and Local Passphrase Validation

In `scripts/setup/build.sh` and `scripts/setup/build-config.sh`, `arkfile-admin` uses mixed linking (static vendored C libraries for libopaque and libfido2, dynamically linked against host `glibc` and `libudev`). Copying an `arkfile-admin` binary compiled on Debian 13 or AlmaLinux 10 onto a Tails live USB can fail with `GLIBC_2.xx not found` or missing shared libraries. To solve this cleanly with zero duplicate crypto logic, all backup cryptography, EFF wordlist validation, archive framing, and manifest verification live in one pure-Go package (`backup/` with zero CGO, zero OPAQUE, zero FIDO2 imports). `arkfile-admin backup ...` calls `backup/` directly on the server, while a tiny companion binary `cmd/arkfile-backup-key` built with `CGO_ENABLED=0` (fully static on Linux, trivial to cross-compile for Linux/macOS/Windows/BSD) exposes strictly the offline commands (`keygen`, `decrypt`, `verify`, `inspect`). `scripts/setup/build.sh` builds and installs `/opt/arkfile/bin/arkfile-backup-key` (root-owned) and records its SHA-256 so operators can copy and verify a single zero-dependency static binary onto a Tails transfer USB.

**Offline Airgapped / Tails Ceremony (Recommended for Production, Modeled on Sparrow Wallet):**
1. Boot a clean Tails live USB offline (no persistence, network disconnected) and attach a clean transfer USB holding the SHA-256-verified static `arkfile-backup-key` binary.
2. Run `./arkfile-backup-key keygen --dice --out /media/amnesia/<USB>/recipient.json` (or omit `--dice` to enter a 32+ character random password from an offline KeePassXC database, or pre-rolled EFF Diceware words). In `--dice` mode, the tool prompts for eight 5-dice rolls (`11111`..`66666`, 40 dice rolls total), maps each roll locally against the embedded authentic EFF Large Wordlist (7,776 words, ~65 KB), displays the 8 space-separated words to transcribe onto paper/metal, and prints the short visual fingerprint (`A3F1-9C04`) plus full SHA-256 digest to record next to the passphrase.
3. **Mandatory dry-run self-test before leaving Tails:** The tool prompts the operator to re-enter the passphrase from their written paper/metal copy, re-derives the keypair from scratch using the salt in `recipient.json`, confirms the fingerprint matches byte-for-byte, encrypts a small dummy payload to `recipient.json`, and immediately decrypts and verifies it. Any transcription typo is caught before any live backup is ever written.
4. Unmount the transfer USB (holding only the ~2.5 KB public `recipient.json`), power off Tails so RAM is wiped, copy `recipient.json` to `/etc/arkfile-backup/recipient.json` (`0600 root:root`) on the VPS, and run `sudo arkfile-admin backup status` to visually confirm the displayed short fingerprint matches the physical backup record.

**On-Host Convenience Ceremony (Home-Lab / Local VM):** `sudo arkfile-admin backup init` executes the exact same `keygen` and dry-run verification locally on the host using the Linux memory-hardening primitives from `crypto/user_secret_master_linux.go` (`PR_SET_DUMPABLE=0`, page-aligned `mmap`, `mlock`, `MADV_DONTDUMP`, explicit zeroing), writes `/etc/arkfile-backup/recipient.json` (`0600 root:root`), prints a short notice that offline `arkfile-backup-key keygen` is stronger, and exits immediately.

**Local-Only Passphrase Validation Rules:** Validation runs strictly inside `keygen` and `init` (never on any server, and never during `decrypt` or `verify` so future policy tightening can never lock an operator out of older backups). Passphrases are used byte-for-byte after stripping only trailing terminal `\r\n`. A passphrase passes if it satisfies **either**:
- **Diceware path:** Splitting on ASCII space or hyphen (` ` or `-`) yields at least 8 non-empty words, at least 8 distinct case-folded words, total length at least 35 characters, and every word appears on the embedded EFF Large Wordlist (~103.4+ bits of entropy). If an input has 8+ distinct words but one or more words are not on the EFF Large Wordlist, reject by default (catching low-entropy English sentences), while offering `--allow-custom-wordlist` with explicit interactive confirmation for operators genuinely using another diceware list.
- **Random password path:** Length 32--256 characters containing at least one ASCII uppercase letter, one lowercase letter, one digit, and one symbol, at least 16 distinct characters, and no runs of 5+ identical consecutive characters.

### Snapshot Contents, Manifest, and Pre-Encrypt Consistency Checks

Every `.arksysbackup` archive decrypts to a gzip-compressed POSIX tar stream (`tar.gz`) containing `manifest.json`, `rqlite.sqlite`, and a `files/` subtree mirroring only explicitly whitelisted host paths:

- **Mandatory (backup fails closed if any is missing):**
  - `rqlite.sqlite` -- hot snapshot from `GET http://127.0.0.1:4001/db/backup`
  - `files/opt/arkfile/etc/secrets.env` (mode `0640`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/keys/user-secret-master.bin` (mode `0400`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/rqlite-auth.json` (mode `0640`, owner `arkfile:arkfile`)
- **Included when present on host:**
  - `files/opt/arkfile/etc/seaweedfs-s3.json` (mode `0640`, owner `arkfile:arkfile`)
  - `files/opt/arkfile/etc/deployed-version` (mode `0644`, owner `arkfile:arkfile`)
  - `files/var/lib/caddy/caddy-env` (mode `0600`, owner `caddy:caddy`) -- holds `DESEC_TOKEN` for DNS-01 TLS renewal
  - `files/etc/caddy/Caddyfile` (mode `0644`, owner `root:root`)
  - `files/etc/arkfile-backup/recipient.json` (`0600`, `root:root`), `files/etc/arkfile-backup/backup.env` (`0600`, `root:root`), and (in Phase 2) `files/etc/arkfile-backup/targets.env` (`0600`, `root:root`)
  - `files/opt/arkfile/etc/keys/tls/...` (when `BACKUP_INCLUDE_INTERNAL_TLS=true`, default true) -- lets migrated or LAN instances boot immediately without re-trusting a fresh internal CA
- **Explicitly excluded:** User encrypted file blobs (already in S3), consumed `/opt/arkfile/etc/keys/bootstrap-token.bin`, Caddy's regenerable ACME cache under `/var/lib/caddy/.local/share`, logs, `/opt/arkfile/backups/` rollback copies, and external billing/bridge VPS state (Arkfile's client tokens and pairing root are already in `secrets.env`).

`manifest.json` records `format_version`, `created_at_utc`, `arkfile_domain`, `deployed_version`, `rqlite_raft_index`, `sqlite_sha256`, `sqlite_size_bytes`, table row counts (`users`, `file_metadata`, `file_storage_locations`, `file_share_keys`, `system_keys`, `storage_providers`), and each backed-up file's target path, expected octal mode, owner/group names, size, and SHA-256 digest.

**Pre-encrypt consistency self-check (runs in `/run/arkfile-backup` tmpfs before encrypting):** Verify `rqlite.sqlite` begins with `SQLite format 3\x00` and passes `PRAGMA quick_check`; open it read-only via `go-sqlite3` (already in `go.mod`) and verify `ARKFILE_MASTER_KEY` from the staged `secrets.env` decrypts every row in `system_keys` via `crypto.DecryptSystemKeyWithMaster`; verify the staged `user-secret-master.bin` decrypts sample rows from `user_mfa_credentials` and `user_contact_info` (when non-empty) via `crypto.DeriveUserSecretSubkeyFromMaster`. If any check fails (for example, racing an offline key rotation), abort cleanly without writing an archive or pruning any older backup.

### Dedicated Restore Helper (`arkfile-admin backup restore`) and Blank-VPS Prep

Recovery uses two composable stages so the backup passphrase never needs to enter a production VPS:

1. **Stage 1 -- Offline decrypt and verify (on Tails or trusted local workstation):** Download or copy the `.arksysbackup` file (and optionally check `sha256sum -c <file>.sha256`), then run `arkfile-backup-key decrypt --in <file.arksysbackup> --out ./recovered-bundle/` (or `arkfile-backup-key verify --in <file.arksysbackup>` for periodic restore drills that validate decryption and every SHA-256 without writing plaintext to disk). The tool derives the hybrid private keys from the embedded header salt/params, checks the recipient fingerprint immediately, authenticates every AES-256-GCM chunk and the final-chunk flag, unpacks the `tar.gz` enforcing a strict hardcoded path whitelist (rejecting `..`, symlinks, hard links, special device files, and any non-whitelisted path), and checks every extracted file against `manifest.json`. Transfer `./recovered-bundle/` over SSH into a root-only tmpfs staging directory on the target VPS (for example `/run/arkfile-restore`, mode `0700 root:root`), then delete `./recovered-bundle/` locally if not on Tails.
2. **Stage 2 -- Host application (`sudo arkfile-admin backup restore`):** Run `sudo arkfile-admin backup restore --from /run/arkfile-restore --dry-run` first, then `--confirm` (with optional `--force-overwrite`, `--regenerate-tls`, `--no-start-caddy`). For a hobbyist on a local VM who does not need an airgap, `sudo arkfile-admin backup restore --from-encrypted <file.arksysbackup> --confirm` chains Stage 1 into a private root-only `/run/arkfile-restore-*` tmpfs directory, runs Stage 2, and removes the staging directory on exit.

`arkfile-admin backup restore` performs six strict steps in order:
1. **Pre-flight checks:** Verify `manifest.json`, all file SHA-256 digests, path whitelist, `PRAGMA integrity_check` on `rqlite.sqlite`, in-memory `ARKFILE_MASTER_KEY` / `user-secret-master.bin` decrypt verification against `rqlite.sqlite`, and schema/version compatibility (refuse if backup version is newer than installed binary unless `--allow-version-mismatch` is passed).
2. **Pre-restore safety copy:** Refuse to overwrite an existing `/opt/arkfile/etc/secrets.env` or populated rqlite data directory unless `--force-overwrite` is explicitly passed; when overwriting, first copy existing `/opt/arkfile/etc/` and `/opt/arkfile/var/lib/database` to root-only `/root/arkfile-pre-restore-<timestamp>/` (`0700`).
3. **Quiesce services:** Stop `caddy` and `arkfile` cleanly (and `seaweedfs` only if restoring `seaweedfs-s3.json`).
4. **Atomic file installation (`umask 077`):** Write each whitelisted file to a temp sibling, apply exact `chown` and `chmod` (`secrets.env` `0640 arkfile:arkfile`, `user-secret-master.bin` `0400 arkfile:arkfile`, `rqlite-auth.json` `0640 arkfile:arkfile`, `seaweedfs-s3.json` `0640 arkfile:arkfile`, `caddy-env` `0600 caddy:caddy`, `Caddyfile` `0644 root:root`, TLS material per `apply_arkfile_key_permissions`, `/etc/arkfile-backup/*` `0600 root:root`), and atomically `rename`. If SELinux is Enforcing (AlmaLinux/RHEL), run `restorecon` on `/etc/caddy` and `/var/lib/caddy`; run `caddy validate` when `/etc/caddy/Caddyfile` is restored.
5. **Clean rqlite database restore:** Stop `rqlite`, remove stale `/opt/arkfile/var/lib/database/data`, start `rqlite` with the restored `rqlite-auth.json`, poll `http://127.0.0.1:4001/status` until ready, stream `rqlite.sqlite` via `POST http://127.0.0.1:4001/boot` (falling back to `POST /db/load` if multi-node), and print recovered table row counts.
6. **Start and verify:** Start `seaweedfs` (if local), start `arkfile`, poll `https://localhost:8443/readyz` until `ready`, verify storage connectivity, start `caddy` (unless `--no-start-caddy`), wipe `/run/arkfile-restore`, and print follow-up checks (`arkfile-admin storage-status`, `arkfile-admin verify-all`, DNS A/AAAA check).

For a completely blank replacement VPS, a follow-up script `scripts/setup/vps-restore-prep.sh` (reusing `scripts/setup/deploy-common.sh`) will configure the firewall, users, directories, binaries (`arkfile`, `arkfile-client`, `arkfile-admin`, `arkfile-backup-key`, `rqlited`, `caddy`), and systemd units without generating throwaway secrets or bootstrapping a fresh admin user, stopping right at the handoff to `sudo arkfile-admin backup restore`. That helper lands right after core Phase 1 passes e2e.

---

## Phase 1: Server-Local Weekly Encrypted Backups

### Scope and Threat-Model Trade-Off

Phase 1 delivers complete, production-usable encrypted backups and disaster recovery with minimal moving parts: zero cloud IAM setup, zero extra buckets, zero outbound backup credentials on the VPS. Once a week (or on demand before updates or after key rotations), `arkfile-backup.service` creates one encrypted `.arksysbackup` archive locally under `/var/backups/arkfile/`, keeps the 3 newest backups by default, and makes them easy to pull off-host over `scp` or `sftp` to another machine the admin owns.

Operators must note the clear durability boundary of Phase 1: encrypted files stored only on the VPS protect against database corruption, accidental deletion, or bad upgrades, **not** against total VPS loss, disk failure, or a root attacker wiping the VPS. Off-host durability in Phase 1 comes from pulling the `.arksysbackup` files to another computer/NAS/server over `scp`/`sftp`. Because the pull happens from the remote machine toward the VPS, the VPS never holds credentials to the remote backup machine, so a compromised VPS cannot delete or overwrite archives you have already pulled off-host.

### Local Storage Layout, Ownership, and SCP/SFTP Ergonomics

All Phase 1 backup config and archive paths live outside `/opt/arkfile` so (a) `verify_ownership` in `scripts/setup/deploy-common.sh` stays unaffected, and (b) the internet-facing `arkfile` process (`User=arkfile`, `ProtectSystem=strict`) cannot read, alter, or delete backup archives or `recipient.json`:

- `/etc/arkfile-backup/` (`0700 root:root`)
  - `/etc/arkfile-backup/recipient.json` (`0600 root:root`) -- public ML-KEM-1024 + P-384 keys, KDF salt/params, fingerprint
  - `/etc/arkfile-backup/backup.env` (`0600 root:root`) -- optional local settings (`BACKUP_DIR=/var/backups/arkfile`, `BACKUP_KEEP_COUNT=3`, `BACKUP_MIN_FREE_MB=512`, `BACKUP_MIN_FREE_PERCENT=10`, `BACKUP_INCLUDE_INTERNAL_TLS=true`)
- `/var/lib/arkfile-backup/state.json` (`0600 root:root`) -- last backup timestamp, Raft index, archive filename, size, SHA-256, and last preflight/result status
- `/var/backups/arkfile/` (`0750 root:arkfile-backup`) -- encrypted local archives and SHA-256 sidecars:
  - `arkfile-backup-<domain>-<YYYYMMDD-HHMMSSZ>.arksysbackup` (`0640 root:arkfile-backup`)
  - `arkfile-backup-<domain>-<YYYYMMDD-HHMMSSZ>.arksysbackup.sha256` (`0640 root:arkfile-backup`)

Using a dedicated `arkfile-backup` Unix group solves the practical SSH pull problem on hardened VPSs where `PermitRootLogin no` is enforced. The admin adds their normal SSH login user (or a dedicated read-only SFTP pull user restricted via `ForceCommand internal-sftp` to `/var/backups/arkfile`) to the `arkfile-backup` group -- never adding the `arkfile` service user -- and can run `scp`/`sftp` directly without `sudo` staging copies, then run `sha256sum -c` on the downloaded archive.

### Disk-Space Preflight, Atomic Writes, and Count-Based Retention

1. **Disk-space preflight (`unix.Statfs`):** Before pulling `/db/backup` or writing any files, `arkfile-admin backup run` inspects both staging (`/run/arkfile-backup` tmpfs) and destination (`/var/backups/arkfile`) filesystems using `golang.org/x/sys/unix.Statfs` (already in `go.mod`). It estimates the required snapshot space from the live size of `/opt/arkfile/var/lib/database/data` plus `/opt/arkfile/etc/` (with a safe minimum floor such as 64 MiB). It refuses to run if `/run/arkfile-backup` has less than `2x` the estimated snapshot size (preventing tmpfs exhaustion on a 2 GB RAM VPS) OR if writing the archive to `/var/backups/arkfile` would leave less than `BACKUP_MIN_FREE_MB` (default `512 MiB`) or less than `BACKUP_MIN_FREE_PERCENT` (default `10%`) free on the destination filesystem. When space is insufficient, the run aborts immediately, logs a clear error to `journalctl`, exits non-zero, and leaves all existing backups untouched.
2. **Atomic write and sidecar:** The encrypted archive is streamed to a hidden temporary file `.arkfile-backup-<domain>-<timestamp>.arksysbackup.tmp` in `/var/backups/arkfile/` while computing its SHA-256 digest in a single pass, `fsync`ed, chmodded `0640 root:arkfile-backup`, and atomically `rename`d to its final `.arksysbackup` name, followed by atomically writing the `.sha256` sidecar file and `fsync`ing the directory. An overlapping `scp`/`sftp` pull can never observe a half-written archive.
3. **Count-based post-success retention (keep 3 by default):** Pruning runs **only after** the new backup succeeds and is atomically renamed. It lists `arkfile-backup-*.arksysbackup` files in `/var/backups/arkfile/`, sorts newest-first by filename timestamp, keeps the newest `BACKUP_KEEP_COUNT` (default `3`, configurable), and removes any older `.arksysbackup` + `.sha256` pairs. Count-based post-success pruning is deliberately preferred over age-based pruning ("older than 21 days") so that if backups ever fail for several weeks due to low disk space, the 3 last good backups are never deleted.

### Phase 1 Systemd Units

- `systemd/arkfile-backup.service` (`Type=oneshot`, `User=root`, `ExecStart=/opt/arkfile/bin/arkfile-admin backup run`):
  - `LimitCORE=0`
  - `RuntimeDirectory=arkfile-backup` (`RuntimeDirectoryMode=0700`, `/run` tmpfs staging wiped automatically on exit)
  - `StateDirectory=arkfile-backup` (`StateDirectoryMode=0700`, `/var/lib/arkfile-backup`)
  - `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `NoNewPrivileges=yes`
  - `ReadOnlyPaths=/opt/arkfile/etc /var/lib/caddy/caddy-env /etc/caddy/Caddyfile /etc/arkfile-backup`
  - `ReadWritePaths=/var/backups/arkfile /var/lib/arkfile-backup /run/arkfile-backup`
- `systemd/arkfile-backup.timer`:
  - Weekly schedule: `OnCalendar=Sun *-*-* 03:30:00 UTC`, `RandomizedDelaySec=15m`, `Persistent=true`
  - Every scheduled weekly run always creates a fresh encrypted archive (even if the Raft index and secret hashes are unchanged), continuously proving the end-to-end snapshot, consistency self-check, encryption, `Statfs` preflight, and atomic write pipeline.
  - Installed alongside existing systemd units during deploy/update, and explicitly enabled by the admin (`sudo systemctl enable --now arkfile-backup.timer`) once `recipient.json` is in place.
  - Update scripts (`prod-update.sh`, `test-update.sh`, `local-update.sh`) stay decoupled from backup execution and print a reminder to take a manual backup (`sudo arkfile-admin backup run`) before confirming an update.

### Phase 1 Automated Testing

Respecting Arkfile's test script identity rule (`scripts/testing/testing-common.sh` and `AGENTS.md`), `scripts/testing/e2e-test.sh` runs as the regular developer user and calls `testing_refuse_root`, so it never reads `/opt/arkfile/etc/secrets.env` or stops services. Phase 1 tests run across three clean layers with **no extra SeaweedFS buckets needed**:

1. **Go unit tests (`go test ./...`):**
   - `backup/` crypto round-trip and conformance tests: deterministic ML-KEM-1024 + P-384 keygen, fingerprint check, multi-chunk AES-256-GCM streaming, wrong-passphrase fast fail at fingerprint, single-bit tamper in header / KEM ciphertext / ephemeral P-384 key / chunk ciphertext / tag, chunk reordering rejection, truncation rejection (missing `is_final=0x01`), trailing-garbage rejection.
   - Passphrase validator tests: 8+ unique EFF Diceware words (space and hyphen delimited), reject <8 words, reject duplicate words, reject non-EFF 8-word English sentences unless `--allow-custom-wordlist` is explicitly set, accept 32+ char 4-class random passwords with >=16 distinct chars, reject weak/repeated 32-char strings, verify `--dice` roll lookup (`11111`..`66666`) against EFF Large Wordlist vectors, verify `decrypt` never enforces creation-time policy.
   - Archive safety tests: reject tar entries with `..`, non-whitelisted paths, symlinks, hard links, or SHA-256 mismatches against `manifest.json`.
   - Local store & preflight tests: disk-space preflight rejection when mocked `Statfs` reports insufficient tmpfs or destination free space, atomic temp-file + rename + `.sha256` sidecar creation, post-success count-based retention (4th backup prunes oldest while keeping 3; failed backup prunes nothing).
   - Rqlite HTTP snapshot client tests (`httptest.Server`): `X-Rqlite-Stream-Error` trailer detection, invalid SQLite magic rejection, and `/boot` streaming restore request formatting.
2. **Unprivileged E2E tests in `scripts/testing/e2e-test.sh`:**
   - Under `/tmp/arkfile-e2e-test-data/backup-test/`, verify `/opt/arkfile/bin/arkfile-backup-key` is fully static (`ldd` reports not a dynamic executable), test `keygen --dice` and 32+ char random password acceptance, confirm weak passwords and non-EFF English sentences are rejected, verify deterministic fingerprint matching, and run offline archive encrypt -> `verify` -> `decrypt` -> wrong-passphrase and tamper-failure tests against synthetic staged files.
3. **Privileged Live Disaster-Recovery Test (`scripts/testing/backup-restore-test.sh`, run with `sudo` after `e2e-test.sh`, parallel to `online-integrity-test.sh`):**
   - Generate a test `recipient.json` at `/etc/arkfile-backup/recipient.json` using `arkfile-backup-key keygen` and verify `arkfile-admin backup status` prints the matching short fingerprint.
   - Run `arkfile-admin backup run` 4 times against the live populated dev instance (creating 4 timestamped `.arksysbackup` + `.sha256` files in `/var/backups/arkfile/`) and verify count-based retention prunes the oldest so exactly 3 remain, permissions are `0640 root:arkfile-backup`, and `sha256sum -c` passes.
   - Scan the raw `.arksysbackup` ciphertext to assert zero plaintext leakage (no `SQLite format 3`, no `ARKFILE_MASTER_KEY`, no `RQLITE_PASSWORD`, no test usernames).
   - Run `arkfile-backup-key verify` and `arkfile-backup-key decrypt` into a tmpfs staging directory, and confirm wrong passphrase and tampered bytes fail closed.
   - **Simulated total VPS loss + restore:** Stop `arkfile` and `rqlite`, delete `/opt/arkfile/var/lib/database/data`, `/opt/arkfile/etc/secrets.env`, and `/opt/arkfile/etc/keys/user-secret-master.bin` (leaving only user encrypted file blobs in `arkfile-dev` and `arkfile-dev-secondary` intact), run `arkfile-admin backup restore --from <staging-dir> --force-overwrite --confirm`, wait for `https://localhost:8443/readyz`, and prove via `arkfile-client` that existing `e2e-test.sh` users can still log in via OPAQUE + TOTP MFA, decrypt their contact info, download and decrypt existing account-key and custom-password files, and access an existing share link.

### Phase 1 Implementation Sequence

1. **Pure-Go backup package (`backup/`):** Hybrid ML-KEM-1024 + P-384 key derivation, embedded EFF Large Wordlist + `--dice` helper, local passphrase validator, chunked AES-256-GCM archive writer/reader, `manifest.json` + strict tar path whitelist, local directory store (`Statfs` preflight, atomic write + `.sha256`, count-based post-success retention), and unit tests.
2. **Standalone static offline tool (`cmd/arkfile-backup-key`):** Wire `keygen`, `decrypt`, `verify`, `inspect`; add `CGO_ENABLED=0` static build + verification to `scripts/setup/build.sh` and `scripts/setup/deploy.sh`.
3. **Host backup runner and restore helper (`cmd/arkfile-admin`):** Implement `arkfile-admin backup init|status|run|list|decrypt|verify|restore`, rqlite `/status` + `/db/backup` + `/boot` client, pre-encrypt master-key + user-secret-master consistency self-check, atomic file restore with SELinux/Caddy handling, and unit tests.
4. **Systemd units, group setup, update-script reminders, and `deploy-common.sh` fix:** Create `arkfile-backup` group and `/var/backups/arkfile` (`0750 root:arkfile-backup`) in setup/update scripts, add `systemd/arkfile-backup.service` and `systemd/arkfile-backup.timer`, keep `prod-update.sh` / `test-update.sh` / `local-update.sh` decoupled with a pre-update backup reminder while preserving `/etc/arkfile-backup/` and `/var/backups/arkfile/`, fix the `var/lib/rqlite` -> `var/lib/database` rollback path mismatch in `scripts/setup/deploy-common.sh`, and document the Phase 1 workflow in `docs/setup.md` and `docs/security.md`.
5. **E2E validation:** Add unprivileged offline tests to `scripts/testing/e2e-test.sh` and add `scripts/testing/backup-restore-test.sh` for full live wipe-and-restore validation after `dev-reset.sh` + `e2e-test.sh`.
6. **Phase 1 follow-up (after core Phase 1 passes e2e):** Add `scripts/setup/vps-restore-prep.sh` for blank-VPS migration handoff.

---

## Phase 2: Remote Dedicated Write-Only S3 Bucket Backups

Phase 2 is a strictly additive extension on top of Phase 1. It changes **nothing** about `recipient.json`, the `.arksysbackup` binary format, the offline Tails/workstation key ceremony, or `arkfile-admin backup restore`. It adds automated off-host upload of each newly generated `.arksysbackup` archive to one or more dedicated, write-only S3 buckets so backups automatically survive total VPS loss without requiring manual or scheduled `scp`/`sftp` pulls.

### Dedicated Write-Only Bucket Architecture

- **Separate root-owned credentials:** Remote backup bucket credentials live in `/etc/arkfile-backup/targets.env` (`0600 root:root`), completely outside `/opt/arkfile/etc/secrets.env` so the internet-facing `arkfile` process never sees them. `/etc/arkfile-backup/targets.env` reuses Arkfile's existing slot pattern (`BACKUP_STORAGE_PROVIDER_1..3`, `BACKUP_STORAGE_1_BUCKET`, `BACKUP_STORAGE_1_ENDPOINT`, `BACKUP_STORAGE_1_REGION`, `BACKUP_STORAGE_1_ACCESS_KEY`, `BACKUP_STORAGE_1_SECRET_KEY`, `BACKUP_STORAGE_1_FORCE_PATH_STYLE`, plus optional `BACKUP_HEARTBEAT_DAYS=7`), reusing `storage.NewS3Provider` directly. On `test.arkfile.net` this targets 1 dedicated Wasabi backup bucket; on `arkfile.net` it targets both a dedicated Wasabi backup bucket and a dedicated Backblaze B2 backup bucket.
- **Strict write-only S3 upload contract:** In S3-compatible APIs (AWS S3, Wasabi, Backblaze B2), `HeadObject` requires `s3:GetObject` (`readFiles`), listing requires `s3:ListBucket` (`listFiles`), and pruning requires `s3:DeleteObject` (`deleteFiles`). To support true write-only keys where even a root attacker on the VPS cannot read, list, overwrite, or delete prior remote backups:
  - Remote uploads use **only** `PutObject` (<= 5 MiB) or multipart upload (`CreateMultipartUpload`, `UploadPart`, `CompleteMultipartUpload`, `AbortMultipartUpload` for > 5 MiB, mirroring `CopyObjectBetweenProviders` in `storage/registry.go`).
  - Upload confirmation verifies HTTP 200 + returned ETag (and payload SHA-256 over HTTPS), never calling `HeadObject`.
  - Remote retention expiration is handled exclusively by each bucket's **Bucket Lifecycle Rules** in the vendor console rather than client-side `DeleteObject`.
  - Change-detection (comparing rqlite Raft index and SHA-256 of secret files against `/var/lib/arkfile-backup/state.json`, with a configurable `BACKUP_HEARTBEAT_DAYS` fallback) can optionally skip redundant remote uploads when running on a tighter cadence (such as daily), while still uploading independently per target bucket so an outage on one vendor never blocks the other.
- **Defense-in-depth orphan-reconciler guard:** Reserve `storage.BackupObjectPrefix = "_arkfile-backups/"` and update `removeOrphanedStorageObjects` in `handlers/admin_task_runner.go` to skip `_arkfile-backups/` and `.arkfile-verify-storage-test` so even if an operator ever misconfigures a backup target to share a primary bucket, Arkfile's 30-minute orphan sweep cannot delete backup files.

### Per-Vendor Provisioning for Phase 2

Primary bucket keys on the VPS must never hold IAM-admin or B2 Master Application Key permissions, so commercial cloud backup buckets and write-only keys are created once out-of-band in each vendor's web console (or via an operator's workstation CLI), while local SeaweedFS can be provisioned automatically:

- **Wasabi (Wasabi Web Console):** Create a dedicated bucket (for example `arkfile-prod-sysbackups`), enable **Bucket Versioning**, optionally enable **Object Lock** at bucket creation time (cannot be enabled retroactively on Wasabi), and add a **Bucket Lifecycle Rule** expiring objects and noncurrent versions after 95+ days (aligning with Wasabi's 90-day minimum storage billing duration to avoid early-deletion charges). Create an IAM sub-user with an inline policy scoped strictly to `arn:aws:s3:::<backup-bucket>/*` allowing only `s3:PutObject`, `s3:AbortMultipartUpload`, and `s3:ListMultipartUploadParts`.
- **Backblaze B2 (Backblaze Web Console):** B2's S3-compatible endpoint does not expose AWS IAM APIs. Create a dedicated private bucket (for example `arkfile-prod-sysbackups`), keep default file versioning enabled (and optionally enable **Object Lock**), add a **Bucket Lifecycle Rule** for your retention window (for example 90 days), and create a single-bucket **Write Only** Application Key (`writeFiles` capability -- allows S3 `PutObject` and multipart uploads while blocking `deleteFiles`, `readFiles`, and `listFiles`).
- **Local SeaweedFS (programmatic):** `scripts/dev-reset.sh`, `scripts/local-deploy.sh`, and `scripts/setup/vps-first-deploy.sh` (for `STORAGE_BACKEND=local-seaweedfs`) can automatically add a dedicated `arkfile-backup-writer` identity (`"actions": ["Write:<backup-bucket>"]`) to `/opt/arkfile/etc/seaweedfs-s3.json`, pre-create the dedicated backup bucket (`arkfile-dev-sysbackups` in `dev-reset.sh`, `arkfile-backups` in local/VPS SeaweedFS deploys) using the admin identity right after SeaweedFS starts, and write `/etc/arkfile-backup/targets.env`. Note that SeaweedFS's simple `s3.json` `Write:<bucket>` action covers both put and delete and resides on the same host disk, so local SeaweedFS operators wanting off-host disaster durability should still add a secondary external backup bucket in `BACKUP_STORAGE_PROVIDER_2`.
- **Other S3 providers (AWS S3, Cloudflare R2, Hetzner, Vultr, IONOS, generic S3):** Follow the same vendor-console pattern (dedicated bucket + versioning/lifecycle + minimal `PutObject`-only credentials in `/etc/arkfile-backup/targets.env`).

### Phase 2 Automated Testing Additions

- **Go unit tests:** Strict write-only mock `ObjectStorageProvider` returning `403 AccessDenied` on `GetObject`, `HeadObject`, `ListObjects`, and `RemoveObject`, verifying remote upload succeeds for both small (`PutObject`) and >5 MiB (multipart) archives; multi-target partial-failure tests (target 1 fails while target 2 still succeeds and command exits non-zero); orphan-reconciler prefix-exemption test in `handlers/admin_task_runner_test.go`.
- **Live E2E extension (`scripts/dev-reset.sh` + `scripts/testing/backup-restore-test.sh`):** Add the 3rd SeaweedFS bucket (`arkfile-dev-sysbackups`) and `arkfile-backup-writer` identity in `dev-reset.sh`; extend `backup-restore-test.sh` to verify remote upload into `arkfile-dev-sysbackups` via `/etc/arkfile-backup/targets.env`, verify `arkfile-backup-writer` receives `403` on `GetObject` and `ListObjects`, download the remote archive with the admin/reader test credential, and run the full wipe-and-restore drill from the remotely downloaded `.arksysbackup` file.
