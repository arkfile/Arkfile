# Post-Quantum Cryptography Migration Plan

Date: 2026-04-06
Status: Research Complete, Phases 1-3 Complete

## Background

Filippo Valsorda's April 2026 analysis (https://words.filippo.io/crqc-timeline/) shifts the CRQC (Cryptographically Relevant Quantum Computer) timeline dramatically forward. Google and Heather Adkins set 2029 as their deadline. New papers show 256-bit elliptic curves can be broken with far fewer qubits than previously estimated. The risk framing is no longer "will CRQCs exist?" but "can you guarantee they WON'T exist by 2030?"

Key guidance from Filippo:
- Symmetric crypto (AES-256, SHA-256, Argon2id, HKDF) is safe. Grover's algorithm does not meaningfully threaten symmetric primitives at 128+ bit security levels.
- All asymmetric/ECC crypto must migrate to ML-KEM (key exchange) and ML-DSA (signatures).
- Non-PQ key exchange should be treated as potential active compromise.
- File encryption is especially vulnerable to store-now-decrypt-later (SNDL) attacks.
- Hybrid PQ+classic for key exchange is fine; for signatures, go straight to ML-DSA-44.

Reference: age v1.3.0 added PQ recipients; age will soon warn/error on non-PQ types.

## Arkfile Cryptographic Inventory

### SAFE (No PQ Action Needed)

| Component | Algorithm | Why Safe |
|---|---|---|
| File data encryption | AES-256-GCM | Symmetric; Grover impractical at 256-bit |
| Key derivation (passwords) | Argon2id (see crypto/argon2id-params.json) | Symmetric/memory-hard; no quantum advantage |
| Hashing | SHA-256, SHA-384, SHA-512 | Symmetric; preimage resistance holds |
| HKDF key derivation | HKDF-SHA256 | Symmetric (HMAC-based) |
| FEK wrapping | AES-256-GCM | Symmetric |
| Master key system | AES-256-GCM + HKDF | All symmetric |
| TOTP codes | HMAC-SHA1 (6 digits) | Symmetric MAC; code space is the limit |
| Share envelope encryption | AES-256-GCM-AAD | Symmetric |
| Metadata encryption | AES-256-GCM | Symmetric |
| Session JWTs | HS512 (HMAC-SHA512, 64-byte secret) | Symmetric MAC; Shor does not apply and Grover leaves 256-bit PQ security |

Arkfile's core advantage: the entire file encryption chain (password -> Argon2id -> KEK -> AES-256-GCM(FEK) -> AES-256-GCM(data)) is 100% quantum-safe. Files stored in S3 are NOT vulnerable to SNDL attacks.

### VULNERABLE (Requires PQ Migration)

| Component | Algorithm | Threat | Priority |
|---|---|---|---|
| Classical TLS fallback | ECDHE P-384 | Shor breaks ECDLP; SNDL on sessions that did not negotiate a hybrid | CRITICAL |
| TLS certificates | ECDSA P-384 | Shor breaks ECDSA; enables active MitM | HIGH |
| OPAQUE auth | Ristretto255, X25519 (libsodium) | Shor breaks all ECC-based OPRF/key exchange | CRITICAL (but no PQ replacement exists) |
| Internal TLS (rqlite, SeaweedFS) | ECDSA P-384 | Same as external TLS | HIGH |

## Migration Phases

### Phase 1: PQ TLS Key Exchange [DONE]

Effort: Caddy and Go TLS configuration
Impact: Protects recorded TLS traffic against future decryption when the connection negotiates a hybrid group
Compatibility: Clients must offer the hybrid group or the classical P-384 fallback

Actions:
- [x] Configure the Arkfile Caddyfiles and the direct Go HTTPS listener to accept only `X25519MLKEM768` and `secp384r1` (P-384).
- [x] Install/upgrade Caddy built with Go 1.24+ (required for `X25519MLKEM768` support; built via `xcaddy` with the `go.mod` Go floor)
- [x] arkfile-client and arkfile-admin CLIs: enforce TLS 1.3 and restrict `CurvePreferences` to `X25519MLKEM768` and `P-384` via `cli/tlspolicy`
- [x] Verify hybrid negotiation on `arkfile.net` and `test.arkfile.net` before restricting the classical fallbacks.
- [x] After deploying the restricted policy, verify hybrid and P-384 connections succeed and plain X25519 and P-256 connections fail on both `test.arkfile.net` and `arkfile.net` (verified via OpenSSL 3.5 and SSL Labs).

How it works: X25519MLKEM768 is a hybrid key exchange combining classical X25519 with ML-KEM-768 (post-quantum lattice-based KEM). TLS session keys are derived from both, so security holds if either one is unbroken. This is transparent to application code -- only the TLS handshake changes.

Browser support: Chrome 124+, Firefox 131+, Edge 124+, Safari 18+ all support ML-KEM/X25519MLKEM768 in TLS 1.3.

### Phase 2: TLS 1.3 Only [DONE]

Effort: Config and code changes across 6 files
Impact: No TLS 1.2 fallback. Clients need TLS 1.3 and a mutually supported key exchange group; P-384 is classical, not post-quantum.

Completed actions:
- [x] Caddyfile: `protocols tls1.3` (removed TLS 1.2 fallback and TLS 1.2 cipher suites)
- [x] main.go: Added `tls.Config{MinVersion: tls.VersionTLS13}` to Go server
- [x] handlers/middleware.go: Removed TLS 1.2 version detection case
- [x] arkfile-client: Already enforced `MinVersion: tls.VersionTLS13`
- [x] docs/setup.md: Updated TLS protocol documentation
- [x] docs/wip/go-utils-project.md: Removed TLS 1.2 option references

### Phase 3: JWT Signing Migration [DONE]

Effort: Low
Impact: Eliminates 256-bit ECC from session JWTs and makes session token authentication quantum-safe without inflating cookies
Compatibility: Zero-downtime online rotation from legacy Ed25519 (`EdDSA`) to `HS512`

Previous: Ed25519 (`EdDSA`, 256-bit ECC) -- 32-byte seed, 64-byte signatures
Current: `HS512` (HMAC-SHA512) -- 64-byte (512-bit) symmetric secret per tier, 64-byte MAC

Why `HS512` is assumed quantum-safe for Arkfile:
- Only the Arkfile server mints and verifies session JWTs (there are no external or third-party JWT verifiers, and offline `arkfile-admin` mandate verification already reads `system_keys`).
- HMAC-SHA512 is a symmetric primitive with no elliptic-curve or lattice assumptions. Shor's algorithm does not apply, and Grover's algorithm only halves symmetric search strength, leaving 256 bits of post-quantum security for a 512-bit secret.
- A 64-byte MAC stays tiny inside the 4,096-byte browser cookie limit (`__Host-arkfile-token`), whereas multi-kilobyte asymmetric PQ signatures (such as ML-DSA) would crowd or exceed browser cookie limits.
- Algorithm confusion is blocked because each key in the versioned ring is bound to its exact `jwt.SigningMethod`, `jwt.WithValidMethods` only allows algorithms present in the ring, and retiring legacy `v1` removes `EdDSA` automatically.

Actions:
- [x] Bootstrap fresh deployments with 64-byte `HS512` secrets for both temp and full tiers (`auth/keys.go`)
- [x] Rotate existing deployments from legacy 32-byte Ed25519 (`EdDSA`) to `HS512` via `arkfile-admin rotate-jwt-keys rotate --confirm`, keeping legacy `EdDSA` in the verification ring during the overlap window and dropping it on `retire --version N --confirm`
- [x] Update offline rotation mandates and `monitoring/key_health.go` to support both `HS512` and legacy Ed25519 keys during overlap

### Phase 4: TLS Certificate Signatures (Future)

Effort: Medium-High (depends on ecosystem)
Impact: Prevents certificate forgery / active MitM
Breaking: Requires PQ-capable CA chain

Current: ECDSA P-384 certificates (self-signed CA for internal, ACME for external)
Target: ML-DSA-44 certificates

Blockers:
- Public CAs (Let's Encrypt/ACME) don't yet issue ML-DSA certificates widely
- Internal CA (04-setup-tls-certs.sh) could be migrated earlier since we control it
- WebPKI is working on Merkle Tree Certificates but not widely deployed
- Client certificate validation libraries need ML-DSA support

Internal services (rqlite, SeaweedFS) are easier to migrate since we control both endpoints and the CA.

### Phase 5: OPAQUE Authentication (Future -- Hardest)

Effort: Very High
Impact: Core authentication protocol
Breaking: Complete protocol replacement

Current: libopaque using Ristretto255/X25519/libsodium
Problem: No standardized PQ-PAKE protocol exists yet

The OPAQUE protocol fundamentally depends on:
- OPRF (Oblivious Pseudo-Random Function) based on Ristretto255 ECDLP hardness
- DH key exchange for server authentication
- Both broken by Shor's algorithm

Options being tracked:
1. NIST PQ-PAKE standardization efforts (not finalized)
2. KEM-based PAKE constructions (research stage)
3. SRP-like protocols adapted for PQ (would lose OPAQUE's strong properties)
4. Interim: rely on PQ TLS tunnel to protect OPAQUE exchanges (Phase 1)

The PQ TLS tunnel from Phase 1 provides meaningful interim protection: an attacker would need a CRQC operating in real-time AND the ability to perform active MitM (which requires breaking TLS certificates too). Passive recording of OPAQUE exchanges over a PQ-TLS tunnel yields nothing useful to a future CRQC.

## Risk Assessment Summary

With Phase 1 complete (PQ TLS key exchange):
- SNDL attacks on recorded traffic: MITIGATED for sessions that negotiate hybrid key exchange; classical fallback sessions do not have this protection
- Active MitM with future CRQC: PARTIALLY MITIGATED (attacker needs to also forge ECDSA certificates, which requires real-time CRQC + certificate forgery)
- Stored encrypted files in S3: SAFE (symmetric crypto)
- Share envelopes: SAFE (symmetric crypto)
- Authentication protocol: VULNERABLE to real-time CRQC attack, but protected by PQ TLS tunnel against passive recording

## References

- Filippo Valsorda, "A Cryptography Engineer's Perspective on Quantum Computing Timelines" (April 6, 2026): https://words.filippo.io/crqc-timeline/
- age file encryption PQ support (v1.3.0): https://github.com/FiloSottile/age
- Go crypto/tls X25519MLKEM768: added in Go 1.24, default in Go 1.24+
- Caddy x25519mlkem768 support: in default curves list (requires Go 1.24+ build)
- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA): finalized August 2024
- X-Wing hybrid KEM: draft-connolly-cfrg-xwing-kem
- NSA, "Immediate Actions to Push Toward Post-Quantum" (December 2, 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Anthropic and OpenAI joint statement on cryptographic weaknesses (December 5, 2026): https://www.anthropic.com/news/joint-statement-cryptography
- Filippo Valsorda, "What to Make of the NSA Advisory" (December 2026): https://words.filippo.io/nsa-advisory/
- RFC 9497, The OPAQUE Asymmetric PAKE Protocol (P-256, P-384, P-521, and ristretto255 configurations)

## 256-bit Elliptic Curves After the December 2026 Announcements

On December 2, 2026 the NSA told National Security Systems to accelerate the move to CNSA 2.0. On December 5, Anthropic and OpenAI said unreleased models had found pre-existing mathematical weaknesses in some deployed public-key cryptography, that NIST's post-quantum standards are not affected, and that the findings are not an immediate public break. They did not name the algorithm. Filippo Valsorda's reading of the advisory is that 256-bit curves (P-256, X25519, Ed25519, and the related Ristretto255) are the likely worry, that P-384 remains a usable classical interim, and that ML-KEM and ML-DSA are the destination. That reading is an inference, not a confirmed break.

Arkfile's file encryption is not in this set. AES-256-GCM, SHA-256, HMAC, HKDF, and Argon2id are symmetric primitives. Public and newly generated internal certificates use ECDSA P-384. Session JWTs have moved off 256-bit ECC (Ed25519) to `HS512` (HMAC-SHA512), which is symmetric and quantum-safe. The remaining 256-bit elliptic-curve uses are WebAuthn ES256 (P-256) and OPAQUE. The hybrid handshake is not plain 256-bit ECC: if ML-KEM-768 holds, a later weakness in X25519 alone does not decrypt a previously recorded session that actually negotiated `X25519MLKEM768`.

Arkfile's public Caddy templates and direct HTTPS listener replace the plain X25519 and P-256 fallbacks with P-384. Clients offering neither `X25519MLKEM768` nor P-384 cannot connect. The explicit group list excludes newer Go defaults until they are reviewed and added deliberately. Retiring the P-384 fallback would require all supported clients to offer a hybrid group.

Session JWTs now default to `HS512` (HMAC-SHA512 with a 64-byte / 512-bit secret per tier) on fresh deployments and on every `arkfile-admin rotate-jwt-keys rotate --confirm` call. Because only the Arkfile server mints and verifies session tokens, symmetric HMAC-SHA512 avoids elliptic-curve and lattice assumptions altogether: Shor's algorithm does not apply to HMAC, Grover's algorithm at most halves symmetric strength (leaving 256-bit post-quantum security), and the 64-byte MAC fits easily inside browser cookie limits. Existing deployments carrying legacy 32-byte Ed25519 (`EdDSA`) keys keep loading and verifying them across the upgrade; rotating mints `HS512` keys as the new active versions while keeping the old Ed25519 versions in the verification ring until the access-token lifetime elapses, and `arkfile-admin rotate-jwt-keys retire --version N --confirm` drops the old Ed25519 keys and stops accepting `EdDSA` automatically.

WebAuthn cannot leave ES256 until authenticators and browsers offer something else. Forcing P-384 or ML-DSA would disable hardware keys that only hold a P-256 credential. TOTP is the second factor that does not use these curves.

OPAQUE has a P-384 configuration in RFC 9497, but the vendored libopaque implements only the Ristretto255 suite and fixes every message length to that curve. A stored `opaque_user_data` row cannot be checked under another suite, and today's re-registration flow re-runs Ristretto255 with a new server key rather than changing curves. Moving suites would require a different library on the server, in `arkfile-client`, and in the browser WASM, shipped together, plus a guided re-registration. The same password still derives the same Account Key, so files would keep opening, but nobody could log in until they finished that prompt. P-384 OPAQUE would still be elliptic-curve cryptography. There is no standard post-quantum PAKE to swap in, and sending the account password over TLS is not a substitute.
