-- Arkfile Complete Database Schema

-- =====================================================
-- CORE USER AND FILE MANAGEMENT TABLES
-- =====================================================

-- Users table (foundation for all other tables)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    username_folded TEXT UNIQUE NOT NULL,
    account_kdf_salt TEXT NOT NULL CHECK(length(account_kdf_salt) = 44),
    account_kdf_profile INTEGER NOT NULL CHECK(account_kdf_profile = 1),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    total_storage_bytes BIGINT NOT NULL DEFAULT 0,
    storage_limit_bytes BIGINT NOT NULL DEFAULT 1073741824,
    is_approved BOOLEAN NOT NULL DEFAULT false,
    approved_by TEXT,
    approved_at TIMESTAMP,
    is_admin BOOLEAN NOT NULL DEFAULT false,
    last_login TIMESTAMP,
    registration_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    requires_reregistration BOOLEAN NOT NULL DEFAULT false,  -- Set when an operator rotates the account's OPAQUE credentials; login routes the user through one-time re-registration.
    deleted_at TIMESTAMP DEFAULT NULL          -- Soft-deletion indicator. NULL means active.
);

-- File metadata table (core file information with encrypted metadata)
CREATE TABLE IF NOT EXISTS file_metadata (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id VARCHAR(36) UNIQUE NOT NULL,        -- UUID v4 for file identification
    storage_id VARCHAR(36) UNIQUE NOT NULL,     -- UUID v4 for storage backend
    owner_username TEXT NOT NULL,
    encrypted_password_hint TEXT,               -- base64-encoded AES-GCM encrypted custom-password hint (Account Key + AAD)
    password_hint_nonce TEXT,                   -- base64-encoded 12-byte nonce for password-hint encryption
    encrypted_tags TEXT,                        -- base64-encoded AES-GCM encrypted owner tags (Account Key + AAD)
    tags_nonce TEXT,                            -- base64-encoded 12-byte nonce for tags encryption
    tags_revision INTEGER NOT NULL DEFAULT 0,   -- optimistic concurrency for post-upload tag updates
    password_type TEXT NOT NULL DEFAULT 'custom',
    filename_nonce TEXT NOT NULL,               -- base64-encoded 12-byte nonce for filename encryption
    encrypted_filename TEXT NOT NULL,           -- base64-encoded AES-GCM encrypted filename
    sha256sum_nonce TEXT NOT NULL,              -- base64-encoded 12-byte nonce for sha256 encryption  
    encrypted_sha256sum TEXT NOT NULL,          -- base64-encoded AES-GCM ciphertext of plaintext-file SHA-256 (AAD label "encrypted_sha256sum")
    encrypted_stream_sha256sum CHAR(64),        -- plaintext hex SHA-256 of client-encrypted stream before server padding (server-computed)
    stored_blob_sha256sum CHAR(64),             -- plaintext hex SHA-256 of complete S3 object (encrypted stream + padding)
    encrypted_fek TEXT NOT NULL,                -- base64-encoded AES-GCM encrypted FEK envelope (AAD-bound to file_id + key_type)
    size_bytes BIGINT NOT NULL DEFAULT 0,
    padded_size BIGINT,                         -- Size with padding for privacy/security
    chunk_count INTEGER NOT NULL DEFAULT 1,     -- Number of 16MB chunks for chunked downloads
    chunk_size_bytes INTEGER NOT NULL DEFAULT 16777216, -- Size of each chunk (16MB default, last chunk may be smaller)
    upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (owner_username) REFERENCES users(username) ON DELETE CASCADE
);

-- =====================================================
-- SYSTEM SECRETS (MASTER KEY ARCHITECTURE)
-- =====================================================

-- Encrypted system keys (JWT, TOTP, OPAQUE, Bootstrap)
-- Encrypted using Envelope Encryption with ARKFILE_MASTER_KEY
CREATE TABLE IF NOT EXISTS system_keys (
    key_id TEXT PRIMARY KEY,      -- e.g., "jwt_signing_key_temp_v1", "bootstrap_token"
    key_type TEXT NOT NULL,       -- e.g., "jwt", "totp", "opaque", "bootstrap"
    encrypted_data BLOB NOT NULL, -- The encrypted secret
    nonce BLOB NOT NULL,          -- The nonce used for encryption (AES-GCM)
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,         -- Optional (for Bootstrap Token)
    consumed_at TIMESTAMP         -- Single-use enforcement for bootstrap_token
);

-- =====================================================
-- RFC-COMPLIANT OPAQUE AUTHENTICATION
-- =====================================================

-- OPAQUE server keys (single row table for server-wide keys)
-- NOTE: server_public_key is vestigial. libopaque derives the server public
-- key from the private key during the protocol, so Arkfile does not store or
-- use a separate public key (the live key material lives in system_keys via
-- the KeyManager). The column is retained only for backward compatibility.
CREATE TABLE IF NOT EXISTS opaque_server_keys (
    id INTEGER PRIMARY KEY CHECK (id = 1),      -- Enforce single row
    server_secret_key BLOB NOT NULL,
    server_public_key BLOB NOT NULL,            -- vestigial; see note above
    oprf_seed BLOB NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- RFC-compliant OPAQUE user authentication records
-- This is the ONLY table for OPAQUE user data - no file-specific OPAQUE records
CREATE TABLE IF NOT EXISTS opaque_user_data (
    username TEXT PRIMARY KEY,
    opaque_user_record BLOB NOT NULL,           -- Serialized OPAQUE registration record
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- Multi-step OPAQUE authentication sessions
-- Stores intermediate state during the 3-step authentication protocol
CREATE TABLE IF NOT EXISTS opaque_auth_sessions (
    session_id TEXT PRIMARY KEY,                -- UUID for session identification
    username TEXT NOT NULL,
    session_type TEXT NOT NULL,                 -- 'user_authentication', 'admin_authentication'
    auth_u_server BLOB NOT NULL,                -- Server's authentication state
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,              -- Sessions expire after 15 minutes
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- =====================================================
-- JWT TOKEN MANAGEMENT
-- =====================================================

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMP NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    revoked BOOLEAN DEFAULT FALSE,
    last_used TIMESTAMP,
    family_id TEXT NOT NULL,               -- random hex per login; shared across rotation chain
    superseded_by_hash TEXT,               -- SHA-256 hex of the next token; NULL while current head
    family_revoked_at TIMESTAMP,           -- set on all family rows when reuse is detected
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- One row per completed full login. Refresh-token rotation keeps the same
-- family id, so idle and later absolute lifetime state does not slide.
CREATE TABLE IF NOT EXISTS session_families (
    family_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    login_kind TEXT,
    session_started_at TIMESTAMP NOT NULL,
    last_user_activity TIMESTAMP NOT NULL,
    last_transfer_request_at TIMESTAMP,
    grace_target TEXT,
    grace_target_kind TEXT,
    grace_last_request_at TIMESTAMP,
    ended_at TIMESTAMP,
    ended_reason TEXT,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE,
    CHECK (login_kind IS NULL OR login_kind IN ('admin')),
    CHECK (grace_target_kind IS NULL OR grace_target_kind IN ('upload_session', 'file')),
    CHECK (ended_reason IS NULL OR ended_reason IN ('idle', 'absolute', 'logout'))
);

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family_id
    ON refresh_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_session_families_username
    ON session_families(username);

-- User-wide JWT revocation table.
-- A row here causes TokenRevocationMiddleware to reject any full JWT for the user
-- whose iat claim is before revoked_at.
CREATE TABLE IF NOT EXISTS user_jwt_revocations (
    username TEXT PRIMARY KEY,
    revoked_at TIMESTAMP NOT NULL,
    reason TEXT
);

CREATE TABLE IF NOT EXISTS revoked_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token_id TEXT NOT NULL UNIQUE,              -- the jti claim value
    username TEXT NOT NULL,
    revoked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL,
    reason TEXT,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- =====================================================
-- MULTI-FACTOR AUTHENTICATION (MFA)
-- =====================================================

CREATE TABLE IF NOT EXISTS user_mfa_credentials (
    credential_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    method_type TEXT NOT NULL CHECK (method_type IN ('totp', 'webauthn')),
    credential_data BLOB NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    setup_completed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used TIMESTAMP,
    UNIQUE (username, method_type),
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_mfa_lockout (
    username TEXT PRIMARY KEY,
    failed_attempts_in_window INTEGER NOT NULL DEFAULT 0,
    window_started_at TIMESTAMP,
    last_failed_attempt_at TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS user_mfa_backup_codes (
    username TEXT NOT NULL,
    code_index INTEGER NOT NULL,
    code_hash BLOB NOT NULL,
    used_at TIMESTAMP,
    PRIMARY KEY (username, code_index),
    UNIQUE (username, code_hash),
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_usage_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    window_start INTEGER NOT NULL,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS mfa_backup_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- =====================================================
-- FILE SHARING AND ENCRYPTION
-- =====================================================

-- Cleanup: Remove deprecated file_shares table (superseded by file_share_keys)
DROP TABLE IF EXISTS file_shares;

-- File share keys (Argon2id-based anonymous shares)
CREATE TABLE IF NOT EXISTS file_share_keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id TEXT NOT NULL UNIQUE,              -- 256-bit crypto-secure identifier (Client-generated)
    file_id TEXT NOT NULL,                      -- Reference to the shared file
    owner_username TEXT NOT NULL,               -- User who created the share
    salt TEXT NOT NULL,                         -- base64-encoded 32-byte random salt for Argon2id
    encrypted_fek TEXT NOT NULL,                -- base64-encoded Share Envelope (FEK + Download Token) encrypted with AAD
    download_token_hash TEXT NOT NULL,          -- SHA-256 hash of the Download Token (REQUIRED for bandwidth protection)
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,                        -- Optional expiration
    access_count INTEGER DEFAULT 0,             -- Track number of accesses
    max_accesses INTEGER,                       -- Optional access limit
    revoked_at DATETIME,                        -- Timestamp when the share was revoked
    revoked_reason TEXT,                        -- Reason for revocation (e.g., 'manual_revocation', 'max_downloads_reached')
    FOREIGN KEY (owner_username) REFERENCES users(username) ON DELETE CASCADE,
    FOREIGN KEY (file_id) REFERENCES file_metadata(file_id) ON DELETE CASCADE
);

-- A download lease lets the address that consumed a max_accesses slot refresh
-- its short-lived chunk ticket and finish that download. The row is removed
-- when the last chunk is delivered, so a later visit counts as a new download.
-- entity_id is the anonymous HMAC, never a raw IP. Rows also expire after 24 hours.
CREATE TABLE IF NOT EXISTS share_download_leases (
    share_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    expires_at DATETIME NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (share_id, entity_id)
);


-- =====================================================
-- CHUNKED UPLOAD SYSTEM
-- =====================================================

-- Upload sessions for chunked uploads
CREATE TABLE IF NOT EXISTS upload_sessions (
    id TEXT PRIMARY KEY,
    file_id VARCHAR(36) NOT NULL,
    encrypted_filename TEXT NOT NULL,
    filename_nonce TEXT NOT NULL,
    encrypted_sha256sum TEXT NOT NULL,
    sha256sum_nonce TEXT NOT NULL,
    owner_username TEXT NOT NULL,
    total_size BIGINT NOT NULL,
    chunk_size INTEGER NOT NULL,
    total_chunks INTEGER NOT NULL,
    encrypted_password_hint TEXT,
    password_hint_nonce TEXT,
    encrypted_tags TEXT,
    tags_nonce TEXT,
    password_type TEXT NOT NULL,
    storage_upload_id TEXT,
    storage_id VARCHAR(36),
    padded_size BIGINT,
    status TEXT NOT NULL DEFAULT 'in_progress',
    encrypted_fek TEXT NOT NULL,                -- AAD-bound FEK envelope; never optional
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP,
    FOREIGN KEY (owner_username) REFERENCES users(username) ON DELETE CASCADE
);

-- Individual chunk tracking
CREATE TABLE IF NOT EXISTS upload_chunks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    chunk_number INTEGER NOT NULL,
    chunk_hash CHAR(64) NOT NULL,
    chunk_size BIGINT NOT NULL,
    etag TEXT NOT NULL,
    uploaded_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (session_id) REFERENCES upload_sessions(id) ON DELETE CASCADE,
    UNIQUE(session_id, chunk_number)
);

-- =====================================================
-- SECURITY AND MONITORING
-- =====================================================

-- Security events with privacy-preserving entity identification
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    event_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,                    -- HMAC-based, privacy-preserving
    time_window TEXT NOT NULL,                  -- "2025-06-20"
    username TEXT,                              -- Only for authenticated events
    device_profile TEXT,                        -- Argon2ID profile
    severity TEXT NOT NULL DEFAULT 'INFO',
    details TEXT,                               -- JSON stored as TEXT for rqlite compatibility
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Rate limiting state with entity ID privacy protection
CREATE TABLE IF NOT EXISTS rate_limit_state (
    entity_id TEXT NOT NULL,
    time_window TEXT NOT NULL,                  -- "2025-06-20"
    endpoint TEXT NOT NULL,
    device_profile TEXT,
    request_count INTEGER NOT NULL DEFAULT 0,
    last_request DATETIME NOT NULL,
    violation_count INTEGER NOT NULL DEFAULT 0,
    penalty_until DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (entity_id, time_window, endpoint)
);

-- Share access rate limiting
CREATE TABLE IF NOT EXISTS share_access_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    share_id TEXT NOT NULL,
    entity_id TEXT NOT NULL,                    -- Privacy-preserving entity identifier
    failed_count INTEGER NOT NULL DEFAULT 0,
    last_failed_attempt DATETIME,
    next_allowed_attempt DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(share_id, entity_id)
);

-- Registration throttle: counts successful account creations per entityID over
-- a rolling 24h window. entity_id is the privacy-preserving composite identifier
-- (IP + coarse User-Agent/Accept-Language buckets, HMAC'd) from logging.GetOrCreateEntityID;
-- the raw IP is never stored. username is kept only for audit correlation since
-- usernames already live in the users table. Rows are pruned after 48h.
CREATE TABLE IF NOT EXISTS registration_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id TEXT NOT NULL,
    username TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_registration_attempts_entity_created
    ON registration_attempts(entity_id, created_at);
CREATE INDEX IF NOT EXISTS idx_registration_attempts_cleanup
    ON registration_attempts(created_at);

-- =====================================================
-- OPERATIONAL MONITORING
-- =====================================================

-- Entity ID configuration and master secret storage
CREATE TABLE IF NOT EXISTS entity_id_config (
    id INTEGER PRIMARY KEY CHECK (id = 1),      -- Enforce single row
    master_secret_hash TEXT NOT NULL,           -- Hash of master secret for health checks
    rotation_schedule TEXT NOT NULL,            -- "daily"
    last_rotation DATETIME,
    next_rotation DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Key health monitoring status
CREATE TABLE IF NOT EXISTS key_health_status (
    component TEXT PRIMARY KEY,
    status TEXT NOT NULL,                       -- "healthy", "warning", "critical"
    last_checked DATETIME NOT NULL,
    next_check DATETIME NOT NULL,
    details TEXT,                               -- JSON stored as TEXT
    alert_level TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Security alerts and escalation
CREATE TABLE IF NOT EXISTS security_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    entity_id TEXT,                             -- Optional entity association
    time_window TEXT,
    message TEXT NOT NULL,
    details TEXT,                               -- JSON stored as TEXT
    acknowledged BOOLEAN DEFAULT FALSE,
    acknowledged_by TEXT,
    acknowledged_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- ACTIVITY LOGGING
-- =====================================================

-- User activity tracking
CREATE TABLE IF NOT EXISTS user_activity (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- Admin actions logs
CREATE TABLE IF NOT EXISTS admin_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_username TEXT NOT NULL,
    action TEXT NOT NULL,
    target_username TEXT,
    details TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_username) REFERENCES users(username) ON DELETE CASCADE
);

-- =====================================================
-- CREDITS AND BILLING SYSTEM
-- =====================================================

-- User credit balances. Denominated in microcents (1 USD = 100 cents = 100,000,000 microcents).
-- Signed: balances may go negative when storage usage exceeds the user's credit balance.
-- See docs/wip/storage-credits-v2.md for the full design.
CREATE TABLE IF NOT EXISTS user_credits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    balance_usd_microcents BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE,
    UNIQUE(username)
);

-- Credit transactions audit log. Amounts denominated in microcents; both fields signed.
-- transaction_type values: 'usage' (daily storage sweep), 'gift' (admin gift), 'payment' (provider top-up).
CREATE TABLE IF NOT EXISTS credit_transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id TEXT UNIQUE DEFAULT NULL,          -- External transaction ID MUST be unique to prevent double-spend gifts / duplicate charges
    username TEXT NOT NULL,
    amount_usd_microcents BIGINT NOT NULL,            -- Positive for credits, negative for debits
    balance_after_usd_microcents BIGINT NOT NULL,     -- Balance after this transaction (signed)
    transaction_type TEXT NOT NULL CHECK (transaction_type IN ('usage', 'gift', 'payment')), -- Constrain transaction_type via CHECK constraint
    reason TEXT,                                      -- Human-readable reason
    admin_username TEXT,                              -- NULL for system-generated rows (e.g. usage sweeps)
    metadata TEXT,                                    -- JSON for additional details
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- Hourly storage usage accumulator. One row per billable user.
-- Ticks (hourly) write here; the daily settlement sweep drains into user_credits and credit_transactions.
CREATE TABLE IF NOT EXISTS storage_usage_accumulator (
    username TEXT PRIMARY KEY,
    unbilled_microcents BIGINT NOT NULL DEFAULT 0,
    last_tick_at DATETIME,
    last_billed_at DATETIME,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- Single-row key/value store for billing settings (currently just the customer price knob).
-- Seeded at first startup from ARKFILE_CUSTOMER_PRICE_USD_PER_TB_PER_MONTH; updates persist here.
CREATE TABLE IF NOT EXISTS billing_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT
);

-- Generic key/value store for instance-wide runtime settings that admins can
-- modulate without a restart. Currently keys:
--   require_approval : "true"/"false" -- auto-approval policy for new
--                      registrations (seeded from REQUIRE_APPROVAL at startup,
--                      updated via `arkfile-admin set-approval-policy`).
-- Mirrors the billing_settings shape.
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT
);

-- Persistent system-wide sweep tracking. Prevents duplicated processing
-- and tracks daily run records.
CREATE TABLE IF NOT EXISTS billing_sweeps (
    sweep_date TEXT PRIMARY KEY,                       -- Format: "YYYY-MM-DD"
    swept_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    users_settled INTEGER NOT NULL,
    total_unbilled_microcents BIGINT NOT NULL,
    negative_balance_users INTEGER NOT NULL
);

-- Payment invoices tracking. provider names the processor that settles the invoice.
CREATE TABLE IF NOT EXISTS payment_invoices (
    invoice_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    amount_usd_microcents BIGINT NOT NULL,
    status TEXT NOT NULL DEFAULT 'creating',
    provider TEXT NOT NULL,
    provider_invoice_id TEXT UNIQUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_checked_at TIMESTAMP,                        -- Last provider status lookup by the reconciler
    FOREIGN KEY(username) REFERENCES users(username) ON DELETE RESTRICT,
    CHECK(status IN ('creating', 'pending', 'confirming', 'paid', 'expired', 'failed'))
);

-- =====================================================
-- SUBSCRIPTION PLANS AND SUBSCRIPTION BRIDGE
-- =====================================================

CREATE TABLE IF NOT EXISTS subscription_plans (
    plan_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    price_usd_cents INTEGER NOT NULL,
    storage_limit_bytes BIGINT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    is_active BOOLEAN NOT NULL DEFAULT 1,
    is_public BOOLEAN NOT NULL DEFAULT 1,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by TEXT
);

CREATE TABLE IF NOT EXISTS subscription_checkouts (
    checkout_id TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK(status IN ('pending', 'completed', 'expired', 'canceled')),
    subscription_ref TEXT UNIQUE,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE RESTRICT,
    FOREIGN KEY (plan_id) REFERENCES subscription_plans(plan_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_subscription_checkouts_username
    ON subscription_checkouts(username);
CREATE INDEX IF NOT EXISTS idx_subscription_checkouts_subscription_ref
    ON subscription_checkouts(subscription_ref);

CREATE TABLE IF NOT EXISTS user_subscriptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL,
    plan_id TEXT NOT NULL,
    checkout_id TEXT NOT NULL,
    subscription_ref TEXT UNIQUE NOT NULL,
    is_current BOOLEAN NOT NULL DEFAULT 1,
    status TEXT NOT NULL CHECK (status IN (
        'active', 'past_due', 'canceled', 'expired', 'trialing'
    )),
    source TEXT NOT NULL CHECK (source IN ('bridge', 'gift')),
    state_version BIGINT NOT NULL DEFAULT 0,
    state_changed_at DATETIME,
    current_period_start DATETIME NOT NULL,
    current_period_end DATETIME NOT NULL,
    cancel_at_period_end BOOLEAN NOT NULL DEFAULT 0,
    canceled_at DATETIME,
    past_due_since DATETIME,
    gift_note TEXT,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE RESTRICT,
    FOREIGN KEY (plan_id) REFERENCES subscription_plans(plan_id) ON DELETE RESTRICT,
    FOREIGN KEY (checkout_id) REFERENCES subscription_checkouts(checkout_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_username ON user_subscriptions(username);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_status ON user_subscriptions(status);
CREATE INDEX IF NOT EXISTS idx_user_subscriptions_subscription_ref ON user_subscriptions(subscription_ref);
CREATE UNIQUE INDEX IF NOT EXISTS idx_user_subscriptions_one_current
    ON user_subscriptions(username) WHERE is_current = 1;

CREATE TABLE IF NOT EXISTS subscription_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT UNIQUE NOT NULL,
    event_type TEXT NOT NULL,
    subscription_ref TEXT,
    checkout_id TEXT,
    username TEXT,
    plan_id TEXT,
    state_version BIGINT NOT NULL DEFAULT 0,
    state_changed_at DATETIME,
    disposition TEXT NOT NULL DEFAULT 'applied'
        CHECK(disposition IN ('applied', 'duplicate', 'ignored_stale')),
    admin_username TEXT,
    payload_hash TEXT NOT NULL,
    processed_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- USER CONTACT INFORMATION
-- =====================================================

-- Encrypted contact details for admin communication
-- Contact data is encrypted server-side with a key derived from the master key.
-- Only the admin can decrypt and read contact information via the API.
CREATE TABLE IF NOT EXISTS user_contact_info (
    username TEXT PRIMARY KEY,
    encrypted_data BLOB NOT NULL,          -- AES-256-GCM encrypted JSON blob
    nonce TEXT NOT NULL,                    -- base64-encoded 12-byte nonce
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (username) REFERENCES users(username) ON DELETE CASCADE
);

-- Single-use mandates authorizing offline user-secret master rotation.
CREATE TABLE IF NOT EXISTS user_secret_rotation_mandates (
    nonce TEXT PRIMARY KEY,
    admin_username TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Single-use mandates authorizing offline envelope master key rotation
-- (re-wrapping every system_keys row under a freshly generated ARKFILE_MASTER_KEY).
CREATE TABLE IF NOT EXISTS envelope_master_rotation_mandates (
    nonce TEXT PRIMARY KEY,
    admin_username TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    consumed_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- =====================================================
-- MULTI-BACKEND STORAGE MANAGEMENT
-- =====================================================

-- Storage providers: tracks configured S3-compatible backends as first-class entities.
-- Credentials live in secrets.env only. This table stores metadata and operational state.
CREATE TABLE IF NOT EXISTS storage_providers (
    provider_id TEXT PRIMARY KEY,
    provider_type TEXT NOT NULL,
    bucket_name TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    region TEXT NOT NULL DEFAULT 'us-east-1',
    role TEXT NOT NULL DEFAULT 'tertiary',
    env_var_prefix TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT true,
    total_objects INTEGER NOT NULL DEFAULT 0,
    total_size_bytes BIGINT NOT NULL DEFAULT 0,
    cost_per_tb_cents INTEGER,
    last_verified_at TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- File storage locations: tracks which providers hold a copy of each file's encrypted blob.
-- Core table for multi-backend awareness.
CREATE TABLE IF NOT EXISTS file_storage_locations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_id VARCHAR(36) NOT NULL,
    provider_id TEXT NOT NULL,
    storage_id VARCHAR(36) NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    verified_at TIMESTAMP,
    FOREIGN KEY (file_id) REFERENCES file_metadata(file_id) ON DELETE CASCADE,
    FOREIGN KEY (provider_id) REFERENCES storage_providers(provider_id)
);

-- Admin tasks: tracks background task progress for long-running admin operations.
CREATE TABLE IF NOT EXISTS admin_tasks (
    task_id TEXT PRIMARY KEY,
    task_type TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    admin_username TEXT NOT NULL,
    progress_current INTEGER NOT NULL DEFAULT 0,
    progress_total INTEGER NOT NULL DEFAULT 0,
    started_at TIMESTAMP,
    completed_at TIMESTAMP,
    error_message TEXT,
    details TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_username) REFERENCES users(username) ON DELETE CASCADE
);

-- Additive column for existing deployments: SHA-256 of the complete S3 object (encrypted data + padding).
-- Migration for stored_blob_sha256sum is handled in Go startup code (main.go)
-- to gracefully handle both fresh installs and existing deployments.

-- =====================================================
-- INDEXES FOR PERFORMANCE
-- =====================================================

-- Core table indexes
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_users_is_approved ON users(is_approved);
CREATE INDEX IF NOT EXISTS idx_users_is_admin ON users(is_admin);

-- file_metadata.file_id and file_metadata.storage_id are already UNIQUE at the
-- column level (see core user and file management tables above). No additional non-unique indexes on file_id /
-- storage_id are needed; the implicit unique indexes from the column-level
-- UNIQUE constraints already serve point lookups.
CREATE INDEX IF NOT EXISTS idx_file_metadata_owner ON file_metadata(owner_username);
CREATE INDEX IF NOT EXISTS idx_file_metadata_upload_date ON file_metadata(upload_date);
CREATE INDEX IF NOT EXISTS idx_file_metadata_owner_upload_file ON file_metadata(owner_username, upload_date, file_id);

-- OPAQUE authentication indexes
CREATE INDEX IF NOT EXISTS idx_opaque_user_data_username ON opaque_user_data(username);
CREATE INDEX IF NOT EXISTS idx_opaque_auth_sessions_username ON opaque_auth_sessions(username);
CREATE INDEX IF NOT EXISTS idx_opaque_auth_sessions_expires ON opaque_auth_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_opaque_auth_sessions_type ON opaque_auth_sessions(session_type);

-- Token management indexes
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(username);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_token ON refresh_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_expires ON refresh_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_jti ON revoked_tokens(token_id);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_user ON revoked_tokens(username);
CREATE INDEX IF NOT EXISTS idx_revoked_tokens_expires ON revoked_tokens(expires_at);

-- MFA indexes
CREATE INDEX IF NOT EXISTS idx_user_mfa_credentials_username ON user_mfa_credentials(username);
CREATE INDEX IF NOT EXISTS idx_user_mfa_credentials_enabled ON user_mfa_credentials(enabled);
CREATE INDEX IF NOT EXISTS idx_mfa_usage_cleanup ON mfa_usage_log(used_at);
CREATE INDEX IF NOT EXISTS idx_mfa_usage_user_window ON mfa_usage_log(username, window_start);
CREATE INDEX IF NOT EXISTS idx_mfa_backup_user ON mfa_backup_usage(username);
CREATE INDEX IF NOT EXISTS idx_mfa_backup_cleanup ON mfa_backup_usage(used_at);

-- File sharing indexes
CREATE INDEX IF NOT EXISTS idx_file_share_keys_share_id ON file_share_keys(share_id);
CREATE INDEX IF NOT EXISTS idx_file_share_keys_file_id ON file_share_keys(file_id);
CREATE INDEX IF NOT EXISTS idx_file_share_keys_owner ON file_share_keys(owner_username);
CREATE INDEX IF NOT EXISTS idx_file_share_keys_expires_at ON file_share_keys(expires_at);
CREATE INDEX IF NOT EXISTS idx_file_share_keys_revoked ON file_share_keys(revoked_at);
CREATE INDEX IF NOT EXISTS idx_file_share_keys_token_hash ON file_share_keys(download_token_hash);

-- Upload session indexes
-- file_id must be globally unique across both file_metadata and
-- upload_sessions, so abandoned/in-progress sessions reserve their file_id
-- against new collisions.
CREATE UNIQUE INDEX IF NOT EXISTS idx_upload_sessions_file_id_unique ON upload_sessions(file_id);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_owner ON upload_sessions(owner_username);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_status ON upload_sessions(status);
CREATE INDEX IF NOT EXISTS idx_upload_sessions_expires ON upload_sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_upload_chunks_session ON upload_chunks(session_id);

-- Security and monitoring indexes
CREATE INDEX IF NOT EXISTS idx_events_window ON security_events(time_window, event_type);
CREATE INDEX IF NOT EXISTS idx_events_entity ON security_events(entity_id, time_window);
CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_type ON security_events(event_type, timestamp);
CREATE INDEX IF NOT EXISTS idx_events_username ON security_events(username);

-- Rate limiting indexes
CREATE INDEX IF NOT EXISTS idx_rate_limit_cleanup ON rate_limit_state(time_window);
CREATE INDEX IF NOT EXISTS idx_rate_limit_entity ON rate_limit_state(entity_id, time_window);
CREATE INDEX IF NOT EXISTS idx_rate_limit_penalties ON rate_limit_state(penalty_until);

-- Share access attempts indexes
CREATE INDEX IF NOT EXISTS idx_share_access_share_id ON share_access_attempts(share_id);
CREATE INDEX IF NOT EXISTS idx_share_access_entity_id ON share_access_attempts(entity_id);
CREATE INDEX IF NOT EXISTS idx_share_access_next_allowed ON share_access_attempts(next_allowed_attempt);
CREATE INDEX IF NOT EXISTS idx_share_access_cleanup ON share_access_attempts(created_at);

-- Security alerts indexes
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts(severity, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_unack ON security_alerts(acknowledged, created_at);
CREATE INDEX IF NOT EXISTS idx_alerts_entity ON security_alerts(entity_id, time_window);

-- Activity logging indexes
CREATE INDEX IF NOT EXISTS idx_user_activity_username ON user_activity(username);
CREATE INDEX IF NOT EXISTS idx_user_activity_timestamp ON user_activity(timestamp);
CREATE INDEX IF NOT EXISTS idx_admin_logs_admin ON admin_logs(admin_username);
CREATE INDEX IF NOT EXISTS idx_admin_logs_target ON admin_logs(target_username);
CREATE INDEX IF NOT EXISTS idx_admin_logs_timestamp ON admin_logs(timestamp);

-- Credits system indexes
CREATE INDEX IF NOT EXISTS idx_user_credits_username ON user_credits(username);
CREATE INDEX IF NOT EXISTS idx_credit_transactions_username ON credit_transactions(username);
CREATE INDEX IF NOT EXISTS idx_credit_transactions_transaction_id ON credit_transactions(transaction_id);
CREATE INDEX IF NOT EXISTS idx_credit_transactions_type ON credit_transactions(transaction_type);
CREATE INDEX IF NOT EXISTS idx_credit_transactions_created_at ON credit_transactions(created_at);
CREATE INDEX IF NOT EXISTS idx_credit_transactions_admin ON credit_transactions(admin_username);

-- Billing meter indexes
CREATE INDEX IF NOT EXISTS idx_storage_usage_accumulator_last_tick_at
    ON storage_usage_accumulator(last_tick_at);
CREATE INDEX IF NOT EXISTS idx_storage_usage_accumulator_last_billed_at
    ON storage_usage_accumulator(last_billed_at);

-- Payment invoices indexes
CREATE INDEX IF NOT EXISTS idx_payment_invoices_username ON payment_invoices(username);
CREATE INDEX IF NOT EXISTS idx_payment_invoices_provider_invoice_id ON payment_invoices(provider_invoice_id);

-- Multi-backend storage indexes
CREATE INDEX IF NOT EXISTS idx_storage_providers_role ON storage_providers(role);
CREATE INDEX IF NOT EXISTS idx_storage_providers_active ON storage_providers(is_active);

CREATE INDEX IF NOT EXISTS idx_fsl_file_id ON file_storage_locations(file_id);
CREATE INDEX IF NOT EXISTS idx_fsl_provider_id ON file_storage_locations(provider_id);
CREATE INDEX IF NOT EXISTS idx_fsl_status ON file_storage_locations(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fsl_file_provider ON file_storage_locations(file_id, provider_id);

CREATE INDEX IF NOT EXISTS idx_admin_tasks_status ON admin_tasks(status);
CREATE INDEX IF NOT EXISTS idx_admin_tasks_type ON admin_tasks(task_type);
CREATE INDEX IF NOT EXISTS idx_admin_tasks_admin ON admin_tasks(admin_username);

-- =====================================================
-- TRIGGERS FOR AUTOMATIC UPDATES
-- =====================================================

-- Update trigger for opaque_user_data
CREATE TRIGGER IF NOT EXISTS update_opaque_user_data_updated_at
    AFTER UPDATE ON opaque_user_data
    FOR EACH ROW
BEGIN
    UPDATE opaque_user_data 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE username = NEW.username;
END;

-- Update trigger for opaque_server_keys
CREATE TRIGGER IF NOT EXISTS update_opaque_server_keys_updated_at
    AFTER UPDATE ON opaque_server_keys
    FOR EACH ROW
BEGIN
    UPDATE opaque_server_keys 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE id = NEW.id;
END;

-- Update trigger for upload_sessions
CREATE TRIGGER IF NOT EXISTS update_upload_sessions_updated_at
    AFTER UPDATE ON upload_sessions
    FOR EACH ROW
BEGIN
    UPDATE upload_sessions 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE id = NEW.id;
END;

-- Update trigger for share_access_attempts
CREATE TRIGGER IF NOT EXISTS update_share_access_attempts_updated_at
    AFTER UPDATE ON share_access_attempts
    FOR EACH ROW
BEGIN
    UPDATE share_access_attempts 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE id = NEW.id;
END;

-- Update trigger for user_credits
CREATE TRIGGER IF NOT EXISTS update_user_credits_updated_at
    AFTER UPDATE ON user_credits
    FOR EACH ROW
BEGIN
    UPDATE user_credits 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE id = NEW.id;
END;

-- Update trigger for rate_limit_state
CREATE TRIGGER IF NOT EXISTS update_rate_limit_state_updated_at
    AFTER UPDATE ON rate_limit_state
    FOR EACH ROW
BEGIN
    UPDATE rate_limit_state 
    SET updated_at = CURRENT_TIMESTAMP 
    WHERE entity_id = NEW.entity_id 
      AND time_window = NEW.time_window 
      AND endpoint = NEW.endpoint;
END;

-- =====================================================
-- MONITORING VIEWS
-- =====================================================

-- View for monitoring rate limiting activity
CREATE VIEW IF NOT EXISTS share_rate_limit_stats AS
SELECT 
    COUNT(*) as total_entries,
    COUNT(CASE WHEN failed_count > 0 THEN 1 END) as entries_with_failures,
    COUNT(CASE WHEN next_allowed_attempt > CURRENT_TIMESTAMP THEN 1 END) as currently_blocked,
    AVG(failed_count) as avg_failure_count,
    MAX(failed_count) as max_failure_count,
    COUNT(CASE WHEN failed_count >= 10 THEN 1 END) as entries_at_max_penalty
FROM share_access_attempts;

-- View for monitoring share access patterns
CREATE VIEW IF NOT EXISTS share_access_monitoring AS
SELECT 
    share_id,
    COUNT(DISTINCT entity_id) as unique_entities,
    COUNT(*) as total_attempts,
    SUM(failed_count) as total_failures,
    COUNT(CASE WHEN next_allowed_attempt > CURRENT_TIMESTAMP THEN 1 END) as currently_blocked_entities,
    MAX(failed_count) as max_failures_by_entity,
    MIN(created_at) as first_attempt,
    MAX(COALESCE(last_failed_attempt, created_at)) as last_activity
FROM share_access_attempts
GROUP BY share_id
ORDER BY total_failures DESC, total_attempts DESC;

-- View for user authentication status
CREATE VIEW IF NOT EXISTS user_auth_status AS
SELECT 
    u.username,
    u.is_approved,
    u.is_admin,
    u.created_at as user_created_at,
    u.last_login,
    CASE WHEN oud.username IS NOT NULL THEN 1 ELSE 0 END as has_opaque_account,
    CASE WHEN mc.username IS NOT NULL THEN 1 ELSE 0 END as has_mfa,
    mc.mfa_enabled,
    mc.mfa_setup_completed
FROM users u
LEFT JOIN opaque_user_data oud ON u.username = oud.username
LEFT JOIN (
    SELECT username,
           MAX(CASE WHEN enabled = 1 AND setup_completed = 1 THEN 1 ELSE 0 END) as mfa_enabled,
           MAX(CASE WHEN enabled = 1 AND setup_completed = 1 THEN 1 ELSE 0 END) as mfa_setup_completed
    FROM user_mfa_credentials
    GROUP BY username
) mc ON u.username = mc.username;
