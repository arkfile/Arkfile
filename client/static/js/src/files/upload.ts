/**
 * File Upload Module
 * 
 * Handles chunked file uploads with client-side encryption.
 * Matches the Go CLI implementation for cross-platform compatibility.
 * 
 * Upload Flow (streaming, constant memory):
 * 1. Resolve account key (from cache, provided key, or password derivation)
 * 2. Generate random FEK (File Encryption Key)
 * 3. Compute SHA-256 of plaintext file via streaming (one chunk at a time)
 * 4. Encrypt metadata (filename, SHA256) with account key
 * 5. Calculate total encrypted size mathematically (no file read needed)
 * 6. Init upload session with server
 * 7. For each chunk: read from disk, encrypt with FEK, upload, release
 * 8. Complete upload
 * 
 * Peak memory: ~32 MB (one plaintext chunk + one encrypted chunk),
 * constant regardless of file size. Mirrors the Go CLI pattern exactly.
 * 
 * Key design: Metadata is ALWAYS encrypted with the account-derived key,
 * regardless of password type. The password type only governs FEK encryption.
 * This keeps file lists readable without requiring custom passwords.
 */

import {
  randomBytes,
  encryptAESGCM,
  encryptAESGCMPrefixed,
  hash256,
  toBase64,
  toHex,
  secureWipe,
  concatBytes,
} from '../crypto/primitives.js';
import { computeStreamingSHA256 } from '../crypto/streaming-hash.js';
import {
  buildChunkAAD,
  buildFEKEnvelopeAAD,
  buildMetadataFieldAAD,
  AAD_FIELD_FILENAME,
  AAD_FIELD_SHA256,
  AAD_FIELD_PASSWORD_HINT,
  AAD_FIELD_TAGS,
} from '../crypto/aad.js';
import {
  loadFileTagsParams,
  parseAndCanonicalizeTags,
  serializeTags,
} from '../crypto/file-tags.js';
import { debugLog } from '../utils/debug-log.js';
import {
  deriveFileEncryptionKey,
  deriveFileEncryptionKeyWithCache,
  generatePasswordSalt,
  getCachedAccountKey,
  isAccountKeyCached,
  isAccountKeyLocked,
  recordAccountKeyActivity,
  type PasswordContext,
} from '../crypto/file-encryption.js';
import { getAccountCryptoMetadata } from '../crypto/account-crypto.js';
import { createOwnerEnvelopeHeader } from '../crypto/owner-envelope.js';
import { promptForAccountKeyPassword } from '../ui/password-modal.js';
import {
  KEY_SIZES,
  getChunkingParams,
} from '../crypto/constants.js';
import { showError, showSuccess, showWarning } from '../ui/messages.js';
import { showProgress, updateProgress, hideProgress } from '../ui/progress.js';
import { checkDuplicate, addDigest } from '../utils/digest-cache.js';
import {
  isAuthenticated,
  authenticatedFetch,
  getUsernameFromToken,
  getCurrentUser,
  noteAbsoluteBatchEnd,
  refreshToken as doRefreshToken,
} from '../utils/auth.js';
import { loadFiles } from './list.js';
import { withRetry, type RetryConfig } from './retry-handler.js';
import {
  getPendingUploadFiles,
  setActiveUploadAbortController,
  clearUploadSelection,
  clearUploadTagsField,
} from '../app/upload-listeners.js';

// Types

export interface UploadOptions {
  /** Pre-derived account key for metadata encryption (skips derivation if provided) */
  accountKey?: Uint8Array;
  /** Account password -- used to derive account key if not provided or cached */
  accountPassword?: string;
  /** Username for salt derivation and API context */
  username: string;
  /** 'account' or 'custom' -- governs FEK encryption key */
  passwordType: PasswordContext;
  /** Custom password -- required when passwordType === 'custom' (derives custom KEK) */
  customPassword?: string;
  /** Optional hint for custom passwords (encrypted under Account Key) */
  passwordHint?: string;
  /** Optional canonical comma-separated tags plaintext (encrypted under Account Key) */
  tagsPlaintext?: string;
  /** Progress callback */
  onProgress?: (progress: UploadProgress) => void;
  /** Optional abort signal; cancels in-flight chunk retries and the upload session */
  abortSignal?: AbortSignal;
  /** Optional chunk-transfer retry config (defaults match retry-handler.ts) */
  retryConfig?: Partial<RetryConfig>;
}

export interface UploadProgress {
  /** Current phase of upload */
  phase: 'deriving-key' | 'hashing' | 'encrypting' | 'init-session' | 'uploading' | 'completing';
  /** Percentage complete (0-100) */
  percent: number;
  /** Current chunk being processed */
  currentChunk?: number;
  /** Total number of chunks */
  totalChunks?: number;
  /** Bytes uploaded so far */
  bytesUploaded?: number;
  /** Total bytes to upload */
  totalBytes?: number;
  /** Retry attempt number when a chunk transfer is being retried (1-based) */
  retryAttempt?: number;
  /** Max transfer retries configured for the current chunk */
  retryMax?: number;
}

/** Thrown when the user (or UI) aborts an in-progress upload. */
export class UploadAbortedError extends Error {
  constructor(message = 'Upload cancelled') {
    super(message);
    this.name = 'UploadAbortedError';
  }
}

export interface UploadResult {
  /** Server-assigned file ID */
  fileId: string;
  /** Storage ID (for verification) */
  storageId: string;
  /** SHA-256 of pre-padding encrypted stream (server-calculated plaintext hex) */
  encryptedStreamSha256: string;
  /** Storage usage info */
  storage: {
    totalBytes: number;
    limitBytes: number;
    availableBytes: number;
  };
}

interface UploadSession {
  session_id: string;
  file_id: string;
  chunk_size: number;
  total_chunks: number;
  expires_at: string;
}

// Auth helpers (preemptive refresh + 401-refresh-retry)

/**
 * Refresh threshold for the per-file token check. If the JWT has fewer than
 * this many seconds remaining when we are about to upload another file, we
 * refresh proactively. Default JWT lifetime is 30 minutes, so 5 minutes is
 * a comfortable buffer for any single in-flight chunk.
 */
const TOKEN_REFRESH_THRESHOLD_SECONDS = 5 * 60;

/**
 * Maximum number of times uploadFile() will retry init with a freshly minted
 * UUID v4 after the server returns HTTP 409 with the stable error code
 * `file_id_conflict`. Matches the CLI's identical retry budget.
 *
 * UUID v4 collisions are vanishingly rare in practice, so this should never
 * exhaust under normal conditions. If it does, surface a hard error so the
 * developer / operator notices.
 */
const FILE_ID_CONFLICT_MAX_RETRIES = 3;

/**
 * AuthExpiredError signals that the user's session is no longer usable
 * (refresh failed or refresh token rejected). Always fatal: the batch loop
 * stops immediately and the UI surfaces a "session expired" message.
 */
export class AuthExpiredError extends Error {
  constructor(message = 'Session expired. Please log in again.') {
    super(message);
    this.name = 'AuthExpiredError';
  }
}

/**
 * QuotaExceededError signals the user has run out of storage. Fatal because
 * every subsequent file in the batch will hit the same wall.
 */
export class QuotaExceededError extends Error {
  constructor(message = 'Storage full -- upload limit reached.') {
    super(message);
    this.name = 'QuotaExceededError';
  }
}

/**
 * AccountDisabledError signals the account is no longer approved or has
 * been disabled. Fatal -- nothing in the batch will succeed.
 */
export class AccountDisabledError extends Error {
  constructor(message = 'Account is not approved or has been disabled.') {
    super(message);
    this.name = 'AccountDisabledError';
  }
}

/**
 * TooManyInProgressUploadsError mirrors the server's stable error code
 * 'too_many_in_progress_uploads' (HTTP 429). Fatal for the current batch
 * loop -- the user must cancel an existing session before any of the
 * remaining files can start.
 */
export class TooManyInProgressUploadsError extends Error {
  constructor(message = 'Too many uploads already in progress. Cancel one or wait for it to complete.') {
    super(message);
    this.name = 'TooManyInProgressUploadsError';
  }
}

/**
 * FileIDConflictError carries the server's stable error code
 * `file_id_conflict` (HTTP 409). This is thrown by apiRequest() to let
 * uploadFile() catch it and retry init with a freshly-minted UUID v4.
 * After the retry budget is exhausted, it bubbles up as a hard error.
 *
 * Not fatal in the batch-abort sense -- the next file in the batch can
 * still proceed normally.
 */
export class FileIDConflictError extends Error {
  constructor(message = 'file_id conflict') {
    super(message);
    this.name = 'FileIDConflictError';
  }
}

/**
 * Decides whether an error should abort an entire batch (fatal) or be
 * recorded against a single file and skipped past (non-fatal).
 *
 * Fatal errors abort the whole batch; non-fatal errors are recorded against
 * one file so the remaining files can still proceed.
 */
export function isFatalUploadError(err: unknown): boolean {
  if (err instanceof AuthExpiredError) return true;
  if (err instanceof QuotaExceededError) return true;
  if (err instanceof AccountDisabledError) return true;
  if (err instanceof TooManyInProgressUploadsError) return true;
  if (err instanceof UploadAbortedError) return true;
  return false;
}

/**
 * Refresh the JWT preemptively if it has fewer than `thresholdSeconds`
 * remaining. Throws AuthExpiredError if no token is present or the refresh
 * call fails (refresh token also expired or revoked).
 *
 * Safe to call repeatedly between files in a batch.
 */
async function ensureFreshToken(_thresholdSeconds = TOKEN_REFRESH_THRESHOLD_SECONDS): Promise<void> {
  if (!isAuthenticated()) {
    throw new AuthExpiredError('Not authenticated');
  }
  // JWT expiry is not readable client-side (HttpOnly cookie). The 25-minute
  // auto-refresh timer handles proactive rotation. Mid-batch 401s are caught
  // by apiRequest's 401-retry path. This check only gates on session existence
  // so that an explicit logout in another tab aborts the batch gracefully.
}

// Helper Functions

/**
 * Makes an authenticated API request. On 401, attempts a single refresh and
 * retries the request once before giving up. On 429 with the stable error
 * code 'too_many_in_progress_uploads', throws TooManyInProgressUploadsError
 * so callers can classify it as a fatal batch-aborting condition.
 */
async function apiRequest<T>(
  endpoint: string,
  options: RequestInit = {}
): Promise<T> {
  const performFetch = async (): Promise<Response> => {
    if (!isAuthenticated()) {
      throw new AuthExpiredError('Not authenticated');
    }
    // authenticatedFetch adds X-CSRF-Token + credentials:'include';
    // it also removes any stale Authorization header.
    if (options.body && !(options.body instanceof FormData) && !(options.body instanceof Blob)) {
      const headers = new Headers(options.headers);
      headers.set('Content-Type', 'application/json');
      return authenticatedFetch(endpoint, { ...options, headers });
    }
    return authenticatedFetch(endpoint, options);
  };

  let response = await performFetch();

  // 401: try a single refresh-and-retry. If still 401 after refresh, treat as fatal.
  if (response.status === 401) {
    const refreshed = await doRefreshToken();
    if (!refreshed.ok) {
      throw new AuthExpiredError();
    }
    response = await performFetch();
    if (response.status === 401) {
      throw new AuthExpiredError();
    }
  }

  if (!response.ok) {
    const errorText = await response.text();
    let errorMessage: string;
    let errorCode: string | undefined;
    try {
      const errorJson = JSON.parse(errorText);
      errorMessage = errorJson.message || errorJson.error || errorText;
      errorCode = typeof errorJson.error === 'string' ? errorJson.error : undefined;
    } catch {
      errorMessage = errorText;
    }

    // Classify based on stable error codes / status.
    if (response.status === 429 && errorCode === 'too_many_in_progress_uploads') {
      throw new TooManyInProgressUploadsError(errorMessage);
    }
    if (response.status === 409 && errorCode === 'file_id_conflict') {
      throw new FileIDConflictError(errorMessage);
    }
    if (response.status === 403) {
      const lower = errorMessage.toLowerCase();
      if (lower.includes('storage limit') || lower.includes('quota')) {
        throw new QuotaExceededError(errorMessage);
      }
      if (lower.includes('pending approval') || lower.includes('disabled')) {
        throw new AccountDisabledError(errorMessage);
      }
    }

    const err = new Error(`API error (${response.status}): ${errorMessage}`) as Error & { status: number };
    err.status = response.status;
    throw err;
  }

  return response.json();
}

/**
 * Best-effort cancel of an in-progress upload session. Errors are swallowed
 * so callers can still surface the original failure/abort reason.
 */
async function cancelUploadSession(sessionId: string): Promise<void> {
  try {
    await authenticatedFetch(`/api/uploads/${sessionId}`, { method: 'DELETE' });
  } catch (err) {
    debugLog(`[upload] Failed to cancel session ${sessionId}: ${err}`);
  }
}

/**
 * Encrypts a file-content chunk with AES-256-GCM, AAD-bound to its position
 * in this specific file. Output layout: [nonce(12)][ciphertext][tag(16)].
 *
 * AAD = BuildChunkAAD(fileID, chunkIndex, totalChunks). This makes every
 * chunk authenticated against (this file, this index, this total) so the
 * server cannot reorder, substitute across files, or truncate.
 */
async function encryptChunk(
  data: Uint8Array,
  key: Uint8Array,
  fileID: string,
  chunkIndex: number,
  totalChunks: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const aad = buildChunkAAD(fileID, BigInt(chunkIndex), BigInt(totalChunks));
  return encryptAESGCMPrefixed(data, key, aad);
}

/**
 * Encrypts a metadata field (filename or SHA-256) with AES-256-GCM, AAD-bound
 * to (file_id, field-label, owner_username) so the server cannot move metadata
 * between files / fields / users.
 *
 * Returns separate nonce and ciphertext+tag for the existing API shape.
 * Metadata is always encrypted with the account-derived key (mirrors the Go
 * CLI implementation).
 */
async function encryptMetadata(
  data: string,
  key: Uint8Array,
  fileID: string,
  fieldName: string,
  ownerUsername: string,
): Promise<{ encrypted: string; nonce: string }> {
  const dataBytes = new TextEncoder().encode(data);
  const aad = buildMetadataFieldAAD(fileID, fieldName, ownerUsername);

  const result = await encryptAESGCM({ data: dataBytes, key, aad });

  // Combine ciphertext and tag
  const encryptedWithTag = concatBytes(result.ciphertext, result.tag);

  return {
    encrypted: toBase64(encryptedWithTag),
    nonce: toBase64(result.iv),
  };
}

/**
 * Resolves the account key from the available sources.
 * Priority: provided key > cached key > derive from password
 */
async function resolveAccountKey(
  options: Pick<UploadOptions, 'accountKey' | 'accountPassword' | 'username'>
): Promise<{ key: Uint8Array; salt: Uint8Array }> {
  const { accountKey, accountPassword, username } = options;
  const metadata = await getAccountCryptoMetadata(username);

  // 1. Use provided key directly
  if (accountKey && accountKey.length === KEY_SIZES.FILE_ENCRYPTION_KEY) {
    return { key: accountKey, salt: metadata.salt };
  }

  // 2. Check cache (token no longer needed as param; cache lookup is by username)
  if (isAccountKeyCached(username) && !isAccountKeyLocked()) {
    const cached = await getCachedAccountKey(username, undefined);
    if (cached) {
      return { key: cached, salt: metadata.salt };
    }
  }

  // 3. Derive from password
  if (accountPassword) {
    return {
      key: await deriveFileEncryptionKey(accountPassword, metadata.salt, 'account'),
      salt: metadata.salt,
    };
  }

  throw new Error('Account key required: provide accountKey, ensure key is cached, or provide accountPassword');
}

/**
 * Calculates total encrypted size deterministically from plaintext file size.
 * Pure math -- no file reading needed. Mirrors Go CLI's
 * calculateTotalEncryptedSize() under uniform-chunk layout.
 *
 * Every chunk has the uniform shape
 * [nonce(12)][ciphertext][tag(16)] -- 28 bytes overhead per chunk and
 * NO chunk-0 envelope header. The FEK envelope's header lives in the
 * `encrypted_fek` metadata column, not in the chunk stream.
 */
function calculateTotalEncryptedSize(
  plaintextSize: number,
  chunkSize: number,
  overhead: number,
): number {
  if (plaintextSize === 0) {
    // Even empty files get one (empty-plaintext) chunk with GCM overhead.
    return overhead;
  }

  const numFullChunks = Math.floor(plaintextSize / chunkSize);
  const lastChunkPlaintext = plaintextSize % chunkSize;

  if (lastChunkPlaintext === 0) {
    // All chunks are full
    return numFullChunks * (chunkSize + overhead);
  }

  // Full chunks + partial last chunk
  return numFullChunks * (chunkSize + overhead) + (lastChunkPlaintext + overhead);
}

// Main Upload Function

/**
 * Uploads a file with client-side encryption using streaming.
 * 
 * Single entry point for all file uploads. Handles both account and custom
 * password types. Metadata is always encrypted with the account key.
 * 
 * Mirrors the Go CLI upload pattern: streaming SHA-256 hash, then
 * one-chunk-at-a-time encrypt+upload loop. Peak memory ~32 MB regardless
 * of file size.
 * 
 * @param file - The file to upload
 * @param options - Upload options
 * @returns Upload result with file ID and storage info
 */
export async function uploadFile(
  file: File,
  options: UploadOptions
): Promise<UploadResult> {
  const { username, passwordType, customPassword, passwordHint, tagsPlaintext, onProgress, abortSignal, retryConfig } = options;

  // Validate inputs
  if (!file) {
    throw new Error('No file provided');
  }
  if (file.size === 0) {
    throw new Error(`Cannot upload empty file (0 bytes): ${file.name}`);
  }
  if (!username) {
    throw new Error('Username is required');
  }
  if (passwordType !== 'account' && passwordType !== 'custom') {
    throw new Error('Invalid password type: must be "account" or "custom"');
  }
  if (passwordType === 'custom' && !customPassword) {
    throw new Error('Custom password is required when passwordType is "custom"');
  }

  const reportProgress = (progress: UploadProgress) => {
    if (onProgress) {
      onProgress(progress);
    }
  };

  const throwIfAborted = () => {
    if (abortSignal?.aborted) {
      throw new UploadAbortedError();
    }
  };

  let session: UploadSession | undefined;

  try {
    const uploadStart = performance.now();
    const logTiming = (step: string, startTime: number) => {
      const elapsed = ((performance.now() - startTime) / 1000).toFixed(2);
      const total = ((performance.now() - uploadStart) / 1000).toFixed(2);
      debugLog(`[upload] ${step} (${elapsed}s, total: ${total}s)`);
    };
    throwIfAborted();

    // Privacy-safe filename for logging: first char + extension only
    const safeFileName = (name: string): string => {
      const dot = name.lastIndexOf('.');
      if (dot > 0) {
        return name[0] + '[...]' + name.substring(dot);
      }
      return name[0] + '[...]';
    };
    const logName = safeFileName(file.name);

    // Load chunking config from single source of truth
    let stepStart = performance.now();
    const chunkCfg = await getChunkingParams();
    const CHUNK_SIZE = chunkCfg.plaintextChunkSizeBytes;
    const nonceSize = chunkCfg.aesGcm.nonceSizeBytes;
    const tagSize = chunkCfg.aesGcm.tagSizeBytes;
    const aesGcmOverhead = nonceSize + tagSize; // 12 + 16 = 28
    logTiming('Config loaded', stepStart);

    debugLog(`[upload] File: ${logName}, size: ${(file.size / 1024 / 1024).toFixed(1)} MB, chunk size: ${(CHUNK_SIZE / 1024 / 1024).toFixed(0)} MB`);

    // Step 1: Resolve keys
    reportProgress({ phase: 'deriving-key', percent: 0 });
    stepStart = performance.now();

    // Account key -- always needed for metadata encryption
    const account = await resolveAccountKey(options);
    const accountKey = account.key;
    logTiming('Step 1: Account key resolved', stepStart);

    // FEK encryption key -- depends on password type
    let fekEncryptionKey: Uint8Array;
    let ownerEnvelopeSalt: Uint8Array;
    if (passwordType === 'account') {
      fekEncryptionKey = accountKey;
      ownerEnvelopeSalt = account.salt;
    } else {
      stepStart = performance.now();
      ownerEnvelopeSalt = generatePasswordSalt();
      fekEncryptionKey = await deriveFileEncryptionKey(customPassword!, ownerEnvelopeSalt, 'custom');
      logTiming('Step 1b: Custom key derived', stepStart);
    }

    // Step 2: Generate FEK
    reportProgress({ phase: 'deriving-key', percent: 3 });

    // Generate random FEK (File Encryption Key)
    const fek = randomBytes(KEY_SIZES.FILE_ENCRYPTION_KEY);

    // Step 3: Streaming SHA-256 of plaintext file
    // Reads file one chunk at a time -- never loads whole file into memory.
    // Mirrors Go CLI's computeStreamingSHA256().
    reportProgress({ phase: 'hashing', percent: 5 });
    stepStart = performance.now();
    debugLog(`[upload] Step 3: Starting streaming SHA-256 hash of ${(file.size / 1024 / 1024).toFixed(1)} MB...`);

    const HASH_SLICE_BYTES = Math.min(CHUNK_SIZE, 4 * 1024 * 1024);
    const plaintextHashHex = await computeStreamingSHA256(file, HASH_SLICE_BYTES, (bytesHashed, totalBytes) => {
      recordAccountKeyActivity();
      // Hash phase: 5% to 15%
      const hashPercent = 5 + Math.floor((bytesHashed / totalBytes) * 10);
      reportProgress({ phase: 'hashing', percent: hashPercent });
    });
    logTiming(`Step 3: SHA-256 hash complete (${plaintextHashHex.substring(0, 8)}...)`, stepStart);

    // Step 4: Deduplication check
    const existingFileId = checkDuplicate(plaintextHashHex);
    if (existingFileId) {
      secureWipe(fek);
      throw new Error(
        `Duplicate file detected (already uploaded as ${existingFileId}). ` +
        'Delete the existing copy before uploading again.'
      );
    }

    // Step 5: Generate client-side file_id and encrypt metadata
    // with ACCOUNT key (always, regardless of password type).
    //
    // The file_id is needed up front because it is bound into AAD for the
    // metadata fields, the FEK envelope, and every chunk. The server
    // validates strict UUID v4 + global uniqueness; on a 409
    // `file_id_conflict` the surrounding init+retry loop mints a fresh UUID
    // and retries up to FILE_ID_CONFLICT_MAX_RETRIES times.
    reportProgress({ phase: 'encrypting', percent: 16 });
    stepStart = performance.now();

    const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
    const totalEncryptedSize = calculateTotalEncryptedSize(
      file.size, CHUNK_SIZE, aesGcmOverhead,
    );
    debugLog(`[upload] Step 5/6: Total encrypted size: ${(totalEncryptedSize / 1024 / 1024).toFixed(1)} MB, chunks: ${totalChunks}`);

    // Step 7: Init upload session with retry on file_id_conflict.
    // Encrypts metadata + FEK under AAD bound to the candidate fileID.
    reportProgress({ phase: 'init-session', percent: 18 });
    stepStart = performance.now();
    debugLog('[upload] Step 7: Initializing upload session...');

    let chosenFileID = '';
    let attempt = 0;
    // eslint-disable-next-line no-constant-condition
    while (true) {
      attempt += 1;
      const candidateFileID = crypto.randomUUID();

      // Encrypt metadata + FEK under AAD bound to this candidate fileID.
      // If init returns file_id_conflict we throw away these ciphertexts
      // and re-encrypt under the next candidate; this is cheap relative
      // to chunk uploads, and metadata is small.
      const encryptedFilename = await encryptMetadata(
        file.name, accountKey, candidateFileID, AAD_FIELD_FILENAME, username,
      );
      const encryptedSha256 = await encryptMetadata(
        plaintextHashHex, accountKey, candidateFileID, AAD_FIELD_SHA256, username,
      );

      // Encrypt optional custom-password hint with Account Key. Empty hint:
      // omit both fields from the init payload (do not send empty strings).
      let encryptedHint: { encrypted: string; nonce: string } | null = null;
      if (passwordHint) {
        encryptedHint = await encryptMetadata(
          passwordHint, accountKey, candidateFileID, AAD_FIELD_PASSWORD_HINT, username,
        );
      }

      let encryptedTags: { encrypted: string; nonce: string } | null = null;
      if (tagsPlaintext) {
        encryptedTags = await encryptMetadata(
          tagsPlaintext, accountKey, candidateFileID, AAD_FIELD_TAGS, username,
        );
      }

      // Encrypt FEK with the appropriate KEK + FEK-envelope AAD.
      // Wire layout: [version][keyType][KDF profile][salt][nonce][ciphertext][tag]
      // (matches crypto.EncryptFEK() in Go).
      const fekEnvelopeHeader = createOwnerEnvelopeHeader(passwordType, ownerEnvelopeSalt);
      const fekAad = buildFEKEnvelopeAAD(candidateFileID, fekEnvelopeHeader);
      const encryptedFekResult = await encryptAESGCM({
        data: fek,
        key: fekEncryptionKey,
        aad: fekAad,
      });
      const encryptedFek = concatBytes(
        fekEnvelopeHeader,
        encryptedFekResult.iv,
        encryptedFekResult.ciphertext,
        encryptedFekResult.tag,
      );

      try {
        const initBody: Record<string, unknown> = {
          file_id: candidateFileID,
          encrypted_filename: encryptedFilename.encrypted,
          filename_nonce: encryptedFilename.nonce,
          encrypted_sha256sum: encryptedSha256.encrypted,
          sha256sum_nonce: encryptedSha256.nonce,
          encrypted_fek: toBase64(encryptedFek),
          total_size: totalEncryptedSize,
          chunk_size: CHUNK_SIZE,
          password_type: passwordType,
        };
        if (encryptedHint) {
          initBody.encrypted_password_hint = encryptedHint.encrypted;
          initBody.password_hint_nonce = encryptedHint.nonce;
        }
        if (encryptedTags) {
          initBody.encrypted_tags = encryptedTags.encrypted;
          initBody.tags_nonce = encryptedTags.nonce;
        }
        session = await apiRequest<UploadSession>('/api/uploads/init', {
          method: 'POST',
          body: JSON.stringify(initBody),
        });
        chosenFileID = candidateFileID;
        // Server echoes the file_id back in the response; sanity-check.
        if (session.file_id !== chosenFileID) {
          throw new Error(
            `Server echoed mismatched file_id: sent ${chosenFileID}, got ${session.file_id}`,
          );
        }
        break;
      } catch (err) {
        if (err instanceof FileIDConflictError) {
          if (attempt >= FILE_ID_CONFLICT_MAX_RETRIES) {
            throw new Error(
              `Upload init failed after ${attempt} file_id_conflict attempts. Try again later.`,
            );
          }
          console.warn(`[upload] file_id_conflict on attempt ${attempt}, retrying with a fresh UUID`);
          continue;
        }
        throw err;
      }
    }
    if (!session) {
      // Defensive: the loop exits only via successful break or throw.
      throw new Error('Upload init failed: no session returned');
    }
    logTiming(`Step 7: Upload session created (${session.session_id}, file_id=${chosenFileID}, attempts=${attempt})`, stepStart);

    // Step 8: Streaming encrypt-and-upload loop
    // For each chunk: read from disk, encrypt, upload, release.
    // Only one plaintext chunk + one encrypted chunk in memory at a time.
    // Mirrors Go CLI's doChunkedUpload().
    let bytesUploaded = 0;

    for (let i = 0; i < totalChunks; i++) {
      throwIfAborted();
      const chunkStart = performance.now();
      const start = i * CHUNK_SIZE;
      const end = Math.min(start + CHUNK_SIZE, file.size);
      const chunkSizeMB = ((end - start) / 1024 / 1024).toFixed(1);

      // Refresh the JWT proactively if it is near expiry before uploading
      // the chunk. This ensures long uploads on slow connections (e.g. 6 GB
      // at 1 MB/s) never hit a mid-chunk 401.
      await ensureFreshToken();

      // Report progress at the START of each chunk (before read/encrypt/upload)
      reportProgress({
        phase: 'uploading',
        percent: 20 + Math.floor(i / totalChunks * 75),
        currentChunk: i + 1,
        totalChunks,
        bytesUploaded,
        totalBytes: totalEncryptedSize,
      });

      // Read ONE chunk from disk via File.slice() -- no full-file load
      let subStart = performance.now();
      const sliceBlob = file.slice(start, end);
      const chunkBuffer = await sliceBlob.arrayBuffer();
      const plaintext = new Uint8Array(chunkBuffer);
      const readTime = ((performance.now() - subStart) / 1000).toFixed(2);

      // Encrypt chunk with FEK under per-chunk AAD bound to (fileID, i, totalChunks).
      // Uniform chunk layout [nonce][ct][tag], no chunk-0 header.
      subStart = performance.now();
      const chunkToUpload = await encryptChunk(plaintext, fek, chosenFileID, i, totalChunks);
      const encryptTime = ((performance.now() - subStart) / 1000).toFixed(2);

      // Calculate chunk hash for server verification
      subStart = performance.now();
      const chunkHash = toHex(hash256(chunkToUpload));
      const hashTime = ((performance.now() - subStart) / 1000).toFixed(2);

      // Upload chunk as raw binary with hash header. Encrypt once; retry the
      // same ciphertext buffer on transient transfer failures without copying.
      const uploadBlob = new Blob([chunkToUpload]);

      subStart = performance.now();
      const uploadResult = await withRetry(
        async () => {
          throwIfAborted();
          return apiRequest(`/api/uploads/${session!.session_id}/chunks/${i}`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/octet-stream',
              'X-Chunk-Hash': chunkHash,
            },
            body: uploadBlob,
          });
        },
        retryConfig ?? {},
        (attemptNum, error, delayMs) => {
          debugLog(`[upload] Chunk ${i + 1}/${totalChunks} retry ${attemptNum} after ${delayMs}ms: ${error.message}`);
          reportProgress({
            phase: 'uploading',
            percent: 20 + Math.floor(i / totalChunks * 75),
            currentChunk: i + 1,
            totalChunks,
            bytesUploaded,
            totalBytes: totalEncryptedSize,
            retryAttempt: attemptNum,
            retryMax: (retryConfig?.maxRetries ?? 3),
          });
        },
        abortSignal,
      );
      if (!uploadResult.success) {
        if (uploadResult.error?.name === 'AbortError' || abortSignal?.aborted) {
          throw new UploadAbortedError();
        }
        throw uploadResult.error || new Error(`Chunk ${i + 1} upload failed after retries`);
      }
      const uploadTime = ((performance.now() - subStart) / 1000).toFixed(2);

      // plaintext, encryptedChunk, chunkToUpload all go out of scope here
      // and become eligible for GC

      bytesUploaded += chunkToUpload.length;
      recordAccountKeyActivity();
      const chunkTotal = ((performance.now() - chunkStart) / 1000).toFixed(2);
      debugLog(`[upload] Chunk ${i + 1}/${totalChunks} (${chunkSizeMB} MB): read=${readTime}s encrypt=${encryptTime}s hash=${hashTime}s upload=${uploadTime}s total=${chunkTotal}s`);

      // Upload phase: 20% to 95%
      const uploadPercent = 20 + Math.floor((i + 1) / totalChunks * 75);
      reportProgress({
        phase: 'uploading',
        percent: uploadPercent,
        currentChunk: i + 1,
        totalChunks,
        bytesUploaded,
        totalBytes: totalEncryptedSize,
      });
    }

    // Clean up sensitive key material
    secureWipe(fek);
    if (passwordType === 'custom') {
      secureWipe(fekEncryptionKey);
    }

    // Step 9: Complete upload
    reportProgress({ phase: 'completing', percent: 96 });
    stepStart = performance.now();

    const result = await apiRequest<{
      message: string;
      file_id: string;
      storage_id: string;
      encrypted_stream_sha256: string;
      storage: {
        total_bytes: number;
        limit_bytes: number;
        available_bytes: number;
      };
    }>(`/api/uploads/${session.session_id}/complete`, {
      method: 'POST',
    });

    logTiming(`Step 9: Upload finalized (file_id: ${result.file_id})`, stepStart);
    recordAccountKeyActivity();
    reportProgress({ phase: 'completing', percent: 100 });

    // Update digest cache so subsequent uploads in this session are deduped
    addDigest(result.file_id, plaintextHashHex);

    const totalTime = ((performance.now() - uploadStart) / 1000).toFixed(2);
    debugLog(`[upload] SUCCESS: ${logName} (${(file.size / 1024 / 1024).toFixed(1)} MB) uploaded in ${totalTime}s, file_id=${result.file_id}`);

    return {
      fileId: result.file_id,
      storageId: result.storage_id,
      encryptedStreamSha256: result.encrypted_stream_sha256,
      storage: {
        totalBytes: result.storage.total_bytes,
        limitBytes: result.storage.limit_bytes,
        availableBytes: result.storage.available_bytes,
      },
    };
  } catch (error) {
    if (session) {
      await cancelUploadSession(session.session_id);
      session = undefined;
    }
    if (error instanceof UploadAbortedError) {
      throw error;
    }
    if (error instanceof Error && error.name === 'AbortError') {
      throw new UploadAbortedError();
    }
    // Preserve typed errors so the batch loop can classify them correctly.
    // Wrapping in new Error() would erase the AuthExpiredError /
    // TooManyInProgressUploadsError / etc. discriminator.
    if (isFatalUploadError(error)) {
      throw error;
    }
    const message = error instanceof Error ? error.message : 'Upload failed';
    throw new Error(message);
  }
}

// Batch (multi-file) upload

/**
 * Per-file outcome in a batch upload.
 */
export interface BatchUploadFileOutcome {
  /** The original filename */
  name: string;
  /** Server-assigned file ID, present only on success */
  fileId?: string;
  /** Reason this file did not succeed (skipped or failed). Empty on success. */
  reason?: string;
}

/**
 * Aggregate result of a batch upload.
 */
export interface BatchUploadResult {
  succeeded: BatchUploadFileOutcome[];
  failed: BatchUploadFileOutcome[];
  skipped: BatchUploadFileOutcome[];
  /** When set, the batch aborted early on a fatal condition. */
  fatal?: { name: string; reason: string };
}

/**
 * Per-file callback for the batch loop. Receives an immutable snapshot of
 * progress against the *current* file plus an index pointer for batch-level
 * UI updates ("Uploading file 2 of 5: foo.pdf").
 */
export interface BatchUploadProgress extends UploadProgress {
  /** 1-based index of the file currently being uploaded */
  fileIndex: number;
  /** Total number of files in the batch */
  totalFiles: number;
  /** Plain filename of the current file */
  fileName: string;
}

export interface BatchUploadOptions extends Omit<UploadOptions, 'onProgress'> {
  /** Optional progress callback for batch + per-file updates */
  onProgress?: (progress: BatchUploadProgress) => void;
}

/**
 * Aggregate outcome reasons for toast/console display.
 * Counts identical reasons; never includes filenames.
 */
export function aggregateUploadOutcomeReasons(
  outcomes: BatchUploadFileOutcome[],
): string {
  const counts = new Map<string, number>();
  for (const outcome of outcomes) {
    const reason = (outcome.reason || 'Unknown error').trim() || 'Unknown error';
    counts.set(reason, (counts.get(reason) || 0) + 1);
  }
  return Array.from(counts.entries())
    .map(([reason, count]) => (count > 1 ? `${count}x ${reason}` : reason))
    .join('; ');
}

/**
 * Short fatal abort label for batch summaries.
 */
export function shortenFatalUploadReason(reason: string): string {
  const lower = reason.toLowerCase();
  if (lower.includes('cancelled') || lower.includes('canceled')) {
    return 'Cancelled';
  }
  if (lower.includes('storage') || lower.includes('quota') || lower.includes('limit')) {
    return 'Storage full';
  }
  if (lower.includes('session') || lower.includes('expired') || lower.includes('auth')) {
    return 'Session expired';
  }
  if (lower.includes('too many') || lower.includes('in progress')) {
    return 'Too many uploads in progress';
  }
  return reason.length > 40 ? `${reason.slice(0, 40)}...` : reason;
}

/**
 * Build a multi-file upload summary: success count, failure count, and
 * distinct failure reasons (no filenames).
 */
export function formatBatchUploadSummary(result: BatchUploadResult): string {
  const ok = result.succeeded.length;
  const failed = result.failed.length;
  const skipped = result.skipped.length;

  let summary = `${ok} succeeded, ${failed} failed`;
  if (failed > 0) {
    summary += ` (${aggregateUploadOutcomeReasons(result.failed)})`;
  }
  if (skipped > 0) {
    summary += `. ${skipped} skipped (${aggregateUploadOutcomeReasons(result.skipped)})`;
  }
  if (result.fatal) {
    summary += `. Aborted: ${shortenFatalUploadReason(result.fatal.reason)}`;
  }
  return `${summary}.`;
}

/**
 * Log a batch upload summary. Strips plaintext digests; never logs filenames.
 */
export function logBatchUploadSummary(summary: string, hasFailures: boolean): void {
  const safe = summary.replace(/\b[a-fA-F0-9]{64}\b/g, '[digest]');
  if (hasFailures) {
    console.warn(`[upload] ${safe}`);
  } else {
    console.log(`[upload] ${safe}`);
  }
}

/**
 * Upload an array of files sequentially using the existing per-file
 * pipeline. The account key (and custom password / hint) are resolved
 * once at the top and reused for every file.
 *
 * Continues past per-file failures (recorded in `failed[]`) and aborts
 * the batch on fatal conditions (auth expired, quota, account disabled,
 * server cap exceeded). Files after a fatal abort are recorded as
 * skipped[].
 *
 * Sequential by design -- never parallel -- so a constrained device (for
 * example a phone with about 3 GB of RAM) can encrypt and upload large files
 * without holding multiple concurrent streams.
 */
export async function uploadFiles(
  files: File[],
  options: BatchUploadOptions
): Promise<BatchUploadResult> {
  const result: BatchUploadResult = {
    succeeded: [],
    failed: [],
    skipped: [],
  };

  if (files.length === 0) {
    return result;
  }

  // Resolve the account key once for the entire batch. If this fails, the
  // batch cannot continue at all -- no file would have a way to encrypt its
  // metadata. Surface as a synchronous throw rather than per-file failures.
  const account = await resolveAccountKey(options);

  // Capture the per-file pieces explicitly to construct UploadOptions with
  // exactOptionalPropertyTypes-friendly typing (no `undefined` assigned to
  // optional fields).
  const batchOnProgress = options.onProgress;

  for (let i = 0; i < files.length; i++) {
    const file = files[i];
    const fileIndex = i + 1;

    // Preemptively refresh the JWT if it is about to expire. A long batch
    // can outlive a 30-minute JWT, and we do not want to fail mid-chunk
    // when we could have rolled the token between files cheaply.
    try {
      await ensureFreshToken();
    } catch (err) {
      // Refresh failed -- session is gone. Mark the rest of the batch as
      // skipped and propagate the fatal reason.
      const reason = err instanceof Error ? err.message : 'Session expired';
      noteAbsoluteBatchEnd(err, 'upload', result.succeeded.length > 0 ? 'finished' : 'none', files.length - i);
      result.fatal = { name: file.name, reason };
      result.skipped.push({ name: file.name, reason: 'Session expired before upload' });
      for (let j = i + 1; j < files.length; j++) {
        result.skipped.push({ name: files[j].name, reason: 'Session expired earlier in batch' });
      }
      return result;
    }

    // Build per-file options, attaching a wrapper progress callback that
    // injects batch-level context (fileIndex / totalFiles / fileName).
    const fileOptions: UploadOptions = {
      username: options.username,
      passwordType: options.passwordType,
      accountKey: account.key,
    };
    if (options.customPassword !== undefined) {
      fileOptions.customPassword = options.customPassword;
    }
    if (options.passwordHint !== undefined) {
      fileOptions.passwordHint = options.passwordHint;
    }
    if (options.tagsPlaintext !== undefined) {
      fileOptions.tagsPlaintext = options.tagsPlaintext;
    }
    if (options.abortSignal !== undefined) {
      fileOptions.abortSignal = options.abortSignal;
    }
    if (options.retryConfig !== undefined) {
      fileOptions.retryConfig = options.retryConfig;
    }
    if (batchOnProgress) {
      fileOptions.onProgress = (progress) => {
        batchOnProgress({
          ...progress,
          fileIndex,
          totalFiles: files.length,
          fileName: file.name,
        });
      };
    }

    try {
      const r = await uploadFile(file, fileOptions);
      result.succeeded.push({ name: file.name, fileId: r.fileId });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);

      if (isFatalUploadError(err)) {
        // Stop the batch, mark current file as failed, mark remaining as skipped.
        // After the 24-hour cap the server refuses the next file's upload init,
        // so the refused file counts as not started.
        noteAbsoluteBatchEnd(err, 'upload', result.succeeded.length > 0 ? 'finished' : 'none', files.length - i);
        result.fatal = { name: file.name, reason: message };
        result.failed.push({ name: file.name, reason: message });
        for (let j = i + 1; j < files.length; j++) {
          result.skipped.push({ name: files[j].name, reason: 'Aborted after fatal error' });
        }
        return result;
      }

      // Non-fatal: record and continue.
      result.failed.push({ name: file.name, reason: message });
    }
  }

  return result;
}

// UI Integration

/**
 * Handles file upload from the UI. Supports single-file and multi-file
 * (sequential) batch uploads driven from the same DOM controls.
 *
 * For 'account' password type:
 * - First checks if Account Key is cached and not locked
 * - If cached, uses it directly (no password prompt needed)
 * - If not cached or locked, prompts for password
 *
 * For 'custom' password type:
 * - Always requires the custom password input
 * - The same custom password is applied to every file in the batch
 * - Also needs the account key (from cache or prompt) for metadata encryption
 *
 * Multi-file behavior:
 * - Files are uploaded one at a time, sequentially. Sequential by design --
 *   keeps memory bounded for the constrained-device case (mobile/3GB-RAM
 *   uploading several large files) and matches the per-file server pipeline.
 * - One password prompt for the entire batch. One hint for the entire batch.
 * - Per-file failures are recorded and the loop continues. Fatal errors
 *   (auth expired, quota, account disabled, server cap) abort the batch
 *   immediately; remaining files are reported as skipped.
 * - JWT freshness is checked between files and refreshed proactively if
 *   the access token is within 5 minutes of expiry.
 */
export async function handleFileUpload(): Promise<void> {
  // Prefer the queued selection from upload-listeners (file or folder pick).
  // Fall back to #fileInput for callers that set the input directly in tests.
  let filesToUpload = getPendingUploadFiles();
  const fileInput = document.getElementById('fileInput') as HTMLInputElement | null;
  if (filesToUpload.length === 0 && fileInput?.files && fileInput.files.length > 0) {
    filesToUpload = Array.from(fileInput.files);
  }
  if (filesToUpload.length === 0) {
    showError('Please select one or more files to upload');
    return;
  }

  const fileCount = filesToUpload.length;

  // Get username from cache; if missing (e.g. page reload), fetch from server.
  let username = getUsernameFromToken();
  if (!username) {
    const userInfo = await getCurrentUser(true);
    username = userInfo?.username ?? null;
  }
  if (!username) {
    showError('Not logged in. Please log in first.');
    return;
  }

  // Get password type -- HTML uses radio buttons named "passwordType"
  const passwordTypeRadio = document.querySelector<HTMLInputElement>('input[name="passwordType"]:checked');
  const passwordType = (passwordTypeRadio?.value || 'account') as PasswordContext;

  // Get password hint -- HTML uses id="passwordHint"
  const hintInput = document.getElementById('passwordHint') as HTMLInputElement | null;
  const passwordHint = hintInput?.value || '';

  const tagsInput = document.getElementById('uploadTagsInput') as HTMLInputElement | null;
  const tagsRaw = tagsInput?.value || '';
  let tagsPlaintext = '';
  if (tagsRaw.trim()) {
    try {
      const params = await loadFileTagsParams();
      tagsPlaintext = serializeTags(parseAndCanonicalizeTags(tagsRaw, params));
    } catch (err) {
      showError(err instanceof Error ? err.message : 'Invalid tags or tags config unavailable');
      return;
    }
  }

  // Upload button -- HTML uses id="upload-file-btn"
  const uploadButton = document.getElementById('upload-file-btn') as HTMLButtonElement | null;

  const abortController = new AbortController();
  setActiveUploadAbortController(abortController);

  // Build batch options. Optional fields are added conditionally to play
  // well with exactOptionalPropertyTypes.
  const batchOptions: BatchUploadOptions = {
    username,
    passwordType,
    abortSignal: abortController.signal,
  };
  if (passwordType === 'custom' && passwordHint) {
    batchOptions.passwordHint = passwordHint;
  }
  if (tagsPlaintext) {
    batchOptions.tagsPlaintext = tagsPlaintext;
  }

  // Resolve account key / password once for the whole batch.
  if (isAccountKeyCached(username) && !isAccountKeyLocked()) {
    const cachedKey = await getCachedAccountKey(username, undefined);
    if (cachedKey) {
      batchOptions.accountKey = cachedKey;
    }
  }

  if (!batchOptions.accountKey) {
    // Need to prompt for the account password.
    const passwordInput = document.getElementById('upload-password') as HTMLInputElement | null;
    let accountPassword = passwordInput?.value || '';

    if (!accountPassword) {
      const result = await promptForAccountKeyPassword();
      if (!result) {
        // User cancelled
        setActiveUploadAbortController(null);
        return;
      }
      accountPassword = result.password;

      if (result.cacheDuration) {
        showProgress({
          title: 'Deriving Account Key',
          message: 'Running Argon2id key derivation -- this may take a few seconds...',
          indeterminate: true,
        });
        const derivedKey = await deriveFileEncryptionKeyWithCache(
          accountPassword, username, 'account', undefined, result.cacheDuration
        );
        hideProgress();
        batchOptions.accountKey = derivedKey;
      }
    }

    if (!batchOptions.accountKey) {
      batchOptions.accountPassword = accountPassword;
    }
  }

  // Custom password applies to all files in the batch (single password,
  // single hint). Confirmed UX: the user multi-selecting expects one
  // password prompt for the lot, not N prompts.
  if (passwordType === 'custom') {
    const customPasswordInput = document.getElementById('filePassword') as HTMLInputElement | null;
    const customPassword = customPasswordInput?.value || '';
    if (!customPassword) {
      showError('Please enter your custom password for file encryption');
      setActiveUploadAbortController(null);
      return;
    }
    batchOptions.customPassword = customPassword;
  }

  // Disable upload button during the entire batch.
  if (uploadButton) {
    uploadButton.disabled = true;
  }

  // Tags are already captured in batchOptions. Clear the field as soon as
  // the upload starts so a later batch does not reuse the previous tags.
  clearUploadTagsField();

  const phaseLabels: Record<string, string> = {
    'deriving-key': 'Deriving encryption key...',
    'hashing': 'Computing file hash...',
    'encrypting': 'Encrypting metadata...',
    'init-session': 'Initializing upload session...',
    'uploading': 'Uploading...',
    'completing': 'Finalizing...',
  };

  const batchTitle = fileCount === 1 ? 'Uploading File' : `Uploading ${fileCount} Files`;
  showProgress({
    title: batchTitle,
    message: filesToUpload[0].name,
    indeterminate: true,
  });

  // Wire batch-aware progress callback. Composes "file 2 of 5: foo.pdf"
  // with the per-file phase + chunk + percent that the underlying
  // uploadFile() emits.
  batchOptions.onProgress = (progress) => {
    const phaseMessage = phaseLabels[progress.phase] || progress.phase;
    let message = phaseMessage;
    if (fileCount > 1) {
      message = `File ${progress.fileIndex} of ${progress.totalFiles}: ${progress.fileName} -- ${phaseMessage}`;
    } else {
      message = `${progress.fileName}: ${phaseMessage}`;
    }
    if (progress.currentChunk && progress.totalChunks) {
      message += ` (chunk ${progress.currentChunk}/${progress.totalChunks})`;
    }
    if (progress.retryAttempt && progress.retryMax) {
      message += ` -- retry ${progress.retryAttempt}/${progress.retryMax}`;
    }
    updateProgress({
      title: batchTitle,
      message,
      percentage: progress.percent,
      stage: progress.phase,
    });
  };

  try {
    const batchResult = await uploadFiles(filesToUpload, batchOptions);

    hideProgress();

    if (abortController.signal.aborted || batchResult.fatal?.reason.toLowerCase().includes('cancelled')) {
      showWarning('Upload cancelled.');
      console.warn('[upload] Upload cancelled.');
    } else if (fileCount === 1) {
      if (batchResult.succeeded.length === 1) {
        showSuccess(`File uploaded successfully! File ID: ${batchResult.succeeded[0].fileId}`);
      } else if (batchResult.failed.length === 1) {
        const reason = batchResult.failed[0].reason || 'Unknown error';
        const summary = `Upload failed: ${reason}`;
        showWarning(summary);
        logBatchUploadSummary(summary, true);
      } else if (batchResult.fatal) {
        const summary = `Upload failed: ${batchResult.fatal.reason}`;
        showWarning(summary);
        logBatchUploadSummary(summary, true);
      }
    } else {
      const summary = formatBatchUploadSummary(batchResult);
      const hasFailures =
        batchResult.failed.length > 0
        || batchResult.skipped.length > 0
        || Boolean(batchResult.fatal);
      logBatchUploadSummary(summary, hasFailures);
      if (!hasFailures) {
        showSuccess(summary);
      } else {
        // Any failure, skip, or abort uses warning colors -- never green.
        showWarning(summary);
      }
    }

    // Clear the form regardless of outcome (matches single-file behavior).
    clearUploadSelection();
    clearUploadTagsField();
    const customPasswordInput = document.getElementById('filePassword') as HTMLInputElement | null;
    if (customPasswordInput) customPasswordInput.value = '';
    if (hintInput) hintInput.value = '';

    // Refresh file list once at the end of the batch.
    if (batchResult.succeeded.length > 0) {
      await loadFiles();
      // A list reload refused by the 24-hour cap is the session notice, not
      // an upload failure: every selected file finished.
      if (!batchResult.fatal && batchResult.skipped.length === 0) {
        noteAbsoluteBatchEnd(null, 'upload', 'finished', 0);
      }
    }
  } catch (error) {
    // Errors that escape uploadFiles() (e.g. failed initial account-key
    // resolution) are shown directly. Per-file errors are summarized above.
    if (abortController.signal.aborted || error instanceof UploadAbortedError) {
      hideProgress();
      showWarning('Upload cancelled.');
    } else {
      const message = error instanceof Error ? error.message : 'Upload failed';
      updateProgress({ error: message });
      setTimeout(() => hideProgress(), 3000);
      showError(message);
    }
  } finally {
    setActiveUploadAbortController(null);
    if (uploadButton) {
      uploadButton.disabled = false;
    }
  }
}

