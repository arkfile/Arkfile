/**
 * Tests for streaming-download.ts
 *
 * Covers:
 * - Blob fallback path (when SW is not available): chunks decrypted, Blob assembled, blobUrl returned
 * - Owner download path: metadata decryption, error handling
 * - StreamingDownloadResult shape on error
 *
 * The SW streaming path itself is exercised by sw-streaming-download.test.ts;
 * here the SW is mocked out (navigator.serviceWorker.controller === null) so
 * that streaming-download falls through to the Blob path.
 */

import './setup';
import { describe, test, expect, beforeEach, afterEach } from 'bun:test';
import { sha256 } from '@noble/hashes/sha2.js';
import { StreamingDownloadManager } from '../files/streaming-download';
import { encryptAESGCM, concatBytes, toBase64, randomBytes } from '../crypto/primitives';
import { buildChunkAAD, buildMetadataFieldAAD, AAD_FIELD_FILENAME, AAD_FIELD_SHA256 } from '../crypto/aad';

// ── Helpers ────────────────────────────────────────────────────────────────

/** Lowercase hex of a SHA-256 digest (mirrors the Blob-fallback bytesToHex helper). */
function hexDigest(data: Uint8Array): string {
  const bytes = sha256(data);
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, '0');
  return out;
}

/**
 * Build a chunk: AES-GCM([nonce(12)][ciphertext][tag(16)]) under
 * AAD = BuildChunkAAD(fileID, chunkIndex, totalChunks). No chunk-0 envelope
 * header (uniform chunks).
 */
async function buildEncryptedChunk(
  plaintext: Uint8Array,
  rawKey: Uint8Array,
  fileID: string,
  chunkIndex: number,
  totalChunks: number,
): Promise<Uint8Array> {
  const keyBuf = rawKey.buffer.slice(rawKey.byteOffset, rawKey.byteOffset + rawKey.byteLength) as ArrayBuffer;
  const key = await crypto.subtle.importKey('raw', keyBuf, { name: 'AES-GCM' }, false, ['encrypt']);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ptBuf = plaintext.buffer.slice(plaintext.byteOffset, plaintext.byteOffset + plaintext.byteLength) as ArrayBuffer;
  const aad = buildChunkAAD(fileID, BigInt(chunkIndex), BigInt(totalChunks));
  const aadBuf = new Uint8Array(aad).buffer as ArrayBuffer;
  const ciphertextWithTag = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aadBuf },
      key,
      ptBuf,
    ),
  );
  const result = new Uint8Array(12 + ciphertextWithTag.length);
  result.set(nonce, 0);
  result.set(ciphertextWithTag, 12);
  return result;
}

/** Build a minimal valid share metadata response (file_id required for chunk AAD). */
function makeShareMeta(
  totalBytes: number,
  chunkCount: number,
  chunkSizeBytes: number,
  fileID = 'test-share-file',
) {
  return {
    file_id: fileID,
    encrypted_filename: '',
    filename_nonce: '',
    encrypted_sha256sum: '',
    sha256sum_nonce: '',
    encrypted_fek: '',
    password_type: 'account',
    size_bytes: totalBytes,
    chunk_size: chunkSizeBytes,
    total_chunks: chunkCount,
    chunk_count: chunkCount,
    chunk_size_bytes: chunkSizeBytes,
  };
}

// Helper to assign fetch mock without hitting the strict `typeof fetch` type guard
function setFetchMock(fn: (url: string, ...args: any[]) => Promise<Response>): void {
  (globalThis as any).fetch = fn;
}

/**
 * Force the SW to appear unavailable so that streamDecryptedChunks() takes the
 * Blob fallback path. Must be called before constructing the manager.
 */
function disableServiceWorker(): void {
  if (typeof navigator !== 'undefined') {
    Object.defineProperty(navigator, 'serviceWorker', {
      configurable: true,
      get: () => undefined,
    });
  }
}

/**
 * Minimal chunking config matching crypto/chunking-params.json.
 * The constants.ts module caches this at module level after the first fetch.
 * All fetch mocks that invoke the generator path must handle /api/config/chunking.
 */
const CHUNKING_CONFIG = {
  plaintextChunkSizeBytes: 16777216,
  envelope: {
    version: 2,
    headerSizeBytes: 35,
    saltSizeBytes: 32,
    kdfProfile: 1,
    keyTypes: { account: 0, custom: 1 },
  },
  aesGcm: {
    nonceSizeBytes: 12,
    tagSizeBytes: 16,
    keySizeBytes: 32,
  },
};

/**
 * Wrap a fetch mock handler so that /api/config/chunking is always served.
 * Required for any test that exercises the chunk generator path, because
 * StreamingDownloadManager calls getChunkingParams() which fetches this URL.
 */
function withChunkingConfig(fn: (url: string) => Promise<Response>): (url: string) => Promise<Response> {
  return async (url: string) => {
    if (url.includes('/api/config/chunking')) {
      return new Response(JSON.stringify(CHUNKING_CONFIG), { status: 200 });
    }
    return fn(url);
  };
}

const FAKE_FILE_ID = 'test-file-1234';
const FAKE_SHARE_ID = 'test-share-5678';
const FAKE_AUTH_TOKEN = 'test-auth-token';
const FAKE_SHARE_TICKET = {
  get: async () => 'test-share-ticket',
  refresh: async () => 'test-share-ticket-refreshed',
};

// ── Blob fallback path tests (SW unavailable) ──────────────────────────────

describe('StreamingDownloadManager - Blob fallback path (SW unavailable)', () => {
  let origFetch: typeof globalThis.fetch;

  beforeEach(() => {
    origFetch = globalThis.fetch;
    disableServiceWorker();
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
  });

  test('downloadSharedFile assembles a Blob and returns a blobUrl when SW is unavailable', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('hello streaming world');
    const FILE_ID = 'test-share-file';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin' });

    expect(result.success).toBe(true);
    expect(result.streamedViaSw).toBeFalsy();
    expect(result.blobUrl).toBeDefined();
    expect(typeof result.blobUrl).toBe('string');
    expect(result.blobUrl!.startsWith('blob:')).toBe(true);
  });

  test('returns failure with no blobUrl when share metadata fetch fails', async () => {
    setFetchMock(async () => new Response('server error', { status: 500 }));

    const fek = randomBytes(32);
    const manager = new StreamingDownloadManager('', {
      authToken: FAKE_AUTH_TOKEN,
      accountKey: fek,
      showProgressUI: false,
    });

    const result = await manager.downloadFile('nonexistent', fek);

    expect(result.success).toBe(false);
    expect(result.blobUrl).toBeUndefined();
    expect(result.streamedViaSw).toBeUndefined();
    expect(result.error).toBeDefined();
  });

  test('Blob fallback returns hashVerification match when expected hash is correct', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('hash verification match test');
    const FILE_ID = 'test-hash-match-file';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);
    const expectedHash = hexDigest(plaintext);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin', sha256: expectedHash });

    expect(result.success).toBe(true);
    expect(result.blobUrl).toBeDefined();
    expect(result.hashVerification).toBe('match');
  });

  test('Blob fallback returns hashVerification mismatch when expected hash is wrong', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('hash verification mismatch test');
    const FILE_ID = 'test-hash-mismatch-file';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);
    const wrongHash = '0'.repeat(64);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin', sha256: wrongHash });

    expect(result.success).toBe(true);
    expect(result.blobUrl).toBeDefined();
    expect(result.hashVerification).toBe('mismatch');
    expect(result.computedSha256Hex).toBe(hexDigest(plaintext));
    // Callers must check this before triggerBrowserDownloadFromUrl and revoke on mismatch.
    const { shouldBlockBlobDownload } = await import('../files/download-integrity');
    expect(shouldBlockBlobDownload(result.hashVerification)).toBe(true);
  });

  test('Blob fallback returns hashVerification skipped when no expected hash is provided', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('no hash provided');
    const FILE_ID = 'test-hash-skipped-file';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin' });

    expect(result.success).toBe(true);
    expect(result.blobUrl).toBeDefined();
    expect(result.hashVerification).toBe('skipped');
  });

  test('ticket provider failure fails closed without sending X-Download-Token', async () => {
    const seenHeaders: Array<Record<string, string> | undefined> = [];
    setFetchMock(withChunkingConfig(async (url: string, init?: RequestInit) => {
      seenHeaders.push(init?.headers as Record<string, string> | undefined);
      return new Response('should not reach network for share auth', { status: 500 });
    }));

    const failingTicket = {
      get: async () => {
        throw new Error('ticket issuer unavailable');
      },
      refresh: async () => 'unused',
    };

    const fek = randomBytes(32);
    const manager = new StreamingDownloadManager('', {
      shareTicket: failingTicket,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin' });

    expect(result.success).toBe(false);
    expect(result.error).toContain('share download ticket');
    for (const headers of seenHeaders) {
      if (!headers) continue;
      expect(headers['X-Download-Token']).toBeUndefined();
    }
  });

  test('missing shareTicket fails closed without sending X-Download-Token', async () => {
    const seenHeaders: Array<Record<string, string> | undefined> = [];
    setFetchMock(withChunkingConfig(async (_url: string, init?: RequestInit) => {
      seenHeaders.push(init?.headers as Record<string, string> | undefined);
      return new Response('should not authorize', { status: 500 });
    }));

    const fek = randomBytes(32);
    const manager = new StreamingDownloadManager('', {
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'test.bin' });

    expect(result.success).toBe(false);
    expect(result.error).toContain('share ticket');
    for (const headers of seenHeaders) {
      if (!headers) continue;
      expect(headers['X-Download-Token']).toBeUndefined();
    }
  });

  test('share chunk 403 refreshes ticket then retries through 503 to success', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('share retry path');
    const FILE_ID = 'test-share-retry-file';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    let chunkGets = 0;
    let ticketRefreshes = 0;
    const ticket = {
      get: async () => 'ticket-v1',
      refresh: async () => {
        ticketRefreshes++;
        return 'ticket-v2';
      },
    };

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        chunkGets++;
        if (chunkGets === 1) {
          return new Response('forbidden', { status: 403 });
        }
        if (chunkGets === 2) {
          return new Response('unavailable', { status: 503 });
        }
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: ticket,
      showProgressUI: false,
      retryConfig: { maxRetries: 3, initialDelayMs: 1, jitter: false },
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'retry.bin' });

    expect(result.success).toBe(true);
    expect(result.blobUrl).toBeDefined();
    expect(chunkGets).toBe(3);
    expect(ticketRefreshes).toBeGreaterThanOrEqual(1);
  });
});

// ── Owner download path tests ───────────────────────────────────────────────

describe('StreamingDownloadManager - owner download path', () => {
  let origFetch: typeof globalThis.fetch;

  beforeEach(() => {
    origFetch = globalThis.fetch;
    disableServiceWorker();
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
  });

  test('returns failure with no blobUrl when metadata fetch fails', async () => {
    setFetchMock(async () => new Response('server error', { status: 500 }));

    const fek = randomBytes(32);
    const manager = new StreamingDownloadManager('', {
      authToken: FAKE_AUTH_TOKEN,
      accountKey: fek,
      showProgressUI: false,
    });

    const result = await manager.downloadFile(FAKE_FILE_ID, fek);

    expect(result.success).toBe(false);
    expect(result.blobUrl).toBeUndefined();
    expect(result.error).toBeDefined();
  });

  test('returns failure when account key is missing', async () => {
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('test data');
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FAKE_FILE_ID, 0, 1);

    setFetchMock(async (url: string) => {
      if (url.includes('/meta')) {
        return new Response(JSON.stringify({
          file_id: FAKE_FILE_ID,
          owner_username: 'someowner',
          encrypted_filename: 'AAAAAAAAAAAAAAAA',
          filename_nonce: btoa(String.fromCharCode(...new Uint8Array(12))),
          encrypted_sha256sum: 'AAAAAAAAAAAAAAAA',
          sha256sum_nonce: btoa(String.fromCharCode(...new Uint8Array(12))),
          encrypted_fek: '',
          password_type: 'account',
          size_bytes: plaintext.length,
          chunk_size: plaintext.length,
          total_chunks: 1,
          chunk_count: 1,
          chunk_size_bytes: plaintext.length,
        }), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    });

    // No accountKey provided -- metadata decryption will fail
    const manager = new StreamingDownloadManager('', {
      authToken: FAKE_AUTH_TOKEN,
      showProgressUI: false,
    });

    const result = await manager.downloadFile(FAKE_FILE_ID, fek);

    expect(result.success).toBe(false);
    expect(result.blobUrl).toBeUndefined();
  });

  test('refreshes session cookie once on HTTP 401 during chunk download and completes cleanly', async () => {
    const fek = randomBytes(32);
    const accountKey = randomBytes(32);
    const ownerUsername = 'owneruser123';
    const filename = 'large-archive.iso';
    const plaintext = new TextEncoder().encode('owner chunk payload across token rotation');
    const expectedHex = hexDigest(plaintext);
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FAKE_FILE_ID, 0, 1);

    const fnEnc = await encryptAESGCM({
      data: new TextEncoder().encode(filename),
      key: accountKey,
      aad: buildMetadataFieldAAD(FAKE_FILE_ID, AAD_FIELD_FILENAME, ownerUsername),
    });
    const shaEnc = await encryptAESGCM({
      data: new TextEncoder().encode(expectedHex),
      key: accountKey,
      aad: buildMetadataFieldAAD(FAKE_FILE_ID, AAD_FIELD_SHA256, ownerUsername),
    });

    let chunkAttempts = 0;
    let refreshCalls = 0;
    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/meta')) {
        return new Response(JSON.stringify({
          file_id: FAKE_FILE_ID,
          owner_username: ownerUsername,
          encrypted_filename: toBase64(concatBytes(fnEnc.ciphertext, fnEnc.tag)),
          filename_nonce: toBase64(fnEnc.iv),
          encrypted_sha256sum: toBase64(concatBytes(shaEnc.ciphertext, shaEnc.tag)),
          sha256sum_nonce: toBase64(shaEnc.iv),
          encrypted_fek: '',
          password_type: 'account',
          size_bytes: encryptedChunk.byteLength,
          chunk_size: plaintext.length,
          total_chunks: 1,
          chunk_count: 1,
          chunk_size_bytes: plaintext.length,
        }), { status: 200 });
      }
      if (url === '/api/refresh') {
        refreshCalls += 1;
        return new Response(JSON.stringify({ success: true }), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        chunkAttempts += 1;
        if (chunkAttempts === 1) {
          return new Response(JSON.stringify({ error: 'token_expired' }), { status: 401 });
        }
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    // Cookie-authenticated browser download (no static authToken)
    const manager = new StreamingDownloadManager('', {
      accountKey,
      showProgressUI: false,
    });

    const result = await manager.downloadFile(FAKE_FILE_ID, fek);

    expect(result.success).toBe(true);
    expect(result.filename).toBe(filename);
    expect(result.hashVerification).toBe('match');
    expect(refreshCalls).toBe(1);
    expect(chunkAttempts).toBe(2);
  });
});

// ── StreamingDownloadResult shape ───────────────────────────────────────────

describe('StreamingDownloadResult shape', () => {
  test('error results have no blobUrl, no filename, no streamedViaSw, no hashVerification', async () => {
    const origFetch = globalThis.fetch;
    disableServiceWorker();
    setFetchMock(async () => new Response('server error', { status: 500 }));

    const fek = randomBytes(32);
    const manager = new StreamingDownloadManager('', {
      authToken: FAKE_AUTH_TOKEN,
      accountKey: fek,
      showProgressUI: false,
    });

    const result = await manager.downloadFile('nonexistent', fek);

    expect(result.success).toBe(false);
    expect(result.blobUrl).toBeUndefined();
    expect(result.filename).toBeUndefined();
    expect(result.streamedViaSw).toBeUndefined();
    expect(result.hashVerification).toBeUndefined();

    globalThis.fetch = origFetch;
  });
});

// ── SW DataCloneError Fallback Path Tests ───────────────────────────────────

describe('StreamingDownloadManager - SW DataCloneError Fallback', () => {
  let origFetch: typeof globalThis.fetch;
  let origNavigator: any;

  beforeEach(() => {
    origFetch = globalThis.fetch;
    origNavigator = (globalThis as any).navigator;
  });

  afterEach(() => {
    globalThis.fetch = origFetch;
    (globalThis as any).navigator = origNavigator;
  });

  test('falls back to Blob download when swStreamDownload throws a DataCloneError', async () => {
    // 1. Mock the Service Worker to report as available/active
    const controller = {
      postMessage: () => {
        // Old browser environment: throwing a synchronous DataCloneError simulated via DOMException
        throw new DOMException('The object cannot be cloned.', 'DataCloneError');
      }
    };
    (globalThis as any).navigator = {
      serviceWorker: {
        controller,
        register: async () => ({ active: { state: 'activated' } }),
      }
    };

    // 2. Prepare test data and mocks
    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('safari clone fallback test');
    const FILE_ID = 'test-safari-fallback';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    // 3. Trigger download
    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'safari-test.bin' });

    // 4. Verify fallback occurred successfully
    expect(result.success).toBe(true);
    expect(result.streamedViaSw).toBeFalsy(); // should not have streamed via SW
    expect(result.blobUrl).toBeDefined(); // should have generated a Blob url instead!
    expect(result.blobUrl!.startsWith('blob:')).toBe(true);
    // Fresh generator on fallback must produce plaintext (manager logs Blob size;
    // createObjectURL is present and success is true).
    expect(result.success).toBe(true);
    expect(result.streamedViaSw).toBeFalsy();
  });

  test('does not fall back to Blob when SW reports ack timeout', async () => {
    // Simulate ack timeout by rejecting from postMessage path with the same
    // message swStreamDownload uses -- must NOT reuse the generator for Blob.
    const controller = {
      postMessage: () => {
        throw new Error('SW init ack timeout');
      },
    };
    (globalThis as any).navigator = {
      serviceWorker: {
        controller,
        register: async () => ({ active: { state: 'activated' } }),
      },
    };

    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('ack timeout no fallback');
    const FILE_ID = 'test-ack-timeout';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(plaintext.length, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'ack.bin' });

    expect(result.success).toBe(false);
    expect(result.blobUrl).toBeUndefined();
    expect(result.streamedViaSw).toBeUndefined();
    expect(result.error).toMatch(/ack timeout/i);
  });

  test('advertises plaintext length to the service worker, not encrypted size_bytes', async () => {
    let postedLength = -1;
    const controller = {
      postMessage: (data: { contentLength?: number }) => {
        postedLength = data.contentLength ?? -1;
        throw new DOMException('The object cannot be cloned.', 'DataCloneError');
      },
    };
    (globalThis as any).navigator = {
      serviceWorker: {
        controller,
        register: async () => ({ active: { state: 'activated' } }),
      },
    };

    const fek = randomBytes(32);
    const plaintext = new TextEncoder().encode('length header is plaintext');
    const FILE_ID = 'test-plaintext-length';
    const encryptedChunk = await buildEncryptedChunk(plaintext, fek, FILE_ID, 0, 1);

    setFetchMock(withChunkingConfig(async (url: string) => {
      if (url.includes('/metadata')) {
        return new Response(JSON.stringify(makeShareMeta(encryptedChunk.byteLength, 1, plaintext.length, FILE_ID)), { status: 200 });
      }
      if (url.includes('/chunks/0')) {
        return new Response(encryptedChunk.buffer as ArrayBuffer, { status: 200 });
      }
      return new Response('not found', { status: 404 });
    }));

    const manager = new StreamingDownloadManager('', {
      shareTicket: FAKE_SHARE_TICKET,
      showProgressUI: false,
    });

    const result = await manager.downloadSharedFile(FAKE_SHARE_ID, fek, { filename: 'length.bin' });

    expect(postedLength).toBe(plaintext.length);
    expect(postedLength).not.toBe(encryptedChunk.byteLength);
    expect(result.success).toBe(true);
    expect(result.blobUrl).toBeDefined();
  });
});
