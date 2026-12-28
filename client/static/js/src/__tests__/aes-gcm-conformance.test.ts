import './setup';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import fixture from '../../../../../crypto/testdata/crypto-conformance-v2.json';
import { buildChunkAAD } from '../crypto/aad';
import {
  concatBytes,
  decryptAESGCM,
  encryptAESGCM,
  encryptAESGCMPrefixed,
  fromHex,
  hash256,
  toHex,
} from '../crypto/primitives';

const CRYPTO_CONFORMANCE_V2_SHA256 =
  'ac975c0f4b8b90eb0a9c294b6709a568868a08c6f099a18d61ed5246cd2fea1e';
const ARGON2_CONFORMANCE_VECTORS_SHA256 =
  'bf5c9f35607d2b85f9463b9e272b89e4c30b836f4f2495379c6bc2f69d9d2cce';

const originalFetch = globalThis.fetch;
const CHUNKING_CONFIG = {
  plaintextChunkSizeBytes: 16777216,
  envelope: {
    version: 2,
    headerSizeBytes: 35,
    saltSizeBytes: 32,
    kdfProfile: 1,
    keyTypes: { account: 1, custom: 2 },
  },
  aesGcm: {
    nonceSizeBytes: 12,
    tagSizeBytes: 16,
    keySizeBytes: 32,
  },
};

beforeAll(() => {
  (globalThis as any).fetch = async (url: string | URL | Request) => {
    const urlStr = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
    if (urlStr.includes('/api/config/chunking')) {
      return new Response(JSON.stringify(CHUNKING_CONFIG), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    return originalFetch(url as any);
  };
});

afterAll(() => {
  globalThis.fetch = originalFetch;
});

import { decryptChunk } from '../crypto/aes-gcm';

describe('crypto conformance fixture pinning', () => {
  test('pins crypto-conformance-v2.json and argon2-conformance-vectors.json SHA-256 bytes', () => {
    const testdataDir = resolve(import.meta.dir, '../../../../../crypto/testdata');
    const corpusBytes = new Uint8Array(readFileSync(resolve(testdataDir, 'crypto-conformance-v2.json')));
    const argonBytes = new Uint8Array(readFileSync(resolve(testdataDir, 'argon2-conformance-vectors.json')));
    expect(toHex(hash256(corpusBytes))).toBe(CRYPTO_CONFORMANCE_V2_SHA256);
    expect(toHex(hash256(argonBytes))).toBe(ARGON2_CONFORMANCE_VECTORS_SHA256);
  });
});

describe('AES-256-GCM shared fixture via production helpers', () => {
  test('decrypts pinned AES-GCM vector through decryptAESGCM and decryptChunk', async () => {
    const keyBytes = fromHex(fixture.aes_gcm.key_hex);
    const nonce = fromHex(fixture.aes_gcm.nonce_hex);
    const aad = fromHex(fixture.aes_gcm.aad_hex);
    const ciphertextAndTag = fromHex(fixture.aes_gcm.ciphertext_and_tag_hex);
    const ciphertext = ciphertextAndTag.slice(0, -16);
    const tag = ciphertextAndTag.slice(-16);

    const viaPrimitives = await decryptAESGCM({
      ciphertext,
      iv: nonce,
      tag,
      key: keyBytes,
      aad,
    });
    expect(toHex(viaPrimitives.plaintext)).toBe(fixture.aes_gcm.plaintext_hex);

    const prefixed = concatBytes(nonce, ciphertextAndTag);
    const viaChunkDecryptor = await decryptChunk(prefixed, keyBytes, aad);
    expect(toHex(viaChunkDecryptor)).toBe(fixture.aes_gcm.plaintext_hex);

    const roundTrip = await encryptAESGCM({
      data: viaPrimitives.plaintext,
      key: keyBytes,
      aad,
    });
    const reopened = await decryptChunk(
      concatBytes(roundTrip.iv, roundTrip.ciphertext, roundTrip.tag),
      keyBytes,
      aad,
    );
    expect(toHex(reopened)).toBe(fixture.aes_gcm.plaintext_hex);
  });

  test('decrypts pinned file_chunk vector and rejects tampered AAD through production decryptChunk', async () => {
    const chunk = fixture.file_chunk;
    const fek = fromHex(chunk.fek_hex);
    const aad = buildChunkAAD(fixture.file_id, BigInt(chunk.chunk_index), BigInt(chunk.total_chunks));
    expect(toHex(aad)).toBe(chunk.aad_hex);

    const encrypted = fromHex(chunk.encrypted_chunk_hex);
    const plain = await decryptChunk(encrypted, fek, aad);
    expect(toHex(plain)).toBe(chunk.plaintext_hex);

    const prefixedSealed = await encryptAESGCMPrefixed(plain, fek, aad);
    expect(prefixedSealed.byteLength).toBe(12 + plain.byteLength + 16);
    expect(toHex(await decryptChunk(prefixedSealed, fek, aad))).toBe(chunk.plaintext_hex);

    const wrongIndexAad = buildChunkAAD(
      fixture.file_id,
      BigInt(chunk.chunk_index + 1),
      BigInt(chunk.total_chunks),
    );
    await expect(decryptChunk(encrypted, fek, wrongIndexAad)).rejects.toThrow();

    const wrongTotalAad = buildChunkAAD(
      fixture.file_id,
      BigInt(chunk.chunk_index),
      BigInt(chunk.total_chunks - 1),
    );
    await expect(decryptChunk(encrypted, fek, wrongTotalAad)).rejects.toThrow();
  });
});
