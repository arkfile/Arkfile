import './setup';
import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import fixture from '../../../../../crypto/testdata/crypto-conformance-v2.json';
import {
  AAD_FIELD_FILENAME,
  AAD_FIELD_PASSWORD_HINT,
  AAD_FIELD_SHA256,
  AAD_FIELD_TAGS,
  buildMetadataFieldAAD,
} from '../crypto/aad';
import { concatBytes, encryptAESGCM, fromHex, toBase64, toHex } from '../crypto/primitives';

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

import { decryptMetadataField } from '../crypto/metadata-helpers';

describe('owner metadata shared fixture', () => {
  const fields = [
    {
      name: 'filename',
      field: AAD_FIELD_FILENAME,
      otherField: AAD_FIELD_SHA256,
      plaintext: fixture.owner_metadata.filename_plaintext,
      nonceHex: fixture.owner_metadata.filename_nonce_hex,
      cipherHex: fixture.owner_metadata.filename_ciphertext_and_tag_hex,
      aadHex: fixture.aad.encrypted_filename_hex,
    },
    {
      name: 'sha256',
      field: AAD_FIELD_SHA256,
      otherField: AAD_FIELD_FILENAME,
      plaintext: fixture.owner_metadata.sha256_plaintext,
      nonceHex: fixture.owner_metadata.sha256_nonce_hex,
      cipherHex: fixture.owner_metadata.sha256_ciphertext_and_tag_hex,
      aadHex: fixture.aad.encrypted_sha256sum_hex,
    },
    {
      name: 'password_hint',
      field: AAD_FIELD_PASSWORD_HINT,
      otherField: AAD_FIELD_FILENAME,
      plaintext: fixture.owner_metadata.password_hint_plaintext,
      nonceHex: fixture.owner_metadata.password_hint_nonce_hex,
      cipherHex: fixture.owner_metadata.password_hint_ciphertext_and_tag_hex,
      aadHex: fixture.aad.encrypted_password_hint_hex,
    },
    {
      name: 'tags',
      field: AAD_FIELD_TAGS,
      otherField: AAD_FIELD_FILENAME,
      plaintext: fixture.owner_metadata.tags_plaintext,
      nonceHex: fixture.owner_metadata.tags_nonce_hex,
      cipherHex: fixture.owner_metadata.tags_ciphertext_and_tag_hex,
      aadHex: fixture.aad.encrypted_tags_hex,
    },
  ] as const;

  test('decrypts pinned filename, hash, hint, and tags ciphertext through production decryptMetadataField', async () => {
    const key = fromHex(fixture.password_kdf.account_key_hex);
    for (const field of fields) {
      const nonce = fromHex(field.nonceHex);
      const ciphertext = fromHex(field.cipherHex);
      const got = await decryptMetadataField(
        toBase64(ciphertext),
        toBase64(nonce),
        key,
        fixture.file_id,
        field.field,
        fixture.owner_username,
      );
      expect(got).toBe(field.plaintext);
    }
  });

  test('round-trips every metadata field through production buildMetadataFieldAAD, encryptAESGCM, and decryptMetadataField', async () => {
    const keyBytes = fromHex(fixture.password_kdf.account_key_hex);
    for (const field of fields) {
      const aad = buildMetadataFieldAAD(fixture.file_id, field.field, fixture.owner_username);
      expect(toHex(aad)).toBe(field.aadHex);

      const sealed = await encryptAESGCM({
        data: new TextEncoder().encode(field.plaintext),
        key: keyBytes,
        aad,
      });
      const reopened = await decryptMetadataField(
        toBase64(concatBytes(sealed.ciphertext, sealed.tag)),
        toBase64(sealed.iv),
        keyBytes,
        fixture.file_id,
        field.field,
        fixture.owner_username,
      );
      expect(reopened).toBe(field.plaintext);
    }
  });

  test('rejects swapped field label, wrong file_id, and wrong owner_username', async () => {
    const key = fromHex(fixture.password_kdf.account_key_hex);
    for (const field of fields) {
      const nonceB64 = toBase64(fromHex(field.nonceHex));
      const cipherB64 = toBase64(fromHex(field.cipherHex));
      await expect(
        decryptMetadataField(cipherB64, nonceB64, key, fixture.file_id, field.otherField, fixture.owner_username),
      ).rejects.toThrow();
      await expect(
        decryptMetadataField(cipherB64, nonceB64, key, '00112233-4455-6677-8899-aabbccddeefe', field.field, fixture.owner_username),
      ).rejects.toThrow();
      await expect(
        decryptMetadataField(cipherB64, nonceB64, key, fixture.file_id, field.field, 'Other.User-2026'),
      ).rejects.toThrow();
    }
  });
});
