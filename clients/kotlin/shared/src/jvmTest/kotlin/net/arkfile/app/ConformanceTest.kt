package net.arkfile.app

import java.io.File
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import net.arkfile.app.crypto.AAD_FIELD_FILENAME
import net.arkfile.app.crypto.AAD_FIELD_PASSWORD_HINT
import net.arkfile.app.crypto.AAD_FIELD_SHA256
import net.arkfile.app.crypto.AAD_FIELD_TAGS
import net.arkfile.app.crypto.AesGcm
import net.arkfile.app.crypto.base64ToBytes
import net.arkfile.app.crypto.buildChunkAad
import net.arkfile.app.crypto.buildFekEnvelopeAad
import net.arkfile.app.crypto.buildMetadataFieldAad
import net.arkfile.app.crypto.decryptMetadataField
import net.arkfile.app.crypto.decryptOwnerFek
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.deriveCustomKey
import net.arkfile.app.crypto.deriveShareKey
import net.arkfile.app.crypto.hashDownloadToken
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.ownerEnvelopeHeader
import net.arkfile.app.crypto.parseShareEnvelope
import net.arkfile.app.crypto.shareEnvelopeAad
import net.arkfile.app.crypto.toBase64
import net.arkfile.app.crypto.toHex
import net.arkfile.app.crypto.utf8
import net.arkfile.app.crypto.wrapFek

class ConformanceTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val repo = File(System.getProperty("arkfile.repo"))

    @Test
    fun fixtureBytesStayPinned() {
        assertEquals(
            "ac975c0f4b8b90eb0a9c294b6709a568868a08c6f099a18d61ed5246cd2fea1e",
            sha256Hex(repo.resolve("crypto/testdata/crypto-conformance-v2.json").readBytes()),
        )
        assertEquals(
            "bf5c9f35607d2b85f9463b9e272b89e4c30b836f4f2495379c6bc2f69d9d2cce",
            sha256Hex(repo.resolve("crypto/testdata/argon2-conformance-vectors.json").readBytes()),
        )
    }

    @Test
    fun argon2VectorMatches() {
        val vector = json.parseToJsonElement(
            repo.resolve("crypto/testdata/argon2-conformance-vectors.json").readText(),
        ).jsonObject
        val derived = net.arkfile.app.crypto.ArkfileNative.argon2idHashRaw(
            vector.primitive("password").utf8(),
            hexToBytes(vector.primitive("salt_hex")),
            vector.primitive("t").toInt(),
            vector.primitive("m_kib").toInt(),
            vector.primitive("p").toInt(),
            vector.primitive("dk").toInt(),
        )
        assertEquals(vector.primitive("expected_hex"), derived.toHex())
    }

    @Test
    fun corpusMatchesWebsiteAndCli() {
        val root = json.parseToJsonElement(
            repo.resolve("crypto/testdata/crypto-conformance-v2.json").readText(),
        ).jsonObject
        val password = root.jsonObject("password_kdf").primitive("password")
        val salt = hexToBytes(root.primitive("public_salt_hex"))
        val passwordBytes = password.utf8()
        val account = deriveAccountKey(passwordBytes, salt)
        val custom = deriveCustomKey(passwordBytes, salt)
        passwordBytes.fill(0)
        assertEquals(root.jsonObject("password_kdf").primitive("account_key_hex"), account.toHex())
        assertEquals(root.jsonObject("password_kdf").primitive("custom_key_hex"), custom.toHex())

        val aes = root.jsonObject("aes_gcm")
        val opened = AesGcm.decrypt(
            hexToBytes(aes.primitive("key_hex")),
            hexToBytes(aes.primitive("nonce_hex")),
            hexToBytes(aes.primitive("ciphertext_and_tag_hex")),
            hexToBytes(aes.primitive("aad_hex")),
        )
        assertEquals(aes.primitive("plaintext_hex"), opened.toHex())

        val fileId = root.primitive("file_id")
        val owner = root.primitive("owner_username")
        val aad = root.jsonObject("aad")
        assertEquals(
            "0000002461316232633364342d653566362d373839302d616263642d6566313233343536373839300000000000000003000000000000000a",
            buildChunkAad("a1b2c3d4-e5f6-7890-abcd-ef1234567890", 3, 10).toHex(),
        )
        assertEquals(aad.primitive("chunk_zero_of_three_hex"), buildChunkAad(fileId, 0, 3).toHex())
        val accountHeader = hexToBytes(root.jsonObject("owner_headers").primitive("account_hex"))
        val customHeader = hexToBytes(root.jsonObject("owner_headers").primitive("custom_hex"))
        assertEquals(root.jsonObject("owner_headers").primitive("account_hex"), ownerEnvelopeHeader("account", salt).toHex())
        assertEquals(root.jsonObject("owner_headers").primitive("custom_hex"), ownerEnvelopeHeader("custom", salt).toHex())
        assertEquals(aad.primitive("account_fek_envelope_hex"), buildFekEnvelopeAad(fileId, accountHeader).toHex())
        assertEquals(aad.primitive("custom_fek_envelope_hex"), buildFekEnvelopeAad(fileId, customHeader).toHex())
        assertEquals(aad.primitive("encrypted_filename_hex"), buildMetadataFieldAad(fileId, AAD_FIELD_FILENAME, owner).toHex())
        assertEquals(aad.primitive("encrypted_sha256sum_hex"), buildMetadataFieldAad(fileId, AAD_FIELD_SHA256, owner).toHex())
        assertEquals(aad.primitive("encrypted_password_hint_hex"), buildMetadataFieldAad(fileId, AAD_FIELD_PASSWORD_HINT, owner).toHex())
        assertEquals(aad.primitive("encrypted_tags_hex"), buildMetadataFieldAad(fileId, AAD_FIELD_TAGS, owner).toHex())

        val meta = root.jsonObject("owner_metadata")
        val metadataCases = listOf(
            Triple(AAD_FIELD_FILENAME, meta.primitive("filename_plaintext"), meta.primitive("filename_nonce_hex") to meta.primitive("filename_ciphertext_and_tag_hex")),
            Triple(AAD_FIELD_SHA256, meta.primitive("sha256_plaintext"), meta.primitive("sha256_nonce_hex") to meta.primitive("sha256_ciphertext_and_tag_hex")),
            Triple(AAD_FIELD_PASSWORD_HINT, meta.primitive("password_hint_plaintext"), meta.primitive("password_hint_nonce_hex") to meta.primitive("password_hint_ciphertext_and_tag_hex")),
            Triple(AAD_FIELD_TAGS, meta.primitive("tags_plaintext"), meta.primitive("tags_nonce_hex") to meta.primitive("tags_ciphertext_and_tag_hex")),
        )
        for ((field, plaintext, blob) in metadataCases) {
            val fieldAad = buildMetadataFieldAad(fileId, field, owner)
            val decrypted = decryptMetadataField(account, hexToBytes(blob.first), hexToBytes(blob.second), fieldAad)
            assertEquals(plaintext, decrypted.toString(Charsets.UTF_8))
            val resealed = AesGcm.encrypt(account, hexToBytes(blob.first), plaintext.utf8(), fieldAad)
            assertEquals(blob.second, resealed.toHex())
        }

        val envelope = root.jsonObject("owner_envelope")
        val fek = decryptOwnerFek(account, hexToBytes(envelope.primitive("account_envelope_hex")), fileId)
        assertEquals(envelope.primitive("fek_hex"), fek.toHex())
        val customFek = decryptOwnerFek(custom, hexToBytes(envelope.primitive("custom_envelope_hex")), fileId)
        assertEquals(envelope.primitive("fek_hex"), customFek.toHex())

        val chunk = root.jsonObject("file_chunk")
        val chunkIndex = chunk.primitive("chunk_index").toLong()
        val totalChunks = chunk.primitive("total_chunks").toLong()
        val chunkAad = buildChunkAad(fileId, chunkIndex, totalChunks)
        assertEquals(chunk.primitive("aad_hex"), chunkAad.toHex())
        val chunkEncrypted = hexToBytes(chunk.primitive("encrypted_chunk_hex"))
        val chunkPlain = AesGcm.decryptPrefixed(fek, chunkEncrypted, chunkAad)
        assertEquals(chunk.primitive("plaintext_hex"), chunkPlain.toHex())
        assertFails { AesGcm.decryptPrefixed(fek, chunkEncrypted, buildChunkAad(fileId, chunkIndex + 1, totalChunks)) }
        assertFails { AesGcm.decryptPrefixed(fek, chunkEncrypted, buildChunkAad(fileId, chunkIndex, totalChunks - 1)) }

        // Empty plaintext AES-GCM round-trip must succeed through decryptPrefixed (overheadBytes exact boundary).
        val emptySealed = AesGcm.encryptPrefixed(fek, ByteArray(0), chunkAad)
        assertEquals(0, AesGcm.decryptPrefixed(fek, emptySealed, chunkAad).size)

        val wrappedAccount = base64ToBytes(wrapFek(fek, account, salt, "account", fileId))
        assertEquals(fek.toHex(), decryptOwnerFek(account, wrappedAccount, fileId).toHex())
        val wrappedCustom = base64ToBytes(wrapFek(fek, custom, salt, "custom", fileId))
        assertEquals(fek.toHex(), decryptOwnerFek(custom, wrappedCustom, fileId).toHex())
        val flipped = wrappedAccount.copyOf()
        flipped[1] = 2
        assertFails { decryptOwnerFek(account, flipped, fileId) }
        assertFails { decryptOwnerFek(account, wrappedAccount, "00112233-4455-6677-8899-aabbccddeefe") }
        account.fill(0)
        custom.fill(0)
        fek.fill(0)
        customFek.fill(0)

        val share = root.jsonObject("share_envelope")
        val sharePassword = share.primitive("password").utf8()
        val shareSalt = base64ToBytes(share.primitive("salt_base64"))
        val shareKey = deriveShareKey(sharePassword, shareSalt)
        sharePassword.fill(0)
        assertEquals(share.primitive("derived_key_hex"), shareKey.toHex())
        assertEquals(share.primitive("aad_hex"), shareEnvelopeAad(share.primitive("share_id"), share.primitive("file_id")).toHex())
        assertEquals(share.primitive("download_token_hash_base64"), hashDownloadToken(share.primitive("download_token_base64")))
        val encrypted = base64ToBytes(share.primitive("encrypted_envelope_base64"))
        val shareAad = shareEnvelopeAad(share.primitive("share_id"), share.primitive("file_id"))
        val plain = AesGcm.decryptPrefixed(shareKey, encrypted, shareAad)
        assertEquals(share.primitive("plaintext_json"), plain.toString(Charsets.UTF_8))
        val parsed = parseShareEnvelope(plain)
        assertEquals(share.primitive("filename"), parsed.filename)
        assertEquals(share.primitive("fek_hex"), base64ToBytes(parsed.fek).toHex())
        assertEquals(share.primitive("download_token_base64"), parsed.downloadToken)
        assertEquals(share.primitive("size_bytes").toLong(), parsed.sizeBytes)
        assertEquals(share.primitive("sha256"), parsed.sha256)
        assertFails {
            AesGcm.decryptPrefixed(shareKey, encrypted, shareEnvelopeAad("wrong-share", share.primitive("file_id")))
        }
        assertFails {
            AesGcm.decryptPrefixed(shareKey, encrypted, shareEnvelopeAad(share.primitive("share_id"), "wrong-file"))
        }
        val corrupted = encrypted.copyOf()
        corrupted[corrupted.lastIndex] = (corrupted.last().toInt() xor 0x01).toByte()
        assertFails { AesGcm.decryptPrefixed(shareKey, corrupted, shareAad) }
        val weak = base64ToBytes(share.primitive("weak_kdf_encrypted_envelope_base64"))
        val weakPlain = AesGcm.decryptPrefixed(shareKey, weak, shareAad)
        assertFails { parseShareEnvelope(weakPlain) }
        shareKey.fill(0)
        assertTrue(parsed.kdf.memoryKiB >= 65536)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        return MessageDigest.getInstance("SHA-256").digest(bytes).toHex()
    }

    private fun kotlinx.serialization.json.JsonObject.jsonObject(name: String) =
        getValue(name).jsonObject

    private fun kotlinx.serialization.json.JsonObject.primitive(name: String) =
        getValue(name).jsonPrimitive.content
}
