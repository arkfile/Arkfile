package net.arkfile.app

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue
import net.arkfile.app.crypto.AesGcm
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.buildChunkAad
import net.arkfile.app.crypto.buildFekEnvelopeAad
import net.arkfile.app.crypto.buildMetadataFieldAad
import net.arkfile.app.crypto.decryptMetadataField
import net.arkfile.app.crypto.decryptOwnerFek
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.deriveCustomKey
import net.arkfile.app.crypto.deriveShareKey
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.parseShareEnvelope
import net.arkfile.app.crypto.shareEnvelopeAad
import net.arkfile.app.crypto.toHex
import net.arkfile.app.crypto.utf8
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

class ConformanceTest {
    private val json = Json { ignoreUnknownKeys = true }
    private val repo = File(System.getProperty("arkfile.repo"))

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
        assertEquals(root.jsonObject("aad").primitive("chunk_zero_of_three_hex"), buildChunkAad(fileId, 0, 3).toHex())
        val header = hexToBytes(root.jsonObject("owner_headers").primitive("account_hex"))
        assertEquals(root.jsonObject("aad").primitive("account_fek_envelope_hex"), buildFekEnvelopeAad(fileId, header).toHex())
        assertEquals(
            root.jsonObject("aad").primitive("encrypted_filename_hex"),
            buildMetadataFieldAad(fileId, "encrypted_filename", owner).toHex(),
        )

        val meta = root.jsonObject("owner_metadata")
        val filename = decryptMetadataField(
            account,
            hexToBytes(meta.primitive("filename_nonce_hex")),
            hexToBytes(meta.primitive("filename_ciphertext_and_tag_hex")),
            buildMetadataFieldAad(fileId, "encrypted_filename", owner),
        )
        assertEquals(meta.primitive("filename_plaintext"), filename.toString(Charsets.UTF_8))

        val envelope = root.jsonObject("owner_envelope")
        val fek = decryptOwnerFek(account, hexToBytes(envelope.primitive("account_envelope_hex")), fileId)
        assertEquals(envelope.primitive("fek_hex"), fek.toHex())
        account.fill(0)
        custom.fill(0)
        fek.fill(0)

        val share = root.jsonObject("share_envelope")
        val sharePassword = share.primitive("password").utf8()
        val shareSalt = java.util.Base64.getDecoder().decode(share.primitive("salt_base64"))
        val shareKey = deriveShareKey(sharePassword, shareSalt)
        sharePassword.fill(0)
        assertEquals(share.primitive("derived_key_hex"), shareKey.toHex())
        assertEquals(share.primitive("aad_hex"), shareEnvelopeAad(share.primitive("share_id"), share.primitive("file_id")).toHex())
        val encrypted = java.util.Base64.getDecoder().decode(share.primitive("encrypted_envelope_base64"))
        val plain = AesGcm.decryptPrefixed(shareKey, encrypted, shareEnvelopeAad(share.primitive("share_id"), share.primitive("file_id")))
        assertEquals(share.primitive("plaintext_json"), plain.toString(Charsets.UTF_8))
        val parsed = parseShareEnvelope(plain)
        assertEquals(share.primitive("filename"), parsed.filename)
        val weak = java.util.Base64.getDecoder().decode(share.primitive("weak_kdf_encrypted_envelope_base64"))
        val weakPlain = AesGcm.decryptPrefixed(shareKey, weak, shareEnvelopeAad(share.primitive("share_id"), share.primitive("file_id")))
        assertFails { parseShareEnvelope(weakPlain) }
        shareKey.fill(0)
        assertTrue(CryptoFloors.argon2.memoryCostKiB >= 65536)
    }

    private fun kotlinx.serialization.json.JsonObject.jsonObject(name: String) =
        getValue(name).jsonObject

    private fun kotlinx.serialization.json.JsonObject.primitive(name: String) =
        getValue(name).jsonPrimitive.content
}
