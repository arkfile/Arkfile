package net.arkfile.app

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertTrue
import kotlinx.coroutines.runBlocking
import net.arkfile.app.crypto.deriveAccountKey
import net.arkfile.app.crypto.hexToBytes
import net.arkfile.app.crypto.utf8
import net.arkfile.app.vault.decryptBackup
import net.arkfile.app.vault.readBundleHead

class BundleParserTest {
    @Test
    fun parserRejectsMalformedBundles() {
        val dir = File.createTempFile("arkfile-bundle-parser", "").apply {
            delete()
            mkdirs()
        }
        try {
            assertFails { readBundleHead(write(dir, "bad-magic.arkbackup", "NOTBxxxx".toByteArray())) }
            assertFails { readBundleHead(write(dir, "bad-version.arkbackup", byteArrayOf(
                'A'.code.toByte(), 'R'.code.toByte(), 'K'.code.toByte(), 'B'.code.toByte(),
                0, 9, 0, 0, 0, 2, '{'.code.toByte(), '}'.code.toByte(),
            ))) }
            assertFails { readBundleHead(write(dir, "truncated.arkbackup", "ARKB".toByteArray())) }
            val huge = ByteArray(10)
            huge[0] = 'A'.code.toByte()
            huge[1] = 'R'.code.toByte()
            huge[2] = 'K'.code.toByte()
            huge[3] = 'B'.code.toByte()
            huge[5] = 2
            huge[6] = 0x00
            huge[7] = 0x20
            huge[8] = 0x00
            huge[9] = 0x00
            assertFails { readBundleHead(write(dir, "huge-header.arkbackup", huge)) }
            val missingOwner = sampleBundleJson("""{"version":2,"file_id":"file-1","size_bytes":32,"chunk_count":1,"chunk_size_bytes":4,"password_type":"account","account_kdf_profile":1}""")
            assertFails { readBundleHead(write(dir, "missing-owner.arkbackup", missingOwner)) }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun kotlinBundleRoundTripUsesFixtureKeys() {
        val dir = File.createTempFile("arkfile-bundle-round", "").apply {
            delete()
            mkdirs()
        }
        try {
            val bundle = File(dir, "kotlin.arkbackup")
            val plaintext = "arkfile-kotlin-bundle-interop".toByteArray()
            writeInteropBundle(bundle, plaintext)
            val head = readBundleHead(bundle)
            assertEquals("00112233-4455-6677-8899-aabbccddeeff", head.fileId)
            val password = "ArkfileVectorPassword-2026!".utf8()
            val salt = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
            val account = deriveAccountKey(password, salt)
            password.fill(0)
            val outDir = File(dir, "out").apply { mkdirs() }
            val saved = runBlocking {
                decryptBackup(bundle, outDir, account, null) { }
            }
            account.fill(0)
            assertEquals(plaintext.toString(Charsets.UTF_8), saved.readText())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun interopDirectoryBundlesOpenWhenPresent() {
        val dirPath = System.getProperty("arkfile.bundle.interop").orEmpty()
        if (dirPath.isEmpty()) {
            return
        }
        val dir = File(dirPath)
        val goBundle = File(dir, "go.arkbackup")
        if (!goBundle.isFile) {
            return
        }
        val password = "ArkfileVectorPassword-2026!".utf8()
        val salt = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val account = deriveAccountKey(password, salt)
        password.fill(0)
        val outDir = File(dir, "kotlin-from-go").apply { mkdirs() }
        val saved = runBlocking {
            decryptBackup(goBundle, outDir, account, null) { }
        }
        assertEquals("arkfile-go-bundle-interop", saved.readText())

        val goCustom = File(dir, "go-custom-multi.arkbackup")
        assertTrue(goCustom.isFile)
        val customOutDir = File(dir, "kotlin-from-go-custom").apply { mkdirs() }
        val customPass = INTEROP_CUSTOM_PASSWORD.utf8()
        val savedCustom = runBlocking {
            decryptBackup(goCustom, customOutDir, account, customPass) { }
        }
        customPass.fill(0)
        assertEquals("arkfile-go-multi-chunk-custom-padded-interop-payload", savedCustom.readText())

        val customMeta = net.arkfile.app.vault.bundleMetaObject(goCustom)
        val customHead = readBundleHead(goCustom)
        val tagsPlain = net.arkfile.app.crypto.decryptMetadataField(
            account,
            net.arkfile.app.crypto.base64ToBytes(customMeta["tags_nonce"]!!.toString().trim('"')),
            net.arkfile.app.crypto.base64ToBytes(customMeta["encrypted_tags"]!!.toString().trim('"')),
            net.arkfile.app.crypto.buildMetadataFieldAad(customHead.fileId, net.arkfile.app.crypto.AAD_FIELD_TAGS, customHead.owner),
        ).toString(Charsets.UTF_8)
        assertEquals("kotlin,interop-v2", tagsPlain)
        val hintPlain = net.arkfile.app.crypto.decryptMetadataField(
            account,
            net.arkfile.app.crypto.base64ToBytes(customMeta["password_hint_nonce"]!!.toString().trim('"')),
            net.arkfile.app.crypto.base64ToBytes(customMeta["encrypted_password_hint"]!!.toString().trim('"')),
            net.arkfile.app.crypto.buildMetadataFieldAad(customHead.fileId, net.arkfile.app.crypto.AAD_FIELD_PASSWORD_HINT, customHead.owner),
        ).toString(Charsets.UTF_8)
        assertEquals("vector-custom-hint", hintPlain)

        account.fill(0)
        writeInteropBundle(File(dir, "kotlin.arkbackup"), "arkfile-kotlin-bundle-interop".toByteArray())
        writeCustomMultiChunkInteropBundle(
            File(dir, "kotlin-custom-multi.arkbackup"),
            "arkfile-kotlin-multi-chunk-custom-padded-interop-payload".toByteArray(),
        )
        assertTrue(File(dir, "kotlin.arkbackup").isFile)
        assertTrue(File(dir, "kotlin-custom-multi.arkbackup").isFile)
    }

    private fun write(dir: File, name: String, bytes: ByteArray): File {
        val file = File(dir, name)
        file.writeBytes(bytes)
        return file
    }
}
