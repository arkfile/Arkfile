package net.arkfile.app

import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import net.arkfile.app.vault.MANIFEST_NAME
import net.arkfile.app.vault.checkBackupManifest
import net.arkfile.app.vault.createBackupManifest
import net.arkfile.app.vault.readBundleHead

class BackupManifestTest {
    @Test
    fun manifestMatchesAFolderUntilABundleChanges() {
        val dir = File.createTempFile("arkfile-manifest", "").apply {
            delete()
            mkdirs()
        }
        val bundle = File(dir, "one.arkbackup")
        bundle.writeBytes(sampleBundle("file-1", byteArrayOf(1, 2, 3, 4)))
        assertEquals("file-1", readBundleHead(bundle).fileId)
        assertTrue(createBackupManifest(dir).isEmpty())
        assertTrue(checkBackupManifest(dir).isEmpty())
        bundle.writeBytes(byteArrayOf(9, 9, 9, 9))
        val problems = checkBackupManifest(dir)
        assertTrue(problems.any { it.reason == "changed_bundle" })
        File(dir, MANIFEST_NAME).delete()
        val refused = createBackupManifest(dir)
        assertTrue(refused.any { it.reason == "malformed_bundle" })
        assertTrue(!File(dir, MANIFEST_NAME).exists())
        dir.deleteRecursively()
    }

    @Test
    fun incompleteHeaderIsRejected() {
        val dir = File.createTempFile("arkfile-manifest-bad", "").apply {
            delete()
            mkdirs()
        }
        val bundle = File(dir, "bad.arkbackup")
        val json = """{"version":2,"file_id":"file-1","size_bytes":4,"chunk_count":1}"""
        val jsonBytes = json.toByteArray(Charsets.UTF_8)
        val header = ByteArray(10)
        header[0] = 'A'.code.toByte()
        header[1] = 'R'.code.toByte()
        header[2] = 'K'.code.toByte()
        header[3] = 'B'.code.toByte()
        header[5] = 2
        header[9] = jsonBytes.size.toByte()
        bundle.writeBytes(header + jsonBytes + byteArrayOf(1, 2, 3, 4))
        assertTrue(runCatching { readBundleHead(bundle) }.isFailure)
        dir.deleteRecursively()
    }

    private fun sampleBundle(fileId: String, payload: ByteArray): ByteArray {
        val salt = ByteArray(32) { 7 }
        val envelopeHeader = ByteArray(35)
        envelopeHeader[0] = 2
        envelopeHeader[1] = 1
        envelopeHeader[2] = 1
        salt.copyInto(envelopeHeader, 3)
        val envelope = envelopeHeader + ByteArray(12) + ByteArray(32) + ByteArray(16)
        val b64 = Base64.getEncoder()
        val json = buildString {
            append("""{"version":2,"file_id":"$fileId","owner_username":"ownername01","password_type":"account",""")
            append(""""account_kdf_salt":"${b64.encodeToString(salt)}","account_kdf_profile":1,""")
            append(""""encrypted_fek":"${b64.encodeToString(envelope)}",""")
            append(""""encrypted_filename":"${b64.encodeToString(ByteArray(16) { 3 })}","filename_nonce":"${b64.encodeToString(ByteArray(12) { 4 })}",""")
            append(""""encrypted_sha256sum":"${b64.encodeToString(ByteArray(16) { 5 })}","sha256sum_nonce":"${b64.encodeToString(ByteArray(12) { 6 })}",""")
            append(""""size_bytes":32,"chunk_count":1,"chunk_size_bytes":4}""")
        }
        val jsonBytes = json.toByteArray(Charsets.UTF_8)
        val header = ByteArray(10)
        header[0] = 'A'.code.toByte()
        header[1] = 'R'.code.toByte()
        header[2] = 'K'.code.toByte()
        header[3] = 'B'.code.toByte()
        header[4] = 0
        header[5] = 2
        val length = jsonBytes.size
        header[6] = (length shr 24).toByte()
        header[7] = (length shr 16).toByte()
        header[8] = (length shr 8).toByte()
        header[9] = length.toByte()
        val body = if (payload.size == 32) payload else ByteArray(32) { payload.firstOrNull() ?: 1 }
        return header + jsonBytes + body
    }
}
