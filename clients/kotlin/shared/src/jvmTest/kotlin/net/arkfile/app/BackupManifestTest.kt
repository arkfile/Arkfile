package net.arkfile.app

import java.io.File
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

    private fun sampleBundle(fileId: String, payload: ByteArray): ByteArray {
        val json = """{"version":2,"file_id":"$fileId","owner_username":"owner","password_type":"account","size_bytes":${payload.size},"chunk_count":1,"chunk_size_bytes":4}"""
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
        return header + jsonBytes + payload
    }
}
