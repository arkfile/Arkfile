package net.arkfile.app

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.chunkCountFor
import net.arkfile.app.crypto.decryptChunk
import net.arkfile.app.crypto.encryptChunk
import net.arkfile.app.crypto.hashDownloadToken
import net.arkfile.app.crypto.newShareId
import net.arkfile.app.crypto.randomBytes
import net.arkfile.app.crypto.safeBasename
import net.arkfile.app.crypto.toBase64
import net.arkfile.app.crypto.totalEncryptedSize
import net.arkfile.app.vault.parseShareTarget

class TransferTest {
    @Test
    fun encryptedSizeMatchesChunkLayout() {
        val chunk = CryptoFloors.chunking.plaintextChunkSizeBytes.toLong()
        val overhead = CryptoFloors.chunking.aes.overheadBytes.toLong()
        assertEquals(1L + overhead, totalEncryptedSize(1L, chunk))
        assertEquals(chunk + overhead, totalEncryptedSize(chunk, chunk))
        assertEquals(chunk + overhead + 1L + overhead, totalEncryptedSize(chunk + 1L, chunk))
        assertEquals(2L, chunkCountFor(chunk + 1L, chunk))
        assertEquals(1L, chunkCountFor(chunk, chunk))
    }

    @Test
    fun chunkRoundTripBindsFileAndIndex() {
        val fek = randomBytes(CryptoFloors.chunking.aes.keySizeBytes)
        val plain = "arkfile-chunk".toByteArray()
        val encrypted = encryptChunk(plain, fek, "file-1", 0, 2)
        assertEquals("arkfile-chunk", decryptChunk(encrypted, fek, "file-1", 0, 2).decodeToString())
        assertTrue(runCatching { decryptChunk(encrypted, fek, "file-1", 1, 2) }.isFailure)
        fek.fill(0)
    }

    @Test
    fun namesAndShareIdsStaySafe() {
        assertEquals("report.pdf", safeBasename("../report.pdf"))
        assertEquals("download", safeBasename("   "))
        val id = newShareId()
        assertTrue(id.length == 43)
        assertTrue(id[0] != '-' && id[0] != '_')
        val token = randomBytes(32)
        val hash = hashDownloadToken(token.toBase64())
        assertTrue(hash.isNotEmpty())
        token.fill(0)
        val target = parseShareTarget("https://other.example/shared/abcDEF", "https://localhost:8443")
        assertEquals("abcDEF", target.id)
        assertTrue(target.hostDiffers)
    }

    @Test
    fun reserveDoesNotReplaceAnExistingFile() {
        val dir = File(System.getProperty("java.io.tmpdir"), "arkfile-reserve-" + System.nanoTime())
        dir.mkdirs()
        File(dir, "notes.txt").writeText("keep")
        val reserved = net.arkfile.app.crypto.reserveDownloadName(dir, "notes.txt")
        assertEquals("notes-2.txt", reserved.name)
        File(dir, "Photo.png").writeText("keep")
        val folded = net.arkfile.app.crypto.reserveDownloadName(dir, "photo.png")
        assertEquals("photo-2.png", folded.name)
        dir.deleteRecursively()
    }

    @Test
    fun hostSaveFoldersFollowTheServer() {
        assertEquals("arkfile-local", net.arkfile.app.vault.hostSaveFolderName("https://localhost:8443"))
        assertEquals("arkfile-local", net.arkfile.app.vault.hostSaveFolderName("https://127.0.0.1:8443"))
        assertEquals("arkfile-net-test", net.arkfile.app.vault.hostSaveFolderName("https://test.arkfile.net"))
        assertEquals("arkfile-net", net.arkfile.app.vault.hostSaveFolderName("https://arkfile.net"))
        assertEquals("arkfile-vault-example", net.arkfile.app.vault.hostSaveFolderName("https://vault.example"))
    }
}
