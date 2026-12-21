package net.arkfile.app.vault

import java.io.File
import java.io.InputStream
import java.io.OutputStream
import net.arkfile.app.crypto.reserveDownloadName
import net.arkfile.app.crypto.safeBasename
import net.arkfile.app.crypto.streamUnlessFailed

data class PickedSource(
    val name: String,
    val length: Long,
    val open: () -> InputStream,
)

interface LocalSink {
    val name: String
    suspend fun write(block: suspend (OutputStream) -> Unit)
    fun discard()
}

interface LocalFolder {
    val label: String
    fun listNames(): List<String>
    fun source(name: String): PickedSource?
    fun listBackupSources(): List<PickedSource>
    fun reserve(filename: String): LocalSink
    fun readText(name: String): String?
    fun writeText(name: String, text: String)
}

fun File.asSource(): PickedSource {
    return PickedSource(name, length()) { inputStream() }
}

fun File.asFolder(): LocalFolder = FileFolder(this)

private class FileFolder(private val directory: File) : LocalFolder {
    override val label: String = directory.name

    override fun listNames(): List<String> {
        return directory.listFiles()?.map { it.name }.orEmpty()
    }

    override fun source(name: String): PickedSource? {
        val file = File(directory, name)
        return if (file.isFile) file.asSource() else null
    }

    override fun listBackupSources(): List<PickedSource> {
        return directory.listFiles()?.filter { file ->
            file.isFile && !java.nio.file.Files.isSymbolicLink(file.toPath()) &&
                (file.name.endsWith(".arkbackup", ignoreCase = true) || hasArkbackupMagic(file))
        }?.sortedBy { it.name }?.map { it.asSource() }.orEmpty()
    }

    override fun reserve(filename: String): LocalSink {
        return FileSink(reserveDownloadName(directory, filename))
    }

    override fun readText(name: String): String? {
        val file = File(directory, name)
        return if (file.isFile) file.readText() else null
    }

    override fun writeText(name: String, text: String) {
        File(directory, name).writeText(text)
    }
}

private class FileSink(private val file: File) : LocalSink {
    override val name: String = file.name

    override suspend fun write(block: suspend (OutputStream) -> Unit) {
        var ok = false
        try {
            file.outputStream().use { out -> block(out) }
            ok = true
        } finally {
            if (!ok && file.exists()) {
                file.delete()
            }
        }
    }

    override fun discard() {
        if (file.exists()) {
            file.delete()
        }
    }
}

internal fun hasArkbackupMagic(source: PickedSource): Boolean {
    return try {
        source.open().use { input ->
            val magic = ByteArray(4)
            input.read(magic) == 4 && magic.toString(Charsets.US_ASCII) == "ARKB"
        }
    } catch (_: Exception) {
        false
    }
}

internal fun hasArkbackupMagic(file: File): Boolean = hasArkbackupMagic(file.asSource())

internal fun uniqueName(taken: Set<String>, filename: String): String {
    val safe = safeBasename(filename)
    val dot = safe.lastIndexOf('.')
    val stem = if (dot > 0) safe.substring(0, dot) else safe
    val ext = if (dot > 0) safe.substring(dot) else ""
    var candidate = safe
    var suffix = 2
    val lower = taken.map { it.lowercase() }.toHashSet()
    while (candidate.lowercase() in lower && suffix < 1000) {
        candidate = "$stem-$suffix$ext"
        suffix += 1
    }
    return candidate
}
