package net.arkfile.app.vault

import java.net.URI

fun hostSaveFolderName(serverUrl: String): String {
    val host = try {
        URI(serverUrl.trim()).host?.lowercase()?.trimEnd('.')
    } catch (_: Exception) {
        null
    } ?: return "arkfile-local"
    return when (host) {
        "localhost", "127.0.0.1", "::1", "[::1]" -> "arkfile-local"
        "test.arkfile.net" -> "arkfile-net-test"
        "arkfile.net", "www.arkfile.net" -> "arkfile-net"
        else -> {
            val sanitized = host.replace(Regex("[^a-z0-9]+"), "-").trim('-')
            "arkfile-" + sanitized.ifEmpty { "local" }
        }
    }
}

fun saveFolderSettingName(serverUrl: String): String = "save-folder-" + hostSaveFolderName(serverUrl)
