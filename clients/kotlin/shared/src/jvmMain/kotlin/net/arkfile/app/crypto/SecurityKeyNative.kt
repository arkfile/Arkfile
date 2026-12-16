package net.arkfile.app.crypto

import java.io.File

object SecurityKeyNative {
    const val OPT_OMIT = 0
    const val OPT_FALSE = 1
    const val OPT_TRUE = 2

    private var loaded = false

    fun ensureLoaded() {
        synchronized(this) {
            if (loaded) {
                return
            }
            val configured = System.getProperty("arkfile.fido.path")
                ?: System.getenv("ARKFILE_FIDO_PATH")
            val path = configured ?: defaultPath()
            val file = File(path)
            if (!file.isFile) {
                throw IllegalStateException("Security key library not found at ${file.absolutePath}")
            }
            System.load(file.absolutePath)
            loaded = true
        }
    }

    fun defaultPath(): String {
        val root = System.getenv("ARKFILE_KOTLIN_BUILD_DIR") ?: "/tmp/arkfile-kotlin-build"
        return "$root/native/linux-x86_64/libarkfile_fido.so"
    }

    fun listDevices(): Array<String> {
        ensureLoaded()
        return nativeListDevices()
    }

    fun makeCredential(
        devicePath: String,
        clientDataHash: ByteArray,
        rpId: String,
        rpName: String,
        userId: ByteArray,
        userName: String,
        userDisplayName: String,
        residentKey: Int,
        userVerification: Int,
    ): Array<ByteArray> {
        ensureLoaded()
        return nativeMakeCredential(
            devicePath,
            clientDataHash,
            rpId,
            rpName,
            userId,
            userName,
            userDisplayName,
            residentKey,
            userVerification,
        )
    }

    fun getAssertion(
        devicePath: String,
        clientDataHash: ByteArray,
        rpId: String,
        allowCredentialIds: Array<ByteArray>,
        userVerification: Int,
    ): Array<ByteArray> {
        ensureLoaded()
        return nativeGetAssertion(devicePath, clientDataHash, rpId, allowCredentialIds, userVerification)
    }

    @JvmStatic
    private external fun nativeListDevices(): Array<String>

    @JvmStatic
    private external fun nativeMakeCredential(
        devicePath: String,
        clientDataHash: ByteArray,
        rpId: String,
        rpName: String,
        userId: ByteArray,
        userName: String,
        userDisplayName: String,
        residentKey: Int,
        userVerification: Int,
    ): Array<ByteArray>

    @JvmStatic
    private external fun nativeGetAssertion(
        devicePath: String,
        clientDataHash: ByteArray,
        rpId: String,
        allowCredentialIds: Array<ByteArray>,
        userVerification: Int,
    ): Array<ByteArray>
}
