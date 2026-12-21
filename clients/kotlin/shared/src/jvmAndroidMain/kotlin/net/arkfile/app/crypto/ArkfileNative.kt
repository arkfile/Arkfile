package net.arkfile.app.crypto

import java.io.File

internal fun bundledOrDevLibrary(fileName: String, property: String, envName: String, devPath: String): File {
    val configured = System.getProperty(property) ?: System.getenv(envName)
    if (!configured.isNullOrBlank()) {
        val chosen = File(configured)
        if (chosen.isFile) {
            return chosen
        }
    }
    val resources = System.getProperty("compose.application.resources.dir")
    if (!resources.isNullOrBlank()) {
        val bundled = File(resources, fileName)
        if (bundled.isFile) {
            return bundled
        }
    }
    return File(devPath)
}

object NativeLengths {
    const val USER_RECORD = 256
    const val SHARED_SECRET = 64
    const val EXPORT_KEY = 64
    const val AUTH_U = 64
    const val REGISTRATION_RECORD = 192
    const val USER_SESSION_PUBLIC = 96
    const val USER_SESSION_SECRET = 226
    const val SERVER_SESSION = 320
    const val REGISTER_USER_SEC = 34
    const val REGISTER_REQUEST = 32
    const val REGISTER_PUBLIC = 64
    const val REGISTER_SECRET = 64
    const val SERVER_PRIVATE_KEY = 32
    const val ED25519_SIGNATURE = 64
    const val ED25519_PUBLIC_KEY = 32
    const val ARGON2_SALT = 32
    const val ARGON2_OUT = 32
    const val MAX_OPAQUE_TEXT = 65535
}

object ArkfileNative {
    private var loaded = false

    fun ensureLoaded() {
        synchronized(this) {
            if (loaded) {
                return
            }
            if (System.getProperty("arkfile.android") == "true") {
                System.loadLibrary("arkfile_native")
            } else {
                val file = bundledOrDevLibrary(
                    "libarkfile_native.so",
                    "arkfile.native.path",
                    "ARKFILE_NATIVE_PATH",
                    defaultNativePath(),
                )
                if (!file.isFile) {
                    throw NativeCryptoException("Native library not found at ${file.absolutePath}")
                }
                System.load(file.absolutePath)
            }
            loaded = true
        }
    }

    fun defaultNativePath(): String {
        val root = System.getenv("ARKFILE_KOTLIN_BUILD_DIR") ?: "/tmp/arkfile-kotlin-build"
        return "$root/native/linux-x86_64/libarkfile_native.so"
    }

    fun constants(): IntArray {
        ensureLoaded()
        return nativeConstants()
    }

    fun argon2idHashRaw(
        password: ByteArray,
        salt: ByteArray,
        tCost: Int,
        mCostKiB: Int,
        parallelism: Int,
        outLen: Int,
    ): ByteArray {
        ensureLoaded()
        return nativeArgon2idHashRaw(password, salt, tCost, mCostKiB, parallelism, outLen)
    }

    fun opaqueCreateRegistrationRequest(password: ByteArray): Array<ByteArray> {
        ensureLoaded()
        return nativeOpaqueCreateRegistrationRequest(password)
    }

    fun opaqueFinalizeRegistration(
        usrCtx: ByteArray,
        rpub: ByteArray,
        username: ByteArray,
        serverId: ByteArray,
    ): ByteArray {
        ensureLoaded()
        return nativeOpaqueFinalizeRegistration(usrCtx, rpub, username, serverId)
    }

    fun opaqueCreateCredentialRequest(password: ByteArray): Array<ByteArray> {
        ensureLoaded()
        return nativeOpaqueCreateCredentialRequest(password)
    }

    fun opaqueRecoverCredentials(
        response: ByteArray,
        sec: ByteArray,
        username: ByteArray,
        serverId: ByteArray,
    ): Array<ByteArray> {
        ensureLoaded()
        return nativeOpaqueRecoverCredentials(response, sec, username, serverId)
    }

    fun ed25519VerifyDetached(signature: ByteArray, message: ByteArray, publicKey: ByteArray): Boolean {
        ensureLoaded()
        return nativeEd25519VerifyDetached(signature, message, publicKey)
    }

    @JvmStatic
    private external fun nativeConstants(): IntArray

    @JvmStatic
    private external fun nativeArgon2idHashRaw(
        password: ByteArray,
        salt: ByteArray,
        tCost: Int,
        mCostKiB: Int,
        parallelism: Int,
        outLen: Int,
    ): ByteArray

    @JvmStatic
    private external fun nativeOpaqueCreateRegistrationRequest(password: ByteArray): Array<ByteArray>

    @JvmStatic
    private external fun nativeOpaqueFinalizeRegistration(
        usrCtx: ByteArray,
        rpub: ByteArray,
        username: ByteArray,
        serverId: ByteArray,
    ): ByteArray

    @JvmStatic
    private external fun nativeOpaqueCreateCredentialRequest(password: ByteArray): Array<ByteArray>

    @JvmStatic
    private external fun nativeOpaqueRecoverCredentials(
        response: ByteArray,
        sec: ByteArray,
        username: ByteArray,
        serverId: ByteArray,
    ): Array<ByteArray>

    @JvmStatic
    private external fun nativeEd25519VerifyDetached(
        signature: ByteArray,
        message: ByteArray,
        publicKey: ByteArray,
    ): Boolean
}
