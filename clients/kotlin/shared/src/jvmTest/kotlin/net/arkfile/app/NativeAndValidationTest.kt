package net.arkfile.app

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.EdECPublicKey
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import net.arkfile.app.crypto.ArkfileNative
import net.arkfile.app.crypto.CryptoFloors
import net.arkfile.app.crypto.NativeLengths
import net.arkfile.app.crypto.validateAccountPassword
import net.arkfile.app.crypto.validatePassword
import net.arkfile.app.crypto.validateUsername
import net.arkfile.app.http.ArkfileHttp

class NativeConstantsTest {
    @Test
    fun constantsMatchHeaders() {
        val values = ArkfileNative.constants()
        assertEquals(17, values.size)
        assertEquals(NativeLengths.USER_RECORD, values[0])
        assertEquals(NativeLengths.SHARED_SECRET, values[1])
        assertEquals(NativeLengths.EXPORT_KEY, values[2])
        assertEquals(NativeLengths.AUTH_U, values[3])
        assertEquals(NativeLengths.REGISTRATION_RECORD, values[4])
        assertEquals(NativeLengths.USER_SESSION_PUBLIC, values[5])
        assertEquals(NativeLengths.USER_SESSION_SECRET, values[6])
        assertEquals(NativeLengths.SERVER_SESSION, values[7])
        assertEquals(NativeLengths.REGISTER_USER_SEC, values[8])
        assertEquals(NativeLengths.REGISTER_REQUEST, values[9])
        assertEquals(NativeLengths.REGISTER_PUBLIC, values[10])
        assertEquals(NativeLengths.REGISTER_SECRET, values[11])
        assertEquals(NativeLengths.SERVER_PRIVATE_KEY, values[12])
        assertEquals(NativeLengths.ED25519_SIGNATURE, values[13])
        assertEquals(NativeLengths.ED25519_PUBLIC_KEY, values[14])
        assertEquals(NativeLengths.ARGON2_SALT, values[15])
        assertEquals(NativeLengths.ARGON2_OUT, values[16])
    }
}

class NativeBoundaryTest {
    @Test
    fun malformedInputsFailClosed() {
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.argon2idHashRaw(ByteArray(0), ByteArray(32), 1, 8, 1, 32)
        }
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.argon2idHashRaw("password".toByteArray(), ByteArray(16), 1, 8, 1, 32)
        }
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.argon2idHashRaw("password".toByteArray(), ByteArray(32), 1, 8, 1, 16)
        }
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.opaqueCreateCredentialRequest(ByteArray(0))
        }
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.opaqueRecoverCredentials(ByteArray(10), ByteArray(10), "user".toByteArray(), "localhost".toByteArray())
        }
        val mutated = ByteArray(NativeLengths.USER_SESSION_SECRET + 4)
        ByteBuffer.wrap(mutated, NativeLengths.USER_SESSION_SECRET - 2, 2)
            .order(ByteOrder.nativeOrder())
            .putShort(9999)
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.opaqueRecoverCredentials(
                ByteArray(NativeLengths.SERVER_SESSION),
                mutated,
                "user".toByteArray(),
                "localhost".toByteArray(),
            )
        }
        val zeroed = ByteArray(NativeLengths.REGISTER_USER_SEC + 4)
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.opaqueFinalizeRegistration(
                zeroed,
                ByteArray(NativeLengths.REGISTER_PUBLIC),
                "user".toByteArray(),
                "localhost".toByteArray(),
            )
        }
        assertFailsWith<IllegalArgumentException> {
            ArkfileNative.ed25519VerifyDetached(ByteArray(63), "msg".toByteArray(), ByteArray(32))
        }
        assertFalse(
            ArkfileNative.ed25519VerifyDetached(ByteArray(64), "msg".toByteArray(), ByteArray(32)),
        )
    }

    @Test
    fun validNativeOpaqueAndArgon2PathsExecuteCleanly() {
        val password = "Sanitizer-Password-2026!".toByteArray()
        val salt = ByteArray(NativeLengths.ARGON2_SALT) { 0x2a }
        val derived = ArkfileNative.argon2idHashRaw(password, salt, 1, 1024, 1, NativeLengths.ARGON2_OUT)
        assertEquals(NativeLengths.ARGON2_OUT, derived.size)

        val regPair = ArkfileNative.opaqueCreateRegistrationRequest(password)
        assertEquals(2, regPair.size)
        assertEquals(NativeLengths.REGISTER_USER_SEC + password.size, regPair[0].size)
        assertEquals(NativeLengths.REGISTER_REQUEST, regPair[1].size)
        net.arkfile.app.crypto.validateEmbeddedPasswordBlob(regPair[0], NativeLengths.REGISTER_USER_SEC)

        val credPair = ArkfileNative.opaqueCreateCredentialRequest(password)
        assertEquals(2, credPair.size)
        assertEquals(NativeLengths.USER_SESSION_SECRET + password.size, credPair[0].size)
        assertEquals(NativeLengths.USER_SESSION_PUBLIC, credPair[1].size)
        net.arkfile.app.crypto.validateEmbeddedPasswordBlob(credPair[0], NativeLengths.USER_SESSION_SECRET)

        password.fill(0)
        derived.fill(0)
        regPair[0].fill(0)
        credPair[0].fill(0)
    }

    @Test
    fun ed25519AgreesWithJvm() {
        val keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val message = "arkfile-ed25519".toByteArray()
        val signer = Signature.getInstance("Ed25519")
        signer.initSign(keys.private)
        signer.update(message)
        val signature = signer.sign()
        val publicKey = rawEd25519Public(keys.public as EdECPublicKey)
        assertTrue(ArkfileNative.ed25519VerifyDetached(signature, message, publicKey))
        signature[0] = (signature[0].toInt() xor 0x01).toByte()
        assertFalse(ArkfileNative.ed25519VerifyDetached(signature, message, publicKey))
    }

    private fun rawEd25519Public(key: EdECPublicKey): ByteArray {
        var y = key.point.y.toByteArray()
        if (y.size == 33 && y[0] == 0.toByte()) {
            y = y.copyOfRange(1, 33)
        }
        val out = ByteArray(32)
        for (i in y.indices) {
            out[i] = y[y.size - 1 - i]
        }
        if (key.point.isXOdd) {
            out[31] = (out[31].toInt() or 0x80).toByte()
        }
        return out
    }
}

class ValidationTest {
    @Test
    fun passwordsAndUsernamesFollowTheGoRules() {
        val weak = validateAccountPassword("short")
        assertTrue(!weak.meetsRequirement)
        val strong = validateAccountPassword("correct horse battery")
        assertTrue(strong.meetsRequirement)
        val rules = CryptoFloors.passwords
        val satisfied = validatePassword("Abcdefghijklmno1!!!!", rules.minSharePasswordLength, rules.maxPasswordLength, rules.minCharacterClassesRequired, rules.specialCharacters)
        assertTrue(satisfied.meetsRequirement)
        assertEquals(null, validateUsername("devtestuser55"))
        assertTrue(validateUsername("short") != null)
        assertTrue(validateUsername(".devtestuser") != null)
        assertTrue(validateUsername("devtest..user") != null)
    }

    @Test
    fun floorsRejectDowngradesAndWidenedSpecials() {
        val clamped = CryptoFloors.resolveArgon2(
            net.arkfile.app.crypto.Argon2Params(1, 1, 1, 16, CryptoFloors.argon2.variant),
        )
        assertEquals(CryptoFloors.argon2.memoryCostKiB, clamped.memoryCostKiB)
        assertEquals(CryptoFloors.argon2.timeCost, clamped.timeCost)
        assertEquals(CryptoFloors.passwords.specialCharacters, CryptoFloors.resolveSpecialCharacters("abc"))
        assertEquals("!@", CryptoFloors.resolveSpecialCharacters("!@"))
    }

    @Test
    fun loopbackIsOnlyLiteral() {
        assertTrue(ArkfileHttp.isLoopback("localhost"))
        assertTrue(ArkfileHttp.isLoopback("127.0.0.1"))
        assertTrue(ArkfileHttp.isLoopback("::1"))
        assertFalse(ArkfileHttp.isLoopback("localhost.evil.example"))
        assertFalse(ArkfileHttp.isLoopback("arkfile.net"))
        assertEquals("https://arkfile.example/pay", ArkfileHttp.browserHttpsUrl("https://arkfile.example/pay"))
        assertFailsWith<IllegalArgumentException> { ArkfileHttp.browserHttpsUrl("file:///etc/passwd") }
        assertFailsWith<IllegalArgumentException> { ArkfileHttp.browserHttpsUrl("http://arkfile.example") }
    }
}
