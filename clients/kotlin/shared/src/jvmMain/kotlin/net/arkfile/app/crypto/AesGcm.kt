package net.arkfile.app.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object AesGcm {
    private const val TAG_BITS = 128

    fun encryptPrefixed(key: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        val nonce = ByteArray(12)
        SecureRandom().nextBytes(nonce)
        val body = encrypt(key, nonce, plaintext, aad)
        return nonce + body
    }

    fun encrypt(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        val cipher = cipher(Cipher.ENCRYPT_MODE, key, nonce, aad)
        return cipher.doFinal(plaintext)
    }

    fun decrypt(key: ByteArray, nonce: ByteArray, ciphertextAndTag: ByteArray, aad: ByteArray?): ByteArray {
        val cipher = cipher(Cipher.DECRYPT_MODE, key, nonce, aad)
        return cipher.doFinal(ciphertextAndTag)
    }

    fun decryptPrefixed(key: ByteArray, nonceAndCiphertext: ByteArray, aad: ByteArray?): ByteArray {
        require(nonceAndCiphertext.size > 12 + 16) { "ciphertext is too short" }
        val nonce = nonceAndCiphertext.copyOfRange(0, 12)
        val body = nonceAndCiphertext.copyOfRange(12, nonceAndCiphertext.size)
        return decrypt(key, nonce, body, aad)
    }

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray?): Cipher {
        require(key.size == 32) { "AES-256 key must be 32 bytes" }
        require(nonce.size == 12) { "AES-GCM nonce must be 12 bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BITS, nonce))
        if (aad != null) {
            cipher.updateAAD(aad)
        }
        return cipher
    }
}
