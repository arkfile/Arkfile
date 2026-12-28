package net.arkfile.app.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object AesGcm {
    fun encryptPrefixed(key: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        val nonce = ByteArray(CryptoFloors.chunking.aes.nonceSizeBytes)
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
        val aes = CryptoFloors.chunking.aes
        require(nonceAndCiphertext.size >= aes.overheadBytes) { "ciphertext is too short" }
        val nonce = nonceAndCiphertext.copyOfRange(0, aes.nonceSizeBytes)
        val body = nonceAndCiphertext.copyOfRange(aes.nonceSizeBytes, nonceAndCiphertext.size)
        return decrypt(key, nonce, body, aad)
    }

    private fun cipher(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray?): Cipher {
        val aes = CryptoFloors.chunking.aes
        require(key.size == aes.keySizeBytes) { "AES key must be ${aes.keySizeBytes} bytes" }
        require(nonce.size == aes.nonceSizeBytes) { "AES-GCM nonce must be ${aes.nonceSizeBytes} bytes" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(aes.tagBits, nonce))
        if (aad != null) {
            cipher.updateAAD(aad)
        }
        return cipher
    }
}
