package net.arkfile.app.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

object AesGcm {
    private val random = SecureRandom()

    fun encryptPrefixed(key: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray {
        return encryptPrefixed(key, plaintext, 0, plaintext.size, aad)
    }

    fun encryptPrefixed(
        key: ByteArray,
        plaintext: ByteArray,
        offset: Int,
        length: Int,
        aad: ByteArray?,
    ): ByteArray {
        val aes = CryptoFloors.chunking.aes
        require(offset >= 0 && length >= 0 && offset + length <= plaintext.size) { "invalid plaintext slice" }
        val out = ByteArray(aes.nonceSizeBytes + length + aes.tagSizeBytes)
        val nonce = ByteArray(aes.nonceSizeBytes)
        random.nextBytes(nonce)
        nonce.copyInto(out, destinationOffset = 0)
        val cipher = cipher(Cipher.ENCRYPT_MODE, key, nonce, aad)
        val written = cipher.doFinal(plaintext, offset, length, out, aes.nonceSizeBytes)
        require(written == length + aes.tagSizeBytes) { "unexpected AES-GCM output length" }
        return out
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
        return decryptPrefixed(key, nonceAndCiphertext, nonceAndCiphertext.size, aad)
    }

    fun decryptPrefixed(
        key: ByteArray,
        nonceAndCiphertext: ByteArray,
        length: Int,
        aad: ByteArray?,
    ): ByteArray {
        val aes = CryptoFloors.chunking.aes
        require(length in aes.overheadBytes..nonceAndCiphertext.size) { "ciphertext is too short" }
        val nonce = nonceAndCiphertext.copyOfRange(0, aes.nonceSizeBytes)
        val cipher = cipher(Cipher.DECRYPT_MODE, key, nonce, aad)
        return cipher.doFinal(nonceAndCiphertext, aes.nonceSizeBytes, length - aes.nonceSizeBytes)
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
