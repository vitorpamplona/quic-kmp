/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.quic.crypto

import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * ChaCha20-Poly1305 AEAD via the JCA `ChaCha20-Poly1305` cipher
 * (Java 11+ / Android API 28+). Mirrors [JcaAesGcmAead]'s shape: caches
 * the [Cipher] + [SecretKeySpec] across calls and exposes the range
 * overloads ([sealRange] / [openRange] / [sealInto]) that pass
 * offsets straight to the JCA cipher's `doFinal(input, inOff, inLen,
 * output, outOff)` form, eliminating the per-packet slice
 * allocations the pure-Kotlin [ChaCha20Poly1305Aead] requires.
 *
 * Single-thread per direction (one PacketProtection per side, one
 * direction per side). Synchronization is defence-in-depth — a future
 * caller (test harness, key-update path) sharing the instance across
 * coroutines would otherwise corrupt the cached `Cipher` state silently.
 *
 * Two independent monitors — [encryptLock] guards the encrypt-side state
 * ([encryptCipher] + [recentEncryptNonces]); [decryptLock] guards
 * [decryptCipher]. Disjoint state, so seal and open don't serialize
 * against each other per packet.
 */
class JcaChaCha20Poly1305Aead(
    key: ByteArray,
) : Aead() {
    override val keyLength = 32
    override val nonceLength = 12
    override val tagLength = 16

    // RFC 9001 §B.1 limits — same as commonMain `ChaCha20Poly1305Aead`.
    override val confidentialityLimit: Long = (1L shl 62)
    override val integrityLimit: Long = 1L shl 36

    private val keySpec = SecretKeySpec(key, "ChaCha20")
    private val encryptCipher: Cipher = chachaCipher()
    private val decryptCipher: Cipher = chachaCipher()

    // Disjoint monitors so encrypt and decrypt don't serialize against each
    // other. seal-family holds encryptLock; open-family holds decryptLock.
    private val encryptLock = Any()
    private val decryptLock = Any()

    /**
     * The last [NONCE_HISTORY_LIMIT] nonces [encryptCipher] was initialised
     * with. JCA's ChaCha20-Poly1305 (like AES-GCM) refuses to encrypt again
     * under the (key, nonce) of an earlier init, even when the reuse is
     * legitimate (Initial-padding rebuild); a nonce found here is sealed by
     * a fresh Cipher instead. See [JcaAesGcmAead] and [initEncrypt].
     */
    private val recentEncryptNonces = NonceHistory(NONCE_HISTORY_LIMIT)

    override fun seal(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): ByteArray =
        synchronized(encryptLock) {
            val cipher = initEncrypt(nonce)
            cipher.updateAAD(aad)
            cipher.doFinal(plaintext)
        }

    override fun sealRange(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        aadOffset: Int,
        aadLength: Int,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
    ): ByteArray =
        synchronized(encryptLock) {
            val cipher = initEncrypt(nonce)
            cipher.updateAAD(aad, aadOffset, aadLength)
            cipher.doFinal(plaintext, plaintextOffset, plaintextLength)
        }

    override fun sealInto(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        aadOffset: Int,
        aadLength: Int,
        plaintext: ByteArray,
        plaintextOffset: Int,
        plaintextLength: Int,
        output: ByteArray,
        outputOffset: Int,
    ): Int =
        synchronized(encryptLock) {
            val cipher = initEncrypt(nonce)
            cipher.updateAAD(aad, aadOffset, aadLength)
            cipher.doFinal(plaintext, plaintextOffset, plaintextLength, output, outputOffset)
        }

    /**
     * The cipher to seal under [nonce], already initialised for it. Caller
     * holds [encryptLock]. The nonce is remembered before the cached
     * cipher's init, because the provider records (key, nonce) during init:
     * a retry after a failed seal must take a fresh Cipher too.
     */
    private fun initEncrypt(nonce: ByteArray): Cipher {
        if (recentEncryptNonces.contains(nonce)) {
            val fresh = chachaCipher()
            fresh.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(nonce))
            return fresh
        }
        recentEncryptNonces.add(nonce)
        encryptCipher.init(Cipher.ENCRYPT_MODE, keySpec, IvParameterSpec(nonce))
        return encryptCipher
    }

    override fun open(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray? =
        synchronized(decryptLock) {
            try {
                decryptCipher.init(Cipher.DECRYPT_MODE, keySpec, IvParameterSpec(nonce))
                decryptCipher.updateAAD(aad)
                decryptCipher.doFinal(ciphertext)
            } catch (_: GeneralSecurityException) {
                null
            }
        }

    override fun openRange(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        aadOffset: Int,
        aadLength: Int,
        ciphertext: ByteArray,
        ciphertextOffset: Int,
        ciphertextLength: Int,
    ): ByteArray? =
        synchronized(decryptLock) {
            try {
                decryptCipher.init(Cipher.DECRYPT_MODE, keySpec, IvParameterSpec(nonce))
                decryptCipher.updateAAD(aad, aadOffset, aadLength)
                decryptCipher.doFinal(ciphertext, ciphertextOffset, ciphertextLength)
            } catch (_: GeneralSecurityException) {
                null
            }
        }

    private companion object {
        private const val NONCE_HISTORY_LIMIT = 8
    }
}

/** ChaCha20-Poly1305 bound to its provider (see [BoundCipherFactory]). */
private val chachaFactory =
    BoundCipherFactory("ChaCha20-Poly1305") {
        it.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(32), "ChaCha20"), IvParameterSpec(ByteArray(12)))
    }

private fun chachaCipher(): Cipher = chachaFactory.create()
