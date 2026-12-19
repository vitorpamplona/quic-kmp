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
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AES-GCM AEAD (128- or 256-bit [key]) with the JCA `Cipher` and `SecretKeySpec` cached per
 * direction. Audits 1 + 3 flagged that going through Quartz's AESGCM (which
 * internally calls `Cipher.getInstance("AES/GCM/NoPadding")` per call) is
 * the dominant per-packet cost on the steady-state path. This wrapper
 * builds the Cipher + key spec ONCE; each seal/open does only `Cipher.init`
 * (which is much cheaper than `getInstance`) plus the AEAD math itself.
 *
 * Single-thread per direction: one PacketProtection feeds either the read
 * loop OR the send loop, never both. The class still synchronizes as
 * defence-in-depth: the lock-split refactor in `QuicConnectionDriver`
 * keeps each side single-threaded by design, but a future caller (test
 * harness, key-update path) sharing the instance across coroutines would
 * otherwise corrupt the cached `Cipher` state silently. The JCA `Cipher`
 * itself is documented as not thread-safe.
 *
 * Two independent monitors — [encryptLock] guards the encrypt-side state
 * ([encryptCipher] + [recentEncryptNonces]); [decryptLock] guards
 * [decryptCipher]. The two state groups are disjoint, so seal (send loop)
 * and open (read loop) — which genuinely run on different coroutines —
 * no longer serialize against each other per packet.
 */
class JcaAesGcmAead(
    key: ByteArray,
) : Aead() {
    override val keyLength = key.size
    override val nonceLength = 12
    override val tagLength = 16

    // RFC 9001 §B.1 limits — same as commonMain `Aes128Gcm`, and the same for AES-256-GCM.
    override val confidentialityLimit: Long = 1L shl 23
    override val integrityLimit: Long = 1L shl 52

    private val keySpec = SecretKeySpec(key, "AES")

    // Separate ciphers per direction. JCA's AES-GCM tracks the (key, iv) pair
    // across encrypt calls and rejects IV reuse — even when the IV reuse is
    // legitimate (our Initial-padding rebuild path re-encrypts the same PN).
    // Toggling DECRYPT_MODE between seals is fragile; using two ciphers
    // (one always-ENCRYPT, one always-DECRYPT) avoids the check entirely
    // since the encrypt-side IVs come from monotonic packet numbers and
    // never legitimately repeat OUTSIDE the rebuild edge case.
    //
    // For the rebuild edge case specifically, we fall back to a fresh
    // Cipher.getInstance — slow but rare (once per Initial datagram).
    private val encryptCipher: Cipher = gcmCipher()
    private val decryptCipher: Cipher = gcmCipher()

    // Disjoint monitors so encrypt and decrypt don't serialize against each
    // other. seal-family holds encryptLock; open-family holds decryptLock.
    private val encryptLock = Any()
    private val decryptLock = Any()

    /**
     * The last [NONCE_HISTORY_LIMIT] nonces [encryptCipher] was initialised
     * with. Providers refuse to encrypt again under the (key, nonce) of an
     * earlier init (SunJCE: `Cannot reuse iv for GCM encryption`), but the
     * Initial-padding rebuild (RFC 9000 §14.1) legitimately re-seals the
     * same packet number. A nonce found here is sealed by a fresh Cipher
     * instead. A history rather than only the last nonce, so a rebuild is
     * still recognised after other seals in between; 8 is far more than a
     * rebuild needs (1–2), and cheap to keep. See [initEncrypt].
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

    /**
     * The cipher to seal under [nonce], already initialised for it. Caller
     * holds [encryptLock].
     *
     * The nonce is remembered BEFORE the cached cipher's init, not after a
     * successful seal: providers record (key, nonce) during init, so once
     * init has been attempted any later seal under this nonce (a rebuild, or
     * a retry after this seal throws) must take a fresh Cipher. Remembering
     * a nonce whose seal then fails only sends such a retry down the fresh
     * path, which is where it has to go anyway.
     */
    private fun initEncrypt(nonce: ByteArray): Cipher {
        if (recentEncryptNonces.contains(nonce)) {
            val fresh = gcmCipher()
            fresh.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
            return fresh
        }
        recentEncryptNonces.add(nonce)
        encryptCipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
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
                decryptCipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
                decryptCipher.updateAAD(aad)
                decryptCipher.doFinal(ciphertext)
            } catch (_: GeneralSecurityException) {
                null
            }
        }

    /**
     * JCA-native range overload: `Cipher.updateAAD(byte[], offset, len)`
     * and `Cipher.doFinal(byte[], inputOffset, inputLen)` accept
     * sub-ranges directly, so we skip the two `copyOfRange` calls the
     * default impl would perform. Saves ~2 KB allocation per inbound
     * packet on the audio-rooms hot path (one for `aad`, one for
     * `ciphertext`, both sliced from a packet buffer that the caller
     * already owns).
     */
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
                decryptCipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(128, nonce))
                decryptCipher.updateAAD(aad, aadOffset, aadLength)
                decryptCipher.doFinal(ciphertext, ciphertextOffset, ciphertextLength)
            } catch (_: GeneralSecurityException) {
                null
            }
        }

    /**
     * JCA-native range overload for [seal]. Same nonce-reuse history +
     * fresh-Cipher fallback as the whole-array [seal] path; the only
     * difference is the offset+length pass-through to `updateAAD` /
     * `doFinal`. Saves the slice allocations on the outbound hot path.
     */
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

    /**
     * In-place range [seal]. Same semantics as the parent's [sealInto],
     * but takes the JCA's native `Cipher.doFinal(input, inOff, inLen,
     * output, outOff)` path so ciphertext+tag land directly in
     * [output] with no intermediate allocation. Caller is expected to
     * have sized `output` large enough to hold
     * `plaintextLength + tagLength` bytes starting at `outputOffset`.
     */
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

    private companion object {
        private const val NONCE_HISTORY_LIMIT = 8
    }
}

/** AES-GCM bound to its provider, so each init() skips Android's provider walk (see [BoundCipherFactory]). */
private val gcmFactory =
    BoundCipherFactory("AES/GCM/NoPadding") {
        it.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES"), GCMParameterSpec(128, ByteArray(12)))
    }

private fun gcmCipher(): Cipher = gcmFactory.create()
