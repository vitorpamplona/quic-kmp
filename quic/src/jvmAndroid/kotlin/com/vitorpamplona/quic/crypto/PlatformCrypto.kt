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

import com.vitorpamplona.crypto.chacha.ChaCha20Core
import java.security.Provider
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/**
 * Makes Ciphers bound to the provider that [probeInit] selects on a throwaway init.
 *
 * `Cipher.getInstance(transformation)` defers choosing a provider until init(). OpenJDK chooses
 * once, on the first init(), and keeps that provider. Android's Cipher chooses again on every
 * init() with a key (`Cipher.chooseProvider` / `tryCombinations`, walking the installed providers),
 * which on a per-packet init() is measurable: ~4% of a core in a voice call on a Pixel 7a. A Cipher
 * from `getInstance(transformation, provider)` only considers that provider. On desktop JVMs this
 * changes nothing. (A Cipher built around a fixed CipherSpi would skip even that, but Conscrypt's
 * CipherSpis misbehave or crash outside their own Cipher, so don't.)
 *
 * The probe runs once per factory, on the first [create], not once per Cipher: every AEAD key
 * (each connection, each key update) and every nonce-rebuild Cipher would otherwise pay a second
 * `getInstance` and a throwaway init. A provider installed after that first call is not picked
 * up; apps install theirs (e.g. Conscrypt) at startup, before any QUIC traffic. A probe that
 * throws (say NoSuchAlgorithmException) is not cached, so callers keep seeing that exception.
 */
internal class BoundCipherFactory(
    private val transformation: String,
    probeInit: (Cipher) -> Unit,
) {
    private val provider: Provider by lazy {
        Cipher.getInstance(transformation).also(probeInit).provider
    }

    fun create(): Cipher = Cipher.getInstance(transformation, provider)
}

private val aesEcbFactory =
    BoundCipherFactory("AES/ECB/NoPadding") { it.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES")) }

/**
 * One thread's header-protection cipher: bound to its provider ([BoundCipherFactory]) and keyed
 * only when the key changes. ECB has no IV, so a cipher keyed once encrypts any number of blocks.
 * The key differs between encryption levels, between the send and receive directions, and between
 * connections sharing a thread (header-protection keys are never updated, RFC 9001 §6); comparing
 * the key bytes catches that for far less than init().
 *
 * The remembered key lives in one reused buffer, so a re-key overwrites it instead of allocating
 * another copy. [keySet] is cleared before init() and whenever an encryption throws, and set only
 * after init() succeeds: after any failure the next call re-keys, which resets the cipher, instead
 * of trusting one left in a provider-defined state (Conscrypt's source suggests it skips its
 * reset when a doFinal fails).
 */
private class EcbState {
    val cipher: Cipher = aesEcbFactory.create()
    private var key = ByteArray(16)
    private var keySet = false

    private fun keyed(k: ByteArray): Cipher {
        if (!keySet || !key.contentEquals(k)) {
            keySet = false
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(k, "AES"))
            if (key.size == k.size) k.copyInto(key) else key = k.copyOf()
            keySet = true
        }
        return cipher
    }

    fun encrypt(
        k: ByteArray,
        block: ByteArray,
    ): ByteArray =
        try {
            keyed(k).doFinal(block)
        } catch (t: Throwable) {
            keySet = false
            throw t
        }

    fun encryptInto(
        k: ByteArray,
        src: ByteArray,
        srcOffset: Int,
        dst: ByteArray,
        dstOffset: Int,
    ) {
        try {
            keyed(k).doFinal(src, srcOffset, 16, dst, dstOffset)
        } catch (t: Throwable) {
            keySet = false
            throw t
        }
    }
}

/**
 * One-block AES-ECB encryption via JCA. Used only by QUIC header protection
 * (one block per packet). The `Cipher` instance is cached per-thread so the
 * read/send loops avoid `Cipher.getInstance(...)` provider lookup on every
 * packet — which is the dominant cost for a 16-byte one-shot AEAD-less call.
 *
 * `ThreadLocal` is safe here because every call encrypts under the key it is
 * given: [EcbState] re-keys whenever the key differs from the one the
 * thread's cipher holds, so a coroutine that hops dispatchers between calls
 * just lands on whichever thread's cached `Cipher` it ends up on.
 */
private val aesEcbCipher: ThreadLocal<EcbState> = ThreadLocal.withInitial { EcbState() }

actual val PlatformAesOneBlock: AesOneBlockEncrypt =
    object : AesOneBlockEncrypt {
        override fun encrypt(
            key: ByteArray,
            block: ByteArray,
        ): ByteArray {
            // .get() is non-null because withInitial supplies a Cipher, but
            // Kotlin sees the Java return type as platform-nullable.
            return aesEcbCipher.get()!!.encrypt(key, block)
        }

        override fun encryptInto(
            key: ByteArray,
            src: ByteArray,
            srcOffset: Int,
            dst: ByteArray,
            dstOffset: Int,
        ) {
            // JCA's range-overload writes directly into [dst] starting at
            // [dstOffset] — skips both the [block] copyOfRange the caller
            // would have done AND the freshly-allocated 16-byte ciphertext
            // the no-offset doFinal returns. Per-packet HP cost on the hot
            // path drops from two 16-byte ByteArrays to zero.
            aesEcbCipher.get()!!.encryptInto(key, src, srcOffset, dst, dstOffset)
        }
    }

/**
 * ChaCha20 block encryption (RFC 8439 IETF variant) for header protection.
 * Reuses Quartz's pure-Kotlin ChaCha20Core.chaCha20Xor.
 */
actual val PlatformChaCha20Block: ChaCha20BlockEncrypt =
    ChaCha20BlockEncrypt { key, nonce, counter, plaintext ->
        ChaCha20Core.chaCha20Xor(plaintext, key, nonce, counter)
    }

actual fun bestAes128GcmAead(key: ByteArray): Aead = JcaAesGcmAead(key)

actual fun bestAes256GcmAead(key: ByteArray): Aead = JcaAesGcmAead(key)

/**
 * Try the JCA `ChaCha20-Poly1305` cipher first (Java 11+ /
 * Android API 28+) — gives us range-overload + offset-based doFinal,
 * which lets [com.vitorpamplona.quic.packet.LongHeaderPacket.build]
 * and [com.vitorpamplona.quic.packet.ShortHeaderPacket.build] write
 * ciphertext+tag in-place without intermediate allocations on the
 * outbound hot path.
 *
 * Falls back to the pure-Kotlin [ChaCha20Poly1305Aead] singleton if
 * the JCA provider doesn't ship the algorithm — older Android
 * versions, headless containers without the standard provider set,
 * GraalVM native-image unsubsetted, etc. The fallback is correct
 * (same algorithm) but slower and skips the range overloads.
 */
actual fun bestChaCha20Poly1305Aead(key: ByteArray): Aead =
    try {
        JcaChaCha20Poly1305Aead(key)
    } catch (_: java.security.NoSuchAlgorithmException) {
        ChaCha20Poly1305Aead
    }
