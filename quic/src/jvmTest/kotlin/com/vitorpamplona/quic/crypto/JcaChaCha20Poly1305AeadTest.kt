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

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFails

class JcaChaCha20Poly1305AeadTest {
    private val key = ByteArray(32) { it.toByte() }
    private val nonce0 = ByteArray(12) { it.toByte() }
    private val nonce1 = ByteArray(12) { (it + 1).toByte() }
    private val aad = byteArrayOf(0xAA.toByte(), 0xBB.toByte())

    @Test
    fun seal_then_open_returns_original_plaintext() {
        val aead = JcaChaCha20Poly1305Aead(key)
        val plaintext = "hello aead".encodeToByteArray()
        assertContentEquals(plaintext, aead.open(key, nonce0, aad, aead.seal(key, nonce0, aad, plaintext)))
    }

    @Test
    fun resealing_the_same_nonce_takes_the_fresh_cipher_path() {
        val aead = JcaChaCha20Poly1305Aead(key)
        val plaintext = "rebuild".encodeToByteArray()
        aead.seal(key, nonce0, aad, plaintext)
        val again = aead.seal(key, nonce0, aad, plaintext)
        assertContentEquals(plaintext, aead.open(key, nonce0, aad, again))
    }

    @Test
    fun nonce_history_survives_a_reused_nonce_buffer() {
        // See JcaAesGcmAeadTest: the history must hold the nonces, not the caller's scratch array.
        val aead = JcaChaCha20Poly1305Aead(key)
        val plaintext = "scratch".encodeToByteArray()
        val scratch = nonce0.copyOf()
        aead.seal(key, scratch, aad, plaintext)
        nonce1.copyInto(scratch)
        aead.seal(key, scratch, aad, plaintext)

        val again = aead.seal(key, nonce0.copyOf(), aad, plaintext)
        assertContentEquals(plaintext, aead.open(key, nonce0, aad, again))
    }

    @Test
    fun a_retry_after_a_failed_seal_takes_a_fresh_cipher() {
        // The provider records (key, nonce) at init, so a seal that fails after init (here: an
        // output buffer too short) must still route a retry of that nonce to a fresh Cipher.
        val aead = JcaChaCha20Poly1305Aead(key)
        val plaintext = ByteArray(100) { 4 }
        val out = ByteArray(plaintext.size + 16)
        assertFails { aead.sealInto(key, nonce0, aad, 0, aad.size, plaintext, 0, plaintext.size, ByteArray(50), 0) }
        aead.sealInto(key, nonce0, aad, 0, aad.size, plaintext, 0, plaintext.size, out, 0)
        assertContentEquals(plaintext, aead.open(key, nonce0, aad, out))

        assertFails { aead.sealInto(key, nonce1, aad, 0, aad.size, plaintext, 0, plaintext.size, ByteArray(50), 0) }
        val again = aead.sealRange(key, nonce1, aad, 0, aad.size, plaintext, 0, plaintext.size)
        assertContentEquals(plaintext, aead.open(key, nonce1, aad, again))
    }

    @Test
    fun sealInto_with_one_scratch_nonce_reseals_an_earlier_packet() {
        // The writer's shape: one scratch nonce for every packet, then a rebuild of an earlier
        // packet number from a different array.
        val aead = JcaChaCha20Poly1305Aead(key)
        val plaintext = ByteArray(64) { 5 }
        val out = ByteArray(plaintext.size + 16)
        val scratch = ByteArray(12)
        for (pn in 0 until 5) {
            nonce0.copyInto(scratch)
            scratch[11] = (scratch[11].toInt() xor pn).toByte()
            aead.sealInto(key, scratch, aad, 0, aad.size, plaintext, 0, plaintext.size, out, 0)
        }
        val pn2 = nonce0.copyOf().also { it[11] = (it[11].toInt() xor 2).toByte() }
        aead.sealInto(key, pn2, aad, 0, aad.size, plaintext, 0, plaintext.size, out, 0)
        assertContentEquals(plaintext, aead.open(key, pn2, aad, out))
    }
}
