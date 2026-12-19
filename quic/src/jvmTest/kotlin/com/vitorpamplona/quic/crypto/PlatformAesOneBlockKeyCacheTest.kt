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

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertFails

/**
 * [PlatformAesOneBlock] keeps one cipher per thread and re-keys it only when the key changes.
 * Header-protection keys differ between encryption levels and between connections that share a
 * thread, so every call must still encrypt under the key it was given: checked here against a
 * fresh `AES/ECB/NoPadding` cipher for each call.
 */
class PlatformAesOneBlockKeyCacheTest {
    private fun reference(
        key: ByteArray,
        block: ByteArray,
    ): ByteArray =
        Cipher.getInstance("AES/ECB/NoPadding").run {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
            doFinal(block)
        }

    private fun key(seed: Int) = ByteArray(16) { (seed * 31 + it * 7).toByte() }

    private fun block(seed: Int) = ByteArray(16) { (seed * 13 + it).toByte() }

    @Test
    fun `alternating keys on one thread each encrypt under their own key`() {
        val keys = listOf(key(1), key(2), key(3))
        for (i in 0 until 30) {
            val k = keys[(i * 7 + i / 4) % 3]
            val b = block(i)
            assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b), "call $i")
        }
    }

    @Test
    fun `encryptInto follows key changes too`() {
        val keys = listOf(key(4), key(5))
        val src = ByteArray(40) { it.toByte() }
        for (i in 0 until 10) {
            val k = keys[i % 2]
            val dst = ByteArray(40)
            PlatformAesOneBlock.encryptInto(k, src, i, dst, 20)
            assertContentEquals(reference(k, src.copyOfRange(i, i + 16)), dst.copyOfRange(20, 36), "call $i")
        }
    }

    @Test
    fun `a key array rewritten in place is not mistaken for the old key`() {
        val k = key(6)
        val b = block(7)
        assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b))
        k[0] = (k[0] + 1).toByte()
        assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b))
    }

    @Test
    fun `a failed re-key does not leave the old key trusted`() {
        val k = key(8)
        val b = block(9)
        assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b))
        assertFails { PlatformAesOneBlock.encrypt(ByteArray(15), b) }
        assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b))
    }

    @Test
    fun `AES-256 keys and switches between key sizes encrypt under the key given`() {
        val keys = listOf(key(10), ByteArray(32) { (it * 5 + 1).toByte() }, key(11), ByteArray(32) { (it * 3).toByte() })
        for (i in 0 until 12) {
            val k = keys[i % keys.size]
            val b = block(i)
            assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b), "call $i")
        }
    }

    @Test
    fun `a failed encryption does not break the next call`() {
        // A failing doFinal must make the next call re-key, which resets the cipher. SunJCE would
        // recover anyway; this guards providers that skip their reset on failure.
        val k = key(12)
        val b = block(13)
        assertFails { PlatformAesOneBlock.encryptInto(k, b, 0, ByteArray(10), 0) }
        assertFails { PlatformAesOneBlock.encrypt(k, ByteArray(15)) }
        assertContentEquals(reference(k, b), PlatformAesOneBlock.encrypt(k, b))
        val dst = ByteArray(16)
        PlatformAesOneBlock.encryptInto(k, b, 0, dst, 0)
        assertContentEquals(reference(k, b), dst)
    }
}
