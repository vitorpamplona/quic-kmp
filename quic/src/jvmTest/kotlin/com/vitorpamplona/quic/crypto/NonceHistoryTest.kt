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
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NonceHistoryTest {
    private fun n(i: Int) = ByteArray(12) { (i * 17 + it).toByte() }

    @Test
    fun `holds copies so a rewritten caller array does not match`() {
        val h = NonceHistory(8)
        val scratch = n(0)
        h.add(scratch)
        n(1).copyInto(scratch)
        assertFalse(h.contains(scratch))
        assertTrue(h.contains(n(0)))
    }

    @Test
    fun `evicts the oldest once full`() {
        val h = NonceHistory(8)
        for (i in 0 until 11) h.add(n(i))
        for (i in 0 until 3) assertFalse(h.contains(n(i)), "nonce $i should be evicted")
        for (i in 3 until 11) assertTrue(h.contains(n(i)), "nonce $i should be held")
    }

    @Test
    fun `removeLastIf only drops a matching newest entry`() {
        val h = NonceHistory(4)
        h.add(n(1))
        h.add(n(2))
        h.removeLastIf(n(1))
        assertTrue(h.contains(n(1)))
        assertTrue(h.contains(n(2)))
        h.removeLastIf(n(2))
        assertFalse(h.contains(n(2)))
        assertTrue(h.contains(n(1)))
    }

    @Test
    fun `removal from a full ring then adding keeps the right entries`() {
        val h = NonceHistory(4)
        for (i in 0 until 6) h.add(n(i))
        h.removeLastIf(n(5))
        h.add(n(6))
        h.add(n(7))
        assertFalse(h.contains(n(2)), "oldest is evicted once the ring is full again")
        assertFalse(h.contains(n(5)))
        for (i in listOf(3, 4, 6, 7)) assertTrue(h.contains(n(i)), "nonce $i should be held")
    }

    @Test
    fun `nonces of another length are stored and matched too`() {
        val h = NonceHistory(2)
        h.add(n(1))
        val long = ByteArray(16) { 9 }
        h.add(long)
        assertTrue(h.contains(long.copyOf()))
        h.add(n(2))
        assertFalse(h.contains(n(1)))
        assertTrue(h.contains(long))
    }

    @Test
    fun `an empty history contains nothing and ignores removal`() {
        val h = NonceHistory(8)
        h.removeLastIf(n(0))
        assertFalse(h.contains(n(0)))
    }
}
