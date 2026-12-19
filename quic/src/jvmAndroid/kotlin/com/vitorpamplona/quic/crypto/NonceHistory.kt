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

/**
 * The last [capacity] nonces an AEAD initialised its cached Cipher with, so a repeated nonce (the
 * Initial-padding rebuild) can be sent to a fresh Cipher instead. Callers hold their own lock.
 *
 * It stores copies, never the caller's array: the packet writer passes one scratch nonce array for
 * every packet and rewrites it in place, so holding that array would make every later nonce
 * "match". The copies go into slots allocated once and then overwritten in place, oldest first,
 * so remembering a nonce allocates nothing once the ring is full.
 */
internal class NonceHistory(
    private val capacity: Int,
) {
    private val slots = arrayOfNulls<ByteArray>(capacity)

    /** Where the next [add] writes: the oldest entry once the ring is full. */
    private var next = 0

    /** Slots in use; they are always `0 until size`, since entries are never removed. */
    private var size = 0

    fun contains(nonce: ByteArray): Boolean {
        for (i in 0 until size) {
            if (slots[i]!!.contentEquals(nonce)) return true
        }
        return false
    }

    /** Remembers a copy of [nonce], evicting the oldest entry once [capacity] are held. */
    fun add(nonce: ByteArray) {
        val slot = slots[next]
        if (slot != null && slot.size == nonce.size) nonce.copyInto(slot) else slots[next] = nonce.copyOf()
        next = (next + 1) % capacity
        if (size < capacity) size++
    }
}
