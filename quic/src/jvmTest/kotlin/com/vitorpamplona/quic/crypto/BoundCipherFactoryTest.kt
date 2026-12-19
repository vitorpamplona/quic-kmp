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

import java.security.NoSuchAlgorithmException
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotSame

class BoundCipherFactoryTest {
    @Test
    fun `binds to the provider default selection picks and probes once`() {
        var probes = 0
        val factory =
            BoundCipherFactory("AES/ECB/NoPadding") {
                probes++
                it.init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES"))
            }
        val a = factory.create()
        val b = factory.create()
        assertNotSame(a, b)
        assertEquals(1, probes)
        val default = Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(ByteArray(16), "AES")) }
        assertEquals(default.provider.name, a.provider.name)
        assertEquals(default.provider.name, b.provider.name)
    }

    @Test
    fun `a missing algorithm keeps throwing NoSuchAlgorithmException`() {
        val factory = BoundCipherFactory("NoSuchCipher/ECB/NoPadding") { }
        assertFailsWith<NoSuchAlgorithmException> { factory.create() }
        assertFailsWith<NoSuchAlgorithmException> { factory.create() }
    }
}
