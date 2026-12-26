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
package com.vitorpamplona.quic.transport

/** JavaScript hosts give a web page no UDP, so there is never an instance: [connect] always throws. */
actual class UdpSocket private constructor() : QuicDatagramSocket {
    actual override suspend fun send(payload: ByteArray): Int = noUdpOnTheWeb()

    actual override suspend fun receive(): ByteArray? = noUdpOnTheWeb()

    actual override fun close() {}

    actual val localPort: Int get() = noUdpOnTheWeb()

    actual override val receivedDatagramCount: Long get() = 0L

    actual override val receivedByteCount: Long get() = 0L

    actual override val receiveBufferSizeBytes: Int get() = 0

    actual override val remoteIsIpv6: Boolean get() = false

    actual companion object {
        /** Always throws [UnsupportedOperationException]. */
        actual suspend fun connect(
            host: String,
            port: Int,
        ): UdpSocket = noUdpOnTheWeb()
    }
}

internal fun noUdpOnTheWeb(): Nothing = throw UnsupportedOperationException("UDP sockets are not available on the web")
