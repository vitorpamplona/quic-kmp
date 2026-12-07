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
package com.vitorpamplona.quic.recovery

import com.vitorpamplona.quic.frame.AckFrame
import com.vitorpamplona.quic.frame.AckRange

/**
 * Tracks received packet numbers for one packet-number space and produces
 * ACK frames per RFC 9000 §19.3.
 *
 * We store packet numbers as a sorted list of disjoint ranges (lo..hi).
 * Acks emit the ranges newest-first as RFC 9000 specifies.
 */
class AckTracker {
    private val ranges = mutableListOf<LongRange>() // sorted descending by lo (i.e. ranges[0] has the largest)
    private var ackElicitingPending: Boolean = false
    private var largestRecvTimeMillis: Long = 0L

    /** Ack-eliciting packets received since the last ACK we built (RFC 9000 §13.2.2). */
    private var ackElicitingSinceAck: Int = 0

    /** Arrival time of the oldest ack-eliciting packet the next ACK will cover. */
    private var firstUnackedAtMillis: Long = Long.MIN_VALUE

    /** An arrival out of order (a gap or a fill) since the last ACK: acknowledge at once (§13.2.1). */
    private var reorderedSinceAck: Boolean = false

    /**
     * Ack-eliciting packets that make an ACK due; RFC 9000's two unless the
     * peer asked otherwise with ACK_FREQUENCY (draft-ietf-quic-ack-frequency).
     */
    var ackElicitingThreshold: Int = ACK_ELICITING_THRESHOLD

    /** Whether reordering makes an ACK due at once; an ACK_FREQUENCY can turn it off. */
    var ackOnReorder: Boolean = true

    /** An IMMEDIATE_ACK arrived: the next drain acknowledges. */
    private var immediateAckRequested: Boolean = false

    fun requestImmediateAck() {
        immediateAckRequested = true
    }

    fun receivedPacket(
        packetNumber: Long,
        ackEliciting: Boolean,
        receivedAtMillis: Long,
    ) {
        if (ackEliciting) {
            if (!ackElicitingPending) firstUnackedAtMillis = receivedAtMillis
            ackElicitingPending = true
            ackElicitingSinceAck++
            if (ranges.isNotEmpty() && packetNumber != ranges[0].endInclusive + 1) reorderedSinceAck = true
        }
        if (ranges.isEmpty()) {
            ranges += LongRange(packetNumber, packetNumber)
            largestRecvTimeMillis = receivedAtMillis
            return
        }
        if (packetNumber > ranges[0].endInclusive) {
            largestRecvTimeMillis = receivedAtMillis
        }

        // Find the range we need to extend (or insertion point).
        for (i in ranges.indices) {
            val r = ranges[i]
            if (packetNumber > r.endInclusive + 1) {
                ranges.add(i, LongRange(packetNumber, packetNumber))
                trimToMaxRanges()
                return
            }
            if (packetNumber == r.endInclusive + 1) {
                // Extend up; check merge with i-1 (if any)
                ranges[i] = LongRange(r.start, packetNumber)
                if (i > 0 && ranges[i - 1].start == packetNumber + 1) {
                    ranges[i - 1] = LongRange(ranges[i].start, ranges[i - 1].endInclusive)
                    ranges.removeAt(i)
                }
                return
            }
            if (packetNumber in r) {
                // Already known.
                return
            }
            if (packetNumber == r.start - 1) {
                ranges[i] = LongRange(packetNumber, r.endInclusive)
                if (i + 1 < ranges.size && ranges[i + 1].endInclusive == packetNumber - 1) {
                    ranges[i] = LongRange(ranges[i + 1].start, ranges[i].endInclusive)
                    ranges.removeAt(i + 1)
                }
                return
            }
        }
        ranges += LongRange(packetNumber, packetNumber)
        trimToMaxRanges()
    }

    /**
     * Cap [ranges] at [MAX_STORED_RANGES] by dropping the oldest entries
     * (the smallest PNs, at the tail of the descending list). Without
     * this a peer that sends a continuous stream of sparse PNs (every
     * other one, alternating-bit pattern) inflates the range list
     * unboundedly until the encoded ACK frame no longer fits in a
     * packet. The trade-off is that the very oldest ranges become
     * implicitly "unknown to us"; if the peer retransmits a packet from
     * an evicted range we'll re-deliver it and the deduplication is
     * downstream's problem (per-stream offset bookkeeping). Spurious
     * retransmits on truly ancient PNs are negligible in practice.
     */
    private fun trimToMaxRanges() {
        while (ranges.size > MAX_STORED_RANGES) {
            ranges.removeAt(ranges.lastIndex)
        }
    }

    fun hasUnackedAckEliciting(): Boolean = ackElicitingPending

    /**
     * RFC 9000 §13.2.1–§13.2.2 delayed-ACK policy for the application space:
     * an ACK is due once two ack-eliciting packets arrived, as soon as one
     * arrived out of order, or when the oldest unacknowledged one has waited
     * [maxAckDelayMillis]. Initial and Handshake packets are acknowledged at
     * once, so callers don't consult this for those spaces.
     */
    fun ackDue(
        nowMillis: Long,
        maxAckDelayMillis: Long,
    ): Boolean {
        if (!ackElicitingPending) return false
        if (immediateAckRequested || ackElicitingSinceAck >= ackElicitingThreshold || (reorderedSinceAck && ackOnReorder)) return true
        return nowMillis - firstUnackedAtMillis >= maxAckDelayMillis
    }

    /** When the pending ACK becomes due on its timer, or null when none is pending. */
    fun ackDeadlineMillis(maxAckDelayMillis: Long): Long? = if (ackElicitingPending) firstUnackedAtMillis + maxAckDelayMillis else null

    /**
     * Drop ranges entirely below [threshold] — typically called after the peer
     * acknowledges a packet whose number ≥ threshold, since older ranges no
     * longer need to be advertised in our outbound ACKs. Without this the
     * range list grows unboundedly for the lifetime of long connections.
     */
    fun purgeBelow(threshold: Long) {
        if (threshold <= 0L) return
        if (ranges.isEmpty()) return
        // Round-4 perf #11: short-circuit when nothing in the tail is below
        // the threshold (the common case for steady receivers — purgeBelow
        // is called per inbound ACK). Pre-fix every ACK triggered a full
        // ListIterator walk even when there was nothing to remove.
        if (ranges.last().start >= threshold) return
        // ranges are descending by lo; drop the tail.
        val it = ranges.listIterator(ranges.size)
        while (it.hasPrevious()) {
            val r = it.previous()
            if (r.endInclusive < threshold) {
                it.remove()
            } else {
                break
            }
        }
    }

    fun isEmpty(): Boolean = ranges.isEmpty()

    /** Whether [packetNumber] lies in a range still tracked (older ranges get purged or trimmed). */
    fun hasReceived(packetNumber: Long): Boolean {
        for (r in ranges) {
            if (packetNumber > r.endInclusive) return false
            if (packetNumber >= r.start) return true
        }
        return false
    }

    fun largestReceived(): Long = if (ranges.isEmpty()) -1L else ranges[0].endInclusive

    /**
     * The encoded size of the ACK [buildAckFrame] would return now (ack
     * delay counted at its widest, 4 bytes), without consuming it; 0 when
     * none is pending. Lets a packet leave room for an ACK that rides along.
     */
    fun pendingAckFrameSize(): Int {
        if (ranges.isEmpty() || !ackElicitingPending) return 0
        val largest = ranges[0].endInclusive
        var size =
            1 +
                com.vitorpamplona.quic.Varint
                    .size(largest) + 4 +
                com.vitorpamplona.quic.Varint
                    .size((ranges.size - 1).toLong()) +
                com.vitorpamplona.quic.Varint
                    .size(largest - ranges[0].start)
        for (i in 1 until ranges.size) {
            size += com.vitorpamplona.quic.Varint
                .size(ranges[i - 1].start - ranges[i].endInclusive - 2) +
                com.vitorpamplona.quic.Varint
                    .size(ranges[i].endInclusive - ranges[i].start)
        }
        return size
    }

    /**
     * Build an ACK frame covering everything we've received, OR null if nothing
     * new ack-eliciting has arrived since the last call.
     *
     * Round-4 perf #1: pre-fix this returned non-null whenever the range list
     * was non-empty, so EVERY outbound packet (~50/sec for an audio room)
     * carried a redundant ACK. RFC 9000 §13.2 only requires ACKs in response
     * to ack-eliciting packets, within max_ack_delay. Gating on
     * [ackElicitingPending] satisfies the RFC requirement and saves a varint-
     * heavy frame per drain.
     *
     * Note: the flag is cleared by this method only when an ACK is actually
     * built. Pre-fix the flag was cleared even when buildAckFrame returned a
     * stale frame, which compounded the problem.
     */
    fun buildAckFrame(
        nowMillis: Long,
        ackDelayExponent: Int = 3,
        /** Repeat the latest ACK even with nothing new to acknowledge. */
        force: Boolean = false,
    ): AckFrame? {
        if (ranges.isEmpty()) return null
        if (!ackElicitingPending && !force) return null
        val largest = ranges[0].endInclusive
        val firstRangeLength = largest - ranges[0].start
        val rest = mutableListOf<AckRange>()
        for (i in 1 until ranges.size) {
            val gap = ranges[i - 1].start - ranges[i].endInclusive - 2
            val len = ranges[i].endInclusive - ranges[i].start
            rest += AckRange(gap, len)
        }
        // Clamp ≥ 0 BEFORE the shift, not after: `ushr` on a negative
        // Long produces a giant positive value that the peer's RTT
        // estimator would interpret as a multi-hour delay, poisoning
        // its smoothed_rtt below min_rtt. Clock can move backwards if
        // [nowMillis] is wallclock-derived (NTP step) — even though we
        // default to a monotonic source, the ctor allows a custom
        // supplier and tests inject virtual clocks.
        val rawDelayMicros = (nowMillis - largestRecvTimeMillis).coerceAtLeast(0L) * 1000L
        val ackDelay = rawDelayMicros ushr ackDelayExponent
        ackElicitingPending = false
        ackElicitingSinceAck = 0
        reorderedSinceAck = false
        immediateAckRequested = false
        return AckFrame(
            largestAcknowledged = largest,
            ackDelay = ackDelay,
            firstAckRange = firstRangeLength,
            additionalRanges = rest,
        )
    }

    companion object {
        /** RFC 9000 §13.2.2: acknowledge at least every second ack-eliciting packet. */
        const val ACK_ELICITING_THRESHOLD: Int = 2

        /**
         * Cap on stored disjoint ranges. 64 is far above any healthy-link
         * count (a single in-order receive needs 1 range; tens of
         * reorders per second push that to 4–8). Above this we evict
         * oldest first.
         */
        const val MAX_STORED_RANGES: Int = 64
    }
}
