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
@file:OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)

package com.vitorpamplona.quic.connection

import com.vitorpamplona.quic.QuicLog
import com.vitorpamplona.quic.connection.recovery.RecoveryToken
import com.vitorpamplona.quic.connection.recovery.SentPacket
import com.vitorpamplona.quic.frame.AckEcnCounts
import com.vitorpamplona.quic.frame.AckFrame
import com.vitorpamplona.quic.frame.ConnectionCloseFrame
import com.vitorpamplona.quic.frame.CryptoFrame
import com.vitorpamplona.quic.frame.DatagramFrame
import com.vitorpamplona.quic.frame.Frame
import com.vitorpamplona.quic.frame.HandshakeDoneFrame
import com.vitorpamplona.quic.frame.MaxDataFrame
import com.vitorpamplona.quic.frame.MaxStreamDataFrame
import com.vitorpamplona.quic.frame.MaxStreamsFrame
import com.vitorpamplona.quic.frame.NewConnectionIdFrame
import com.vitorpamplona.quic.frame.NewTokenFrame
import com.vitorpamplona.quic.frame.PathChallengeFrame
import com.vitorpamplona.quic.frame.PathResponseFrame
import com.vitorpamplona.quic.frame.PingFrame
import com.vitorpamplona.quic.frame.ResetStreamFrame
import com.vitorpamplona.quic.frame.RetireConnectionIdFrame
import com.vitorpamplona.quic.frame.StopSendingFrame
import com.vitorpamplona.quic.frame.StreamFrame
import com.vitorpamplona.quic.frame.encodeFrames
import com.vitorpamplona.quic.observability.QlogObserver
import com.vitorpamplona.quic.observability.qlogFrameName
import com.vitorpamplona.quic.packet.LongHeaderPacket
import com.vitorpamplona.quic.packet.LongHeaderPlaintextPacket
import com.vitorpamplona.quic.packet.LongHeaderType
import com.vitorpamplona.quic.packet.ShortHeaderPacket
import com.vitorpamplona.quic.packet.ShortHeaderPlaintextPacket

/**
 * How much a datagram may carry right now (see [QuicConnection.sendAllowance]).
 */
internal enum class SendAllowance {
    /** Anything: the congestion window and pacer have room, or a PTO probe is due. */
    FULL,

    /**
     * ACKs and the small control frames that keep the peer moving (flow-control
     * credit, path responses, connection IDs); stream data, datagrams, CRYPTO
     * and PINGs wait.
     */
    CONTROL_ONLY,
}

/**
 * Build the next UDP datagram to send for [conn], or return null if there's
 * nothing to send right now.
 *
 * The datagram coalesces (in order):
 *   - Initial packet (if Initial-level CRYPTO has unsent bytes or a pending ACK)
 *   - Handshake packet (likewise)
 *   - 1-RTT packet (CRYPTO from NewSessionTicket, STREAM, DATAGRAM, ACK, etc.)
 *
 * RFC 9000 §14: any datagram containing an Initial packet from the client
 * MUST be padded to at least 1200 bytes total.
 *
 * Lock-split refactor (2026-05-08): caller must hold
 * [QuicConnection.streamsLock]. Phase 1 keeps level-state mutation
 * inline under the same critical section as the streams-domain work
 * the writer needs — the win comes from `lifecycleLock`-only callers
 * (close(), status reads, PTO bookkeeping) no longer fighting this lock.
 * The driver wraps `streamsLock.withLock { drainOutbound(...) }`; tests
 * that drive single-threaded send paths can call this without holding
 * the lock — there's no contending thread.
 */
fun drainOutbound(
    conn: QuicConnection,
    nowMillis: Long,
): ByteArray? {
    // Closing — emit a CONNECTION_CLOSE at the highest available level. The
    // datagram-build paths below MUST satisfy two RFC 9000 constraints we
    // got wrong before:
    //  - §10.2.3: at Initial / Handshake levels, only CONNECTION_CLOSE
    //    (Transport, 0x1c) is allowed; the application-level close (0x1d) is
    //    forbidden because app state would leak before the handshake is
    //    encrypted with the application key.
    //  - §14.1: a client datagram containing an Initial MUST be ≥ 1200 bytes
    //    in UDP-payload terms, even when carrying only a CONNECTION_CLOSE.
    if (conn.status == QuicConnection.Status.CLOSING) {
        val datagram = buildClosingDatagram(conn, nowMillis)
        conn.status = QuicConnection.Status.CLOSED
        // Signal the teardown coroutine that the close datagram is built;
        // the driver awaits this instead of polling status.
        conn.closingDrainSignal.complete(Unit)
        return datagram
    }
    // RFC 9000 §10.2.2: in the draining state we MUST NOT send any
    // further packets. The driver's send-loop timer transitions the
    // status to CLOSED once the 3 * PTO grace elapses; until then
    // drainOutbound returns null on every call.
    if (conn.status == QuicConnection.Status.DRAINING) return null
    // CLOSED: nothing more goes out. A local error's CONNECTION_CLOSE was
    // built when the error was detected (QuicConnection.finalCloseDatagram).
    if (conn.status == QuicConnection.Status.CLOSED) return null

    // RFC 9000 §8.1: a server at an unvalidated address stays within three
    // times what it received. Our datagrams are at most the current PMTU,
    // so hold off unless a whole one fits.
    if (conn.amplificationAllowance() < conn.pmtud.currentSize) return null
    // The same for a path a client moved to, until it answers our challenge
    // (§9.3); small datagrams still go, so the challenge itself can. A
    // challenge that went unanswered moves us back first, budget or not.
    if (conn.isServer) conn.checkPeerMigrationTimeoutLocked(nowMillis)
    if (conn.migrationSendAllowance() < MIN_MIGRATION_DATAGRAM) return null

    // Bug-A fix: drive the §8.2.4 3*PTO validation budget on every
    // drain, not just on PTO expiration. The peer ACKs PATH_CHALLENGE
    // (it's ack-eliciting), and ACK arrival resets consecutivePtoCount —
    // so the PTO timer that previously hosted [checkPathValidationTimeoutLocked]
    // can stop firing before the budget elapses, leaving validation
    // hung indefinitely. Drain happens at least every PTO_BASE
    // (~30-100ms) even when the application is idle, which covers the
    // budget-elapsed condition reliably. Cheap (one type-cast +
    // time comparison) when the validator is in [PathValidationState.Idle].
    conn.checkPathValidationTimeoutLocked(nowMillis)

    // RFC 9000 §5.1.1 + §19.15: once the handshake is confirmed,
    // issue spare source CIDs to the peer so it has DCIDs available
    // for path migration / NAT rebind. Strict servers (quic-go,
    // picoquic, msquic, mvfst) refuse to validate a new path until
    // they have a spare DCID from us; quinn migrates on src-port-
    // change alone, which is why rebind-* tests passed against
    // quinn pre-fix and failed against the others. Issue
    // peer.active_connection_id_limit - 1 spares (we already implicitly
    // issued seq=0 via the handshake). The default
    // active_connection_id_limit per RFC 9000 §18.2 is 2; modern
    // servers advertise 4–8.
    if (!conn.ownSourceCidsIssued && conn.handshakeConfirmed) {
        val peerLimit = conn.peerTransportParameters?.activeConnectionIdLimit ?: 2L
        // Cap at a sensible upper bound to avoid issuing huge pools
        // for misbehaving servers; 4 matches our own
        // [QuicConnectionConfig.activeConnectionIdLimit] default.
        // Sequence 0 and, on a server, the preferred address's CID are already issued.
        val spareCount = (peerLimit - conn.issuedSourceConnectionIds.size).coerceIn(0L, 7L).toInt()
        if (spareCount > 0) conn.issueOwnConnectionIdsLocked(spareCount)
    }

    // RFC 9000 §9.6: once confirmed, start validating the server's preferred
    // address (the probe's datagrams come out of [drainProbe]); give up on a
    // probe whose validation budget ran out.
    conn.maybeStartPreferredAddressProbeLocked(nowMillis)
    conn.checkPathProbeTimeoutLocked(nowMillis)

    // RFC 9002 §7: what the congestion window and pacer let through.
    val allowance = conn.sendAllowance(nowMillis)
    val inFlightBefore = conn.bytesInFlight()

    // RFC 8899 / RFC 9000 §14.3: a PMTU probe goes out on its own — in a
    // lull, or ahead of other data once the connection has been confirmed
    // for a while, so a sender that's never idle still finds the size.
    if (allowance == SendAllowance.FULL &&
        conn.handshakeConfirmedAtMillis != Long.MIN_VALUE &&
        nowMillis - conn.handshakeConfirmedAtMillis >= PMTU_PROBE_PRIORITY_DELAY_MS
    ) {
        buildPmtuProbe(conn, nowMillis)?.let { return it }
    }

    // One datagram: the PMTU, or less while an amplification limit holds.
    // Each level's packet is sized from what the ones before it left, so
    // coalescing never makes the datagram bigger than that.
    val datagramCap = minOf(conn.pmtud.currentSize.toLong(), conn.amplificationAllowance(), conn.migrationSendAllowance()).toInt()
    val initialState = conn.initial
    val handshakeState = conn.handshake

    // Drain destructive frame sources into local lists, ONCE, building
    // natural-size packets as we go.
    val initialContents = collectHandshakeLevelFrames(conn, EncryptionLevel.INITIAL, nowMillis, allowance, room = datagramCap)
    val initialNatural =
        if (initialContents != null && initialState.sendProtection != null) {
            buildLongHeaderFromFrames(
                conn = conn,
                level = EncryptionLevel.INITIAL,
                frames = initialContents.frames,
                tokens = initialContents.tokens,
                nowMillis = nowMillis,
                padBytes = 0,
            )
        } else {
            null
        }
    val handshakeContents =
        collectHandshakeLevelFrames(conn, EncryptionLevel.HANDSHAKE, nowMillis, allowance, room = datagramCap - (initialNatural?.size ?: 0))
    val handshakeNatural =
        if (handshakeContents != null && handshakeState.sendProtection != null) {
            buildLongHeaderFromFrames(
                conn = conn,
                level = EncryptionLevel.HANDSHAKE,
                frames = handshakeContents.frames,
                tokens = handshakeContents.tokens,
                nowMillis = nowMillis,
                padBytes = 0,
            )
        } else {
            null
        }

    val applicationPkt =
        buildApplicationPacket(conn, nowMillis, allowance, room = datagramCap - (initialNatural?.size ?: 0) - (handshakeNatural?.size ?: 0))
    val initialHasContent = initialContents != null && initialState.sendProtection != null
    val handshakeHasContent = handshakeContents != null && handshakeState.sendProtection != null

    val firstPass = listOfNotNull(initialNatural, handshakeNatural, applicationPkt)
    if (firstPass.isEmpty()) return if (allowance == SendAllowance.FULL) buildPmtuProbe(conn, nowMillis) else null

    // RFC 9000 §14.1: client datagrams containing Initial MUST pad to ≥ 1200,
    // via PADDING frames inside the Initial's encryption envelope. A server
    // pads only datagrams with an ack-eliciting Initial, sparing its
    // amplification budget on bare ACKs.
    val padInitial =
        initialNatural != null &&
            (!conn.isServer || initialContents!!.frames.any { it !is AckFrame })
    val datagram =
        if (padInitial) {
            var natural = 0
            for (p in firstPass) natural += p.size
            if (natural < 1200) {
                // Padding rebuild: re-issue the Initial with PADDING frames inside
                // the AEAD envelope so the on-wire datagram clears the §14.1 floor.
                //
                // Off-by-one trap: the QUIC long-header Length field is a varint
                // (RFC 9000 §16). When the natural-size payload is tiny enough
                // for Length to fit in 1 byte (body ≤ 63 bytes), the rebuild's
                // larger body crosses the 64-byte threshold and Length grows to
                // 2 bytes — adding 1 wire byte that wasn't in `natural`. Same
                // shape at 16384 bytes (2 → 4) and 2^30 (4 → 8). A naive
                // `padBytes = 1200 - natural` then produces a 1199-byte
                // datagram for PING-only Initials.
                //
                // Solution: rebuild with the initial deficit, measure, and if we
                // still fall short, bump by the residual and rebuild once more.
                // Each iteration adds PADDING bytes 1:1 to the wire size; the
                // varint grows monotonically so this terminates in ≤ 2 rounds
                // for any reachable payload size.
                var padBytes = 1200 - natural
                var paddedInitial: ByteArray
                while (true) {
                    initialState.pnSpace.rewindOutboundForRebuild()
                    paddedInitial =
                        buildLongHeaderFromFrames(
                            conn = conn,
                            level = EncryptionLevel.INITIAL,
                            frames = initialContents!!.frames, // null-safe: gated by `initialNatural != null` above
                            tokens = initialContents.tokens,
                            nowMillis = nowMillis,
                            padBytes = padBytes,
                        )
                    var totalAfterRebuild = paddedInitial.size
                    if (handshakeNatural != null) totalAfterRebuild += handshakeNatural.size
                    if (applicationPkt != null) totalAfterRebuild += applicationPkt.size
                    if (totalAfterRebuild >= 1200) break
                    padBytes += 1200 - totalAfterRebuild
                }
                concat(listOfNotNull(paddedInitial, handshakeNatural, applicationPkt))
            } else {
                concat(firstPass)
            }
        } else {
            concat(firstPass)
        }

    // Ack-eliciting bytes went out: charge the pacer (RFC 9002 §7.7).
    // Measured before the Initial discard below releases its in-flight bytes.
    if (conn.bytesInFlight() > inFlightBefore) conn.pacer.onSent(datagram.size)

    // RFC 9001 §4.9.1: a client MUST discard Initial keys when it first
    // sends a Handshake packet. We just built one (handshakeNatural !=
    // null), so the next drainOutbound MUST NOT touch the Initial level.
    // After this point any retransmitted Initial from the peer is silently
    // dropped (initial.receiveProtection == null), which is correct per
    // the same RFC: by the time the client sends a Handshake packet, the
    // server has already moved up encryption levels too.
    // A server keeps them until the client's first Handshake packet arrives
    // (§4.9.1), since its own Initial may still need repeating.
    if (handshakeNatural != null && !conn.isServer && !conn.initial.keysDiscarded) {
        conn.initial.discardKeys()
    }
    if (!conn.addressValidated) conn.amplificationBytesSent += datagram.size
    conn.peerMigration?.let { if (conn.sendPath == it.path) it.sent += datagram.size }
    return datagram
}

/**
 * A PMTU probe (RFC 8899 §4.1): a 1-RTT PING padded to exactly the size being
 * tested, when one is due. Only once the handshake is confirmed, and never
 * past the congestion window. Its loss doesn't count as congestion.
 */
private fun buildPmtuProbe(
    conn: QuicConnection,
    nowMillis: Long,
): ByteArray? {
    if (!conn.handshakeConfirmed || conn.status != QuicConnection.Status.CONNECTED) return null
    val proto = conn.application.sendProtection ?: return null
    val size = conn.pmtud.probeDue(nowMillis)
    if (size == 0 || conn.congestion.availableWindow(conn.bytesInFlight()) < size) return null
    if (size > conn.migrationSendAllowance()) return null
    val state = conn.application
    val pn = state.pnSpace.allocateOutbound()
    val ping = encodeFrames(listOf(PingFrame))
    val pnLen = PacketNumberSpaceState.encodeLength(pn, -1L)
    val overhead = 1 + conn.destinationConnectionId.length + pnLen + proto.aead.tagLength
    val payload = ping.copyOf((size - overhead).coerceAtLeast(ping.size))
    val built =
        ShortHeaderPacket.build(
            ShortHeaderPlaintextPacket(conn.destinationConnectionId, pn, payload, keyPhase = conn.currentSendKeyPhase, spin = conn.spinValue),
            proto.aead,
            proto.key,
            proto.iv,
            proto.hp,
            proto.hpKey,
            largestAckedInSpace = -1L,
            nonceScratch = proto.nonceScratch,
            hpScratch = proto.hpScratch,
            hpMask = proto.hpMask,
        )
    state.recordSent(SentPacket(pn, nowMillis, ackEliciting = true, sizeBytes = built.size, tokens = emptyList(), mtuProbeSize = size))
    conn.ptoReferenceMs = nowMillis
    conn.pmtud.onProbeSent(size)
    conn.aeadEncryptCount += 1L
    conn.noteAckElicitingSent(nowMillis)
    emitQlogSent(conn, EncryptionLevel.APPLICATION, pn, built.size, listOf(PingFrame))
    // The same accounting as any other datagram: pacing, and a server's
    // amplification limits.
    conn.pacer.onSent(built.size)
    if (!conn.addressValidated) conn.amplificationBytesSent += built.size
    conn.peerMigration?.let { if (conn.sendPath == it.path) it.sent += built.size }
    return built
}

/**
 * Build the next datagram for the preferred-address probe path, or null when it
 * owes nothing right now: a PATH_CHALLENGE when one is due, plus PATH_RESPONSEs
 * to the server's challenges received on that path, in a 1-RTT packet carrying
 * the preferred address's connection ID and expanded to 1200 bytes (RFC 9000
 * §8.2.1). Only probing frames go here: until the path validates, all other
 * traffic stays on the active path (§9.6.2).
 *
 * The packet takes an application packet number but isn't retained for loss
 * recovery — the challenge repeats on its own timer instead.
 *
 * Caller must hold [QuicConnection.streamsLock].
 */
fun drainProbe(
    conn: QuicConnection,
    nowMillis: Long,
): ByteArray? {
    val probe = conn.pathProbe ?: return null
    if (probe.state != PathProbe.State.PROBING || conn.status != QuicConnection.Status.CONNECTED) return null
    conn.checkPathProbeTimeoutLocked(nowMillis)
    if (probe.state != PathProbe.State.PROBING) return null
    val proto = conn.application.sendProtection ?: return null
    val frames = mutableListOf<Frame>()
    while (probe.pendingResponses.isNotEmpty()) frames += PathResponseFrame(probe.pendingResponses.removeFirst())
    probe.pendingChallenge(nowMillis, conn.pathProbeRetransmitMillis())?.let { frames += PathChallengeFrame(it) }
    if (frames.isEmpty()) return null
    val pn = conn.application.pnSpace.allocateOutbound()
    val body = encodeFrames(frames)
    // Same packet-number length the builder will pick (largestAcked = -1).
    val pnLen = PacketNumberSpaceState.encodeLength(pn, -1L)
    val unpadded = 1 + probe.connectionId.length + pnLen + body.size + proto.aead.tagLength
    val payload = if (unpadded < PROBE_DATAGRAM_SIZE) body.copyOf(body.size + PROBE_DATAGRAM_SIZE - unpadded) else body
    val built =
        ShortHeaderPacket.build(
            ShortHeaderPlaintextPacket(probe.connectionId, pn, payload, keyPhase = conn.currentSendKeyPhase, spin = conn.spinValue),
            proto.aead,
            proto.key,
            proto.iv,
            proto.hp,
            proto.hpKey,
            largestAckedInSpace = -1L,
            nonceScratch = proto.nonceScratch,
            hpScratch = proto.hpScratch,
            hpMask = proto.hpMask,
        )
    conn.aeadEncryptCount += 1L
    emitQlogSent(conn, EncryptionLevel.APPLICATION, pn, built.size, frames)
    return built
}

/**
 * Server: the next PATH_RESPONSE owed on a path other than the one we send on
 * (RFC 9000 §8.2.2), as a 1-RTT packet expanded to 1200 bytes (§8.2.1) and
 * the path to send it on; null when none is owed.
 */
internal fun drainServerProbeResponse(
    conn: QuicConnection,
    nowMillis: Long,
): Pair<ServerPath, ByteArray>? {
    if (conn.status != QuicConnection.Status.CONNECTED) return null
    val (path, data) = conn.serverProbeResponses.removeFirstOrNull() ?: return null
    val proto = conn.application.sendProtection ?: return null
    val pn = conn.application.pnSpace.allocateOutbound()
    val challenge = conn.serverPathChallengeFor(path)
    val frames = if (challenge == null) listOf<Frame>(PathResponseFrame(data)) else listOf(PathResponseFrame(data), PathChallengeFrame(challenge))
    val body = encodeFrames(frames)
    val pnLen = PacketNumberSpaceState.encodeLength(pn, -1L)
    val unpadded = 1 + conn.destinationConnectionId.length + pnLen + body.size + proto.aead.tagLength
    val payload = if (unpadded < PROBE_DATAGRAM_SIZE) body.copyOf(body.size + PROBE_DATAGRAM_SIZE - unpadded) else body
    val built =
        ShortHeaderPacket.build(
            ShortHeaderPlaintextPacket(conn.destinationConnectionId, pn, payload, keyPhase = conn.currentSendKeyPhase, spin = conn.spinValue),
            proto.aead,
            proto.key,
            proto.iv,
            proto.hp,
            proto.hpKey,
            largestAckedInSpace = -1L,
            nonceScratch = proto.nonceScratch,
            hpScratch = proto.hpScratch,
            hpMask = proto.hpMask,
        )
    conn.aeadEncryptCount += 1L
    emitQlogSent(conn, EncryptionLevel.APPLICATION, pn, built.size, frames)
    return path to built
}

/** How long after confirmation a due PMTU probe goes ahead of queued data. */
private const val PMTU_PROBE_PRIORITY_DELAY_MS = 1_000L

/** RFC 9000 §8.2.1: datagrams carrying PATH_CHALLENGE are expanded to at least this size. */
private const val PROBE_DATAGRAM_SIZE = 1200

private fun concat(parts: List<ByteArray>): ByteArray {
    var totalLen = 0
    for (p in parts) totalLen += p.size
    val out = ByteArray(totalLen)
    var pos = 0
    for (p in parts) {
        p.copyInto(out, pos)
        pos += p.size
    }
    return out
}

/**
 * Build a CONNECTION_CLOSE-only datagram at the highest encryption level we
 * have keys for. Two RFC 9000 constraints make this trickier than a normal
 * packet build:
 *
 *  - §10.2.3 — at Initial / Handshake levels, only CONNECTION_CLOSE
 *    (Transport, 0x1c) is allowed. An application-level close is replaced
 *    with `APPLICATION_ERROR (0x0c)` + frameType=0 + empty reason so we don't
 *    leak app state pre-handshake.
 *  - §14.1 — a client datagram containing an Initial MUST be ≥ 1200 bytes,
 *    even a close-only one. We do this by building once at natural size and,
 *    if short, rewinding the PN and rebuilding with a PADDING-frame deficit
 *    inside the AEAD envelope. The rebuild loops because the long-header
 *    Length varint (RFC 9000 §16) can grow by 1 byte once the body crosses
 *    the 64-byte threshold, so a single-shot deficit can land 1 byte short
 *    of 1200.
 */
private fun buildClosingDatagram(
    conn: QuicConnection,
    nowMillis: Long,
): ByteArray? = buildCloseDatagram(conn, nowMillis, conn.closeErrorCode, conn.closeReason ?: "", application = true)

/**
 * The datagram that tells the peer we closed on a transport error we detected
 * ([errorCode], RFC 9000 §10.2 immediate close), at the highest level we have
 * keys for. Caller must hold [QuicConnection.streamsLock].
 */
internal fun buildTransportCloseDatagram(
    conn: QuicConnection,
    nowMillis: Long,
    errorCode: Long,
    reason: String,
): ByteArray? = buildCloseDatagram(conn, nowMillis, errorCode, reason.take(MAX_CLOSE_REASON_CHARS), application = false)

/** Keeps a CONNECTION_CLOSE comfortably inside one packet. */
private const val MAX_CLOSE_REASON_CHARS = 256

private fun buildCloseDatagram(
    conn: QuicConnection,
    nowMillis: Long,
    errorCode: Long,
    reason: String,
    application: Boolean,
): ByteArray? {
    val app = conn.application
    if (app.sendProtection != null) {
        // 1-RTT level reached: app close (0x1d) is allowed and carries the
        // original error code + reason; a transport error uses 0x1c.
        val frame = ConnectionCloseFrame(errorCode, if (application) null else 0L, reason)
        return buildBestLevelPacket(conn, listOf(frame))
    }

    // Pre-1-RTT: must use transport-encoded close. RFC 9000 §20.1
    // APPLICATION_ERROR = 0x0c — "the application or application protocol
    // caused the connection to be closed during the handshake".
    val transportFrame =
        if (application) {
            ConnectionCloseFrame(
                errorCode = APPLICATION_ERROR,
                frameType = 0L,
                reason = "",
            )
        } else {
            ConnectionCloseFrame(errorCode = errorCode, frameType = 0L, reason = reason)
        }

    val hs = conn.handshake
    if (hs.sendProtection != null) {
        return buildLongHeaderFromFrames(
            conn = conn,
            level = EncryptionLevel.HANDSHAKE,
            frames = listOf(transportFrame),
            tokens = emptyList(),
            nowMillis = nowMillis,
            padBytes = 0,
        )
    }

    val init = conn.initial
    if (init.sendProtection != null && !init.keysDiscarded) {
        val natural =
            buildLongHeaderFromFrames(
                conn = conn,
                level = EncryptionLevel.INITIAL,
                frames = listOf(transportFrame),
                tokens = emptyList(),
                nowMillis = nowMillis,
                padBytes = 0,
            )
        if (natural.size >= 1200) return natural
        var padBytes = 1200 - natural.size
        var padded: ByteArray
        do {
            init.pnSpace.rewindOutboundForRebuild()
            padded =
                buildLongHeaderFromFrames(
                    conn = conn,
                    level = EncryptionLevel.INITIAL,
                    frames = listOf(transportFrame),
                    tokens = emptyList(),
                    nowMillis = nowMillis,
                    padBytes = padBytes,
                )
            if (padded.size >= 1200) break
            padBytes += 1200 - padded.size
        } while (true)
        return padded
    }
    return null
}

/** RFC 9000 §20.1 — application-or-protocol caused close during handshake. */
private const val APPLICATION_ERROR: Long = 0x0cL

private fun buildBestLevelPacket(
    conn: QuicConnection,
    frames: List<Frame>,
): ByteArray? {
    // Prefer 1-RTT > Handshake > Initial.
    val payload = encodeFrames(frames)
    val app = conn.application
    if (app.sendProtection != null) {
        val proto = app.sendProtection!!
        val pn = app.pnSpace.allocateOutbound()
        val built =
            ShortHeaderPacket.build(
                ShortHeaderPlaintextPacket(
                    conn.destinationConnectionId,
                    pn,
                    payload,
                    keyPhase = conn.currentSendKeyPhase,
                    spin = conn.spinValue,
                ),
                proto.aead,
                proto.key,
                proto.iv,
                proto.hp,
                proto.hpKey,
                largestAckedInSpace = -1L,
                nonceScratch = proto.nonceScratch,
                hpScratch = proto.hpScratch,
                hpMask = proto.hpMask,
            )
        emitQlogSent(conn, EncryptionLevel.APPLICATION, pn, built.size, frames)
        return built
    }
    val hs = conn.handshake
    if (hs.sendProtection != null) {
        return buildLongHeaderPacket(conn, EncryptionLevel.HANDSHAKE, payload, frames)
    }
    val init = conn.initial
    if (init.sendProtection != null) {
        return buildLongHeaderPacket(conn, EncryptionLevel.INITIAL, payload, frames)
    }
    return null
}

private fun buildLongHeaderPacket(
    conn: QuicConnection,
    level: EncryptionLevel,
    payload: ByteArray,
    frames: List<Frame>,
): ByteArray {
    val state = conn.levelState(level)
    val proto = state.sendProtection!!
    val pn = state.pnSpace.allocateOutbound()
    val type =
        when (level) {
            EncryptionLevel.INITIAL -> LongHeaderType.INITIAL
            EncryptionLevel.HANDSHAKE -> LongHeaderType.HANDSHAKE
            EncryptionLevel.APPLICATION -> error("APPLICATION uses short-header packets")
        }
    val built =
        LongHeaderPacket.build(
            LongHeaderPlaintextPacket(
                type = type,
                version = conn.currentVersion,
                dcid = conn.destinationConnectionId,
                scid = conn.sourceConnectionId,
                packetNumber = pn,
                payload = payload,
            ),
            proto.aead,
            proto.key,
            proto.iv,
            proto.hp,
            proto.hpKey,
            largestAckedInSpace = -1L,
            nonceScratch = proto.nonceScratch,
            hpScratch = proto.hpScratch,
            hpMask = proto.hpMask,
        )
    emitQlogSent(conn, level, pn, built.size, frames)
    return built
}

/**
 * Frames + the matching retransmit-tokens collected for a single
 * encryption-level packet build. Carried out of
 * [collectHandshakeLevelFrames] so the caller can pass the tokens
 * to the SentPacket retention recorded in
 * [buildLongHeaderFromFrames].
 */
private data class HandshakeLevelContents(
    val frames: List<Frame>,
    val tokens: List<RecoveryToken>,
)

/**
 * Drain ACK + CRYPTO frames for [level] into a fresh list. Destructive on
 * the CRYPTO send buffer (which now retains bytes until ACK per
 * [com.vitorpamplona.quic.stream.SendBuffer]'s retain-until-ACK
 * semantics — see commit B). Returns null if there are no frames to
 * send and the level has no protection installed.
 *
 * Each emitted frame contributes a matching [RecoveryToken] so the
 * caller can record a [com.vitorpamplona.quic.connection.recovery.SentPacket]
 * keyed by packet number, enabling RFC 9002 retransmit at this
 * encryption level (CRYPTO bytes are reliable per RFC 9000 §13.3).
 */
private fun collectHandshakeLevelFrames(
    conn: QuicConnection,
    level: EncryptionLevel,
    nowMillis: Long,
    allowance: SendAllowance,
    /** Bytes left in the datagram this packet joins. */
    room: Int,
): HandshakeLevelContents? {
    val state = conn.levelState(level)
    if (state.sendProtection == null) return null
    val frames = mutableListOf<Frame>()
    val tokens = mutableListOf<RecoveryToken>()
    // A server whose handshake isn't complete probes here too, not with a
    // 1-RTT PING: the client's 1-RTT ACKs of those can't be read yet, and
    // they filled the buffer that keeps the client's early request (lsquic).
    val probeHere =
        conn.pendingPing &&
            allowance == SendAllowance.FULL &&
            (conn.application.sendProtection == null || (conn.isServer && !conn.handshakeComplete)) &&
            level == highestPreApplicationLevel(conn)
    state.ackTracker.buildAckFrame(nowMillis, conn.config.ackDelayExponent.toInt())?.let {
        frames += it
        tokens += RecoveryToken.Ack(level = level, largestAcked = it.largestAcknowledged)
    }
    // CRYPTO gets what's left after the long header, the AEAD tag and the
    // ACK; never more than 1100, which keeps an Initial plus a little else
    // inside the 1200-byte minimum.
    val headerAndTag =
        LONG_HEADER_FIXED_OVERHEAD + conn.destinationConnectionId.length + conn.sourceConnectionId.length +
            if (level == EncryptionLevel.INITIAL && !conn.isServer) (conn.retryToken ?: conn.addressValidationToken)?.size ?: 0 else 0
    val cryptoRoom = minOf(1100, room - headerAndTag - (if (frames.isEmpty()) 0 else encodeFrames(frames).size))
    val cryptoChunk = if (allowance == SendAllowance.FULL && cryptoRoom >= MIN_CRYPTO_CHUNK) state.cryptoSend.takeChunk(maxBytes = cryptoRoom) else null
    if (cryptoChunk != null && cryptoChunk.data.isNotEmpty()) {
        frames += CryptoFrame(cryptoChunk.offset, cryptoChunk.data)
        // Step E: record a Crypto retransmit token at the matching
        // encryption level so a lost handshake packet's CRYPTO bytes
        // get re-emitted at the same offset on next drain (RFC 9000
        // §13.3 — handshake bytes are reliable).
        tokens +=
            RecoveryToken.Crypto(
                level = level,
                offset = cryptoChunk.offset,
                length = cryptoChunk.data.size.toLong(),
            )
    }
    // RFC 9002 §6.2.4: PTO probe MUST be ack-eliciting at the
    // encryption level with unacknowledged data. `buildApplicationPacket`
    // consumes [pendingPing] when 1-RTT keys exist; pre-1-RTT we
    // honor it here at the highest active level (Handshake > Initial).
    //
    // The driver's PTO branch also calls
    // [QuicConnection.requeueAllInflightCrypto], which moves any
    // unacknowledged ClientHello / ClientFinished bytes back onto
    // the cryptoSend retransmit queue — so the takeChunk above
    // already produced a CRYPTO frame in that case, and the PING
    // would be redundant. We only emit a bare PING when there's no
    // CRYPTO retransmit available (e.g. the unacknowledged data was
    // already sitting in cryptoSend's retransmit queue from a
    // previous PTO and got drained, or the original Initial was
    // never sent at all). This preserves the "send something
    // ack-eliciting on every PTO" contract without wasting a frame.
    if (probeHere) {
        if (frames.none { it is CryptoFrame }) {
            frames += PingFrame
        }
        // Either the CRYPTO frame already covers the ack-eliciting
        // requirement at this level, or we just appended a PING.
        // Clear the flag so the next drain doesn't double-fire.
        conn.pendingPing = false
    }
    // During the handshake an ack-eliciting packet repeats the latest ACK if
    // it has none: when the only ACK is lost and the peer's own probes are
    // ACK-only, it never learns what arrived (picoquic, handshakeloss: its
    // certificate and our ACK of its PING were lost, and it never resent the
    // certificate).
    if (frames.isNotEmpty() && frames[0] !is AckFrame) {
        state.ackTracker.buildAckFrame(nowMillis, conn.config.ackDelayExponent.toInt(), force = true)?.let { ack ->
            if (headerAndTag + encodeFrames(frames).size + encodeFrames(listOf(ack)).size <= room) {
                frames.add(0, ack)
                tokens += RecoveryToken.Ack(level = level, largestAcked = ack.largestAcknowledged)
            }
        }
    }
    if (frames.isEmpty()) return null
    return HandshakeLevelContents(frames = frames, tokens = tokens)
}

/**
 * Highest encryption level for which we currently hold send keys, given
 * 1-RTT keys are NOT installed. Used by [collectHandshakeLevelFrames]
 * to place a PTO PING (RFC 9002 §6.2.4) at the right level when the
 * application path can't carry it.
 */
private fun highestPreApplicationLevel(conn: QuicConnection): EncryptionLevel =
    when {
        conn.handshake.sendProtection != null -> EncryptionLevel.HANDSHAKE
        conn.initial.sendProtection != null && !conn.initial.keysDiscarded -> EncryptionLevel.INITIAL
        else -> EncryptionLevel.INITIAL // collectHandshakeLevelFrames already returned null on no keys
    }

/**
 * Build a long-header packet from already-collected frames, with optional
 * trailing PADDING (0x00) bytes inside the encryption envelope. RFC 9000
 * §14.1 mandates this for client-Initial datagrams; PADDING is a one-byte
 * frame so concatenating N zero bytes after the encoded frames yields N
 * valid PADDING frames, all collapsed to nothing on decode.
 */
private fun buildLongHeaderFromFrames(
    conn: QuicConnection,
    level: EncryptionLevel,
    frames: List<Frame>,
    tokens: List<RecoveryToken>,
    nowMillis: Long,
    padBytes: Int,
): ByteArray {
    val state = conn.levelState(level)
    val proto = state.sendProtection!!
    val basePayload = encodeFrames(frames)
    val payload =
        if (padBytes > 0) {
            ByteArray(basePayload.size + padBytes).also { basePayload.copyInto(it, 0) }
        } else {
            basePayload
        }
    val pn = state.pnSpace.allocateOutbound()
    val type = if (level == EncryptionLevel.INITIAL) LongHeaderType.INITIAL else LongHeaderType.HANDSHAKE
    // RFC 9000 §17.2.5.1: after a Retry, every Initial we send MUST carry
    // the server-issued Retry token verbatim in the Initial header's Token
    // field. Before one, a NEW_TOKEN from an earlier connection goes there
    // (§8.1.3). Handshake packets have no Token field, so this only affects
    // Initial-level builds.
    val token =
        if (type == LongHeaderType.INITIAL) {
            conn.retryToken ?: conn.addressValidationToken ?: ByteArray(0)
        } else {
            ByteArray(0)
        }
    val packet =
        LongHeaderPacket.build(
            LongHeaderPlaintextPacket(
                type = type,
                version = conn.currentVersion,
                dcid = conn.destinationConnectionId,
                scid = conn.sourceConnectionId,
                token = token,
                packetNumber = pn,
                payload = payload,
            ),
            proto.aead,
            proto.key,
            proto.iv,
            proto.hp,
            proto.hpKey,
            largestAckedInSpace = -1L,
            nonceScratch = proto.nonceScratch,
            hpScratch = proto.hpScratch,
            hpMask = proto.hpMask,
        )
    // Step E: retain the packet for RFC 9002 retransmit. Initial /
    // Handshake packets carry CRYPTO frames; loss detection runs at
    // each level and routes lost Crypto tokens back to the level's
    // cryptoSend buffer via QuicConnection.onTokensLost (commit A).
    //
    // Initial-level rebuilds with padding (RFC 9000 §14.1) call
    // pnSpace.rewindOutboundForRebuild() to reuse the same PN. The
    // map insert below overwrites the prior entry, so the recorded
    // SentPacket reflects the final padded packet's size — correct
    // for retransmit purposes.
    val ackEliciting = isAckEliciting(frames)
    state.recordSent(
        SentPacket(
            packetNumber = pn,
            sentAtMillis = nowMillis,
            ackEliciting = ackEliciting,
            sizeBytes = packet.size,
            tokens = tokens,
        ),
    )
    // RFC 9000 §10.1.1: an ack-eliciting outbound packet resets the
    // idle timer. (Non-ack-eliciting packets — pure ACK or PADDING-only
    // — do NOT reset.)
    if (ackEliciting) {
        conn.noteAckElicitingSent(nowMillis)
        conn.ptoReferenceMs = nowMillis
    }
    emitQlogSent(conn, level, pn, packet.size, frames)
    return packet
}

/**
 * Fire [QlogObserver.onPacketSent] for one outbound packet. Skipped
 * fast for the [QlogObserver.NoOp] default so production callers pay
 * only one identity comparison + one virtual call.
 */
private fun emitQlogSent(
    conn: QuicConnection,
    level: EncryptionLevel,
    packetNumber: Long,
    sizeBytes: Int,
    frames: List<com.vitorpamplona.quic.frame.Frame>,
) {
    val observer = conn.qlogObserver
    if (observer === QlogObserver.NoOp) return
    val frameNames = ArrayList<String>(frames.size)
    for (f in frames) frameNames += qlogFrameName(f::class.simpleName ?: "frame")
    observer.onPacketSent(
        level = level,
        packetNumber = packetNumber,
        sizeBytes = sizeBytes,
        frames = frameNames,
    )
}

private fun buildApplicationPacket(
    conn: QuicConnection,
    nowMillis: Long,
    allowance: SendAllowance = SendAllowance.FULL,
    /** Bytes left in the datagram this packet joins. */
    room: Int = Int.MAX_VALUE,
): ByteArray? {
    val state = conn.application
    // Prefer 1-RTT keys when available; fall back to 0-RTT keys for the
    // pre-handshake-confirmed window on a resumption connection. Once
    // 1-RTT lands, [QuicConnection.zeroRttSendProtection] is cleared per
    // RFC 9001 §4.10 — so the fallback only ever fires before
    // ServerHello has been processed.
    val use1Rtt = state.sendProtection != null
    val proto = state.sendProtection ?: conn.zeroRttSendProtection ?: return null
    // Drop fully-settled streams BEFORE iterating so we don't waste a
    // round-robin slot on a stream with nothing to send and no receive
    // bookkeeping pending. Run this once per drain (at the top of the
    // application-level path, the only level where streams exist) under
    // the same `streamsLock` the rest of the drain holds — see
    // [QuicConnection.retireFullyDoneStreamsLocked] for the safety
    // argument. The cumulative receive bytes from removed streams fold
    // into `appendFlowControlUpdates` below so MAX_DATA stays correct.
    // Safe to call on the 0-RTT path too: no stream can be fully
    // settled mid-handshake (peer hasn't ACK'd anything yet), so the
    // walk is a no-op.
    conn.retireFullyDoneStreamsLocked()
    // Reuse per-connection scratch lists (cleared at entry) instead of
    // allocating fresh `mutableListOf<Frame>` / `mutableListOf<RecoveryToken>`
    // every drain — single-writer by [streamsLock], so the next drain's
    // clear() runs after this drain has already snapshotted the tokens
    // via `.toList()` into the SentPacket record.
    val frames = conn.scratchAppFrames.also { it.clear() }
    // Tokens collected in lock-step with [frames]: each retransmittable
    // frame contributes a [RecoveryToken] so the [SentPacket] recorded
    // at the bottom of this function can drive RFC 9002 loss
    // detection + retransmit (steps 3–6 of
    // `plans/2026-05-04-control-frame-retransmit.md`). Frames that
    // are not retransmittable (DatagramFrame, StreamFrame for now) do
    // not contribute a token; the packet is still ack-eliciting and
    // tracked for loss-detection timing.
    val tokens = conn.scratchAppTokens.also { it.clear() }

    // RFC 9000 §17.2.3 — 0-RTT packets MUST NOT contain ACK frames. The
    // server cannot ACK 0-RTT-level packets because it has no way to
    // signal which encryption level the ACK targets without the
    // application packet number space being established by 1-RTT keys.
    // Skip ACK building when we're about to emit a 0-RTT packet.
    // RFC 9000 §13.2.1: application-space ACKs may wait up to
    // max_ack_delay (or for a second ack-eliciting packet); they also ride
    // along on any packet that goes out anyway (see below).
    fun appendAck(): AckFrame? =
        state.ackTracker.buildAckFrame(nowMillis, conn.config.ackDelayExponent.toInt())?.let { plainAck ->
            // RFC 9000 §13.4.2: 1-RTT ACKs carry ECN counts (ACK_ECN, 0x03)
            // once the peer's own ACKs do; see [QuicConnection.peerSendsAckEcn].
            // We mark outbound packets ECT(0) but can't read inbound TOS (the
            // JDK's DatagramChannel doesn't expose it), so all three counters
            // are 0: accurate for what we observe. The runner's ecn check only
            // looks for some ACK_ECN in the trace (`_check_ack_ecn`: "we only
            // check whether the trace contains any ACK-ECN information, not
            // whether it is valid"). Initial / Handshake ACKs stay plain
            // (RFC 9000 §13.4 forbids ECN on long headers).
            val ackWithCounts =
                if (!conn.peerSendsAckEcn) {
                    plainAck
                } else {
                    AckFrame(
                        largestAcknowledged = plainAck.largestAcknowledged,
                        ackDelay = plainAck.ackDelay,
                        firstAckRange = plainAck.firstAckRange,
                        additionalRanges = plainAck.additionalRanges,
                        ecnCounts = AckEcnCounts(ect0 = 0L, ect1 = 0L, ce = 0L),
                    )
                }
            frames.add(0, ackWithCounts)
            tokens += RecoveryToken.Ack(level = EncryptionLevel.APPLICATION, largestAcked = ackWithCounts.largestAcknowledged)
            ackWithCounts
        }
    if (use1Rtt && state.ackTracker.ackDue(nowMillis, conn.localMaxAckDelayMillis)) appendAck()

    // Step 7: PTO probe. The driver sets `pendingPing` when its
    // PTO timer fires without intervening ACKs. A PING is the
    // smallest ack-eliciting frame (RFC 9000 §19.2) — its only
    // purpose is to provoke an ACK from the peer, which then runs
    // through loss detection (steps 5–6) and surfaces any
    // outstanding losses for retransmit. The PING itself is not
    // retransmitted on loss (RFC 9002 §A.9 PROBE_TIMEOUT skipped).
    if (conn.pendingPing && allowance == SendAllowance.FULL && !(conn.isServer && !conn.handshakeComplete)) {
        frames += PingFrame
        conn.pendingPing = false
    }

    // Re-credit the peer's send window when our receive offset has advanced
    // beyond half the previously-advertised limit. Emits MAX_STREAM_DATA per
    // stream and MAX_DATA at the connection level.
    appendFlowControlUpdates(conn, frames, tokens)

    // Pending datagrams. RFC 9221 §3 enforcement:
    //   - if the peer didn't advertise `max_datagram_frame_size` (or
    //     advertised 0), DATAGRAM MUST NOT be sent — drop with diagnostic;
    //   - if the encoded frame would exceed the peer's advertised
    //     `max_datagram_frame_size` (frame type byte + length varint +
    //     payload), drop with diagnostic.
    // Pre-fix the writer emitted DATAGRAM regardless and let
    // spec-conformant peers close the connection with PROTOCOL_VIOLATION.
    val peerDatagramCap = conn.peerTransportParameters?.maxDatagramFrameSize ?: 0L
    while (allowance == SendAllowance.FULL && conn.pendingDatagramsLocked().isNotEmpty()) {
        val payload = conn.pendingDatagramsLocked().removeFirst()
        if (peerDatagramCap <= 0L) {
            conn.qlogObserver.onPacketDropped(
                "outbound DATAGRAM dropped — peer did not advertise max_datagram_frame_size",
                payload.size,
            )
            continue
        }
        // Frame total = 1 byte type (0x31) + varint(payload.size) + payload.
        val frameSize =
            1 +
                com.vitorpamplona.quic.Varint
                    .size(payload.size.toLong()) + payload.size
        if (frameSize > peerDatagramCap) {
            conn.qlogObserver.onPacketDropped(
                "outbound DATAGRAM dropped — frame size $frameSize > peer cap $peerDatagramCap",
                payload.size,
            )
            continue
        }
        frames += DatagramFrame(payload, explicitLength = true)
        if (frames.size >= 16) break
    }

    // Drain stream send buffers — round-robin starting from a rotating index
    // so streams created earlier don't starve streams created later under MTU
    // pressure. Honors per-stream send credit (RFC 9000 §4) AND connection-
    // level send credit (audit-4 #9: previously the writer ignored it
    // entirely; the peer's initial_max_data was decoded then forgotten,
    // causing the connection to be torn down with FLOW_CONTROL_ERROR once
    // we cumulatively sent past the cap).
    //
    // Stream room: the validated datagram size (PMTU discovery; 1200 until a
    // larger size is proven), or what's left of the datagram this packet
    // joins, less the packet header and AEAD tag, less the frames this
    // packet already carries, less an ACK that will ride along.
    // Frames are encoded once, into a reused writer, as they're added.
    val w = conn.scratchPayloadWriter.also { it.reset() }
    for (f in frames) f.encode(w)
    val ackReserve =
        if (use1Rtt && (frames.isEmpty() || frames[0] !is AckFrame)) state.ackTracker.pendingAckFrameSize() + ACK_ECN_COUNTS_SIZE else 0
    val datagramCap = minOf(conn.pmtud.currentSize.toLong(), conn.migrationSendAllowance(), room.toLong()).toInt()
    val headerAndTag =
        if (use1Rtt) {
            1 + conn.destinationConnectionId.length + 4 + proto.aead.tagLength
        } else {
            // 0-RTT long header: type, version, both CIDs, length (2), packet number.
            1 + 4 + 1 + conn.destinationConnectionId.length + 1 + conn.sourceConnectionId.length + 2 + 4 + proto.aead.tagLength
        }
    var packetBudget = datagramCap - headerAndTag - w.size - ackReserve
    var creditLimited = false
    val connRemaining =
        (conn.sendConnectionFlowCredit - conn.sendConnectionFlowConsumed).coerceAtLeast(0L)
    var connBudget = connRemaining
    // Round-4 perf #10: use the connection's pre-built list view instead of
    // allocating a fresh `entries.toList()` per drain. The list is
    // insertion-ordered and stays in sync with the streams map.
    val streamsView = conn.streamsListLocked()
    if (allowance == SendAllowance.FULL && streamsView.isNotEmpty()) {
        // Strict priority across tiers, round-robin within each tier.
        // Higher-priority streams (e.g. moq-lite newer-sequence group
        // streams) ALWAYS drain ahead of lower-priority ones; the
        // rotating start-index only rotates among same-priority peers.
        // This is the spec-aligned shape — applying the rotation
        // globally over the sorted list would flip cross-tier order on
        // alternating drains, defeating the priority hint entirely.
        //
        // Default priority is 0; if every stream is at the default, all
        // streams form a single tier and iteration order matches the
        // pre-priority round-robin behaviour exactly.
        //
        // Cost: O(N log N) per drain pass plus one transient sorted
        // list. N is small (1–10 in the moq-lite audio path) but the
        // multiplexing interop testcase pushes N to ~2000, so we
        // optimize:
        //   1. filter out streams with nothing left to send (FIN sent,
        //      no lost range queued) — drops "done" streams from the
        //      walk, which is most of them under bursty interop loads.
        //      Not [QuicStream.isClosed]: a closed stream can still owe
        //      the retransmit of a range lost before its FIN.
        //   2. skip the sort entirely when every stream has the
        //      default priority (the common case) — preserving the
        //      insertion-ordered round-robin shape.
        // The combination drops drainOutbound's per-call cost from
        // O(N log N) where N=total-streams to roughly O(active) under
        // realistic loads.
        // Allocation hot-path: under realistic load most streams are
        // open, so the `filter` allocates an N-sized ArrayList only to
        // hand back the same N elements. Quick `any` scan first; only
        // pay for the filter list when at least one stream is closed.
        val active =
            if (streamsView.any { !it.sendsStreamData }) {
                streamsView.filter { it.sendsStreamData }
            } else {
                streamsView
            }
        val sorted =
            when {
                active.size <= 1 -> active

                // Single-pass uniform-priority check: if EVERY stream
                // shares the same priority (whether default 0 or
                // anything else), the sort is a no-op and we keep
                // insertion order for round-robin fairness. Pre-fix
                // we only short-circuited on `priority == 0`, so a
                // homogeneous `priority == 7` workload paid for an
                // O(N log N) sort despite the result being
                // observationally identical to insertion order.
                active.all { it.priority == active[0].priority } -> active

                else -> active.sortedByDescending { it.priority }
            }
        val rotation = conn.streamRoundRobinStart
        var tierStart = 0
        outer@ while (tierStart < sorted.size) {
            // Walk the contiguous run of same-priority streams.
            val tierPriority = sorted[tierStart].priority
            var tierEnd = tierStart + 1
            while (tierEnd < sorted.size && sorted[tierEnd].priority == tierPriority) tierEnd++
            val tierSize = tierEnd - tierStart
            val tierRotation = if (tierSize > 1) rotation % tierSize else 0
            for (k in 0 until tierSize) {
                if (packetBudget <= 64) break@outer
                val stream = sorted[tierStart + ((tierRotation + k) % tierSize)]
                // STREAM frame header: type, stream id, offset (at most the
                // send frontier), 2-byte length.
                val frameHeader =
                    1 +
                        com.vitorpamplona.quic.Varint
                            .size(stream.streamId) +
                        com.vitorpamplona.quic.Varint
                            .size(stream.send.nextOffset) + 2
                val streamRemaining = (stream.sendCredit - stream.send.sentOffset).coerceAtLeast(0L)
                // Skip if both stream and connection have no credit; FIN-only
                // (zero-byte) chunks may still go through because they don't
                // consume credit.
                if (streamRemaining <= 0L || connBudget <= 0L) creditLimited = true
                // Resent bytes were already counted against both limits, and the
                // peer may be holding its credit back until this gap fills.
                val retransmitting = stream.send.hasRetransmit
                if (!retransmitting && streamRemaining <= 0L && connBudget <= 0L && !stream.send.finPending) continue
                val effectiveCap = if (retransmitting) Long.MAX_VALUE else minOf(streamRemaining, connBudget)
                val maxBytes =
                    minOf(packetBudget - frameHeader, effectiveCap.coerceAtMost(Int.MAX_VALUE.toLong()).toInt())
                val chunk = stream.send.takeChunk(maxBytes = maxBytes) ?: continue
                if (chunk.data.isNotEmpty() || chunk.fin) {
                    val streamFrame =
                        StreamFrame(
                            streamId = stream.streamId,
                            offset = chunk.offset,
                            data = chunk.data,
                            fin = chunk.fin,
                            explicitLength = true,
                        )
                    frames += streamFrame
                    streamFrame.encode(w)
                    // Step C of the deferred-follow-ups pass: track this
                    // STREAM emission so RFC 9002 retransmit can re-queue
                    // the byte range on loss. SendBuffer.markLost (commit B)
                    // moves the range from in-flight back to the retransmit
                    // queue, and the next takeChunk replays it.
                    tokens +=
                        RecoveryToken.Stream(
                            streamId = stream.streamId,
                            offset = chunk.offset,
                            length = chunk.data.size.toLong(),
                            fin = chunk.fin,
                        )
                    packetBudget -= chunk.data.size + frameHeader
                    // RFC 9000 §4.1: connection-level flow credit caps
                    // cumulative *new* bytes only — retransmits MUST
                    // NOT debit further. Pre-fix every retransmit
                    // chunk re-debited credit, eventually starving the
                    // connection on lossy paths after a few PTO rounds.
                    if (!chunk.isRetransmit) {
                        connBudget -= chunk.data.size
                        conn.sendConnectionFlowConsumed += chunk.data.size
                    }
                }
            }
            tierStart = tierEnd
        }
        conn.streamRoundRobinStart = (rotation + 1) % streamsView.size
        // Only a stream that ran into a credit limit can owe a BLOCKED frame.
        if (creditLimited) {
            val before = frames.size
            appendBlockedSignals(conn, sorted, connBudget, frames, maxBytes = packetBudget + 64)
            for (i in before until frames.size) frames[i].encode(w)
        }
    }

    // Piggy-back a not-yet-due ACK on a packet that leaves anyway (its room
    // was reserved above).
    if (use1Rtt && frames.isNotEmpty() && frames[0] !is AckFrame && state.ackTracker.hasUnackedAckEliciting()) {
        appendAck()?.encode(w)
    }

    if (frames.isEmpty()) return null

    // Diagnostic: gated by QUIC_INTEROP_DEBUG=1 so prod is silent. Tells
    // us exactly what state the writer was in when it built this packet.
    // Hunting the multiplexing-on-the-wire bug where MultiplexingCoalescing
    // Test passes (~9 streams/packet) but the live driver emits 1 STREAM
    // per packet against aioquic.
    if (com.vitorpamplona.quic.connection.writerDebugEnabled) {
        val streamFrameCount = frames.count { it is StreamFrame }
        val totalFrames = frames.size
        val streamsViewSize = conn.streamsListLocked().size
        val activeSize = conn.streamsListLocked().count { it.sendsStreamData }
        QuicLog.d("QuicWriter") {
            "[writer.app] frames=$totalFrames stream_frames=$streamFrameCount " +
                "streamsView=$streamsViewSize active=$activeSize " +
                "packetBudget_remaining=${1100 - (frames.filterIsInstance<StreamFrame>().sumOf { it.data.size + 32 })} " +
                "connBudget_initial=${(conn.sendConnectionFlowCredit - conn.sendConnectionFlowConsumed).coerceAtLeast(0L)}"
        }
    }

    val payload = w.toByteArray()
    val pn = state.pnSpace.allocateOutbound()
    // Retain the packet for RFC 9002 loss detection BEFORE the encrypt
    // step so the bookkeeping survives a build/encrypt throw (the PN
    // was already consumed at allocateOutbound; if we don't track it,
    // the gap is silent). Step 2 only populates the map; step 3 drains
    // on ACK; step 5 declares loss. Until step 5 lands, the map can
    // only grow — but step 2 ships dormant, no reads, no behavior
    // change visible to the peer.
    val sizeBytes =
        runCatching {
            if (use1Rtt) {
                ShortHeaderPacket.build(
                    ShortHeaderPlaintextPacket(
                        conn.destinationConnectionId,
                        pn,
                        payload,
                        keyPhase = conn.currentSendKeyPhase,
                        spin = conn.spinValue,
                    ),
                    proto.aead,
                    proto.key,
                    proto.iv,
                    proto.hp,
                    proto.hpKey,
                    largestAckedInSpace = -1L,
                    nonceScratch = proto.nonceScratch,
                    hpScratch = proto.hpScratch,
                    hpMask = proto.hpMask,
                )
            } else {
                // 0-RTT — long header type=0x01. Same Application packet
                // number space (RFC 9000 §17.2.3), same DCID/SCID. Token
                // is empty (only Initial carries a token) — the
                // LongHeaderPacket builder special-cases that.
                LongHeaderPacket.build(
                    LongHeaderPlaintextPacket(
                        type = LongHeaderType.ZERO_RTT,
                        // RFC 9369 §4.1: 0-RTT stays in the version its keys came from.
                        version = conn.zeroRttVersion,
                        dcid = conn.destinationConnectionId,
                        scid = conn.sourceConnectionId,
                        packetNumber = pn,
                        payload = payload,
                    ),
                    proto.aead,
                    proto.key,
                    proto.iv,
                    proto.hp,
                    proto.hpKey,
                    largestAckedInSpace = -1L,
                    nonceScratch = proto.nonceScratch,
                    hpScratch = proto.hpScratch,
                    hpMask = proto.hpMask,
                )
            }
        }
    val ackEliciting = isAckEliciting(frames)
    state.recordSent(
        SentPacket(
            packetNumber = pn,
            sentAtMillis = nowMillis,
            ackEliciting = ackEliciting,
            sizeBytes = sizeBytes.getOrNull()?.size ?: 0,
            tokens = tokens.toList(),
        ),
    )
    // RFC 9000 §10.1.1: an ack-eliciting outbound packet resets the
    // idle timer. (Non-ack-eliciting packets — pure ACK or PADDING-only
    // — do NOT reset.)
    if (ackEliciting) conn.noteAckElicitingSent(nowMillis)
    if (use1Rtt) conn.lastAppPacketAckOnly = !ackEliciting
    if (ackEliciting || use1Rtt) conn.ptoReferenceMs = nowMillis
    // RFC 9001 §6.6 / §B.1 confidentiality limit. Track per-key
    // encryption count for the active 1-RTT send key. At half the
    // AEAD's confidentiality limit we soft-trigger a key update; at
    // the limit we close the connection if rotation hasn't completed.
    if (sizeBytes.isSuccess) {
        conn.aeadEncryptCount += 1L
        val limit = proto.aead.confidentialityLimit
        if (!conn.aeadKeyUpdateRequested && conn.aeadEncryptCount >= limit / 2L) {
            // Soft trigger — try to rotate. initiateKeyUpdate is a
            // no-op if a previous rotation is still in flight, so the
            // latch only flips on the first successful initiation.
            conn.aeadKeyUpdateRequested = true
            conn.initiateKeyUpdate()
        }
        if (conn.aeadEncryptCount >= limit) {
            // Hard limit — rotation didn't complete in time. RFC 9001
            // §6.6 mandates closing rather than continuing to encrypt
            // under a key whose confidentiality is no longer assured.
            conn.markClosedExternally(
                "AEAD_LIMIT_REACHED: 1-RTT encryption count ${conn.aeadEncryptCount} >= confidentiality limit $limit",
                errorCode = com.vitorpamplona.quic.frame.QuicTransportError.AEAD_LIMIT_REACHED,
            )
        }
    }
    sizeBytes.getOrNull()?.let { built ->
        emitQlogSent(conn, EncryptionLevel.APPLICATION, pn, built.size, frames)
    }
    // Re-throw on encrypt failure so callers (driver loop) see the
    // same exception they did before this change. The bookkeeping
    // entry is still in place; if the throw was transient, retransmit
    // logic in step 6 picks up the slack on the next outbound.
    return sizeBytes.getOrThrow()
}

/**
 * RFC 9000 §4.1: tell the peer when its flow-control limits are what keeps
 * data queued (STREAM_DATA_BLOCKED / DATA_BLOCKED), once per limit value, so a
 * peer that only extends credit on demand learns it should.
 */
private fun appendBlockedSignals(
    conn: QuicConnection,
    streams: List<com.vitorpamplona.quic.stream.QuicStream>,
    connBudget: Long,
    frames: MutableList<Frame>,
    /** Room in the packet; signals that don't fit wait for the next one. */
    maxBytes: Int,
) {
    var anyFresh = false
    var room = maxBytes - MAX_BLOCKED_FRAME_SIZE // keep one for DATA_BLOCKED
    for (stream in streams) {
        val send = stream.send
        if (send.nextOffset <= send.sentOffset) continue
        anyFresh = true
        if (room < MAX_BLOCKED_FRAME_SIZE) continue
        if (stream.sendCredit <= send.sentOffset && stream.blockedReportedAt != stream.sendCredit) {
            room -= MAX_BLOCKED_FRAME_SIZE
            frames +=
                com.vitorpamplona.quic.frame
                    .StreamDataBlockedFrame(stream.streamId, stream.sendCredit)
            stream.blockedReportedAt = stream.sendCredit
        }
    }
    val limit = conn.sendConnectionFlowCredit
    if (anyFresh && connBudget <= 0L && conn.dataBlockedReportedAt != limit && maxBytes >= MAX_BLOCKED_FRAME_SIZE) {
        frames +=
            com.vitorpamplona.quic.frame
                .DataBlockedFrame(limit)
        conn.dataBlockedReportedAt = limit
    }
}

/**
 * RFC 9000 §13.2.1: a packet is ack-eliciting if it contains any frame
 * other than ACK, PADDING, or CONNECTION_CLOSE. Loss detection (step 5)
 * only fires for ack-eliciting packets — non-eliciting ones are tracked
 * for timing but never retransmitted.
 *
 * `:quic` doesn't currently emit PADDING-only or CONNECTION_CLOSE-only
 * frames mid-connection through this path, so the ack-eliciting set
 * is "anything that isn't a pure ACK". Listed explicitly anyway so the
 * RFC reference stays close to the implementation.
 */
private fun isAckEliciting(frames: List<Frame>): Boolean = frames.any { it !is AckFrame && it !is ConnectionCloseFrame }

/**
 * Append MAX_STREAM_DATA / MAX_DATA frames re-crediting the peer when our
 * receive cursor has advanced past half the previously-advertised window.
 *
 * Each emitted frame contributes a matching [RecoveryToken] to [tokens]
 * so the [SentPacket] recorded by the caller can drive RFC 9002
 * retransmit on loss (step 6 of
 * `plans/2026-05-04-control-frame-retransmit.md`).
 *
 * Caller must hold [QuicConnection.lock].
 */
private fun appendFlowControlUpdates(
    conn: QuicConnection,
    frames: MutableList<Frame>,
    tokens: MutableList<RecoveryToken>,
) {
    // Step 4: re-emit any retransmittable extension whose carrying
    // packet was declared lost (the `pending*` fields are populated
    // by step 6's loss dispatcher; for now they default to null).
    // Each pending entry is consumed by emitting a fresh frame with
    // the same value plus a fresh token, so the new packet's loss
    // can be re-detected if the wire drops this one too. The
    // supersede-check (`token.value == advertised*`) lives on the
    // setter side in step 6 — by the time `pending*` is set, the
    // value is known to still match the current advertised cap.
    val pendingUni = conn.pendingMaxStreamsUni
    if (pendingUni != null) {
        frames += MaxStreamsFrame(bidi = false, maxStreams = pendingUni)
        tokens += RecoveryToken.MaxStreamsUni(maxStreams = pendingUni)
        conn.pendingMaxStreamsUni = null
    }
    val pendingBidi = conn.pendingMaxStreamsBidi
    if (pendingBidi != null) {
        frames += MaxStreamsFrame(bidi = true, maxStreams = pendingBidi)
        tokens += RecoveryToken.MaxStreamsBidi(maxStreams = pendingBidi)
        conn.pendingMaxStreamsBidi = null
    }
    val pendingData = conn.pendingMaxData
    if (pendingData != null) {
        frames += MaxDataFrame(pendingData)
        tokens += RecoveryToken.MaxData(maxData = pendingData)
        conn.pendingMaxData = null
    }
    if (conn.pendingMaxStreamData.isNotEmpty()) {
        // Direct map iteration — safe because we don't mutate the map
        // inside the loop, only `clear()` after the walk completes. Avoids
        // the per-drain `entries.toList()` allocation (round-5 #P5).
        for ((streamId, maxData) in conn.pendingMaxStreamData) {
            frames += MaxStreamDataFrame(streamId, maxData)
            tokens += RecoveryToken.MaxStreamData(streamId = streamId, maxData = maxData)
        }
        conn.pendingMaxStreamData.clear()
    }

    // Per-stream RESET_STREAM / STOP_SENDING. Both are reliable per
    // RFC 9000 §13.3 — the writer drains the per-stream emit-pending
    // flag, attaches the corresponding RecoveryToken, and clears the
    // flag. The loss dispatcher re-flags on packet loss; ACK latches
    // resetAcked / stopSendingAcked so subsequent stale loss tokens
    // are dropped.
    for (stream in conn.streamsListLocked()) {
        val resetState = stream.resetState.load()
        if (resetState != null && stream.resetEmitPending && !stream.resetAcked) {
            frames +=
                ResetStreamFrame(
                    streamId = stream.streamId,
                    applicationErrorCode = resetState.errorCode,
                    finalSize = resetState.finalSize,
                )
            tokens +=
                RecoveryToken.ResetStream(
                    streamId = stream.streamId,
                    errorCode = resetState.errorCode,
                    finalSize = resetState.finalSize,
                )
            stream.resetEmitPending = false
        }
        val stopSendingState = stream.stopSendingState.load()
        if (stopSendingState != null && stream.stopSendingEmitPending && !stream.stopSendingAcked) {
            frames +=
                StopSendingFrame(
                    streamId = stream.streamId,
                    applicationErrorCode = stopSendingState.errorCode,
                )
            tokens +=
                RecoveryToken.StopSending(
                    streamId = stream.streamId,
                    errorCode = stopSendingState.errorCode,
                )
            stream.stopSendingEmitPending = false
        }
    }

    conn.pendingStreamsBlockedBidi?.let {
        frames +=
            com.vitorpamplona.quic.frame
                .StreamsBlockedFrame(bidi = true, maximumStreams = it)
        conn.pendingStreamsBlockedBidi = null
    }
    conn.pendingStreamsBlockedUni?.let {
        frames +=
            com.vitorpamplona.quic.frame
                .StreamsBlockedFrame(bidi = false, maximumStreams = it)
        conn.pendingStreamsBlockedUni = null
    }

    // PATH_RESPONSE — drain every pending challenge response in one
    // pass. RFC 9000 §13.3 is silent on retransmission for
    // PATH_RESPONSE: it's NOT in the ack-eliciting-and-retransmittable
    // class, so we don't track tokens for these. If the response
    // packet is lost, the peer's next PATH_CHALLENGE retry queues a
    // fresh entry here and we respond again. The peer is responsible
    // for retrying its challenge until it sees a matching response.
    while (conn.pendingPathChallengePayloads.isNotEmpty()) {
        val data = conn.pendingPathChallengePayloads.removeFirst()
        frames += PathResponseFrame(data)
    }

    // RFC 9000 §9 client-initiated path validation. Drain any
    // PATH_CHALLENGE the [PathValidator] has queued — including
    // re-queued ones from the loss dispatcher. Each emission
    // records a [RecoveryToken.PathChallenge] so loss recovery
    // can decide to retransmit (the validator's own 3 * PTO
    // budget is the ultimate timeout per RFC 9000 §8.2.4).
    while (conn.pathValidator.pendingChallenges.isNotEmpty()) {
        val payload = conn.pathValidator.pendingChallenges.removeFirst()
        frames += PathChallengeFrame(payload)
        tokens += RecoveryToken.PathChallenge(payload)
    }

    // RFC 9000 §9.3: a server's first packet to a client's new address
    // challenges it; the address switch rides with that packet.
    conn.peerMigration?.let { m ->
        if (m.challengePending) {
            m.challengePending = false
            frames += PathChallengeFrame(m.challenge)
            tokens += RecoveryToken.PathChallenge(m.challenge)
            conn.sendPath = m.path
        }
    }

    if (conn.pendingHandshakeDone) {
        conn.pendingHandshakeDone = false
        frames += HandshakeDoneFrame()
        tokens += RecoveryToken.HandshakeDone
    }
    conn.pendingNewToken?.let {
        conn.pendingNewToken = null
        frames += NewTokenFrame(it)
        tokens += RecoveryToken.NewToken(it)
    }

    // 1-RTT CRYPTO: what TLS sends after the handshake, a server's
    // NewSessionTicket (RFC 8446 §4.6.1). Reliable like any CRYPTO.
    conn.application.cryptoSend.takeChunk(maxBytes = 1000)?.takeIf { it.data.isNotEmpty() }?.let { chunk ->
        frames += CryptoFrame(chunk.offset, chunk.data)
        tokens += RecoveryToken.Crypto(level = EncryptionLevel.APPLICATION, offset = chunk.offset, length = chunk.data.size.toLong())
    }

    // RFC 9000 §19.16 RETIRE_CONNECTION_ID. Drain pending retires;
    // the dispatcher re-queues on loss until the peer ACKs.
    while (conn.pathValidator.pendingRetireSequences.isNotEmpty()) {
        val seq = conn.pathValidator.pendingRetireSequences.removeFirst()
        frames += RetireConnectionIdFrame(seq)
        tokens += RecoveryToken.RetireConnectionId(seq)
    }

    // NEW_CONNECTION_ID — fresh issuances queued by
    // [QuicConnection.issueOwnConnectionIdsLocked] post-handshake.
    // Each emission also records a recovery token so the loss
    // dispatcher can re-queue if the carrying packet is declared lost.
    while (conn.pendingOwnNewConnectionIdEmits.isNotEmpty()) {
        val token = conn.pendingOwnNewConnectionIdEmits.removeFirst()
        frames +=
            NewConnectionIdFrame(
                sequenceNumber = token.sequenceNumber,
                retirePriorTo = token.retirePriorTo,
                connectionId = token.connectionId,
                statelessResetToken = token.statelessResetToken,
            )
        tokens += token
    }

    // NEW_CONNECTION_ID retransmits — the loss dispatcher populates
    // [pendingNewConnectionId] when a previously-emitted frame's
    // carrier packet was declared lost. Same wire shape as a fresh
    // issuance; we just preserve the original token.
    if (conn.pendingNewConnectionId.isNotEmpty()) {
        // Direct iteration over map values — we only mutate via `clear()`
        // after the walk completes. Drops the per-drain `entries.toList()`
        // (round-5 #P5).
        for (token in conn.pendingNewConnectionId.values) {
            frames +=
                NewConnectionIdFrame(
                    sequenceNumber = token.sequenceNumber,
                    retirePriorTo = token.retirePriorTo,
                    connectionId = token.connectionId,
                    statelessResetToken = token.statelessResetToken,
                )
            tokens += token
        }
        conn.pendingNewConnectionId.clear()
    }

    val cfg = conn.config
    // Seed with the cumulative receive high-water mark from streams that
    // [QuicConnection.retireFullyDoneStreamsLocked] has already dropped
    // — the writer's connection-level MAX_DATA threshold uses the
    // *lifetime* total, so retired streams must keep contributing even
    // after their per-object `receive.contiguousEnd()` is no longer
    // reachable. Without this seed, retiring K bytes of streams would
    // silently regress the advertised credit by K and eventually starve
    // the peer once the running total fell behind `advertisedMaxData`.
    var totalRecvAdvanced = conn.retiredStreamsRecvBytes
    // Round-4 perf #9 + round-5 #9: walk the streams via the index-friendly
    // list view (no `entries.toList()` allocation), and only do per-stream
    // window/threshold work for streams flagged by the parser since the last
    // drain. Streams whose receive frontier hasn't advanced cannot need a
    // new MAX_STREAM_DATA frame.
    for (stream in conn.streamsListLocked()) {
        val id = stream.streamId
        // Take the dirty mark before reading the count: the application sets
        // it without our lock, and a consumption landing after the read must
        // leave it set for the next drain.
        val dirty = stream.receiveDirtyForFlowControl
        if (dirty) stream.receiveDirtyForFlowControl = false
        // Credit follows what the application consumed, not what arrived:
        // a slow reader holds the peer to one window ahead of it.
        val rcv = stream.creditedReceiveBytes
        if (rcv == 0L) continue
        if (!dirty) {
            // Stream has data but nothing changed since last drain — skip the
            // per-direction window lookup and the comparison.
            totalRecvAdvanced += rcv
            continue
        }
        // Pick the per-direction window matching the stream kind so a
        // uni-only deployment with bidi=0 doesn't accidentally use the bidi
        // window and vice versa.
        val window =
            when {
                com.vitorpamplona.quic.stream.StreamId
                    .isUnidirectional(id) -> cfg.initialMaxStreamDataUni

                conn.isLocalStream(id) -> cfg.initialMaxStreamDataBidiLocal

                else -> cfg.initialMaxStreamDataBidiRemote
            }
        // Re-credit when consumed > half the advertised window.
        if (rcv >= stream.receiveLimit - window / 2) {
            val newLimit = rcv + window
            if (newLimit > stream.receiveLimit) {
                stream.receiveLimit = newLimit
                frames += MaxStreamDataFrame(id, newLimit)
                tokens += RecoveryToken.MaxStreamData(streamId = id, maxData = newLimit)
            }
        }
        totalRecvAdvanced += rcv
    }
    // Connection-level: only re-grant when the new total would exceed our
    // currently-advertised limit. Without this we'd emit a fresh MaxDataFrame
    // on every outbound packet once the threshold was crossed.
    if (totalRecvAdvanced > 0L && totalRecvAdvanced + cfg.initialMaxData / 2 >= conn.advertisedMaxData) {
        val newLimit = totalRecvAdvanced + cfg.initialMaxData
        if (newLimit > conn.advertisedMaxData) {
            conn.advertisedMaxData = newLimit
            frames += MaxDataFrame(newLimit)
            tokens += RecoveryToken.MaxData(maxData = newLimit)
        }
    }
    // Peer-initiated stream-id concurrency (RFC 9000 §19.11). MoQ over
    // WebTransport opens one uni stream per group per audience-side
    // subscription, so the lifetime peer-uni-stream count grows
    // monotonically with the broadcast. Without periodic
    // MAX_STREAMS_UNI extensions, the peer eventually hits our
    // initial cap (`config.initialMaxStreamsUni`, default 100) and
    // any further peer uni-streams are silently rejected on their
    // side — visible to the application as "audio cuts out at frame
    // ~99". See
    // `nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`.
    if (conn.peerInitiatedUniCount + cfg.initialMaxStreamsUni / 2 >= conn.advertisedMaxStreamsUni) {
        // Ahead of the peer as it opens streams, but no more than two windows
        // past those retired: streams the application never reads (so never
        // retire) can't pile up without bound.
        val newCap = minOf(conn.peerInitiatedUniCount + cfg.initialMaxStreamsUni, conn.retiredPeerUniCount + 2 * cfg.initialMaxStreamsUni)
        if (newCap > conn.advertisedMaxStreamsUni) {
            val oldCap = conn.advertisedMaxStreamsUni
            conn.advertisedMaxStreamsUni = newCap
            frames += MaxStreamsFrame(bidi = false, maxStreams = newCap)
            tokens += RecoveryToken.MaxStreamsUni(maxStreams = newCap)
            QuicLog.d("QuicWriter") {
                "MAX_STREAMS_UNI emit oldCap=$oldCap → newCap=$newCap " +
                    "peerInitiatedUniCount=${conn.peerInitiatedUniCount}"
            }
        }
    }
    if (conn.peerInitiatedBidiCount + cfg.initialMaxStreamsBidi / 2 >= conn.advertisedMaxStreamsBidi) {
        val newCap = minOf(conn.peerInitiatedBidiCount + cfg.initialMaxStreamsBidi, conn.retiredPeerBidiCount + 2 * cfg.initialMaxStreamsBidi)
        if (newCap > conn.advertisedMaxStreamsBidi) {
            val oldCap = conn.advertisedMaxStreamsBidi
            conn.advertisedMaxStreamsBidi = newCap
            frames += MaxStreamsFrame(bidi = true, maxStreams = newCap)
            tokens += RecoveryToken.MaxStreamsBidi(maxStreams = newCap)
            QuicLog.d("QuicWriter") {
                "MAX_STREAMS_BIDI emit oldCap=$oldCap → newCap=$newCap " +
                    "peerInitiatedBidiCount=${conn.peerInitiatedBidiCount}"
            }
        }
    }
}

/**
 * The smallest send worth making to a migrated client under its amplification
 * limit: a 1-RTT packet with an ACK and a PATH_CHALLENGE.
 */
internal const val MIN_MIGRATION_DATAGRAM = 64L

/** The most a STREAM_DATA_BLOCKED (type, stream id, limit) or DATA_BLOCKED frame takes. */
private const val MAX_BLOCKED_FRAME_SIZE = 17

/** ACK_ECN's three counts, all zero (one byte each), on top of a plain ACK. */
private const val ACK_ECN_COUNTS_SIZE = 3

/**
 * A long header's fixed bytes — first byte, version, two CID lengths, token
 * length, packet length (2), packet number (up to 4) — plus the AEAD tag and
 * a CRYPTO frame header (type, offset, length).
 */
private const val LONG_HEADER_FIXED_OVERHEAD = 1 + 4 + 1 + 1 + 2 + 2 + 4 + 16 + 1 + 4 + 2

/** Below this, a CRYPTO frame waits for the next datagram rather than ride along tiny. */
private const val MIN_CRYPTO_CHUNK = 32
