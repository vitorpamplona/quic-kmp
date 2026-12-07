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
package com.vitorpamplona.quic.connection

import com.vitorpamplona.quic.QuicLog
import com.vitorpamplona.quic.SynchronizedObject
import com.vitorpamplona.quic.crypto.AesEcbHeaderProtection
import com.vitorpamplona.quic.crypto.InitialSecrets
import com.vitorpamplona.quic.crypto.PlatformAesOneBlock
import com.vitorpamplona.quic.crypto.bestAes128GcmAead
import com.vitorpamplona.quic.frame.QuicTransportError
import com.vitorpamplona.quic.observability.QlogObserver
import com.vitorpamplona.quic.packet.QuicVersion
import com.vitorpamplona.quic.stream.QuicStream
import com.vitorpamplona.quic.stream.StreamId
import com.vitorpamplona.quic.synchronized
import com.vitorpamplona.quic.tls.TlsClient
import com.vitorpamplona.quic.tls.TlsConstants
import com.vitorpamplona.quic.tls.TlsSecretsListener
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.selects.select
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.concurrent.Volatile
import kotlin.time.Clock

/**
 * QUIC v1 client connection. The orchestrator that owns:
 *
 *   - the TLS 1.3 client (which produces CRYPTO bytes per encryption level)
 *   - the per-level packet protection material
 *   - per-level packet number spaces + ACK trackers
 *   - per-stream send/receive buffers
 *   - inbound datagram queue
 *
 * The connection is driven by two callbacks:
 *
 *   [feedDatagram] — feed an inbound UDP datagram. Decrypts every contained
 *                    QUIC packet, runs CRYPTO bytes through the TLS state
 *                    machine, dispatches STREAM/DATAGRAM/ACK/MAX_* frames to
 *                    the right stream, and updates ACK state.
 *
 *   [drainOutbound] — pull the next UDP datagram (or null if nothing to send).
 *                     Coalesces ACK + CRYPTO + STREAM + DATAGRAM frames into
 *                     a single packet (or two, if Initial + Handshake).
 *
 * The actual UDP socket I/O is in the higher-level [QuicConnectionDriver].
 */
class QuicConnection internal constructor(
    val serverName: String,
    val config: QuicConnectionConfig,
    /**
     * Certificate validator is REQUIRED (audit-4 #1). For in-process tests
     * pass an explicit [com.vitorpamplona.quic.tls.PermissiveCertificateValidator];
     * the type system catches "forgot to validate" misconfigurations instead
     * of letting null silently disable MITM protection.
     */
    val tlsCertificateValidator: com.vitorpamplona.quic.tls.CertificateValidator,
    /**
     * Monotonic clock used by ACK-delay encoding, RTT samples, PTO scheduling,
     * loss detection, and path-validation timeouts. Default uses
     * [kotlin.time.TimeSource.Monotonic] so an NTP step / suspend-resume
     * doesn't poison RTT estimates or trigger spurious losses. The returned
     * value is "milliseconds since this connection was constructed" — only
     * differences are meaningful.
     *
     * Tests inject a virtual clock; production callers should leave the
     * default unless they have a specific reason (e.g. recording wallclock
     * timestamps in qlog) and understand the wallclock pitfalls.
     */
    val nowMillis: () -> Long = defaultMonotonicNowMillis(),
    /**
     * Wallclock (epoch) clock used ONLY for cross-connection age comparisons —
     * specifically, validating that a cached TLS session ticket hasn't aged
     * past its server-advertised lifetime (RFC 8446 §4.6.1). Distinct from
     * [nowMillis] because the monotonic clock resets on every connection
     * construction; comparing a ticket's wallclock issuedAt against a fresh
     * monotonic clock would yield meaningless deltas (typically large
     * negative, coerced to 0 → ticket never expires).
     *
     * Must produce values comparable to [com.vitorpamplona.quic.tls.TlsResumptionState.issuedAtMillis],
     * which [com.vitorpamplona.quic.tls.TlsClient] populates via its own
     * `nowMillisSource` (wallclock by default).
     *
     * Tests can inject a fixed wallclock to drive expiry deterministically.
     */
    val epochMillis: () -> Long = { defaultEpochMillis() },
    val alpnList: List<ByteArray> = listOf(TlsConstants.ALPN_H3),
    /**
     * Optional second listener invoked after the connection's own
     * key-installation listener. Used by the interop runner endpoint to
     * dump SSLKEYLOG lines so Wireshark can decrypt captured pcaps.
     * Default `null` keeps production callers unaffected.
     */
    val extraSecretsListener: TlsSecretsListener? = null,
    /**
     * TLS cipher suites to offer in the ClientHello. Override to e.g.
     * `intArrayOf(TlsConstants.CIPHER_TLS_CHACHA20_POLY1305_SHA256)` for the
     * `chacha20` interop testcase. Default matches [TlsClient]'s default.
     */
    val cipherSuites: IntArray =
        intArrayOf(
            TlsConstants.CIPHER_TLS_AES_128_GCM_SHA256,
            TlsConstants.CIPHER_TLS_AES_256_GCM_SHA384,
            TlsConstants.CIPHER_TLS_CHACHA20_POLY1305_SHA256,
        ),
    /**
     * Version this connection puts in the FIRST Initial it sends. Defaults
     * to [QuicVersion.V1]; the interop runner sets it to
     * [QuicVersion.FORCE_VERSION_NEGOTIATION] for the `versionnegotiation`
     * testcase, which drives the client through the RFC 9000 §6 VN flow.
     */
    val initialVersion: Int = QuicVersion.V1,
    /**
     * Optional qlog observer (draft-marx-qlog). Production callers
     * leave this at [QlogObserver.NoOp] (zero overhead). Interop /
     * test runners attach a JSON-NDJSON writer so a failed run
     * produces a `client.sqlog` consumable by qvis.
     */
    val qlogObserver: QlogObserver = QlogObserver.NoOp,
    /**
     * Resumption state from a prior connection — when non-null, this
     * connection's ClientHello will offer a `pre_shared_key` extension
     * referencing the cached ticket, and the key schedule will seed
     * the early secret from the cached PSK rather than zeros (RFC 8446
     * §7.1). On a successful PSK negotiation the server skips
     * Certificate / CertificateVerify and we save a round-trip plus
     * ~1 KB of cert bytes.
     *
     * Caller produces this from [onResumptionTicket] on a previous
     * connection. The interop runner's `resumption` testcase exercises
     * exactly this: connection 1 receives a NewSessionTicket and
     * stashes the state, connection 2 reuses it.
     */
    val resumption: com.vitorpamplona.quic.tls.TlsResumptionState? = null,
    /**
     * Hook invoked when the server issues a NewSessionTicket. The TLS
     * layer derives the per-ticket PSK and surfaces a fully-formed
     * [com.vitorpamplona.quic.tls.TlsResumptionState]; the QUIC
     * connection passes it through here so the application can stash it
     * (e.g. in a per-host resumption cache) for a future reconnect.
     *
     * Default no-op so existing callers compile unchanged. Servers
     * routinely issue 1-2 tickets per connection — the callback may
     * fire more than once, and the application is free to keep all of
     * them (a small per-host LRU is the typical shape) or just the
     * latest.
     */
    val onResumptionTicket: ((com.vitorpamplona.quic.tls.TlsResumptionState) -> Unit)? = null,
    /**
     * RFC 9000 §8.1.3: a token a previous connection to this server received
     * in a NEW_TOKEN frame ([onNewToken]). Sent in the first Initial so the
     * server can validate our address without a Retry round trip. A Retry
     * token replaces it. Tokens are bound to the QUIC version that issued
     * them (RFC 9369 §5).
     */
    val addressValidationToken: ByteArray? = null,
    /** Called with each NEW_TOKEN the server sends, for a future [addressValidationToken]. */
    val onNewToken: ((ByteArray) -> Unit)? = null,
    /**
     * Non-null for the server side of a connection, which [QuicServer] builds;
     * null for a client.
     */
    internal val serverSetup: QuicServerSetup?,
) {
    /** A client connection to [serverName]. */
    constructor(
        serverName: String,
        config: QuicConnectionConfig,
        tlsCertificateValidator: com.vitorpamplona.quic.tls.CertificateValidator,
        nowMillis: () -> Long = defaultMonotonicNowMillis(),
        epochMillis: () -> Long = { defaultEpochMillis() },
        alpnList: List<ByteArray> = listOf(TlsConstants.ALPN_H3),
        extraSecretsListener: TlsSecretsListener? = null,
        cipherSuites: IntArray =
            intArrayOf(
                TlsConstants.CIPHER_TLS_AES_128_GCM_SHA256,
                TlsConstants.CIPHER_TLS_AES_256_GCM_SHA384,
                TlsConstants.CIPHER_TLS_CHACHA20_POLY1305_SHA256,
            ),
        initialVersion: Int = QuicVersion.V1,
        qlogObserver: QlogObserver = QlogObserver.NoOp,
        resumption: com.vitorpamplona.quic.tls.TlsResumptionState? = null,
        onResumptionTicket: ((com.vitorpamplona.quic.tls.TlsResumptionState) -> Unit)? = null,
        addressValidationToken: ByteArray? = null,
        onNewToken: ((ByteArray) -> Unit)? = null,
    ) : this(
        serverName,
        config,
        tlsCertificateValidator,
        nowMillis,
        epochMillis,
        alpnList,
        extraSecretsListener,
        cipherSuites,
        initialVersion,
        qlogObserver,
        resumption,
        onResumptionTicket,
        addressValidationToken,
        onNewToken,
        serverSetup = null,
    )

    /** True for the server side of a connection. */
    val isServer: Boolean get() = serverSetup != null

    /**
     * Server: the path we send on. It only moves inside the writer, with the
     * datagram that carries the new path's PATH_CHALLENGE, so nothing built
     * for the old path goes to the new one.
     */
    @kotlin.concurrent.Volatile
    internal var sendPath: ServerPath? = serverSetup?.peerAddress?.let { ServerPath(0, it) }

    /** Server: the client address we send to. */
    internal val sendAddress: com.vitorpamplona.quic.transport.UdpPeerAddress? get() = sendPath?.peer

    /** Server: the path the client's latest packets came on (RFC 9000 §9.3). */
    internal var peerPath: ServerPath? = sendPath

    /** Server: the path of the datagram being parsed; the endpoint's socket sets it. */
    internal var datagramPath: ServerPath? = null

    /**
     * Server: 1-RTT packets that came before the handshake completed, kept
     * (RFC 9001 §5.7 allows it) and read once it has. A client sends its
     * request right after its Finished; with the Finished lost, dropping the
     * request left lsquic's client waiting out its own retransmit timer.
     */
    internal val earlyShortHeaderPackets = ArrayList<EarlyShortHeaderPacket>()

    internal class EarlyShortHeaderPacket(
        val bytes: ByteArray,
        val path: NetworkPath,
    )

    /** Bytes held in [earlyShortHeaderPackets]. */
    internal var earlyShortHeaderBytes: Int = 0

    /** Server: the client moved; we're validating its new path (RFC 9000 §9.3). */
    internal class PeerMigration(
        val path: ServerPath,
        val previous: ServerPath,
        val challenge: ByteArray,
        val startedAtMillis: Long,
        /** RFC 9000 §8 / §9.3: bytes from the new address, which bound what we send there until it validates. */
        var received: Long,
    ) {
        /** The PATH_CHALLENGE still has to go out (first time or after a loss). */
        var challengePending: Boolean = true

        /** Bytes we sent to the new address. */
        var sent: Long = 0L
    }

    /**
     * Server: the largest datagram we may send right now on a path a client
     * moved to and that isn't validated yet — three times what came from
     * there, less what we sent (RFC 9000 §9.3); [Long.MAX_VALUE] otherwise.
     */
    internal fun migrationSendAllowance(): Long {
        val m = peerMigration ?: return Long.MAX_VALUE
        return 3L * m.received - m.sent
    }

    internal var peerMigration: PeerMigration? = null

    /** Server: PATH_RESPONSEs owed on paths other than [sendPath], with the path to send each on. */
    internal val serverProbeResponses = ArrayDeque<Pair<ServerPath, ByteArray>>()

    /**
     * Server: the PATH_CHALLENGE that rode with our PATH_RESPONSE on a path the
     * client probed (RFC 9000 §8.2), so the client's address there is validated
     * before it moves (it probes our preferred address first, §9.6).
     */
    internal val serverPathChallenges = HashMap<ServerPath, ByteArray>()

    /**
     * Server: paths whose challenge was answered, with when; a client moving
     * to one within [RECENTLY_VALIDATED_MS] is followed at once (RFC 9000
     * §9.3 skips validation only for an address seen recently).
     */
    internal val validatedServerPaths = HashMap<ServerPath, Long>()

    private fun recentlyValidated(
        path: ServerPath,
        nowMillis: Long,
    ): Boolean = validatedServerPaths[path]?.let { nowMillis - it <= RECENTLY_VALIDATED_MS } == true

    /** Server: the PATH_CHALLENGE to send with a probe response on [path], or null for none. */
    internal fun serverPathChallengeFor(path: ServerPath): ByteArray? {
        if (path == sendPath || recentlyValidated(path, nowMillis())) return null
        serverPathChallenges[path]?.let { return it }
        // Unanswered probes (a client churning NAT ports) start over rather than turn this off for good.
        if (serverPathChallenges.size >= MAX_PENDING_PATH_RESPONSES) serverPathChallenges.clear()
        return com.vitorpamplona.crypto.random.RandomInstance
            .bytes(8)
            .also { serverPathChallenges[path] = it }
    }

    /** Server: a PATH_RESPONSE answering one of [serverPathChallenges]; true when it did. */
    internal fun onServerPathResponseLocked(
        data: ByteArray,
        nowMillis: Long,
    ): Boolean {
        val path = serverPathChallenges.entries.firstOrNull { it.value.contentEquals(data) }?.key ?: return false
        serverPathChallenges.remove(path)
        if (validatedServerPaths.size >= MAX_PENDING_PATH_RESPONSES) validatedServerPaths.clear()
        validatedServerPaths[path] = nowMillis
        return true
    }

    /** Server: sends a datagram on a given path; the endpoint sets it. */
    @kotlin.concurrent.Volatile
    internal var sendOnServerPath: (suspend (ServerPath, ByteArray) -> Unit)? = null

    /**
     * Server: after a short-header packet on [datagramPath] was processed.
     * RFC 9000 §9.3: a non-probing packet with the highest packet number on a
     * new path moves the connection there — the client's address changed (NAT
     * rebinding, migration) or it moved to our preferred address (§9.6). We
     * then validate the path with a PATH_CHALLENGE, and start its congestion
     * state over unless only the client's port changed (§9.4). Caller holds
     * [streamsLock].
     */
    internal fun notePeerAddressLocked(
        frames: List<com.vitorpamplona.quic.frame.Frame>,
        largestReceived: Boolean,
        nowMillis: Long,
        datagramSize: Int,
    ) {
        val src = datagramPath ?: return
        val current = peerPath ?: return
        if (src == current || !largestReceived || !handshakeConfirmed) return
        val probing =
            frames.all {
                it is com.vitorpamplona.quic.frame.PathChallengeFrame ||
                    it is com.vitorpamplona.quic.frame.PathResponseFrame ||
                    it is com.vitorpamplona.quic.frame.NewConnectionIdFrame ||
                    it is com.vitorpamplona.quic.frame.PaddingFrame
            }
        if (probing) return
        peerPath = src
        if (recentlyValidated(src, nowMillis)) {
            // Its PATH_CHALLENGE was answered while the client probed it.
            peerMigration = null
            sendPath = src
            if (src.local != current.local || !src.peer.ip.contentEquals(current.peer.ip)) resetPathStateLocked()
            QuicLog.d(TAG) { "peer moved $current -> $src (already validated)" }
            return
        }
        // Returning to the path we were validating away from needs no new challenge.
        val back = peerMigration?.previous == src
        peerMigration =
            if (back) {
                null
            } else {
                PeerMigration(
                    src,
                    current,
                    com.vitorpamplona.crypto.random.RandomInstance
                        .bytes(8),
                    nowMillis,
                    received = datagramSize.toLong(),
                )
            }
        if (back) sendPath = src
        if (src.local != current.local || !src.peer.ip.contentEquals(current.peer.ip)) resetPathStateLocked()
        QuicLog.d(TAG) { "peer moved $current -> $src" }
    }

    /**
     * Server: the client sent its ClientHello again from the start, after
     * we answered it. It didn't take our flight in: picoquic, switched to
     * a compatible version by our first Initial, starts its handshake over
     * in that version and ignores what that packet carried, though it ACKs
     * it. Send the whole flight again, as ngtcp2's server does.
     */
    internal fun onRepeatedClientHelloLocked() {
        // Packet-number duplicates (a replayed copy) are dropped before this.
        if (!isServer || handshakeConfirmed || initial.keysDiscarded || handshake.sendProtection == null) return
        QuicLog.d(TAG) { "ClientHello repeated; sending our handshake flight again" }
        initial.cryptoSend.resendAllSent()
        if (!handshake.keysDiscarded) handshake.cryptoSend.requeueAllInflight()
    }

    /**
     * Server, before the handshake is confirmed: an Initial or Handshake packet
     * with the highest packet number came from a new address, e.g. a NAT
     * rebound while the handshake was still going. There's no migration yet
     * (RFC 9000 §9), so no PATH_CHALLENGE: answer there, resending the
     * handshake flight that went to the old address. An Initial
     * proves nothing about the address, so the amplification limit applies
     * again until a Handshake packet from it validates it (§8.1). Caller holds
     * [streamsLock].
     */
    internal fun notePeerAddressDuringHandshakeLocked(
        level: EncryptionLevel,
        largestReceived: Boolean,
    ) {
        // 0-RTT can't move the server: a copy can be replayed from anywhere.
        if (level == EncryptionLevel.APPLICATION) return
        val src = datagramPath ?: return
        if (handshakeConfirmed || !largestReceived || src == peerPath) return
        // Only the client's address changes here; our preferred address isn't in use yet (§9.6).
        if (src.local != peerPath?.local) return
        QuicLog.d(TAG) { "peer address changed during the handshake: $peerPath -> $src" }
        peerPath = src
        sendPath = src
        if (level == EncryptionLevel.INITIAL) {
            // Anyone who saw the first Initial can forge one, so it proves
            // nothing about the address: the amplification limit starts over,
            // funded only by what arrives from there (RFC 9000 §8.1).
            addressValidated = false
            amplificationBytesReceived = lastDatagramSize.toLong()
            amplificationBytesSent = 0L
        }
        // What we sent so far went to the old address and is most likely
        // lost: send it again now rather than wait out a backed-off PTO.
        for (l in listOf(initial, handshake)) {
            if (l.sendProtection != null && !l.keysDiscarded) l.cryptoSend.requeueAllInflight()
        }
    }

    /**
     * RFC 9000 §9.4 / §14.3: a new path (not just a new port) has unknown
     * capacity, RTT and MTU — start the congestion controller, the RTT
     * estimate and PMTU discovery over.
     */
    internal fun resetPathStateLocked() {
        congestion.reset()
        lossDetection.resetRttForNewPath()
        pmtud.resetForNewPath()
    }

    /** Server: a migration whose challenge got no answer in time goes back to the old path. */
    internal fun checkPeerMigrationTimeoutLocked(nowMillis: Long) {
        val m = peerMigration ?: return
        if (nowMillis - m.startedAtMillis < 3 * pathProbeRetransmitMillis().coerceAtLeast(PEER_MIGRATION_MIN_TIMEOUT_MS)) return
        QuicLog.d(TAG) { "no PATH_RESPONSE on ${m.path}; back to ${m.previous}" }
        peerMigration = null
        peerPath = m.previous
        sendPath = m.previous
    }

    /** Wakes the driver's send loop; set by [QuicConnectionDriver.start]. */
    @kotlin.concurrent.Volatile
    internal var sendWakeup: (() -> Unit)? = null

    /**
     * The application wrote to a stream, or read from one (the writer may owe
     * the peer more credit): either way the send loop has work.
     */
    private val wakeSender: () -> Unit = { sendWakeup?.invoke() }

    /** Called once when the connection terminates; a server endpoint drops its routes. */
    internal var onTerminated: (() -> Unit)? = null
    private val terminationLock = com.vitorpamplona.quic.SynchronizedObject()

    /** True when [id] is in our stream id space (RFC 9000 §2.1: bit 0 names the initiator). */
    internal fun isLocalStream(id: Long): Boolean = StreamId.isServerInitiated(id) == isServer

    val sourceConnectionId: ConnectionId = serverSetup?.localConnectionId ?: ConnectionId.random(8)
    var destinationConnectionId: ConnectionId = serverSetup?.clientSourceConnectionId ?: ConnectionId.random(8)
        internal set

    /**
     * The DCID of the client's very first Initial: ours on a client; on a
     * server, the one the client chose (echoed in the
     * `original_destination_connection_id` transport parameter). A client
     * that restarts after Version Negotiation starts over with a new one.
     */
    var originalDestinationConnectionId: ConnectionId = serverSetup?.originalDestinationConnectionId ?: destinationConnectionId
        private set

    /**
     * Version the writer stamps into the long-header version field on the
     * NEXT outbound Initial / Handshake packet. Initialised to
     * [initialVersion]; switched to [QuicVersion.V1] by
     * [applyVersionNegotiation] after a successful VN exchange.
     */
    @Volatile
    var currentVersion: Int = initialVersion
        internal set

    /**
     * RFC 9000 §6.2: a client MUST consume at most one VN response per
     * connection. After [applyVersionNegotiation] runs once, any further
     * inbound VN packet is dropped silently — the latch defends against a
     * mid-handshake attacker who replays an old VN datagram to wedge us
     * into an endless re-negotiation loop.
     */
    @Volatile
    var vnConsumed: Boolean = false
        internal set

    /**
     * Versions our first flight is compatible with (RFC 9368 §3), most preferred
     * first, always including the version the first Initial uses. Empty when
     * [initialVersion] is not a version we speak (the forced Version Negotiation
     * probe), in which case we send no `version_information`.
     */
    internal val offeredVersions: List<Int> =
        if (QuicVersion.isSupported(initialVersion)) {
            (config.compatibleVersions.filter { QuicVersion.isSupported(it) } + initialVersion).distinct()
        } else {
            emptyList()
        }

    /**
     * The DCID the current Initial keys were derived from: our random first
     * DCID, then the fresh one after Version Negotiation, then the server's
     * SCID after a Retry. A compatible version switch re-derives Initial keys
     * from this same value (RFC 9368 §2.3).
     */
    internal var initialKeysDcid: ConnectionId = serverSetup?.clientInitialDestinationConnectionId ?: destinationConnectionId

    /**
     * RFC 9000 §7.2: the SCID of the first Initial the server sent (after any
     * Retry). Long-header packets with another SCID are dropped. Cleared when
     * Retry or Version Negotiation starts the exchange over.
     */
    internal var serverInitialScid: ConnectionId? = serverSetup?.clientSourceConnectionId

    /**
     * RFC 9368 §2.3 / RFC 9369 §4.1: set once the server switched us to a
     * compatible version by answering in it. The original version's Initial
     * receive keys stay in [originalVersionInitialReceive] so the server's
     * early original-version Initials (sent before it read our transport
     * parameters) still decrypt.
     */
    @Volatile
    internal var compatibleVersionSwitched: Boolean = false

    internal var originalVersionInitialReceive: PacketProtection? = null

    /** Version the 0-RTT keys were derived for. RFC 9369 §4.1: 0-RTT never moves to the negotiated version. */
    internal var zeroRttVersion: Int = initialVersion

    /**
     * RFC 9000 §17.2.5.1: the Retry token the server handed us in a Retry
     * packet, which we must echo verbatim in the Token field of every
     * subsequent Initial we send. Null until [applyRetry] runs.
     */
    @Volatile
    var retryToken: ByteArray? = null
        internal set

    /**
     * RFC 9000 §17.2.5.2: a client MUST NOT process more than one Retry
     * packet per connection. Any subsequent Retry is silently dropped.
     * Latched true by [applyRetry] on a successfully-verified Retry.
     */
    @Volatile
    var retryConsumed: Boolean = false
        internal set

    /**
     * Cached ClientHello bytes captured by [start]. Re-enqueued onto the
     * fresh Initial-level [LevelState.cryptoSend] when
     * [applyVersionNegotiation] or [applyRetry] resets the encryption
     * level so the new Initial datagram still carries a valid TLS handshake.
     * Without this the reset wipes the bytes that [TlsClient] already
     * enqueued and the post-VN/post-Retry Initial would carry an empty
     * CRYPTO frame.
     */
    private var originalClientHello: ByteArray? = null

    val initial = LevelState()
    val handshake = LevelState()
    val application = LevelState()

    /**
     * RFC 9001 §6 1-RTT key update — application-level state.
     *
     * The TLS handshake hands us the initial 1-RTT secrets via
     * [onApplicationKeysReady]. From there, EITHER side can roll forward
     * to the next-phase secret by computing
     * `next = HKDF-Expand-Label(current, "quic ku", "", Hash.length)` —
     * QUIC signals the rotation in the per-packet `KEY_PHASE` bit.
     *
     *  - [appReceiveSecret] / [appSendSecret] hold the LIVE secrets in use
     *    (the keys derived from these are what [application.receiveProtection]
     *    / [application.sendProtection] hold).
     *  - [currentReceiveKeyPhase] / [currentSendKeyPhase] track which phase
     *    those secrets correspond to (false = phase 0, true = phase 1, then
     *    flipping). The wire bit must match the live keys' phase.
     *  - [previousReceiveProtection] holds the keys for the PRIOR phase so
     *    we can decrypt reordered packets that arrive after we've already
     *    rotated forward (RFC 9001 §6.1: "The recipient SHOULD retain old
     *    keys for some time after unprotecting a packet sent using the new
     *    keys"). Cleared on the next rotation.
     *
     * Initial-/Handshake-level packets carry long headers and are not
     * subject to key update — these fields apply only to APPLICATION.
     *
     * Why we initiate the rotation in lockstep with the peer rather than
     * driving it ourselves: when a peer initiates a key update, RFC 9001
     * §6.1 requires us to respond with packets in the new phase so they
     * can confirm the rotation took effect. We don't proactively initiate
     * key updates — there's no safety benefit at our connection scale and
     * not initiating means we never have to track per-packet usage limits
     * (RFC 9001 §6.6).
     */
    @Volatile
    internal var appCipherSuite: Int = 0

    @Volatile
    internal var appReceiveSecret: ByteArray? = null

    @Volatile
    internal var appSendSecret: ByteArray? = null

    @Volatile
    internal var currentReceiveKeyPhase: Boolean = false

    @Volatile
    internal var currentSendKeyPhase: Boolean = false

    @Volatile
    internal var previousReceiveProtection: PacketProtection? = null

    /**
     * RFC 9001 §6.4: an endpoint MUST NOT initiate a subsequent key update
     * unless the previous one has been confirmed by the peer. We treat
     * "confirmed" as having received any application-level packet whose
     * decrypt succeeded under the post-rotation (current) live keys —
     * meaning the peer has rolled forward in lockstep. Set true by
     * [initiateKeyUpdate], cleared by [QuicConnectionParser] on the
     * first short-header packet that AEAD-passes after the rotation.
     */
    @Volatile
    internal var keyUpdateInProgress: Boolean = false

    /**
     * RFC 9001 §4.10 — 0-RTT send-side packet protection. Installed when
     * the TLS layer derives `client_early_traffic_secret` (right after
     * a resumption ClientHello with the early_data extension goes out)
     * and cleared when 1-RTT keys arrive (the protocol forbids using
     * 0-RTT keys after that point — the next outbound packet must use
     * 1-RTT and a short header).
     *
     * When non-null AND [application]'s 1-RTT [LevelState.sendProtection]
     * is null, the writer builds outbound application data as long-
     * header 0-RTT packets (type 0x01) using these keys; the packet
     * number space is shared with 1-RTT (RFC 9000 §17.2.3).
     *
     * Receive side is symmetric on the server only — the server never
     * sends 0-RTT packets to the client, so we never need a 0-RTT
     * receive protection slot.
     */
    @Volatile
    internal var zeroRttSendProtection: PacketProtection? = null

    /**
     * 0-RTT packet protection a server opens the client's early data with,
     * when its TLS server accepted 0-RTT; dropped at the first 1-RTT packet
     * (RFC 9001 §4.9.3).
     */
    internal var zeroRttReceiveProtection: PacketProtection? = null

    @Volatile
    var handshakeComplete: Boolean = false
        private set

    /**
     * RFC 9001 §4.1.2 — at the CLIENT, the QUIC handshake is considered
     * confirmed only when a `HANDSHAKE_DONE` frame is received from the
     * server. NOT the same as [handshakeComplete] (which is the TLS-side
     * "Finished derived" state, set inside [onHandshakeComplete]).
     *
     * Once confirmed, the client MAY:
     *  - initiate a 1-RTT key update (RFC 9001 §6.1),
     *  - initiate connection migration (RFC 9000 §9.1).
     *
     * Quinn (and other strict servers like quic-go / picoquic) close the
     * connection with PROTOCOL_VIOLATION ("illegal packet: key update
     * error") when a client rolls KEY_PHASE before HANDSHAKE_DONE has
     * been delivered. The interop runner's `keyupdate` testcase against
     * quinn flushed this — see
     * `plans/2026-05-08-keyupdate-vs-quinn.md`.
     *
     * Awaitable via [awaitHandshakeConfirmed].
     */
    @Volatile
    var handshakeConfirmed: Boolean = false
        private set

    private val handshakeConfirmedSignal = CompletableDeferred<Unit>()

    /** When [handshakeConfirmed] flipped, on [nowMillis]'s clock; MIN_VALUE before. */
    @Volatile
    internal var handshakeConfirmedAtMillis: Long = Long.MIN_VALUE

    /**
     * Lock-split refactor (2026-05-08): @Volatile because the writer/parser
     * read this without acquiring [lifecycleLock] (the field is written
     * once at handshake completion, then immutable).
     */
    @Volatile
    var peerTransportParameters: TransportParameters? = null
        internal set

    enum class Status {
        HANDSHAKING,
        CONNECTED,

        /**
         * RFC 9000 §10.2.1 closing period. We've sent a
         * CONNECTION_CLOSE (or are about to); the writer flushes the
         * close datagram and then the connection holds until the
         * peer's last responses drain out of flight.
         */
        CLOSING,

        /**
         * RFC 9000 §10.2.2 draining period. We received a
         * CONNECTION_CLOSE from the peer; we MUST NOT send any further
         * packets and SHOULD discard inbound packets without
         * processing. The state MUST persist for at least 3 * PTO
         * before transitioning to fully [CLOSED] so the peer's
         * retransmits can converge.
         */
        DRAINING,

        CLOSED,
    }

    /**
     * Lock-split refactor (2026-05-08): @Volatile so concurrent loops can
     * read the status without a lock — coarse "are we still alive?" checks.
     * Mutating transitions still go through [closeStateMonitor] for atomicity
     * with [closeReason]/[closeErrorCode] updates.
     */
    @Volatile
    var status: Status = Status.HANDSHAKING
        internal set

    /**
     * RFC 9000 §10.1 idle-timeout tracking. The driver fires
     * [markClosedExternally] (silent close, no CONNECTION_CLOSE per
     * §10.2.1) when the time since this timestamp exceeds
     * [effectiveIdleTimeoutMs].
     *
     * Updated on:
     *  - successful inbound packet decrypt (parser)
     *  - outbound ack-eliciting packet emission (writer)
     *
     * Initialized to the connection's start time so the timer can fire
     * even if no inbound packet ever arrives (e.g. handshake never
     * completes on a black-holed path).
     *
     * @Volatile because the driver reads it from the send loop while the
     * parser / writer mutate it from feed/drain coroutines under
     * `streamsLock`. A torn long read would mis-arm the deadline by at
     * most one packet's worth of time, but volatile is cheaper than the
     * alternative (locking around every observation).
     */
    @Volatile
    internal var lastActivityMs: Long = nowMillis()

    /** An ack-eliciting packet went out since we last processed one (RFC 9000 §10.1). */
    private var ackElicitingSentSinceReceive: Boolean = false

    /** A packet from the peer was processed: the idle timer restarts. */
    internal fun noteReceived(nowMillis: Long) {
        lastActivityMs = nowMillis
        ackElicitingSentSinceReceive = false
    }

    /**
     * RFC 9000 §10.1: sending restarts the idle timer only for the first
     * ack-eliciting packet since the last receive, so PTO probes into a peer
     * that went silent can't keep the connection alive forever.
     */
    internal fun noteAckElicitingSent(nowMillis: Long) {
        if (ackElicitingSentSinceReceive) return
        ackElicitingSentSinceReceive = true
        lastActivityMs = nowMillis
    }

    /**
     * RFC 9000 §10.2.2 draining-period deadline. Set by
     * [enterDraining] to `now + 3 * PTO`; the driver's send loop
     * folds it into the timeout and transitions to [Status.CLOSED]
     * via [markClosedExternally] when it elapses. Null whenever the
     * connection is not in [Status.DRAINING].
     */
    @Volatile
    internal var drainingDeadlineMs: Long? = null

    /**
     * Non-suspend monitor protecting the atomic transition of
     * [status] / [closeReason] / [closeErrorCode] from a non-CLOSED to a
     * CLOSED/CLOSING state. We intentionally do NOT use [lifecycleLock]
     * for this — that's a `kotlinx.coroutines.sync.Mutex` which only
     * works from suspend contexts, and [markClosedExternally] is invoked
     * from the parser inside a `streamsLock.withLock { }` block where
     * suspending again on a different mutex is awkward and risks lock
     * inversion. A plain monitor avoids both problems while still
     * giving us a true compare-and-set for "first caller wins the
     * close-reason and gets to fire the qlog event".
     */
    private val closeStateMonitor = SynchronizedObject()

    /**
     * Single-shot signal completed when [status] transitions to CLOSED —
     * either by the writer flushing CONNECTION_CLOSE in `drainOutbound`,
     * or by [markClosedExternally] forcing the state. Replaces an earlier
     * 1 ms polling loop in `QuicConnectionDriver.close()`. Idempotent:
     * `complete(Unit)` returns false on subsequent firers, so racing
     * teardown paths are safe.
     */
    internal val closingDrainSignal: CompletableDeferred<Unit> = CompletableDeferred()

    /**
     * The CONNECTION_CLOSE a locally detected error left to send (see
     * [markClosedExternally]); the driver sends it once via
     * [takeFinalCloseDatagram]. Null when the close was silent (idle timeout,
     * stateless reset, the peer's own CONNECTION_CLOSE).
     */
    @Volatile
    internal var finalCloseDatagram: ByteArray? = null

    internal fun takeFinalCloseDatagram(): ByteArray? = finalCloseDatagram.also { finalCloseDatagram = null }

    /** App-level error code for graceful close. */
    var closeReason: String? = null
        private set
    var closeErrorCode: Long = 0L
        private set

    private val streams = mutableMapOf<Long, QuicStream>()

    /**
     * Per-connection insertion-ordered list of live streams. Mutated only
     * under [streamsLock] (single-writer):
     *  - [openBidiStreamLocked] / [openUniStreamLocked] /
     *    [getOrCreatePeerStreamLocked] append.
     *  - [retireFullyDoneStreamsLocked] removes entries whose stream has
     *    flipped [QuicStream.isFullyRetired] = true, folding the
     *    receive-side high-water mark into [retiredStreamsRecvBytes] so
     *    the writer's MAX_DATA accounting in `appendFlowControlUpdates`
     *    doesn't regress when a retired stream's `receive.contiguousEnd()`
     *    drops out of the iteration.
     *
     * Read by both lock-holding paths (writer drain, parser dispatch) and
     * by lock-free observers ([closeAllSignals] after teardown). To make
     * lock-free reads safe we use an immutable snapshot pattern: every
     * mutation publishes a fresh `List` via the `@Volatile` reference,
     * and readers see either the pre- or post-mutation snapshot — never
     * a half-modified ArrayList that can raise
     * `ConcurrentModificationException`. The cost is one shallow copy
     * per add / retire; steady-state churn stays under ~100/sec even at
     * peak audio-room load (see
     * `nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`,
     * which pegs ~50 streams/sec at peak).
     *
     * Without retirement, the moq-lite audio-rooms path leaks one
     * QuicStream per Opus frame for the lifetime of the session — a
     * 3-hour room accumulates ~540 000 entries before retirement was
     * wired.
     */
    @Volatile
    private var streamsList: List<QuicStream> = emptyList()
    private var nextLocalBidiIndex: Long = 0L
    private var nextLocalUniIndex: Long = 0L

    /**
     * Cumulative `receive.contiguousEnd()` from streams that have been
     * removed by [retireFullyDoneStreamsLocked]. Folded into the writer's
     * `totalRecvAdvanced` accumulator so MAX_DATA continues to advertise
     * the *connection-lifetime* receive high-water mark even after the
     * contributing streams have been dropped from [streamsList]. Without
     * this, retiring N streams that each delivered K bytes would silently
     * regress the advertised connection-level credit by N*K, eventually
     * starving the peer once `advertisedMaxData` was tripped past.
     *
     * Caller of any read/write must hold [streamsLock].
     */
    internal var retiredStreamsRecvBytes: Long = 0L
        private set

    /**
     * Cumulative count of streams ever removed by
     * [retireFullyDoneStreamsLocked]. Diagnostic-only; tests that drive
     * stream churn use this to assert retirement actually fired (rather
     * than relying on `streamsList.size` alone, which can shrink because
     * a soak loop happened to drain the same workload it just enqueued).
     *
     * Caller of any read/write must hold [streamsLock].
     */
    internal var retiredStreamsCount: Long = 0L
        private set

    /**
     * FIFO ring of recently-retired stream IDs. The parser consults
     * this in [getOrCreatePeerStreamLocked] to drop duplicate STREAM
     * frames the peer might retransmit on a stream we've already torn
     * down — without this guard, a retransmit (which can happen if our
     * ACK of the FIN frame was lost and the peer's loss detector
     * re-fired) would create a fresh QuicStream object, deliver
     * duplicate bytes to the application, and bump
     * [peerInitiatedUniCount] a second time.
     *
     * Bounded at [RETIRED_STREAM_ID_RING_SIZE] entries. Eviction is
     * FIFO so a long-running session never grows this set unbounded —
     * at moq-lite churn rates of ~50 streams/sec, the ring covers the
     * last ~80 seconds of retired IDs, far longer than the peer's
     * loss-detection retransmit window (a small multiple of RTT).
     *
     * Out-of-bounds duplicate retransmits (extremely rare — would need
     * the peer's ACK to be lost AND our retransmit not arriving for
     * many seconds) fall through to the existing
     * "create-and-immediately-retire" path, which is the previous
     * pre-guard behavior and merely costs a re-iteration.
     *
     * Caller of any read/write must hold [streamsLock].
     */
    private val retiredStreamIdsOrder = ArrayDeque<Long>()
    private val retiredStreamIdSet = HashSet<Long>()

    /**
     * Peer-advertised concurrent bidirectional stream cap. Initialised from
     * [TransportParameters.initialMaxStreamsBidi] when peer params arrive,
     * then bumped by inbound MAX_STREAMS frames (RFC 9000 §19.11). Must not
     * decrease — a smaller MAX_STREAMS than current is silently dropped.
     *
     * [openBidiStream] consults this cap; opening past it would violate the
     * peer's flow control and trigger STREAM_LIMIT_ERROR on their side.
     *
     * Round-5 concurrency #7: `@Volatile` because [peerMaxStreamsBidiSnapshot]
     * is documented as lock-free; without volatile, JLS allows long-tearing on
     * 32-bit JVMs (still common on Android) and the JIT may cache a stale
     * value indefinitely.
     */
    @Volatile
    internal var peerMaxStreamsBidi: Long = 0L

    @Volatile
    internal var peerMaxStreamsUni: Long = 0L

    /**
     * The connection-level receive limit we've currently advertised to the
     * peer. Tracks the high-water mark of the most recent MAX_DATA frame we
     * sent. The writer only emits a new MAX_DATA when the new value exceeds
     * this — prevents spamming the peer with redundant updates.
     */
    internal var advertisedMaxData: Long = config.initialMaxData

    /**
     * RFC 9000 §4.1 connection-level inbound flow-control accounting.
     * Sum across all streams (live + retired) of the largest stream
     * offset ever observed on an inbound STREAM / RESET_STREAM frame.
     * The receiver MUST close the connection with FLOW_CONTROL_ERROR
     * when this sum exceeds [advertisedMaxData]; that's enforced in
     * the parser at frame-ingest time.
     *
     * Different from the writer's `totalRecvAdvanced` which uses
     * `stream.receive.contiguousEnd()` (a slight under-count) for
     * MAX_DATA threshold logic. Here we track the strict spec
     * quantity — necessary to close before bookkeeping diverges
     * if the peer sends data with gaps that pushes total received
     * past the limit.
     */
    @Volatile
    internal var connectionInboundOffsetSum: Long = 0L

    /**
     * RFC 9001 §6.6 / §B.1: per-key encryption count for the active
     * 1-RTT send key. The writer increments this on each
     * application-level packet it builds. When the count reaches the
     * AEAD's `confidentialityLimit` we MUST initiate a key update
     * before the next packet (else AEAD security degrades). The
     * counter resets to 0 every time the send key phase rotates.
     *
     * Initial / Handshake levels share their keys briefly enough that
     * the limit isn't reachable, so we only track 1-RTT.
     */
    @Volatile
    internal var aeadEncryptCount: Long = 0L

    /**
     * RFC 9001 §6.6 / §B.1: count of failed AEAD verifications on
     * the active 1-RTT receive key. Each `parseAndDecrypt` that
     * returns null at APPLICATION level bumps this. When it reaches
     * the AEAD's `integrityLimit` we MUST close the connection with
     * AEAD_LIMIT_REACHED.
     *
     * Resets every time the receive key phase rotates. The integrity
     * limit for AES-128-GCM (2^52) is unreachable in practice; for
     * ChaCha20-Poly1305 (2^36) it's reachable only by a determined
     * attacker spamming forged packets — close in either case is
     * spec-mandated.
     */
    @Volatile
    internal var aeadDecryptFailureCount: Long = 0L

    /**
     * Soft-trigger latch for [aeadEncryptCount]. Set true once we've
     * called [initiateKeyUpdate] in response to crossing the soft
     * threshold (half the confidentiality limit). Prevents repeatedly
     * firing key-updates while the in-progress one is still pending.
     * Cleared when the rotation actually completes (counter resets).
     */
    @Volatile
    internal var aeadKeyUpdateRequested: Boolean = false

    /**
     * Cumulative count of peer-initiated unidirectional streams we've
     * accepted (incremented in [getOrCreatePeerStreamLocked]). Compared
     * against [advertisedMaxStreamsUni] by the writer to decide whether
     * to emit a fresh `MAX_STREAMS_UNI` frame extending the cap. Without
     * extension the peer can never open more than
     * [config.initialMaxStreamsUni] uni streams over the lifetime of the
     * connection — the production stream-cliff investigation
     * (`nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`)
     * showed this is exactly what bites the listener side: each Opus
     * frame is forwarded by the relay as a fresh uni stream, so any
     * broadcast longer than 100 frames silently truncates at the
     * audience.
     */
    internal var peerInitiatedUniCount: Long = 0L

    /** Bidi counterpart of [peerInitiatedUniCount]. */
    internal var peerInitiatedBidiCount: Long = 0L

    /** Peer-opened uni streams retired so far; MAX_STREAMS_UNI stays within reach of it. */
    internal var retiredPeerUniCount: Long = 0L

    /** Bidi counterpart of [retiredPeerUniCount]. */
    internal var retiredPeerBidiCount: Long = 0L

    /**
     * The peer-initiated uni stream cap we've currently advertised to
     * the peer. Starts at [config.initialMaxStreamsUni]; the writer
     * raises it when [peerInitiatedUniCount] crosses the half-window
     * threshold and emits a `MAX_STREAMS_UNI(newCap)` frame.
     */
    internal var advertisedMaxStreamsUni: Long = config.initialMaxStreamsUni

    /** Bidi counterpart of [advertisedMaxStreamsUni]. */
    internal var advertisedMaxStreamsBidi: Long = config.initialMaxStreamsBidi

    /**
     * RFC 9002 retransmit pending-state for the receive-side flow-
     * control extensions. Non-null means "the last MAX_STREAMS_UNI
     * we sent was lost; the writer should re-emit on its next pass".
     *
     * The value held is the limit that was lost — meaningful only
     * when it equals [advertisedMaxStreamsUni], which is the
     * supersede-check from neqo's `fc.rs::frame_lost` (if a newer,
     * higher extension has since gone out, the older lost frame is
     * irrelevant). Step 6 of
     * `plans/2026-05-04-control-frame-retransmit.md` populates
     * this field via the loss dispatcher; step 4 (this commit) wires
     * the writer to drain it before running the rolling-extension
     * threshold check.
     *
     * Caller of any read/write must hold [lock].
     */
    internal var pendingMaxStreamsUni: Long? = null

    /** Bidi counterpart of [pendingMaxStreamsUni]. */
    internal var pendingMaxStreamsBidi: Long? = null

    /** Connection-level MAX_DATA counterpart of [pendingMaxStreamsUni]. */
    internal var pendingMaxData: Long? = null

    /**
     * Per-stream MAX_STREAM_DATA pending-state. Keyed by stream id.
     * Same semantics as [pendingMaxStreamsUni]: present iff a
     * MAX_STREAM_DATA for that stream was lost and hasn't been
     * superseded by a higher emit. Wired by step 6.
     */
    internal val pendingMaxStreamData: MutableMap<Long, Long> = HashMap()

    /**
     * Pending retransmits for `NEW_CONNECTION_ID` frames (RFC 9000
     * §19.15). Keyed by sequence number. Populated on loss via
     * [onTokensLost]; drained by the writer on the next outbound.
     * Connection-ID rotation isn't currently triggered by any
     * application path inside `:quic`, so the public emit API is
     * limited to test usage — but the retransmit machinery is
     * complete so any future emit path lands cleanly.
     */
    internal val pendingNewConnectionId:
        MutableMap<Long, com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId> = HashMap()

    /**
     * Active source CIDs we've issued to the peer (RFC 9000 §5.1.1).
     * Keyed by sequence number. The initial CID is implicitly sequence
     * 0 ([sourceConnectionId]) and is seeded into this pool at
     * connection start. Additional sequences come from
     * [issueOwnConnectionIdsLocked] which the writer drives once the
     * handshake is confirmed.
     *
     * Why we need this: strict servers (quic-go, picoquic, msquic,
     * mvfst) gate server-initiated path validation on having a SPARE
     * destination CID for the new client path (RFC 9000 §9.5: "An
     * endpoint MUST NOT reuse a connection ID for sending packets to
     * more than one source address"). Without spares from us, server
     * logs `"skipping validation of new path … since no connection
     * ID is available"` and the rebind-port / rebind-addr /
     * connectionmigration interop tests time out. Quinn is the
     * exception — it migrates on src-port-change alone, which is why
     * those cells passed against quinn pre-fix.
     *
     * Lifetime: entries are added by [issueOwnConnectionIdsLocked]
     * and removed by [applyPeerRetireConnectionIdLocked]. We only
     * cap at peer's `active_connection_id_limit`; the peer telling
     * us to retire one creates room for a fresh issuance.
     */
    internal val issuedSourceConnectionIds: LinkedHashMap<Long, IssuedSourceConnectionIdEntry> =
        LinkedHashMap<Long, IssuedSourceConnectionIdEntry>().apply {
            // Sequence 0 is implicit per §5.1.1 and has no
            // stateless-reset token — we never advertised one in our
            // transport parameters (the `stateless_reset_token` TP is
            // server-only per §18.2). The empty-bytes sentinel here
            // is correct: this entry exists for sequence-counter
            // continuity and peer-RETIRE tracking, never for a
            // RecoveryToken / NEW_CONNECTION_ID emission (it'd be a
            // §19.15 protocol violation to send sequence 0 in a
            // NEW_CONNECTION_ID frame).
            put(0L, IssuedSourceConnectionIdEntry(0L, sourceConnectionId.bytes, ByteArray(0)))
        }

    /**
     * Counter for the next sequence number we'll issue via
     * NEW_CONNECTION_ID. Starts at 1 because sequence 0 is reserved
     * for the initial source CID.
     */
    internal var nextOwnSourceCidSeq: Long = 1L

    /**
     * NEW_CONNECTION_ID frames staged for FIRST emission (i.e. fresh
     * issuance, distinct from [pendingNewConnectionId] which is the
     * loss-recovery retransmit queue). The writer drains this on each
     * application-level build; a sent token is recorded as
     * [com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId]
     * for the loss dispatcher.
     */
    internal val pendingOwnNewConnectionIdEmits:
        ArrayDeque<com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId> =
        ArrayDeque()

    /**
     * Whether [issueOwnConnectionIdsLocked] has run. Single-shot
     * because we issue the full peer-active-connection-id-limit pool
     * at handshake-confirmation time; further issuance only happens
     * in response to peer's RETIRE_CONNECTION_ID (which calls
     * [issueOwnReplacementSourceCidLocked]).
     */
    internal var ownSourceCidsIssued: Boolean = false

    /**
     * RFC 9000 §8.2.2: queue of inbound PATH_CHALLENGE payloads we
     * still owe a PATH_RESPONSE for. Each entry is the EXACT 8 bytes
     * the peer challenged with — the response MUST echo them
     * unchanged. The writer drains this queue on the next
     * application-level packet build, emitting one PATH_RESPONSE
     * per entry until empty.
     *
     * Bounded at [MAX_PENDING_PATH_RESPONSES] to defend against an
     * attacker spamming PATH_CHALLENGE frames to exhaust memory.
     * Excess challenges are dropped; the protocol allows it (a peer
     * that doesn't get a response just retries).
     *
     * RFC 9000 §8.2.1 nuance: the response MUST go out on the
     * incoming-packet's path. We model a single path today (one
     * UDP socket per connection — see [com.vitorpamplona.quic.transport.UdpSocket]'s
     * "no migration" kdoc), so "path the challenge arrived on" is
     * trivially "the only path." When client-initiated migration
     * lands, this queue grows to remember which path each entry
     * belongs to.
     *
     * Caller must hold [streamsLock] for any read/write.
     */
    internal val pendingPathChallengePayloads: ArrayDeque<ByteArray> = ArrayDeque()

    /**
     * RFC 9000 §9.6 probe toward the server's preferred address; null when
     * there is none in flight. The writer builds its datagrams with
     * [drainProbe], the driver sends them on a second socket. Lifecycle:
     * created by [maybeStartPreferredAddressProbeLocked] once the handshake is
     * confirmed, finished by a matching PATH_RESPONSE
     * ([completePreferredAddressMigrationLocked]) or by its timeout.
     */
    @Volatile
    var pathProbe: PathProbe? = null
        internal set

    /** True once the connection moved to the server's preferred address. */
    @Volatile
    var migratedToPreferredAddress: Boolean = false
        internal set

    /**
     * Set by the driver when the connection's socket talks IPv6, so the
     * preferred address of the same family is picked (RFC 9000 §9.6.3).
     */
    @Volatile
    internal var activePathIsIpv6: Boolean = false

    /**
     * RFC 9000 §9 client-initiated path validation + DCID rotation.
     * The pool of unused peer-issued connection IDs, the outbound
     * `PATH_CHALLENGE` queue, the matching state machine, and the
     * `RETIRE_CONNECTION_ID` retransmit queue all live here. The
     * parser populates the pool from inbound `NEW_CONNECTION_ID`;
     * the writer drains the challenge + retire queues; the driver
     * triggers a fresh validation when consecutive PTO threshold is
     * exceeded.
     *
     * Caller of any read/write must hold [streamsLock].
     */
    internal val pathValidator: PathValidator =
        PathValidator(
            // Cap the unused-CID buffer at the smaller of our own
            // [activeConnectionIdLimit] (which we advertised to the
            // peer in transport parameters) and the validator's hard
            // [PathValidator.DEFAULT_MAX_UNUSED_CIDS] memory cap. A
            // peer that issues more CIDs than we said we'd accept
            // hits the cap and excess offers are dropped.
            maxUnusedCids =
                config.activeConnectionIdLimit
                    .coerceAtMost(PathValidator.DEFAULT_MAX_UNUSED_CIDS.toLong())
                    .toInt(),
        )

    /**
     * RFC 9002 RTT estimator + loss-detection algorithm. Single
     * shared instance per connection (RTT is per-path; we model a
     * single path). Per-space `largestAcked*` lives on
     * [LevelState]. Step 6 wires the loss-detection callback.
     */
    internal val lossDetection: com.vitorpamplona.quic.connection.recovery.QuicLossDetection =
        com.vitorpamplona.quic.connection.recovery
            .QuicLossDetection()

    /**
     * RFC 9002 §7 congestion controller (NewReno). One per connection,
     * shared by the three packet-number spaces (§B.4). The writer only
     * emits ack-eliciting packets while [bytesInFlight] is below its
     * window, PTO probes excepted (§7.5).
     */
    val congestion: com.vitorpamplona.quic.connection.recovery.CongestionController =
        com.vitorpamplona.quic.connection.recovery
            .CongestionController(algorithm = config.congestionControl)

    /** RFC 9002 §7.7 pacer, spreading ack-eliciting sends over the round trip. */
    internal val pacer: com.vitorpamplona.quic.connection.recovery.Pacer =
        com.vitorpamplona.quic.connection.recovery
            .Pacer()

    /** RFC 9000 §14.3 / RFC 8899 path MTU discovery; [PmtuDiscovery.currentSize] bounds every packet. */
    val pmtud: PmtuDiscovery = PmtuDiscovery()

    /** Largest ECN-CE count the peer has reported in a 1-RTT ACK (RFC 9000 §13.4.2). */
    internal var peerReportedEcnCe: Long = 0L

    /** Largest ECT(0) count the peer has reported in a 1-RTT ACK. */
    private var peerReportedEcnEct0: Long = 0L

    /**
     * RFC 9000 §13.4.2.1: the peer's ECN counts failed validation, so they
     * are no longer a congestion signal.
     */
    internal var ecnValidationFailed: Boolean = false
        private set

    /** RFC 9002 §2: bytes in flight across all packet-number spaces. */
    fun bytesInFlight(): Long = initial.bytesInFlight + handshake.bytesInFlight + application.bytesInFlight

    /**
     * What the writer may put in the next datagram. PTO probes always go
     * (RFC 9002 §7.5); otherwise ack-eliciting payload waits for congestion
     * window (§7) and the pacer (§7.7), while ACKs and small control frames
     * still flow.
     */
    internal fun sendAllowance(nowMillis: Long): SendAllowance {
        if (pendingPing || pendingProbePackets > 0) return SendAllowance.FULL
        if (congestion.availableWindow(bytesInFlight()) <= 0L) return SendAllowance.CONTROL_ONLY
        if (pacingDelayMillis(nowMillis) > 0L) return SendAllowance.CONTROL_ONLY
        return SendAllowance.FULL
    }

    /** Milliseconds until the pacer releases another full-size datagram. */
    internal fun pacingDelayMillis(nowMillis: Long): Long = pacer.delayMillis(nowMillis, congestion.maxDatagramSize, congestion.congestionWindow, lossDetection.smoothedRttMs)

    /** True when the window, not the pacer, is what holds payload back. */
    internal fun congestionBlocked(): Boolean = congestion.availableWindow(bytesInFlight()) <= 0L

    /**
     * RFC 9002 §7.6.1 persistent-congestion duration, or null before the
     * first RTT sample.
     */
    private fun persistentCongestionDurationMs(): Long? {
        if (!lossDetection.hasFirstRttSample) return null
        val maxAckDelay = peerTransportParameters?.maxAckDelay ?: TransportParameterDefaults.MAX_ACK_DELAY_MS
        val pto =
            lossDetection.smoothedRttMs +
                (4L * lossDetection.rttVarMs).coerceAtLeast(1L) +
                maxAckDelay
        return pto * com.vitorpamplona.quic.connection.recovery.CongestionController.PERSISTENT_CONGESTION_THRESHOLD
    }

    /** [acked] left flight in [state]: release their bytes and grow the window. Caller holds [streamsLock]. */
    internal fun onPacketsAckedLocked(
        state: LevelState,
        acked: List<com.vitorpamplona.quic.connection.recovery.SentPacket>,
    ) {
        if (acked.isEmpty()) return
        val before = bytesInFlight()
        state.onLeftFlight(acked)
        for (p in acked) if (p.mtuProbeSize > 0) pmtud.onProbeAcked(p.mtuProbeSize)
        congestion.onPacketsAcked(acked, before, nowMillis(), lossDetection.smoothedRttMs)
    }

    /** [lost] were declared lost in [state]: release their bytes and react. Caller holds [streamsLock]. */
    internal fun onPacketsLostLocked(
        state: LevelState,
        lost: List<com.vitorpamplona.quic.connection.recovery.SentPacket>,
        nowMillis: Long,
    ) {
        if (lost.isEmpty()) return
        state.onLeftFlight(lost)
        // A lost PMTU probe says the path doesn't carry that size, not that
        // it's congested (RFC 8899 §4.4).
        var probes = false
        for (p in lost) {
            if (p.mtuProbeSize > 0) {
                pmtud.onProbeLost(p.mtuProbeSize)
                probes = true
            }
        }
        val congestionLosses = if (probes) lost.filter { it.mtuProbeSize == 0 } else lost
        val persistentBefore = congestion.persistentCongestionEvents
        congestion.onPacketsLost(congestionLosses, nowMillis, persistentCongestionDurationMs())
        // Persistent congestion right after growing the packet size looks like
        // a PMTU black hole: fall back to the base size (RFC 8899 §4.3).
        if (congestion.persistentCongestionEvents > persistentBefore) pmtud.onBlackHoleSuspected(nowMillis)
    }

    /**
     * The peer sent a 1-RTT ACK with ECN counts, so it handles ACK_ECN frames:
     * our 1-RTT ACKs carry counts too from then on. Ours are always zero (the
     * JVM can't read the ECN bits), so they tell a peer that doesn't do ECN
     * nothing, and nginx closes the connection with INTERNAL_ERROR on the
     * first ACK_ECN it receives.
     */
    @Volatile
    internal var peerSendsAckEcn: Boolean = false

    /**
     * RFC 9002 §7.1 / §B.7: a rising ECN-CE count in a 1-RTT ACK is a
     * congestion signal about the packet that ACK's largest number names.
     *
     * Only an ACK that raises the largest acknowledged number is looked at,
     * since reordered ACKs carry older counts (RFC 9000 §13.4.2.1). Counts
     * that can't be right end ECN for the connection: we mark only ECT(0),
     * so ECT(1) is a path or peer re-marking, a count may never go down, and
     * no count may exceed the 1-RTT packets we have sent.
     */
    internal fun onPeerEcnCountsLocked(
        counts: com.vitorpamplona.quic.frame.AckEcnCounts,
        advancesLargestAcked: Boolean,
        packetsSent: Long,
        largestAckedSentAtMillis: Long?,
        nowMillis: Long,
    ) {
        if (ecnValidationFailed || !advancesLargestAcked) return
        if (counts.ect1 != 0L ||
            counts.ect0 < peerReportedEcnEct0 ||
            counts.ce < peerReportedEcnCe ||
            counts.ect0 > packetsSent - counts.ce
        ) {
            ecnValidationFailed = true
            QuicLog.d(TAG) { "ECN validation failed: ect0=${counts.ect0} ect1=${counts.ect1} ce=${counts.ce} sent=$packetsSent" }
            return
        }
        peerReportedEcnEct0 = counts.ect0
        if (counts.ce <= peerReportedEcnCe) return
        peerReportedEcnCe = counts.ce
        if (largestAckedSentAtMillis != null) congestion.onCongestionEvent(largestAckedSentAtMillis, nowMillis)
    }

    /**
     * Reusable scratch lists for [QuicConnectionWriter.buildApplicationPacket].
     * The function clears them at entry, fills them, encodes the
     * packet, snapshots the [scratchAppTokens] via `.toList()` for
     * the [SentPacket] record, and returns. The next drain (single-
     * threaded by [streamsLock]) then re-clears and re-uses.
     *
     * Skipped for [collectHandshakeLevelFrames]: that function returns
     * a [com.vitorpamplona.quic.connection.HandshakeLevelContents]
     * wrapping the lists, which the caller holds across two
     * `buildLongHeaderFromFrames` calls (natural-size + padded
     * rebuild). Reusing those would corrupt the rebuild path.
     */
    internal val scratchAppFrames: MutableList<com.vitorpamplona.quic.frame.Frame> = mutableListOf()
    internal val scratchAppTokens: MutableList<com.vitorpamplona.quic.connection.recovery.RecoveryToken> = mutableListOf()

    /**
     * RFC 9002 §6.2 Probe Timeout signalling. When the driver loop's
     * PTO timer fires (no ack-eliciting packet has been ACK'd in
     * the PTO window), it sets [pendingPing] = true so the writer
     * emits a PING frame on the next drain. The PING elicits an
     * ACK from the peer; that ACK runs through loss detection and
     * declares any in-flight packets lost, triggering retransmit.
     *
     * Lock-split refactor (2026-05-08): @Volatile so the driver
     * sets it without acquiring any mutex.
     */
    @Volatile
    internal var pendingPing: Boolean = false

    /**
     * RFC 9000 §8.1: true once the peer's address is validated. Always true
     * on a client; a server gets there through a Retry or NEW_TOKEN token,
     * or its first Handshake packet from the client.
     */
    internal var addressValidated: Boolean = serverSetup?.addressValidated ?: true

    /** Bytes received from the peer while [addressValidated] was false. */
    internal var amplificationBytesReceived: Long = 0L

    /** Bytes sent to the peer while [addressValidated] was false. */
    internal var amplificationBytesSent: Long = 0L

    /** Size of the datagram being parsed. */
    internal var lastDatagramSize: Int = 0

    internal fun onDatagramReceived(size: Int) {
        lastDatagramSize = size
        if (!addressValidated) amplificationBytesReceived += size
        peerMigration?.let { if (datagramPath == it.path) it.received += size }
    }

    /**
     * What a server may still send to an unvalidated address: three times
     * what it received (RFC 9000 §8.1), less what it already sent.
     * [Long.MAX_VALUE] once validated.
     */
    internal fun amplificationAllowance(): Long = if (addressValidated) Long.MAX_VALUE else 3L * amplificationBytesReceived - amplificationBytesSent

    /**
     * RFC 9000 §17.4: whether this connection spins (a random one in 16 doesn't,
     * even with [QuicConnectionConfig.spinBit]).
     */
    internal var spinEnabled: Boolean =
        config.spinBit &&
            (
                com.vitorpamplona.crypto.random.RandomInstance
                    .bytes(1)[0]
                    .toInt() and 0x0F
            ) != 0

    /** The spin bit our 1-RTT packets carry; a random constant when [spinEnabled] is off. */
    internal var spinValue: Boolean =
        !spinEnabled &&
            (
                com.vitorpamplona.crypto.random.RandomInstance
                    .bytes(1)[0]
                    .toInt() and 1
            ) == 1

    /**
     * RFC 9000 §17.4: on a 1-RTT packet that raised the highest packet number
     * seen, a server echoes the peer's spin bit and a client inverts it.
     */
    internal fun onSpinBitReceived(spin: Boolean) {
        if (spinEnabled) spinValue = if (isServer) spin else !spin
    }

    /**
     * The longest we hold back an ACK: our advertised max_ack_delay, or what
     * the peer's latest ACK_FREQUENCY asked for.
     */
    internal var localMaxAckDelayMillis: Long = config.maxAckDelay

    /** The sequence number the next ACK_FREQUENCY must reach to count (draft §4). */
    private var nextAckFrequencySequence: Long = 0L

    /**
     * draft-ietf-quic-ack-frequency §4: apply the peer's latest ACK_FREQUENCY
     * to how the application space acknowledges. Caller holds [streamsLock].
     */
    internal fun applyAckFrequencyLocked(frame: com.vitorpamplona.quic.frame.AckFrequencyFrame) {
        if (!config.ackFrequency) {
            markClosedExternally("PROTOCOL_VIOLATION: ACK_FREQUENCY without min_ack_delay", errorCode = QuicTransportError.PROTOCOL_VIOLATION)
            return
        }
        if (frame.requestedMaxAckDelayMicros < MIN_ACK_DELAY_MICROS) {
            markClosedExternally(
                "PROTOCOL_VIOLATION: ACK_FREQUENCY delay ${frame.requestedMaxAckDelayMicros} us below our min_ack_delay",
                errorCode = QuicTransportError.PROTOCOL_VIOLATION,
            )
            return
        }
        if (frame.sequenceNumber < nextAckFrequencySequence) return
        nextAckFrequencySequence = frame.sequenceNumber + 1
        val tracker = application.ackTracker
        tracker.ackElicitingThreshold = (frame.ackElicitingThreshold + 1).coerceIn(1L, MAX_ACK_ELICITING_THRESHOLD).toInt()
        tracker.ackOnReorder = frame.reorderingThreshold != 0L
        localMaxAckDelayMillis = (frame.requestedMaxAckDelayMicros / 1000L).coerceAtLeast(1L)
    }

    /** Whether the writer could send an ACK now: not draining or closed, and no amplification limit in the way. */
    internal fun canSendAck(): Boolean =
        (status == Status.CONNECTED || status == Status.HANDSHAKING) &&
            amplificationAllowance() >= pmtud.currentSize &&
            migrationSendAllowance() >= MIN_MIGRATION_DATAGRAM

    /** Where the writer encodes a 1-RTT packet's frames; single writer under [streamsLock]. */
    internal val scratchPayloadWriter = com.vitorpamplona.quic.QuicWriter(2048)

    /** A server owes the client this NEW_TOKEN token (RFC 9000 §8.1.3), first send or after a loss. */
    internal var pendingNewToken: ByteArray? = null

    /** A server owes the client HANDSHAKE_DONE (RFC 9001 §4.1.2), first send or after a loss. */
    internal var pendingHandshakeDone: Boolean = false

    /** Server: the client ACKed a HANDSHAKE_DONE; until then each PTO probe carries it again. */
    internal var handshakeDoneAcked: Boolean = false

    /**
     * RFC 9002 §6.2.2 consecutive PTO count. Incremented on each
     * PTO expiration without an intervening ACK; reset to 0 when an
     * inbound ACK acknowledges any ack-eliciting packet. The driver
     * doubles its sleep between probes by `1 shl consecutivePtoCount`.
     *
     * `@Volatile` because the driver's send-loop reads this without
     * holding `streamsLock` (in the backoff calculation in
     * [QuicConnectionDriver.sendLoopBody]), while three writers
     * mutate it: the driver's PTO firing path, the parser's ACK
     * handler resetting on inbound ACK, and the
     * [applyPeerPathResponseLocked] reset on successful migration.
     * Without volatility the JIT can cache a stale value
     * indefinitely and the backoff multiplier grows unbounded.
     */
    @Volatile
    internal var consecutivePtoCount: Int = 0

    /**
     * RFC 9002 §6.2.1: the PTO timer runs only while ack-eliciting packets are
     * in flight, or, on a client, until the handshake is confirmed (the
     * server may still be blocked by its amplification limit). Without the
     * check an idle connection sends a PING every PTO.
     */
    internal fun ptoArmed(): Boolean =
        (!isServer && !handshakeConfirmed) || lastAppPacketAckOnly ||
            initial.bytesInFlight > 0L || handshake.bytesInFlight > 0L || application.bytesInFlight > 0L

    /**
     * Our latest 1-RTT packet carried only ACKs. The PTO timer stays armed, so
     * a PTO of silence after it brings one PING (RFC 9000 §13.2.4 suggests a
     * receiver make a packet ack-eliciting now and then). A receiver that only
     * sends ACKs otherwise goes silent when the peer's packets stop reaching it,
     * as after a NAT rebinding, and the peer never learns its new address: our
     * client against haproxy's rebind tests. Once the PING is acknowledged the
     * connection is quiet again.
     */
    @Volatile
    internal var lastAppPacketAckOnly: Boolean = false

    /**
     * When the PTO period starts counting (RFC 9002 §6.2.1): the latest
     * ack-eliciting packet sent, or 1-RTT ACK-only packet (see
     * [lastAppPacketAckOnly]), or the latest PTO expiry.
     */
    @Volatile
    internal var ptoReferenceMs: Long = Long.MIN_VALUE

    /**
     * Milliseconds until the PTO fires, or [Long.MAX_VALUE] when it isn't
     * armed. Counted from [ptoReferenceMs], so waking the send loop (a stream
     * write, an ACK) doesn't push it back.
     */
    internal fun ptoDelayMillis(nowMs: Long): Long {
        if (!ptoArmed()) return Long.MAX_VALUE
        // max_ack_delay only applies to the application space (RFC 9002 §6.2.1).
        val maxAckDelayMs = if (application.sendProtection != null) peerTransportParameters?.maxAckDelay ?: 0L else 0L
        val period = (lossDetection.ptoBaseMs(maxAckDelayMs).coerceAtLeast(1L) * (1L shl consecutivePtoCount.coerceAtMost(6))).coerceAtMost(60_000L)
        val reference = ptoReferenceMs
        return if (reference == Long.MIN_VALUE) period else (reference + period - nowMs).coerceAtLeast(0L)
    }

    /**
     * RFC 9002 §6.2.4 probe budget. Set to 2 each time the PTO timer
     * fires (`handlePtoFired`); decremented by the driver's send loop
     * after each probe-bearing datagram leaves the socket. Between
     * sends the loop re-requeues any inflight CRYPTO / STREAM bytes
     * via [requeueInflightForProbe] so the next [drainOutbound] has
     * payload to probe with.
     *
     * Why two and not one: under heavy consecutive packet loss
     * (`amplificationlimit` interop scenario drops 6 client→server
     * packets in a row, `handshakeloss` / `handshakecorruption` drop
     * ~30% with burst=3), single-packet probes need 6 PTO doublings
     * (~19s) to land one datagram. Strict server-side
     * handshake-progress watchdogs (quic-go, msquic) tear the
     * connection down at ~10s of silence regardless of our
     * `max_idle_timeout`. Two probes per PTO halves recovery to
     * ~3 PTO rounds (~5s) and keeps these servers from giving up.
     *
     * `@Volatile`: the send loop reads/writes from a background
     * coroutine that may be on a different IO worker thread than
     * the PTO timer's setter. JLS allows long-tearing on 32-bit
     * JVMs without volatile.
     */
    @Volatile
    internal var pendingProbePackets: Int = 0

    /**
     * Optional supplier of underlying UDP-socket counters. Wired by the
     * platform-specific driver since `UdpSocket`'s counters are
     * JVM-side fields the commonMain side can't see directly.
     * Diagnostic-only: surfaces in [flowControlSnapshot] so a test
     * can correlate "frames lost on the wire" against "datagrams the
     * kernel actually delivered to the application". Null when no
     * driver is attached (in-process tests etc).
     */
    @Volatile
    internal var udpStatsSupplier: (() -> UdpSocketStats)? = null

    /**
     * Round-robin starting index for the writer's stream-drain iteration.
     * Without rotation, streams created earlier always drain first under MTU
     * pressure, starving later streams indefinitely.
     */
    internal var streamRoundRobinStart: Int = 0
    private val pendingDatagrams = ArrayDeque<ByteArray>()
    private val incomingDatagrams = ArrayDeque<ByteArray>()

    /**
     * Connection-level send credit, refreshed by inbound MAX_DATA frames
     * (RFC 9000 §19.9). Internal because the parser updates it directly under
     * the connection lock; the writer reads it via [sendConnectionFlowCreditSnapshot]
     * to gate stream-frame emission once we've sent past the peer's cap.
     */
    internal var sendConnectionFlowCredit: Long = 0L

    /** Total stream bytes we've already sent against [sendConnectionFlowCredit]. */
    internal var sendConnectionFlowConsumed: Long = 0L

    /** The connection limit a DATA_BLOCKED was last sent for (RFC 9000 §4.1); -1 before any. */
    internal var dataBlockedReportedAt: Long = -1L

    /** STREAMS_BLOCKED limits waiting to be sent, and the last ones sent (RFC 9000 §19.14). */
    internal var pendingStreamsBlockedBidi: Long? = null
    internal var pendingStreamsBlockedUni: Long? = null
    private var streamsBlockedReportedBidi: Long = -1L
    private var streamsBlockedReportedUni: Long = -1L

    /** An open failed on the peer's stream limit: tell it, once per limit. Caller holds [streamsLock]. */
    private fun noteStreamsBlocked(bidi: Boolean) {
        if (bidi) {
            if (streamsBlockedReportedBidi != peerMaxStreamsBidi) {
                streamsBlockedReportedBidi = peerMaxStreamsBidi
                pendingStreamsBlockedBidi = peerMaxStreamsBidi
            }
        } else if (streamsBlockedReportedUni != peerMaxStreamsUni) {
            streamsBlockedReportedUni = peerMaxStreamsUni
            pendingStreamsBlockedUni = peerMaxStreamsUni
        }
    }

    private var receiveConnectionFlowLimit: Long = config.initialMaxData

    /** Streams the peer has opened that we haven't surfaced yet. */
    private val newPeerStreams = ArrayDeque<QuicStream>()

    /**
     * Conflated signal that wakes [awaitIncomingPeerStream] callers whenever a
     * peer-initiated stream is appended to [newPeerStreams]. Conflated because
     * a single wake is enough to trigger a queue-drain — duplicate signals
     * collapse into one, which is the correct semantics for "something is
     * available, come look".
     */
    private val peerStreamSignal = Channel<Unit>(Channel.CONFLATED)

    /**
     * Same conflated-signal pattern for inbound datagrams. Wakes
     * [awaitIncomingDatagram] callers when a new datagram is appended to
     * [incomingDatagrams].
     */
    private val incomingDatagramSignal = Channel<Unit>(Channel.CONFLATED)

    /**
     * Closed-state signal that wakes any suspended `await*` caller when the
     * connection terminates. Distinct from the per-resource signal channels
     * because a closed connection should unblock everyone, not just the next
     * resource arrival. Closing the channel (vs sending a value) is the
     * idiomatic "this stream is done" — `select` clauses on `onReceive` see
     * a [ClosedReceiveChannelException] which we map to null.
     */
    private val closedSignal = Channel<Unit>(Channel.CONFLATED)

    private val tlsListener =
        object : TlsSecretsListener {
            override fun onHandshakeKeysReady(
                cipherSuite: Int,
                clientSecret: ByteArray,
                serverSecret: ByteArray,
            ) {
                handshake.sendProtection = packetProtectionFromSecret(cipherSuite, if (isServer) serverSecret else clientSecret, currentVersion)
                handshake.receiveProtection = packetProtectionFromSecret(cipherSuite, if (isServer) clientSecret else serverSecret, currentVersion)
                // RFC 9000 §7.4: the client's parameters arrive in its
                // ClientHello, before our first Handshake packet; check them
                // now so a bad set never gets a response at that level.
                extraSecretsListener?.onHandshakeKeysReady(cipherSuite, clientSecret, serverSecret)
                if (isServer) applyPeerTransportParameters()
                qlogObserver.onKeyUpdated("client", EncryptionLevel.HANDSHAKE)
                qlogObserver.onKeyUpdated("server", EncryptionLevel.HANDSHAKE)
            }

            override fun onEarlyDataKeysReady(
                cipherSuite: Int,
                clientEarlySecret: ByteArray,
            ) {
                // Resumption + 0-RTT path: install 0-RTT packet
                // protection so the writer can encrypt outbound
                // application data with early-data keys until 1-RTT
                // keys arrive. Cleared in onApplicationKeysReady (RFC
                // 9001 §4.10 forbids using 0-RTT keys once 1-RTT is
                // available).
                zeroRttVersion = currentVersion
                extraSecretsListener?.onEarlyDataKeysReady(cipherSuite, clientEarlySecret)
                if (isServer) {
                    zeroRttReceiveProtection = packetProtectionFromSecret(cipherSuite, clientEarlySecret, currentVersion)
                    return
                }
                zeroRttSendProtection = packetProtectionFromSecret(cipherSuite, clientEarlySecret, currentVersion)
                qlogObserver.onKeyUpdated("client", EncryptionLevel.APPLICATION)
            }

            override fun onEarlyDataRejected() {
                // What already went out in 0-RTT is requeued once 1-RTT keys arrive (earlyDataAccepted is false).
                zeroRttSendProtection = null
                extraSecretsListener?.onEarlyDataRejected()
            }

            override fun onApplicationKeysReady(
                cipherSuite: Int,
                clientSecret: ByteArray,
                serverSecret: ByteArray,
            ) {
                // RFC 9001 §4.10 — 0-RTT rejection fallback. If we
                // offered 0-RTT but the server's EncryptedExtensions
                // didn't echo the early_data extension, any application
                // data we already shipped under early-data keys was
                // silently dropped server-side. Re-queue it so the
                // writer replays it under the about-to-be-installed
                // 1-RTT keys. Must run BEFORE we install the 1-RTT
                // sendProtection — once the writer sees 1-RTT keys
                // available it'll start drainOutbound under short
                // headers; we want any pending retransmits to flow
                // through that path with the original byte content.
                //
                // requeueAllInflightStreamData walks streamsList under
                // the assumption the caller holds streamsLock — which
                // we do here because the parser path that fired this
                // listener (handleServerFinished → onApplicationKeysReady)
                // runs inside streamsLock.withLock { feedDatagram(...) }
                // in the read loop.
                // RFC 9001 §4.6.1: treat 0-RTT as REJECTED if either
                //   - the server did not echo the early_data extension
                //     in EncryptedExtensions (`!tls.earlyDataAccepted`), or
                //   - the negotiated ALPN differs from the resumed
                //     session's ALPN. Even when `earlyDataAccepted` is
                //     true the spec forbids using 0-RTT under a new
                //     ALPN binding, so we must replay any already-sent
                //     0-RTT bytes under 1-RTT.
                // The `effectiveResumption` filter above prevents us
                // from OFFERING 0-RTT with an incompatible ALPN — this
                // post-EE check is the safety net for a non-conforming
                // server that picks a different ALPN from what we
                // remembered.
                val resumed = effectiveResumption.takeUnless { isServer }
                val alpnMismatch =
                    resumed != null &&
                        resumed.negotiatedAlpn != null &&
                        !resumed.negotiatedAlpn.contentEquals(handshakeTls.negotiatedAlpn)
                val rejected0Rtt =
                    resumed != null &&
                        resumed.maxEarlyDataSize > 0 &&
                        (!handshakeTls.earlyDataAccepted || alpnMismatch)
                if (rejected0Rtt) {
                    requeueAllInflightStreamData()
                    application.cryptoSend.requeueAllInflight()
                    application.clearSentPackets()
                }
                val sendSecret = if (isServer) serverSecret else clientSecret
                val receiveSecret = if (isServer) clientSecret else serverSecret
                application.sendProtection = packetProtectionFromSecret(cipherSuite, sendSecret, currentVersion)
                application.receiveProtection = packetProtectionFromSecret(cipherSuite, receiveSecret, currentVersion)
                // Drop 0-RTT keys — the writer must use 1-RTT short
                // headers from here on (RFC 9001 §4.10).
                zeroRttSendProtection = null
                // Stash the live secrets + cipher suite so we can derive
                // next-phase keys via HKDF-Expand-Label("quic ku") on demand
                // when the peer initiates a key update (RFC 9001 §6). Only
                // application-level keys are subject to key update —
                // Initial / Handshake levels are short-lived and never see
                // the KEY_PHASE bit (long headers don't carry it).
                appCipherSuite = cipherSuite
                appReceiveSecret = receiveSecret.copyOf()
                appSendSecret = sendSecret.copyOf()
                extraSecretsListener?.onApplicationKeysReady(cipherSuite, clientSecret, serverSecret)
                qlogObserver.onKeyUpdated("client", EncryptionLevel.APPLICATION)
                qlogObserver.onKeyUpdated("server", EncryptionLevel.APPLICATION)
            }

            override fun onHandshakeComplete() {
                handshakeComplete = true
                if (status == Status.HANDSHAKING) status = Status.CONNECTED
                if (isServer) {
                    // RFC 9001 §4.1.2: the server's handshake is confirmed
                    // once it completes; it tells the client with
                    // HANDSHAKE_DONE and drops its Handshake keys (§4.9.2).
                    pendingHandshakeDone = true
                    pendingNewToken = serverSetup?.newTokenFactory?.invoke()
                    markHandshakeConfirmed()
                    handshake.discardKeys()
                } else {
                    applyPeerTransportParameters()
                }
                handshakeTls.negotiatedAlpn?.let { qlogObserver.onAlpnNegotiated(it.decodeToString()) }
                handshakeDoneSignal.complete(Unit)
                extraSecretsListener?.onHandshakeComplete()
            }

            override fun onNewSessionTicket(state: com.vitorpamplona.quic.tls.TlsResumptionState) {
                onResumptionTicket?.invoke(state)
                extraSecretsListener?.onNewSessionTicket(state)
            }
        }

    private val handshakeDoneSignal = CompletableDeferred<Unit>()

    /**
     * Suspend until the handshake completes or fails. Throws if the connection
     * was closed before reaching CONNECTED.
     *
     * "Handshake completes" here is the TLS-side notion (Finished
     * derived locally). For the QUIC-spec definition of "handshake
     * confirmed" (HANDSHAKE_DONE received from the server, RFC 9001
     * §4.1.2), use [awaitHandshakeConfirmed] — required before
     * initiating a 1-RTT key update or connection migration.
     */
    suspend fun awaitHandshake() {
        handshakeDoneSignal.await()
    }

    /**
     * Suspend until the QUIC handshake is **confirmed** (RFC 9001
     * §4.1.2: HANDSHAKE_DONE has been received), or until the
     * connection terminates. Stricter than [awaitHandshake]: a peer
     * that finishes TLS but never sends HANDSHAKE_DONE will leave
     * `handshakeComplete = true` AND this still suspended. Required
     * gate before:
     *  - [initiateKeyUpdate] (RFC 9001 §6.1)
     *  - [triggerPathMigration] (RFC 9000 §9.1)
     *
     * Cooperatively releases on connection close so callers don't
     * hang forever when the peer drops mid-handshake.
     */
    suspend fun awaitHandshakeConfirmed() {
        handshakeConfirmedSignal.await()
    }

    /**
     * Called by the parser when a `HANDSHAKE_DONE` frame is processed
     * (RFC 9000 §19.20). Idempotent — duplicate frames are silently
     * tolerated per §19.20.
     */
    internal fun markHandshakeConfirmed() {
        if (!handshakeConfirmed) {
            handshakeConfirmedAtMillis = nowMillis()
            handshakeConfirmed = true
            handshakeConfirmedSignal.complete(Unit)
        }
    }

    /** Mark the handshake as failed (called when read loop dies, peer closes, or local close runs). */
    internal fun signalHandshakeFailed(cause: Throwable) {
        if (!handshakeDoneSignal.isCompleted) handshakeDoneSignal.completeExceptionally(cause)
        // Don't leave [awaitHandshakeConfirmed] suspended forever when
        // the connection drops before HANDSHAKE_DONE arrives — same
        // semantics as [handshakeDoneSignal] on a failed handshake.
        if (!handshakeConfirmedSignal.isCompleted) handshakeConfirmedSignal.completeExceptionally(cause)
    }

    /**
     * Resumption state actually passed to [TlsClient] — `null` (cold
     * handshake) if the cached ticket is past its server-advertised
     * lifetime, or if the resumed session's negotiated ALPN doesn't
     * overlap our current [alpnList].
     *
     * - RFC 8446 §4.6.1 — tickets MUST NOT be used past `ticket_lifetime`
     *   seconds after issue (clipped at 7 days). An expired ticket
     *   silently fails to resume server-side and any 0-RTT bytes are
     *   discarded; filtering at the call site keeps us from emitting the
     *   PSK extension + 0-RTT data on a doomed ticket.
     * - RFC 9001 §4.6.1 — 0-RTT is forbidden when the new ALPN differs
     *   from the resumed session's ALPN. Defense-in-depth: a server that
     *   doesn't reject the offer would still see 0-RTT bytes encrypted
     *   under a session whose ALPN binding no longer holds. The post-EE
     *   `rejected0Rtt` check below covers the same lane for servers that
     *   pick a different ALPN from what we cached.
     *
     * Cross-clock note: ticket-age comparison uses [epochMillis] (wallclock)
     * to match what [com.vitorpamplona.quic.tls.TlsClient] stamps into
     * [com.vitorpamplona.quic.tls.TlsResumptionState.issuedAtMillis]. The
     * connection-local [nowMillis] (monotonic, anchored at construction)
     * would yield meaningless deltas and silently bypass the check.
     */
    private val effectiveResumption: com.vitorpamplona.quic.tls.TlsResumptionState? =
        resumption?.takeIf { r ->
            // RFC 8446 §4.6.1: 7-day cap on usable ticket lifetime. The
            // server's advertised lifetime is clipped here regardless of
            // what it offered. Note also that `>` (not `>=`) admits a
            // ticket on its exact-lifetime boundary — RFC wording is
            // "MUST NOT be used after"; treat the boundary as still
            // usable since the server-side window is typically several
            // seconds wider than the advertised number anyway.
            val effectiveLifetimeSec = r.ticketLifetimeSec.coerceAtMost(7L * 24L * 60L * 60L)
            val ageSec = ((epochMillis() - r.issuedAtMillis).coerceAtLeast(0L)) / 1000L
            if (ageSec > effectiveLifetimeSec) return@takeIf false
            // ALPN continuity: skip resumption if the cached session's
            // ALPN isn't in our offered list. When the cached ALPN is
            // null (server didn't negotiate one on the prior connection,
            // or the field is missing on a serialized-from-older-build
            // ticket) we treat the absence as "no ALPN binding to
            // honour" and allow resumption — the RFC 9001 §4.6.1
            // restriction is about ALPN MISMATCH, not absence. Match
            // the same null-tolerant shape the existing
            // `rejected0Rtt` post-EE branch uses.
            val cachedAlpn = r.negotiatedAlpn ?: return@takeIf true
            alpnList.any { it.contentEquals(cachedAlpn) }
        }

    /**
     * Server: the connection ID (sequence 1, RFC 9000 §5.1.1) that comes with
     * our `preferred_address`; spares are numbered after it.
     */
    private val serverPreferredAddressCid: IssuedSourceConnectionIdEntry? =
        serverSetup?.preferredAddress?.let {
            val (cid, token) = mintOwnConnectionId()
            IssuedSourceConnectionIdEntry(PREFERRED_ADDRESS_CID_SEQUENCE, cid, token).also { entry ->
                issuedSourceConnectionIds[entry.sequenceNumber] = entry
                nextOwnSourceCidSeq = entry.sequenceNumber + 1
            }
        }

    /** The TLS side this connection plays: a [TlsClient], or a [TlsServer] on a server. */
    internal var handshakeTls: com.vitorpamplona.quic.tls.TlsHandshake =
        serverSetup?.tlsServerFactory?.invoke(buildLocalTransportParameters().encode(), tlsListener)
            ?: newTlsClient()
        private set

    /** A TLS client carrying our transport parameters as they stand now. */
    private fun newTlsClient(): TlsClient =
        TlsClient(
            serverName = serverName,
            transportParameters = buildLocalTransportParameters().encode(),
            secretsListener = tlsListener,
            certificateValidator = tlsCertificateValidator,
            offeredAlpns = alpnList,
            cipherSuites = cipherSuites,
            resumption = effectiveResumption,
        )

    /** The TLS client of a client connection. A server connection has [tlsServer] instead. */
    val tls: TlsClient
        get() = handshakeTls as? TlsClient ?: error("server-side connection: use tlsServer")

    /** The TLS server of a server-side connection; null on a client. */
    val tlsServer: com.vitorpamplona.quic.tls.TlsServer?
        get() = handshakeTls as? com.vitorpamplona.quic.tls.TlsServer

    init {
        // Install Initial keys, derived from the DCID of the client's Initial
        // (our random one on a client).
        val (send, receive) = initialProtections(initialKeysDcid, initialVersion)
        initial.sendProtection = send
        initial.receiveProtection = receive
        // A server keeps its Initial flight to send it all again (onRepeatedClientHelloLocked).
        initial.cryptoSend.retainAcked = isServer

        // Resumption + 0-RTT: pre-load flow-control limits from the
        // remembered transport parameters so streams opened BEFORE the
        // new connection's ServerHello arrives have credit to push 0-RTT
        // STREAM frames on the wire. RFC 9001 §7.4.1 explicitly allows
        // (in fact requires) the client to use REMEMBERED transport
        // params for this purpose, while skipping the CID-bound ones
        // (initial_source_connection_id etc.) which would mismatch the
        // fresh CIDs we just generated. Server's real new params arrive
        // in EncryptedExtensions and the existing
        // [applyPeerTransportParameters] hook then overwrites these
        // pre-loaded values.
        if (effectiveResumption?.peerTransportParameters != null) {
            try {
                val tp = TransportParameters.decode(effectiveResumption.peerTransportParameters)
                sendConnectionFlowCredit = tp.initialMaxData ?: 0L
                peerMaxStreamsBidi = tp.initialMaxStreamsBidi ?: 0L
                peerMaxStreamsUni = tp.initialMaxStreamsUni ?: 0L
            } catch (_: Throwable) {
                // Bad cached params shouldn't block the connection; we
                // just won't be able to send 0-RTT data. Server's
                // real params arrive on EE either way.
            }
        }
    }

    /** Begin the handshake — emits ClientHello into Initial CRYPTO. */
    fun start() {
        // A server's handshake starts with the client's Initial, which its
        // endpoint feeds in.
        if (isServer) {
            qlogObserver.onTransportParametersSet("local", localTransportParametersSummary())
            return
        }
        // qlog: emit connection_started + initial transport_parameters_set
        // before any wire traffic so the trace makes chronological sense
        // when handed to qvis.
        qlogObserver.onConnectionStarted(
            serverName = serverName,
            dcid = destinationConnectionId.bytes,
            scid = sourceConnectionId.bytes,
        )
        qlogObserver.onTransportParametersSet("local", localTransportParametersSummary())
        qlogObserver.onVersionInformation(QuicVersion.name(initialVersion), offeredVersions.map { QuicVersion.name(it) })
        tls.start()
        // Drain ClientHello bytes into the Initial-level CRYPTO send buffer.
        // Cache the bytes so [applyVersionNegotiation] can re-enqueue them
        // onto a fresh cryptoSend after resetting Initial-level state.
        // Cannot re-pollOutbound — the queue is destructive.
        tls.pollOutbound(TlsClient.Level.INITIAL)?.let {
            originalClientHello = it
            initial.cryptoSend.enqueue(it)
        }
    }

    /**
     * Apply a Version Negotiation packet (RFC 9000 §6) received from the
     * server. The client offered [initialVersion]; the server replies with
     * a list of versions it supports. We pick [QuicVersion.V1] from the
     * list, regenerate the destination CID + Initial keys, reset the
     * Initial encryption level, and re-emit the cached ClientHello so the
     * next drain produces a valid v1 Initial packet.
     *
     * RFC 9000 §6.2 invariants enforced here:
     *   - The supported_versions list MUST NOT contain
     *     [initialVersion] — including it would mean the server received
     *     our offer and STILL replied with VN, which is a downgrade signal.
     *     Drop the packet (treat as no-op).
     *   - At most one VN per connection (latched via [vnConsumed]).
     *   - If we cannot speak any of the offered versions, fail the
     *     handshake.
     *
     * Caller MUST hold [lock] (the parser already does).
     */
    internal fun applyVersionNegotiation(supportedVersions: List<Int>) {
        // RFC 9000 §6.2: a second VN must be ignored.
        if (vnConsumed) return
        // Anti-downgrade: server-claimed support for the version we
        // already offered indicates VN replay / spoof. Drop silently.
        if (supportedVersions.contains(initialVersion)) return
        // Pick the version we prefer among those the server speaks.
        val chosen = versionPreference().firstOrNull { it in supportedVersions }
        if (chosen == null) {
            signalHandshakeFailed(
                QuicVersionNegotiationException(
                    "VERSION_NEGOTIATION: server offered ${supportedVersions.map { v -> QuicVersion.name(v) }}, " +
                        "client supports ${QuicVersion.SUPPORTED.map { v -> QuicVersion.name(v) }}",
                ),
            )
            markClosedExternally("VERSION_NEGOTIATION: no mutually supported version")
            return
        }

        // Latch BEFORE reset so a re-entrant inbound VN during the reset
        // window is rejected by the early-return at the top.
        vnConsumed = true

        // Generate a fresh destination CID. RFC 9000 §6.2 doesn't strictly
        // require this (the server hasn't indexed our CID with any state
        // since its only response was VN), but it matches what reference
        // implementations do and keeps the post-VN connection
        // cryptographically isolated from the pre-VN exchange.
        val newDcid = ConnectionId.random(8)
        destinationConnectionId = newDcid
        // RFC 9000 §7.3: original_destination_connection_id names the first
        // Initial of this attempt, and the new attempt starts here (§6.2).
        originalDestinationConnectionId = newDcid

        // Reset Initial-level state in place: fresh PN space (next
        // allocateOutbound returns 0), fresh ackTracker, fresh
        // cryptoSend / cryptoReceive, fresh sentPackets retention.
        // Writer + parser only ever reach the level via [conn.initial],
        // so we mutate the fields rather than swap the instance.
        initialKeysDcid = newDcid
        serverInitialScid = null
        val (newSend, newReceive) = initialProtections(newDcid, chosen)
        initial.resetForVersionNegotiation(sendProtection = newSend, receiveProtection = newReceive)

        // Switch the writer's stamp so the next Initial / Handshake
        // long-header carries the right version.
        currentVersion = chosen

        // A new attempt needs a new ClientHello: its version_information must
        // name the version we now use (RFC 9368 §4). Early data sent under
        // the old one never reached a server that processed it; send it again
        // under the new attempt's 0-RTT keys, or 1-RTT.
        if (zeroRttSendProtection != null) {
            zeroRttSendProtection = null
            requeueAllInflightStreamData()
            application.clearSentPackets()
        }
        val tlsClient = newTlsClient()
        handshakeTls = tlsClient
        tlsClient.start()
        tlsClient.pollOutbound(TlsClient.Level.INITIAL)?.let {
            originalClientHello = it
            initial.cryptoSend.enqueue(it)
        }
    }

    /**
     * Server side of compatible version negotiation (RFC 9368 §2.3): given the
     * client's transport parameters, switch to the most preferred of our
     * versions the client lists as available, and return our transport
     * parameters re-encoded with it as the chosen version; null to stay put.
     * Runs before the first Initial we send, so every packet we send uses
     * the new version. The client's Initials in its original version keep
     * opening with the original keys until it switches too.
     */
    internal fun chooseCompatibleVersion(clientTransportParameters: ByteArray): ByteArray? {
        val setup = serverSetup ?: return null
        val vi =
            try {
                TransportParameters.decode(clientTransportParameters).versionInformation
            } catch (_: com.vitorpamplona.quic.QuicCodecException) {
                null
            } ?: return null
        val chosen = setup.supportedVersions.firstOrNull { it in vi.availableVersions && QuicVersion.isSupported(it) } ?: return null
        if (chosen == currentVersion) return null
        originalVersionInitialReceive = initial.receiveProtection
        val (send, receive) = initialProtections(initialKeysDcid, chosen)
        initial.sendProtection = send
        initial.receiveProtection = receive
        currentVersion = chosen
        compatibleVersionSwitched = true
        qlogObserver.onVersionInformation(QuicVersion.name(chosen), setup.supportedVersions.map { QuicVersion.name(it) })
        return buildLocalTransportParameters().encode()
    }

    /** Our version preference for Version Negotiation: the configured compatible versions, then the rest we speak. */
    private fun versionPreference(): List<Int> = (config.compatibleVersions.filter { QuicVersion.isSupported(it) } + QuicVersion.SUPPORTED).distinct()

    /**
     * Initial packet protection (send, receive) for our role, derived from
     * [dcid] under [version]'s salt and labels.
     */
    private fun initialProtections(
        dcid: ConnectionId,
        version: Int,
    ): Pair<PacketProtection, PacketProtection> {
        val proto = InitialSecrets.derive(dcid.bytes, version)
        val hp = AesEcbHeaderProtection(PlatformAesOneBlock)
        // Initial packets always use AES-128-GCM (RFC 9001 §5). Use the
        // platform's cached-cipher implementation so per-packet seal/open
        // doesn't pay for `Cipher.getInstance`.
        val client = PacketProtection(bestAes128GcmAead(proto.clientKey), proto.clientKey, proto.clientIv, hp, proto.clientHp)
        val server = PacketProtection(bestAes128GcmAead(proto.serverKey), proto.serverKey, proto.serverIv, hp, proto.serverHp)
        return if (isServer) server to client else client to server
    }

    /**
     * RFC 9368 §2.3 compatible version negotiation, client side. The server
     * answered our first flight in [version] instead of [currentVersion]:
     * returns the Initial receive keys for that version so the parser can try
     * the packet, or null if [version] isn't one we offered (drop it). Nothing
     * changes until [commitCompatibleVersion], which the parser calls only once
     * a packet authenticates under these keys, so a forged version field can't
     * move us.
     */
    internal fun compatibleVersionCandidate(version: Int): PacketProtection? {
        if (compatibleVersionSwitched || vnConsumed) return null
        if (version == currentVersion || version !in offeredVersions) return null
        return initialProtections(initialKeysDcid, version).second
    }

    /** Switch the connection to [version] after a packet in it authenticated with [receive]. */
    internal fun commitCompatibleVersion(
        version: Int,
        receive: PacketProtection,
    ) {
        compatibleVersionSwitched = true
        originalVersionInitialReceive = initial.receiveProtection
        // RFC 9369 §4.1: once the negotiated version is known, send our
        // remaining Initials in it. Same packet-number space, same CRYPTO stream.
        initial.sendProtection = initialProtections(initialKeysDcid, version).first
        initial.receiveProtection = receive
        currentVersion = version
        qlogObserver.onVersionInformation(QuicVersion.name(version), offeredVersions.map { QuicVersion.name(it) })
    }

    /**
     * Apply a verified Retry packet per RFC 9000 §17.2.5 + RFC 9001 §5.8.
     * Validates the retry-integrity tag, swaps DCID, re-derives Initial keys,
     * resets the Initial PN space, and re-enqueues the cached ClientHello so
     * the next outbound Initial carries `Token = retryPacket.retryToken`.
     *
     * Returns false on bad tag, second Retry (RFC 9000 §17.2.5.2), or
     * pre-start (no original ClientHello captured) — all silently dropped.
     */
    internal fun applyRetry(
        retryPacket: com.vitorpamplona.quic.packet.RetryPacket,
        originalPacketBytes: ByteArray,
    ): Boolean {
        if (retryConsumed) return false
        // RFC 9000 §17.2.5.2: "the client MUST discard a Retry packet
        // that contains a Source Connection ID field that is identical
        // to the Destination Connection ID field of its Initial packet".
        // Without this guard a self-loop / off-path attacker could feed
        // us a Retry that nominally validates but pins our state to the
        // attacker's chosen DCID forever.
        if (retryPacket.scid.bytes.contentEquals(originalDestinationConnectionId.bytes)) {
            return false
        }
        if (!retryPacket.verifyIntegrityTag(originalPacketBytes, originalDestinationConnectionId.bytes)) {
            return false
        }
        val savedClientHello = originalClientHello ?: return false

        // RFC 9369 §4.1: a Retry always uses the original version, and the
        // Initial that echoes its token must too.
        if (retryPacket.version != currentVersion || compatibleVersionSwitched) return false
        destinationConnectionId = retryPacket.scid
        initialKeysDcid = retryPacket.scid
        serverInitialScid = null
        val (send, receive) = initialProtections(retryPacket.scid, currentVersion)
        // Use resetForRetry, NOT resetForVersionNegotiation: RFC 9001 §5.7
        // requires the Initial PN namespace to continue across the Retry
        // boundary. Resetting PN to 0 caused the runner to flag
        // "Client reset the packet number. Check failed for PN 0".
        initial.resetForRetry(sendProtection = send, receiveProtection = receive)
        initial.cryptoSend.enqueue(savedClientHello)

        retryToken = retryPacket.retryToken
        retryConsumed = true
        return true
    }

    private fun localTransportParametersSummary(): Map<String, String> {
        val out = LinkedHashMap<String, String>(8)
        out["initial_max_data"] = config.initialMaxData.toString()
        out["initial_max_stream_data_bidi_local"] = config.initialMaxStreamDataBidiLocal.toString()
        out["initial_max_stream_data_bidi_remote"] = config.initialMaxStreamDataBidiRemote.toString()
        out["initial_max_stream_data_uni"] = config.initialMaxStreamDataUni.toString()
        out["initial_max_streams_bidi"] = config.initialMaxStreamsBidi.toString()
        out["initial_max_streams_uni"] = config.initialMaxStreamsUni.toString()
        out["max_idle_timeout"] = config.maxIdleTimeoutMillis.toString()
        out["max_udp_payload_size"] = config.maxUdpPayloadSize.toString()
        out["max_datagram_frame_size"] = config.maxDatagramFrameSize.toString()
        return out
    }

    private fun peerTransportParametersSummary(tp: TransportParameters): Map<String, String> {
        val out = LinkedHashMap<String, String>(10)
        tp.initialMaxData?.let { out["initial_max_data"] = it.toString() }
        tp.initialMaxStreamDataBidiLocal?.let { out["initial_max_stream_data_bidi_local"] = it.toString() }
        tp.initialMaxStreamDataBidiRemote?.let { out["initial_max_stream_data_bidi_remote"] = it.toString() }
        tp.initialMaxStreamDataUni?.let { out["initial_max_stream_data_uni"] = it.toString() }
        tp.initialMaxStreamsBidi?.let { out["initial_max_streams_bidi"] = it.toString() }
        tp.initialMaxStreamsUni?.let { out["initial_max_streams_uni"] = it.toString() }
        tp.maxIdleTimeoutMillis?.let { out["max_idle_timeout"] = it.toString() }
        tp.maxUdpPayloadSize?.let { out["max_udp_payload_size"] = it.toString() }
        tp.maxDatagramFrameSize?.let { out["max_datagram_frame_size"] = it.toString() }
        tp.maxAckDelay?.let { out["max_ack_delay"] = it.toString() }
        return out
    }

    private fun buildLocalTransportParameters(): TransportParameters =
        TransportParameters(
            initialMaxData = config.initialMaxData,
            initialMaxStreamDataBidiLocal = config.initialMaxStreamDataBidiLocal,
            initialMaxStreamDataBidiRemote = config.initialMaxStreamDataBidiRemote,
            initialMaxStreamDataUni = config.initialMaxStreamDataUni,
            initialMaxStreamsBidi = config.initialMaxStreamsBidi,
            initialMaxStreamsUni = config.initialMaxStreamsUni,
            maxIdleTimeoutMillis = config.maxIdleTimeoutMillis,
            maxUdpPayloadSize = config.maxUdpPayloadSize,
            ackDelayExponent = config.ackDelayExponent,
            maxAckDelay = config.maxAckDelay,
            activeConnectionIdLimit = config.activeConnectionIdLimit,
            initialSourceConnectionId = sourceConnectionId.bytes,
            maxDatagramFrameSize = config.maxDatagramFrameSize,
            minAckDelayMicros = if (config.ackFrequency) MIN_ACK_DELAY_MICROS else null,
            versionInformation =
                if (serverSetup != null) {
                    VersionInformation(currentVersion, serverSetup.supportedVersions)
                } else {
                    // The version this attempt's Initials use: after Version
                    // Negotiation, the one we restarted in (RFC 9368 §4).
                    offeredVersions.takeIf { it.isNotEmpty() }?.let { VersionInformation(currentVersion, it) }
                },
            originalDestinationConnectionId = serverSetup?.originalDestinationConnectionId?.bytes,
            retrySourceConnectionId = serverSetup?.retrySourceConnectionId?.bytes,
            statelessResetToken = serverSetup?.let { it.statelessResetTokenFor(it.localConnectionId) },
            preferredAddress =
                serverPreferredAddressCid?.let { entry ->
                    val pa = serverSetup!!.preferredAddress!!
                    PreferredAddress(
                        ipv4Address = pa.ipv4?.ip ?: ByteArray(4),
                        ipv4Port = pa.ipv4?.port ?: 0,
                        ipv6Address = pa.ipv6?.ip ?: ByteArray(16),
                        ipv6Port = pa.ipv6?.port ?: 0,
                        connectionId = entry.connectionId,
                        statelessResetToken = entry.statelessResetToken,
                    )
                },
            unknown = if (config.greaseTransportParameters) greaseTransportParameter() else emptyMap(),
        )

    /** One reserved transport parameter, id 31*N+27 (RFC 9000 §18.1), with a few random bytes. */
    private fun greaseTransportParameter(): Map<Long, ByteArray> {
        val random =
            com.vitorpamplona.crypto.random.RandomInstance
                .bytes(3)
        val n = (random[0].toLong() and 0xFF) or ((random[1].toLong() and 0x7F) shl 8)
        val id = 31L * n + 27L
        return mapOf(
            id to
                com.vitorpamplona.crypto.random.RandomInstance
                    .bytes((random[2].toInt() and 0x07) + 1),
        )
    }

    /**
     * Lock-split refactor (2026-05-08): caller must hold [streamsLock]
     * because we mutate [streams], [peerMaxStreamsBidi]/Uni, and
     * [sendConnectionFlowCredit]. Invoked from the TLS listener inside
     * [QuicConnectionParser.feedDatagram] which acquires [streamsLock]
     * around CRYPTO-frame handling.
     */
    private fun applyPeerTransportParameters() {
        val raw = handshakeTls.peerTransportParameters ?: return
        val tp =
            try {
                TransportParameters.decode(raw)
            } catch (e: com.vitorpamplona.quic.QuicCodecException) {
                markClosedExternally(
                    "TRANSPORT_PARAMETER_ERROR: ${e.message}",
                    errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
                )
                return
            }
        if (isServer) {
            // RFC 9000 §18.2: these are the server's to send; a client that
            // sends one is in error.
            val serverOnly =
                when {
                    tp.originalDestinationConnectionId != null -> "original_destination_connection_id"
                    tp.preferredAddress != null -> "preferred_address"
                    tp.retrySourceConnectionId != null -> "retry_source_connection_id"
                    tp.statelessResetToken != null -> "stateless_reset_token"
                    else -> null
                }
            if (serverOnly != null) {
                markClosedExternally(
                    "TRANSPORT_PARAMETER_ERROR: client sent $serverOnly",
                    errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
                )
                return
            }
            // RFC 9368 §4: the client's Chosen Version must be the version of
            // its Initial, or someone rewrote the packet to downgrade it.
            val chosen = tp.versionInformation?.chosenVersion
            if (chosen != null && chosen != initialVersion) {
                markClosedExternally(
                    "VERSION_NEGOTIATION_ERROR: client chose ${QuicVersion.name(chosen)} but its Initial was ${QuicVersion.name(initialVersion)}",
                    errorCode = QuicTransportError.VERSION_NEGOTIATION_ERROR,
                )
                return
            }
        } else {
            versionNegotiationError(tp.versionInformation)?.let { reason ->
                markClosedExternally("VERSION_NEGOTIATION_ERROR: $reason", errorCode = QuicTransportError.VERSION_NEGOTIATION_ERROR)
                return
            }
        }
        // Audit-4 #7: RFC 9000 §7.3 MUST checks. The peer's
        //   initial_source_connection_id MUST equal the SCID it put in its
        //     first Initial (which we adopted as `destinationConnectionId`).
        //   original_destination_connection_id MUST equal the DCID we put in
        //     our first Initial (`originalDestinationConnectionId`).
        // Skipping these opens a CID-substitution / downgrade window where
        // an attacker who can rewrite the first Initial can swap CIDs.
        val iscid = tp.initialSourceConnectionId
        if (iscid == null || !iscid.contentEquals(destinationConnectionId.bytes)) {
            markClosedExternally(
                "TRANSPORT_PARAMETER_ERROR: peer initial_source_connection_id mismatch",
                errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
            )
            return
        }
        val odcid = tp.originalDestinationConnectionId
        // We don't speak Retry yet, so the peer SHOULD echo our original DCID.
        // If it's missing (some servers omit it pre-handshake-complete) we
        // accept; if present but wrong we close.
        if (!isServer && odcid != null && !odcid.contentEquals(originalDestinationConnectionId.bytes)) {
            markClosedExternally(
                "TRANSPORT_PARAMETER_ERROR: peer original_destination_connection_id mismatch",
                errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
            )
            return
        }
        // RFC 9000 §18.2 bounds checks. A peer that violates these is in
        // protocol violation and the connection MUST close with
        // TRANSPORT_PARAMETER_ERROR.
        //
        //  - max_udp_payload_size: minimum 1200 (the §14 datagram size
        //    floor). A smaller value would force fragmented Initials,
        //    which our writer can't produce.
        //  - ack_delay_exponent: maximum 20. Beyond that, the
        //    `ackDelay << exponent` shift in the parser overflows even
        //    with the clamp.
        //  - active_connection_id_limit: minimum 2. A value < 2 leaves
        //    the peer no spare CID to migrate to.
        tp.maxUdpPayloadSize?.let { v ->
            if (v < 1200L) {
                markClosedExternally(
                    "TRANSPORT_PARAMETER_ERROR: max_udp_payload_size $v < 1200",
                    errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
                )
                return
            }
        }
        tp.ackDelayExponent?.let { v ->
            if (v > 20L) {
                markClosedExternally(
                    "TRANSPORT_PARAMETER_ERROR: ack_delay_exponent $v > 20",
                    errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
                )
                return
            }
        }
        tp.activeConnectionIdLimit?.let { v ->
            if (v < 2L) {
                markClosedExternally(
                    "TRANSPORT_PARAMETER_ERROR: active_connection_id_limit $v < 2",
                    errorCode = QuicTransportError.TRANSPORT_PARAMETER_ERROR,
                )
                return
            }
        }
        peerTransportParameters = tp
        pmtud.setCeiling(
            minOf(
                config.maxUdpPayloadSize,
                tp.maxUdpPayloadSize ?: MAX_UDP_PAYLOAD_DEFAULT,
                PmtuDiscovery.MAX_PROBE_SIZE.toLong(),
            ).toInt(),
        )
        qlogObserver.onTransportParametersSet("remote", peerTransportParametersSummary(tp))
        sendConnectionFlowCredit = tp.initialMaxData ?: 0L
        peerMaxStreamsBidi = tp.initialMaxStreamsBidi ?: 0L
        peerMaxStreamsUni = tp.initialMaxStreamsUni ?: 0L
        // Update each open stream's send credit per direction.
        for ((id, stream) in streams) {
            stream.sendCredit =
                when (StreamId.kindOf(id)) {
                    StreamId.Kind.CLIENT_BIDI, StreamId.Kind.SERVER_BIDI -> {
                        if (isLocalStream(id)) tp.initialMaxStreamDataBidiRemote ?: 0L else tp.initialMaxStreamDataBidiLocal ?: 0L
                    }

                    StreamId.Kind.CLIENT_UNI, StreamId.Kind.SERVER_UNI -> {
                        tp.initialMaxStreamDataUni ?: 0L
                    }
                }
        }
    }

    /**
     * RFC 9368 §4 downgrade checks on the server's Version Information.
     * Returns why the connection must close, or null when it checks out.
     */
    private fun versionNegotiationError(vi: VersionInformation?): String? {
        if (vi == null) {
            // Servers MAY omit it, but not once we reacted to a Version
            // Negotiation packet or the server switched our version.
            return when {
                vnConsumed -> "server sent no version_information after Version Negotiation"
                compatibleVersionSwitched -> "server switched to ${QuicVersion.name(currentVersion)} without version_information"
                else -> null
            }
        }
        if (vi.chosenVersion != currentVersion) {
            return "server chose ${QuicVersion.name(vi.chosenVersion)} but the connection runs ${QuicVersion.name(currentVersion)}"
        }
        if (offeredVersions.isNotEmpty() && !vnConsumed && vi.chosenVersion !in offeredVersions) {
            return "server chose ${QuicVersion.name(vi.chosenVersion)}, which we did not offer"
        }
        if (vnConsumed) {
            // We'd have picked the same version had the VN listed what the
            // server really deploys; otherwise the VN was forged.
            val wouldPick = versionPreference().firstOrNull { it in vi.availableVersions || it == vi.chosenVersion }
            if (vi.availableVersions.isEmpty() || wouldPick != currentVersion) {
                return "server's available versions ${vi.availableVersions.map { QuicVersion.name(it) }} contradict the Version Negotiation packet"
            }
        }
        return null
    }

    /**
     * Lock-split refactor (2026-05-08): split the previous single
     * `lock` into two independent mutexes so the read loop, send
     * loop, and app coroutines can mostly progress in parallel.
     *
     *   - [streamsLock] guards the streams registry, datagram queues,
     *     stream-id counters, connection-level flow-control bookkeeping,
     *     packet-number space + sentPackets retention + CRYPTO buffer
     *     mutations at every encryption level. The writer's drain and
     *     the parser's feed both take it.
     *   - [lifecycleLock] guards [status] / [closeReason] /
     *     [closeErrorCode] transitions.
     *
     * Per-stream and per-level buffer mutations serialize through
     * `synchronized(this)` inside `SendBuffer` / `ReceiveBuffer` /
     * `AckTracker` — those leaf locks are safe to take with or
     * without an outer mutex held.
     *
     * Acquisition order to prevent deadlock:
     * `lifecycleLock` → `streamsLock`. Never go the other way.
     *
     * The historical `lock` field is retained as an alias of
     * [lifecycleLock] for source-compatibility with external callers
     * (tests, harnesses, in-process bridges). New code MUST NOT use it
     * — it no longer protects streams or level state.
     */
    val streamsLock: Mutex = Mutex()

    val lifecycleLock: Mutex = Mutex()

    @Deprecated(
        "Use streamsLock or lifecycleLock as appropriate. Lock-split refactor 2026-05-08.",
        replaceWith = ReplaceWith("streamsLock"),
    )
    val lock: Mutex
        get() = lifecycleLock

    /**
     * Allocate a new client-initiated bidirectional stream. Locked.
     *
     * Throws [QuicStreamLimitException] if the peer has not granted enough
     * bidirectional stream credit yet. Use [peerMaxStreamsBidiSnapshot] to
     * check capacity proactively if the caller wants to back-pressure rather
     * than throw.
     */
    suspend fun openBidiStream(): QuicStream = streamsLock.withLock { openBidiStreamLocked() }

    /**
     * Atomically open one bidi stream per [items] entry under a single
     * [streamsLock] hold and run [init] for each (stream, item) inside
     * the lock. The send loop cannot interject between opens — when it
     * next drains it sees ALL N streams' frames ready and packs them
     * into coalesced packets instead of emitting one tiny packet per
     * stream.
     *
     * **`init` runs under `streamsLock`.** It must not suspend
     * (the type signature enforces this) and SHOULD be fast — any
     * expensive work (encoding, allocation-heavy formatting) belongs
     * outside the call so it doesn't extend the lock-hold time. The
     * intended shape per caller:
     *
     *     val encoded = items.map { encode(it) }                   // outside
     *     conn.openBidiStreamsBatch(encoded) { stream, payload ->  // under lock
     *         stream.send.enqueue(payload)
     *         stream.send.finish()
     *         Handle(stream)
     *     }
     *
     * This is the bug-resistant API for the prepareRequests pattern.
     * The previous shape (caller manually wraps `streamsLock.withLock`
     * around a loop of [openBidiStreamLocked]) regressed twice: once
     * by holding the wrong lock, and once by skipping the wrapper
     * entirely. Both shapes failed silently as "one STREAM per packet"
     * under multiplex load, while the unit tests passed.
     *
     * Callers that just need a single stream should still use
     * [openBidiStream]. [openBidiStreamLocked] remains public for the
     * rare custom-batching scenarios that need finer control, but
     * those callers should generally migrate to this API.
     */
    suspend fun <I, R> openBidiStreamsBatch(
        items: List<I>,
        init: (QuicStream, I) -> R,
    ): List<R> {
        if (items.isEmpty()) return emptyList()
        val streamsBefore = if (writerDebugEnabled) streams.size else 0
        val result =
            streamsLock.withLock {
                items.map { init(openBidiStreamLocked(), it) }
            }
        if (writerDebugEnabled) {
            QuicLog.d("QuicWriter") {
                "[batch] openBidiStreamsBatch items=${items.size} returned=${result.size} " +
                    "streamsList_before=$streamsBefore streamsList_after=${streams.size}"
            }
        }
        return result
    }

    /**
     * The streamsLock-holding primitive used by [openBidiStream] and
     * [openBidiStreamsBatch]. Public so callers that need a custom
     * batching shape (e.g. mixed bidi+uni opens) can compose it under
     * a manual [streamsLock] hold. Caller MUST hold [streamsLock].
     */
    fun openBidiStreamLocked(): QuicStream {
        // Mutex.isLocked is the only check we have — kotlinx.coroutines
        // Mutex doesn't expose ownership without an `owner` argument,
        // and we don't pass one in production. So this catches the
        // common bug — caller used the wrong lock or no lock — but
        // not the rarer case of "caller held a DIFFERENT lock that
        // happens to be locked too." The interop runner's multiplexing
        // failure on 2026-05-06 was precisely this: prepareRequests
        // held lifecycleLock (`conn.lock`) and called this fn, the
        // send loop's drainOutbound interleaved between opens, and
        // we emitted one STREAM per packet (1421/2000 files in 60s).
        check(streamsLock.isLocked) {
            "openBidiStreamLocked requires streamsLock to be held — caller " +
                "must wrap with streamsLock.withLock { ... }. Without that, " +
                "drainOutbound can race the streams mutation and emit one " +
                "STREAM per packet under multiplex load."
        }
        if (nextLocalBidiIndex >= peerMaxStreamsBidi) {
            noteStreamsBlocked(bidi = true)
            throw QuicStreamLimitException(
                "peer-granted bidi stream cap reached " +
                    "(used=$nextLocalBidiIndex limit=$peerMaxStreamsBidi)",
            )
        }
        val id = StreamId.build(if (isServer) StreamId.Kind.SERVER_BIDI else StreamId.Kind.CLIENT_BIDI, nextLocalBidiIndex++)
        val stream = QuicStream(id, QuicStream.Direction.BIDIRECTIONAL)
        stream.sendCredit = peerTransportParameters?.initialMaxStreamDataBidiRemote ?: config.initialMaxStreamDataBidiRemote
        stream.receiveLimit = config.initialMaxStreamDataBidiLocal
        stream.consumptionListener = wakeSender
        stream.sendListener = wakeSender
        streams[id] = stream
        streamsList = streamsList + stream
        return stream
    }

    /**
     * Allocate a new client-initiated unidirectional (write-only) stream.
     * Locked.
     *
     * If [bestEffort] is true, the stream's [SendBuffer] drops lost
     * ranges instead of retransmitting them (see
     * [QuicStream.bestEffort]). Used for moq-lite group streams
     * carrying real-time Opus audio.
     */
    suspend fun openUniStream(bestEffort: Boolean = false): QuicStream = streamsLock.withLock { openUniStreamLocked(bestEffort) }

    /**
     * The streamsLock-holding primitive used by [openUniStream] and
     * [openUniStreamsBatch]. Caller MUST hold [streamsLock].
     */
    fun openUniStreamLocked(bestEffort: Boolean = false): QuicStream {
        check(streamsLock.isLocked) {
            "openUniStreamLocked requires streamsLock to be held"
        }
        if (nextLocalUniIndex >= peerMaxStreamsUni) {
            noteStreamsBlocked(bidi = false)
            throw QuicStreamLimitException(
                "peer-granted uni stream cap reached " +
                    "(used=$nextLocalUniIndex limit=$peerMaxStreamsUni)",
            )
        }
        val id = StreamId.build(if (isServer) StreamId.Kind.SERVER_UNI else StreamId.Kind.CLIENT_UNI, nextLocalUniIndex++)
        val stream = QuicStream(id, QuicStream.Direction.UNIDIRECTIONAL_LOCAL_TO_REMOTE, bestEffort = bestEffort)
        stream.sendCredit = peerTransportParameters?.initialMaxStreamDataUni ?: config.initialMaxStreamDataUni
        stream.receiveLimit = 0L // can't receive
        stream.consumptionListener = wakeSender
        stream.sendListener = wakeSender
        streams[id] = stream
        streamsList = streamsList + stream
        return stream
    }

    /**
     * Bug-resistant counterpart to [openBidiStreamsBatch] for uni
     * streams. Atomically open one client-uni stream per [items]
     * entry under a single [streamsLock] hold and run [init] for
     * each (stream, item).
     *
     * **`init` runs under `streamsLock`** — same caveat as
     * [openBidiStreamsBatch]: keep it fast, encode outside the call.
     *
     * Use this for moq audio-rooms and any other path that opens many
     * uni streams in burst — without batching, each open releases the
     * lock and the send loop can interject, emitting one stream per
     * packet (the same shape that broke bidi multiplexing on
     * 2026-05-06). [bestEffort] applies uniformly to every stream
     * in the batch; mixed-mode batches need separate calls.
     */
    suspend fun <I, R> openUniStreamsBatch(
        items: List<I>,
        bestEffort: Boolean = false,
        init: (QuicStream, I) -> R,
    ): List<R> {
        if (items.isEmpty()) return emptyList()
        return streamsLock.withLock {
            items.map { init(openUniStreamLocked(bestEffort), it) }
        }
    }

    /** Snapshot of peer-granted bidi cap. Reads do not need the lock — long writes are atomic on every supported platform. */
    fun peerMaxStreamsBidiSnapshot(): Long = peerMaxStreamsBidi

    /** Snapshot of peer-granted uni cap. */
    fun peerMaxStreamsUniSnapshot(): Long = peerMaxStreamsUni

    /**
     * Number of client-initiated bidi streams we've allocated so far —
     * the "consumed" side of the [peerMaxStreamsBidiSnapshot] budget.
     * Increments on each [openBidiStreamLocked] call and never decreases
     * (RFC 9000 §4.6: the limit is on cumulative IDs, not concurrent
     * count).
     *
     * Multiplexing callers use this with [peerMaxStreamsBidiSnapshot] to
     * compute the AVAILABLE budget at any moment (`max - used`) so they
     * can pace stream creation against peer's MAX_STREAMS_BIDI bumps
     * instead of throwing [QuicStreamLimitException] on the cap-tightest
     * peer.
     *
     * Read without [streamsLock] — the field is mutated under
     * `streamsLock`, but callers using this for back-pressure decisions
     * tolerate a slightly-stale read (worst case: open one fewer stream
     * than possible this round, get one more next round).
     */
    fun localBidiStreamsUsedSnapshot(): Long = nextLocalBidiIndex

    /**
     * Coherent point-in-time snapshot of the connection's flow-control
     * accounting. Acquires [lock] internally so the fields are read
     * atomically with respect to the read / send / parse paths.
     *
     * Diagnostic-only: meant for tests + dev tooling investigating
     * the production "stream cliff" symptom where `publisher.send`
     * keeps returning `true` past frame ~99 but no data reaches the
     * listener. Surface area is the smallest set that lets a caller
     * answer:
     *
     *   - what did the peer grant at handshake?
     *   - has the peer extended the cap since? (delta = current - initial)
     *   - have we hit the cap? (consumed vs credit)
     *   - is data piling up unsent on any stream? (sum readableBytes
     *     over local-initiated streams)
     *
     * See `nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`.
     */
    suspend fun flowControlSnapshot(): QuicFlowControlSnapshot =
        streamsLock.withLock {
            val tp = peerTransportParameters
            // Sum bytes the application has enqueued but the writer
            // hasn't yet handed to a STREAM frame. A non-zero value
            // after the pump is the smoking gun for "data stuck in
            // local send buffer due to flow control".
            var pending = 0L
            var pendingStreamCount = 0
            for (stream in streamsList) {
                val pendingOnStream = stream.send.readableBytes.toLong()
                if (pendingOnStream > 0) {
                    pending += pendingOnStream
                    pendingStreamCount += 1
                }
            }
            val udp = udpStatsSupplier?.invoke()
            QuicFlowControlSnapshot(
                peerInitialMaxData = tp?.initialMaxData,
                peerInitialMaxStreamDataUni = tp?.initialMaxStreamDataUni,
                peerInitialMaxStreamDataBidiRemote = tp?.initialMaxStreamDataBidiRemote,
                peerInitialMaxStreamsUni = tp?.initialMaxStreamsUni,
                peerInitialMaxStreamsBidi = tp?.initialMaxStreamsBidi,
                sendConnectionFlowCredit = sendConnectionFlowCredit,
                sendConnectionFlowConsumed = sendConnectionFlowConsumed,
                peerMaxStreamsUniCurrent = peerMaxStreamsUni,
                peerMaxStreamsBidiCurrent = peerMaxStreamsBidi,
                nextLocalUniIndex = nextLocalUniIndex,
                nextLocalBidiIndex = nextLocalBidiIndex,
                advertisedMaxStreamsUni = advertisedMaxStreamsUni,
                advertisedMaxStreamsBidi = advertisedMaxStreamsBidi,
                peerInitiatedUniCount = peerInitiatedUniCount,
                peerInitiatedBidiCount = peerInitiatedBidiCount,
                totalEnqueuedNotSentBytes = pending,
                streamsWithPendingBytes = pendingStreamCount,
                totalStreamsTracked = streamsList.size,
                udp = udp,
            )
        }

    suspend fun pollIncomingPeerStream(): QuicStream? = streamsLock.withLock { newPeerStreams.removeFirstOrNull() }

    /**
     * Suspends until a peer-initiated stream is queued OR the connection
     * closes. Returns null on close. Replaces the older `pollIncomingPeerStream
     * + delay(5)` busy-loop — this version wakes within microseconds of the
     * parser appending a stream and parks the coroutine the rest of the time.
     *
     * **An H3 application MUST consume peer-initiated streams.** RFC 9114
     * §6.2.1 mandates that the server opens at least three peer-initiated
     * uni streams (CONTROL + QPACK_ENCODER + QPACK_DECODER). The parser
     * routes their bytes into the per-[QuicStream] `incomingChannel`
     * (capacity 64 chunks); if nothing accepts and reads them, the channel
     * fills and the next inbound chunk trips the audit-4 #3 "slow consumer"
     * tear-down at [QuicConnectionParser] (`INTERNAL_ERROR: stream …
     * consumer overflowed`). Symptoms: under H3 multiplexing of many bidi
     * request streams, the server's QPACK encoder issues a burst of
     * dynamic-table inserts on its uni stream and the connection dies
     * after ~5 s with zero requests completed. See
     * [drainPeerInitiatedUniStreamsIntoBlackHole] for a one-line opt-in
     * drainer that satisfies the contract when the H3 layer doesn't
     * actually need the SETTINGS / QPACK bytes.
     */
    suspend fun awaitIncomingPeerStream(): QuicStream? {
        while (true) {
            streamsLock.withLock { newPeerStreams.removeFirstOrNull() }?.let { return it }
            if (status == Status.CLOSED) return null
            // select between "wakeup" and "closed" so neither path can hang.
            val keepWaiting =
                select<Boolean> {
                    peerStreamSignal.onReceiveCatching { result ->
                        // Conflated channel: if it's closed (shouldn't happen
                        // here, but be defensive) bail out.
                        result.isSuccess
                    }
                    closedSignal.onReceiveCatching { false }
                }
            if (!keepWaiting) {
                // After a close-wake, drain one more time to surface any
                // streams added between the last drain and the close.
                streamsLock.withLock { newPeerStreams.removeFirstOrNull() }?.let { return it }
                return null
            }
        }
    }

    suspend fun streamById(id: Long): QuicStream? = streamsLock.withLock { streams[id] }

    suspend fun queueDatagram(payload: ByteArray) {
        streamsLock.withLock { pendingDatagrams.addLast(payload) }
        wakeSender()
    }

    suspend fun pollIncomingDatagram(): ByteArray? = streamsLock.withLock { incomingDatagrams.removeFirstOrNull() }

    /**
     * Suspending counterpart of [pollIncomingDatagram]. Returns null only when
     * the connection has been closed and no more datagrams remain. Same
     * select-based wakeup pattern as [awaitIncomingPeerStream].
     */
    suspend fun awaitIncomingDatagram(): ByteArray? {
        while (true) {
            streamsLock.withLock { incomingDatagrams.removeFirstOrNull() }?.let { return it }
            if (status == Status.CLOSED) return null
            val keepWaiting =
                select<Boolean> {
                    incomingDatagramSignal.onReceiveCatching { result -> result.isSuccess }
                    closedSignal.onReceiveCatching { false }
                }
            if (!keepWaiting) {
                streamsLock.withLock { incomingDatagrams.removeFirstOrNull() }?.let { return it }
                return null
            }
        }
    }

    /** Initiate a graceful close. */
    suspend fun close(
        errorCode: Long,
        reason: String,
    ) {
        // Atomic CAS via [closeStateMonitor] so two concurrent
        // close()/markClosedExternally callers can't both observe a
        // non-CLOSED state and both proceed to fire the qlog event /
        // overwrite [closeReason]. First caller wins; subsequent
        // callers no-op silently.
        val firedQlog =
            synchronized(closeStateMonitor) {
                if (status == Status.CLOSED || status == Status.CLOSING) return@synchronized false
                closeErrorCode = errorCode
                closeReason = reason
                status = Status.CLOSING
                true
            }
        if (!firedQlog) return
        qlogObserver.onConnectionClosed("local", errorCode, reason)
        // If a caller is suspended on awaitHandshake() and we're tearing down
        // before completion, fail the deferred so the caller throws instead
        // of hanging forever.
        if (!handshakeComplete) {
            signalHandshakeFailed(QuicConnectionClosedException("connection closed before handshake completed: $reason"))
        }
        closeAllSignals()
    }

    /**
     * Called by the parser on inbound CONNECTION_CLOSE or by the driver
     * on read-loop death.
     *
     * [errorCode] surfaces the spec-mandated transport / TLS-alert
     * code on the connection's `closeErrorCode` getter so observability
     * tools (qlog, support logs) see the precise reason. Default is
     * [QuicTransportError.NO_ERROR] for backward compatibility — most
     * callers that don't yet pin a specific code keep the prior
     * behaviour. Specific call sites:
     *  - TLS layer: passes `0x100 + alert_description` per RFC 9001 §4.8
     *    via [com.vitorpamplona.quic.TlsAlertException.quicErrorCode];
     *  - CRYPTO buffer overflow: [QuicTransportError.CRYPTO_BUFFER_EXCEEDED];
     *  - AEAD limit: [QuicTransportError.AEAD_LIMIT_REACHED];
     *  - Transport-parameter violations: [QuicTransportError.TRANSPORT_PARAMETER_ERROR];
     *  - Flow-control / stream-state / final-size violations: their
     *    matching §20.1 codes.
     *
     * Note: [markClosedExternally] does NOT emit a CONNECTION_CLOSE
     * frame on the wire (it transitions straight to CLOSED). The
     * [errorCode] is for our local observability. The wire-emit path
     * (`close(errorCode, reason)` → CLOSING → writer drain) is for
     * graceful application-initiated close.
     */
    internal fun markClosedExternally(
        reason: String,
        errorCode: Long = QuicTransportError.NO_ERROR,
    ) {
        // First-call wins for [closeReason] so the highest-quality
        // diagnostic is preserved when several teardown paths race
        // (e.g. read loop's `socket.receive() == null` finally fires
        // a moment before the send loop's `socket.send` throw catch
        // block does). Pre-fix, the "did we win the race?" check was a
        // non-atomic read-then-write on [status], so two callers could
        // both observe `status != CLOSED`, both fire the qlog event,
        // and both stomp on [closeReason] in unpredictable order. The
        // monitor below makes the transition truly atomic.
        val firstClose =
            synchronized(closeStateMonitor) {
                if (status == Status.CLOSED) return@synchronized false
                status = Status.CLOSED
                closeReason = reason
                // Only set the code on first transition AND when the
                // caller passed a non-default value; preserves the
                // earlier-set code if a caller raced past us with
                // NO_ERROR.
                if (errorCode != QuicTransportError.NO_ERROR && closeErrorCode == 0L) {
                    closeErrorCode = errorCode
                }
                true
            }
        // Wake any teardown coroutine waiting for the close to land. Safe
        // to call after the monitor — complete() is idempotent and the
        // CLOSED transition has already been published via @Volatile.
        if (firstClose) closingDrainSignal.complete(Unit)
        // RFC 9000 §10.2: an error we detected is an immediate close — tell the
        // peer why instead of leaving it to time out. Built now, while the
        // caller still holds the lock, and sent by the driver on its way out.
        if (firstClose && errorCode != QuicTransportError.NO_ERROR) {
            finalCloseDatagram = runCatching { buildTransportCloseDatagram(this, nowMillis(), errorCode, reason) }.getOrNull()
        }
        if (firstClose) {
            // "remote" covers both peer-initiated CONNECTION_CLOSE and
            // local invariant violations (CID mismatch, frame decode
            // failure) that the parser surfaces as markClosedExternally.
            // The reason string is the discriminator the trace consumer
            // reads.
            qlogObserver.onConnectionClosed("remote", closeErrorCode, reason)
        }
        if (!handshakeComplete) {
            signalHandshakeFailed(QuicConnectionClosedException("connection closed externally: $reason"))
        }
        closeAllSignals()
    }

    /**
     * Close every wakeup channel so suspended awaiters exit promptly. Round-5
     * concurrency #11: closing only `closedSignal` left `peerStreamSignal` and
     * `incomingDatagramSignal` open, so a parser frame racing teardown could
     * still `trySend(Unit)` into a never-consumed channel. All three channels
     * close idempotently, so calling this from both `close()` and
     * `markClosedExternally` is safe.
     *
     * Also closes every per-stream `incomingChannel` so application
     * coroutines suspended on `stream.incoming.collect { … }` unblock with
     * a clean Flow termination instead of hanging forever waiting for a
     * FIN that will never come. Without this an interop run that drops
     * the connection mid-response (e.g. quic-interop-runner's
     * `multiplexing` case where 677 collectors were waiting for replies
     * when the parser tripped INTERNAL_ERROR) leaves every per-stream
     * collector pinned indefinitely. Closing the channel after the
     * channel already has buffered chunks is safe — `consumeAsFlow`
     * drains the buffer before terminating, so any bytes already
     * delivered are surfaced to the collector before the Flow completes.
     */
    private fun closeAllSignals() {
        // close() and markClosedExternally can race here from two threads;
        // the endpoint's bookkeeping must run once.
        val terminated = com.vitorpamplona.quic.synchronized(terminationLock) { onTerminated.also { onTerminated = null } }
        terminated?.invoke()
        closedSignal.close()
        peerStreamSignal.close()
        incomingDatagramSignal.close()
        // [streamsList] is now an immutable List published via @Volatile,
        // so reading it here without [streamsLock] yields a consistent
        // snapshot — either the pre-mutation or post-mutation view —
        // and never a half-mutated ArrayList raising CME. Mutators
        // (open*Locked, retireFullyDoneStreamsLocked) all run under
        // [streamsLock] and publish a fresh List on each change.
        // closeIncoming is idempotent on the underlying Channel.close().
        for (stream in streamsList) {
            stream.closeIncoming()
        }
    }

    /**
     * Caller must hold [streamsLock]. Used by [QuicConnectionParser] inside
     * the driver's read loop, which already holds [streamsLock] around the
     * stream-domain section of frame dispatch.
     */
    internal fun getOrCreatePeerStreamLocked(id: Long): QuicStream {
        streams[id]?.let { return it }
        val kind = StreamId.kindOf(id)
        val bidi = StreamId.isBidirectional(id)
        val local = isLocalStream(id)
        val direction =
            when {
                bidi -> QuicStream.Direction.BIDIRECTIONAL
                local -> QuicStream.Direction.UNIDIRECTIONAL_LOCAL_TO_REMOTE
                else -> QuicStream.Direction.UNIDIRECTIONAL_REMOTE_TO_LOCAL
            }
        val stream = QuicStream(id, direction)
        // Audit-4 #11: peer-opened bidi streams inherit
        // peerTransportParameters.initialMaxStreamDataBidiLocal as their
        // sendCredit (we are writing back on a stream the peer initiated;
        // the local-flow side's value applies). Previously they got 0L,
        // which silently blocked any reply until an unsolicited
        // MAX_STREAM_DATA arrived.
        val tp = peerTransportParameters
        stream.sendCredit =
            if (bidi && !local) {
                tp?.initialMaxStreamDataBidiLocal ?: 0L
            } else {
                // Peer-uni and (defensively) peer-attempted streams on our
                // id space can't be written from our side, so 0 is correct.
                0L
            }
        // Pick the local receive-limit appropriate for the stream's direction
        // — peer-bidi → we advertised initialMaxStreamDataBidiRemote;
        // peer-uni → we advertised initialMaxStreamDataUni.
        stream.receiveLimit =
            when {
                !bidi -> config.initialMaxStreamDataUni
                !local -> config.initialMaxStreamDataBidiRemote
                else -> config.initialMaxStreamDataBidiLocal
            }
        stream.consumptionListener = wakeSender
        stream.sendListener = wakeSender
        streams[id] = stream
        streamsList = streamsList + stream
        newPeerStreams.addLast(stream)
        // Track the peer's own stream-counter, derived from the stream
        // id's index field (bits 2..63 hold the per-direction sequence
        // — see RFC 9000 §2.1). Pre-fix we incremented on every
        // create-event, which double-counted when the peer retransmits
        // a STREAM frame on a stream id we've retired AND aged out of
        // [retiredStreamIdSet] (FIFO ring of bounded size). The
        // phantom-stream guard in the parser drops most retransmits,
        // but a sufficiently long broadcast can age the id out of the
        // ring and the next retransmit lands here, bumping the
        // counter and eventually triggering a spurious MAX_STREAMS_*
        // emission. Using max(current, peerIndex + 1) makes the
        // counter idempotent: re-creating the same id is a no-op,
        // matching the peer's view exactly.
        val peerIndexPlusOne = (id ushr 2) + 1L
        when (kind) {
            StreamId.Kind.SERVER_UNI, StreamId.Kind.CLIENT_UNI -> {
                peerInitiatedUniCount = maxOf(peerInitiatedUniCount, peerIndexPlusOne)
            }

            StreamId.Kind.SERVER_BIDI, StreamId.Kind.CLIENT_BIDI -> {
                peerInitiatedBidiCount = maxOf(peerInitiatedBidiCount, peerIndexPlusOne)
            }
        }
        // Wake any awaitIncomingPeerStream caller. trySend on a CONFLATED
        // channel can never fail in steady state.
        peerStreamSignal.trySend(Unit)
        return stream
    }

    /**
     * Caller (parser, holding lock) appended a datagram to [incomingDatagrams].
     * Fires the wakeup signal so awaitIncomingDatagram unblocks promptly.
     */
    internal fun signalIncomingDatagram() {
        incomingDatagramSignal.trySend(Unit)
    }

    /** Returns the level state for [level]. */
    fun levelState(level: EncryptionLevel): LevelState =
        when (level) {
            EncryptionLevel.INITIAL -> initial
            EncryptionLevel.HANDSHAKE -> handshake
            EncryptionLevel.APPLICATION -> application
        }

    /**
     * RFC 9002 §6.2.4 PTO probe — spec-correct retransmit path. Move
     * every byte currently sent-but-not-yet-ACK'd in the [level]'s
     * CRYPTO send buffer back to its retransmit queue, so the next
     * [com.vitorpamplona.quic.connection.drainOutbound] re-emits the
     * same bytes (at the same offsets) inside a fresh CRYPTO frame on
     * a new packet number.
     *
     * The driver calls this from its PTO branch when 1-RTT keys
     * aren't yet installed — i.e. the handshake hasn't finished, so
     * the only thing the peer could be missing is our ClientHello /
     * ClientFinished. A bare PING is insufficient because if the
     * server never saw our original Initial it has no DCID state to
     * correlate a PING against (it'll be dropped). Retransmitting the
     * CRYPTO actually advances the handshake.
     *
     * Idempotent: a second consecutive call is a no-op because the
     * first call moved everything out of inFlight. Old `RecoveryToken.Crypto`
     * entries in [LevelState.sentPackets] for the still-tracked
     * original PNs remain harmless — when loss detection eventually
     * declares them lost, [onTokensLost] re-runs `markLost` on the
     * same offset/length range, which is itself idempotent (the bytes
     * are already in retransmit or already ACK'd by then).
     *
     * Caller must hold [lock] (or call from inside an existing locked
     * region — typically the driver's PTO branch under
     * [QuicConnectionDriver.sendLoop]).
     */
    internal fun requeueAllInflightCrypto(level: EncryptionLevel) {
        levelState(level).cryptoSend.requeueAllInflight()
    }

    /**
     * RFC 9002 §6.2.4 PTO probe — STREAM-data analogue of
     * [requeueAllInflightCrypto]. Walks every open stream and moves each
     * stream's sent-but-not-yet-ACK'd byte ranges back to its retransmit
     * queue, so the next [com.vitorpamplona.quic.connection.drainOutbound]
     * re-emits the same bytes (at the same offsets, with FIN preserved
     * per range).
     *
     * Why this exists: loss detection ([com.vitorpamplona.quic.connection.recovery.QuicLossDetection.detectAndRemoveLost])
     * gates on `pn < largestAckedPn`, which means it never fires when
     * the peer hasn't ACK'd ANYTHING in the application space. That
     * happens whenever every 1-RTT packet we send is dropped or
     * corrupted en route — the peer never sees them, never ACKs, and
     * `largestAckedPn` stays null forever. A bare PING from PTO doesn't
     * help either: if the PING itself is lost, the peer doesn't see it
     * either. Re-queuing the data on every PTO ensures that whenever
     * one of our PROBE packets does land, the peer immediately receives
     * the application data we'd been trying to send — not an empty PING
     * that would need a follow-up RTT to retransmit.
     *
     * Discovered via `handshakecorruption` against aioquic at 30%
     * bit-flip rate: client opens HTTP/3 control + QPACK + GET streams
     * in 1-RTT pn=0, gets corrupted, server never decrypts, never ACKs.
     * Pre-fix the streams were never retransmitted, the GET stalled,
     * the multiconnect iteration timed out at 60 s.
     *
     * Idempotent: a second consecutive call is a no-op because the first
     * call drained `inFlight` empty. Best-effort streams (used by
     * audio-rooms, where Opus tolerates gaps) drop their inflight
     * ranges instead of re-queueing — see
     * [com.vitorpamplona.quic.stream.SendBuffer.requeueAllInflight].
     *
     * Caller should hold [streamsLock] while iterating; each per-stream
     * `requeueAllInflight` is internally `synchronized` on its
     * SendBuffer so the actual byte-range moves are race-free even
     * under concurrent `takeChunk` from the writer.
     */
    internal fun requeueAllInflightStreamData() {
        for (stream in streamsList) {
            stream.send.requeueAllInflight()
        }
    }

    /** RFC 9001 §6.1: next_secret = HKDF-Expand-Label(current, "quic ku", "", Hash.length), on the suite's hash. */
    private fun nextKeyPhaseSecret(current: ByteArray): ByteArray =
        com.vitorpamplona.quic.tls.TlsHash
            .forSecret(current)
            .expandLabel(current, QuicVersion.keyUpdateLabel(currentVersion), current.size)

    /** The keys [deriveNextPhaseReceiveKeys] last built, and the receive secret they came from. */
    private var nextPhaseReceiveCache: com.vitorpamplona.quic.connection.PacketProtection? = null
    private var nextPhaseReceiveCacheSecret: ByteArray? = null

    /**
     * RFC 9001 §6.1 key update — rotate application-level keys forward by
     * one phase. Called from [com.vitorpamplona.quic.connection.feedShortHeaderPacket]
     * once it has positively decrypted a packet whose `KEY_PHASE` bit
     * differs from [currentReceiveKeyPhase] using freshly-derived keys.
     *
     *   next_secret = HKDF-Expand-Label(current_secret, "quic ku", "", Hash.length)
     *   next_key    = HKDF-Expand-Label(next_secret,    "quic key", "", aead.key_length)
     *   next_iv     = HKDF-Expand-Label(next_secret,    "quic iv",  "", iv.length)
     *
     * Header-protection key is NOT updated (RFC 9001 §6.1: "The QUIC header
     * is protected using the same packet protection key as the packet
     * payload, but the header_protection key is not updated when keys are
     * updated").
     *
     * Caller has already validated that the new-phase keys decrypt the
     * triggering packet — we install them as live, demote the prior keys
     * to [previousReceiveProtection] for the reorder window, and update
     * the send side in lockstep so our next outbound packet carries the
     * matching `KEY_PHASE` bit.
     *
     * Returns the [PacketProtection] the caller should retry-decrypt with
     * (the new receive-side keys); null if app keys aren't installed yet
     * (handshake hasn't completed) or the cipher suite is unsupported.
     *
     * Idempotent guard: if [currentReceiveKeyPhase] already matches
     * [newPhase] (concurrent path raced us to the rotation), this returns
     * the current keys unchanged. Should never happen given the parser is
     * single-threaded, but cheap insurance.
     *
     * The keys are cached until the receive secret moves on, so a run of
     * packets with a flipped key-phase bit (a peer's update, or garbage
     * that fails AEAD) costs one derivation, not one each.
     */
    internal fun deriveNextPhaseReceiveKeys(): com.vitorpamplona.quic.connection.PacketProtection? {
        val current = appReceiveSecret ?: return null
        val cs = appCipherSuite.takeIf { it != 0 } ?: return null
        val live = application.receiveProtection ?: return null
        nextPhaseReceiveCache?.let { cached ->
            if (nextPhaseReceiveCacheSecret === current && cached.hp === live.hp) return cached
        }
        // RFC 9001 §6.1 — secret rotation label.
        val nextSecret =
            nextKeyPhaseSecret(current)
        // Reuse the existing builder; it derives key + iv + hp from a secret,
        // and the spec just discards the new HP key (we keep the old one).
        val nextProtection =
            com.vitorpamplona.quic.connection.packetProtectionFromSecret(
                cipherSuite = cs,
                secret = nextSecret,
                version = currentVersion,
            )
        // Keep the OLD HP key — RFC 9001 §6.1 forbids rotating it.
        val rebound =
            com.vitorpamplona.quic.connection.PacketProtection(
                aead = nextProtection.aead,
                key = nextProtection.key,
                iv = nextProtection.iv,
                hp = live.hp,
                hpKey = live.hpKey,
            )
        nextPhaseReceiveCache = rebound
        nextPhaseReceiveCacheSecret = current
        // Rotation is committed by the caller after AEAD success — return
        // the new keys without mutating state. The caller calls
        // [commitKeyUpdate] on success.
        return rebound
    }

    /**
     * Commit a successful 1-RTT key rotation. Called by the parser after
     * [deriveNextPhaseReceiveKeys] returned keys that decrypted the
     * triggering packet. Side effects:
     *  - Demote the live receive keys to [previousReceiveProtection]
     *    (kept for the reorder window — packets sent before the peer
     *    rotated are still tagged with the old KEY_PHASE).
     *  - Install the next-phase receive keys as live.
     *  - Flip [currentReceiveKeyPhase].
     *  - Roll the send-side secret + keys forward in lockstep so our next
     *    outbound packet carries the matching KEY_PHASE bit. Per RFC 9001
     *    §6.1 the peer uses our matching-phase response to confirm the
     *    rotation took effect.
     *  - Replace the stashed secret with the next-phase secret so a SECOND
     *    rotation derives off the right base.
     *
     * The send-side rotation is unconditional — we always echo the peer's
     * phase rather than running independent rotation schedules. This is
     * spec-compliant (the peer just observes our phase; there's no
     * requirement to drive our own rotation independently) and avoids the
     * extra plumbing needed to enforce RFC 9001 §6.6 packet-count limits.
     */
    internal fun commitKeyUpdate(newReceive: com.vitorpamplona.quic.connection.PacketProtection) {
        val live = application.receiveProtection ?: return
        previousReceiveProtection = live
        application.receiveProtection = newReceive
        // Re-derive the receive secret so the NEXT rotation hashes off the
        // right base. The receive keys were derived from
        // HKDF-Expand-Label(current_secret, "quic ku", ...), so the new
        // current_secret is the same expansion.
        val cs = appCipherSuite
        val curRx = appReceiveSecret
        if (curRx != null && cs != 0) {
            appReceiveSecret =
                nextKeyPhaseSecret(curRx)
        }
        currentReceiveKeyPhase = !currentReceiveKeyPhase

        // Send side: roll forward in lockstep so our next outbound packet
        // carries the matching KEY_PHASE bit. Peer's loss-recovery uses our
        // matching-phase response as the "rotation confirmed" signal.
        val curTx = appSendSecret
        if (curTx != null && cs != 0) {
            val nextSendSecret =
                nextKeyPhaseSecret(curTx)
            appSendSecret = nextSendSecret
            val freshSend =
                com.vitorpamplona.quic.connection.packetProtectionFromSecret(
                    cipherSuite = cs,
                    secret = nextSendSecret,
                    version = currentVersion,
                )
            val liveSend = application.sendProtection
            if (liveSend != null) {
                // Reuse old HP key for send too (HP is not rotated).
                application.sendProtection =
                    com.vitorpamplona.quic.connection.PacketProtection(
                        aead = freshSend.aead,
                        key = freshSend.key,
                        iv = freshSend.iv,
                        hp = liveSend.hp,
                        hpKey = liveSend.hpKey,
                    )
                currentSendKeyPhase = !currentSendKeyPhase
            }
        }
        // RFC 9001 §6.6 limits are PER-KEY: every rotation resets both
        // the encrypt count (now using fresh send keys) and the
        // decrypt-failure count (fresh receive keys mean prior failures
        // can't accumulate further toward the integrity limit).
        aeadEncryptCount = 0L
        aeadDecryptFailureCount = 0L
        aeadKeyUpdateRequested = false
        qlogObserver.onKeyUpdated("server", EncryptionLevel.APPLICATION)
        qlogObserver.onKeyUpdated("client", EncryptionLevel.APPLICATION)
    }

    /**
     * RFC 9001 §6.1 — initiate a 1-RTT key update from our side. Derive
     * next-phase send keys (and pre-derive next-phase receive keys, for
     * the inevitable response from the peer) using HKDF-Expand-Label
     * "quic ku", install both as live, flip the phase fields. The next
     * outbound packet carries `KEY_PHASE = 1` and the peer is expected
     * to mirror back in the same phase.
     *
     * Spec invariants enforced here (caller no longer responsible):
     *  - RFC 9001 §6.5: returns false if [handshakeComplete] is not
     *    yet true. Initiating before handshake confirmation is a
     *    PROTOCOL_VIOLATION.
     *  - RFC 9001 §6.4: returns false if a previous rotation is still
     *    in flight ([keyUpdateInProgress]). The parser clears that
     *    flag on the first inbound packet that AEAD-decrypts under
     *    the post-rotation keys, signalling the peer rolled forward.
     *
     * Header-protection key is unchanged (RFC 9001 §6.1: HP key is NOT
     * rotated when keys are updated).
     *
     * Returns true if rotation succeeded; false if app keys aren't yet
     * installed (handshake hasn't completed) or the cipher suite isn't
     * cached. The interop runner's keyupdate testcase requires the
     * client to send packets in phase 1 — without this method we'd
     * only echo peer-initiated rotations and the test fails with
     * "Expected to see packets sent with key phase 1 from both client
     * and server".
     */
    fun initiateKeyUpdate(): Boolean {
        // RFC 9001 §6.1 + §4.1.2: a client MUST NOT initiate a key
        // update before the handshake is confirmed — i.e. before
        // HANDSHAKE_DONE has been received from the server. Strict
        // servers (quinn, quic-go, picoquic) close us with
        // PROTOCOL_VIOLATION ("illegal packet: key update error")
        // otherwise. [handshakeComplete] is the TLS-side flag (set
        // when our TLS Finished is derived) which fires earlier
        // than confirmation; [handshakeConfirmed] only flips once
        // HANDSHAKE_DONE is processed by the parser.
        if (!handshakeConfirmed) return false
        // RFC 9001 §6.4: MUST NOT initiate a subsequent rotation until
        // the previous one is confirmed. The parser clears this flag
        // when it observes an inbound packet that AEAD-decrypts under
        // the post-rotation live keys.
        if (keyUpdateInProgress) return false
        val cs = appCipherSuite.takeIf { it != 0 } ?: return false
        val curRx = appReceiveSecret ?: return false
        val curTx = appSendSecret ?: return false
        val liveRx = application.receiveProtection ?: return false
        val liveSend = application.sendProtection ?: return false

        // Derive next-phase secrets and protections for both directions
        // up front. We MUST roll both sides because the peer responds in
        // the new phase — if our receive state is still at the old phase
        // when their response lands, the receive-side commit path will
        // re-derive the SAME keys we just installed (idempotent but
        // wasteful) and then promote them, ending up with our previous
        // receive keys orphaned in [previousReceiveProtection].
        val nextRxSecret =
            nextKeyPhaseSecret(curRx)
        val nextTxSecret =
            nextKeyPhaseSecret(curTx)
        val freshRx = packetProtectionFromSecret(cs, nextRxSecret, currentVersion)
        val freshTx = packetProtectionFromSecret(cs, nextTxSecret, currentVersion)

        previousReceiveProtection = liveRx
        application.receiveProtection =
            com.vitorpamplona.quic.connection.PacketProtection(
                aead = freshRx.aead,
                key = freshRx.key,
                iv = freshRx.iv,
                hp = liveRx.hp,
                hpKey = liveRx.hpKey,
            )
        application.sendProtection =
            com.vitorpamplona.quic.connection.PacketProtection(
                aead = freshTx.aead,
                key = freshTx.key,
                iv = freshTx.iv,
                hp = liveSend.hp,
                hpKey = liveSend.hpKey,
            )
        appReceiveSecret = nextRxSecret
        appSendSecret = nextTxSecret
        currentReceiveKeyPhase = !currentReceiveKeyPhase
        currentSendKeyPhase = !currentSendKeyPhase
        keyUpdateInProgress = true
        // RFC 9001 §6.6 per-key counters reset on rotation (see commitKeyUpdate).
        aeadEncryptCount = 0L
        aeadDecryptFailureCount = 0L
        aeadKeyUpdateRequested = false
        qlogObserver.onKeyUpdated("client", EncryptionLevel.APPLICATION)
        qlogObserver.onKeyUpdated("server", EncryptionLevel.APPLICATION)
        return true
    }

    /** Caller must hold [lock]. Snapshot of streams for the driver's send loop. */
    internal fun streamsLocked(): Map<Long, QuicStream> = streams

    /**
     * Insertion-ordered list view used by the writer's round-robin scan.
     * Stays in sync with [streams] because the only mutation paths
     * (openBidi/UniStream, getOrCreatePeerStreamLocked,
     * retireFullyDoneStreamsLocked) update both.
     */
    internal fun streamsListLocked(): List<QuicStream> = streamsList

    /**
     * Walk [streamsList] once and remove every stream whose
     * [QuicStream.isFullyRetired] flag is true. Drops the entry from both
     * [streamsList] and [streams]. Receive-side high-water marks fold
     * into [retiredStreamsRecvBytes] so the writer's connection-level
     * MAX_DATA accounting continues to see the lifetime total.
     *
     * Returns the number of streams removed in this pass.
     *
     * Caller MUST hold [streamsLock]. The writer drains under
     * `streamsLock`, so calling this from the top of `buildApplicationPacket`
     * is the natural place — it runs once per send pass, sees the latest
     * FIN/RESET ACK state from the parser's just-finished processing, and
     * the iteration order matches the writer's per-pass round-robin
     * (so the rotation cursor doesn't accidentally point at a hole).
     *
     * Why retirement is safe even though the QUIC spec requires the peer
     * to deliver retransmits if its ACK never reached us:
     *  - SEND side waits for `fullyAcked` / `resetAcked`, i.e. the peer has
     *    confirmed every byte and the FIN (or our RESET_STREAM), so nothing
     *    is left for us to retransmit.
     *  - RECEIVE side waits for the parser to have pushed every byte to
     *    the application's incoming Channel ([ReceiveBuffer.isFullyRead]).
     *    Retired stream IDs are recorded in [retiredStreamIdSet] so a
     *    duplicate STREAM frame the peer retransmits (because its own
     *    loss-detection fired before our ACK arrived) is dropped at
     *    [getOrCreatePeerStreamLocked] rather than minting a phantom
     *    stream that delivers duplicate bytes to the application.
     */
    internal fun retireFullyDoneStreamsLocked(): Int {
        val current = streamsList
        // Runs on every packet build: nothing to retire is the usual case, so check before allocating.
        if (current.none { it.isFullyRetired }) return 0
        // Build the post-retire snapshot in one pass. Mutating the live
        // [streamsList] in-place would force readers (closeAllSignals,
        // diagnostic accessors) to take [streamsLock] just to iterate;
        // building a fresh list and publishing it via the @Volatile ref
        // makes those reads lock-free and CME-free.
        var removed = 0
        val kept = ArrayList<QuicStream>(current.size)
        for (stream in current) {
            if (!stream.isFullyRetired) {
                kept.add(stream)
                continue
            }
            // Fold the per-stream receive high-water into the cumulative
            // counter BEFORE we drop it — once we lose the reference the
            // writer can no longer reconstruct the contribution.
            retiredStreamsRecvBytes += stream.creditedReceiveBytes
            if (!isLocalStream(stream.streamId)) {
                if (StreamId.isUnidirectional(stream.streamId)) retiredPeerUniCount++ else retiredPeerBidiCount++
            }
            // Defence-in-depth: ensure the application-side incoming
            // channel is closed even if the parser somehow missed the
            // closeIncoming call (e.g. a stream that finished via
            // resetAcked never having received any STREAM frame at all).
            // closeIncoming is idempotent.
            stream.closeIncoming()
            // Record the id so a peer retransmit on this stream gets
            // dropped instead of recreating a phantom stream. FIFO
            // ring with bounded size — ancient retired IDs eventually
            // age out, but the eviction window is far larger than the
            // peer's plausible retransmit horizon.
            recordRetiredStreamIdLocked(stream.streamId)
            streams.remove(stream.streamId)
            removed++
        }
        if (removed > 0) {
            streamsList = kept
            retiredStreamsCount += removed.toLong()
            // The writer's round-robin cursor is a position in
            // [streamsList], so a removal that crossed the cursor would
            // make the next drain pass skip a tier. Reset to 0 — the
            // round-robin is just a fairness hint, not a semantic
            // requirement.
            streamRoundRobinStart = 0
        }
        return removed
    }

    /**
     * Add [streamId] to the retired-IDs ring. FIFO eviction once the
     * ring is at [RETIRED_STREAM_ID_RING_SIZE] entries — the oldest
     * entry is removed from both the ordered deque and the lookup
     * set in lockstep. Idempotent on duplicate adds (the
     * [retireFullyDoneStreamsLocked] caller already drops the stream
     * from `streams` before this fires, so a duplicate add can only
     * happen if a caller manually re-records — defensive `add` skip
     * keeps the ring entries unique without the cost of a fresh
     * dedup pass).
     *
     * Caller must hold [streamsLock].
     */
    private fun recordRetiredStreamIdLocked(streamId: Long) {
        if (retiredStreamIdSet.add(streamId)) {
            retiredStreamIdsOrder.addLast(streamId)
            while (retiredStreamIdsOrder.size > RETIRED_STREAM_ID_RING_SIZE) {
                val evicted = retiredStreamIdsOrder.removeFirst()
                retiredStreamIdSet.remove(evicted)
            }
        }
    }

    /**
     * RFC 9000 §19.15: store a peer-issued connection ID into the
     * [pathValidator] pool, enforcing `retire_prior_to` semantics
     * and capping pool size. On a peer protocol violation
     * the connection is closed with FRAME_ENCODING_ERROR /
     * PROTOCOL_VIOLATION — these are MUSTs in the spec.
     *
     * After a successful store, if the peer's `retire_prior_to`
     * has advanced past our currently-active CID sequence,
     * RFC 9000 §5.1.2 obligates us to "retire the active
     * connection ID and adopt one with a higher sequence number."
     * That's a server-forced rotation on the same path — no
     * PATH_CHALLENGE needed (Bug-C fix).
     *
     * Caller must hold [streamsLock].
     */
    internal fun applyPeerNewConnectionIdLocked(
        sequenceNumber: Long,
        retirePriorTo: Long,
        connectionId: ByteArray,
        statelessResetToken: ByteArray,
    ) {
        val recordResult =
            pathValidator.recordPeerNewConnectionId(
                sequenceNumber = sequenceNumber,
                retirePriorTo = retirePriorTo,
                connectionId = connectionId,
                statelessResetToken = statelessResetToken,
            )
        when (recordResult) {
            PathValidator.RecordResult.Stored,
            PathValidator.RecordResult.Duplicate,
            PathValidator.RecordResult.AlreadyRetired,
            -> {}

            PathValidator.RecordResult.PoolFull -> {
                // Peer over-issued past its own advertised
                // active_connection_id_limit. RFC 9000 §5.1.1 says
                // we MAY treat this as CONNECTION_ID_LIMIT_ERROR. We
                // only drop silently here — pinning memory is the
                // real concern, and the cap defense already handled
                // that. Skip the watermark check below; this offer
                // wasn't accepted.
                return
            }

            PathValidator.RecordResult.RetirePriorToExceedsSequence -> {
                markClosedExternally(
                    "FRAME_ENCODING_ERROR: NEW_CONNECTION_ID retire_prior_to ($retirePriorTo) > sequence_number ($sequenceNumber)",
                    errorCode = QuicTransportError.FRAME_ENCODING_ERROR,
                )
                return
            }

            PathValidator.RecordResult.DuplicateSequenceMismatch -> {
                markClosedExternally(
                    "PROTOCOL_VIOLATION: NEW_CONNECTION_ID seq=$sequenceNumber re-issued with different bytes",
                    errorCode = QuicTransportError.PROTOCOL_VIOLATION,
                )
                return
            }

            PathValidator.RecordResult.InvalidCidLength -> {
                markClosedExternally(
                    "FRAME_ENCODING_ERROR: NEW_CONNECTION_ID has invalid cid length",
                    errorCode = QuicTransportError.FRAME_ENCODING_ERROR,
                )
                return
            }

            PathValidator.RecordResult.InvalidStatelessResetToken -> {
                markClosedExternally(
                    "FRAME_ENCODING_ERROR: NEW_CONNECTION_ID has invalid stateless reset token length",
                    errorCode = QuicTransportError.FRAME_ENCODING_ERROR,
                )
                return
            }
        }

        // Bug-C fix: §5.1.2 server-forced rotation. The watermark
        // may have advanced past our active CID as a side effect of
        // [recordPeerNewConnectionId]. If so we MUST swap on the
        // same path before the next outbound packet (which would
        // otherwise stamp a now-retired CID).
        when (val rotation = pathValidator.forceRotateToHigherSequence()) {
            // active CID is still valid; nothing to do.
            null -> {}

            PathValidator.ForcedRotationResult.NoSpareCid -> {
                // Watermark forced retirement of the active CID but
                // the pool is empty — we have nothing valid to use.
                // RFC 9000 §5.1.2 leaves recovery to the endpoint;
                // CONNECTION_ID_LIMIT_ERROR is the canonical close.
                markClosedExternally(
                    "CONNECTION_ID_LIMIT_ERROR: peer retired our active CID with no spare available",
                    errorCode = QuicTransportError.CONNECTION_ID_LIMIT_ERROR,
                )
            }

            is PathValidator.ForcedRotationResult.Rotated -> {
                destinationConnectionId = ConnectionId(rotation.connectionId)
                qlogObserver.onConnectionIdActivated("peer", rotation.newSequence, rotation.connectionId)
                qlogObserver.onConnectionIdRetired("peer", rotation.retiredSequence)
            }
        }
    }

    /**
     * Process an inbound `PATH_RESPONSE` (RFC 9000 §19.18). If the
     * payload matches our outstanding `PATH_CHALLENGE`, the writer
     * gets a new `destinationConnectionId` to stamp into outbound
     * short-headers and a `RETIRE_CONNECTION_ID` is queued for the
     * old sequence number. Mismatches and unsolicited responses are
     * silently dropped — RFC 9000 §8.2.2 says "an endpoint that
     * receives a PATH_RESPONSE with a different payload than what
     * it sent in the PATH_CHALLENGE on the path" is allowed to
     * ignore.
     *
     * Caller must hold [streamsLock].
     */
    internal fun applyPeerPathResponseLocked(payload: ByteArray) {
        when (val outcome = pathValidator.applyPathResponse(payload)) {
            PathValidator.ValidationOutcome.NotValidating,
            PathValidator.ValidationOutcome.PayloadMismatch,
            -> {}

            is PathValidator.ValidationOutcome.Validated -> {
                // Bug-7 fix: a valid PATH_RESPONSE proves the peer
                // can reach us on the new path. Reset the PTO
                // backoff so the send loop returns to baseline
                // pacing instead of carrying a stale "many PTOs
                // expired" multiplier into healthy traffic.
                consecutivePtoCount = 0
                qlogObserver.onPathValidationSucceeded(outcome.newSequence)
                qlogObserver.onConnectionIdActivated("peer", outcome.newSequence, outcome.connectionId)
                qlogObserver.onConnectionIdRetired("peer", outcome.retiredSequence)
                pathValidator.acknowledgeTerminal()
                // The writer's `destinationConnectionId` was already
                // swapped at challenge time inside
                // [triggerPathMigrationLocked] (abrupt-migration
                // model — RFC 9000 §9.3 requires the challenge on
                // the new path). On success there is no further
                // mutation to make.
            }
        }
    }

    /**
     * RFC 9000 §19.16: peer asked us to retire one of our own
     * source CIDs.
     *
     * Three cases:
     *  - Sequence is in [issuedSourceConnectionIds] — peer is
     *    retiring an SCID we issued via NEW_CONNECTION_ID. Drop the
     *    entry and issue a replacement (so the pool stays topped up
     *    for future migrations). Common during NAT rebind: peer
     *    burns through our spares as it migrates.
     *  - Sequence < [nextOwnSourceCidSeq] but missing from the pool
     *    — already-retired SCID. Silently drop per §19.16 ("a peer
     *    that retransmits RETIRE_CONNECTION_ID after observing the
     *    corresponding ACK ... it's harmless").
     *  - Sequence ≥ [nextOwnSourceCidSeq] — peer is retiring a CID
     *    we never advertised. PROTOCOL_VIOLATION per §19.16. Same
     *    diagnostic for sequence 0 if it's still active and we have
     *    no spares to give the peer (which is impossible once
     *    [issueOwnConnectionIdsLocked] has run, but defensively
     *    surfaces the only failure mode left).
     *
     * Caller must hold [streamsLock].
     */
    internal fun applyPeerRetireConnectionIdLocked(sequenceNumber: Long) {
        if (sequenceNumber >= nextOwnSourceCidSeq) {
            markClosedExternally(
                "PROTOCOL_VIOLATION: RETIRE_CONNECTION_ID seq=$sequenceNumber ≥ next-issued seq=$nextOwnSourceCidSeq",
                errorCode = QuicTransportError.PROTOCOL_VIOLATION,
            )
            return
        }
        val removed = issuedSourceConnectionIds.remove(sequenceNumber)
        removed?.let { serverSetup?.onConnectionIdRetired(ConnectionId(it.connectionId)) }
        if (removed == null) {
            // Already-retired entry; benign §19.16 retransmit.
            return
        }
        if (sequenceNumber == 0L && issuedSourceConnectionIds.isEmpty()) {
            // Peer retired our LAST source CID. Without a spare we
            // can't continue speaking on the wire — close per §19.16.
            // Should be unreachable once [issueOwnConnectionIdsLocked]
            // has run (the loop seeds the pool with handshake-confirmed
            // spares); kept as a defence-in-depth so a misbehaving
            // peer that retires faster than we issue can't drive us
            // into a silent wedge.
            markClosedExternally(
                "PROTOCOL_VIOLATION: peer retired our initial SCID (seq=0) and no spare " +
                    "is left in the issued pool",
                errorCode = QuicTransportError.PROTOCOL_VIOLATION,
            )
            return
        }
        // Top up the pool so a subsequent migration still has spares.
        // RFC 9000 §5.1.2 — endpoints SHOULD replace retired CIDs.
        issueOwnReplacementSourceCidLocked()
    }

    /**
     * RFC 9000 §5.1.1 + §19.15: issue spare source CIDs to the peer
     * via NEW_CONNECTION_ID frames so it has DCIDs available to send
     * to us on alternative paths (NAT rebind, connection migration).
     * Strict servers (quic-go, picoquic, msquic, mvfst) refuse to
     * validate a new path until they have a spare DCID from us — the
     * tell is the server log line `"skipping validation of new path
     * … since no connection ID is available"`.
     *
     * Issues `count` fresh entries (`nextOwnSourceCidSeq` ..
     * `nextOwnSourceCidSeq + count - 1`), each with a random 8-byte
     * CID and a random 16-byte stateless-reset token. The entries
     * land in [issuedSourceConnectionIds] (peer-RETIRE tracking) and
     * a [com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId]
     * goes onto [pendingOwnNewConnectionIdEmits] so the writer
     * emits the frame on the next application-level build.
     *
     * Idempotent via [ownSourceCidsIssued] — caller doesn't need to
     * gate. Caller must hold [streamsLock].
     */
    internal fun issueOwnConnectionIdsLocked(count: Int) {
        if (ownSourceCidsIssued || count <= 0) return
        repeat(count) {
            val seq = nextOwnSourceCidSeq
            nextOwnSourceCidSeq += 1
            val (cidBytes, token) = mintOwnConnectionId()
            issuedSourceConnectionIds[seq] = IssuedSourceConnectionIdEntry(seq, cidBytes, token)
            pendingOwnNewConnectionIdEmits.addLast(
                com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId(
                    sequenceNumber = seq,
                    retirePriorTo = 0L,
                    connectionId = cidBytes,
                    statelessResetToken = token,
                ),
            )
        }
        ownSourceCidsIssued = true
    }

    /** A fresh source CID and its stateless reset token; a server registers the CID with its endpoint. */
    private fun mintOwnConnectionId(): Pair<ByteArray, ByteArray> {
        val cid =
            com.vitorpamplona.crypto.random.RandomInstance
                .bytes(sourceConnectionId.length)
        val setup =
            serverSetup ?: return cid to
                com.vitorpamplona.crypto.random.RandomInstance
                    .bytes(16)
        val id = ConnectionId(cid)
        setup.onConnectionIdIssued(id)
        return cid to setup.statelessResetTokenFor(id)
    }

    /**
     * Issue exactly one replacement source CID after the peer has
     * retired one of ours (RFC 9000 §5.1.2: the peer is allowed to
     * cycle through our spares freely). Keeps the pool topped up so
     * a subsequent rebind still has a fresh DCID available. Caller
     * must hold [streamsLock]; should only fire from
     * [applyPeerRetireConnectionIdLocked].
     */
    internal fun issueOwnReplacementSourceCidLocked() {
        val seq = nextOwnSourceCidSeq
        nextOwnSourceCidSeq += 1
        val (cidBytes, token) = mintOwnConnectionId()
        issuedSourceConnectionIds[seq] = IssuedSourceConnectionIdEntry(seq, cidBytes, token)
        pendingOwnNewConnectionIdEmits.addLast(
            com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId(
                sequenceNumber = seq,
                retirePriorTo = 0L,
                connectionId = cidBytes,
                statelessResetToken = token,
            ),
        )
    }

    /**
     * Try to start client-initiated path validation + DCID rotation
     * (RFC 9000 §9). Picks the lowest-sequence unused CID from the
     * pool, queues a fresh PATH_CHALLENGE, **swaps the writer's
     * outbound DCID to the new CID**, and records the outstanding
     * state. Returns the result so the caller can decide whether
     * to retry later (e.g. on the next PTO if the pool was empty
     * when this fired).
     *
     * Bug-1 fix — abrupt-migration model: the writer stamps a
     * single connection-level [destinationConnectionId] onto every
     * outbound short-header packet. To put the PATH_CHALLENGE on
     * the new path (RFC 9000 §9.3) we rotate the DCID immediately
     * here, not on validation success. The trigger condition
     * ("path probably dead — N consecutive PTOs without ACKs")
     * makes abrupt migration appropriate; we don't gain anything
     * by holding the old DCID alongside. If validation later fails
     * (3 * PTO timeout), [checkPathValidationTimeoutLocked]
     * abandons the new CID without rolling back — by then the
     * connection is in trouble and the next PTO either picks
     * another spare CID or the connection idles out.
     *
     * Caller must hold [streamsLock]. Refuses to start before
     * handshake confirmation per RFC 9000 §9.1 (returns
     * [PathMigrationResult.NotConnected]).
     */
    internal fun triggerPathMigrationLocked(
        nowMillis: Long,
        currentPtoMillis: Long,
    ): PathMigrationResult {
        // RFC 9000 §9.1: an endpoint MUST NOT initiate connection
        // migration before the handshake is confirmed (RFC 9001
        // §4.1.2 — HANDSHAKE_DONE received). [handshakeComplete] is
        // the TLS-side flag (Finished derived) which fires earlier
        // than confirmation; gating on [handshakeConfirmed] matches
        // the spec.
        if (!handshakeConfirmed || status != Status.CONNECTED) {
            return PathMigrationResult.NotConnected
        }
        val result = pathValidator.tryStartValidation(nowMillis, currentPtoMillis)
        if (result == PathMigrationResult.Started) {
            val validating = pathValidator.state as PathValidationState.Validating
            destinationConnectionId = ConnectionId(validating.newConnectionId)
            qlogObserver.onPathValidationStarted(validating.newCidSequence)
        }
        return result
    }

    /**
     * Start probing the server's preferred address (RFC 9000 §9.6.1) if it
     * offered one, the handshake is confirmed and no probe ran yet. Picks the
     * address of the active path's family, falling back to the other.
     *
     * Caller must hold [streamsLock].
     */
    internal fun maybeStartPreferredAddressProbeLocked(nowMillis: Long) {
        if (!config.migrateToPreferredAddress || !handshakeConfirmed || status != Status.CONNECTED) return
        if (pathProbe != null || migratedToPreferredAddress) return
        val pa = peerTransportParameters?.preferredAddress ?: return
        val v4 = pa.ipv4Host?.let { it to pa.ipv4Port }
        val v6 = pa.ipv6Host?.let { it to pa.ipv6Port }
        val (host, port) = (if (activePathIsIpv6) v6 ?: v4 else v4 ?: v6) ?: return
        val ptoMs = lossDetection.ptoBaseMs(peerTransportParameters?.maxAckDelay ?: 0L)
        pathProbe =
            PathProbe(
                host = host,
                port = port,
                connectionId = ConnectionId(pa.connectionId),
                connectionIdSequence = PREFERRED_ADDRESS_CID_SEQUENCE,
                startedAtMillis = nowMillis,
                timeoutMillis = maxOf(3L * ptoMs * PathProbe.MAX_CHALLENGES / 2, PathProbe.MIN_TIMEOUT_MILLIS),
            )
        QuicLog.d(TAG) { "probing preferred address $host:$port" }
    }

    /**
     * A PATH_RESPONSE matched the probe: send everything to the preferred
     * address from now on, with its connection ID, and retire the one the old
     * path used (RFC 9000 §9.5: a connection ID is not reused across paths).
     *
     * Caller must hold [streamsLock].
     */
    internal fun completePreferredAddressMigrationLocked() {
        val probe = pathProbe ?: return
        if (probe.state != PathProbe.State.PROBING) return
        probe.state = PathProbe.State.VALIDATED
        migratedToPreferredAddress = true
        // A different server address is a new path.
        resetPathStateLocked()
        val priorSeq = pathValidator.activeCidSequence
        destinationConnectionId = probe.connectionId
        pathValidator.adoptConnectionId(probe.connectionIdSequence)
        // Path state that belonged to the old path. The new path's RTT is
        // unknown, so restart PTO backoff from the estimator's baseline.
        pendingPathChallengePayloads.clear()
        // Challenges the server sent on the probed path and we haven't answered
        // yet are now owed on the active path: the probe sends nothing more, and
        // lsquic kept sending on the old path while its challenge went unanswered.
        pendingPathChallengePayloads.addAll(probe.pendingResponses)
        probe.pendingResponses.clear()
        consecutivePtoCount = 0
        // §9.6.2: the server moves its own sending once it sees a non-probing
        // packet from us at the preferred address; make the next one go now.
        pendingPing = true
        qlogObserver.onPathValidationSucceeded(probe.connectionIdSequence)
        qlogObserver.onConnectionIdActivated("peer", probe.connectionIdSequence, probe.connectionId.bytes)
        qlogObserver.onConnectionIdRetired("peer", priorSeq)
        QuicLog.d(TAG) { "migrated to preferred address ${probe.host}:${probe.port}" }
    }

    /**
     * Abandon a probe that ran out of time or couldn't open its socket. The
     * connection keeps using its original path (RFC 9000 §9.6.1).
     *
     * Caller must hold [streamsLock].
     */
    internal fun failPathProbeLocked(reason: String) {
        val probe = pathProbe ?: return
        if (probe.state == PathProbe.State.VALIDATED || probe.state == PathProbe.State.FAILED) return
        probe.state = PathProbe.State.FAILED
        QuicLog.d(TAG) { "preferred address ${probe.host}:${probe.port} unusable: $reason" }
    }

    /** Fails the probe once its validation budget is spent. Caller must hold [streamsLock]. */
    internal fun checkPathProbeTimeoutLocked(nowMillis: Long) {
        val probe = pathProbe ?: return
        if (probe.state != PathProbe.State.PROBING && probe.state != PathProbe.State.AWAITING_SOCKET) return
        if (probe.isTimedOut(nowMillis)) failPathProbeLocked("no PATH_RESPONSE within ${probe.timeoutMillis} ms")
    }

    /**
     * Re-send cadence for probe challenges: the active path's PTO, floored so a
     * near-zero RTT estimate can't turn the probe into a flood.
     */
    internal fun pathProbeRetransmitMillis(): Long = lossDetection.ptoBaseMs(peerTransportParameters?.maxAckDelay ?: 0L).coerceAtLeast(MIN_PROBE_RETRANSMIT_MS)

    /**
     * Public counterpart to [triggerPathMigrationLocked] — acquires
     * the lock internally. Suitable for application / driver code
     * that wants to force a rotation without coupling to the
     * locking discipline.
     */
    suspend fun triggerPathMigration(
        nowMillis: Long = nowMillis(),
        currentPtoMillis: Long = lossDetection.ptoBaseMs(peerTransportParameters?.maxAckDelay ?: 0L),
    ): PathMigrationResult = streamsLock.withLock { triggerPathMigrationLocked(nowMillis, currentPtoMillis) }

    /**
     * RFC 9000 §10.1: effective idle-timeout in milliseconds, or null
     * if neither endpoint advertised a non-zero value (timeout is
     * disabled). The effective timeout is the minimum of the
     * locally-configured value and the peer's advertised value, after
     * dropping any side that advertised 0 (per §18.2 a value of 0
     * means "no timeout").
     *
     * §10.1 also requires we increase the timeout to at least 3 * PTO
     * to avoid timing out before loss detection has had a chance to
     * recover the path.
     */
    internal fun effectiveIdleTimeoutMs(): Long? {
        val local = config.maxIdleTimeoutMillis.takeIf { it > 0L }
        val peer = peerTransportParameters?.maxIdleTimeoutMillis?.takeIf { it > 0L }
        val agreed =
            when {
                local != null && peer != null -> minOf(local, peer)
                local != null -> local
                peer != null -> peer
                else -> return null
            }
        // §10.1: floor at 3 * PTO so loss recovery has time to fire.
        // Pre-handshake we don't have peer max_ack_delay yet, fall back
        // to 0 (matches the writer's pre-handshake gating).
        val maxAckDelayMs = peerTransportParameters?.maxAckDelay ?: 0L
        val ptoBaseMs = lossDetection.ptoBaseMs(maxAckDelayMs).coerceAtLeast(1L)
        val floor = ptoBaseMs * 3L
        return agreed.coerceAtLeast(floor)
    }

    /**
     * RFC 9000 §10.1.1 idle-timer tick. Called by the driver after a
     * [withTimeoutOrNull] expiry to check whether the silence has
     * exceeded [effectiveIdleTimeoutMs]. Returns true on timeout
     * (caller should silently close per §10.2.1).
     */
    internal fun isIdleTimedOut(nowMillis: Long): Boolean {
        val timeoutMs = effectiveIdleTimeoutMs() ?: return false
        return nowMillis - lastActivityMs >= timeoutMs
    }

    /**
     * RFC 9000 §10.2.2: enter the draining period after receiving a
     * peer's CONNECTION_CLOSE. Sets [status] to [Status.DRAINING],
     * records a `now + 3 * PTO` deadline at which the driver flips
     * the connection to [Status.CLOSED]. While draining, the writer
     * MUST NOT emit any packets; the read loop drops late inbound
     * silently.
     *
     * For the application this is functionally equivalent to "closed"
     * — `awaitIncoming*` returns null, new streams can't be opened —
     * but the explicit DRAINING state lets observability tools (qlog,
     * tests) see the spec-mandated grace period.
     *
     * Per §10.2.2 caller transitions ONLY from CONNECTED / HANDSHAKING.
     * A second call (peer retransmits its CONNECTION_CLOSE) is a
     * harmless no-op.
     */
    internal fun enterDraining(
        reason: String,
        nowMillis: Long,
    ) {
        val firstTransition =
            synchronized(closeStateMonitor) {
                if (status == Status.CLOSED || status == Status.DRAINING) return@synchronized false
                closeReason = reason
                status = Status.DRAINING
                true
            }
        if (!firstTransition) return
        // 3 * PTO deadline. Use the connection's `lossDetection.ptoBaseMs`
        // for the post-handshake case (peer params have arrived); fall
        // back to a small floor pre-handshake.
        val maxAckDelay = peerTransportParameters?.maxAckDelay ?: 0L
        val ptoBaseMs = lossDetection.ptoBaseMs(maxAckDelay).coerceAtLeast(1L)
        drainingDeadlineMs = nowMillis + (ptoBaseMs * 3L).coerceAtLeast(MIN_DRAINING_PERIOD_MS)
        // Wake any close()-awaiter so they don't sit on the
        // `closingDrainSignal` for 3*PTO unnecessarily.
        closingDrainSignal.complete(Unit)
        qlogObserver.onConnectionClosed("remote", closeErrorCode, reason)
        if (!handshakeComplete) {
            signalHandshakeFailed(QuicConnectionClosedException("connection closed externally: $reason"))
        }
    }

    /**
     * RFC 9000 §10.2.2 draining-deadline check. Returns true once
     * the 3 * PTO grace period has elapsed and the connection should
     * be flipped to fully closed.
     */
    internal fun isDrainingExpired(nowMillis: Long): Boolean {
        val deadline = drainingDeadlineMs ?: return false
        return status == Status.DRAINING && nowMillis >= deadline
    }

    /**
     * RFC 9000 §10.3 stateless-reset detection. A peer that has lost
     * connection state (crash, restart, route change) signals so by
     * sending a "Stateless Reset" datagram — bytes that look like a
     * short-header packet on the wire but whose last 16 bytes equal a
     * `stateless_reset_token` previously communicated by the peer.
     *
     * The check fires at AEAD-failure time (a stateless reset is
     * indistinguishable from forgery without the token comparison).
     * Comparison is constant-time per §10.3.1 to avoid leaking token
     * bits via timing.
     *
     * Token sources covered:
     *  - The peer's `stateless_reset_token` transport parameter (the
     *    sequence-0 / initial CID's token).
     *  - Every NEW_CONNECTION_ID token the peer has ever sent
     *    ([PathValidator.allKnownStatelessResetTokens]) — including
     *    tokens for CIDs that have since been rotated-to-active or
     *    RETIRE_CONNECTION_ID'd. The lifetime retention covers the
     *    WiFi↔cellular handoff path: when we migrate to a new DCID
     *    and the peer crashes mid-handoff, the stateless reset on
     *    the new path uses the migrated CID's token, which is no
     *    longer in the unused pool but IS in the lifetime store.
     */
    internal fun isStatelessReset(datagram: ByteArray): Boolean {
        if (datagram.size < 22) return false
        // Form bit must be 0 (looks-like-short-header).
        if ((datagram[0].toInt() and 0x80) != 0) return false
        val tokenStart = datagram.size - 16
        // Compare against every known token. Constant-time per token;
        // total time scales with token count but doesn't reveal which
        // (if any) matched.
        var anyMatch = false
        peerTransportParameters?.statelessResetToken?.let { tok ->
            if (tok.size == 16 && constantTimeEqualsRange(tok, datagram, tokenStart)) {
                anyMatch = true
            }
        }
        peerTransportParameters?.preferredAddress?.statelessResetToken?.let { tok ->
            if (tok.size == 16 && constantTimeEqualsRange(tok, datagram, tokenStart)) {
                anyMatch = true
            }
        }
        for (token in pathValidator.allKnownStatelessResetTokens()) {
            if (token.size != 16) continue
            if (constantTimeEqualsRange(token, datagram, tokenStart)) {
                anyMatch = true
            }
        }
        return anyMatch
    }

    /**
     * Constant-time comparison of [token] (16 bytes) against the slice
     * of [datagram] starting at [datagramOffset]. Caller MUST verify
     * `datagram.size >= datagramOffset + token.size` upstream.
     */
    private fun constantTimeEqualsRange(
        token: ByteArray,
        datagram: ByteArray,
        datagramOffset: Int,
    ): Boolean {
        var diff = 0
        for (i in 0 until token.size) {
            diff = diff or (token[i].toInt() xor datagram[datagramOffset + i].toInt())
        }
        return diff == 0
    }

    /**
     * Check whether an outstanding PATH_CHALLENGE has exceeded the
     * 3 * PTO budget (RFC 9000 §8.2.4). Called from the driver's
     * PTO timer path AND from [drainOutbound]. Returns true when
     * validation just timed out.
     *
     * Two outcomes (see [PathValidator.checkValidationTimeout]):
     *
     *  - [PathValidator.TimeoutOutcome.RecoveredOnSpare] — the
     *    validator picked a fresh spare and rotated
     *    `activeCidSequence` onto it; we MUST swap
     *    [destinationConnectionId] to the new bytes synchronously
     *    here, before the lock is released. Otherwise the next
     *    drain would stamp the just-retired CID on the wire (the
     *    bug from `plans/2026-05-08-rebind-port-bug.md` —
     *    quic-go / picoquic / msquic / mvfst correctly close us
     *    with PROTOCOL_VIOLATION when they see "RETIRE(seq=N) +
     *    DCID=seq=N bytes" in the same packet).
     *  - [PathValidator.TimeoutOutcome.StuckOnFailedCid] — no
     *    spare available, validator kept the failed seq active
     *    and DID NOT queue retire. We stay on that CID; if the
     *    path is genuinely dead the connection idles out, and if
     *    a spare arrives later the next trigger will rotate
     *    cleanly.
     *
     * Caller must hold [streamsLock].
     */
    internal fun checkPathValidationTimeoutLocked(nowMillis: Long): Boolean =
        when (val outcome = pathValidator.checkValidationTimeout(nowMillis)) {
            PathValidator.TimeoutOutcome.NotTimedOut -> {
                false
            }

            is PathValidator.TimeoutOutcome.StuckOnFailedCid -> {
                qlogObserver.onPathValidationFailed(outcome.abandoned.newCidSequence)
                pathValidator.acknowledgeTerminal()
                true
            }

            is PathValidator.TimeoutOutcome.RecoveredOnSpare -> {
                qlogObserver.onPathValidationFailed(outcome.abandoned.newCidSequence)
                qlogObserver.onConnectionIdRetired("peer", outcome.abandoned.newCidSequence)
                // Atomic with the validator's queued RETIRE: rotate
                // the writer off the abandoned CID before any drain
                // can run. Both this method and the writer drain
                // hold streamsLock, so no packet builds between
                // here and the next outbound — the swap is
                // synchronous from the wire's perspective.
                destinationConnectionId = ConnectionId(outcome.newConnectionId)
                qlogObserver.onConnectionIdActivated("peer", outcome.newSequence, outcome.newConnectionId)
                pathValidator.acknowledgeTerminal()
                true
            }
        }

    /**
     * Queue a PATH_RESPONSE for the given [challengeData]. Called by
     * the parser when a PATH_CHALLENGE arrives. Idempotent on
     * duplicate challenges (peer retransmit) — the writer drains
     * each entry exactly once, so an over-eager peer that sends
     * many PATH_CHALLENGEs gets many PATH_RESPONSEs (RFC 9000 §8.2
     * permits this; the spec just requires at-least-one).
     *
     * The queue is bounded at [MAX_PENDING_PATH_RESPONSES]; excess
     * entries are silently dropped (the protocol allows the peer
     * to time out and retry).
     *
     * Caller must hold [streamsLock].
     */
    internal fun queuePathResponseLocked(
        challengeData: ByteArray,
        path: NetworkPath = NetworkPath.ACTIVE,
    ) {
        // RFC 9000 §8.2.2: answer on the path the challenge arrived on. A
        // challenge on the path we just left has no socket to answer on.
        // A server tells paths apart by [datagramPath]: one other than the
        // path we send on gets its answer there, in a datagram of its own.
        if (isServer) {
            val arrived = datagramPath
            if (arrived != null && arrived != sendPath) {
                if (serverProbeResponses.size < MAX_PENDING_PATH_RESPONSES) serverProbeResponses.addLast(arrived to challengeData)
                return
            }
        }
        when (path) {
            NetworkPath.ACTIVE -> {}

            NetworkPath.PROBE -> {
                val probe = pathProbe ?: return
                // A PATH_RESPONSE earlier in the same packet may have validated
                // the probe, which makes its path the active one: answer there.
                if (probe.state == PathProbe.State.PROBING) {
                    if (probe.pendingResponses.size < MAX_PENDING_PATH_RESPONSES) probe.pendingResponses.addLast(challengeData)
                    return
                }
                if (probe.state != PathProbe.State.VALIDATED) return
            }

            NetworkPath.RETIRED -> {
                return
            }
        }
        if (pendingPathChallengePayloads.size >= MAX_PENDING_PATH_RESPONSES) return
        // The parser produces a fresh ByteArray per PATH_CHALLENGE
        // (see [com.vitorpamplona.quic.Buffer.QuicReader.readBytes],
        // which `copyOfRange`s a slice off the inbound payload), so
        // we can keep the reference directly without a defensive
        // copy.
        pendingPathChallengePayloads.addLast(challengeData)
    }

    /**
     * True if [streamId] has been retired *and* is still inside the
     * ring's eviction window. Used by [QuicConnectionParser] to drop
     * STREAM frames the peer retransmits on already-retired streams.
     *
     * Caller must hold [streamsLock].
     */
    internal fun isStreamIdRetiredLocked(streamId: Long): Boolean = streamId in retiredStreamIdSet

    /** Caller must hold [lock]. Pending datagram queue for the driver's send loop. */
    internal fun pendingDatagramsLocked(): ArrayDeque<ByteArray> = pendingDatagrams

    /** Caller must hold [lock]. Inbound datagram queue, written by the read loop. */
    internal fun incomingDatagramsLocked(): ArrayDeque<ByteArray> = incomingDatagrams

    /** Caller must hold [lock]. */
    internal fun streamByIdLocked(id: Long): QuicStream? = streams[id]

    /**
     * ACK-path counterpart to [onTokensLost]. Called by the parser
     * after [com.vitorpamplona.quic.connection.recovery.drainAckedSentPackets]
     * removes the carrying packet from the sent map. Tokens whose
     * underlying byte ranges live in a [com.vitorpamplona.quic.stream.SendBuffer]
     * (Stream / Crypto) trigger a [com.vitorpamplona.quic.stream.SendBuffer.markAcked]
     * call so the buffer can advance its flushedFloor and release
     * memory. Other token types are ACK-no-ops (the peer's
     * acknowledgment of a control frame doesn't require any local
     * action — the frame already did its job by reaching the peer).
     *
     * Caller must hold [lock].
     */
    internal fun onTokensAcked(tokens: List<com.vitorpamplona.quic.connection.recovery.RecoveryToken>) {
        for (token in tokens) {
            when (token) {
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Ack -> {
                    // ACK-of-ACK: peer has now received our ACK, so
                    // we can drop everything at-or-below
                    // [token.largestAcked] from the inbound tracker.
                    // RFC 9000 §13.2.1 doesn't require us to keep
                    // re-advertising acknowledged PNs once the peer
                    // has confirmed receipt of our ACK that covered
                    // them. Without this the tracker's range list
                    // grows over the connection lifetime.
                    levelState(token.level).ackTracker.purgeBelow(token.largestAcked + 1)
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamsUni,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamsBidi,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxData,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamData,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.PathChallenge,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.RetireConnectionId,
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewToken,
                -> {
                    // Flow-control extensions, NEW_CONNECTION_ID,
                    // PATH_CHALLENGE, and RETIRE_CONNECTION_ID have
                    // no per-buffer state to release on ACK; the
                    // pending* maps are populated only on loss, so an
                    // ACK for a frame that never lost is naturally
                    // absent. PATH_CHALLENGE specifically: a peer ACK
                    // means "we received the challenge frame" — but
                    // that's NOT path validation success. Validation
                    // requires the matching PATH_RESPONSE
                    // (handled in [applyPeerPathResponseLocked]).
                }

                com.vitorpamplona.quic.connection.recovery.RecoveryToken.HandshakeDone -> {
                    handshakeDoneAcked = true
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.ResetStream -> {
                    // Latch resetAcked = true. Subsequent loss
                    // notifications for stale RESET_STREAM tokens are
                    // dropped (see onTokensLost).
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    stream.resetAcked = true
                    stream.resetEmitPending = false
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.StopSending -> {
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    stream.stopSendingAcked = true
                    stream.stopSendingEmitPending = false
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Stream -> {
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    stream.send.markAcked(offset = token.offset, length = token.length)
                    if (token.length == 0L && token.fin) {
                        // FIN-only ACK: treat as zero-length ACK at offset.
                        // markAcked already handles length==0 ⇒ FIN match.
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Crypto -> {
                    levelState(token.level).cryptoSend.markAcked(
                        offset = token.offset,
                        length = token.length,
                    )
                }
            }
        }
    }

    /**
     * Step 6 of `plans/2026-05-04-control-frame-retransmit.md`:
     * dispatch the tokens of declared-lost packets to the matching
     * `pending*` field, applying the supersede check from neqo's
     * `fc.rs::frame_lost`. The supersede invariant: only re-flag for
     * retransmit if the lost value still equals the connection's
     * current advertised cap. If a higher extension has since gone
     * out, the older lost frame is irrelevant — the newer value
     * supersedes it.
     *
     * Called by the parser's AckFrame handler after
     * [com.vitorpamplona.quic.connection.recovery.QuicLossDetection.detectAndRemoveLost]
     * returns the lost set. Caller must hold [lock].
     */
    internal fun onTokensLost(tokens: List<com.vitorpamplona.quic.connection.recovery.RecoveryToken>) {
        for (token in tokens) {
            when (token) {
                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Ack -> {
                    // ACK frames are not retransmittable per RFC 9000
                    // §13.2.1; the peer's own ACKs cover newer ranges.
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamsUni -> {
                    if (token.maxStreams == advertisedMaxStreamsUni) {
                        pendingMaxStreamsUni = token.maxStreams
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamsBidi -> {
                    if (token.maxStreams == advertisedMaxStreamsBidi) {
                        pendingMaxStreamsBidi = token.maxStreams
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxData -> {
                    if (token.maxData == advertisedMaxData) {
                        pendingMaxData = token.maxData
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.MaxStreamData -> {
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    if (token.maxData == stream.receiveLimit) {
                        pendingMaxStreamData[token.streamId] = token.maxData
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Stream -> {
                    // Re-queue the lost byte range on the stream's send
                    // buffer. The next writer drain pulls from the
                    // retransmit queue first (FIFO ahead of new sends).
                    // See [com.vitorpamplona.quic.stream.SendBuffer.markLost].
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    stream.send.markLost(
                        offset = token.offset,
                        length = token.length,
                        fin = token.fin,
                    )
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.Crypto -> {
                    // Same shape, applied to the per-level CRYPTO buffer.
                    levelState(token.level).cryptoSend.markLost(
                        offset = token.offset,
                        length = token.length,
                        fin = false,
                    )
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.ResetStream -> {
                    // Reliable per RFC 9000 §13.3. Re-flag the
                    // owning stream's RESET_STREAM emit pending so
                    // the next writer drain re-emits — unless the
                    // peer already ACK'd it (resetAcked == true), in
                    // which case the lost token is a stale duplicate
                    // and we drop it.
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    if (!stream.resetAcked) stream.resetEmitPending = true
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.StopSending -> {
                    val stream = streamByIdLocked(token.streamId) ?: continue
                    if (!stream.stopSendingAcked) stream.stopSendingEmitPending = true
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewConnectionId -> {
                    pendingNewConnectionId[token.sequenceNumber] = token
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.PathChallenge -> {
                    peerMigration?.let { if (it.challenge.contentEquals(token.data)) it.challengePending = true }
                    // RFC 9000 §8.2.1: if a PATH_CHALLENGE is lost
                    // (carrying packet declared lost without an
                    // ACK), the spec permits but does not require
                    // retransmission — validation simply runs against
                    // the 3 * PTO budget. We re-queue iff the
                    // outstanding validation still matches this
                    // payload (state hasn't progressed to Succeeded /
                    // Failed / a different challenge). The writer
                    // will pick it up on the next drain and emit a
                    // fresh PATH_CHALLENGE with the SAME 8 bytes —
                    // the peer must echo whichever it sees first.
                    val s = pathValidator.state
                    if (s is PathValidationState.Validating && s.challengeData.contentEquals(token.data)) {
                        if (!pathValidator.pendingChallenges.any { it.contentEquals(token.data) }) {
                            pathValidator.pendingChallenges.addLast(token.data)
                        }
                    }
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.RetireConnectionId -> {
                    // RFC 9000 §13.3: RETIRE_CONNECTION_ID is
                    // reliable. Re-queue on loss — idempotent on
                    // duplicate (queueRetireSequence dedupes).
                    pathValidator.queueRetireSequence(token.sequenceNumber)
                }

                com.vitorpamplona.quic.connection.recovery.RecoveryToken.HandshakeDone -> {
                    pendingHandshakeDone = true
                }

                is com.vitorpamplona.quic.connection.recovery.RecoveryToken.NewToken -> {
                    pendingNewToken = token.token
                }
            }
        }
    }

    companion object {
        private const val TAG = "QuicConnection"

        /** Our `min_ack_delay`: the millisecond clock can't do better. */
        internal const val MIN_ACK_DELAY_MICROS: Long = 1_000L

        /** Bounds what an ACK_FREQUENCY can make us hold back. */
        private const val MAX_ACK_ELICITING_THRESHOLD: Long = 1_000L

        /** Floor on the wait for a migrated client's PATH_RESPONSE before going back. */
        private const val PEER_MIGRATION_MIN_TIMEOUT_MS = 1_000L

        /** RFC 9000 §5.1.1: the connection ID in `preferred_address` has sequence number 1. */
        internal const val PREFERRED_ADDRESS_CID_SEQUENCE: Long = 1L

        private const val MIN_PROBE_RETRANSMIT_MS: Long = 100L

        /** RFC 9000 §18.2 default `max_udp_payload_size`. */
        private const val MAX_UDP_PAYLOAD_DEFAULT: Long = 65_527L

        /**
         * RFC 9000 §10.2.2 floor on the draining-period grace. The
         * spec mandates "at least 3 * PTO" which can be vanishingly
         * small pre-handshake. Floor at 100 ms so qlog observers and
         * tests can see the DRAINING window.
         */
        const val MIN_DRAINING_PERIOD_MS: Long = 100L

        /**
         * Bound on the inbound datagram queue depth. RFC 9221 datagrams are
         * outside connection-level flow control, so without this cap a peer
         * can pin arbitrary memory by spamming DATAGRAM frames. 256 entries
         * × ~1200 bytes/datagram ≈ 300 KB worst case, which is fine even on
         * memory-constrained devices and well above any realistic burst at
         * audio-room rates (~50/sec).
         *
         * On overflow the parser drops the OLDEST queued datagram — for live
         * audio/video, fresh frames matter more than stale ones.
         */
        const val MAX_INCOMING_DATAGRAM_QUEUE: Int = 256

        /**
         * Capacity of the retired-stream-IDs ring used by
         * [recordRetiredStreamIdLocked] / [isStreamIdRetiredLocked].
         * Sized so the ring covers ≥ 80 seconds of retirement at
         * moq-lite's ~50 streams/sec churn rate, far longer than any
         * plausible peer retransmit window (a small multiple of RTT
         * — at the absolute worst tens of seconds on lossy mobile
         * networks). Older retired IDs eviction-fall-through to the
         * existing create-and-immediately-retire path, which is
         * functionally correct, just with one extra round of work
         * per duplicate.
         *
         * Memory: 4 096 × (8 bytes Long key + ~32 bytes HashSet
         * overhead + 8 bytes ArrayDeque slot) ≈ 200 KB. Trivial vs
         * the per-stream object size we're saving by retiring.
         */
        const val RETIRED_STREAM_ID_RING_SIZE: Int = 4_096

        /**
         * Bound on the [pendingPathChallengePayloads] queue. RFC 9000 §8.2
         * doesn't cap PATH_CHALLENGE rate, so a malicious peer could
         * spam them to exhaust our memory. 64 entries × 8 bytes = 512 B
         * worst case — trivial to absorb but tight enough that an
         * attacker can't pin 100 MB by flooding.
         *
         * Excess challenges are dropped; the spec allows it (a peer
         * that doesn't see a response will retransmit on the next
         * PTO if path validation matters to them).
         */
        const val MAX_PENDING_PATH_RESPONSES: Int = 64

        /** How long a path a client probed counts as validated (RFC 9000 §9.3 "recently"). */
        const val RECENTLY_VALIDATED_MS: Long = 30_000L
    }
}

/**
 * Default monotonic clock supplier for [QuicConnection.nowMillis]. Returns a
 * lambda that yields milliseconds-elapsed-since-construction, anchored on a
 * fresh [kotlin.time.TimeSource.Monotonic.markNow] mark. Only differences are
 * meaningful; an NTP step / suspend-resume does not affect the values.
 */
internal fun defaultMonotonicNowMillis(): () -> Long {
    val anchor =
        kotlin.time.TimeSource.Monotonic
            .markNow()
    return { anchor.elapsedNow().inWholeMilliseconds }
}

/**
 * Default wallclock (epoch) supplier for [QuicConnection.epochMillis].
 * The same source [com.vitorpamplona.quic.tls.TlsClient] uses by default to
 * stamp `TlsResumptionState.issuedAtMillis`, so deltas across the pair are
 * meaningful even across process restarts.
 */
internal fun defaultEpochMillis(): Long = Clock.System.now().toEpochMilliseconds()

/**
 * One source CID we've issued to the peer (RFC 9000 §5.1.1 +
 * §19.15). Sequence 0 is the initial CID, implicitly issued via the
 * client's first Initial. Sequences ≥ 1 are issued explicitly via
 * NEW_CONNECTION_ID frames after the handshake is confirmed.
 *
 * `statelessResetToken` is the 16-byte token the peer would put in
 * a stateless reset packet addressed to this CID. Sequence 0's
 * entry has an empty token because clients can't advertise a
 * stateless-reset token via transport parameters (the
 * `stateless_reset_token` TP is server-only per RFC 9000 §18.2).
 */
internal data class IssuedSourceConnectionIdEntry(
    val sequenceNumber: Long,
    val connectionId: ByteArray,
    val statelessResetToken: ByteArray,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is IssuedSourceConnectionIdEntry) return false
        return sequenceNumber == other.sequenceNumber &&
            connectionId.contentEquals(other.connectionId) &&
            statelessResetToken.contentEquals(other.statelessResetToken)
    }

    override fun hashCode(): Int {
        var h = sequenceNumber.hashCode()
        h = 31 * h + connectionId.contentHashCode()
        h = 31 * h + statelessResetToken.contentHashCode()
        return h
    }
}

/** Connection was closed (locally or by peer) before reaching CONNECTED. */
class QuicConnectionClosedException(
    message: String,
) : RuntimeException(message)

/** Caller tried to open a stream beyond the peer's MAX_STREAMS allowance. */
class QuicStreamLimitException(
    message: String,
) : RuntimeException(message)

/**
 * RFC 9000 §6: the server replied with a Version Negotiation packet but
 * the supported_versions list does not contain any version the client can
 * speak (today: only [com.vitorpamplona.quic.packet.QuicVersion.V1]).
 * The handshake is unrecoverable — caller must treat the connection as
 * permanently failed.
 */
class QuicVersionNegotiationException(
    message: String,
) : RuntimeException(message)

/**
 * Diagnostic snapshot of [QuicConnection]'s flow-control accounting at
 * a single moment. Returned by [QuicConnection.flowControlSnapshot].
 *
 * Reading rules of thumb for the production-cliff investigation
 * (see `nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`):
 *
 *   - **`sendConnectionFlowConsumed >= peerInitialMaxData`** with
 *     `sendConnectionFlowCredit == peerInitialMaxData` ⇒ peer never
 *     extended `MAX_DATA`; we wedged on connection-level send credit.
 *   - **`sendConnectionFlowCredit > peerInitialMaxData`** ⇒ peer
 *     DID extend; suspicion shifts to per-stream credit or downstream.
 *   - **`totalEnqueuedNotSentBytes > 0` after a quiescent period** ⇒
 *     application wrote bytes that the writer couldn't put on the
 *     wire (per-stream or connection budget exhausted, or peer
 *     stopped reading).
 *   - **`nextLocalUniIndex >= peerMaxStreamsUniCurrent`** ⇒ at the
 *     stream-id cap; would block in [openUniStream] (currently
 *     throws [QuicStreamLimitException]).
 */
data class QuicFlowControlSnapshot(
    /**
     * Peer's `initial_max_data` transport parameter (RFC 9000 §18.2)
     * — the connection-level send budget the peer initially granted.
     * `null` means the peer's TPs hadn't been parsed yet at snapshot
     * time (i.e. handshake hadn't completed).
     */
    val peerInitialMaxData: Long?,
    /** Peer's `initial_max_stream_data_uni` transport parameter. */
    val peerInitialMaxStreamDataUni: Long?,
    /** Peer's `initial_max_stream_data_bidi_remote` transport parameter. */
    val peerInitialMaxStreamDataBidiRemote: Long?,
    /** Peer's `initial_max_streams_uni`. */
    val peerInitialMaxStreamsUni: Long?,
    /** Peer's `initial_max_streams_bidi`. */
    val peerInitialMaxStreamsBidi: Long?,
    /**
     * Current connection-level send credit. Starts at
     * [peerInitialMaxData] when the handshake completes; raised by
     * inbound `MAX_DATA` frames (RFC 9000 §19.9).
     */
    val sendConnectionFlowCredit: Long,
    /**
     * Total stream-frame bytes we've already pushed past the writer
     * against [sendConnectionFlowCredit]. When this catches up to
     * the credit, the writer stops draining stream data until a
     * fresh `MAX_DATA` arrives.
     */
    val sendConnectionFlowConsumed: Long,
    /**
     * Current peer-granted unidirectional stream concurrency cap.
     * Starts at [peerInitialMaxStreamsUni]; raised by inbound
     * `MAX_STREAMS_UNI` frames.
     */
    val peerMaxStreamsUniCurrent: Long,
    /** Bidi counterpart of [peerMaxStreamsUniCurrent]. */
    val peerMaxStreamsBidiCurrent: Long,
    /**
     * Number of client-initiated uni streams [openUniStream] has
     * allocated locally. The next allocation would use this value
     * as the index; if it equals or exceeds
     * [peerMaxStreamsUniCurrent], the next [openUniStream] throws
     * [QuicStreamLimitException].
     */
    val nextLocalUniIndex: Long,
    /** Bidi counterpart of [nextLocalUniIndex]. */
    val nextLocalBidiIndex: Long,
    /**
     * Sum of bytes enqueued to any stream's send buffer but NOT yet
     * encoded into a STREAM frame. A non-trivial value after a
     * quiescent period indicates flow control (per-stream or
     * connection-level) is starving the writer.
     */
    val totalEnqueuedNotSentBytes: Long,
    /** Number of streams contributing to [totalEnqueuedNotSentBytes]. */
    val streamsWithPendingBytes: Int,
    /** Number of streams currently tracked (alive + closed-but-retained). */
    val totalStreamsTracked: Int,
    /**
     * Outbound peer-initiated stream cap we've currently advertised.
     * Starts at `config.initialMaxStreams*` and grows as the writer
     * emits `MAX_STREAMS_*` frames. If this stays at the initial cap
     * while [peerInitiatedUniCount] climbs into the same range, the
     * peer's stream-id allowance against us is starving — see
     * `nestsClient/plans/2026-05-01-quic-stream-cliff-investigation.md`.
     */
    val advertisedMaxStreamsUni: Long,
    /** Bidi counterpart of [advertisedMaxStreamsUni]. */
    val advertisedMaxStreamsBidi: Long,
    /**
     * Lifetime count of peer-initiated unidirectional streams accepted
     * by `getOrCreatePeerStreamLocked`. Compared against
     * [advertisedMaxStreamsUni] by the writer to decide when to extend
     * the cap.
     */
    val peerInitiatedUniCount: Long,
    /** Bidi counterpart of [peerInitiatedUniCount]. */
    val peerInitiatedBidiCount: Long,
    /**
     * Underlying UDP-socket counters when the connection has a
     * platform driver attached. Null otherwise (in-process tests
     * have no real socket). Lets a test answer "did the kernel
     * actually deliver these datagrams to us?" by diffing
     * [UdpSocketStats.receivedDatagrams] over the test window.
     */
    val udp: UdpSocketStats?,
)

/**
 * Lifetime UDP-socket counters surfaced through
 * [QuicFlowControlSnapshot]. The driver populates this from its
 * platform-specific `UdpSocket` impl.
 */
data class UdpSocketStats(
    /** Number of `recv()` calls that returned a non-null datagram. */
    val receivedDatagrams: Long,
    /** Sum of payload bytes returned by [receivedDatagrams] calls. */
    val receivedBytes: Long,
    /**
     * Effective `SO_RCVBUF` value the kernel reports. On Linux the
     * application requested value is *doubled* and then capped at
     * `rmem_max`, so this is what the kernel actually allocates.
     */
    val receiveBufferSizeBytes: Int,
)
