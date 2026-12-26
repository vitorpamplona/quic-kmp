# quic-kmp

A from-scratch, pure-Kotlin QUIC (v1 and v2) client and server with HTTP/3, QPACK and WebTransport,
published to Maven Central as `com.vitorpamplona.quic:quic`. It started inside
[Amethyst](https://github.com/vitorpamplona/amethyst) (as `:quic`). Its consumers are Amethyst's
`nestsClient` (audio rooms over MoQ/WebTransport) and marmot-kmp's `marmot-quic` (Marmot agent
streams over raw QUIC, its own ALPNs). Neither protocol belongs here: MoQ stays in `nestsClient`,
Marmot's binding in marmot-kmp.

## Layout

- `quic/` — the library. `commonMain` holds the protocol (connection, recovery, frames, packets,
  TLS 1.3 state machine, HTTP/3, QPACK, WebTransport); `jvmAndroid` holds the JCA AEADs, the
  certificate validators and the UDP socket; `nonJvmMain` crypto-kmp's AEADs and the transcript
  hash (native and web); `nativeMain` the POSIX UDP sockets; `appleMain` the Security-framework
  certificate validator; `wasmJsMain` the web's actuals, where `UdpSocket.connect` throws and
  `systemCertificateValidator()` rejects everything (a page has no UDP and no trust store);
  `nonWebMain` what every target but the web shares. Targets: `jvm`, `android`, `iosArm64`,
  `iosSimulatorArm64`, `wasmJs` (and `linuxX64` under `-PquicNativeCheck`). Tests that need
  `runBlocking` or a UDP socket go in `nonWebTest`, the rest in `commonTest`.
- `interop/` — `:quic-interop`, the [quic-interop-runner](https://github.com/quic-interop/quic-interop-runner)
  endpoint (JVM app + Docker image). Never published.
- `plans/`, `interop/plans/` — design notes, `YYYY-MM-DD-<slug>.md`.

## Rules

- Crypto primitives and the secure random source come from
  [crypto-kmp](https://github.com/vitorpamplona/crypto-kmp) (`com.vitorpamplona.crypto`). Don't
  reimplement them here; if one is missing, add it there. To change both together, build against
  a local checkout with `-PcryptoKmpDir=../crypto-kmp`.
- `commonMain` and `commonTest` stay free of JVM-only APIs: iOS and the web compile them. CI and the pre-push
  hook compile both for a native target with
  `./gradlew -PquicNativeCheck :quic:compileTestKotlinLinuxX64`; plain `jvm`/`android` builds don't
  catch a JVM call there. That Linux target runs the real POSIX actuals iOS uses (not the Security
  framework), so `./gradlew -PquicNativeCheck :quic:linuxX64Test` runs the shared tests natively without
  a Mac. `./gradlew :quic:compileTestKotlinWasmJs` compiles the web target, also in CI: in
  `commonMain` use `ioDispatcher`, not `Dispatchers.IO`. Hold no `Map.Entry` across a later insert into its map: Kotlin/Native throws on a stale one. For a lock, use `com.vitorpamplona.quic.synchronized` with a
  `SynchronizedObject`, not `kotlin.synchronized`; for `@Volatile`, import `kotlin.concurrent.Volatile`;
  in tests use `assertTrue`, not `assert`, and write backticked test names with letters, digits,
  spaces, `-` and `_` only (Kotlin/Native rejects `()`, `,`, `.`, `:`, `/`, `#` and others). JVM-only tests go in `jvmTest`. The platform layer (UDP
  socket, ciphers, TLS transcript hash, lock, certificate validators) has JVM, native and web actuals;
  a client verifying a public server takes `systemCertificateValidator()`.
- Releases follow semantic versioning from 1.0.0: a breaking change to the public API bumps the
  major version. Amethyst and marmot-kmp pin a version, so a breaking change also needs a matching
  change in Amethyst's `nestsClient` and marmot-kmp's `marmot-quic`. crypto-kmp is pinned in `gradle/libs.versions.toml`.
- Log through `QuicLog` (`QuicLog.d(TAG) { "…$x" }`): the library logs nothing until the app sets
  `QuicLog.sink`. Read wall-clock time from `kotlin.time.Clock` or an injected source.
- Before pushing: `./gradlew spotlessApply` and
  `./gradlew :quic:jvmTest :quic:testAndroidHostTest :quic-interop:test` (the pre-push hook runs
  these plus the native and web compiles). Compiler warnings are errors on every compilation
  (`warningsAsErrors`, on by default); `-PwarningsAsErrors=false` turns it off locally while iterating.
  Changes that can affect wire bytes, congestion control or the TLS state machine should also run
  the interop matrix (`interop/run-matrix.sh`, one peer at a time).
- Commits: conventional commits (`feat:`, `fix:`, …). Never `--no-verify`.

## Remotes and pull requests

The repo is on GitHub, `github.com/vitorpamplona/quic-kmp`, which holds the canonical `main`, and on
nostr as a NIP-34 repository,
`nostr://npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/quic-kmp`: a
push to that remote goes to its GRASP git servers and to GitHub. A PR can go out either way: a
GitHub PR (`gh`), or a nostr proposal (`ngit`, a `pr/…` branch, reviewed on
[gitworkshop.dev](https://gitworkshop.dev/npub1gcxzte5zlkncx26j68ez60fzkvtkm9e0vrwdcvsjakxf9mu9qewqlfnj5z/relay.ngit.dev/quic-kmp)).
Remote names vary per clone, so identify them by URL. Open a PR only when the human you work for
asks, and before opening, revising or merging one by either path, use the `ngit-pr` skill.

## Releasing

Bump `VERSION_NAME` in `gradle.properties`, then push a `v<version>` tag. The
`create-release.yml` workflow runs two jobs that don't wait for each other, each running the checks
first: `central` publishes to Maven Central (see `README.md` → Publishing for the signing secrets),
and `nostr` publishes the same files to Nostr + Blossom with Magpie's `publishToNostr`, then opens
the GitHub release. When one channel fails (Central's monthly upload limit, an unanswered signer),
re-run only that job. `nostr` needs the signing secrets and `MAGPIE_BUNKER`, a NIP-46 `bunker://`
URI for the release key that `vitorpamplona.com/.well-known/nostr.json` names as `releases`; the
signer approves each release, and a version already on Nostr fails the job.
