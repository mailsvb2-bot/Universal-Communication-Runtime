# Browser compatibility evidence

UCR treats browser compatibility as executable deployment evidence, not as an inference from standards support.

## Automated desktop matrix

The `Browser Compatibility` GitHub Actions workflow executes the real reference Conference page through the WebDriver binaries shipped on GitHub-hosted runner images.

Current automated browser rows are:

| Browser | Runner | Evidence |
| --- | --- | --- |
| Google Chrome desktop | Ubuntu 24.04 | real Chrome + ChromeDriver |
| Microsoft Edge desktop | Ubuntu 24.04 | real Edge + Edge WebDriver |
| Mozilla Firefox desktop | Ubuntu 24.04 | real Firefox + GeckoDriver |
| Safari desktop | macOS 15 | real Safari + SafariDriver |

The probe loads the exact committed `crates/ucr-realtime-web/static/client.html` over localhost and verifies that the browser can parse and expose the reference client, WebRTC peer APIs, ICE-restart API surface, media-policy logic, media-device API, secure-context crypto primitives and required Conference controls. It emits one JSON evidence artifact per browser. Media permission prompts and a live remote Conference are deliberately not exercised by this smoke; those belong to deployment/live-interoperability evidence.

Display-capture API presence is recorded separately rather than used to falsify the whole browser row. The reference client already disables screen sharing when `getDisplayMedia` is absent, because browser/OS capture support is not universal.

## Shared build and Safari runner ownership

One Ubuntu job builds and uploads the exact-revision public endpoint WASM and media
installer with SHA-256 checksums. Every browser consumer verifies these assets
before running its unchanged probe. Desktop Chrome/Edge/Firefox, Android, native
encrypted handover, and the Safari worker can acquire runners independently after
that bundle is ready; they do not wait on the whole desktop matrix.

One Intel macOS lease runs the real iOS Simulator Safari probe first, verifies
that all simulator devices are shut down, and only then runs real desktop Safari
WebDriver. Neither probe is replaced with emulation or ignored on failure.
Independent Linux evidence gates require the exact-run desktop artifact and both
desktop and iOS artifacts respectively, including successful real-probe schemas.
Unavailable hosted capacity remains an explicit failure, not successful evidence.
This arrangement reduces duplicate builds and scarce runner allocations; it
changes no media encryption, routing, or browser privacy behavior.

## Mobile matrix

The product requirement also includes Android Chrome and iOS Safari. Desktop user-agent or viewport emulation is **not** accepted as production evidence for those rows.

The `Browser Compatibility` workflow now runs the exact reference `client.html` inside simulator/emulator-backed mobile browsers:

| Browser | Runner / mobile runtime | Evidence |
| --- | --- | --- |
| Android Chrome | Ubuntu 24.04 + Android 14 Google Play emulator | actual `com.android.chrome` package, loopback through `adb reverse`, self-probe JSON |
| iOS Safari | macOS 15 + available iPhone Simulator | Mobile Safari opened by `simctl openurl`, self-probe JSON |

The mobile self-probe is inert during ordinary product use and activates only with the CI probe query parameter. Inside the mobile browser it verifies the committed Conference controls, WebRTC/ICE-restart API surface, media-device API presence, secure-context WebCrypto, IndexedDB, the generated Endpoint WASM/OpenMLS package, non-empty KeyPackage generation, pre-join epoch fail-closed behavior, and an IndexedDB save/reload/delete round trip. The host accepts only the expected mobile-browser row and uploads the bounded JSON artifact.

This is simulator/emulator-backed browser evidence, not a claim about physical-device camera quality, microphone permission UX, hardware codec behavior, radio handoff, battery behavior, or every OEM/browser build. Those require device-lab evidence. It is nevertheless materially stronger than desktop UA/viewport spoofing because the page executes inside the actual Android Chrome or iOS Safari runtime.

## Direction-specific recovery after a held speech report (R20)

Publisher ingress at the SFU, local receiver playout, and subscriber
delivery are distinct observations. Neither healthy ingress nor reverse
direction playout can override an adverse subscriber receiver report.

The optional direct-call V8 numeric receipt preserves every V7 field
except version magic. It adds only opaque held-report serial, count,
duration and age of a newer consecutive primary audio delivery window
on the same authorized subscriber leg. A window requires at least 24
nonempty unique acknowledged packets over 450–800 ms after the original
adverse report, with no intervening loss, repair, duplicate, or gap over
100 ms. Its last packet must be at most 250 ms old and after the
confirmed raw-zero merged publisher write that identifies that same
held report. Changing the route, publisher/subscriber binding or
transport epoch invalidates the proof. Old negotiated versions remain
unchanged; no proof-only event can carry the added window.

The client binds that window to the existing adverse report and its
original clock, checks actual current local playout, the independently
measured publisher delivery and full base wire reserve. The result can
retain only an already-flowing base camera for one decision.
It never clears the voice-loss state, promotes video, admits a stopped
camera, gives media authority, or implies remote audible playout.
Missing or contradictory evidence remains unknown/adverse. The
ordinary user-visible 500 ms camera continuity threshold is unchanged.
The new transport proof is available only under the existing explicit
TWCC current-proof option; no audio content, keys, remote address,
participant identifier or RTP sequence is added to the receipt.

## Browser MLS core boundary

The canonical `ucr-group-mls` crate keeps its native SQLite adapter as the default feature, while
the RFC 9420/OpenMLS core can be compiled without that adapter. CI separately compiles this
`default-features = false` core for `wasm32-unknown-unknown`. This proves the existing canonical
MLS implementation is not structurally tied to native SQLite and can be reused by a browser endpoint;
it does not introduce a second MLS implementation.

The browser endpoint now owns local KeyPackage/private state, processes Welcome/commit material,
derives the current media epoch secret locally through the same OpenMLS core, and can seal/restore
the exact OpenMLS in-memory storage as a bounded encrypted snapshot. Snapshot AEAD is bound to the
tenant/namespace, group, device, epoch and canonical state reference. Restore reloads the group through
OpenMLS storage and rejects state/device mismatches, so stale or cross-device snapshots fail closed.

The reference browser now includes an IndexedDB vault that accepts only sealed endpoint-state bytes.
The desktop Browser Compatibility matrix writes a sealed-byte probe, reloads the page, reads the same
bytes back from IndexedDB, deletes them, and verifies deletion in real Chrome, Edge, Firefox and Safari.
This is executable evidence that durable browser storage survives a page reload without exposing raw
MLS private material to the page-level persistence contract.

The versioned endpoint E2EE adapter contract now has optional persistence hooks. The reference browser
derives a stable persistence key from tenant, namespace, call, participant and device identity, restores
a sealed snapshot before endpoint start, persists a fresh sealed snapshot after start, and persists again
after successful incoming encrypted-envelope processing. The real desktop Browser Compatibility matrix
proves that a versioned adapter can seal state, reload the page, and receive the same sealed snapshot
through restoreSealedState on Chrome, Edge, Firefox and Safari.

The browser wrapping-key vault stores a non-extractable AES-GCM KEK as a structured-cloned CryptoKey
in IndexedDB. A random 32-byte endpoint wrapping key is encrypted with that KEK using per-record AES-GCM
IV and identity-bound additional authenticated data. Durable storage contains the non-extractable KEK,
IV and ciphertext only; the plaintext 32-byte wrapping key exists only in a transient mutable buffer.
The Endpoint WASM persistence bridge erases that buffer after each seal/restore operation.

The real desktop Browser Compatibility matrix verifies that the KEK remains non-extractable, raw
export is rejected, the ciphertext is not the plaintext wrapping key, and the same wrapping key can
be recovered after a page reload in Chrome, Edge, Firefox and Safari. It also exercises the database
upgrade path by creating a real version-1 endpoint-state database containing a legacy sealed snapshot,
opening it through the version-2 client, and verifying that the legacy snapshot is preserved while the
new wrapping-key vault object store is added.

The Browser Compatibility workflow now also builds the actual `ucr-endpoint-wasm` crate for
`wasm32-unknown-unknown`, runs pinned `wasm-bindgen-cli 0.2.128` with the web target, serves the
generated JavaScript/WASM package beside the exact reference client, dynamically imports it in the
browser, checks `ucr.endpoint-wasm.v1`, instantiates a real `EndpointMlsState`, generates a non-empty
RFC 9420 KeyPackage through OpenMLS, and verifies that reading a crypto epoch before Welcome join fails
closed. This is real generated-WASM/OpenMLS execution evidence in Chrome, Edge, Firefox and Safari,
not merely a Rust wasm32 compile check.

This is still not proof of full MLS restore interoperability: the production browser integration must
bind that real `EndpointMlsState` to the authenticated `GetMlsBootstrap` response and wrapping-key
provider, then prove Welcome/commit application, sealed reload/restore and live multi-endpoint media
interoperability. A public UCR server must not expose an MLS exporter secret as a shortcut for browser
initialization.

## Endpoint-owned MLS admission and reload

For non-owner participant Devices, Universal Conference runtime no longer creates a server-side MLS
KeyPackage. After realtime session admission, the reference browser resolves the canonical Group
through the authenticated realtime context endpoint, creates an `EndpointMlsState` locally, submits
only its public RFC 9420 KeyPackage, and receives the Welcome produced by the canonical MLS Add for
that exact Device. The server still revalidates KeyPackage credential identity against scope/device
inside OpenMLS before the canonical Group mutation is committed.

On reload, the browser does not generate a replacement KeyPackage for an already-admitted Device.
It loads the sealed snapshot from IndexedDB, obtains the canonical device-bound bootstrap chain,
tries restore against the finite set of canonical epoch/state references from current back to the
Welcome state, and accepts only the AAD-matching snapshot. It then applies only commits after the
restored state and seals the resulting current state again with the WebCrypto wrapping-key vault.
A missing or non-matching snapshot fails closed rather than silently replacing endpoint identity.

Waiting-room sessions do not consume a KeyPackage before media admission becomes live.

The initial Universal Conference owner/creator MLS state is still server-owned and remains a separate
migration boundary; this section does not claim complete endpoint-owned MLS for every role yet.

## Scope

This matrix proves browser execution compatibility of the reference client. It does not by itself prove TURN reachability, adverse-network recovery, 1000-browser load, camera/microphone permission UX on every OS, or production endpoint-held E2EE interoperability. Those remain separate evidence gates.
