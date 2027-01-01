# Field trace sidecar — browser phase on current media owners

This is the bounded **browser-only phase** of the legacy #470 port. It does not
change any canonical media source, thresholds, V9 receipt handling, route
decisions or existing ordinary handover tests. It is not evidence that an
audio/video call worked, that the 25-profile matrix passed, or that a user
device/network transition has been tested.

## Build and isolate

Default gateway builds include their original static assets, with no sidecar.
A separate feature build generates instrumented copies into its private Cargo
output directory. Run only on a test checkout and with test accounts/data:

```sh
cargo build --locked -p ucr-realtime-web --features field-trace
# Only with explicitly isolated local test configuration:
UCR_ENABLE_FIELD_TRACE_TEST=1 target/debug/ucr-realtime-web
```

The feature binary refuses to start without that explicit opt-in; the existing
loopback gateway binding rule remains in force. Do not use a production
reverse proxy or actual participant recordings. Never deploy a field-trace
artifact as the ordinary gateway.

The generator independently validates exact Git HEAD, tracked owner assets,
actual blob bytes and the uniqueness of each literal source anchor. It creates
an isolated overlay, retaining the original line numbers, source SHA-256,
line/column and anchor digest. It updates SRI only in the copied HTML. The
manifest describes original owner sources at the exact Git checkout, not a
claim that every possible code path executed.

## Evidence collected

Open Diagnostics, then **Начать подробную трассу**. The browser records only
event-driven typed aggregates, with monotonic fractional milliseconds and
a source anchor at the actual owner:

- Control requests, resolved HTTP status/transport errors, heartbeat,
  suspension, resume, network-type hint and visibility change.
- RTP/NetEq playout windows, proven fresh audio output, Opus packet duration,
  denoise attachment/bypass; no speech levels, audio samples, or device labels.
- Physical capture and device switch outcomes as booleans/durations only,
  peer offer/answer acknowledgement, route-recovery decision and timeout.
- Actual camera arbiter and wire/receipt decisions, local/remote V9 bandwidth
  inputs and effective caller budget, applied sender parameters/fallback,
  rendered-frame counter and frame request.
- Existing endpoint E2EE activation/rebind status and authenticated aggregate
  counters only. No secret/key/epoch identity, raw frame, cryptographic
  transcript, room/participant ID, IP address, SDP or arbitrary error string.

There are 45 exact current-source observation anchors. In addition, the
sidecar reads only already-cached counters at 100 ms, not fresh RTC stats.
It records the actual delayed timer interval and does not invent missing
samples during a suspended tab. No polling every millisecond, no network
upload, no local storage and no contents of the conversation are captured.
An unknown or invalid field is discarded and counted; a trace hook exception
is counted without spilling its text or changing control flow. Recording
stops on the 100,000-row cap. Export is a local download, explicitly initiated
by the tester.

Mark a scenario using the fixed list (Wi-Fi/mobile/VPN change, airplane mode,
tunnel, poor network, app background/foreground, screen lock, headset, camera,
microphone, load, or controlled fixture disturbance) before and after the
action. These markers report an operator observation, not proof of actual
network conditions. Stop recording before exporting.

## Local validation

Generate a trusted manifest independently from the exact source checkout and
use it to validate a downloaded trace:

```sh
node tools/field_trace/generate.mjs crates/ucr-realtime-web/static /tmp/ucr-field-trace-output
python3 tools/field_trace/analyze.py trace.json /tmp/ucr-field-trace-output/manifest.json
node --test tools/test_field_trace_browser.mjs
```

The analyzer rejects malformed envelopes, mismatched source identities,
unknown observation fields, invalid event/site pairs, sequences, clocks and
scenario markers. It reports observation counts, the maximum real cached timer
gap, cap, rejected fields and hook errors; **qoeProven is always false**.
A valid trace is not a pass of a QoE acceptance gate. Never treat missing data,
a full buffer, hook errors or discarded fields as an affirmative healthy
measurement. Source anchors are not per-line execution profiling.

The actual Chromium synthetic operator-panel proof can be run with an existing
local Playwright module and Chromium executable:

```sh
UCR_TRACE_PLAYWRIGHT_MODULE=/absolute/path/to/playwright/index.mjs \
UCR_TRACE_CHROMIUM=/absolute/path/to/chromium \
node tools/field_trace/test_browser.mjs
```

This tests the real generated diagnostic asset and current canonical/overlay
Arbiter modules on mobile-width and desktop-width Chromium, with fixed test
values, operator markers, local download and independent analyzer. It does not
establish actual media transport or physical-device performance.

## Remaining work at end of browser phase 1

Phase 1 intentionally did not transplant the seven stale browser
split modules, the old media decisions, Rust RTP/SFU writer and native SDK
frame-hook code, or the legacy matrix/report/harness. Full event coverage still
requires exact current native sender/receiver and SFU ingress/egress/feedback
anchors, detailed RTP observation, route confirmation, historical receipt,
cadence/repair and recovery-layer evidence, together with cross-clock/call
correlation using only anonymous trace-local identities. Port these in a
separate verified phase against current owners. Then run all preserved normal
handover gates, the isolated 25-profile matrix, paired traced/untraced runs
and actual authorized non-production two-device checks. No threshold change
or trace-only relaxation is permitted.

## Phase 2 — SFU event writer and native SDK source overlay

The optional SFU trace source phase adds 13 typed event classes on the
existing current RTP owners: accepted ingress, actual egress/padding result,
route drop/refresh, pacer wait, transport state, completed repair write,
confirmed receiver report, receipt dispatch/evidence, coherent V9 downstream
congestion estimate and keyframe-request result. The forwarding, RTCP,
receipt/TWCC and media admission logic remains unchanged; no old split modules
were restored. Route ordinals are allocated only within the diagnostic process,
never from a session ID, device, address or cryptographic data. They are not
cross-run identities. No RTP sequence or SSRC is emitted; the ingress event
records length and whether the existing authoritative advancement check passed,
not payload contents.

The special runtime requires explicit opt-in and an **absolute new local file**
for every test run. The file is created exclusively (0600 on Unix); the
producer performs only bounded nonblocking queue sends, and the background
writer drains admitted in-flight observations before the completion footer.
There is a 4,096-row queue and a 250,000-attempt hard trace cap. A full queue
drops observations rather than blocking media; the footer reports exact
attempted/dropped totals. Concurrent producers may enqueue out of sequence;
the analyzer validates uniqueness and reports reordered times instead of
fabricating a causal sequence. An interrupted or incomplete writer lacks
valid completion evidence.

```sh
cargo build --locked -p ucr-runtime --features experimental-native-rtp,field-trace
# Only with an existing isolated local test runtime configuration:
UCR_ENABLE_FIELD_TRACE_TEST=1 UCR_FIELD_TRACE_FILE=/absolute/new/test-trace.tsv \
  target/debug/ucr-runtime serve-realtime ...
python3 tools/field_trace/analyze_sfu.py /absolute/new/test-trace.tsv /exact/source/checkout
python3 -m unittest discover -s tools -p test_field_trace_sfu.py
```

The feature build independently checks tracked source bytes against exact Git
HEAD, including the compiler source files. The analyzer additionally verifies
that each event's file/line/column is the real compiled owner site, the event
shape is allowlisted, sequence/accounting is bounded, and the trace footer
is present. It outputs only counts, durations, drops and the source SHA,
explicitly **qoeProven=false**. Do not equate any diagnostic event with remote
render/playout proof or field success.

The same current native TypeScript owner can optionally be instrumented in a
separate test-only source copy. Three source anchors observe actual successful
seal, authenticated open and encoded-transform enqueue, with only route
(audio, camera, screen), frame-kind category and send/receive direction.
Original native TypeScript is byte-identical. The repository-pinned
esbuild 0.25.5 bundles the isolated copy deterministically (no temporary path
in the bundle). The generated overlay then contains 49 browser/native sites
and a digest of its **exact** native test bundle. No arbitrary SDK artifact
is accepted as source-bound evidence.

```sh
UCR_FIELD_TRACE_NATIVE_ESBUILD=/absolute/path/to/esbuild-0.25.5 \
  node tools/field_trace/test_native_bundle.mjs
UCR_FIELD_TRACE_NATIVE_ESBUILD=/absolute/path/to/esbuild-0.25.5 \
  cargo build --locked -p ucr-realtime-web --features field-trace
```

For a native diagnostic gateway run, the generated
`field-trace/reference_browser_media_installer.js` from its Cargo OUT_DIR must
be installed into an **isolated test asset directory** at
`endpoint-media/reference_browser_media_installer.js`, together with the
test WASM assets built from the same exact source. Create the ordinary existing
source-bound three-file release manifest for those test assets, and configure
`UCR_REALTIME_WEB_ASSET_DIR`, `UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA`,
`UCR_REALTIME_WEB_RELEASE_MANIFEST` and the explicit test opt-in. The feature
gateway refuses native diagnostics if the manifest, exact source or compiled
native digest does not match; the canonical asset manifest gates are not
weakened. Never copy a diagnostic bundle or runtime into production.

The source-only owner-path test uses a mock endpoint with synthetic encoded
frames. It checks exact normal/traced output bytes and actual seal/open/enqueue
observation placement, not real crypto/media transport. Real SFU integration,
native WASM cryptographic acceptance, cross-device/path trace correlation,
the complete 25-profile matrix and normal/traced paired live handover proof
remain mandatory and **not established by this phase**. Remaining detailed
receipt/RTCP/cadence/recovery anchors from legacy #470 still need porting only
where present in current source owners.

## Phase 3 — exact-source traced network matrix

The opt-in local runner now prepares the existing ignored
`rtp_turn_handover` fixture for a separate diagnostic invocation. The ordinary
13-profile Browser Compatibility workflow and the normal build are not
changed: their original deadlines, startup + stable windows, 350 ms speech /
500 ms camera thresholds, audio proof, restored path checks, hard TURN
retirement and V9 actual audio-lane receipt gate remain intact. There is no
retry of a failed call and no forced audio-repair variant.

The diagnostic runner enumerates 25 independent profiles in five shards:

- `tcp` (5): default, directional silent loss (both repeated downlink cases),
  and long passive handover.
- `relay` (4): UDP, TLS, lost SDP acknowledgement, independent HTTPS isolation.
- `udp-low` (6) and `udp-high` (4): loss/RTT cross product of 1/3/5% with
  40/100/180 ms, including two independent 5%/180ms calls.
- `variable` (6): separate A, B and simultaneous A+B sequences of clean →
  impaired → worse → restored UDP links; and separate A/B/both UDP → TCP →
  TLS → UDP TURN replacement sequences. Simultaneous independently impaired
  links are explicitly 1%/40 ms then 3%/100 ms **per link**, not mislabeled as
  one 5%/180ms end-to-end impairment.

For every turn the test inserts fixed fixture-mark events before the actual
route operation, after affected links change, and after the original
authentication/playout/render continuity check succeeds. Independent
HTTPS down/up and quiet-source markers are ordered precisely. Operator
markers remain distinct and cannot say verified. SFU fixture side mapping
contains only anonymous process-local ordinals. The runner requires complete
ordered browser markers, native seal/open/enqueue observations for both audio
and camera, browser samples/render, actual bidirectional successful SFU
egress between those fixture sides and actual V9 accepted receipt dispatch
for each side. It does not merge unrelated browser/SFU time bases or infer a
physical network cause from a marker. It separately requires the canonical
fixture exit/numeric QoE proof, measured impairment drops and selected relay
sequence, final browser V9 receipt confirmation, 0 SFU dropped rows and 0
browser hook errors, rejected fields or cap exhaustion.

Use a clean exact checkout. First build the ordinary verified synthetic
WASM/SDK assets with the existing **Browser Compatibility** build steps:
pinned Rust WASM target, wasm-bindgen-cli 0.2.128 and esbuild 0.25.5; install
the existing pinned Playwright driver and local-only coturn/certutil exactly as
in that workflow. Alternatively use its existing revision-matched synthetic
three-file browser media artifact if already available for this exact source.
Verify its existing SHA256SUMS and generate the existing source-bound test
artifact manifest (do not use production files):

```sh
(cd crates/ucr-realtime-web/static && sha256sum -c SHA256SUMS)
python3 tools/verify_release_artifacts.py --create
python3 tools/verify_release_artifacts.py
cargo test --locked -p ucr-webrtc --features experimental-native-rtp,field-trace \
  --test rtp_turn_handover --no-run
```

With only test accounts/loopback TURN and the verified local package:

```sh
SHA="$(git rev-parse HEAD)"
mkdir -m 700 /tmp/ucr-trace-matrix
for SHARD in tcp relay udp-low udp-high variable; do
  python3 -m tools.field_trace.matrix --directory "/tmp/ucr-trace-matrix/$SHARD" \
    --shard "$SHARD" --sha "$SHA" --esbuild /absolute/path/to/esbuild-0.25.5
done
# Independent collection reopens actual trace/numeric files and checks all 25.
python3 -m tools.field_trace.matrix --directory /tmp/ucr-trace-matrix \
    --collect --sha "$SHA" --esbuild /absolute/path/to/esbuild-0.25.5
```

The runner continues other profiles after a failure, records the failed trial
in the denominator and exits nonzero; the aggregate fails on missing/duplicate
or incomplete profiles, invalid source/asset manifest or traces, even if a
shard summary claims success. Each source-bound private case includes only
validated browser trace JSON, SFU TSV, public source/asset hashes, and
allowlisted numeric QoE/relay/impairment/receipt results. Raw local synthetic
signalling output is drained in bounded private memory and never persisted or
uploaded. No real account data, media samples, bearer/SDP/ICE strings or keys
are trace artifacts. A 300-second subprocess cleanup ceiling is separate from
the unchanged original media gates; an aborted or missing case fails. No
automatic artifact upload, external service, physical-device test or
production deployment is introduced.

Non-network regression checks:

```sh
python3 -m unittest tools.test_field_trace_matrix tools.test_field_trace_sfu \
  tools.test_rtp_turn_handover tools.test_rtp_qoe_evidence tools.test_summarize_handover_slo
node --test tools/test_field_trace_browser.mjs
```

This phase prepares the reproducible **actual synthetic** network harness;
its unit tests and compilation are not a successful 25-profile network
execution. Exact WASM/turn/browser infrastructure and actual traced +
untraced trial results are still required. The matrix never claims physical
Wi-Fi/mobile/VPN acceptance from local UDP/TURN emulation.

### Isolated hosted synthetic matrix

`field-trace-matrix.yml` runs only on explicit manual dispatch or pushes to
`diagnostics/**`. It never adds a diagnostic job to ordinary push or PR gates.
The exact checkout builds normal test WASM/SDK assets once. Each of five isolated
shards uses the same canonical V9 fixture, independently validates its actual
traces and unchanged QoE thresholds, and uploads only a bounded typed
`matrix.json` summary. Raw browser/native/SFU traces and signalling logs remain
local to the disposable runner. The aggregate gate requires the exact source SHA,
all five shard artifacts, and 25 unique verified profiles; it validates CI-owned
summaries, not private raw trace files. `--collect` remains the separate local
full-trace review. Neither path establishes physical-device acceptance.

### Camera continuity failure ledger review

A failed synthetic call with a camera gap above 500 ms now emits a bounded
`camera_budget_review` summary and stores it in the local case's
`observations.json`. It joins the failing receiver to the *other* endpoint's
recent observed outgoing 24 kbps base-camera ledger (two endpoints only),
checks the applied and measured cadence and the arithmetic of its existing
wire share, and prices the existing two-frame-plus-local-RTT heuristic with
its 20 ms decode/vsync margin. It reports the minimum heuristic cadence and
the additional wire budget required at the current unchanged speech reserve,
including the existing 8 fps repair-floor request. Unavailable or inconsistent
inputs are not filled in. It contains no packet IDs, addresses, identities or
arbitrary log text. The local ICE-leg RTT estimate is not end-to-end NACK,
cryptographic, decode or presentation evidence; this review never establishes
causation, changes a capacity decision or satisfies any QoE acceptance gate.

The same test-only overlay now measures cryptographic framing overhead
(`sealed.length - plain.length`, only when nonnegative) without recording
either plaintext/media payload lengths or bytes. The browser stats hook
uses the existing sampled outbound video statistics, not an extra
`getStats()` call. It emits only packet, header-byte, encoded-frame and
retransmission counters when there is a unique known outbound video owner.
The owner identity stays in the already existing production scope and is
never written to the trace. Route changes, ambiguous senders, counter resets and a sample that was not
the preceding accepted health observation cannot create a comparable interval.
Only relative per-health-loop clocks, never raw wall-clock values, are retained. The local analyzer summarizes
only observed overhead and owner-fenced video header intervals; these are
not a camera codec budget, and no new cadence or QoE decision results.

### One-profile owner-approved troubleshooting run

The exact branch `diagnostics/udp-5-180-20270101` runs only the named
`udp-5-180-2` profile at 5% loss and 180 ms added RTT, once, on verified
source-bound test assets. The same CLI may be invoked locally using
`--profile udp-5-180-2`. Its `target.json` has a distinct schema and explicitly
reports both `full_matrix_acceptance: false` and `physical_acceptance: false`.
The four typed review files (target, QoE, observations, review) are the only
uploaded troubleshooting results. Independently valid partial traces remain
visible even when the other peer or SFU trace is unavailable; the trial still
fails. All other diagnostics branches retain the complete five-shard,
25-profile aggregate; ordinary browser compatibility and main workflows
stay unchanged. This branch is diagnostic only and is not a release candidate.

## Targeted diagnostic evidence schema v2

Rejected observation fields still make the isolated matrix fail. The browser
reports only allowlisted source-event and field names, a fixed rejection
category and count; unknown field names collapse into `*`. No rejected
value or raw unknown name is retained. The analyzer verifies the category
counts sum to the exact rejection total. The version is tied to the source
checkout; older v1 traces require their original analyzer.

Outbound video header windows use the existing unique active outbound RTP
report, not the production camera arbiter's unrelated aggregate prime-sender
identity. A private per-snapshot diagnostic WeakMap fences changes of report,
SSRC or route without exporting identifiers or changing media state. Missing
counters, multiple possible owners, and changed routes do not establish a
measurement. The summary distinguishes unavailable/ambiguous windows from
measured counters: it is not proof of end-to-end video cost or QoE.

## Camera encoding-set observation v3

The single-active-report projection intentionally abstained on multiple
encodings and therefore could not measure every real camera. The v3 overlay
uses the same already collected RTCStatsReport and passive sender/transceiver
metadata to prove a single live camera source, then accounts for its complete
outbound video report set. It excludes separately proven other sources (such
as screen share); unbound, conflicting, auxiliary or incomplete reports
produce explicit closed status categories instead of an assumed zero cost.
Nonzero reports must have current capture-track proof, not merely an MID.

Per-report SSRC, report identifiers, codec, source, transport and timestamps
remain only in the private WeakMap for comparison, never in the trace or CI
artifact. Every consecutive interval requires an unchanged camera, selected
route, report set, independently non-regressing counters and fresh or truly
unchanged stats. Individual resets cannot be hidden by another encoding's
growth. RTX counters are subsets of the primary RTP report, not added again.
RTP header counters include RTP headers/padding only, not IP/UDP/TURN costs;
encoded layer frames are not unique rendered frames. These are diagnostic
measurements, not changes to camera admission, media decisions or QoE gates.
