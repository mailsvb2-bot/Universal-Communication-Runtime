# Private call handover

For route-local send delay, NetEq and FEC counters, see the
[network adaptation notes and upstream sources (Russian)](rtc-network-adaptation.ru.md).

The browser, HTTP gateway and Realtime service must be upgraded together.
Version R16 sends the current `offer_id` on WebRTC restart, answer, ICE and
close. A successful restart rotates it. The field is optional on the protobuf
wire to preserve decoding. The service rejects a missing or malformed ID and
the live provider rejects a retired ID before changing ICE. An R15 page
talking to the new service can fall back to a scoped peer rebuild. Reload
both clients before evaluating R16. An older backend cannot enforce this
check.

## What survives a network change

* A network hint can request ICE restart. A successful restart retains the
  Join, peer, MLS context, replay protection and media transforms. Verification
  on a native voice call requires a selected current pair, connected DTLS,
  repeated advances in authenticated audio and progress in jitter buffer
  output when available. It works when the other camera is off.
* A failed ICE transport loses its authorized forwarding routes. The SFU can
  reuse the same peer only after connection and a fresh route decision.
  Close retires both directions immediately. The provider still drains
  accepted ciphertext. A channel carrying only disposable feedback cannot
  hold close open while waiting for an acknowledgement from a dead path.
  When the publisher disappears, the SFU continues the subscriber sequence
  after a confirmed outage. When only the subscriber loses its path, the
  SFU has already sent those packets and must keep the original sequence
  numbers. On a NACK it skips pre-restart packets at least a second old
  and requests a fresh video keyframe once. Newer packets and ordinary
  loss still use the existing retransmission history.
* Native senders can opt in to ingress feedback over the existing unordered
  DTLS channel with the eight ASCII bytes `UCRMON01`. About once a second
  the SFU may return `UCRRTP01`, a sample number (u32), a count of nonempty
  audio RTP packets received from this publisher (u32) and elapsed time since
  the last one in milliseconds (u16, saturated). All integers are big-endian.
  Reports go back only to the same publisher with a current authorized audio
  route. No peer identities, IP addresses, media, keys or wall times are sent.
  Missing, outdated or reordered reports cannot prove an outage. Reported
  counts cannot grant access, prove decryption or stand in for playout.
* A browser offline event stops physical capture immediately. Only an
  admitted heartbeat may resume suspended Direct Call media. Revocation,
  withdrawal and Leave still stop media. Private mode still requires TURN.
* On a verified new route, the first loss report can cover the old outage.
  The sender can limit an existing picture to 24 kbit/s while waiting for
  fresh feedback, if there is sufficient room above the voice allocation.
  A second adverse report ends that allowance. The encoder can keep using
  its measured 40 or 60 ms Opus cadence across the switch only when the
  same sender, SSRC and encrypted packet counts confirm it.

* Audio-only subscription recovery (R15 N04) uses the existing roster and
  subscription request owners. A queued repair is different from a write
  and a complete positive acknowledgement. Pending audio recovery is
  rechecked immediately before the canonical subscription POST and is
  cancelled if audio authenticates again, the roster empties, authorization
  changes, or the peer retires. One transient retry is allowed after 2 s;
  denied grants and rate limits do not enter that retry. No ICE, MLS or
  replay state is reset for this repair.

## Run the regression tests

Run from the repository root with the workspace toolchain, Node 24 and the
normal project prerequisites. The runtime acceptance test exercises real
local Join, SQLite, gRPC, live peers, stale restart rejection, delivery and
revocation.

```sh
cargo test --locked -p ucr-runtime -p ucr-api-grpc -p ucr-realtime-web \
  -p ucr-webrtc -p ucr-sfu -p ucr-realtime --features ucr-runtime/experimental-native-rtp
node tools/test_netswitch_r6.mjs
node tools/test_path_quality_r5.mjs
node tools/test_ice_restart_verification_r7.mjs
node tools/test_first_party_media_recovery.mjs
node tools/test_native_rtp_receive_truth.mjs
node tools/test_rtp_field_diagnostics.mjs
```

### Two Chromium endpoints over local TURN

GitHub Actions runs the `encrypted-audio-video-handover` job in Browser
Compatibility. It verifies the media bundle from the same commit, builds
the native RTP provider and exercises normal switches, repeated silent
uplink loss, silent downlink loss and a prolonged interruption. The GitHub
runner uses the pinned Python wheels in `tools/requirements-turn-probe.txt`
for CPython 3.12 on Linux x86-64.

The ignored integration test needs Python 3 with Playwright, Chromium,
coturn (`turnserver`), a Rust wasm32 target and the browser bundles. Use
the build from `.github/workflows/browser-compatibility.yml` or run

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.128 --locked
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --manifest-path crates/ucr-endpoint-wasm/Cargo.toml \
  --target wasm32-unknown-unknown --release
wasm-bindgen "$CARGO_TARGET_DIR/wasm32-unknown-unknown/release/ucr_endpoint_wasm.wasm" \
  --target web --out-dir crates/ucr-realtime-web/static/endpoint-wasm --out-name ucr_endpoint_wasm
npm exec --yes --package=esbuild@0.25.5 -- \
  esbuild sdk/typescript/src/reference_browser_media_installer.ts \
  --bundle --format=esm --platform=browser --target=es2022 \
  --outfile=crates/ucr-realtime-web/static/endpoint-media/reference_browser_media_installer.js
```

The native RTP deployment opt-in is restricted to the authenticated first-party
direct Call classification used by the native route authority. Conference and
meeting grants keep the canonical E2EE DataChannel path and their bounded TURN
lease, even on a server that also supports native RTP. ICE restart cannot
change the transport of an existing peer. The mixed-transport regression in
Browser Compatibility checks both actual offer engines and the existing
encrypted DataChannel ingress path with native RTP opted in. This is a
transport compatibility check, not a proof of endpoint playout, attendance,
or consultation completion.

Run one instance at a time. The fixture binds only to loopback, uses
disposable TURN credentials, and reserves local relay ports from 46000.
No application server, external credentials or call dumps are required.

```sh
run_handover() {
  UCR_MEDIA_TRANSPORT=rtp cargo test --locked -p ucr-webrtc \
    --features experimental-native-rtp --test rtp_turn_handover -- --ignored --nocapture
}
run_handover
UCR_TEST_PASSIVE_HANDOVER=1 run_handover
UCR_TEST_SILENT_UPLINK=1 UCR_TEST_REPEAT_LOSS=1 run_handover
UCR_TEST_RTT_MS=140 UCR_TEST_SILENT_UPLINK=1 UCR_TEST_REPEAT_LOSS=1 run_handover
UCR_TEST_RTT_MS=140 UCR_TEST_SILENT_DOWNLINK=1 UCR_TEST_REPEAT_LOSS=1 run_handover
UCR_TEST_LONG_HANDOVER=1 UCR_TEST_PASSIVE_HANDOVER=1 run_handover
```

Two independent browser contexts join a fresh OpenMLS group and exchange
signed, encrypted synthetic Opus and VP8 frames through the live Rust SFU.
Each browser uses TCP to TURN. The fixture supplies the signaling link and
two allowed route decisions. It substitutes for the application admission
flow and does not exercise production HTTP or heartbeat timeouts.

| Mode | Interruption | What must happen |
| --- | --- | --- |
| Default | Retire the left, right and then both TURN allocations | Both sides play new A/V on the same peers after each switch |
| Passive | Same sequence without an explicit network hint | Browser or media evidence triggers recovery |
| Silent uplink | Drop traffic from one browser to its TURN server while incoming audio continues | One automatic request per outage and six seconds of continued two-way A/V after each repair |
| Silent downlink | Drop traffic from TURN to one browser while the other endpoint still hears it | Restore two-way A/V on the existing peers without reporting an uplink failure |
| Long | Hold local restart signaling for 32.5 seconds after losing both allocations | The original SFU endpoints forward again after ICE failure and reauthorization |

`confirmed_av_ms` includes the interruption, any explicit hold, verification
and a further observation window. For both browsers this window must show
more authenticated frames, emitted audio samples, audio energy, decoded
video and painted frames. The initial `switched=[]` row measures startup.
`UCR_TEST_RTT_MS` optionally adds 0–400 ms of round-trip delay between
the first browser and its TURN server, split equally between directions.
The tests do not emulate cellular radio behavior, VPN routing policy,
background capture limits or the acoustic quality of a physical device.

## Check a phone and a computer

Use the approved device environment described in
[the Android test boundary](android-cellular-remote-call.md). Start a
private video call with both cameras requested. Switch Wi-Fi to cellular
and back, VPN on and off on each device, then both sides together. Repeat a
change shortly after recovery. Include switching to the VPN app and back.
Also check intentional mute, camera off, airplane mode and Leave during a
restart. Export the redacted reports on both devices before closing the tabs.

Inspect the timelines for the same interval on both devices. A gap in
`sealedVideoDelta` with `cameraIntent` still true can be separated into
source interruption (`cameraSourceMuted`, `sourceVideoDelta`) and sender
adaptation (`tier`, `videoEncodingActive`, `encodedVideoDelta`). Compare
`sfuAudioDelta` and `sfuAudioStallMs` with authenticated audio, fresh playout
and the remote report. Check selected relay evidence, actual rendered video,
audible gaps, delayed second freezes, repeated retries and capture teardown.
Usable video requires capacity above the encrypted voice budget. Record any
period without a usable network separately from recovery after it returns.

A control-plane trace row labeled `headers-ok` records HTTP headers only.
For heartbeat, admission is processed only after the runtime returns its
complete acknowledgement. The call report records an incomplete response
as a control-plane failure, not a local device or media-path failure;
the original recovery deadline and explicit server rejection still apply.

### R15 F03/F04 quantitative evidence and release boundary

The normal Browser Compatibility job now exports one small JSON record per
fixture trial, even on a failed job. The record identifies the exact built SHA,
scenario, completed startup/handover windows, worst receive gaps by direction,
and failure class. Raw logs remain in the temporary runner directory. The
existing 350 ms audio / 500 ms camera **post-recovery** fixture gate is
unchanged. A missing measurement from an otherwise successful fixture fails
that trial instead of being silently dropped. The JSON is labeled synthetic
loopback Chromium and cannot prove external device latency.

Use `tools/rtp_qoe_evidence.py compare-physical --plan plan.json
--observations observations.json --output summary.json` for the separate
R14/candidate device exercise. The plan must be recorded before the trials;
do not reconstruct it from successful runs. Its format is:

- `schema: "r15-physical-plan-v1"`, `baseline_sha`, `candidate_sha`
  (distinct exact 40-character commit IDs), `pairs`: planned independent trial
  pairs. Each pair has `pair_id`, `profile` (one of `broadband`, `overlap`,
  `restored_active`, `restored_passive`, `tls_fallback`, `renewed_long`, `constrained`),
  `transport` (udp/tcp/tls), `network_trace`, `device_a`, `device_b`,
  `os_a`, `os_b`, `browser_a`, `browser_b`. Use bounded opaque labels,
  never credentials, IP addresses, names of participants, or session secrets.
- The observation array contains one record per planned pair and revision.
  It repeats the profile and device/network/protocol metadata, and includes
  `sha`, `source: "physical_external"`, `independent_session` (new opaque
  ID for every independent call), `outcome: "passed" | "failed" | "incomplete"`.
  For a failed/incomplete attempt include a bounded machine `reason_code`.
  Preserve all planned entries, even if an observation could not be collected.
- Successful trials must contain `directions.a_to_b` and
  `directions.b_to_a`. Use external capture and a common measurement clock as
  required by F03, not an app's Connected status or a repeated identical frame.
  Overlap uses `audio_pause_ms`, `video_pause_ms`; restored and TLS/renewed-long use
  `audio_after_available_ms`, `video_after_available_ms` measured from
  independently established network availability. Record full outage
  separately in the stand's redacted trace.
- Broadband uses `audio_latency_ms`, `video_latency_ms`,
  `absolute_av_sync_ms`, `frozen_visible_ms`, `visible_ms`,
  `capable_720p` (bool), and for capable devices `height_px` and
  `rendered_fps`. Broadband and constrained require `audio_windows`,
  each with opaque `stream_generation`, unique integer `sample_index`,
  `concealed_delta`, `silent_concealed_delta`, `total_samples_delta`.
  Compute deltas only within one SSRC generation; a missing or zero denominator
  is explicitly incomplete. The tool calculates active replacement with
  max(0, concealed − silent) over actual observed samples.
- The stand operator records separate availability, load, privacy and blinded
  intelligibility/echo/headset evidence. The labels in the JSON are operator
  supplied, not proof by themselves of physical measurement provenance.

The summary uses nearest-rank median, P95 and P99 per profile and direction,
separately by exact device/browser/OS/network trace/protocol, including failures as infinity (explicit JSON string) and incomplete trials in
the denominator. It refuses to pass under 100 independent paired trials or with
missing observations, and distinguishes measured success fraction from the
exact one-sided 95% confidence lower bound. It never asserts release readiness:
the blinded speech comparison, 60-minute call/30 switches, access revocation
and capture teardown, node load, and exact-head CI still require separate
verified acceptance. Synthetic browser samples cannot be relabeled as physical
by this fixture path. No new paid external service is required.

### Negotiated rapid uplink receipt (R15)

A direct-call browser may opt in to `UCRMON02` on the existing authenticated,
unordered media-control channel. A supporting SFU responds with the 18-byte
`UCRRTP02` numeric receipt every 250 ms, counting advancing, nonempty audio
RTP packets instead of retransmissions or late duplicates. Older receivers
and group calls retain the one-second V1 receipt; a legacy fallback cannot
undo a negotiated V2 upgrade.

The browser requires consecutive fresh receipt windows, matching local sent
packet deltas and active local playout after the same verified handover.
A first receiver report whose loss exceeds the held SFU downlink cap can
span the old outage. Only with this fresh independent evidence may an
already-running thumbnail retain at most 24 kbit/s for one second. A second
adverse report, current loss, queue pressure, stale evidence, screen share,
or sender change cancels retention; the receipt never admits a stopped camera,
clears speech pressure, or promotes video quality. This does not prove remote
playout, nor does the synthetic test replace physical Android/Windows handovers
or the R15 P95 acceptance matrix.
