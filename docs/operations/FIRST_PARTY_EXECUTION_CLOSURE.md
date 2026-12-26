# PetrelLink first-party execution closure (2026-11-18)

## Scope and non-claims

This audit is grounded in executed code, not README feature inventory. Green CI, /healthz and /readyz 200 are NOT proof of a usable PC ↔ Android video call.

## Canonical execution path and responsible owners

| Stage | Current code owner | Proof / fail boundary |
| --- | --- | --- |
| Authenticated Device | crates/ucr-realtime-web/static/start.js | Current account generation; logout cancels in-flight work |
| Direct Call, ringing and acceptance | start.js: calls.start / calls.signal / rememberActiveCall / beginMedia | Callee alerted; authorized acceptance, no duplicate; no media for unverified acceptance |
| MLS admission and consent | start.js: prepareFirstPartyEndpointMls; client.html: verifyFirstPartyAutoJoinHandoff and ensureEndpointMlsReady | Both devices authenticated; Join → MLS timestamps; no audio-to-video permission escalation |
| WebRTC and ICE | client.html: startWebRtcOnce, offer-scoped owner, SDP/ICE callbacks | Offer → capture → SDP → ICE timestamps; no stale owner reuse or RTP fallback |
| Authenticated E2EE | sdk/typescript/src/portable_endpoint_media.ts and Rust endpoint WASM | Per-epoch signed/verified sender and encrypted frame; revoked Device fails closed |
| WebCodecs capture and playback | sdk/typescript/src/browser_webcodecs_media.ts | Encode and decode stages, real rendered video, scheduled audible PCM |
| Shared transport | client.html: sendE2eeEnvelope | Real sendQueueCongested and bufferedAmount; known remaining ordered-reliable HOL risk |
| Production binary | crates/ucr-realtime-web/src/main.rs: include_str! | Must rebuild Rust executable to update embedded HTML or JavaScript |
| Separate browser E2EE | generated endpoint-media installer plus endpoint-wasm JavaScript/WASM | Exact same Git SHA and manifest; never reuse stale JS bundle |
| User acceptance | tools/check_first_party_real_call_evidence.py | Both actual devices plus independently measured end-to-end delays; fail on missing measurement |

The Phase-45 performance workflow benchmarks SFU conference profiles. This is NOT a direct measurement of PetrelLink first-party two-device A/V performance.

## Release and execution integrity (P0)

Use the same exact source SHA for Rust web executable, embedded HTML/JS, generated TypeScript media installer, Rust endpoint WASM and release manifest. Build media using scripts/linux/build-browser-media.sh with pinned wasm-bindgen 0.2.128 and esbuild 0.25.5. The browser media outputs are gitignored; they must not be silently inherited from an earlier release.

The web gateway embeds HTML/JS using Rust include_str!, so copying static assets without rebuilding the gateway does not publish a changed interface. Keep web-only rollback of binary, source, assets and manifest atomic; do not restart unrelated runtime, SQLite or coturn.

Source checks before build:

    python3 tools/check_first_party_execution_path.py
    python3 -m unittest discover -s tools -p 'test_first_party_execution_path.py'
    python3 -m unittest discover -s tools -p 'test_first_party_real_call_evidence.py'

Post-deploy mandatory byte comparison (from same exact SHA and generated assets):

    python3 tools/check_first_party_execution_path.py --release-assets --live-base-url https://app.petrellink.ru

The existing gateway readiness explicitly permits UCR_REALTIME_WEB_RELEASE_MANIFEST and UCR_REALTIME_WEB_EXPECTED_SOURCE_SHA to be absent for local development, so /readyz 200 alone is not evidence of a source-bound production release. A post-deploy integrity mismatch must trigger rollback.

## Real two-device quality acceptance (P0)

Collect desktop and Android diagnostic JSON from the SAME call while both receive video and audio. Measure actual one-way audio and glass-to-glass video with an independently synchronized method. Buffer occupancy or frame counts cannot substitute for those measurements.

    python3 tools/check_first_party_real_call_evidence.py --pc desktop.json --phone android.json --audio-one-way-ms MEASURED --video-glass-to-glass-ms MEASURED --output call-evidence.json

Initial acceptance targets (not current achievements): Join→E2EE ≤10s, visible freeze ≤500ms, audio one-way ≤300ms, video glass-to-glass ≤500ms. A passing single call does not establish p95 fleet quality or recovery under network switching.

## Explicitly open architectural gaps

- P0: reliable ordered v1 DataChannel multiplexes encrypted audio and fragmented video; head-of-line blocking can stall audio. The existing Rust optional unordered v2 transport is now wired through client.html and the SAME signed E2EE adapter, with bounded reassembly, keyframe metadata, and v1 fallback. The Rust UCR_WEBRTC_E2EE_UNORDERED switch remains OFF by default. Do NOT enable it in production without live two-device v2 negotiation, loss/reorder, audio-delay and reconnection measurements; code conformance alone is not proof.
- P0: Android MEDIA_ACTIVATION_FAILURE is too generic in old snapshots. Use separated producer/consumer/transport stage error categories in future real diagnostics.
- P0: setup delay comprises remote acceptance, MLS, offer, local capture, SDP and ICE. The source now uses bounded parallel posting of pre-collected ICE candidates instead of serialized HTTP requests. Its impact and behavior with real networks still need two-device confirmation.
- P1: background ringing, forced TURN, VPN routing, simultaneous hangup, Device revocation, network switch, camera toggles, BFCache and fail-closed media recovery require real-device exercising.
- P1: code CI green is not production quality; add multi-run p95 A/V timing and loss/stall evidence across network/device types.
- P1: enforce production-manifest opt-in at actual web release and compare exact published assets; do not claim safety solely from a green build.

## Closure map

PR may merge after required code/security checks pass. RELEASE-INTEGRITY requires byte-matched public browser assets and Rust executable for one source SHA. USER-CALL-READY requires a real PC+phone call with measured A/V quality. Missing measurements remain BLOCKED; never report success from simulated browser tests or HTTP 200 alone.

### Measured handover series (separate from ordinary call evidence)

Run `python3 tools/check_first_party_real_call_evidence.py --handover-series measurements.json`
on the local two-device fixture's manifest. Keep the two original diagnostics exports next
to the manifest. Do not copy Call identifiers, addresses, credentials or SDP into it.
This checker validates the fixture's records; it does not generate endpoint measurements.
The conference export includes public `releaseEvidence` from the gateway's
source-bound asset manifest. Use `--require-revision-binding` for release
comparison: every recovered endpoint must identify the declared source SHA
and one consistent asset revision. Mismatched source or mixed assets are
rejected even without this option. Older or local unbound exports may be
inspected, but cannot establish a source-bound R14/R15 comparison. This
metadata is not a cryptographic attestation of the physical stand.

* At the top level, provide `schema: "ucr.handover-measurements.v1"`, the 40-character
  build `revision`, one `profile` (`overlap`, `restored-path`, `restored-path-no-hint`,
  `tls-fallback` or `fresh-admission`), `started` and the complete `trials` list.
* For every start, record a unique external `marker`, an independent fixture
  `independent_session` label and the `status` (`recovered`, `failed` or `missing`).
  Do not omit timed-out attempts or count repeated switches on one session as independent.
* For a recovered attempt, record the stand's ISO UTC `stand_capture_utc` around the time
  both active snapshots are taken. Include `path_available_ms` from the external network
  observer except in the `overlap` profile. Supply an `endpoints` object containing
  `computer` and `phone`. Each has the same `marker`, its `role`, a distinct device
  label, the local `diagnostics` JSON filename, the exact `export_sha256` of that file
  and `device_clock_correction_ms` (stand time minus device time, measured at capture).
* Each endpoint has `audio` and `video` measurements of its **received** stream:
  `last_good_end_ms`, `first_good_start_ms` and `continuous_until_ms` on the single
  external measurement clock. The end of the last good unit and start of the next
  sustained second define the gap; the confirmation second is never added to it.

The result gives per-direction totals and median/P95/P99. Failed attempts have infinite
duration; missing measurements block a pass, and fewer than 100 attempts are insufficient.
The report includes the fraction meeting both audio/video limits in both directions
on the same attempt, not the average of the two receiver fractions.

The ordinary call's latency and steady-state thresholds remain unchanged. For a 99.5%
recovery claim, add `--require-reliability` to the series command. This requires the
exact one-sided 95% lower confidence bound of the recovery proportion to reach 99.5%.
For example, 600 independent attempts with no failures are enough for this bound;
100 successes can pass the preliminary P95 gate but cannot justify that claim.
Missing outcomes prevent a reliability decision. This check does not validate the
stand's independence, audible quality, or production readiness.


### Repair observations during loss trials

On a dedicated fixture, compare R14 and the candidate under the same loss (1%, 3%,
5%) and RTT (40, 100, 180 ms), changing one factor at a time. Record the deltas in
`live_stream_flows` on each side of the measured interval (audio, camera, screen).
For each active subscriber stream, `repair` separates:

- selection from actual successful SFU writes and write failures;
- NACKs withheld by the repeat interval, expired on the old path, padding-only,
  and absent from the history;
- RTP bytes of successful retransmission writes, excluding TURN/IP overhead.

Do not use a delta across an endpoint reset or a changed set of live endpoints.
A write does not prove delivery or decode. Use the independent receiver measurements
for useful or late playout and the browser's active concealment for speech quality.
These counters do not change the repair policy or enable extra error correction.

Browser Compatibility runs the three sentinel profiles (1%/40 ms, 3%/100 ms,
5%/180 ms) through the same two-Chromium TURN allocation-recovery test. Dispatch the
workflow with `full_udp_loss_matrix=true` to run all nine combinations. Loss is
deterministically spaced RTP datagrams on a loopback TURN leg (not random loss and
not a 256 kbit/s bandwidth profile). Signalling and TURN control aren't dropped;
configured one-way delay is applied in both directions. Each recovery run requires
actual RTP loss in both directions during the post-recovery window. The log shows
counted ingress/drop, sampled continuity and active receiver concealment; a missing
or reset counter yields null, not zero. This test does not measure LTE or acoustic output.

#### Compare R14 and candidate on the same stand

```bash
python3 tools/check_first_party_real_call_evidence.py \
  --handover-series r15/measurements.json \
  --baseline-handover-series r14/measurements.json \
  --require-revision-binding \
  --output comparison.json
```

Use a distinct verified build SHA for each arm. Both manifests must carry the
same handover profile and the same `measurement_conditions`: a lower-case,
non-sensitive `scenario_id`, `trace_sha256` for the actual stand trace recipe
(controlled network timings and loss pattern), and two objects `computer`
and `phone` with `label`, `model`, `os` and `browser`. Include versions in the
OS and browser values; use stand labels, never account or device identifiers.
The endpoint `device` in each recovered attempt must match its stand label.
Keep raw diagnostics local with their own manifest. Markers, independent
session labels and diagnostic exports cannot be reused across builds.

The comparison requires at least 100 complete attempts per arm in a key
profile. It reports per-direction P95 changes for the profile metric and the
total pause, keeping failures infinite and missing data non-passing. It
doesn't turn a failed candidate gate into a pass merely because R14 was worse,
and doesn't measure subjective intelligibility. The stand declaration and the
mapping from deployed binaries to revisions still need separate evidence.
