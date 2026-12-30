# UCR field trace (test build only)

The production gateway uses the original static sources and has no field-trace
hooks or recorder. An explicitly compiled `field-trace` feature generates an
isolated overlay in Cargo's `OUT_DIR`, verifies that its original call scripts
match the exact Git checkout, and recalculates the browser SRI pins. No static
source is rewritten. Starting that special gateway also requires
`UCR_ENABLE_FIELD_TRACE_TEST=1`; do not use it as the normal production binary.
Use an isolated test gateway/call under operator authorization, not a bypass of
normal identity, origin, admission, privacy or media checks.

```sh
cargo build --locked -p ucr-realtime-web --features field-trace
# Use the existing test-only runtime and gateway configuration; separate port
# / origin must be explicitly permitted by the normal runtime configuration.
UCR_ENABLE_FIELD_TRACE_TEST=1 target/debug/ucr-realtime-web
```

In the call's Diagnostics section click **Начать подробную трассу** before
joining. Stop and save **Сохранить подробную трассу** on each endpoint. Each
record has a monotonic millisecond clock (fractional where the browser exposes
it), sequence, source file/line/column and owner function for generated sites,
plus an allowlisted reason and the relevant measured values. Runtime diagnostic
call sites use only allowlisted source file names and numeric line/column from
stack frames; the full stack is never retained. Each file has an original
SHA-256 and line count, and the trace carries the exact Git source SHA. No
source line is shifted by the generated hooks.

The trace emits immediately on the existing control, admission, recovery,
voice/camera decision and rendered-frame callbacks; the canonical RTP sampler
supplies its measured network/codec/receipt values. A 100 ms sampler records
only **cached** encrypted-frame counters and the actual observed timer delta;
it never calls `getStats()` or invents measurements during a frozen mobile tab.
A browser can't execute meaningful work every millisecond while the OS has
suspended the page. Unobserved time is visible as a gap, not fabricated data.
The recorder has a hard 100,000-event capacity, explicitly marks `full` and
stops, has no uploads, persistent storage, audio/video content, raw RTCStats,
URLs, identities, network addresses, keys or tokens. Its trace button is
present only in the special test build. The standard build never generates
or includes these assets and never starts the recorder.

Verification: `node --test tools/test_field_trace_sidecar.mjs`; the existing
Rust SRI contract must pass in both build variants. Real device trace is
additional evidence, not proof of speech quality by itself.

## Test-only SFU/runtime trace

Build a separate ucr-runtime using --features field-trace. Run only on an
isolated test runtime with the normal authorized configuration,
UCR_ENABLE_FIELD_TRACE_TEST=1 and an absolute new local UCR_FIELD_TRACE_FILE.
The file is created exclusively (0600 on Unix). TSV records monotonic
microseconds, sequence, compile-time file/line/column, Git HEAD and exact
Git blob hashes of instrumented sources. The wall-clock anchor lets operators
approximately align browser/server traces, subject to clock skew.

Events and numeric columns (a,b,c):

- Ingress: kind (0 audio, 1 camera, 2 screen), encrypted payload length, 0.
- Egress: kind, transmitted boolean, timed-out boolean.
- RouteDrop: 1 stale, 2 no recipient, 3 replaced peer, 4 denied, 5 quota.
- RouteRefresh: kind, recipient count, 0.
- Pacing: kind, planned wait microseconds, 0.
- Transport: 1 new, 2 connecting, 3 connected, 4 disconnected, 5 failed, 6 closed, 0 other.
- ReceiverReport: raw and merged loss fraction (1/256 units), ingress-check flag.
- ReceiptDispatch: 1 accepted, 2 failed, 3 backlog, 4 timeout, 5 retired.

The fixed queue of 4096 records uses nonblocking sends, with explicit loss
counters and sequence gaps, and stops at 250,000 attempted observations.
The writer flushes periodically; an abrupt kill or disk error can leave
an incomplete trace. No SSRC, IP, session/account identifiers, RTP payload
contents, authorization tokens, or keys are recorded. Encrypted packet sizes
and timing are sensitive test metadata: retain locally only as needed.
Normal binaries have no SFU trace calls or writer.

## Three-way trace review of an actual isolated call

The diagnostic PR Browser Compatibility workflow runs all nineteen existing
fixture profiles with full source-bound tracing, plus three variable-network and three mixed-transport
profiles (25 total) in five independent shards, not two smoke tests. Every
case uses a real encrypted two-browser synthetic call and isolated loopback
TURN. The ordinary browser media gate remains unchanged and independent.

- TCP: ordinary route loss on either side and both sides; repeat silent uplink,
  two separate silent downlink/140 ms trials, long passive recovery.
- UDP/TLS: clean UDP; TLS → UDP → TLS; lost SDP response; HTTPS control fault
  isolated from media; the quiet-but-live microphone check.
- UDP loss/RTT: every 1%, 3%, 5% × 40, 100, 180 ms pair; independent severe
  5%/180 ms repeated call. These are configured impairments, not inferred
  device radio conditions.
- Variable networks: within one continuous call, separately on endpoint A,
  endpoint B and both endpoints, replace clean → worse → severe → clean routes.
  A/B are 3%/100 ms then 5%/180 ms; both uses 1%/40 ms then 3%/100 ms on each
  independent leg (loss and delays can compound). The fixture requires actual
  dropped RTP evidence on every changed impaired leg.
- Mixed TURN transports: UDP → TCP → TLS → UDP in the same call on A, B and
  both endpoints; the fixture verifies the actually selected protocol on each
  side at every step. This models transport fallback, not an actual VPN.

The test-only matrix verifies the exact route-change sequence, each endpoint's
before/after/verified markers, numeric media gates and all three traces.
One profile failure never skips another; a failed, missing or incomplete
trace remains red. Each shard uploads distinct synthetic artifacts with a
matrix result, numeric evidence and per-call three-way timeline. No user
call content or physical-device trace is automatically uploaded.
The **500 ms video / 350 ms audio hard limits remain unchanged**.
A loopback relay change does not constitute a real Wi-Fi, cellular or VPN test.

## Physical device field protocol

Use the isolated diagnostic build and trace both endpoints. In Diagnostics
choose a fixed scenario and click **Метка: перед действием** before changing
an OS setting or network; click **Метка: после действия** after returning
to the browser. The trace labels these as operator annotations, never
verified network facts. The browser's measured network hints, actual ICE
pair/relay state, end-to-end media counters and SFU route data independently
show what happened. When the OS suspends the browser, no false observations
are inserted. The application does not access VPN settings, SSIDs, location,
credentials or network addresses.

Run the following on A alone, B alone, and both endpoints (simultaneous
where meaningful), keeping the same call alive:

| Initial condition | Action / return path |
| --- | --- |
| Stable Wi-Fi | switch to cellular, then Wi-Fi; switch between Wi-Fi networks |
| Cellular | enter/leave poor coverage or tunnel; Wi-Fi recovery |
| Wi-Fi, then cellular | VPN off → on → off, then change network with VPN on |
| VPN on | change permitted VPN route, disconnect/reconnect VPN |
| Wi-Fi and cellular | full outage/airplane on → off; short and sustained outage |
| One endpoint | background/foreground, screen lock/unlock, headset change |
| Either endpoint | camera or microphone toggle; ordinary CPU/device load |

Use configured test accounts, ordinary user controls, and an isolated
runtime. Repeat with supported Android, iOS and desktop browsers/devices.
Keep an audible two-way test conversation or synthetic source and check both
directions of sound, camera, first-frame and post-recovery continuity.
If an audio/video problem occurs, mark it immediately when possible.
Record what was actually performed; no synthetic marker or CI status proves
a real radio/VPN handover. Never enable the test recorder on the ordinary
production gateway or runtime. Preserve local trace files for review;
separate consent is needed before sharing them outside the test participants.

The v2 SFU trace appends two process-local anonymous endpoint ordinals.
They are zero where unavailable and are never derived from account or
session identity, addresses, tokens or keys. Only the two synthetic
fixture endpoints are explicitly linked to labels A and B. On physical
traces, do not assume anonymous endpoint numbering identifies either user.

To review exported files from one test session, place two browser JSON
exports as `browser-0.json` and `browser-1.json` and SFU trace as `sfu.tsv`
in a private local directory. Run:

```sh
python3 tools/field_trace/analyze.py --directory /absolute/private/test-traces
```

This creates `review.json` (quantitative summary, camera plan versus
applied cap transitions, timer pauses, callback gaps, source lines and
nearby events) and `timeline.jsonl` (every validated event in approximate
wall-clock order). Nothing is uploaded. Mixed source revisions, unknown
source files, invalid schemas and incomplete traces cannot be presented
as verified acceptance. For real phones/computers the clock skew is
unknown unless independently measured; optional offset arguments may
apply measured corrections, but never invent causal order. Only the
same-host fixture passes `--same-host --require-complete`; actual device
media measurements and separate physical acceptance are still required.

### Receipt evidence during a restored route

The test-only SFU `ReceiptEvidence` row carries anonymous publisher/subscriber
ordinals and three numeric fields: `a` (0=observed, 1=no route, 2=no report,
3=binding mismatch, 4=unconfirmed zero, 5=expired), `b` (observation age in
milliseconds, 65535=unavailable), and `c` (bit mask: 1=coherent scope,
2=actual merge, 4=mixed report, 8=exact audio interval, 16=downlink recovery,
32=publisher motion). It does not mark absent or old reports as clean. The
browser camera-decision rows also preserve bounded numeric report ages,
held-merge raw/merged fractions, and explicit presence flags for downstream
and recovery receipts. No report serials, endpoint identifiers or media
contents are recorded. The normal runtime, report writer and arbiter are
unchanged.

### Failed continuity observations

A failed isolated fixture keeps the measured gap for each anonymous direction,
plus a bounded window of the existing camera-admission and media counters.
The window includes only allowlisted decision and veto labels, audio loss,
concealment, queue/playout booleans, publisher sent/received counts, applied
camera cap and encode/send/receive/decode/presentation observations. It preserves
the distinction between a sender explicitly pausing its camera to protect speech
and a receiver failing to present a frame while the sender is still encoding.
The evidence does not establish that a loss spike was congestion, that the
peer heard media, or that a metric threshold should be relaxed. The original
fixture logs and arbitrary strings are not exported. The normal hard media
acceptance thresholds are unchanged.
