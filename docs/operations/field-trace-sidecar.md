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

The diagnostic PR Browser Compatibility job runs two additional **real
synthetic browser calls**, clean UDP and 5% loss / 180 ms RTT, on the same
isolated local-only TURN and encrypted RTP fixture as the original matrix.
No original media check is removed or relaxed. It compiles the separate
SFU field-trace feature, instruments a temporary browser asset overlay,
records both browser endpoints and writes a local SFU file; on a failed
media check it preserves whatever evidence was actually obtained. It
requires complete trace evidence, including authenticated fixture video
callbacks and successfully forwarded audio/video in both linked directions,
for a successful diagnostic pass. Synthetic acceptance does not prove a
physical Android/iOS device or production behavior.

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
