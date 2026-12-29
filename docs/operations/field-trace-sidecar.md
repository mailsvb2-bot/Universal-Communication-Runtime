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
