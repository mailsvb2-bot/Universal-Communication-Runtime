// Unit tests for the opt-in, content-free control-churn guard hook (Scenario 8).
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {
  CONTROL_CHURN_BOUNDS,
  MediaApplier,
  enableControlChurnGuard,
  getControlChurnCounters,
  resetControlChurnCounters,
} from "../crates/ucr-realtime-web/static/media_applier.js";
import { requestFrameRecovery } from "../crates/ucr-realtime-web/static/video_controller.js";

function makeSender(kind, initialEnc, { rejectNetworkPriority = false, rejectAll = false } = {}) {
  let state = { encodings: initialEnc.map((e) => ({ ...e })) };
  return {
    track: { kind, enabled: true, readyState: "live" },
    transform: { generateKeyFrame: async () => {} },
    getParameters() {
      return { encodings: state.encodings.map((e) => ({ ...e })) };
    },
    async setParameters(next) {
      if (rejectAll) throw new Error("setParameters rejected");
      if (rejectNetworkPriority && next.encodings.some((e) => "networkPriority" in e)) {
        throw new Error("networkPriority unsupported");
      }
      state = { encodings: next.encodings.map((e) => ({ ...e })) };
    },
  };
}

// 1. Default OFF: zero effect on production, returns null, does not allocate counters.
delete globalThis.__ucrControlChurnGuardEnabled;
delete globalThis.__ucrControlChurnCounters;
{
  const applier = new MediaApplier();
  const sender = makeSender("video", [{ active: true, maxBitrate: 50000, maxFramerate: 10 }]);
  const warnings = [];
  const warn = console.warn;
  try {
    console.warn = (...args) => warnings.push(args);
    await applier.applyCamera(sender, { active: true, maxBitrate: 80000, maxFramerate: 15, priority: "low" });
  } finally { console.warn = warn; }
  assert.deepEqual(warnings, [], "production encoder updates must not emit debug trace");
  requestFrameRecovery({ senders: [sender], state: {}, now: 1000 });
  assert.equal(getControlChurnCounters(), null, "guard must be OFF by default");
  assert.equal(globalThis.__ucrControlChurnCounters, undefined, "no counters allocated when OFF");
}

// 2. Enabled ON: counts actual setParameters writes, skips unchanged, tracks kinds & fallbacks.
{
  enableControlChurnGuard(true);
  const applier = new MediaApplier();
  const cam = makeSender("video", [{ active: true, maxBitrate: 50000, maxFramerate: 10 }]);
  const aud = makeSender("audio", [{ active: true, maxBitrate: 16000 }], { rejectNetworkPriority: true });

  // 1st camera write -> counts
  const r1 = await applier.applyCamera(cam, { active: true, maxBitrate: 80000, maxFramerate: 15, priority: "low" });
  assert.equal(r1.status, "applied");

  // 2nd identical camera write -> unchanged, must NOT increment churn counter
  const r2 = await applier.applyCamera(cam, { active: true, maxBitrate: 80000, maxFramerate: 15, priority: "low" });
  assert.equal(r2.status, "unchanged");

  // Audio write with networkPriority fallback -> counts 1 fallback write
  const r3 = await applier.applyAudio(aud, { maxBitrate: 24000, priority: "high", networkPriority: "high" });
  assert.equal(r3.status, "applied");
  assert.equal(r3.usedFallback, true);

  // Keyframe requests: first succeeds, second within 2500ms throttled, third succeeds
  const kfState = {};
  const k1 = requestFrameRecovery({ senders: [cam], state: kfState, now: 10_000, minIntervalMs: 2500 });
  const k2 = requestFrameRecovery({ senders: [cam], state: kfState, now: 11_000, minIntervalMs: 2500 });
  const k3 = requestFrameRecovery({ senders: [cam], state: kfState, now: 13_000, minIntervalMs: 2500 });
  assert.equal(k1.requested, true);
  assert.equal(k2.requested, false);
  assert.equal(k3.requested, true);

  const counters = getControlChurnCounters();
  assert.equal(counters.setParametersCalls, 2);
  assert.equal(counters.setParametersByKind.video, 1);
  assert.equal(counters.setParametersByKind.audio, 1);
  assert.equal(counters.setParametersFallbacks, 1);
  assert.equal(counters.setParametersFailures, 0);
  assert.equal(counters.keyframeRequests, 2);
  assert.equal(counters.keyframeRequestsThrottled, 1);
  assert.equal(counters.keyframeSendersNotified, 2);

  // Verify content-free schema: only numeric / null / nested-numeric keys
  const allowedKeys = new Set([
    "startedAt",
    "lastEventAt",
    "setParametersCalls",
    "setParametersFallbacks",
    "setParametersFailures",
    "setParametersByKind",
    "keyframeRequests",
    "keyframeRequestsThrottled",
    "keyframeSendersNotified",
  ]);
  for (const key of Object.keys(counters)) {
    assert.ok(allowedKeys.has(key), `unexpected key in churn counters: ${key}`);
  }

  // Failure tracking
  const bad = makeSender("video", [{ active: true, maxBitrate: 50000 }], { rejectAll: true });
  await assert.rejects(() => applier.applyCamera(bad, { active: true, maxBitrate: 90000 }));
  assert.equal(getControlChurnCounters().setParametersFailures, 1);

  // Reset and disable
  resetControlChurnCounters();
  assert.equal(getControlChurnCounters().setParametersCalls, 0);
  enableControlChurnGuard(false);
  assert.equal(getControlChurnCounters(), null);
}

// 3. Bounds sanity check
assert.ok(CONTROL_CHURN_BOUNDS.steadySetParametersPerMin > 0);
assert.ok(CONTROL_CHURN_BOUNDS.adversitySetParametersPerMin >= CONTROL_CHURN_BOUNDS.steadySetParametersPerMin);
assert.ok(CONTROL_CHURN_BOUNDS.steadyKeyframesPerMin > 0);
assert.ok(CONTROL_CHURN_BOUNDS.adversityKeyframesPerMin < 24, "must stay below 24/min 2.5s throttle ceiling");

// 4. Actual disposable-browser stress trace: only bounded encoding controls,
// no private IDs or payloads; the native result/rejection is unchanged.
{
  const source = fs.readFileSync(new URL("./rtp_stress_harness.js", import.meta.url), "utf8");
  const start = source.indexOf("  const churnTraceLimit");
  const end = source.indexOf("  const wasm =", start);
  assert.ok(start >= 0 && end > start);
  const marker = "never-serialize-this";
  let calls = 0, reads = 0;
  let nativePromise;
  class MockSender {
    track = { kind: "audio", id: marker };
    getParameters() {
      // Chromium binds setParameters to the latest *actual* get transaction.
      return {transactionId: ++reads, encodings: [{ maxBitrate: 24000, ssrc: marker }]};
    }
    setParameters(params) {
      calls++;
      nativePromise = params.transactionId !== reads || params.reject
        ? Promise.reject(new Error(params.reject ? "native error" : "stale transaction"))
        : Promise.resolve(params);
      return nativePromise;
    }
  }
  const context = {
    RTCRtpSender: MockSender,
    performance: { now: () => 2000 },
    window: { __ucrNativeRtpHealth: { quality: { audioCapBps: 24000 }, voice: { ptime: 20 }, audio: { queuePressure: true } } },
  };
  vm.runInNewContext(source.slice(start, end) + "\nthis.read=()=>({churnTrace,churnTraceDropped});", context);
  const sender = new MockSender();
  const params = sender.getParameters();
  params.encodings[0].maxBitrate = 16000;
  params.marker = marker;
  const actual = sender.setParameters(params);
  assert.equal(actual, nativePromise);
  assert.equal(await actual, params);
  assert.equal(reads, 1, "observation does not allocate/revoke a WebRTC transactionId");
  assert.equal(context.read().churnTrace[0].before[0].maxBitrate, 24000);
  assert.equal(context.read().churnTrace[0].after[0].maxBitrate, 16000);
  assert.equal(context.read().churnTrace[0].prior_budget.queue, true);
  assert.ok(!JSON.stringify(context.read()).includes(marker));
  const rejected = sender.getParameters();
  await assert.rejects(sender.setParameters({...rejected,reject:true}), /native error/);
  const broken = sender.getParameters();
  Object.defineProperty(broken,"encodings",{get(){throw Error("observer error");}});
  assert.equal(await sender.setParameters(broken), broken);
  for (let i=0;i<256;i++) await sender.setParameters(sender.getParameters());
  assert.equal(context.read().churnTrace.length, 256);
  assert.equal(context.read().churnTraceDropped, 3);
  assert.equal(calls, 259);
  assert.equal(reads, 259, "only caller-owned getParameters calls reached the browser");
}

console.log("ALL CONTROL-CHURN GUARD TESTS PASSED");
