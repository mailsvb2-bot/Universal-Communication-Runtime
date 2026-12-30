#!/usr/bin/env node
// Architecture & unit tests for the 7-block single-owner media control refactor:
// - Block 4: media_arbiter.js is the sole decision owner (MediaBudget verdicts).
// - Block 3: video_controller.js owns resolution/FPS/bitrate spec translation,
//            bounded PLI/keyframe recovery, hardware budget sync, layer selection.
// - Single Applier: media_applier.js is the ONLY browser module calling
//            sender.setParameters() or mutating encoding parameters.
// - Block 5: recovery_controller.js enforces layered recovery
//            (transport / send / receive / decode -> peer_rebuild last resort).
// - Block 7: zero diagnostic coupling in the pure control modules.

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
import { MediaApplier, applySenderEncoding } from "../crates/ucr-realtime-web/static/media_applier.js";
import {
  buildCameraEncodingSpec,
  buildScreenEncodingSpec,
  requestFrameRecovery,
  syncHardwareEncoderBudget,
  selectTemporalLayer,
} from "../crates/ucr-realtime-web/static/video_controller.js";
import {
  RecoveryController,
  RecoveryLayer,
} from "../crates/ucr-realtime-web/static/recovery_controller.js";

const staticDir = fileURLToPath(new URL("../crates/ucr-realtime-web/static/", import.meta.url));

function stripComments(source) {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

// ---------------------------------------------------------------------------
// 1. Static architecture invariants
// ---------------------------------------------------------------------------
{
  const jsFiles = readdirSync(staticDir).filter((f) => f.endsWith(".js"));
  assert.ok(jsFiles.includes("media_applier.js"), "media_applier.js must exist");
  assert.ok(jsFiles.includes("video_controller.js"), "video_controller.js must exist");
  assert.ok(jsFiles.includes("recovery_controller.js"), "recovery_controller.js must exist");

  for (const file of jsFiles) {
    if (file === "media_applier.js") continue;
    const code = stripComments(readFileSync(join(staticDir, file), "utf8"));
    assert.equal(
      /\.setParameters\s*\(/.test(code),
      false,
      `${file} must not call setParameters() directly; only media_applier.js may write RTCRtpSender parameters`
    );
    assert.equal(
      /\benc\.(maxBitrate|maxFramerate|scaleResolutionDownBy|active|priority|networkPriority)\s*=(?!=)/.test(code),
      false,
      `${file} must not mutate RTCRtpSender encoding fields directly`
    );
  }

  const sessionCode = stripComments(readFileSync(join(staticDir, "webrtc_session.js"), "utf8"));
  assert.equal(
    /const\s+caps\s*=\s*\[\s*\{\s*active\s*:\s*false/.test(sessionCode),
    false,
    "webrtc_session.js must not define inline camera cap tables; use media_arbiter.js"
  );
  assert.equal(
    /const\s+screenCaps\s*=\s*\[\s*null\s*,/.test(sessionCode),
    false,
    "webrtc_session.js must not define inline screenCaps table; use media_arbiter.js"
  );
  assert.equal(
    /const\s+detailCaps\s*=\s*\[\s*null\s*,/.test(sessionCode),
    false,
    "webrtc_session.js must not define inline detailCaps table; use media_arbiter.js"
  );

  // Block 7: pure control modules must have zero coupling to media_diagnostics.js
  for (const pureModule of ["media_arbiter.js", "media_applier.js", "video_controller.js", "recovery_controller.js"]) {
    const code = readFileSync(join(staticDir, pureModule), "utf8");
    assert.equal(
      code.includes("media_diagnostics"),
      false,
      `${pureModule} must not depend on media_diagnostics.js`
    );
  }
  console.log("ok   architecture: single setParameters owner, no inline cap tables, zero diagnostic coupling");
}

// ---------------------------------------------------------------------------
// 2. Arbiter MediaBudget verdicts & contradiction resolution
// ---------------------------------------------------------------------------
{
  // Tier 0 (audio-only) must NEVER activate camera or screen even if competing flags are set
  const tier0 = mediaArbiter.computeMediaBudget({
    target: 0,
    audioTier: 0,
    audioCap: 24000,
    slideMode: true,
    slideCap: 10000,
    slideFps: 0.5,
    thumbnail: true,
    probing: true,
    upCap: 150000,
    screenOn: true,
    screenBps: 150000,
  });
  assert.equal(tier0.camera.active, false);
  assert.equal(tier0.screen.active, false);
  assert.equal(tier0.audio.maxBitrate, 24000);
  assert.equal(tier0.audio.priority, "high");
  assert.equal(tier0.upApplied, false);
  assert.ok(tier0.reasons.includes("tier-0-audio-only"));

  // Contradiction resolution: slideMode takes explicit precedence over improve/upCap/thumbnail/probing
  const slide = mediaArbiter.computeMediaBudget({
    target: 1,
    audioTier: 0,
    audioCap: 16000,
    slideMode: true,
    slideCap: 10000,
    slideFps: 0.5,
    thumbnail: true,
    probing: true,
    improve: true,
    extraBps: 144000,
    upCap: 120000,
  });
  assert.equal(slide.camera.active, true);
  assert.equal(slide.camera.maxBitrate, 10000);
  assert.equal(slide.camera.maxFramerate, 0.5);
  assert.equal(slide.camera.scaleResolutionDownBy, 4);
  assert.equal(slide.upApplied, false);
  assert.deepEqual(slide.reasons, ["slide-mode"]);

  // Screen-share split preserves priority hierarchy: audio high > screen medium > camera low
  const split = mediaArbiter.computeMediaBudget({
    target: 2,
    audioTier: 2,
    audioCap: 48000,
    screenOn: true,
    screenBps: 200000,
    screenReduced: true,
    availableVideo: 350000,
    cameraRoom: 150000,
  });
  assert.equal(split.audio.priority, "high");
  assert.equal(split.screen.priority, "medium");
  assert.equal(split.camera.priority, "low");
  assert.equal(split.screen.active, true);
  assert.equal(split.screen.maxBitrate, 200000);
  assert.equal(split.camera.maxBitrate, 150000);

  // Camera intent budget synchronizes arbiterStatePatch on pause and restore
  const pausedIntent = mediaArbiter.computeCameraIntentBudget({
    paused: true,
    currentQuality: 2,
    trackLive: true,
    cameraIntent: true,
  });
  assert.equal(pausedIntent.on, false);
  assert.equal(pausedIntent.arbiterStatePatch?.mode, mediaArbiter.Mode.HOLD);
  assert.equal(pausedIntent.arbiterStatePatch?.tier, 0);

  const restoreIntent = mediaArbiter.computeCameraIntentBudget({
    restore: true,
    currentQuality: 0,
    trackLive: true,
    cameraIntent: true,
  });
  assert.equal(restoreIntent.on, true);
  assert.equal(restoreIntent.camera.maxBitrate, 24000);
  assert.equal(restoreIntent.camera.maxFramerate, 5);
  assert.equal(restoreIntent.arbiterStatePatch?.mode, mediaArbiter.Mode.BASE);
  assert.equal(restoreIntent.arbiterStatePatch?.tier, 1);

  console.log("ok   arbiter: MediaBudget precedence, screen split, and synchronized intent patches");
}

// ---------------------------------------------------------------------------
// 3. MediaApplier idempotency, diff-based writes, clampStrict, and fallback
// ---------------------------------------------------------------------------
{
  function makeSender(initialEncodings = [{}], rejectNetworkPriority = false) {
    let state = { encodings: initialEncodings.map((e) => ({ ...e })) };
    let writes = 0;
    return {
      get writes() { return writes; },
      get state() { return state; },
      getParameters() {
        return {
          ...state,
          encodings: state.encodings.map((e) => ({ ...e })),
        };
      },
      async setParameters(next) {
        if (rejectNetworkPriority && next.encodings.some((e) => "networkPriority" in e)) {
          throw new Error("networkPriority unsupported");
        }
        writes++;
        state = {
          ...next,
          encodings: next.encodings.map((e) => ({ ...e })),
        };
      },
    };
  }

  const applier = new MediaApplier();
  const camSender = makeSender([{ active: true, maxBitrate: 300000, maxFramerate: 15, scaleResolutionDownBy: 2 }]);
  const spec = buildCameraEncodingSpec({
    tier: 1,
    active: true,
    maxBitrate: 24000,
    maxFramerate: 8,
    scaleResolutionDownBy: 4,
    priority: "low",
    networkPriority: "low",
  });

  const first = await applier.applyCamera(camSender, spec);
  assert.equal(first.status, "applied");
  assert.equal(first.changed, true);
  assert.equal(camSender.writes, 1);

  // Second identical call must be a complete no-op (no setParameters call!)
  const second = await applier.applyCamera(camSender, spec);
  assert.equal(second.status, "unchanged");
  assert.equal(second.changed, false);
  assert.equal(camSender.writes, 1);
  assert.equal(applier.stats.applied, 1);
  assert.equal(applier.stats.unchanged, 1);

  // Fallback on networkPriority rejection MUST preserve audio priority="high"
  const audioSender = makeSender([{ maxBitrate: 24000 }], true);
  const audioRes = await applier.applyAudio(audioSender, {
    maxBitrate: 48000,
    priority: "high",
    networkPriority: "high",
  });
  assert.equal(audioRes.status, "applied");
  assert.equal(audioRes.usedFallback, true);
  assert.equal(audioSender.state.encodings[0].maxBitrate, 48000);
  assert.equal(audioSender.state.encodings[0].priority, "high");
  assert.equal("networkPriority" in audioSender.state.encodings[0], false);

  // clampStrict preserves stricter existing sender limits
  const strictSender = makeSender([{ active: true, maxBitrate: 16000, maxFramerate: 3, scaleResolutionDownBy: 6 }]);
  await applySenderEncoding(
    strictSender,
    { active: true, maxBitrate: 24000, maxFramerate: 5, scaleResolutionDownBy: 4 },
    { clampStrict: true }
  );
  assert.equal(strictSender.state.encodings[0].maxBitrate, 16000);
  assert.equal(strictSender.state.encodings[0].maxFramerate, 3);
  assert.equal(strictSender.state.encodings[0].scaleResolutionDownBy, 6);

  // Stale plan aborts before calling setParameters
  const staleSender = makeSender([{}]);
  const staleRes = await applier.applyAudio(staleSender, { maxBitrate: 40000 }, { isCurrent: () => false });
  assert.equal(staleRes.status, "stale");
  assert.equal(staleSender.writes, 0);

  console.log("ok   applier: idempotent diff-based writes, audio fallback priority preserved, clampStrict & stale guard");
}

// ---------------------------------------------------------------------------
// 4. VideoController: frame recovery rate limit, HW sync, temporal layers
// ---------------------------------------------------------------------------
{
  let hwKeys = 0, transformKeys = 0;
  const hw = { isActive: () => true, requestKeyFrame: () => hwKeys++, applyTargetBudget: async (...args) => hw.last = args, last: null };
  const sender = {
    track: { kind: "video", enabled: true, readyState: "live", getSettings: () => ({ width: 640, height: 360 }) },
    transform: { generateKeyFrame: () => { transformKeys++; } },
  };
  const state = { lastAt: -Infinity, count: 0 };

  const r1 = requestFrameRecovery({ senders: [sender], hwPipeline: hw, now: 10000, state, minIntervalMs: 2000 });
  assert.equal(r1.requested, true);
  assert.equal(hwKeys, 1);
  assert.equal(transformKeys, 1);

  const r2 = requestFrameRecovery({ senders: [sender], hwPipeline: hw, now: 11000, state, minIntervalMs: 2000 });
  assert.equal(r2.requested, false);
  assert.equal(r2.reason, "throttled");
  assert.equal(hwKeys, 1);

  const r3 = requestFrameRecovery({ senders: [sender], hwPipeline: hw, now: 12000, state, minIntervalMs: 2000 });
  assert.equal(r3.requested, true);
  assert.equal(hwKeys, 2);

  const synced = await syncHardwareEncoderBudget({
    hwPipeline: hw,
    track: sender.track,
    cameraVerdict: { active: true, maxBitrate: 100000, maxFramerate: 8 },
  });
  assert.equal(synced, true);
  assert.deepEqual(hw.last, [100000, 8, { width: 640, height: 360 }]);

  assert.equal(selectTemporalLayer({ targetTier: 0 }), -1);
  assert.equal(selectTemporalLayer({ targetTier: 1 }), 0);
  assert.equal(selectTemporalLayer({ targetTier: 3, viewerMaxLayer: 1 }), 1);
  assert.equal(selectTemporalLayer({ targetTier: 3, constrained: true }), 0);

  const pauseSpec = buildScreenEncodingSpec({ active: true, maxBitrate: 150000 }, { pauseFor: true });
  assert.deepEqual(pauseSpec, { active: false });

  console.log("ok   video_controller: bounded frame recovery, HW sync, temporal layer selection");
}

// ---------------------------------------------------------------------------
// 5. RecoveryController: strict layered escalation & flowing-media protection
// ---------------------------------------------------------------------------
{
  const rc = new RecoveryController();
  const order = [];
  for (let i = 0; i < 6; i++) {
    const step = rc.planNextStep({ component: RecoveryLayer.RECEIVE, authenticatedMediaFlowing: false });
    order.push(step.action);
  }
  assert.deepEqual(order, [
    RecoveryLayer.RECEIVE,
    RecoveryLayer.RECEIVE,
    RecoveryLayer.DECODE,
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.PEER_REBUILD,
  ]);

  // Single-component failure MUST NOT trigger peer_rebuild while authenticated media flows
  const rcFlowing = new RecoveryController();
  for (let i = 0; i < 4; i++) {
    rcFlowing.planNextStep({ component: RecoveryLayer.SEND, authenticatedMediaFlowing: true });
  }
  const blocked = rcFlowing.planNextStep({ component: RecoveryLayer.SEND, authenticatedMediaFlowing: true });
  assert.equal(blocked.action, "hold");
  assert.equal(blocked.blocked, true);
  assert.equal(blocked.reason, "authenticated-media-flowing");

  // Explicit peer rebuild flag still escalates with explicit reason
  const explicit = rcFlowing.planNextStep({
    component: RecoveryLayer.TRANSPORT,
    authenticatedMediaFlowing: true,
    explicitPeerRebuildRequired: true,
    peerRebuildReason: "transport-closed",
  });
  assert.equal(explicit.action, RecoveryLayer.PEER_REBUILD);
  assert.equal(explicit.reason, "transport-closed");

  // markHealthy resets the layer attempt counter
  const rcReset = new RecoveryController();
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);
  rcReset.markHealthy(RecoveryLayer.SEND);
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);

  console.log("ok   recovery_controller: layered escalation order & authenticated-media protection");
}

console.log("ALL SINGLE-OWNER MEDIA CONTROL TESTS PASSED");
