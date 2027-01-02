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
  // Single camera decision owner: webrtc_session.js must delegate camera
  // decisions to mediaArbiter.buildCameraEvidence + mediaArbiter.decideCamera
  // and must never declare mutable `let target` or directly mutate `target =`.
  assert.ok(
    sessionCode.includes("mediaArbiter.buildCameraEvidence(") &&
      sessionCode.includes("mediaArbiter.decideCamera("),
    "webrtc_session.js must compute camera decisions through mediaArbiter.buildCameraEvidence + decideCamera"
  );
  assert.equal(
    /\blet\s+target\b/.test(sessionCode),
    false,
    "webrtc_session.js must not declare mutable `let target`; decideCamera is the sole owner of target"
  );
  assert.equal(
    /(?<![.\w$])target\s*=(?!=)/.test(sessionCode.replace(/const\s+target\s*=/g, "")),
    false,
    "webrtc_session.js must not directly assign `target =`; decideCamera is the sole owner of target"
  );

  console.log("ok   architecture: single setParameters owner, single decideCamera owner, no inline cap tables, zero diagnostic coupling");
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
  for (let i=0;i<100;i++) {
    const held=rcFlowing.planNextStep({explicitPeerRebuildRequired:true});
    assert.equal(held.reason,"peer-rebuild-budget-exhausted");
    assert.equal(held.blocked,true);
  }
  assert.equal(rcFlowing.attempts[RecoveryLayer.PEER_REBUILD],1);
  assert.equal(rcFlowing.history.length,64);
  assert.equal(rc.planNextStep({component:RecoveryLayer.RECEIVE}).reason,"peer-rebuild-budget-exhausted");
  rcFlowing.markHealthy();
  assert.equal(rcFlowing.planNextStep({explicitPeerRebuildRequired:true}).action,RecoveryLayer.PEER_REBUILD);


  // markHealthy resets the layer attempt counter
  const rcReset = new RecoveryController();
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);
  rcReset.markHealthy(RecoveryLayer.SEND);
  assert.equal(rcReset.planNextStep({ component: RecoveryLayer.SEND }).action, RecoveryLayer.SEND);

  console.log("ok   recovery_controller: layered escalation order & authenticated-media protection");
}

// ---------------------------------------------------------------------------
// 6. Defect 1 regression tests: steady-state hysteresis & deadband
// ---------------------------------------------------------------------------
{
  const mkBudget = (maxBitrate, { tier = 1, active = true, maxFramerate = 15, scale = 5, audioBps = 24000 } = {}) =>
    Object.freeze({
      audio: Object.freeze({ tier: 0, maxBitrate: audioBps, priority: "high", networkPriority: "high" }),
      camera: Object.freeze({ tier, active, baseMaxBitrate: maxBitrate, maxBitrate, maxFramerate, scaleResolutionDownBy: scale, priority: "low", networkPriority: "low" }),
      screen: Object.freeze({ tier, active: false, maxBitrate: 0 }),
      upApplied: false,
      reasons: Object.freeze(["bounded-camera"]),
    });

  // Sub-threshold 48k <-> 40k bitrate chatter within 10s dwell must be damped.
  const prev = mkBudget(48000);
  const jitter = mkBudget(40000);
  const damped = mediaArbiter.stabilizeMediaBudget(prev, jitter, { now: 5000, lastChangeAt: 1000, adverse: false });
  assert.equal(damped.camera.maxBitrate, 48000, "sub-threshold steady-state jitter must be damped");
  assert.ok(damped.reasons.includes("steady-bitrate-deadband"));

  // After dwell expires (>= 10s), the same change applies.
  const afterDwell = mediaArbiter.stabilizeMediaBudget(prev, jitter, { now: 12000, lastChangeAt: 1000, adverse: false });
  assert.equal(afterDwell.camera.maxBitrate, 40000, "change after dwell must apply");

  // Adverse downgrades, tier changes, startup 24k transitions, and detail drops bypass deadband immediately.
  const adverseDrop = mediaArbiter.stabilizeMediaBudget(prev, jitter, { now: 2000, lastChangeAt: 1000, adverse: true });
  assert.equal(adverseDrop.camera.maxBitrate, 40000, "adverse downgrade must never be delayed");
  const detailDrop = mediaArbiter.stabilizeMediaBudget(prev, jitter, { now: 2000, lastChangeAt: 1000, adverse: false, detailActive: true });
  assert.equal(detailDrop.camera.maxBitrate, 40000, "detail allocation drop must apply immediately");
  const startupPromo = mediaArbiter.stabilizeMediaBudget(mkBudget(24000), mkBudget(32000), { now: 2000, lastChangeAt: 1000, adverse: false });
  assert.equal(startupPromo.camera.maxBitrate, 32000, "promotion out of 24k startup floor must not be delayed");

  // Premium voice 64k <-> 96k hysteresis around 1.5 Mbps BWE boundary.
  const baseArgs = { basePlannedBps: 64000, smoothedSpeechLoss: 0, videoLoss: 0, localAudioHealthy: true, queuePressure: false, targetVideoTier: 3, videoCapBps: 700000 };
  assert.equal(mediaArbiter.selectPremiumVoiceBps({ ...baseArgs, bwe: 1500000, currentAudioBps: 64000 }), 96000);
  assert.equal(mediaArbiter.selectPremiumVoiceBps({ ...baseArgs, bwe: 1490000, currentAudioBps: 64000 }), 64000);
  assert.equal(mediaArbiter.selectPremiumVoiceBps({ ...baseArgs, bwe: 1400000, currentAudioBps: 96000 }), 96000, "hysteresis retains 96k above 1.35 Mbps");
  assert.equal(mediaArbiter.selectPremiumVoiceBps({ ...baseArgs, bwe: 1340000, currentAudioBps: 96000 }), 64000, "drops below 1.35 Mbps");
  assert.equal(mediaArbiter.selectPremiumVoiceBps({ ...baseArgs, bwe: 1450000, currentAudioBps: 96000, smoothedSpeechLoss: 0.01 }), 64000, "loss immediately exits 96k");
  // Non-adverse 1-tick geometry/FPS flip (15fps/scale5 <-> 8fps/scale4) must be held
  const modeState = { pendingKey: null, pendingTicks: 0 };
  const wide15 = { ...prev, camera: { ...prev.camera, maxBitrate: 40000, maxFramerate: 15, scaleResolutionDownBy: 5 } };
  const bound8 = { ...prev, camera: { ...prev.camera, maxBitrate: 96000, maxFramerate: 8, scaleResolutionDownBy: 4 } };
  const blip1 = mediaArbiter.stabilizeMediaBudget(wide15, bound8, { now: 20000, lastChangeAt: 5000, adverse: false, stabilityState: modeState });
  assert.equal(blip1.camera.maxFramerate, 15, "1-tick non-adverse geometry flip must be held by confirmation");
  assert.equal(blip1.camera.scaleResolutionDownBy, 5);
  // Returning to wide15 on next tick clears pending state
  const back = mediaArbiter.stabilizeMediaBudget(wide15, wide15, { now: 21000, lastChangeAt: 5000, adverse: false, stabilityState: modeState });
  assert.equal(back.camera.maxFramerate, 15);
  assert.equal(modeState.pendingTicks, 0);
  // Persistent 2-tick non-adverse geometry change after dwell is admitted
  mediaArbiter.stabilizeMediaBudget(wide15, bound8, { now: 22000, lastChangeAt: 5000, adverse: false, stabilityState: modeState });
  const admitted2 = mediaArbiter.stabilizeMediaBudget(wide15, bound8, { now: 23000, lastChangeAt: 5000, adverse: false, stabilityState: modeState });
  assert.equal(admitted2.camera.maxFramerate, 8, "2-tick persistent non-adverse geometry change after dwell must be admitted");
  // Adverse geometry downgrade bypasses immediately on tick 1
  const advGeo = mediaArbiter.stabilizeMediaBudget(wide15, bound8, { now: 6000, lastChangeAt: 5000, adverse: true, stabilityState: modeState });
  assert.equal(advGeo.camera.maxFramerate, 8, "adverse downgrade must bypass hysteresis immediately");

  // Audio-only recovery probe exits chicken-and-egg GCC stall on clean speech
  const probeBase = {
    quality: 0, target: 0, pathReady: true, localAudioHealthy: true, held: false,
    cpuLimited: false, hidden: false, screenOn: false,
    validBwe: true, bwe: 45000, probeFits: false, now: 10000, nextAt: 35000,
    probeFailures: 0, lastAudioOnlyAt: 5000, hadVideoOnPair: true,
  };
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe(probeBase), true, "clean audio-only stall must start bounded recovery probe after 3s dwell");
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({ ...probeBase, held: true }), false, "must not probe while AUDIO_ONLY_HOLD is active");
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({ ...probeBase, pathReady: false }), false, "must require pathReady");
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({ ...probeBase, probeFailures: 1, now: 20000, nextAt: 35000 }), false, "must respect backoff after failed probe");
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({ ...probeBase, hadVideoOnPair: false }), false, "never probes below voice budget without prior video on pair");
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({ ...probeBase, probeFailures: 1, probeFits: true, now: 36000, nextAt: 35000 }), true, "retries after backoff expires when probeFits");

  console.log("ok   arbiter: steady-state bitrate deadband and premium voice hysteresis");
}

// ---------------------------------------------------------------------------
// 7. Visibility return camera resume: returning from document.hidden=true must
//    immediately resume BASE_24K and request a keyframe even after the 1 s
//    stats loop set quality=0 while hidden, without forcing video onto a
//    speech-starved or broken link.
// ---------------------------------------------------------------------------
{
  const healthyVis = {
    hadCameraBeforeHidden: true,
    canSendCamera: true,
    hidden: false,
    tunnelHold: false,
    restarting: false,
    held: false,
    audioQueuePressure: false,
    audioLossPressure: false,
    audioOutboundLossPressure: false,
    aRemoteLoss: 0,
    bwe: 300000,
    voiceWireBps: 32000,
    routeAlive: true,
    cpuLimited: false,
  };
  assert.equal(
    mediaArbiter.shouldResumeCameraOnVisibility(healthyVis),
    true,
    "visibility return with prior active camera and healthy link must resume immediately"
  );
  // Startup unmeasured BWE (null / NaN) must still allow immediate resume.
  assert.equal(
    mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, bwe: null }),
    true,
    "unmeasured BWE on startup must not block visibility resume"
  );
  // Must NOT resume if camera was already audio-only (quality=0) before hiding.
  assert.equal(
    mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, hadCameraBeforeHidden: false }),
    false,
    "must not resume camera that was already inactive before hiding"
  );
  // Must NOT force video onto speech-starved, held, lossy, CPU-limited, or dead links.
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, held: true }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, audioLossPressure: true }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, audioQueuePressure: true }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, aRemoteLoss: 0.08 }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, bwe: 40000, voiceWireBps: 32000 }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, routeAlive: false }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, cpuLimited: true }), false);
  assert.equal(mediaArbiter.shouldResumeCameraOnVisibility({ ...healthyVis, canSendCamera: false }), false);

  // Verify computeCameraIntentBudget restores active=true at BASE_24K even when
  // currentQuality was overwritten to 0 while hidden.
  const resumed = mediaArbiter.computeCameraIntentBudget({
    paused: false,
    pauseFor: false,
    restore: true,
    currentQuality: 0,
    trackLive: true,
    cameraIntent: true,
  });
  assert.equal(resumed.on, true, "restore=true must re-enable camera even when currentQuality===0");
  assert.equal(resumed.camera.active, true);
  assert.equal(resumed.camera.maxBitrate, mediaArbiter.STARTUP_CAMERA_BPS);
  assert.equal(resumed.arbiterStatePatch?.mode, mediaArbiter.Mode.BASE);
  assert.equal(resumed.arbiterStatePatch?.reason, "resume-base");

  // Verify webrtc_session.js wires hiddenCameraResume, visibility resume decision,
  // and keyframe request on restore&&on.
  const wsSource = readFileSync(join(staticDir, "webrtc_session.js"), "utf8");
  assert.ok(wsSource.includes("shouldResumeCameraOnVisibility"), "webrtc_session must delegate visibility resume to mediaArbiter");
  assert.ok(wsSource.includes("hiddenCameraResume=quality!==0&&canSendCamera()"), "webrtc_session must record pre-hidden camera state");
  assert.ok(
    wsSource.includes('reason:"camera-resume"') && wsSource.includes("if(restore&&on){"),
    "webrtc_session must request a keyframe when restoring camera on visibility return"
  );

  console.log("ok   arbiter: visibility-return camera resume & keyframe recovery");
}

console.log("ALL SINGLE-OWNER MEDIA CONTROL TESTS PASSED");
