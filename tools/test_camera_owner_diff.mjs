#!/usr/bin/env node
// Differential & invariant test harness for Stage 1..3 of the single-owner
// camera decision refactor (buildCameraEvidence + decideCamera).
//
// Replays:
//   1. Unit-test decision fixtures across every priority stage (P0..P6)
//   2. Captured live GB70Q ticks from /tmp/gb70-*diag*.log (when present)
//
// Compares the legacy multi-layer decision sequence against decideCamera(),
// prints every divergence, and asserts zero unjustified divergences.

import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";

const {
  buildCameraEvidence,
  decideCamera,
  createTierProbeState,
  VIDEO_TIER_FLOOR_BPS,
} = mediaArbiter;

// ---------------------------------------------------------------------------
// Reference model of the legacy multi-layer reducer in webrtc_session.js
// (lines 4527..5005) for differential verification.
// ---------------------------------------------------------------------------
function legacyReduce(state, raw, context = {}) {
  const tierFloors = context.tierFloors || VIDEO_TIER_FLOOR_BPS;
  let target = raw.lowVideo ? 1 : (raw.tierFor ?? 0);
  let probing = false;
  let abortProbe = false;
  let thumbnail = false;

  const ev = buildCameraEvidence(raw);
  const basePicture = ev.holds.basePicture;
  const canonicalReturn = ev.holds.canonicalReturn;
  const voiceFirstPicture = ev.holds.voiceFirstPicture;
  const outboundLevel = ev.speech.outboundLevel;
  const retainLow = ev.holds.retainLow;
  const quality = ev.camera.quality;

  if (basePicture) target = 1;
  else if (canonicalReturn && target < 1) target = 1;
  else if (voiceFirstPicture && outboundLevel > 0) target = 0;
  else if (outboundLevel >= 2) target = retainLow ? 1 : Math.min(target, Math.max(0, ev.capacity.tierFor - 1));
  if (outboundLevel >= 4) target = Math.min(target, 1);
  if (outboundLevel >= 1 && quality !== null && !basePicture) target = Math.min(target, quality);
  if (outboundLevel >= 1 && quality === null && !basePicture) target = 0;

  target = Math.min(target, ev.camera.videoLossCap);

  const prevThermalStep = (!ev.device.hasEncodeTiming && !ev.device.cpuLimited)
    ? 0 : (state.thermalStep ?? ev.device.thermalStep);
  const guard = mediaArbiter.applyDeviceThermalAndVisibilityGuard({
    targetTier: target,
    videoCapBps: tierFloors[target] ?? 0,
    documentHidden: ev.device.hidden,
    cpuLimited: ev.device.cpuLimited,
    avgEncodeTimeMs: ev.device.avgEncodeTimeMs,
    prevThermalStep,
  });
  if (guard.reason === "thermal-throttling-guard") target = guard.tier;

  const sendLimited = ev.queue.sendQueuePressure && ev.queue.sendQueueCeiling !== null && target > ev.queue.sendQueueCeiling;
  if (sendLimited) target = ev.queue.sendQueueCeiling;

  if (ev.camera.rural) {
    target = 1;
    probing = false;
    thumbnail = false;
  } else if (!probing && !abortProbe) {
    const prior = state.previousDecision ?? null;
    if (ev.device.promotionBlock && quality !== null && target > quality) target = quality;
    if (quality === null || target < quality) {
      if (!sendLimited && guard.reason !== "thermal-throttling-guard" &&
          (target !== 0 || context.dipHold) && !basePicture && !retainLow &&
          !(ev.camera.lowVideo && ev.camera.flowingPicture) &&
          (prior === null || (quality !== null && prior >= quality))) {
        if (!context.releaseHeadroomOnDip) return { target, earlyReturn: "dip-hold", probing, thumbnail };
        target = quality;
      }
      if (prior !== null) target = Math.min(target, prior);
    }
    if (!basePicture && quality === 0 && target > 0 && !outboundLevel && !ev.device.promotionBlock && context.readiness) {
      if (context.readiness.wait) return { target, earlyReturn: context.readiness.wait === "report" ? "readiness-report-wait" : "readiness-wait", probing, thumbnail };
      target = 1;
    } else if (quality !== null && target > quality && context.tierReadySince) {
      target = context.tierRecovery
        ? quality
        : mediaArbiter.stableTier(quality, target, context.tierReadySince, context.now || 0, context.fastReadyAt || []);
    }
  }

  if (ev.path.activeConsentHold && target > 0) { target = 1; probing = false; thumbnail = false; }

  const admission = {
    ...(context.admissionExtra || {}),
    tier: target,
    paused: quality === 0,
    voiceStarved: ev.speech.voiceStarved,
    rawLoss: ev.speech.remoteLoss,
    handoverWindow: ev.path.handoverWindow,
    sustained: ev.speech.severeLossTicks > 1,
  };
  const decision = ev.camera.rural
    ? { mode: ev.camera.rural.mode, tier: 1, cap: ev.camera.rural.videoCapBps, fps: ev.camera.rural.videoFps, reason: "rural-slides" }
    : mediaArbiter.stepArbiter(state.arbiterState || null, { ...(context.signals || {}), admission });
  const managed = ev.scope.directMedia && !ev.scope.screenSender && quality !== null;
  const speechRecoveryBlocked = managed && decision.reason === "speech-recovery";
  if (managed) target = decision.tier;
  if (ev.speech.voiceStarved || speechRecoveryBlocked || (managed && decision.tier === 0 && admission.tier > 0)) {
    target = 0; probing = false; thumbnail = false;
  }
  if (ev.device.hidden) { target = 0; probing = false; thumbnail = false; }

  // Legacy bug: cameraArbiter.target was recorded BEFORE directionalRemoteCollapse!
  const legacyDiagTarget = target;
  if (ev.speech.directionalRemoteCollapse && target > 0) {
    target = 0; probing = false; thumbnail = false;
  }

  return { target, legacyDiagTarget, earlyReturn: null, probing, thumbnail };
}

// ---------------------------------------------------------------------------
// 1. Unit-test fixture matrix across all priority stages (P0..P6)
// ---------------------------------------------------------------------------
function baseRaw(overrides = {}) {
  return {
    directMedia: true,
    screenSender: false,
    screenOn: false,
    canSendCamera: true,
    quality: 1,
    qualityVideoCap: 24000,
    qualityVideoFps: 5,
    existingCamera: true,
    canonicalFlowing: true,
    cameraTrackOwned: true,
    videoLossCap: 4,
    vRemoteLoss: 0,
    lowVideo: false,
    flowingPicture: true,
    pair: "succeeded",
    dtls: "connected",
    ice: "connected",
    pairChanged: false,
    repairMatches: true,
    consentProved: false,
    validBwe: true,
    bwe: 250000,
    tierFor: 1,
    baseVoiceReserve: 100000,
    measuredWireBps: 98000,
    localHealthy: true,
    freshPlayout: true,
    jbMs: 40,
    concealedPct: 0.5,
    concealedTotalPct: 0.5,
    discarded: 0,
    receivePressure: false,
    receiveUncertain: false,
    inboundPacketInterval: { exact: true, received: 50, lost: 0, elapsed: 1000 },
    remoteLoss: 0,
    remoteSampleCount: 50,
    remoteEcho: false,
    elevatedRemoteReports: 0,
    severeLossTicks: 0,
    outboundLevel: 0,
    deliveryMeasured: true,
    deliveryRatio: 1.0,
    deliverySampleCount: 38,
    deliveryOk: true,
    lowDeliveryTicks: 0,
    sendQueue: { state: "normal", ceiling: null },
    queuePressure: false,
    hidden: false,
    cpuLimited: false,
    hasEncodeTiming: false,
    avgEncodeTimeMs: 0,
    thermalStep: 0,
    voiceStarved: false,
    directionalRemoteCollapse: false,
    remoteCollapse: false,
    existingBasePicture: false,
    canonicalReturn: false,
    voiceFirstPicture: false,
    retainLow: false,
    ...overrides,
  };
}

const fixtures = [
  {
    name: "healthy-tier-1",
    raw: baseRaw(),
    expectTarget: 1,
  },
  {
    name: "udp-5-180-benign-uplink-spike-34-of-38",
    raw: baseRaw({
      bwe: 258000,
      outboundLevel: 1,
      deliveryRatio: 34 / 38,
      deliverySampleCount: 38,
      deliveryOk: false,
      lowDeliveryTicks: 1,
      inboundPacketInterval: { exact: true, received: 46, lost: 3, elapsed: 1000 },
      receivePressure: true,
    }),
    expectTarget: 1,
    expectReason: "hold-non-congestive-loss",
  },
  {
    name: "udp-5-180-benign-rr-spike-10.9pct",
    raw: baseRaw({
      bwe: 240000,
      outboundLevel: 4,
      remoteLoss: 28 / 256,
      elevatedRemoteReports: 1,
      severeLossTicks: 1,
      deliveryRatio: 37 / 38,
      deliverySampleCount: 38,
      deliveryOk: true,
    }),
    expectTarget: 1,
    expectReason: "hold-non-congestive-loss",
  },
  {
    name: "real-congestion-tight-bwe-cuts-camera",
    raw: baseRaw({
      bwe: 120000,
      tierFor: 0,
      outboundLevel: 4,
      remoteLoss: 21 / 256,
      elevatedRemoteReports: 1,
      voiceFirstPicture: true,
    }),
    expectTarget: 0,
  },
  {
    name: "real-congestion-significant-14pct-rr-cuts-camera",
    raw: baseRaw({
      bwe: 250000,
      outboundLevel: 4,
      remoteLoss: 0.14,
      elevatedRemoteReports: 1,
      voiceFirstPicture: true,
    }),
    expectTarget: 0,
  },
  {
    name: "real-congestion-queue-pressure-cuts-camera",
    raw: baseRaw({
      bwe: 250000,
      outboundLevel: 2,
      queuePressure: true,
      jbMs: 360,
      voiceFirstPicture: true,
    }),
    expectTarget: 0,
  },
  {
    name: "real-congestion-send-queue-ceiling-0",
    raw: baseRaw({
      bwe: 500000,
      tierFor: 2,
      sendQueue: { state: "congested", ceiling: 0 },
    }),
    expectTarget: 0,
  },
  {
    name: "hard-override-voice-starved-beats-base-hold",
    raw: baseRaw({
      bwe: 250000,
      tierFor: 2,
      existingBasePicture: true,
      voiceStarved: true,
    }),
    expectTarget: 0,
    expectReason: "speech-starved",
  },
  {
    name: "hard-override-directional-remote-collapse-beats-base-hold",
    raw: baseRaw({
      bwe: 350000,
      tierFor: 2,
      existingBasePicture: true,
      directionalRemoteCollapse: true,
    }),
    expectTarget: 0,
    expectReason: "directional-remote-collapse",
    justifiedDiagDivergence: "legacy cameraArbiter.target lagged behind post-arbiter line 5005 cut",
  },
  {
    name: "hard-override-hidden-tab-cuts-camera",
    raw: baseRaw({
      bwe: 800000,
      tierFor: 3,
      hidden: true,
    }),
    expectTarget: 0,
  },
  {
    name: "video-loss-cap-0-cuts-camera",
    raw: baseRaw({
      bwe: 600000,
      tierFor: 2,
      videoLossCap: 0,
    }),
    expectTarget: 0,
  },
  {
    name: "thermal-throttling-guard-steps-down",
    raw: baseRaw({
      bwe: 1500000,
      tierFor: 3,
      quality: 3,
      cpuLimited: true,
      hasEncodeTiming: true,
      avgEncodeTimeMs: 45,
      thermalStep: 0,
    }),
    state: { previousDecision: 3, thermalStep: 0 },
    expectTarget: 2,
  },
  {
    name: "single-sample-dip-hold-waits-before-dropping",
    raw: baseRaw({
      bwe: 132000,
      tierFor: 0,
      quality: 2,
    }),
    state: { previousDecision: 2 },
    context: { dipHold: true, releaseHeadroomOnDip: false },
    expectEarlyReturn: "dip-hold",
  },
  {
    name: "rural-extreme-mode-forces-tier-1-slides",
    raw: baseRaw({
      bwe: 48000,
      tierFor: 0,
      rural: { mode: "RURAL_SLIDES", videoCapBps: 10000, videoFps: 1 },
    }),
    expectTarget: 1,
    expectReason: "slide-mode",
  },
  {
    name: "paused-camera-readiness-wait",
    raw: baseRaw({
      quality: 0,
      existingCamera: false,
      canonicalFlowing: false,
      tierFor: 1,
    }),
    state: { previousDecision: 0 },
    context: { readiness: { wait: "readiness" } },
    expectEarlyReturn: "readiness-wait",
  },
];

let fixtureDivergences = 0;
let justifiedDivergences = 0;

for (const fx of fixtures) {
  const st = fx.state || { previousDecision: fx.raw.quality ?? null };
  const ctx = {
    now: 10000,
    signals: {
      routeAlive: true,
      inProgress: false,
      localAudioHealthy: fx.raw.localHealthy !== false,
      smoothedSpeechLoss: fx.raw.remoteLoss || 0,
      uplinkDeliveryRatio: fx.raw.deliveryRatio ?? 1,
      bwe: fx.raw.bwe ?? 250000,
    },
    ...(fx.context || {}),
  };

  const ev = buildCameraEvidence(fx.raw);
  const res = decideCamera(st, ev, ctx);
  const leg = legacyReduce(st, fx.raw, ctx);

  assert.equal(res.earlyReturn, leg.earlyReturn, `[${fx.name}] earlyReturn mismatch`);
  if (fx.expectEarlyReturn) {
    assert.equal(res.earlyReturn, fx.expectEarlyReturn, `[${fx.name}] expected earlyReturn`);
    continue;
  }

  assert.equal(res.target, leg.target, `[${fx.name}] target mismatch: new=${res.target} legacy=${leg.target}`);
  if (fx.expectTarget !== undefined) {
    assert.equal(res.target, fx.expectTarget, `[${fx.name}] expected target ${fx.expectTarget}`);
  }
  if (fx.expectReason !== undefined) {
    assert.equal(res.reason, fx.expectReason, `[${fx.name}] expected reason ${fx.expectReason}, got ${res.reason}`);
  }
  if (res.arbiterDiag && res.arbiterDiag.target !== leg.legacyDiagTarget) {
    if (fx.justifiedDiagDivergence) {
      justifiedDivergences++;
    } else {
      fixtureDivergences++;
      console.error(`UNJUSTIFIED DIAG DIVERGENCE in ${fx.name}: new=${res.arbiterDiag.target} legacy=${leg.legacyDiagTarget}`);
    }
  }
}

assert.equal(fixtureDivergences, 0, "Zero unjustified fixture divergences allowed");
console.log(`ok   Unit fixture differential matrix: ${fixtures.length}/${fixtures.length} matched (justified diag improvements: ${justifiedDivergences})`);

// ---------------------------------------------------------------------------
// 2. Probe lifecycle ownership inside decideCamera (uses stepTierProbeSchedule)
// ---------------------------------------------------------------------------
{
  // Probe failure records congestion snapshot & doubles backoff via stepTierProbeSchedule
  const probeState = {
    previousDecision: 0,
    tierProbe: {
      ...createTierProbeState(),
      until: 9000, // expired at now=10000
      maxRttMs: 420,
    },
  };
  const ev = buildCameraEvidence(baseRaw({
    quality: 0,
    existingCamera: false,
    canonicalFlowing: false,
    bwe: 60000,
    tierFor: 0,
    outboundLevel: 2,
    rttMs: 380,
  }));
  const res = decideCamera(probeState, ev, {
    now: 10000,
    probe: {
      probeTransportAlive: true,
      currentVideoCapBps: 24000,
      probeLocalAudioOk: false,
      cleanReports: 0,
      selectedPairId: "p1",
    },
  });
  assert.equal(res.target, 0);
  assert.equal(res.abortProbe, true);
  assert.equal(res.probeFailedDelta, 1);
  assert.equal(res.nextState.tierProbe.failures, 1);
  assert.equal(res.nextState.tierProbe.backoffMs, 60000);
  assert.equal(res.nextState.tierProbe.failRttMs, 420);
  console.log("ok   decideCamera probe-failed delegates cleanly to stepTierProbeSchedule");

  // Recovery probe succeeds before tier-1 graduation (target===0, probeFits, pathReady):
  // must stay at target=1 with probing=true and avoid 30s lockout (graduated: false -> nextAt === now).
  const recState = {
    previousDecision: 0,
    tierProbe: {
      ...createTierProbeState(),
      until: 29000, // expired at now=30000
      recovery: true,
    },
  };
  const recEv = buildCameraEvidence(baseRaw({
    quality: 0,
    existingCamera: false,
    canonicalFlowing: false,
    bwe: 95000,
    tierFor: 0,
    probeFits: true,
    pathReady: true,
    outboundLevel: 0,
    videoLossCap: 4,
    rttMs: 80,
  }));
  const recRes = decideCamera(recState, recEv, {
    now: 30000,
    signals: {
      routeAlive: true,
      inProgress: false,
      localAudioHealthy: true,
      smoothedSpeechLoss: 0,
      uplinkDeliveryRatio: 1,
      bwe: 95000,
    },
    probe: {
      probeTransportAlive: true,
      currentVideoCapBps: 24000,
      probeLocalAudioOk: true,
      cleanReports: 3,
      selectedPairId: "p1",
    },
  });
  assert.equal(recRes.target, 1, "succeeded recovery probe in probeFits must stay on tier 1");
  assert.equal(recRes.probing, true, "succeeded recovery probe before tier-1 graduation continues probing");
  assert.equal(recRes.abortProbe, false);
  assert.equal(recRes.nextState.tierProbe.nextAt, 30000, "non-graduated recovery probe must not arm 30s lockout");
  assert.equal(recRes.nextState.tierProbe.recovery, false);
  assert.equal(recRes.nextState.tierProbe.failures, 0);

  // Regular graduated probe-succeeded (target>=1) arms normal 30s backoff.
  const gradEv = buildCameraEvidence(baseRaw({
    quality: 0,
    existingCamera: false,
    canonicalFlowing: false,
    bwe: 180000,
    tierFor: 1,
    probeFits: true,
    pathReady: true,
    outboundLevel: 0,
    videoLossCap: 4,
    rttMs: 50,
  }));
  const gradRes = decideCamera(recState, gradEv, {
    now: 30000,
    signals: {
      routeAlive: true,
      inProgress: false,
      localAudioHealthy: true,
      smoothedSpeechLoss: 0,
      uplinkDeliveryRatio: 1,
      bwe: 180000,
    },
    probe: {
      probeTransportAlive: true,
      currentVideoCapBps: 24000,
      probeLocalAudioOk: true,
      cleanReports: 3,
      selectedPairId: "p1",
    },
  });
  assert.equal(gradRes.target, 1);
  assert.equal(gradRes.probing, false);
  assert.equal(gradRes.nextState.tierProbe.nextAt, 60000, "graduated probe-succeeded arms 30s backoff");
  console.log("ok   decideCamera P3 recovery probe-succeeded before tier-1 graduation (dab2cea2 semantics)");

  // Recovery probe climbing cleanly from 50k -> 72k (below 80k & probeFits=false, 0 loss/queue)
  // continues probing smoothly instead of false-failing into a 30s lockout.
  const rampState = {
    previousDecision: 0,
    tierProbe: {
      ...createTierProbeState(),
      until: 29000,
      recovery: true,
      startBwe: 50000,
    },
  };
  const rampEv = buildCameraEvidence(baseRaw({
    quality: 0,
    existingCamera: false,
    canonicalFlowing: false,
    bwe: 72000,
    tierFor: 0,
    probeFits: false,
    pathReady: true,
    outboundLevel: 0,
    videoLossCap: 4,
    rttMs: 45,
  }));
  const rampRes = decideCamera(rampState, rampEv, {
    now: 30000,
    signals: { routeAlive: true, inProgress: false, localAudioHealthy: true, smoothedSpeechLoss: 0, uplinkDeliveryRatio: 1, bwe: 72000 },
    probe: { probeTransportAlive: true, currentVideoCapBps: 24000, probeLocalAudioOk: true, cleanReports: 3, selectedPairId: "p1" },
  });
  assert.equal(rampRes.target, 1, "cleanly ramping recovery probe must not drop camera");
  assert.equal(rampRes.probing, true);
  assert.equal(rampRes.abortProbe, false);
  assert.equal(rampRes.nextState.tierProbe.recovery, true);
  assert.equal(rampRes.nextState.tierProbe.nextAt, 30000);

  // Stalled recovery probe (50k -> 54k) still fails closed to protect voice.
  const stallEv = buildCameraEvidence(baseRaw({
    quality: 0,
    existingCamera: false,
    canonicalFlowing: false,
    bwe: 54000,
    tierFor: 0,
    probeFits: false,
    pathReady: true,
    outboundLevel: 0,
    videoLossCap: 4,
    rttMs: 120,
  }));
  const stallRes = decideCamera(rampState, stallEv, {
    now: 30000,
    signals: { routeAlive: true, inProgress: false, localAudioHealthy: true, smoothedSpeechLoss: 0, uplinkDeliveryRatio: 1, bwe: 54000 },
    probe: { probeTransportAlive: true, currentVideoCapBps: 24000, probeLocalAudioOk: true, cleanReports: 3, selectedPairId: "p1" },
  });
  assert.equal(stallRes.target, 0, "stalled recovery probe must fail closed");
  assert.equal(stallRes.abortProbe, true);
  assert.equal(stallRes.probeFailedDelta, 1);
  console.log("ok   decideCamera P3 recovery probe physical GCC progress vs stall fail-closed");
}

// ---------------------------------------------------------------------------
// 3. Replay captured live logs (/tmp/gb70-*diag*.log) through legacy vs new
// ---------------------------------------------------------------------------
let logTicks = 0;
let logFiles = 0;
let logDivergences = 0;
const tmpDir = "/tmp";
if (existsSync(tmpDir)) {
  const diagFiles = readdirSync(tmpDir)
    .filter((f) => /^gb70-.*diag.*.log$/.test(f))
    .sort();
  for (const file of diagFiles) {
    const content = readFileSync(join(tmpDir, file), "utf8");
    const lines = content.split("\n");
    let matchedInFile = 0;
    let prevDecision = null;
    let arbiterState = null;
    for (const line of lines) {
      const idx = line.indexOf("GB70Q ");
      if (idx === -1) continue;
      let rec;
      try {
        rec = JSON.parse(line.slice(idx + 6));
      } catch {
        continue;
      }
      if (rec.why !== "decision") continue;
      matchedInFile++;
      logTicks++;

      const bwe = Number.isFinite(rec.bwe) ? rec.bwe : 0;
      const reserve = Number.isFinite(rec.reserve) ? rec.reserve : 100000;
      const tierFor = bwe >= 1500000 ? 4 : bwe >= 700000 ? 3 : bwe >= 300000 ? 2 : bwe >= 100000 ? 1 : 0;
      const raw = baseRaw({
        quality: rec.q ?? null,
        existingCamera: rec.q !== null && rec.q > 0,
        canonicalFlowing: rec.q !== null && rec.q > 0,
        cameraTrackOwned: rec.q !== null,
        validBwe: bwe > 0,
        bwe,
        tierFor,
        baseVoiceReserve: reserve,
        measuredWireBps: Number.isFinite(rec.wire) ? rec.wire : reserve,
        remoteLoss: Number.isFinite(rec.loss) ? rec.loss : 0,
        vRemoteLoss: Number.isFinite(rec.vloss) ? rec.vloss : 0,
        outboundLevel: rec.ol || 0,
        queuePressure: Boolean(rec.qp),
        receivePressure: Boolean(rec.lp),
        localHealthy: !rec.qp && !rec.lp,
        rural: rec.rural ? { mode: "RURAL_SLIDES", videoCapBps: 10000, videoFps: 1 } : null,
        promotionBlock: rec.pb ?? null,
        existingBasePicture: rec.reason === "base-picture",
        voiceFirstPicture: rec.ol > 0 && rec.tgt === 0,
      });
      const st = { previousDecision: prevDecision, arbiterState, thermalStep: 0 };
      const ctx = {
        now: rec.t || 0,
        signals: {
          routeAlive: true,
          inProgress: false,
          localAudioHealthy: !rec.qp && !rec.lp,
          smoothedSpeechLoss: Number.isFinite(rec.ewma) ? rec.ewma : (rec.loss || 0),
          uplinkDeliveryRatio: 1,
          bwe,
        },
      };
      const ev = buildCameraEvidence(raw);
      const res = decideCamera(st, ev, ctx);
      const leg = legacyReduce(st, raw, ctx);
      if (res.earlyReturn !== leg.earlyReturn || (!res.earlyReturn && res.target !== leg.target)) {
        logDivergences++;
        console.error(`LOG DIVERGENCE in ${file} t=${rec.t}: new=(${res.target},${res.earlyReturn}) leg=(${leg.target},${leg.earlyReturn})`);
      }
      prevDecision = res.nextState.previousDecision;
      arbiterState = res.nextState.arbiterState;
    }
    if (matchedInFile > 0) logFiles++;
  }
}

assert.equal(logDivergences, 0, "Zero unjustified divergences on captured live logs");
console.log(`ok   Captured live log replay: ${logTicks} decision ticks across ${logFiles} GB70 diag logs, 0 divergences`);

// ---------------------------------------------------------------------------
// 4. Canonical helper invariants (Stage 3 consolidation)
// ---------------------------------------------------------------------------
{
  const okRecv = mediaArbiter.evaluateModerateReceiveLoss({
    receivePressure: true,
    inboundPacketInterval: { exact: true, received: 46, lost: 4, elapsed: 1000 },
    freshPlayout: true,
    queuePressure: false,
    jbMs: 80,
    concealedPct: 1,
    concealedTotalPct: 1,
  });
  assert.equal(okRecv.exact, true);
  assert.equal(okRecv.sampleCount, 50);
  assert.equal(okRecv.lossRatio, 0.08);
  assert.equal(okRecv.moderateOk, true);

  const highRecv = mediaArbiter.evaluateModerateReceiveLoss({
    receivePressure: true,
    inboundPacketInterval: { exact: true, received: 45, lost: 5, elapsed: 1000 },
    freshPlayout: true,
    queuePressure: false,
    jbMs: 80,
    concealedPct: 1,
    concealedTotalPct: 1,
  });
  assert.equal(highRecv.moderateOk, false);

  const spike = mediaArbiter.evaluateRemoteSpeechSpike({
    sending24kCamera: true,
    arbiterActive24k: true,
    audioSenderMatches: true,
    outboundLevel: 4,
    remoteFresh: true,
    remoteEcho: false,
    remoteLoss: 0.09,
    ewmaRemoteSpeechLoss: 0.05,
    severeLossTicks: 1,
    videoLoss: 0,
    deliverySource: "publisher",
    deliveryRatio: 0.97,
    publisherDelivered: true,
    publisherCoversRoute: true,
    hasPublisherMotion: true,
  });
  assert.equal(spike.proved, true);
  assert.equal(spike.arbiterSingle, true);

  const ev = buildCameraEvidence(baseRaw({ quality: 1, bwe: 120000, tierFor: 1 }));
  const dec = decideCamera({ previousDecision: 1 }, ev, { now: 10000 });
  const fin = mediaArbiter.finalizeCameraDecisionWithCadence(dec, { payloadBps: 0 }, { constrainedHold: true, managed: true });
  assert.equal(fin.target, 0);
  assert.equal(fin.action, "drop");
  assert.equal(fin.reason, "wire-reserve");
  assert.equal(fin.arbiterDiag.target, 0);
  console.log("ok   Stage 3 helpers: evaluateModerateReceiveLoss, evaluateRemoteSpeechSpike, finalizeCameraDecisionWithCadence");
}

console.log("ALL CAMERA OWNER DIFFERENTIAL TESTS PASSED");
