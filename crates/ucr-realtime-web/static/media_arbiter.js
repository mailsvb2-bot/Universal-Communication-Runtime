// Inputs are immutable snapshots. All clocks are milliseconds on the sampler clock.
export const Mode = Object.freeze({
  LOCKED: "AUDIO_ONLY_LOCKED", HOLD: "AUDIO_ONLY_HOLD",
  TUNNEL_HOLD: "TUNNEL_HOLD", RURAL_SLIDE_05FPS: "RURAL_SLIDE_05FPS",
  SLIDE: "SLIDE_1FPS", BASE: "BASE_24K", HD: "ADAPTIVE_HD",
});

export function evaluateExtremeCondition({
  callActive = true, routeAlive = true, silenceDurationMs = 0, bwe = null,
  localAudioHealthy = true, smoothedSpeechLoss = 0,
}) {
  if (!callActive) return {mode: "IDLE", probeIntervalMs: null, videoCapBps: 0, videoFps: 0};
  if (!routeAlive || silenceDurationMs >= 2500) {
    return {mode: Mode.TUNNEL_HOLD, probeIntervalMs: silenceDurationMs > 20000 ? 6000 : 2500,
      comfortNoise: true, videoCapBps: 0, videoFps: 0};
  }
  if (localAudioHealthy && Number.isFinite(smoothedSpeechLoss) && smoothedSpeechLoss >= 0 &&
      smoothedSpeechLoss < 0.12 && Number.isFinite(bwe) && bwe >= 28000 && bwe < 60000) {
    return {mode: Mode.RURAL_SLIDE_05FPS, probeIntervalMs: null, comfortNoise: false,
      videoCapBps: 10000, videoFps: 0.5, preferredPtime: 60};
  }
  return null;
}

const THERMAL_CAPS = [0, 24000, 300000, 700000, 1500000];
export function applyDeviceThermalAndVisibilityGuard({
  targetTier, videoCapBps, documentHidden = false, cpuLimited = false,
  avgEncodeTimeMs = 0, prevThermalStep = 0,
}) {
  if (documentHidden) return {tier: 0, videoCapBps: 0, thermalStep: prevThermalStep,
    reason: "pocket-hidden-audio-only"};
  let thermalStep = prevThermalStep;
  if (cpuLimited || avgEncodeTimeMs > 26) thermalStep = Math.min(3, thermalStep + 1);
  else if (avgEncodeTimeMs > 0 && avgEncodeTimeMs < 14) thermalStep = Math.max(0, thermalStep - 1);
  if (!thermalStep || targetTier <= 1) return {tier: targetTier, videoCapBps, thermalStep, reason: null};
  const tier = Math.max(1, targetTier - thermalStep);
  return {tier, videoCapBps: Math.min(videoCapBps, THERMAL_CAPS[tier]), thermalStep,
    reason: "thermal-throttling-guard"};
}

const PTIMES_MS = [20, 40, 60];
export const VOICE_HEADER_BYTES = 48;

export function computeVoiceWireBps(opusBps, overheadBytes, ptimeMs) {
  return opusBps + ((overheadBytes + VOICE_HEADER_BYTES) * 8000) / ptimeMs;
}

export const BASE_CAMERA_FRAMING_BPS = 4000;
export const WIRE_ADMIT_SHARE = 0.80;
export const WIRE_HOLD_SHARE = 0.85;
export const WIRE_HEALTHY_HOLD_SHARE = 0.88;

// One accounting owner for admission, cadence, and optional detail. BWE is
// an estimate; wire fit is a budget proof, not a delivery/latency guarantee.
// A missing measurement never creates positive headroom.
export function evaluateMediaWireBudget({bwe, share, voiceReserveBps, videoPayloadBps,
    framingBps, repairReserveBps}) {
  const valid = value => Number.isFinite(value) && value >= 0;
  const costsValid = [voiceReserveBps, videoPayloadBps, framingBps, repairReserveBps].every(valid);
  const requiredWireBps = costsValid ? voiceReserveBps + videoPayloadBps + framingBps + repairReserveBps : Infinity;
  const estimateValid = Number.isFinite(bwe) && bwe > 0 && Number.isFinite(share) && share > 0 && share <= 1;
  const availableWireBps = estimateValid && costsValid ? bwe * share : 0;
  return {ok: estimateValid && costsValid && availableWireBps >= requiredWireBps,
    requiredWireBps, availableWireBps, headroomBps: estimateValid && costsValid ? availableWireBps - requiredWireBps : null};
}

// Nominal tier and composition planning use the same accounting owner.
// These are payload estimates, not permission to send: camera admission,
// framing and repair remain subject to the stricter downstream ledger.
export const AUDIO_TIER_BPS = Object.freeze([24000, 40000, 48000, 56000, 64000]);
export const VIDEO_TIER_FLOOR_BPS = Object.freeze([0, 100000, 300000, 700000, 1500000]);

export function estimateVisualPayloadRoom(bwe, voiceReserveBps) {
  const budget = evaluateMediaWireBudget({bwe, share: WIRE_HOLD_SHARE, voiceReserveBps,
    videoPayloadBps: 0, framingBps: 0, repairReserveBps: 0});
  return Number.isFinite(budget.headroomBps) ? Math.max(0, Math.floor(budget.headroomBps / 1000) * 1000) : 0;
}

export function estimateNominalVideoRoom(bwe, audioBps, overheadBytes, ptimeMs, measured = 0) {
  const overhead = Number.isFinite(overheadBytes) ? overheadBytes : 160;
  const ptime = PTIMES_MS.includes(ptimeMs) ? ptimeMs : 20;
  const reserve = Math.max(computeVoiceWireBps(audioBps, overhead, ptime), Number.isFinite(measured) ? measured : 0);
  return estimateVisualPayloadRoom(bwe, reserve);
}

export function estimateNativeTier(bwe, overheadBytes, ptimeMs, measured = 0) {
  if (!Number.isFinite(bwe) || bwe < 0) return null;
  for (let tier = VIDEO_TIER_FLOOR_BPS.length - 1; tier > 0; tier--) {
    if (estimateNominalVideoRoom(bwe, AUDIO_TIER_BPS[tier], overheadBytes, ptimeMs, measured) >= VIDEO_TIER_FLOOR_BPS[tier]) return tier;
  }
  return 0;
}

// The cadence planner spends the existing fixed 4k allowance plus the
// estimated per-frame packet overhead. Its 5 fps fallback is an already
// admitted base-camera policy, NOT proof that the stricter cadence share
// fits; the final ledger reports that distinction explicitly.
export function createCameraWireBudget({bwe, voiceReserveBps, overheadPerFrameBps}) {
  const fixed = BASE_CAMERA_FRAMING_BPS;
  const valid = Number.isFinite(overheadPerFrameBps) && overheadPerFrameBps > 0;
  const fit = (share, payloadBps, fps) => evaluateMediaWireBudget({bwe, share, voiceReserveBps,
    videoPayloadBps: payloadBps, framingBps: valid && Number.isFinite(fps) && fps >= 0 ? overheadPerFrameBps * fps : Infinity,
    repairReserveBps: fixed});
  const maxFps = (share, ceiling = 8, payloadBps = 24000) => {
    const budget = fit(share, payloadBps, 0);
    if (!valid || !Number.isFinite(budget.headroomBps) || !Number.isFinite(ceiling)) return 5;
    return Math.max(5, Math.min(ceiling, Math.floor(budget.headroomBps / overheadPerFrameBps)));
  };
  const payloadRoom = (share, fps) => {
    const budget = fit(share, 0, fps);
    return Number.isFinite(budget.headroomBps) ? Math.floor(budget.headroomBps / 8000) * 8000 : 0;
  };
  const ledger = (share, payloadBps, fps) => {
    const result = fit(share, payloadBps, fps);
    return {share, fits: result.ok, voiceBps: Number.isFinite(voiceReserveBps) ? voiceReserveBps : null,
      payloadBps, framingBps: valid && Number.isFinite(fps) ? overheadPerFrameBps * fps : null,
      repairReserveBps: fixed, availableBps: result.availableWireBps,
      requiredBps: Number.isFinite(result.requiredWireBps) ? result.requiredWireBps : null,
      headroomBps: result.headroomBps};
  };
  return Object.freeze({maxFps, payloadRoom, ledger});
}

// Price the final camera geometry, including legacy slide/degraded modes,
// on the same ledger as the provisional visual plan. This is classification,
// not a new admission/retention authority: the existing R16 fallback
// may remain deliberately degraded, but cannot be reported as a paid
// continuity candidate. A budget estimate never certifies actual delivery.
export function priceFinalCameraPlan({budget, payloadBps, fps, share, active,
    compositionKnown = true, voiceMeasured = true, rttMs = null}) {
  if (active !== true) return {classification: "inactive", wire: null, recovery: null};
  if (!compositionKnown) return {classification: "composition-unobserved", wire: null, recovery: null};
  if (!Number.isFinite(payloadBps) || payloadBps <= 0 || !Number.isFinite(fps) || fps <= 0 ||
      !Number.isFinite(share) || share <= 0 || share > 1)
    return {classification: "unknown-budget", wire: null, recovery: null};
  const wire = budget.ledger(share, payloadBps, fps);
  const localRouteRttMs = Number.isFinite(rttMs) && rttMs >= 0 ? rttMs : null;
  const recovery = fps < 5 ? null : {frameIntervalMs: 1000 / fps, localRouteRttMs,
    framePlusRttEstimateMs: localRouteRttMs === null ? null : 1000 / fps + localRouteRttMs};
  const classification = !voiceMeasured || !Number.isFinite(wire.headroomBps) ? "unknown-budget" :
    (fps < 5 ? "degraded-" : "continuity-candidate-") + (wire.fits ? "budgeted" : "unfit");
  return {classification, wire, recovery};
}

// Retain a smaller version of a currently owned base camera only when
// the full framing/repair ledger pays for it. The caller supplies the
// existing owner's eligibility; this is a budget plan, not admission.
export function planConstrainedCamera(budget, upperPayload = 24000, returning = false, returnCadenceCeiling = 5) {
  const minimumFps = 5, share = returning ? WIRE_ADMIT_SHARE : WIRE_HOLD_SHARE;
  if (!Number.isFinite(upperPayload) || upperPayload < 8000) return null;
  const room = budget.payloadRoom(share, minimumFps);
  const payloadBps = Math.min(24000, Math.floor(upperPayload / 8000) * 8000, room);
  if (!Number.isFinite(payloadBps) || payloadBps < 8000) return null;
  // Only a proved return can reuse a previously achieved cadence. Preserve
  // the admitted payload first; any extra frame overhead must independently
  // fit the same strict ledger. Ordinary wire holds/returns stay at five.
  const ceiling = returning && Number.isFinite(returnCadenceCeiling)
    ? Math.max(minimumFps, Math.min(10, Math.floor(returnCadenceCeiling))) : minimumFps;
  const fps = budget.maxFps(share, ceiling, payloadBps);
  const wire = budget.ledger(share, payloadBps, fps);
  return wire.fits ? {payloadBps, fps, wire} : null;
}

// Single budget contract: admitting a stopped camera needs more headroom
// than retaining an active one, with all wire costs accounted for.
export function evaluateBaseCameraWire({
  bwe, voiceReserveBps, cameraBps = 24000,
  framingBps = BASE_CAMERA_FRAMING_BPS, active = false, speechHealthy = false,
}) {
  const share = active ? (speechHealthy ? WIRE_HEALTHY_HOLD_SHARE : WIRE_HOLD_SHARE) : WIRE_ADMIT_SHARE;
  const {ok, requiredWireBps, availableWireBps} = evaluateMediaWireBudget({bwe, share,
    voiceReserveBps, videoPayloadBps: cameraBps, framingBps, repairReserveBps: 0});
  return {ok, share, requiredWireBps, availableWireBps};
}

// Physical transport and decision context are independent facts. A clock
// gap is not a failed route; neither is a camera preference a route signal.
// Only a currently verified physical path can anchor continuity. The
// caller supplies the existing bounded consent proof, not a new allowance.
export function evaluateCameraObservationContext({pair, dtls, ice, pairChanged, repairMatches,
    consentProved, direct, screen, estimateValid, hidden, intent, cpuLimited,
    qualityProbing, smallPicture, audioSenderMatches, decisionGap}) {
  const physicalConnected = !pairChanged && repairMatches && dtls === "connected" &&
    (ice === "connected" || ice === "completed");
  const pairOk = pair === "succeeded" || consentProved;
  const reasons = [];
  if (!direct) reasons.push("notDirectMedia");
  if (screen) reasons.push("screenSender");
  if (decisionGap) reasons.push("decisionGap");
  if (hidden) reasons.push("documentHidden");
  if (qualityProbing) reasons.push("qualityProbing");
  if (smallPicture) reasons.push("smallPicture");
  if (!intent) reasons.push("cameraIntentOff");
  if (cpuLimited) reasons.push("videoCpuLimited");
  if (!audioSenderMatches) reasons.push("audioSenderChanged");
  const contextConnected = physicalConnected && direct && !screen && estimateValid && !hidden &&
    intent && !cpuLimited && !qualityProbing && !smallPicture && audioSenderMatches;
  const liveRoute = contextConnected && !decisionGap;
  const transportOk = liveRoute && pairOk;
  const veto = transportOk ? null : !physicalConnected || !pairOk ? "route-owner" :
    !estimateValid ? "estimate" : "decision-context";
  const absenceOnly = reasons.length > 0 && reasons.every(reason =>
    ["decisionGap", "documentHidden", "qualityProbing", "smallPicture"].includes(reason));
  return Object.freeze({physicalConnected, pairOk, contextConnected, liveRoute, transportOk,
    verifiedRoute: contextConnected && pair === "succeeded", veto, reasons: Object.freeze(reasons),
    absenceOnly, decisionGapOnly: veto === "decision-context" && reasons.length === 1 && reasons[0] === "decisionGap"});
}

// The SFU delivery observation is independent of route readiness and the
// camera decision clock. A route change makes old measurements ineligible;
// a mere decision-clock gap does not. Keep source identity and distinguish
// missing data from a measured deficit; never infer subscriber playout from
// publisher ingress. All consumers use the same validated packet interval.
export function readPublisherDelivery({now, routeSince = null, publisherMotion,
    motionIngress, fastIngress, fallback, partial, routeMatches = true}) {
  const valid = sample => routeMatches && !!sample && Number.isFinite(now) &&
    Number.isFinite(sample.at) && sample.at <= now && now - sample.at <= 450 &&
    (routeSince === null || Number.isFinite(routeSince) && Number.isFinite(sample.since) &&
      sample.since >= routeSince) &&
    (!Number.isFinite(sample.since) || sample.since <= sample.at) &&
    Number.isInteger(sample.sent) && sample.sent >= 8 &&
    Number.isInteger(sample.received) && sample.received >= 0 && sample.received <= sample.sent + 1;
  const candidates = [["publisher", publisherMotion], ["motion", motionIngress], ["fast", fastIngress]];
  const primary = candidates.find(([, value]) => valid(value)) ?? null;
  const [source, sample] = primary ?? (valid(fallback) ? ["fallback", fallback] : ["missing", null]);
  const publisherCurrent = valid(publisherMotion) && publisherMotion.sent >= 12 &&
    publisherMotion.received <= publisherMotion.sent && publisherMotion.received / publisherMotion.sent >= 0.92;
  // A fresh aggregate can straddle the verified route boundary without
  // measuring current-route delivery. Never promote it to a valid sample.
  // Only a bounded, clean post-boundary partial can classify that gap as
  // continuous; callers may spend existing one-shot retention, not admission.
  const observations = [publisherMotion, motionIngress, fastIngress, fallback].filter(Boolean);
  const bounded = value => Number.isFinite(value?.since) && Number.isFinite(value.at) &&
    value.since < value.at && value.at <= now && now - value.at <= 450 &&
    Number.isInteger(value.sent) && value.sent >= 8 &&
    Number.isInteger(value.received) && value.received <= value.sent && value.received / value.sent >= 0.92;
  const overlaps = value => bounded(value) && value.since < routeSince && value.at >= routeSince &&
    value.at - value.since >= 400 && value.at - value.since <= 1500;
  const transitionGap = routeMatches && Number.isFinite(routeSince) && !sample &&
    observations.some(overlaps) && observations.every(value => Number.isFinite(value.at) &&
      (value.at < routeSince || overlaps(value))) && bounded(partial) && partial.since >= routeSince &&
    partial.at - partial.since >= 150 && partial.at - partial.since <= 450;
  return Object.freeze({source, sample, measured: !!sample, transitionGap: !!transitionGap,
    ratio: sample ? sample.received / sample.sent : null,
    primaryRatio: primary ? Math.min(1, primary[1].received / primary[1].sent) : null,
    publisherCurrent, losslessPublisher: publisherCurrent && publisherMotion.received === publisherMotion.sent,
    valid});
}

// Validate exact RR identity and clock once: the write describes publisher
// report provenance, NOT proof of remote playout. A mixed suffix only
// anchors a later disjoint publisher window; it never upgrades readiness.
export function readPublisherReport({receipt, now, routeSince = 0, remoteLoss, fresh, echo, routeMatches = true}) {
  const rrWrite = receipt?.merge, mixed = receipt?.mixed;
  const sameEpoch = row => typeof row?.publisherGeneration === "bigint" && typeof row.publisherEpoch === "bigint" &&
    row.publisherGeneration === receipt?.publisherGeneration && row.publisherEpoch === receipt?.publisherEpoch;
  const currentClock = row => Number.isFinite(row?.observedAt) && row.observedAt >= routeSince &&
    row.observedAt <= now && now - row.observedAt <= 1500;
  const exact = routeMatches && !!fresh && !echo && Number.isFinite(remoteLoss) && remoteLoss >= 0 && remoteLoss <= 1;
  const serial = value => Number.isInteger(value) && value >= 0 && value <= 0xffffffff;
  const fraction = value => Number.isInteger(value) && value >= 0 && value <= 255;
  const currentWrite = exact && serial(rrWrite?.reportSerial) && rrWrite.reportSerial > 0 &&
    serial(rrWrite.heldSerial) && fraction(rrWrite.raw) && fraction(rrWrite.merged) &&
    sameEpoch(rrWrite) && currentClock(rrWrite) && rrWrite.merged / 256 === remoteLoss;
  const matchedWrite = currentWrite && remoteLoss < 0.08;
  const directWrite = matchedWrite && rrWrite.heldSerial === 0 && rrWrite.raw === rrWrite.merged;
  const mixedAnchor = receipt?.version === 8 && !rrWrite && !!mixed && exact && remoteLoss < 0.05 &&
    mixed.raw === mixed.merged && mixed.raw / 256 === remoteLoss && mixed.heldSerial === 0 &&
    serial(mixed.reportSerial) && mixed.reportSerial > 0 && fraction(mixed.raw) &&
    typeof receipt.publisherGeneration === "bigint" && typeof receipt.publisherEpoch === "bigint" &&
    sameEpoch(mixed) && currentClock(mixed) &&
    Number.isInteger(mixed.expected) && mixed.expected >= 30 && mixed.expected <= 512 &&
    Number.isInteger(mixed.received) && mixed.received >= 0 && mixed.received <= mixed.expected &&
    mixed.received / mixed.expected >= 0.92 &&
    Math.floor(256 * (mixed.expected - mixed.received) / mixed.expected) === mixed.raw;
  return Object.freeze({rrWrite, mixed, currentWrite, matchedWrite, directWrite, mixedAnchor,
    anchorWrite: matchedWrite ? rrWrite : mixedAnchor ? mixed : null});
}

export function publisherIntervalCovers(sample, ms, packetMs, packetsPerSecond) {
  // Do not assume packetization savings: measured cadence must confirm
  // long frames, while both the minimum count and duration stay binding.
  const floorPacketMs = packetMs > 20 && Number.isFinite(packetsPerSecond) &&
    Math.abs(packetsPerSecond - 1000 / packetMs) <= 2 ? packetMs : 20;
  return !!sample && Number.isFinite(sample.since) && Number.isFinite(sample.at) &&
    sample.at - sample.since >= ms && Number.isInteger(sample.sent) &&
    sample.sent >= Math.max(12, Math.ceil(ms / floorPacketMs));
}

// Single lifecycle for the immediately previous publisher floor evidence.
// Store a frozen observation, not an admission result. The only continuity
// possible through a decision gap is a new, exact mixed anchor on the
// still-verified route. It carries no clean readiness or speech verdict.
export function advancePublisherFloor({previous, previousAt, now, scope, receipt, report,
    delivery, rtt, packetMs, packetsPerSecond, cameraActive, speechHealthy,
    wireOk, concealmentOk, routeConnected, decisionGapOnly, receive, localOk,
    remoteOk, freshPlayout, queuePressure, lossUncertain, concealedPct, discarded,
    remoteFresh, remoteEcho, remoteLoss, videoFresh, videoLoss, severeLossTicks, veto}) {
  const {rrWrite, mixed, currentWrite, matchedWrite, directWrite, mixedAnchor, anchorWrite} = report;
  const pm = receipt?.publisherMotion;
  const covers = ms => publisherIntervalCovers(pm, ms, packetMs, packetsPerSecond);
  const publisherSelected = delivery.source === "publisher" && delivery.sample === pm;
  // Scope includes identities (not media, keys or content) and must be
  // complete. No reuse after track/route/repair/sender/publisher epoch change.
  const completeScope = !!scope?.track && !!scope.sender && !!scope.pair && !!scope.videoSender && !!scope.audioSender &&
    Number.isSafeInteger(scope.parameterEpoch) && scope.parameterEpoch >= 0 && typeof scope.generation === "bigint" && typeof scope.epoch === "bigint";
  const scopeMatches = completeScope && !!previous?.scope && !!previous.window &&
    previous.scope.track === scope.track && previous.scope.sender === scope.sender &&
    previous.scope.pair === scope.pair && previous.scope.repair === scope.repair &&
    previous.scope.videoSender === scope.videoSender && previous.scope.audioSender === scope.audioSender &&
    previous.scope.parameterEpoch === scope.parameterEpoch &&
    previous.scope.generation === scope.generation && previous.scope.epoch === scope.epoch &&
    now > previousAt && now - previousAt <= 1500 && previous.at === previousAt;
  const reportAdvance = previous && currentWrite ? (rrWrite.reportSerial - previous.serial) >>> 0 : 0;
  const advancingWrite = scopeMatches && reportAdvance > 0 && reportAdvance < 0x80000000 &&
    rrWrite.observedAt > previous.observedAt;
  const disjoint = scopeMatches && !!pm && Number.isFinite(rtt) && rtt >= 0 &&
    pm.since - previous.window.at >= Math.max(100, rtt * 1000);
  const sameFloor = advancingWrite && matchedWrite && !previous.mixedAnchor;
  const extendFloor = disjoint && sameFloor;
  const receiveOk = receive?.ratio !== null && Number.isFinite(receive?.ratio) && receive.ratio >= 0 && receive.ratio <= 0.08;
  const playoutCurrent = freshPlayout && !queuePressure && !lossUncertain && discarded === 0;
  const gapAnchor = mixedAnchor && decisionGapOnly && routeConnected && localOk && remoteOk &&
    delivery.measured && delivery.ratio >= 0.92 && receive?.exact &&
    receive.elapsed >= 700 && receive.elapsed <= 1500 && receiveOk && covers(600) &&
    playoutCurrent && videoFresh && videoLoss === 0;
  const next = anchorWrite && completeScope && cameraActive && (speechHealthy || gapAnchor) &&
    wireOk && publisherSelected && delivery.publisherCurrent && concealmentOk
    ? Object.freeze({scope: Object.freeze({...scope}), at: now, serial: anchorWrite.reportSerial,
      observedAt: anchorWrite.observedAt, directWrite: directWrite && remoteLoss < 0.05,
      window: Object.freeze({...pm}), fullMotionWindow: covers(600)&&pm.at-pm.since<=1500,
      mixedAnchor: !!mixedAnchor, heldSerial: anchorWrite.heldSerial,
      raw: anchorWrite.raw, merged: anchorWrite.merged, sent: pm.sent + (extendFloor ? previous.window.sent : 0),
      received: pm.received + (extendFloor ? previous.window.received : 0)}) : null;
  // All borrowing paths share the same disjoint-window and one-packet
  // boundary. A held report is not new speech evidence; no conflicting
  // or replayed write can create further credit.
  const independentWindow = disjoint && !rrWrite && !mixed && receipt?.version >= 7 &&
    previous.sent > previous.window.sent && remoteFresh && !remoteEcho &&
    remoteLoss !== null && remoteLoss < 0.08 && videoFresh;
  const stableHeldPool = sameFloor && receipt?.version === 8 && rrWrite.heldSerial > 0 &&
    rrWrite.heldSerial === previous.heldSerial && rrWrite.raw === previous.raw &&
    rrWrite.merged === previous.merged && Number.isInteger(rrWrite.raw) &&
    rrWrite.raw >= 0 && rrWrite.raw < rrWrite.merged && rrWrite.merged < 0.08 * 256 &&
    localOk && remoteOk && videoFresh && receiveOk && playoutCurrent && concealedPct < 5;
  const mixedToDirect = advancingWrite && previous.mixedAnchor && directWrite && severeLossTicks === 1 &&
    localOk && remoteOk && videoFresh && videoLoss !== null && videoLoss < 0.05;
  const pooledDelivery = cameraActive && disjoint && (sameFloor && (directWrite || stableHeldPool) || independentWindow || mixedToDirect) &&
    veto === "motion-sample" && publisherSelected && covers(600) &&
    pm.received < pm.sent && pm.received >= Math.floor(pm.sent * 0.92) &&
    (pm.received + previous.received) / (pm.sent + previous.sent) >= 0.92;
  // "pooledDelivery" is only evidence eligibility. The existing speech
  // boundary owner grants at most ONE hold; never admit, promote or rearm.
  return Object.freeze({next, reportAdvance, advancingWrite: !!advancingWrite,
    sameFloor: !!sameFloor, disjoint: !!disjoint, pooledDelivery: !!pooledDelivery});
}

// R20 normalizes independent speech observations before camera decisions.
// Incoming NetEq and local publisher ingress are NOT evidence that the remote
// subscriber hears speech. Preserve the existing narrow soft-loss allowances;
// a severe remote RR remains adverse until proven newer same-direction
// recovery. Neither a hold nor a missing measurement is clean admission.
export function evaluateSpeechQuorum({
  transportOk, localHealthy, receiveLossRatio, receivePressure, receiveUncertain,
  concealmentOk, startupConcealmentHold, remoteLoss, remoteEcho, severeLossTicks,
  deliveryMeasured, deliveryRatio, deliveryOk, quality, provedSpeechSpike,
}) {
  const validLoss = Number.isFinite(remoteLoss) && remoteLoss >= 0 && remoteLoss <= 1;
  const severeReceive = !!receivePressure &&
    (receiveLossRatio === null || receiveLossRatio > 0.08 || receiveUncertain);
  const localOk = !severeReceive && localHealthy &&
    (concealmentOk || startupConcealmentHold);
  const spike = validLoss && remoteLoss >= 0.08 && remoteLoss < 0.12 &&
    severeLossTicks <= 1 && deliveryMeasured && deliveryRatio >= 0.95;
  const echoed = validLoss && remoteEcho && remoteLoss < 0.12 &&
    (quality === 1 || quality === null) && deliveryOk;
  const remoteOk = validLoss && (remoteLoss < 0.08 || provedSpeechSpike || spike || echoed);
  const reason = !transportOk ? "route-owner" : !localOk ? "local-speech" :
    !remoteOk ? "remote-speech" : !deliveryOk ? "motion-sample" : null;
  return {localOk, remoteOk, severeReceive, healthy: reason === null, reason};
}

// Only exact, newer, same-leg publisher AND subscriber packet intervals
// establish recovery from an earlier adverse report. The output is hold-only,
// not permission to promote, return a paused camera, or relax speech state.
export function evaluateSpeechRecovery({
  veto, firstAdverse, severeLossTicks, fresh, echo, remoteLoss, receiveRatio,
  videoLoss, now, repairAt, repairCurrent, mixed, generation, epoch,
  publisher, publisherCurrent, deliveryRatio, direction, interval,
}) {
  if (veto !== "remote-speech" || !firstAdverse || severeLossTicks !== 1 ||
      !fresh || echo || !Number.isFinite(remoteLoss) || remoteLoss < 0.08 ||
      remoteLoss >= 0.25 || !repairCurrent || !Number.isFinite(repairAt) ||
      now < repairAt || now - repairAt > 2500 || !Number.isFinite(receiveRatio) || receiveRatio < 0 ||
      receiveRatio > 0.08 || videoLoss !== 0 ||
      typeof generation !== "bigint" || typeof epoch !== "bigint" ||
      !mixed || !Number.isInteger(mixed.reportSerial) || mixed.reportSerial <= 0 || mixed.heldSerial !== 0 ||
      mixed.raw !== mixed.merged || mixed.raw / 256 !== remoteLoss ||
      mixed.publisherGeneration !== generation || mixed.publisherEpoch !== epoch ||
      !Number.isFinite(mixed.observedAt) || mixed.observedAt < repairAt || mixed.observedAt - repairAt > 450 ||
      now < mixed.observedAt || now - mixed.observedAt > 1500 ||
      !Number.isInteger(mixed.expected) || mixed.expected < 30 ||
      !Number.isInteger(mixed.received) || mixed.received < 0 ||
      mixed.received > mixed.expected ||
      Math.floor(256 * (mixed.expected - mixed.received) / mixed.expected) !== mixed.raw ||
      !publisherCurrent || !publisher || !Number.isInteger(publisher.sent) || publisher.sent < 30 ||
      !Number.isFinite(publisher.at) || publisher.at > now || publisher.at - mixed.observedAt < 500 ||
      !Number.isFinite(deliveryRatio) || deliveryRatio <= mixed.received / mixed.expected ||
      direction?.fraction !== 0 || !Number.isInteger(interval?.serial) || interval.serial <= 0 ||
      interval?.serial !== direction.serial || interval.lost !== 0 ||
      !Number.isInteger(interval.expected) || interval.expected < 8 ||
      !Number.isFinite(direction.observedAt) || interval.observedAt !== direction.observedAt || direction.observedAt <= mixed.observedAt ||
      now < direction.observedAt || now - direction.observedAt > 450)
    return false;
  // Severe (>12%) reports need stronger current evidence than the old
  // rounding allowance: both complete, lossless windows after the write.
  if (remoteLoss >= 0.12) {
    return publisher.received === publisher.sent &&
      Number.isFinite(publisher.since) && publisher.since >= mixed.observedAt &&
      interval.expected >= 30 && receiveRatio === 0;
  }
  return true;
}

// The packet-rounding boundary belongs to the observation layer. Return
// individual reasons without turning a short measurement into clean speech.
export function evaluateSpeechBoundary({
  veto, provedSpeechSpike, remoteFresh, remoteEcho, severeLossTicks,
  remoteLoss, repairCurrent, repairAt, now, receiveRatio, receiveInterval,
  cleanPublisher, deliveryRatio,
}) {
  const remote = (veto === "remote-speech" || veto === null && provedSpeechSpike) &&
    remoteFresh && !remoteEcho && severeLossTicks === 1 &&
    remoteLoss >= 0.08 && remoteLoss <= Math.ceil(0.08 * 256) / 256 &&
    repairCurrent && now >= repairAt && now - repairAt <= 2500 &&
    receiveRatio !== null && receiveRatio <= 0.08;
  const local = veto === "local-speech" && receiveRatio > 0.08 &&
    receiveInterval?.exact && Number.isInteger(receiveInterval.lost) && Number.isInteger(receiveInterval.received) &&
    receiveInterval.lost <= Math.ceil(0.08 * (receiveInterval.received + receiveInterval.lost)) &&
    (cleanPublisher ? receiveRatio < 0.10 :
      receiveRatio < 0.09 && remoteLoss !== null && remoteLoss < 0.08 && deliveryRatio >= 0.92);
  return {remote: !!remote, local: !!local, holdOnly: !!(remote || local)};
}

// V8 carries a genuinely newer downstream transport window separately
// from the adverse held RR. Its packet delivery proof is not playout and
// cannot change speech severity. The caller must enforce existing base
// camera ownership, wire budget, fresh local playout and one-shot retention.
export function evaluateHeldDownlinkRecovery({
  receipt, now, remoteLoss, remoteFresh, remoteEcho, firstAdverse, severeLossTicks,
  localReceiveRatio, localHealthy, publisherCurrent, routeCurrent, videoLoss,
}) {
  if (receipt?.version !== 8 || !routeCurrent || !remoteFresh || remoteEcho ||
      !firstAdverse || severeLossTicks !== 1 || !localHealthy || localReceiveRatio !== 0 ||
      !publisherCurrent || videoLoss !== 0 || !Number.isFinite(remoteLoss) ||
      remoteLoss < 0.08 || remoteLoss >= 0.25) return false;
  const {directional, merge, downlinkRecovery: proof, publisherMotion: publisher} = receipt;
  if (!directional || !merge || !proof || !publisher) return false;
  return Number.isInteger(directional.serial) && directional.serial > 0 &&
    merge.reportSerial === proof.reportSerial && merge.heldSerial === proof.heldSerial &&
    directional.serial === proof.heldSerial && merge.raw === 0 &&
    merge.merged === directional.fraction && merge.merged / 256 === remoteLoss &&
    typeof receipt.publisherGeneration === "bigint" && typeof receipt.publisherEpoch === "bigint" &&
    merge.publisherGeneration === receipt.publisherGeneration && merge.publisherEpoch === receipt.publisherEpoch &&
    Number.isInteger(proof.expected) && proof.expected >= 24 && proof.expected <= 64 &&
    Number.isInteger(proof.duration) && proof.duration >= 450 && proof.duration <= 800 &&
    Number.isFinite(proof.observedAt) && proof.observedAt <= now && now-proof.observedAt <= 250 &&
    proof.observedAt > merge.observedAt && proof.observedAt-proof.duration > directional.observedAt &&
    now >= directional.observedAt && now-directional.observedAt <= 1500 &&
    now >= merge.observedAt && now-merge.observedAt <= 1500 &&
    Number.isInteger(publisher.sent) && publisher.sent >= 30 && publisher.received === publisher.sent &&
    Number.isFinite(publisher.at) && now >= publisher.at && now-publisher.at <= 450;
}

// A measured local speech window may earn bounded camera continuity
// credit. It is not a clean-channel verdict: the independent loss hold
// and actual NetEq values remain unchanged. No cached/overlapping window,
// missing receiver, counter reset, queue or uncertain loss earns credit.
export function observeBaseRecoveryPlayout({now, receive, freshPlayout, sampledNetEq,
    queuePressure, lossUncertain, concealedPct, discarded, jbMs, authenticatedDelta}) {
  if (!Number.isFinite(now) || !receive?.exact || !Number.isFinite(receive.elapsed) ||
      receive.elapsed < 700 || receive.elapsed > 1500 ||
      !Number.isSafeInteger(receive.received) || receive.received < 12 ||
      !Number.isSafeInteger(receive.lost) || receive.lost < 0 || receive.received+receive.lost > 512 ||
      receive.lost / (receive.received + receive.lost) > 0.08 ||
      !freshPlayout || !sampledNetEq || queuePressure || lossUncertain ||
      !Number.isFinite(concealedPct) || concealedPct < 0 || concealedPct >= 8 ||
      discarded !== 0 || !Number.isFinite(jbMs) || jbMs < 0 || jbMs >= 300 ||
      !Number.isSafeInteger(authenticatedDelta) || authenticatedDelta > 512 ||
      authenticatedDelta < Math.max(12, Math.floor(receive.received * 0.90))) return null;
  return Object.freeze({from: now - receive.elapsed, at: now});
}

// The active picture's existing credit can rearm after TWO distinct
// bounded healthy windows of the same publisher + local receiver, even
// while the longer loss-pressure timer remains set. This only re-arms the
// existing one-shot retention, never clears loss or admits a stopped camera.
export function rearmMeasuredSpeechBoundary({previous, current, priorPlayout, playout,
    directWrite, advancingWrite, videoFresh, videoLoss}) {
  return !!(previous?.directWrite && current?.directWrite && directWrite && advancingWrite &&
    previous.window && current.window && previous.fullMotionWindow === true && current.fullMotionWindow === true &&
    current.window.since >= previous.window.at &&
    priorPlayout?.recovery && playout?.recovery && priorPlayout.receiver &&
    priorPlayout.receiver === playout.receiver && previous.at === priorPlayout.recovery.at &&
    current.at === playout.recovery.at && playout.recovery.from >= priorPlayout.recovery.at &&
    videoFresh && Number.isFinite(videoLoss) && videoLoss >= 0 && videoLoss < 0.05);
}

// A confirmed wider picture contains the same physical base-floor owner.
// This records ownership, never authorizes a wider return or inherits its
// wire budget. Only the exact previously settled, fully priced parameters
// can refresh the owner above the ordinary 24k floor.
export function hasAppliedCameraFloor({tier, payloadBps, appliedPayloadBps, appliedFps, proof}) {
  if (tier !== 1 || !Number.isFinite(payloadBps) || payloadBps < 24000 ||
      appliedPayloadBps !== payloadBps) return false;
  if (payloadBps === 24000) return true;
  return proof?.visualPlanMode === "wide-earned" &&
    ["accepted-parameters", "retained-parameters"].includes(proof.wirePlanState) &&
    proof.wirePlan?.fits === true && proof.wirePlan.payloadBps === payloadBps &&
    Number.isFinite(appliedFps) && appliedFps >= 5 && proof.boundedChosen === appliedFps &&
    proof.recoveryEstimate?.frameIntervalMs === 1000 / appliedFps;
}

// The early return is only for a camera whose actual parameter commit
// stopped a previously admitted base on this exact owner. It cannot
// resurrect a replaced/disabled source or become a cold-start shortcut.
const speechPauseFields = ["track", "sender", "audio", "video", "receiver", "pair",
  "repair", "parameterEpoch", "gather", "activation"];
// Observation absence is not a new identity. Retaining metadata for an
// already applied picture does NOT authorize any media; a return must
// independently prove the exact publisher generation and epoch again.
export function speechPauseScopeStatus(pause, scope, now) {
  if (!pause) return "absent";
  if (!scope || !Number.isFinite(pause.at) || !Number.isFinite(now) ||
      now < pause.at || now - pause.at > 15000) return "expired";
  if (!["track", "sender", "audio", "video", "receiver", "pair"].every(k => !!scope[k]) ||
      !Number.isSafeInteger(scope.parameterEpoch) || scope.parameterEpoch < 0 ||
      !speechPauseFields.every(k => pause[k] === scope[k])) return "changed";
  for (const k of ["generation", "publisherEpoch"]) {
    if (typeof pause[k] !== "bigint" ||
        scope[k] != null && (typeof scope[k] !== "bigint" || pause[k] !== scope[k])) return "changed";
  }
  return typeof scope.generation === "bigint" && typeof scope.publisherEpoch === "bigint" ? "current" : "unobserved";
}
export function sameSpeechPauseScope(pause, scope, now) {
  return speechPauseScopeStatus(pause, scope, now) === "current";
}

// A newly received exact subscriber interval complements the current publisher and
// authenticated local NetEq window. Its observation must end inside BOTH
// post-pause windows; delivery freshness is measured from receipt arrival,
// not by confusing SFU observation time with the browser polling phase. Transport receipts are NOT proof of
// the far-end speaker's audio; missing, stale or inconsistent subscriber
// evidence cannot accelerate return. Existing speech/visibility/route and
// the stricter admission-share framing ledger still decide actual enable.
export function evaluateSpeechPauseReturn({pause, scope, now, localWindow, publisher,
    publisherCurrent, packetMs, packetsPerSecond, direction, interval, remoteFresh,
    remoteEcho, remoteLoss, videoFresh, videoLoss, speechHealthy, routeReady}) {
  const veto = reason => ({ok: false, reason});
  if (!sameSpeechPauseScope(pause, scope, now)) return veto("pause-owner");
  if (!localWindow || localWindow.at !== now || !Number.isFinite(localWindow.from) ||
      now-localWindow.from < 700 || now-localWindow.from > 1500 || localWindow.from < pause.at)
    return veto("local-window");
  if (!speechHealthy || !routeReady || !remoteFresh || remoteEcho ||
      !Number.isFinite(remoteLoss) || remoteLoss < 0 || remoteLoss >= 0.08 ||
      !videoFresh || !Number.isFinite(videoLoss) || videoLoss < 0 || videoLoss >= 0.05)
    return veto("speech-route");
  if (!publisherCurrent || !publisherIntervalCovers(publisher, 600, packetMs, packetsPerSecond) ||
      publisher.since < pause.at || publisher.at-publisher.since > 1500 || publisher.at > now || now - publisher.at > 450 ||
      !Number.isInteger(publisher.received) || publisher.received < 0 ||
      publisher.received > publisher.sent || publisher.received / publisher.sent < 0.92)
    return veto("publisher-window");
  if (!direction || !interval || !Number.isInteger(direction.serial) || direction.serial <= 0 || direction.serial > 0xffffffff ||
      interval.serial !== direction.serial || !Number.isFinite(direction.observedAt) ||
      interval.observedAt !== direction.observedAt || direction.observedAt <= pause.at ||
      direction.observedAt > now || direction.observedAt < Math.max(localWindow.from, publisher.since) ||
      !Number.isFinite(direction.receivedAt) || direction.receivedAt < direction.observedAt ||
      direction.receivedAt > now || now - direction.receivedAt > 450 ||
      !Number.isInteger(interval.expected) || interval.expected < 30 || interval.expected > 512 ||
      !Number.isInteger(interval.lost) || interval.lost < 0 ||
      interval.lost / interval.expected > 0.08 || !Number.isInteger(direction.fraction) ||
      direction.fraction < 0 || direction.fraction > 255 ||
      Math.abs(Math.floor(256 * interval.lost / interval.expected) - direction.fraction) > 1)
    return veto("subscriber-window");
  return {ok: true, reason: null};
}

// A transient recovery exception is a one-shot transition, not a clean
// channel or a reusable timer. An independently fresh clean observation
// rearms the generic token; the distinct measured credit below is strictly
// local-only. Changing route, repeated feedback or waiting cannot rearm it.
export function stepSpeechBoundary(previous, {freshClean, eligible, recoveredCredit = false,
    localEligible = false, creditSameOwner = false}) {
  const used = previous?.used === true && !freshClean;
  // Moderate-but-bounded recovery cannot re-arm a severe remote or
  // publisher exception. The extra local credit expires on the very next
  // decision unless another independent bounded recovery window renews it.
  const localCredit = used && previous?.localCredit === true && localEligible && creditSameOwner;
  const hold = eligible === true && (!used || localCredit);
  const nextCredit = used && !hold && !eligible && recoveredCredit;
  return {hold, used: used || hold, ...(nextCredit ? {localCredit: true} : {})};
}

// Choose the wire target before applying signalling hysteresis. Never infer a
// clean channel from missing feedback or spend unobserved packet savings.
export function selectVoicePacketization({
  bwe, overheadBytes, currentPtime = 20, opusBps = 24000, baseAudioBps = 24000,
  smoothedSpeechLoss = null, remoteLoss = smoothedSpeechLoss, localLossPressure = false,
  queuePressure = false, sinceRepairMs = Infinity, arbiterMode = Mode.BASE,
  hasActiveCamera = false, allowSharing = true,
}) {
  if (!Number.isFinite(bwe) || bwe <= 0 || !Number.isFinite(overheadBytes) || overheadBytes < 0 ||
      !Number.isFinite(opusBps) || opusBps <= 0) {
    return { targetPtime: currentPtime, reason: "unmeasured" };
  }
  if (arbiterMode === Mode.RURAL_SLIDE_05FPS) return {targetPtime: 60, reason: "rural-slides"};
  const wire = pt => computeVoiceWireBps(opusBps, overheadBytes, pt);
  const budgetPtime = PTIMES_MS.find(pt => wire(pt) <= 0.8 * bwe) ?? 60;
  const wire20 = computeVoiceWireBps(baseAudioBps, overheadBytes, 20);
  if (smoothedSpeechLoss >= 0.03 || remoteLoss >= 0.03 || localLossPressure ||
      queuePressure || sinceRepairMs <= 5000) {
    const cameraFits = hasActiveCamera
      ? evaluateBaseCameraWire({bwe, voiceReserveBps: wire20, active: true}).ok
      : wire20 <= WIRE_HOLD_SHARE * bwe;
    if (cameraFits)
      return { targetPtime: 20, reason: "loss-protects-short-packets" };
    return { targetPtime: budgetPtime, reason: "constrained-budget" };
  }
  const clean = loss => Number.isFinite(loss) && loss >= 0 && loss < 0.01;
  if (allowSharing && hasActiveCamera && arbiterMode === Mode.HD &&
      clean(smoothedSpeechLoss) && clean(remoteLoss) && overheadBytes >= 100 &&
      budgetPtime === 20 && 0.85 * bwe - wire20 < 100000 &&
      0.85 * bwe - computeVoiceWireBps(baseAudioBps, overheadBytes, 40) >= 64000)
    return { targetPtime: 40, reason: "clean-hd-amortization" };
  return { targetPtime: budgetPtime, reason: "budget-fit" };
}

// Only a protective return to short packets can skip the normal 20 s
// shortening interval. Optional HD never counts as a wire emergency.
export function stepVoicePacketization(previous, inputs) {
  const { currentPtime = 20, now, bwe, opusBps = 24000, overheadBytes } = inputs;
  const { targetPtime, reason } = selectVoicePacketization(inputs);
  const same = previous && previous.targetPtime === targetPtime && previous.reason === reason &&
    previous.currentPtime === currentPtime && now > previous.at && now - previous.at <= 3000;
  const state = { at: now, currentPtime, targetPtime, reason,
    since: same ? previous.since : now, ticks: same ? previous.ticks + 1 : 1 };
  const shared = reason === "clean-hd-amortization";
  if (targetPtime > currentPtime && state.ticks >= (shared ? 4 : 2))
    return { state, apply: targetPtime, reason: shared ? "shared-video-budget" : "wire-budget" };
  if (targetPtime < currentPtime) {
    if (reason === "loss-protects-short-packets") return { state, apply: 20, reason };
    const next = PTIMES_MS[PTIMES_MS.indexOf(currentPtime) - 1];
    if (computeVoiceWireBps(opusBps, overheadBytes, next) > bwe * 0.7) state.since = now;
    else if (now - state.since >= 20000) return { state, apply: next, reason: "healthy" };
  }
  return { state, apply: null };
}

export function evaluateLocalAudioHealth({
  playout, queuePressure, concealedPct, jbMs, prevBadPlayoutTicks = 0,
}) {
  // Missing samples cannot establish a healthy window.
  if (!playout || queuePressure || !Number.isFinite(jbMs) || jbMs < 0 || jbMs >= 300 ||
      !Number.isFinite(concealedPct) || concealedPct < 0 || concealedPct >= 20)
    return { healthy: false, badTicks: prevBadPlayoutTicks + 1 };
  if (concealedPct < 10) return { healthy: true, badTicks: 0 };
  return { healthy: prevBadPlayoutTicks === 0, badTicks: prevBadPlayoutTicks + 1 };
}

// Release an owned, optional buffer floor promptly when independent measured
// windows show the network has recovered. Unknown counters are not clean.
export function cleanPlayoutForLatency(w, {lossPressure, queuePressure}) {
  return !!w && !lossPressure && !queuePressure &&
    w.discarded === 0 && Number.isFinite(w.concealedTotalPct) &&
    w.concealedTotalPct >= 0 && w.concealedTotalPct < 1 &&
    Number.isFinite(w.jitterMs) && w.jitterMs >= 0 && w.jitterMs <= 10 &&
    Number.isFinite(w.jbMinimumMs) && w.jbMinimumMs >= 0 && w.jbMinimumMs <= 20;
}

// Share the upward probe's relative and absolute margins across both guards.
export function rttAboveBaseline(rttMs, baselineMs) {
  return Number.isFinite(rttMs) && Number.isFinite(baselineMs) &&
    rttMs > Math.max(baselineMs * 1.5, baselineMs + 50);
}

// totalPacketSendDelay ends at the OS socket. It measures the sender queue,
// not the router. Keep independent evidence from the selected ICE pair.
// Only the scalar observations below belong in diagnostics, never this state.
export function observeSendQueue(previous, {now, pairId, track, rtp, responses, rttMs, tier}) {
  const {id, ssrc, timestamp, packetsSent: packets, totalPacketSendDelay: seconds} = rtp ?? {};
  const counter = v => Number.isSafeInteger(v) && v >= 0;
  if (!pairId || !track || !id || !counter(ssrc) || rtp.active === false ||
      !Number.isFinite(now) || !Number.isFinite(timestamp) || !counter(packets) ||
      !Number.isFinite(seconds) || seconds < 0 || !counter(responses) ||
      !Number.isInteger(tier) || tier < 1 || tier > 4) return null;
  const sample = {now, pairId, track, id, ssrc, timestamp, packets, seconds, responses,
    delayMs: null, baselineMs: null, history: [], lastRise: null, rises: 0,
    queued: 0, clear: 0, state: "normal", ceiling: null};
  const p = previous;
  if (!p || p.pairId !== pairId || p.track !== track || p.id !== id || p.ssrc !== ssrc) return sample;
  if (timestamp <= p.timestamp || now <= p.now) return null;
  if (now - p.now > 2000 || now - p.now < 500 || timestamp - p.timestamp > 2000 ||
      timestamp - p.timestamp < 500 || packets - p.packets < 5 || seconds < p.seconds ||
      responses < p.responses) return sample;
  const delay = 1000 * (seconds - p.seconds) / (packets - p.packets);
  if (!Number.isFinite(delay)) return null;
  sample.delayMs = Math.round(delay);
  sample.queued = sample.delayMs >= 60 ? Math.min(2, p.queued + 1) : 0;

  // A poll is not a new STUN response. Use a short route-local history and
  // ignore a single exceptionally low RTT when estimating the baseline.
  const history = p.history.filter(point => now - point.at <= 30000);
  if (history.length >= 3)
    sample.baselineMs = history.map(point => point.ms).sort((a, b) => a - b)[1];
  if (p.lastRise !== null && now - p.lastRise <= 6000) {
    sample.rises = p.rises;
    sample.lastRise = p.lastRise;
  }
  if (responses > p.responses) {
    const rising = rttAboveBaseline(rttMs, sample.baselineMs);
    sample.rises = rising ? Math.min(2, sample.rises + 1) : 0;
    sample.lastRise = rising ? now : null;
    if (Number.isFinite(rttMs) && rttMs > 0) history.push({at: now, ms: rttMs});
  }
  sample.history = history.slice(-32);

  // One sustained signal stops spending optional headroom. Only corroborated
  // pressure costs one tier, once per episode. Allow the queues to drain
  // before the ordinary promotion clocks can start again.
  const local = sample.queued === 2, path = sample.rises === 2;
  sample.clear = !sample.queued && !sample.rises ? Math.min(3, p.clear + 1) : 0;
  if (local || path || (p.state !== "normal" && sample.clear < 3)) {
    sample.ceiling = p.ceiling ?? (local && path ? Math.max(1, tier - 1) : null);
    sample.state = sample.ceiling === null ? "warning" : "congested";
  }
  return sample;
}

export function observeSpeech(previous, raw) {
  const reset = !previous || raw.pairChanged || previous.pairId !== raw.pairId ||
    previous.sender !== raw.audioSender || previous.repair !== raw.repair;
  let loss = reset ? null : previous.loss;
  let severeSince = reset ? null : previous.severeSince;
  let zeroReports = reset ? 0 : previous.zeroReports ?? 0;
  if (raw.pairId && raw.audioSender && raw.fresh && !raw.echo &&
      Number.isFinite(raw.loss) && raw.loss >= 0 && raw.loss <= 1) {
    loss = loss === null ? raw.loss : 0.35 * raw.loss + 0.65 * loss;
    // A positive EWMA multiplied by 0.65 never reaches exact zero in
    // practice. Retire only the tail below half an RTCP fraction-lost
    // unit after three independent zero reports. Never round a loss away.
    zeroReports = raw.loss === 0 ? Math.min(3, zeroReports + 1) : 0;
    if (zeroReports === 3 && loss < 0.5 / 256) loss = 0;
    severeSince = raw.loss > 0.15 ? (severeSince ?? raw.now) : null;
  }
  return { pairId: raw.pairId, sender: raw.audioSender, repair: raw.repair, loss, severeSince, zeroReports };
}

// Promotion needs headroom for the complete wire cost of the candidate tier.
// A recent repair, missing feedback or a busy encoder keeps the normal hold.
export function computeTierHoldMs({
  bwe, requiredWireBps, smoothedSpeechLoss = 0, videoLoss = 0, rttMs = null,
  localAudioHealthy = true, hwVideoActive = false, cpuLimited = false, sinceRepairMs = Infinity,
}) {
  const pristine = localAudioHealthy && !cpuLimited && smoothedSpeechLoss === 0 && videoLoss === 0 &&
    Number.isFinite(rttMs) && rttMs > 0 && rttMs <= 80 && sinceRepairMs > 8000 &&
    Number.isFinite(bwe) && Number.isFinite(requiredWireBps) && requiredWireBps > 0 &&
    bwe >= requiredWireBps * 1.6;
  return pristine ? (hwVideoActive ? 1500 : 2500) : 10000;
}

// A startup or repair ceiling may still bind an otherwise HD tier.
export function selectPremiumVoiceBps({
  basePlannedBps, bwe, smoothedSpeechLoss = 0, videoLoss = 0, localAudioHealthy = true,
  queuePressure = false, targetVideoTier = 0, videoCapBps = targetVideoTier >= 3 ? 700000 : 0,
}) {
  return localAudioHealthy && !queuePressure && smoothedSpeechLoss === 0 && videoLoss === 0 &&
    targetVideoTier >= 3 && videoCapBps >= 700000 && Number.isFinite(bwe) && bwe >= 1500000
    ? 96000 : Math.min(basePlannedBps, 64000);
}

// A tier can earn the normal window continuously even if it loses the
// accelerated one. Time spent on a marginal path never counts as pristine.
export function stableTier(current, candidate, readySince, now, fastReadyAt = []) {
  while (candidate > current && now - readySince[candidate] < 10000 &&
      now < (fastReadyAt[candidate] ?? Infinity)) candidate--;
  return candidate;
}

// A selected pair can expose prolonged ICE consent checks even though an
// already sending camera has current, authenticated, bidirectional speech.
// Renew the existing floor on actual observations, not the number of
// "in-progress" labels. Never use this proof for startup, promotion, a new
// sender or a changed/broken route. The own-leg consent horizon is the
// existing six-second bound; each camera observation also needs new media
// and a new exact publisher interval.
export function activeCameraConsentProof(raw, evidence, localAudioHealthy) {
  const c = raw.cameraConsent, receive = c?.receive;
  if (!c?.activeBase || raw.pair !== "in-progress" || !raw.pairId || raw.pairChanged ||
      raw.repair && raw.repair.pairId !== raw.pairId || raw.dtls !== "connected" ||
      !["connected", "completed"].includes(raw.ice) || !raw.audioSender || !raw.videoSender ||
      raw.audioSender !== raw.previousAudioSender || raw.videoSender !== raw.previousVideoSender ||
      !localAudioHealthy || !c.freshPlayout || c.queuePressure || c.lossUncertain ||
      !c.authenticatedAudioProgress || !c.encryptedAudioProgress || !c.encodedVideoProgress ||
      !c.remoteFresh || c.remoteEcho || !Number.isFinite(c.remoteLoss) || c.remoteLoss < 0 ||
      c.remoteLoss >= 0.08 || !Number.isFinite(c.concealedPct) || c.concealedPct >= 10 ||
      !Number.isFinite(c.jbMs) || c.jbMs >= 300 || !receive?.exact ||
      !Number.isInteger(receive.received) || receive.received < 10 ||
      !Number.isInteger(receive.lost) || receive.lost < 0 ||
      receive.lost / (receive.received + receive.lost) > 0.08 ||
      !Number.isFinite(receive.elapsed) || receive.elapsed < 700 || receive.elapsed > 1500)
    return false;
  const since = c.previousAt;
  if (!Number.isFinite(since) || !Number.isFinite(raw.now) || raw.now - since < 700 ||
      raw.now - since > 1500 || !Number.isSafeInteger(c.responses) ||
      !Number.isSafeInteger(c.previousResponses) || c.previousResponses < 0 || c.responses < c.previousResponses)
    return false;
  const consentAt = c.responses > c.previousResponses ? raw.now : c.lastConsentAt;
  if (!Number.isFinite(consentAt) || consentAt <= 0 || raw.now < consentAt || raw.now - consentAt > 6000)
    return false;
  const sample = evidence?.sample;
  return !!evidence?.measured && evidence.primaryRatio >= 0.92 &&
    ["publisher", "motion", "fast"].includes(evidence.source) &&
    Number.isInteger(sample?.sent) && sample.sent >= 12 &&
    Number.isInteger(sample?.received) && sample.received <= sample.sent &&
    sample.received / sample.sent >= 0.92 && Number.isFinite(sample.at) &&
    sample.at > since && sample.at <= raw.now && raw.now - sample.at <= 450;
}

export function normalizeMetrics(raw, speech = observeSpeech(raw.previousSpeech, raw),
    evidence = readPublisherDelivery({now: raw.now, routeSince: raw.repair ? raw.repair.at : null,
      routeMatches: !raw.repair || raw.repair.pairId === raw.pairId,
      publisherMotion: raw.publisherMotion, motionIngress: raw.motionIngress, fastIngress: raw.fastIngress})) {
  const uplinkDeliveryRatio = evidence.primaryRatio;
  const inProgress = raw.pair === "in-progress";
  const verified = inProgress && raw.repair?.kind === "handover" &&
    raw.repair.pairId === raw.pairId && uplinkDeliveryRatio >= 0.90;
  const localAudioHealthy = (raw.playoutHealth ?? evaluateLocalAudioHealth({
    playout: raw.playout, queuePressure: raw.queuePressure, concealedPct: raw.concealed,
    jbMs: raw.jbMs, prevBadPlayoutTicks: raw.prevBadPlayoutTicks,
  })).healthy;
  const activeConsentHold = activeCameraConsentProof(raw, evidence, localAudioHealthy);
  const routeAlive = !!raw.pairId && !raw.pairChanged && raw.dtls === "connected" &&
    ["connected", "completed"].includes(raw.ice) && (raw.pair === "succeeded" || verified || activeConsentHold) &&
    !!raw.audioSender && raw.audioSender === raw.previousAudioSender &&
    !!raw.videoSender && raw.videoSender === raw.previousVideoSender;
  const budget = evaluateMediaWireBudget({bwe: raw.bwe, share: raw.share ?? 0.8,
    voiceReserveBps: raw.voiceWireBps, videoPayloadBps: 0, framingBps: 0, repairReserveBps: 0});
  return { routeAlive, localAudioHealthy, uplinkDeliveryRatio, smoothedSpeechLoss: speech.loss,
    availableVideoBudgetBps: Number.isFinite(budget.headroomBps) ? Math.max(0, budget.headroomBps) : 0,
    now: raw.now, bwe: raw.bwe, inProgress, activeConsentHold };
}

// The browser supplies its existing startup, probing and encoder limits as an
// admission plan. Without a plan the machine chooses a profile from the budget.
export function stepArbiter(state, signals) {
  const { now, bwe, routeAlive, localAudioHealthy, uplinkDeliveryRatio: ratio,
    smoothedSpeechLoss: loss, availableVideoBudgetBps: budget, admission } = signals;
  const held = state?.held ? !(loss !== null && loss < 0.06 && ratio >= 0.92)
    : loss >= 0.08 && ratio !== null && ratio < 0.90 && !admission?.handoverWindow && (!admission || admission.sustained);
  const clean = routeAlive && localAudioHealthy && !signals.inProgress &&
    loss !== null && loss < 0.02 && ratio >= 0.98 && budget >= 100000;
  const cleanSince = clean ? (state?.cleanSince ?? now) : null;
  const result = (mode, tier, cap, fps, reason) => ({mode, tier, cap, fps, reason, held, cleanSince});
  const stop = reason => result(Mode.LOCKED, 0, 0, 0, reason);
  if ((!routeAlive || !localAudioHealthy) && !admission?.protectedInterval && !admission?.partial)
    return stop(!routeAlive ? "route-owner" : "local-speech");
  if (held) return result(Mode.HOLD, 0, 0, 0, "speech-recovery");
  if (admission?.voiceStarved) return stop("speech-starved");
  if (admission?.paused && loss >= 0.08) return stop("speech-recovery");
  // The extended slide fallback is for a proved budget stop, not for
  // downgrading an admitted 24k camera using the cold-start budget.
  const narrow = bwe >= 60000 && (bwe <= 110000 ||
    (routeAlive && localAudioHealthy && admission?.canSlide &&
      admission.tier === 0 && admission.baseWireShortage));
  const moderate = loss >= 0.08 && loss <= 0.14 &&
    (!admission || (admission.rawLoss >= 0.08 && admission.rawLoss <= 0.15));
  if ((!admission || admission.canSlide) && (narrow ||
      (!admission?.tier && (moderate || admission?.isolatedSpike)))) {
    return result(Mode.SLIDE, 1, 16000, 2, "slide-mode");
  }
  if (admission?.tier === 0 || (!admission && budget < 24000)) return stop("admission");
  if (admission ? admission.tier > 1 : clean && now - cleanSince >= 10000) {
    return result(Mode.HD, admission?.tier ?? 2, Math.min(1500000, budget), 30, "tier");
  }
  return result(Mode.BASE, 1, 24000, budget >= 56000 ? 10 : 5, "base-picture");
}

// A primed camera already runs at 12 fps. Keep enough movement for the
// next packet to expose a missing sequence while a retransmit can help.
// Only a longer, fully delivered publisher window can cover one missing
// packet in the shorter observation. This never changes the payload cap.
export function primedCadenceLimit({speechLoss, fast, publisher, primeAt, concealed}) {
  if (speechLoss < 0.05 && fast.received === fast.sent) return 10;
  // Use the same 8% ceiling as the primed packet-loss guard when
  // the complete publisher window independently confirms delivery.
  if (speechLoss < 0.08 && concealed < 8 && fast.sent >= 20 &&
      fast.received >= fast.sent - 1 && fast.received <= fast.sent &&
      publisher?.sent >= 30 && publisher.sent > fast.sent && publisher.received === publisher.sent &&
      publisher.since >= primeAt && publisher.since <= fast.since) return 8;
  return 5;
}

// Local encoder production and downstream delivery are different facts.
// A clean RR can authorize existing promotion policy; it cannot tell whether
// the current encoder produced a frame. Conversely, encoded/sealed deltas do
// not establish delivery. Only comparable counters from one exact sender in
// an ordinary stats window establish a measured local cadence ceiling.
export function readVisualCadenceObservation({now, previousAt, lastProducedAt, lastCleanReportAt,
    sameEncoder, encodedDelta, sealedDelta, videoLoss, videoReportFresh}) {
  const recent = (at, age) => Number.isFinite(now) && Number.isFinite(at) && at > 0 &&
    now >= at && now - at < age;
  const elapsed = now - previousAt;
  const comparable = sameEncoder === true && Number.isFinite(previousAt) && elapsed >= 700 && elapsed <= 1500 &&
    Number.isSafeInteger(encodedDelta) && encodedDelta >= 0 && Number.isSafeInteger(sealedDelta) && sealedDelta >= 0;
  const encodedAdvanced = comparable ? encodedDelta > 0 : null;
  const sealedAdvanced = comparable ? sealedDelta > 0 : null;
  const currentFps = encodedAdvanced && sealedAdvanced ?
    Math.floor(1000 * Math.min(encodedDelta, sealedDelta) / elapsed) : null;
  const producedRecently = recent(lastProducedAt, 3000);
  const cleanReportRecently = recent(lastCleanReportAt, 6000);
  const production = currentFps !== null ? "current" : comparable ?
    encodedAdvanced ? "seal-stalled" : sealedAdvanced ? "encoder-stalled" : "stalled" :
    producedRecently ? "recent" : "unobserved";
  const deliveryQuality = !Number.isFinite(videoLoss) || videoLoss < 0 || videoLoss > 1 ? "unobserved" :
    videoLoss < 0.01 ? "clean" : "loss";
  return Object.freeze({production, currentFps, encodedAdvanced, sealedAdvanced, producedRecently, cleanReportRecently, deliveryQuality,
    videoReportFresh: videoReportFresh === true, cleanProgress: producedRecently && cleanReportRecently});
}

// Two frame opportunities plus one RTT is a conservative repair planning
// estimate, not proof of actual presentation latency. Retain (never earn)
// an 8–10 fps base when dropping to five would itself exceed the existing
// 500 ms continuity envelope. The caller must independently verify speech,
// current sender/route, delivery and the complete framing/repair budget.
export function shouldRetainRepairCadence(appliedFps, rttMs, videoLoss) {
  const hardGapMs = 500;
  return Number.isFinite(appliedFps) && appliedFps >= 8 && appliedFps <= 10 &&
    Number.isFinite(rttMs) && rttMs >= 0 && Number.isFinite(videoLoss) &&
    videoLoss >= 0.08 && videoLoss < 0.20 &&
    2 * 1000 / 5 + rttMs > hardGapMs && 2 * 1000 / appliedFps + rttMs <= hardGapMs;
}

// Loss may preserve a cadence the encoder already achieved, never raise it.
function baseCadenceRequest({repairing, appliedFps, videoLoss, speechLoss, moderateReceive, preserveProvenHigh = false}) {
  if (!Number.isFinite(videoLoss) || videoLoss < 0) return null;
  const clean = !repairing && videoLoss < 0.01;
  if (!clean && !repairing && !(videoLoss < 0.05 && moderateReceive)) return null;
  const ceiling = clean ? (Number.isFinite(speechLoss) && speechLoss >= 0 && speechLoss < 0.08 ? 10 : 8)
    : Math.min(repairing ? (preserveProvenHigh ? 15 : 10) : 8, appliedFps ?? 5);
  return {share: clean ? 0.8 : 0.75, ceiling};
}
// This is the single final selection owner. The browser provides already
// validated route/speech/receipt evidence; it cannot change the cap by a
// second independent cadence calculation. Neither a hold nor a fallback
// grants new camera admission. All spendable cadence requests use the same
// measured/planned speech reservation and the same framing/repair ledger.
export function planVisualCadence({budget, payloadBps, target, baseAdmitted, boundedPicture = baseAdmitted,
    appliedFps, startupCameraFps = 5, startupMotionFps = 5, earnedCadence = 5,
    mixedBase, startupVideoHold, sparseVideoRetained, startupReceiptPicture,
    motionCadence, motionCeiling = 5, motionRetainOnly, cadenceAdmission,
    moderateReceive, receiveOnly, directional, startupUnobserved,
    baseEvidence, primedLimit = 5, startupAdjustment, receiveHold, verifiedTcpReturn,
    wideAdmitted, wideFallbackCap = 24000, rttMs = null, constrainedHold = false, constrainedReturn = false, returnCadenceCeiling = 5}) {
  if (constrainedHold && target === 1) {
    // Reprice after the actual Opus plan. The provisional owner choice
    // cannot spend a byte that the final framing ledger cannot cover.
    const plan = planConstrainedCamera(budget, payloadBps, constrainedReturn, returnCadenceCeiling);
    const localRouteRttMs = Number.isFinite(rttMs) && rttMs >= 0 ? rttMs : null;
    return {lowFps: plan?.fps ?? 0, wideFps: null, payloadBps: plan?.payloadBps ?? 0, baseFps: 0,
      startupAdjustmentFps: 0, mode: plan ? constrainedReturn ? "constrained-return" : "constrained-continuity" : "constrained-unfit",
      wire: plan?.wire ?? null, recovery: plan ? {frameIntervalMs: 1000 / plan.fps, localRouteRttMs,
        framePlusRttEstimateMs: localRouteRttMs === null ? null : 1000 / plan.fps + localRouteRttMs} : null};
  }
  const applied = Number.isFinite(appliedFps) && appliedFps > 0 ? appliedFps : 5;
  const baseEligible = target === 1 && baseAdmitted === true && payloadBps === 24000;
  const wideEligible = target === 1 && wideAdmitted === true && (payloadBps === null ||
    Number.isFinite(payloadBps) && payloadBps > 24000 && payloadBps <= 100000);
  const holdOnly = !!(receiveHold || mixedBase || sparseVideoRetained || startupVideoHold);
  // The wide path reserves at least the existing admitted 24k payload, then
  // allocates optional detail only after frame overhead has been charged.
  const payload = !wideEligible && target === 1 && Number.isFinite(payloadBps) && payloadBps < 80000 ? payloadBps : 24000;
  const request = (mode, share, ceiling) => ({mode, share,
    fps: budget.maxFps(share, ceiling, payload)});
  const retain = (mode, share, ceiling) => ({...request(mode, share, ceiling),
    fps: Math.min(applied, budget.maxFps(share, ceiling, payload))});
  const emergency = {mode: "conservative-fallback", share: 0.75, fps: 5};
  const higher = (a, b) => a.fps > b.fps ? a : b.fps > a.fps ? b :
    a.mode === emergency.mode && budget.ledger(b.share, payload, b.fps).fits ? b : a;
  let selected = emergency;
  let baseFps = 5, startupAdjustmentFps = 5;
  if (baseEligible || wideEligible) {
    const motionMeasured = higher(request("measured-motion", 0.85, 8), request("measured-motion", 0.75, motionCeiling));
    const motion = motionRetainOnly ? {...motionMeasured, mode: "retained-motion", fps: Math.min(applied, motionMeasured.fps)} : motionMeasured;
    if (mixedBase) selected = retain("mixed-boundary", 0.8, 8);
    else if (startupVideoHold) selected = request("startup-picture-hold", 0.85, startupCameraFps);
    else if (sparseVideoRetained) selected = retain("sparse-video", 0.8, 8);
    else if (startupReceiptPicture) selected = motionCadence ? higher(request("startup-receipt", 0.8, 8), motion) : request("startup-receipt", 0.8, 8);
    else if (motionCadence) selected = motion;
    else if (cadenceAdmission) selected = moderateReceive ? request("moderate-receive", 0.75, 8) :
      receiveOnly ? request("receive-only", 0.75, 10) : request("earned", directional ? 0.65 : 0.8, earnedCadence);
    else if (startupUnobserved) selected = request("primed-unobserved", 0.8, startupMotionFps);
    // A verified TCP restart has already paid for the minimum 24k/5fps
    // picture at the canonical admission share. Keep that exact ledger if
    // no independent frame evidence can earn a higher cadence. Do not
    // extend any hold-only or unadmitted picture on this signal.
    if (!holdOnly && baseEligible && verifiedTcpReturn === true &&
        budget.ledger(WIRE_ADMIT_SHARE, payload, 5).fits && selected.fps === 5 &&
        !budget.ledger(selected.share, payload, 5).fits)
      selected = request("verified-tcp-return", WIRE_ADMIT_SHARE, 5);
    // Hold-only evidence can keep the previously verified/primed ceiling;
    // do not let an independent reward path promote a boundary picture.
    if (!holdOnly && baseEvidence) {
      const base = baseCadenceRequest(baseEvidence);
      if (base) {
        const candidate = request("proved-base", base.share, base.ceiling);
        baseFps = candidate.fps; selected = higher(selected, candidate);
      }
    }
    if (!holdOnly) {
      selected = higher(selected, emergency);
      if (primedLimit > 5) selected = higher(selected, request("primed-repair", 0.75, primedLimit));
    }
    if (!holdOnly && startupAdjustment) {
      const candidate = request("startup-adjustment", 0.75, 8);
      startupAdjustmentFps = candidate.fps; selected = higher(selected, candidate);
    }
    // A receive interruption is a final ceiling, not a vote that any
    // independent promotion may override. The wide path is not a bypass.
    if (receiveHold) selected = retain("receive-boundary", 0.75, 8);
  }
  let wideFps = null, finalPayload = payloadBps;
  if (wideEligible && !holdOnly) {
    const fps = budget.maxFps(0.8, earnedCadence);
    const room = budget.payloadRoom(0.8, fps);
    if (room >= 24000) {
      // Any residual cap can trade optional detail for a completely priced
      // frame cadence. Do not lose that admission merely because the result
      // is between the base and the former 80k detail boundary.
      wideFps = fps; finalPayload = Math.min(payloadBps ?? wideFallbackCap, room);
    } else {
      // No new high cadence can be justified without even the base floor.
      selected = emergency;
    }
  }
  if (holdOnly && wideEligible) finalPayload = 24000;
  const wire = wideFps !== null ? budget.ledger(0.8, finalPayload, wideFps) :
    target === 1 && (boundedPicture || holdOnly && wideEligible) ? budget.ledger(selected.share, finalPayload, selected.fps) : null;
  // Explain the interaction with packet recovery without claiming the
  // selected ICE-leg RTT is an end-to-end NACK/decoder deadline. This is
  // an estimate from the *same* applied plan, never admission authority.
  const frameIntervalMs = wire && Number.isFinite(wideFps ?? selected.fps) && (wideFps ?? selected.fps) > 0 ? 1000 / (wideFps ?? selected.fps) : null;
  const localRouteRttMs = Number.isFinite(rttMs) && rttMs >= 0 ? rttMs : null;
  const recovery = frameIntervalMs === null ? null : {frameIntervalMs, localRouteRttMs,
    framePlusRttEstimateMs: localRouteRttMs === null ? null : frameIntervalMs + localRouteRttMs};
  return {lowFps: selected.fps, wideFps, payloadBps: finalPayload, baseFps, startupAdjustmentFps,
    mode: wideFps !== null ? "wide-earned" : selected.mode, wire, recovery};
}
