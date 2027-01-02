// Inputs are immutable snapshots. All clocks are milliseconds on the sampler clock.
export const Mode = Object.freeze({
  LOCKED: "AUDIO_ONLY_LOCKED", HOLD: "AUDIO_ONLY_HOLD",
  TUNNEL_HOLD: "TUNNEL_HOLD", RURAL_SLIDE_05FPS: "RURAL_SLIDE_05FPS",
  SLIDE: "SLIDE_1FPS", BASE: "BASE_24K", HD: "ADAPTIVE_HD",
});

// Local GCC and the fresh SFU downstream ceiling describe different legs.
// A positive remote ceiling never overrides an explicitly zero local estimate.
// Unknown is distinct from zero; receipt freshness is enforced at ingestion.
export function effectivePathBwe(localBwe, receipt) {
  const local = Number.isFinite(localBwe) && localBwe >= 0 ? localBwe : null;
  const cap = receipt?.downlinkCongestion?.capBps;
  const remote = Number.isFinite(cap) && cap > 0 ? cap : null;
  if (local !== null && remote !== null) return Math.min(local, remote);
  return local ?? remote;
}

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
// Conservative upper bound (TURN/TLS IPv4 or TURN/TCP IPv6) when selected ICE
// pair metadata is missing/unmeasured. Never assume an optimistic header size.
export const UNKNOWN_TRANSPORT_HEADER_BYTES = 120;
export const VOICE_HEADER_BYTES = 48;

// One canonical owner for per-packet wire transport overhead (bytes), matching
// Chromium GCC's wire-level availableOutgoingBitrate units (RTP + extensions +
// DTLS-SRTP tag + TURN/TLS framing + L4 UDP/TCP + L3 IPv4/IPv6).
export function computeTransportOverheadBytes(path, measuredRtpHeaderBytes = null) {
  if (!path || typeof path !== "object" || (!path.localType && !path.protocol && !path.relayProtocol)) {
    return UNKNOWN_TRANSPORT_HEADER_BYTES;
  }
  // RTP fixed (12 B) + header extensions (measured from outbound-rtp.headerBytesSent when available, else 12 B)
  // + DTLS-SRTP AEAD tag (16 B; RFC 7714 AES-GCM default in Chromium, conservative vs 10 B HMAC-SHA1-80).
  const rtpHeaderBytes = Number.isFinite(measuredRtpHeaderBytes) && measuredRtpHeaderBytes >= 12 && measuredRtpHeaderBytes <= 96
    ? Math.round(measuredRtpHeaderBytes)
    : 24;
  const rtpSrtpBytes = rtpHeaderBytes + 16;
  // L3 IP header: 20 B IPv4, 40 B IPv6 (unknown family fails closed to 40 B).
  const ipBytes = path.family === "ipv4" ? 20 : 40;
  if (path.localType === "relay") {
    // Unknown relayProtocol fails closed: UDP local candidate cannot be TLS; TCP/unknown fails closed to TURN/TLS.
    const rp = path.relayProtocol || (path.protocol === "udp" ? "udp" : "tls");
    if (rp === "udp") return rtpSrtpBytes + ipBytes + 8 + 4; // UDP 8 + TURN ChannelData 4
    if (rp === "tcp") return rtpSrtpBytes + ipBytes + 32 + 6; // TCP+TS 32 + TURN ChannelData/pad 6
    return rtpSrtpBytes + ipBytes + 32 + 28; // TURN/TLS (or unknown relay): TCP+TS 32 + TURN 6 + TLS record/AEAD 22
  }
  const l4Bytes = path.protocol === "udp" ? 8 : 32; // Direct UDP 8 B or TCP+TS 32 B (unknown fails closed to TCP)
  return rtpSrtpBytes + ipBytes + l4Bytes;
}

export function computeVoiceWireBps(opusBps, overheadBytes, ptimeMs, transportHeaderBytes = VOICE_HEADER_BYTES) {
  const headerBytes = Number.isFinite(transportHeaderBytes) && transportHeaderBytes >= 0
    ? transportHeaderBytes
    : UNKNOWN_TRANSPORT_HEADER_BYTES;
  return opusBps + ((overheadBytes + headerBytes) * 8000) / ptimeMs;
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

// Retain a smaller version of a currently owned base camera only when
// the full framing/repair ledger pays for it. The caller supplies the
// existing owner's eligibility; this is a budget plan, not admission.
export function planConstrainedCamera(budget, upperPayload = 24000, returning = false) {
  const fps = 5, share = returning ? WIRE_ADMIT_SHARE : WIRE_HOLD_SHARE;
  if (!Number.isFinite(upperPayload) || upperPayload < 8000) return null;
  const room = budget.payloadRoom(share, fps);
  const payloadBps = Math.min(24000, Math.floor(upperPayload / 8000) * 8000, room);
  if (!Number.isFinite(payloadBps) || payloadBps < 8000) return null;
  const wire = budget.ledger(share, payloadBps, fps);
  return wire.fits ? {payloadBps, fps, wire} : null;
}

// A stopped outgoing picture cannot be required to furnish current video
// reports, nor depend on the other endpoint's picture being active. Use
// authenticated speech progress in both directions and independent current
// publisher delivery. A genuinely fresh adverse video report still vetoes
// the narrow return; absent/stale feedback is not a measured deficit.
export function pausedCameraSpeechRecovery({speechHealthy,remoteFresh,remoteEcho,remoteLoss,
    receive,receiveRatio,bufferMs,freshPlayout,queuePressure,lossUncertain,
    authenticatedAudioProgress,encryptedAudioProgress,wireMeasured,videoLossCap,videoFresh,videoLoss}) {
  return !!speechHealthy&&!!remoteFresh&&!remoteEcho&&Number.isFinite(remoteLoss)&&remoteLoss>=0&&remoteLoss<0.08&&
    receive?.exact===true&&Number.isFinite(receive.elapsed)&&receive.elapsed>=700&&receive.elapsed<=1500&&Number.isSafeInteger(receive.received)&&receive.received>=12&&
    Number.isFinite(receiveRatio)&&receiveRatio>=0&&receiveRatio<=0.08&&Number.isFinite(bufferMs)&&bufferMs>=0&&bufferMs<300&&
    !!freshPlayout&&!queuePressure&&!lossUncertain&&authenticatedAudioProgress&&encryptedAudioProgress&&
    wireMeasured&&videoLossCap>=1&&(!videoFresh||(Number.isFinite(videoLoss)&&videoLoss>=0&&videoLoss<0.05));
}

// A return is admitted only by two distinct, non-overlapping current
// publisher windows with a complete stricter wire ledger. The first is
// retained as evidence, not an allowance; invalid or stale data clears it.
export function advancePausedCameraReturn(pause,{plan,generation,epoch,sample,unbound,now,previousAt}) {
  if(!pause)return {pause:null,plan:null};
  const valid=plan?.wire?.fits===true&&plan.wire.share===WIRE_ADMIT_SHARE&&Number.isFinite(now)&&
    Number.isFinite(sample?.since)&&Number.isFinite(sample?.at)&&sample.since>=pause.at&&sample.since<=sample.at&&sample.at<=now&&
    (!unbound||pause.cause==="repair-measurement"&&typeof generation==="bigint"&&typeof epoch==="bigint");
  const ready=valid&&!unbound&&pause.narrowAt===previousAt&&Number.isFinite(pause.narrowThrough)&&
    sample.since>=pause.narrowThrough&&sample.at>pause.narrowThrough&&now-previousAt>=700&&now-previousAt<=1500;
  return {pause:{...pause,
    ...(valid&&unbound?{generation,publisherEpoch:epoch}:{}),
    narrowAt:valid?now:0,narrowThrough:valid?sample.at:null},plan:ready?plan:null};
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

// A verified repair can outlive the first transient consent/stat sample.
// This grants identity retention only: no camera packet or budget is admitted.
// Terminal transport failure, changed pair, or expired repair retires the owner.
export function canRememberVerifiedRepairCameraOwner({repair, selectedPairId, now,
    previousRouteTransition, pair, dtls, ice}) {
  return previousRouteTransition === true && repair?.kind === "handover" &&
    typeof selectedPairId === "string" && selectedPairId.length > 0 &&
    repair.pairId === selectedPairId && Number.isFinite(repair.at) &&
    Number.isFinite(now) && now >= repair.at && now - repair.at <= 1500 &&
    ![pair, dtls, ice].some(state => state === "failed" || state === "closed");
}

// The SFU delivery observation is independent of route readiness and the
// camera decision clock. A route change makes old measurements ineligible;
// a mere decision-clock gap does not. Keep source identity and distinguish
// missing data from a measured deficit; never infer subscriber playout from
// publisher ingress. All consumers use the same validated packet interval.
export function readPublisherDelivery({now, routeSince = null, publisherMotion,
    motionIngress, fastIngress, fallback, routeMatches = true}) {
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
  return Object.freeze({source, sample, measured: !!sample,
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
  const mixedAnchor = receipt?.version >= 8 && !rrWrite && !!mixed && exact && remoteLoss < 0.05 &&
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
    Number.isSafeInteger(scope.parameterEpoch) && typeof scope.generation === "bigint" && typeof scope.epoch === "bigint";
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
      window: Object.freeze({...pm}), mixedAnchor: !!mixedAnchor, heldSerial: anchorWrite.heldSerial,
      raw: anchorWrite.raw, merged: anchorWrite.merged, sent: pm.sent + (extendFloor ? previous.window.sent : 0),
      received: pm.received + (extendFloor ? previous.window.received : 0)}) : null;
  // All borrowing paths share the same disjoint-window and one-packet
  // boundary. A held report is not new speech evidence; no conflicting
  // or replayed write can create further credit.
  const independentWindow = disjoint && !rrWrite && !mixed && receipt?.version >= 7 &&
    previous.sent >= 30 && remoteFresh && !remoteEcho &&
    remoteLoss !== null && remoteLoss < 0.08 && videoFresh;
  const stableHeldPool = sameFloor && receipt?.version >= 8 && rrWrite.heldSerial > 0 &&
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
export const RANDOM_LOSS_BASELINE = 0.05;
export const RANDOM_LOSS_SIGMA = 2.0;

// Upper binomial confidence bound (2-sigma around 5% random loss) for an
// observed packet sample. A loss fraction at or below this bound is
// statistically indistinguishable from benign random loss.
export function randomLossUpperBound(sampleCount, baseRate = RANDOM_LOSS_BASELINE, z = RANDOM_LOSS_SIGMA) {
  if (!Number.isFinite(sampleCount) || sampleCount < 10) return baseRate;
  return Math.min(1, baseRate + z * Math.sqrt((baseRate * (1 - baseRate)) / sampleCount));
}

// Single canonical evidence rule for audio-loss camera vetoes.
// Physics: when wire headroom fits the base camera and no queue/playout
// congestion is present, cutting a 24k camera does not cure random packet
// loss. Veto an already-flowing base camera only when loss is statistically
// significant for its sample size (or consecutive intervals) OR when a
// capacity/queue signal shows video actually competes with voice.
export function evaluateAudioLossCameraVeto({
  activeFlowing = false,
  transportOk = false,
  localHealthy = false,
  concealmentOk = false,
  wireOk = false,
  sendQueuePressure = false,
  queuePressure = false,
  receiveLossRatio = null,
  receiveSampleCount = 0,
  receivePressure = false,
  receiveUncertain = false,
  highReceiveLossTicks = 0,
  remoteLoss = null,
  remoteSampleCount = 50,
  elevatedRemoteReports = 0,
  videoLoss = null,
  deliveryMeasured = false,
  deliveryRatio = null,
  deliverySampleCount = 0,
  lowDeliveryTicks = 0,
  handoverWindow = false,
  handoverDeliveryRatio = null,
  handoverDeliveryCount = 0,
}) {
  const capacityCompeting = !wireOk || !!sendQueuePressure || !!queuePressure;
  const eligible = !!activeFlowing && !!transportOk && !!localHealthy && !!concealmentOk && !capacityCompeting;

  // Moderate <=8% one-way receive loss with healthy playout does not veto
  // the flowing base picture; >8% receive loss remains significant.
  const receiveBound = 0.08;
  const receiveSignificant = !!receivePressure && (
    receiveUncertain ||
    receiveLossRatio === null ||
    receiveLossRatio > receiveBound
  );

  const validRemote = Number.isFinite(remoteLoss) && remoteLoss >= 0 && remoteLoss <= 1;
  const effectiveRemoteTicks = Math.max(1, Number.isInteger(elevatedRemoteReports) ? elevatedRemoteReports : 1);
  const remoteBound = randomLossUpperBound(Math.max(10, remoteSampleCount) * effectiveRemoteTicks);
  const remoteSignificant = !validRemote || (remoteLoss >= 0.08 && remoteLoss > remoteBound);

  const deliveryBound = lowDeliveryTicks >= 2
    ? 0.08
    : randomLossUpperBound(Math.max(10, deliverySampleCount || 38));
  const primaryDeliveryOk = deliveryMeasured && Number.isFinite(deliveryRatio) &&
    (1 - deliveryRatio) <= deliveryBound;
  const handoverDeliveryOk = handoverWindow && !deliveryMeasured &&
    Number.isFinite(handoverDeliveryRatio) && handoverDeliveryCount >= 12 &&
    (1 - handoverDeliveryRatio) <= randomLossUpperBound(handoverDeliveryCount);
  const deliveryOk = primaryDeliveryOk || handoverDeliveryOk;

  // Multi-axis corroboration: two independent loss axes exceeding their
  // baseline simultaneously (e.g. receive >8% + uplink <92%, remote >=8% +
  // uplink <92%, or remote >=8% + video >=15%) have joint p < 0.02 under
  // benign 5% random loss and indicate real path degradation.
  const receiveElevated = !!receivePressure && receiveLossRatio !== null && receiveLossRatio > 0.08;
  const remoteElevated = validRemote && remoteLoss >= 0.08;
  const deliveryElevated = deliveryMeasured && Number.isFinite(deliveryRatio) && deliveryRatio < 0.92;
  const videoElevated = Number.isFinite(videoLoss) && videoLoss >= 0.15;
  const corroborated =
    (receiveElevated && deliveryElevated) ||
    (receiveElevated && remoteElevated) ||
    (remoteElevated && deliveryElevated) ||
    (remoteElevated && videoElevated);

  const shouldVeto = !eligible || receiveSignificant || remoteSignificant || !deliveryOk || corroborated;
  return {
    eligible,
    capacityCompeting,
    receiveBound,
    remoteBound,
    deliveryBound,
    receiveSignificant,
    remoteSignificant,
    deliveryOk,
    corroborated,
    shouldVeto,
    retainBase: !shouldVeto,
  };
}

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
  if (!(receipt?.version >= 8) || !routeCurrent || !remoteFresh || remoteEcho ||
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

// A transient recovery exception is a one-shot transition, not a clean
// channel or a reusable timer. Only an independently fresh clean observation
// rearms it; changing route, repeated feedback or waiting cannot do so.
export function stepSpeechBoundary(previous, {freshClean, eligible}) {
  const used = previous?.used === true && !freshClean;
  const hold = eligible === true && !used;
  return {hold, used: used || hold};
}

// Choose the wire target before applying signalling hysteresis. Never infer a
// clean channel from missing feedback or spend unobserved packet savings.
export function selectVoicePacketization({
  bwe, overheadBytes, currentPtime = 20, opusBps = 24000, baseAudioBps = 24000,
  smoothedSpeechLoss = null, remoteLoss = smoothedSpeechLoss, localLossPressure = false,
  queuePressure = false, sinceRepairMs = Infinity, arbiterMode = Mode.BASE,
  hasActiveCamera = false, wasRemoteCollapse = false, allowSharing = true, remoteDownlinkCollapsed = false,
  transportHeaderBytes = VOICE_HEADER_BYTES,
}) {
  if (!Number.isFinite(bwe) || bwe <= 0 || !Number.isFinite(overheadBytes) || overheadBytes < 0 ||
      !Number.isFinite(opusBps) || opusBps <= 0) {
    return { targetPtime: currentPtime, reason: "unmeasured" };
  }
  if (arbiterMode === Mode.RURAL_SLIDE_05FPS) return {targetPtime: 60, reason: "rural-slides"};
  if (remoteDownlinkCollapsed) return {targetPtime: 60, reason: "remote-downlink-collapse"};
  const wire = pt => computeVoiceWireBps(opusBps, overheadBytes, pt, transportHeaderBytes);
  const budgetPtime = PTIMES_MS.find(pt => wire(pt) <= 0.8 * bwe) ?? 60;
  const wire20 = computeVoiceWireBps(baseAudioBps, overheadBytes, 20, transportHeaderBytes);
  // Residual NetEq queuePressure while already at 60 ms audio-only is a
  // draining bottleneck queue, not random packet loss; snapping 60->20 ms
  // triples E2EE+transport overhead and immediately re-floods the queue.
  const audioOnlyCollapsePtime = currentPtime === 60 && wasRemoteCollapse;
  const queueShorten = queuePressure && !audioOnlyCollapsePtime;
  if (audioOnlyCollapsePtime &&
      ((queuePressure && !(smoothedSpeechLoss >= 0.03) && !(remoteLoss >= 0.03) && !localLossPressure && !(sinceRepairMs <= 5000)) ||
       remoteLoss > 0.15 || smoothedSpeechLoss > 0.15)) {
    return { targetPtime: 60, reason: "queue-drain-hold" };
  }
  if (smoothedSpeechLoss >= 0.03 || remoteLoss >= 0.03 || localLossPressure ||
      queueShorten || sinceRepairMs <= 5000) {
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
  const { currentPtime = 20, now, bwe, opusBps = 24000, overheadBytes, transportHeaderBytes = VOICE_HEADER_BYTES } = inputs;
  const { targetPtime, reason } = selectVoicePacketization(inputs);
  const shared = reason === "clean-hd-amortization";
  const prevWireUp = !!inputs.audioOnly && previous && previous.targetPtime > previous.currentPtime &&
    previous.reason !== "clean-hd-amortization" && targetPtime > currentPtime && !shared;
  const same = previous && previous.currentPtime === currentPtime &&
    now > previous.at && now - previous.at <= 3000 &&
    ((previous.targetPtime === targetPtime && previous.reason === reason) || prevWireUp);
  const state = { at: now, currentPtime, targetPtime, reason,
    since: same ? previous.since : now, ticks: same ? previous.ticks + 1 : 1 };
  const overheadMarginBps = Number.isFinite(overheadBytes) && overheadBytes >= 0
    ? Math.round(computeVoiceWireBps(0, overheadBytes, currentPtime, transportHeaderBytes) * 0.1) : 0;
  const wireOverflow = !!inputs.audioOnly && !shared && Number.isFinite(bwe) && bwe > 0 &&
    Number.isFinite(overheadBytes) && overheadBytes >= 0 &&
    Number.isFinite(opusBps) && opusBps > 0 &&
    computeVoiceWireBps(opusBps, overheadBytes, currentPtime, transportHeaderBytes) > bwe - overheadMarginBps;
  const urgentDrain = reason === "remote-downlink-collapse";
  const neededTicks = (urgentDrain || wireOverflow) ? 1 : (shared ? 4 : 2);
  if (targetPtime > currentPtime && state.ticks >= neededTicks)
    return { state, apply: targetPtime, reason: urgentDrain ? reason : (shared ? "shared-video-budget" : "wire-budget") };
  if (targetPtime < currentPtime) {
    // Audio-only 60 ms is collapse protection: never snap 60->20 ms in one tick
    // on residual EWMA loss/queue pressure (triples wire overhead and re-floods
    // a congested downlink); step down through the normal 20 s healthy dwell.
    if (reason === "loss-protects-short-packets" && !(currentPtime === 60 && inputs.wasRemoteCollapse === true))
      return { state, apply: 20, reason };
    const next = PTIMES_MS[PTIMES_MS.indexOf(currentPtime) - 1];
    if (computeVoiceWireBps(opusBps, overheadBytes, next, transportHeaderBytes) > bwe * 0.7) state.since = now;
    else if (now - state.since >= 20000) return { state, apply: next, reason: "healthy" };
  }
  return { state, apply: null };
}

export function evaluateLocalAudioHealth({
  playout, queuePressure, concealedPct, jbMs, prevBadPlayoutTicks = 0,
  drainingJitterBuffer = false,
}) {
  // Missing samples cannot establish a healthy window.
  if (!playout || queuePressure || !Number.isFinite(jbMs) || jbMs < 0 || (jbMs >= 300 && !drainingJitterBuffer) ||
      !Number.isFinite(concealedPct) || concealedPct < 0 || concealedPct >= 20)
    return { healthy: false, badTicks: prevBadPlayoutTicks + 1 };
  if (concealedPct < 10) return { healthy: true, badTicks: 0 };
  return { healthy: prevBadPlayoutTicks === 0, badTicks: prevBadPlayoutTicks + 1 };
}

// A recovered short-window receive proof is retention-only. It cannot
// erase coarse speech impairment, authorize a new camera or bypass current
// congestion, loss, user/device/route boundaries or the strict wire ledger.
// A local concealment-only veto may be transient even when it interrupts
// a more detailed, previously owned picture. Its eligibility is independent
// of the rate that was applied. A moderate receive loss can arm an already
// paused episode, but retention still requires zero current receive loss,
// and any actual return requires two new clean windows and the wire ledger.
// Observation owns no bitrate or admission. A genuine local speech veto
// may have *active* pressure at the instant video is stopped. Preserve the
// exact prior owner for bounded observation, not its stale network state.
// Every actual resume still requires evaluateOwnedSpeechRecovery's fresh
// post-pause playout, publisher, downstream and wire proof.
export function canObserveOwnedSpeechRecovery({ownedBase,localVeto,routeOk}){
  return ownedBase===true&&localVeto===true&&routeOk===true;
}
export function canArmOwnedSpeechRecovery({ownedBase,localVeto,routeOk,
  currentPlayout,receiveExact,receiveLoss,remoteLoss,remoteFresh,remoteEcho,
  deliveryMeasured,deliveryRatio,strictWireOk,queueOrLossPressure,videoHealthy,uplinkProgress}){
  return ownedBase===true&&localVeto===true&&routeOk===true&&currentPlayout===true&&receiveExact===true&&Number.isFinite(receiveLoss)&&receiveLoss>=0&&receiveLoss<0.08&&
    Number.isFinite(remoteLoss)&&remoteLoss>=0&&remoteLoss<0.01&&remoteFresh===true&&!remoteEcho&&
    deliveryMeasured===true&&Number.isFinite(deliveryRatio)&&deliveryRatio>=0.98&&strictWireOk===true&&
    !queueOrLossPressure&&videoHealthy===true&&uplinkProgress===true;
}
function currentShortPlayout(proof){
  return !!proof&&Number.isInteger(proof.windows)&&proof.windows>=2&&
    Number.isFinite(proof.spanMs)&&proof.spanMs>=120&&Number.isFinite(proof.ageMs)&&proof.ageMs>=0&&proof.ageMs<=125;
}
export function retainBaseAfterCurrentPlayoutRecovery(gate){
  return gate.receiveLoss===0&&!gate.receiveLossHold&&currentShortPlayout(gate.proof)&&canArmOwnedSpeechRecovery(gate);
}

// A physically promoted standby has no comparable previous browser sample.
// Only preserve its already applied, bounded prime through that first
// baseline. Current authenticated progress and conservative voice wire
// reservation are mandatory; no old-route measurement, new admission,
// promotion or unknown/severe current speech is granted credit.
// Only the first new-leg baseline may use a nominated selected pair's
// completed consent evidence without a previous active-peer sample. This is
// NOT admission or consent for a failed/unselected pair; the caller also
// requires exact acknowledged standby ownership and fresh authenticated media.
export function standbyPrimeRouteReady({physicalConnected,pair,pairId,pairNominated,consentResponses,tunnelHold}){
  if(physicalConnected!==true||tunnelHold||typeof pairId!=="string"||!pairId)return false;
  return pair==="succeeded"||(pair==="in-progress"&&pairNominated===true&&
    Number.isSafeInteger(consentResponses)&&consentResponses>0);
}

// An acknowledged new physical peer can own a bounded prime before its
// first comparable statistics window. If pressure vetoes that prime, retain
// only its identity for the same paused-camera recovery owner. No budget or
// network evidence is carried over; the post-pause admission rules still run.
export function canRememberStandbyPrimeOwner({firstBaseline,ownedPrime,routeOk,elapsed,authenticated,
    audioCounters,cap,fps}){
  return firstBaseline===true&&ownedPrime===true&&routeOk===true&&authenticated===true&&audioCounters===true&&
    Number.isFinite(elapsed)&&elapsed>=120&&elapsed<=1500&&cap===STARTUP_CAMERA_BPS&&
    Number.isFinite(fps)&&fps>0&&fps<=STARTUP_MOTION_FPS;
}

export function canRetainStandbyPrimeBaseline({firstBaseline,ownedPrime,routeOk,elapsed,authenticated,
    audioCounters,receiveLoss,concealedRatio,remoteFresh,remoteLoss,blocked,
    bwe,voiceReserveBps,overheadPerFrameBps,cap,fps}){
  if(firstBaseline!==true||ownedPrime!==true||routeOk!==true||authenticated!==true||audioCounters!==true||blocked||
     !Number.isFinite(elapsed)||elapsed<120||elapsed>1500||
     !Number.isFinite(receiveLoss)||receiveLoss<0||receiveLoss>=0.08||
     !Number.isFinite(concealedRatio)||concealedRatio<0||concealedRatio>=0.10||
     remoteFresh!==true||!Number.isFinite(remoteLoss)||remoteLoss<0||remoteLoss>=0.08||
     !Number.isFinite(voiceReserveBps)||voiceReserveBps<=0||
     !Number.isFinite(cap)||cap<=0||cap>STARTUP_CAMERA_BPS||
     !Number.isFinite(fps)||fps<=0||fps>STARTUP_MOTION_FPS)return false;
  return createCameraWireBudget({bwe,voiceReserveBps,overheadPerFrameBps})
    .ledger(WIRE_ADMIT_SHARE,cap,fps).fits;
}

// Re-enter only the explicitly fenced previous sender after a proved
// local-speech-only pause. No camera admission credit comes from the
// historical interval or the peer's video. Current receive, publisher,
// downstream report and strict wire observations all have to agree.
export function evaluateOwnedSpeechRecovery({armed,scopeCurrent,attempted,pausedAt,now,proof,
    publisher,remoteCurrent,uplinkProgress,queueOrLossPressure,videoHealthy,
    bwe,voiceReserveBps,overheadPerFrameBps,pausedBudget}){
  const no=(reason,wire=null)=>Object.freeze({plan:null,reason,wire});
  if(armed!==true||scopeCurrent!==true||attempted||!Number.isFinite(pausedAt)||
     !Number.isFinite(now)||now<pausedAt||now-pausedAt>1500)return no("scope");
  if(!currentShortPlayout(proof))return no("playout");
  if(remoteCurrent!==true)return no("remote-speech");
  if(uplinkProgress!==true)return no("uplink-progress");
  if(queueOrLossPressure||videoHealthy!==true)return no("pressure");
  if(!pausedBudget?.audio||pausedBudget.camera?.active!==false||pausedBudget.screen?.active!==false)return no("paused-budget");
  if(!publisher)return no("publisher-missing");
  if(!Number.isFinite(publisher.at)||!Number.isFinite(publisher.since)||
     publisher.at<pausedAt+120||publisher.at>now||now-publisher.at>250||
     publisher.at-publisher.since<400||publisher.at-publisher.since>750)return no("publisher-time");
  if(!Number.isSafeInteger(publisher.sent)||publisher.sent<12||
     !Number.isSafeInteger(publisher.received)||publisher.received>publisher.sent||
     publisher.received/publisher.sent<0.98)return no("publisher-delivery");
  const wire=createCameraWireBudget({bwe,voiceReserveBps,overheadPerFrameBps})
    .ledger(WIRE_ADMIT_SHARE,STARTUP_CAMERA_BPS,STARTUP_CAMERA_FPS);
  if(!wire.fits)return no("wire",wire);
  const intent=computeCameraIntentBudget({restore:true,currentQuality:0});
  // Audio and screen stay the already committed decisions; only the
  // exact camera owner receives the existing bounded restore geometry.
  const budget=Object.freeze({...pausedBudget,
    camera:Object.freeze({...pausedBudget.camera,...intent.camera,tier:1,baseMaxBitrate:STARTUP_CAMERA_BPS}),
    upApplied:false,reasons:Object.freeze(["resume-current-speech"])});
  return Object.freeze({plan:Object.freeze({wire,intent,budget}),reason:"ready",wire});
}
export function planOwnedSpeechRecovery(input){return evaluateOwnedSpeechRecovery(input).plan;}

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
  let severeReports = reset ? 0 : previous.severeReports ?? 0;
  let elevatedReports = reset ? 0 : previous.elevatedReports ?? 0;
  let remoteCollapse = reset ? false : previous.remoteCollapse === true;
  let directionalSerial = reset ? null : previous.directionalSerial ?? null;
  let directionalSevere = reset ? 0 : previous.directionalSevere ?? 0;
  let directionalZero = reset ? 0 : previous.directionalZero ?? 0;
  let directionalCollapse = reset ? false : previous.directionalCollapse === true;
  let echoSevereTicks = reset ? 0 : previous.echoSevereTicks ?? 0;
  let collapseSample = null;
  if (raw.pairId && raw.audioSender && raw.fresh && !raw.echo &&
      Number.isFinite(raw.loss) && raw.loss >= 0 && raw.loss <= 1) {
    loss = loss === null ? raw.loss : 0.35 * raw.loss + 0.65 * loss;
    // A positive EWMA multiplied by 0.65 never reaches exact zero in
    // practice. Retire only the tail below half an RTCP fraction-lost
    // unit after three independent zero reports. Never round a loss away.
    zeroReports = raw.loss === 0 ? Math.min(3, zeroReports + 1) : 0;
    if (zeroReports === 3 && loss < 0.5 / 256) loss = 0;
    elevatedReports = raw.loss >= 0.08 ? Math.min(10, elevatedReports + 1) : 0;
    severeSince = raw.loss > 0.15 ? (severeSince ?? raw.now) : null;
    collapseSample = raw.loss;
  }
  // An unimpaired sender on a lossless uplink sees packetsLost === 0 across
  // distinct remote downlink reports; when the SFU's authenticated directional
  // receipt advances its serial, it proves a new independent subscriber RR
  // even if Chrome's remote-inbound-rtp repeated the same fraction with lost=0.
  if (raw.pairId && raw.audioSender &&
      Number.isInteger(raw.directionalSerial) && raw.directionalSerial > 0 &&
      raw.directionalSerial !== directionalSerial &&
      Number.isFinite(raw.directionalLoss) && raw.directionalLoss >= 0 && raw.directionalLoss <= 1) {
    directionalSerial = raw.directionalSerial;
    directionalSevere = raw.directionalLoss > 0.15 ? Math.min(10, directionalSevere + 1) : (raw.directionalLoss < 0.08 ? 0 : directionalSevere);
    directionalZero = raw.directionalLoss === 0 ? Math.min(3, directionalZero + 1) : 0;
    if (directionalSevere >= 2 || (raw.directionalLoss > 0.15 && raw.queuePressure === true)) { directionalCollapse = true; remoteCollapse = true; }

    else if (directionalZero >= 2) { directionalCollapse = false; if (zeroReports >= 2) remoteCollapse = false; }
    collapseSample = collapseSample === null ? raw.directionalLoss : Math.max(collapseSample, raw.directionalLoss);
  }
  if (raw.pairId && raw.audioSender && raw.echo && Number.isFinite(raw.loss) && raw.loss >= 50 / 256 && severeReports >= 1) {
    echoSevereTicks = Math.min(10, echoSevereTicks + 1);
    if (echoSevereTicks >= 2) remoteCollapse = true;
  } else if (raw.fresh && !raw.echo && Number.isFinite(raw.loss) && raw.loss < 0.08) {
    echoSevereTicks = 0;
  }
  if (collapseSample !== null) {
    severeReports = collapseSample > 0.15 ? Math.min(10, severeReports + 1) : (collapseSample < 0.08 ? 0 : severeReports);
    // Proven remote downlink collapse: three consecutive fresh audio receiver
    // reports above 15% loss prove the remote downlink cannot carry the
    // current voice wire rate. Hold collapse protection until three
    // independent zero-loss reports prove the remote downlink recovered,
    // preventing oscillation once lower voice wire rate reduces packet loss.
    if (severeReports >= 3 || (collapseSample > 0.15 && raw.queuePressure === true)) remoteCollapse = true;
    else if (zeroReports >= 3 || directionalZero >= 3) { remoteCollapse = false; directionalCollapse = false; }
  }
  return { pairId: raw.pairId, sender: raw.audioSender, repair: raw.repair, loss, severeSince, zeroReports, severeReports, elevatedReports, remoteCollapse, directionalSerial, directionalSevere, directionalZero, directionalCollapse, echoSevereTicks };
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
  currentAudioBps = 0,
}) {
  const bweThreshold = currentAudioBps >= 96000 ? 1350000 : 1500000;
  return localAudioHealthy && !queuePressure && smoothedSpeechLoss === 0 && videoLoss === 0 &&
    targetVideoTier >= 3 && videoCapBps >= 700000 && Number.isFinite(bwe) && bwe >= bweThreshold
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
  const narrow = bwe >= 60000 && ((bwe <= 110000 && (!admission || !admission.tier || budget < 24000)) ||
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
    wideAdmitted, wideFallbackCap = 24000, rttMs = null, rttRepairAllowed = true, rttLoss = null, constrainedHold = false, constrainedReturn = false}) {
  if (constrainedHold && target === 1) {
    // Reprice after the actual Opus plan. The provisional owner choice
    // cannot spend a byte that the final framing ledger cannot cover.
    const plan = planConstrainedCamera(budget, payloadBps, constrainedReturn);
    const localRouteRttMs = Number.isFinite(rttMs) && rttMs >= 0 ? rttMs : null;
    return {lowFps: plan?.fps ?? 0, wideFps: null, payloadBps: plan?.payloadBps ?? 0, baseFps: 0,
      startupAdjustmentFps: 0, mode: plan ? constrainedReturn ? "constrained-return" : "constrained-continuity" : "constrained-unfit",
      wire: plan?.wire ?? null, recovery: plan ? {frameIntervalMs: 200, localRouteRttMs,
        framePlusRttEstimateMs: localRouteRttMs === null ? null : 200 + localRouteRttMs} : null};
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
    // On routes where 5 fps leaves no margin to recover a single lost packet
    // within the 500 ms continuity envelope (2 * 1000 / fps + rttMs >= 480,
    // allowing one ~20 ms decode/vsync frame of jitter), keep an admitted 24k
    // base camera at a paid cadence up to 8 fps when it meets the budget.
    const lossObs = rttLoss ?? baseEvidence;
    const rttLossPresent = !!lossObs &&
      ((Number.isFinite(lossObs.videoLoss) && lossObs.videoLoss >= 0.01 && lossObs.videoLoss < 0.20) ||
       ((Number.isFinite(lossObs.speechLoss) && lossObs.speechLoss >= 0.01 && lossObs.speechLoss < 0.08 ||
         Number.isFinite(lossObs.publisherLoss) && lossObs.publisherLoss >= 0.01 && lossObs.publisherLoss <= 0.08 &&
           Number.isFinite(lossObs.speechLoss) && lossObs.speechLoss >= 0 && lossObs.speechLoss < 0.08) &&
         (!Number.isFinite(lossObs.videoLoss) || lossObs.videoLoss < 0.20)));
    if (!holdOnly && baseEligible && rttRepairAllowed && rttLossPresent && Number.isFinite(rttMs) && rttMs >= 0 &&
        selected.fps < 8 && 2 * 1000 / selected.fps + rttMs >= 480) {
      // Price the best available cadence up to the existing ceiling. A
      // paid seven-fps plan can meet the same repair estimate when eight
      // cannot; neither an unpaid cadence nor a relaxed payload is admitted.
      const repair = request("rtt-repair-floor", 0.75, 8);
      if (budget.ledger(repair.share, payload, repair.fps).fits &&
          (repair.fps === 8 || 2 * 1000 / repair.fps + rttMs < 480))
        selected = higher(selected, repair);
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


// ---------------------------------------------------------------------------
// Block 4: Canonical MediaBudget verdict & cap tables (single decision owner)
// ---------------------------------------------------------------------------

export const AUDIO_TIER_BPS = Object.freeze([24000, 40000, 48000, 56000, 64000]);
export const VIDEO_TIER_FLOOR_BPS = Object.freeze([0, 100000, 300000, 700000, 1500000]);
export const BOUNDED_CAMERA_GEOMETRY = Object.freeze({ maxFramerate: 8, scaleResolutionDownBy: 4 });
export const STARTUP_CAMERA_BPS = 24000;
export const STARTUP_CAMERA_FPS = 5;
export const STARTUP_MOTION_FPS = 12;

export const CAMERA_TIER_CAPS = Object.freeze([
  Object.freeze({ active: false, maxBitrate: 12000, maxFramerate: 3, scaleResolutionDownBy: 4 }),
  Object.freeze({ maxBitrate: 100000, maxFramerate: 8, scaleResolutionDownBy: 3 }),
  Object.freeze({ maxBitrate: 300000, maxFramerate: 15, scaleResolutionDownBy: 2 }),
  Object.freeze({ maxBitrate: 700000, maxFramerate: 24, scaleResolutionDownBy: 1.5 }),
  Object.freeze({ maxBitrate: 1500000, maxFramerate: 30, scaleResolutionDownBy: 1 }),
]);

export const CAMERA_DETAIL_CAPS = Object.freeze([
  null,
  Object.freeze({ maxBitrate: 144000, maxFramerate: 12, scaleResolutionDownBy: 2.5 }),
  Object.freeze({ maxBitrate: 450000, maxFramerate: 20, scaleResolutionDownBy: 1.75 }),
  Object.freeze({ maxBitrate: 1050000, maxFramerate: 30, scaleResolutionDownBy: 1.25 }),
  Object.freeze({ maxBitrate: 2200000, maxFramerate: 30, scaleResolutionDownBy: 1 }),
]);

export const SCREEN_TIER_CAPS = Object.freeze([
  null,
  Object.freeze({ maxBitrate: 150000, maxFramerate: 2 }),
  Object.freeze({ maxBitrate: 400000, maxFramerate: 3 }),
  Object.freeze({ maxBitrate: 800000, maxFramerate: 5 }),
  Object.freeze({ maxBitrate: 1200000, maxFramerate: 5 }),
]);

/**
 * Pure single-owner MediaBudget verdict produced from an immutable snapshot.
 * Preserves the exact numerical policy (cap tables, 24k base, speech priority,
 * screen-share split) while resolving competing override contradictions with
 * explicit, mutually exclusive precedence:
 *   tier 0 (audio-only) > slideMode > thumbnail > probing > normal/bounded/detail.
 */
export function computeMediaBudget(snapshot) {
  const {
    target = 0,
    audioTier = 0,
    audioCap = AUDIO_TIER_BPS[0],
    ptime = 20,
    fec = true,
    dtx = false,
    improve = false,
    extraBps = 0,
    videoCap = null,
    boundedFps = BOUNDED_CAMERA_GEOMETRY.maxFramerate,
    wideMotionFps = null,
    fasterLowCamera = false,
    upCap = 0,
    routeCameraLimit = false,
    upResidual = false,
    thumbnail = false,
    probing = false,
    probeRoom = 0,
    residual = 0,
    slideMode = false,
    slideCap = STARTUP_CAMERA_BPS,
    slideFps = 1,
    screenOn = false,
    screenBps = 0,
    screenReduced = true,
    previousScreen = 0,
    availableVideo = null,
    cameraRoom = 0,
    priorScreenCameraCap = 0,
    hidden = false,
    tunnelHold = false,
    cameraIntent = true,
    trackLive = true,
  } = snapshot || {};

  const tier = Math.max(0, Math.min(CAMERA_TIER_CAPS.length - 1, Math.trunc(Number(target) || 0)));
  const reasons = [];

  let cam = { ...CAMERA_TIER_CAPS[tier] };
  let upApplied = false;

  if (tier === 0) {
    cam = { active: false, maxBitrate: 12000, maxFramerate: 3, scaleResolutionDownBy: 4 };
    reasons.push("tier-0-audio-only");
  } else if (slideMode) {
    // Explicit extreme rural/slide mode takes precedence over detail, probe,
    // thumbnail and upward-probe overrides so competing paths cannot clobber it.
    cam = {
      maxBitrate: slideCap,
      maxFramerate: slideFps,
      scaleResolutionDownBy: BOUNDED_CAMERA_GEOMETRY.scaleResolutionDownBy,
    };
    reasons.push("slide-mode");
  } else if (thumbnail) {
    if (videoCap !== null) {
      cam = { ...cam, ...BOUNDED_CAMERA_GEOMETRY, maxBitrate: videoCap };
    }
    cam.maxFramerate = 2;
    cam.scaleResolutionDownBy = 6;
    reasons.push("thumbnail-probe");
  } else if (probing) {
    if (videoCap !== null) {
      cam = { ...cam, ...BOUNDED_CAMERA_GEOMETRY, maxBitrate: videoCap };
    }
    cam.maxBitrate = Math.min(Math.max(STARTUP_CAMERA_BPS, probeRoom), cam.maxBitrate, Math.max(STARTUP_CAMERA_BPS, residual + 16000));
    cam.maxFramerate = 5;
    cam.scaleResolutionDownBy = 4;
    reasons.push("bounded-probe");
  } else {
    const extra = CAMERA_DETAIL_CAPS[tier];
    const nextFloor = VIDEO_TIER_FLOOR_BPS[tier + 1];
    if (improve && extra) {
      Object.assign(cam, extraBps >= extra.maxBitrate ? extra : {}, { maxBitrate: extraBps });
      if (nextFloor && extraBps >= 0.66 * nextFloor && CAMERA_TIER_CAPS[tier + 1]) {
        Object.assign(cam, {
          maxFramerate: CAMERA_TIER_CAPS[tier + 1].maxFramerate,
          scaleResolutionDownBy: CAMERA_TIER_CAPS[tier + 1].scaleResolutionDownBy,
        });
      }
      reasons.push("detail-uplift");
    }
    if (videoCap !== null) {
      Object.assign(cam, BOUNDED_CAMERA_GEOMETRY, {
        maxBitrate: videoCap,
        maxFramerate: boundedFps,
        scaleResolutionDownBy:
          wideMotionFps !== null || (videoCap < 80000 && fasterLowCamera)
            ? 5
            : BOUNDED_CAMERA_GEOMETRY.scaleResolutionDownBy,
      });
      reasons.push("bounded-camera");
    }
    upApplied = Boolean(
      upCap > 0 && !routeCameraLimit && tier === 1 && !improve && (videoCap === null || upResidual)
    );
    if (upApplied) {
      cam.maxBitrate = Math.max(cam.maxBitrate, upCap);
      reasons.push("upward-probe");
    }
    if (reasons.length === 0) reasons.push(`tier-${tier}`);
  }

  const baseCameraBps = cam.maxBitrate;
  const effectiveScreenBps = screenOn && tier > 0 ? Math.max(0, Math.floor(screenBps)) : 0;
  const cameraCap = screenOn
    ? Math.min(
        Math.round(baseCameraBps / 2),
        availableVideo === null
          ? Math.max(0, priorScreenCameraCap)
          : Math.max(0, Math.min(cameraRoom, availableVideo - (screenReduced ? effectiveScreenBps : previousScreen)))
      )
    : baseCameraBps;
  if (screenOn) reasons.push(tier === 0 ? "screen-paused-audio-only" : "screen-share-split");

  const cameraActive = Boolean(
    !hidden && !tunnelHold && tier !== 0 && cameraCap > 0 && trackLive && cameraIntent
  );
  if (hidden) reasons.push("tab-hidden");
  if (tunnelHold) reasons.push("tunnel-hold");

  const screenTierCap = SCREEN_TIER_CAPS[tier];
  const screenActive = Boolean(screenOn && tier > 0 && effectiveScreenBps > 0 && screenTierCap);

  return Object.freeze({
    audio: Object.freeze({
      tier: audioTier,
      maxBitrate: audioCap,
      priority: "high",
      networkPriority: "high",
      ptime,
      fec: Boolean(fec),
      dtx: Boolean(dtx),
    }),
    camera: Object.freeze({
      tier,
      active: cameraActive,
      baseMaxBitrate: baseCameraBps,
      maxBitrate: cameraCap,
      maxFramerate: cam.maxFramerate,
      scaleResolutionDownBy: cam.scaleResolutionDownBy,
      priority: "low",
      networkPriority: "low",
    }),
    screen: Object.freeze({
      tier,
      active: screenActive,
      maxBitrate: screenActive ? effectiveScreenBps : 0,
      maxFramerate: screenActive ? screenTierCap.maxFramerate : null,
      scaleResolutionDownBy: 1,
      priority: "medium",
      networkPriority: "medium",
      degradationPreference: "maintain-resolution",
    }),
    upApplied,
    reasons: Object.freeze(reasons),
  });
}

/**
 * Pure single-owner verdict for immediate camera intent changes (pause,
 * visibility/tunnel restore, startup prime, verification bound).
 * Returns both the camera encoding spec and any synchronized arbiterStatePatch
 * so camera intent transitions can never desync arbiterState from applied caps.
 */
/**
 * Pure arbiter-owned steady-state hysteresis & dwell guard for MediaBudget
 * verdicts. Prevents non-adverse 1-tick geometry/FPS oscillations (e.g.
 * 15fps/scale5 <-> 8fps/scale4) and sub-threshold bitrate quantization chatter
 * (e.g. 40k <-> 48k from +/-1-2 kbps measuredWireBps jitter) from resetting
 * the encoder on every tick. Never delays adverse downgrades, tier changes,
 * active/inactive transitions, or audio protection changes.
 */
export function stabilizeMediaBudget(previous, candidate, {
  now = 0,
  lastChangeAt = 0,
  adverse = false,
  detailActive = false,
  bitrateDwellMs = 10000,
  bitrateDeadbandBps = 16000,
  modeDwellMs = 10000,
  modeConfirmTicks = 2,
  stabilityState = null,
} = {}) {
  const clearPending = () => {
    if (stabilityState) {
      stabilityState.pendingKey = null;
      stabilityState.pendingTicks = 0;
    }
  };
  if (!previous || !candidate || adverse || detailActive) {
    clearPending();
    return candidate;
  }
  const prevCam = previous.camera;
  const nextCam = candidate.camera;
  if (!prevCam || !nextCam) {
    clearPending();
    return candidate;
  }
  // Never delay active toggles, tier changes, screen toggles, audio changes,
  // or startup 24k transitions.
  if (
    prevCam.active !== nextCam.active ||
    !nextCam.active ||
    prevCam.tier !== nextCam.tier ||
    Boolean(previous.screen?.active) !== Boolean(candidate.screen?.active) ||
    previous.audio?.maxBitrate !== candidate.audio?.maxBitrate ||
    // Startup-floor bitrate transitions (into or out of 24k) stay immediate.
    (prevCam.maxBitrate === STARTUP_CAMERA_BPS) !== (nextCam.maxBitrate === STARTUP_CAMERA_BPS)
      && prevCam.maxFramerate === nextCam.maxFramerate
      && prevCam.scaleResolutionDownBy === nextCam.scaleResolutionDownBy
  ) {
    clearPending();
    return candidate;
  }
  const elapsed = Number.isFinite(now) && Number.isFinite(lastChangeAt) ? now - lastChangeAt : Infinity;
  const geometryChanged =
    prevCam.maxFramerate !== nextCam.maxFramerate ||
    prevCam.scaleResolutionDownBy !== nextCam.scaleResolutionDownBy;
  if (geometryChanged) {
    // Non-adverse same-tier geometry/FPS flips (e.g. 15fps/scale5 <-> 8fps/scale4
    // from a 1-tick RTCP RR freshness cliff) force a VP8 encoder reset and keyframe.
    // Require both consecutive-tick confirmation and minimum mode dwell before switching.
    const key = `${nextCam.maxFramerate ?? "x"}:${nextCam.scaleResolutionDownBy ?? "x"}`;
    let ticks = 1;
    if (stabilityState) {
      ticks = stabilityState.pendingKey === key ? (stabilityState.pendingTicks || 0) + 1 : 1;
      stabilityState.pendingKey = key;
      stabilityState.pendingTicks = ticks;
    }
    const startupFloorFpsDrop =
      (prevCam.maxBitrate === STARTUP_CAMERA_BPS || nextCam.maxBitrate === STARTUP_CAMERA_BPS) &&
      Number.isFinite(nextCam.maxFramerate) && Number.isFinite(prevCam.maxFramerate) &&
      nextCam.maxFramerate < prevCam.maxFramerate;
    if (startupFloorFpsDrop) {
      clearPending();
      return candidate;
    }
    const dwellBlocked = elapsed >= 0 && elapsed < modeDwellMs;
    const confirmBlocked = stabilityState ? ticks < modeConfirmTicks : false;
    if (dwellBlocked || confirmBlocked) {
      return Object.freeze({
        ...candidate,
        camera: prevCam,
        upApplied: previous.upApplied,
        reasons: Object.freeze([...(candidate.reasons || []), "steady-mode-hysteresis"]),
      });
    }
    clearPending();
    return candidate;
  }
  clearPending();
  const bitrateDelta = Math.abs((nextCam.maxBitrate || 0) - (prevCam.maxBitrate || 0));
  if (bitrateDelta > 0 && bitrateDelta < bitrateDeadbandBps && elapsed >= 0 && elapsed < bitrateDwellMs) {
    return Object.freeze({
      ...candidate,
      camera: prevCam,
      upApplied: previous.upApplied,
      reasons: Object.freeze([...(candidate.reasons || []), "steady-bitrate-deadband"]),
    });
  }
  return candidate;
}

/**
 * Pure arbiter-owned exit path from AUDIO_ONLY_LOCKED / AUDIO_ONLY_HOLD after
 * a bandwidth collapse. While camera is inactive, GCC only observes audio-only
 * send rate (~28-40 kbps) and cannot discover recovered link capacity without
 * a bounded video probe (chicken-and-egg deadlock). Admits a bounded 24k/5fps
 * probe only when speech is demonstrably clean (>= 3 clean reports, 0 outbound
 * loss, no queue/loss pressure, route alive, arbiter hold cleared). Respects
 * exponential backoff after any failed probe so truly constrained links are
 * never spammed.
 */
export function shouldStartAudioOnlyRecoveryProbe({
  quality = null,
  target = 0,
  pathReady = false,
  localAudioHealthy = false,
  held = false,
  cpuLimited = false,
  sendQueuePressure = false,
  hidden = false,
  screenOn = false,
  validBwe = false,
  bwe = 0,
  probeFits = false,
  now = 0,
  nextAt = 0,
  probeFailures = 0,
  lastAudioOnlyAt = 0,
  hadVideoOnPair = false,
  minAudioOnlyDwellMs = 3000,
} = {}) {
  if (quality !== 0 || target !== 0 || !pathReady || cpuLimited || sendQueuePressure) return false;
  // Standard canonical backoff probe when BWE already fits voice + 24k.
  if (probeFits && nextAt > 0 && now >= nextAt) return true;
  // GCC-unstall recovery probe: when a previously proven video link collapsed
  // to audio-only and GCC is stalled below probeFits (e.g. 30-115 kbps with
  // real L3+L4 transport overhead), admit a bounded 24k/5fps probe once speech
  // is demonstrably clean, arbiter hold is cleared, and any prior failure
  // backoff has expired.
  if (
    !probeFits &&
    (probeFailures === 0 || (nextAt > 0 && now >= nextAt)) &&
    hadVideoOnPair &&
    localAudioHealthy &&
    !held &&
    !hidden &&
    !screenOn &&
    validBwe &&
    bwe >= 30000 &&
    bwe < 80000 &&
    lastAudioOnlyAt > 0 &&
    now - lastAudioOnlyAt >= minAudioOnlyDwellMs
  ) {
    return true;
  }
  return false;
}

/**
 * Pure arbiter decision for immediate base-tier camera resume when a tab
 * transitions from document.hidden=true back to visible. While hidden, the 1 s
 * stats loop forces target=0 / quality=0, overwriting the pre-hidden tier.
 * Resumes immediately to BASE_24K only when the camera was active (or starting
 * up) before hiding and current speech/route/budget health still permits base
 * video. Never forces video onto a speech-starved or broken link.
 */
export function shouldResumeCameraOnVisibility({
  hadCameraBeforeHidden = false,
  canSendCamera = false,
  hidden = false,
  tunnelHold = false,
  restarting = false,
  held = false,
  audioQueuePressure = false,
  audioLossPressure = false,
  audioOutboundLossPressure = false,
  aRemoteLoss = null,
  bwe = null,
  voiceWireBps = 0,
  routeAlive = true,
  cpuLimited = false,
} = {}) {
  if (
    !hadCameraBeforeHidden ||
    !canSendCamera ||
    hidden ||
    tunnelHold ||
    restarting ||
    held ||
    audioQueuePressure ||
    audioLossPressure ||
    audioOutboundLossPressure ||
    cpuLimited ||
    !routeAlive
  ) {
    return false;
  }
  if (aRemoteLoss !== null && Number.isFinite(aRemoteLoss) && aRemoteLoss >= 0.08) {
    return false;
  }
  const reserveVoice = Number.isFinite(voiceWireBps) && voiceWireBps > 0 ? voiceWireBps : 0;
  if (bwe !== null && Number.isFinite(bwe) && bwe < reserveVoice + STARTUP_CAMERA_BPS) {
    return false;
  }
  return true;
}

export function computeCameraIntentBudget({
  paused = false,
  pauseFor = false,
  restore = false,
  primeStartup = false,
  boundForVerification = false,
  currentQuality = null,
  trackLive = true,
  cameraIntent = true,
} = {}) {
  const on = Boolean(!paused && !pauseFor && trackLive && cameraIntent && (currentQuality !== 0 || restore));
  const boundedGeometry = Boolean(primeStartup || boundForVerification || restore);
  const primeFps = primeStartup && !boundForVerification ? STARTUP_MOTION_FPS : STARTUP_CAMERA_FPS;
  const clampStrict = Boolean((primeStartup || boundForVerification) && !restore);
  const reasons = [];
  if (paused) reasons.push("paused-guard");
  if (pauseFor) reasons.push("verification-pause");
  if (restore) reasons.push("resume-base");
  if (primeStartup) reasons.push("startup-prime");
  if (boundForVerification) reasons.push("verification-bound");
  if (!reasons.length) reasons.push(on ? "camera-intent-on" : "camera-intent-off");

  const camera = {
    active: on,
    priority: "low",
    networkPriority: "low",
  };
  if (boundedGeometry) {
    camera.maxBitrate = STARTUP_CAMERA_BPS;
    camera.maxFramerate = primeFps;
    camera.scaleResolutionDownBy = BOUNDED_CAMERA_GEOMETRY.scaleResolutionDownBy;
  }

  let arbiterStatePatch = null;
  if (paused) {
    arbiterStatePatch = Object.freeze({ mode: Mode.HOLD, tier: 0, cap: 0, fps: 0, reason: "paused-guard" });
  } else if (restore && on) {
    arbiterStatePatch = Object.freeze({
      mode: Mode.BASE,
      tier: 1,
      cap: STARTUP_CAMERA_BPS,
      fps: STARTUP_CAMERA_FPS,
      reason: "resume-base",
    });
  }

  return Object.freeze({
    on,
    camera: Object.freeze(camera),
    preserveActive: Boolean(boundForVerification),
    clampStrict,
    arbiterStatePatch,
    reasons: Object.freeze(reasons),
  });
}

export {
  MediaApplier,
  applySenderEncoding,
  computeLayerDesired,
  encodingsMatch,
} from "./media_applier.js";
export { audioStatsScope, audioRecoveryEvidence } from "./rtp_stats_scope.js";
export {
  cameraStatsScope,
  buildCameraEncodingSpec,
  buildScreenEncodingSpec,
  requestFrameRecovery,
  syncHardwareEncoderBudget,
  selectTemporalLayer,
} from "./video_controller.js";
export {
  RecoveryController,
  hasFreshAuthenticatedMedia,
  authenticatedMediaBlocker,
  RecoveryLayer,
  DEFAULT_LAYER_LIMITS,
  ESCALATION_CHAIN,
} from "./recovery_controller.js";

/**
 * Pure arbiter check: has the congestion condition that caused a prior video
 * probe failure provably cleared (queuing RTT dropped or BWE materially rose
 * under clean speech)? Allows clearing stale probe backoff without spamming
 * genuinely constrained links.
 */
export function hasCongestionClearedSinceProbeFailure({
  failBwe = null,
  failRttMs = null,
  bwe = null,
  rttMs = null,
  localAudioHealthy = false,
  cleanReports = 0,
  outboundLossLevel = 0,
} = {}) {
  if (!localAudioHealthy || cleanReports < 3 || outboundLossLevel !== 0) return false;
  const rttCleared = Number.isFinite(failRttMs) && failRttMs >= 120 &&
    Number.isFinite(rttMs) && rttMs > 0 && rttMs <= failRttMs * 0.55 && failRttMs - rttMs >= 60;
  const bweCleared = Number.isFinite(failBwe) && failBwe > 0 &&
    Number.isFinite(bwe) && bwe >= failBwe * 1.25 && bwe - failBwe >= 15000;
  return rttCleared || bweCleared;
}

export const TIER_PROBE_BASE_BACKOFF_MS = 30000;
export const TIER_PROBE_MAX_BACKOFF_MS = 300000;

export function createTierProbeState() {
  return {
    nextAt: 0,
    until: 0,
    backoffMs: TIER_PROBE_BASE_BACKOFF_MS,
    failures: 0,
    smallSince: 0,
    small: false,
    retrySmall: false,
    recovery: false,
    lastAudioOnlyAt: 0,
    hadVideoPairId: null,
    startBwe: null,
    failBwe: null,
    failRttMs: null,
    maxRttMs: 0,
    clearTicks: 0,
  };
}

/**
 * Single canonical owner for tierProbe scheduling transitions (nextAt,
 * backoffMs, active failure count, congestion-failure snapshot, and proven
 * video pair record). Every transition carries an explicit reason so non-failure
 * stops, verified pair switches, and cleared congestion cannot inherit or rearm
 * a stale backoff lockout from an earlier congested state.
 */
export function stepTierProbeSchedule(state, event) {
  const prev = state || createTierProbeState();
  const next = { ...prev };
  const now = Number.isFinite(event?.now) ? event.now : 0;
  const reason = event?.reason;
  const baseBackoff = TIER_PROBE_BASE_BACKOFF_MS;
  const currentBackoff = Number.isFinite(prev.backoffMs) && prev.backoffMs >= baseBackoff
    ? prev.backoffMs : baseBackoff;

  if (reason === "probe-started") {
    next.until = now + (Number.isFinite(event?.durationMs) ? event.durationMs : 8000);
    next.small = Boolean(event?.small);
    next.recovery = Boolean(event?.recovery);
    next.maxRttMs = Number.isFinite(event?.rttMs) && event.rttMs > 0 ? event.rttMs : 0;
    next.startBwe = Number.isFinite(event?.bwe) && event.bwe > 0 ? event.bwe : null;
    return next;
  }
  if (reason === "probe-succeeded") {
    next.until = 0;
    next.small = false;
    next.recovery = false;
    next.maxRttMs = 0;
    next.startBwe = null;
    next.backoffMs = baseBackoff;
    next.failures = 0;
    next.failBwe = null;
    next.failRttMs = null;
    next.clearTicks = 0;
    next.nextAt = event?.graduated === false ? now : now + baseBackoff;
    return next;
  }
  if (reason === "probe-failed") {
    const doubled = Math.min(TIER_PROBE_MAX_BACKOFF_MS, currentBackoff * 2);
    next.until = 0;
    next.small = false;
    next.recovery = false;
    next.maxRttMs = 0;
    next.startBwe = null;
    next.failures = (prev.failures || 0) + 1;
    next.backoffMs = doubled;
    next.failBwe = Number.isFinite(event?.bwe) ? event.bwe : null;
    next.failRttMs = Number.isFinite(event?.peakRttMs) && event.peakRttMs > 0 ? event.peakRttMs : null;
    next.clearTicks = 0;
    next.nextAt = now + doubled;
    return next;
  }
  if (reason === "small-probe-failed") {
    const doubled = Math.min(TIER_PROBE_MAX_BACKOFF_MS, currentBackoff * 2);
    next.until = 0;
    next.small = false;
    next.recovery = false;
    next.maxRttMs = 0;
    next.retrySmall = Boolean(event?.retrySmall);
    next.failures = (prev.failures || 0) + 1;
    next.backoffMs = doubled;
    next.clearTicks = 0;
    next.nextAt = now + doubled;
    return next;
  }
  if (reason === "congestion-cleared") {
    next.nextAt = now;
    next.backoffMs = baseBackoff;
    next.failures = 0;
    next.failBwe = null;
    next.failRttMs = null;
    next.clearTicks = 0;
    return next;
  }
  if (reason === "wire-protective-stop") {
    // A confirmed emergency audio-only transition must use the same probe
    // lifecycle as the sampled camera owner. Non-probe protection isn't a
    // failed probe; the next attempt remains subject to fresh speech/path/
    // capacity checks. If an actual active probe overflowed, retain backoff.
    const stopped = event?.wasProbing === true
      ? stepTierProbeSchedule(prev, { reason: "probe-failed", now,
        bwe: event.bwe, peakRttMs: event.peakRttMs })
      : prev;
    return stepTierProbeSchedule(stopped, { reason: "enter-audio-only", now,
      nonFailureStop: event?.wasProbing !== true });
  }
  if (reason === "enter-audio-only") {
    next.lastAudioOnlyAt = now;
    if ((prev.failures || 0) === 0 && event?.nonFailureStop === true) {
      next.nextAt = now;
    } else {
      next.nextAt = Math.max(prev.nextAt || 0, now + currentBackoff);
    }
    return next;
  }
  if (reason === "pair-changed") {
    const oldPairId = event?.oldPairId ?? null;
    const newPairId = event?.newPairId ?? null;
    const hadVideoBeforeSwitch = Boolean(oldPairId && prev.hadVideoPairId === oldPairId);
    next.until = 0;
    next.backoffMs = baseBackoff;
    next.failures = 0;
    next.smallSince = 0;
    next.small = false;
    next.retrySmall = false;
    next.recovery = false;
    next.failBwe = null;
    next.failRttMs = null;
    next.maxRttMs = 0;
    next.clearTicks = 0;
    if (hadVideoBeforeSwitch && newPairId) next.hadVideoPairId = newPairId;
    next.nextAt = event?.quality === 0 ? (hadVideoBeforeSwitch ? now : now + baseBackoff) : 0;
    return next;
  }
  if (reason === "visibility-resume") {
    next.nextAt = 0;
    next.lastAudioOnlyAt = 0;
    return next;
  }
  if (reason === "video-proven") {
    if (event?.pairId) next.hadVideoPairId = event.pairId;
    return next;
  }
  return next;
}

// ---------------------------------------------------------------------------
// Single Canonical Camera Decision Owner (buildCameraEvidence + decideCamera)
// ---------------------------------------------------------------------------

/**
 * Single canonical check for moderate one-way receive loss (<= 8%) with
 * healthy local playout and bounded jitter buffer (< 300 ms). Replaces the
 * duplicated packet-interval checks in receiveSpeechFloor, moderateReceiveBase,
 * arbiterPlayoutOk, and cadenceSpeechOk.
 */
export function evaluateModerateReceiveLoss({
  receivePressure = false,
  inboundPacketInterval = null,
  freshPlayout = false,
  queuePressure = false,
  jbMs = null,
  concealedPct = null,
  concealedTotalPct = null,
} = {}) {
  const iv = inboundPacketInterval;
  const exact = Boolean(
    iv?.exact &&
    Number.isInteger(iv.received) &&
    Number.isInteger(iv.lost) &&
    iv.received + iv.lost > 0
  );
  const sampleCount = exact ? (iv.received + iv.lost) : 0;
  const lossRatio = exact ? (iv.lost / sampleCount) : null;
  const moderateOk = Boolean(
    receivePressure &&
    exact &&
    iv.elapsed >= 700 &&
    iv.elapsed <= 1500 &&
    iv.received >= 10 &&
    iv.lost >= 0 &&
    lossRatio !== null &&
    lossRatio <= 0.08 &&
    freshPlayout &&
    !queuePressure &&
    Number.isFinite(jbMs) && jbMs < 300 &&
    Number.isFinite(concealedPct) && concealedPct < 10 &&
    Number.isFinite(concealedTotalPct) && concealedTotalPct < 10
  );
  return { exact, sampleCount, lossRatio, moderateOk };
}

/**
 * Normalize all per-tick camera decision inputs ONCE into a single canonical
 * evidence object. Downstream rules (decideCamera, cadence, diagnostics) read
 * from this object instead of independently recomputing audio-loss, delivery,
 * wire-reserve, or queue-pressure guards.
 */
export function buildCameraEvidence(raw = {}) {
  const scope = {
    directMedia: Boolean(raw.directMedia),
    screenSender: Boolean(raw.screenSender),
    screenOn: Boolean(raw.screenOn),
    canSendCamera: Boolean(raw.canSendCamera),
  };

  const camera = {
    quality: raw.quality ?? null,
    qualityVideoCap: raw.qualityVideoCap ?? null,
    qualityVideoFps: raw.qualityVideoFps ?? null,
    existingCamera: Boolean(raw.existingCamera),
    canonicalFlowing: Boolean(raw.canonicalFlowing),
    cameraTrackOwned: Boolean(raw.cameraTrackOwned),
    videoLossCap: Number.isFinite(raw.videoLossCap) ? raw.videoLossCap : 4,
    vRemoteLoss: Number.isFinite(raw.vRemoteLoss) ? raw.vRemoteLoss : null,
    lowVideo: Boolean(raw.lowVideo),
    flowingPicture: Boolean(raw.flowingPicture),
    rural: raw.rural || null,
  };

  const routeContext = raw.routeContext || evaluateCameraObservationContext({
    pair: raw.pair,
    dtls: raw.dtls,
    ice: raw.ice,
    pairChanged: Boolean(raw.pairChanged),
    repairMatches: raw.repairMatches !== false,
    consentProved: Boolean(raw.consentProved),
    direct: scope.directMedia,
    screen: scope.screenSender,
    estimateValid: Boolean(raw.validBwe),
    hidden: Boolean(raw.hidden),
    intent: scope.canSendCamera,
    cpuLimited: Boolean(raw.cpuLimited),
    qualityProbing: Boolean(raw.qualityProbing),
    smallPicture: Boolean(raw.smallPicture),
    audioSenderMatches: raw.audioSenderMatches !== false,
    decisionGap: Boolean(raw.decisionGap),
  });

  const jbMs = Number.isFinite(raw.jbMs) ? raw.jbMs : null;
  const concealedPct = Number.isFinite(raw.concealedPct) ? raw.concealedPct : null;
  const concealedTotalPct = Number.isFinite(raw.concealedTotalPct) ? raw.concealedTotalPct : null;
  const discarded = Number.isFinite(raw.discarded) ? raw.discarded : 0;

  const recvEval = evaluateModerateReceiveLoss({
    receivePressure: Boolean(raw.receivePressure),
    inboundPacketInterval: raw.inboundPacketInterval || null,
    freshPlayout: Boolean(raw.freshPlayout),
    queuePressure: Boolean(raw.queuePressure),
    jbMs,
    concealedPct,
    concealedTotalPct,
  });
  const receiveSampleCount = recvEval.exact
    ? recvEval.sampleCount
    : (Number.isInteger(raw.receiveSampleCount) ? raw.receiveSampleCount : 0);
  const receiveLossRatio = Number.isFinite(raw.receiveLossRatio)
    ? raw.receiveLossRatio
    : recvEval.lossRatio;
  const receiveModerateOk = recvEval.moderateOk;

  const localHealthy = Boolean(raw.localHealthy);
  const concealmentOk = raw.concealmentOk !== undefined
    ? Boolean(raw.concealmentOk)
    : (concealedPct !== null && concealedPct < 10);
  const startupConcealmentHold = Boolean(raw.startupConcealmentHold);
  const startupUnmeasuredPlayout = Boolean(raw.startupUnmeasuredPlayout);

  const quorum = raw.speechQuorum || evaluateSpeechQuorum({
    transportOk: routeContext.transportOk,
    localHealthy: localHealthy || startupUnmeasuredPlayout,
    receiveLossRatio,
    receivePressure: Boolean(raw.receivePressure),
    receiveUncertain: Boolean(raw.receiveUncertain),
    concealmentOk,
    startupConcealmentHold: startupConcealmentHold || startupUnmeasuredPlayout,
    remoteLoss: raw.remoteLoss ?? null,
    remoteEcho: Boolean(raw.remoteEcho),
    severeLossTicks: raw.severeLossTicks || 0,
    deliveryMeasured: Boolean(raw.deliveryMeasured),
    deliveryRatio: raw.deliveryRatio ?? null,
    deliveryOk: Boolean(raw.deliveryOk),
    quality: camera.quality,
    provedSpeechSpike: Boolean(raw.provedSpeechSpike),
  });

  const validBwe = Boolean(raw.validBwe);
  const bwe = Number.isFinite(raw.bwe) ? raw.bwe : 0;
  const baseVoiceReserve = Number.isFinite(raw.baseVoiceReserve) ? raw.baseVoiceReserve : 0;
  const cameraBps = Number.isFinite(raw.cameraBps) ? raw.cameraBps : STARTUP_CAMERA_BPS;
  const baseWireEval = raw.baseWireEval || evaluateBaseCameraWire({
    bwe: validBwe ? bwe : 0,
    voiceReserveBps: baseVoiceReserve,
    cameraBps,
    active: camera.canonicalFlowing,
    speechHealthy: quorum.healthy,
  });
  const strictBaseWireOk = Boolean(raw.measuredWireBps > 0 && validBwe && evaluateBaseCameraWire({
    bwe,
    voiceReserveBps: baseVoiceReserve,
    cameraBps,
    active: false,
    speechHealthy: false,
  }).ok);
  const wireRawOk = raw.wireRawOk !== undefined
    ? Boolean(raw.wireRawOk)
    : Boolean(raw.measuredWireBps > 0 && validBwe && baseWireEval.ok);
  const wireOk = raw.wireOk !== undefined ? Boolean(raw.wireOk) : wireRawOk;

  const sendQueueState = raw.sendQueue?.state ?? raw.sendQueueState ?? "normal";
  const sendQueueCeiling = raw.sendQueue?.ceiling ?? raw.sendQueueCeiling ?? null;
  const sendQueuePressure = Boolean(
    raw.sendQueuePressure !== undefined
      ? raw.sendQueuePressure
      : (raw.sendQueue && raw.sendQueue.state !== "normal")
  );
  const queuePressure = Boolean(raw.queuePressure);
  const admittingIntoQueue = Boolean(
    raw.admittingIntoQueue !== undefined
      ? raw.admittingIntoQueue
      : (scope.directMedia && camera.quality === 0 && jbMs !== null && jbMs >= 300 && !raw.drainingJitterBuffer)
  );

  const promotionBlock = raw.promotionBlock !== undefined
    ? raw.promotionBlock
    : (raw.hidden ? "background"
      : raw.cpuLimited ? "encoder-cpu"
      : (queuePressure || admittingIntoQueue) ? "speech-buffer"
      : sendQueuePressure ? "send-queue"
      : null);

  const speechCarriesBase = quorum.healthy && wireOk;
  const currentBaseVeto = routeContext.veto ?? (
    !quorum.localOk ? "local-speech"
    : !quorum.remoteOk ? "remote-speech"
    : !raw.deliveryOk ? "motion-sample"
    : !wireOk ? "wire-reserve"
    : null
  );
  const canonicalVeto = !camera.existingCamera ? "camera-owner" : currentBaseVeto;
  const diagnosticVeto = camera.quality === 0 && camera.cameraTrackOwned
    ? (currentBaseVeto ?? "return-window")
    : canonicalVeto;

  const lossEvidenceTransportOk = routeContext.transportOk || (
    canonicalVeto === "decision-context" &&
    routeContext.absenceOnly &&
    routeContext.contextConnected &&
    routeContext.pairOk
  );

  const lossVeto = raw.lossEvidenceVeto || evaluateAudioLossCameraVeto({
    activeFlowing: camera.canonicalFlowing,
    transportOk: lossEvidenceTransportOk,
    localHealthy: localHealthy || startupUnmeasuredPlayout,
    concealmentOk: concealmentOk || startupConcealmentHold || startupUnmeasuredPlayout,
    wireOk: strictBaseWireOk,
    sendQueuePressure,
    queuePressure,
    receiveLossRatio,
    receiveSampleCount,
    receivePressure: Boolean(raw.receivePressure),
    receiveUncertain: Boolean(raw.receiveUncertain),
    highReceiveLossTicks: raw.highReceiveLossTicks || 0,
    remoteLoss: raw.remoteLoss ?? null,
    remoteSampleCount: Number.isFinite(raw.remoteSampleCount) ? raw.remoteSampleCount : 50,
    elevatedRemoteReports: raw.elevatedRemoteReports || 0,
    videoLoss: camera.vRemoteLoss,
    deliveryMeasured: Boolean(raw.deliveryMeasured),
    deliveryRatio: raw.deliveryRatio ?? null,
    deliverySampleCount: raw.deliverySampleCount || 0,
    lowDeliveryTicks: raw.lowDeliveryTicks || 0,
    handoverWindow: Boolean(raw.handoverWindow),
    handoverDeliveryRatio: raw.handoverDeliveryRatio ?? null,
    handoverDeliveryCount: raw.handoverDeliveryCount || 0,
  });

  const initialTarget = camera.lowVideo ? 1 : (Number.isFinite(raw.tierFor) ? raw.tierFor : 0);
  const outboundLevel = Number.isFinite(raw.outboundLevel) ? raw.outboundLevel : 0;
  const existingBasePicture = Boolean(raw.existingBasePicture);
  const nonCongestiveLossHold = !existingBasePicture &&
    (outboundLevel > 0 || initialTarget === 0) &&
    lossVeto.retainBase;
  const basePicture = existingBasePicture || nonCongestiveLossHold;

  return {
    scope,
    camera,
    path: {
      routeContext,
      transportOk: routeContext.transportOk,
      lossEvidenceTransportOk,
      pairChanged: Boolean(raw.pairChanged),
      restarting: Boolean(raw.restarting),
      decisionGap: Boolean(raw.decisionGap),
      handoverWindow: Boolean(raw.handoverWindow),
      activeConsentHold: Boolean(raw.activeConsentHold),
      settledPath: Boolean(raw.settledPath),
      pathReady: Boolean(raw.pathReady),
    },
    speech: {
      localHealthy,
      concealmentOk,
      startupConcealmentHold,
      startupUnmeasuredPlayout,
      receiveLossRatio,
      receiveSampleCount,
      receivePressure: Boolean(raw.receivePressure),
      receiveUncertain: Boolean(raw.receiveUncertain),
      receiveModerateOk,
      highReceiveLossTicks: raw.highReceiveLossTicks || 0,
      remoteLoss: raw.remoteLoss ?? null,
      remoteSampleCount: Number.isFinite(raw.remoteSampleCount) ? raw.remoteSampleCount : 50,
      remoteEcho: Boolean(raw.remoteEcho),
      elevatedRemoteReports: raw.elevatedRemoteReports || 0,
      severeLossTicks: raw.severeLossTicks || 0,
      outboundLevel,
      deliveryMeasured: Boolean(raw.deliveryMeasured),
      deliveryRatio: raw.deliveryRatio ?? null,
      deliverySampleCount: raw.deliverySampleCount || 0,
      deliveryOk: Boolean(raw.deliveryOk),
      lowDeliveryTicks: raw.lowDeliveryTicks || 0,
      voiceStarved: Boolean(raw.voiceStarved),
      directionalRemoteCollapse: Boolean(raw.directionalRemoteCollapse),
      remoteCollapse: Boolean(raw.remoteCollapse),
      quorum,
      lossVeto,
      speechHealthy: quorum.healthy,
      speechCarriesBase,
      jbMs,
      concealedPct,
      discarded,
    },
    capacity: {
      validBwe,
      bwe,
      tierFor: Number.isFinite(raw.tierFor) ? raw.tierFor : 0,
      initialTarget,
      baseVoiceReserve,
      baseWireEval,
      baseWireCost: baseWireEval.requiredWireBps,
      strictBaseWireOk,
      wireRawOk,
      wireOk,
      wireLowTicks: raw.wireLowTicks || 0,
      residual: Number.isFinite(raw.residual) ? raw.residual : 0,
      probeRoom: Number.isFinite(raw.probeRoom) ? raw.probeRoom : 0,
      probeFits: Boolean(raw.probeFits),
      constrainedHold: raw.constrainedHold || null,
    },
    queue: {
      sendQueueState,
      sendQueueCeiling,
      sendQueuePressure,
      queuePressure,
      admittingIntoQueue,
      rttMs: Number.isFinite(raw.rttMs) ? raw.rttMs : null,
    },
    device: {
      hidden: Boolean(raw.hidden),
      tunnelHold: Boolean(raw.tunnelHold),
      cameraIntent: raw.cameraIntent !== false,
      cpuLimited: Boolean(raw.cpuLimited),
      hasEncodeTiming: Boolean(raw.hasEncodeTiming),
      avgEncodeTimeMs: Number.isFinite(raw.avgEncodeTimeMs) ? raw.avgEncodeTimeMs : 0,
      thermalStep: Number.isFinite(raw.thermalStep) ? raw.thermalStep : 0,
      promotionBlock,
    },
    holds: {
      existingBasePicture,
      canonicalReturn: Boolean(raw.canonicalReturn),
      voiceFirstPicture: Boolean(raw.voiceFirstPicture),
      retainLow: Boolean(raw.retainLow),
      nonCongestiveLossHold,
      basePicture,
      canonicalBaseHold: Boolean(raw.canonicalBaseHold),
      resumeFloor: Boolean(raw.resumeFloor),
      constrainedReturn: Boolean(raw.constrainedReturn),
      arbiterHoldBase: Boolean(raw.arbiterHoldBase),
      arbiterHoldReason: raw.arbiterHoldReason ?? null,
      boundaryLossHold: Boolean(raw.boundaryLossHold),
      receiveInterruption: Boolean(raw.receiveInterruption),
      verifiedGap: Boolean(raw.verifiedGap),
      verifiedReceiptGap: Boolean(raw.verifiedReceiptGap),
      matchedReportGap: Boolean(raw.matchedReportGap),
      startupConcealmentBase: Boolean(raw.startupConcealmentBase),
      decisionContextHold: Boolean(raw.decisionContextHold),
      canonicalVeto,
      diagnosticVeto,
      motionFloorBlock: raw.motionFloorBlock ?? null,
    },
  };
}

/**
 * Single canonical owner for the per-tick camera target decision.
 *
 * Priority order (explicit, unbypassable):
 *   P0: Initial capacity tier (lowVideo ? 1 : tierFor)
 *   P1: Voice-first vs base-picture hold (basePicture / canonicalReturn /
 *       voiceFirstPicture / outboundLevel)
 *   P2: Hard physical ceilings (videoLossCap, thermal guard, sendQueue.ceiling)
 *   P3: Probe lifecycle & rural extreme mode (uses stepTierProbeSchedule)
 *   P4: Temporal stability (promotionBlock, single-sample dipHold, paused-camera
 *       readiness return, stableTier promotion hold)
 *   P5: Canonical arbiter (activeConsentHold, stepArbiter) + hard voice-first
 *       overrides (voiceStarved, speechRecoveryBlocked, directionalRemoteCollapse)
 *       + hard visibility override (hidden)
 *   P6: Single canonical action & reason synthesis (always consistent with target)
 *
 * Pure function: returns nextState transitions instead of mutating caller state.
 */
export function decideCamera(state = {}, evidence, context = {}) {
  const { scope, camera, path, speech, capacity, queue, device, holds } = evidence;
  const now = Number.isFinite(context.now) ? context.now : 0;
  const tierFloors = context.tierFloors || VIDEO_TIER_FLOOR_BPS;

  let target = capacity.initialTarget;
  let probing = false;
  let abortProbe = false;
  let thumbnail = false;
  let resetVideoTimestamps = false;
  let completedHoldPicture = Boolean(context.completedHoldPicture);
  let completedHoldFloor = Boolean(context.completedHoldFloor);
  let earlyReturn = null;
  let probeFailedDelta = 0;

  // --- P1: Voice-first vs Base-Picture Hold ---
  if (holds.basePicture) {
    target = 1;
  } else if (holds.canonicalReturn && target < 1) {
    target = 1;
  } else if (holds.voiceFirstPicture && speech.outboundLevel > 0) {
    target = 0;
  } else if (speech.outboundLevel >= 2) {
    target = holds.retainLow ? 1 : Math.min(target, Math.max(0, capacity.tierFor - 1));
  }
  if (speech.outboundLevel >= 4) target = Math.min(target, 1);
  if (speech.outboundLevel >= 1 && camera.quality !== null && !holds.basePicture) {
    target = Math.min(target, camera.quality);
  }
  if (speech.outboundLevel >= 1 && camera.quality === null && !holds.basePicture) {
    target = 0;
  }

  // --- P2: Hard Physical Ceilings ---
  const beforeVideoLoss = target;
  target = Math.min(target, camera.videoLossCap);

  const prevThermalStep = (!device.hasEncodeTiming && !device.cpuLimited)
    ? 0
    : (Number.isFinite(state.thermalStep) ? state.thermalStep : device.thermalStep);
  const thermalGuard = applyDeviceThermalAndVisibilityGuard({
    targetTier: target,
    videoCapBps: tierFloors[target] ?? 0,
    documentHidden: device.hidden,
    cpuLimited: device.cpuLimited,
    avgEncodeTimeMs: device.avgEncodeTimeMs,
    prevThermalStep,
  });
  if (thermalGuard.reason === "thermal-throttling-guard") {
    target = thermalGuard.tier;
  }

  const sendLimited = queue.sendQueuePressure &&
    queue.sendQueueCeiling !== null &&
    target > queue.sendQueueCeiling;
  if (sendLimited) {
    target = queue.sendQueueCeiling;
  }

  // --- P3: Probe Lifecycle & Rural Extreme Mode ---
  let nextTierProbe = state.tierProbe ? { ...state.tierProbe } : createTierProbeState();
  const probeCtx = context.probe || null;
  if (probeCtx) {
    if (nextTierProbe.retrySmall && (probeCtx.clearRetrySmall || target > 0)) {
      nextTierProbe.retrySmall = false;
    }
    const earlySmall = Boolean(nextTierProbe.retrySmall && probeCtx.earlySmallFits);
    const smallReady = probeCtx.smallReady !== undefined
      ? Boolean(probeCtx.smallReady)
      : Boolean(
          probeCtx.roomForSmall && !device.cpuLimited && target === 0 &&
          (capacity.residual < 32000 || earlySmall) &&
          (!nextTierProbe.retrySmall || earlySmall || now >= nextTierProbe.nextAt)
        );
    nextTierProbe.smallSince = smallReady ? (nextTierProbe.smallSince || now) : 0;

    if (nextTierProbe.small || probeCtx.smallPicture) {
      if (nextTierProbe.small && smallReady && now < nextTierProbe.until) {
        earlyReturn = "small-probe-active";
      } else {
        nextTierProbe.until = 0;
        nextTierProbe.small = false;
        if (probeCtx.retiredSmall && (target === 0 || speech.outboundLevel)) {
          abortProbe = true;
          target = 0;
        } else if (smallReady && probeCtx.videoProgress) {
          target = 1;
          thumbnail = true;
        } else if (target === 0 || speech.outboundLevel) {
          probeFailedDelta++;
          abortProbe = true;
          target = 0;
          nextTierProbe = stepTierProbeSchedule(nextTierProbe, {
            reason: "small-probe-failed",
            now,
            retrySmall: Boolean(probeCtx.canRetrySmall),
          });
        }
      }
    }
    if (!earlyReturn) {
      if (camera.rural) nextTierProbe.until = 0;
      if (nextTierProbe.until) {
        if (queue.rttMs !== null) {
          nextTierProbe.maxRttMs = Math.max(nextTierProbe.maxRttMs || 0, queue.rttMs);
        }
        const recoveryProbeRunning = Boolean(
          nextTierProbe.recovery && !queue.sendQueuePressure && !speech.receivePressure &&
          !queue.queuePressure && speech.outboundLevel === 0 && now < nextTierProbe.until &&
          probeCtx.probeTransportAlive
        );
        const regularProbeRunning = Boolean(
          !queue.sendQueuePressure && now < nextTierProbe.until && capacity.probeFits &&
          capacity.probeRoom >= (probeCtx.currentVideoCapBps || 0) && speech.outboundLevel < 3 &&
          probeCtx.probeTransportAlive
        );
        if (recoveryProbeRunning) {
          earlyReturn = "recovery-probe-active";
        } else if (regularProbeRunning) {
          earlyReturn = "probe-active";
        } else {
          const recoveryProgress = Boolean(
            nextTierProbe.recovery && !speech.receivePressure && !queue.queuePressure &&
            capacity.validBwe && (
              capacity.probeFits ||
              capacity.bwe >= 80000 ||
              (Number.isFinite(nextTierProbe.startBwe) && capacity.bwe >= nextTierProbe.startBwe + 10000 && capacity.bwe >= 60000)
            )
          );
          const ok = !queue.sendQueuePressure && camera.videoLossCap === 4 && speech.outboundLevel === 0 &&
            (target >= 1 || recoveryProgress);
          const peakRtt = Math.max(queue.rttMs ?? 0, nextTierProbe.maxRttMs || 0) || null;
          if (ok) {
            const wasRecovery = Boolean(nextTierProbe.recovery);
            const continueProbe = target === 0 && wasRecovery && path.pathReady &&
              (capacity.probeFits || (capacity.validBwe && capacity.bwe >= 60000));
            nextTierProbe = stepTierProbeSchedule(nextTierProbe, {
              reason: "probe-succeeded",
              now,
              graduated: target >= 1,
            });
            if (continueProbe) {
              target = 1;
              probing = true;
              nextTierProbe.recovery = !capacity.probeFits;
            }
          } else {
            probeFailedDelta++;
            abortProbe = true;
            target = 0;
            nextTierProbe = stepTierProbeSchedule(nextTierProbe, {
              reason: "probe-failed",
              now,
              bwe: capacity.validBwe ? capacity.bwe : null,
              peakRttMs: peakRtt,
            });
          }
        }
      }
    }
    if (!earlyReturn) {
      if (camera.quality === 0 && target === 0 && (nextTierProbe.failures || 0) > 0 && nextTierProbe.nextAt > now &&
          hasCongestionClearedSinceProbeFailure({
            failBwe: nextTierProbe.failBwe,
            failRttMs: nextTierProbe.failRttMs,
            bwe: capacity.validBwe ? capacity.bwe : null,
            rttMs: queue.rttMs,
            localAudioHealthy: Boolean(probeCtx.probeLocalAudioOk),
            cleanReports: probeCtx.cleanReports || 0,
            outboundLossLevel: speech.outboundLevel,
          })) {
        nextTierProbe.clearTicks = (nextTierProbe.clearTicks || 0) + 1;
        if (nextTierProbe.clearTicks >= 2) {
          nextTierProbe = stepTierProbeSchedule(nextTierProbe, { reason: "congestion-cleared", now });
        }
      } else if (camera.quality === 0 && target === 0) {
        nextTierProbe.clearTicks = 0;
      }
      if (camera.quality === 0 && target === 0 && nextTierProbe.smallSince && now - nextTierProbe.smallSince >= 8000 &&
          (nextTierProbe.backoffMs === TIER_PROBE_BASE_BACKOFF_MS || now >= nextTierProbe.nextAt || earlySmall)) {
        nextTierProbe.retrySmall = false;
        target = 1;
        probing = true;
        thumbnail = true;
        resetVideoTimestamps = true;
      } else if (shouldStartAudioOnlyRecoveryProbe({
        quality: camera.quality,
        target,
        pathReady: path.pathReady,
        localAudioHealthy: Boolean(probeCtx.probeLocalAudioOk),
        held: Boolean(state.arbiterState?.held),
        cpuLimited: device.cpuLimited,
        sendQueuePressure: queue.sendQueuePressure,
        hidden: device.hidden,
        screenOn: scope.screenOn,
        validBwe: capacity.validBwe,
        bwe: capacity.bwe,
        probeFits: capacity.probeFits,
        now,
        nextAt: nextTierProbe.nextAt,
        probeFailures: nextTierProbe.failures || 0,
        lastAudioOnlyAt: nextTierProbe.lastAudioOnlyAt,
        hadVideoOnPair: Boolean(probeCtx.selectedPairId && nextTierProbe.hadVideoPairId === probeCtx.selectedPairId),
      })) {
        target = 1;
        probing = true;
        nextTierProbe.recovery = !capacity.probeFits;
      }
    }
  }

  let nextPreviousDecision = state.previousDecision ?? null;

  if (!earlyReturn) {
    // --- P4: Temporal Stability (Rural / Promotion Block / Dip Hold / Readiness / stableTier) ---
    if (camera.rural) {
      target = 1;
      probing = false;
      thumbnail = false;
    } else if (!probing && !abortProbe) {
      const prior = nextPreviousDecision;
      nextPreviousDecision = target;

      const fastReadyAt = typeof context.onPostProbeTarget === "function"
        ? (context.onPostProbeTarget(target) || [])
        : (context.fastReadyAt || []);

      if (device.promotionBlock && camera.quality !== null && target > camera.quality) {
        target = camera.quality;
      }

      const dipHold = context.dipHold !== undefined
        ? Boolean(context.dipHold)
        : Boolean(target === 0 && context.dipHoldEligible);
      if (camera.quality === null || target < camera.quality) {
        if (!sendLimited && thermalGuard.reason !== "thermal-throttling-guard" &&
            (target !== 0 || dipHold) && !holds.basePicture && !holds.retainLow &&
            !(camera.lowVideo && camera.flowingPicture) &&
            (prior === null || (camera.quality !== null && prior >= camera.quality))) {
          if (!context.releaseHeadroomOnDip) {
            earlyReturn = "dip-hold";
          } else {
            target = camera.quality;
          }
        }
        if (!earlyReturn && prior !== null) {
          target = Math.min(target, prior);
        }
      }

      if (!earlyReturn) {
        const readiness = typeof context.evaluateReadiness === "function"
          ? context.evaluateReadiness(target)
          : (context.readiness || null);
        if (holds.basePicture) {
          // Base-picture hold/return bypasses the 10 s stableTier promotion timer.
        } else if (camera.quality === 0 && target > 0 &&
            !speech.outboundLevel && !device.promotionBlock && readiness) {
          if (readiness.wait) {
            earlyReturn = readiness.wait === "report" ? "readiness-report-wait" : "readiness-wait";
          } else {
            completedHoldPicture = Boolean(readiness.completedHoldPicture);
            completedHoldFloor = Boolean(readiness.completedHoldFloor);
            target = 1;
          }
        } else if (camera.quality !== null && target > camera.quality && context.tierReadySince) {
          target = context.tierRecovery
            ? camera.quality
            : stableTier(camera.quality, target, context.tierReadySince, now, fastReadyAt);
        }
      }
    }
  }

  if (earlyReturn) {
    return {
      target,
      tier: target,
      mode: state.arbiterState?.mode ?? null,
      action: earlyReturn.includes("probe") ? "probe" : "wait",
      reason: earlyReturn,
      hold: holds.basePicture,
      probing,
      abortProbe,
      thumbnail,
      resetVideoTimestamps,
      slideMode: false,
      slideCap: null,
      slideFps: null,
      earlyReturn,
      beforeVideoLoss,
      sendLimited,
      thermalGuard,
      speechRecoveryBlocked: false,
      directionalRemoteCollapse: false,
      completedHoldPicture,
      completedHoldFloor,
      probeFailedDelta,
      nextState: {
        arbiterState: state.arbiterState ?? null,
        previousDecision: nextPreviousDecision,
        thermalStep: thermalGuard.thermalStep,
        canonicalLastVeto: state.canonicalLastVeto ?? null,
        tierProbe: nextTierProbe,
      },
      arbiterDecision: null,
      arbiterDiag: null,
    };
  }

  // --- P5: Canonical Arbiter & Unbypassable Hard Overrides ---
  if (path.activeConsentHold && target > 0) {
    target = 1;
    probing = false;
    thumbnail = false;
  }

  const admission = {
    ...(context.admissionExtra || {}),
    canSlide: Boolean(context.admissionExtra?.canSlide) && !probing && !thumbnail,
    tier: target,
    paused: camera.quality === 0,
    voiceStarved: speech.voiceStarved,
    rawLoss: speech.remoteLoss,
    handoverWindow: path.handoverWindow,
    sustained: speech.severeLossTicks > 1,
  };

  const signals = context.signals || {};
  const arbiterDecision = camera.rural
    ? {
        mode: camera.rural.mode,
        tier: 1,
        cap: camera.rural.videoCapBps,
        fps: camera.rural.videoFps,
        reason: "rural-slides",
      }
    : stepArbiter(state.arbiterState || null, { ...signals, admission });

  const managed = scope.directMedia && !scope.screenSender && camera.quality !== null;
  const nextArbiterState = managed ? arbiterDecision : (state.arbiterState ?? null);
  const speechRecoveryBlocked = managed && arbiterDecision.reason === "speech-recovery";
  const slideMode = Boolean(camera.rural) || (managed && arbiterDecision.mode === "SLIDE_1FPS");

  if (managed) target = arbiterDecision.tier;

  // Hard voice-first override: voice starvation, speech recovery, or arbiter zero-tier
  if (speech.voiceStarved || speechRecoveryBlocked || (managed && arbiterDecision.tier === 0 && admission.tier > 0)) {
    target = 0;
    probing = false;
    thumbnail = false;
  }

  // Hard voice-first override: directional remote downlink collapse
  const directionalCollapseCut = speech.directionalRemoteCollapse && target > 0;
  if (directionalCollapseCut) {
    target = 0;
    probing = false;
    thumbnail = false;
    completedHoldPicture = false;
    completedHoldFloor = false;
  }

  // Hard visibility override: hidden tab never sends camera
  if (device.hidden) {
    target = 0;
    probing = false;
    thumbnail = false;
  }

  // --- P6: Single Canonical Action & Reason Synthesis ---
  let nextCanonicalLastVeto = state.canonicalLastVeto ?? null;
  if (target === 0 && holds.canonicalVeto && holds.canonicalVeto !== "camera-owner") {
    nextCanonicalLastVeto = holds.canonicalVeto;
  } else if (target >= 1) {
    nextCanonicalLastVeto = null;
  }

  const legacyArbiterReason = holds.arbiterHoldReason ?? (
    camera.quality === 0 && target >= 1 && !holds.basePicture ? "clean-return"
    : holds.basePicture ? "base-picture"
    : target > 0 ? "tier"
    : (device.promotionBlock ?? holds.motionFloorBlock ?? holds.canonicalVeto ?? "pressure")
  );
  const deliveryVeto = target === 0 && camera.existingCamera && speech.quorum.localOk &&
    holds.canonicalVeto === "motion-sample" && legacyArbiterReason === "local-speech";
  const honestArbiterReason = deliveryVeto
    ? holds.canonicalVeto
    : (target === 0 && legacyArbiterReason === "camera-owner" && (camera.existingCamera || camera.cameraTrackOwned))
      ? (holds.diagnosticVeto && holds.diagnosticVeto !== "camera-owner"
          ? holds.diagnosticVeto
          : speech.speechCarriesBase ? "return-window" : (nextCanonicalLastVeto ?? "base-veto"))
      : legacyArbiterReason;

  const floorHeld = holds.canonicalBaseHold && target === 1 && !capacity.wireRawOk;
  const action = (holds.resumeFloor || holds.constrainedReturn) && target === 1
    ? "return"
    : (target > 0 && (holds.arbiterHoldBase || floorHeld || holds.boundaryLossHold ||
        holds.nonCongestiveLossHold || holds.receiveInterruption || holds.verifiedGap))
      ? "hold"
      : (camera.quality === 0 && target >= 1 && !holds.basePicture)
        ? "return"
        : target > 0 ? "allow" : "drop";

  const reason = speech.voiceStarved ? "speech-starved"
    : directionalCollapseCut ? "directional-remote-collapse"
    : slideMode ? "slide-mode"
    : speechRecoveryBlocked ? "speech-recovery"
    : holds.constrainedReturn && target === 1 ? "return-constrained-floor"
    : holds.verifiedReceiptGap && capacity.constrainedHold && target === 1 ? "hold-verified-receipt-gap"
    : capacity.constrainedHold && target === 1 ? "hold-constrained-continuity"
    : holds.verifiedGap && target > 0 ? "hold-verified-gap"
    : holds.receiveInterruption && target > 0 ? "hold-receive-interruption"
    : holds.boundaryLossHold && target > 0 ? (holds.matchedReportGap ? "hold-report-gap" : "hold-loss-boundary")
    : holds.nonCongestiveLossHold && target > 0 ? "hold-non-congestive-loss"
    : holds.resumeFloor && target === 1 ? "resume-floor"
    : floorHeld && !holds.arbiterHoldBase ? "hold-wire-dip"
    : honestArbiterReason;

  return {
    target,
    tier: target,
    mode: managed ? arbiterDecision.mode : (camera.rural ? camera.rural.mode : null),
    action,
    reason,
    hold: action === "hold",
    probing,
    abortProbe,
    thumbnail,
    resetVideoTimestamps,
    slideMode,
    slideCap: arbiterDecision?.cap ?? STARTUP_CAMERA_BPS,
    slideFps: arbiterDecision?.fps ?? 1,
    earlyReturn: null,
    beforeVideoLoss,
    sendLimited,
    thermalGuard,
    speechRecoveryBlocked,
    directionalRemoteCollapse: speech.directionalRemoteCollapse,
    completedHoldPicture,
    completedHoldFloor,
    probeFailedDelta,
    nextState: {
      arbiterState: nextArbiterState,
      previousDecision: nextPreviousDecision,
      thermalStep: thermalGuard.thermalStep,
      canonicalLastVeto: nextCanonicalLastVeto,
      tierProbe: nextTierProbe,
    },
    arbiterDecision,
    arbiterDiag: {
      mode: managed ? arbiterDecision.mode : null,
      action,
      reason,
      target,
      baseVoiceReserve: capacity.baseVoiceReserve,
      baseWireCost: capacity.baseWireCost,
      wireLowTicks: capacity.wireLowTicks,
      wireRawOk: capacity.wireRawOk,
      speechCarriesBase: speech.speechCarriesBase,
      existingCamera: camera.existingCamera,
      baseVeto: holds.diagnosticVeto,
      decisionContextReason: holds.canonicalVeto === "decision-context" ? path.routeContext.reasons : [],
      decisionContextHold: holds.decisionContextHold,
    },
  };
}

/**
 * Finalize a camera decision after visual cadence wire-pricing.
 * If a constrainedHold was admitted at tier 1 but the cadence wire ledger
 * returns payloadBps === 0, cut cleanly to AUDIO_ONLY_LOCKED with consistent
 * target, arbiterState, and cameraArbiter diagnostics.
 */
export function finalizeCameraDecisionWithCadence(decision, visualPlan, { constrainedHold = false, managed = false } = {}) {
  if (!constrainedHold || decision.target !== 1 || visualPlan?.payloadBps !== 0) {
    return decision;
  }
  const nextArbiterState = managed
    ? { ...(decision.nextState?.arbiterState || {}), mode: Mode.LOCKED, tier: 0, cap: 0, fps: 0, reason: "wire-reserve" }
    : (decision.nextState?.arbiterState ?? null);
  return {
    ...decision,
    target: 0,
    tier: 0,
    mode: Mode.LOCKED,
    action: "drop",
    reason: "wire-reserve",
    hold: false,
    probing: false,
    thumbnail: false,
    nextState: {
      ...(decision.nextState || {}),
      arbiterState: nextArbiterState,
    },
    arbiterDiag: decision.arbiterDiag
      ? { ...decision.arbiterDiag, mode: Mode.LOCKED, target: 0, action: "drop", reason: "wire-reserve" }
      : null,
  };
}

/**
 * Canonical single-report remote speech spike evaluator.
 * Replaces the overlapping provedSpeechSpike / arbiterSingleSpeechSpike
 * inline guards in webrtc_session.js with one documented function.
 */
export function evaluateRemoteSpeechSpike({
  sending24kCamera = false,
  arbiterActive24k = false,
  audioSenderMatches = false,
  outboundLevel = 0,
  remoteFresh = false,
  remoteEcho = false,
  remoteLoss = null,
  ewmaRemoteSpeechLoss = null,
  severeLossTicks = 0,
  videoLoss = null,
  deliverySource = null,
  deliveryRatio = null,
  publisherDelivered = false,
  publisherCoversRoute = true,
  hasPublisherMotion = false,
  independentMotion = false,
} = {}) {
  const validLoss = Number.isFinite(remoteLoss);
  const proved = Boolean(
    sending24kCamera && audioSenderMatches && remoteFresh && !remoteEcho &&
    validLoss && remoteLoss >= 0.08 && remoteLoss < 0.10 &&
    ewmaRemoteSpeechLoss !== null && ewmaRemoteSpeechLoss < 0.09 &&
    (hasPublisherMotion ? (publisherDelivered && publisherCoversRoute) : independentMotion)
  );
  const arbiterSingle = Boolean(
    arbiterActive24k && outboundLevel > 0 && !remoteEcho && remoteFresh &&
    severeLossTicks === 1 && validLoss && remoteLoss >= 0.08 && remoteLoss < 0.12 &&
    videoLoss !== null && videoLoss < 0.01 &&
    publisherDelivered && deliverySource === "publisher" &&
    Number.isFinite(deliveryRatio) && deliveryRatio >= 0.95
  );
  return { proved, arbiterSingle };
}
