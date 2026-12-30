// Independent Video Control module (Block 3).
// Translates MediaBudget verdicts from media_arbiter.js into sender specs,
// manages bounded frame recovery (PLI/keyframe requests), synchronizes
// optional WebCodecs hardware encoder budgets, and selects temporal layers.
//
// Invariants:
// - Never decides bandwidth budgets, tiers, caps or vetoes on its own.
// - Never calls RTCRtpSender.setParameters directly (delegates to MediaApplier).

export function buildCameraEncodingSpec(cameraVerdict, {
  track = null,
  hidden = false,
  tunnelHold = false,
  pauseFor = false,
  cameraIntent = true,
} = {}) {
  const trackLive = !track || (track.enabled !== false && track.readyState === "live");
  const active = Boolean(
    cameraVerdict &&
    cameraVerdict.active !== false &&
    cameraVerdict.tier !== 0 &&
    (cameraVerdict.maxBitrate ?? 0) > 0 &&
    !hidden &&
    !tunnelHold &&
    !pauseFor &&
    trackLive &&
    cameraIntent
  );
  const spec = {
    active,
    priority: cameraVerdict?.priority || "low",
    networkPriority: cameraVerdict?.networkPriority || "low",
  };
  if (Number.isFinite(cameraVerdict?.maxBitrate) && cameraVerdict.maxBitrate > 0) {
    spec.maxBitrate = cameraVerdict.maxBitrate;
  }
  if (Number.isFinite(cameraVerdict?.maxFramerate) && cameraVerdict.maxFramerate > 0) {
    spec.maxFramerate = cameraVerdict.maxFramerate;
  }
  if (Number.isFinite(cameraVerdict?.scaleResolutionDownBy) && cameraVerdict.scaleResolutionDownBy >= 1) {
    spec.scaleResolutionDownBy = cameraVerdict.scaleResolutionDownBy;
  }
  return Object.freeze(spec);
}

export function buildScreenEncodingSpec(screenVerdict, { pauseFor = false } = {}) {
  if (pauseFor) {
    return Object.freeze({ active: false });
  }
  const active = Boolean(screenVerdict && screenVerdict.active && (screenVerdict.maxBitrate ?? 0) > 0);
  const spec = {
    active,
    scaleResolutionDownBy: 1,
    priority: screenVerdict?.priority || "medium",
    networkPriority: screenVerdict?.networkPriority || "medium",
    degradationPreference: screenVerdict?.degradationPreference || "maintain-resolution",
  };
  if (active) {
    spec.maxBitrate = screenVerdict.maxBitrate;
    if (Number.isFinite(screenVerdict.maxFramerate) && screenVerdict.maxFramerate > 0) {
      spec.maxFramerate = screenVerdict.maxFramerate;
    }
  }
  return Object.freeze(spec);
}

export function requestFrameRecovery({
  senders = [],
  hwPipeline = null,
  now = Date.now(),
  state = null,
  minIntervalMs = 2500,
  reason = "frame-recovery",
} = {}) {
  if (state && Number.isFinite(state.lastAt) && now - state.lastAt < minIntervalMs) {
    if (globalThis.__ucrControlChurnGuardEnabled === true && globalThis.__ucrControlChurnCounters) {
      globalThis.__ucrControlChurnCounters.keyframeRequestsThrottled++;
      globalThis.__ucrControlChurnCounters.lastEventAt = Date.now();
    }
    return { requested: false, reason: "throttled", sendersNotified: 0 };
  }
  let sendersNotified = 0;
  if (hwPipeline && typeof hwPipeline.isActive === "function" && hwPipeline.isActive()) {
    try { hwPipeline.requestKeyFrame(); sendersNotified++; } catch (_) {}
  }
  for (const sender of senders) {
    const track = sender?.track;
    if (!track || track.kind !== "video" || !track.enabled || track.readyState === "ended") continue;
    if (typeof sender.transform?.generateKeyFrame === "function") {
      try {
        Promise.resolve(sender.transform.generateKeyFrame()).catch(() => {});
        sendersNotified++;
      } catch (_) {}
    }
  }
  if (state) {
    state.lastAt = now;
    state.count = (state.count || 0) + 1;
    state.lastReason = reason;
  }
  if (sendersNotified > 0 && globalThis.__ucrControlChurnGuardEnabled === true) {
    if (!globalThis.__ucrControlChurnCounters) {
      globalThis.__ucrControlChurnCounters = {
        startedAt: Date.now(),
        lastEventAt: null,
        setParametersCalls: 0,
        setParametersFallbacks: 0,
        setParametersFailures: 0,
        setParametersByKind: { audio: 0, video: 0, unknown: 0 },
        keyframeRequests: 0,
        keyframeRequestsThrottled: 0,
        keyframeSendersNotified: 0,
      };
    }
    globalThis.__ucrControlChurnCounters.keyframeRequests++;
    globalThis.__ucrControlChurnCounters.keyframeSendersNotified += sendersNotified;
    globalThis.__ucrControlChurnCounters.lastEventAt = Date.now();
  }
  return { requested: sendersNotified > 0, reason, sendersNotified };
}

export async function syncHardwareEncoderBudget({ hwPipeline, track, cameraVerdict } = {}) {
  if (!hwPipeline || typeof hwPipeline.isActive !== "function" || !hwPipeline.isActive()) {
    return false;
  }
  if (!track || !track.enabled || track.readyState !== "live") {
    return false;
  }
  if (!cameraVerdict || !cameraVerdict.active || !(cameraVerdict.maxBitrate > 0)) {
    return false;
  }
  const settings = typeof track.getSettings === "function" ? track.getSettings() : {};
  await hwPipeline.applyTargetBudget(
    Math.floor(cameraVerdict.maxBitrate),
    cameraVerdict.maxFramerate,
    { width: settings?.width, height: settings?.height }
  );
  return true;
}

export function selectTemporalLayer({
  targetTier = 0,
  viewerMaxLayer = null,
  constrained = false,
} = {}) {
  if (targetTier <= 0) return -1;
  let layer = constrained || targetTier === 1 ? 0 : targetTier === 2 ? 1 : 2;
  if (Number.isInteger(viewerMaxLayer) && viewerMaxLayer >= 0) {
    layer = Math.min(layer, viewerMaxLayer);
  }
  return layer;
}
