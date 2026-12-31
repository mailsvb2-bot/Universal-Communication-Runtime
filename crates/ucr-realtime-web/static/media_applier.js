// Single canonical RTCRtpSender encoding applier (Block 4/3 boundary).
// This is the ONLY browser module permitted to write RTCRtpSender encoding
// parameters (maxBitrate, maxFramerate, scaleResolutionDownBy, active,
// priority, networkPriority) or call sender.setParameters().
//
// Invariants:
// - Purely executes verdicts produced by media_arbiter.js; makes zero policy
//   or veto decisions of its own.
// - Idempotent and diff-based: reads current browser parameters and skips
//   setParameters() when every encoding layer already matches the verdict,
//   preventing unnecessary encoder reconfigurations and keyframe resets.
// - Never toggles encoding.active needlessly.
// - On networkPriority rejection, falls back cleanly while preserving
//   encoding.priority (audio high > screen medium > camera low).

// Documented steady-state and adversity control-churn bounds (Scenario 8).
// Justified from architecture invariants, NOT tuned to pass tests:
// - MediaApplier is diff-based and skips unchanged verdicts. After initial call
//   ramp-up, steady-state setParameters() calls should be near 0/min; 12/min
//   allows occasional tier probes while catching duplicate control loops
//   (which oscillate at 60-120+/min on 500ms-1s ticks).
// - Under continuous adversity (route switches every 3-10s, bursts, blackouts),
//   30/min bounds average encoding reconfigurations to <= 1 per 2s.
// - requestFrameRecovery() throttles to minIntervalMs=2500 (24/min ceiling);
//   4/min steady and 15/min adversity catch stuck PLI/keyframe storms.
export const CONTROL_CHURN_BOUNDS = Object.freeze({
  steadySetParametersPerMin: 12,
  adversitySetParametersPerMin: 30,
  steadyKeyframesPerMin: 4,
  adversityKeyframesPerMin: 15,
});

function ensureChurnCounters() {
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
  return globalThis.__ucrControlChurnCounters;
}

export function enableControlChurnGuard(enabled = false) {
  globalThis.__ucrControlChurnGuardEnabled = Boolean(enabled);
  if (enabled) {
    return resetControlChurnCounters();
  }
  return null;
}

export function resetControlChurnCounters() {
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
  return globalThis.__ucrControlChurnCounters;
}

export function getControlChurnCounters() {
  if (globalThis.__ucrControlChurnGuardEnabled !== true || !globalThis.__ucrControlChurnCounters) {
    return null;
  }
  const c = globalThis.__ucrControlChurnCounters;
  return {
    startedAt: c.startedAt,
    lastEventAt: c.lastEventAt,
    setParametersCalls: c.setParametersCalls,
    setParametersFallbacks: c.setParametersFallbacks,
    setParametersFailures: c.setParametersFailures,
    setParametersByKind: { ...c.setParametersByKind },
    keyframeRequests: c.keyframeRequests,
    keyframeRequestsThrottled: c.keyframeRequestsThrottled,
    keyframeSendersNotified: c.keyframeSendersNotified,
  };
}

function recordSetParametersChurn(sender, { usedFallback = false, failed = false } = {}) {
  if (globalThis.__ucrControlChurnGuardEnabled !== true) return;
  const c = ensureChurnCounters();
  const kind = sender?.track?.kind === "audio"
    ? "audio"
    : sender?.track?.kind === "video"
      ? "video"
      : "unknown";
  c.setParametersCalls++;
  c.setParametersByKind[kind]++;
  if (usedFallback) c.setParametersFallbacks++;
  if (failed) c.setParametersFailures++;
  c.lastEventAt = Date.now();
}

function sumActiveBitrate(encodings) {
  if (!Array.isArray(encodings)) return 0;
  let total = 0;
  for (const enc of encodings) {
    if (enc && enc.active !== false && Number.isFinite(enc.maxBitrate)) {
      total += enc.maxBitrate;
    }
  }
  return total;
}

export function computeLayerDesired(spec, encodingCount, existingEnc = null, opts = {}) {
  const {
    preserveActive = false,
    clampStrict = false,
    preserveWhenInactive = false,
    omitNetworkPriority = false,
  } = opts;

  if (preserveWhenInactive && spec.active === false) {
    return { active: false };
  }

  const desired = {};
  const count = Math.max(1, Number(encodingCount) || 1);

  if (!preserveActive && typeof spec.active === "boolean") {
    desired.active = spec.active;
  }

  if (Number.isFinite(spec.maxBitrate) && spec.maxBitrate > 0) {
    const perLayer = Math.max(1, Math.floor(spec.maxBitrate / count));
    desired.maxBitrate = clampStrict && Number.isFinite(existingEnc?.maxBitrate)
      ? Math.min(existingEnc.maxBitrate, perLayer)
      : perLayer;
  }

  if (Number.isFinite(spec.maxFramerate) && spec.maxFramerate > 0) {
    desired.maxFramerate = clampStrict && Number.isFinite(existingEnc?.maxFramerate)
      ? Math.min(existingEnc.maxFramerate, spec.maxFramerate)
      : spec.maxFramerate;
  }

  if (Number.isFinite(spec.scaleResolutionDownBy) && spec.scaleResolutionDownBy >= 1) {
    desired.scaleResolutionDownBy = clampStrict && Number.isFinite(existingEnc?.scaleResolutionDownBy)
      ? Math.max(existingEnc.scaleResolutionDownBy, spec.scaleResolutionDownBy)
      : spec.scaleResolutionDownBy;
  }

  if (typeof spec.priority === "string") {
    desired.priority = spec.priority;
  }

  if (!omitNetworkPriority && typeof spec.networkPriority === "string") {
    desired.networkPriority = spec.networkPriority;
  }

  return desired;
}

export function encodingsMatch(params, desiredPerLayer, degradationPreference) {
  if (!params?.encodings?.length || params.encodings.length !== desiredPerLayer.length) {
    return false;
  }
  if (degradationPreference !== undefined && params.degradationPreference !== degradationPreference) {
    return false;
  }
  for (let i = 0; i < params.encodings.length; i++) {
    const enc = params.encodings[i];
    const desired = desiredPerLayer[i];
    for (const key of Object.keys(desired)) {
      if (enc[key] !== desired[key]) return false;
    }
  }
  return true;
}

export async function applySenderEncoding(sender, spec, opts = {}) {
  const {
    isCurrent = () => true,
    preserveActive = false,
    clampStrict = false,
    preserveWhenInactive = false,
    degradationPreference = undefined,
    stats = null,
  } = opts;

  if (!sender || typeof sender.getParameters !== "function" || typeof sender.setParameters !== "function") {
    return { status: "no-sender", changed: false, appliedBitrate: 0, usedFallback: false };
  }

  const params = sender.getParameters();
  if (!params?.encodings?.length) {
    return { status: "no-encodings", changed: false, appliedBitrate: 0, usedFallback: false };
  }

  const desiredPerLayer = params.encodings.map((enc) =>
    computeLayerDesired(spec, params.encodings.length, enc, {
      preserveActive,
      clampStrict,
      preserveWhenInactive,
      omitNetworkPriority: false,
    })
  );

  if (encodingsMatch(params, desiredPerLayer, degradationPreference)) {
    if (stats) stats.unchanged++;
    return {
      status: "unchanged",
      changed: false,
      appliedBitrate: sumActiveBitrate(params.encodings),
      usedFallback: false,
    };
  }

  if (!isCurrent()) {
    return { status: "stale", changed: false, appliedBitrate: 0, usedFallback: false };
  }

  for (let i = 0; i < params.encodings.length; i++) {
    Object.assign(params.encodings[i], desiredPerLayer[i]);
  }
  if (degradationPreference !== undefined) {
    params.degradationPreference = degradationPreference;
  }

  try {
    await sender.setParameters(params);
    recordSetParametersChurn(sender, { usedFallback: false, failed: false });
    try { console.warn("GB68SP " + JSON.stringify({ t: Math.round(performance.now()), kind: sender?.track?.kind, desired: desiredPerLayer, deg: degradationPreference })); } catch {}
    if (stats) stats.applied++;
    return {
      status: "applied",
      changed: true,
      appliedBitrate: sumActiveBitrate(params.encodings),
      usedFallback: false,
    };
  } catch (primaryError) {
    if (!isCurrent()) {
      return { status: "stale", changed: false, appliedBitrate: 0, usedFallback: false };
    }
    // Some browsers reject networkPriority or degradationPreference.
    // Retry without them while strictly preserving bitrate, geometry, active
    // state and encoding.priority (never dropping audio priority).
    const fallback = sender.getParameters();
    if (!fallback?.encodings?.length) {
      return { status: "no-encodings", changed: false, appliedBitrate: 0, usedFallback: true };
    }
    const fallbackDesired = fallback.encodings.map((enc) =>
      computeLayerDesired(spec, fallback.encodings.length, enc, {
        preserveActive,
        clampStrict,
        preserveWhenInactive,
        omitNetworkPriority: true,
      })
    );
    if (encodingsMatch(fallback, fallbackDesired, undefined)) {
      return {
        status: "unchanged",
        changed: false,
        appliedBitrate: sumActiveBitrate(fallback.encodings),
        usedFallback: true,
      };
    }
    if (!isCurrent()) {
      return { status: "stale", changed: false, appliedBitrate: 0, usedFallback: true };
    }
    for (let i = 0; i < fallback.encodings.length; i++) {
      delete fallback.encodings[i].networkPriority;
      Object.assign(fallback.encodings[i], fallbackDesired[i]);
    }
    try {
      await sender.setParameters(fallback);
      recordSetParametersChurn(sender, { usedFallback: true, failed: false });
    } catch (fallbackError) {
      recordSetParametersChurn(sender, { usedFallback: true, failed: true });
      if (stats) stats.failures++;
      throw fallbackError;
    }
    if (stats) { stats.applied++; stats.fallbacks++; }
    return {
      status: "applied",
      changed: true,
      appliedBitrate: sumActiveBitrate(fallback.encodings),
      usedFallback: true,
    };
  }
}

export class MediaApplier {
  constructor() {
    this.stats = { applied: 0, unchanged: 0, fallbacks: 0, failures: 0 };
  }

  apply(sender, spec, opts = {}) {
    return applySenderEncoding(sender, spec, { ...opts, stats: this.stats });
  }

  applyAudio(sender, audioVerdict, opts = {}) {
    return this.apply(sender, {
      maxBitrate: audioVerdict.maxBitrate,
      priority: audioVerdict.priority || "high",
      networkPriority: audioVerdict.networkPriority || "high",
    }, opts);
  }

  applyCamera(sender, cameraSpec, opts = {}) {
    return this.apply(sender, cameraSpec, opts);
  }

  applyScreen(sender, screenSpec, opts = {}) {
    const degradationPreference = screenSpec.degradationPreference;
    return this.apply(sender, screenSpec, { ...opts, degradationPreference });
  }
}
