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
    } catch (fallbackError) {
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
