// Layered Recovery Controller (Block 5).
// Separates recovery into independent layers:
//   transport -> send -> receive -> decode -> peer_rebuild (last resort)
//
// Invariants:
// - Each component failure begins at its own layer and escalates ONLY after
//   its bounded local attempts fail.
// - Full PeerConnection rebuild (peer_rebuild) is strictly a last resort
//   requiring an explicit reason, and is NEVER permitted on a single-component
//   failure while authenticated media is actively flowing.

export const RecoveryLayer = Object.freeze({
  TRANSPORT: "transport",
  SEND: "send",
  RECEIVE: "receive",
  DECODE: "decode",
  PEER_REBUILD: "peer_rebuild",
});

export const DEFAULT_LAYER_LIMITS = Object.freeze({
  [RecoveryLayer.TRANSPORT]: 2,
  [RecoveryLayer.SEND]: 2,
  [RecoveryLayer.RECEIVE]: 2,
  [RecoveryLayer.DECODE]: 1,
  [RecoveryLayer.PEER_REBUILD]: 1,
});

export const ESCALATION_CHAIN = Object.freeze({
  [RecoveryLayer.TRANSPORT]: Object.freeze([
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.PEER_REBUILD,
  ]),
  [RecoveryLayer.SEND]: Object.freeze([
    RecoveryLayer.SEND,
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.PEER_REBUILD,
  ]),
  [RecoveryLayer.RECEIVE]: Object.freeze([
    RecoveryLayer.RECEIVE,
    RecoveryLayer.DECODE,
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.PEER_REBUILD,
  ]),
  [RecoveryLayer.DECODE]: Object.freeze([
    RecoveryLayer.DECODE,
    RecoveryLayer.RECEIVE,
    RecoveryLayer.TRANSPORT,
    RecoveryLayer.PEER_REBUILD,
  ]),
});

// Read the existing peer-scoped canonical sampler, not a second health
// tracker or a global snapshot. Recent authenticated audio *and actual
// playout* on a connected/consented transport protect a live call from an
// opportunistic full rebuild. An explicit rebuild/authorization failure
// remains governed by its existing owner, and absent/stale evidence is false.
export function authenticatedMediaBlocker(pc, now = Date.now()) {
  if (!pc || pc.connectionState !== "connected" ||
      !["connected", "completed"].includes(pc.iceConnectionState)) return "transport";
  const h = pc.__ucrNativeHealth, a = h?.audio, last = h?.last;
  const at = a?.playout?.lastPlayoutAt;
  if (!a?.freshPlayout || a.recvStalled || !Number.isFinite(at) ||
      !Number.isFinite(now) || now < at || now - at > 2500) return "playout";
  if (last?.dtls !== "connected" || last.pair !== "succeeded") return "selected-pair";
  if (!Number.isFinite(last.consentAgeMs) || last.consentAgeMs < 0 ||
      last.consentAgeMs + now - at > 6000) return "consent";
  if (!(last.openedAudioDelta > 0)) return "authenticated-audio";
  return null;
}

export function hasFreshAuthenticatedMedia(pc, now = Date.now()) {
  return authenticatedMediaBlocker(pc, now) === null;
}

export class RecoveryController {
  constructor(limits = DEFAULT_LAYER_LIMITS) {
    this.limits = { ...DEFAULT_LAYER_LIMITS, ...limits };
    this.attempts = {
      [RecoveryLayer.TRANSPORT]: 0,
      [RecoveryLayer.SEND]: 0,
      [RecoveryLayer.RECEIVE]: 0,
      [RecoveryLayer.DECODE]: 0,
      [RecoveryLayer.PEER_REBUILD]: 0,
    };
    this.history = [];
  }

  reset() {
    for (const key of Object.keys(this.attempts)) {
      this.attempts[key] = 0;
    }
  }

  markHealthy(layer = null) {
    if (layer && Object.prototype.hasOwnProperty.call(this.attempts, layer)) {
      this.attempts[layer] = 0;
    } else {
      this.reset();
    }
  }

  record(step) {
    this.history.push(step);
    if (this.history.length > 64) this.history.shift();
    return step;
  }

  planNextStep({
    component = RecoveryLayer.TRANSPORT,
    authenticatedMediaFlowing = false,
    explicitPeerRebuildRequired = false,
    peerRebuildReason = null,
    now = Date.now(),
  } = {}) {
    const hold = reason => this.record(Object.freeze({
      action: "hold", attempt: 0, maxAttempts: 0, reason, blocked: true, at: now,
    }));
    const attempt = (layer, reason) => {
      if (this.attempts[layer] >= this.limits[layer]) return null;
      return this.record(Object.freeze({
        action: layer, attempt: ++this.attempts[layer],
        maxAttempts: this.limits[layer], reason, blocked: false, at: now,
      }));
    };
    const rebuild = () => attempt(RecoveryLayer.PEER_REBUILD,
      peerRebuildReason || (explicitPeerRebuildRequired ? "explicit-peer-rebuild" : `${component}-recovery-exhausted`))
      || hold("peer-rebuild-budget-exhausted");

    if (explicitPeerRebuildRequired) return rebuild();
    const chain = ESCALATION_CHAIN[component] || ESCALATION_CHAIN[RecoveryLayer.TRANSPORT];
    for (const layer of chain) {
      if (layer === RecoveryLayer.PEER_REBUILD) {
        if (authenticatedMediaFlowing) return hold("authenticated-media-flowing");
        return rebuild();
      }
      const step = attempt(layer, `${component}-layer-${layer}`);
      if (step) return step;
    }
    return hold("no-recovery-layer");
  }

  async execute(plan, handlers = {}) {
    if (!plan || plan.blocked || plan.action === "hold") {
      return { ...plan, ok: false };
    }
    const handler = handlers[plan.action];
    if (typeof handler !== "function") {
      return { ...plan, ok: false };
    }
    const ok = Boolean(await handler(plan));
    if (ok && plan.action !== RecoveryLayer.PEER_REBUILD) {
      this.markHealthy(plan.action);
    }
    return { ...plan, ok };
  }
}
