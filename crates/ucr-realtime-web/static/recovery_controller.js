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
export function hasFreshAuthenticatedMedia(pc, now = Date.now()) {
  if (!pc || pc.connectionState !== "connected" ||
      !["connected", "completed"].includes(pc.iceConnectionState)) return false;
  const h = pc.__ucrNativeHealth, a = h?.audio, last = h?.last;
  const at = a?.playout?.lastPlayoutAt;
  if (!a?.freshPlayout || a.recvStalled || !Number.isFinite(at) ||
      !Number.isFinite(now) || now < at || now - at > 2500 ||
      last?.dtls !== "connected" || last.pair !== "succeeded" ||
      !Number.isFinite(last.consentAgeMs) || last.consentAgeMs < 0 ||
      last.consentAgeMs + now - at > 6000 ||
      !(last.openedAudioDelta > 0)) return false;
  return true;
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

  planNextStep({
    component = RecoveryLayer.TRANSPORT,
    authenticatedMediaFlowing = false,
    explicitPeerRebuildRequired = false,
    peerRebuildReason = null,
    now = Date.now(),
  } = {}) {
    if (explicitPeerRebuildRequired) {
      const step = Object.freeze({
        action: RecoveryLayer.PEER_REBUILD,
        attempt: ++this.attempts[RecoveryLayer.PEER_REBUILD],
        maxAttempts: this.limits[RecoveryLayer.PEER_REBUILD],
        reason: peerRebuildReason || "explicit-peer-rebuild",
        blocked: false,
        at: now,
      });
      this.history.push(step);
      return step;
    }

    const chain = ESCALATION_CHAIN[component] || ESCALATION_CHAIN[RecoveryLayer.TRANSPORT];
    for (const layer of chain) {
      if (layer === RecoveryLayer.PEER_REBUILD) {
        if (authenticatedMediaFlowing) {
          const step = Object.freeze({
            action: "hold",
            attempt: 0,
            maxAttempts: 0,
            reason: "authenticated-media-flowing",
            blocked: true,
            at: now,
          });
          this.history.push(step);
          return step;
        }
        const step = Object.freeze({
          action: RecoveryLayer.PEER_REBUILD,
          attempt: ++this.attempts[RecoveryLayer.PEER_REBUILD],
          maxAttempts: this.limits[RecoveryLayer.PEER_REBUILD],
          reason: peerRebuildReason || `${component}-recovery-exhausted`,
          blocked: false,
          at: now,
        });
        this.history.push(step);
        return step;
      }

      if (this.attempts[layer] < this.limits[layer]) {
        const step = Object.freeze({
          action: layer,
          attempt: ++this.attempts[layer],
          maxAttempts: this.limits[layer],
          reason: `${component}-layer-${layer}`,
          blocked: false,
          at: now,
        });
        this.history.push(step);
        return step;
      }
    }

    const fallback = Object.freeze({
      action: "hold",
      attempt: 0,
      maxAttempts: 0,
      reason: "no-recovery-layer",
      blocked: true,
      at: now,
    });
    this.history.push(fallback);
    return fallback;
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
