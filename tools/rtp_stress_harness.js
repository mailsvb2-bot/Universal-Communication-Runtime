// Evaluated by the manual stress-test suite on a disposable loopback origin.
// Mirrors tools/rtp_turn_handover.js call setup identically, using the real
// client.html modules (webrtc_session.js, media_arbiter.js, media_applier.js,
// video_controller.js, recovery_controller.js) and OpenMLS WASM.
// Never weakens E2EE/MLS/anti-replay/auth; enables only the opt-in, content-free
// control-churn guard hook for per-minute setParameters & keyframe auditing.
async ({ side, peerSide, relays, expectedRelays, groupId = "fp-mg-stress", callId = "fp-m-stress" }) => {
  if (expectedRelays.length !== relays.length || expectedRelays.some((p) => !["tcp", "udp", "tls"].includes(p))) {
    throw Error("unsupported TURN fixture transport");
  }
  const { createHandoverSampler } = await import("/__ucr_handover_sampler.mjs");
  const { enableControlChurnGuard, getControlChurnCounters, resetControlChurnCounters } = await import("/media_applier.js");
  enableControlChurnGuard(true);

  // The aggregate guard detects excessive writes but cannot identify which
  // budget moved. Trace only numeric encoding controls on this disposable
  // browser page. Do not retain track IDs, SDP, RTP, network addresses,
  // stack strings, media content, or any production telemetry.
  const churnTraceLimit = 256;
  let churnTrace = [], churnTraceDropped = 0, churnTraceStartedAt = performance.now();
  const finite = value => Number.isFinite(value) ? value : null;
  const encodingSnapshot = params => (params?.encodings ?? []).slice(0, 3).map(enc => ({
    active: typeof enc.active === "boolean" ? enc.active : null,
    maxBitrate: finite(enc.maxBitrate),
    maxFramerate: finite(enc.maxFramerate),
    scale: finite(enc.scaleResolutionDownBy),
  }));
  // Observe only the getParameters() call the application already makes.
  // An extra getter between its read and write changes transactionId and
  // causes the native setter to reject valid parameters. Never call it
  // from the diagnostic setter; the cache contains numeric copies only.
  const observedEncodings = new WeakMap();
  const originalGetParameters = RTCRtpSender.prototype.getParameters;
  RTCRtpSender.prototype.getParameters = function(...args) {
    const params = originalGetParameters.apply(this, args);
    try { observedEncodings.set(this, encodingSnapshot(params)); }
    catch (_) { observedEncodings.delete(this); }
    return params;
  };
  const originalSetParameters = RTCRtpSender.prototype.setParameters;
  RTCRtpSender.prototype.setParameters = function(params) {
    if (churnTrace.length >= churnTraceLimit) churnTraceDropped++;
    else try {
      const health = window.__ucrNativeRtpHealth;
      const event = {
        t_ms: Math.round(performance.now() - churnTraceStartedAt),
        kind: ["audio", "video"].includes(this.track?.kind) ? this.track.kind : "unknown",
        before: observedEncodings.get(this) ?? null,
        after: encodingSnapshot(params),
        prior_budget: {
          tier: finite(health?.quality?.target),
          audio_bps: finite(health?.quality?.audioCapBps),
          video_bps: finite(health?.quality?.videoCapBps),
          ptime: finite(health?.voice?.ptime),
          queue: health?.audio?.queuePressure === true,
        },
      };
      churnTrace.push(event);
    } catch (_) {
      // Test observation must not change native control behavior.
      churnTraceDropped++;
    }
    // Exactly the same native method and promise, no retries or sequencing.
    return originalSetParameters.call(this, params);
  };

  const wasm = await window.ucrEndpointWasm.load();
  const media = await import("/endpoint-media/reference_browser_media_installer.js");
  const counters = media.ucrNativeRtpE2eeCounters;
  const state = new wasm.EndpointMlsState("tenant", "namespace", groupId, "device-" + side);

  let relay = 0;
  let original = null;
  let fragment = null;
  let bridge = null;
  let ctx = null;
  let timer = null;
  let accepted = false;
  let verified = 0;
  let uplinkRequests = 0;
  let measureAttempt = 0;
  let measurePath = 0;
  let measureKey = null;
  let sampler = null;
  const samples = [];
  let collected = 0;
  let peerRebuilds = 0;
  let lastTransport = null;
  let restartResult = null;
  let recoveryReason = null;
  const peerTransitions = [];
  let simulatedHidden = false;

  // Support deterministic document visibility toggling for weak-device scenario.
  const origHiddenDesc = Object.getOwnPropertyDescriptor(Document.prototype, "hidden");
  const origVisDesc = Object.getOwnPropertyDescriptor(Document.prototype, "visibilityState");
  let visibilityPatched = false;

  function patchVisibility() {
    if (visibilityPatched) return;
    Object.defineProperty(document, "hidden", {
      configurable: true,
      get() {
        return simulatedHidden ? true : (origHiddenDesc ? origHiddenDesc.get.call(document) : false);
      },
    });
    Object.defineProperty(document, "visibilityState", {
      configurable: true,
      get() {
        return simulatedHidden ? "hidden" : (origVisDesc ? origVisDesc.get.call(document) : "visible");
      },
    });
    visibilityPatched = true;
  }

  const ufrag = () => /^a=ice-ufrag:(.+)$/m.exec(peer?.localDescription?.sdp || "")?.[1];

  function localCameraReport(stats, track) {
    if (!track || track.kind !== "video") return { source: null, rtp: null };
    const sources = [...stats.values()].filter(
      (r) => r.type === "media-source" && r.kind === "video" && r.trackIdentifier === track.id
    );
    if (sources.length !== 1) return { source: null, rtp: null };
    const source = sources[0];
    const linked = [...stats.values()].filter(
      (r) => r.type === "outbound-rtp" && r.kind === "video" && r.mediaSourceId === source.id
    );
    const active = linked.filter((r) => r.active !== false);
    return { source, rtp: active.length === 1 ? active[0] : linked.length === 1 ? linked[0] : null };
  }

  window.stress = {
    invite(pack, remoteDeviceSide) {
      state.create_endpoint_group();
      state.stage_add_device("device-" + remoteDeviceSide, Uint8Array.from(pack));
      const welcome = {
        message: Array.from(state.pending_welcome()),
        epoch: Number(state.pending_epoch()),
        ref: state.pending_state_ref(),
      };
      state.merge_endpoint_transition(BigInt(welcome.epoch), welcome.ref);
      return welcome;
    },
    bind(welcome, isJoiner) {
      if (isJoiner) {
        state.join_from_welcome(Uint8Array.from(welcome.message), BigInt(welcome.epoch), welcome.ref);
      }
      state.authorize_direct_call_roster("device-" + peerSide);
      bridge = state.media_bridge(
        callId,
        "offer",
        1n,
        "user-" + side,
        1,
        "key-" + side,
        crypto.getRandomValues(new Uint8Array(32))
      );
      return Array.from(bridge.local_verifying_key());
    },
    async connect(key) {
      ctx = new AudioContext();
      const tone = ctx.createOscillator();
      const dest = ctx.createMediaStreamDestination();
      await ctx.resume();
      tone.frequency.value = 330 + (side % 4) * 55;
      const gain = ctx.createGain();
      tone.connect(gain);
      gain.connect(dest);
      tone.start();
      this.toneGain = gain;

      const canvas = document.createElement("canvas");
      canvas.width = 640;
      canvas.height = 480;
      const draw = canvas.getContext("2d");
      let x = 0;
      timer = setInterval(() => {
        draw.fillStyle = side % 2 ? "#174775" : "#278765";
        draw.fillRect(0, 0, 640, 480);
        draw.fillStyle = "#f0dd71";
        draw.fillRect((x += 5) % 550, 60, 40, 120);
      }, 66);
      this.picture = canvas.captureStream(15);
      localStream = new MediaStream([...dest.stream.getAudioTracks(), ...this.picture.getVideoTracks()]);

      // Mirror tools/rtp_turn_handover.js call setup identically: use the
      // production installer, sequence reservation, replay checks, authenticated
      // counters, transforms and sampler.
      const remoteKey = Uint8Array.from(key);
      const other = peerSide;
      const binding = {
        tenantId: "tenant",
        namespaceId: "namespace",
        callId,
        groupId,
        cryptoEpoch: state.crypto_epoch(),
        negotiationRef: "offer",
        negotiationGeneration: 1n,
      };
      claims = {
        tenant_id: binding.tenantId,
        namespace_id: binding.namespaceId,
        session_id: "local-" + side,
        call_id: binding.callId,
        device_id: "device-" + side,
        participant_id: "user-" + side,
        participant_kind: 1,
      };
      token = "fixture";
      sessionActive = mediaActive = true;
      ui.joinedPrivacyMode = "private";
      firstPartyAcceptedMediaKind = "video";

      const allowed = (header) =>
        sessionActive &&
        mediaActive &&
        header.sourceDeviceId === "device-" + other &&
        header.source.principalId === "user-" + other;

      window.ucrCanonicalAuthorizedMediaFactory = () => ({
        bridge,
        binding,
        audioContext: ctx,
        authorizeFrame: allowed,
        authorizePublish: (f) =>
          sessionActive &&
          mediaActive &&
          (f.mediaKind === "audio" || (f.mediaKind === "video" && f.videoSourceKind === "camera")),
        trustedKeys: {
          resolve(header, keyId) {
            if (!allowed(header) || keyId !== "key-" + other) {
              throw Error("unexpected signing identity");
            }
            return remoteKey;
          },
        },
      });

      await media.installUcrReferenceBrowserMedia({
        state,
        groupId: binding.groupId,
        loadWasm: async () => wasm,
        claims: {
          tenantId: binding.tenantId,
          namespaceId: binding.namespaceId,
          callId: binding.callId,
          deviceId: claims.device_id,
          participantId: claims.participant_id,
          participantKind: 1,
          sessionId: claims.session_id,
        },
      });

      receiveSubscriptionFingerprint = '[{"media_kind":1},{"media_kind":2}]';
      requireCanonicalMediaHostReady = () => {};
      syncReceiveSubscriptions = async () => {};

      const teardown = teardownPeer;
      teardownPeer = function(options) {
        if (peer && peerTransitions.length < 32) {
          const h = peer.__ucrNativeHealth;
          peerTransitions.push({
            t_ms: Math.round(performance.now() - churnTraceStartedAt),
            recovery: Boolean(options?.recovery),
            failed_negotiation: options?.failedNegotiation === true,
            keep_adapter: options?.keepAdapter === true,
            connected: peer.connectionState === "connected",
            ice_connected: ["connected", "completed"].includes(peer.iceConnectionState),
            session_active: Boolean(sessionActive),
            media_active: Boolean(mediaActive),
            explicit_rebuild: Boolean(webrtcNeedsPeerRebuild),
            audio_open_delta: finite(h?.last?.openedAudioDelta),
            fresh_playout: h?.audio?.freshPlayout === true,
            queue: h?.audio?.queuePressure === true,
          });
        }
        return teardown.apply(this, arguments);
      };

      const count = ucrCountRecovery;
      ucrCountRecovery = (kind, reason) => {
        if (kind === "transportRecoveryRequests" || kind === "peerRebuildRequests") {
          recoveryReason = reason;
        }
        count(kind, reason);
      };

      const restart = restartIce;
      restartIce = async () => {
        restartResult = "pending";
        try {
          const ok = await restart();
          restartResult = ok ? "verified" : "unverified";
          return ok;
        } catch (error) {
          restartResult = "exception";
          throw error;
        }
      };

      const record = ucrRecordDiagnostic;
      ucrRecordDiagnostic = (m, c) => {
        if (m === "ICE restart verified current encrypted media") verified++;
        if (m.startsWith("RTP uplink stalled")) uplinkRequests++;
        record(m, c);
      };

      api = async (path, payload) => {
        const op = path.split("/").pop();
        if (!path.startsWith("/v1/realtime/webrtc/") || op === "receive-roster") {
          return { ok: true, json: async () => ({ ok: true, messages: [], reactions: [] }) };
        }
        if (op === "remote-description") await new Promise((resolve) => setTimeout(resolve, 100));
        if (op === "ice" && (!accepted || !ucrRelayCandidate(payload.candidate))) {
          throw Error("ICE ownership violation");
        }
        const response = await signalLocal(side, op, payload);
        if (response.error) throw Error("local provider rejected " + op);
        if (op === "remote-description") accepted = true;
        if (op === "start" || op === "restart") {
          accepted = false;
          if (!ucrOfferUsesNativeRtp(response.sdp)) throw Error("missing native RTP offer");
          const relayIdx = Math.min(relay, relays.length - 1);
          response.ice_servers = [relays[relayIdx]];
        }
        return { ok: true, json: async () => response };
      };

      await startWebRtc(false);
      original = peer;
      sampler = createHandoverSampler({ collect: (timing) => this.collect(timing) });
      sampler.start();
    },
    beginMeasurement(attempt) {
      measureAttempt = attempt;
    },
    switchRelay() {
      fragment = ufrag();
      relay = Math.min(relay + 1, relays.length - 1);
    },
    notify() {
      if (!restarting && (fragment === null || fragment === ufrag())) {
        scheduleWebRtcRetry(true);
      }
    },
    setDocumentHidden(hidden) {
      patchVisibility();
      simulatedHidden = Boolean(hidden);
      document.dispatchEvent(new Event("visibilitychange"));
      return { hidden: document.hidden, visibilityState: document.visibilityState };
    },
    churnCounters() {
      return getControlChurnCounters();
    },
    resetChurnCounters() {
      churnTrace = [];
      churnTraceDropped = 0;
      churnTraceStartedAt = performance.now();
      peerTransitions.length = 0;
      return resetControlChurnCounters();
    },
    churnTrace() {
      return {events: churnTrace, dropped: churnTraceDropped};
    },
    recoverySummary() {
      const rc = peer?.__ucrRecoveryController;
      return {
        peerRebuilds,
        peerTransitions: [...peerTransitions],
        peerIdentityIntact: Boolean(peer && original && peer === original),
        recoveryReason,
        restartResult,
        lastTransport,
        recoveryAttempts: rc ? { ...rc.attempts } : null,
        recoveryHistoryLen: rc ? rc.history.length : 0,
        peerRebuildHistoryCount: rc
          ? rc.history.filter((h) => h.action === "peer_rebuild" && !h.blocked).length
          : 0,
        blockedPeerRebuildCount: rc
          ? rc.history.filter((h) => h.blocked && h.reason === "authenticated-media-flowing").length
          : 0,
      };
    },
    heapSnapshot() {
      const mem = performance.memory;
      return {
        t_ms: performance.now(),
        usedJSHeapSize: mem ? mem.usedJSHeapSize : null,
        totalJSHeapSize: mem ? mem.totalJSHeapSize : null,
        jsHeapSizeLimit: mem ? mem.jsHeapSizeLimit : null,
      };
    },
    async stats(cursor = null) {
      if (cursor !== null && (!Number.isSafeInteger(cursor) || cursor < 0 || cursor > collected)) {
        throw Error("stress sample history lost");
      }
      const row = await sampler.read((r) => r.attempt === measureAttempt && (cursor === null || r.cursor > cursor));
      if (cursor === null) return row;
      const first = collected - samples.length;
      if (cursor < first || row.cursor > collected || cursor > row.cursor) {
        throw Error("stress sample history lost");
      }
      return { ...row, samples: samples.slice(cursor - first, row.cursor - first) };
    },
    async collect({ startedAt, scheduledAt }) {
      if (peer && original && peer !== original) {
        peerRebuilds++;
        original = peer;
      }
      if (!peer) {
        if (original) throw Error("stress peer retired during sampling");
        return null;
      }
      const sampledPeer = peer;
      const attempt = measureAttempt;
      const stats = await sampledPeer.getStats();
      // This remains a failed stress run, not a dropped/forgiven window:
      // capture the exact lifecycle evidence before the Python owner closes
      // the browser instead of throwing an accidental null dereference.
      if (peer !== sampledPeer) throw Error("stress peer retired during sampling");
      const statsMs = performance.now() - startedAt;
      if (attempt !== measureAttempt) return null;

      const transport = ucrSelectedIceTransport(stats);
      const pair = stats.get(transport?.selectedCandidatePairId);
      const local = stats.get(pair?.localCandidateId);
      const reports = [...stats.values()];
      lastTransport = {
        ice: peer.iceConnectionState,
        gathering: peer.iceGatheringState,
        signaling: peer.signalingState,
        dtls: transport?.dtlsState,
        pair: pair?.state,
      };

      const rows = reports.filter((r) => r.type === "inbound-rtp");
      const audio = rows.find((r) => r.kind === "audio");
      const video = rows.find((r) => r.kind === "video");
      const outgoingAudio = reports.find((r) => r.type === "outbound-rtp" && r.kind === "audio");
      const localCamera = localStream?.getVideoTracks()[0] ?? null;
      const { source: cameraSource, rtp: sendVideo } = localCameraReport(stats, localCamera);

      const expectedProto = expectedRelays[Math.min(relay, expectedRelays.length - 1)];
      const current =
        peer.connectionState === "connected" &&
        e2eeChannel?.readyState === "open" &&
        e2eeAdapterReady &&
        ["connected", "completed"].includes(peer.iceConnectionState) &&
        transport?.dtlsState === "connected" &&
        local?.candidateType === "relay" &&
        local.relayProtocol === expectedProto &&
        local.usernameFragment === ufrag();

      if (counters.clearPrefixMismatch) throw Error("transform prefix mismatch");
      const authenticated = window.__ucrMediaStageMetrics;
      const health = window.__ucrNativeRtpHealth;
      const key = pair?.id ?? transport?.selectedCandidatePairId ?? null;
      if (key !== measureKey) {
        measureKey = key;
        measurePath++;
      }

      const row = {
        ready: Boolean(current && pair?.state === "succeeded"),
        checking: Boolean(current && pair?.state === "in-progress"),
        played: audio?.jitterBufferEmittedCount || 0,
        energy: audio?.totalAudioEnergy || 0,
        decoded: video?.framesDecoded || 0,
        painted: window.__ucrVideoCounters.rendered,
        audio: authenticated.audioAuthenticatedFrames,
        video: authenticated.videoAuthenticatedFrames,
        openedAudio: counters.openedAudio,
        openedVideo: counters.openedVideo,
        verified,
        uplinkRequests,
        peerRebuilds,
        relayProtocol: local?.relayProtocol ?? null,
        ice: peer.iceConnectionState,
        bwe: pair?.availableOutgoingBitrate ?? null,
        rttMs: Number.isFinite(pair?.currentRoundTripTime) ? Math.round(1000 * pair.currentRoundTripTime) : null,
        tier: health?.quality?.target ?? null,
        cap: health?.quality?.videoCapBps ?? null,
        encoded: sendVideo?.framesEncoded ?? null,
        keyEncoded: sendVideo?.keyFramesEncoded ?? null,
        keyDecoded: video?.keyFramesDecoded ?? null,
        recovering: Boolean(restarting),
        hidden: document.hidden,
      };

      const sample = {
        attempt,
        path: measurePath,
        t: performance.now(),
        played: row.played,
        camera: row.painted,
        cameraAt: window.__ucrVideoCounters?.lastRenderedPerfMs ?? null,
        energy: row.energy,
        openedAudio: row.openedAudio,
        ready: row.ready || row.checking,
        sentAudioPackets: outgoingAudio?.packetsSent ?? null,
        encoded: row.encoded,
        keyEncoded: row.keyEncoded,
        keyDecoded: row.keyDecoded,
        tier: row.tier,
        cap: row.cap,
      };
      sample.sampling = {
        statsMs,
        collectMs: sample.t - startedAt,
        schedulerLateMs: Math.max(0, startedAt - scheduledAt),
      };
      const previous = samples.at(-1);
      sample.cameraEvents = previous
        ? (window.__ucrVideoCounters?.renderEvents ?? []).filter(
            (event) => event.seq > previous.camera && event.seq <= sample.camera
          )
        : [];
      samples.push(sample);
      collected++;
      if (samples.length > 1000) samples.shift();
      return { ...row, attempt, path: measurePath, t: sample.t, cursor: collected };
    },
    async close() {
      clearInterval(timer);
      sampler?.stop();
      sessionActive = false;
      mediaActive = false;
      peer?.close();
      peer = null;
      if (localStream) {
        for (const track of localStream.getTracks()) track.stop();
      }
      await window.ucrE2eeEndpoint.stop();
      if (ctx && ctx.state !== "closed") await ctx.close();
      bridge?.free();
      state?.free();
    },
  };

  return Array.from(state.key_package());
};