// Independent Video Control module (Block 3).
// Translates MediaBudget verdicts from media_arbiter.js into sender specs,
// manages bounded frame recovery (PLI/keyframe requests), synchronizes
// optional WebCodecs hardware encoder budgets, and selects temporal layers.
//
// Invariants:
// - Never decides bandwidth budgets, tiers, caps or vetoes on its own.
// - Never calls RTCRtpSender.setParameters directly (delegates to MediaApplier).

// Only rows belonging to the configured camera transceiver can drive camera
// policy. A screen-share RTP row is not a camera measurement. An engine that
// lacks a MID may supply an exact current track identifier (or linked local
// sender report); ambiguous or conflicting evidence stays unknown.
export function cameraStatsScope(pc, stats) {
  const screenMid=pc?.__ucrScreenMid;
  // No negotiated separate screen m-line: the extant native single visual
  // transceiver is the camera. This preserves legacy one-video-track engines.
  if(screenMid==null)return row=>row?.kind==="video";
  const cameras=(pc.getTransceivers?.()??[]).filter(t=>t.receiver?.track?.kind==="video"&&
    t.mid!=null&&t.mid!==screenMid&&!t.sender?.__ucrScreen);
  if(cameras.length!==1)return ()=>false;
  const camera=cameras[0],mid=camera.mid,inTrack=camera.receiver?.track?.id,outTrack=camera.sender?.track?.id;
  return function matches(row) {
    if(row?.kind!=="video")return false;
    if(row.type==="remote-inbound-rtp"){
      const local=typeof row.localId==="string"?stats.get(row.localId):null;
      return !!local&&local.type==="outbound-rtp"&&matches(local);
    }
    if(!["inbound-rtp","outbound-rtp"].includes(row.type))return false;
    const trackId=row.type==="inbound-rtp"?inTrack:outTrack;
    const mediaSource=typeof row.mediaSourceId==="string"?stats.get(row.mediaSourceId):null;
    const rowTrack=row.trackIdentifier??mediaSource?.trackIdentifier;
    if(row.mid!=null&&row.mid!==mid)return false;
    if(rowTrack!=null&&trackId!=null&&rowTrack!==trackId)return false;
    return row.mid===mid||!!trackId&&rowTrack===trackId;
  };
}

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
  requestPublisher = null,
  now = Date.now(),
  state = null,
  minIntervalMs = 2500,
  reason = "frame-recovery",
} = {}) {
  if (state && (Number.isFinite(state.lastAt) && now - state.lastAt < minIntervalMs||
      state.pendingFrameRequest && now>=state.pendingFrameRequest.at && now-state.pendingFrameRequest.at<minIntervalMs)) {
    if (globalThis.__ucrControlChurnGuardEnabled === true && globalThis.__ucrControlChurnCounters) {
      globalThis.__ucrControlChurnCounters.keyframeRequestsThrottled++;
      globalThis.__ucrControlChurnCounters.lastEventAt = Date.now();
    }
    return { requested: false, reason: "throttled", sendersNotified: 0 };
  }
  let sendersNotified = 0, accepted = false;
  const pending=[];
  // Expired pending requests cannot write a newer recovery episode's state.
  const ticket={at:now};
  if(state)state.pendingFrameRequest=null;
  const invoke=fn=>{
    try{
      const result=fn();
      // A call is only an attempt; a synchronous return (including void)
      // or a fulfilled browser promise is acceptance, never render proof.
      if(result===false)return;
      sendersNotified++;
      if(result&&typeof result.then==="function")pending.push(Promise.resolve(result).then(v=>v!==false,()=>false));
      else accepted=true;
    }catch(_){}
  };
  if(hwPipeline && typeof hwPipeline.isActive==="function" && hwPipeline.isActive())
    invoke(()=>hwPipeline.requestKeyFrame());
  for(const sender of senders){
    const track=sender?.track;
    if(!track||track.kind!=="video"||!track.enabled||track.readyState==="ended")continue;
    if(typeof sender.transform?.generateKeyFrame==="function")invoke(()=>sender.transform.generateKeyFrame());
  }
  // Chromium's createEncodedStreams() exposes no generateKeyFrame method.
  // A committed camera resume can use the existing server PLI owner instead
  // of waiting for the periodic encoder reference. Never duplicate a local
  // actuator attempt; the callback must verify the exact active camera.
  if(sendersNotified===0 && typeof requestPublisher==="function")invoke(requestPublisher);
  const commit=()=>{
    if(!state)return;
    state.lastAt=now;state.count=(state.count||0)+1;state.lastReason=reason;
  };
  if(accepted)commit();
  else if(state&&pending.length){
    state.pendingFrameRequest=ticket;
    // The first actual success accepts the episode. All-rejected requests
    // release their reservation immediately; a hung one expires by cadence.
    let remaining=pending.length;
    for(const result of pending)void result.then(ok=>{
      if(state.pendingFrameRequest!==ticket)return;
      if(ok){state.pendingFrameRequest=null;commit();}
      else if(--remaining===0)state.pendingFrameRequest=null;
    });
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
  const result={requested:sendersNotified>0,reason,sendersNotified};
  return result;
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
