// One preflight for the existing browser transport owner. No media capture,
// encryption keys, call admission, resource budget or retry policy lives here.
(() => {
  "use strict";
  const OFFER=/^[A-Za-z0-9_-]{43}$/;
  const ACK="webrtc_standby_acknowledged";
  const PREPARED="webrtc_standby_prepared";
  const HELLO="UCRAUD03";
  const receiptHint="UCRMAU06";
  const MAX_CANDIDATES=64;
  const validOffer=value=>typeof value==="string"&&OFFER.test(value);
  function closePeer(pc){
    if(!pc)return;
    pc.onicecandidate=pc.ondatachannel=pc.ontrack=pc.onconnectionstatechange=null;
    try{pc.close();}catch(_){}
  }
  // The SFU's canonical per-publisher PLI owner already limits requests to
  // 250ms. A newly admitted physical decoder gets a bounded, event-driven
  // first-picture episode, not another polling or bandwidth owner.
  const FIRST_PICTURE_PLI_MS=250;
  function createFirstPictureRecovery({now,current,rendered,request,diagnostic=()=>{}}){
    const started=now();let attempts=0,lastAttempt=null,lastKey=null,begun=false;
    function active(){const age=now()-started;return current()&&!rendered()&&age>=0&&
      age<FIRST_PICTURE_PLI_MS*4&&attempts<3;}
    function ask(at){
      if(!active()||lastAttempt!==null&&at-lastAttempt<FIRST_PICTURE_PLI_MS)return false;
      lastAttempt=at;
      const sent=request();attempts++;
      if(sent)diagnostic("standby-first-picture-hint");
      return sent;
    }
    // The exact promoted subscriber can request its first reference before
    // receiving a delta; the SFU's same publisher-side throttle still owns
    // admission. Retry only on fresh authenticated delta evidence.
    function begin(){if(begun||!active())return false;begun=true;return ask(now());}
    function observe(type){
      if(!active())return false;
      const at=now();
      if(type==="key"){lastKey=at;return false;}
      if(type!=="delta"||lastKey!==null&&at-lastKey<FIRST_PICTURE_PLI_MS)return false;
      return ask(at);
    }
    return Object.freeze({active,begin,observe,intervalMs:FIRST_PICTURE_PLI_MS});
  }
  function create(options){
    const {state,lease,current,request,buildPeer,installTransforms,prepareSdp,prepareAnswer,checkLocalDescription,
      candidateAllowed,drainCandidates,labels,requiredAudio,requiredReceipts,
      onPromoted,onSupersededPromotion,diagnostic=()=>{}}=options;
    const owner=state.offerOwner;
    const attempt=lease.reserveStandby(state,owner);
    let pc=null,offer=null,config=null,cancelled=false,phase="preparing";
    let answered=false,iceFailure=null,iceTail=Promise.resolve(),candidateCount=0,promotionPromise=null,promotionAttempts=0;
    const channels=new Map(),tracks=new Map(),queued=[];
    let audioConfirmed=false,receiptHintSent=false,receiptHints=0,helloTimer=null;
    const bytes=value=>new TextEncoder().encode(value);
    function record(){return lease.standbyCurrent(state,attempt);}
    function owned(){return !cancelled&&current()&&!!record();}
    function check(){if(!owned())throw Error("Standby transport superseded");}
    function rpc(operation,fields={},fallback=false){
      const live=record(),authority=live?.activeOwner??(fallback?owner:null);
      if(!authority)throw Error("Standby authority unavailable");
      return request({...authority.claims,active_offer_id:authority.offerId,
        ...(offer?{standby_offer_id:offer.offer_id}:{}),operation,...fields},authority.token)
        .catch(error=>{
          if(error&&typeof error==="object")error.standbyCurrentBearer=record()?.activeOwner.token===authority.token;
          throw error;
        });
    }
    function ack(value){
      if(value?.ok!==true||value.code!==ACK)throw Error("Invalid standby acknowledgement");
    }
    function sendCandidate(candidate){
      if(!owned()||phase==="promoted")return Promise.resolve();
      if(phase==="promoting"){queued.push(candidate);return Promise.resolve();}
      if(!candidateAllowed(pc,candidate))return Promise.resolve();
      return rpc("ice",{candidate:candidate.candidate,sdp_mid:candidate.sdpMid,
        sdp_mline_index:candidate.sdpMLineIndex}).then(ack);
    }
    function enqueue(candidate){
      if(!candidate||!owned())return;
      // Do not retain arbitrary unbounded trickle or signals from another peer.
      if(++candidateCount>MAX_CANDIDATES){iceFailure=Error("Standby ICE candidate limit");return;}
      if(!answered||phase==="promoting"){queued.push(candidate);return;}
      iceTail=iceTail.then(()=>sendCandidate(candidate)).catch(error=>{iceFailure=error;});
    }
    function stopHello(){if(helloTimer!==null){clearInterval(helloTimer);helloTimer=null;}}
    function announce(){
      if(!owned()){stopHello();if(phase!=="promoted"&&phase!=="promoting")closePeer(pc);return;}
      const audio=channels.get(labels.audio),control=channels.get(labels.unordered);
      if(audio?.readyState==="open"&&!audioConfirmed&&audio.bufferedAmount<16000){
        try{audio.send(bytes(HELLO));}catch(_){}
      }
      if(requiredReceipts&&receiptHints<3&&control?.readyState==="open"&&audio?.readyState==="open"&&control.bufferedAmount<16000){
        // Fixed content-free transport capability only. The server verifies
        // actual negotiated mode again at promotion; never an E2EE envelope.
        try{control.send(bytes(receiptHint));control.send(bytes("UCRMON09"));receiptHintSent=true;receiptHints++;}catch(_){}
      }
    }
    function acceptChannel(channel){
      if(!owned()||!Object.values(labels).includes(channel.label)||channels.has(channel.label)){
        channel.close();return;
      }
      channels.set(channel.label,channel);channel.binaryType="arraybuffer";
      channel.onopen=announce;
      channel.onmessage=event=>{
        if(!owned()||channel.label!==labels.audio||!(event.data instanceof ArrayBuffer))return;
        const data=new Uint8Array(event.data);
        if(data.length===8&&new TextDecoder().decode(data)===HELLO)audioConfirmed=true;
        // Every other preflight message is discarded, including ciphertext.
      };
      if(channel.readyState==="open")announce();
    }
    function ready(){
      return owned()&&phase==="ready"&&!iceFailure&&pc?.connectionState==="connected"&&
        ["connected","completed"].includes(pc.iceConnectionState)&&
        channels.get(labels.control)?.readyState==="open"&&
        (!requiredAudio||audioConfirmed&&channels.get(labels.audio)?.readyState==="open")&&
        (!requiredReceipts||receiptHintSent&&channels.get(labels.unordered)?.readyState==="open"&&
          channels.get(labels.audio)?.readyState==="open"&&channels.get(labels.audio)?.ordered===false);
    }
    async function prepare(){
      try{
        const response=await rpc("prepare");
        if(response?.ok!==true||response.code!==PREPARED||!validOffer(response.offer_id)||
           response.offer_id===owner.offerId||response.sdp_type!=="offer"||typeof response.sdp!=="string")
          throw Error("Invalid standby offer");
        offer=response;
        if(!owned())throw Error("Standby offer arrived after retirement");
        lease.bindStandbyOffer(state,attempt,offer.offer_id);check();
        ({pc,config}=await buildPeer(offer));check();
        helloTimer=setInterval(announce,250);
        pc.onicecandidate=event=>enqueue(event.candidate);
        pc.ondatachannel=event=>acceptChannel(event.channel);
        pc.ontrack=event=>{
          if(!owned()){event.track.stop();return;}
          if(!["audio","video"].includes(event.track.kind)){event.track.stop();return;}
          tracks.set(event.transceiver,event);
        };
        await pc.setRemoteDescription({type:"offer",sdp:prepareSdp(pc,offer.sdp)});check();
        // Receiver and sender transforms installed before answer. The passed
        // endpoint getter is gated by active-peer equality, and no sender is
        // given a capture track until exact promotion ACK.
        await installTransforms(pc,offer);check();
        const answer=await pc.createAnswer();check();
        await pc.setLocalDescription(prepareAnswer(pc,answer));check();
        checkLocalDescription(pc);
        await rpc("answer",{sdp:pc.localDescription.sdp}).then(ack);check();
        await drainCandidates(queued,check,sendCandidate);check();
        answered=true;
        // Drain events observed while the initial bounded batch awaited ACK.
        await drainCandidates(queued,check,sendCandidate);check();
        phase="ready";
        diagnostic("standby-negotiated");
        return true;
      }catch(error){
        diagnostic("standby-prepare-failed");
        await retire();
        throw error;
      }
    }
    async function retire(){
      if(phase==="retired")return true;
      if(phase==="promoted"||phase==="promoting")return false;
      cancelled=true;phase="retiring";stopHello();closePeer(pc);
      if(!offer){
        // An unknown Prepare response cannot authorize an arbitrary Abort.
        // Leave the lease fenced until existing active rotation/close; server
        // owns expiry and cleanup of an unacknowledged supplemental leg.
        lease.beginStandbyRetirement(state,attempt);
        return false;
      }
      try{
        if(record()){
          lease.bindStandbyOffer(state,attempt,offer.offer_id);
          lease.beginStandbyRetirement(state,attempt);
        }
        await rpc("abort",{},true).then(ack);
        lease.confirmStandbyRetirement(state,attempt,offer.offer_id,true);
        phase="retired";
        return true;
      }catch(_){return false;}
    }
    async function promoteOnce(){
      if(phase!=="promoting"){
        if(!ready())return "not-ready";
        phase="promoting";
        await iceTail;
        // A failed prior trickle has not issued promotion yet. It is safe to
        // reject this candidate rather than retaining ambiguous promotion.
        if(iceFailure){phase="ready";return "not-ready";}
      }
      // A promotion RPC may commit even if its HTTP response is lost. No
      // fallback/restart until an exact replay resolves that ambiguity.
      try{
        promotionAttempts++;
        await rpc("promote").then(ack);
      }catch(error){
        if(!owned()){stopHello();closePeer(pc);return "superseded";}
        if([401,403].includes(error?.status)&&error.standbyCurrentBearer){
          stopHello();closePeer(pc);return "authorization-denied";
        }
        // A terminal exact Abort receipt is proof that the old active lease
        // still exists and the candidate physically closed. Even if Promote
        // was in flight, it cannot subsequently activate the retired slot.
        // A promoted successor rejects Abort, so keep its exact replay alive.
        if(promotionAttempts>=3){
          try{
            await rpc("abort",{}).then(ack);
            if(!owned()){stopHello();closePeer(pc);return "superseded";}
            lease.beginStandbyRetirement(state,attempt);
            lease.confirmStandbyRetirement(state,attempt,offer.offer_id,true);
            cancelled=true;phase="retired";stopHello();closePeer(pc);
            return "not-ready";
          }catch(_){}
        }
        diagnostic("standby-promotion-unconfirmed");
        return "unconfirmed";
      }
      if(!owned()){
        stopHello();closePeer(pc);
        await onSupersededPromotion?.(offer.offer_id,owner);
        return "superseded";
      }
      const successor=lease.promoteStandby(state,attempt,offer.offer_id);
      phase="promoted";stopHello();
      // Existing active-peer binder takes over all handlers; no preflight
      // channel or track callback may run against the new global owner.
      for(const channel of channels.values())channel.onopen=channel.onmessage=null;
      pc.onicecandidate=pc.ondatachannel=pc.ontrack=pc.onconnectionstatechange=null;
      // The exact server ACK guarantees that the negotiated V9 capability
      // and the unordered audio receipt lane survived this physical swap.
      // This carries no numeric observation or preflight message forward.
      const receiptResume=requiredReceipts&&receiptHintSent?Object.freeze({version:9,
        offerId:offer.offer_id,channel:channels.get(labels.audio)}):null;
      await onPromoted({pc,config,offer,successor,channels,tracks:[...tracks.values()],queued,receiptResume});
      diagnostic("standby-promoted");
      return "promoted";
    }
    function promote(){
      if(promotionPromise)return promotionPromise;
      const run=promoteOnce().finally(()=>{if(promotionPromise===run)promotionPromise=null;});
      promotionPromise=run;
      return run;
    }
    return Object.freeze({prepare,ready,announce,promote,retire,
      current:owned,phase:()=>phase,peer:()=>pc});
  }
  globalThis.UcrStandbyTransport=Object.freeze({create,createFirstPictureRecovery});
})();

// Browser integration. Opt-in until the complete signed two-browser handover
// has measured real authenticated playout. Network/ICE owners still decide
// when recovery is needed; no second recovery policy or capture owner.
// One admission policy, with a content-free reason usable by isolated tests.
// A rejection explains which existing owner must furnish proof; it does not
// admit a second transport or make a missing measurement positive.
function ucrStandbyPreflightBlocker(old,now=Date.now()){
  if(window.ucrStandbyTransportEnabled!==true)return "disabled";
  if(!old||old.connectionState!=="connected")return "transport";
  if(!sessionActive||!mediaActive||!navigator.onLine||!ucrNativeRtpMode||!e2eeAdapterReady||
     !claims?.call_id?.startsWith("fp-m-"))return "session";
  if(restarting||startWebRtc.negotiation||!startWebRtc.offerOwner||startWebRtc.standbyOwner||old.__ucrStandbyFlight)return "lease";
  if(screenStream?.getVideoTracks().some(track=>track.readyState==="live"))return "screen";
  const mediaBlocker=mediaArbiter?.authenticatedMediaBlocker(old,now)??null;
  if(!mediaArbiter)return "media-owner";
  if(mediaBlocker)return mediaBlocker;
  if(old.__ucrReceipts?.version!==9)return "receipt-version";
  if(!e2eeAudioChannel||old.__ucrReceipts.channel!==e2eeAudioChannel)return "receipt-lane";
  if(!old.__ucrReceipts.last||now<old.__ucrReceipts.last.at||now-old.__ucrReceipts.last.at>1500)return "receipt-age";
  return null;
}
function ucrPreflightTransportHint(){
  const old=peer;
  if(ucrStandbyPreflightBlocker(old)!==null)return false;
  const generation=mediaCaptureGeneration,sessionGeneration=sessionLifecycleGeneration;
  const mode=ui.joinedPrivacyMode??ui.privacyMode.value;
  const samePolicy=["audio","camera","screen"].map(kind=>[kind,policyAllows(kind)]);
  const current=()=>peer===old&&generation===mediaCaptureGeneration&&sessionGeneration===sessionLifecycleGeneration&&
    sessionActive&&mediaActive&&ucrNativeRtpMode&&e2eeAdapterStarted&&
    samePolicy.every(([kind,allowed])=>policyAllows(kind)===allowed);
  const protect=(pc,sdp)=>ucrOpusProtection(sdp,pc.__ucrContinuousVoice===true);
  const flight=UcrStandbyTransport.create({
    state:startWebRtc,lease:UcrTransportLegOwner,current,
    request:async(payload,bearer)=>(await api("/v1/realtime/webrtc/standby",payload,undefined,false,bearer)).json(),
    labels:{control:E2EE_CHANNEL_LABEL,audio:E2EE_AUDIO_CHANNEL_LABEL,unordered:E2EE_UNORDERED_CHANNEL_LABEL},
    requiredAudio:!!e2eeAudioSelected,requiredReceipts:true,
    buildPeer:async offer=>{
      if(!ucrOfferUsesNativeRtp(offer.sdp))throw Error("Standby requires native encrypted RTP");
      const config=rtcNetworkConfiguration(offer.ice_servers||[],mode);
      const pc=new RTCPeerConnection({...config,encodedInsertableStreams:true});
      pc.__ucrContinuousVoice=old.__ucrContinuousVoice===true;
      try{if(mode==="private")ucrRequireRelay(pc);}
      catch(error){pc.close();throw error;}
      return {pc,config};
    },
    prepareSdp:(pc,sdp)=>{
      pc.__ucrScreenMid=ucrScreenMidOf(sdp);
      const ptime=ucrVoicePtimeOf(old.remoteDescription?.sdp);
      return protect(pc,ptime===20?sdp:ucrVoicePtimeSdp(sdp,ptime));
    },
    prepareAnswer:(pc,answer)=>({type:answer.type,sdp:protect(pc,answer.sdp)}),
    installTransforms:async(pc)=>{
      const module=await import("./endpoint-media/reference_browser_media_installer.js");
      if(!current())throw Error("Standby transport retired during transform installation");
      const transceivers=pc.getTransceivers().filter(t=>["audio","video"].includes(t.receiver.track?.kind));
      if(pc.__ucrScreenMid!=null&&transceivers.filter(t=>t.mid===pc.__ucrScreenMid&&t.receiver.track.kind==="video").length!==1)
        throw Error("Invalid standby screen transceiver");
      if(transceivers.length<2||module.installUcrNativeRtpE2ee(pc,
        ()=>peer===pc&&generation===mediaCaptureGeneration?ucrNativeRtpEndpoint():null,
        {screenMid:pc.__ucrScreenMid,observationScope:()=>pc.__ucrRtpObservationEpoch??0,onAuthenticatedCameraFrame:type=>pc.__ucrStandbyFirstPicture?.observe(type)})!==transceivers.length)
        throw Error("Standby native E2EE transforms incomplete");
      pc.__ucrNativeRtpTransforms=true;
      for(const transceiver of transceivers){
        const kind=transceiver.receiver.track.kind;
        const isScreen=pc.__ucrScreenMid!=null&&transceiver.mid===pc.__ucrScreenMid;
        const allowed=policyAllows(isScreen?"screen":kind==="audio"?"audio":"camera");
        transceiver.direction=allowed?"sendrecv":"recvonly";
        // Satisfy negotiation, not media admission. A sender with a null
        // track sends nothing; current user intent is read again after ACK.
        if(transceiver.sender.track)throw Error("Standby acquired a capture track before promotion");
      }
    },
    candidateAllowed:(pc,candidate)=>(mode!=="private"||ucrRelayCandidate(candidate.candidate))&&ucrIceCandidateCurrent(pc,candidate),
    checkLocalDescription:pc=>{if(mode==="private")ucrRequireRelay(pc,pc.localDescription.sdp);},
    drainCandidates:ucrDrainIceCandidates,
    diagnostic:event=>ucrRecordDiagnostic(event,"webrtc"),
    onSupersededPromotion:(offerId,owner)=>closeServerPeer(false,offerId,owner.claims,owner.token),
    onPromoted:async prepared=>ucrCommitStandbyPeer(old,prepared,{generation,sessionGeneration,mode})
  });
  old.__ucrStandbyFlight=flight;
  // Bounded supplemental occupation after an advisory interface change. It
  // is not a permanent duplicate route, and a healthy old path is retained.
  const expire=setTimeout(()=>{
    if(old.__ucrStandbyFlight!==flight||flight.phase()==="promoting")return;
    void flight.retire().finally(()=>{if(old.__ucrStandbyFlight===flight)old.__ucrStandbyFlight=null;});
  },20000);
  old.__ucrStandbyExpiry=expire;
  void flight.prepare().catch(()=>{
    if(old.__ucrStandbyFlight===flight){clearTimeout(expire);old.__ucrStandbyFlight=null;}
    if(current())scheduleWebRtcRetry(true,Boolean(old.__ucrTunnelHold));
  });
  return true;
}

async function ucrCommitStandbyPeer(old,prepared,{generation,sessionGeneration,mode}){
  const {pc,config,offer,successor,channels,tracks,queued,receiptResume}=prepared;
  const ensure=()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||sessionGeneration!==sessionLifecycleGeneration||
       !sessionActive||!mediaActive||startWebRtc.offerOwner?.offerId!==successor.offerId)
      throw Error("Promoted transport retired before active binding");
  };
  if(peer!==old||generation!==mediaCaptureGeneration||sessionGeneration!==sessionLifecycleGeneration||
     !sessionActive||!mediaActive||startWebRtc.offerOwner?.offerId!==successor.offerId){
    pc.close();await closeServerPeer(false,successor.offerId,successor.claims,successor.token);return;
  }
  clearTimeout(old.__ucrStandbyExpiry);old.__ucrStandbyFlight=null;
  old.__ucrIceVerifyWake?.();old.__ucrStopDeviceGuards?.();
  ucrDetachDenoiseSender();stopAdaptiveMediaMonitoring();resetReceiveRoster();detachE2eeChannel();
  old.onicecandidate=old.ontrack=old.ondatachannel=old.onconnectionstatechange=null;
  if(old.__ucrSession)old.__ucrSession.close();else old.close();
  ucrNativeRtpFrameLoop++;
  if(ucrNativeRtpAudio)ucrNativeRtpAudio.srcObject=null;
  if(typeof ucrNativeAudioPlayAttempt!=="undefined")ucrNativeAudioPlayAttempt=null;
  // Only here the exact new lease becomes the active UI and E2EE owner.
  // Existing captured tracks, signer and MLS exporter remain installed.
  peer=pc;pc.__ucrStandbyAwaitingMedia=true;remoteStream=new MediaStream();ui.remoteVideo.srcObject=remoteStream;
  pc.__ucrStandbyReceiptResume=receiptResume;
  const renderBaseline=Number(window.__ucrVideoCounters?.rendered)||0;
  const picture=UcrStandbyTransport.createFirstPictureRecovery({now:()=>performance.now(),
    current:()=>peer===pc&&generation===mediaCaptureGeneration&&sessionGeneration===sessionLifecycleGeneration&&
      sessionActive&&mediaActive&&(e2eeAdapterReady||e2eeAdapterStarted)&&!document.hidden&&firstPartyAcceptedMediaKind==="video"&&
      startWebRtc.offerOwner?.offerId===successor.offerId,
    rendered:()=>Number(window.__ucrVideoCounters?.rendered)>renderBaseline,
    request:()=>window.ucrRequestRemoteVideoKeyframe?.("standby-first-picture",picture)===true,
    diagnostic:event=>ucrRecordDiagnostic(event,"webrtc")});
  pc.__ucrStandbyFirstPicture=picture;
  try{
    ucrAttachIceGatherDiagnostics(pc,config,mode);ucrInstallPathStats(pc);
    ucrBindActivePeerHandlers(pc,{generation,mode,rtcConfig:config,startingClaims:successor.claims,
      startingToken:successor.token,startingOwner:successor,acknowledged:true});
    ucrStartNativeRtpHealth(pc);
    // Primary first: binding the optional channels after it must not retire
    // the already-open successor pair. No standby data handler survives.
    for(const label of [E2EE_CHANNEL_LABEL,E2EE_AUDIO_CHANNEL_LABEL,E2EE_UNORDERED_CHANNEL_LABEL]){
      const channel=channels.get(label);
      if(channel)attachE2eeDataChannel(channel);
    }
    for(const event of tracks)pc.ontrack(event);
    // Join the existing publisher keyframe owner immediately on the exact
    // promoted path; no preflight hint and no separate retry cadence.
    picture.begin();
    await ucrAttachActiveNativeTracks(pc,ensure);ensure();
    await window.__ucrApplyNativeCameraIntent?.(null,true);ensure();
    await ucrDrainIceCandidates(queued,ensure,candidate=>pc.__ucrSendActiveCandidate(candidate,successor.offerId));
    pc.onconnectionstatechange?.();
    ucrRecordDiagnostic("Standby transport promoted; waiting for fresh authenticated media","webrtc");
  }catch(error){
    if(peer===pc&&sessionActive&&mediaActive){webrtcNeedsPeerRebuild=true;scheduleWebRtcRetry(true);}
    throw error;
  }
}

async function ucrTryStandbyRecovery(old){
  const flight=old?.__ucrStandbyFlight;
  if(!flight)return false;
  if(old.__ucrStandbyRecoveryBusy)return true;
  if(!flight.ready()&&flight.phase()!=="promoting"){
    // The existing ICE recovery remains available; no cold standby can delay
    // it, and server Restart revokes the exact prior supplemental reservation.
    clearTimeout(old.__ucrStandbyExpiry);old.__ucrStandbyFlight=null;
    void flight.retire();
    return false;
  }
  old.__ucrStandbyRecoveryBusy=true;
  try{
    const result=await flight.promote();
    if(result==="not-ready"){
      clearTimeout(old.__ucrStandbyExpiry);old.__ucrStandbyFlight=null;
      void flight.retire();return false;
    }
    if(result==="authorization-denied"&&peer===old&&sessionActive&&mediaActive){
      await retireRejectedFirstPartyMedia(sessionLifecycleGeneration);
      return true;
    }
    if(result==="unconfirmed"&&peer===old&&sessionActive&&mediaActive)
      scheduleWebRtcRetry(false,Boolean(old.__ucrTunnelHold));
    return true;
  }finally{old.__ucrStandbyRecoveryBusy=false;}
}

function ucrRetireStandbyForTeardown(old){
  const flight=old?.__ucrStandbyFlight;
  if(!flight)return;
  clearTimeout(old.__ucrStandbyExpiry);
  old.__ucrStandbyFlight=null;
  // A promotion with ambiguous ACK is resolved by the exact server receipt
  // or logical Leave. It must not be blindly aborted as a former standby.
  void flight.retire();
}
