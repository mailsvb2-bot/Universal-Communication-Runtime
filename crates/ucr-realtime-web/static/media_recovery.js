"use strict";
// Canonical recovery owner: scheduling, ICE restart verification and exact
// session-scoped peer replacement. The transport owner alone proves ICE.
const ucrTunnelReplacementTried=new WeakSet();
function ucrRecoveryRouteResumed(pc){ucrTunnelReplacementTried.delete(pc);}
function scheduleWebRtcRetry(immediate=false,tunnelProbe=false){
  if(typeof peer!=="undefined"&&peer?.__ucrTunnelHold&&!tunnelProbe)return false;
  if(!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)||!navigator.onLine)return false;
  const negotiation=startWebRtc.negotiation;
  if(negotiation&&negotiation.generation===mediaCaptureGeneration){
    // Never submit an ICE restart between an initial offer and its answer.
    negotiation.retry=true;
    return false;
  }
  if(restarting)return false;
  if(webrtcRetryTimer){
    if(!immediate)return false; // repeated ICE notifications cannot postpone recovery.
    clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;
  }
  ui.webrtcState.textContent="Reconnecting";
  const delay=immediate?0:WEBRTC_RETRY_DELAYS_MS[Math.min(webrtcRecoveryAttempt,WEBRTC_RETRY_DELAYS_MS.length-1)];
  if(!immediate)webrtcRecoveryAttempt=Math.min(webrtcRecoveryAttempt+1,WEBRTC_RETRY_DELAYS_MS.length-1);
  const capture=mediaCaptureGeneration;
  webrtcRetryTimer=setTimeout(()=>{
    webrtcRetryTimer=null;
    if(capture!==mediaCaptureGeneration)return;
    if(tunnelProbe!==Boolean(typeof peer!=="undefined"&&peer?.__ucrTunnelHold))return;
    recoverWebRtc().catch(e=>{
      if(capture!==mediaCaptureGeneration||!sessionActive||!mediaActive)return;
      ui.status.textContent="Secure media reconnection failed: "+e.message;
      scheduleWebRtcRetry();
    });
  },delay);
  return true;
}
async function restartIce(outcome=null){
  if(restarting||!sessionActive||!mediaActive||!navigator.onLine||!peer)return false;
  const generation=mediaCaptureGeneration,pc=peer;
  const previousPairId=pc.__ucrIceProof?.pairId;
  const previousPlayoutKnown=Number.isFinite(pc.__ucrIceProof?.emitted);
  let owner=startWebRtc.offerOwner;
  // An ICE restart is not a new Call or Join. It must retain the exact
  // authenticated owner of the original server-side WebRTC offer.
  if(!owner||owner.offerId!==startWebRtc.offerId)
    throw new Error("ICE restart requires the original WebRTC offer authority");
  const ensureCurrent=()=>{
    if(!sessionActive||!mediaActive||!navigator.onLine||
       generation!==mediaCaptureGeneration||peer!==pc||pc.connectionState==="closed"||
       startWebRtc.offerOwner!==owner||startWebRtc.offerId!==owner.offerId){
      throw new Error("ICE restart cancelled by conference media teardown");
    }
  };
  const attempt={ice:true};
  restarting=attempt;
  try{
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    ui.webrtcState.textContent="ICE restart";
    if(ui.state)ui.state.textContent="Reconnecting";
    const response=await api("/v1/realtime/webrtc/restart",
      {...owner.claims,offer_id:owner.offerId},undefined,false,owner.token);
    const offer=await response.json();
    if(!offer||typeof offer.offer_id!=="string"||
       !/^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      throw new Error("ICE restart returned an invalid WebRTC offer fence");
    }
    // The live provider rotates its SDP-hash offer fence on restart. Preserve
    // the original grant/claims, but install the returned fence before SDP,
    // ICE or Leave can address the restarted transport.
    try{ensureCurrent();}
    catch(error){
      // A late response after Leave/replacement still owns a server peer.
      // Retire only its returned fence with the ORIGINAL grant, never a
      // replacement session's token or current offer.
      await closeServerPeer(false,offer.offer_id,owner.claims,owner.token);
      throw error;
    }
    owner=Object.freeze({offerId:offer.offer_id,claims:owner.claims,token:owner.token});
    startWebRtc.offerId=offer.offer_id;
    startWebRtc.offerOwner=owner;
    pc.__ucrRecoveredPath=null;
    pc.__ucrBeginIceGather?.();
    const mode=ui.joinedPrivacyMode??ui.privacyMode.value;
    const config=rtcNetworkConfiguration(offer.ice_servers||[],mode);
    ucrResetIceGather(config,mode);
    // setConfiguration must restate every construction-time field: a native
    // RTP peer is created with encodedInsertableStreams, and omitting it is an
    // "unsupported modification" that made every ICE restart throw and fall
    // back to a full peer rebuild. Only ICE servers/policy are refreshed.
    pc.setConfiguration(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode?{...config,encodedInsertableStreams:true}:config);
    if(mode==="private")ucrRequireRelay(pc);
    ucrRecordDiagnostic("ICE restart refreshed canonical TURN configuration","webrtc");
    // Never interleave with a local voice re-answer; keep its packet duration.
    if(pc.__ucrVoiceReneg){try{await pc.__ucrVoiceReneg;}catch(_){}ensureCurrent();}
    const voicePtime=typeof ucrVoicePtimeOf==="function"&&typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode&&offer.sdp_type==="offer"?ucrVoicePtimeOf(pc.remoteDescription?.sdp):20;
    const protectOpus=typeof ucrOpusProtection==="function"?sdp=>ucrOpusProtection(sdp,pc.__ucrContinuousVoice===true):sdp=>sdp;
    const offerSdp=pc.__ucrSession?pc.__ucrSession.prepareRemoteSdp(offer.sdp,voicePtime):
      protectOpus(voicePtime!==20?ucrVoicePtimeSdp(offer.sdp,voicePtime):offer.sdp);
    await pc.setRemoteDescription({type:offer.sdp_type,sdp:offerSdp});
    ensureCurrent();
    const answer=await pc.createAnswer();
    ensureCurrent();
    await pc.setLocalDescription({type:answer.type,sdp:protectOpus(answer.sdp)});
    ensureCurrent();
    if(mode==="private")ucrRequireRelay(pc,pc.localDescription.sdp);
    await ucrPostRemoteAnswer(
      {...owner.claims,offer_id:owner.offerId,
       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},
      owner.token,ensureCurrent);
    await pc.__ucrAcceptIceGather?.(owner.offerId,ensureCurrent);
    ensureCurrent();
    ui.webrtcState.textContent="Reconnecting";
    ui.state.textContent="Reconnecting";
    ui.status.textContent="Verifying encrypted media after ICE restart.";
    attempt.phase="verify";
    // Snapshot AFTER negotiation: old frames cannot satisfy recovery.
    const metrics=()=>window.__ucrMediaStageMetrics||{};
    const baseline=metrics();
    let audio=Number(baseline.audioAuthenticatedFrames)||0;
    let video=Number(baseline.videoAuthenticatedFrames)||0;
    const subscribed=JSON.parse(receiveSubscriptionFingerprint||"[]");
    // A subscription refresh temporarily clears the ACK. A call that was
    // already receiving audio still needs proof from the same media kind.
    const expectAudio=subscribed.some(s=>s.media_kind===1)||
      (!subscribed.length&&Number(window.__ucrNativeRtpHealth?.audio?.inPackets)>0);
    let firstAudioProgress=null;
    const expectVideo=subscribed.some(s=>s.media_kind===2)&&!document.hidden;
    const native=pc.__ucrNativeRtpTransforms===true;
    // Audio RTP counters right after negotiation tell "remote sender silent"
    // (offline / suspended peer: nothing to verify, a rebuild cannot help)
    // from "packets arrive but never authenticate" (rebuild as before).
    const rtpAudio=async()=>{let aIn=0,aOut=0;try{(await pc.getStats()).forEach(r=>{
      if(r.kind==="audio"&&r.type==="inbound-rtp")aIn+=r.packetsReceived||0;
      if(r.kind==="audio"&&r.type==="outbound-rtp")aOut+=r.packetsSent||0;});}catch(_){return null;}return {aIn,aOut};};
    const rtp0=native&&expectAudio?await Promise.race([rtpAudio(),new Promise(r=>setTimeout(()=>r(null),500))]):null;
    ensureCurrent();
    const after=Date.now(),deadline=after+5000;
    let path=null,lastProof=null,probing=false,requiresPlayout=previousPlayoutKnown,verifiedRouteSeen=false;
    if(native)pc.__ucrIceProof=null;
    // One current transport-proof predicate serves both authenticated
    // playout and the remote-silent keepalive path. An unidentified pair,
    // a future timestamp or a retired route cannot prove recovery.
    const routeUp=proof=>{
      const now=Date.now();
      return native&&pc.connectionState==="connected"&&e2eeAdapterReady&&
        (pc.iceConnectionState==="connected"||pc.iceConnectionState==="completed")&&
        typeof proof?.pairId==="string"&&proof.pairId.length>0&&Number.isFinite(proof.at)&&
        proof.at>=after&&now-proof.at>=0&&now-proof.at<=1250&&
        !(typeof webrtcNeedsPeerRebuild!=="undefined"&&webrtcNeedsPeerRebuild);
    };
    while(Date.now()<deadline){
      ensureCurrent();
      if(typeof webrtcNeedsPeerRebuild!=="undefined"&&webrtcNeedsPeerRebuild)return false;
      const current=metrics();
      const proof=pc.__ucrIceProof;
      const connected=native?routeUp(proof):pc.connectionState==="connected"&&e2eeAdapterReady;
      if(native&&connected)verifiedRouteSeen=true;
      const audioNow=Number(current.audioAuthenticatedFrames)||0;
      const videoNow=Number(current.videoAuthenticatedFrames)||0;
      if(native){
        // Restart proof belongs to one *selected* ICE generation. Discard
        // queued old media, including a burst while the pair is in progress.
        // A selected ICE pair can stay unchanged while the inbound RTP
        // stats object/NetEq counter starts a new generation (including
        // rollback with the same stats ID). Comparing its new cumulative
        // output to the retired receiver's first total can never verify,
        // even while current protected audio is flowing. Reset BOTH media
        // baselines at this exact boundary; only later authenticated media
        // and actual new playout on the same receiver can verify the route.
        const hasPlayout=connected&&Number.isFinite(proof.emitted);
        if(hasPlayout)requiresPlayout=true;
        const counterBoundary=connected&&lastProof&&lastProof.pairId===proof.pairId&&
          (lastProof.emittedKey!==proof.emittedKey||
           Number.isFinite(lastProof.emitted)!==Number.isFinite(proof.emitted)||
           hasPlayout&&proof.emitted<lastProof.emitted);
        if(!connected||path?.pairId!==proof.pairId||counterBoundary){
          path=connected?proof:null;
          audio=audioNow;video=videoNow;firstAudioProgress=null;
        }
        lastProof=connected?proof:null;
        // Never block the verification deadline on a hung getStats().
        if(!probing){
          probing=true;
          void ucrCaptureIceStats(pc,true).finally(()=>{probing=false;});
        }
      }
      // A late burst at one poll is not sustained recovery. Require another
      // authenticated advance while connected before declaring audio back.
      if(!connected||audioNow<=audio)firstAudioProgress=null;
      else if(firstAudioProgress===null)firstAudioProgress=audioNow;
      const played=native?(Number.isFinite(path?.emitted)&&Number.isFinite(proof?.emitted)?proof.emitted>path.emitted:!requiresPlayout):true;
      const audioFlowing=firstAudioProgress!==null&&audioNow>firstAudioProgress&&played;
      const videoFlowing=videoNow>video;
      // ONE bundled transport (bundlePolicy max-bundle): new authenticated
      // audio proves the restarted ICE/DTLS path and the E2EE context. Video
      // is the proof only when no audio is expected - the remote SENDER may
      // have paused video (bandwidth tier 0 / camera off). r7 field dump: the
      // phone's restart had audio back in 1 s but waited for video the PC was
      // not sending (sealedVideo unchanged 11 s), "timed out" and rebuilt the
      // peer for nothing. Video starvation has its own keyframe owner.
      const verified=expectAudio?audioFlowing:(!expectVideo||document.hidden||videoFlowing);
      if(connected&&verified){
        if(native&&audioFlowing){
          const at=Date.now();
          const stalled=pc.__ucrPathStallAt&&at>=pc.__ucrPathStallAt&&at-pc.__ucrPathStallAt<=10000;
          // A verified switch can occur without a prior stall alarm. Record
          // the new selected pair only after current authenticated playout;
          // this is not permission to disregard a first adverse report.
          if(stalled||(previousPairId&&previousPairId!==proof.pairId))
            pc.__ucrRecoveredPath={at,pairId:proof.pairId,previousPairId:previousPairId&&previousPairId!==proof.pairId?previousPairId:null,kind:stalled?"stall":"handover"};
        }
        pc.__ucrPathStallAt=0;
        ucrRecoveryRouteResumed(pc);
        ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected";ui.webrtcState.textContent="connected";
        ui.status.textContent="Encrypted media transport connected.";
        ucrRecordDiagnostic("ICE restart verified current encrypted media","webrtc");
        if(typeof ucrCaptureIceStats==="function")void ucrCaptureIceStats(pc);
        if(expectVideo&&!videoFlowing)window.ucrRequestRemoteVideoKeyframe?.();
        return true;
      }
      await new Promise(resolve=>setTimeout(resolve,200));
    }
    ensureCurrent();
    // The selected pair is proven and our audio leaves, but nothing arrives.
    const proofNow=pc.__ucrIceProof;
    if(rtp0&&routeUp(proofNow)){
      const rtp1=await Promise.race([rtpAudio(),new Promise(r=>setTimeout(()=>r(null),500))]);
      ensureCurrent();
      const latest=pc.__ucrIceProof;
      // Stats collection is asynchronous: do not certify a changed route or
      // override a rebuild requested while the counters were being read.
      if(routeUp(latest)&&latest.pairId===proofNow.pairId&&
         rtp1&&rtp1.aOut>rtp0.aOut&&rtp1.aIn===rtp0.aIn){
        // Field 2026-12-11 14:54:23Z: the PC rebuilt its peer while the phone
        // was offline. Our leg is verified (consent on the selected pair) and
        // sending; keep it. The receive-stall owner keeps watching the remote.
        ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected";ui.webrtcState.textContent="connected";
        ui.status.textContent="Encrypted media transport connected; waiting for the other participant's media.";
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("remoteSilentKept","ice-restart");
        ucrRecordDiagnostic("ICE restart: own leg up, remote sender silent - transport kept, no rebuild","webrtc");
        ucrRecoveryRouteResumed(pc);
        return true;
      }
    }
    ensureCurrent();
    ucrRecordDiagnostic("ICE restart media verification timed out","webrtc");
    // Only the completed, authenticated offer/answer/gather attempt above
    // can report a failed negotiated route. A missing or ambiguous signal,
    // remote-silent live leg, or a briefly verified route cannot do so.
    if(outcome&&native&&!verifiedRouteSeen&&!routeUp(pc.__ucrIceProof)&&
       pc.__ucrEverConnected===true&&pc.signalingState==="stable"&&
       pc.iceGatheringState==="complete"&&["disconnected","failed"].includes(pc.iceConnectionState)){
      outcome.failedNegotiatedRoute=Object.freeze({owner,at:Date.now()});
    }
    return false;
  }finally{
    if(restarting===attempt){
      restarting=false;
      if(typeof ucrRetainRouteCheck==="function")ucrRetainRouteCheck(attempt);
    }
  }
}
async function recoverWebRtc(){
  if(restarting||!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)||!navigator.onLine)return;
  if(typeof renewLocalRoomGrant!=="undefined"&&renewLocalRoomGrant.busy){scheduleWebRtcRetry();return;}
  const generation=sessionLifecycleGeneration,capture=mediaCaptureGeneration,expectedPeer=peer;
  const current=()=>generation===sessionLifecycleGeneration&&capture===mediaCaptureGeneration&&
    expectedPeer===peer&&sessionActive&&mediaActive;
  if(!peer?.__ucrTunnelHold){
    if(webrtcNeedsPeerRebuild){await restartWebRtc(false);return;}
  }
  const outcome={failedNegotiatedRoute:null};
  if(peer){
    try{
      if(await restartIce(outcome))return;
    }catch(e){
      if(!current())return;
      // Rejected Join/Device authority is not transient ICE loss.
      // Reusing the signed grant to build another offer must fail closed.
      if([401,403].includes(e?.status)){
        ucrRecordDiagnostic("ICE restart authorization rejected","webrtc");
        if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
        else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
        return;
      }
      if(peer?.__ucrTunnelHold)return;
      ui.status.textContent="ICE restart failed; rebuilding only the WebRTC transport: "+e.message;
    }
  }
  if(!current()||!navigator.onLine)return;
  if(peer?.__ucrTunnelHold){
    // A tunnel must not indefinitely retry the same dead ICE transport when
    // signaling/gather succeeded but the new route was never established.
    // Escalate once on the current peer; further probes preserve it until a
    // real route reply resets the budget. Never relax the grant or TURN policy.
    const failed=outcome.failedNegotiatedRoute;
    if(!failed||restarting||startWebRtc.offerOwner!==failed.owner||
       startWebRtc.offerId!==failed.owner.offerId||
       !["disconnected","failed"].includes(peer.iceConnectionState)||
       ucrTunnelReplacementTried.has(peer))return;
    ucrTunnelReplacementTried.add(peer);
    ucrRecordDiagnostic("ICE negotiated route unavailable; one bounded peer replacement","webrtc");
  }
  await restartWebRtc(false);
}
async function restartWebRtc(forceMedia){
  if(restarting||!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires))return;
  if(typeof renewLocalRoomGrant!=="undefined"&&renewLocalRoomGrant.busy){scheduleWebRtcRetry();return;}
  const generation=sessionLifecycleGeneration,attempt={};
  restarting=attempt;
  const current=()=>restarting===attempt&&generation===sessionLifecycleGeneration&&sessionActive&&mediaActive;
  try{
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    const closeResult=await closeServerPeer();
    if(!current())return;
    if(closeResult==="authorization_denied"){
      if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
      else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
      return;
    }
    if(closeResult==="retry")return scheduleWebRtcRetryAfterRestart();
    teardownPeer({keepAdapter:true,recovery:attempt});
    if(typeof ucrCountRecovery==="function")ucrCountRecovery("peerRebuilds",webrtcNeedsPeerRebuild?"rebuild":"restart");
    await startWebRtc(forceMedia);
    if(current()&&peer)startWebRtc.conflict=null;
    if(current()&&attempt.retry&&peer&&(webrtcNeedsPeerRebuild||peer.connectionState!=="connected"))
      return scheduleWebRtcRetryAfterRestart();
  }catch(e){
    if(current()){
      // A canonical 401/403 is a rejected signed media grant, not packet loss.
      // Retrying /webrtc/start with the same one-time session cannot recover;
      // retire it and return to the independently authenticated Call owner.
      if([401,403].includes(e?.status)){
        ucrRecordDiagnostic("WebRTC reauthorization required","webrtc");
        if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
        else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
        return;
      }
      // If the HTTP offer response was lost, its new fence is unknowable.
      // The old offer cannot close it. Allow brief creation races to clear,
      // then use the existing bounded Direct Call readmission path. Never
      // issue a wildcard close or retry Join with the consumed signed grant.
      if(e?.status===409&&e.code==="webrtc_start_rejected"&&joinedDirectMediaLifetime()&&
         !peer&&!startWebRtc.offerId&&!startWebRtc.offerOwner){
        const previous=startWebRtc.conflict;
        const count=previous?.generation===generation?previous.count+1:1;
        startWebRtc.conflict={generation,count};
        if(count>=4){
          ucrRecordDiagnostic("Repeated WebRTC offer conflict; fresh admission required","webrtc");
          await endUnverifiedMedia(generation,"Media transport could not be reclaimed.",true);
          return;
        }
      }else startWebRtc.conflict=null;
      ui.webrtcState.textContent="Retrying";
      ui.status.textContent="WebRTC reconnect failed: "+e.message;
      // scheduled in finally after restarting is reset.
      return scheduleWebRtcRetryAfterRestart();
    }
  }finally{
    if(restarting===attempt){
      restarting=false;
      if(typeof ucrRetainRouteCheck==="function")ucrRetainRouteCheck(attempt);
    }
  }
}
// Avoid retrying inside the restarting guard; schedule one bounded retry
// after the current restart attempt has relinquished ownership.
function scheduleWebRtcRetryAfterRestart(){
  // A microtask runs after restartWebRtc's finally has reset restarting.
  const capture=mediaCaptureGeneration;
  Promise.resolve().then(()=>{if(capture===mediaCaptureGeneration)scheduleWebRtcRetry();});
}

// End of canonical media recovery owner.
