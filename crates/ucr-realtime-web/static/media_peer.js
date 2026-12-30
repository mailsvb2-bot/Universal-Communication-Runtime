"use strict";
// Canonical peer and offer transaction owner. The session owns admission,
// shared peer and capture/lifecycle epochs; this owner serializes the exact
// offer/peer lifecycle and preserves the single startWebRtc function object.
// Load after session, audio, visual and device owners, before recovery/UI.
function teardownPeer(options){
  peer?.__ucrStopDeviceGuards?.();
  if(typeof ucrStopDenoise==="function")ucrStopDenoise();
  // An SDP failure retires only that unready peer. Its admission owner must
  // still observe the rejection, including 401/403, after concurrent MLS work.
  if(!options?.failedNegotiation){
    ++mediaCaptureGeneration;
    if(restarting!==options?.recovery)restarting=false;
  }
  if(options&&options.keepAdapter===true&&sessionActive&&e2eeAdapterStarted&&(mediaActive||suspendDirectNetworkMedia.generation===sessionLifecycleGeneration))
    {
      // SFU acknowledgement belongs to the retired transport, not MLS.
      resetReceiveRoster();
      detachE2eeChannel();
    }
  else closeE2eeTransport();
  if(typeof ucrShowRelayRoute==="function")ucrShowRelayRoute(null);
  if(peer){peer.onicecandidate=null;peer.ontrack=null;peer.ondatachannel=null;peer.onconnectionstatechange=null;if(peer.__ucrSession)peer.__ucrSession.close();else peer.close();peer=null;}
  ucrNativeRtpFrameLoop++;if(ucrNativeRtpAudio)ucrNativeRtpAudio.srcObject=null;
  if(typeof ucrNativeAudioPlayAttempt!=="undefined")ucrNativeAudioPlayAttempt=null;
  remoteStream=null;ui.remoteVideo.srcObject=null;ui.webrtcState.textContent="Idle";
  const note=typeof document!=="undefined"&&document.getElementById?.("ucr-remote-video-note");
  if(note){note.hidden=true;note.textContent="";}
}
async function closeServerPeer(keepalive=false,retiredOfferId=null,retiredClaims=null,retiredToken=null){
  // Only an offer's owner can retire that attempt. An absent token must not
  // issue a session-wide close that could erase a new peer in another tab.
  const offerId=retiredOfferId||startWebRtc.offerId;
  if((!sessionActive&&!retiredOfferId)||!offerId)return;
  // The original offer owner, not a later session's mutable global token,
  // authorizes cleanup after Leave, renewal, or a competing Join.
  const owner=startWebRtc.offerOwner?.offerId===offerId?startWebRtc.offerOwner:null;
  const closeClaims=retiredClaims||owner?.claims;
  const closeToken=retiredToken??owner?.token;
  if(!closeClaims||!closeToken){
    ucrRecordDiagnostic("WebRTC close refused: original offer authority missing","webrtc");
    return;
  }
  try{
    await api("/v1/realtime/webrtc/close",{...closeClaims,offer_id:offerId},undefined,keepalive,closeToken);
    if(startWebRtc.offerId===offerId){
      startWebRtc.offerId=null;
      if(startWebRtc.offerOwner===owner)startWebRtc.offerOwner=null;
    }
  }catch(error){
    const message=String(error?.message||error);
    const denied=[401,403].includes(error?.status)||
      /\b401\b|\b403\b|unauthorized|forbidden/i.test(message);
    const missing=error?.status===404||/\b404\b|not_found|offer_not_found/i.test(message);
    if(denied||missing){
      // The revoked local offer is fenced immediately, but provider closure
      // remains the responsibility of canonical server Leave/cleanup.
      ucrRecordDiagnostic(denied
        ?"WebRTC close denied; canonical provider cleanup required"
        :"WebRTC offer already retired on close","webrtc");
      if(startWebRtc.offerId===offerId){
        startWebRtc.offerId=null;
        if(startWebRtc.offerOwner===owner)startWebRtc.offerOwner=null;
      }
      if(denied)return "authorization_denied";
    }else{
      const detail=error?.name==="TimeoutError"||error?.name==="AbortError"?"signal timed out":message;
      ucrRecordDiagnostic("WebRTC close failed: "+ucrDiagnosticReason(detail),"webrtc");
      return "retry";
    }
  }
}
function rtcNetworkConfiguration(iceServers,mode){
  if(mode!=="secure"&&mode!=="private")throw new Error("Requested privacy mode requires unavailable infrastructure");
  if(!Array.isArray(iceServers))throw new Error("Invalid canonical ICE server configuration");
  if(mode==="private"){
    iceServers=iceServers.flatMap(server=>{
      const urls=[].concat(server?.urls||[]).filter(url=>typeof url==="string"&&/^turns?:[^\s]+$/i.test(url));
      if(!urls.length||typeof server.username!=="string"||!server.username.trim()||
         typeof server.credential!=="string"||!server.credential.trim())return [];
      return [{urls,username:server.username,credential:server.credential}];
    });
  }
  const hasTurn=iceServers.some(server=>{
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^turns?:/i.test(url));
  });
  const hasStun=iceServers.some(server=>{
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^stuns?:/i.test(url));
  });
  if(mode==="private"&&!hasTurn)throw new Error("Higher privacy requires configured TURN relay; refusing direct network fallback");
  if(mode==="secure"&&!hasTurn&&!hasStun){
    ucrRecordDiagnostic("Secure mode ICE has no STUN/TURN; only same-LAN host candidates will work","webrtc");
  }
  return {iceServers,iceTransportPolicy:mode==="private"?"relay":"all",bundlePolicy:"max-bundle",
    // Continuously gather so mobile network switches can surface new candidates.
    iceCandidatePoolSize:0};
}
// Check both signaling paths. A browser ignoring relay policy must not send
// a host/reflexive candidate (or a relay's unmasked base address) upstream.
function ucrRelayCandidate(candidate){
  if(typeof candidate!=="string"||/[\r\n]/.test(candidate))return false;
  const fields=candidate.trim().toLowerCase().split(/\s+/);
  if(!fields[0].startsWith("candidate:")||fields[6]!=="typ"||fields[7]!=="relay")return false;
  for(let i=8;i<fields.length;i+=2){
    if(fields[i]==="raddr"&&!["0.0.0.0","::"].includes(fields[i+1]))return false;
    if(fields[i]==="rport"&&fields[i+1]!=="0")return false;
  }
  return true;
}
function ucrRequireRelay(pc,sdp){
  if(pc.getConfiguration?.()?.iceTransportPolicy!=="relay"||
     (sdp&&sdp.split(/\r?\n/).some(line=>/^a=candidate:/i.test(line)&&!ucrRelayCandidate(line.slice(2)))))
    throw new Error("Higher privacy requires a relay-only local description");
}
// A restart rotates the server offer AND the local ICE username fragment.
// Browser events from the previous gather may arrive after either rotation.
// Only the current BUNDLE credentials may be signalled under the new offer.
function ucrIceCandidateCurrent(pc,candidate){
  const fragment=candidate.usernameFragment||/(?:^|\s)ufrag\s+(\S+)/i.exec(candidate.candidate)?.[1];
  if(!fragment)return true; // Older engines supply no generation identifier.
  const sdp=pc.localDescription?.sdp||"";
  return sdp.split(/\r?\n/).some(line=>line==="a=ice-ufrag:"+fragment);
}
async function ucrDrainIceCandidates(pendingCandidates,ensureOwnedPeer,sendCandidate){
  const initialCandidates=pendingCandidates.splice(0);
  for(let offset=0;offset<initialCandidates.length;offset+=4){
    ensureOwnedPeer();
    const settled=await Promise.allSettled(
      initialCandidates.slice(offset,offset+4).map(candidate=>sendCandidate(candidate)));
    ensureOwnedPeer();
    const rejected=settled.find(result=>result.status==="rejected");
    if(rejected)throw rejected.reason;
  }
}
// First-party accepted Direct Call may overlap the *server-only* ICE offer
// preparation with endpoint MLS bootstrap. Neither capture nor E2EE data
// transport is authorized by a prefetched offer. One immutable Join owner
// scopes the offer, and any abandoned offer is closed with that original owner.
function prefetchFirstPartyWebRtcOffer(){
  if(!sessionActive||mediaActive||!claims?.call_id?.startsWith("fp-m-")||startWebRtc.negotiation)return null;
  requireCanonicalMediaHostReady();
  const owner=Object.freeze({
    generation:sessionLifecycleGeneration,
    claims:Object.freeze({...body()}),
    token
  });
  const promise=api("/v1/realtime/webrtc/start",owner.claims,
    undefined,false,owner.token).then(response=>response.json()).then(offer=>{
      if(owner.generation===sessionLifecycleGeneration&&sessionActive&&
         typeof ucrRecordDiagnostic==="function")
        ucrRecordDiagnostic("WebRTC server offer received","webrtc");
      return {ok:true,offer};
    },error=>({ok:false,error}));
  return Object.freeze({owner,promise});
}
async function retirePrefetchedWebRtcOffer(prefetched){
  if(!prefetched)return;
  const result=await prefetched.promise;
  if(result.ok&&typeof result.offer?.offer_id==="string"&&
     /^[A-Za-z0-9_-]{43}$/.test(result.offer.offer_id)){
    await closeServerPeer(false,result.offer.offer_id,
      prefetched.owner.claims,prefetched.owner.token);
  }
}
// Serialize complete offer ownership, including asynchronous orphan cleanup.
// A close RPC is session-scoped and must finish before another start creates
// a replacement offer for that same participant.
async function startWebRtc(forceMedia=false,prefetchedOffer=null){
  const requestedGeneration=mediaCaptureGeneration;
  const preceding=startWebRtc.pending||Promise.resolve();
  let release;
  startWebRtc.pending=new Promise(resolve=>{release=resolve;});
  await preceding;
  const negotiation={generation:requestedGeneration,retry:false};
  try{
    if(requestedGeneration!==mediaCaptureGeneration){
      if(prefetchedOffer)await retirePrefetchedWebRtcOffer(prefetchedOffer);
      return;
    }
    startWebRtc.negotiation=negotiation;
    await startWebRtcOnce(forceMedia,prefetchedOffer);
    if(negotiation.retry&&requestedGeneration===mediaCaptureGeneration&&peer){
      if(restarting)restarting.retry=true;
      else if(webrtcNeedsPeerRebuild||peer.connectionState!=="connected"){
        startWebRtc.negotiation=null;
        scheduleWebRtcRetry();
      }
    }
  }
  finally{
    if(startWebRtc.negotiation===negotiation)startWebRtc.negotiation=null;
    release();
  }
}
async function ucrPostRemoteAnswer(payload,bearer,ensureCurrent){
  const path="/v1/realtime/webrtc/remote-description";
  ensureCurrent();
  try{
    await api(path,payload,AbortSignal.timeout(6500),false,bearer);
  }catch(error){
    ensureCurrent();
    // One exact retry only when the reply is ambiguous. Explicit rejections
    // still follow the existing retirement path, not another SDP mutation.
    if(!([408,502,503,504].includes(error?.status)||
         (error?.status==null&&["TypeError","TimeoutError","AbortError"].includes(error?.name))))throw error;
    await api(path,payload,AbortSignal.timeout(3000),false,bearer);
  }
  ensureCurrent();
}
// Both the accepted-media activation and the serialized transport start
// must gate local capture and fresh signalling on the same loaded owners.
function requireCanonicalWebRtcOwners(){
  if(typeof ucrObserveSelectedIceRoute!=="function"||typeof ucrCaptureIceStats!=="function")
    throw new Error("Canonical WebRTC route owner unavailable");
  if(typeof restartIce!=="function"||typeof recoverWebRtc!=="function"||typeof scheduleWebRtcRetry!=="function")
    throw new Error("Canonical WebRTC recovery owner unavailable");
  if(typeof ucrApplyVoicePtime!=="function"||typeof ucrOpusProtection!=="function"||typeof ucrRecordNetEqWindow!=="function")
    throw new Error("Canonical WebRTC audio owner unavailable");
  if(typeof ucrCreateRtpObservation!=="function")
    throw new Error("Canonical WebRTC RTP observation owner unavailable");
  if(typeof ucrDeviceSwitch!=="object")
    throw new Error("Canonical WebRTC device owner unavailable");
  if(typeof ucrNativeCameraIntent!=="function"||typeof ucrWatchNativeRtpVideo!=="function"||
     typeof startScreenShare!=="function"||typeof applyMediaPolicy!=="function")
    throw new Error("Canonical WebRTC visual owner unavailable");
}
async function startWebRtcOnce(forceMedia=false,prefetchedOffer=null){
  if(!sessionActive||!mediaActive||!navigator.onLine){
    if(prefetchedOffer)await retirePrefetchedWebRtcOffer(prefetchedOffer);
    return;
  }
  // An offer may have been prefetched only while every canonical owner was
  // present. Recheck at start and retire only that exact original offer.
  try{requireCanonicalWebRtcOwners();}
  catch(error){if(prefetchedOffer)await retirePrefetchedWebRtcOffer(prefetchedOffer);throw error;}
  if(startWebRtc.retireEndpointMls){
    startWebRtc.retireEndpointMls=false;
    retireEndpointMlsState();
  }
  const mode=ui.joinedPrivacyMode??ui.privacyMode.value;
  if(mode==="maximum")throw new Error("Independent privacy relay is not configured");
  // Reject missing canonical trust before reading a grant or allocating an offer.
  // The preflight must remain earlier than body() even in isolated SDK tests.
  requireCanonicalMediaHostReady();
  const generation=mediaCaptureGeneration;
  // Bind cleanup to the exact grant that allocated this WebRTC offer. A late
  // start response after Leave must not inherit a replacement grant/token.
  const startingClaims=body(),startingToken=token;
  const ensureCurrent=()=>{
    if(generation!==mediaCaptureGeneration||!sessionActive||!mediaActive||!navigator.onLine){
      throw new Error("WebRTC start cancelled by conference media teardown");
    }
  };
  // Network/privacy validation precedes browser device permissions.
  let offer,rtcConfig,serverPeerOpened=false,startingOwner=null;
  try{
    ucrSetMediaActivationStage("WEBRTC_OFFER");
    if(prefetchedOffer){
      const result=await prefetchedOffer.promise;
      const original=prefetchedOffer.owner;
      const matches=original.generation===sessionLifecycleGeneration&&
        original.token===startingToken&&
        JSON.stringify(original.claims)===JSON.stringify(startingClaims);
      if(!result.ok&&matches&&[401,403].includes(result.error?.status))throw result.error;
      if(result.ok&&matches){
        serverPeerOpened=true;
        offer=result.offer;
      }else if(result.ok){
        // Never let a stale prefetch allocate an unowned peer. Close it using
        // its own original signed claims, not the replacement session.
        await retirePrefetchedWebRtcOffer(prefetchedOffer);
      }
    }
    if(!serverPeerOpened){
      const response=await api("/v1/realtime/webrtc/start",startingClaims,
        undefined,false,startingToken);
      serverPeerOpened=true;
      offer=await response.json();
      if(generation===mediaCaptureGeneration&&sessionActive&&
         typeof ucrRecordDiagnostic==="function")
        ucrRecordDiagnostic("WebRTC server offer received","webrtc");
    }
    if(!offer||typeof offer.offer_id!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      throw new Error("Canonical WebRTC offer is missing its transport attempt identity");
    }
    // A revoked or replaced grant may receive a successful, delayed start
    // response. Do not install its offer as the current peer owner.
    ensureCurrent();
    startWebRtc.conflict=null;
    startWebRtc.offerId=offer.offer_id;
    startWebRtc.offerOwner=Object.freeze({
      offerId:offer.offer_id,claims:Object.freeze({...startingClaims}),token:startingToken
    });
    startingOwner=startWebRtc.offerOwner;
    if(typeof ucrIceServerKinds==="function"){
      ucrOfferedIceKinds=ucrIceServerKinds(offer.ice_servers||[]);
      if(ucrOfferedIceKinds==="none"&&typeof ucrRecordDiagnostic==="function"){
        ucrRecordDiagnostic("WebRTC start returned no STUN/TURN; only same-LAN host candidates","webrtc");
      }
    }
    rtcConfig=rtcNetworkConfiguration(offer.ice_servers||[],mode);
    await ensureLocalMedia(forceMedia);
    ensureCurrent();
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("Local capture ready for WebRTC","webrtc");
  }catch(error){
    // Admission withdrawal invalidates physical capture, not the authenticated
    // realtime session. Close the server peer even if mediaActive was revoked.
    // Never send a stale close after a different client peer has taken ownership.
    if(serverPeerOpened&&offer&&typeof offer.offer_id==="string"&&
       /^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      // Offer-scoped close is safe even after Leave or a replacement Join.
      // Without it, a late /start response can orphan the remote provider.
      await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    }
    throw error;
  }
  let pc;
  try{
    ucrNativeRtpMode=ucrOfferUsesNativeRtp(offer.sdp);
    // Chrome's encoded-transform API must be enabled at construction.
    pc=new RTCPeerConnection(ucrNativeRtpMode?{...rtcConfig,encodedInsertableStreams:true}:rtcConfig);
    pc.__ucrContinuousVoice=ucrNativeRtpMode&&startingClaims?.call_id?.startsWith("fp-m-")===true;
    if(mode==="private")ucrRequireRelay(pc);
    if(typeof ucrAttachIceGatherDiagnostics==="function")
      ucrAttachIceGatherDiagnostics(pc,rtcConfig,mode);
    if(typeof ucrInstallPathStats==="function")ucrInstallPathStats(pc);
  }catch(error){
    pc?.close();
    // The server allocated an offer, but the browser rejected peer creation.
    // No local peer owns that offer; release the server session for retry.
    await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    throw error;
  }
  peer=pc;remoteStream=new MediaStream();ui.remoteVideo.srcObject=remoteStream;
  const ensureOwnedPeer=()=>{
    ensureCurrent();
    if(peer!==pc||pc.connectionState==="closed")throw new Error("WebRTC peer retired during negotiation");
  };
  let remoteDescriptionAccepted=false,pendingCandidates=[];
  const sendCandidate=async(candidate,offerId)=>{
    // ICE belongs to the grant and offer that allocated this peer, never to
    // a replacement session that happened to become current while awaiting SDP.
    if(!sessionActive||!mediaActive||peer!==pc||
       generation!==mediaCaptureGeneration)return;
    // ICE restart rotates the server's SDP-hash offer fence. Use the latest
    // fence only while this exact peer still holds the ORIGINAL grant/claims.
    const currentOwner=startWebRtc.offerOwner;
    if(!currentOwner||currentOwner.claims!==startingOwner.claims||
       (currentOwner.token!==startingToken&&currentOwner.token!==token)||
       currentOwner.offerId!==startWebRtc.offerId||currentOwner.offerId!==offerId||
       !ucrIceCandidateCurrent(pc,candidate))return;
    await api("/v1/realtime/webrtc/ice",
      {...startingClaims,offer_id:currentOwner.offerId,candidate:candidate.candidate,
       sdp_mid:candidate.sdpMid,sdp_mline_index:candidate.sdpMLineIndex},
      undefined,false,currentOwner.token);
  };
  // The initial negotiation and every restart share one SDP acknowledgement
  // boundary. A candidate from an older batch cannot borrow a later offer.
  pc.__ucrBeginIceGather=()=>{
    remoteDescriptionAccepted=false;
    pendingCandidates=[];
  };
  pc.__ucrAcceptIceGather=async(offerId,ensure)=>{
    ensure();
    if(startWebRtc.offerId!==offerId)throw new Error("ICE gather superseded");
    remoteDescriptionAccepted=true;
    await ucrDrainIceCandidates(pendingCandidates,ensure,candidate=>sendCandidate(candidate,offerId));
  };
  pc.ondatachannel=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||!sessionActive||!mediaActive){event.channel.close();return;}
    attachE2eeDataChannel(event.channel);
  };
  pc.ontrack=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||!sessionActive||!mediaActive){event.track.stop();return;}
    if(ucrNativeRtpMode&&peer===pc){
      // Remote tracks appear at setRemoteDescription; the receiver E2EE
      // transforms are installed before the answer, i.e. before any media
      // can flow, and a failed installation tears this peer down.
      if(pc.__ucrScreenMid!=null&&event.transceiver?.mid===pc.__ucrScreenMid){
        const el=document.getElementById("ucr-remote-screen");
        if(el){el.srcObject=new MediaStream([event.track]);el.play?.().catch(()=>{});}
        return;
      }
      remoteStream.addTrack(event.track);
      if(event.track.kind==="video"){ui.remoteVideo.srcObject=remoteStream;ui.remoteVideo.play?.().catch(()=>{});ucrWatchNativeRtpVideo();}
      else{
        if(!ucrNativeRtpAudio){ucrNativeRtpAudio=document.createElement("audio");ucrNativeRtpAudio.autoplay=true;ucrNativeRtpAudio.hidden=true;document.body.appendChild(ucrNativeRtpAudio);}
        ucrNativeRtpAudio.onplaying=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onpause=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onvolumechange=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onended=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onerror=ucrUpdateSoundControl;
        ucrNativeRtpAudio.srcObject=new MediaStream([event.track]);
        ucrPlayRemoteAudio(false);
      }
      return;
    }
    event.track.stop();if(typeof e2eeAdapterReady==="undefined"||!e2eeAdapterReady)ui.status.textContent="Unexpected RTP track rejected; conference media must use endpoint E2EE transport.";};
  pc.onicecandidate=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    if(mode==="private"&&event.candidate&&!ucrRelayCandidate(event.candidate.candidate))return;
    if(typeof ucrIceGather!=="undefined"&&event.candidate&&event.candidate.candidate){
      const typ=(event.candidate.candidate.match(/ typ (host|srflx|prflx|relay)\b/)||[])[1];
      if(typ){
        ucrNoteLocalCandidateType(typ);
        const url=ucrSanitizeIceUrl(event.candidate.url||event.candidate.relatedAddress||"");
        const row=ucrIceGather.servers.find(item=>ucrIceUrlMatchesCandidate(item.url,event.candidate.url));
        if(row)row.gathered++;
        else if(url){
          const existing=ucrIceGather.servers.find(item=>item.url===url);
          if(existing)existing.gathered++;
        }
      }
    }
    if(!event.candidate||!sessionActive||!mediaActive||peer!==pc||
       generation!==mediaCaptureGeneration)return;
    if(!remoteDescriptionAccepted){pendingCandidates.push(event.candidate);return;}
    const candidateOwner=startWebRtc.offerOwner;
    sendCandidate(event.candidate,candidateOwner?.offerId).catch(e=>{
      if(peer===pc&&generation===mediaCaptureGeneration&&sessionActive&&mediaActive&&startWebRtc.offerOwner===candidateOwner)
        ui.status.textContent="ICE candidate rejected: "+e.message;
    });
  };
  pc.onicegatheringstatechange=()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    if(typeof ucrIceGather==="undefined")return;
    if(pc.iceGatheringState==="gathering"&&!ucrIceGather.startedAt)
      ucrIceGather.startedAt=performance.now();
    if(pc.iceGatheringState==="complete"){
      void ucrCaptureIceStats(pc);
      if(rtcConfig.iceTransportPolicy==="relay"&&ucrIceGather.firstRelayMs===null){
        // Relay policy is the enforcement owner. Do not close on a stale or
        // incomplete stats snapshot; ordinary ICE failure uses canonical retry.
        ucrRecordDiagnostic("Mandatory TURN gather completed without observed relay","webrtc");
        ui.status.textContent="Повышенная приватность требует TURN. Прямой маршрут запрещён.";
      }
    }
  };
  pc.onconnectionstatechange=()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    void ucrCaptureIceStats(pc);
    const state=pc.connectionState;ui.webrtcState.textContent=state||"Connecting";
    if(state==="connected"){
      const wasConnected=pc.__ucrEverConnected===true;
      pc.__ucrEverConnected=true;
      if(wasConnected&&ucrNativeRtpMode){window.ucrRequestRemoteVideoKeyframe?.();ucrArchiveDiagnostics("transport-reconnected",true);}
      if(ucrMediaActivationStage==="ICE_CONNECTING")ucrSetMediaActivationStage("ICE_CONNECTED");
      ucrRecordDiagnostic("WebRTC ICE connected","webrtc");
      if(webrtcRetryTimer&&!webrtcNeedsPeerRebuild){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
      ui.state.textContent=restarting?.ice?"Reconnecting":e2eeAdapterReady?(typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected"):"Securing";
      if(restarting?.ice){
        ui.webrtcState.textContent="Reconnecting";
        ui.status.textContent="Verifying encrypted media after ICE restart.";
      }else{
        ui.status.textContent=e2eeAdapterReady?"Encrypted media transport connected.":"WebRTC signalling connected; waiting for authorized encrypted media.";
      }
    }
    // A path that was connected and then failed did reach the relay; blame the
    // loss on what preceded it instead of reporting the relay as unreachable.
    const pausedMs=state==="failed"&&typeof ucrRecentLoopPause==="function"?ucrRecentLoopPause(30000):0;
    if(state==="failed"&&pc.__ucrEverConnected){
      const relay=pc.getConfiguration().iceTransportPolicy==="relay"?"relay-only ":"";
      if(pausedMs){
        ui.status.textContent="Media connection dropped after a local execution pause of about "+Math.round(pausedMs/1000)+" s.";
        ucrRecordDiagnostic("ICE "+relay+"connection lost after "+Math.round(pausedMs/1000)+"s local execution pause","webrtc");
      }else{
        ui.status.textContent="Media connection dropped after it was established (network change or relay lost).";
        ucrRecordDiagnostic("ICE "+relay+"connection lost after connect","webrtc");
      }
    }else if(state==="failed"&&pc.getConfiguration().iceTransportPolicy==="relay"){
      ui.status.textContent="Private mode could not reach the TURN relay. Check the relay or switch privacy mode to secure.";
      ucrRecordDiagnostic("Relay-only ICE failed (TURN unreachable)","webrtc");
    }else if(state==="failed"){
      const cfg=pc.getConfiguration();
      const servers=Array.isArray(cfg.iceServers)?cfg.iceServers:[];
      const hasTurn=servers.some(server=>{
        const urls=typeof server.urls==="string"?[server.urls]:server.urls;
        return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^turns?:/i.test(url));
      });
      const hasStun=servers.some(server=>{
        const urls=typeof server.urls==="string"?[server.urls]:server.urls;
        return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^stuns?:/i.test(url));
      });
      if(!hasTurn&&!hasStun){
        ui.status.textContent="ICE failed with only host candidates. Cross-network (phone↔PC) calls need STUN/TURN (UDP + TCP, preferably turns:443).";
        ucrRecordDiagnostic("ICE failed without STUN/TURN servers","webrtc");
      }else if(!hasTurn){
        ui.status.textContent="ICE failed after STUN. Carrier/symmetric NAT often needs TURN (UDP + TCP/TLS 443).";
        ucrRecordDiagnostic("ICE failed with STUN but no TURN","webrtc");
      }
    }
    if(state==="failed"||state==="disconnected"||state==="closed"){
      if(state!=="closed"&&pc.__ucrEverConnected&&pc.__ucrEnterTunnel)pc.__ucrEnterTunnel();
      else scheduleWebRtcRetry(state==="failed");
    }
  };
  try{
    ucrSetMediaActivationStage("SDP_ICE_NEGOTIATION");
    // A rebuilt peer of the same joined session starts with the voice packet
    // duration last chosen by the native RTP quality owner (local only).
    const voicePtime=typeof ucrVoiceCarriedPtime==="function"&&ucrNativeRtpMode&&offer.sdp_type==="offer"?ucrVoiceCarriedPtime():20;
    if(ucrNativeRtpMode)pc.__ucrScreenMid=ucrScreenMidOf(offer.sdp);
    const protectOpus=typeof ucrOpusProtection==="function"?sdp=>ucrOpusProtection(sdp,pc.__ucrContinuousVoice===true):sdp=>sdp;
    const offerSdp=pc.__ucrSession?pc.__ucrSession.prepareRemoteSdp(offer.sdp,voicePtime):
      protectOpus(voicePtime!==20?ucrVoicePtimeSdp(offer.sdp,voicePtime):offer.sdp);
    await pc.setRemoteDescription({type:offer.sdp_type,sdp:offerSdp});
    ensureOwnedPeer();
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC remote offer applied","webrtc");
    if(ucrNativeRtpMode){
      // Sender AND receiver E2EE transforms first; only then attach tracks.
      const module=await import("./endpoint-media/reference_browser_media_installer.js");
      ensureOwnedPeer();
      const mediaTransceivers=pc.getTransceivers().filter(t=>["audio","video"].includes(t.receiver.track?.kind));
      if(pc.__ucrScreenMid!=null&&mediaTransceivers.filter(t=>t.mid===pc.__ucrScreenMid&&t.receiver.track.kind==="video").length!==1)throw new Error("Invalid screen transceiver");
      if(mediaTransceivers.length<2||module.installUcrNativeRtpE2ee(pc,()=>peer===pc&&generation===mediaCaptureGeneration?ucrNativeRtpEndpoint():null,{screenMid:pc.__ucrScreenMid})!==mediaTransceivers.length)throw new Error("Native E2EE RTP transforms incomplete; refusing plaintext RTP");
      pc.__ucrNativeRtpTransforms=true;
      mediaArbiter=await import("./media_arbiter.js");
      ensureOwnedPeer();
      ucrStartNativeRtpHealth(pc);
      for(const transceiver of pc.getTransceivers()){
        const kind=transceiver.receiver.track?.kind;
        if(kind!=="audio"&&kind!=="video")continue;
        if(pc.__ucrScreenMid!=null&&transceiver.mid===pc.__ucrScreenMid){
          // Separate screen sender: sendrecv only when policy allows it; an
          // active share (e.g. across a peer rebuild) is re-attached here.
          transceiver.sender.__ucrScreen=true;
          const screenAllowed=policyAllows("screen");
          const screen=screenAllowed?(screenStream?.getVideoTracks()[0]||null):null;
          transceiver.direction=screenAllowed?"sendrecv":"recvonly";
          if(screen){try{screen.contentHint="detail";}catch(_){}await transceiver.sender.replaceTrack(screen);ensureOwnedPeer();}
          continue;
        }
        const track=ucrLocalTrackFor(kind);
        // A permitted kind stays sendrecv even without a track (sender with
        // a null track sends nothing). A later microphone/camera start or
        // device switch is then one replaceTrack, never a renegotiation.
        transceiver.direction=track||policyAllows(kind==="audio"?"audio":"camera")?"sendrecv":"recvonly";
        if(track){await transceiver.sender.replaceTrack(track);ensureOwnedPeer();}
        if(kind==="audio"&&typeof ucrBindDenoise==="function")ucrBindDenoise(pc,transceiver.sender,track);
      }
      ucrRecordDiagnostic("Native E2EE RTP transforms installed","webrtc");
    }
    const answer=await pc.createAnswer();
    ensureOwnedPeer();
    if(typeof ucrIceGather!=="undefined"&&!ucrIceGather.startedAt)ucrIceGather.startedAt=performance.now();
    await pc.setLocalDescription({type:answer.type,sdp:protectOpus(answer.sdp)});
    ensureOwnedPeer();
    // Bound the already attached direct-call camera before remote answer
    // acceptance, rather than letting it burst until the first stats tick.
    if(ucrNativeRtpMode){await window.__ucrApplyNativeCameraIntent?.(null,true);ensureOwnedPeer();}
    if(mode==="private")ucrRequireRelay(pc,pc.localDescription.sdp);
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC local answer ready","webrtc");
    await ucrPostRemoteAnswer(
      {...startingClaims,offer_id:offer.offer_id,
       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},
      startingToken,ensureOwnedPeer);
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC remote SDP accepted","webrtc");
    ucrSetMediaActivationStage("ICE_CONNECTING");
    if(pc.connectionState==="connected")ucrSetMediaActivationStage("ICE_CONNECTED");
    void ucrCaptureIceStats(pc);
    // ICE candidates are independent once the canonical SDP fence exists.
    // Serial HTTP posting held readiness behind N network round-trips.
    // Dispatch a bounded batch concurrently, await ALL completions before
    // cleanup, and keep exactly the original offer/Device authority fences.
    await pc.__ucrAcceptIceGather(offer.offer_id,ensureOwnedPeer);
    ensureOwnedPeer();
    // SDP completion must not overwrite a later ICE/DTLS state.
    ui.webrtcState.textContent=pc.connectionState||"Connecting";
  }catch(error){
    // Any failed SDP/ICE stage must release the exact server-side offer,
    // including after Leave or grant replacement. Never tear down a newer peer.
    try{
      if(peer===pc)teardownPeer({keepAdapter:true,failedNegotiation:true});
      else pc.close();
    }catch(cleanupError){
      ucrRecordDiagnostic("WebRTC local negotiation cleanup failed: "+
        ucrDiagnosticReason(String(cleanupError?.message||cleanupError)),"webrtc");
    }finally{
      await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    }
    throw error;
  }
}
// One controller per peer. A retired peer must never publish an in-flight
// stats result into the next call or keep a polling timer alive.
class WebRtcSessionController {
  constructor({pc = null, diagnostics, onStateChange = () => {}}) {
    this.pc = pc;
    this.diagnostics = diagnostics;
    this.onStateChange = onStateChange;
    this.statsTimer = null;
  }

  prepareRemoteSdp(sdp, ptime = 20) {
    return ucrOpusProtection(ptime === 20 ? sdp : ucrVoicePtimeSdp(sdp, ptime),this.pc?.__ucrContinuousVoice===true);
  }

  collect(report, arbiterMode) {
    if (!this.pc || this.pc.connectionState === "closed") return;
    const snapshot = this.diagnostics.collect(report, {arbiterMode});
    this.onStateChange({type:"telemetry", snapshot, report});
    return snapshot;
  }

  startTelemetryLoop(intervalMs = 1000) {
    this.stopTelemetryLoop();
    let busy = false;
    const timer = this.statsTimer = setInterval(async () => {
      const pc = this.pc;
      if (!pc || pc.connectionState === "closed") return this.stopTelemetryLoop();
      if (busy) return;
      busy = true;
      try {
        const report = await pc.getStats();
        if (pc === this.pc && this.statsTimer === timer) this.collect(report);
      } catch {
        // Closing a peer can reject getStats.
      } finally { busy = false; }
    }, intervalMs);
  }

  stopTelemetryLoop() {
    clearInterval(this.statsTimer);
    this.statsTimer = null;
  }

  close() {
    this.stopTelemetryLoop();
    const pc = this.pc;
    this.pc = null;
    pc?.close();
  }
}
globalThis.UcrWebRtcSession = Object.freeze({
  WebRtcSessionController, ucrVoiceAudioSection, ucrOpusProtection, ucrVoicePtimeSdp,
});
