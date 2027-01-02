// Evaluated by the opt-in Playwright test on a disposable loopback origin.
// Each page has an independent OpenMLS store, device key and synthetic tracks.
async ({side,relays,holdMs,expectedRelays,loseSdpReply,isolateHttps,standbyMode=false})=>{
  if(expectedRelays.length!==relays.length||expectedRelays.some(p=>!["tcp","udp","tls"].includes(p)))
    throw Error("unsupported TURN fixture transport");
  const {createHandoverSampler}=await import("/__ucr_handover_sampler.mjs");
  const wasm=await window.ucrEndpointWasm.load();
  const media=await import("/endpoint-media/reference_browser_media_installer.js");
  const counters=media.ucrNativeRtpE2eeCounters;
  const state=new wasm.EndpointMlsState("tenant","namespace","fp-mg-handover","device-"+side);
  let relay=0,original,fragment,bridge,ctx,timer,accepted=false,verified=0,uplinkRequests=0;
  let measureAttempt=0,measurePath=0,measureKey=null,sampler=null;
  const samples=[];
  let collected=0;
  let lastTransport=null, restartResult=null, recoveryReason=null;
  let droppedAnswer=null,answerRetries=0,releaseRtp=null,rtpGate=null;
  let standbyPeer=null,standbyOffer=null,standbyCapture=null,standbyAdapter=null,standbyPromotions=0;
  let acceptedAudioOffset=0,acceptedCameraOffset=0;
  const productionApi=api;


  const ufrag=()=>/^a=ice-ufrag:(.+)$/m.exec(peer.localDescription?.sdp||"")?.[1];
  function localCameraReport(stats,track){
    if(!track||track.kind!=="video")return {source:null,rtp:null};
    const sources=[...stats.values()].filter(r=>r.type==="media-source"&&r.kind==="video"&&r.trackIdentifier===track.id);
    // A source is identifiable even if no RTP encoder is producing frames.
    // Unknown report linkage must not masquerade as an idle camera.
    if(sources.length!==1)return {source:null,rtp:null};
    const source=sources[0];
    const linked=[...stats.values()].filter(r=>r.type==="outbound-rtp"&&r.kind==="video"&&r.mediaSourceId===source.id);
    const active=linked.filter(r=>r.active!==false);
    return {source,rtp:active.length===1?active[0]:linked.length===1?linked[0]:null};
  }

  window.handover={
    invite(pack){
      state.create_endpoint_group();
      state.stage_add_device("device-1",Uint8Array.from(pack));
      const welcome={message:Array.from(state.pending_welcome()),epoch:Number(state.pending_epoch()),ref:state.pending_state_ref()};
      state.merge_endpoint_transition(BigInt(welcome.epoch),welcome.ref);
      return welcome;
    },
    bind(welcome){
      if(side===1)state.join_from_welcome(Uint8Array.from(welcome.message),BigInt(welcome.epoch),welcome.ref);
      state.authorize_direct_call_roster("device-"+(1-side));
      bridge=state.media_bridge("fp-m-handover","offer",1n,"user-"+side,1,"key-"+side,crypto.getRandomValues(new Uint8Array(32)));
      return Array.from(bridge.local_verifying_key());
    },
    async connect(key){
      ctx=new AudioContext();
      const tone=ctx.createOscillator(),dest=ctx.createMediaStreamDestination();
      await ctx.resume();
      tone.frequency.value=side?330:440;
      const gain=ctx.createGain();
      tone.connect(gain);gain.connect(dest);tone.start();this.toneGain=gain;
      const canvas=document.createElement("canvas");
      canvas.width=640;canvas.height=480;
      const draw=canvas.getContext("2d");
      let x=0;
      timer=setInterval(()=>{
        draw.fillStyle=side?"#174775":"#278765";draw.fillRect(0,0,640,480);
        draw.fillStyle="#f0dd71";draw.fillRect((x+=5)%550,60,40,120);
      },66);
      this.picture=canvas.captureStream(15);
      localStream=new MediaStream([...dest.stream.getAudioTracks(),...this.picture.getVideoTracks()]);
      // The fixture supplies the two allowed devices and trusted public
      // keys out of band. Use the production installer, sequence reservation,
      // replay checks, authenticated counters, transforms and sampler.
      const remoteKey=Uint8Array.from(key),other=1-side;
      const binding={tenantId:"tenant",namespaceId:"namespace",callId:"fp-m-handover",
        groupId:"fp-mg-handover",cryptoEpoch:state.crypto_epoch(),negotiationRef:"offer",negotiationGeneration:1n};
      claims={tenant_id:binding.tenantId,namespace_id:binding.namespaceId,session_id:"local-"+side,
        call_id:binding.callId,device_id:"device-"+side,participant_id:"user-"+side,participant_kind:1};
      token="fixture";sessionActive=mediaActive=true;
      ui.joinedPrivacyMode="private";firstPartyAcceptedMediaKind="video";
      const allowed=header=>sessionActive&&mediaActive&&header.sourceDeviceId==="device-"+other&&
        header.source.principalId==="user-"+other;
      window.ucrCanonicalAuthorizedMediaFactory=()=>({
        bridge,binding,audioContext:ctx,
        authorizeFrame:allowed,
        authorizePublish:f=>sessionActive&&mediaActive&&
          (f.mediaKind==="audio"||(f.mediaKind==="video"&&f.videoSourceKind==="camera")),
        trustedKeys:{resolve(header,keyId){
          if(!allowed(header)||keyId!=="key-"+other)throw Error("unexpected signing identity");
          return remoteKey;
        }}
      });
      await media.installUcrReferenceBrowserMedia({
        state,groupId:binding.groupId,loadWasm:async()=>wasm,
        claims:{tenantId:binding.tenantId,namespaceId:binding.namespaceId,callId:binding.callId,
          deviceId:claims.device_id,participantId:claims.participant_id,participantKind:1,sessionId:claims.session_id}
      });
      receiveSubscriptionFingerprint='[{"media_kind":1},{"media_kind":2}]';
      requireCanonicalMediaHostReady=()=>{};
      syncReceiveSubscriptions=async()=>{};
      // Keep the last pre-teardown observations. A rebuild still fails
      // immediately. Never include a candidate, address, SDP or exception text.
      const count=ucrCountRecovery;
      ucrCountRecovery=(kind,reason)=>{
        if(kind==="transportRecoveryRequests"||kind==="peerRebuildRequests")recoveryReason=reason;
        count(kind,reason);
      };
      const restart=restartIce;
      restartIce=async()=>{
        restartResult="pending";
        try{
          const ok=await restart();
          restartResult=ok?"verified":"unverified";
          return ok;
        }catch(error){
          restartResult="exception";
          throw error;
        }
      };
      const record=ucrRecordDiagnostic;
      ucrRecordDiagnostic=(m,c)=>{
        if(m==="ICE restart verified current encrypted media"||
           standbyMode&&m==="Standby transport verified by current call media")verified++;
        if(m.startsWith("RTP uplink stalled"))uplinkRequests++;
        record(m,c);
      };
      api=async(path,payload)=>{
        const op=path.split("/").pop();
        if(op==="receive-roster")return {ok:true,json:async()=>({})};
        if(op==="remote-description")await new Promise(resolve=>setTimeout(resolve,100));
        if(op==="restart"&&holdMs)await new Promise(resolve=>setTimeout(resolve,holdMs));
        if(op==="restart"&&rtpGate)await rtpGate;

        if(op==="ice"&&(!accepted||!ucrRelayCandidate(payload.candidate)))throw Error("ICE ownership violation");
        if(op==="standby"){
          if(!standbyMode)throw Error("unexpected standby signalling");
          if(payload.operation==="ice"&&!ucrRelayCandidate(payload.candidate))throw Error("standby ICE privacy violation");
          const response=await signalLocal(side,op,payload);
          if(response.error)throw Error("local provider rejected standby "+payload.operation);
          if(payload.operation==="prepare"){
            if(!ucrOfferUsesNativeRtp(response.sdp)||relay+1>=relays.length)throw Error("invalid standby native offer");
            response.ice_servers=[relays[relay+1]];
          }
          return {ok:true,json:async()=>response};
        }
        const response=await signalLocal(side,op,payload);
        if(response.error)throw Error("local provider rejected "+op);
        if(op==="remote-description"){
          if(side===0&&relay===1&&loseSdpReply){
            // The real owner committed the answer. Drop only the response
            // seen by the browser; leave the TURN allocation/peer intact.
            const exact=JSON.stringify(payload);
            if(droppedAnswer===null){droppedAnswer=exact;throw new TypeError("simulated lost SDP confirmation");}
            if(exact!==droppedAnswer||++answerRetries!==1)throw Error("SDP retry changed identity or exceeded limit");
          }
          accepted=true;
        }
        if(op==="start"||op==="restart"){
          accepted=false;
          if(!ucrOfferUsesNativeRtp(response.sdp))throw Error("missing native RTP offer");
          response.ice_servers=[relays[relay]];
        }
        return {ok:true,json:async()=>response};
      };
      await startWebRtc(false);
      original=peer;
      // Measure delivery on each browser's clock, independent of how fast
      // Python alternates between its two pages.
      sampler=createHandoverSampler({collect:timing=>this.collect(timing)});
      sampler.start();
    },
    quietSource(quiet){this.toneGain.gain.value=quiet?0:1;},
    beginMeasurement(attempt){
      measureAttempt=attempt;
    },
    async checkFixtureHttps(){
      if(!isolateHttps)throw Error("HTTPS isolation fixture not active");
      try{
        return (await productionApi("/v1/realtime/heartbeat",{})).status;
      }catch(error){return error?.status??0;}
    },
    prepareStandby(){
      if(!standbyMode||side!==0)return false;
      window.ucrStandbyTransportEnabled=true;
      return peer?.__ucrStandbyFlight?true:ucrPreflightTransportHint();
    },
    standbyAdmission(){
      const flight=peer?.__ucrStandbyFlight;
      return {blocker:ucrStandbyPreflightBlocker(peer),phase:flight?.phase()??null};
    },
    standbyReady(){
      const flight=peer?.__ucrStandbyFlight;
      if(!flight?.ready())return false;
      standbyPeer=flight.peer();standbyOffer=startWebRtc.standbyOwner?.offerId;
      standbyCapture=localStream;standbyAdapter=e2eeAdapter();
      if(peer!==original||!standbyOffer||standbyPeer===peer||
         standbyPeer.getSenders().some(sender=>sender.track))
        throw Error("standby preflight changed active capture or sent media");
      return true;
    },
    standbyPromotionCount(){return standbyPromotions;},
    switchRelay(){
      fragment=ufrag();relay++;
      if(isolateHttps)rtpGate=new Promise(resolve=>releaseRtp=resolve);
    },
    allowRtpRecovery(){
      releaseRtp?.();
      rtpGate=releaseRtp=null;
    },

    notify(){
      // Some engines report failed immediately, others need the same
      // network-change hint as the application receives from the browser.
      if(!restarting&&fragment===ufrag())scheduleWebRtcRetry(true,standbyMode&&Boolean(peer?.__ucrTunnelHold));
    },
    async stats(cursor=null){
      if(cursor!==null&&(!Number.isSafeInteger(cursor)||cursor<0||cursor>collected))throw Error("handover sample history lost");
      // A poll only reads from the one producer; it cannot start another
      // expensive getStats call, or consume an unretained fresh snapshot.
      const row=await sampler.read(r=>r.attempt===measureAttempt&&(cursor===null||r.cursor>cursor));
      if(cursor===null)return row;
      const first=collected-samples.length;
      if(cursor<first||row.cursor>collected||cursor>row.cursor)throw Error("handover sample history lost");
      return {...row,samples:samples.slice(cursor-first,row.cursor-first)};
    },
    async collect({startedAt,scheduledAt}){
      if(peer!==original&&standbyMode&&side===0&&relay===1&&peer===standbyPeer&&
         startWebRtc.offerId===standbyOffer&&localStream===standbyCapture&&e2eeAdapter()===standbyAdapter&&
         original.connectionState==="closed"&&standbyPromotions===0){
        const retired=original.__ucrReadNativeRtpProgress?.();
        if(!retired)throw Error("retired physical peer progress missing");
        acceptedAudioOffset+=retired.openedAudio;acceptedCameraOffset+=retired.openedCamera;
        standbyPromotions++;original=peer;
      }
      if(!peer||peer!==original)throw Error("peer was rebuilt "+JSON.stringify({
        side,relay,attempt:measureAttempt,recoveryReason,restartResult,lastTransport
      }));
      const attempt=measureAttempt,samplePeer=peer;
      const stats=await samplePeer.getStats();
      const statsMs=performance.now()-startedAt;
      if(attempt!==measureAttempt||samplePeer!==peer)return null;
      const transport=ucrSelectedIceTransport(stats);
      const pair=stats.get(transport?.selectedCandidatePairId),local=stats.get(pair?.localCandidateId);
      const reports=[...stats.values()];
      lastTransport={ice:original.iceConnectionState,gathering:original.iceGatheringState,
        signaling:original.signalingState,dtls:transport?.dtlsState,pair:pair?.state,
        relayCount:reports.filter(r=>r.type==="local-candidate"&&r.candidateType==="relay").length,
        inbound:reports.some(r=>r.type==="inbound-rtp"&&r.packetsReceived>0),
        outbound:reports.some(r=>r.type==="outbound-rtp"&&r.packetsSent>0)};
      const rows=reports.filter(r=>r.type==="inbound-rtp");
      const audio=rows.find(r=>r.kind==="audio"),video=rows.find(r=>r.kind==="video");
      const audioCounterKey=audio ? JSON.stringify([standbyPromotions,audio.id,audio.ssrc]) : null;
      if(audioCounterKey!==this.audioCounterKey){
        this.audioCounterKey=audioCounterKey;
        this.audioCounterGeneration=(this.audioCounterGeneration??0)+1;
      }
      const report=reports.find(r=>r.type==="remote-inbound-rtp"&&r.kind==="audio");
      const outgoingAudio=reports.find(r=>r.type==="outbound-rtp"&&r.kind==="audio");
      const localCamera=localStream?.getVideoTracks()[0]??null;
      const {source:cameraSource,rtp:sendVideo}=localCameraReport(stats,localCamera);
      const current=peer.connectionState==="connected"&&e2eeChannel?.readyState==="open"&&e2eeAdapterReady&&
        ["connected","completed"].includes(peer.iceConnectionState)&&transport?.dtlsState==="connected"&&
        local?.candidateType==="relay"&&local.relayProtocol===expectedRelays[relay]&&
        local.usernameFragment===ufrag()&&verified===relay&&(!relay||fragment!==ufrag());
      if(counters.clearPrefixMismatch)throw Error("transform prefix mismatch");
      const authenticated=window.__ucrMediaStageMetrics;
      const accepted=samplePeer.__ucrReadNativeRtpProgress?.();
      if(!accepted)throw Error("current physical peer progress missing");
      const health=window.__ucrNativeRtpHealth;
      const key=JSON.stringify([standbyPromotions,pair?.id??transport?.selectedCandidatePairId??null]);
      if(key!==measureKey){measureKey=key;measurePath++;}
      // Failure-only export of the exact readiness components; no route IDs,
      // SDP, addresses, media content, or additional getStats calls.
      const recoveryGates={
        peerConnected:peer.connectionState==="connected",
        encryptedChannelReady:e2eeChannel?.readyState==="open"&&e2eeAdapterReady===true,
        iceReady:["connected","completed"].includes(peer.iceConnectionState),
        dtlsReady:transport?.dtlsState==="connected",
        selectedRelay:local?.candidateType==="relay"&&local.relayProtocol===expectedRelays[relay],
        currentFragment:local?.usernameFragment===ufrag()&&(!relay||fragment!==ufrag()),
        recoveryConfirmed:verified===relay,
        pairSucceeded:pair?.state==="succeeded",
        audioSinkRunning:!!ucrNativeRtpAudio?.srcObject&&ucrNativeOutputRunning(ucrNativeRtpAudio)
      };
      const row={ready:current&&pair.state==="succeeded",checking:current&&pair.state==="in-progress",
        recoveryGates,
        played:audio?.jitterBufferEmittedCount||0,energy:audio?.totalAudioEnergy||0,
        audioCounterGeneration:this.audioCounterGeneration??null,
        audioTotalSamples:audio?.totalSamplesReceived??null,audioConcealedSamples:audio?.concealedSamples??null,
        audioSilentSamples:audio?.silentConcealedSamples??null,
        decoded:video?.framesDecoded||0,painted:window.__ucrVideoCounters.rendered,
        audio:authenticated.audioAuthenticatedFrames,video:authenticated.videoAuthenticatedFrames,
        openedAudio:acceptedAudioOffset+accepted.openedAudio,openedVideo:acceptedCameraOffset+accepted.openedCamera,verified,uplinkRequests,answerRetries,
        checks:pair?.consentRequestsSent,answers:pair?.responsesReceived,pair:pair?.state,
        gathering:peer.iceGatheringState,signaling:peer.signalingState,
        relayCandidates:reports.filter(r=>r.type==="local-candidate"&&r.candidateType==="relay").length,
        restartPhase:restarting?.phase??null,recoveryRequests:health?.recovery?.requests??null,
        relayProtocol:local?.relayProtocol??null,ice:peer.iceConnectionState,bwe:pair?.availableOutgoingBitrate,mediaLoss:report?.fractionLost,
        rttMs:Math.round(1000*pair?.currentRoundTripTime),
        receipts:peer.__ucrReceipts?.last?.delta,flat:peer.__ucrReceipts?.last?.windows,
        receiptVersion:peer.__ucrReceipts?.version??null,
        receiptLane:peer.__ucrReceipts?.channel===e2eeAudioChannel&&e2eeAudioChannel?"audio":peer.__ucrReceipts?.channel?"legacy":null,
        receiptAgeMs:peer.__ucrReceipts?.last?Math.max(0,Date.now()-peer.__ucrReceipts.last.at):null,
        receiptNegotiation:{audioState:e2eeAudioChannel?.readyState??null,audioOrdered:e2eeAudioChannel?.ordered??null,
          hello:e2eeAudioSelected,audioBuffered:e2eeAudioChannel?.bufferedAmount??null,
          hints:peer.__ucrReceipts?.audioRequests??null,failures:peer.__ucrReceipts?.audioFailures??null},
        tier:health?.quality.target,cap:health?.quality.videoCapBps,basePicture:health?.quality.voiceFirstBasePicture,rr:health?.last?.audioReportFresh,
        wire:health?.voice.measuredWireBps,ptime:health?.voice.budgetPtime,
        pressure:health?.audio.outboundLossLevel,queue:health?.audio.queuePressure,playout:health?.audio.freshPlayout,
        recovering:!!restarting,repairAge:peer.__ucrRecoveredPath?Date.now()-peer.__ucrRecoveredPath.at:null};
      const sample={attempt,path:measurePath,t:performance.now(),played:row.played,camera:row.painted,cameraAt:window.__ucrVideoCounters?.lastRenderedPerfMs??null,
        energy:row.energy,openedAudio:row.openedAudio,audioGeneration:row.audioCounterGeneration,ready:row.ready||row.checking,
        sentAudioPackets:outgoingAudio?.packetsSent??null,
        continuousVoice:peer.__ucrContinuousVoice===true&&/usedtx=0(?:;|\r\n)/.test(peer.remoteDescription?.sdp??""),
        // Diagnose a freeze at the stage it occurs. Missing reporting stays null;
        // it must never be treated as evidence of zero progress.
        senderKey:sendVideo?.id??null,sourceKey:cameraSource?.id??null,receiverKey:video?JSON.stringify([video.id,video.ssrc]):null,
        captured:cameraSource?.frames??null,
        encoded:sendVideo?.framesEncoded??null,keyEncoded:sendVideo?.keyFramesEncoded??null,sent:sendVideo?.packetsSent??null,
        sendNack:sendVideo?.nackCount??null,sendPli:sendVideo?.pliCount??null,
        retransmitted:sendVideo?.retransmittedPacketsSent??null,
        received:video?.packetsReceived??null,lost:video?.packetsLost??null,
        recvNack:video?.nackCount??null,recvPli:video?.pliCount??null,
        openedVideo:row.openedVideo,keyDecoded:video?.keyFramesDecoded??null,decoded:video?.framesDecoded??null,
        jbEmitted:video?.jitterBufferEmittedCount??null,jbDelay:video?.jitterBufferDelay??null,
        jbTarget:video?.jitterBufferTargetDelay??null,procDelay:video?.totalProcessingDelay??null,
        decodeTime:video?.totalDecodeTime??null,framesDropped:video?.framesDropped??null,
        tier:row.tier??null,cap:row.cap??null,basePicture:row.basePicture??false,
        admission:{recovery:health?.last?.cameraRecovery??null,bwe:row.bwe??null,wire:row.wire??null,rr:row.rr??null,
          ptime:row.ptime??null,requestedPtime:health?.voice.ptime??null,audioCap:health?.quality.audioCapBps??null,
          audioLoss:health?.voice?.remoteLoss??null,videoLoss:health?.video?.remoteLoss??null,
          pressure:row.pressure??null,playout:row.playout??null,queue:row.queue??null,
          localLossPressure:health?.audio?.lossPressure??null,localLossHoldAgeMs:health?.audio?.lossHoldAgeMs??null,
          localLossUncertain:health?.audio?.lossUncertain??null,localReceiveInterval:health?.audio?.lossInterval??null,
          directionalCadence:health?.quality.directionalCadence??null,
          concealed:health?.neteq?.last?.concealedPct??null,concealedTotal:health?.neteq?.last?.concealedTotalPct??null,
          bufferMs:health?.neteq?.last?.jbMs??null,
          audioDiscarded:health?.neteq?.last?.discarded??null,neteqCurrent:health?.audio?.sampledNetEq??null,
          receiptFlow:peer.__ucrReceipts?.last?.flowing??null,
          intent:health?.last?.cameraIntent??null,pair:health?.last?.pair??null,
          cameraEnabled:localCamera?.enabled??null,cameraMuted:localCamera?.muted??null,
          rtpActive:sendVideo?.active??null,cameraAppliedCap:health?.quality.appliedCameraCapBps??null,
          cameraTargetFps:health?.quality.videoFps??null,cameraActualFps:sendVideo?.framesPerSecond??null}};
      sample.sampling={statsMs,collectMs:sample.t-startedAt,schedulerLateMs:Math.max(0,startedAt-scheduledAt)};
      // Every producer snapshot is kept. Do not remove a delayed interval;
      // the continuity gate rejects an unobserved one exactly as before.
      const previous=samples.at(-1);
      sample.cameraEvents=previous?(window.__ucrVideoCounters?.renderEvents??[])
        .filter(event=>event.seq>previous.camera && event.seq<=sample.camera):[];
      samples.push(sample);collected++;
      if(samples.length>800)samples.shift();
      return {...row,attempt,path:measurePath,t:sample.t,cursor:collected};
    },
    async diagnoseAudioOutputAfterFailure(){
      const owner=peer,sink=ucrNativeRtpAudio,binding=owner?.__ucrNativeAudioSink,track=binding?.track;
      if(!standbyMode)return {status:"not_standby"};
      if(!owner||!sink||!binding||!track)return {status:"binding_missing"};
      if(track.readyState!=="live")return {status:"track_not_live"};
      if(binding.audio!==sink||sink.srcObject!==binding.stream||
         binding.stream.getAudioTracks().length!==1||binding.stream.getAudioTracks()[0]!==track)
        return {status:"binding_changed"};
      const current=()=>peer===owner&&sessionActive&&mediaActive&&track.readyState==="live"&&
        sink.srcObject?.getAudioTracks()?.[0]===track;
      const {probeSyntheticAudioBinding}=await import("/__ucr_audio_output_probe.mjs");
      try{return await probeSyntheticAudioBinding({owner,track,audio:sink,current,rebind:()=>{
        if(!current()||!ucrBindNativeAudioOutputTrack(owner,track))return false;
        ucrPlayRemoteAudio(false);return true;
      }});}catch{return {status:"probe_exception"};}
    },
    async close(){
      clearInterval(timer);sampler?.stop();sessionActive=mediaActive=false;
      peer?.close();peer=null;
      for(const track of localStream.getTracks())track.stop();
      await window.ucrE2eeEndpoint.stop();
      if(ctx.state!=="closed")await ctx.close();
      bridge.free();state.free();
    }
  };
  return side?Array.from(state.key_package()):null;
}
