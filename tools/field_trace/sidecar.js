;(()=>{
  "use strict";
  // Generated test-only build. No fetch, storage, media samples, RTC stats
  // polling or raw identifiers. Event time is the monotonic browser clock.
  const manifest=__UCR_TRACE_MANIFEST__;
  const LIMIT=100000, rows=[];
  const files=new Set(Object.keys(manifest.files));
  // User marks are observations, not claims about the actual OS/network state.
  // Choose only an approved fixed label; never accept arbitrary text.
  const fixtureScenarios=new Set(["fixture-baseline","relay-retire","silent-uplink","silent-downlink","lost-sdp-reply","https-isolation","variable-network","https-down","https-up","quiet-source","relay-sequence-udp","relay-sequence-tcp","relay-sequence-tls","failure-observation"]);
  const fieldScenarios=Object.freeze({
    "wifi-to-mobile":"Wi-Fi → мобильная сеть","mobile-to-wifi":"Мобильная сеть → Wi-Fi",
    "wifi-change":"Смена Wi-Fi","vpn-enable":"ВКЛ VPN","vpn-disable":"ВЫКЛ VPN",
    "vpn-change":"Смена VPN/маршрута","bad-network":"Ухудшение сети","network-recovery":"Восстановление сети",
    "airplane-on":"Авиарежим ВКЛ","airplane-off":"Авиарежим ВЫКЛ","tunnel-enter":"Вход в тоннель",
    "tunnel-exit":"Выход из тоннеля","background":"Сворачивание","foreground":"Возврат в приложение",
    "screen-lock":"Блокировка экрана","screen-unlock":"Разблокировка экрана",
    "headset-change":"Смена гарнитуры","camera-toggle":"Переключение камеры",
    "microphone-toggle":"Переключение микрофона","device-load":"Нагрузка устройства",
    "audio-problem":"Проблема звука","video-problem":"Проблема видео"
  });
  const enumKeys={
    scenario:/^(fixture-baseline|relay-retire|silent-uplink|silent-downlink|lost-sdp-reply|https-isolation|variable-network|https-down|https-up|quiet-source|relay-sequence-udp|relay-sequence-tcp|relay-sequence-tls|failure-observation|wifi-to-mobile|mobile-to-wifi|wifi-change|vpn-enable|vpn-disable|vpn-change|bad-network|network-recovery|airplane-on|airplane-off|tunnel-enter|tunnel-exit|background|foreground|screen-lock|screen-unlock|headset-change|camera-toggle|microphone-toggle|device-load|audio-problem|video-problem)$/,
    stage:/^(before|after|verified)$/,
    markerOrigin:/^(fixture|operator)$/,
    ownerPhase:/^(none|active|speech|wire)$/,
    cameraEncoderStatus:/^(observed|unobserved|ambiguous|missing|inactive|unknown-active|invalid-counter|baseline-missing|source-changed|epoch-changed|route-unsettled|clock-gap|counter-rollback)$/,
    floorOwnerStatus:/^(absent|expired|changed|current|unobserved)$/,
    floorContextReject:/^(none|camera-owner|route-disconnected|pair-state|not-configured|camera-dirty|tunnel-hold|hidden|encoder-cpu|probe|small-picture)$/,
    floorAnchorReject:/^(none|owner-context|not-flowing|not-applied-floor|route-unverified|speech|wire|publisher|queue|scope)$/,
    floorRetireReason:/^(none|owner-context|scope|not-flowing|expired|resumed)$/,
    visualMode:/^(tcp-capacity-probe|tcp-capacity-unfit|constrained-return|constrained-continuity|constrained-unfit|conservative-fallback|mixed-boundary|startup-picture-hold|sparse-video|startup-receipt|measured-motion|retained-motion|moderate-receive|receive-only|earned|primed-unobserved|verified-tcp-return|proved-base|primed-repair|startup-adjustment|receive-boundary|wide-earned)$/,
    audioScopeStatus:/^(observed|unobserved|ambiguous|missing|inactive|unknown-active|invalid-counter|baseline-missing|source-changed|epoch-changed|route-unsettled|clock-gap|counter-rollback)$/,
    wireClassification:/^(inactive|composition-unobserved|unknown-budget|degraded-unfit|degraded-budgeted|continuity-candidate-unfit|continuity-candidate-budgeted)$/,
    wirePlanState:/^(requested|retained-parameters|deferred|retired|accepted-parameters|unapplied)$/,
    sourceProduction:/^(current|recent|unobserved|stalled|seal-stalled|encoder-stalled)$/,
    deliveryQuality:/^(clean|loss|unobserved)$/,
    cadenceBlock:/^(picture-mode|unknown-budget|no-encoded-progress|route|encoder-or-intent|speech-pressure|speech-playout|speech-report|video-report|unproven-picture)$/,
    speechPauseReason:/^(pause-owner|pause-context|local-window|speech-route|publisher-window|subscriber-window|pause-wire)$/,
    pairState:/^(frozen|waiting|in-progress|failed|succeeded)$/,
    iceState:/^(new|checking|connected|completed|disconnected|failed|closed)$/,
    dtlsState:/^(new|connecting|connected|closed|failed)$/,
    deliverySource:/^(publisher|motion|fast|fallback|missing)$/,
    phase:/^(idle|ice-restart|peer-rebuild|backoff|verify|pending|admitted|waiting_room|closed|connected|checking|failed|disconnected|completed|in-progress|succeeded|new|audio|video|transport-error|timeout|cancelled|headers-ok|http-denied|http-server-error|http-rejected)$/,
    reason:/^(tcp-capacity-probe|route-owner|camera-owner|decision-context|local-speech|remote-speech|motion-sample|wire-reserve|return-window|speech-recovery|speech-starved|hold|allow|drop|return|base-picture|tier|background|encoder-cpu|adaptive|none|transport-silence|unknown|no-extra|no-admission|base-veto|slide-mode|hold-verified-gap|hold-receive-interruption|hold-loss-boundary|hold-report-gap|hold-wire-dip|resume-floor|pocket-hidden-audio-only|thermal-throttling-guard|rural-slides|wire-budget|healthy|loss-protects-short-packets|report|readiness|clean-return|pressure|speech-or-budget|route|delivery|hold-constrained-continuity|return-constrained-floor|hold-verified-receipt-gap)$/,
    network:/^(wifi|cellular|ethernet|vpn|bluetooth|wimax|none|other|unknown)$/,
    relay:/^(udp|tcp|tls|relay|turn-reported|unknown|unverified|unverified-relay-traffic|host|srflx|prflx)$/,
    op:/^(heartbeat|start|restart|answer|close|roster|subscriptions)$/,
    state:/^(flowing|hidden|absent|not-subscribed|render-stalled|decode-stalled|sender-starved|remote-video-paused|source-unconfirmed|normal|warning|congested|advancing|flat|unknown|AUDIO_ONLY_LOCKED|AUDIO_ONLY_HOLD|BASE_24K|ADAPTIVE_HD|SLIDE_1FPS|TUNNEL_HOLD|RURAL_SLIDE_05FPS)$/,
  };
  enumKeys.veto=enumKeys.reason;
  const numbers=new Set(["bwe","rtt","tier","cap","fps","ptime","loss","videoLoss","concealment","buffer","audioGap","wire","sent","received","openedAudio","openedVideo","sealedAudio","sealedVideo","rendered","presented","observed","consentAge","status","deadline","budget","attempts","since","age","duration","sample","delta","audioRate","videoRate","ratio","queueMs","discarded","visibleGap","captureLevel","bweKbps","wireKbps","measuredWireBps","captureDelta","encodedDelta","sealedVideoDelta","sfuAudioDelta","sfuAudioStallMs","decodedFps","receivedKbps","videoSendDelayMs","routeBaselineRttMs","turn","configuredLossPct","configuredRttMs","localReceiveLoss","receiveLost","receiveReceived","receiveElapsed","localConcealedPct","deliveryRatio","deliveryAgeMs","severeTicks","cleanReports","waitElapsedMs","waitRemainingMs","constrainedPayload","constrainedFps","wireShare","opusCapBps","opusConfiguredBps","opusEncoderBps","opusTier","budgetPtime","audioPacketDelta","audioRetransmitDelta","audioRtpPayloadBytes","audioRtpRetransmitBytes","aggregateSealedAudioBytes","aggregatePlainAudioBytes","aggregateSealedAudioFrames","wirePayloadBps","wireFps","wireFramingBps","wireRepairBps","wireAvailableBps","wireHeadroomBps","voiceReserveBps","repairEstimateMs","remoteReportAgeMs","heldMergeRaw","heldMergeFraction","heldMergeAgeMs","downlinkAgeMs","downlinkFraction","sampleElapsedMs","adapterOpenedDelta","receivePacketDelta","neteqSamplesDelta","neteqEmittedDelta","neteqConcealedDelta","speechPauseAgeMs","downlinkExpected","downlinkLost","downlinkReceivedAgeMs","ownerAgeMs","provedFps","targetTier","priorAppliedFps","chosenFps","roomFps","returnCadence","sourceObservedFps","primedRepairFps","primedLimit","primedPriorAppliedFps","primedRetentionCeiling","publishedSenders","publisherSent","publisherReceived","partialSent","partialReceived","fastSent","fastReceived","voiceFirstReports","voiceFirstElapsedMs","voiceFirstReportAgeMs","lastOutboundSevereAgeMs","remoteLoss","cameraEncoderFps"]);
  const bools=new Set(["hidden","freshPlayout","routeAlive","pairChanged","ownLegAlive","unhealthy","authenticatedMissing","wanted","fired","cameraIntent","localHealthy","wireFits","active","enabled","suspended","transient","ready","inProgress","measured","continuousVoice","held","paused","audioReportFresh","videoReportFresh","cameraMuted","encodingActive","sampledNetEq","routeAdvanced","affected","remoteHealthy","receiveExact","queuePressure","lossPressure","lossUncertain","remoteFresh","remoteEcho","activeConsentHold","routeTransportOk","physicalConnected","pairOk","repairMatches","consentAdvanced","constrainedHold","constrainedReturn","pausedWireReady","retainedRepairInterval","localRoundingWithMotion","verifiedReceiptGap","missingPublisher","noCurrentPartialDeficit","heldMergePresent","heldMergeBorrowed","downlinkPresent","downlinkRecoveryPresent","baselinePresent","receiverKnown","priorReceiverKnown","sameReceiver","reportAdvanced","comparable","counterRollback","outputCounterAvailable","adapterReady","earlyBaseline","boundaryEligible","boundaryFreshClean","boundaryUsed","measuredBoundaryCredit","boundaryLocalCredit","measuredLocalSuccessor","speechPauseOwned","speechPauseReady","speechPauseReturn","recoveryPlayoutPresent","recoveryPlayoutPostPause","publisherPostPause","subscriberPostPause","downlinkIntervalPresent","downlinkIntervalMatches","downlinkWithinWindows","speechOwnerContext","ownerAnchor","enteringAudioOnly","pausedSpeechCamera","cameraSettled","receiptCurrent","independentHigh","retainedHigh","measuredMotion","privateMode","privacyBlocked","trafficAdvancing","gatherComplete","verifiedRouteSeen","failedNegotiatedRoute","sourceEncodedAdvanced","sourceSealedAdvanced","deliveryReportFresh","primedRepairRetained","captureAudio","captureVideo","audioOnlyFallback","candidateSelected","reportSelected","candidateIdentityKnown","multipleEncoderCandidates","candidateActiveKnown","candidateInactive","candidateMidKnown","cameraMidKnown","candidateCameraMidMatches","reportOutboundKnown","reportOutboundActiveKnown","reportOutboundInactive","reportOutboundMidKnown","reportCameraMidMatches","singleEncoding","readbackCapMatches","readbackFpsKnown","primedRepair","startupAdjustmentCadence","primedOwnerGate","primedPathGate","primedSpeechGate","primedReceiveGate","primedReportGate","primedVideoGate","primedEncoderGate","primedPictureGate","primedDeliveryGate","primedRepairLossRange","primedLegacyFastLossless","primedLegacyPublisherLossless","startupAdjustmentHold","startupAdjustmentVideoGate","startupAdjustmentRouteGate","startupAdjustmentSpeechGate","startupAdjustmentPublisherGate","currentEncoderCounter","priorEncoderCounter","encoderIdentityKnown","priorEncoderIdentityKnown","encoderIdentityMatches","encoderEpochMatches","encoderEpochCurrent","encoderActivationMatches","encoderActivationCurrent","pairUnchanged","decisionGapFree","pairSettled","priorPairSettled","dtlsConnected","priorDtlsConnected","counterWindowValid","encodedDeltaValid","sealedDeltaValid","encoderComparable","primedCurrentDelivery","publisherSelected","publisherEligible","publisherSizeValid","publisherAlmostComplete","publisherPostPrime","fastPostPrime","fastCountsValid","partialPresent","partialFresh","partialLossless","partialSizeValid","partialAfterPublisherStart","partialAtAfterPublisher","partialSpanValid","voiceFirstCandidate","accumulateVoiceProof","cappedSpeechProof","overlapRetired","keepReturnProof","freshHeldClean","heldSubSevere","provedEcho","reportCountEligible","echoOnly","resumeBase","repairProofNeeded","currentRepairProof","historicSevere","boundedEchoReturn","calmRepairEcho","voiceFirstPicture","cameraEncoderComparable","cameraEncoderAdvanced","opusCapStable","audioActiveKnown"]);
  const eventReasons=[[/^Join requested$/,"join"],[/^Leave requested$/,"leave"],[/^Network suspension/,"network-suspension"],[/^Re-probing admission/,"authorization-probe"],[/^HTTPS heartbeat interrupted/,"authorization-retry"],[/^Heartbeat still failing/,"authorization-unavailable"],[/^Local media restore failed/,"local-media-restore-failed"],[/^Network interface changed/,"interface-change"],[/^Browser network offline/,"offline"],[/^Browser network online/,"online"],[/^Event loop paused/,"loop-pause"],[/^ICE restart verified/,"ice-verified"],[/^ICE restart: own leg up/,"remote-silent-own-leg-kept"],[/^ICE restart media verification timed out/,"ice-verification-timeout"],[/^ICE server error/,"ice-server-error"],[/^Selected path/,"selected-path"],[/^RTP uplink stalled/,"uplink-stalled"],[/^RTP path stalled/,"path-stalled"],[/^RTP path degraded/,"path-degraded"],[/^RTP audio receive stalled/,"audio-receive-stalled"],[/^RTP audio receive resumed/,"audio-receive-resumed"],[/^RTP receive stalled/,"receive-stalled"],[/^RTP receive resumed/,"receive-resumed"],[/^Receive stall with live own path/,"remote-silent"],[/^Native RTP quality tier/,"video-tier"],[/^Voice packets/,"voice-packetization"],[/^Remote video state/,"remote-video-state"],[/^WebRTC server offer received/,"offer-received"],[/^WebRTC local answer ready/,"answer-ready"],[/^WebRTC ICE connected/,"ice-connected"],[/^Endpoint E2EE transport active/,"e2ee-active"],[/^First authenticated video rendered/,"first-frame"],[/^MLS admission ready/,"mls-admitted"],[/^Call state/,"call-state"],[/^Automatic media retirement/,"media-retired"]];
  numbers.add('routeBoundaryAgeMs');
  numbers.add('partialAgeMs');
  numbers.add('partialStartAgeMs');
  numbers.add('publisherAgeMs');
  numbers.add('publisherStartAgeMs');
  numbers.add('receiptVersion');
  bools.add('routeMatches');
  bools.add('routeBoundaryKnown');
  bools.add('deliveryMeasured');
  bools.add('transitionGap');
  bools.add('overlapExists');
  bools.add('overlapAll');
  bools.add('partialBounded');
  bools.add('partialPostRoute');
  bools.add('publisherPresent');
  bools.add('publisherFresh');
  bools.add('publisherOverlap');
  bools.add('motionPresent');
  bools.add('motionFresh');
  bools.add('motionOverlap');
  bools.add('fastPresent');
  bools.add('fastFresh');
  bools.add('fastOverlap');
  bools.add('fallbackPresent');
  bools.add('fallbackFresh');
  bools.add('fallbackOverlap');
  bools.add('gapFlowing');
  bools.add('gapBase');
  bools.add('gapMotionVeto');
  bools.add('gapReceiptScopeKnown');
  bools.add('gapPairSucceeded');
  bools.add('gapHandover');
  bools.add('gapUnused');
  bools.add('gapPriorTransition');
  bools.add('gapRepairWindow');
  bools.add('gapDecisionWindow');
  bools.add('gapAudioSame');
  bools.add('gapVideoSame');
  bools.add('gapConfigured');
  bools.add('gapNoDiscard');
  let enabled=false,full=false,origin=0,wallStart=0,seq=0,timer=null,lastTick=0,uiStatus=null;
  const clock=()=>Math.round(performance.now()*1000)/1000;
  function clean(values){const out={};if(!values)return out;for(const [k,v] of Object.entries(values)){
    if(k==="receiptVersion"&&v!==null&&(!Number.isInteger(v)||v<0||v>8))continue;
    if(numbers.has(k)&&typeof v==="number"&&Number.isFinite(v)&&Math.abs(v)<=Number.MAX_SAFE_INTEGER)out[k]=Math.round(v*1000)/1000;
    else if(bools.has(k)&&typeof v==="boolean")out[k]=v;
    else if(enumKeys[k]&&typeof v==="string"&&enumKeys[k].test(v))out[k]=v;
    else if(v===null&&(numbers.has(k)||bools.has(k)||enumKeys[k]))out[k]=null;
  }return out;}
  function sourceFromStack(stack){
    // Never preserve stack text, URLs, query strings, exception messages or
    // raw function names. Only known original repository files and numbers.
    for(const line of String(stack||"").split("\n")){
      const m=/(?:\/|\\|\b)([\w-]+\.js)(?:\?[^:\s)]*)?:(\d+):(\d+)/.exec(line);
      if(!m||!files.has(m[1]))continue;
      const number=Number(m[2]),column=Number(m[3]);
      if(number<1||number>manifest.files[m[1]].lines||column<1)continue;
      if(m[1]==="media_diagnostics.js"&&number===manifest.sites.diagnostic.line)continue;
      return {file:m[1],line:number,column};
    }return null;
  }
  let cameraSnapshots=new WeakMap(),audioSnapshots=new WeakMap(),traceEpoch=0;
  function stop(){enabled=false;cameraSnapshots=new WeakMap();audioSnapshots=new WeakMap();if(timer!==null){clearInterval(timer);timer=null;}if(uiStatus)uiStatus.textContent=full?"Трасса заполнена. Сохраните JSON.":"Трассировка остановлена.";}
  // A native frame event carries exactly the enum/boolean appropriate to
  // its source boundary; it must never accept general diagnostic fields.
  const nativeFrameFields={nativeCameraSealed:['frameType'],nativeCameraOpened:['frameType','signedKeyframe'],nativeCameraEnqueued:['frameType','frameDirection']};
  function nativeFrameValues(kind,values){
    const expected=nativeFrameFields[kind];
    if(!expected||!values||Object.keys(values).length!==expected.length||
      !expected.every(key=>Object.hasOwn(values,key))||!['key','delta','unknown'].includes(values.frameType))return null;
    if(kind==='nativeCameraOpened'&&typeof values.signedKeyframe!=='boolean')return null;
    if(kind==='nativeCameraEnqueued'&&!['send','receive'].includes(values.frameDirection))return null;
    return Object.fromEntries(expected.map(key=>[key,values[key]]));
  }
  function record(kind,site,values){
    if(!enabled)return;
    if(rows.length>=LIMIT){full=true;stop();return;}
    const source=typeof site==="string"?manifest.sites[site]:site;
    const native=Object.hasOwn(nativeFrameFields,kind);
    const safe=native?nativeFrameValues(kind,values):clean(values);
    if(native&&(!safe||source?.file!=='sdk/typescript/src/native_rtp_e2ee.ts'))return;
    rows.push({n:++seq,ms:Math.max(0,clock()-origin),event:kind,source:source?{file:source.file,line:source.line,column:source.column,function:source.function??null}:null,...safe});
  }
  function mark(scenario,stage,turn=null,configuredLossPct=null,configuredRttMs=null,affected=null){
    if(!enabled)return false;
    const fixture=fixtureScenarios.has(scenario), operator=Object.hasOwn(fieldScenarios,scenario);
    if(!(fixture||operator)||!["before","after","verified"].includes(stage)||scenario==="failure-observation"&&stage==="verified")return false;
    if(operator){
      if(stage==="verified"||turn!==null||configuredLossPct!==null||configuredRttMs!==null||affected!==null)return false;
    }else if(!Number.isInteger(turn)||turn<0||turn>1000||![0,1,3,5].includes(configuredLossPct)||
      !Number.isInteger(configuredRttMs)||configuredRttMs<0||configuredRttMs>400||typeof affected!=="boolean")return false;
    record("scenario-marker",null,{scenario,stage,markerOrigin:fixture?"fixture":"operator",turn,configuredLossPct,configuredRttMs,affected});
    return true;
  }
  // Private diagnostic snapshot only: never attach an identity or counter to
  // production health/cur, and never expose accepted-output/admission proof.
  function cameraScope(pc){
    if(!enabled)return null;
    try{
      const senders=pc.getSenders().filter(s=>!s.__ucrScreen&&s.track?.kind==="video"&&
        s.track.enabled&&!s.track.muted&&s.track.readyState==="live");
      if(senders.length!==1)return null;
      const sender=senders[0],track=sender.track,all=pc.getTransceivers();
      const matches=all.filter(t=>t.sender===sender);
      if(matches.length!==1)return null;
      const t=matches[0],mid=t.mid;
      if(t.stopped||t.receiver?.track?.kind!=="video"||typeof mid!=="string"||mid===""||
         mid===pc.__ucrScreenMid||all.filter(x=>x.mid===mid).length!==1)return null;
      return {sender,track,mid,traceEpoch};
    }catch{return null;}
  }
  function sameCameraScope(a,b){
    return !!a&&!!b&&a.sender===b.sender&&a.track===b.track&&a.mid===b.mid&&a.traceEpoch===b.traceEpoch;
  }
  function cameraSample(pc,scope,epoch,activation){
    return sameCameraScope(scope,cameraScope(pc))&&Number.isSafeInteger(epoch)&&epoch>=0&&
      Number.isSafeInteger(activation)&&activation>=0?{scope,epoch,activation}:null;
  }
  function observeCameraEncoder(stats,cur,camera){
    if(!enabled||!camera||camera.scope.traceEpoch!==traceEpoch)return;
    let count=0,row=null,unknownMid=false;
    stats.forEach(r=>{
      if(r.type!=="outbound-rtp"||r.kind!=="video")return;
      if(typeof r.mid!=="string"||r.mid==="")unknownMid=true;
      else if(r.mid===camera.scope.mid){count++;row=r;}
    });
    const status=unknownMid||count>1?"ambiguous":count!==1?"missing":row.active!==true?
      row.active===false?"inactive":"unknown-active":
      typeof row.id!=="string"||row.id===""||!Number.isInteger(row.ssrc)||row.ssrc<0||row.ssrc>0xffffffff||
      !Number.isSafeInteger(row.framesEncoded)||row.framesEncoded<0||!Number.isFinite(row.timestamp)?"invalid-counter":"observed";
    cameraSnapshots.set(cur,status==="observed"?{status,...camera,id:row.id,ssrc:row.ssrc,frames:row.framesEncoded,timestamp:row.timestamp}:{status});
  }
  function cameraEncoderInterval(prev,cur,pc,{epoch,activation,pairChanged,decisionGap}){
    const unproved=cameraEncoderStatus=>({cameraEncoderStatus,cameraEncoderComparable:false,cameraEncoderAdvanced:null,cameraEncoderFps:null});
    if(!enabled)return unproved("unobserved");
    const current=cameraSnapshots.get(cur),prior=cameraSnapshots.get(prev);
    if(current?.status!=="observed")return unproved(current?.status??"unobserved");
    if(prior?.status!=="observed")return unproved("baseline-missing");
    if(!sameCameraScope(current.scope,prior.scope)||!sameCameraScope(current.scope,cameraScope(pc))||
       current.id!==prior.id||current.ssrc!==prior.ssrc)return unproved("source-changed");
    if(current.epoch!==prior.epoch||current.epoch!==epoch||cur.visualEpoch!==epoch||prev.visualEpoch!==epoch||
       current.activation!==prior.activation||current.activation!==activation||
       cur.visualActivation!==activation||prev.visualActivation!==activation)return unproved("epoch-changed");
    if(pairChanged||decisionGap||cur.pair!=="succeeded"||prev.pair!=="succeeded"||
       cur.dtls!=="connected"||prev.dtls!=="connected")return unproved("route-unsettled");
    const elapsed=cur.at-prev.at,counterElapsed=current.timestamp-prior.timestamp,delta=current.frames-prior.frames;
    if(!Number.isFinite(elapsed)||elapsed<700||elapsed>1500||
       !Number.isFinite(counterElapsed)||counterElapsed<700||counterElapsed>1500)return unproved("clock-gap");
    if(!Number.isSafeInteger(delta)||delta<0)return unproved("counter-rollback");
    return {cameraEncoderStatus:"observed",cameraEncoderComparable:true,cameraEncoderAdvanced:delta>0,cameraEncoderFps:Math.floor(1000*delta/counterElapsed)};
  }
  // Stats and readback are scoped to one current local audio transceiver.
  // Existing global SDK counters remain explicitly aggregate (pre-enqueue):
  // they cannot be claimed as bytes accepted by this sender or sent on RTP.
  function audioScope(pc){
    if(!enabled)return null;
    try{
      const senders=pc.getSenders().filter(s=>s.track?.kind==="audio"&&s.track.enabled&&s.track.readyState==="live");
      if(senders.length!==1)return null;
      const sender=senders[0],track=sender.track,all=pc.getTransceivers(),matches=all.filter(t=>t.sender===sender);
      if(matches.length!==1)return null;
      const t=matches[0],mid=t.mid,enc=sender.getParameters().encodings;
      if(t.stopped||t.receiver?.track?.kind!=="audio"||typeof mid!=="string"||mid===""||
         all.filter(x=>x.mid===mid).length!==1||enc?.length!==1||enc[0].active===false)return null;
      return {sender,track,mid,traceEpoch,cap:Number.isFinite(enc[0].maxBitrate)?enc[0].maxBitrate:null};
    }catch{return null;}
  }
  function sameAudioScope(a,b){return !!a&&!!b&&a.sender===b.sender&&a.track===b.track&&a.mid===b.mid&&a.traceEpoch===b.traceEpoch;}
  const counter=v=>Number.isSafeInteger(v)&&v>=0?v:null;
  function observeAudio(stats,cur,pc,scope,epoch,activation){
    const live=audioScope(pc);
    if(!enabled||!sameAudioScope(scope,live)||!Number.isSafeInteger(epoch)||!Number.isSafeInteger(activation))return;
    let count=0,row=null,unknownMid=false;
    stats.forEach(r=>{
      if(r.type!=="outbound-rtp"||r.kind!=="audio")return;
      if(typeof r.mid!=="string"||r.mid==="")unknownMid=true;
      else if(r.mid===scope.mid){count++;row=r;}
    });
    const status=unknownMid||count>1?"ambiguous":count!==1?"missing":row.active===false?"inactive":
      typeof row.id!=="string"||row.id===""||!Number.isInteger(row.ssrc)||row.ssrc<0||row.ssrc>0xffffffff||counter(row.packetsSent)===null||
      counter(row.bytesSent)===null||!Number.isFinite(row.timestamp)?"invalid-counter":"observed";
    const sdk=window.__ucrNativeRtpE2ee;
    audioSnapshots.set(cur,{status,scope,epoch,activation,capStable:scope.cap===live.cap,...(status==="observed"?{
      id:row.id,ssrc:row.ssrc,timestamp:row.timestamp,packets:row.packetsSent,bytes:row.bytesSent,
      repairPackets:counter(row.retransmittedPacketsSent),repairBytes:counter(row.retransmittedBytesSent),
      encoder:Number.isFinite(row.targetBitrate)?row.targetBitrate:null,activeKnown:typeof row.active==="boolean"
    }:{}),sdk,plain:counter(sdk?.plainAudioBytes),sealed:counter(sdk?.sealedAudioBytes),frames:counter(sdk?.sealedAudio)});
  }
  function audioWireInterval(prev,cur,pc,{epoch,activation,pairChanged,configured,tier,ptime,budgetPtime}){
    const unproved=audioScopeStatus=>({audioScopeStatus,opusConfiguredBps:configured,opusTier:tier,ptime,budgetPtime});
    if(!enabled)return unproved("unobserved");
    const a=audioSnapshots.get(prev),b=audioSnapshots.get(cur),live=audioScope(pc);
    if(b?.status!=="observed")return unproved(b?.status??"unobserved");
    const exact=sameAudioScope(b.scope,live);
    const result={...unproved("observed"),opusCapBps:exact?live.cap:null,opusEncoderBps:exact?b.encoder:null,audioActiveKnown:b.activeKnown};
    if(a?.status!=="observed")return {...result,audioScopeStatus:"baseline-missing"};
    if(!sameAudioScope(a.scope,b.scope)||!sameAudioScope(b.scope,live)||a.id!==b.id||a.ssrc!==b.ssrc)
      return {...result,opusCapBps:null,opusEncoderBps:null,audioScopeStatus:"source-changed"};
    if(a.epoch!==b.epoch||b.epoch!==epoch||cur.visualEpoch!==epoch||prev.visualEpoch!==epoch||
       a.activation!==b.activation||b.activation!==activation||cur.visualActivation!==activation||prev.visualActivation!==activation)
      return {...result,audioScopeStatus:"epoch-changed"};
    if(pairChanged||cur.pair!=="succeeded"||prev.pair!=="succeeded"||cur.dtls!=="connected"||prev.dtls!=="connected")
      return {...result,audioScopeStatus:"route-unsettled"};
    const elapsed=cur.at-prev.at,statsElapsed=b.timestamp-a.timestamp;
    if(!Number.isFinite(elapsed)||elapsed<700||elapsed>1500||!Number.isFinite(statsElapsed)||statsElapsed<700||statsElapsed>1500)
      return {...result,audioScopeStatus:"clock-gap"};
    const delta=(x,y)=>x===null||y===null||!Number.isSafeInteger(y-x)||y<x?null:y-x;
    const packets=delta(a.packets,b.packets),bytes=delta(a.bytes,b.bytes);
    if(packets===null||bytes===null)return {...result,audioScopeStatus:"counter-rollback"};
    const repair=delta(a.repairPackets,b.repairPackets),repairBytes=delta(a.repairBytes,b.repairBytes);
    return {...result,opusCapStable:a.capStable&&b.capStable&&a.scope.cap!==null&&a.scope.cap===b.scope.cap&&b.scope.cap===live.cap,audioPacketDelta:packets,audioRtpPayloadBytes:bytes,
      audioRetransmitDelta:repair!==null&&repair<=packets?repair:null,
      audioRtpRetransmitBytes:repairBytes!==null&&repairBytes<=bytes?repairBytes:null,
      aggregateSealedAudioBytes:a.sdk&&a.sdk===b.sdk?delta(a.sealed,b.sealed):null,
      aggregatePlainAudioBytes:a.sdk&&a.sdk===b.sdk?delta(a.plain,b.plain):null,
      aggregateSealedAudioFrames:a.sdk&&a.sdk===b.sdk?delta(a.frames,b.frames):null};
  }
  function point(site,values){if(enabled&&Object.hasOwn(manifest.sites,site))record(site,site,values);}
  function diagnostic(event,category){if(!enabled)return;
    const reason=typeof event==="string"?(eventReasons.find(([p])=>p.test(event))?.[1]??"diagnostic-other"):"diagnostic-other";
    const source=sourceFromStack(new Error().stack)||manifest.sites.diagnostic;
    record(reason,source,{});
  }
  function sample(h){if(!enabled||!h)return;
    const q=h.quality??{},a=h.audio??{},last=h.last??{},p=h.path??{},n=h.neteq?.last??{},arb=q.cameraArbiter??{};
    record("rtp-sample","rtpSample",{sample:h.samples,bweKbps:last.bweKbps,rtt:last.rttMs,tier:q.target,cap:q.appliedCameraCapBps,fps:q.videoFps,ptime:h.voice?.ptime,loss:h.voice?.remoteLoss,videoLoss:h.video?.remoteLoss,concealment:a.freshPlayout?n.concealedPct:null,buffer:a.freshPlayout?n.jbMs:null,audioGap:a.gapMs,wireKbps:h.voice?.wireKbps,measuredWireBps:h.voice?.measuredWireBps,network:p.networkType,relay:p.relayProtocol,openedAudio:last.openedAudioDelta,openedVideo:last.openedVideoDelta,sent:a.outPackets,received:a.inPackets,consentAge:last.consentAgeMs,freshPlayout:a.freshPlayout,routeAlive:arb.signals?.routeAlive,cameraIntent:last.cameraIntent,reason:arb.baseVeto??arb.reason,state:h.recovery?.videoState,hidden:document.hidden,phase:last.pair,captureDelta:last.sourceVideoDelta,encodedDelta:last.encodedVideoDelta,sealedVideoDelta:last.sealedVideoDelta,sfuAudioDelta:last.sfuAudioDelta,sfuAudioStallMs:last.sfuAudioStallMs,decodedFps:h.video?.decodedFps,receivedKbps:h.video?.receivedKbps,videoSendDelayMs:q.videoSendDelayMs,routeBaselineRttMs:q.routeBaselineRttMs,audioReportFresh:last.audioReportFresh,videoReportFresh:last.videoReportFresh,cameraMuted:last.cameraSourceMuted,encodingActive:last.videoEncodingActive,sampledNetEq:a.sampledNetEq,routeAdvanced:window.__ucrIceSnapshot?.routeTrafficAdvancing});
  }
  function cached(){if(!enabled)return;const now=clock(),delta=now-lastTick;lastTick=now;const m=window.__ucrNativeRtpE2ee??{},v=window.__ucrVideoCounters??{},h=window.__ucrNativeRtpHealth;
    // These are cached counters, not a new network observation. The explicit
    // timer delta exposes background freeze; never fabricate the missing ticks.
    record("cached-counters","rtpSample",{delta,openedAudio:m.openedAudio,openedVideo:m.openedVideo,sealedAudio:m.sealedAudio,sealedVideo:m.sealedVideo,rendered:v.rendered,hidden:document.hidden,sample:h?.samples});
  }
  function start(){if(enabled)return;traceEpoch++;cameraSnapshots=new WeakMap();audioSnapshots=new WeakMap();rows.length=0;seq=0;full=false;origin=lastTick=clock();wallStart=Date.now();enabled=true;record("trace-start",null,{});timer=setInterval(cached,100);if(uiStatus)uiStatus.textContent="Трасса включена только для этого теста.";}
  function exportTrace(){return {schema:"ucr-test-sidecar-v1",clock:"monotonic-ms",wallStartUnixMs:wallStart,originalSources:manifest.files,sites:manifest.sites,sourceSha:manifest.sourceSha,limit:LIMIT,full,active:enabled,rows:rows.slice()};}
  function save(){const link=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(exportTrace())],{type:"application/json"}));link.href=url;link.download="ucr-field-trace.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);}
  globalThis.__ucrFieldTrace=Object.freeze({point,diagnostic,sample,mark,start,stop,exportTrace,cameraScope,cameraSample,observeCameraEncoder,cameraEncoderInterval,audioScope,observeAudio,audioWireInterval});
  const panel=document.getElementById("ucr-diagnostics");if(panel){const b=(title,fn)=>{const el=document.createElement("button");el.type="button";el.className="secondary";el.textContent=title;el.addEventListener("click",fn);panel.append(el);};uiStatus=document.createElement("p");uiStatus.textContent="ТЕСТОВАЯ СБОРКА: трасса выключена.";panel.append(uiStatus);b("Начать подробную трассу",start);b("Остановить трассу",stop);b("Сохранить подробную трассу",save);
    const select=document.createElement("select");select.setAttribute("aria-label","Тестовое событие");
    for(const [key,title] of Object.entries(fieldScenarios)){const option=document.createElement("option");option.value=key;option.textContent=title;select.append(option);}
    panel.append(select);
    b("Метка: перед действием",()=>{if(mark(select.value,"before")&&uiStatus)uiStatus.textContent="Метка перед действием сохранена.";});
    b("Метка: после действия",()=>{if(mark(select.value,"after")&&uiStatus)uiStatus.textContent="Метка после действия сохранена.";});
  }
})();
