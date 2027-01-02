// Port of #470 browser overlay; actual owner anchors on bfc78, no static edits.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,realpathSync,existsSync,mkdtempSync,renameSync,rmSync} from 'node:fs';
import {resolve,dirname,join} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
const here=dirname(fileURLToPath(import.meta.url));
if(!process.argv[2]||!process.argv[3])throw Error('require source and separate output');
const input=realpathSync(process.argv[2]),output=resolve(process.argv[3]);
if(output===input||output.startsWith(input+'/'))throw Error('output must be separate');
mkdirSync(output,{recursive:true});
if(realpathSync(output)!==output||output===input||output.startsWith(input+'/'))throw Error('output path not isolated');
const sourceNames=['client.html','client.js','peer_stats_reader.js','rtp_stats_scope.js','transport_leg_owner.js','standby_transport.js','audio_playout_observer.js','webrtc_session.js','media_diagnostics.js','media_arbiter.js','media_applier.js','video_controller.js','recovery_controller.js'];
const git=(...args)=>execFileSync('git',['-C',input,...args],{encoding:'utf8'}).trim();
const sourceSha=git('rev-parse','HEAD');
if(!/^[a-f0-9]{40}$/.test(sourceSha)||process.env.UCR_FIELD_TRACE_SOURCE_SHA&&process.env.UCR_FIELD_TRACE_SOURCE_SHA!==sourceSha)throw Error('exact source identity required');
git('ls-files','--error-unmatch','--',...sourceNames);
git('diff','--quiet','HEAD','--',...sourceNames);
const sha=s=>createHash('sha256').update(s).digest('hex');
const root=git('rev-parse','--show-toplevel');
const base=Object.fromEntries(sourceNames.map(f=>{
  const file=join(input,f);
  const relative=file.slice(root.length+1);
  if(realpathSync(file)!==file||git('hash-object','--no-filters',file)!==git('rev-parse','HEAD:'+relative))throw Error('tracked source bytes changed: '+f);
  return [f,readFileSync(file,'utf8')];
}));
function writeOverlay(file,content){
  const dest=join(output,file);
  if(existsSync(dest)&&realpathSync(dest)!==dest)throw Error('overlay output symlink rejected');
  const temp=mkdtempSync(join(output,'.trace-'));
  try{const staging=join(temp,'asset');writeFileSync(staging,content,{flag:'wx',mode:0o600});renameSync(staging,dest);}
  finally{rmSync(temp,{recursive:true,force:true});}
}
const files=Object.fromEntries(Object.entries(base).map(([f,s])=>[f,{sha256:sha(s),lines:s.split('\n').length}]));
const sites={},edits={};
let nativeBundleSha256=null;
if(process.env.UCR_FIELD_TRACE_NATIVE_ESBUILD){
  const temp=mkdtempSync(join(tmpdir(),'ucr-native-overlay-'));
  try{
    const artifact=join(temp,'bundle');
    execFileSync(process.execPath,[join(here,'build_native_sdk.mjs'),artifact,process.env.UCR_FIELD_TRACE_NATIVE_ESBUILD],{stdio:'inherit'});
    const native=JSON.parse(readFileSync(join(artifact,'manifest.json'),'utf8'));
    const bytes=readFileSync(join(artifact,'reference_browser_media_installer.js'));
    if(native.sourceSha!==sourceSha||native.bundleSha256!==sha(bytes)||native.esbuildVersion!=='0.25.5')throw Error('native SDK source identity mismatch');
    Object.assign(files,native.files);Object.assign(sites,native.sites);
    nativeBundleSha256=native.bundleSha256;
    writeOverlay('reference_browser_media_installer.js',bytes);
  }finally{rmSync(temp,{recursive:true,force:true});}
}
writeOverlay('native-sdk.sha256',nativeBundleSha256??'none');
writeOverlay('source.sha',sourceSha);
function p(file,name,fn,anchor,values='{}'){
  const s=base[file],i=s.indexOf(anchor);
  if(i<0||s.indexOf(anchor,i+anchor.length)>=0)throw Error(`missing/ambiguous trace anchor ${name} in ${file}`);
  const pos=i+anchor.length;
  sites[name]={file,line:s.slice(0,i).split('\n').length,column:i-s.lastIndexOf('\n',i-1),function:fn,anchorSha256:sha(anchor)};
  (edits[file]??=[]).push({pos,code:`;try{if(globalThis.__ucrFieldTrace?.active())globalThis.__ucrFieldTrace.point(${JSON.stringify(name)},${values});}catch(_){try{globalThis.__ucrFieldTrace?.fault(${JSON.stringify(name)});}catch(_){}}`});
}
p('media_diagnostics.js','controlBegin','ucrBeginControlTrace','const row={n:++trace.next,operation,startedMs:Math.round(performance.now()),result:"pending"};','{op:operation}');
p('media_diagnostics.js','controlResult','ucrFinishControlTrace','row.durationMs=Math.max(0,Math.round(performance.now())-row.startedMs);','{op:row.operation,duration:row.durationMs,status:typeof result==="number"?result:null,phase:typeof result==="number"?null:result?.name==="TimeoutError"?"timeout":result?.name==="AbortError"?"cancelled":"transport-error"}');
p('media_diagnostics.js','rtpSample','ucrRecordRtpSample','function ucrRecordRtpSample(now,h){','{sample:h?.samples,bwe:h?.last?.bweKbps,rtt:h?.last?.rttMs,cap:h?.quality?.appliedCameraCapBps,fps:h?.quality?.videoFps,ptime:h?.voice?.ptime,loss:h?.voice?.remoteLoss,videoLoss:h?.video?.remoteLoss,concealment:h?.audio?.freshPlayout?h?.neteq?.last?.concealedPct:null,buffer:h?.audio?.freshPlayout?h?.neteq?.last?.jbMs:null,audioGap:h?.audio?.gapMs,network:h?.path?.networkType,relay:h?.path?.relayProtocol,freshPlayout:!!h?.audio?.freshPlayout,state:h?.recovery?.videoState,reason:h?.quality?.cameraArbiter?.reason}');
p('client.js','suspendRequest','suspendDirectNetworkMedia','function suspendDirectNetworkMedia(generation){','{active:mediaActive,hidden:document.hidden}');
p('client.js','suspendCommit','suspendDirectNetworkMedia','suspendDirectNetworkMedia.restoreBudget=budget;','{attempts:budget.starts,budget:Math.max(0,budget.nextAt-now),hidden:document.hidden}');
p('client.js','restoreAttempt','recoverSuspendedDirectMedia','async function recoverSuspendedDirectMedia(generation,data,request){','{phase:data?.admission_state,hidden:document.hidden}');
p('client.js','heartbeatBegin','heartbeat','ucrHeartbeatDeadlineAt=now+networkBudget;','{budget:networkBudget,hidden:document.hidden}');
p('client.js','heartbeatAdmitted','heartbeat','ucrLastHeartbeatOkGeneration=generation;','{phase:data.admission_state}');
p('client.js','heartbeatFailure','ucrHandleHeartbeatFailure','const transient=ucrTransientControlFailure(e);','{transient,status:typeof e?.status==="number"?e.status:null,hidden:document.hidden}');
p('client.js','networkHint','network change listener','ucrNetworkFingerprint=next;','{network:typeof ucrNetworkType==="function"?ucrNetworkType(next):null,hidden:document.hidden}');
p('client.js','foregroundChange','visibilitychange listener','document.addEventListener("visibilitychange",()=>{','{hidden:document.hidden}');
p('standby_transport.js','standbyPrepare','prepare','async function prepare(){','{active:owned()}');
p('standby_transport.js','standbyFirstPictureHint','ask','if(sent)diagnostic("standby-first-picture-hint");','{ready:sent,attempts,duration:Math.round(at-started)}');
p('standby_transport.js','standbyNegotiated','prepare','diagnostic("standby-negotiated");','{active:owned(),ready:ready()}');
p('standby_transport.js','standbyPromotionRequest','promoteOnce','promotionAttempts++;','{active:owned(),attempts:promotionAttempts}');
p('standby_transport.js','standbyPromotionAcknowledged','promoteOnce','await rpc("promote").then(ack);','{active:owned()}');
p('standby_transport.js','standbyActivePeerCommitted','ucrCommitStandbyPeer','peer=pc;pc.__ucrStandbyAwaitingMedia=true;','{active:true}');
p('standby_transport.js','standbyRetired','retire','await rpc("abort",{},true).then(ack);','{active:false}');
p('client.js','nativeAudioSinkBound','ucrBindNativeAudioOutputTrack','pc.__ucrNativeAudioSink={audio,stream:audio.srcObject,track};','{retained:false,active:true}');
p('client.js','standbyMediaVerified','ucrCallStateTick','peer.__ucrStandbyAwaitingMedia=false;','{ready:true}');
p('webrtc_session.js','voiceReanswer','ucrApplyVoicePtime','async function ucrApplyVoicePtime(pc,ptime){','{ptime,continuousVoice:pc.__ucrContinuousVoice===true}');
p('webrtc_session.js','activeTrackBindingBegin','ucrAttachActiveNativeTracks','const track=ucrLocalTrackFor(kind);','{route:kind,active:!!track,ready:!!pc.__ucrStandbyFirstPicture}');
p('webrtc_session.js','activeTrackBindingCommit','ucrAttachActiveNativeTracks','if(track){await transceiver.sender.replaceTrack(kind==="audio"?ucrNativeMicrophoneTrack(track):track);ensureOwnedPeer();}','{route:kind,active:!!track,ready:!!pc.__ucrStandbyFirstPicture}');
p('webrtc_session.js','audioBinding','ucrBindDenoise','binding.pc=pc;binding.sender=sender;pc.__ucrMicBinding=binding;','{active:!!input}');
p('webrtc_session.js','audioLoaderBypass','ucrBindDenoise','if(!binding.graph){','{active:false,blocked:true}');
p('webrtc_session.js','rtpOwner','ucrStartNativeRtpHealth','pc.__ucrNativeHealth=health;','{active:true,continuousVoice:pc.__ucrContinuousVoice===true}');
p('webrtc_session.js','standbyPrimeMeasurement','adaptNativeSender','const standbyBaselineHold=mediaArbiter.canRetainStandbyPrimeBaseline(baselineGate);','{ready:standbyBaselineHold,active:baselineGate.ownedPrime,routeAlive:baselineGate.routeOk,duration:baselineGate.elapsed,measured:baselineGate.audioCounters&&baselineGate.authenticated,loss:baselineGate.remoteLoss,ratio:baselineGate.receiveLoss,concealment:baselineGate.concealedRatio===null?null:baselineGate.concealedRatio*100,blocked:!!baselineGate.blocked,outboundLevel,videoLossCap,bwe:baselineGate.bwe,wire:baselineGate.voiceReserveBps,cap:baselineGate.cap??null,fps:baselineGate.fps??null,remoteHealthy:baselineGate.remoteFresh&&baselineGate.remoteLoss!==null&&baselineGate.remoteLoss<0.08,publisherCurrent:primeDelivery.publisherCurrent,publisherDeliveryRatio:primeDelivery.ratio,receiptVersion:receipt?.version??null,localHealthy:primeSpeech.localOk}');
p('webrtc_session.js','currentPlayoutRetention','adaptNativeSender','const fastPlayoutHold=mediaArbiter.retainBaseAfterCurrentPlayoutRecovery(currentPlayoutGate);','{ready:fastPlayoutHold,measured:!!cur.fastPlayoutProof,duration:cur.fastPlayoutProof?.spanMs??null,delta:cur.fastPlayoutProof?.ageMs??null,attempts:cur.fastPlayoutProof?.windows??null,concealment:health.neteq?.last?.concealedPct??null,active:currentPlayoutGate.ownedBase,cap:lastAppliedBudget?.camera?.baseMaxBitrate??null,tier:quality,routeAlive:currentPlayoutGate.routeOk,freshPlayout:currentPlayoutGate.currentPlayout,loss:currentPlayoutGate.receiveLoss,ratio:currentPlayoutGate.deliveryRatio,publisherCurrent:currentPlayoutGate.deliveryMeasured,wireFits:currentPlayoutGate.strictWireOk,blocked:!!currentPlayoutGate.queueOrLossPressure,receiveLossHold:!!currentPlayoutGate.receiveLossHold,remoteHealthy:currentPlayoutGate.remoteFresh&&!currentPlayoutGate.remoteEcho&&currentPlayoutGate.remoteLoss!==null&&currentPlayoutGate.remoteLoss<0.01}');
p('webrtc_session.js','fastSpeechRecoveryDecision','tryFastSpeechReturn','const plan=decision.plan;','{ready:!!plan,recoveryBlock:decision.reason,measured:!!proof,duration:proof?.spanMs??null,delta:proof?.ageMs??null,attempts:proof?.windows??null,routeAlive:routeCurrent,publisherCurrent:!!publisher,publisherIntervalPresent:!!receipt?.publisherMotion,publisherScopeCurrent:!!receipt&&receipt.publisherGeneration===pause.generation&&receipt.publisherEpoch===pause.publisherEpoch,receiptVersion:receipt?.version??null,receiveLossHold:!!health.audio.lossPressure,ratio:publisher?publisher.received/publisher.sent:null,remoteHealthy:remoteProof===true,wireFits:decision.wire?.fits,blocked:!!pressure,active:uplinkProgress,cap:Number.isFinite(bwe)?bwe:null}');
p('webrtc_session.js','playoutWindow','recordAudioPlayout','a.gapMs=null;','{baselinePresent:!!prev&&!!w,comparable:ucrComparableInboundAudio(prev,cur),sampledNetEq:a.sampledNetEq}');
p('webrtc_session.js','playoutProof','recordAudioPlayout','a.freshPlayout=a.sampledNetEq&&emitted>0&&opened>0&&samples>concealed;','{freshPlayout:a.freshPlayout,sampledNetEq:a.sampledNetEq,openedAudio:opened,received:packets,emitted,concealed,concealment:a.sampledNetEq?health.neteq?.last?.concealedPct:null,buffer:a.sampledNetEq?health.neteq?.last?.jbMs:null}');
p('webrtc_session.js','deviceCaptureRequest','captureLocalMedia','const requestAudio=audioAllowed&&preferred.mic,requestCamera=cameraAllowed&&preferred.video;','{captureAudio:!!requestAudio,captureVideo:!!requestCamera,active:mediaActive}');
p('webrtc_session.js','deviceCaptureCommit','captureLocalMedia','localStream=captured;ui.localVideo.srcObject=captured;','{captureAudio:captured.getAudioTracks().length>0,captureVideo:captured.getVideoTracks().length>0,audioOnlyFallback:capture.audioOnlyFallback}');
p('webrtc_session.js','deviceSwitchBegin','ucrSwitchLocalDevice','const started=performance.now(),label=kind==="audio"?"Microphone":"Camera";','{phase:kind==="audio"?"audio":"video",active:!!localStream}');
p('webrtc_session.js','deviceSwitchCommit','ucrSwitchLocalDevice','slot.count++;slot.lastResult="ok";slot.lastMs=Math.round(performance.now()-started);slot.lastAt=Date.now();','{phase:kind==="audio"?"audio":"video",duration:slot.lastMs}');
p('webrtc_session.js','deviceStop','stopLocalCapture','function stopLocalCapture(){','{active:!!localStream}');
p('webrtc_session.js','peerNegotiationBegin','startWebRtcOnce','const startingClaims=body(),startingToken=token;','{active:mediaActive,ready:sessionActive,wanted:!!prefetchedOffer}');
p('webrtc_session.js','peerOfferOwned','startWebRtcOnce','startingOwner=startWebRtc.offerOwner;','{active:mediaActive,ready:true}');
// Restart stage timestamps observe the single existing owner. No SDP, route IDs, tokens, or media.
p('webrtc_session.js',"restartRequest",'restartIce',"ui.webrtcState.textContent=\"ICE restart\";\n    if(ui.state)ui.state.textContent=\"Reconnecting\";");
p('webrtc_session.js',"restartOfferReceived",'restartIce',"const offer=await response.json();");
p('webrtc_session.js',"restartConfigurationReady",'restartIce',"ucrRecordDiagnostic(\"ICE restart refreshed canonical TURN configuration\",\"webrtc\");");
p('webrtc_session.js',"restartVoiceIdle",'restartIce',"const voice=await ucrAwaitVoiceRenegotiation(pc);",'{ready:voice.settled,active:voice.ok}');
p('webrtc_session.js',"restartRemoteDescription",'restartIce',"await pc.setRemoteDescription({type:offer.sdp_type,sdp:offerSdp});\n    ensureCurrent();");
p('webrtc_session.js',"restartLocalDescription",'restartIce',"const answer=await pc.createAnswer();\n    ensureCurrent();\n    await pc.setLocalDescription({type:answer.type,sdp:protectOpus(answer.sdp)});\n    ensureCurrent();");
p('webrtc_session.js',"restartAnswerAcknowledged",'restartIce',"owner.token,ensureCurrent);");
p('webrtc_session.js',"restartVerified",'restartIce',"ucrRecordDiagnostic(\"ICE restart verified current encrypted media\",\"webrtc\");");
p('webrtc_session.js',"restartRemoteSilent",'restartIce',"ucrRecordDiagnostic(\"ICE restart: own leg up, remote sender silent - transport kept, no rebuild\",\"webrtc\");");
p('webrtc_session.js','recoveryNegotiated','restartIce','attempt.phase="verify";','{phase:"verify",iceState:pc.iceConnectionState,gatherComplete:pc.iceGatheringState==="complete"}');
p('webrtc_session.js','restartProofTick','restartIce',"const verified=expectAudio?audioFlowing:(!expectVideo||document.hidden||videoFlowing);",'{restartRouteReady:!!routeReady,restartConnected:!!connected,restartPlayout:!!(connected&&played),restartAudioProgress:!!(connected&&audioFlowing),restartVideoProgress:!!(connected&&videoFlowing),restartExpectAudio:!!expectAudio,restartExpectVideo:!!expectVideo}');
p('webrtc_session.js','recoveryTimeout','restartIce','ucrRecordDiagnostic("ICE restart media verification timed out","webrtc");','{phase:"timeout",iceState:pc.iceConnectionState,gatherComplete:pc.iceGatheringState==="complete"}');
p('webrtc_session.js','routeDecision','ucrStartNativeRtpHealth','const fired=recoveryWanted&&!remoteAbsent&&presenceKnown&&scheduleWebRtcRetry(true)!==false;','{wanted:!!recoveryWanted,fired:!!fired,routeAlive:!!ownLegAlive}');
p('webrtc_session.js','videoWireObservation','ucrStartNativeRtpHealth','cur.routeTransition=health.pairChanged||!!restarting;','globalThis.__ucrFieldTrace.videoWireValues(cur,prev,stats,startedAt,pairId,pair?.state,pc)');
p('webrtc_session.js','framePresented','ucrWatchNativeRtpVideo','events.push({seq:counters.rendered,presentedAt:presented,observedAt:observed});','{rendered:counters.rendered,hidden:document.hidden}');
p('webrtc_session.js','visibleVideoResume','ucrResumeVisibleNativeVideo','if(resume)video.play().catch(()=>{});','{wanted:resume,active:mediaActive,hidden:document.hidden}');
p('media_arbiter.js','speechQuorum','evaluateSpeechQuorum','!remoteOk ? "remote-speech" : !deliveryOk ? "motion-sample" : null;','{reason,localHealthy:localOk,remoteHealthy:remoteOk,routeAlive:transportOk,loss:remoteLoss,measured:deliveryMeasured}');
p('media_arbiter.js','cameraBudget','evaluateBaseCameraWire','voiceReserveBps, videoPayloadBps: cameraBps, framingBps, repairReserveBps: 0});','{bwe,cap:cameraBps,wire:requiredWireBps,wireFits:ok}');
p('media_arbiter.js','cameraHold','stepArbiter','const cleanSince = clean ? (state?.cleanSince ?? now) : null;','{held,paused:admission?.paused,loss,ratio,routeAlive,localHealthy:localAudioHealthy,bwe,wire:budget}');
p('media_arbiter.js','effectivePathBwe','effectivePathBwe','const remote = Number.isFinite(cap) && cap > 0 ? cap : null;','{localBwe:local,remoteCap:remote}');
p('media_arbiter.js','publisherDeliveryGate','readPublisherDelivery','publisherMotion.received <= publisherMotion.sent && publisherMotion.received / publisherMotion.sent >= 0.92;','{deliverySource:source,measured:!!sample,ratio:sample?sample.received/sample.sent:null,publisherCurrent,routeAlive:routeMatches}');
p('media_applier.js','parameterApplied','applySenderEncoding','recordSetParametersChurn(sender, { usedFallback: false, failed: false });','{active:true}');
p('video_controller.js','frameRequest','requestFrameRecovery','const result={requested:sendersNotified>0,reason,sendersNotified};','{attempts:state?.count??null,notified:result.sendersNotified}');
p('recovery_controller.js','recoveryFallback','planNextStep','return hold("no-recovery-layer");','{phase:"hold",blocked:true}');
p('webrtc_session.js','effectiveMediaBudget','ucrStartNativeRtpHealth','const mediaBwe=mediaArbiter.effectivePathBwe(cur.bwe,receipt);','{effectiveBwe:mediaBwe,localBwe:cur.bwe}');
p('webrtc_session.js','routeContext','adaptNativeSender','transportOk:canonicalTransportOk}=routeContext;','{routeAlive:routeContext.liveRoute,physicalConnected:routeContext.physicalConnected,pairOk:routeContext.pairOk,pairChanged:health.pairChanged,iceState:cur.ice,dtlsState:cur.dtls,pairState:cur.pair,reason:routeContext.veto}');
p('webrtc_session.js','cameraDecision','adaptNativeSender','floorReadyMs:floorReady?now-floorPause.since:0,\n    };','{tier:target,reason:health.quality.cameraArbiter.reason,action:health.quality.cameraArbiter.action,mode:health.quality.cameraArbiter.mode,baseVeto:health.quality.cameraArbiter.baseVeto,cameraContextReasonMask:routeContext.reasons.reduce((m,r)=>m|(1<<(["notDirectMedia","screenSender","decisionGap","documentHidden","qualityProbing","smallPicture","cameraIntentOff","videoCpuLimited","audioSenderChanged"].indexOf(r)<0?9:["notDirectMedia","screenSender","decisionGap","documentHidden","qualityProbing","smallPicture","cameraIntentOff","videoCpuLimited","audioSenderChanged"].indexOf(r))),0),cameraContinuityMask:[canonicalFlowing,existingCamera,cameraTrackOwned,canonicalLocalOk,canonicalRemoteOk,canonicalWireOk,canonicalWireRawOk,canonicalDeliveryOk,decisionContextHold,narrowGap,constrainedSpeech,verifiedGap,!!constrainedHold,!!repaired&&!!selectedPairId&&repaired.pairId===selectedPairId,canonicalConcealmentOk,health.audio.freshPlayout,health.audio.lossPressure,health.audio.queuePressure,!!prev?.routeTransition,repairMeasurementPause,floorPause?.cause==="repair-measurement",!!constrainedReturn].reduce((m,v,i)=>m+(v?2**i:0),0),cameraRepairIdentityMask:repairAdmissionEvidence.reduce((m,v,i)=>m+(v?2**i:0),0),cameraRepairTransportReady:!!(canonicalTransportOk&&cur.pair==="succeeded"),bwe,wire:health.voice.measuredWireBps,loss:canonicalLoss,ratio:canonicalDeliveryRatio,concealment:health.neteq?.last?.concealedPct,buffer:health.neteq?.last?.jbMs}');
p('webrtc_session.js','peerAnswerAcknowledged','startWebRtcOnce','startingToken,ensureOwnedPeer);','{active:mediaActive,ready:true}');
p('webrtc_session.js','endpointCryptoRebound','activateE2eeAdapter','e2eeAdapterReady=true;\n    cancelMediaStartupWatchdog(sessionGeneration,sessionToken);','{ready:true,retained:true}');
p('webrtc_session.js','endpointCryptoStarted','activateE2eeAdapter','e2eeAdapterReady=true;\n  e2eeAdapterStarted=true;','{ready:true,retained:false}');
p('media_applier.js','parameterFallbackApplied','applySenderEncoding','recordSetParametersChurn(sender, { usedFallback: true, failed: false });','{active:true,usedFallback:true}');
p('media_applier.js','parameterFallbackFailed','applySenderEncoding','recordSetParametersChurn(sender, { usedFallback: true, failed: true });','{active:false,usedFallback:true}');
for(const [file,s] of Object.entries(base)){
  if(file==='client.html')continue;
  let content=s;
  for(const edit of (edits[file]??[]).sort((a,b)=>b.pos-a.pos))content=content.slice(0,edit.pos)+edit.code+content.slice(edit.pos);
  if(file==='media_diagnostics.js')content+='\n'+readFileSync(join(here,'sidecar.js'),'utf8').replace('__UCR_TRACE_MANIFEST__',JSON.stringify({sourceSha,files,sites,nativeBundleSha256})).replace('__UCR_TRACE_SCHEMA__',readFileSync(join(here,'schema.json'),'utf8'));
  writeOverlay(file,content);
}
const html=base['client.html'].replace(/(src="\.\/([\w-]+\.js)" defer integrity=")sha256-[^"]*/g,(whole,prefix,name)=>{
  if(!Object.hasOwn(base,name))return whole;
  return prefix+'sha256-'+createHash('sha256').update(readFileSync(join(output,name))).digest('base64');
});
writeOverlay('client.html',html);
writeOverlay('manifest.json',JSON.stringify({sourceSha,files,sites,nativeBundleSha256}));
console.log(`UCR browser diagnostic phase ${sourceSha.slice(0,12)}: ${Object.keys(sites).length} source-bound observation points`);
