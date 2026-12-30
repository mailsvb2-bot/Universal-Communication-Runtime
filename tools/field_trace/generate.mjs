// Build-time ONLY. Sources remain byte-identical in the normal gateway build.
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,realpathSync,mkdtempSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
const here=dirname(fileURLToPath(import.meta.url));
const input=realpathSync(process.argv[2]??'');
const output=resolve(process.argv[3]??'');
if(!process.argv[2]||!process.argv[3]||input===output||output.startsWith(input+'/'))throw Error('require separate source and output directories');
mkdirSync(output,{recursive:true});
if(realpathSync(output)===input||realpathSync(output).startsWith(input+'/'))throw Error('output must not mutate canonical static source');
const sourceSha=execFileSync('git',['-C',input,'rev-parse','HEAD'],{encoding:'utf8'}).trim();
if(!/^[a-f0-9]{40}$/.test(sourceSha)||process.env.UCR_FIELD_TRACE_SOURCE_SHA&&process.env.UCR_FIELD_TRACE_SOURCE_SHA!==sourceSha)throw Error('exact source identity required');
const sourceNames=['client.html','client.js','webrtc_session.js','media_diagnostics.js','media_arbiter.js','transport_route.js','media_recovery.js','media_audio.js','media_devices.js','media_visual.js','media_peer.js','media_rtp_observation.js'];
// An untracked new asset must never be attributed to an older commit.
execFileSync('git',['-C',input,'ls-files','--error-unmatch','--',...sourceNames],{stdio:'pipe'});
execFileSync('git',['-C',input,'diff','--quiet','HEAD','--',...sourceNames]);
const sha=s=>createHash('sha256').update(s).digest('hex');
const base=Object.fromEntries(sourceNames.map(f=>[f,readFileSync(join(input,f),'utf8')]));
const files=Object.fromEntries(Object.entries(base).filter(([f])=>f.endsWith('.js')).map(([f,s])=>[f,{sha256:sha(s),lines:s.split('\n').length}]));
const sites={}, edits={};
// Optional typed native-frame observations are included ONLY from a diagnostic
// SDK artifact built from this exact checkout. Recompute the source anchors
// independently here; the bundle/manifest may not assert their own provenance.
if(process.argv[4]){
  const sdkDir=realpathSync(process.argv[4]), nativePath='sdk/typescript/src/native_rtp_e2ee.ts';
  const git=(...args)=>execFileSync('git',['-C',input,...args],{encoding:'utf8'}).trim();
  const root=git('rev-parse','--show-toplevel'), original=join(root,nativePath);
  git('diff','--quiet','HEAD','--','sdk/typescript/src');
  const originalBlob=git('rev-parse','HEAD:'+nativePath);
  const manifest=JSON.parse(readFileSync(join(sdkDir,'manifest.json'),'utf8'));
  const bundle=readFileSync(join(sdkDir,'reference_browser_media_installer.js'));
  if(manifest.sourceSha!==sourceSha||manifest.originalBlob!==originalBlob||
      manifest.bundleSha256!==sha(bundle)||!bundle.includes(Buffer.from('nativeCameraEnqueued')))
    throw Error('diagnostic SDK identity mismatch');
  const temporary=mkdtempSync(join(tmpdir(),'ucr-sdk-source-proof-'));
  try{
    const instrumented=join(temporary,'native_rtp_e2ee.ts');
    execFileSync(process.execPath,[join(here,'instrument_native_frame.mjs'),original,instrumented,originalBlob]);
    const expected=JSON.parse(readFileSync(instrumented+'.manifest.json','utf8'));
    if(JSON.stringify(manifest.files)!==JSON.stringify(expected.files)||
       JSON.stringify(manifest.sites)!==JSON.stringify(expected.sites))
      throw Error('diagnostic SDK source anchors mismatch');
    Object.assign(files,expected.files);Object.assign(sites,expected.sites);
    const destination=join(output,'endpoint-media');mkdirSync(destination,{recursive:true});
    if(realpathSync(destination)!==destination)throw Error('diagnostic SDK output path mismatch');
    writeFileSync(join(destination,'reference_browser_media_installer.js'),bundle);
    // The test overlay should not retain a misleading normal-bundle digest.
    // Validate the original public bundle's checksum, update ONLY its private
    // isolated copy, and leave the deployed/static source byte-identical.
    const asset='endpoint-media/reference_browser_media_installer.js';
    const checksums=join(input,'SHA256SUMS');
    if(existsSync(checksums)){
      const normalSha=sha(readFileSync(join(input,asset)));
      const original=readFileSync(checksums,'utf8');
      const entry=normalSha+'  '+asset;
      if(original.split('\n').filter(line=>line===entry).length!==1)
        throw Error('normal SDK checksum entry missing or changed');
      writeFileSync(join(output,'SHA256SUMS'),original.replace(entry,manifest.bundleSha256+'  '+asset));
    }

  }finally{rmSync(temporary,{recursive:true,force:true});}
}

// Anchors are exact and mandatory. Do not silently instrument a different
// function after a refactor. Insertion has NO newline, preserving source
// line numbers. Static site column points to the original anchor line.
function hook(file,name,fn,anchor,code){
  const s=base[file],i=s.indexOf(anchor);
  if(i<0||s.indexOf(anchor,i+anchor.length)>=0)throw Error(`missing/ambiguous trace anchor ${name} in ${file}`);
  const pos=i+anchor.length;
  const line=s.slice(0,i).split('\n').length,column=i-s.lastIndexOf('\n',i-1);
  sites[name]={file,line,column,function:fn};
  (edits[file]??=[]).push({pos,code});
}
function p(file,name,fn,anchor,values='{}'){hook(file,name,fn,anchor,`;globalThis.__ucrFieldTrace?.point(${JSON.stringify(name)},${values});`);}
hook('media_diagnostics.js','diagnostic','ucrRecordDiagnostic','function ucrRecordDiagnostic(event,category="runtime"){','globalThis.__ucrFieldTrace?.diagnostic(event,category);');
hook('media_diagnostics.js','rtpSample','ucrRecordRtpSample','function ucrRecordRtpSample(now,h){','globalThis.__ucrFieldTrace?.sample(h);');
p('media_diagnostics.js','controlBegin','ucrBeginControlTrace','const row={n:++trace.next,operation,startedMs:Math.round(performance.now()),result:"pending"};','{op:operation}');
p('media_diagnostics.js','controlResult','ucrFinishControlTrace','row.durationMs=Math.max(0,Math.round(performance.now())-row.startedMs);','{op:row.operation,duration:row.durationMs,status:typeof result==="number"?result:null,phase:typeof result==="number"?null:result?.name==="TimeoutError"?"timeout":result?.name==="AbortError"?"cancelled":"transport-error"}');
p('transport_route.js','transportObservation','ucrObserveSelectedIceRoute','?{at,pairId:transport.selectedCandidatePairId,emitted,emittedKey}:null;','{routeAlive:!!pc.__ucrIceProof,privateMode:elevated,privacyBlocked:blocked,trafficAdvancing:traffic,pairState:pair?.state,dtlsState:transport?.dtlsState,iceState:pc.iceConnectionState,relay:route==="blocked"?"unverified":route}');
p('media_recovery.js','recoveryNegotiated','restartIce','attempt.phase="verify";', '{phase:"verify",iceState:pc.iceConnectionState,gatherComplete:pc.iceGatheringState==="complete",active:!!pc.__ucrTunnelHold}');
p('media_recovery.js','recoveryRouteChecked','restartIce','if(native&&connected)verifiedRouteSeen=true;', '{routeAlive:!!connected,verifiedRouteSeen,iceState:pc.iceConnectionState,phase:"verify"}');
p('media_recovery.js','recoveryTimeout','restartIce','ucrRecordDiagnostic("ICE restart media verification timed out","webrtc");','{routeAlive:routeUp(pc.__ucrIceProof),verifiedRouteSeen,gatherComplete:pc.iceGatheringState==="complete",iceState:pc.iceConnectionState,active:!!pc.__ucrTunnelHold}');
p('media_recovery.js','recoveryReplacement','recoverWebRtc','ucrTunnelReplacementTried.add(peer);','{failedNegotiatedRoute:true,iceState:peer.iceConnectionState,phase:"peer-rebuild"}');
p('client.js','suspendRequest','suspendDirectNetworkMedia','function suspendDirectNetworkMedia(generation){','{active:mediaActive,hidden:document.hidden}');
p('client.js','suspendCommit','suspendDirectNetworkMedia','suspendDirectNetworkMedia.restoreBudget=budget;','{attempts:budget.starts,budget:Math.max(0,budget.nextAt-now),hidden:document.hidden}');
p('client.js','restoreAttempt','recoverSuspendedDirectMedia','async function recoverSuspendedDirectMedia(generation,data,request){','{phase:data?.admission_state,hidden:document.hidden}');
p('client.js','heartbeatBegin','heartbeat','ucrHeartbeatDeadlineAt=now+networkBudget;','{budget:networkBudget,suspended,hidden:document.hidden}');
p('client.js','heartbeatAdmitted','heartbeat','ucrLastHeartbeatOkGeneration=generation;','{phase:data.admission_state}');
p('client.js','heartbeatFailure','ucrHandleHeartbeatFailure','const transient=ucrTransientControlFailure(e);','{transient,status:typeof e?.status==="number"?e.status:null,hidden:document.hidden}');
p('client.js','networkHint','network change listener','ucrNetworkFingerprint=next;','{network:next,hidden:document.hidden}');
p('client.js','foregroundChange','visibilitychange listener','document.addEventListener("visibilitychange",()=>{','{hidden:document.hidden}');
p('media_audio.js','voiceReanswer','ucrApplyVoicePtime','async function ucrApplyVoicePtime(pc,ptime){','{ptime,continuousVoice:pc.__ucrContinuousVoice===true}');
p('media_audio.js','audioBinding','ucrBindDenoise','function ucrBindDenoise(pc,sender,input,attempt=0){','{attempts:attempt,active:!!input}');
p('media_audio.js','audioLoaderBypass','ucrBindDenoise','binding.status="bypass";','{attempts:attempt,active:binding.current()}');
p('media_audio.js','audioPreference','ucrChangeDenoisePreference','const desired=$("denoise").value==="auto",generation=mediaCaptureGeneration;','{enabled:desired}');
// Physical owner only: neither input IDs, track objects, constraints, labels,
// permission errors nor raw device metadata may enter the diagnostic trace.
p('media_devices.js','deviceCaptureRequest','captureLocalMedia','const requestAudio=audioAllowed&&preferred.mic,requestCamera=cameraAllowed&&preferred.video;','{captureAudio:!!requestAudio,captureVideo:!!requestCamera,active:mediaActive}');
p('media_devices.js','deviceCaptureRetired','captureLocalMedia','if(!captureCurrent()){\n    captured.getTracks().forEach(track=>track.stop());','{captureAudio:!!requestAudio,captureVideo:!!requestCamera,active:false}');
p('media_devices.js','deviceCaptureCommit','captureLocalMedia','localStream=captured;ui.localVideo.srcObject=captured;','{captureAudio:captured.getAudioTracks().length>0,captureVideo:captured.getVideoTracks().length>0,audioOnlyFallback:capture.audioOnlyFallback}');
p('media_devices.js','deviceSwitchBegin','ucrSwitchLocalDevice','const started=performance.now(),label=kind==="audio"?"Microphone":"Camera";','{phase:kind==="audio"?"audio":"video",active:!!localStream}');
p('media_devices.js','deviceSwitchCommit','ucrSwitchLocalDevice','slot.count++;slot.lastResult="ok";slot.lastMs=Math.round(performance.now()-started);slot.lastAt=Date.now();','{phase:kind==="audio"?"audio":"video",enabled:track.enabled,duration:slot.lastMs,publishedSenders:rtpSenders}');
p('media_devices.js','deviceStop','stopLocalCapture','function stopLocalCapture(){','{active:!!localStream}');
// Offer-scoped transitions are observed only after the actual canonical gate,
// ownership assignment or acknowledgement; never export the offer or bearer.
p('media_peer.js','peerNegotiationBegin','startWebRtcOnce','const startingClaims=body(),startingToken=token;', '{active:mediaActive,ready:sessionActive,wanted:!!prefetchedOffer}');
p('media_peer.js','peerOfferOwned','startWebRtcOnce','startingOwner=startWebRtc.offerOwner;', '{active:mediaActive,ready:true}');
p('media_peer.js','peerAnswerAcknowledged','startWebRtcOnce','await ucrPostRemoteAnswer(\n      {...startingClaims,offer_id:offer.offer_id,\n       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},\n      startingToken,ensureOwnedPeer);','{active:mediaActive,ready:true}');
p('media_peer.js','peerPrefetchClose','retirePrefetchedWebRtcOffer','if(result.ok&&typeof result.offer?.offer_id==="string"&&\n     /^[A-Za-z0-9_-]{43}$/.test(result.offer.offer_id)){','{wanted:true}');
p('media_peer.js','peerCloseAcknowledged','closeServerPeer','await api("/v1/realtime/webrtc/close",{...closeClaims,offer_id:offerId},undefined,keepalive,closeToken);','{active:sessionActive,ready:true}');
p('media_peer.js','peerLocalTeardown','teardownPeer','remoteStream=null;ui.remoteVideo.srcObject=null;ui.webrtcState.textContent="Idle";','{active:!!peer,phase:"idle"}');
p('webrtc_session.js','rtpOwner','ucrStartNativeRtpHealth','pc.__ucrNativeHealth=health;','{active:true,continuousVoice:pc.__ucrContinuousVoice===true}');
// The initial receiver can arrive after the prior one-second control tick.
// Distinguish missing baseline, replaced/cached receiver, counter reset,
// unavailable output, and a real adverse/healthy NetEq window without ever
// exporting stats IDs, SSRCs, audio levels, or media payloads.
p('webrtc_session.js','playoutWindow','recordAudioPlayout','a.gapMs=null;',
  '{earlyBaseline:!!early,sampleElapsedMs:baseline?cur.at-baseline.at:null,baselinePresent:!!baseline&&!!w,receiverKnown:!!cur.audioReceiver,priorReceiverKnown:!!baseline?.audioReceiver,sameReceiver:!!baseline&&!!cur.audioReceiver&&baseline.audioReceiver===cur.audioReceiver,reportAdvanced:!!baseline&&Number.isFinite(cur.audioReceiveReportAt)&&Number.isFinite(baseline.audioReceiveReportAt)&&cur.audioReceiveReportAt>baseline.audioReceiveReportAt,comparable:ucrComparableInboundAudio(baseline,cur),counterRollback:!!baseline&&(cur.oA<baseline.oA||cur.aIn<baseline.aIn||cur.neteq.samples<baseline.neteq.samples||cur.neteq.jbEmitted<baseline.neteq.jbEmitted||cur.aConcealed<baseline.aConcealed),outputCounterAvailable:cur.neteq.outputAvailable,sampledNetEq:a.sampledNetEq,adapterReady:typeof e2eeAdapterReady==="undefined"?null:e2eeAdapterReady,adapterOpenedDelta:baseline?cur.oA-baseline.oA:null,receivePacketDelta:baseline?cur.aIn-baseline.aIn:null,neteqSamplesDelta:baseline?cur.neteq.samples-baseline.neteq.samples:null,neteqEmittedDelta:baseline?cur.neteq.jbEmitted-baseline.neteq.jbEmitted:null,neteqConcealedDelta:baseline?cur.aConcealed-baseline.aConcealed:null}');
p('webrtc_session.js','playoutProof','recordAudioPlayout','a.freshPlayout=a.sampledNetEq&&emitted>0&&opened>0&&samples>concealed;',
  '{earlyBaseline:!!early,freshPlayout:a.freshPlayout,sampledNetEq:a.sampledNetEq,adapterOpenedDelta:opened,receivePacketDelta:packets,neteqSamplesDelta:samples,neteqEmittedDelta:emitted,neteqConcealedDelta:concealed,sampleElapsedMs:cur.at-baseline.at,concealment:a.sampledNetEq?health.neteq?.last?.concealedPct:null,buffer:a.sampledNetEq?health.neteq?.last?.jbMs:null}');

// Keep the candidate relationship local to a single diagnostic sample. Use
// the exact canonical live-camera selector (including its eligibility checks)
// rather than infer a camera from ordinal, ID, or a stale screen sender.
// The production collector now owns the exact camera scope. The diagnostic
// sample remains separate for independent comparison; no MID reaches point().
function insertOnly(file,anchor,code){
  const source=base[file],i=source.indexOf(anchor);
  if(i<0||source.indexOf(anchor,i+anchor.length)>=0)throw Error(`missing/ambiguous trace support anchor in ${file}`);
  (edits[file]??=[]).push({pos:i+anchor.length,code});
}
const cameraSelector='s=>!s.__ucrScreen&&s.track?.kind==="video"&&\n      s.track.enabled&&!s.track.muted&&s.track.readyState==="live"';
const selectorAnchor='const canonicalLiveSender=pc.getSenders().find('+cameraSelector+')??null;';
if(!base['webrtc_session.js'].includes(selectorAnchor)||base['webrtc_session.js'].indexOf(selectorAnchor)!==base['webrtc_session.js'].lastIndexOf(selectorAnchor))throw Error('canonical camera selector changed or ambiguous');
insertOnly('webrtc_session.js','const sampledParameterEpoch=parameterEpoch;',
  'const traceSampledCameraScope=earlyOnly?null:globalThis.__ucrFieldTrace?.cameraScope(pc);const traceSampledAudioScope=earlyOnly?null:globalThis.__ucrFieldTrace?.audioScope(pc);');
insertOnly('webrtc_session.js','const snapshot=pc.__ucrSession?.collect(stats,pc.__ucrTunnelHold?.mode??arbiterState?.mode);',
  'const traceCameraSample=sampledParameterEpoch===parameterEpoch&&sampledActivation===(typeof e2eeActivationGeneration==="undefined"?null:e2eeActivationGeneration)?globalThis.__ucrFieldTrace?.cameraSample(pc,traceSampledCameraScope,sampledParameterEpoch,sampledActivation):null;');
insertOnly('media_rtp_observation.js','function collect(stats,now,prev,quality,cameraScope=null',',traceCameraSample=null');
insertOnly('media_rtp_observation.js','const seenReports=new Set();','const traceCameraMid=traceCameraSample?.scope.mid??cameraScope?.mid??null;');
insertOnly('webrtc_session.js','observation.collect(stats,now,prev,quality,cameraStatsScope',',traceCameraSample');
insertOnly('webrtc_session.js','const {cur,seenReports,videoRtp,hasRelayCandidate,bestDelta}=observation.collect(stats,now,prev,quality,cameraStatsScope);',
  'globalThis.__ucrFieldTrace?.observeCameraEncoder(stats,cur,traceCameraSample);if(sampledParameterEpoch===parameterEpoch&&sampledActivation===(typeof e2eeActivationGeneration==="undefined"?null:e2eeActivationGeneration))globalThis.__ucrFieldTrace?.observeAudio(stats,cur,pc,traceSampledAudioScope,sampledParameterEpoch,sampledActivation);');
// Diagnose exactly which current encoder predicate prevents a local cadence
// receipt, without recording an RTP ID, SSRC, device identity or stats text.
p('media_rtp_observation.js','encoderStatsCandidate','collect',
  'const id=typeof r.id==="string"&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;',
  '{candidateIdentityKnown:!!id,candidateSelected:cameraCandidate,multipleEncoderCandidates:cur.primeVideoSender!==undefined,candidateActiveKnown:typeof r.active==="boolean",candidateInactive:r.active===false,candidateMidKnown:typeof r.mid==="string"&&r.mid!=="",cameraMidKnown:typeof traceCameraMid==="string"&&traceCameraMid!=="",candidateCameraMidMatches:typeof r.mid==="string"&&r.mid!==""&&typeof traceCameraMid==="string"&&traceCameraMid!==""&&r.mid===traceCameraMid}');
// Actual RTCP observation decisions, separate from the session's media policy.
// Do not export the report ID, SSRC, timestamp, or the cache contents.
// A remote-inbound video report belongs to its exact local outbound stats
// reference, not to whichever camera row had the highest frame count.
p('media_rtp_observation.js','rtcpCandidate','collect','const id=r.kind+":"+(r.kind==="video"&&cameraSelection.scoped?cameraSelection.mid+":":"")+(r.id??r.localId??r.ssrc??"default"),prior=remoteReports.get(id);',
  '{phase:r.kind,reportSelected:cameraReportEligible,reportAdvanced:!prior||r.timestamp>prior.timestamp,measured:!!prior,loss:Math.max(0,Math.min(1,r.fractionLost)),...(r.kind==="video"?(()=>{const linked=typeof r.localId==="string"?stats.get?.(r.localId):null;const outbound=linked?.type==="outbound-rtp"&&linked.kind==="video"?linked:null;return {reportOutboundKnown:!!outbound,reportOutboundActiveKnown:typeof outbound?.active==="boolean",reportOutboundInactive:outbound?.active===false,reportOutboundMidKnown:typeof outbound?.mid==="string"&&outbound.mid!=="",cameraMidKnown:typeof traceCameraMid==="string"&&traceCameraMid!=="",reportCameraMidMatches:typeof outbound?.mid==="string"&&outbound.mid!==""&&typeof traceCameraMid==="string"&&traceCameraMid!==""&&outbound.mid===traceCameraMid};})():{})}');
p('media_rtp_observation.js','rtcpPausedEcho','collect','if(pausedVideoEcho){',
  '{phase:r.kind,held:true,reportAdvanced:true,loss:raw}');
p('media_rtp_observation.js','rtcpReportClassified','collect','const echo=r.kind==="audio"&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost;',
  '{phase:r.kind,remoteEcho:echo,remoteFresh:!echo,reportAdvanced:true,loss:raw}');
p('media_rtp_observation.js','rtcpAbsent','expireAbsent','if(!seenReports.has(id)){',
  '{phase:report.kind,ready:false,age:now-report.observed}');
p('media_rtp_observation.js','rtcpRouteInvalidate','invalidateBefore','function invalidateBefore(now){',
  '{}');
p('media_rtp_observation.js','rtcpProjection','applyReports','const key=audio?"aRemoteLoss":"vRemoteLoss";',
  '{phase:report.kind,ready:now-report.at<6000,age:Number.isFinite(report.at)?now-report.at:null,loss:now-report.at<6000?report.loss:null}');
p('webrtc_session.js','audioWireInterval','native RTP sampler','health.voice.encoderBps=cur.aTarget;',
  'globalThis.__ucrFieldTrace.audioWireInterval(prev,cur,pc,{epoch:parameterEpoch,activation:sampledActivation,pairChanged:health.pairChanged,configured:health.quality.audioCapBps,tier:health.quality.audioTier,ptime:requested,budgetPtime:health.voice.budgetPtime})');
p('webrtc_session.js','visualSourceProof','adaptNativeSender',
  'videoLoss:cur.vRemoteLoss,videoReportFresh:cur.vRemoteFresh});',
  '{currentEncoderCounter:!!cur.hasEncodedCounter,priorEncoderCounter:!!prev?.hasEncodedCounter,encoderIdentityKnown:!!cur.primeVideoSender,priorEncoderIdentityKnown:!!prev?.primeVideoSender,encoderIdentityMatches:!!cur.primeVideoSender&&cur.primeVideoSender===prev?.primeVideoSender,encoderEpochMatches:!!prev&&cur.visualEpoch===prev.visualEpoch,encoderEpochCurrent:cur.visualEpoch===parameterEpoch,encoderActivationMatches:!!prev&&cur.visualActivation===prev.visualActivation,encoderActivationCurrent:cur.visualActivation===(typeof e2eeActivationGeneration==="undefined"?null:e2eeActivationGeneration),pairUnchanged:!health.pairChanged,decisionGapFree:!decisionGap,pairSettled:cur.pair==="succeeded",priorPairSettled:prev?.pair==="succeeded",dtlsConnected:cur.dtls==="connected",priorDtlsConnected:prev?.dtls==="connected",counterWindowValid:!!prev&&Number.isFinite(prev.at)&&now-prev.at>=700&&now-prev.at<=1500,encodedDeltaValid:!!prev&&Number.isSafeInteger(cur.framesEncoded-prev.framesEncoded)&&cur.framesEncoded>=prev.framesEncoded,sealedDeltaValid:!!prev&&Number.isSafeInteger(cur.sealedVideo-prev.sealedVideo)&&cur.sealedVideo>=prev.sealedVideo,encoderComparable:visualObservation.encodedAdvanced!==null,sourceEncodedAdvanced:visualObservation.encodedAdvanced,sourceSealedAdvanced:visualObservation.sealedAdvanced,sourceProduction:visualObservation.production}');
// Current receipt rejection predicates, test-only and scoped to the existing owner.
p('media_arbiter.js','publisherDeliveryGate','readPublisherDelivery',
  'partial.at - partial.since >= 150 && partial.at - partial.since <= 450;',
  '{routeMatches:!!routeMatches,routeBoundaryKnown:Number.isFinite(routeSince),routeBoundaryAgeMs:Number.isFinite(routeSince)?now-routeSince:null,deliverySource:source,deliveryMeasured:!!sample,publisherEligible:!!publisherCurrent,transitionGap:!!transitionGap,overlapExists:observations.some(overlaps),overlapAll:observations.every(value=>Number.isFinite(value.at)&&(value.at<routeSince||overlaps(value))),partialPresent:!!partial,partialBounded:!!bounded(partial),partialPostRoute:Number.isFinite(partial?.since)&&Number.isFinite(routeSince)&&partial.since>=routeSince,partialSpanValid:Number.isFinite(partial?.at)&&Number.isFinite(partial?.since)&&partial.at-partial.since>=150&&partial.at-partial.since<=450,partialAgeMs:Number.isFinite(partial?.at)?now-partial.at:null,partialStartAgeMs:Number.isFinite(partial?.since)?now-partial.since:null,publisherPresent:!!publisherMotion,publisherFresh:!!valid(publisherMotion),publisherOverlap:!!overlaps(publisherMotion),publisherAgeMs:Number.isFinite(publisherMotion?.at)?now-publisherMotion.at:null,publisherStartAgeMs:Number.isFinite(publisherMotion?.since)?now-publisherMotion.since:null,motionPresent:!!motionIngress,motionFresh:!!valid(motionIngress),motionOverlap:!!overlaps(motionIngress),fastPresent:!!fastIngress,fastFresh:!!valid(fastIngress),fastOverlap:!!overlaps(fastIngress),fallbackPresent:!!fallback,fallbackFresh:!!valid(fallback),fallbackOverlap:!!overlaps(fallback)}');
p('webrtc_session.js','verifiedReceiptGapGate','adaptNativeSender',
  'configuredTracks.get(canonicalLiveSender)===canonicalTrack&&playout?.discarded===0;',
  '{verifiedReceiptGap:!!verifiedReceiptGap,gapFlowing:!!canonicalFlowing,gapBase:quality===1&&qualityVideoCap===startupCameraBps,gapMotionVeto:canonicalVeto==="motion-sample",missingPublisher:!!missingPublisher,noCurrentPartialDeficit:!!noCurrentPartialDeficit,transitionGap:!!deliveryEvidence.transitionGap,receiptVersion:receipt?.version??null,gapReceiptScopeKnown:typeof receipt?.publisherGeneration==="bigint"&&typeof receipt?.publisherEpoch==="bigint",routeTransportOk:!!canonicalTransportOk,gapPairSucceeded:cur.pair==="succeeded",gapHandover:repaired?.kind==="handover",repairMatches:!!repaired&&repaired.pairId===selectedPairId,gapUnused:!!repaired&&repaired!==verifiedReceiptHoldRepair,gapPriorTransition:!!prev?.routeTransition,gapRepairWindow:!!repaired&&now>=repaired.at&&now-repaired.at<=1500,gapDecisionWindow:!!prev&&now-prev.at>=700&&now-prev.at<=1500,gapAudioSame:cur.audioSender===prev?.audioSender,gapVideoSame:!!cur.videoSender&&cur.videoSender===prev?.videoSender,consentAdvanced:Number.isSafeInteger(cur.resp)&&Number.isSafeInteger(prev?.resp)&&cur.resp>prev.resp,gapConfigured:configuredTracks.get(canonicalLiveSender)===canonicalTrack,gapNoDiscard:playout?.discarded===0}');
// The exact camera's encoder-only interval is separate from aggregate
// counters and cannot establish accepted encrypted output or admission.
p('webrtc_session.js','cameraEncoderInterval','adaptNativeSender',
  'videoLoss:cur.vRemoteLoss,videoReportFresh:cur.vRemoteFresh});',
  'globalThis.__ucrFieldTrace.cameraEncoderInterval(prev,cur,pc,{epoch:parameterEpoch,activation:typeof e2eeActivationGeneration==="undefined"?null:e2eeActivationGeneration,pairChanged:health.pairChanged,decisionGap})');
// These are the exact existing receipt predicates, not a new verdict. Short
// publisher counts are aggregate packet counts, never report or source IDs.
p('webrtc_session.js','primedDeliveryProof','adaptNativeSender',
  'primedPartial.at>=primedPublisher.at&&primedPartial.at-primedPartial.since>=150&&primedPartial.at-primedPartial.since<=450;',
  '{primedCurrentDelivery:!!primedCurrentDelivery,publisherSelected:!!primedPublisher&&canonicalDeliverySample===primedPublisher,publisherEligible:!!arbiterPubMotion,publisherSizeValid:primedPublisher?.sent>=30,publisherAlmostComplete:!!primedPublisher&&primedPublisher.received>=primedPublisher.sent-1,publisherPostPrime:Number.isFinite(primedPublisher?.since)&&primedPublisher.since>=startupPrimeAt,receiptCurrent:!!currentCadenceReceipt,fastPostPrime:Number.isFinite(fast?.since)&&fast.since>=startupPrimeAt,fastCountsValid:!!fast&&fast.received<=fast.sent,partialPresent:!!primedPartial,partialFresh:!!primedPartial&&canonicalFresh(primedPartial),partialLossless:!!primedPartial&&primedPartial.received===primedPartial.sent,partialSizeValid:!!primedPartial&&primedPartial.sent<=60,partialAfterPublisherStart:!!primedPublisher&&Number.isFinite(primedPartial?.since)&&primedPartial.since>=primedPublisher.since,partialAtAfterPublisher:!!primedPublisher&&!!primedPartial&&primedPartial.at>=primedPublisher.at,partialSpanValid:!!primedPartial&&primedPartial.at-primedPartial.since>=150&&primedPartial.at-primedPartial.since<=450,publisherSent:primedPublisher?.sent,publisherReceived:primedPublisher?.received,partialSent:primedPartial?.sent,partialReceived:primedPartial?.received,fastSent:fast?.sent,fastReceived:fast?.received}');
// The final 5fps fallback alone cannot identify which one of the three
// startup retention paths was rejected. Keep the actual outcomes and grouped
// predicates separately; neither a negative cumulative loss delta nor an
// unidentified encoder can be reported as a successful strict receive gate.
p('webrtc_session.js','primedRepairReadback','adaptNativeSender',
  'const encodings=canonicalLiveSender.getParameters().encodings,encoding=encodings?.length===1?encodings[0]:null;',
  '{singleEncoding:!!encoding,encodingActive:encoding?.active===true,readbackCapMatches:encoding?.maxBitrate===startupCameraBps,readbackFpsKnown:Number.isFinite(encoding?.maxFramerate)}');
p('webrtc_session.js','primedCadenceEligibility','adaptNativeSender',
  'Number.isFinite(canonicalDeliverySample.since)&&canonicalDeliverySample.since>=startupPrimeAt&&canonicalDeliverySample.since<=fast.since;',
  '{primedRepairFps,primedRepair,primedLimit,startupAdjustmentCadence,receiveLost:canonicalRecv?.lost,localConcealedPct:concealment,videoLoss:cur.vRemoteLoss,sourceObservedFps:visualObservation.currentFps,primedOwnerGate:quality===null&&!!primedCamera&&!repaired&&lastHandoverAt===null&&now-startedAt<=8000&&canonicalLiveSender===startupPrimedSender&&canonicalTrack===startupPrimedTrack&&startupPrimeAppliedFps!==null&&pc.getSenders().filter(s=>!s.__ucrScreen&&s.track?.kind==="video"&&s.track.readyState==="live").length===1,primedPathGate:!decisionGap&&!document.hidden&&!pc.__ucrTunnelHold&&canonicalFlowing&&canonicalTransportOk&&boundedBaseRouteLive,primedSpeechGate:canonicalSpeechHealthy&&speechCarriesBase&&canonicalWireRawOk&&boundedBaseSpeechOk&&concealment<5,primedReceiveGate:!!canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&canonicalRecv.received>=10&&canonicalRecv.lost===0&&!health.audio.lossPressure&&!health.audio.lossUncertain&&!health.audio.queuePressure,primedReportGate:cur.aRemoteFresh&&!canonicalEcho&&canonicalLoss!==null&&canonicalLoss>=0&&canonicalLoss<0.05,primedVideoGate:cur.vRemoteFresh&&cur.vFreshReports===1&&arbiterStartupVideoOk&&(prev?.vRemoteLoss===null||prev?.vRemoteLoss<0.08),primedEncoderGate:!health.quality.transformPressure&&!thermalStep&&!sendPressure&&visualObservation.currentFps!==null,primedPictureGate:target===1&&videoCap===startupCameraBps&&!probing&&!thumbnail&&!improve,primedDeliveryGate:!!primedCurrentDelivery,primedRepairLossRange:Number.isFinite(cur.vRemoteLoss)&&cur.vRemoteLoss>=0.08&&cur.vRemoteLoss<0.20,primedLegacyFastLossless:!!fast&&fast.received===fast.sent,primedLegacyPublisherLossless:!!primedPublisher&&primedPublisher.received===primedPublisher.sent,startupAdjustmentHold:!!startupConcealmentHold,startupAdjustmentVideoGate:cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss>=0&&cur.vRemoteLoss<0.01,startupAdjustmentRouteGate:quality===null&&!!primedCamera&&!repaired&&lastHandoverAt===null&&boundedBaseRouteLive&&canonicalTransportOk&&canonicalFlowing&&speechCarriesBase&&canonicalWireRawOk&&target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve&&videoProgress&&!!cur.videoSender&&cur.videoSender===prev?.videoSender&&!health.quality.transformPressure&&!thermalStep&&!sendPressure,startupAdjustmentSpeechGate:!!health.audio.sampledNetEq&&!!health.audio.freshPlayout&&!canonicalSevereReceive&&!health.audio.lossPressure&&!health.audio.lossUncertain&&!health.audio.queuePressure&&!!canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&Number.isInteger(canonicalRecv.received)&&canonicalRecv.received>=10&&Number.isInteger(canonicalRecv.lost)&&canonicalRecv.lost<=0&&Number.isFinite(concealment)&&concealment<20&&Number.isFinite(health.neteq.last?.jbMs)&&health.neteq.last.jbMs<300&&Number.isFinite(health.neteq.last?.discarded)&&health.neteq.last.discarded<=canonicalRecv.received*0.08&&cur.aRemoteFresh&&!canonicalEcho&&canonicalLoss!==null&&canonicalLoss>=0&&canonicalLoss<0.08,startupAdjustmentPublisherGate:!!currentCadenceReceipt&&!!fast&&fast.received<=fast.sent&&fast.received>=fast.sent-1&&Number.isFinite(fast.since)&&fast.since>=startupPrimeAt&&canonicalDeliveryMeasured&&canonicalDeliverySample===receipt?.publisherMotion&&canonicalDeliverySample.sent>=30&&canonicalDeliverySample.sent>fast.sent&&canonicalDeliverySample.received<=canonicalDeliverySample.sent&&canonicalDeliverySample.received>=canonicalDeliverySample.sent-1&&Number.isFinite(canonicalDeliverySample.since)&&canonicalDeliverySample.since>=startupPrimeAt&&canonicalDeliverySample.since<=fast.since}');
// Record before AND after the existing return owner mutates its streak. The
// existing code distinguishes independent/current held RR from echo-only;
// no report sequence, packet identity or raw media input is emitted.
const returnStreak='voiceFirstReports,voiceFirstElapsedMs:voiceFirstSince>0?Math.max(0,now-voiceFirstSince):null,voiceFirstReportAgeMs:voiceFirstReportAt>0?Math.max(0,now-voiceFirstReportAt):null,voiceFirstCandidate:!!voiceFirstCandidate,accumulateVoiceProof:!!accumulateVoiceProof,cappedSpeechProof:!!cappedSpeechProof,overlapRetired:!!overlapRetired,keepReturnProof:!!keepReturnProof,remoteFresh:cur.aRemoteFresh,freshHeldClean:!!vfFreshHeldClean,heldSubSevere:!!vfHeldSubSevere,provedEcho:!!vfProvedEcho,reportCountEligible:!!(accumulateVoiceProof&&(cur.aRemoteFresh||vfFreshHeldClean||vfHeldSubSevere)),echoOnly:!!(accumulateVoiceProof&&!cur.aRemoteFresh&&!vfFreshHeldClean&&!vfHeldSubSevere&&vfProvedEcho&&voiceFirstSince>0)';
p('webrtc_session.js','returnStreakBefore','adaptNativeSender',
  'now>=baseReturnProof.reportAt&&now-baseReturnProof.reportAt<=2400;',`{${returnStreak}}`);
p('webrtc_session.js','returnStreakAfter','adaptNativeSender',
  '}else if(accumulateVoiceProof&&vfProvedEcho&&voiceFirstSince>0){\n      voiceFirstReportAt=now;\n    }',`{${returnStreak}}`);
p('webrtc_session.js','returnGate','adaptNativeSender',
  '(!calmRepairEcho||voiceFirstPicture||vfProvedEcho)&&(!repairProofNeeded||currentRepairProof);',
  `{${returnStreak},resumeBase:!!resumeBase,repairProofNeeded:!!repairProofNeeded,currentRepairProof:!!currentRepairProof,historicSevere:!!historicSevere,boundedEchoReturn:!!vfBoundedEchoReturn,calmRepairEcho:!!calmRepairEcho,voiceFirstPicture:!!voiceFirstPicture,remoteLoss:cur.aRemoteLoss,lastOutboundSevereAgeMs:Number.isFinite(lastOutboundSevereAt)&&lastOutboundSevereAt>0?Math.max(0,now-lastOutboundSevereAt):null}`);

const cameraProof='localHealthy:canonicalLocalOk,remoteHealthy:canonicalRemoteOk,routeAlive:signals.routeAlive,wireFits:canonicalWireRawOk,measured:canonicalDeliveryMeasured,loss:canonicalLoss,videoLoss:cur.vRemoteLoss,bwe:validBwe?bwe/1000:null,hidden:document.hidden,active:existingCamera,localReceiveLoss:canonicalRecvRatio,receiveLost:canonicalRecv?.lost,receiveReceived:canonicalRecv?.received,receiveElapsed:canonicalRecv?.elapsed,receiveExact:canonicalRecv?.exact,localConcealedPct:playout?.concealedPct,queuePressure:health.audio.queuePressure,lossPressure:health.audio.lossPressure,lossUncertain:health.audio.lossUncertain,freshPlayout:health.audio.freshPlayout,deliveryRatio:canonicalDeliveryRatio,deliveryAgeMs:canonicalDeliveryMeasured&&Number.isFinite(canonicalDeliverySample?.at)?Math.max(0,now-canonicalDeliverySample.at):null,remoteFresh:cur.aRemoteFresh,remoteEcho:canonicalEcho,severeTicks:severeLossTicks,cleanReports,activeConsentHold:signals.activeConsentHold,routeTransportOk:routeContext.transportOk,physicalConnected:routeContext.physicalConnected,pairOk:routeContext.pairOk,pairChanged:health.pairChanged,repairMatches:!repaired||repaired.pairId===selectedPairId,pairState:cur.pair,iceState:cur.ice,dtlsState:cur.dtls,consentAdvanced:Number.isSafeInteger(cur.resp)&&Number.isSafeInteger(prev?.resp)&&cur.resp>prev.resp,consentAge:Number.isSafeInteger(cur.resp)&&Number.isSafeInteger(prev?.resp)&&cur.resp>prev.resp?0:lastConsentAt?Math.max(0,now-lastConsentAt):null,deliverySource:deliveryEvidence.source,constrainedHold:!!constrainedHold,constrainedReturn:!!constrainedReturn,pausedWireReady:!!pausedWireReady,constrainedPayload:constrainedHold?.payloadBps,constrainedFps:constrainedHold?.fps,localRoundingWithMotion:!!localRoundingWithMotion,verifiedReceiptGap:!!verifiedReceiptGap,missingPublisher:!!missingPublisher,noCurrentPartialDeficit:!!noCurrentPartialDeficit,remoteReportAgeMs:cur.aRemoteAgeMs,heldMergePresent:!!receipt?.merge,heldMergeRaw:receipt?.merge?.raw,heldMergeFraction:receipt?.merge?.merged,heldMergeAgeMs:receipt?.merge?now-receipt.merge.observedAt:null,heldMergeBorrowed:!!receipt?.merge?.heldSerial,downlinkPresent:!!direction,downlinkAgeMs:direction?now-direction.observedAt:null,downlinkFraction:direction?.fraction,downlinkRecoveryPresent:!!receipt?.downlinkRecovery,downlinkIntervalPresent:!!audioInterval,downlinkExpected:audioInterval?.expected,downlinkLost:audioInterval?.lost,downlinkIntervalMatches:!!audioInterval&&!!direction&&audioInterval.serial===direction.serial&&audioInterval.observedAt===direction.observedAt,measuredBoundaryCredit:!!measuredBoundaryCredit,boundaryLocalCredit:!!speechBoundaryState.localCredit,measuredLocalSuccessor,speechPauseOwned:!!speechPause,speechPauseReady:!!speechPauseReady,speechPauseReturn:!!speechPausePlan&&target===1,speechPauseReason:speechPauseProof.reason??(speechPauseReady&&!speechPausePlan?"pause-wire":null),speechPauseAgeMs:speechPause?now-speechPause.at:null,recoveryPlayoutPresent:!!recoveryPlayout,recoveryPlayoutPostPause:!!speechPause&&!!recoveryPlayout&&recoveryPlayout.from>=speechPause.at,publisherPostPause:!!speechPause&&!!pm&&pm.since>=speechPause.at,subscriberPostPause:!!speechPause&&!!direction&&direction.observedAt>speechPause.at';
p('webrtc_session.js','boundaryEvidence','adaptNativeSender','const boundaryLossHold=speechBoundaryState.hold;',
  '{boundaryEligible:!!boundaryEligible,boundaryFreshClean:!!freshBoundaryClean,boundaryUsed:!!speechBoundaryState.used,held:!!boundaryLossHold,measuredBoundaryCredit:!!measuredBoundaryCredit,boundaryLocalCredit:!!speechBoundaryState.localCredit,measuredLocalSuccessor}');
// Observe the *pre-mutation* rejection predicates. Report one ordered,
// allowlisted reason for each gate (owner context, anchor mint, retirement).
// The real scopeStatus and anchor admission remain the only authorities.
p('webrtc_session.js','floorOwnerEligibility','adaptNativeSender',
  'const floorOwnerStatus=mediaArbiter.speechPauseScopeStatus(floorLifecycle,speechPauseScope,now);',
  '{ownerPhase:floorLifecycle?.kind??"none",floorOwnerStatus,speechOwnerContext,deliverySource:deliveryEvidence.source,floorContextReject:!cameraTrackOwned?"camera-owner":!routeContext.physicalConnected?"route-disconnected":cur.pair!=="succeeded"&&cur.pair!=="in-progress"?"pair-state":configuredTracks.get(canonicalLiveSender)!==canonicalTrack?"not-configured":cameraDirty?"camera-dirty":pc.__ucrTunnelHold?"tunnel-hold":document.hidden?"hidden":cur.videoCpuLimited?"encoder-cpu":qualityProbing?"probe":smallPicture?"small-picture":"none",floorAnchorReject:!speechOwnerContext?"owner-context":!canonicalFlowing?"not-flowing":!appliedSpeechFloor?"not-applied-floor":!routeContext.verifiedRoute?"route-unverified":!canonicalSpeechHealthy?"speech":!canonicalWireRawOk?"wire":!deliveryEvidence.publisherCurrent?"publisher":health.audio.queuePressure?"queue":!mediaArbiter.sameSpeechPauseScope({...speechPauseScope,at:now},speechPauseScope,now)?"scope":"none",floorRetireReason:floorLifecycle?.kind!=="active"&&floorLifecycle?.kind!=="speech"?"none":!speechOwnerContext?"owner-context":floorOwnerStatus!=="current"&&floorOwnerStatus!=="unobserved"?"scope":floorLifecycle.kind==="active"&&quality===0?"not-flowing":floorLifecycle.kind==="active"&&now-floorLifecycle.at>2500?"expired":floorLifecycle.kind==="speech"&&quality!==0?"resumed":"none"}');
p('webrtc_session.js','floorOwnerObserved','adaptNativeSender','const speechPauseAnchor=floorLifecycle?.kind==="active"?floorLifecycle:null;',
  '{ownerPhase:floorLifecycle?.kind??"none",floorOwnerStatus,speechOwnerContext,ownerAgeMs:floorLifecycle?now-floorLifecycle.at:null,provedFps:floorLifecycle?.provedFps,ownerAnchor:!!speechPauseAnchor}');
p('webrtc_session.js','floorOwnerCommitted','adaptNativeSender','}else if(target!==0&&floorLifecycle?.kind!=="active")floorLifecycle=null;',
  '{ownerPhase:floorLifecycle?.kind??"none",ownerAgeMs:floorLifecycle?now-floorLifecycle.at:null,provedFps:floorLifecycle?.provedFps,enteringAudioOnly,pausedSpeechCamera,ownerAnchor:!!speechPauseAnchor,cameraSettled,veto:diagnosticVeto,targetTier:target}');
p('webrtc_session.js','speechPauseEvidence','adaptNativeSender','const speechPauseReady=speechPauseProof.ok;',
  '{speechPauseOwned:!!speechPause,speechPauseReady,speechPauseReason:speechPauseProof.reason,speechPauseAgeMs:speechPause?now-speechPause.at:null,recoveryPlayoutPresent:!!recoveryPlayout,recoveryPlayoutPostPause:!!speechPause&&!!recoveryPlayout&&recoveryPlayout.from>=speechPause.at,publisherPostPause:!!speechPause&&!!pm&&pm.since>=speechPause.at,subscriberPostPause:!!speechPause&&!!direction&&direction.observedAt>speechPause.at,downlinkReceivedAgeMs:direction?now-direction.receivedAt:null,downlinkWithinWindows:!!direction&&!!recoveryPlayout&&!!pm&&direction.observedAt>=Math.max(recoveryPlayout.from,pm.since),downlinkIntervalPresent:!!audioInterval,downlinkExpected:audioInterval?.expected,downlinkLost:audioInterval?.lost,downlinkIntervalMatches:!!audioInterval&&!!direction&&audioInterval.serial===direction.serial&&audioInterval.observedAt===direction.observedAt}');
p('webrtc_session.js','cameraWaitReport','adaptNativeSender','cur.cameraWait="report";','{reason:"report",tier:target,waitElapsedMs:Math.max(0,now-videoReadySince),'+cameraProof+'}');
p('webrtc_session.js','cameraWaitReadiness','adaptNativeSender','cur.cameraWait="readiness";','{reason:"readiness",tier:target,waitRemainingMs:Math.max(0,3000-(now-videoReadySince)),veto:diagnosticVeto,'+cameraProof+'}');
p('webrtc_session.js','cameraDecision','adaptNativeSender','decisionContextHold:!!decisionContextHold};','{tier:target,reason:health.quality.cameraArbiter.reason,veto:diagnosticVeto,state:decision.mode,cap:decision.cap,waitElapsedMs:videoReadySince?Math.max(0,now-videoReadySince):null,'+cameraProof+'}');
p('webrtc_session.js','visualPlan','adaptNativeSender','videoCap=visualPlan.payloadBps;','{tier:target,cap:videoCap,fps:visualPlan.wideFps??visualPlan.lowFps,wire:visualPlan.wire?.requiredBps,wireFits:visualPlan.wire?.fits,wireShare:visualPlan.wire?.share,voiceReserveBps:visualPlan.wire?.voiceBps,repairEstimateMs:visualPlan.recovery?.framePlusRttEstimateMs,constrainedReturn:!!constrainedReturn,retainedRepairInterval:!!retainedRepairInterval}');
// The provisional visual plan is not the final sender geometry. Report the
// canonical final ledger and its actual commit/retirement outcome separately.
const finalWire='wireClassification:health.quality.cadenceProof.wireClassification,wirePlanState:health.quality.cadenceProof.wirePlanState,wireFits:health.quality.cadenceProof.wirePlan?.fits,wireShare:health.quality.cadenceProof.wirePlan?.share,voiceReserveBps:health.quality.cadenceProof.wirePlan?.voiceBps,wire:health.quality.cadenceProof.wirePlan?.requiredBps,wirePayloadBps:health.quality.cadenceProof.wirePlan?.payloadBps,wireFps:health.quality.cadenceProof.wirePlan?caps[target].maxFramerate:null,wireFramingBps:health.quality.cadenceProof.wirePlan?.framingBps,wireRepairBps:health.quality.cadenceProof.wirePlan?.repairReserveBps,wireAvailableBps:health.quality.cadenceProof.wirePlan?.availableBps,wireHeadroomBps:health.quality.cadenceProof.wirePlan?.headroomBps,repairEstimateMs:health.quality.cadenceProof.recoveryEstimate?.framePlusRttEstimateMs';
p('webrtc_session.js','cadenceEvidence','adaptNativeSender','cur.vRemoteLoss===null||cur.vRemoteLoss>=0.04?"video-report":"unproven-picture"};',
  '{visualMode:health.quality.cadenceProof.visualPlanMode,cadenceBlock:health.quality.cadenceProof.block,priorAppliedFps:health.quality.cadenceProof.appliedBefore,chosenFps:health.quality.cadenceProof.boundedChosen,roomFps:health.quality.cadenceProof.roomFps,receiptCurrent:health.quality.cadenceProof.receiptCurrent,independentHigh:health.quality.cadenceProof.independentHigh,retainedHigh:health.quality.cadenceProof.retainedHigh,measuredMotion:health.quality.cadenceProof.measuredMotion,returnCadence: speechPausePlan?.fps,'+finalWire+',sourceProduction:health.quality.cadenceProof.sourceProduction,sourceObservedFps:health.quality.cadenceProof.sourceObservedFps,sourceEncodedAdvanced:health.quality.cadenceProof.sourceEncodedAdvanced,sourceSealedAdvanced:health.quality.cadenceProof.sourceSealedAdvanced,deliveryQuality:health.quality.cadenceProof.deliveryQuality,deliveryReportFresh:health.quality.cadenceProof.deliveryReportFresh,primedRepairRetained:health.quality.cadenceProof.primedRepairRetained,primedPriorAppliedFps:health.quality.cadenceProof.primedPriorAppliedFps,primedRetentionCeiling:health.quality.cadenceProof.primedRetentionCeiling}');
p('webrtc_session.js','cameraWireRetained','adaptNativeSender','health.quality.cadenceProof.wirePlanState=same?"retained-parameters":"deferred";','{'+finalWire+'}');
p('webrtc_session.js','cameraWireDeferred','adaptNativeSender','health.quality.cadenceProof.wirePlanState="deferred";','{'+finalWire+'}');
p('webrtc_session.js','cameraWireRetired','adaptNativeSender','health.quality.cadenceProof.wirePlanState="retired";','{'+finalWire+'}');
p('webrtc_session.js','cameraWireSettled','adaptNativeSender','"retired":cameraSettled?"accepted-parameters":"unapplied";','{'+finalWire+'}');
p('webrtc_session.js','cameraWireFailed','adaptNativeSender','health.quality.cadenceProof.wirePlanState="unapplied";','{'+finalWire+'}');
p('webrtc_session.js','routeDecision','native RTP sampler','const fired=recoveryWanted&&!remoteAbsent&&presenceKnown&&scheduleWebRtcRetry(true)!==false;','{ownLegAlive,unhealthy,authenticatedMissing,wanted:!!recoveryWanted,fired:!!fired,delta:out,consentAge:lastConsentAt?now-lastConsentAt:null,relay:health.path.relayProtocol,network:health.path.networkType}');
p('media_visual.js','framePresented','ucrWatchNativeRtpVideo','events.push({seq:counters.rendered,presentedAt:presented,observedAt:observed});','{rendered:counters.rendered,presented,observed,hidden:document.hidden,openedVideo:window.__ucrNativeRtpE2ee?.openedVideo,ready:e2eeAdapterReady,active:mediaActive}');
p('media_visual.js','visibleVideoResume','ucrResumeVisibleNativeVideo','if(resume)video.play().catch(()=>{});','{wanted:resume,ready:true,active:mediaActive,hidden:document.hidden}');
p('media_arbiter.js','speechQuorum','evaluateSpeechQuorum','!remoteOk ? "remote-speech" : !deliveryOk ? "motion-sample" : null;','{reason,localHealthy:localOk,routeAlive:transportOk,loss:remoteLoss,measured:deliveryMeasured}');
p('media_arbiter.js','cameraBudget','evaluateBaseCameraWire','videoPayloadBps: cameraBps, framingBps, repairReserveBps: 0});','{bwe,cap:cameraBps,wire:requiredWireBps,wireFits:ok}');
p('media_arbiter.js','cameraHold','stepArbiter','const cleanSince = clean ? (state?.cleanSince ?? now) : null;','{held,paused:admission?.paused,loss,ratio,routeAlive,localHealthy:localAudioHealthy,bwe,wire:budget}');
for(const [file,s] of Object.entries(base)){
  if(file==='client.html')continue;
  let content=s;
  for(const edit of (edits[file]??[]).sort((a,b)=>b.pos-a.pos))content=content.slice(0,edit.pos)+edit.code+content.slice(edit.pos);
  if(file==='media_diagnostics.js')content+='\n'+readFileSync(join(here,'sidecar.js'),'utf8').replace('__UCR_TRACE_MANIFEST__',JSON.stringify({sourceSha,files,sites}));
  writeFileSync(join(output,file),content);
}
const html=base['client.html'].replace(/(src="\.\/([\w-]+\.js)" defer integrity=")sha256-[^"]*/g,(whole,prefix,name)=>{
  if(!Object.hasOwn(base,name))return whole;
  return prefix+'sha256-'+createHash('sha256').update(readFileSync(join(output,name))).digest('base64');
});
writeFileSync(join(output,'client.html'),html);
console.log(`UCR test-only trace ${sourceSha.slice(0,12)}: ${Object.keys(sites).length} source-bound observation points`);
