import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,rmSync,copyFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
const root=resolve(import.meta.dirname,'..');
const staticDir=join(root,'crates/ucr-realtime-web/static');
const generator=join(root,'tools/field_trace/generate.mjs');
const files=['client.html','client.js','webrtc_session.js','media_diagnostics.js','media_arbiter.js','transport_route.js','media_recovery.js','media_audio.js','media_devices.js','media_visual.js','media_peer.js','media_rtp_observation.js'];
const original=Object.fromEntries(files.map(f=>[f,readFileSync(join(staticDir,f),'utf8')]));
function generate(t){const d=mkdtempSync(join(tmpdir(),'ucr-trace-contract-'));t.after(()=>rmSync(d,{recursive:true,force:true}));execFileSync(process.execPath,[generator,staticDir,d]);return d;}
test('debug-only generated assets preserve original line numbering and match SRI',t=>{
  const d=generate(t);const html=readFileSync(join(d,'client.html'),'utf8');
  for(const name of files.slice(1)){
    const source=readFileSync(join(d,name),'utf8');
    const hash=createHash('sha256').update(source).digest('base64');
    assert.ok(html.includes(`src="./${name}" defer integrity="sha256-${hash}"`));
    execFileSync(process.execPath,['--check',join(d,name)]);
    if(name!=='media_diagnostics.js')assert.equal(source.split('\n').length,original[name].split('\n').length);
    assert.equal(readFileSync(join(staticDir,name),'utf8'),original[name]);
    assert.doesNotMatch(original[name],/__ucrFieldTrace/, 'normal source has no hooks');
  }
  assert.equal(readFileSync(join(staticDir,'client.html'),'utf8'),original['client.html']);
  assert.throws(()=>execFileSync(process.execPath,[generator,staticDir,staticDir],{stdio:'pipe'}));
  const rust=readFileSync(join(root,'crates/ucr-realtime-web/src/main.rs'),'utf8');
  assert.match(rust,/#\[cfg\(not\(feature = "field-trace"\)\)\]\s*const CLIENT_JS/);
  assert.match(rust,/#\[cfg\(feature = "field-trace"\)\]\s*const CLIENT_JS/);
  assert.match(rust,/#\[cfg\(not\(feature = "field-trace"\)\)\]\s*const MEDIA_VISUAL_JS/);
  assert.match(rust,/#\[cfg\(feature = "field-trace"\)\]\s*const MEDIA_VISUAL_JS/);
  assert.match(rust,/#\[cfg\(not\(feature = "field-trace"\)\)\]\s*const MEDIA_PEER_JS/);
  assert.match(rust,/#\[cfg\(feature = "field-trace"\)\]\s*const MEDIA_PEER_JS/);
  assert.match(rust,/#\[cfg\(not\(feature = "field-trace"\)\)\]\s*const MEDIA_RTP_OBSERVATION_JS/);
  assert.match(rust,/#\[cfg\(feature = "field-trace"\)\]\s*const MEDIA_RTP_OBSERVATION_JS/);
  assert.match(rust,/UCR_ENABLE_FIELD_TRACE_TEST/);
});
test('manual start, exact original source point, allowlisted typed values, no trace when disabled',t=>{
  const d=generate(t),generated=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const marker=generated.indexOf('// Generated test-only build.');assert.ok(marker>=0);
  const sidecar=generated.slice(generated.lastIndexOf(';(()=>{',marker));
  let now=1000,timer=null,sets=0,clears=0;
  const c={performance:{now:()=>now},document:{hidden:false,getElementById:()=>null},window:{},setInterval:fn=>{timer=fn;sets++;return 1;},clearInterval:()=>{clears++;timer=null;}};
  vm.runInNewContext(sidecar,c);const trace=c.__ucrFieldTrace;
  trace.point('cameraDecision',{loss:0});assert.equal(trace.exportTrace().rows.length,0);assert.equal(sets,0);
  trace.start();now+=1.234;trace.point('cameraDecision',{loss:0.0058,tier:0,reason:'motion-sample',remoteReportAgeMs:4000,heldMergePresent:false,downlinkPresent:false,heldMergeBorrowed:false,downlinkRecoveryPresent:false,heldMergeRaw:null,downlinkFraction:null,reportSerial:'SUPERSECRET',token:'SUPERSECRET',ip:'185.100.10.1',network:'bad secret string',bwe:472});
  trace.point('playoutWindow',{earlyBaseline:true,baselinePresent:false,receiverKnown:true,priorReceiverKnown:false,sameReceiver:false,reportAdvanced:false,comparable:false,counterRollback:false,outputCounterAvailable:true,sampledNetEq:false,adapterReady:true,adapterOpenedDelta:41,receivePacketDelta:42,neteqSamplesDelta:48000,neteqEmittedDelta:46000,neteqConcealedDelta:240,sampleElapsedMs:1000,receiverId:'SUPERSECRET',ssrc:'SUPERSECRET'});
  trace.point('playoutProof',{earlyBaseline:true,freshPlayout:true,sampledNetEq:true,adapterOpenedDelta:42,neteqEmittedDelta:46000,neteqSamplesDelta:48000,neteqConcealedDelta:240,concealment:.5,buffer:35});
  trace.point('boundaryEvidence',{boundaryEligible:false,boundaryUsed:true,measuredBoundaryCredit:true,boundaryLocalCredit:true,measuredLocalSuccessor:false});
  trace.point('speechPauseEvidence',{speechPauseOwned:true,speechPauseReady:false,speechPauseReason:'subscriber-window',
    speechPauseAgeMs:1000,recoveryPlayoutPresent:true,recoveryPlayoutPostPause:true,publisherPostPause:true,
    downlinkIntervalPresent:true,downlinkExpected:50,downlinkLost:2,downlinkIntervalMatches:false,subscriberPostPause:false,
    receiverId:'SUPERSECRET',serial:'SUPERSECRET'});
  trace.point('speechPauseEvidence',{speechPauseReason:'SUPERSECRET'});
  trace.point('floorOwnerEligibility',{floorContextReject:'SUPERSECRET',floorAnchorReject:'SUPERSECRET',floorRetireReason:'SUPERSECRET',mid:'SUPERSECRET'});
  trace.point('encoderStatsCandidate',{candidateActiveKnown:'SUPERSECRET',candidateInactive:7,candidateCameraMidMatches:'SUPERSECRET',ssrc:'SUPERSECRET'});
  trace.point('floorOwnerObserved',{ownerPhase:'active',floorOwnerStatus:'unobserved',speechOwnerContext:true,ownerAgeMs:1000,provedFps:10,ownerAnchor:true,publisherGeneration:'SUPERSECRET'});
  trace.point('floorOwnerCommitted',{ownerPhase:'speech',ownerAgeMs:0,provedFps:10,enteringAudioOnly:true,pausedSpeechCamera:true,cameraSettled:true,targetTier:0,ownerAnchor:true,veto:'local-speech'});
  trace.point('cadenceEvidence',{visualMode:'constrained-return',cadenceBlock:'speech-report',priorAppliedFps:5,chosenFps:10,roomFps:15,receiptCurrent:true,returnCadence:10,wireFits:true,trackId:'SUPERSECRET',sourceProduction:'current',deliveryQuality:'loss',sourceObservedFps:13,primedPriorAppliedFps:12,primedRetentionCeiling:10,sourceEncodedAdvanced:true,sourceSealedAdvanced:true,deliveryReportFresh:true,primedRepairRetained:true});
  trace.point('voiceReanswer',{ptime:40,continuousVoice:true,trackId:'SUPERSECRET'});
  trace.point('cadenceEvidence',{visualMode:'SUPERSECRET',cadenceBlock:'SUPERSECRET'});
  trace.point('cadenceEvidence',{visualMode:'tcp-capacity-probe',chosenFps:2,wireFits:true});
  trace.point('cadenceEvidence',{visualMode:'tcp-capacity-unfit',chosenFps:0,wireFits:false});
  trace.diagnostic('Network suspension; secret: SUPERSECRET','lifecycle');
  trace.sample({samples:7,last:{bweKbps:265,rttMs:180,sourceVideoDelta:3,encodedVideoDelta:0,sealedVideoDelta:0,openedVideoDelta:2,openedAudioDelta:45,cameraIntent:true,videoEncodingActive:false,pair:'succeeded',audioReportFresh:true,sfuAudioStallMs:0},audio:{freshPlayout:true,sampledNetEq:true,gapMs:100},quality:{appliedCameraCapBps:16000,videoFps:2,cameraArbiter:{baseVeto:'remote-speech'},videoSendDelayMs:12},video:{decodedFps:5},voice:{measuredWireBps:102522},neteq:{last:{concealedPct:4.68}}});
  assert.equal(trace.mark('wifi-to-mobile','before'),true);
  assert.equal(trace.mark('vpn-enable','after'),true);
  assert.equal(trace.mark('wifi-to-mobile','verified'),false);
  assert.equal(trace.mark('SUPERSECRET','before'),false);
  assert.equal(trace.mark('variable-network','before',1,5,180,true),true);
  assert.equal(trace.mark('variable-network','verified',1,5,180,true),true);
  assert.equal(trace.mark('variable-network','after',1,5,180,'SUPERSECRET'),false);
  assert.equal(trace.mark('failure-observation','before',1,5,180,true),true);
  assert.equal(trace.mark('failure-observation','after',1,5,180,true),true);
  assert.equal(trace.mark('failure-observation','verified',1,5,180,true),false);
  trace.point('transportObservation',{routeAlive:false,privacyBlocked:true,privateMode:true,trafficAdvancing:true,relay:'unverified',pairId:'SUPERSECRET'});
  trace.point('recoveryReplacement',{failedNegotiatedRoute:true,iceState:'disconnected',phase:'peer-rebuild',owner:'SUPERSECRET'});
  now+=101;timer();trace.stop();trace.point('cameraDecision',{loss:0});
  assert.equal(trace.mark('vpn-disable','after'),false);
  const out=trace.exportTrace(),event=out.rows.find(r=>r.event==='cameraDecision');
  const transport=out.rows.find(r=>r.event==='transportObservation');
  const recovery=out.rows.find(r=>r.event==='recoveryReplacement');assert.equal(recovery.source.file,'media_recovery.js');assert.equal(recovery.failedNegotiatedRoute,true);assert.equal(recovery.iceState,'disconnected');assert.ok(!('owner' in recovery));
  const voice=out.rows.find(r=>r.event==='voiceReanswer');assert.equal(voice.source.file,'media_audio.js');assert.equal(voice.ptime,40);assert.ok(!('trackId' in voice));
  assert.equal(transport.source.file,'transport_route.js');assert.equal(transport.privacyBlocked,true);assert.equal(transport.pairId,undefined);
  assert.equal(event.source.file,'webrtc_session.js');assert.equal(event.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf('decisionContextHold:!!decisionContextHold};')).split('\n').length);
  assert.equal(event.reason,'motion-sample');assert.equal(event.remoteReportAgeMs,4000);assert.equal(event.heldMergePresent,false);assert.equal(event.downlinkPresent,false);assert.equal(event.heldMergeRaw,null);assert.equal(event.reportSerial,undefined);assert.equal(event.loss,.006);assert.ok(Math.abs(event.ms-1.234)<1e-6);assert.equal(event.bwe,472);
  assert.equal(out.originalSources['webrtc_session.js'].sha256,createHash('sha256').update(original['webrtc_session.js']).digest('hex'));
  const json=JSON.stringify(out);for(const privateTerm of ['SUPERSECRET','185.100.10.1','bad secret string'])assert.ok(!json.includes(privateTerm));
  const sample=out.rows.find(r=>r.event==='rtp-sample');
  assert.equal(sample.bweKbps,265);assert.equal(sample.rtt,180);assert.equal(sample.captureDelta,3);assert.equal(sample.encodedDelta,0);
  assert.equal(sample.sealedVideoDelta,0);assert.equal(sample.openedAudio,45);assert.equal(sample.cap,16000);assert.equal(sample.reason,'remote-speech');
  assert.equal(sample.measuredWireBps,102522);assert.equal(sample.audioReportFresh,true);assert.equal(sample.phase,'succeeded');
  const window=out.rows.find(r=>r.event==='playoutWindow'),proof=out.rows.find(r=>r.event==='playoutProof');
  assert.equal(window.earlyBaseline,true);assert.equal(window.baselinePresent,false);assert.equal(window.receiverKnown,true);assert.equal(window.comparable,false);assert.equal(window.sampleElapsedMs,1000);assert.equal(window.receiverId,undefined);assert.equal(window.ssrc,undefined);
  assert.equal(proof.earlyBaseline,true);assert.equal(proof.freshPlayout,true);assert.equal(proof.neteqEmittedDelta,46000);assert.equal(proof.concealment,.5);
  for(const [row,anchor] of [[window,'a.gapMs=null;'],[proof,'a.freshPlayout=a.sampledNetEq&&emitted>0&&opened>0&&samples>concealed;']])assert.equal(row.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf(anchor)).split('\n').length);
  const boundary=out.rows.find(r=>r.event==='boundaryEvidence'),pauses=out.rows.filter(r=>r.event==='speechPauseEvidence');
  assert.equal(boundary.boundaryLocalCredit,true);assert.equal(boundary.boundaryUsed,true);assert.equal(boundary.measuredLocalSuccessor,false);
  assert.equal(pauses[0].speechPauseReason,'subscriber-window');assert.equal(pauses[0].downlinkExpected,50);
  assert.equal(pauses[0].downlinkLost,2);assert.equal(pauses[0].downlinkIntervalMatches,false);assert.equal(pauses[1].speechPauseReason,undefined);
  assert.equal(pauses[0].receiverId,undefined);assert.equal(pauses[0].serial,undefined);
  for(const [row,anchor] of [[boundary,'const boundaryLossHold=speechBoundaryState.hold;'],[pauses[0],'const speechPauseReady=speechPauseProof.ok;']])
    assert.equal(row.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf(anchor)).split('\n').length);
  const malformedFloor=out.rows.find(r=>r.event==='floorOwnerEligibility'),malformedCandidate=out.rows.find(r=>r.event==='encoderStatsCandidate');
  for(const key of ['floorContextReject','floorAnchorReject','floorRetireReason','mid'])assert.equal(malformedFloor[key],undefined);
  for(const key of ['candidateActiveKnown','candidateInactive','candidateCameraMidMatches','ssrc'])assert.equal(malformedCandidate[key],undefined);
  const observed=out.rows.find(r=>r.event==='floorOwnerObserved'),committed=out.rows.find(r=>r.event==='floorOwnerCommitted'),cadences=out.rows.filter(r=>r.event==='cadenceEvidence');
  assert.equal(observed.ownerPhase,'active');assert.equal(observed.floorOwnerStatus,'unobserved');assert.equal(observed.provedFps,10);
  assert.equal(observed.publisherGeneration,undefined);assert.equal(committed.ownerPhase,'speech');assert.equal(committed.pausedSpeechCamera,true);
  assert.equal(cadences[0].visualMode,'constrained-return');assert.equal(cadences[0].chosenFps,10);assert.equal(cadences[0].trackId,undefined);
  assert.equal(cadences[0].sourceProduction,'current');assert.equal(cadences[0].deliveryQuality,'loss');assert.equal(cadences[0].sourceObservedFps,13);assert.equal(cadences[0].primedRetentionCeiling,10);assert.equal(cadences[0].primedRepairRetained,true);
  assert.equal(cadences[1].visualMode,undefined);assert.equal(cadences[1].cadenceBlock,undefined);
  assert.equal(cadences[2].visualMode,'tcp-capacity-probe');assert.equal(cadences[2].chosenFps,2);assert.equal(cadences[2].wireFits,true);
  assert.equal(cadences[3].visualMode,'tcp-capacity-unfit');assert.equal(cadences[3].wireFits,false);
  for(const [row,anchor] of [[observed,'const speechPauseAnchor=floorLifecycle?.kind==="active"?floorLifecycle:null;'],
      [committed,'}else if(target!==0&&floorLifecycle?.kind!=="active")floorLifecycle=null;'],
      [cadences[0],'cur.vRemoteLoss===null||cur.vRemoteLoss>=0.04?"video-report":"unproven-picture"};']])
    assert.equal(row.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf(anchor)).split('\n').length);
  const marked=out.rows.filter(r=>r.event==='scenario-marker');
  assert.equal(marked.length,6);assert.ok(marked.every(r=>r.source===null));
  assert.equal(marked[0].markerOrigin,'operator');assert.equal(marked[0].configuredRttMs,null);
  assert.equal(marked[2].markerOrigin,'fixture');assert.equal(marked[2].configuredRttMs,180);
  assert.equal(marked[2].affected,true);
  assert.equal(sets,1);assert.equal(clears,1);assert.equal(out.active,false);assert.equal(out.rows.filter(r=>r.event==='cameraDecision').length,1);
  assert.ok(out.rows.some(r=>r.event==='cached-counters'&&r.delta===102.234));
});

test('generated physical owner traces its real capture, switch and release without exporting identities',async t=>{
  const d=generate(t),diagnostics=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const mark=diagnostics.indexOf('// Generated test-only build.');
  const sidecar=diagnostics.slice(diagnostics.lastIndexOf(';(()=>{',mark));
  const owner=readFileSync(join(d,'media_devices.js'),'utf8');
  let now=1000,calls=0;
  const issued=[];
  const track=kind=>{const t={kind,enabled:true,readyState:'live',label:'SUPERSECRET-label',
    getSettings:()=>({deviceId:'SUPERSECRET-device',groupId:'SUPERSECRET-group'}),stop(){t.readyState='ended';}};issued.push(t);return t;};
  const stream=initial=>{const tracks=[...initial];return {getTracks:()=>[...tracks],getAudioTracks:()=>tracks.filter(x=>x.kind==='audio'),
    getVideoTracks:()=>tracks.filter(x=>x.kind==='video'),addTrack:x=>tracks.push(x),removeTrack:x=>tracks.splice(tracks.indexOf(x),1)};};
  const sender={track:null,async replaceTrack(t){sender.track=t;}};
  const transceiver={receiver:{track:{kind:'audio'}},sender,direction:'sendrecv'};
  const c={performance:{now:()=>now},document:{hidden:false,getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){},
    sessionActive:true,mediaActive:true,mediaCaptureGeneration:0,sessionLifecycleGeneration:1,localStream:null,localMediaPromise:null,earlyLocalCapture:false,
    navigator:{mediaDevices:{async getUserMedia(constraints){calls++;now+=2;return stream([...(constraints.audio?[track('audio')]:[]),...(constraints.video?[track('video')]:[])]);}}},
    localStorage:{getItem:()=>JSON.stringify({mic:true,video:true})},policyAllows:()=>true,
    ui:{localVideo:{},mic:{value:''},camera:{value:''},status:{}},ucrNativeRtpMode:true,
    peer:{__ucrNativeRtpTransforms:true,getTransceivers:()=>[transceiver]},e2eeChannel:null,
    refreshLocalMediaControls(){},startActiveSpeakerMonitoring:async()=>{},ucrRecordDiagnostic(){},ucrShortHash:()=> 'SUPERSECRET-hash'};
  vm.runInNewContext(sidecar,c);vm.runInNewContext(owner,c);
  c.__ucrFieldTrace.start();
  const captured=await c.ensureLocalMedia(false);sender.track=captured.getAudioTracks()[0];
  vm.runInNewContext('ucrMicExplicitId="SUPERSECRET-explicit"',c);await c.replaceLocalTrack('audio');
  c.sessionActive=false;c.stopLocalCapture();c.__ucrFieldTrace.stop();
  assert.equal(calls,2);assert.ok(issued.every(t=>t.readyState==='ended'));assert.equal(c.localStream,null);
  const out=c.__ucrFieldTrace.exportTrace(), rows=out.rows.filter(r=>r.event.startsWith('device'));
  assert.deepEqual(Array.from(rows,r=>r.event),['deviceCaptureRequest','deviceCaptureCommit','deviceSwitchBegin','deviceSwitchCommit','deviceStop']);
  const anchors=['const requestAudio=audioAllowed&&preferred.mic,requestCamera=cameraAllowed&&preferred.video;','localStream=captured;ui.localVideo.srcObject=captured;',
    'const started=performance.now(),label=kind==="audio"?"Microphone":"Camera";',
    'slot.count++;slot.lastResult="ok";slot.lastMs=Math.round(performance.now()-started);slot.lastAt=Date.now();','function stopLocalCapture(){'];
  rows.forEach((row,i)=>{assert.equal(row.source.file,'media_devices.js');assert.equal(row.source.line,original['media_devices.js'].slice(0,original['media_devices.js'].indexOf(anchors[i])).split('\n').length);});
  assert.equal(rows[0].captureAudio,true);assert.equal(rows[0].captureVideo,true);
  assert.equal(rows[1].audioOnlyFallback,false);assert.equal(rows[3].publishedSenders,1);assert.equal(rows[3].phase,'audio');
  assert.equal(out.originalSources['media_devices.js'].sha256,createHash('sha256').update(original['media_devices.js']).digest('hex'));
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test('actual generated encoder, publisher and independent return predicates explain refusals without identifiers',async t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8'),session=readFileSync(join(d,'webrtc_session.js'),'utf8');
  const mark=diag.indexOf('// Generated test-only build.');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',mark));
  const mediaArbiter=await import(new URL('../crates/ucr-realtime-web/static/media_arbiter.js',import.meta.url));
  const part=(begin,end)=>{const a=session.indexOf(begin),b=session.indexOf(end,a+begin.length);assert.ok(a>=0&&b>a,begin);return session.slice(a,b);};
  let tick=1000;
  const c={performance:{now:()=>tick},document:{hidden:false,getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){},mediaArbiter};
  vm.runInNewContext(sidecar,c);c.__ucrFieldTrace.start();
  const observation=readFileSync(join(d,'media_rtp_observation.js'),'utf8');
  vm.runInNewContext(observation,c);
  const observer=c.ucrCreateRtpObservation({readE2ee:()=>({}),readIce:()=>"connected",isDirect:()=>true,hasLiveScreen:()=>false});
  const camera={track:{kind:'video',enabled:true,muted:false,readyState:'live'}};
  const screen={__ucrScreen:true,track:{kind:'video',enabled:true,muted:false,readyState:'live'}};
  const transceivers=[{sender:screen,receiver:{track:{kind:'video'}},mid:'SUPERSECRET-screen-mid'},{sender:camera,receiver:{track:{kind:'video'}},mid:'SUPERSECRET-camera-mid'}];
  Object.assign(c,{pc:{getSenders:()=>[screen,camera],getTransceivers:()=>transceivers},observation:observer,
    stats:[
      {type:'outbound-rtp',kind:'video',id:'SUPERSECRET-encoder',ssrc:987654321,framesEncoded:12,active:true,mid:'SUPERSECRET-camera-mid'},
      {type:'outbound-rtp',kind:'video',id:'SUPERSECRET-second',ssrc:123456789,framesEncoded:10,active:false,mid:'SUPERSECRET-screen-mid'},
      {type:'outbound-rtp',kind:'video',id:'SUPERSECRET-retired',ssrc:123456790,framesEncoded:3}],now:tick,prev:null,quality:1});
  // Run the real generated collection invocation: MID relationship uses the
  // same live-camera selector as adaptNativeSender and never reaches output.
  const call=part('const {cur,seenReports,videoRtp,hasRelayCandidate,bestDelta}=observation.collect(', 'const transport=ucrSelectedIceTransport(stats);');
  Object.assign(c,{sampledParameterEpoch:1,parameterEpoch:1,sampledActivation:1,e2eeActivationGeneration:1,traceSampledAudioScope:c.__ucrFieldTrace.audioScope(c.pc),cameraStatsScope:null});
  c.traceCameraSample=c.__ucrFieldTrace.cameraSample(c.pc,c.__ucrFieldTrace.cameraScope(c.pc),1,1);
  vm.runInNewContext('{'+call+';this.result=cur;}',c);
  assert.equal(c.result.primeVideoSender,null);
  transceivers.push({sender:camera,mid:'SUPERSECRET-ambiguous-mid'});
  c.stats=[c.stats[0]];c.traceCameraSample=c.__ucrFieldTrace.cameraSample(c.pc,c.__ucrFieldTrace.cameraScope(c.pc),1,1);vm.runInNewContext('{'+call+';this.result=cur;}',c);
  const sourceProof=part('const visualObservation=mediaArbiter.readVisualCadenceObservation(', '// Existing clean-delivery rewards');
  const row={hasEncodedCounter:true,primeVideoSender:'SUPERSECRET-source',visualEpoch:1,visualActivation:1,pair:'succeeded',dtls:'connected',framesEncoded:12,sealedVideo:12};
  Object.assign(c,{prev:{...row,at:1000},cur:{...row,framesEncoded:24,sealedVideo:25,vRemoteLoss:.109375,vRemoteFresh:true,primeVideoSender:null},
    now:2004,lastSentVideoAt:2004,lastCleanVideoAt:1000,parameterEpoch:1,e2eeActivationGeneration:1,health:{pairChanged:false},decisionGap:false});
  vm.runInNewContext('{'+sourceProof+'}',c);c.cur.primeVideoSender=c.prev.primeVideoSender;vm.runInNewContext('{'+sourceProof+'}',c);
  const delivery=part('const primedPublisher=receipt?.publisherMotion,primedPartial=receipt?.motionSample;', 'let primedRepairFps=null;');
  const publisher={sent:38,received:37,since:1016,at:1766},partial={sent:13,received:12,since:1522,at:1772};
  Object.assign(c,{receipt:{publisherMotion:publisher,motionSample:partial},canonicalDeliverySample:publisher,arbiterPubMotion:true,currentCadenceReceipt:true,
    startupPrimeAt:1000,fast:{sent:25,received:24,since:1329},canonicalFresh:x=>x&&c.now-x.at<450});
  vm.runInNewContext('{'+delivery+'}',c);partial.received=13;vm.runInNewContext('{'+delivery+'}',c);
  const streak=part('const keepReturnProof=baseReturnOwnerCurrent&&!!baseReturnProof', '// Before the first bitrate decision');
  const gate=part('const historicSevere=outboundLevel>=4;', 'health.quality.floorCapRetained=');
  Object.assign(c,{baseReturnProof:null,baseReturnAt:0,baseReturnOwnerCurrent:true,overlapRetired:false,accumulateVoiceProof:true,voiceFirstCandidate:true,cappedSpeechProof:false,
    voiceFirstReportAt:0,voiceFirstSince:0,voiceFirstReports:0,cur:{aRemoteFresh:true,aRemoteLoss:.055},vfFreshHeldClean:false,vfHeldSubSevere:false,vfProvedEcho:false,
    outboundLevel:4,tierFor:1,repairedModerate:true,currentSubSevereSpeech:true,voiceFirstPicture:false,lastOutboundSevereAt:1,vfMeasuredUplink:true,calmRepairEcho:false});
  for(const time of [1000,2000,3000,4000]){c.now=time;tick++;vm.runInNewContext('{'+streak+gate+'}',c);}
  c.now=5000;c.cur.aRemoteFresh=false;c.vfProvedEcho=true;tick++;vm.runInNewContext('{'+streak+gate+'}',c);
  c.now=6000;c.cur.aRemoteLoss=.10;c.accumulateVoiceProof=false;c.voiceFirstCandidate=false;c.baseReturnAt=5000;c.baseReturnProof={reports:4,since:1000,reportAt:5000};tick++;
  vm.runInNewContext('{'+streak+gate+'}',c);
  // Even a sub-severe report cannot revive the old saved streak when
  // its source/route owner has been retired.
  c.now=6200;c.cur.aRemoteLoss=.055;c.baseReturnOwnerCurrent=false;tick++;
  vm.runInNewContext('{'+streak+gate+'}',c);
  // Actual floor owner gate, with authentic scope-status policy. A motion
  // receipt may allow ordinary video but cannot mint a publisher-scoped anchor.
  const floorGate=part('const speechPauseScope={','const baseReturnOwnerStatus=')+part('const speechOwnerContext=','const decisionContextReasons=routeContext.reasons;');
  const gather={},track=camera.track,publisherReceipt={publisherGeneration:7n,publisherEpoch:9n};
  Object.assign(c,{canonicalTrack:track,canonicalLiveSender:camera,cur:{audioSender:'SUPERSECRET-audio',videoSender:'SUPERSECRET-video',audioReceiver:'SUPERSECRET-receiver',pair:'succeeded'},
    prev:{at:5000},selectedPairId:'SUPERSECRET-pair',repaired:null,parameterEpoch:1,currentGather:()=>gather,
    receipt:publisherReceipt,cameraTrackOwned:true,routeContext:{physicalConnected:true,verifiedRoute:true},
    configuredTracks:new Map(),cameraDirty:false,qualityProbing:false,smallPicture:false,quality:1,qualityVideoCap:24000,startupCameraBps:24000,
    canonicalFlowing:true,canonicalSpeechHealthy:true,canonicalWireRawOk:true,deliveryEvidence:{source:'motion',publisherCurrent:false},
    health:{audio:{queuePressure:false},quality:{videoCapBps:24000}},floorLifecycle:null,qualityVideoFps:10});
  const runFloor=()=>vm.runInNewContext('{'+floorGate+'}',c);
  runFloor();assert.equal(c.floorLifecycle,null);
  c.configuredTracks.set(camera,track);runFloor();assert.equal(c.floorLifecycle,null);
  c.deliveryEvidence={source:'publisher',publisherCurrent:true};runFloor();assert.equal(c.floorLifecycle.kind,'active');
  c.cameraTrackOwned=false;runFloor();assert.equal(c.floorLifecycle,null);
  c.__ucrFieldTrace.stop();const out=c.__ucrFieldTrace.exportTrace(), rows=event=>Array.from(out.rows).filter(r=>r.event===event);
  const stats=rows('encoderStatsCandidate');assert.deepEqual(stats.map(x=>[x.candidateIdentityKnown,x.multipleEncoderCandidates]),[[true,false],[true,true],[true,true],[true,false]]);
  assert.deepEqual(stats.map(x=>[x.candidateActiveKnown,x.candidateInactive,x.candidateMidKnown,x.cameraMidKnown,x.candidateCameraMidMatches]),[
    [true,false,true,true,true],[true,true,true,true,false],[false,false,false,true,false],[true,false,true,false,false]]);
  const floor=rows('floorOwnerEligibility');
  assert.deepEqual(floor.map(x=>[x.floorContextReject,x.floorAnchorReject,x.floorRetireReason]),[
    ['not-configured','owner-context','none'],['none','publisher','none'],['none','none','none'],['camera-owner','owner-context','owner-context']]);
  assert.equal(floor[1].deliverySource,'motion');assert.equal(floor[3].ownerPhase,'active');
  assert.deepEqual(rows('floorOwnerObserved').map(x=>x.ownerAnchor),[false,false,true,false]);
  const source=rows('visualSourceProof');assert.equal(source[0].encoderIdentityKnown,false);assert.equal(source[0].priorEncoderIdentityKnown,true);
  assert.equal(source[0].encodedDeltaValid,true);assert.equal(source[0].sealedDeltaValid,true);assert.equal(source[0].encoderComparable,false);assert.equal(source[0].sourceProduction,'recent');
  assert.equal(source[1].encoderComparable,true);assert.equal(source[1].sourceProduction,'current');assert.equal(source[1].sourceEncodedAdvanced,true);
  const proofs=rows('primedDeliveryProof');assert.equal(proofs[0].partialFresh,true);assert.equal(proofs[0].partialLossless,false);assert.equal(proofs[0].partialReceived,12);assert.equal(proofs[0].primedCurrentDelivery,false);assert.equal(proofs[1].primedCurrentDelivery,true);
  const before=rows('returnStreakBefore'),after=rows('returnStreakAfter'),gates=rows('returnGate');
  assert.deepEqual(before.map(x=>x.voiceFirstReports),[0,1,2,3,4,4,0]);assert.deepEqual(after.map(x=>x.voiceFirstReports),[1,2,3,4,4,0,0]);
  assert.deepEqual(gates.slice(0,4).map(x=>x.resumeBase),[false,false,false,true]);assert.equal(gates[3].voiceFirstElapsedMs,3000);
  assert.equal(after[4].echoOnly,true);assert.equal(after[4].reportCountEligible,false);assert.equal(before[5].keepReturnProof,false);assert.equal(gates[5].resumeBase,false);assert.equal(before[6].keepReturnProof,false);assert.equal(gates[6].resumeBase,false);
  const anchors={floorOwnerEligibility:'const floorOwnerStatus=mediaArbiter.speechPauseScopeStatus(floorLifecycle,speechPauseScope,now);',encoderStatsCandidate:'const id=typeof r.id==="string"&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;',visualSourceProof:'videoLoss:cur.vRemoteLoss,videoReportFresh:cur.vRemoteFresh});',
    primedDeliveryProof:'primedPartial.at>=primedPublisher.at&&primedPartial.at-primedPartial.since>=150&&primedPartial.at-primedPartial.since<=450;',
    returnStreakBefore:'now>=baseReturnProof.reportAt&&now-baseReturnProof.reportAt<=2400;',returnStreakAfter:'}else if(accumulateVoiceProof&&vfProvedEcho&&voiceFirstSince>0){',
    returnGate:'(!calmRepairEcho||voiceFirstPicture||vfProvedEcho)&&(!repairProofNeeded||currentRepairProof);'};
  for(const [event,anchor] of Object.entries(anchors)){const row=rows(event)[0],file=event==='encoderStatsCandidate'?'media_rtp_observation.js':'webrtc_session.js';assert.equal(row.source.file,file);assert.equal(row.source.line,original[file].slice(0,original[file].indexOf(anchor)).split('\n').length);}
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET|987654321|123456789/);
});

test('generated visual owner traces actual presented frame and guarded visible resume at original source',async t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const mark=diag.indexOf('// Generated test-only build.');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',mark));
  const visual=readFileSync(join(d,'media_visual.js'),'utf8');
  let tick=1000,authenticated=0,resumes=0;
  const callbacks=[],remoteStream={id:'SUPERSECRET-stream'};
  const video={srcObject:remoteStream,muted:true,paused:true,ended:false,
    requestVideoFrameCallback(fn){callbacks.push(fn);},async play(){resumes++;}};
  const c={performance:{now:()=>tick},Date:class extends Date{static now(){return tick+100000;}},
    document:{hidden:false,getElementById:()=>null},window:{__ucrNativeRtpE2ee:{openedVideo:1},
      ucrFirstAuthenticatedVideoRendered(){authenticated++;}},
    ui:{remoteVideo:video},setInterval:()=>1,clearInterval(){},
    ucrNativeRtpFrameLoop:0,ucrActivationStartedAt:1,ucrActivationFirstVideoMs:null,
    e2eeAdapterReady:true,sessionActive:true,mediaActive:true,ucrNativeRtpMode:true,
    restarting:false,peer:{connectionState:'connected'},remoteStream};
  vm.runInNewContext(sidecar,c);vm.runInNewContext(visual,c);
  c.__ucrFieldTrace.start();
  c.ucrWatchNativeRtpVideo();assert.equal(callbacks.length,1);
  callbacks.shift()(tick,{presentationTime:tick-5,width:320});assert.equal(authenticated,1);
  tick+=1;
  assert.equal(c.ucrResumeVisibleNativeVideo(false),true);assert.equal(resumes,1);
  c.document.hidden=true;assert.equal(c.ucrResumeVisibleNativeVideo(false),false);
  c.document.hidden=false;c.ucrNativeRtpFrameLoop++;
  callbacks.shift()(tick,{presentationTime:tick});assert.equal(authenticated,1);
  c.__ucrFieldTrace.stop();const out=c.__ucrFieldTrace.exportTrace();
  const rows=out.rows.filter(r=>['framePresented','visibleVideoResume'].includes(r.event));
  assert.deepEqual(Array.from(rows,r=>r.event),['framePresented','visibleVideoResume']);
  assert.equal(rows[0].openedVideo,1);assert.equal(rows[0].ready,true);assert.equal(rows[1].wanted,true);
  for(const [row,anchor] of [[rows[0],'events.push({seq:counters.rendered,presentedAt:presented,observedAt:observed});'],[rows[1],'if(resume)video.play().catch(()=>{});']]){
    const source=original['media_visual.js'],pos=source.indexOf(anchor);
    assert.ok(pos>=0);assert.equal(row.source.file,'media_visual.js');
    assert.equal(row.source.line,source.slice(0,pos).split('\n').length);
    assert.equal(row.source.column,pos-source.lastIndexOf('\n',pos-1));
  }
  assert.equal(out.originalSources['media_visual.js'].sha256,createHash('sha256').update(original['media_visual.js']).digest('hex'));
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test('generated peer owner traces real fenced offer, answer, close and retirement without credentials',async t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const mark=diag.indexOf('// Generated test-only build.');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',mark));
  const peerSource=readFileSync(join(d,'media_peer.js'),'utf8');
  let tick=1000,closed=0,denyClose=false;
  const calls=[],offer='a'.repeat(43),lateOffer='b'.repeat(43);
  const claims={session:'SUPERSECRET-session',call:'SUPERSECRET-call'};
  const c={performance:{now:()=>++tick},document:{hidden:false,getElementById:()=>null},window:{},
    setInterval:()=>1,clearInterval(){},AbortSignal,Date,
    sessionActive:true,mediaActive:true,navigator:{onLine:true},
    sessionLifecycleGeneration:1,mediaCaptureGeneration:1,peer:null,remoteStream:null,
    ui:{privacyMode:{value:'secure'},remoteVideo:{},webrtcState:{},status:{}},
    token:'SUPERSECRET-current-bearer',body:()=>claims,
    requireCanonicalMediaHostReady(){},ucrCaptureIceStats(){},ucrObserveSelectedIceRoute(){},
    restartIce(){},recoverWebRtc(){},scheduleWebRtcRetry(){},ucrApplyVoicePtime(){},ucrOpusProtection:sdp=>sdp,
    ucrVoiceAudioSection(){},ucrVoicePtimeSdp:sdp=>sdp,
    ucrRecordNetEqWindow(){},ucrDeviceSwitch:{},ucrNativeCameraIntent(){return false;},
    ucrWatchNativeRtpVideo(){},startScreenShare(){},applyMediaPolicy(){},
    ucrSetMediaActivationStage(){},ensureLocalMedia:async()=>{},ucrNativeRtpMode:false,
    ucrOfferUsesNativeRtp:()=>false,MediaStream:class{},ucrNativeRtpFrameLoop:0,ucrNativeRtpAudio:null,
    restarting:false,closeE2eeTransport(){},
    RTCPeerConnection:class {
      constructor(){this.connectionState='connecting';}
      async setRemoteDescription(){}
      async createAnswer(){return {sdp:'SUPERSECRET-answer',type:'answer'};}
      async setLocalDescription(answer){this.localDescription=answer;}
      close(){closed++;this.connectionState='closed';}
    },
    async api(path,payload,_signal,_keepalive,bearer){
      calls.push({path,payload,bearer});
      if(path.endsWith('/start'))return {json:async()=>({offer_id:offer,sdp_type:'offer',sdp:'SUPERSECRET-offer',ice_servers:[]})};
      if(path.endsWith('/close')&&denyClose)throw Object.assign(new Error('SUPERSECRET denial'),{status:401});
      return {};
    }};
  vm.runInNewContext(sidecar,c);
  // Use stack provenance from the real peer asset (wrapper is deliberately
  // not in the manifest and cannot leak its own source path or event text).
  vm.runInNewContext('function ucrRecordDiagnostic(event,category){globalThis.__ucrFieldTrace.diagnostic(event,category);}',c,{filename:'diagnostic-fixture.js'});
  vm.runInNewContext(readFileSync(join(d,'media_rtp_observation.js'),'utf8'),c);
  vm.runInNewContext(peerSource,c,{filename:'media_peer.js'});
  c.__ucrFieldTrace.start();
  await c.startWebRtcOnce();
  assert.equal(c.startWebRtc.offerId,offer);
  assert.deepEqual(calls.map(x=>x.path.split('/').pop()),['start','remote-description']);
  c.teardownPeer();assert.equal(closed,1);assert.equal(c.peer,null);
  await c.closeServerPeer();assert.equal(c.startWebRtc.offerId,null);
  const prefetched={promise:Promise.resolve({ok:true,offer:{offer_id:lateOffer}}),owner:{claims:{call:'SUPERSECRET-old'},token:'SUPERSECRET-old-bearer'}};
  await c.retirePrefetchedWebRtcOffer(prefetched);
  assert.equal(calls.at(-1).bearer,'SUPERSECRET-old-bearer');
  assert.equal(calls.at(-1).payload.offer_id,lateOffer);
  denyClose=true;await c.retirePrefetchedWebRtcOffer(prefetched);
  // Missing visual owner must fail before allocating offer or emitting begin.
  c.ucrWatchNativeRtpVideo=undefined;
  const count=calls.length;
  await assert.rejects(c.startWebRtcOnce(),/visual owner unavailable/);
  assert.equal(calls.length,count);
  c.ucrWatchNativeRtpVideo=()=>{};c.ucrCreateRtpObservation=undefined;
  await assert.rejects(c.startWebRtcOnce(),/RTP observation owner unavailable/);
  assert.equal(calls.length,count);
  c.__ucrFieldTrace.stop();const out=c.__ucrFieldTrace.exportTrace();
  const events=Array.from(out.rows).filter(row=>row.event.startsWith('peer'));
  assert.deepEqual(events.map(x=>x.event),['peerNegotiationBegin','peerOfferOwned','peerAnswerAcknowledged','peerLocalTeardown','peerCloseAcknowledged','peerPrefetchClose','peerCloseAcknowledged','peerPrefetchClose']);
  const anchors={
    peerNegotiationBegin:'const startingClaims=body(),startingToken=token;',peerOfferOwned:'startingOwner=startWebRtc.offerOwner;',
    peerAnswerAcknowledged:'await ucrPostRemoteAnswer(\n      {...startingClaims,offer_id:offer.offer_id,\n       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},\n      startingToken,ensureOwnedPeer);',
    peerPrefetchClose:'if(result.ok&&typeof result.offer?.offer_id==="string"&&\n     /^[A-Za-z0-9_-]{43}$/.test(result.offer.offer_id)){',
    peerCloseAcknowledged:'await api("/v1/realtime/webrtc/close",{...closeClaims,offer_id:offerId},undefined,keepalive,closeToken);',
    peerLocalTeardown:'remoteStream=null;ui.remoteVideo.srcObject=null;ui.webrtcState.textContent="Idle";'
  };
  for(const row of events){
    const source=original['media_peer.js'],pos=source.indexOf(anchors[row.event]);assert.ok(pos>=0,row.event);
    assert.equal(row.source.file,'media_peer.js');assert.equal(row.source.line,source.slice(0,pos).split('\n').length);
    assert.equal(row.source.column,pos-source.lastIndexOf('\n',pos-1));
  }
  for(const name of ['offer-received','answer-ready']){
    const row=out.rows.find(r=>r.event===name);assert.equal(row?.source?.file,'media_peer.js',name);
  }
  assert.equal(out.originalSources['media_peer.js'].sha256,createHash('sha256').update(original['media_peer.js']).digest('hex'));
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET|aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa|bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/);
});

test('generated RTP observation keeps one per-peer watermark and traces actual RTCP classifications without IDs',t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const mark=diag.indexOf('// Generated test-only build.');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',mark));
  const observation=readFileSync(join(d,'media_rtp_observation.js'),'utf8');
  assert.equal((observation.match(/const remoteReports=new Map\(\)/g)||[]).length,1);
  let tick=1000,screenReads=0,screen=false;
  const c={performance:{now:()=>++tick},document:{hidden:false,getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,c);vm.runInNewContext(observation,c,{filename:'media_rtp_observation.js'});
  const make=()=>c.ucrCreateRtpObservation({readE2ee:()=>({}),readIce:()=>"connected",isDirect:()=>true,hasLiveScreen:()=>{screenReads++;return screen;}});
  const rr=(kind,id,timestamp,fractionLost,packetsLost)=>({type:'remote-inbound-rtp',kind,id,timestamp,fractionLost,packetsLost,ssrc:987654321});
  const sample=(owner,rows,now,quality=1,invalidate=false)=>{
    const result=owner.collect(rows,now,null,quality);
    owner.expireAbsent(result.seenReports,now);
    if(invalidate)owner.invalidateBefore(now);
    owner.applyReports(result.cur,now);
    return result.cur;
  };
  const audio=make(),video=make();
  c.__ucrFieldTrace.start();
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',1,.1,3)],1000).aRemoteLoss,.1);
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',1,.99,99)],2000).aRemoteLoss,.1);
  const echo=sample(audio,[rr('audio','SUPERSECRET-speech',2,.1,3)],3000);
  assert.equal(echo.aRemoteEcho,true);assert.equal(echo.aRemoteFresh,false);
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',2,.1,3)],4000,1,true).aRemoteLoss,null);
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',2,.1,3)],5000).aRemoteLoss,null);
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',3,.02,4)],6000,1,true).aRemoteLoss,.02);
  assert.equal(sample(audio,[],7000).aRemoteLoss,null);
  assert.equal(sample(audio,[rr('audio','SUPERSECRET-speech',3,.02,4)],8000).aRemoteLoss,null);
  assert.equal(sample(make(),[rr('audio','SUPERSECRET-speech',1,.4,4)],8000).aRemoteLoss,.4,'separate peer starts independent watermark');
  sample(video,[rr('video','SUPERSECRET-video',1,.125,2)],1000,0);
  const paused=sample(video,[rr('video','SUPERSECRET-video',2,.125,2)],2000,0);
  assert.equal(paused.vRemoteFresh,false);assert.equal(paused.vRemoteAgeMs,1000);assert.equal(screenReads,1);
  screen=true;
  assert.equal(sample(video,[rr('video','SUPERSECRET-video',3,.125,2)],3000,0).vRemoteFresh,true);
  assert.equal(screenReads,2,'trace must not invoke physical screen probe a second time');
  const relatedStats=new Map([
    ['SUPERSECRET-active-out',{type:'outbound-rtp',kind:'video',id:'SUPERSECRET-active-out',ssrc:987654321,active:true,mid:'SUPERSECRET-camera-mid',framesEncoded:13}],
    ['SUPERSECRET-retired-out',{type:'outbound-rtp',kind:'video',id:'SUPERSECRET-retired-out',ssrc:123456789,active:false,mid:'SUPERSECRET-retired-mid',framesEncoded:7}],
    ['SUPERSECRET-active-report',{...rr('video','SUPERSECRET-active-report',1,.05,2),localId:'SUPERSECRET-active-out'}],
    ['SUPERSECRET-retired-report',{...rr('video','SUPERSECRET-retired-report',1,0,0),localId:'SUPERSECRET-retired-out'}],
    ['SUPERSECRET-unlinked-report',rr('video','SUPERSECRET-unlinked-report',1,.1,3)]
  ]);
  const camera={track:{kind:'video',enabled:true,muted:false,readyState:'live'}};
  const pc={getSenders:()=>[camera],getTransceivers:()=>[{sender:camera,receiver:{track:{kind:'video'}},mid:'SUPERSECRET-camera-mid'}]};
  const related=make().collect(relatedStats,10000,null,1,c.ucrReadCameraStatsScope(pc),c.__ucrFieldTrace.cameraSample(pc,c.__ucrFieldTrace.cameraScope(pc),1,1));
  assert.equal(related.cur.vFreshReports,1,"scoped production observation accepts only the linked camera report");

  c.__ucrFieldTrace.stop();const out=c.__ucrFieldTrace.exportTrace();
  const rows=name=>Array.from(out.rows).filter(x=>x.event===name);
  assert.deepEqual(rows('rtcpCandidate').slice(-3).map(x=>[x.reportOutboundKnown,x.reportOutboundActiveKnown,x.reportOutboundInactive,x.reportOutboundMidKnown,x.cameraMidKnown,x.reportCameraMidMatches]),[
    [true,true,false,true,true,true],[true,true,true,true,true,false],[false,false,false,false,true,false]]);

  assert.deepEqual(rows('rtcpCandidate').slice(-3).map(x=>x.reportSelected),[true,false,false]);
  assert.deepEqual(rows('rtcpCandidate').slice(0,6).map(x=>x.reportAdvanced),[true,false,true,false,false,true]);
  assert.deepEqual(rows('rtcpReportClassified').slice(0,3).map(x=>[x.remoteEcho,x.remoteFresh]),[[false,true],[true,false],[false,true]]);
  assert.equal(rows('rtcpPausedEcho').length,1);assert.equal(rows('rtcpPausedEcho')[0].held,true);
  assert.equal(rows('rtcpRouteInvalidate').length,2);assert.equal(rows('rtcpAbsent').length,1);
  const retired=rows('rtcpProjection').filter(x=>!x.ready);assert.ok(retired.length>=4);assert.ok(retired.every(x=>x.loss===null));
  assert.equal(rows('rtcpProjection').filter(x=>x.ready&&x.phase==='video').length,3);
  const anchors={rtcpCandidate:'const id=r.kind+":"+(r.kind==="video"&&cameraSelection.scoped?cameraSelection.mid+":":"")+(r.id??r.localId??r.ssrc??"default"),prior=remoteReports.get(id);',rtcpPausedEcho:'if(pausedVideoEcho){',
    rtcpReportClassified:'const echo=r.kind==="audio"&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost;',
    rtcpAbsent:'if(!seenReports.has(id)){',rtcpRouteInvalidate:'function invalidateBefore(now){',
    rtcpProjection:'const key=audio?"aRemoteLoss":"vRemoteLoss";'};
  for(const [name,anchor] of Object.entries(anchors))for(const row of rows(name)){
    const source=original['media_rtp_observation.js'],pos=source.indexOf(anchor);assert.ok(pos>=0,name);
    assert.equal(row.source.file,'media_rtp_observation.js');assert.equal(row.source.line,source.slice(0,pos).split('\n').length);
    assert.equal(row.source.column,pos-source.lastIndexOf('\n',pos-1));
  }
  assert.equal(out.originalSources['media_rtp_observation.js'].sha256,createHash('sha256').update(original['media_rtp_observation.js']).digest('hex'));
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET|987654321/);
});

test('actual primed repair gate traces startup refusal without treating a negative loss delta as clean',async t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8'),session=readFileSync(join(d,'webrtc_session.js'),'utf8');
  const mark=diag.indexOf('// Generated test-only build.');const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',mark));
  const mediaArbiter=await import(new URL('../crates/ucr-realtime-web/static/media_arbiter.js',import.meta.url));
  let tick=1000;const c={performance:{now:()=>++tick},document:{hidden:false,getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){},mediaArbiter};
  vm.runInNewContext(sidecar,c);c.__ucrFieldTrace.start();
  const camera={track:{kind:'video',readyState:'live'},getParameters:()=>({encodings:[{active:true,maxBitrate:24000,maxFramerate:12}]})};
  const publisher={sent:38,received:37,since:2675,at:3435},partial={sent:12,received:12,since:3243,at:3447};
  Object.assign(c,{quality:null,primedCamera:true,repaired:null,lastHandoverAt:null,now:3630,startedAt:1000,startupPrimeAt:1000,
    canonicalLiveSender:camera,canonicalTrack:camera.track,startupPrimedSender:camera,startupPrimedTrack:camera.track,startupPrimeAppliedFps:12,
    pc:{getSenders:()=>[camera]},decisionGap:false,canonicalFlowing:true,canonicalTransportOk:true,boundedBaseRouteLive:true,
    canonicalSpeechHealthy:true,speechCarriesBase:true,canonicalWireRawOk:true,boundedBaseSpeechOk:true,concealment:5.32,
    canonicalRecv:{exact:true,elapsed:1000,received:52,lost:-1},canonicalLoss:0,canonicalEcho:false,canonicalSevereReceive:false,
    cur:{aRemoteFresh:true,vRemoteFresh:true,vFreshReports:2,vRemoteLoss:13/256,rtt:.181,aRemoteLoss:0,videoSender:'SUPERSECRET-video'},
    prev:{vRemoteLoss:0,videoSender:'SUPERSECRET-video'},arbiterStartupVideoOk:true,thermalStep:false,sendPressure:false,visualObservation:{currentFps:null},
    target:1,videoCap:24000,startupCameraBps:24000,probing:false,thumbnail:false,improve:false,
    receipt:{publisherMotion:publisher,motionSample:partial},canonicalDeliverySample:publisher,canonicalDeliveryMeasured:true,
    arbiterPubMotion:true,currentCadenceReceipt:true,fast:{sent:25,received:24,since:2920},canonicalFresh:x=>x&&c.now-x.at<450,
    health:{audio:{lossPressure:false,lossUncertain:false,queuePressure:false,sampledNetEq:true,freshPlayout:true},quality:{transformPressure:false},neteq:{last:{jbMs:28,discarded:0}}},
    retainConsent:false,repairCadence:false,screenOn:false,qualityVideoFps:null,moderateReceiveBase:false,retainRepairHigh:false,
    canonicalConcealmentOk:true,startupConcealmentHold:false,videoProgress:true});
  const begin=session.indexOf('const primedPublisher=receipt?.publisherMotion,primedPartial=receipt?.motionSample;'),end=session.indexOf('// One final visual wire plan',begin);
  assert.ok(begin>=0&&end>begin);
  const gate=session.slice(begin,end),run=()=>vm.runInNewContext('{'+gate+';this.result=[primedRepairFps,primedRepair,primedLimit,startupAdjustmentCadence];}',c);
  run();
  assert.deepEqual(Array.from(c.result),[null,true,5,false]);
  // One independently exact and healthy 8%-20% sample with comparable
  // encoder may retain a measured ten fps; no new camera or payload is needed.
  c.concealment=4;c.canonicalRecv.lost=0;c.cur.vFreshReports=1;c.cur.vRemoteLoss=.09;c.visualObservation.currentFps=12;
  run();assert.deepEqual(Array.from(c.result),[10,true,5,false]);
  // Lower video loss at this same strict gate is intentionally outside the
  // current repair-retention class, even with exact local production.
  c.cur.vRemoteLoss=13/256;run();assert.deepEqual(Array.from(c.result),[null,true,5,false]);
  // The separate one-shot NetEq adjustment uses its original, stricter
  // video-report gate, not the measured repair predicate.
  c.cur.vRemoteLoss=.005;c.concealment=11;c.canonicalConcealmentOk=false;c.startupConcealmentHold=true;
  run();assert.deepEqual(Array.from(c.result),[null,false,5,true]);
  c.__ucrFieldTrace.stop();const out=c.__ucrFieldTrace.exportTrace(),rows=event=>Array.from(out.rows).filter(r=>r.event===event);
  const r=rows('primedCadenceEligibility');
  assert.equal(r[0].primedRepairFps,null);assert.equal(r[0].primedRepair,true);assert.equal(r[0].primedLimit,5);
  assert.equal(r[0].primedSpeechGate,false);assert.equal(r[0].primedReceiveGate,false);assert.equal(r[0].primedVideoGate,false);
  assert.equal(r[0].primedEncoderGate,false);assert.equal(r[0].primedRepairLossRange,false);assert.equal(r[0].receiveLost,-1);
  assert.equal(r[0].primedDeliveryGate,true);assert.equal(r[0].primedLegacyFastLossless,false);assert.equal(r[0].primedLegacyPublisherLossless,false);
  assert.equal(r[1].primedRepairFps,10);assert.equal(r[1].primedSpeechGate,true);assert.equal(r[1].primedReceiveGate,true);
  assert.equal(r[2].primedRepairFps,null);assert.equal(r[2].primedEncoderGate,true);assert.equal(r[2].primedRepairLossRange,false);
  assert.equal(r[3].startupAdjustmentCadence,true);assert.equal(r[3].startupAdjustmentVideoGate,true);assert.equal(r[3].startupAdjustmentHold,true);
  const readback=rows('primedRepairReadback');assert.equal(readback.length,2);
  assert.ok(readback.every(x=>x.singleEncoding&&x.encodingActive&&x.readbackCapMatches&&x.readbackFpsKnown));
  for(const [row,anchor] of [[r[0],'Number.isFinite(canonicalDeliverySample.since)&&canonicalDeliverySample.since>=startupPrimeAt&&canonicalDeliverySample.since<=fast.since;'],[readback[0],'const encodings=canonicalLiveSender.getParameters().encodings,encoding=encodings?.length===1?encodings[0]:null;']]){
    assert.equal(row.source.file,'webrtc_session.js');assert.equal(row.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf(anchor)).split('\n').length);
  }
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test('test-only exact camera encoder readback refuses ambiguity, stale identity and route epochs',t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',diag.indexOf('// Generated test-only build.')));
  const c={performance:{now:()=>1000},document:{getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,c);const trace=c.__ucrFieldTrace;trace.start();
  vm.runInNewContext(readFileSync(join(d,'media_rtp_observation.js'),'utf8'),c);
  const owner=c.ucrCreateRtpObservation({readE2ee:()=>({}),readIce:()=>'connected',isDirect:()=>true,hasLiveScreen:()=>false});
  const camera={track:{kind:'video',enabled:true,muted:false,readyState:'live'}};
  const screen={__ucrScreen:true,track:{kind:'video',enabled:true,muted:false,readyState:'live'}};
  const videoReceiver={track:{kind:'video'}}, cameraT={sender:camera,receiver:videoReceiver,mid:'SUPERSECRET-camera-mid'};
  const screenT={sender:screen,receiver:videoReceiver,mid:'SUPERSECRET-screen-mid'};
  const senders=[screen,camera],transceivers=[screenT,cameraT];
  const pc={__ucrScreenMid:screenT.mid,getSenders:()=>senders,getTransceivers:()=>transceivers};
  const cam=(frames,props={})=>({type:'outbound-rtp',kind:'video',id:'SUPERSECRET-id',ssrc:987654321,active:true,mid:cameraT.mid,framesEncoded:frames,...props});
  const sc=(frames,props={})=>({type:'outbound-rtp',kind:'video',id:'SUPERSECRET-screen',ssrc:123456789,active:true,mid:screenT.mid,framesEncoded:frames,...props});
  const make=(rows,now,epoch=1,activation=2,scope=trace.cameraScope(pc))=>{
    const stats=rows.map(r=>Object.hasOwn(r,'timestamp')?r:{...r,timestamp:now});
    const sample=trace.cameraSample(pc,scope,epoch,activation),cur=owner.collect(stats,now,null,1,sample).cur;
    trace.observeCameraEncoder(stats,cur,sample);
    Object.assign(cur,{visualEpoch:epoch,visualActivation:activation,pair:'succeeded',dtls:'connected'});
    return cur;
  };
  const classify=(previous,current,ctx={})=>{
    const result=trace.cameraEncoderInterval(previous,current,pc,{epoch:1,activation:2,pairChanged:false,decisionGap:false,...ctx});
    trace.point('cameraEncoderInterval',result);return result;
  };
  const a=make([cam(10),sc(200)],1000),b=make([sc(400),cam(20)],2000);
  assert.equal(a.primeVideoSender,null);assert.equal(b.primeVideoSender,null);
  assert.equal(b.framesEncoded-a.framesEncoded,210);
  assert.equal(classify(a,b).cameraEncoderFps,10);
  assert.equal(classify(b,make([cam(20),sc(500)],3000)).cameraEncoderAdvanced,false);
  for(const [rows,status] of [
    [[cam(30),sc(500),cam(5,{id:'SUPERSECRET-duplicate',ssrc:99})],'ambiguous'],
    [[cam(30),sc(500,{mid:undefined})],'ambiguous'],[[sc(500)],'missing'],
    [[cam(30,{active:false}),sc(500)],'inactive'],[[cam(30,{active:undefined}),sc(500)],'unknown-active'],
    [[cam(30,{id:undefined})],'invalid-counter'],[[cam(NaN)],'invalid-counter'],
    [[cam(30,{timestamp:undefined})],'invalid-counter'],[[cam(30,{timestamp:2000})],'clock-gap'],
    [[cam(30,{ssrc:-1})],'invalid-counter'],[[cam(30,{id:'SUPERSECRET-replaced'})],'source-changed'],
    [[cam(19)],'counter-rollback'],
  ]){
    const r=classify(b,make(rows,3000));assert.equal(r.cameraEncoderStatus,status);
    assert.equal(r.cameraEncoderComparable,false);assert.equal(r.cameraEncoderFps,null);
  }
  assert.equal(classify(b,make([cam(30)],3000,2,2),{epoch:2}).cameraEncoderStatus,'epoch-changed');
  assert.equal(classify(b,make([cam(30)],3000,1,3),{activation:3}).cameraEncoderStatus,'epoch-changed');
  assert.equal(classify(b,make([cam(30)],3000),{pairChanged:true}).cameraEncoderStatus,'route-unsettled');
  assert.equal(classify(b,make([cam(30)],3000),{decisionGap:true}).cameraEncoderStatus,'route-unsettled');
  assert.equal(classify(b,make([cam(30)],3501)).cameraEncoderStatus,'clock-gap');
  const current=make([cam(30)],3000),priorScope=trace.cameraScope(pc);camera.track={...camera.track};
  assert.equal(trace.cameraSample(pc,priorScope,1,2),null);
  assert.equal(classify(b,current).cameraEncoderStatus,'source-changed');
  camera.track.enabled=false;assert.equal(trace.cameraScope(pc),null);
  camera.track.enabled=true;camera.track.muted=true;assert.equal(trace.cameraScope(pc),null);
  camera.track.muted=false;transceivers.push({...cameraT});assert.equal(trace.cameraScope(pc),null);
  transceivers.pop();transceivers.push({...screenT,mid:cameraT.mid});assert.equal(trace.cameraScope(pc),null);
  transceivers.pop();
  senders.push({track:{...camera.track}});assert.equal(trace.cameraScope(pc),null);senders.pop();
  assert.equal(Object.keys(current).some(k=>k.toLowerCase().includes('cameraencoder')),false);
  trace.point('cameraEncoderInterval',{cameraEncoderStatus:'SUPERSECRET',cameraEncoderFps:'SUPERSECRET',cameraEncoderComparable:'SUPERSECRET',mid:'SUPERSECRET',ssrc:987654321});
  const out=trace.exportTrace(), rows=out.rows.filter(r=>r.event==='cameraEncoderInterval');
  assert.equal(rows[0].source.file,'webrtc_session.js');assert.equal(rows[0].cameraEncoderFps,10);
  assert.equal(Object.keys(rows.at(-1)).length,4);
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET|987654321|123456789/);
  trace.stop();trace.start();assert.equal(trace.cameraSample(pc,priorScope,1,2),null);
  assert.equal(classify(b,current).cameraEncoderStatus,'unobserved');
});

test('generated trace is inert in full sender control journey and normal health',t=>{
  const d=generate(t);
  // These assets are served directly from the canonical static bundle in the
  // feature build, not rewritten by the sidecar compiler.
  for(const name of ['webcodecs_pipeline.js','mobile-browser-probe.js'])copyFileSync(join(staticDir,name),join(d,name));
  const run=execFileSync(process.execPath,[join(root,'tools/test_camera_arbiter_stage1.mjs')],{
    env:{...process.env,UCR_CLIENT_HTML:join(d,'client.html')},encoding:'utf8',timeout:120000});
  assert.match(run,/ok +camera encoder trace never changes actual sender parameters or normal health/);
});

test("actual final ledger trace distinguishes degraded sender commit from delivery and excludes identities",t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8'),session=readFileSync(join(d,'webrtc_session.js'),'utf8');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',diag.indexOf('// Generated test-only build.')));
  const ctx={performance:{now:()=>1000},document:{getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,ctx);
  const trace=ctx.__ucrFieldTrace;trace.start();
  Object.assign(ctx,{health:{quality:{cadenceProof:{wireClassification:"degraded-unfit",wirePlanState:"requested",
    wirePlan:{fits:false,share:.85,voiceBps:135328,payloadBps:16000,framingBps:5120,repairReserveBps:4000,
      availableBps:147351.75,requiredBps:160448,headroomBps:-13096.25,trackId:"SUPERSECRET"},recoveryEstimate:null}}},
    caps:[{}, {maxFramerate:2}],target:1,cameraSettled:true,same:true,cameraDirty:false});
  const run=(anchor,event,prefix="")=>{
    const start=session.indexOf(anchor),hook=session.indexOf(';globalThis.__ucrFieldTrace?.point("'+event+'"',start);
    assert.ok(start>=0&&hook===start+anchor.length);
    const end=session.indexOf('});',hook)+3;
    vm.runInNewContext(prefix+session.slice(start,end),ctx);
  };
  run('health.quality.cadenceProof.wirePlanState=same?"retained-parameters":"deferred";','cameraWireRetained');
  run('health.quality.cadenceProof.wirePlanState="deferred";','cameraWireDeferred');
  run('"retired":cameraSettled?"accepted-parameters":"unapplied";','cameraWireSettled','health.quality.cadenceProof.wirePlanState=cameraDirty?');
  run('health.quality.cadenceProof.wirePlanState="retired";','cameraWireRetired');
  run('health.quality.cadenceProof.wirePlanState="unapplied";','cameraWireFailed');
  trace.point("cameraWireFailed",{wireClassification:"SUPERSECRET",wirePlanState:"SUPERSECRET",wirePayloadBps:"SUPERSECRET",trackId:"SUPERSECRET"});
  trace.stop();const out=trace.exportTrace(),rows=out.rows.filter(r=>r.event.startsWith('cameraWire'));
  assert.deepEqual(Array.from(rows,r=>r.wirePlanState),["retained-parameters","deferred","accepted-parameters","retired","unapplied",undefined]);
  for(const row of rows.slice(0,5)){
    assert.equal(row.wireClassification,"degraded-unfit");assert.equal(row.wireFits,false);
    assert.equal(row.wirePayloadBps,16000);assert.equal(row.wireFps,2);assert.equal(row.wireFramingBps,5120);
    assert.equal(row.wireRepairBps,4000);assert.equal(row.wireAvailableBps,147351.75);
    assert.equal(row.wireHeadroomBps,-13096.25);assert.equal(row.voiceReserveBps,135328);
    assert.equal(row.wire,160448);assert.equal(row.repairEstimateMs,undefined);
    assert.equal(row.source.file,'webrtc_session.js');assert.equal(row.trackId,undefined);
  }
  assert.equal(rows[5].wireClassification,undefined);assert.equal(rows[5].wirePayloadBps,undefined);
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test("exact audio sender counters and pre-enqueue aggregate bytes remain distinct",t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',diag.indexOf('// Generated test-only build.')));
  const sdk={sealedAudio:100,sealedAudioBytes:28500,plainAudioBytes:16500};
  const ctx={performance:{now:()=>1000},document:{getElementById:()=>null},window:{__ucrNativeRtpE2ee:sdk},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,ctx);
  const trace=ctx.__ucrFieldTrace;trace.start();
  let cap=64000;
  const sender={track:{kind:'audio',enabled:true,readyState:'live'},getParameters:()=>({encodings:[{active:true,maxBitrate:cap}]})};
  const transceiver={sender,receiver:{track:{kind:'audio'}},mid:'SUPERSECRET-mid'},senders=[sender],transceivers=[transceiver];
  const pc={getSenders:()=>senders,getTransceivers:()=>transceivers};
  const row=(n,ts,extra={})=>({type:'outbound-rtp',kind:'audio',mid:transceiver.mid,id:'SUPERSECRET-row',ssrc:99,
    active:true,packetsSent:100+n,bytesSent:28500+n*285,retransmittedPacketsSent:0,retransmittedBytesSent:0,targetBitrate:64000,timestamp:ts,...extra});
  const make=(rows,now,epoch=1,activation=2,scope=trace.audioScope(pc))=>{
    const cur={at:now,visualEpoch:epoch,visualActivation:activation,pair:'succeeded',dtls:'connected'};
    trace.observeAudio(rows,cur,pc,scope,epoch,activation);return cur;
  };
  const measure=(a,b,extra={})=>{
    const out=trace.audioWireInterval(a,b,pc,{epoch:1,activation:2,pairChanged:false,configured:64000,tier:4,ptime:20,budgetPtime:20,...extra});
    trace.point('audioWireInterval',out);return out;
  };
  const a=make([row(0,1000)],1000);
  Object.assign(sdk,{sealedAudio:150,sealedAudioBytes:42750,plainAudioBytes:24750});
  const b=make([row(50,2000)],2000);
  let r=measure(a,b);
  assert.equal(r.audioScopeStatus,'observed');assert.equal(r.opusCapStable,true);assert.equal(r.opusCapBps,64000);
  assert.equal(r.audioPacketDelta,50);assert.equal(r.audioRtpPayloadBytes,14250);assert.equal(r.audioRetransmitDelta,0);
  assert.equal(r.aggregateSealedAudioBytes,14250);assert.equal(r.aggregatePlainAudioBytes,8250);assert.equal(r.aggregateSealedAudioFrames,50);
  cap=28000;Object.assign(sdk,{sealedAudio:200,sealedAudioBytes:52500,plainAudioBytes:28500});
  r=measure(b,make([row(100,3000,{bytesSent:52500,retransmittedPacketsSent:2,retransmittedBytesSent:390,targetBitrate:28000})],3000),{configured:28000,tier:0});
  assert.equal(r.opusCapStable,false);assert.equal(r.opusEncoderBps,28000);
  assert.equal(r.audioPacketDelta,50);assert.equal(r.audioRetransmitDelta,2);assert.equal(r.audioRtpRetransmitBytes,390);
  assert.equal(r.aggregateSealedAudioBytes,9750);
  for(const [rows,status] of [
    [[row(100,3000),row(100,3000,{id:'SUPERSECRET-duplicate'})],'ambiguous'],
    [[row(100,3000,{mid:undefined})],'ambiguous'],[[],'missing'],
    [[row(100,3000,{active:false})],'inactive'],[[row(100,3000,{id:undefined})],'invalid-counter'],
    [[row(100,3000,{id:'SUPERSECRET-new'})],'source-changed'],[[row(49,3000)],'counter-rollback'],
    [[row(100,2000)],'clock-gap']
  ]){
    r=measure(b,make(rows,3000));assert.equal(r.audioScopeStatus,status);assert.equal(r.audioPacketDelta,undefined);
  }
  assert.equal(measure(b,make([row(100,3000)],3000,2,2),{epoch:2}).audioScopeStatus,'epoch-changed');
  assert.equal(measure(b,make([row(100,3000)],3000),{pairChanged:true}).audioScopeStatus,'route-unsettled');
  trace.point('audioWireInterval',{audioScopeStatus:'SUPERSECRET',opusCapBps:'SUPERSECRET',ssrc:99,trackId:'SUPERSECRET'});
  trace.stop();const out=trace.exportTrace(),rows=out.rows.filter(r=>r.event==='audioWireInterval');
  assert.equal(rows[0].source.file,'webrtc_session.js');assert.equal(rows[0].source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf('health.voice.encoderBps=cur.aTarget;')).split('\n').length);
  assert.equal(rows.at(-1).opusCapBps,undefined);assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test('actual publisher receipt gate distinguishes overlapping and current intervals without changing the owner',async t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const generated=readFileSync(join(d,'media_arbiter.js'),'utf8');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',diag.indexOf('// Generated test-only build.')));
  const context={performance:{now:()=>20000},document:{getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,context);
  const a=generated.indexOf('export function readPublisherDelivery('),b=generated.indexOf('// Validate exact RR identity',a);
  assert.ok(a>=0&&b>a);
  vm.runInNewContext(generated.slice(a,b).replace('export function','function'),context);
  const canonical=await import(new URL('../crates/ucr-realtime-web/static/media_arbiter.js',import.meta.url));
  const trace=context.__ucrFieldTrace;trace.start();
  const base={now:19749,routeSince:19031,publisherMotion:{at:19507,since:18757,sent:38,received:37,routeId:'SUPERSECRET-route'},
    partial:{at:19527,since:19277,sent:13,received:12}};
  const cases=[
    [base,true],
    [{...base,partial:{...base.partial,since:19030}},false],
    [{...base,publisherMotion:{...base.publisherMotion,at:19100}},false],
    [{...base,motionIngress:{at:19550,since:19100,sent:20,received:20}},false],
    [{...base,partial:{...base.partial,since:base.partial.at-149}},false],
    [{...base,partial:{...base.partial,since:base.partial.at-451}},false],
    [{...base,partial:{...base.partial,received:10}},false],
    [{...base,partial:undefined},false],
    [{...base,partial:{...base.partial,sent:0,received:0}},false],
    [{...base,routeMatches:false},false],
    [{...base,routeSince:null},false],
    [{...base,publisherMotion:{...base.publisherMotion,since:19200}},false],
  ];
  for(const [input,gap] of cases){
    const normal=canonical.readPublisherDelivery(input);
    const observed=context.readPublisherDelivery(input);
    assert.deepEqual(JSON.parse(JSON.stringify(observed)),JSON.parse(JSON.stringify(normal)));
    assert.equal(observed.transitionGap,gap);
  }
  trace.stop();const out=trace.exportTrace();
  const rows=out.rows.filter(r=>r.event==='publisherDeliveryGate');
  assert.equal(rows.length,cases.length);
  assert.equal(rows[0].publisherEligible,false);assert.equal(rows[0].publisherOverlap,true);
  assert.equal(rows[0].partialPostRoute,true);assert.equal(rows[0].transitionGap,true);
  assert.equal(rows[0].deliverySource,'missing');assert.equal(rows[0].publisherAgeMs,242);
  assert.equal(rows[1].partialPostRoute,false);assert.equal(rows[2].publisherFresh,false);
  assert.equal(rows[9].routeMatches,false);assert.equal(rows[10].routeBoundaryKnown,false);
  assert.equal(rows[11].publisherEligible,true);assert.equal(rows[11].deliverySource,'publisher');
  assert.equal(rows[0].source.file,'media_arbiter.js');
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});

test('verified receipt gap trace gives individual actual refusals without changing the predicate',t=>{
  const d=generate(t),diag=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const generated=readFileSync(join(d,'webrtc_session.js'),'utf8');
  const sidecar=diag.slice(diag.lastIndexOf(';(()=>{',diag.indexOf('// Generated test-only build.')));
  const c={performance:{now:()=>20000},document:{getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(sidecar,c);
  const trace=c.__ucrFieldTrace;trace.start();
  const start='const verifiedReceiptGap=',end='const constrainedKeep=';
  const extract=source=>source.slice(source.indexOf(start),source.indexOf(end,source.indexOf(start)));
  const normal=extract(original['webrtc_session.js']),observed=extract(generated);
  assert.match(observed,/verifiedReceiptGapGate/);
  const sender={id:'SUPERSECRET-sender'},audioSender={id:'SUPERSECRET-audio'},track={id:'SUPERSECRET-track'};
  const repaired={kind:'handover',pairId:'SUPERSECRET-pair',at:1000};
  const base={canonicalFlowing:true,quality:1,qualityVideoCap:24000,startupCameraBps:24000,canonicalVeto:'motion-sample',
    missingPublisher:false,noCurrentPartialDeficit:true,deliveryEvidence:{transitionGap:true},receipt:{version:8,publisherGeneration:1n,publisherEpoch:1n},
    canonicalTransportOk:true,cur:{pair:'succeeded',audioSender,videoSender:sender,resp:2},repaired,selectedPairId:repaired.pairId,
    verifiedReceiptHoldRepair:null,prev:{at:1000,routeTransition:true,audioSender,videoSender:sender,resp:1},now:1800,
    configuredTracks:new Map([[sender,track]]),canonicalLiveSender:sender,canonicalTrack:track,playout:{discarded:0}};
  const cases=[
    [{},null],
    [{canonicalFlowing:false},'gapFlowing'],
    [{qualityVideoCap:16000},'gapBase'],
    [{canonicalVeto:'local-speech'},'gapMotionVeto'],
    [{deliveryEvidence:{transitionGap:false}},'transitionGap'],
    [{receipt:{...base.receipt,version:6}},null],
    [{receipt:{version:8}},'gapReceiptScopeKnown'],
    [{canonicalTransportOk:false},'routeTransportOk'],
    [{cur:{...base.cur,pair:'in-progress'}},'gapPairSucceeded'],
    [{repaired:{...repaired,kind:'other'}},'gapHandover'],
    [{selectedPairId:'SUPERSECRET-other'},'repairMatches'],
    [{verifiedReceiptHoldRepair:repaired},'gapUnused'],
    [{prev:{...base.prev,routeTransition:false}},'gapPriorTransition'],
    [{repaired:{...repaired,at:100}},'gapRepairWindow'],
    [{prev:{...base.prev,at:1400}},'gapDecisionWindow'],
    [{cur:{...base.cur,audioSender:{}}},'gapAudioSame'],
    [{cur:{...base.cur,videoSender:{}}},'gapVideoSame'],
    [{cur:{...base.cur,resp:1}},'consentAdvanced'],
    [{configuredTracks:new Map()},'gapConfigured'],
    [{playout:{discarded:1}},'gapNoDiscard'],
  ];
  for(const [index,[changes]] of cases.entries()){
    Object.assign(c,base,changes);
    const verdict=body=>vm.runInNewContext('(()=>{'+body+';return !!verifiedReceiptGap;})()',c);
    assert.equal(verdict(observed),verdict(normal));
    assert.equal(verdict(normal),index===0);
  }
  trace.point('verifiedReceiptGapGate',{receiptVersion:999,pairId:'SUPERSECRET-id'});
  trace.stop();const out=trace.exportTrace(),rows=out.rows.filter(r=>r.event==='verifiedReceiptGapGate');
  assert.equal(rows.length,cases.length+1);assert.equal(rows[0].verifiedReceiptGap,true);
  for(const [index,[,flag]] of cases.entries())if(flag)assert.equal(rows[index][flag],false,flag);
  assert.equal(rows[5].receiptVersion,6);
  assert.equal(rows.at(-1).receiptVersion,undefined);
  assert.doesNotMatch(JSON.stringify(out),/SUPERSECRET/);
});
