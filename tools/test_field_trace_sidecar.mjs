import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
const root=resolve(import.meta.dirname,'..');
const staticDir=join(root,'crates/ucr-realtime-web/static');
const generator=join(root,'tools/field_trace/generate.mjs');
const files=['client.html','client.js','webrtc_session.js','media_diagnostics.js','media_arbiter.js','transport_route.js','media_recovery.js','media_audio.js'];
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
  trace.point('floorOwnerObserved',{ownerPhase:'active',floorOwnerStatus:'unobserved',speechOwnerContext:true,ownerAgeMs:1000,provedFps:10,ownerAnchor:true,publisherGeneration:'SUPERSECRET'});
  trace.point('floorOwnerCommitted',{ownerPhase:'speech',ownerAgeMs:0,provedFps:10,enteringAudioOnly:true,pausedSpeechCamera:true,cameraSettled:true,targetTier:0,ownerAnchor:true,veto:'local-speech'});
  trace.point('cadenceEvidence',{visualMode:'constrained-return',cadenceBlock:'speech-report',priorAppliedFps:5,chosenFps:10,roomFps:15,receiptCurrent:true,returnCadence:10,wireFits:true,trackId:'SUPERSECRET',sourceProduction:'current',deliveryQuality:'loss',sourceObservedFps:13,primedPriorAppliedFps:12,primedRetentionCeiling:10,sourceEncodedAdvanced:true,sourceSealedAdvanced:true,deliveryReportFresh:true,primedRepairRetained:true});
  trace.point('voiceReanswer',{ptime:40,continuousVoice:true,trackId:'SUPERSECRET'});
  trace.point('cadenceEvidence',{visualMode:'SUPERSECRET',cadenceBlock:'SUPERSECRET'});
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
  const observed=out.rows.find(r=>r.event==='floorOwnerObserved'),committed=out.rows.find(r=>r.event==='floorOwnerCommitted'),cadences=out.rows.filter(r=>r.event==='cadenceEvidence');
  assert.equal(observed.ownerPhase,'active');assert.equal(observed.floorOwnerStatus,'unobserved');assert.equal(observed.provedFps,10);
  assert.equal(observed.publisherGeneration,undefined);assert.equal(committed.ownerPhase,'speech');assert.equal(committed.pausedSpeechCamera,true);
  assert.equal(cadences[0].visualMode,'constrained-return');assert.equal(cadences[0].chosenFps,10);assert.equal(cadences[0].trackId,undefined);
  assert.equal(cadences[0].sourceProduction,'current');assert.equal(cadences[0].deliveryQuality,'loss');assert.equal(cadences[0].sourceObservedFps,13);assert.equal(cadences[0].primedRetentionCeiling,10);assert.equal(cadences[0].primedRepairRetained,true);
  assert.equal(cadences[1].visualMode,undefined);assert.equal(cadences[1].cadenceBlock,undefined);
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
