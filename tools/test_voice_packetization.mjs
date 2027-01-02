#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
import {browserClientSource,mockNativeRtpProgress} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
// Audio-quality regression (user report 2026-12-09: the PC voice sounds
// "quacking" on the phone). Measured root cause on the harness: every sealed
// Opus frame carries ~160 B of E2EE envelope (signature, nonce, tag, compact
// header) + ~48 B IP/UDP/RTP/SRTP, i.e. ~80 kbit/s at 20 ms packets, so even
// the 24 kbit/s voice tier needs ~105 kbit/s and saturates a mobile uplink
// (RTT ~1.1 s, lost consent, receive stalls, 23-27 % concealment).
// Executes the ACTUAL client helpers and the ACTUAL native RTP health owner:
//  - the shortest packet duration whose wire rate fits the budget is chosen;
//  - a low budget lengthens packets to 60 ms through a LOCAL re-answer of the
//    current remote offer (no server, no second negotiation owner);
//  - loss alone never triggers an experimental re-answer;
//  - recovery back to 20 ms needs 20 s of fitting budget (hysteresis);
//  - an ICE restart awaits an in-flight re-answer and keeps the duration;
//  - NetEq and per-window transform evidence reach the diagnostics.
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
function section(begin,end){
  const from=html.indexOf(begin),to=html.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return html.slice(from,to);
}
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
const has=html.includes("// Voice packetization (audio-quality)");
const voiceSrc=has?section("// Voice packetization (audio-quality)","function ucrStartNativeRtpHealth(pc){"):"";
const healthSrc=section("function ucrStartNativeRtpHealth(pc){","function ucrShortHash(");
const OFFER=["v=0","o=- 1 2 IN IP4 127.0.0.1","s=-","t=0 0","a=group:BUNDLE 0 1",
  "m=audio 9 UDP/TLS/RTP/SAVPF 111","c=IN IP4 0.0.0.0","a=mid:0","a=rtpmap:111 opus/48000/2","a=fmtp:111 minptime=10;useinbandfec=1",
  "m=video 9 UDP/TLS/RTP/SAVPF 96","c=IN IP4 0.0.0.0","a=mid:1","a=rtpmap:96 VP8/90000",""].join("\r\n");

await check("Opus FEC and DTX follow the negotiated payload and preserve video",async()=>{
  const protect=vm.runInNewContext(voiceSrc+"\nucrOpusProtection");
  for(const params of ["","a=fmtp:111 minptime=10;usedtx=0;useinbandfec=0;maxaveragebitrate=12000\r\n"]){
    const offer=OFFER.replace(/a=fmtp:111 .*\r\n/,params).replaceAll("111","109");
    const result=protect(offer);
    const existing=params?"minptime=10;maxaveragebitrate=12000;":"";
    assert.ok(result.includes("a=fmtp:109 "+existing+"useinbandfec=1;usedtx=1\r\n"));
    assert.equal(protect(result),result);
    assert.equal(result.split("m=video")[1],offer.split("m=video")[1]);
  }
});

await check("Field: direct native RTP negotiates continuous Opus cadence without disabling FEC",async()=>{
  const c={mediaArbiter,setTimeout,clearTimeout};vm.runInNewContext(voiceSrc+"\nthis.p=ucrOpusProtection;this.apply=ucrApplyVoicePtime;",c);
  const remote=c.p(OFFER,true);
  assert.match(remote,/a=fmtp:111 .*useinbandfec=1;usedtx=0/);
  assert.equal(remote.split("m=video")[1],OFFER.split("m=video")[1]);
  assert.equal(c.p(remote,true),remote);
  assert.match(c.p(OFFER),/useinbandfec=1;usedtx=1/,"legacy/other sessions retain their policy");
  const answers=[];
  const pc={__ucrContinuousVoice:true,signalingState:"stable",remoteDescription:{type:"offer",sdp:remote},localDescription:{type:"answer",sdp:remote},
    async setRemoteDescription(d){this.remoteDescription=d;this.signalingState="have-remote-offer";},
    async createAnswer(){return {type:"answer",sdp:OFFER};},async setLocalDescription(d){answers.push(d.sdp);this.signalingState="stable";}};
  for(const ms of [60,40,20]){assert.equal(await c.apply(pc,ms),true);assert.match(answers.at(-1),/useinbandfec=1;usedtx=0/);assert.match(pc.remoteDescription.sdp,/usedtx=0/);}
  assert.match(html,/pc.__ucrContinuousVoice=ucrNativeRtpMode&&startingClaims\?\.call_id\?\.startsWith\("fp-m-"\)===true/);
  assert.equal((html.match(/sdp=>ucrOpusProtection\(sdp,pc.__ucrContinuousVoice===true\)/g)||[]).length,2,"initial/restart fallback use peer-scoped policy");
});

await check("helpers",async()=>{
  assert.ok(has,"client has the voice packetization owner");
  const c={mediaArbiter};vm.runInNewContext(voiceSrc+"\nthis.h={ucrVoicePtimeOf,ucrVoicePtimeSdp,ucrVoiceWireBps};",c);
  const h=c.h;
  assert.equal(h.ucrVoicePtimeOf(OFFER),20);
  const s60=h.ucrVoicePtimeSdp(OFFER,60);
  assert.equal(h.ucrVoicePtimeOf(s60),60);
  assert.match(s60,/a=rtpmap:111 opus\/48000\/2\r\na=ptime:60\r\n/);
  assert.ok(s60.indexOf("a=ptime")<s60.indexOf("m=video"),"only the audio section changes");
  assert.equal(h.ucrVoicePtimeSdp(s60,20),OFFER,"back to 20 ms restores the SFU offer byte-for-byte");
  assert.equal(h.ucrVoicePtimeOf(h.ucrVoicePtimeSdp(s60,40)),40);
  assert.equal(h.ucrVoicePtimeSdp(OFFER,33),OFFER,"unsupported durations are ignored");
  // Measured: 158 B E2EE overhead per frame (harness, Chrome 156).
  assert.equal(Math.round(h.ucrVoiceWireBps(24000,158,20)/1000),106);
  assert.equal(Math.round(h.ucrVoiceWireBps(24000,158,60)/1000),51);
  const budget=(bwe,opusBps,overheadBytes)=>mediaArbiter.selectVoicePacketization({bwe,opusBps,overheadBytes}).targetPtime;
  assert.equal(budget(2000000,64000,158),20,"healthy link keeps 20 ms");
  assert.equal(budget(150000,24000,158),20);
  assert.equal(budget(100000,24000,158),40);
  assert.equal(budget(56000,24000,158),60,"phone uplink of the field dump (BWE 56 kbit/s)");
  assert.equal(budget(NaN,24000,158),20,"no estimate, no decision");
});

function harness({bwe=2000000}={}){
  const st={now:100000,tick:null,events:[],bwe,remoteLoss:0,aOut:0,sealed:0,sealedBytes:0,plainBytes:0,
    answers:0,remote:{type:"offer",sdp:OFFER},signaling:"stable",concealed:0,samples:0,removed:0};
  const pc={connectionState:"connected",iceConnectionState:"connected",iceGatheringState:"complete",
    get signalingState(){return st.signaling;},get remoteDescription(){return st.remote;},localDescription:{type:"answer",sdp:"x"},
    async setRemoteDescription(d){if(d.type==="rollback"){st.signaling="stable";st.remote=st.stableRemote;return;}st.stableRemote=st.remote;st.remote=d;st.signaling="have-remote-offer";},
    async createAnswer(){return {type:"answer",sdp:"a"};},
    async setLocalDescription(){st.signaling="stable";st.answers++;},
    getSenders:()=>[],getTransceivers:()=>[],
    getStats:async()=>new Map([
      ["oa",{type:"outbound-rtp",kind:"audio",bytesSent:st.aOut*200,packetsSent:st.aOut,targetBitrate:24000}],
      ["ra",{type:"remote-inbound-rtp",kind:"audio",fractionLost:st.remoteLoss,timestamp:st.reportTimestamp??st.now}],
      ["ia",{type:"inbound-rtp",kind:"audio",packetsReceived:st.aOut,totalSamplesReceived:st.samples,concealedSamples:st.concealed,
        silentConcealedSamples:st.silent??0,
        removedSamplesForAcceleration:st.removed,insertedSamplesForDeceleration:0,jitterBufferDelay:st.samples*0.06,
        jitterBufferEmittedCount:st.emitted??st.samples,jitterBufferTargetDelay:st.samples*0.05,jitter:0.004}],
      ["t",{type:"transport",selectedCandidatePairId:"p",dtlsState:"connected"}],
      ["p",{state:"succeeded",availableOutgoingBitrate:st.bwe,currentRoundTripTime:.05}]])};
  const e2ee={get sealedAudio(){return st.sealed;},get sealedAudioBytes(){return st.sealedBytes;},get plainAudioBytes(){return st.plainBytes;},
    audioSealWindowMaxMs:3,audioOpenWindowMaxMs:45,audioRecvGapWindowMaxMs:130,lastAuthenticatedOpenAt:0,openedAudio:0,openedVideo:0};
  mockNativeRtpProgress(pc,e2ee);
  const c={peer:pc,mediaCaptureGeneration:1,sessionActive:true,mediaActive:true,restarting:false,webrtcNeedsPeerRebuild:false,
    navigator:{onLine:true},document:{hidden:false,getElementById:()=>null},claims:{call_id:"fp-m-test"},
    receiveSubscriptionFingerprint:null,ucrRemoteAbsentSince:0,localStream:null,setTimeout,clearTimeout,ucrIceGather:{turnHasUrls:false},
    ucrRecordDiagnostic:m=>st.events.push(m),ucrArchiveDiagnostics(){},scheduleWebRtcRetry(){},ucrLocalTrackFor:()=>null,
    syncReceiveSubscriptions:async()=>{},
    window:{__ucrLoopPauses:{count:0,lastMs:0},__ucrNativeRtpE2ee:e2ee,__ucrVideoCounters:{lastRenderedAt:0},ucrRequestRemoteVideoKeyframe(){}},
    Date:{now:()=>st.now},setInterval:fn=>{st.tick=fn;return 1;},clearInterval(){}};
  c.mediaArbiter=mediaArbiter;
  installPeerStatsReader(c);
  vm.runInNewContext(voiceSrc+healthSrc+"\nthis.start=ucrStartNativeRtpHealth;this.ptimeOf=ucrVoicePtimeOf;",c);
  c.start(pc);
  st.c=c;st.ptime=()=>c.ptimeOf(st.remote.sdp);
  st.step=async(n,mutate)=>{for(let i=0;i<n;i++){st.now+=1000;const p=st.ptime();const frames=1000/p;
    st.aOut+=frames;st.sealed+=frames;st.sealedBytes+=frames*(158+60);st.plainBytes+=frames*60;st.samples+=48000;
    mutate?.(st);await st.tick();for(let k=0;k<6;k++)await Promise.resolve();}};
  return st;
}
const health=st=>st.c.window.__ucrNativeRtpHealth;

await check("healthy link stays at 20 ms",async()=>{
  const st=harness();
  await st.step(30);
  assert.equal(st.ptime(),20);assert.equal(st.answers,0,"no renegotiation without a reason");
  assert.equal(health(st).voice.overheadBytes,158,"overhead is MEASURED from sealed-minus-plain audio bytes");
});
await check("low budget lengthens to 60 ms, recovery needs 20 s",async()=>{
  const st=harness({bwe:56000});
  await st.step(4);
  assert.equal(st.ptime(),60,"wire budget: 24k Opus + E2EE does not fit 56 kbit/s at 20/40 ms");
  assert.equal(st.signaling,"stable");assert.equal(st.answers,1,"one local re-answer");
  assert.ok(st.events.some(e=>/Voice packets 20→60 ms \(wire-budget\)/.test(e)));
  st.bwe=2000000;
  await st.step(15);
  assert.equal(st.ptime(),60,"hysteresis: not back before 20 s of fitting budget");
  await st.step(8);
  assert.equal(st.ptime(),40,"steps back one duration at a time");
  await st.step(22);
  assert.equal(st.ptime(),20);
});
await check("R16 independent loss reports cannot lengthen packets on a fitting path",async()=>{
  for(const loss of [0.03,0.05,0.12]){
    const st=harness();
    await st.step(2);
    await st.step(30,s=>{s.remoteLoss=loss;});
    assert.equal(st.ptime(),20);
    assert.equal(st.answers,0);
    assert.equal(health(st).voice.targetReason,"loss-protects-short-packets");
  }
});
await check("R15: don't renegotiate speculatively while the listener's audio is breaking up",async()=>{
  const st=harness();
  await st.step(2);
  await st.step(4,s=>{s.remoteLoss=0.12;s.concealed+=7000;});
  assert.ok(health(st).neteq.last.concealedPct>=10,"fixture models audible receive-side concealment");
  assert.equal(st.ptime(),20,"loss alone does not interrupt an already degraded conversation");
  assert.equal(st.answers,0);
  await st.step(1,s=>{s.remoteLoss=0.12;});
  assert.equal(st.answers,0,"old adverse reports do not count as a new healthy-listener window");
  await st.step(1,s=>{s.remoteLoss=0.12;});
  assert.equal(st.ptime(),20,"sustained remote loss still protects short packets");

  const constrained=harness({bwe:56000});
  await constrained.step(4,s=>{s.remoteLoss=0.12;s.concealed+=7000;});
  assert.equal(constrained.ptime(),60,"measured wire-budget protection still takes effect");
  assert.ok(constrained.events.some(e=>/wire-budget/.test(e)));
});
await check("failed re-answer rolls back and keeps the previous duration",async()=>{
  const st=harness({bwe:56000});
  st.c.peer.createAnswer=async()=>{throw new Error("boom");};
  await st.step(4);
  assert.equal(st.signaling,"stable","rolled back");
  assert.equal(st.ptime(),20);
  assert.ok(health(st).voice.failures>=1);
});
await check("hung local SDP releases policy wait but keeps physical ownership and blocks server restart",async()=>{
  const timers=new Map();let seq=0,finish,remoteWrites=0,serverCalls=0;
  const pc={connectionState:"connected",signalingState:"stable",remoteDescription:{type:"offer",sdp:OFFER},
    localDescription:{type:"answer",sdp:OFFER},
    setRemoteDescription(d){remoteWrites++;return new Promise(resolve=>{finish=()=>{
      this.remoteDescription=d;this.signalingState="have-remote-offer";resolve();
    };});},
    async createAnswer(){return {type:"answer",sdp:OFFER};},
    async setLocalDescription(){this.signalingState="stable";}
  };
  const ctx={mediaArbiter,peer:pc,sessionActive:true,mediaActive:true,navigator:{onLine:true},
    mediaCaptureGeneration:1,restarting:false,webrtcRetryTimer:null,
    startWebRtc:{offerId:"A".repeat(43),offerOwner:{offerId:"A".repeat(43),claims:{},token:"fixture"}},
    ui:{webrtcState:{},state:{}},api:async()=>{serverCalls++;throw Error("unexpected server request");},
    setTimeout(fn){const id=++seq;timers.set(id,fn);return id;},clearTimeout:id=>timers.delete(id)};
  const restart=section("async function restartIce(){","async function recoverWebRtc(){");
  vm.runInNewContext(voiceSrc+restart+"\nthis.apply=ucrApplyVoicePtime;this.restart=restartIce;",ctx);
  const local=ctx.apply(pc,60);
  assert.equal(remoteWrites,1);
  assert.ok(pc.__ucrVoiceReneg);
  for(const fire of [...timers.values()])fire();
  assert.equal(await local,false);
  assert.ok(pc.__ucrVoiceReneg,"deadline never releases a pending browser SDP mutation");
  assert.equal(await ctx.apply(pc,40),false);
  assert.equal(remoteWrites,1);
  const ice=ctx.restart();
  for(const fire of [...timers.values()])fire();
  await assert.rejects(ice,/Local voice SDP operation has not settled/);
  assert.equal(serverCalls,0,"server offer must not change before local SDP lease is settled");
  assert.equal(ctx.restarting,false);
  const lease=pc.__ucrVoiceReneg;
  finish();
  await lease;
  assert.equal(pc.__ucrVoiceReneg,null);
  assert.equal(pc.signalingState,"stable");
});
await check("NetEq and transform windows in diagnostics",async()=>{
  const st=harness();
  await st.step(3,s=>{s.concealed+=4800;s.removed+=960;});
  const h=health(st);
  assert.equal(h.neteq.last.concealedPct,10);assert.equal(h.neteq.last.accelPct,2);
  assert.equal(h.neteq.last.jbMs,60);assert.ok(h.neteq.stretchedWindows>=2);
  assert.equal(h.audioTransform.last.openMaxMs,0,"window maxima are reset by the owner each window");
  assert.equal(h.audioTransform.worst.openMaxMs,45);
});
await check("receiver telemetry distinguishes synthetic silence, flat output and counter resets",async()=>{
  const st=harness();
  await st.step(3,s=>{s.concealed+=4800;s.silent=(s.silent??0)+3600;s.removed+=960;});
  let h=health(st);
  assert.equal(h.neteq.last.concealedPct,2.5,"only non-silent concealment distorts active speech");
  assert.equal(h.neteq.last.silentConcealedPct,7.5);
  assert.equal(h.audio.jitterOutput,"advancing");
  const count=h.neteq.windows;
  const emitted=st.samples;
  await st.step(1,s=>{s.emitted=emitted;s.removed=0;});
  h=health(st);
  assert.equal(h.neteq.windows,count,"a reset acceleration counter is not a clean window");
  assert.equal(h.audio.jitterOutput,"flat","an available but frozen output counter differs from missing data");
  assert.equal(h.audio.freshPlayout,false);
  await st.step(1,s=>{s.now+=4000;s.emitted+=48000;});
  assert.equal(health(st).neteq.windows,count,"a background timing gap is not a single quality window");
  assert.equal(health(st).audio.jitterOutput,null);
  assert.equal(st.ptime(),20,"receive-side loss and stale windows alone cannot change outgoing packetization");
});
await check("ICE restart and peer rebuild keep the chosen duration",async()=>{
  const restart=section("async function restartIce(){","const answer=await pc.createAnswer();");
  assert.match(restart,/await ucrAwaitVoiceRenegotiation\(pc\)/,"restart awaits an in-flight local re-answer");
  assert.ok(restart.indexOf("await ucrAwaitVoiceRenegotiation(pc)")<restart.indexOf('api("/v1/realtime/webrtc/restart"'),"wait before server offer rotates");
  assert.match(restart,/ucrVoicePtimeSdp\(offer\.sdp,voicePtime\)/);
  const start=section('ucrSetMediaActivationStage("SDP_ICE_NEGOTIATION");','ensureOwnedPeer();');
  assert.match(start,/ucrVoiceCarriedPtime\(\)/,"a rebuilt peer of the same session starts with the carried duration");
  assert.equal((html.match(/"a=ptime:"\+/g)||[]).length,1,"one place writes a=ptime");
});
check("wire overflow and standing-queue drain switch immediately without resetting streaks",()=>{
  // 20 ms with 24k Opus + 130B E2EE + 56B transport = 98.4 kbps wire > 64k BWE -> immediate 60 ms on 1 tick
  const overflow=mediaArbiter.stepVoicePacketization(null,{
    now:1000,bwe:60000,overheadBytes:130,currentPtime:20,opusBps:24000,baseAudioBps:24000,
    smoothedSpeechLoss:0,remoteLoss:0,audioOnly:true,transportHeaderBytes:56
  });
  assert.equal(overflow.apply,60,"wire overflow applies 60 ms on first tick");
  assert.equal(overflow.reason,"wire-budget");
  // Non-overflowing upward transition preserves streak across budget-fit -> constrained-budget / 40 -> 60
  const t1=mediaArbiter.stepVoicePacketization(null,{
    now:1000,bwe:110000,overheadBytes:130,currentPtime:20,opusBps:24000,baseAudioBps:24000,
    smoothedSpeechLoss:0,remoteLoss:0,transportHeaderBytes:56
  });
  assert.equal(t1.apply,null,"non-overflow waits for second tick");
  assert.equal(t1.state.targetPtime,40);
  const t2=mediaArbiter.stepVoicePacketization(t1.state,{
    now:2000,bwe:100000,overheadBytes:130,currentPtime:20,opusBps:24000,baseAudioBps:24000,
    smoothedSpeechLoss:0.05,remoteLoss:0.05,audioOnly:true,transportHeaderBytes:56
  });
  assert.equal(t2.apply,40,"streak survives budget-fit -> constrained-budget transition");
  // Wire overflow at 20 ms switches immediately to 60 ms when audioOnly is true
  const drain=mediaArbiter.stepVoicePacketization(null,{
    now:3000,bwe:64000,overheadBytes:124,currentPtime:20,opusBps:24000,baseAudioBps:24000,
    smoothedSpeechLoss:0,remoteLoss:0,audioOnly:true,transportHeaderBytes:50
  });
  assert.equal(drain.apply,60,"wire overflow switches immediately to 60 ms");
  assert.equal(drain.reason,"wire-budget");
  // Residual NetEq queuePressure while draining at 60 ms does not snap back to 20 ms
  const hold=mediaArbiter.stepVoicePacketization(null,{
    now:4000,bwe:200000,overheadBytes:130,currentPtime:60,opusBps:16000,baseAudioBps:24000,
    smoothedSpeechLoss:0,remoteLoss:0,queuePressure:true,wasRemoteCollapse:true,transportHeaderBytes:56
  });
  assert.equal(hold.apply,null,"residual queuePressure holds 60 ms during drain");
  assert.equal(hold.state.targetPtime,60);
});

await check("wire protective camera stop commits canonical recovery and fences stale writes",async()=>{
  const make=({probing=false}={})=>{
    const track={kind:"video",enabled:true},sender={track};
    const pc={connectionState:"connected",getSenders:()=>[sender],remoteDescription:{sdp:OFFER}};
    const tierProbe=mediaArbiter.createTierProbeState();
    tierProbe.hadVideoPairId="live-pair";
    if(probing)Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"probe-started",now:1000,rttMs:180}));
    const health={voice:{overheadBytes:158,encoderBps:24000},quality:{audioCapBps:24000,changes:0,failures:0}};
    let complete,writeFence,voiceCalls=0,dirtyCalls=0;
    const c={pc,health,tierProbe,mediaArbiter,document:{hidden:false},Date:{now:()=>2000},
      owned:()=>true,mediaMutation:null,restarting:false,quality:1,qualityBusy:false,
      qualityAudioTier:0,audioTierBps:[24000],qualityProbing:probing,fastVideoPausing:false,
      qualityVideoCap:24000,qualityVideoFps:5,lastAppliedBudget:{},parameterEpoch:1,
      currentGather:()=>1,canSendCamera:()=>true,isScreenTrack:()=>false,
      configuredTracks:new WeakMap([[sender,track]]),cameraDirty:false,
      budgetStability:{pendingKey:"previous",pendingTicks:1},
      smallPicture:true,voiceFirstPicture:true,retiredSmall:false,detailActive:false,detailBps:0,detailProvenAt:0,
      lastRateChangeAt:0,voice:{busy:false,retryAt:0,pending:null},
      ucrVoicePtimeOf:()=>20,applyVoicePtimeChange:()=>{voiceCalls++;},
      applyCameraIntent:async()=>{dirtyCalls++;},
      mediaApplier:{applyCamera:(s,spec,{isCurrent})=>{
        assert.equal(s,sender);assert.equal(spec.active,false);writeFence=isCurrent;
        return new Promise(resolve=>{complete=resolve;});
      }}
    };
    vm.runInNewContext(section("function fastWireOverflowGuard(","pc.__ucrOnDownlinkCongestion="),c);
    return {c,tierProbe,health,track,sender,finish:(status)=>complete({status}),
      isCurrent:()=>writeFence(),voiceCalls:()=>voiceCalls,dirtyCalls:()=>dirtyCalls};
  };
  const settled=()=>new Promise(resolve=>setImmediate(resolve));
  const live=make();
  live.c.fastWireOverflowGuard(64000,2000);
  assert.equal(live.c.quality,1,"camera remains logically active until the write commits");
  assert.equal(live.tierProbe.lastAudioOnlyAt,0);
  assert.equal(live.c.qualityBusy,true,"fast stop shares normal parameter ownership");
  assert.ok(live.isCurrent());
  live.finish("applied");await settled();
  assert.equal(live.c.quality,0);
  assert.equal(live.c.qualityBusy,false);
  assert.equal(live.tierProbe.nextAt,2000);
  assert.equal(live.tierProbe.lastAudioOnlyAt,2000);
  assert.equal(live.tierProbe.hadVideoPairId,"live-pair");
  assert.equal(live.tierProbe.failures,0);
  assert.equal(live.voiceCalls(),1,"voice ptime change is not lost");
  const recovery={quality:0,target:0,pathReady:true,localAudioHealthy:true,validBwe:true,bwe:45000,
    probeFits:false,nextAt:live.tierProbe.nextAt,probeFailures:live.tierProbe.failures,
    lastAudioOnlyAt:live.tierProbe.lastAudioOnlyAt,hadVideoOnPair:true};
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({...recovery,now:4999}),false);
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({...recovery,now:5000,sendQueuePressure:true}),false);
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({...recovery,now:5000,localAudioHealthy:false}),false);
  assert.equal(mediaArbiter.shouldStartAudioOnlyRecoveryProbe({...recovery,now:5000}),true);
  const stale=make();
  stale.c.fastWireOverflowGuard(64000,2000);stale.c.parameterEpoch++;
  assert.equal(stale.isCurrent(),false);
  stale.finish("applied");await settled();
  assert.equal(stale.c.quality,1);assert.equal(stale.tierProbe.lastAudioOnlyAt,0);
  assert.equal(stale.dirtyCalls(),1,"invalidated configuration is reconciled");
  const failed=make({probing:true});
  failed.c.fastWireOverflowGuard(64000,2000);failed.finish("applied");await settled();
  assert.equal(failed.tierProbe.failures,1);
  assert.equal(failed.tierProbe.lastAudioOnlyAt,2000);
  assert.equal(failed.tierProbe.nextAt,62000,"actual failed active probe retains canonical backoff");
  assert.equal(failed.tierProbe.failRttMs,180);
});

if(failures.length){console.error("FAILED: "+failures.join(", "));process.exit(1);}
console.log("voice packetization: all checks passed");
