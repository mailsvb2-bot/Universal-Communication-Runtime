#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
import {browserClientSource,mockNativeRtpProgress} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
// Connection-quality regression for the r5 field dumps (2026-12-09, Windows
// Chrome PC + Android Chrome phone, native E2EE RTP):
//  - the phone sat ~75 s on a pair that was "in-progress" in 44 % of ticks with
//    12-29 % relayed uplink loss; only a later full stall recovered it, and
//    the stall itself waited 6 s because the flipping pair reset "unhealthy";
//  - the PC stayed in tier 0 (video off) for the whole call at BWE 110k: the
//    congestion controller does not estimate far above the traffic it sends;
//  - tier 1 (100k video) + ~82k E2EE voice on a 164k estimate flapped 0<->1;
//  - receivers showed "camera off" while the remote camera was on;
//  - Android noise suppression produced false "privacy mute" warnings.
// Executes the ACTUAL client helpers and the ACTUAL native RTP health owner.
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
function section(begin,end){
  const from=html.indexOf(begin),to=html.indexOf(end,from+begin.length);
  return from>=0&&to>from?html.slice(from,to):"";
}
const helpers=section("// Voice packetization (audio-quality)","function ucrStartNativeRtpHealth(pc){");
const healthSrc=section("function ucrStartNativeRtpHealth(pc){","function ucrShortHash(");
const OFFER=["v=0","o=- 1 2 IN IP4 127.0.0.1","s=-","t=0 0","a=group:BUNDLE 0 1",
  "m=audio 9 UDP/TLS/RTP/SAVPF 111","c=IN IP4 0.0.0.0","a=mid:0","a=rtpmap:111 opus/48000/2","a=fmtp:111 minptime=10;useinbandfec=1",
  "m=video 9 UDP/TLS/RTP/SAVPF 96","c=IN IP4 0.0.0.0","a=mid:1","a=rtpmap:96 VP8/90000",""].join("\r\n");

function harness({bwe=2000000,claims={call_id:"fp-m-test"}}={}){
  const st={now:100000,tick:null,events:[],bwe,remoteLoss:0,pair:"succeeded",rtt:.05,aIn:0,aOut:0,inBytes:0,outBytes:0,
    concealed:0,samples:0,energy:0,sealed:0,sealedBytes:0,plainBytes:0,requests:0,changes:[],
    remote:{type:"offer",sdp:OFFER},signaling:"stable",gap:60,remotePtime:20,
    local:{candidateType:"host",protocol:"udp",address:"198.51.100.5"},remoteCand:{candidateType:"prflx"}};
  const track=kind=>({kind,enabled:true,readyState:"live"});
  st.micTrack=track("audio");st.camera=track("video");
  const sender=t=>({track:t,getParameters:()=>({encodings:[{}]}),setParameters:async p=>{st.changes.push({at:st.now,kind:t.kind,...p.encodings[0]});}});
  const senders=[sender(st.micTrack),sender(st.camera)];
  const pc={connectionState:"connected",iceConnectionState:"connected",iceGatheringState:"complete",
    get signalingState(){return st.signaling;},get remoteDescription(){return st.remote;},localDescription:{type:"answer",sdp:"x"},
    async setRemoteDescription(d){if(d.type==="rollback"){st.signaling="stable";st.remote=st.stableRemote;return;}st.stableRemote=st.remote;st.remote=d;st.signaling="have-remote-offer";},
    async createAnswer(){return {type:"answer",sdp:"a"};},async setLocalDescription(){st.signaling="stable";},
    getSenders:()=>senders,getTransceivers:()=>[{receiver:{track:{kind:"audio"}},sender:senders[0]}],
    getStats:async()=>new Map([
      ["oa",{type:"outbound-rtp",kind:"audio",bytesSent:st.outBytes,packetsSent:st.aOut,targetBitrate:24000}],
      ["ra",{type:"remote-inbound-rtp",kind:"audio",fractionLost:st.remoteLoss,packetsLost:st.remoteLost,timestamp:st.reportTimestamp??st.now}],
      ["ms",{type:"media-source",kind:"audio",totalAudioEnergy:st.energy,audioLevel:0}],
      ["ia",{type:"inbound-rtp",kind:"audio",bytesReceived:st.inBytes,packetsReceived:st.aIn,totalSamplesReceived:st.samples,concealedSamples:st.concealed,
        silentConcealedSamples:0,removedSamplesForAcceleration:0,insertedSamplesForDeceleration:0,jitterBufferDelay:0,jitterBufferEmittedCount:0}],
      ["t",{type:"transport",selectedCandidatePairId:"p",dtlsState:"connected"}],
      ["p",{state:st.pair,availableOutgoingBitrate:st.bwe,currentRoundTripTime:st.rtt,localCandidateId:"lc",remoteCandidateId:"rc"}],
      ["lc",{type:"local-candidate",...st.local}],["rc",{type:"remote-candidate",...st.remoteCand}]])};
  const e2ee={get sealedAudio(){return st.sealed;},get sealedAudioBytes(){return st.sealedBytes;},get plainAudioBytes(){return st.plainBytes;},
    audioSealWindowMaxMs:1,audioOpenWindowMaxMs:1,audioRecvGapWindowMaxMs:0,lastAuthenticatedOpenAt:0,openedAudio:0,openedVideo:0};
  mockNativeRtpProgress(pc,e2ee);
  const c={peer:pc,mediaCaptureGeneration:1,sessionActive:true,mediaActive:true,restarting:false,webrtcNeedsPeerRebuild:false,
    navigator:{onLine:true},document:{hidden:false,getElementById:()=>null},claims,
    receiveSubscriptionFingerprint:null,ucrRemoteAbsentSince:0,localStream:null,setTimeout,clearTimeout,ucrIceGather:{turnHasUrls:true},
    ucrRecordDiagnostic:m=>st.events.push(m),ucrArchiveDiagnostics(){},scheduleWebRtcRetry:()=>{st.requests++;st.requestAt.push(st.now);},
    ucrLocalTrackFor:()=>st.micTrack,syncReceiveSubscriptions:async()=>{},
    window:{__ucrLoopPauses:{count:0,lastMs:0},__ucrNativeRtpE2ee:e2ee,__ucrVideoCounters:{lastRenderedAt:0},ucrRequestRemoteVideoKeyframe(){}},
    Date:{now:()=>st.now},setInterval:fn=>{st.tick=fn;return 1;},clearInterval(){}};
  st.requestAt=[];
  c.mediaArbiter=mediaArbiter;
  installPeerStatsReader(c);
  vm.runInNewContext(helpers+healthSrc+"\nthis.start=ucrStartNativeRtpHealth;",c);
  st.c=c;st.e2ee=e2ee;st.start=()=>c.start(pc);st.start();
  st.step=async(n,mutate)=>{for(let i=0;i<n;i++){st.now+=1000;
    mutate?.(st,i);
    if(!st.stalled){const pk=1000/st.remotePtime;st.aIn+=pk;st.inBytes+=pk*200;st.samples+=48000;}
    const packets=st.fixedPackets?50:Math.round(1000/c.ucrVoicePtimeOf(st.remote.sdp));
    st.aOut+=packets;st.outBytes+=packets*200;st.sealed+=packets;st.sealedBytes+=packets*((st.overhead??158)+60);st.plainBytes+=packets*60;
    e2ee.audioRecvGapWindowMaxMs=st.gap;
    if(!st.stalled){e2ee.lastAuthenticatedOpenAt=st.now;e2ee.openedAudio+=50;}
    await st.tick();for(let k=0;k<8;k++)await Promise.resolve();}};
  return st;
}
const H=st=>st.c.window.__ucrNativeRtpHealth;
const videoChanges=st=>st.changes.filter(x=>x.kind==="video");

await check("R15 first direct camera encoding is capped before the first stats sample",async()=>{
  const direct=harness();
  await direct.c.window.__ucrApplyNativeCameraIntent(null,true);
  assert.equal(videoChanges(direct).at(-1)?.maxBitrate,24000);
  assert.equal(videoChanges(direct).at(-1)?.maxFramerate,12,"primed startup uses the loss-resilient cadence");
  assert.equal(videoChanges(direct).at(-1)?.scaleResolutionDownBy,4);
  assert.equal(videoChanges(direct).at(-1)?.active,true);
  assert.equal(direct.changes.some(change=>change.kind==="audio"),false);
  assert.equal(H(direct).quality.target,null,"priming does not pretend a tier was proven");
  direct.camera.enabled=false;
  await direct.c.window.__ucrApplyNativeCameraIntent(null,true);
  assert.equal(videoChanges(direct).at(-1)?.active,false);

  const narrow=harness(),camera=narrow.c.peer.getSenders()[1];
  const initial=[{maxBitrate:24000,maxFramerate:5,scaleResolutionDownBy:6},{}];
  let applied;
  camera.getParameters=()=>({encodings:initial.map(enc=>({...enc}))});
  camera.setParameters=async p=>{applied=p.encodings;};
  await narrow.c.window.__ucrApplyNativeCameraIntent(null,true);
  assert.equal(applied[0].maxBitrate,12000);
  assert.equal(applied[0].maxFramerate,5);
  assert.equal(applied[0].scaleResolutionDownBy,6);
  assert.equal(applied[1].maxBitrate,12000);
  assert.equal(applied[1].maxFramerate,12,"an unset layer takes the primed loss-resilient cadence");
  assert.equal(applied[1].scaleResolutionDownBy,4);

  const group=harness({claims:{call_id:"group-call"}});
  await group.c.window.__ucrApplyNativeCameraIntent(null,true);
  assert.equal(videoChanges(group).at(-1)?.maxBitrate,undefined,"group sender policy is unchanged");
});

await check("degraded-path evidence (pure)",async()=>{
  const c={mediaArbiter};vm.runInNewContext(helpers+"\nthis.f=ucrPathDegradedReason;this.g=ucrSlowRecvGapMs;this.t=ucrNativeTierFor;",c);
  const t=(o={})=>({inProgress:false,loss:0,rttMs:50,audioIn:true,concealedPct:0,...o});
  assert.equal(c.f(Array(9).fill(t({inProgress:true}))),null,"needs 10 s of evidence");
  assert.equal(c.f(Array(10).fill(0).map((_,i)=>t({inProgress:i%2===0}))),"pair-in-progress-5/10");
  assert.equal(c.f(Array(10).fill(0).map((_,i)=>t({inProgress:i===3}))),null,"a single in-progress tick is not degradation");
  assert.equal(c.f(Array(10).fill(t({inProgress:true,settled:false}))),null,"checks delayed by our own rate change are not path evidence");
  assert.equal(c.f(Array(10).fill(t({loss:0.15}))),"relayed-loss-15%");
  assert.equal(c.f(Array(10).fill(0).map((_,i)=>t({loss:i<9?0.20:0}))),null,"historical relayed loss must not restart a path whose latest report is clean");
  assert.equal(c.f(Array(10).fill(t({loss:0.05}))),null);
  assert.equal(c.f(Array(10).fill(t({concealedPct:30}))),null,"concealment alone may be the REMOTE sender's uplink");
  assert.ok(c.f(Array(10).fill(0).map((_,i)=>t({concealedPct:30,inProgress:i<2}))),"concealment + own pair degrading");
  assert.equal(c.f(Array(10).fill(t({concealedPct:30,rttMs:1200,voiceFits:false}))),null,"bandwidth-saturated queue delay is not a broken ICE path");
  assert.equal(c.f(Array(10).fill(t({inProgress:true,voiceFits:false}))),null,"in-progress checks under bandwidth saturation are not a broken ICE path");
  assert.equal(c.g(20),120);assert.equal(c.g(40),140);assert.equal(c.g(60),180);
  assert.equal(c.t(164000,163,40),0,"r5 phone: 164k leaves no room for 100k video after the voice");
  assert.equal(c.t(110000,163,40),0,"r5 PC");
  assert.ok(c.t(400000,160,20)>=1);assert.equal(c.t(2000000,160,20),4);
});

await check("flapping pair triggers ONE early recovery, then bounded backoff",async()=>{
  const st=harness();
  await st.step(25,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,1,"one canonical recovery request");
  assert.ok(st.requestAt[0]-100000<=25000,"within ~10 s of settled evidence, not after a full stall");
  assert.ok(st.events.some(e=>/RTP path degraded \(pair-in-progress/.test(e)));
  assert.equal(H(st).path.degradedRequests,1);
  await st.step(25,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,1,"nothing inside 45 s");
  await st.step(20,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,2,"second request only after 45 s");
  assert.ok(st.requestAt[1]-st.requestAt[0]>=45000);
  await st.step(160,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,2,"backoff grew to 3 min "+st.requestAt.map(x=>(x-100000)/1000));
  await st.step(30,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,3);assert.ok(st.requestAt[2]-st.requestAt[1]>=180000);
});

await check("backoff survives a rebuilt peer of the same joined session",async()=>{
  const claims={call_id:"fp-m-same"};
  const st=harness({claims});
  await st.step(25,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,1);
  st.start(); // new health owner instance (rebuilt peer)
  await st.step(25,(s,i)=>{s.pair=i%2?"in-progress":"succeeded";});
  assert.equal(st.requests,1,"no second request inside 45 s after a rebuild");
});

await check("sustained relayed loss >=10 % recovers; 5 % does not",async()=>{
  const st=harness();
  await st.step(40,s=>{s.remoteLoss=0.15;});
  assert.equal(st.requests,1);
  assert.ok(st.events.some(e=>/relayed-loss-15%/.test(e)));
  assert.equal(H(st).voice.switches,0,"path recovery does not require lengthening voice packets");
  // Loss explained by our own rate (voice does not fit the estimate) is not path evidence.
  const st3=harness({bwe:56000});
  await st3.step(60,s=>{s.remoteLoss=0.15;});
  assert.equal(st3.requests,0);
  const st2=harness();
  await st2.step(30,s=>{s.remoteLoss=0.05;});
  assert.equal(st2.requests,0);
});

await check("remote sender's loss alone never rebuilds the receiver",async()=>{
  const st=harness();
  await st.step(30,s=>{s.concealed+=48000*0.3;});
  assert.equal(st.requests,0,"P1-3 principle: PC concealment came from the phone uplink");
});

await check("full stall with a flipping pair recovers in ~2 s, not 6 s",async()=>{
  const st=harness();
  await st.step(5);
  const at=st.now;
  await st.step(8,(s,i)=>{s.stalled=true;s.pair=i%2?"in-progress":"succeeded";});
  assert.ok(st.requests>=1);
  assert.ok(st.requestAt[0]-at<=4000,"recovery "+(st.requestAt[0]-at)+" ms after the stall began");
});

await check("tier from bwe minus voice wire, >=10 s to step up",async()=>{
  const st=harness({bwe:164000});
  await st.step(20,s=>{s.bwe=164000+((s.now/1000)%2?8000:-8000);});
  const tiers=st.events.filter(e=>/^Native RTP quality tier \d$/.test(e));
  assert.ok(tiers.length>0&&tiers.length<=4,"bounded changes at 156-172k: "+tiers.join(","));
  assert.notEqual(H(st).quality.target,null,"initial safe allocation must not be postponed indefinitely");
  const st2=harness({bwe:2000000});
  await st2.step(3);
  assert.equal(H(st2).quality.target,4);
  st2.bwe=500000;await st2.step(3);
  const down=H(st2).quality.target;assert.ok(down<4,"steps down after 2 samples");
  st2.bwe=2000000;await st2.step(8);
  assert.equal(H(st2).quality.target,down,"no step up before 10 s");
  await st2.step(4);
  assert.equal(H(st2).quality.target,4);
});

await check("tier 0 is not a trap: bounded tier-1 probe",async()=>{
  const st=harness({bwe:110000});
  await st.step(5);
  assert.equal(H(st).quality.target,0);
  assert.equal(videoChanges(st).at(-1).active,false,"tier 0 protects voice");
  await st.step(30);
  assert.ok(st.events.some(e=>/quality tier 1 \(probe\)/.test(e)),"probe after 30 s");
  const v=videoChanges(st).at(-1);assert.equal(v.active,true);assert.ok(v.maxBitrate>=24000&&v.maxBitrate<100000,"bounded probe cap");
  // estimate does not grow: probe fails, back off (60 s)
  await st.step(10);
  assert.equal(H(st).quality.target,0);assert.equal(H(st).quality.probeFailures,1);
  const probes=H(st).quality.probes;
  await st.step(45);assert.equal(H(st).quality.probes,probes,"backoff doubled to 60 s");
  await st.step(20);assert.equal(H(st).quality.probes,probes+1);
  // the probe lets the estimate grow: keep the higher tier
  await st.step(3,s=>{s.bwe=600000;});
  await st.step(8,s=>{s.bwe=600000;});
  assert.ok(H(st).quality.target>=1,"probe succeeded, video stays on");
});

await check("R11: successful bounded probe restores normal encoder limits",async()=>{
  const st=harness({bwe:94000});await st.step(33);
  assert.equal(H(st).quality.probes,1);
  assert.ok(videoChanges(st).at(-1).maxBitrate<100000);
  await st.step(25,s=>{s.bwe=250000;});
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).voice.ptime,20);
  assert.equal(videoChanges(st).at(-1).scaleResolutionDownBy,4);
  await st.step(5,s=>{s.bwe=290000;});
  assert.equal(H(st).quality.target,1);
  const video=videoChanges(st).at(-1);
  assert.equal(video.maxBitrate,100000);
  assert.equal(video.maxFramerate,8);
  assert.equal(video.scaleResolutionDownBy,3);
  assert.equal(H(st).quality.videoCapBps,100000);
});
await check("incoming loss does not abort an outgoing video probe",async()=>{
  const st=harness({bwe:110000});await st.step(36);
  assert.equal(H(st).quality.target,1);
  st.c.peer.getStats=(orig=>async()=>{const m=await orig();m.get("ia").packetsLost=(st.lostN=(st.lostN||0)+5);return m;})(st.c.peer.getStats);
  await st.step(2);
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).audio.lossPressure,true);
  assert.equal(H(st).quality.probeFailures,0);
});

await check("outbound audio loss aborts probe and blocks readmission",async()=>{
  const st=harness({bwe:110000});
  await st.step(36);
  assert.equal(H(st).quality.target,1);
  await st.step(1,s=>{s.remoteLoss=0.25;});
  assert.equal(H(st).quality.target,0,"abort on first reported outbound loss");
  assert.equal(videoChanges(st).at(-1).active,false);
  assert.equal(H(st).quality.probeFailures,1);
  const probes=H(st).quality.probes;
  await st.step(90);
  assert.equal(H(st).quality.probes,probes,"persistent outbound loss blocks probes");
  await st.step(1,s=>{s.remoteLoss=0;});
  assert.equal(H(st).quality.probes,probes,"require a quiet loss window");
  await st.step(7);
  assert.equal(H(st).quality.probes,probes+1,"probe resumes after loss clears");
});

await check("outbound loss blocks first probe even with healthy inbound audio",async()=>{
  const st=harness({bwe:110000});
  await st.step(90,s=>{s.remoteLoss=0.25;});
  assert.equal(H(st).quality.target,0);
  assert.equal(H(st).quality.probes,0);
});

await check("one percent loss blocks promotion and probe admission",async()=>{
  const st=harness({bwe:110000});
  await st.step(90,s=>{s.remoteLoss=0.01;});
  assert.equal(H(st).quality.probes,0);
  st.bwe=2000000;
  await st.step(15);
  assert.equal(H(st).quality.target,0);
  await st.step(20,s=>{s.remoteLoss=0;});
  assert.equal(H(st).quality.target,4);
});

await check("two percent sustained loss reduces video tier without dropping voice",async()=>{
  const st=harness();
  await st.step(5);
  assert.equal(H(st).quality.target,4);
  await st.step(1,s=>{s.remoteLoss=0.02;});
  assert.equal(H(st).quality.target,4,"one moderate sample is not a reduction");
  await st.step(3);
  assert.equal(H(st).quality.target,3);
  assert.equal(st.changes.filter(x=>x.kind==="audio").at(-1).maxBitrate,64000);
  await st.step(10);
  assert.equal(H(st).quality.target,3,"no repeated staircase reduction");
});

await check("three percent loss aborts probe immediately",async()=>{
  const st=harness({bwe:110000});
  await st.step(36);
  assert.equal(H(st).quality.target,1);
  await st.step(1,s=>{s.remoteLoss=0.03;});
  assert.equal(H(st).quality.target,0);
});

await check("probe abort does not depend on bandwidth estimate availability",async()=>{
  const st=harness({bwe:110000});
  await st.step(36);
  assert.equal(H(st).quality.target,1);
  await st.step(1,s=>{s.remoteLoss=0.03;s.bwe=null;});
  assert.equal(H(st).quality.target,0);
});

await check("R15 severe speech loss with missing estimate retires ordinary camera without cutting voice",async()=>{
  for(const loss of [.051,.15]){
    const st=harness();
    await st.step(5);
    assert.equal(H(st).quality.target,4);
    const originalVoice=H(st).quality.audioCapBps;
    await st.step(1,s=>{s.bwe=null;s.remoteLoss=0;});
    assert.equal(H(st).quality.target,4,"missing estimate alone is not adverse evidence");
    await st.step(1,s=>{s.remoteLoss=loss;});
    assert.equal(H(st).quality.target,0,"fresh severe loss must protect speech even if the estimate disappeared");
    assert.equal(videoChanges(st).at(-1).active,false);
    assert.equal(H(st).quality.audioCapBps,originalVoice,"unknown capacity is not proof that the Opus cap must fall");
    await st.step(2,s=>{s.remoteLoss=0;});
    assert.equal(H(st).quality.target,0,"missing estimate cannot readmit picture");
    await st.step(20,s=>{s.bwe=2000000;});
    assert.ok(H(st).quality.target>=1,"fresh clean evidence and restored estimate recover the picture");
  }
});

await check("five percent caps video aggressively but preserves fitting audio",async()=>{
  const st=harness();
  await st.step(5);
  await st.step(3,s=>{s.remoteLoss=0.05;});
  assert.equal(H(st).quality.target,1);
  assert.equal(st.changes.filter(x=>x.kind==="audio").at(-1).maxBitrate,64000);
});

await check("incoming loss does not throttle a healthy outbound leg",async()=>{
  const st=harness({bwe:2000000});
  st.c.peer.getStats=(orig=>async()=>{const m=await orig();m.get("ia").packetsLost=(st.lostN=(st.lostN||0)+8);return m;})(st.c.peer.getStats);
  await st.step(6);
  assert.equal(H(st).audio.lossPressure,true);
  assert.equal(H(st).quality.target,4);
  assert.equal(st.changes.filter(x=>x.kind==="audio").at(-1).maxBitrate,64000);
});

await check("stale RTCP is not multiple loss observations",async()=>{
  const st=harness();await st.step(5);
  st.reportTimestamp=st.now+1000;st.remoteLoss=.02;
  await st.step(4);assert.equal(H(st).quality.target,4);
  await st.step(8);assert.equal(H(st).audio.outboundLossLevel,0);
  assert.equal(H(st).voice.remoteLoss,null);
});

await check("R10: reduced video survives the 175k field budget",async()=>{
  const st=harness({bwe:175000});await st.step(15);
  assert.equal(H(st).quality.target,1);
  const cap=H(st).quality.videoCapBps;
  assert.ok(cap>=32000&&cap<=100000);
  assert.equal(H(st).quality.audioTier,0);
  assert.ok(videoChanges(st).at(-1).active);
});

await check("R11: stale report cannot request path recovery",async()=>{
  const st=harness();await st.step(12);
  st.reportTimestamp=st.now+1000;st.remoteLoss=.15;
  await st.step(35);
  assert.equal(st.requests,0,"one report is not sustained path degradation");
});
await check("R11: tier and residual budget use same headroom",async()=>{
  const c={mediaArbiter};vm.runInNewContext(helpers+"\nthis.f=ucrNativeTierFor;this.b=ucrNativeVideoBudget;",c);
  for(const p of [20,40,60])for(let bwe=50000;bwe<=2500000;bwe+=10000){
    const t=c.f(bwe,160,p);if(t>0)assert.ok(c.b(bwe,[24000,40000,48000,56000,64000][t],160,p)>=[0,100000,300000,700000,1500000][t]);
  }
});
await check("ICE restart keeps the peer's construction-time config (no forced rebuild)",async()=>{
  const ri=html.slice(html.indexOf("async function restartIce(){"),html.indexOf("async function recoverWebRtc(){"));
  assert.match(ri,/pc\.setConfiguration\(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode\?\{\.\.\.config,encodedInsertableStreams:true\}:config\)/,
    "omitting encodedInsertableStreams throws InvalidModificationError and every restart became a full rebuild");
  assert.match(html,/new RTCPeerConnection\(ucrNativeRtpMode\?\{\.\.\.rtcConfig,encodedInsertableStreams:true\}:rtcConfig\)/);
});

await check("neutral remote-video note, no false camera-off",async()=>{
  assert.ok(!/Камера собеседника выключена/.test(healthSrc),"no camera-off claim without a signed camera state");
  assert.ok(/Видео собеседника приостановлено/.test(healthSrc));
  assert.ok(/"remote-video-paused"/.test(healthSrc));
});

await check("speech pauses after energy are not 'privacy mute'",async()=>{
  const st=harness();
  await st.step(3,s=>{s.energy+=0.01;});
  await st.step(12);
  assert.ok(!st.events.some(e=>/digital silence/.test(e)),"Android NS zeros in a pause");
  assert.equal(H(st).audio.silentCapture,0);
  assert.ok(H(st).audio.silentPauses>=1);
  const st2=harness();
  await st2.step(8);
  assert.ok(st2.events.some(e=>/Microphone delivers digital silence for 5 s/.test(e)),"a mic that never delivered energy is still reported");
});

await check("slow receive windows relative to the sender's packet duration",async()=>{
  const st=harness();st.remotePtime=60;st.gap=130;
  await st.step(10);
  assert.equal(H(st).audioTransform.remotePtime,60);
  assert.ok(H(st).audioTransform.slowWindows<=1,"130 ms gaps are normal for 60 ms packets");
  const st2=harness();st2.remotePtime=20;st2.gap=130;
  await st2.step(10);
  assert.ok(H(st2).audioTransform.slowWindows>=8);
});

await check("selected pair type, protocol, relay protocol, family",async()=>{
  const st=harness();st.local.address="2a00:1::5";
  await st.step(2);
  assert.deepEqual({...H(st).path,changes:0,degraded:null,degradedRequests:0},
    {localType:"host",remoteType:"prflx",protocol:"udp",relayProtocol:null,networkType:null,family:"ipv6",changes:0,degraded:null,degradedRequests:0});
  assert.ok(!JSON.stringify(H(st).path).includes("2a00"),"content-free: no address");
  st.local={candidateType:"relay",protocol:"udp",relayProtocol:"tls",address:"10.0.0.1"};st.c.window.x=1;
  st.c.peer.getStats=(orig=>async()=>{const m=await orig();m.get("t").selectedCandidatePairId="p2";m.set("p2",{...m.get("p"),localCandidateId:"lc"});return m;})(st.c.peer.getStats);
  await st.step(1);
  assert.equal(H(st).path.relayProtocol,"tls");assert.equal(H(st).path.family,"ipv4");assert.equal(H(st).path.changes,2);
  assert.ok(st.events.some(e=>/Selected path relay\/udp\(relay tls\) ipv4 -> prflx/.test(e)));
});

await check("ptime shortens only with 0.7 x BWE headroom",async()=>{
  const st=harness({bwe:56000});
  await st.step(4);
  const c={mediaArbiter};vm.runInNewContext(helpers+"\nthis.p=ucrVoicePtimeOf;",c);
  assert.equal(c.p(st.remote.sdp),60);
  // 40 ms fits 0.8 x 90k (=72k: 24k+41k=65k) but not 0.7 x 90k (=63k)
  await st.step(45,s=>{s.bwe=90000;});
  assert.equal(c.p(st.remote.sdp),60,"no shortening at the edge");
  await st.step(45,s=>{s.bwe=200000;});
  assert.ok(c.p(st.remote.sdp)<60);
});

await check("R16 field uplinks: reserve short packets before choosing a base cap",async()=>{
  for(const [bwe,overhead,expected] of [[184000,145,40000],[237000,154,88000]]){
    const st=harness({bwe});st.overhead=overhead;
    await st.step(50);
    assert.equal(H(st).voice.ptime,20);
    assert.equal(H(st).voice.switches,0,"a base camera cannot extend packets");
    assert.equal(H(st).quality.videoCapBps,expected);
    assert.equal(videoChanges(st).at(-1).maxFramerate,expected<80000?5:8);
    assert.ok(H(st).voice.measuredWireBps+expected<=0.85*bwe);
    assert.equal(videoChanges(st).at(-1).active,true);
    await st.step(32,s=>{s.bwe=2500000;});
    assert.equal(H(st).voice.ptime,20);
    assert.equal(H(st).quality.target,4);
  }
});
await check("no extra voice latency for a disabled camera or outbound loss",async()=>{
  for(const disabled of [true,false]){
    const st=harness({bwe:175000});
    st.camera.enabled=!disabled;st.remoteLoss=disabled?0:0.01;
    await st.step(25);
    assert.equal(H(st).voice.ptime,20);
  }
});
await check("probe must not raise Opus or start below the voice budget",async()=>{
  const poor=harness({bwe:56000});await poor.step(50);
  assert.equal(H(poor).quality.probes,0);
  const st=harness({bwe:110000});await st.step(34);
  assert.equal(H(st).quality.probes,1);
  assert.equal(H(st).quality.audioTier,0);
});
await check("ignored SDP ptime cannot spend phantom bandwidth",async()=>{
  const st=harness({bwe:175000});st.fixedPackets=true;
  await st.step(30);
  assert.equal(H(st).voice.budgetPtime,20);
  assert.ok(H(st).quality.videoCapBps<=42000);
});
await check("restore low video promptly, retain HD promotion hysteresis",async()=>{
  const st=harness({bwe:56000});await st.step(8);
  assert.equal(H(st).quality.target,0);
  await st.step(5,s=>{s.bwe=2000000;});
  assert.equal(H(st).quality.target,1);
  await st.step(9);assert.equal(H(st).quality.target,4);
});
await check("measure decoded video separately from audio and handle stats reset",async()=>{
  const st=harness();let frames=0;
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();m.set("vi",{type:"inbound-rtp",kind:"video",framesDecoded:frames,bytesReceived:frames*2000,
      frameWidth:640,frameHeight:360,freezeCount:2,totalFreezesDuration:1.75,framesDropped:3});
    return m;
  })(st.c.peer.getStats);
  await st.step(3,()=>{frames+=15;});
  const v=H(st).video;
  assert.equal(v.decodedFps,15);assert.equal(v.receivedKbps,240);
  assert.equal(v.width,640);assert.equal(v.height,360);assert.equal(v.freezeMs,1750);
  await st.step(1);assert.equal(H(st).video.decodedFps,0);
  frames=0;await st.step(1);assert.equal(H(st).video.decodedFps,null);
});
await check("no repeated packet changes around the shared budget boundary",async()=>{
  const st=harness({bwe:175000});
  await st.step(12);
  await st.step(90,(s,i)=>{s.bwe=i%2?145000:175000;});
  assert.equal(H(st).voice.switches,0);
  assert.equal(H(st).quality.target,0,"145k cannot cover short voice packets and the base");
  assert.ok(H(st).quality.changes<25);
  await st.step(12,s=>s.bwe=180000);
  assert.equal(H(st).quality.target,1,"return once the base fits continuously");
});
await check("missing loss feedback cannot justify a video-driven ptime change",async()=>{
  const st=harness({bwe:175000});st.remoteLoss=null;
  await st.step(25);
  assert.equal(H(st).voice.ptime,20);
});
await check("a probe releases video immediately if bandwidth disappears",async()=>{
  const st=harness({bwe:110000});await st.step(34);
  assert.equal(H(st).quality.probes,1);
  await st.step(1,s=>{s.bwe=0;});
  assert.equal(H(st).quality.target,0);
  assert.equal(videoChanges(st).at(-1).active,false);
});
await check("R13 a running probe must still fit after the link shrinks",async()=>{
  const st=harness({bwe:110000});await st.step(34);
  const h=H(st);
  assert.equal(h.quality.probes,1);
  assert.ok(h.quality.videoCapBps>25000);
  // A minimum 24 kbit/s probe still fits, but the active 44 kbit/s cap
  // would now use the capacity reserved for the encrypted audio packets.
  await st.step(1,s=>s.bwe=90000);
  assert.equal(h.quality.target,0);
  assert.equal(h.quality.probeFailures,1);
  assert.equal(videoChanges(st).at(-1).active,false);
  assert.equal(h.quality.audioCapBps,24000);
  await st.step(15,s=>s.bwe=2000000);
  assert.equal(h.quality.target,4);
});
await check("field loss: protect speech at 19.9% and restore video after a clean window",async()=>{
  const st=harness({bwe:175000});st.overhead=145;st.remoteLoss=0.19921875;
  await st.step(30);
  assert.equal(H(st).quality.target,0);
  assert.equal(H(st).quality.probes,0);
  assert.equal(H(st).voice.ptime,20,"ineffective loss experiment must roll back");
  st.remoteLoss=0;st.bwe=2500000;
  await st.step(4);assert.equal(H(st).quality.target,0);
  await st.step(6);assert.equal(H(st).quality.target,1);
  await st.step(10);assert.equal(H(st).quality.target,4);
});
await check("base video never attempts optional packet renegotiation",async()=>{
  const st=harness({bwe:175000});
  let attempts=0;
  st.c.peer.createAnswer=async()=>{attempts++;throw new Error("unsupported");};
  await st.step(50);
  assert.equal(attempts,0);
  assert.equal(st.signaling,"stable");
  assert.equal(H(st).voice.ptime,20);
  assert.equal(H(st).quality.target,1);
});
await check("alternating 500/520k allocates on startup and drops HD within two samples",async()=>{
  for(const warm of [false,true]){
    const st=harness();
    if(warm)await st.step(5);
    await st.step(2,(s,i)=>s.bwe=i?520000:500000);
    assert.equal(H(st).quality.target,1);
    await st.step(30,(s,i)=>s.bwe=i%2?520000:500000);
    assert.equal(H(st).quality.target,1);
    assert.equal(H(st).quality.changes,warm?2:1);
    await st.step(12,s=>s.bwe=2000000);
    assert.equal(H(st).quality.target,4);
  }
});
await check("moderate loss keeps existing low video inside residual, never restarts it under loss",async()=>{
  const st=harness({bwe:175000});await st.step(15);
  await st.step(10,s=>s.remoteLoss=.02);
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).quality.videoCapBps,24000);
  assert.equal(videoChanges(st).at(-1).active,true);
  await st.step(4,s=>s.remoteLoss=.05);
  assert.equal(H(st).quality.target,0);
  await st.step(10,s=>s.remoteLoss=.02);
  assert.equal(H(st).quality.target,0);
  await st.step(6,s=>s.remoteLoss=0);
  assert.equal(H(st).quality.target,1);
});
await check("Wi-Fi to cellular to Wi-Fi retires path evidence and stale reports",async()=>{
  const st=harness();let route="wifi";
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();m.get("t").selectedCandidatePairId=route;
    m.set(route,m.get("p"));m.get("lc").networkType=route;
    return m;
  })(st.c.peer.getStats);
  await st.step(8);st.reportTimestamp=st.now+1000;st.remoteLoss=.15;await st.step(1);
  route="cellular";st.bwe=175000;await st.step(2);
  assert.equal(H(st).audio.outboundLossLevel,0);
  assert.equal(H(st).voice.remoteLoss,null);
  assert.equal(H(st).quality.target,1);
  route="wifi";st.bwe=2000000;st.remoteLoss=0;delete st.reportTimestamp;
  await st.step(12);assert.equal(H(st).quality.target,4);
  assert.equal(H(st).path.changes,3);assert.equal(st.requests,0);
});
await check("late packets and concealment bound playout delay and release it after recovery",async()=>{
  const st=harness(),receiver={track:{kind:"audio"},jitterBufferTarget:null};
  st.c.peer.getReceivers=()=>[receiver];
  let late=0;
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();Object.assign(m.get("ia"),{id:"voice",ssrc:17,packetsLost:0,timestamp:st.now,
      packetsDiscarded:late,jitter:.035,
      jitterBufferEmittedCount:st.samples,jitterBufferDelay:st.samples*.03});
    return m;
  })(st.c.peer.getStats);
  await st.step(5,s=>s.concealed+=2400);
  assert.equal(receiver.jitterBufferTarget,null,"random loss alone cannot grow latency");
  await st.step(4,s=>{s.concealed+=2400;late++;});
  assert.ok(receiver.jitterBufferTarget>=40&&receiver.jitterBufferTarget<=80);
  assert.equal(H(st).neteq.last.fec,null,"missing RTP FEC evidence is unknown");
  assert.equal(H(st).neteq.last.fecDiscarded,null);
  await st.step(12);assert.equal(receiver.jitterBufferTarget,null);
});
await check("An owned NetEq floor retires after three explicitly clean network windows",async()=>{
  for(const mode of ["clean","concealed","unknown","discarded","jitter"]){
    const st=harness(),receiver={track:{kind:"audio"},jitterBufferTarget:null};
    st.c.peer.getReceivers=()=>[receiver];
    let late=0,target=0,minimum=0,healthy=false;
    st.c.peer.getStats=(original=>async()=>{
      const m=await original();
      target+=30*48; minimum+=(healthy?15:25)*48;
      Object.assign(m.get("ia"),{id:"voice",ssrc:17,packetsLost:0,timestamp:st.now,
        packetsDiscarded:late,jitter:healthy&&mode!=="jitter"?.008:.035,
        jitterBufferEmittedCount:st.samples,jitterBufferDelay:st.samples*.03,
        jitterBufferTargetDelay:target,jitterBufferMinimumDelay:healthy&&mode==="unknown"?undefined:minimum});
      return m;
    })(st.c.peer.getStats);
    await st.step(5,x=>{x.concealed+=2400;late++;});
    assert.equal(receiver.jitterBufferTarget,70,mode);
    healthy=true;
    const recover=x=>{if(mode==="discarded")late++;if(mode==="concealed")x.concealed+=960;};
    await st.step(2,recover);
    assert.equal(receiver.jitterBufferTarget,70,mode+" not one or two observations");
    await st.step(1,recover);
    assert.equal(receiver.jitterBufferTarget,mode==="clean"?null:70,mode);
    assert.equal(H(st).audio.playoutFloorMs,mode==="clean"?null:70,mode);
    assert.equal(H(st).audio.playoutFloorReleaseReason,mode==="clean"?"verified-clean-path":null,mode);
  }
});
await check("FEC packets received and discarded are independent intervals with unknown on reset",async()=>{
  const st=harness();
  let received=100,discarded=70;
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();
    Object.assign(m.get("ia"),{id:"voice",ssrc:17,packetsLost:0,timestamp:st.now,
      jitterBufferEmittedCount:st.samples,fecPacketsReceived:received,fecPacketsDiscarded:discarded});
    return m;
  })(st.c.peer.getStats);
  const step=async(expectedReceived,expectedDiscarded)=>{
    await st.step(1);
    const w=H(st).neteq.last;
    assert.equal(w.fec,expectedReceived);
    assert.equal(w.fecDiscarded,expectedDiscarded);
  };
  await st.step(1);
  received+=3;await step(3,0);
  discarded+=2;await step(0,2);
  received=0;discarded=0;await step(null,null);
  received=2;discarded=undefined;await step(2,null);
});
await check("NetEq target, network minimum and receiver ownership bound the playout hint",async()=>{
  const st=harness(),receiver={track:{kind:"audio"},jitterBufferTarget:null};
  st.c.peer.getReceivers=()=>[receiver];
  let target=0,minimum=0,ssrc=17,requested=90,network=25;
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();
    target+=requested*48;minimum+=network*48;
    Object.assign(m.get("ia"),{id:"voice",ssrc,packetsLost:0,timestamp:st.now,
      packetsDiscarded:st.aIn/50,jitter:.035,jitterBufferEmittedCount:st.samples,
      jitterBufferDelay:st.samples*.03,jitterBufferTargetDelay:target,jitterBufferMinimumDelay:minimum});
    return m;
  })(st.c.peer.getStats);
  const late=n=>st.step(n,s=>s.concealed+=2400);
  await late(5);
  assert.equal(H(st).neteq.last.jbTargetMs,90);
  assert.equal(H(st).neteq.last.jbMinimumMs,25);
  assert.equal(receiver.jitterBufferTarget,null,"existing target already covers the proposed delay");
  requested=30;
  await late(2);
  ssrc++;
  await late(3);
  assert.equal(receiver.jitterBufferTarget,null,"new SSRC cannot inherit the old streak");
  await late(1);
  assert.equal(receiver.jitterBufferTarget,70);
  network=75;requested=75;
  await late(1);
  assert.equal(receiver.jitterBufferTarget,null,"network minimum caught up with our floor");
  requested=30;network=25;
  await late(3);
  assert.equal(receiver.jitterBufferTarget,70);
  receiver.jitterBufferTarget=45;
  await late(1);
  assert.equal(H(st).audio.playoutFloorMs,null);
  assert.equal(receiver.jitterBufferTarget,45,"application takes ownership");
  minimum=target=0;
  await late(1);
  assert.equal(H(st).audio.freshPlayout,true,"optional counter reset does not erase real playout");
  assert.equal(H(st).neteq.last.jbMinimumMs,null);
  assert.equal(H(st).neteq.last.jbTargetMs,null);
});
await check("Mixed or unidentified inbound audio cannot raise the playout floor",async()=>{
  const st=harness(),receiver={track:{kind:"audio"},jitterBufferTarget:null};
  st.c.peer.getReceivers=()=>[receiver];
  st.c.peer.getStats=(original=>async()=>{
    const m=await original(),r=m.get("ia");
    Object.assign(r,{packetsDiscarded:st.aIn,jitter:.04,jitterBufferEmittedCount:st.samples,
      jitterBufferDelay:st.samples*.03});
    if(st.mixed){
      Object.assign(r,{id:"voice",ssrc:17,packetsLost:0,timestamp:st.now});
      m.set("other",{...r,id:"other",ssrc:18});
    }
    return m;
  })(st.c.peer.getStats);
  await st.step(5,s=>s.concealed+=2400);
  assert.equal(receiver.jitterBufferTarget,null);
  st.mixed=true;
  await st.step(5,s=>s.concealed+=2400);
  assert.equal(receiver.jitterBufferTarget,null);
});
await check("alternating higher estimates promote the sustainable tier only",async()=>{
  const st=harness({bwe:300000});await st.step(5);
  assert.equal(H(st).quality.target,1);
  await st.step(14,(s,i)=>s.bwe=i%2?1500000:2200000);
  assert.equal(H(st).quality.target,3);
  assert.equal(H(st).quality.videoCapBps,700000);
});
await check("route switch in audio-only mode re-arms a bounded video probe",async()=>{
  const st=harness({bwe:110000});await st.step(12);
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();m.get("t").selectedCandidatePairId="other";
    m.set("other",m.get("p"));return m;
  })(st.c.peer.getStats);
  await st.step(25);assert.equal(H(st).quality.probes,0);
  await st.step(8);assert.equal(H(st).quality.probes,1);
});
await check("route switch in audio-only mode after proven video recovers without 30s lockout",async()=>{
  const st=audioQueue(harness({bwe:300000}));await st.step(6);
  assert.ok(H(st).quality.target>=1,"initial video proven on original pair");
  await st.step(6,s=>{s.bwe=40000;s.remoteLoss=0.20;});
  assert.equal(H(st).quality.target,0,"collapsed to audio-only");
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();m.get("t").selectedCandidatePairId="restarted";
    m.set("restarted",m.get("p"));return m;
  })(st.c.peer.getStats);
  // New pair starts with GCC stalled below 80k while speech is clean.
  await st.step(6,s=>{s.bwe=55000;s.remoteLoss=0;});
  assert.ok(H(st).quality.probes>=1,"previously proven video call probes promptly after pair switch instead of 30s/permanent lockout");
});
await check("playout leaves an existing application target unchanged",async()=>{
  const st=harness(),receiver={track:{kind:"audio"},jitterBufferTarget:35};
  st.c.peer.getReceivers=()=>[receiver];
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();Object.assign(m.get("ia"),{id:"voice",ssrc:17,packetsLost:0,timestamp:st.now,
      packetsDiscarded:st.aIn,jitter:.04,
      jitterBufferEmittedCount:st.samples,jitterBufferDelay:st.samples*.03});return m;
  })(st.c.peer.getStats);
  await st.step(6,s=>s.concealed+=2400);
  assert.equal(receiver.jitterBufferTarget,35);
});
await check("fresh clean audio report cannot replay loss from a retired sender",async()=>{
  const st=harness();await st.step(8);
  const old={id:"old",type:"remote-inbound-rtp",kind:"audio",timestamp:st.now,fractionLost:.15};
  st.c.peer.getStats=(original=>async()=>{const m=await original();m.set("old",old);return m;})(st.c.peer.getStats);
  await st.step(9);
  assert.equal(H(st).voice.switches,0,"one lossy report must not renegotiate speech");
  assert.equal(H(st).audio.outboundLossLevel,0);
});
await check("a gap in sampling cannot earn HD promotion",async()=>{
  const st=harness({bwe:300000});await st.step(6);
  st.bwe=2500000;await st.step(1);st.now+=15000;await st.step(1);
  assert.equal(H(st).quality.target,1);
  await st.step(11);assert.equal(H(st).quality.target,4);
});
await check("video promotion cannot borrow hidden, CPU-limited or queued speech seconds",async()=>{
  for(const reason of ["encoder-cpu","background","speech-buffer"]){
    const st=harness({bwe:300000});
    await st.step(6);
    assert.equal(H(st).quality.target,1);
    st.bwe=2500000;
    let constrained=true,played=0,delay=0;
    st.c.peer.getStats=(original=>async()=>{
      const rows=await original();
      rows.set("vo",{type:"outbound-rtp",kind:"video",
        qualityLimitationReason:constrained&&reason==="encoder-cpu"?"cpu":"none"});
      if(reason==="speech-buffer"){
        played+=48000;delay+=48000*(constrained ? 0.35 : 0.06);
        Object.assign(rows.get("ia"),{jitterBufferEmittedCount:played,jitterBufferDelay:delay});
      }
      return rows;
    })(st.c.peer.getStats);
    st.c.document.hidden=reason==="background";
    await st.step(14);
    assert.equal(H(st).quality.target,reason==="background"?0:1,reason);
    assert.equal(H(st).quality.promotionBlock,reason);
    assert.equal(st.requests,0,"a display or playout limit isn't by itself a network outage");
    constrained=false;st.c.document.hidden=false;
    await st.step(5);
    assert.equal(H(st).quality.target,1,"blocked samples cannot carry into a clean promotion");
    await st.step(reason==="background"?8:6);
    assert.equal(H(st).quality.target,4,reason);
    assert.equal(H(st).quality.promotionBlock,null);
  }
});
await check("active video replaces the older high byte count in diagnostics",async()=>{
  const st=harness();let frames=0;
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();
    m.set("old",{id:"old",type:"inbound-rtp",kind:"video",bytesReceived:9000000,framesDecoded:1000,frameWidth:1280});
    m.set("new",{id:"new",type:"inbound-rtp",kind:"video",bytesReceived:frames*1000,framesDecoded:frames,frameWidth:320});
    return m;
  })(st.c.peer.getStats);
  await st.step(4,()=>{frames+=8;});
  assert.equal(H(st).video.decodedFps,8);assert.equal(H(st).video.width,320);
});
await check("112 link and loss combinations recover after capacity returns",async()=>{
  for(const link of [50000,56000,90000,110000,140000,175000,227000,250000,300000,500000,520000,1000000,2000000,10000000]){
    for(const loss of [0,.01,.02,.03,.05,.1,.2,.3]){
      const st=harness({bwe:link});await st.step(12);
      st.remoteLoss=loss;await st.step(16,(s,i)=>s.bwe=link*(i%2?.97:1.03));
      const label="bwe="+link+" loss="+loss;
      assert.notEqual(H(st).quality.target,null,label);
      st.bwe=2500000;st.remoteLoss=0;await st.step(30);
      assert.equal(H(st).quality.target,4,label);
      assert.equal(H(st).quality.failures+H(st).voice.failures,0,label);
    }
  }
});
await check("a missing poll cannot turn cached RTCP into new evidence",async()=>{
  const st=harness();await st.step(5);
  st.reportTimestamp=st.now+1000;st.remoteLoss=.15;await st.step(1);
  st.remoteLoss=null;await st.step(1);
  st.remoteLoss=.15;await st.step(5);
  assert.equal(H(st).audio.outboundLossLevel,0);
  assert.equal(H(st).voice.remoteLoss,null);
});

await check("R13 audio observations follow Opus changes and reset on peer or stats replacement",async()=>{
  const st=harness();
  st.c.peer.getStats=(original=>async()=>{
    const m=await original();
    m.get("ia").jitterBufferEmittedCount=st.samples;
    return m;
  })(st.c.peer.getStats);
  const sample=(ptime,packets)=>st.step(1,s=>{
    s.remotePtime=ptime;
    s.e2ee.openedAudio+=packets-50; // harness adds 50 on each tick
  });
  await st.step(1,s=>s.concealed=960);
  const start=st.now;
  for(const n of [17,16,17])await sample(60,n);
  await sample(40,25);
  await sample(20,50);
  await sample(20,50);
  const w=H(st).audio.playout;
  assert.equal(w.startedAt,start);
  assert.equal(w.endedAt-start,6000);
  assert.equal(w.authenticatedFrames,175);
  assert.equal(w.authenticatedMs,6000);
  assert.equal(w.emittedSamples,288000);
  assert.equal(w.concealedSamples,0);
  assert.equal(w.lastPlayoutAt,st.now);

  st.start(); // the transform keeps the admission's cumulative openedAudio
  st.samples=st.aIn=st.concealed=0;
  await sample(60,17);
  const restored=H(st).audio.playout;
  assert.equal(restored.startedAt,st.now);
  assert.equal(restored.authenticatedFrames,0);
  assert.equal(restored.lastPlayoutAt,null);
  for(const n of [17,16,17,17,16,17])await sample(60,n);
  assert.equal(restored.endedAt-restored.startedAt,6000);
  assert.equal(restored.authenticatedFrames,100);
  assert.equal(restored.authenticatedMs,6000);
  assert.equal(restored.emittedSamples,288000);
  st.samples=0;await sample(60,17);
  assert.equal(H(st).audio.playout.emittedSamples,0);
  assert.equal(H(st).audio.playout.lastPlayoutAt,null);
});
await check("R13 loss on the viewer video leg limits HD independently of voice",async()=>{
  const st=harness({bwe:3647000});let loss=0,timestamp;
  st.c.peer.getStats=(orig=>async()=>{
    const m=await orig();
    m.set("rv",{kind:"video",type:"remote-inbound-rtp",fractionLost:loss,timestamp:timestamp??st.now});
    return m;
  })(st.c.peer.getStats);
  await st.step(6);assert.equal(H(st).quality.target,4);
  loss=.04;timestamp=st.now+1000;await st.step(6);
  assert.equal(H(st).quality.target,4,"cached moderate loss is one observation");
  timestamp=undefined;await st.step(4);
  assert.equal(H(st).quality.target,2);
  loss=.25;await st.step(4);
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).quality.audioCapBps,64000);
  assert.equal(H(st).audio.outboundLossLevel,0);
  assert.equal(H(st).voice.ptime,20);assert.equal(st.requests,0);
  loss=0;await st.step(9);assert.equal(H(st).quality.target,1);
  await st.step(10);assert.equal(H(st).quality.target,4);
});
await check("R13 mobile tail protects voice, resumes a bounded picture, then HD",async()=>{
  const st=harness({bwe:56000});st.overhead=157;
  await st.step(12);
  assert.equal(H(st).quality.audioCapBps,16000);
  assert.equal(st.changes.filter(x=>x.kind==="audio").at(-1).maxBitrate,16000);
  assert.equal(H(st).voice.ptime,60);assert.equal(H(st).quality.target,0);
  await st.step(8,s=>{s.remoteLoss=.25;s.bwe=127000;});
  assert.equal(H(st).quality.target,0);
  await st.step(18,s=>{s.remoteLoss=0;s.bwe=140000;});
  assert.equal(H(st).quality.target,1);
  assert.ok(H(st).quality.videoCapBps+H(st).voice.wireKbps*1000<=140000*.85);
  await st.step(50,s=>s.bwe=3647000);
  assert.equal(H(st).quality.target,4);assert.equal(H(st).voice.ptime,20);
});
await check("R16 cold start waits for enough residual room with 20 ms audio",async()=>{
  const st=harness({bwe:150000});await st.step(10);
  assert.equal(H(st).quality.target,0);
  assert.equal(H(st).voice.ptime,20);
  await st.step(10,s=>s.bwe=190000);
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).voice.ptime,20);
  assert.ok(H(st).quality.videoCapBps>=40000);
  assert.ok(H(st).quality.videoCapBps+H(st).voice.wireKbps*1000<=190000*.85);
});
await check("R13 ignore closed transport rows and avoid retrying a failed SDP change every second",async()=>{
  const st=harness({bwe:56000});let attempts=0;
  st.c.peer.createAnswer=async()=>{attempts++;throw Error("reject");};
  st.c.peer.getStats=(orig=>async()=>{
    const m=await orig();m.set("t2",{type:"transport",dtlsState:"closed",selectedCandidatePairId:"bad"});
    m.set("bad",{state:"in-progress",availableOutgoingBitrate:5000000});
    return m;
  })(st.c.peer.getStats);
  await st.step(27);
  assert.equal(H(st).last.dtls,"connected");assert.equal(H(st).last.bweKbps,56);
  assert.equal(attempts,1);assert.equal(st.requests,0);
  assert.equal(H(st).quality.target,0);
});

await check("R13 repeated PLI reduces picture cost, a single burst and cached counters do not",async()=>{
  const st=harness();let count=0;
  st.c.peer.getStats=(orig=>async()=>{
    const m=await orig();
    m.set("sender",{type:"outbound-rtp",kind:"video",id:"v",pliCount:count});
    return m;
  })(st.c.peer.getStats);
  await st.step(7);
  count=10;await st.step(10);
  assert.equal(H(st).quality.target,4);
  await st.step(4,()=>count++);
  assert.equal(H(st).quality.target,2);
  await st.step(4,()=>count++);
  assert.equal(H(st).quality.target,1);
  assert.equal(H(st).quality.audioCapBps,64000);
  assert.equal(H(st).voice.switches,0);
  await st.step(20);assert.equal(H(st).quality.target,4);
});
await check("R13 late track and empty encodings cannot inherit a fictitious rate cap",async()=>{
  const st=harness({bwe:56000}),sender=st.c.peer.getSenders()[1];
  sender.track=null;await st.step(6);
  assert.equal(videoChanges(st).length,0);
  sender.track=st.camera;const params=sender.getParameters;
  sender.getParameters=()=>({encodings:[]});await st.step(1);
  sender.getParameters=params;await st.step(2);
  assert.equal(videoChanges(st).at(-1).active,false);
  const applied=st.changes.length;
  sender.track={...st.camera};await st.step(2);
  assert.ok(st.changes.length>applied);
  assert.equal(videoChanges(st).at(-1).active,false);
});

// Recreate a mobile uplink parked just below the old 24k probe floor.
// Fake delivery only when the actual sender has been enabled by the client.
function senderWithFeedback(bwe=38000){
  const st=harness({bwe}),raw=st.c.peer.getStats;
  let frames=0;
  st.c.peer.getStats=async()=>{
    const rows=await raw();
    if(videoChanges(st).at(-1)?.active??st.cameraInitiallyFlowing){
      if(!st.noVideo){frames+=2;st.e2ee.sealedVideo=frames;}
      if(!st.noFeedback)rows.set("rv",{type:"remote-inbound-rtp",kind:"video",
        timestamp:st.videoTimestamp??st.now,fractionLost:st.videoLoss??0});
    }
    rows.set("ov",{type:"outbound-rtp",kind:"video",framesEncoded:frames,
      qualityLimitationReason:st.cpuLimited?"cpu":"none"});
    return rows;
  };
  return st;
}
function cameraWithReports(bwe){
  const s=audioQueue(senderWithFeedback(bwe)),pc=s.c.peer,raw=pc.getStats;
  s.pli=0;
  pc.getStats=async()=>{
    const rows=await raw();
    Object.assign(rows.get("ov"),{id:"camera",pliCount:s.pli});
    Object.assign(rows.get("oa"),{id:"audio",ssrc:17});
    return rows;
  };
  return s;
}
await check("R18 tunnel backs off probes, preserves transport and immediately resumes the 24k camera",async()=>{
  const s=cameraWithReports(2100000),pc=s.c.peer,alarms=new Map();
  const note={hidden:true};
  s.c.document.getElementById=id=>id==="ucr-tunnel-note"?note:null;
  pc.__ucrEverConnected=true;
  s.c.setTimeout=(fn,delay)=>{const ticket={fn,delay};alarms.set(ticket,delay);return ticket;};
  s.c.clearTimeout=ticket=>alarms.delete(ticket);
  await s.step(8);
  const old=pc.getStats;
  let blackout=true;
  pc.getStats=async()=>{
    const rows=await old();
    if(blackout){rows.delete("ra");rows.delete("rv");}
    return rows;
  };
  s.stalled=true;
  await s.step(3);
  assert.equal(pc.__ucrTunnelHold?.mode,"TUNNEL_HOLD");
  assert.equal(H(s).quality.videoCapBps,0);
  assert.equal(videoChanges(s).at(-1).active,false);
  assert.equal(note.hidden,false);
  assert.deepEqual([...alarms.values()],[0],"do not add another 2.5 seconds after measured silence");
  const [probe]=alarms.keys();
  alarms.delete(probe);probe.fn();
  assert.equal(s.requests,1);
  assert.deepEqual([...alarms.values()],[2500],"the next attempt must wait its full interval");
  await s.step(18);
  assert.equal(pc.__ucrTunnelHold.probeIntervalMs,6000);
  assert.equal(s.requests,1);
  assert.deepEqual([...alarms.values()],[6000]);
  blackout=false;s.stalled=false;
  await s.step(1);
  assert.equal(s.c.peer,pc);
  assert.equal(note.hidden,true);
  assert.equal(alarms.size,0);
  assert.equal(videoChanges(s).at(-1).active,true);
  assert.equal(videoChanges(s).at(-1).maxBitrate,24000);
  assert.equal(H(s).quality.cameraArbiter.mode,"BASE_24K");
});
await check("R18 unsafe tunnel exit keeps the previous high camera cap inactive",async()=>{
  const s=cameraWithReports(2100000),pc=s.c.peer,alarms=new Map();
  const sender=pc.getSenders()[1],set=sender.setParameters;
  let applied={encodings:[{}]};
  sender.getParameters=()=>structuredClone(applied);
  sender.setParameters=async p=>{applied=structuredClone(p);await set(p);};
  pc.__ucrEverConnected=true;
  s.c.setTimeout=(fn,delay)=>{alarms.set(fn,delay);return fn;};
  s.c.clearTimeout=fn=>alarms.delete(fn);
  await s.step(25);
  assert.equal(H(s).quality.target,4);
  assert.equal(applied.encodings[0].active,true);
  assert.ok(applied.encodings[0].maxBitrate>=1500000);
  pc.__ucrEnterTunnel();
  for(let i=0;i<8;i++)await Promise.resolve();
  assert.equal(applied.encodings[0].active,false);
  s.remoteLoss=0.08;
  const start=s.changes.length;
  await s.step(1);
  assert.equal(pc.__ucrTunnelHold,null);
  assert.ok(!s.changes.slice(start).some(x=>x.kind==="video"&&x.active&&x.maxBitrate>24000),"unsafe tunnel exit reactivated the old high cap");
  assert.equal(applied.encodings[0].active,false);
  assert.equal(H(s).quality.target,0);
  s.remoteLoss=0;
  await s.step(25);
  assert.equal(applied.encodings[0].active,true,"fresh healthy evidence must permit normal camera return");
  assert.ok(H(s).quality.target>=1);
});
await check("R18 early disconnect schedules one probe relative to the last response",async()=>{
  const s=cameraWithReports(2100000),pc=s.c.peer,alarms=new Map();
  pc.__ucrEverConnected=true;
  s.c.setTimeout=(fn,delay)=>{alarms.set(fn,delay);return fn;};
  s.c.clearTimeout=fn=>alarms.delete(fn);
  await s.step(8);
  s.now+=400;
  pc.__ucrEnterTunnel();
  s.now+=300;
  pc.__ucrEnterTunnel();
  assert.deepEqual([...alarms.values()],[2100],"repeat disconnect cannot postpone the first probe");
  const [expired]=alarms.keys();
  await s.step(1);
  assert.equal(alarms.size,0);
  expired();
  assert.equal(s.requests,0,"a recovered transport must ignore its retired timer");
});
await check("R18 rural slides require a proven 60ms wire reserve and request at most one key per two seconds",async()=>{
  const s=cameraWithReports(59000),pc=s.c.peer,keys=[];
  s.overhead=100;
  pc.getSenders()[1].transform={generateKeyFrame:()=>keys.push(s.now)};
  await s.step(16);
  assert.equal(H(s).voice.ptime,60);
  assert.equal(H(s).quality.extremeMode,"RURAL_SLIDE_05FPS");
  const v=videoChanges(s).at(-1);
  assert.equal(v.maxFramerate,0.5);assert.equal(v.maxBitrate,10000);
  assert.ok(keys.length>1);
  assert.ok(keys.slice(1).every((at,i)=>at-keys[i]===2000));
  s.bwe=28000;await s.step(2);
  assert.equal(videoChanges(s).at(-1).active,false);
});
await check("R18 a real encode-time delta limits the applied camera cap and cooling unwinds the steps",async()=>{
  const s=cameraWithReports(3100000);
  const raw=s.c.peer.getStats;
  let ms=9;
  s.c.peer.__ucrSession={collect:()=>({avgEncodeTimeMs:ms})};
  s.c.peer.getStats=async()=>{const rows=await raw();rows.get("ov").totalEncodeTime=1;return rows;};
  await s.step(6);
  ms=30;await s.step(3);
  assert.equal(H(s).quality.thermalStep,3);
  assert.equal(videoChanges(s).at(-1).maxBitrate,24000);
  ms=18;await s.step(2);
  assert.equal(H(s).quality.thermalStep,3);
  ms=10;await s.step(3);
  assert.equal(H(s).quality.thermalStep,0);
});
await check("R17 clean hardware ramp, immediate speech rollback and PLI on the bound encoder",async()=>{
  const s=cameraWithReports(470000);
  let keys=0,active=true;
  const plans=[];
  const hw={isActive:()=>active,requestKeyFrame:()=>keys++,
    applyTargetBudget:(bitrate,framerate,dims)=>plans.push({bitrate,framerate,...dims})};
  s.camera.getSettings=()=>({width:1280,height:720});
  s.c.window.UcrWebCodecs={HardwareVideoPipeline:{forCamera:t=>t===s.camera?hw:null}};
  await s.step(6);
  assert.equal(plans.at(-1).bitrate,100000);
  s.bwe=3100000;
  await s.step(2);
  assert.equal(H(s).quality.target,1);
  await s.step(1);
  assert.equal(H(s).quality.target,4);
  assert.equal(H(s).quality.audioCapBps,96000);
  assert.equal(s.changes.filter(c=>c.kind==="audio").at(-1).maxBitrate,96000);
  assert.equal(H(s).quality.cameraArbiter.mode,"ADAPTIVE_HD");
  const applied=videoChanges(s).at(-1);
  assert.deepEqual({...plans.at(-1)},{width:1280,height:720,
    bitrate:applied.maxBitrate,framerate:applied.maxFramerate});
  s.remoteLoss=0.01;
  await s.step(1);
  assert.equal(H(s).quality.audioCapBps,64000);
  assert.equal(s.changes.filter(c=>c.kind==="audio").at(-1).maxBitrate,64000);
  s.pli++;
  await s.step(2);
  assert.equal(keys,1,"repeated polls cannot request the same key frame");
  active=false;s.pli++;
  await s.step(1);
  assert.equal(keys,1);
});
await check("R17 software ramp takes 2.5 seconds and a video loss revokes 96k",async()=>{
  const s=cameraWithReports(470000);
  await s.step(6);
  s.bwe=3100000;
  await s.step(3);
  assert.equal(H(s).quality.target,1);
  await s.step(1);
  assert.equal(H(s).quality.target,4);
  assert.equal(H(s).quality.audioCapBps,96000);
  s.videoLoss=0.01;
  await s.step(1);
  assert.equal(H(s).quality.audioCapBps,64000);
});
await check("R17 either loss resets both promotion windows and requires ten clean seconds",async()=>{
  for(const metric of ["videoLoss","remoteLoss"]){
    const s=cameraWithReports(470000);
    const hw={isActive:()=>true,applyTargetBudget:async()=>{}};
    s.camera.getSettings=()=>({width:1920,height:1080});
    s.c.window.UcrWebCodecs={HardwareVideoPipeline:{forCamera:t=>t===s.camera?hw:null}};
    await s.step(6);
    s.bwe=3100000;
    await s.step(2);
    // Force a second loss after several seconds of recovery. No part of
    // the first clean window may count toward the second one.
    for(let i=0;i<2;i++){
      s[metric]=0.01;
      await s.step(1);
      assert.equal(H(s).quality.target,1,metric);
      s[metric]=0;
      if(metric==="remoteLoss"){
        await s.step(2);
        assert.ok(H(s).audio.ewmaRemoteSpeechLoss>0,"raw zero still has a positive EWMA");
      }
      await s.step(1);
      assert.equal(H(s).audio.ewmaRemoteSpeechLoss,0);
      const normalizedAt=s.now;
      await s.step(i?9:7);
      assert.equal(H(s).quality.target,1,"no banked or accelerated window after "+metric);
      if(i){
        await s.step(1);
        assert.equal(s.now-normalizedAt,10000);
        assert.equal(H(s).quality.target,4,metric+" permits promotion at ten seconds");
      }
    }
  }
});
await check("R17 high RTT retains ten-second promotion and missing BWE releases optional voice",async()=>{
  const s=cameraWithReports(470000);
  await s.step(6);
  s.rtt=0.081;s.bwe=3100000;
  await s.step(10);
  assert.equal(H(s).quality.target,1);
  await s.step(1);
  assert.equal(H(s).quality.target,4);
  assert.equal(H(s).quality.audioCapBps,96000);
  s.bwe=undefined;
  await s.step(1);
  assert.equal(H(s).quality.target,4);
  assert.equal(H(s).quality.audioCapBps,64000);
});
await check("R14 recover a measured low-rate picture, protect speech and graduate to HD",async()=>{
  const st=senderWithFeedback();await st.step(12);
  assert.equal(H(st).quality.audioCapBps,10000);
  st.bwe=78000;await st.step(7);
  assert.equal(H(st).quality.probes,0);
  await st.step(3);
  assert.equal(H(st).quality.videoProbe,true);
  assert.equal(videoChanges(st).at(-1).maxFramerate,2);
  assert.equal(videoChanges(st).at(-1).maxBitrate,16000);
  await st.step(30);
  const h=H(st);
  assert.equal(h.quality.probes,1);
  assert.equal(h.quality.thumbnail,true);
  assert.equal(h.quality.videoProbe,false);
  assert.equal(h.quality.audioCapBps,16000);
  assert.ok(st.e2ee.sealedVideo>40);
  st.bwe=2500000;await st.step(2);
  assert.equal(h.quality.thumbnail,false);
  assert.equal(h.quality.target,1);
  await st.step(12);
  assert.equal(h.quality.target,4);
  assert.equal(videoChanges(st).at(-1).maxFramerate,30);
});
await check("R14 require current receiver evidence and local encrypted frames",async()=>{
  for(const opt of [{noFeedback:true},{noVideo:true},{videoTimestamp:100000}]){
    const st=Object.assign(senderWithFeedback(),opt);await st.step(12);
    st.bwe=78000;await st.step(52);
    assert.equal(H(st).quality.probeFailures,1);
    assert.equal(H(st).quality.probes,1);
    assert.equal(videoChanges(st).at(-1).active,false);
  }
});
await check("R14 release a running thumbnail on first loss, camera stop or packet rate rise",async()=>{
  for(const change of [s=>s.remoteLoss=.01,s=>s.videoLoss=.03,s=>s.bwe=56000,
    s=>s.camera.enabled=false,s=>s.fixedPackets=true,s=>s.pair="in-progress"]){
    const st=senderWithFeedback();await st.step(12);
    st.bwe=78000;await st.step(11);
    assert.equal(H(st).quality.videoProbe,true);
    await st.step(1,change);
    assert.equal(videoChanges(st).at(-1).active,false);
    assert.equal(H(st).quality.audioCapBps,16000);
  }
});
await check("R14 no small probe with stale reports, disabled camera or excess wire cost",async()=>{
  for(const change of [s=>s.reportTimestamp=1,s=>s.camera.enabled=false,s=>s.overhead=250,
    s=>s.fixedPackets=true,s=>s.remoteLoss=.01,s=>s.c.peer.iceConnectionState="disconnected"]){
    const st=senderWithFeedback();await st.step(12);change(st);
    st.bwe=78000;await st.step(48);
    assert.equal(H(st).quality.probes,0);
  }
});
await check("R14 use stable spare bandwidth between tiers, release on CPU or loss",async()=>{
  for(const [bwe,cap,fps] of [[324000,144000,12],[700000,450000,20],
                            [1587000,1050000,30],[5000000,2200000,30]]){
    const st=senderWithFeedback(bwe);
    await st.step(8);assert.ok(videoChanges(st).at(-1).maxBitrate<cap);
    await st.step(12);
    const v=videoChanges(st).at(-1);
    // r12: between tiers the detail cap follows the measured budget (never
    // below the fixed detail cap, never above the next tier's floor).
    const next={144000:[300000,15],450000:[700000,24],1050000:[1500000,30]}[cap];
    const isDetail=x=>next?x.maxBitrate>=cap&&x.maxBitrate<=next[0]&&[fps,next[1]].includes(x.maxFramerate):
      x.maxBitrate===cap&&x.maxFramerate===fps;
    assert.ok(isDetail(v),"stable link "+bwe+" "+JSON.stringify(v));
    assert.ok(v.maxBitrate+H(st).voice.wireKbps*1000<=bwe*.85+8000);
    await st.step(1,s=>s.cpuLimited=true);
    assert.ok(videoChanges(st).at(-1).maxBitrate<cap);
    st.cpuLimited=false;
    await st.step(12);
    if(cap>144000)await st.step(10); // earn the tier again before its optional detail
    assert.ok(isDetail(videoChanges(st).at(-1)),String(bwe));
    await st.step(1,s=>s.remoteLoss=.01);
    assert.ok(videoChanges(st).at(-1).maxBitrate<cap);
    assert.equal(H(st).quality.extraDetail,false);
  }
  const st=senderWithFeedback(324000);
  await st.step(15);
  assert.equal(H(st).quality.extraDetail,true);
  st.bwe=null;await st.step(1);
  assert.equal(videoChanges(st).at(-1).maxBitrate,100000);
  st.bwe=324000;st.noFeedback=true;await st.step(30);
  assert.equal(videoChanges(st).at(-1).maxBitrate,100000);
});
await check("R12 a clean estimate between tiers is used, not locked at the fixed detail cap (field dumps 2026-12-17)",async()=>{
  // PC: 12 min at tier 1 (100-144k) with a clean 400-500k estimate.
  const st=senderWithFeedback(467000);
  await st.step(25);
  const v=videoChanges(st).at(-1);
  assert.ok(v.maxBitrate>144000&&v.maxBitrate<=300000,JSON.stringify(v));
  assert.ok(v.maxBitrate+H(st).voice.wireKbps*1000<=467000*.85+8000);
  await st.step(1,s=>s.remoteLoss=.02);
  assert.ok(videoChanges(st).at(-1).maxBitrate<=144000);
});
await check("R12 detail allocation falls immediately with a still-clean lower estimate",async()=>{
  const st=senderWithFeedback(467000);
  for(let i=0;i<30&&!H(st)?.quality.extraDetail;i++)await st.step(1);
  assert.equal(H(st).quality.extraDetail,true);
  const old=videoChanges(st).at(-1).maxBitrate;
  assert.ok(old>144000);
  // Drop the bandwidth without a packet loss or a change of quality tier.
  await st.step(1,s=>s.bwe=350000);
  const reduced=videoChanges(st).at(-1).maxBitrate;
  assert.ok(reduced<old,JSON.stringify({old,reduced}));
  assert.ok(reduced+H(st).voice.wireKbps*1000<=350000*.85+8000);
});
await check("R13 a one-tick evidence gap keeps the detail cap; adverse evidence still ends it",async()=>{
  // r12 run after-rc3: cap 224k -> 100k for 18 s at a clean 482k estimate.
  const st=senderWithFeedback(467000);
  await st.step(25);
  const before=videoChanges(st).at(-1).maxBitrate;
  assert.ok(before>144000,String(before));
  const n=videoChanges(st).length;
  await st.step(1,s=>s.pair="in-progress");
  st.pair="succeeded";st.noFeedback=true;await st.step(2);st.noFeedback=false;
  await st.step(3);
  assert.ok(videoChanges(st).slice(n).every(v=>v.maxBitrate>144000),JSON.stringify(videoChanges(st).slice(n)));
  assert.equal(H(st).quality.detailDrops||0,0);
  await st.step(1,s=>s.remoteLoss=.02);
  assert.ok(videoChanges(st).at(-1).maxBitrate<=144000);
  assert.ok(H(st).quality.detailDrops>=1);
});
await check("R13 bounded low-tier probe: audio first, aborts on loss, backs off",async()=>{
  // r12 run after-ns: 214k estimate flat for 90 s at the 100k cap.
  const st=senderWithFeedback(224000);
  await st.step(45);
  const h=H(st);
  assert.equal(h.quality.target,1);
  assert.ok(h.quality.upProbes>=1,JSON.stringify({q:h.quality,fp:h.audio.freshPlayout,ne:h.neteq?.last,v:h.voice}));
  const audioCap=h.quality.audioCapBps;
  const probed=videoChanges(st).filter(v=>v.maxBitrate>100000&&v.maxBitrate<=152000);
  assert.ok(probed.length>=1,JSON.stringify(videoChanges(st).slice(-4)));
  // Start a probe, then report loss: the cap returns on the same tick.
  for(let i=0;i<330&&!h.quality.upProbeCapBps;i++)await st.step(1);
  assert.ok(h.quality.upProbeCapBps,"next probe starts");
  await st.step(1,s=>s.remoteLoss=.02);
  assert.equal(videoChanges(st).at(-1).maxBitrate,72000);
  assert.ok(h.quality.upProbeAborts>=1);
  assert.equal(h.quality.audioCapBps,audioCap);
  const probes=h.quality.upProbes;
  await st.step(30);
  assert.equal(h.quality.upProbes,probes,"back-off after an abort");
});
await check("R13 missing evidence cannot raise detail, and a failed path drops it",async()=>{
  const st=senderWithFeedback(467000);await st.step(25);
  const old=videoChanges(st).at(-1).maxBitrate;
  assert.ok(old>144000);
  await st.step(1,s=>{s.pair="in-progress";s.bwe=520000;});
  assert.ok(videoChanges(st).at(-1).maxBitrate<=old,"missing evidence cannot increase detail");
  await st.step(1,s=>s.pair="failed");
  assert.ok(videoChanges(st).at(-1).maxBitrate<=144000,"failed path must release detail");
});
await check("R13 low-tier probe aborts on a missing receiver report or a failed path",async()=>{
  for(const lose of [s=>s.noFeedback=true,s=>s.pair="failed",s=>s.c.peer.iceConnectionState="disconnected"]){
    const st=senderWithFeedback(214000);
    for(let i=0;i<60&&!H(st).quality.upProbeCapBps;i++)await st.step(1);
    assert.ok(H(st).quality.upProbeCapBps,"probe starts");
    await st.step(1,lose);
    assert.equal(H(st).quality.upProbeCapBps,0);
    assert.ok(videoChanges(st).at(-1).maxBitrate<=100000);
  }
});
await check("R13 active low-tier probe releases immediately when voice wire reserve grows",async()=>{
  const st=senderWithFeedback(214000);
  // Start with a carried 40 ms offer, independent of the current tier.
  st.remote.sdp=st.c.ucrVoicePtimeSdp(st.remote.sdp,40);
  for(let i=0;i<60&&!H(st).quality.upProbeCapBps;i++)await st.step(1);
  const h=H(st),before=videoChanges(st).at(-1).maxBitrate;
  assert.ok(h.quality.upProbeCapBps&&before>100000,"probe starts");
  const wire=h.voice.measuredWireBps;
  // Actual audio cadence changes from 40 ms to 20 ms while probing.
  await st.step(1,s=>s.fixedPackets=true);
  assert.ok(h.voice.measuredWireBps>wire,"voice reserve grows");
  assert.equal(h.quality.upProbeCapBps,0,"optional video cannot retain the old allocation");
  assert.ok(videoChanges(st).at(-1).maxBitrate<before);
  assert.equal(h.quality.upProbeAbortReason,"voice-reserve");
});
await check("R13 active low-tier probe releases when the live residual cap shrinks",async()=>{
  const st=senderWithFeedback(224000);
  for(let i=0;i<60&&!H(st).quality.upProbeCapBps;i++)await st.step(1);
  const h=H(st),before=videoChanges(st).at(-1).maxBitrate;
  assert.ok(h.quality.upProbeCapBps&&before>100000);
  // Less than the independent 10% BWE abort threshold, but the live
  // residual falls below the old tier floor.
  await st.step(1,s=>s.bwe=208000);
  assert.equal(h.quality.upProbeCapBps,0);
  assert.ok(videoChanges(st).at(-1).maxBitrate<before);
});
await check("R13 detail grace expires six seconds after last evidence",async()=>{
  const st=senderWithFeedback(467000);await st.step(25);
  assert.ok(H(st).quality.extraDetail);
  await st.step(5,s=>s.noFeedback=true);
  assert.ok(H(st).quality.extraDetail,"short report gap holds allocation");
  await st.step(1);
  assert.equal(H(st).quality.extraDetail,false);
  assert.ok(videoChanges(st).at(-1).maxBitrate<=144000);
});
await check("R13 bounded probe tolerates sparse but current RTCP evidence",async()=>{
  const st=senderWithFeedback(214000);
  await st.step(45,(s,i)=>{
    if(i%3===0){s.reportTimestamp=s.now;s.videoTimestamp=s.now;}
  });
  assert.ok(H(st).quality.upProbes>=1,"fresh reports need not arrive every stats tick");
});
await check("R13 TURN diagnostics omit host and credentials",async()=>{
  const c={};
  vm.runInNewContext(section("function ucrIceUrlKind(url){","function ucrResetIceGather(")+"\nthis.f=ucrIceUrlKind;",c);
  assert.equal(c.f("turn:private.example:443?transport=udp"),"turn/udp/443");
  assert.equal(c.f("turns:[2001:db8::1]:443?transport=tcp"),"turns/tcp/443");
  assert.equal(c.f("turn:private.example"),"turn/udp/3478");
  assert.equal(c.f("https://private.example"),null);
});
await check("R14 synthetic silence cannot refresh output or hide an eight-second outage",async()=>{
  const st=harness(),raw=st.c.peer.getStats;
  const totals=st.c.window.__ucrRecoveryTotals={};
  let emitted=0,silent=0,plays=0;
  const sink=st.c.ucrNativeRtpAudio={srcObject:{},paused:true,muted:true,currentTime:5,volume:1};
  st.c.ucrPlayRemoteAudio=gesture=>{assert.equal(gesture,false);plays++;};
  st.c.peer.getStats=async()=>{
    const rows=await raw(),audio=rows.get("ia");
    if(st.stalled){silent+=48000;st.samples+=48000;audio.totalSamplesReceived=st.samples;}
    else emitted+=48000;
    Object.assign(audio,{silentConcealedSamples:silent,concealedSamples:silent,
      jitterBufferEmittedCount:emitted,jitterBufferDelay:emitted*.18});
    return rows;
  };
  await st.step(12);
  const h=H(st),before=structuredClone(h.audio.playout);
  assert.equal(h.audio.freshPlayout,true);assert.equal(plays,0);
  st.stalled=true;sink.muted=false;await st.step(8);
  assert.equal(h.audio.freshPlayout,false);
  assert.equal(h.audio.playout.lastPlayoutAt,before.lastPlayoutAt);
  assert.equal(h.audio.playout.emittedSamples,before.emittedSamples);
  assert.equal(h.audio.playout.authenticatedFrames,before.authenticatedFrames);
  assert.equal(h.neteq.last.concealedTotalPct,100);
  assert.equal(h.neteq.last.silentConcealedPct,100);
  assert.equal(h.neteq.last.jbMs,null);
  assert.equal(h.audio.gapMs,8000);assert.equal(plays,0);
  st.stalled=false;await st.step(4);
  assert.equal(h.audio.freshPlayout,true);assert.equal(plays,1);
  assert.equal(h.audio.gapMs,0);assert.equal(totals.maxAudioPlayoutGapMs,8000);
});

await check("R14 repeated ICE pair changes cannot hide a continuous audio outage",async()=>{
  const st=harness(),raw=st.c.peer.getStats;
  let route="wifi";
  st.c.window.__ucrRecoveryTotals={};
  st.c.peer.getStats=async()=>{
    const m=await raw();m.get("t").selectedCandidatePairId=route;
    m.set(route,m.get("p"));m.get("ia").jitterBufferEmittedCount=st.samples;
    return m;
  };
  await st.step(8);
  const rotate=s=>{route=route==="wifi"?"cellular":"wifi";};
  await st.step(6,rotate);
  assert.equal(st.requests,0,"a switch alone does not need repair");
  assert.equal(H(st).audio.freshPlayout,true,"same peer is still playing");
  st.pair="in-progress";st.stalled=true;
  const start=st.now;
  await st.step(8,rotate);
  assert.equal(st.requests,1);
  assert.ok(st.requestAt[0]-start<=4000);
  assert.equal(H(st).audio.freshPlayout,false);
  assert.equal(H(st).audio.gapMs,8000);
  st.stalled=false;st.pair="succeeded";
  await st.step(4);
  assert.equal(H(st).audio.gapMs,0);
  assert.equal(st.c.window.__ucrRecoveryTotals.maxAudioPlayoutGapMs,8000);
});

function audioQueue(st){
  const raw=st.c.peer.getStats;
  let delay=0;
  st.c.peer.getStats=async()=>{
    const rows=await raw();
    delay+=48*(st.bufferMs??40);
    Object.assign(rows.get("ia"),{jitterBufferEmittedCount:st.samples,jitterBufferDelay:delay});
    return rows;
  };
  return st;
}
await check("R15: a wide path permits a bounded base picture with steady speech and sub-severe loss",async()=>{
  for(const mode of ["healthy","expired-proof","missing-receipt","stale-rr","severe","queue","concealment","narrow","no-intent","screen","non-direct"]){
    const s=audioQueue(senderWithFeedback(mode==="narrow"?180000:3806769));
    s.c.ucrRtpReceipt=()=>mode==="missing-receipt"?null:{flowing:3,delta:48,windows:0,at:s.now};
    if(mode==="no-intent")s.c.ucrNativeCameraIntent=()=>false;
    if(mode==="non-direct")s.c.claims={call_id:"group-fixture"};
    if(mode==="screen"){
      const get=s.c.peer.getSenders;
      const screen={__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"},
        getParameters:()=>({encodings:[{}]}),setParameters:async()=>{}};
      s.c.peer.getSenders=()=>[...get(),screen];
    }
    if(mode==="queue")s.bufferMs=330;
    s.remoteLost=0;
    await s.step(2,st=>{st.remoteLoss=.032;st.remoteLost+=2;});
    const h=H(s);
    assert.equal(h.quality.target,0,mode+": no admission on first adverse reports");
    const speech=h.quality.audioCapBps;
    if(mode==="stale-rr")s.reportTimestamp=s.now;
    await s.step(8,st=>{
      st.remoteLoss=mode==="severe"?.07:.032;st.remoteLost+=2;
      if(mode==="concealment")st.concealed+=3000;
    });
    if(mode==="healthy"||mode==="expired-proof"){
      assert.equal(h.quality.target,1,"healthy measured speech should not leave a wide path audio-only forever");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,speech);
      assert.equal(h.quality.videoProbe,false);
      if(mode==="expired-proof"){
        s.reportTimestamp=s.now;
        await s.step(3);
        assert.equal(h.quality.target,0,"stale feedback cannot sustain the transitional picture");
      }else{
        await s.step(2,st=>{st.remoteLoss=.08;st.remoteLost+=4;});
        assert.equal(h.quality.target,0,"fresh severe loss must retire the transitional picture");
      }
    }else{
      assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R16 verified route can readmit only a bounded picture after a historic severe report",async()=>{
  for(const mode of ["moderate","no-repair","wrong-route","new-severe","cached","echo","no-receipt","queue","concealment","narrow","camera-off"]){
    const s=audioQueue(senderWithFeedback(352010)),pc=s.c.peer;
    s.remoteLost=0;
    s.c.ucrRtpReceipt=()=>({flowing:mode==="no-receipt"?0:12,delta:48,windows:0,at:s.now});
    await s.step(8);
    await s.step(2,st=>{st.remoteLoss=.65;st.remoteLost+=33;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,0,mode+": severe loss stops the picture");
    if(mode!=="no-repair")pc.__ucrRecoveredPath={at:s.now,pairId:mode==="wrong-route"?"retired":"p",kind:"handover"};
    if(mode==="narrow")s.bwe=120000;
    if(mode==="queue")s.bufferMs=400;
    if(mode==="camera-off")s.camera.enabled=false;
    await s.step(4,(st,i)=>{
      st.remoteLoss=mode==="new-severe"&&i===3?.07:.02734375;
      if(mode!=="echo"||i===0)st.remoteLost+=2;
      if(mode==="cached")st.reportTimestamp??=st.now;
      if(mode==="concealment")st.concealed+=5000;
      if(i<3)assert.equal(h.quality.target,0,mode+": no admission before sustained current proof");
    });
    const admitted=mode==="moderate";
    assert.equal(h.quality.target,admitted?1:0,mode);
    if(admitted){
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.audio.outboundLossLevel,4,"historic loss still guards promotion");
      assert.equal(h.quality.videoProbe,false);
      await s.step(1,st=>{st.remoteLoss=.06;st.remoteLost+=4;});
      assert.equal(h.quality.target,0,"fresh severe speech loss stops video immediately");
    }
  }
});

await check("R15 video repair cap cannot blank an already admitted floor picture on a proven speech route",async()=>{
  for(const mode of ["floor","no-progress","new-video-loss","new-speech-loss"]){
    const s=audioQueue(senderWithFeedback(352010)),pc=s.c.peer;
    s.remoteLost=0;
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:48,windows:0,at:s.now});
    let pli=0;
    const raw=pc.getStats;
    pc.getStats=async()=>{const m=await raw();const v=m.get("ov");v.id="camera";v.pliCount=pli;return m;};
    await s.step(8);
    await s.step(2,st=>{st.remoteLoss=.65;st.remoteLost+=33;});
    const h=H(s),voice=h.quality.audioCapBps;
    pc.__ucrRecoveredPath={at:s.now,pairId:"p",kind:"handover"};
    await s.step(4,st=>{st.remoteLoss=.02734375;st.remoteLost+=2;});
    assert.equal(h.quality.target,1,mode+": verified base admitted");
    assert.equal(h.quality.videoCapBps,24000);
    await s.step(3,(st,i)=>{
      pli++;st.remoteLost+=2;
      if(i===2&&mode==="no-progress")st.noVideo=true;
      if(i===2&&mode==="new-video-loss")st.videoLoss=.10;
      if(i===2&&mode==="new-speech-loss")st.remoteLoss=.08;
    });
    assert.ok(h.video.lossCap<4,mode+": distinct repair requests impose a video tier ceiling");
    assert.equal(h.quality.videoCapBps,mode==="floor"?24000:0,mode);
    if(mode==="floor"){
      assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.quality.videoProbe,false);
      assert.ok(h.audio.outboundLossPressure);
      await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost+=4;});
      assert.equal(h.quality.videoCapBps,0,"severe new speech loss still has priority");
    }
  }
});

await check("R15 primed first picture stays bounded until actual speech and camera proof",async()=>{
  for(const mode of ["healthy","cached-video","missing-video","missing-speech","severe-speech","no-intent"]){
    const s=audioQueue(senderWithFeedback(286266));
    if(mode==="no-intent")s.c.ucrNativeCameraIntent=()=>false;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    if(mode==="no-intent"){assert.equal(videoChanges(s).at(-1).active,false);continue;}
    await s.step(2,st=>{
      if(mode==="cached-video")st.videoTimestamp=101000;
      if(mode==="missing-video")st.noFeedback=true;
      if(mode==="missing-speech")st.reportTimestamp=101000;
      if(mode==="severe-speech")st.remoteLoss=.0546875;
    });
    const h=H(s);
    if(mode==="severe-speech"){
      assert.equal(h.quality.target,0,"actual severe speech loss still has priority");
      continue;
    }
    assert.equal(h.quality.videoCapBps,24000,mode+": large estimate is not admission proof");
    const voice=h.quality.audioCapBps;
    await s.step(10);
    if(mode==="healthy"){
      assert.equal(h.quality.videoCapBps,100000,"current independent A/V evidence admits the normal base tier");
      assert.equal(videoChanges(s).at(-1).maxBitrate,100000);
      assert.equal(videoChanges(s).at(-1).active,true);
      assert.equal(h.quality.audioCapBps,voice);
    }else{
      assert.equal(h.quality.videoCapBps,24000,mode+": elapsed wall time is not proof");
      assert.equal(videoChanges(s).at(-1).maxBitrate,24000);
      assert.equal(videoChanges(s).at(-1).active,true);
      s.videoTimestamp=undefined;s.noFeedback=false;s.reportTimestamp=undefined;
      await s.step(5);
      assert.equal(videoChanges(s).at(-1).maxBitrate,100000,mode+": resumed independent receipts allow normal video");
      assert.equal(h.quality.audioCapBps,voice);
    }
  }
});


await check("R15 independent staggered camera receipts admit normal picture only with distinct actual frames",async()=>{
  for(const mode of ["staggered","one-frame","stale-rr","lost-feedback","speech-damage"]){
    const s=audioQueue(senderWithFeedback(286266));
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.noVideo=true;st.noFeedback=true;});
    for(let i=0;i<10;i++){
      await s.step(1,st=>{
        // Fresh feedback arrives between encoder samples (two independent
        // reports, each backed by a separately encoded and sealed frame).
        st.noVideo=i%2===1||(mode==="one-frame"&&i>0);
        st.noFeedback=mode==="lost-feedback";
        st.videoTimestamp=mode==="stale-rr"?102000:i%2===0?st.now-1000:st.now;
        if(mode==="speech-damage")st.concealed+=7000;
      });
    }
    const h=H(s);
    assert.equal(h.quality.videoCapBps,mode==="staggered"?100000:24000,mode);
    assert.equal(h.quality.videoProbe,false);
  }
});

await check("R15: a wide estimate does not start HD before verified speech",async()=>{
  for(const mode of ["clean","concealed","echo","group"]){
    const s=audioQueue(senderWithFeedback(3795733));
    if(mode==="group")s.c.claims={call_id:"group-fixture"};
    await s.step(2,st=>{
      if(mode==="concealed")st.concealed+=7000;
      if(mode==="echo")st.reportTimestamp=102000;
    });
    const h=H(s), voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,4,mode+": existing audio and bandwidth tier");
    assert.equal(voice,64000,mode+": startup camera cap does not reduce Opus allocation");
    assert.equal(h.quality.videoCapBps,mode==="group"?1500000:100000,mode);
    await s.step(3,st=>{if(mode==="concealed")st.concealed+=7000;});
    if(mode==="concealed"||mode==="echo"){
      assert.equal(h.quality.videoCapBps,100000,mode+": not a fresh clean voice window");
    }else{
      assert.equal(h.quality.videoCapBps,1500000,mode+": verified playout admits full quality");
    }
  }
});

await check("R15: a live HD camera returns at base quality on a new path and climbs only on fresh proof",async()=>{
  for(const mode of ["fresh","cached","concealed","second-switch"]){
    const s=audioQueue(senderWithFeedback(3795733));
    let route="wifi";
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{
      const rows=await raw();rows.get("t").selectedCandidatePairId=route;
      rows.set(route,rows.get("p"));return rows;
    };
    await s.step(9);
    const voice=H(s).quality.audioCapBps;
    assert.equal(videoChanges(s).at(-1).maxBitrate,1500000);
    route="mobile";
    if(mode==="cached"){s.reportTimestamp=s.now;s.videoTimestamp=s.now;}
    if(mode==="concealed")s.concealed+=7000;
    await s.step(1);
    assert.equal(videoChanges(s).at(-1).maxBitrate,100000,mode+": old HD cannot transfer to a new pair");
    assert.equal(videoChanges(s).at(-1).active,true);
    await s.step(3,st=>{if(mode==="concealed")st.concealed+=7000;});
    assert.equal(videoChanges(s).at(-1).maxBitrate,100000,"three ticks are not three stable seconds yet");
    await s.step(1,st=>{if(mode==="concealed")st.concealed+=7000;});
    if(mode==="fresh"||mode==="second-switch"){
      assert.equal(videoChanges(s).at(-1).maxBitrate,300000,"first increase is one tier, not HD");
      if(mode==="second-switch"){
        route="wifi";
        await s.step(1);
        assert.equal(videoChanges(s).at(-1).maxBitrate,100000,"second route starts over");
      }else{
        await s.step(3);
        assert.equal(videoChanges(s).at(-1).maxBitrate,700000);
        await s.step(3);
        assert.equal(videoChanges(s).at(-1).maxBitrate,1500000);
      }
    }else{
      await s.step(8,st=>{if(mode==="concealed")st.concealed+=7000;});
      assert.equal(videoChanges(s).at(-1).maxBitrate,100000,mode+": elapsed wall time alone is not proof");
    }
    assert.equal(H(s).quality.audioCapBps,voice,"camera ramp must not lower the audio allocation");
    assert.equal(s.requests,0,"picture quality does not start another negotiation");
  }
});

await check("R15 keep an already flowing startup camera only while speech remains protected",async()=>{
  for(const mode of ["moderate","expired","bandwidth-drop","video-loss","severe","concealment","no-video","no-feedback","no-intent","narrow"]){
    const s=audioQueue(senderWithFeedback(mode==="narrow"?180000:3795733));
    s.cameraInitiallyFlowing=mode!=="no-video";
    s.noFeedback=mode==="no-feedback";
    if(mode==="no-intent")s.c.ucrNativeCameraIntent=()=>false;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now});
    await s.step(2,(st,i)=>{
      st.bwe=i?(mode==="narrow"?180000:3795733):NaN;
      st.remoteLoss=mode==="severe"?.051:.035;
      st.videoLoss=mode==="video-loss"?.08:.031;
      if(mode==="concealment")st.concealed+=7000;
    });
    const h=H(s);
    if(!["moderate","expired","bandwidth-drop"].includes(mode)){
      assert.equal(h.quality.target,0,mode);
      continue;
    }
    assert.equal(h.quality.target,1,"do not switch a proven startup camera off on a wide voice-safe path");
    assert.equal(h.quality.videoCapBps,24000);
    assert.equal(h.quality.videoProbe,false);
    const voice=h.quality.audioCapBps;
    await s.step(1,st=>{st.remoteLoss=.034;});
    assert.equal(h.quality.target,1,"retain the same base picture while evidence stays current");
    assert.equal(h.quality.audioCapBps,voice);
    if(mode==="expired"){
      await s.step(6);
      assert.equal(h.quality.target,0,"startup allowance cannot renew without ordinary receiver proof");
    }else if(mode==="bandwidth-drop"){
      await s.step(1,st=>{st.bwe=180000;});
      assert.equal(h.quality.target,0,"an older wide estimate cannot sustain video");
    }else{
      await s.step(1,st=>{st.remoteLoss=.08;});
      assert.equal(h.quality.target,0,"fresh severe speech loss takes priority immediately");
    }
  }
});

await check("R15 a proven throttled camera can take the low-picture budget on direct startup",async()=>{
  for(const mode of ["moderate","unprimed","failed-prime","replacement","speech-loss","video-loss","concealment"]){
    const s=audioQueue(senderWithFeedback(286266));
    s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now});
    const sender=s.c.peer.getSenders()[1],setParams=sender.setParameters;
    if(mode==="failed-prime")sender.setParameters=async()=>{throw new Error("setParameters rejected");};
    if(mode!=="unprimed")await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    sender.setParameters=setParams;
    if(mode==="replacement")sender.track={...sender.track};
    await s.step(2,(st,i)=>{
      st.bwe=i?286266:NaN;
      st.remoteLoss=mode==="speech-loss"?.0547:.0390625;
      st.videoLoss=mode==="video-loss"?.015:0;
      if(mode==="concealment")st.concealed+=7000;
    });
    const h=H(s);
    if(mode==="concealment"){
      // First NetEq window after playout starts may hold the already encoding
      // startup camera. The next window that still conceals >=10% drops it.
      assert.equal(h.quality.target,1,"first startup concealment window holds");
      await s.step(1,st=>{st.concealed+=7000;});
      assert.equal(H(s).quality.target,0,"second startup concealment window drops");
      continue;
    }
    if(mode!=="moderate"){assert.equal(h.quality.target,0,mode);continue;}
    assert.equal(h.quality.target,1,"retain the already moving, primed picture instead of turning it off");
    assert.equal(h.quality.videoCapBps,24000);
    assert.equal(h.quality.videoProbe,false);
    assert.equal(h.quality.audioCapBps,40000);
    await s.step(1,st=>{st.remoteLoss=.0547;});
    assert.equal(h.quality.target,0,"fresh severe speech loss must stop the picture");
    assert.equal(h.quality.audioCapBps,40000);
  }
});

await check("R15 one video-only loss report does not blank an already admitted startup picture",async()=>{
  for(const mode of ["clean-followup","second-report","cached-expiry","no-receipt","speech-loss","video-loss","concealment"]){
    const s=audioQueue(senderWithFeedback(4012000));
    s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:mode==="no-receipt"?0:1,delta:48,at:s.now});
    await s.step(2,(st,i)=>{st.bwe=i?4012000:NaN;st.remoteLoss=.03515625;st.videoLoss=.02734375;});
    const h=H(s),speech=h.quality.audioCapBps;
    assert.equal(h.quality.videoCapBps,24000,mode+": already admitted");
    await s.step(1,st=>{
      st.remoteLoss=mode==="speech-loss"?.05078125:.0234375;
      st.videoLoss=mode==="video-loss"?.0546875:.046875;
      if(mode==="concealment")st.concealed+=7000;
    });
    const holds=["clean-followup","second-report","cached-expiry"].includes(mode);
    assert.equal(h.quality.videoCapBps,holds?24000:0,mode);
    if(!holds)continue;
    assert.equal(h.quality.audioCapBps,speech,mode);
    if(mode==="clean-followup"){
      await s.step(1,st=>{st.videoLoss=.025;});
      assert.equal(h.quality.videoCapBps,24000,mode);
    }else{
      if(mode==="cached-expiry")s.videoTimestamp=s.now;
      await s.step(mode==="cached-expiry"?2:1);
      assert.equal(h.quality.videoCapBps,0,mode);
    }
  }
});

await check("R16 a clean full-size picture can shrink directly into a 25k residual",async()=>{
  for(const mode of ["live","small","loss","cpu","no-video","no-feedback","no-consent","overspend"]){
    const s=audioQueue(senderWithFeedback(mode==="small"?330000:2000000));
    s.noVideo=mode==="no-video";s.noFeedback=mode==="no-feedback";
    await s.step(12);
    assert.ok(H(s).quality.target>=1);
    s.bwe=165000;
    if(mode==="no-consent")s.camera.enabled=false;
    if(mode==="cpu")s.cpuLimited=true;
    if(mode==="loss")s.remoteLoss=.05;
    if(mode==="overspend")s.overhead=180;
    await s.step(1);
    // r14: with healthy speech one low estimate is held for one tick only.
    if(mode==="overspend"){assert.equal(H(s).quality.target,4,"one-tick dip hold");await s.step(1);}
    const keep=mode==="live"||mode==="small";
    assert.equal(H(s).quality.target,keep?1:0,mode);
    if(keep){
      assert.equal(H(s).quality.audioCapBps,24000);
      assert.equal(H(s).quality.videoCapBps,24000);
      assert.equal(videoChanges(s).at(-1).active,true);
    }
  }
});
await check("R16 a delayed 740k to 159k contraction on a repaired route lowers both caps together",async()=>{
  for(const mode of ["live","overrun","narrow","incomplete","cpu","no-video","loss","queue","stale","other"]){
    const s=audioQueue(senderWithFeedback(740371)),pc=s.c.peer;
    await s.step(12);
    assert.equal(H(s).quality.target,2);
    // r14: spare capacity at the current picture tier goes to speech first.
    assert.ok(H(s).quality.audioCapBps>=48000,String(H(s).quality.audioCapBps));
    pc.__ucrRecoveredPath={at:s.now-(mode==="stale"?10000:3000),pairId:mode==="other"?"old":"p"};
    if(mode==="no-video")s.noFeedback=true;
    if(mode==="queue"){s.bufferMs=500;await s.step(1);}
    s.bwe=mode==="narrow"?150000:169671;
    if(mode==="cpu")s.cpuLimited=true;
    if(mode==="incomplete")s.stalled=true;
    if(mode==="loss")s.remoteLoss=.05;
    // The sample still includes traffic at the old 48k voice cap.
    const payload=mode==="overrun"?3100:2000;
    s.sealedBytes+=payload;s.plainBytes+=payload;
    await s.step(1);
    // r14: outside the repair window this is an ordinary first low estimate
    // with healthy speech: held for one tick, the second one turns video off.
    if(mode==="stale"){assert.equal(H(s).quality.target,2,"one-tick dip hold");await s.step(1);}
    assert.equal(H(s).quality.target,mode==="live"?1:0,mode);
    if(mode!=="live")continue;
    assert.equal(H(s).quality.videoCapBps,24000);
    assert.equal(H(s).quality.audioCapBps,24000);
    await s.step(1);
    assert.equal(H(s).quality.target,1);
    // Failure to obey the lower rate cannot extend this one-tick allowance.
    s.sealedBytes+=payload;s.plainBytes+=payload;
    await s.step(1);
    assert.equal(H(s).quality.target,0);
  }
});
await check("R16 isolated loss on a flowing 330k video call trims the sender without repeated blackouts",async()=>{
  const st=audioQueue(senderWithFeedback(330000));
  await st.step(12);
  const h=H(st);
  assert.equal(h.quality.target,1);
  const voice=h.quality.audioCapBps;
  for(const loss of [.078125,.1953125,.08984375]){
    await st.step(1,s=>s.remoteLoss=loss);
    assert.equal(h.quality.target,1);
    assert.equal(h.quality.videoCapBps,24000);
    assert.equal(h.quality.audioCapBps,voice);
    await st.step(1,s=>{s.pair="in-progress";s.remoteLoss=0;});
    assert.equal(h.quality.target,1,"one checking tick with clean feedback keeps the low picture");
    await st.step(9,s=>s.pair="succeeded");
    assert.equal(h.quality.videoCapBps,100000);
    assert.ok(videoChanges(st).every(change=>change.active));
  }
  await st.step(2,s=>s.remoteLoss=.08);
  assert.equal(h.quality.target,0,"a second independent bad report still protects speech");
});
await check("R16 sustained checking, stalled playout and cached feedback do not qualify for retention",async()=>{
  for(const mode of ["checking","stalled","cached","muted"]){
    const s=audioQueue(senderWithFeedback(330000));
    await s.step(12);
    await s.step(1,st=>st.remoteLoss=.078125);
    assert.equal(H(s).quality.videoCapBps,24000);
    s.pair="in-progress";s.remoteLoss=0;
    if(mode==="cached")s.reportTimestamp=s.now;
    if(mode==="stalled")s.stalled=true;
    if(mode==="muted")s.camera.muted=true;
    await s.step(mode==="checking"?2:1);
    assert.equal(H(s).quality.target,0,mode);
  }
});
await check("R16 no picture retention on simultaneous damage, insufficient room or stale video evidence",async()=>{
  for(const reason of ["video-loss","severe","low-budget","no-feedback","no-frames"]){
    const st=audioQueue(senderWithFeedback(330000));
    st.noVideo=reason==="no-frames";st.noFeedback=reason==="no-feedback";
    await st.step(10);
    if(reason==="video-loss")st.videoLoss=.08;
    if(reason==="low-budget")st.bwe=84000;
    st.remoteLoss=reason==="severe"?.25:.08;
    await st.step(1);
    assert.equal(H(st).quality.target,0,reason);
  }
});
await check("R16 one mixed report after a verified uplink repair cannot blank a viable picture",async()=>{
  for(const mode of ["live","repeat","cached","stale-path","wrong-pair","pressure","low","cpu","no-consent","handover"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    await s.step(12);
    s.c.ucrIceGather={turnHasUrls:true};
    pc.__ucrRecoveredPath={at:s.now-(mode==="stale-path"?3000:0),pairId:mode==="wrong-pair"?"wrong":"p",kind:mode==="handover"?"handover":"stall"};
    if(mode==="low")s.bwe=83000;
    if(mode==="cpu")s.cpuLimited=true;
    if(mode==="no-consent")s.camera.enabled=false;
    if(mode==="pressure")s.stalled=true;
    s.remoteLoss=.73828125;
    await s.step(1);
    if(!["live","repeat","cached"].includes(mode)){
      assert.equal(H(s).quality.target,0,mode);
      continue;
    }
    assert.equal(H(s).quality.videoCapBps,24000,mode);
    if(mode==="cached")s.reportTimestamp=s.now;
    else if(mode==="live")s.remoteLoss=0;
    await s.step(mode==="repeat"?1:4);
    assert.equal(H(s).quality.target,mode==="live"?1:0,mode);
    if(mode==="live")assert.ok(videoChanges(s).every(change=>change.active));
  }
});
await check("R16 a verified switch can keep a 40 ms sender only with matching encrypted cadence",async()=>{
  for(const mode of ["live","unverified","reset","other-ssrc","other-sender","ambiguous","ignored",
    "delayed","no-seals","no-bytes","slow","narrow","another-loss"]){
    const s=audioQueue(senderWithFeedback(145000)),pc=s.c.peer,raw=pc.getStats;
    s.remote.sdp=s.c.ucrVoicePtimeSdp(s.remote.sdp,40);
    let switching=false;
    pc.getStats=async()=>{
      const m=await raw(),audio=m.get("oa");
      audio.id=switching&&mode==="other-sender"?"replacement":"original";
      audio.ssrc=switching&&mode==="other-ssrc"?889:888;
      if(switching&&mode==="ambiguous")m.set("second",{...audio,id:"second",packetsSent:0,ssrc:889});
      if(switching&&mode==="reset")audio.packetsSent=2;
      return m;
    };
    await s.step(12);
    assert.equal(H(s).voice.budgetPtime,40,mode);
    assert.equal(H(s).quality.target,1,mode);
    switching=true;
    s.c.ucrIceGather={turnHasUrls:true};
    if(mode!=="unverified")pc.__ucrRecoveredPath={at:s.now+700,pairId:"p"};
    if(mode==="ignored")s.fixedPackets=true;
    if(mode==="delayed")s.now+=2000;
    if(mode==="no-seals")s.sealed-=25;
    if(mode==="no-bytes")s.sealedBytes-=25*218;
    if(mode==="slow"){s.aOut-=12;s.sealed-=12;}
    if(mode==="narrow")s.bwe=119000;
    s.remoteLoss=.984;
    await s.step(1);
    const keep=mode==="live"||mode==="another-loss";
    assert.equal(H(s).quality.target,keep?1:0,mode);
    if(!keep)continue;
    assert.equal(H(s).quality.videoCapBps,24000,mode);
    assert.equal(H(s).voice.budgetPtime,40,mode);
    if(mode==="live")s.remoteLoss=0;
    await s.step(1);
    assert.equal(H(s).quality.target,mode==="live"?1:0,mode);
  }
});
await check("camera and screen share one budget across track changes and parameter fallback",async()=>{
  for(const bandwidth of [4000000,2000000]){
    const s=harness({bwe:bandwidth}),read=s.c.peer.getSenders;
    let share=null,screenParams={encodings:[{}]},cameraParams={encodings:[{}]},recorded=null;
    const camera=read().find(x=>x.track===s.camera),baseSet=camera.setParameters;
    let fallback=false;
    camera.getParameters=()=>structuredClone(cameraParams);
    camera.setParameters=async p=>{
      if(fallback&&p.encodings[0].networkPriority)throw Error("priority unsupported");
      await baseSet(p);
      cameraParams=structuredClone(p);
    };
    s.c.ucrRecordRtpSample=(_now,health)=>{recorded={...health.quality};};
    s.c.peer.getSenders=()=>share?[...read(),share]:read();
    await s.step(12);
    assert.equal(videoChanges(s).at(-1).maxBitrate,1500000);
    fallback=true;
    share={__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"},
      getParameters:()=>structuredClone(screenParams),
      setParameters:async p=>{screenParams=structuredClone(p);}};
    await s.step(3);
    const cap=videoChanges(s).at(-1).maxBitrate;
    assert.equal(screenParams.encodings[0].maxBitrate,1200000);
    assert.equal(recorded.videoCapBps,1500000,"the legacy column is the tier cap");
    assert.equal(recorded.appliedCameraCapBps,cap,"camera telemetry must use sender readback");
    assert.equal(recorded.appliedScreenCapBps,1200000);
    if(bandwidth===4000000)assert.equal(cap,750000,"fallback must keep the same effective camera cap");
    else assert.ok(cap+screenParams.encodings[0].maxBitrate<=1553000,"reserve speech before dividing video");
    share=null;
    await s.step(3);
    assert.equal(videoChanges(s).at(-1).maxBitrate,1500000,"detaching the screen restores the camera cap");
    assert.equal(recorded.appliedCameraCapBps,1500000);
    assert.equal(recorded.appliedScreenCapBps,null,"no sender is unknown, not a measured zero");
  }
});

await check("screen preferences survive empty encodings and bounded transient failures",async()=>{
  for(const mode of ["missing","transient","permanent"]){
    const s=harness({bwe:4000000}),read=s.c.peer.getSenders;
    let encodable=mode!=="missing",writes=0,accepted=null;
    const screen={__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"},
      getParameters:()=>({encodings:encodable?[{}]:[]}),
      setParameters:async p=>{
        writes++;
        if(mode==="permanent"||mode==="transient"&&writes<=4)throw Error("temporary rejection");
        accepted=p.encodings[0].maxBitrate;
      }};
    await s.step(12);
    s.c.peer.getSenders=()=>[...read(),screen];
    await s.step(3);
    if(mode==="missing"){assert.equal(writes,0);encodable=true;}
    await s.step(12);
    if(mode==="permanent"){assert.equal(accepted,null);assert.equal(writes,8,"one write plus three retry windows");}
    else assert.equal(accepted,1200000,mode);
  }
});

await check("during ICE verification only sustained voice pressure may pause video",async()=>{
  for(const mode of ["sustained","single","unknown","negotiating"]){
    const s=harness({bwe:4000000});
    await s.step(12);
    assert.ok(videoChanges(s).some(change=>change.active===true));
    const mark=s.changes.length,screenWrites=[],readSenders=s.c.peer.getSenders;
    const screen={__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"},
      getParameters:()=>({encodings:[{active:true,maxBitrate:1200000}]}),
      setParameters:async(params)=>{screenWrites.push(params.encodings[0].active);}};
    s.c.peer.getSenders=()=>[...readSenders(),screen];
    s.c.restarting={ice:true,phase:mode==="negotiating"?"sdp":"verify"};
    s.signaling=mode==="negotiating"?"have-remote-offer":"stable";
    await s.step(4,(st,i)=>st.bwe=mode==="unknown"?null:mode==="single"&&i>0?4000000:30000);
    const changed=s.changes.slice(mark);
    assert.equal(changed.filter(change=>change.kind==="video"&&change.active===false).length,
      mode==="sustained"?1:0,mode);
    assert.ok(changed.every(change=>change.kind==="video"&&change.active===false),
      "never raise a tier or alter the microphone during verification");
    assert.equal(s.micTrack.enabled,true);
    assert.equal(s.camera.enabled,true,"pause encoding, not the user's camera intent");
    assert.deepEqual(screenWrites,mode==="sustained"?[false]:[],mode);
    assert.equal(screen.track.enabled,true);
    assert.equal(s.requests,0,"no parallel recovery");
  }
});

await check("R15 restarted direct camera is bounded during verification without altering speech or reviving video",async()=>{
  for(const mode of ["live","camera-off","screen","group","negotiating","failed-write"]){
    const s=audioQueue(senderWithFeedback(3795733)),pc=s.c.peer;
    if(mode==="group")s.c.claims={call_id:"group-fixture"};
    await s.step(12);
    const voice=H(s).quality.audioCapBps;
    assert.equal(H(s).quality.videoCapBps,1500000);
    const camera=pc.getSenders().find(x=>x.track===s.camera);
    const original=camera.setParameters,read=pc.getSenders;
    let enc={...videoChanges(s).at(-1)};
    delete enc.kind;delete enc.at;
    camera.getParameters=()=>({encodings:[{...enc}]});
    let writes=0;
    camera.setParameters=async p=>{
      writes++;
      if(mode==="failed-write"&&writes===1)throw Error("transient setParameters");
      enc={...p.encodings[0]};await original(p);
    };
    if(mode==="camera-off"){s.camera.enabled=false;enc.active=false;}
    if(mode==="screen")pc.getSenders=()=>[...read(),{__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"}}];
    const mark=s.changes.length;
    const restart={ice:true,phase:mode==="negotiating"?"sdp":"verify"};
    s.c.restarting=restart;
    if(mode==="negotiating")s.signaling="have-remote-offer";
    await s.step(2,st=>{st.bwe=310000;});
    if(mode==="live"||mode==="failed-write"){
      assert.equal(enc.maxBitrate,24000,mode+": no unverified HD burst");
      assert.equal(enc.active,true);
      assert.equal(enc.maxFramerate,5);
      assert.equal(enc.scaleResolutionDownBy,4);
      assert.equal(H(s).quality.videoCapBps,24000,"report the actual encoded cap");
      assert.equal(writes,mode==="failed-write"?2:1,"retry only a failed write");
    }else{
      assert.equal(writes,0,mode+": no camera mutation");
    }
    assert.ok(s.changes.slice(mark).every(c=>c.kind==="video"),"do not change speech during verification");
    assert.equal(H(s).quality.audioCapBps,voice);
    assert.equal(s.micTrack.enabled,true);
    if(mode==="live"||mode==="failed-write"){
      s.c.restarting=false;
      s.reportTimestamp=s.now;s.videoTimestamp=s.now;
      await s.step(2);
      assert.ok(H(s).quality.videoCapBps<=24000,"cached route evidence cannot raise the camera");
    }
  }
});

await check("R16 the loss report can arrive just before ICE verification completes",async()=>{
  for(const mode of ["verified","reduced","wrong-pair","too-late","unconfirmed","another-loss","no-budget"]){
    const s=audioQueue(senderWithFeedback(mode==="reduced"?260000:330000)),pc=s.c.peer;
    await s.step(9);
    s.c.restarting={ice:true};
    s.c.ucrIceGather={turnHasUrls:true};
    pc.__ucrPathStallAt=s.now;
    s.remoteLoss=.67578125;
    await s.step(1);
    assert.equal(H(s).quality.target,1,"do not change the rate during the restart");
    if(mode==="too-late"){
      s.reportTimestamp=s.now;
      await s.step(2);
      s.reportTimestamp=null;
    }
    if(mode!=="unconfirmed")pc.__ucrRecoveredPath={at:s.now+200,pairId:mode==="wrong-pair"?"old":"p"};
    s.c.restarting=false;
    pc.__ucrPathStallAt=0;
    if(mode==="no-budget")s.bwe=165000;
    if(mode!=="another-loss")s.remoteLoss=0;
    await s.step(1);
    const keep=mode==="verified"||mode==="reduced";
    assert.equal(H(s).quality.target,keep?1:0,mode);
    if(keep)assert.equal(H(s).quality.videoCapBps,24000);
  }
});
await check("R15 only verified fresh uplink progress can retain a small picture over a handover-spanning RR",async()=>{
  for(const mode of ["fresh","no-proof","late-proof","old-window","new-rr-only","downlink-ambiguous","wrong-pair","video-loss","queue","concealment","narrow","camera-off","screen","changed-sender","second-loss"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.remoteLost=0;
    const getStats=pc.getStats;
    let senderId="proof-sender";
    pc.getStats=async()=>{const rows=await getStats();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.step(10);
    assert.equal(H(s).quality.target,1,mode);
    const speech=H(s).quality.audioCapBps;
    if(mode==="changed-sender")senderId="replacement";
    pc.__ucrRecoveredPath={at:mode==="new-rr-only"?s.now-300:s.now+200,pairId:mode==="wrong-pair"?"other":"p",kind:"handover"};
    const at=pc.__ucrRecoveredPath.at;
    s.c.ucrRtpReceipt=()=>({
      flowing:0,delta:0,at:s.now,
      fast:mode==="no-proof"?undefined:{since:mode==="old-window"?at-100:s.now-600,at:mode==="late-proof"?s.now-500:s.now,
        windows:2,sent:8,received:8},
    });
    if(mode==="queue")s.bufferMs=500;
    if(mode==="narrow")s.bwe=95000;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="screen"){
      const get=pc.getSenders;
      const share={__ucrScreen:true,track:{kind:"video",enabled:true,readyState:"live"},
        getParameters:()=>({encodings:[{}]}),setParameters:async()=>{}};
      pc.getSenders=()=>[...get(),share];
    }
    await s.step(1,st=>{
      st.remoteLoss=mode==="downlink-ambiguous"?.125:.55;st.remoteLost+=28;
      if(mode==="video-loss")st.videoLoss=.10;
      if(mode==="concealment")st.concealed+=5000;
    });
    const h=H(s),keep=mode==="fresh"||mode==="second-loss";
    if(mode==="downlink-ambiguous"){
      // The preexisting isolated moderate report rule can retain a small
      // picture; the new uplink receipt must NOT classify it as historical.
      assert.equal(h.quality.historicHandoverReceipt,false,mode);
      continue;
    }
    assert.equal(h.quality.target,keep||mode==="narrow"?1:0,mode);
    assert.equal(h.quality.historicHandoverReceipt,keep,mode);
    if(keep){
      assert.equal(h.quality.videoCapBps,24000,mode);
      assert.equal(h.quality.audioCapBps,speech,mode);
      assert.equal(h.audio.outboundLossPressure,true,"speech hold never released by the receipt");
      await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost+=4;});
      assert.equal(h.quality.target,1,"Stage 1h: a following 7% report is below 8% and keeps the base picture while speech and delivery are healthy");
    }
  }
});

await check("R15 a mixed low-fraction RR may retain only a verified existing floor with both current directions clean",async()=>{
  for(const mode of ["qualified","later-downlink","missing-downlink","positive-downlink","old-downlink","stale-downlink","no-uplink","wrong-pair","sender-changed","queue","narrow","no-video","second-report"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.cameraInitiallyFlowing=true;s.remoteLost=0;
    let senderId="proof-sender";
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(10,(st)=>{st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,1,mode+": existing picture");
    const at=s.now+200;
    pc.__ucrRecoveredPath={at,pairId:mode==="wrong-pair"?"old":"p",kind:"handover"};
    let later=false;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now,
      fast:mode==="no-uplink"?null:{since:at,at:s.now,windows:3,sent:37,received:38},
      directional:mode==="missing-downlink"?null:{
        fraction:mode==="positive-downlink"||(later&&mode==="later-downlink")?37:0,
        observedAt:mode==="old-downlink"?at-10:mode==="stale-downlink"?s.now-1800:s.now-150,
        receivedAt:s.now-30
      }
    });
    if(mode==="sender-changed")senderId="replacement";
    if(mode==="queue")s.bufferMs=500;
    if(mode==="narrow")s.bwe=95000;
    if(mode==="no-video")s.noVideo=true;
    await s.step(1,st=>{st.remoteLoss=.14453125;st.remoteLost+=10;});
    const keep=["qualified","later-downlink","second-report"].includes(mode);
    assert.equal(h.quality.historicHandoverReceipt,keep,mode);
    if(keep){
      assert.equal(h.quality.videoCapBps,24000,mode);
      assert.equal(h.quality.audioCapBps,voice,mode+" never changes the speech allocation");
      assert.equal(h.audio.outboundLossPressure,true);
      assert.equal(h.quality.videoProbe,false);
      if(mode==="second-report"){
        await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost+=4;});
        assert.equal(h.quality.target,1,"Stage 1h: a following 7% report is below 8% and keeps the base picture while speech and delivery are healthy");
      }else if(mode==="later-downlink"){
        later=true;s.reportTimestamp=s.now;
        await s.step(1);
        assert.equal(h.quality.historicHandoverReceipt,false,"a current lossy downstream invalidates the historical exception");
      }
    }
  }
});

await check("R15 first clean post-handover RR preserves only a proven running floor picture",async()=>{
  for(const mode of ["exact","no-receipt","stale-receipt","wrong-pair","sender-changed","queue","severe","narrow","no-video"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.cameraInitiallyFlowing=true;s.remoteLost=0;
    let senderId="proof-sender";
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,(st,i)=>{st.bwe=i?330000:NaN;st.remoteLoss=.027;st.remoteLost+=1;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.videoCapBps,24000,mode);
    s.c.restarting={ice:true};
    await s.step(2,st=>{st.remoteLoss=.55;st.remoteLost+=20;});
    pc.__ucrRecoveredPath={at:s.now-200,pairId:mode==="wrong-pair"?"old":"p",kind:"handover"};
    s.c.restarting=false;
    const at=pc.__ucrRecoveredPath.at;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now,
      fast:mode==="no-receipt"?null:{since:at,at:s.now-(mode==="stale-receipt"?1000:0),windows:2,sent:25,received:25}});
    if(mode==="sender-changed")senderId="replacement";
    if(mode==="queue")s.bufferMs=500;
    if(mode==="narrow")s.bwe=95000;
    if(mode==="no-video")s.noVideo=true;
    await s.step(1,st=>{st.remoteLoss=mode==="severe"?.07:0;st.remoteLost+=1;});
    // Fix A: a single-tick BWE dip on healthy speech holds; a 2nd consecutive low-BWE window drops.
    if(mode==="narrow"){
      assert.equal(h.quality.videoCapBps,16000,"single-tick narrow BWE dip holds active base");
      await s.step(1,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    }
    // Stage 1h: a 7% report after handover is below 8%; the base picture follows speechCarriesBase.
    const keep=mode==="exact"||mode==="severe";
    assert.equal(h.quality.videoCapBps,keep?24000:mode==="narrow"?16000:0,mode);
    if(keep){
      assert.equal(h.quality.audioCapBps,voice);
      assert.ok(h.audio.outboundLossPressure);
      if(mode==="exact")assert.equal(h.quality.historicHandoverReceipt,true); // Stage 1h: a 7% report keeps the picture by speechCarriesBase, not by the historic clean receipt
      await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost+=3;});
      assert.equal(h.quality.target,1,"Stage 1h: a following 7% report is below 8% and keeps the base picture while speech and delivery are healthy");
    }
  }
});

await check("R15 complete clean handover proof retains the running floor until the existing speech hold releases",async()=>{
  for(const mode of ["exact","stale-receipt","new-loss","video-loss","no-video","narrow","sender-changed"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.cameraInitiallyFlowing=true;s.remoteLost=0;
    let senderId="proof-sender";
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,(st,i)=>{st.bwe=i?330000:NaN;st.remoteLoss=.027;st.remoteLost+=1;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.videoCapBps,24000,mode);
    s.c.restarting={ice:true};
    await s.step(2,st=>{st.remoteLoss=.55;st.remoteLost+=20;});
    const at=s.now+441;
    pc.__ucrRecoveredPath={at,pairId:"p",kind:"handover"};
    s.c.restarting=false;
    let late=false;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now,
      fast:{since:at,at:s.now-(late&&mode==="stale-receipt"?900:0),windows:3,sent:38,received:38}});
    await s.step(1,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    assert.equal(h.quality.videoCapBps,24000,"first clean "+mode);
    await s.step(1,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    assert.equal(h.quality.videoCapBps,24000,"second clean "+mode);
    late=true;
    if(mode==="sender-changed")senderId="replacement";
    if(mode==="no-video")s.noVideo=true;
    if(mode==="narrow")s.bwe=95000;
    await s.step(1,st=>{
      st.now-=1; // exact CI observation: last adverse report aged 2999 ms
      st.remoteLoss=mode==="new-loss"?.07:0;st.remoteLost+=1;
      if(mode==="video-loss")st.videoLoss=.10;
    });
    if(mode==="narrow"){
      assert.equal(h.quality.videoCapBps,16000,"single-tick narrow BWE dip holds active base");
      await s.step(1,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    }
    // Stage 1h: a 7% report is below 8% and does not release the running base picture.
    const admitted=mode==="exact"||mode==="new-loss"||mode==="video-loss"; // Stage 1h: 10% video loss does not release the base picture
    assert.equal(h.quality.videoCapBps,admitted?24000:mode==="narrow"?16000:0,mode);
    if(admitted){
      assert.ok(h.audio.outboundLossPressure,"do not clear the speech hold early");
      assert.equal(h.quality.audioCapBps,voice);
      await s.step(1,st=>{st.remoteLoss=0;st.remoteLost+=1;});
      if(mode==="exact")assert.equal(h.audio.outboundLossPressure,false,"normal clean speech proof releases its own hold");
      else assert.equal(h.quality.target,1,"Stage 1h: the base picture stays while the speech hold is still recorded");
      assert.ok(h.quality.videoCapBps>0);
    }
  }
});

await check("R16 independent proof can survive one bounded quiet echo after verified repair",async()=>{
  for(const mode of ["interleaved","only-echo","stale-receipt","no-receipt","wrong-sender","severe-echo","local-pressure"]){
    const s=audioQueue(senderWithFeedback(352010)),pc=s.c.peer;
    s.remoteLost=0;
    let senderId="proof-sender";
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.step(8);
    await s.step(2,st=>{st.remoteLoss=.65;st.remoteLost+=33;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,0,mode);
    pc.__ucrRecoveredPath={at:s.now,pairId:"p",kind:"handover"};
    const at=s.now;
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:48,at:s.now,
      fast:mode==="no-receipt"?null:{since:at,at:s.now-(mode==="stale-receipt"?900:0),windows:3,sent:37,received:37}});
    await s.step(1,st=>{st.remoteLoss=.02734375;st.remoteLost+=2;});
    if(mode==="wrong-sender")senderId="other";
    await s.step(1,st=>{
      st.remoteLoss=mode==="severe-echo"?.07:.02734375;
      if(mode==="local-pressure")st.concealed+=5000;
    });
    assert.equal(h.quality.target,0,"not enough independent reports "+mode);
    await s.step(2,(st,i)=>{
      st.remoteLoss=.02734375;
      if(mode!=="only-echo")st.remoteLost+=2;
      if(mode==="local-pressure")st.concealed+=5000;
      if(i===0)assert.equal(h.quality.target,0,"two reports cannot admit");
    });
    // Stage 1h: a repeated healthy echo is not degradation; speechCarriesBase held for the return window readmits 24k.
    const admitted=["interleaved","only-echo","severe-echo"].includes(mode);
    assert.equal(h.quality.target,admitted?1:0,mode);
    if(admitted){
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.audio.outboundLossLevel,4);
      await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost+=3;});
      assert.equal(h.quality.target,1,"Stage 1h: a following 7% report is below 8% and keeps the base picture while speech and delivery are healthy");
    }
  }
});

await check("R15 verified repaired speech can retain independent proof across a measured 3.9% echoed report",async()=>{
  for(const mode of ["current","missing-motion","stale-motion","lossy-motion","old-route","wrong-sender","severe-echo","queue","only-echo"]){
    const s=audioQueue(senderWithFeedback(340570)),pc=s.c.peer;
    s.remoteLost=0;
    let senderId="proof-sender";
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:senderId,ssrc:17});return rows;};
    await s.step(8);
    await s.step(2,st=>{st.remoteLoss=.65;st.remoteLost+=33;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,0,mode);
    const repairAt=s.now;
    pc.__ucrRecoveredPath={at:repairAt,pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:48,at:s.now,
      fast:{since:repairAt,at:s.now,windows:3,sent:19,received:18},
      motionIngress:mode==="missing-motion"?null:{since:mode==="old-route"?repairAt-500:s.now-750,
        at:s.now-(mode==="stale-motion"?900:0),windows:3,sent:19,received:mode==="lossy-motion"?16:18}});
    await s.step(1,st=>{st.remoteLoss=10/256;st.remoteLost+=2;});
    if(mode==="wrong-sender")senderId="other";
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{st.remoteLoss=mode==="severe-echo"?.07:10/256;});
    assert.equal(h.quality.target,0,mode+" echo is never a new independent report");
    await s.step(2,(st,i)=>{st.remoteLoss=10/256;if(mode!=="only-echo")st.remoteLost+=2;
      if(i===0)assert.equal(h.quality.target,0,mode+" two reports cannot admit");});
    // Stage 1h: fast 18/19 is a fresh SFU delivery measurement >=92%, so missing motionIngress does not block the return.
    assert.equal(h.quality.target,["current","missing-motion","stale-motion","old-route","severe-echo","only-echo"].includes(mode)?1:0,mode);
    if(mode==="current"){
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);
      assert.ok(h.audio.outboundLossLevel>0,"speech hold stays in force");
      await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost+=3;});
      assert.equal(h.quality.target,1);
    }
  }
});

await check("R15 paused camera does not renew old video loss on timestamp-only receiver feedback",async()=>{
  for(const mode of ["repeated-old-loss","new-independent-loss"]){
    const s=audioQueue(senderWithFeedback(340000)),pc=s.c.peer;
    await s.step(8);
    const raw=pc.getStats;
    let lost=10, report=.15;
    pc.getStats=async()=>{
      const rows=await raw();
      // Chromium can retain remote-inbound statistics for a paused track.
      // A newer timestamp with identical positive fraction and cumulative
      // loss does not prove a new packet loss on a disabled encoder.
      rows.set("rv",{type:"remote-inbound-rtp",kind:"video",fractionLost:report,packetsLost:lost,timestamp:s.now});
      return rows;
    };
    await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost=4;});
    assert.equal(H(s).quality.target,0,mode+" initial severe evidence still cuts the camera");
    assert.equal(H(s).video.lossCap,1,mode);
    pc.__ucrRecoveredPath={at:s.now,pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({flowing:10,delta:50,at:s.now});
    await s.step(7,st=>{
      st.remoteLoss=.027;st.remoteLost+=2;
      if(mode==="new-independent-loss")lost++;
    });
    assert.equal(H(s).video.lossCap,mode==="repeated-old-loss"?4:1,mode+" only new measured loss may extend the hold");
    // Re-admission still requires the ordinary independent speech evidence;
    // it must not clear the quality hold just because stale video RR expired.
    if(mode==="new-independent-loss")assert.equal(H(s).quality.target,0);
    else {
      let recovered=false;
      for(let i=0;i<6;i++){
        await s.step(1,st=>{st.remoteLoss=.027;st.remoteLost+=2;});
        if(H(s).quality.target===1&&H(s).quality.videoCapBps===24000){recovered=true;break;}
      }
      assert.ok(recovered,"ordinary voice-first evidence must eventually readmit the bounded picture");
      assert.equal(videoChanges(s).at(-1).active,true);
      assert.equal(H(s).quality.videoProbe,false);
      report=0;
      await s.step(1,st=>{st.remoteLoss=.027;st.remoteLost+=2;});
      assert.equal(H(s).quality.videoCapBps,24000);
      await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost+=5;});
      assert.equal(H(s).quality.target,0,"new severe speech loss still revokes the camera");
    }
  }
});

await check("R15 verified new path keeps a flowing small picture through the old loss hold",async()=>{
  for(const mode of ["live","handover","cached","new-loss","video-loss","under-budget","unverified","other-pair","frozen","queue","camera-off"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    await s.step(10);
    assert.equal(H(s).quality.target,1,mode);
    const speech=H(s).quality.audioCapBps;
    s.c.restarting={ice:true};
    s.remoteLoss=.55;
    if(mode==="queue")s.bufferMs=500;
    await s.step(2);
    s.remoteLoss=0;
    await s.step(1);
    if(mode!=="unverified")pc.__ucrRecoveredPath={at:s.now+200,pairId:mode==="other-pair"?"old":"p",kind:mode==="handover"?"handover":"stall"};
    s.c.restarting=false;
    if(mode==="cached")s.reportTimestamp=s.now;
    if(mode==="new-loss")s.remoteLoss=.06;
    if(mode==="video-loss")s.videoLoss=.08;
    if(mode==="under-budget")s.bwe=95000;
    if(mode==="frozen")s.noVideo=true;
    if(mode==="camera-off")s.camera.enabled=false;
    await s.step(1);
    const keep=mode==="live"||mode==="handover";
    assert.equal(H(s).quality.videoCapBps,keep?24000:0,mode);
    if(keep){
      assert.equal(H(s).quality.audioCapBps,speech,mode);
      assert.equal(H(s).audio.outboundLossPressure,true,"the speech protection stays active");
      s.remoteLoss=.06;
      await s.step(1);
      assert.equal(H(s).quality.target,0,"fresh loss still protects speech");
    }
  }
});
await check("R15 verified repair does not blank an already running voice-first picture",async()=>{
  for(const mode of ["verified","cached","wrong-pair","fresh-loss","no-budget","no-frames"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.cameraInitiallyFlowing=true;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,(st,i)=>{st.bwe=i?330000:NaN;st.remoteLoss=.027;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.voiceFirstBasePicture,true,mode);
    assert.equal(h.quality.videoCapBps,24000,mode);
    s.c.restarting={ice:true};
    s.remoteLoss=.06;
    await s.step(2);
    s.remoteLoss=0;
    await s.step(1);
    pc.__ucrRecoveredPath={at:s.now+200,pairId:mode==="wrong-pair"?"old":"p"};
    s.c.restarting=false;
    if(mode==="cached")s.reportTimestamp=s.now;
    if(mode==="fresh-loss")s.remoteLoss=.08;
    if(mode==="no-budget")s.bwe=95000;
    if(mode==="no-frames")s.noVideo=true;
    await s.step(1);
    assert.equal(h.quality.videoCapBps,mode==="verified"?24000:0,mode);
    assert.equal(h.last.cameraRecovery.repairOnSampledPair,mode!=="wrong-pair",mode);
    assert.equal(h.last.cameraRecovery.repairAgeMs,800,mode);
    assert.equal(h.last.cameraRecovery.feedback,mode==="cached"?"cached":"independent",mode);
    assert.equal(h.last.cameraRecovery.cleanReportStreak,mode==="cached"?1:mode==="fresh-loss"?0:2,mode);
    assert.equal(h.last.cameraRecovery.lossAgeMs,mode==="fresh-loss"?0:2000,mode);
    if(mode==="verified"){
      assert.equal(h.quality.audioCapBps,voice,"do not steal from voice");
      assert.equal(h.audio.outboundLossPressure,true,"the loss hold is still active");
      s.remoteLoss=.08;
      await s.step(1);
      assert.equal(h.quality.videoCapBps,0,"fresh loss still shuts the camera allocation");
    }
  }
});
await check("R14 recover a queued mobile call when Opus cap changes keep resetting the loss window",async()=>{
  for(const mode of ["combined","cached","short-queue","missing-output","late-poll"]){
    const st=audioQueue(harness({bwe:56000}));
    st.bufferMs=420;
    await st.step(12);
    assert.equal(H(st).quality.target,0);
    // Capacity fluctuates as the audio-only sender changes its Opus cap.
    // Require three separate reports despite one cached high loss value.
    for(const [i,[bwe,loss]] of [[126,.06],[162,.07],[248,.06],[267,.18],[316,.41],[316,.41],[300,.53]].entries()){
      st.bwe=bwe*1000;st.remoteLoss=loss;
      if(i===3&&mode==="cached")st.reportTimestamp=st.now+1000;
      if(i===4&&mode==="short-queue")st.bufferMs=50;
      if(i===4&&mode==="late-poll")st.now+=7000;
      if(i>=4&&mode==="missing-output")st.e2ee.openedAudio-=50;
      if(i===5&&mode!=="cached")st.reportTimestamp=st.now;
      if(i===6&&mode!=="cached")delete st.reportTimestamp;
      await st.step(1);
    }
    assert.equal(st.requests,mode==="combined"?1:0,mode);
    if(mode==="combined"){
      assert.equal(H(st).path.degraded,"speech-loss-and-queue");
      assert.equal(st.c.webrtcNeedsPeerRebuild,false);
      await st.step(16,s=>{s.bufferMs=35;s.remoteLoss=0;s.bwe=1587000;});
      assert.equal(st.requests,1);
      assert.equal(H(st).quality.target,3);
    }
  }
});
await check("sustained audio transform pressure sheds optional detail only, then re-earns it",async()=>{
  for(const field of ["audioSealWindowMaxMs","audioOpenWindowMaxMs"]){
    const s=senderWithFeedback(1587000);
    await s.step(20);
    const q=H(s).quality,voice=q.audioCapBps,tier=q.target;
    assert.equal(q.extraDetail,true);
    const slow=st=>{st.e2ee[field]=27;};
    await s.step(1,slow);assert.equal(q.extraDetail,true);
    await s.step(1,slow);
    assert.equal(q.extraDetail,false);
    assert.equal(q.detailBlock,"audio-transform");
    assert.equal(q.target,tier);assert.equal(q.audioCapBps,voice);
    assert.equal(s.requests,0);
    await s.step(1);assert.equal(q.transformPressure,true);
    await s.step(14,st=>{st.gap=180;});
    assert.equal(q.transformPressure,false);
    assert.equal(q.extraDetail,true,"network interarrival gaps are not crypto work");
  }
});
await check("R14 receive queue suppresses optional detail without disrupting a healthy video tier",async()=>{
  const st=audioQueue(senderWithFeedback(1587000));
  await st.step(18);
  assert.equal(H(st).quality.extraDetail,true);
  st.bufferMs=575;await st.step(1);
  assert.equal(H(st).quality.extraDetail,true,"one spike does not cause a rate change");
  await st.step(3);
  assert.equal(H(st).quality.extraDetail,false);
  assert.equal(H(st).quality.videoCapBps,700000);
  assert.equal(st.requests,0,"a receiver queue alone is not a failed path");
  st.bufferMs=75;await st.step(12);
  assert.equal(H(st).quality.extraDetail,true);
});
await check("R14 audio observation includes time between peers of this Join only",async()=>{
  const st=audioQueue(harness()),totals=st.c.window.__ucrRecoveryTotals={};
  await st.step(8);
  assert.equal(totals.maxAudioPlayoutGapMs,0);
  st.now+=7000;st.start();st.aIn=st.samples=0;
  await st.step(8);
  assert.equal(H(st).audio.freshPlayout,true);
  assert.equal(H(st).audio.maxGapMs,0,"new peer has healthy local windows");
  assert.equal(totals.maxAudioPlayoutGapMs,8000,"no proof across the handoff");
  st.c.window.__ucrRecoveryTotals={};st.now+=9000;st.start();
  await st.step(6);
  assert.equal(st.c.window.__ucrRecoveryTotals.maxAudioPlayoutGapMs,0);
});

// A single lost 60ms packet aborted the desktop picture at 83k. The
// subsequent clean 84-88k estimate lasted less than the 60s backoff.
async function interruptedPicture(){
  const st=senderWithFeedback(52000);st.overhead=154;
  await st.step(12);st.bwe=78000;
  await st.step(12);
  assert.equal(H(st).quality.videoProbe,true);
  st.bwe=83000;st.remoteLoss=.0625;
  await st.step(1);
  assert.equal(H(st).quality.target,0,"stop on the very first loss report");
  st.remoteLoss=0;st.bwe=84000;
  return st;
}
await check("R15 one early picture retry after an isolated loss and proven spare bandwidth",async()=>{
  const st=await interruptedPicture();
  await st.step(7);
  assert.equal(H(st).quality.probes,1);
  await st.step(7,s=>s.bwe=91000);
  assert.equal(H(st).quality.probes,2);
  assert.equal(H(st).quality.thumbnail,true);
  assert.equal(H(st).quality.audioCapBps,24000);
  const v=videoChanges(st).at(-1);
  assert.equal(v.maxFramerate,2);assert.equal(v.maxBitrate,16000);
  await st.step(10);
  assert.equal(H(st).quality.videoProbe,false);
  assert.equal(H(st).quality.thumbnail,true);
  st.remoteLoss=.0625;await st.step(1);
  assert.equal(H(st).quality.target,0);
  st.remoteLoss=0;await st.step(50);
  assert.equal(H(st).quality.probes,2,"second failure keeps full backoff");
});
await check("R15 no early retry without current clean reports, actual spare budget and camera consent",async()=>{
  for(const mode of ["missing","cached","pressure","no-spare","cpu","camera","video-loss","long-gap"]){
    const st=await interruptedPicture();
    if(mode==="missing")st.remoteLoss=null;
    if(mode==="cached")st.reportTimestamp=st.now;
    if(mode==="pressure")st.remoteLoss=.0625;
    if(mode==="no-spare")st.bwe=81000;
    if(mode==="cpu")st.cpuLimited=true;
    if(mode==="camera")st.camera.enabled=false;
    if(mode==="video-loss")st.remoteLoss=.33;
    if(mode==="long-gap")st.now+=6000;
    await st.step(18);
    assert.equal(H(st).quality.target,0,mode);
    assert.equal(H(st).quality.probes,1,mode);
  }
});
await check("R15 repair sustained two-way speech loss through the existing ICE owner",async()=>{
  for(const mode of ["combined","cached","incoming-only","outgoing-only","no-auth","low-rtt","over-budget"]){
    const st=audioQueue(harness({bwe:56000}));
    st.bufferMs=140;
    await st.step(12);
    st.bwe=mode==="over-budget"?56000:172000;
    st.rtt=mode==="low-rtt"?.04:.16;
    st.remoteLoss=.02;
    await st.step(6,s=>{if(mode!=="outgoing-only")s.concealed+=10080;});
    for(const loss of [.199,.117,.121]){
      st.remoteLoss=mode==="incoming-only"?0:loss;
      if(mode==="cached")st.reportTimestamp=st.reportTimestamp??st.now+1000;
      if(mode!=="outgoing-only")st.concealed+=10080;
      if(mode==="no-auth")st.e2ee.openedAudio-=50;
      await st.step(1);
    }
    assert.equal(st.requests,mode==="combined"?1:0,mode);
    if(mode!=="combined")continue;
    assert.equal(H(st).path.degraded,"two-way-speech-loss");
    assert.equal(st.c.webrtcNeedsPeerRebuild,false);
    await st.step(24,s=>s.concealed+=10080);
    assert.equal(st.requests,1);
  }
});
await check("R16 prolonged two-way damage with sparse 60 ms loss reports gets one bounded recovery",async()=>{
  for(const mode of ["both","cached","clean-in","clean-out","short-queue","over-budget","late"]){
    const st=audioQueue(harness({bwe:56000}));
    await st.step(12);
    st.bwe=mode==="over-budget"?47000:88000;
    st.rtt=.11;
    // Queue, concealment and independent changes of the reported loss
    // fraction, rounded from ten consecutive mobile observations.
    let stamp=st.now;
    await st.step(10,(s,i)=>{
      s.bufferMs=mode==="short-queue"?85:[311,298,283,289,284,291,290,288,277,213][i];
      if(mode!=="clean-in")s.concealed+=480*[27,15,7,16,20,19,4,12,30,24][i];
      const loss=[0,0,0,0,0,.059,null,.023,null,.062][i];
      if(loss!==null){
        s.remoteLoss=mode==="clean-out"?0:loss;
        if(mode!=="cached"||i<=5)stamp=s.now;
      }
      s.reportTimestamp=stamp;
      if(i===7&&mode==="late")s.now+=5000;
    });
    assert.equal(st.requests,mode==="both"?1:0,mode);
    if(mode==="both"){
      assert.equal(H(st).path.degraded,"sustained-speech-damage");
      await st.step(25,s=>{s.concealed+=9600;s.reportTimestamp=s.now;});
      assert.equal(st.requests,1,"do not flap when a restart cannot improve the path");
    }
  }
});
await check("R16 a fitting 20 ms budget survives a two-way outage",async()=>{
  const st=audioQueue(harness({bwe:172000}));
  st.rtt=.16;st.remoteLoss=.19;st.bufferMs=125;
  await st.step(14,s=>s.concealed+=9600);
  assert.equal(H(st).voice.ptime,20);
  assert.ok(H(st).voice.wireKbps*1000+24000<=0.85*st.bwe);
  st.bwe=2000000;st.remoteLoss=0;
  await st.step(30);
  assert.equal(H(st).voice.switches,0,"no speculative loss probe");
  await st.step(12);
  assert.equal(H(st).voice.ptime,20);
});

await check("R16 restore a verified thumbnail across the 24..31k residual gap",async()=>{
  for(const mode of ["live","no-feedback","no-video","loss","cpu"]){
    const s=senderWithFeedback(56000);await s.step(12);
    s.bwe=91000;
    if(mode==="no-feedback")s.noFeedback=true;
    if(mode==="no-video")s.noVideo=true;
    if(mode==="loss")s.remoteLoss=.06;
    if(mode==="cpu")s.cpuLimited=true;
    await s.step(11);
    if(mode==="loss"||mode==="cpu"){
      assert.equal(H(s).quality.target,0);
      assert.equal(H(s).quality.probes,0);
      continue;
    }
    assert.equal(H(s).quality.videoProbe,true);
    assert.equal(videoChanges(s).at(-1).maxBitrate,16000);
    await s.step(9);
    assert.equal(H(s).quality.thumbnail,mode==="live");
    assert.equal(videoChanges(s).at(-1).active,mode==="live");
    assert.equal(H(s).quality.videoProbe,false);
  }
});
await check("R16 reapplying a cap does not starve a probe or bypass fresh feedback",async()=>{
  for(const mode of ["track","cached","cpu","no-consent"]){
    const s=harness({bwe:110000});
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{
      const m=await raw();
      if(mode==="cpu")m.set("ov",{type:"outbound-rtp",kind:"video",qualityLimitationReason:"cpu"});
      return m;
    };
    if(mode==="no-consent")s.camera.enabled=false;
    if(mode==="cached")s.reportTimestamp=10;
    await s.step(35,(s,i)=>{
      if(i===14||i===25)s.c.peer.getSenders()[0].track={...s.micTrack};
    });
    assert.equal(H(s).quality.probes,mode==="track"?1:0,mode);
  }
});
await check("R16 clean capacity after a handover restores a small picture before HD",async()=>{
  for(const mode of ["recovered","reduced","cached","loss","queue","reduced-queue","reduced-loss","reduced-cached"]){
    const s=audioQueue(harness({bwe:56000}));
    await s.step(12);
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{
      const m=await raw();m.set("new",m.get("p"));m.get("t").selectedCandidatePairId="new";return m;
    };
    s.bwe=mode.startsWith("reduced")?138000:1059000;s.remoteLoss=.925;
    await s.step(1);
    assert.equal(H(s).quality.target,0);
    assert.equal(H(s).quality.audioCapBps,28000,"FEC uses the protected floor during outage");
    s.remoteLoss=mode.endsWith("loss")?.06:0;
    if(mode.endsWith("cached"))s.reportTimestamp=s.now+1000;
    if(mode.endsWith("queue"))s.bufferMs=500;
    await s.step(8);
    assert.equal(H(s).quality.target,mode==="recovered"||mode==="reduced"?1:0,mode);
    if(mode==="reduced"){
      assert.ok([48000,56000,64000].includes(videoChanges(s).at(-1).maxBitrate));
      assert.equal(H(s).quality.audioCapBps,24000);
    }
    if(mode==="recovered"){
      assert.equal(videoChanges(s).at(-1).maxBitrate,100000);
      await s.step(12);assert.equal(H(s).quality.target,3);
    }
  }
});
await check("R16 waits for clean speech even when the changed route settles late",async()=>{
  for(const mode of ["clean","cached","queue","renewed-loss"]){
    const s=audioQueue(harness({bwe:56000}));
    await s.step(12);
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{
      const m=await raw();m.set("new",m.get("p"));m.get("t").selectedCandidatePairId="new";return m;
    };
    s.bwe=470000;s.remoteLoss=.06;
    await s.step(11);
    assert.equal(H(s).quality.target,0,mode);
    s.remoteLoss=0;
    if(mode==="cached")s.reportTimestamp=s.now+1000;
    if(mode==="queue")s.bufferMs=500;
    await s.step(3);
    assert.equal(H(s).quality.target,0,"still no camera before the full clean window");
    if(mode==="renewed-loss")s.remoteLoss=.06;
    await s.step(1);
    assert.equal(H(s).quality.target,mode==="clean"?1:0,mode);
    if(mode==="clean")assert.equal(videoChanges(s).at(-1).maxBitrate,100000);
  }
});
await check("R16 independent clean reports separated by cached ticks preserve the low-picture recovery window",async()=>{
  for(const mode of ["sparse","cached-only","renewed-loss","queue","route-change"]){
    const s=audioQueue(harness({bwe:56000}));
    await s.step(12);
    const raw=s.c.peer.getStats;
    let route="new";
    s.c.peer.getStats=async()=>{
      const m=await raw();m.set(route,m.get("p"));m.get("t").selectedCandidatePairId=route;return m;
    };
    s.bwe=470000;s.remoteLoss=.06;await s.step(11);
    assert.equal(H(s).quality.target,0);
    s.remoteLoss=0;
    await s.step(4,(s,i)=>{
      if(i===0||(i===2&&mode!=="cached-only"))s.reportTimestamp=s.now;
      if(i===3&&mode==="queue")s.bufferMs=500;
      if(i===3&&mode==="route-change")route="another";
      if(i===3&&mode==="renewed-loss"){s.remoteLoss=.06;s.reportTimestamp=s.now;}
    });
    assert.equal(H(s).quality.target,0,"cached ticks cannot clear the speech hold: "+mode);
    if(mode!=="cached-only"&&mode!=="renewed-loss")s.reportTimestamp=s.now+1000;
    await s.step(1);
    assert.equal(H(s).quality.target,mode==="sparse"?1:0,mode);
    if(mode==="sparse")assert.equal(videoChanges(s).at(-1).maxBitrate,100000);
  }
});
await check("R16 verified repaired route uses the completed speech hold for its first bounded picture",async()=>{
  for(const mode of ["verified","unverified","wrong-pair","cached","renewed-loss","queue","concealment","new-route","narrow","hidden","camera-off"]){
    const s=audioQueue(harness({bwe:56000}));
    await s.step(12);
    const raw=s.c.peer.getStats,pc=s.c.peer;
    let route="mobile";
    pc.getStats=async()=>{
      const m=await raw();m.set(route,m.get("p"));m.get("t").selectedCandidatePairId=route;return m;
    };
    s.bwe=470000;s.remoteLoss=.06;await s.step(2);
    const voice=H(s).quality.audioCapBps;
    assert.equal(H(s).quality.target,0,mode);
    if(mode!=="unverified")pc.__ucrRecoveredPath={at:s.now,pairId:mode==="wrong-pair"?"old":route,kind:"handover"};
    s.remoteLoss=0;
    await s.step(2);
    assert.equal(H(s).quality.target,0,"no picture with only two reports: "+mode);
    if(mode==="cached")s.reportTimestamp=s.now;
    if(mode==="renewed-loss")s.remoteLoss=.06;
    if(mode==="queue")s.bufferMs=500;
    if(mode==="concealment")s.concealed+=7000;
    if(mode==="new-route")route="second";
    if(mode==="narrow")s.bwe=138000;
    if(mode==="hidden")s.c.document.hidden=true;
    if(mode==="camera-off")s.camera.enabled=false;
    await s.step(1);
    assert.equal(H(s).quality.target,mode==="verified"?1:0,mode);
    if(mode==="verified"){
      assert.equal(H(s).quality.videoCapBps,100000,"only the base tier comes back");
      assert.equal(H(s).quality.audioCapBps,24000,"clean reports release the 28k FEC floor before return");
      s.remoteLoss=.08;s.bwe=138000;await s.step(1);
      assert.equal(H(s).quality.target,0,"renewed severe loss with insufficient budget still sheds video");
    }
  }
});
await check("R15 moving a live thumbnail between networks cannot penalize the new route",async()=>{
  for(const mode of ["weak","viable"]){
    const st=senderWithFeedback(52000);st.overhead=154;
    await st.step(12);st.bwe=78000;await st.step(12);
    assert.equal(H(st).quality.videoProbe,true);
    const raw=st.c.peer.getStats;
    st.c.peer.getStats=async()=>{
      const stats=await raw();
      stats.get("t").selectedCandidatePairId="mobile";stats.set("mobile",stats.get("p"));
      return stats;
    };
    st.bwe=mode==="weak"?53000:78000;
    await st.step(1);
    assert.equal(H(st).quality.target,0);
    assert.equal(H(st).quality.probeFailures,0,"old probe ended at handover");
    await st.step(7);
    assert.equal(H(st).quality.target,0);
    await st.step(8);
    assert.equal(H(st).quality.thumbnail,mode==="viable");
    assert.equal(H(st).quality.probes,mode==="weak"?1:2);
  }
});
// r14 field dumps (R13b, 2026-12-17): one 132k estimate between 1687k
// samples and one 10.5 % report each switched the PC camera off for ~8 s;
// the PC sent 40k Opus at a 385k estimate; detail re-earned 10 s per hiccup.
await check("R2026-14 one low estimate with healthy speech is held one tick; the second turns video off",async()=>{
  const st=audioQueue(senderWithFeedback(467000));
  await st.step(15);
  const h=H(st);
  assert.ok(h.quality.target>=1);
  const tier=h.quality.target,n=videoChanges(st).length;
  await st.step(1,s=>s.bwe=140000);
  assert.equal(h.quality.target,tier,"single dip");
  await st.step(1,s=>s.bwe=467000);
  assert.equal(h.quality.target,tier);
  assert.ok(videoChanges(st).slice(n).every(v=>v.active),"never black");
  await st.step(2,s=>s.bwe=130000);
  assert.equal(h.quality.target,0,"second successive low estimate");
  // Loss evidence is not held: a dip together with loss acts at once.
  const lossy=audioQueue(senderWithFeedback(467000));
  await lossy.step(15);
  await lossy.step(1,s=>{s.bwe=130000;s.remoteLoss=.05;});
  assert.equal(H(lossy).quality.target,0);
});
await check("R2026-14 one outbound loss report keeps a 24k picture at any tier; a second one protects speech",async()=>{
  const st=audioQueue(senderWithFeedback(330000));
  await st.step(14);
  const h=H(st);
  assert.equal(h.quality.target,1);
  await st.step(1,s=>s.remoteLoss=.08);
  await st.step(1,s=>s.remoteLoss=0);
  // Not "isolated" (a recent loss), still a single independent report.
  await st.step(1,s=>s.remoteLoss=.105);
  assert.equal(h.quality.target,1);
  assert.equal(h.quality.videoCapBps,24000);
  await st.step(1,s=>s.remoteLoss=.08);
  assert.equal(h.quality.target,0,"second independent report >=5 %");
});
await check("R2026-14 a held downlink loss repeated by the SFU is neither new loss nor clean proof",async()=>{
  const st=audioQueue(senderWithFeedback(330000));
  st.remoteLost=0;
  await st.step(14);
  const h=H(st);
  assert.equal(h.quality.target,1);
  await st.step(1,s=>s.remoteLoss=.08);
  assert.equal(h.quality.videoCapBps,24000,"one report keeps a small picture");
  // The same subscriber measurement echoed by the SFU, no new loss on our leg.
  await st.step(1,s=>s.remoteLoss=.08);
  assert.equal(h.quality.target,1,"an echo is not a second independent report");
  assert.equal(h.last.cameraRecovery.feedback,"echo");
  assert.equal(h.last.cameraRecovery.cleanReportStreak,0);
  assert.equal(h.last.cameraRecovery.repairOnSampledPair,null);
  assert.equal(h.audio.outboundLossLevel,4);
  await st.step(4,s=>s.remoteLoss=.08);
  assert.equal(h.audio.outboundLossLevel,4,"echoes are not clean intervals");
  assert.equal(h.quality.target,1,"do not repeatedly cut on the same measurement");
  assert.equal(h.quality.videoCapBps,24000,"no growth on repeated loss");
  await st.step(4,s=>s.remoteLoss=0);
  assert.equal(h.audio.outboundLossLevel,0,"only actual clean reports release the hold");
  // Loss on the sender's own leg moves the cumulative counter.
  await st.step(1,s=>{s.remoteLoss=.105;s.remoteLost=6;});
  assert.equal(h.audio.outboundLossLevel,4,"new cumulative loss is new evidence");
});
await check("R2026-14 spare capacity at the current picture goes to speech first and survives loss",async()=>{
  const st=audioQueue(senderWithFeedback(467000));
  await st.step(20);
  const h=H(st);
  assert.equal(h.quality.target,1);
  assert.equal(h.quality.audioCapBps,64000,JSON.stringify(h.quality));
  assert.ok(h.quality.videoCapBps>=100000,"the picture keeps its cap");
  await st.step(1,s=>s.remoteLoss=.03);
  assert.equal(h.quality.audioCapBps,64000,"loss is not cured by a lower Opus rate");
  // A narrow link keeps the regular tier.
  const narrow=audioQueue(senderWithFeedback(220000));
  await narrow.step(20);
  assert.ok(H(narrow).quality.audioCapBps<=40000,String(H(narrow).quality.audioCapBps));
});
await check("R2026-14 a first capacity dip revokes optional audio uplift even during video hold",async()=>{
  const st=audioQueue(senderWithFeedback(467000));
  const h=H(st);
  await st.step(8);
  assert.equal(h.quality.target,1);
  assert.equal(h.quality.audioCapBps,64000);
  assert.equal(h.quality.detailBps||0,0);
  await st.step(1,s=>s.bwe=140000);
  assert.equal(h.quality.target,1,"hold the picture for one tick");
  assert.ok(h.quality.audioCapBps<=40000,"revoke optional audio uplift on this tick");
});
await check("R2026-14 a proven detail phase returns after 3 s on the same pair, a quick relapse forgets it",async()=>{
  const st=audioQueue(senderWithFeedback(467000));
  await st.step(30);
  const h=H(st);
  assert.ok(h.quality.detailBps>144000,JSON.stringify(h.quality));
  await st.step(1,s=>s.remoteLoss=.02);
  assert.equal(h.quality.detailBps,0);
  st.remoteLoss=0;
  let back=null;
  for(let i=1;i<=12&&back===null;i++){await st.step(1);if(h.quality.detailBps>0)back=i;}
  assert.ok(back!==null&&back<=8,"returned after "+back+" s");
  // Relapse within 10 s of the return: the next return waits the full window.
  await st.step(1,s=>s.remoteLoss=.02);
  st.remoteLoss=0;
  let again=null;
  for(let i=1;i<=20&&again===null;i++){await st.step(1);if(h.quality.detailBps>0)again=i;}
  assert.ok(again===null||again>=10,"full window after a relapse: "+again);
});

await check("R16 foreground video recovers when its first authenticated media arrives after visibility",async()=>{
  for(const mode of ["resume","hidden","old-element","unmuted","ended","absent","no-frames"]){
    const s=harness();
    const stream={},events=[];
    const video={srcObject:mode==="old-element"?{}:stream,muted:mode!=="unmuted",paused:true,
      ended:mode==="ended",async play(){events.push("play");}};
    // The visibility callback ran while the recovering route had no media.
    Object.assign(s.c,{ui:{remoteVideo:video},remoteStream:stream,ucrNativeRtpMode:true,e2eeAdapterReady:true,
      ucrRemoteAbsentSince:mode==="absent"?90_000:0});
    s.c.document.hidden=mode==="hidden";
    s.c.receiveSubscriptionFingerprint=JSON.stringify([{media_kind:2}]);
    vm.runInNewContext(section("function ucrResumeVisibleNativeVideo(","function policyAllows("),s.c);
    s.c.ucrResumeVisibleNativeVideo();
    assert.deepEqual(events,[],mode+": visibility alone cannot prove transport returned");
    await s.step(2,st=>{if(mode!=="no-frames")st.e2ee.openedVideo+=1;});
    assert.deepEqual(events,mode==="resume"?["play"]:[],mode+": first current frame should resume exactly once");
    await s.step(3,st=>{if(mode!=="no-frames")st.e2ee.openedVideo+=1;});
    assert.deepEqual(events,mode==="resume"?["play"]:[],mode+": no repeated attempt at sample rate");
    assert.equal(s.requests,0,"resuming the display must not restart the call");
  }
});

await check("R15 primed startup camera tolerates one asynchronous encoder/feedback sample, never stale proof",async()=>{
  for(const mode of ["moderate","first-sample","staggered-video-rr","stale-video-rr","stale","replacement","no-proof","severe","narrow","local-damage","no-video-feedback","echo"]){
    const s=audioQueue(senderWithFeedback(262274));
    s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(mode==="first-sample"?1:2,st=>{st.bwe=NaN;st.noVideo=mode==="no-proof";st.remoteLoss=mode==="echo"?.0390625:0;st.remoteLost=mode==="echo"?2:0;st.videoLoss=0;});
    if(mode==="staggered-video-rr"||mode==="stale-video-rr")s.videoTimestamp=s.now;
    if(mode==="stale")await s.step(1,st=>{st.noVideo=true;});
    if(mode==="stale-video-rr")await s.step(1);
    if(mode==="replacement")s.c.peer.getSenders()[1].track={...s.c.peer.getSenders()[1].track};
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:262274;
      st.noVideo=true;
      st.remoteLoss=mode==="severe"?.05078:.0390625;
      st.noFeedback=mode==="no-video-feedback";
      if(mode==="local-damage")st.concealed+=7000;
    });
    if(mode==="moderate"||mode==="first-sample"||mode==="staggered-video-rr"){
      assert.equal(H(s).quality.target,1,mode+": recent proven 24k picture must not blank on one sample without a new frame");
      assert.equal(H(s).quality.videoCapBps,24000);
      assert.equal(H(s).quality.videoProbe,false);
      await s.step(1,st=>{st.noVideo=true;});
      assert.equal(H(s).quality.target,0,"absence of fresh progress cannot renew the grace window");
    }else{
      assert.equal(H(s).quality.target,0,mode);
    }
  }
});
await check("R15 first borderline startup RR retains only the already primed 24k picture with current ingress proof",async()=>{
  for(const mode of ["fresh","receipt-during-stats","stale-during-stats","no-proof","stale","large-loss","video-loss","narrow","local-damage","camera-off","second-loss"]){
    const s=audioQueue(senderWithFeedback(248209));
    s.cameraInitiallyFlowing=true;
    const stats=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await stats();Object.assign(rows.get("oa"),{id:"audio",ssrc:17});if(s.noAudioReport)rows.delete("ra");
      // A receipt can arrive on the DTLS channel while getStats is pending.
      if(mode.endsWith("during-stats"))s.now+=30;
      return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      fast:mode==="no-proof"?null:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-(mode.startsWith("stale")?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.remoteLoss=0;st.videoLoss=0;});
    if(mode==="camera-off")s.camera.enabled=false;
    await s.step(1,st=>{st.bwe=mode==="narrow"?150000:248209;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=mode==="large-loss"?.515625:.0546875;st.remoteLost=4;st.videoLoss=mode==="video-loss"?.39:0;
      if(mode==="local-damage")st.bufferMs=500;
    });
    const h=H(s), last=videoChanges(s).at(-1);
    if(mode==="fresh"||mode==="receipt-during-stats"||mode==="second-loss"){
      assert.equal(h.quality.target,1,mode+" first bounded report with current healthy ingress");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.audio.outboundLossLevel,4,"speech loss hold must stay severe");
      assert.equal(h.quality.videoProbe,false);
      assert.ok(last.maxBitrate<=24000);
      await s.step(1,st=>{st.remoteLoss=mode==="second-loss"?.0625:0;st.remoteLost+=mode==="second-loss"?4:0;});
      if(mode==="second-loss")assert.equal(H(s).quality.target,1,"Stage 1h: a second 6.25% report is below 8% and keeps the base picture");
      else assert.equal(H(s).quality.target,1,"new clean report does not restart a second blackout");
    }else if(mode==="video-loss"){
      // Stage 1h: 39% video loss caps quality; speech 5.5% with 24/25 delivery keeps the base picture.
      assert.equal(h.quality.target,1,mode+" video loss does not stop the base picture");
      assert.equal(h.quality.videoCapBps,24000);
    }else assert.equal(h.quality.target,0,mode+" cannot retain the picture");
  }
});
await check("R15 exact SFU merge provenance retains only the original bounded loss window, never a new independent adverse report",async()=>{
  for(const mode of ["same-held","new-held","new-downstream","raw-severe","missing","stale","mismatch","changed-sender","queue","narrow"]){
    const s=audioQueue(senderWithFeedback(248209));s.cameraInitiallyFlowing=true;
    const rawStats=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await rawStats();Object.assign(rows.get("oa"),{id:s.changedSender?"other":"audio",ssrc:17});if(s.noAudioReport)rows.delete("ra");return rows;};
    let phase=0;
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      fast:{windows:2,sent:25,received:24,since:s.now-700,at:s.now},
      directional:{fraction:14,serial:phase===2&&mode==="new-downstream"?10:phase===2&&mode==="new-held"?10:9,observedAt:s.now-50,receivedAt:s.now},
      merge:phase===2&&mode==="missing"?null:{raw:phase===2&&mode==="raw-severe"?14:0,merged:phase===2&&mode==="mismatch"?15:14,
        heldSerial:phase===2&&mode==="new-held"?10:phase===2&&mode==="raw-severe"?0:9,reportSerial:10+phase,
        observedAt:s.now-(phase===2&&mode==="stale"?2000:30),publisherGeneration:4n,publisherEpoch:7n}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.remoteLoss=0;st.videoLoss=0;});
    phase=1;
    await s.step(1,st=>{st.bwe=248209;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=14/256;st.remoteLost=4;st.videoLoss=0;});
    assert.equal(H(s).quality.target,1,"first actual borderline loss earns existing picture");
    assert.equal(H(s).quality.videoCapBps,24000);
    phase=2;
    await s.step(1,st=>{st.remoteLoss=14/256;st.remoteLost+=1;
      if(mode==="changed-sender")st.changedSender=true;
      if(mode==="queue")st.bufferMs=500;
      if(mode==="narrow")st.bwe=150000;
    });
    if(mode==="narrow"){
      assert.equal(H(s).quality.target,1,"single-tick narrow BWE dip holds active base");
      await s.step(1,st=>{st.remoteLoss=14/256;st.remoteLost+=1;st.bwe=150000;});
      assert.equal(H(s).quality.cameraArbiter.wireRawOk,false);
      assert.equal(H(s).quality.cameraArbiter.wireLowTicks,2);
      assert.equal(H(s).quality.videoCapBps,24000,"second healthy shortage window holds only existing base");
      await s.step(1,st=>{st.remoteLoss=14/256;st.remoteLost+=1;st.bwe=150000;});
      assert.equal(H(s).quality.cameraArbiter.wireLowTicks,3);
      assert.equal(H(s).quality.cameraArbiter.baseVeto,"wire-reserve");
      assert.equal(H(s).quality.cameraArbiter.signals.routeAlive,false,
        "an incomplete route cannot qualify for extended slides");
    }
    const h=H(s);
    assert.equal(h.audio.outboundLossLevel,4,"raw merged speech loss continues to own the voice hold");
    if(mode==="same-held"){
      assert.equal(h.quality.target,1,"same exact downstream observation must not start a second blackout");
      assert.equal(h.quality.videoCapBps,24000);assert.equal(h.quality.borrowedLossRetained,true);assert.equal(h.quality.videoProbe,false);
      phase=3;
      await s.step(1,st=>{st.remoteLost+=1;});
      assert.equal(H(s).quality.target,1,"Stage 1h: a repeated held report is not new degradation and keeps the held base picture");
    }else{
      if(mode==="new-held"||mode==="new-downstream"||mode==="raw-severe"||mode==="missing"||mode==="stale"||mode==="mismatch"){
        // Stage 1h: a new held observation of 5.47% speech is below 8% and keeps the base picture.
        assert.equal(h.quality.target,1,mode+" speech below 8% keeps the base picture");
      }else assert.equal(h.quality.target,0,mode+" cannot retain a reduced camera on unsupported evidence");
      assert.equal(h.quality.borrowedLossRetained,false);
    }
  }
});

await check("R15 rejects a mixed route or reversed clock while the stats read is pending",async()=>{
  for(const mode of ["route-change","snapshot-change","clock-backward"]){
    const s=audioQueue(senderWithFeedback(248209)), raw=s.c.peer.getStats;
    await s.step(2);
    const before=H(s).samples, changes=s.changes.length;
    s.c.peer.getStats=async()=>{
      const rows=await raw();
      if(mode==="route-change")s.c.ucrIceGather={turnHasUrls:true};
      if(mode==="snapshot-change")s.c.window.__ucrIceSnapshot={selectedAt:s.now+20};
      s.now+=mode==="clock-backward"?-30:30;
      return rows;
    };
    await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost=4;});
    assert.equal(H(s).samples,before,mode+" must discard the whole observation");
    assert.equal(s.changes.length,changes,mode+" must not adapt encoder on mixed evidence");
  }
});
await check("R15 budgeted low picture cadence improves motion without spending the speech reserve",async()=>{
  for(const mode of ["fresh","no-proof","stale-proof","narrow","loss","queue","camera-off"]){
    const s=audioQueue(senderWithFeedback(262274));
    s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now,
      fast:mode==="no-proof"?null:{windows:2,sent:25,received:25,at:s.now-(mode==="stale-proof"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    assert.equal(videoChanges(s).at(-1)?.maxFramerate,12,"before evidence, primed startup keeps the loss-resilient cadence");
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:262274;
      st.remoteLoss=mode==="loss"?.0546875:.0390625;
      st.videoLoss=0;
    });
    const h=H(s), last=videoChanges(s).at(-1);
    if(mode==="fresh"){
      assert.equal(h.quality.target,1);
      assert.equal(h.quality.videoCapBps,24000);
      assert.ok(h.quality.videoFps>=8&&h.quality.videoFps<=10,"bounded base cadence is 8-10 fps, got "+h.quality.videoFps);
      assert.equal(last.maxFramerate,h.quality.videoFps);
      assert.equal(last.scaleResolutionDownBy,5);
      assert.equal(last.maxBitrate,24000,"no payload cap increase to buy motion");
      const speech=h.quality.audioCapBps;
      await s.step(1,st=>{st.bwe=262274;st.remoteLoss=.07;st.remoteLost+=5;st.bufferMs=500;});
      assert.ok(H(s).quality.videoFps<=5,"fresh severe loss/queue revokes high cadence");
      assert.ok(H(s).quality.audioCapBps>=speech,"cadence must not crowd speech");
    }else{
      if(["no-proof","stale-proof","loss"].includes(mode))
        assert.ok((h.quality.videoFps??5)<=10,mode+" stays within the bounded 8-10 fps base cadence");
      else
        assert.ok((h.quality.videoFps??5)<=5,mode+" must never gain cadence");
    }
  }
});
await check("R15 first decision retains only an already sealed primed picture with actual moderate ingress",async()=>{
  for(const mode of ["actual-5pct","no-prime","missing","stale","narrow","severe","queue","camera-off","replacement","no-frames"]){
    const s=audioQueue(senderWithFeedback(247405));s.cameraInitiallyFlowing=true;
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"audio",ssrc:17});if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      motionIngress:mode==="missing"?null:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-(mode==="stale"?1000:0)}});
    if(mode!=="no-prime")await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.noVideo=mode==="no-frames";});
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="replacement")s.c.peer.getSenders()[1].track={...s.camera};
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:247405;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=mode==="severe"?.12:14/256;st.remoteLost=4;st.videoLoss=0;st.concealed+=2880;
    });
    const h=H(s);
    if(mode==="actual-5pct"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.measuredMotionRetained,true);
      assert.equal(h.audio.outboundLossLevel,4);
      assert.ok(h.quality.videoFps>=5);
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R15 delayed first sealed camera progress uses a fresh same-sender delta rather than a stale priming clock",async()=>{
  for(const mode of ["delayed","lower-budget","actual-moderate","no-current-frames","stale-stats","sender-replaced","sender-object-replaced","track-replaced","route-changed","ambiguous-sender","hidden","missing-receipt","severe-speech","local-damage","expired","camera-off"]){
    const s=audioQueue(senderWithFeedback(239172)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let statsSender="camera",route="p",phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:statsSender,ssrc:18,pliCount:0});if(s.noAudioReport)rows.delete("ra");
      if(phase&&mode==="ambiguous-sender")rows.set("other-video",{...rows.get("ov"),id:"other",ssrc:19});
      if(route!=="p"){rows.get("t").selectedCandidatePairId=route;rows.set(route,rows.get("p"));}
      return rows;};
    s.c.ucrRtpReceipt=()=>mode==="missing-receipt"?null:{flowing:1,delta:8,at:s.now,
      fast:mode==="actual-moderate"?null:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-179},
      motionIngress:{windows:2,sent:25,received:mode==="actual-moderate"?23:24,since:s.now-700,at:s.now-179}};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    // Real DTLS/MLS startup can take several seconds after the sender cap
    // is applied. No encoded/sealed frame exists in the first two samples.
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.noVideo=true;});
    phase=1;
    if(mode==="sender-replaced")statsSender="replacement";
    if(mode==="sender-object-replaced")pc.getSenders()[1]={...pc.getSenders()[1]};
    if(mode==="hidden")s.c.document.hidden=true;
    if(mode==="track-replaced")pc.getSenders()[1].track={...s.camera};
    if(mode==="route-changed")route="new-route";
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="stale-stats")s.now+=1000;
    if(mode==="expired")s.now+=8000;
    await s.step(1,st=>{st.bwe=mode==="lower-budget"?150000:239172;st.noFeedback=false;st.noAudioReport=false;
      st.noVideo=mode==="no-current-frames";st.remoteLoss=mode==="severe-speech"?.12:14/256;
      st.remoteLost=4;st.videoLoss=0;st.concealed+=mode==="local-damage"?9600:2654;});
    const h=H(s),eligible=mode==="delayed"||mode==="actual-moderate";
    if(eligible){
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.measuredMotionRetained,true,mode);assert.equal(h.quality.latePrimedMotion,true);
      assert.equal(h.audio.outboundLossLevel,4,"severe speech hold stays intact");
      assert.equal(h.quality.videoProbe,false);assert.ok(videoChanges(s).at(-1).maxBitrate<=24000);
    }else{
      if(mode==="stale-stats"){
        // Stage 1h: the priming clock is stale, but current frames, speech 5.5% and ingress 24/25 still carry the base picture.
        assert.equal(h.quality.target,1,mode+" current healthy speech keeps the base picture");
        assert.equal(h.quality.videoCapBps,24000);
      }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      }
      if(mode==="hidden"){
        assert.equal(h.quality.target,0,"hidden pauses even a primed camera");
        assert.equal(h.quality.videoCapBps,0);
        assert.equal(videoChanges(s).at(-1).active,false);
      }else if(mode!=="stale-stats")assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R15 simultaneous first speech and video RR retains the already primed floor for one sample, never readmits",async()=>{
  for(const mode of ["combined","combined-quarter","no-prime","no-motion","stale","narrow","severe-speech","severe-video","two-actual-video-packets","stale-video-proof","wrong-video-proof","queue","camera-off","replacement","no-frames","second-adverse"]){
    const s=audioQueue(senderWithFeedback(236932));s.cameraInitiallyFlowing=true;
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      motionIngress:mode==="no-motion"?null:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-(mode==="stale"?1000:0)},
      video:["two-actual-video-packets","stale-video-proof","wrong-video-proof"].includes(mode)?{serial:7,fraction:mode==="wrong-video-proof"?63:85,expected:mode==="two-actual-video-packets"?6:3,lost:mode==="two-actual-video-packets"?2:1,observedAt:s.now-(mode==="stale-video-proof"?2000:50)}:null});
    if(mode!=="no-prime")await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.noVideo=mode==="no-frames";});
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="replacement")s.c.peer.getSenders()[1].track={...s.camera};
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:236932;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=mode==="severe-speech"?.12:13/256;st.remoteLost=4;
      st.videoLoss=mode==="severe-video"?.5:mode==="combined-quarter"?63/256:85/256;
      st.concealed+=1958;
    });
    const h=H(s),eligible=["combined","combined-quarter","second-adverse"].includes(mode);
    if(eligible){
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000,mode);
      assert.equal(h.quality.startupVideoHold,true,mode);
      assert.equal(h.quality.sparseVideoRetained,false,"unknown interval is not proven sparse loss");
      assert.equal(h.audio.outboundLossLevel,4,"independent speech loss hold remains severe");
      assert.equal(h.video.lossCap,1,"adverse video feedback still limits visual tier");
      assert.ok(h.quality.videoFps<=5,"only already applied cadence");
      const voice=h.quality.audioCapBps;
      await s.step(1,st=>{st.remoteLoss=13/256;st.remoteLost++;st.videoLoss=85/256;});
      assert.equal(h.quality.startupVideoHold,false,"second independently adverse report retires lease");
      assert.equal(h.quality.target,1,"Stage 1h: repeated 5% speech with healthy delivery keeps the base picture; video RR does not stop it");
      assert.equal(h.quality.audioCapBps,voice,"do not trade away speech");
    }else{
      assert.equal(h.quality.startupVideoHold,false,mode);
      if(mode==="severe-video"||mode==="two-actual-video-packets"||mode==="stale-video-proof"||mode==="wrong-video-proof"){
        // Stage 1h: 50% video loss caps the visual tier; speech 5.1% with delivery keeps the base picture.
        assert.equal(h.quality.target,1,mode+" video loss does not stop the base picture");
        assert.equal(h.quality.videoCapBps,24000);
      }else assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R15 retains only a measured live camera through modest speech loss without releasing the speech hold",async()=>{
  for(const mode of ["moderate","repeat","observed-215","missing","stale","excess-loss","severe","local-loss","queue","narrow","sender","camera-off","video-loss","no-video"]){
    const s=audioQueue(senderWithFeedback(320000));s.cameraInitiallyFlowing=true;
    const stats=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await stats();Object.assign(rows.get("oa"),{id:s.changedSender?"other":"audio",ssrc:17});rows.get("ia").packetsLost=s.localLost??0;return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      motionIngress:s.phase&&mode==="missing"?null:{windows:3,sent:37,received:s.phase&&mode==="excess-loss"?33:35,
        since:s.now-750,at:s.now-(s.phase&&mode==="stale"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=320000;st.remoteLoss=0;st.videoLoss=0;});
    assert.equal(H(s).quality.target,1,mode+" precondition");
    assert.equal(H(s).quality.videoCapBps,24000,mode+" precondition");
    const voice=H(s).quality.audioCapBps;
    s.phase=1;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="queue")s.bufferMs=500;
    if(mode==="no-video")s.noFeedback=true;
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:mode==="observed-215"?215110:320000;
      st.remoteLoss=mode==="severe"?.12:15/256;st.remoteLost=4;
      st.videoLoss=mode==="video-loss"?.08:0;
      st.concealed+=2400;
      if(mode==="local-loss")st.localLost=8;
      if(mode==="sender")st.changedSender=true;
    });
    const h=H(s);
    if(["moderate","repeat","observed-215"].includes(mode)){
      assert.equal(h.quality.target,1,mode);
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.audio.outboundLossLevel,4,"do not clear the independent speech hold");
      assert.equal(h.quality.audioCapBps,voice,"do not spend or change the speech allocation");
      assert.equal(h.quality.measuredMotionRetained,true);
      assert.ok(h.quality.videoFps>=(mode==="observed-215"?5:8)&&h.quality.videoFps<=10);
      const reserved=Math.max(h.voice.measuredWireBps,s.c.ucrVoiceWireBps(voice,h.voice.overheadBytes,h.voice.budgetPtime));
      assert.ok(reserved+28000+h.quality.videoFps*2*8*Math.max(160,h.voice.overheadBytes)<=s.bwe*(h.quality.videoFps>8?.75:.85));
      await s.step(1,st=>{st.remoteLoss=mode==="repeat"?15/256:0;st.remoteLost+=mode==="repeat"?4:0;st.concealed+=2400;});
      assert.equal(h.quality.target,1,"current measured receipt retains, not a cleared speech hold");
      await s.step(1,st=>{st.remoteLoss=.12;st.remoteLost+=8;});
      assert.equal(h.quality.measuredMotionRetained,false);
      assert.equal(h.quality.target,0,"actual severe loss ends retention");
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      if(mode==="missing"||mode==="stale"||mode==="excess-loss"||mode==="sender")
        assert.ok((h.quality.videoFps??0)<=10,mode+" stays within bounded base cadence");
      else
        assert.ok((h.quality.videoFps??0)<=5,mode);
    }
  }
});

await check("R15 current repaired route retains the already moving 24k picture under moderate independent video loss",async()=>{
  for(const mode of ["moderate","moderate-011","echo-retain","missing-motion","old-motion","wrong-pair","video-severe","speech-severe","queue","sender-changed","no-frames","camera-off"]){
    const s=audioQueue(senderWithFeedback(340570)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let sender="audio";
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    let phase=0,repairAt=0;
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:8,at:s.now,
      motionIngress:phase&&mode==="missing-motion"?null:{windows:3,sent:19,received:18,
        since:phase&&mode==="old-motion"?repairAt-500:s.now-750,at:s.now}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=340570;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,1,mode+" precondition");
    assert.equal(h.quality.videoCapBps,24000,mode+" precondition");
    repairAt=s.now;pc.__ucrRecoveredPath={at:repairAt,pairId:mode==="wrong-pair"?"old":"p",kind:"handover"};
    phase=1;
    if(mode==="sender-changed")sender="other";
    if(mode==="queue")s.bufferMs=500;
    if(mode==="no-frames")s.noVideo=true;
    if(mode==="camera-off")s.camera.enabled=false;
    await s.step(2,(st,i)=>{
      st.remoteLoss=mode==="speech-severe"?.12:10/256;
      if(mode!=="echo-retain"||i===0)st.remoteLost+=2;
      st.videoLoss=mode==="video-severe"?.09:8/256;st.concealed+=2400;
    });
    if(mode==="moderate"||mode==="moderate-011"||mode==="echo-retain"){
      assert.equal(h.quality.target,1,"moderate current path stays visible");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.video.lossCap,3,"keep actual video loss ceiling");
      assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.quality.videoProbe,false);
      assert.ok(h.quality.videoFps<=5,"never raise cadence during video loss");
      if(mode==="moderate-011"){
        // 0.11 is below the N=50 2-sigma bound around 5% random loss:
        // p_upper = 0.05 + 2*sqrt(0.05*0.95/50) = 0.11164. A single 0.11 RR
        // is therefore not statistically significant and must hold the base camera.
        await s.step(1,st=>{st.remoteLoss=.11;st.remoteLost+=8;});
        assert.equal(h.quality.target,1,"0.11 is within the N=50 2-sigma bound 0.11164 and holds the base camera");
        assert.equal(h.quality.videoCapBps,24000,"0.11 keeps the 24k base cap");
        assert.equal(h.quality.cameraArbiter.reason,"hold-non-congestive-loss","0.11 is held as non-congestive loss");
        assert.equal(h.quality.cameraArbiter.action,"hold","0.11 hold is reported as hold");
      }else{
        // The follow-up RR is 0.12, not the previous 0.11. packetMs=20 gives
        // remoteSampleCount=50, and one elevated report keeps the bound at
        // 0.05 + 2*sqrt(0.05*0.95/50) = 0.11164. 0.11 is at or below that
        // bound, so retainBase stays true and this drop assertion would fail.
        // 0.12 is above the bound (P(X>=6 of 50) ~= 0.0378) and drops.
        await s.step(1,st=>{st.remoteLoss=.12;st.remoteLost+=8;});
        assert.equal(h.quality.target,0);
      }
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
    }
  }
});

await check("R15 10–15 fps is earned only on an independently clean bounded picture",async()=>{
  for(const [mode,budget] of [["fresh",210000],["fresh",220000],["fresh",262274],["missing",262274],["stale",262274],["queue",262274],["severe",262274],["camera-off",262274]]){
    const s=audioQueue(senderWithFeedback(budget));
    s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      fast:mode==="missing"?null:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-(mode==="stale"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="queue")s.bufferMs=500;
    await s.step(2,st=>{st.bwe=budget;st.remoteLoss=mode==="severe"?.07:0;st.videoLoss=0;});
    const h=H(s);
    if(mode==="fresh"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.ok(h.quality.videoFps>=10&&h.quality.videoFps<=15, `budget ${budget}: ${h.quality.videoFps} fps`);
      if(budget===210000)assert.ok(h.quality.videoFps<15,"narrower measured budget cannot force 15 fps");
      assert.ok(h.voice.measuredWireBps+24000+4000+h.quality.videoFps*2*8*Math.max(160,h.voice.overheadBytes)<=budget*.8);
      await s.step(1,st=>{st.remoteLoss=.08;st.bufferMs=500;});
      assert.ok((H(s).quality.videoFps??0)<=5);
    }else if(mode==="missing"||mode==="stale") assert.ok((h.quality.videoFps??0)<=10,mode+" stays within bounded base cadence");
    else assert.ok((h.quality.videoFps??0)<=8,mode);
  }
});
await check("R15 a proven high-motion floor survives a cached clean report only on its exact live sender and budget",async()=>{
  for(const mode of ["cache","lower-budget","stale-report","missing-receipt","stale-receipt","new-sender","new-camera","fresh-loss","queue","background"]){
    const s=audioQueue(senderWithFeedback(262274)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let audioId="speech",videoId="camera",receipt=true,receiptAge=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:audioId,ssrc:17});
      Object.assign(rows.get("ov"),{id:videoId,pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>receipt?{flowing:1,delta:8,at:s.now,fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-receiptAge}}:null;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(2,st=>{st.bwe=262274;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),earned=h.quality.videoFps,speech=h.quality.audioCapBps;
    assert.equal(h.quality.videoCapBps,24000,mode+" initial cap");
    assert.equal(earned,15,mode+" earned cadence");
    s.reportTimestamp=s.now;s.videoTimestamp=s.now;
    if(mode==="new-sender")audioId="replacement";
    if(mode==="new-camera"){videoId="replacement-camera";pc.getSenders()[1].track={...s.camera};}
    if(mode==="missing-receipt")receipt=false;
    if(mode==="stale-receipt")receiptAge=1000;
    if(mode==="background")s.c.document.hidden=true;
    if(mode==="queue")s.bufferMs=500;
    if(mode==="fresh-loss"){s.reportTimestamp=null;s.remoteLoss=.08;s.remoteLost+=6;}
    await s.step(1,st=>{if(mode==="lower-budget")st.bwe=200000;});
    if(mode==="stale-report"||mode==="queue")await s.step(1);
    if(mode==="cache"){
      assert.equal(h.quality.videoFps,earned,"a clean cached RR with live receipts must not introduce a needless cadence oscillation");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,speech);
    }else if(mode==="lower-budget"){
      assert.ok(h.quality.videoFps<earned,"budget is recomputed even while retaining the earned cadence");
      assert.ok(Math.max(h.voice.measuredWireBps,s.c.ucrVoiceWireBps(h.quality.audioCapBps,h.voice.overheadBytes,h.voice.budgetPtime))+28000+h.quality.videoFps*2*8*Math.max(160,h.voice.overheadBytes)<=s.bwe*.8);
    }else if(mode==="stale-report"||mode==="missing-receipt"||mode==="stale-receipt"||mode==="new-sender"||mode==="background")
      assert.ok(h.quality.videoFps<=10,mode+" cannot reuse stale high-motion proof above the bounded base cadence");
    else assert.ok(h.quality.videoFps<=8,mode+" cannot reuse stale high-motion proof");
  }
});

await check("R21 independently earned cadence holds across a bounded fresh video repair",async()=>{
  for(const mode of ["live","narrow","stale","queue","severe-video"]){
    const s=audioQueue(senderWithFeedback(302274)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:3,delta:8,at:s.now,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-17},
      publisherMotion:{sent:38,received:38,since:s.now-950,at:s.now-(phase&&mode==="stale"?600:17)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(2,st=>{st.bwe=302274;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),earned=h.quality.videoFps;
    assert.equal(earned,15,mode+" precondition");
    assert.equal(h.quality.cadenceProof.independentHigh,true,mode+" independent proof");
    phase=1;
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?200000:302274;st.remoteLoss=.02;st.remoteLost+=1;
      st.videoLoss=mode==="severe-video"?.15:.04;st.videoLost+=1;
      if(mode==="queue")st.bufferMs=500;
    });
    if(mode==="live"){
      assert.equal(h.quality.videoCapBps,24000,JSON.stringify(h.quality.cadenceProof));
      assert.ok(h.quality.videoFps>10&&h.quality.videoFps<=earned,JSON.stringify(h.quality.cadenceProof));
      assert.equal(h.quality.cadenceProof.retainedRepairHigh,true);
    }else{
      assert.ok(h.quality.videoFps<=10,mode+JSON.stringify(h.quality.cadenceProof));
      assert.equal(h.quality.cadenceProof.retainedRepairHigh,false,mode);
    }
  }
});

await check("R15 gradual thumbnail cadence spends only the measured residual wire budget",async()=>{
  for(const [budget,fps] of [[201000,5],[203000,6],[207000,7],[209000,8]]){
    const s=audioQueue(senderWithFeedback(budget));s.cameraInitiallyFlowing=true;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now,fast:{windows:2,sent:25,received:25,at:s.now}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(1,st=>{st.bwe=budget;st.remoteLoss=.0390625;st.videoLoss=0;});
    const h=H(s), last=videoChanges(s).at(-1);
    assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
    assert.equal(h.quality.videoFps,fps,budget+": choose the highest bounded cadence that fits");
    assert.equal(last.maxBitrate,24000);assert.equal(last.maxFramerate,fps);
    if(fps>5){
      assert.equal(last.scaleResolutionDownBy,5);
      assert.ok(h.voice.measuredWireBps+24000+4000+fps*2*8*Math.max(160,h.voice.overheadBytes)<=budget*.8);
    }
    const speech=h.quality.audioCapBps;
    // At higher BWE, missing current receipts and unresolved loss must
    // never turn an earlier bounded cadence into a fresh wider admission.
    s.c.ucrRtpReceipt=()=>null;
    s.reportTimestamp=s.now;
    await s.step(1,st=>{st.bwe=262274;st.remoteLoss=.0390625;st.videoLoss=0;});
    assert.ok((H(s).quality.videoFps??0)<=Math.max(fps,10),"stale evidence cannot promote old admission above the bounded base cadence");
    await s.step(1,st=>{st.reportTimestamp=null;st.remoteLoss=.07;st.remoteLost+=5;st.bufferMs=500;});
    assert.ok((H(s).quality.videoFps??0)<=5,"real severe loss still revokes cadence");
    assert.ok(H(s).quality.audioCapBps>=speech,"video cannot spend the speech reserve");
  }
});
await check("R15 an isolated incoming concealment does not slow an already primed 24k camera on a strongly proven uplink",async()=>{
  for(const mode of ["directional","missing-proof","stale-proof","narrow","outbound-loss","local-loss","queue","severe-concealment","changed-sender"]){
    const s=audioQueue(senderWithFeedback(312622));s.cameraInitiallyFlowing=true;
    const stats=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await stats();Object.assign(rows.get("oa"),{id:s.changedSender?"changed":"audio",ssrc:17});rows.get("ia").packetsLost=s.localLost??0;return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      fast:mode==="missing-proof"?null:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-(mode==="stale-proof"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=mode==="narrow"?180000:312622;st.remoteLoss=0;st.videoLoss=0;st.concealed+=mode==="severe-concealment"?12000:6000;});
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{st.bwe=mode==="narrow"?180000:312622;st.remoteLoss=mode==="outbound-loss"?.02:0;
      st.concealed+=mode==="severe-concealment"?12000:6000;
      if(mode==="local-loss")st.localLost=8;
      if(mode==="changed-sender")st.changedSender=true;
    });
    const h=H(s), last=videoChanges(s).at(-1);
    if(mode==="directional"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.videoFps,8);assert.equal(last.maxBitrate,24000);assert.equal(last.scaleResolutionDownBy,5);
      await s.step(1,st=>{st.remoteLoss=.07;st.remoteLost=9;st.bufferMs=500;});
      assert.ok(H(s).quality.videoFps<=5,"real speech risk removes higher cadence immediately");
    }else assert.ok((h.quality.videoFps??5)<=5,mode+" cannot use directional exception");
  }
});
await check("R15 a reduced camera cannot jump to a wider old allocation during handover",async()=>{
  for(const mode of ["fresh","cached","second-switch","severe"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;
    s.cameraInitiallyFlowing=true;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,(st,i)=>{st.bwe=i?330000:NaN;st.remoteLoss=.027;st.videoLoss=0;});
    assert.equal(H(s).quality.videoCapBps,24000,mode+": existing bounded picture");
    const voice=H(s).quality.audioCapBps;
    const raw=pc.getStats;let route="mobile";
    pc.getStats=async()=>{const rows=await raw();rows.get("t").selectedCandidatePairId=route;rows.set(route,rows.get("p"));return rows;};
    s.bwe=3795733;s.remoteLoss=0;
    if(mode==="cached"){s.reportTimestamp=s.now;s.videoTimestamp=s.now;}
    await s.step(1);
    assert.equal(H(s).quality.videoCapBps,24000,mode+": current cap is not promotion evidence");
    await s.step(3);
    assert.equal(H(s).quality.videoCapBps,24000,mode+": still waiting for fresh proof");
    if(mode==="severe"){s.remoteLoss=.25;s.bwe=95000;}
    await s.step(1);
    if(mode==="fresh"||mode==="second-switch"){
      assert.equal(H(s).quality.videoCapBps,100000,"only one proven step above the former reduced cap");
      if(mode==="second-switch"){
        s.remoteLoss=.035;await s.step(1);
        route="wifi";s.remoteLoss=0;await s.step(1);
        assert.ok(H(s).quality.videoCapBps<=100000,"second route never starts above the base cap");
      }
    }else if(mode==="severe")assert.equal(H(s).quality.target,0,"fresh severe speech loss still has priority");
    else assert.equal(H(s).quality.videoCapBps,24000,"cached reports cannot promote");
    assert.ok(H(s).quality.audioCapBps>=voice || mode==="severe","video continuity cannot steal voice");
  }
});

await check("R15 keep a proven startup camera within measured residual capacity without a full 100k tier",async()=>{
  for(const mode of ["moderate","severe","narrow","missing-feedback"]){
    const s=audioQueue(senderWithFeedback(230668));
    s.cameraInitiallyFlowing=true;
    s.fixedPackets=true;
    s.c.ucrRtpReceipt=()=>({flowing:0,delta:0,at:s.now});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?150000:230668;
      st.remoteLoss=mode==="severe"?.05078125:.0390625;
      st.videoLoss=0;
      st.noFeedback=mode==="missing-feedback";
    });
    const h=H(s);
    if(mode==="moderate"){
      assert.equal(s.c.ucrNativeTierFor(230668,h.voice.overheadBytes,h.voice.budgetPtime,h.voice.measuredWireBps),0);
      assert.equal(h.quality.target,1,"current voice plus 24k camera fits despite no regular 100k video tier");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.videoProbe,false);
      assert.ok(h.voice.measuredWireBps+32000<=230668*.8);
    }else{
      assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R15 old held severe feedback must not restart the real severe-loss timer",async()=>{
  for(const current of [0,.0390625,.078125]){
    const s=audioQueue(senderWithFeedback(330000));
    s.remoteLost=0;
    await s.step(14);
    await s.step(1,st=>{st.remoteLoss=.078125;st.remoteLost=1;});
    const h=H(s);
    assert.equal(h.audio.outboundLossLevel,4);
    await s.step(8,st=>{st.remoteLoss=.078125;});
    assert.equal(h.audio.outboundLossLevel,4,"a held report is not clean evidence");
    assert.equal(h.last.cameraRecovery.feedback,"echo");
    assert.equal(h.last.cameraRecovery.cleanReportStreak,0);
    // Independent fresh evidence after the actual severe interval has aged
    // out. A moderate new report must not inherit the six-second echo timer.
    await s.step(1,st=>{st.remoteLoss=current;st.remoteLost+=1;});
    assert.equal(h.last.cameraRecovery.feedback,"independent");
    assert.equal(h.audio.outboundLossLevel,current>=.05?4:current>=.03?3:0,"severity belongs to independent current evidence");
    assert.ok(h.quality.videoCapBps<=100000,"no promotion on adverse feedback");
  }
});

await check("R15 the stationary peer retains a moving floor on the same moderate SFU observation, without duplicating loss",async()=>{
  for(const mode of ["held-new-count","held-echo","unknown","new-held","raw-loss","old-report","changed-sender","narrow-budget","local-pressure"]){
    const s=audioQueue(senderWithFeedback(320000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const stats=pc.getStats;let phase=0,sender="speech";
    pc.getStats=async()=>{const rows=await stats();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:8,at:s.now,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now},
      motionIngress:{windows:3,sent:37,received:37,since:s.now-750,at:s.now},
      directional:phase?{fraction:7,serial:phase===2&&mode==="new-held"?10:9,observedAt:s.now-100,receivedAt:s.now}:null,
      merge:!phase||phase===2&&mode==="unknown"?null:{raw:phase===2&&mode==="raw-loss"?7:0,merged:7,
        heldSerial:phase===2&&mode==="new-held"?10:9,reportSerial:10+phase,observedAt:s.now-(phase===2&&mode==="old-report"?2000:50),
        publisherGeneration:4n,publisherEpoch:7n}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=320000;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
    phase=1;await s.step(1,st=>{st.remoteLoss=7/256;st.remoteLost=2;});
    assert.equal(h.quality.target,1,mode+" first independent moderate report preserves current bounded picture");
    const first=s.now;
    phase=2;if(mode==="changed-sender")sender="new-speech";
    if(mode==="local-pressure")s.bufferMs=500;
    await s.step(1,st=>{
      st.remoteLoss=7/256;if(mode!=="held-echo")st.remoteLost+=1;
      if(mode==="narrow-budget")st.bwe=150000;
    });
    const retained=mode==="held-new-count"||mode==="held-echo";
    const sameObservation=retained||mode==="narrow-budget"||mode==="local-pressure";
    assert.equal(h.last.cameraRecovery.feedback,sameObservation?"echo":"independent",mode+" report identity");
    assert.equal(h.last.cameraRecovery.lossAgeMs,sameObservation?1000:0,mode+" only new measurements refresh independent loss");
    if(retained){
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.equal(h.quality.videoProbe,false);
      assert.equal(h.quality.borrowedLossRetained,true,mode);
      phase=3;await s.step(1,st=>{st.remoteLost+=1;});
      assert.equal(h.quality.borrowedLossRetained,false,"same held report must not extend original 1500 ms allowance");
    }else assert.equal(h.quality.borrowedLossRetained,false,mode);
  }
});

await check("R15 a proven held downstream report cannot renew independent severe loss when cumulative Chrome stats move",async()=>{
  // TCP +140ms trace: the wire report was raw=0 / merged=33, one held
  // downlink sample. A renewed publication is not a new loss interval.
  for(const mode of ["same-held","direction-expired","clean-successor","both-directions-missing","new-adverse-direction","new-subscriber-report","new-epoch","raw-loss","missing","stale","fraction-mismatch","sender-changed","regressed-report"]){
    const s=audioQueue(senderWithFeedback(330000));s.remoteLost=0;
    const stats=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await stats();Object.assign(rows.get("oa"),{id:s.changedSender?"other":"audio",ssrc:17});return rows;};
    let phase=0;
    s.c.ucrRtpReceipt=()=>phase===1||phase===2?{
      flowing:2,delta:19,at:s.now,
      fast:{windows:3,sent:19,received:19,since:s.now-750,at:s.now},
      directional:mode==="both-directions-missing"||phase===2&&mode==="direction-expired"?null:
        {fraction:phase===2&&mode==="clean-successor"?0:33,
          serial:phase===2&&["new-subscriber-report","new-adverse-direction","clean-successor"].includes(mode)?10:9,
          observedAt:s.now-100,receivedAt:s.now},
      merge:phase===2&&mode==="missing"?null:{raw:phase===2&&mode==="raw-loss"?1:0,
        merged:phase===2&&mode==="fraction-mismatch"?34:33,heldSerial:phase===2&&mode==="new-subscriber-report"?10:9,
        reportSerial:phase===2&&mode==="regressed-report"?10:10+phase,
        observedAt:s.now-(phase===2&&mode==="stale"?2000:50),publisherGeneration:4n,
        publisherEpoch:phase===2&&mode==="new-epoch"?8n:7n}
    }:null;
    await s.step(14);
    phase=1;
    await s.step(1,st=>{st.remoteLoss=33/256;st.remoteLost=1;});
    const h=H(s),first=s.now;
    assert.equal(h.audio.outboundLossLevel,4);
    phase=2;
    await s.step(1,st=>{st.remoteLoss=33/256;st.remoteLost+=1;if(mode==="sender-changed")st.changedSender=true;});
    assert.equal(h.audio.outboundLossLevel,4,"the same severe pressure still protects speech");
    assert.equal(h.last.cameraRecovery.cleanReportStreak,0,"duplicate report must never count as a clean observation");
    const duplicate=["same-held","direction-expired","clean-successor","both-directions-missing"].includes(mode);
    assert.equal(h.last.cameraRecovery.feedback,duplicate?"echo":"independent",mode);
    assert.equal(h.last.audioReportFresh,!duplicate,"all independent-measurement consumers must agree: "+mode);
    if(duplicate)assert.notEqual(h.voice.reason,"relayed-loss","one held downstream measurement cannot trigger a second independent speech loss experiment");
    assert.equal(h.last.cameraRecovery.lossAgeMs,duplicate?1000:0,mode);
    assert.equal(h.quality.borrowedLossRetained,false,"a severe or unavailable downstream is not a camera permit");
    if(mode==="clean-successor"){
      assert.equal(h.last.cameraRecovery.echoPressureAgeMs,null,"a clean successor cannot renew the historic severe hold");
      assert.equal(h.audio.outboundLossLevel,4,"existing independent speech hold stays in force");
    }
    assert.equal(h.quality.videoProbe,false);
    phase=3;
    s.reportTimestamp=s.now;
    await s.step(4);
    await s.step(1,st=>{st.reportTimestamp=st.now;st.remoteLoss=10/256;st.remoteLost+=1;});
    assert.equal(s.now-first,6000);
    assert.equal(h.last.cameraRecovery.feedback,"independent");
    assert.equal(h.audio.outboundLossLevel,duplicate?3:4,"new moderate RR cannot inherit a duplicate severe lifetime: "+mode);
    assert.ok(h.quality.videoCapBps<=100000,"never promote on adverse evidence");
  }
});

await check("R15 confirmed incoming speech recovery retires only its completed local loss hold",async()=>{
  for(const mode of ["clean","ongoing-loss","late-correction","counter-missing","duplicate-stats","changed-receiver","ambiguous-receiver","queue","concealment","hidden","checking","missing-playout","outbound-severe"]){
    const s=audioQueue(senderWithFeedback(320000)),pc=s.c.peer;
    s.remoteLost=0;
    let receiver="inbound-speech",reportAt=0,localLost=0,changed=false;
    const raw=pc.getStats;
    pc.getStats=async()=>{
      const rows=await raw(),audio=rows.get("ia");
      if(!(changed&&mode==="duplicate-stats"))reportAt=s.now;
      Object.assign(audio,{id:receiver,ssrc:17,timestamp:reportAt,packetsLost:localLost});
      if(changed&&mode==="counter-missing")delete audio.packetsLost;
      if(changed&&mode==="ambiguous-receiver")rows.set("ia2",{...audio,id:"other",ssrc:18,packetsReceived:0,packetsLost:0,totalSamplesReceived:0,jitterBufferEmittedCount:0,jitterBufferDelay:0});
      if(changed&&mode==="missing-playout")delete audio.jitterBufferEmittedCount;
      return rows;
    };
    await s.step(8);const h=H(s);
    await s.step(1,()=>{localLost=8;});
    assert.equal(h.audio.lossPressure,true,mode+" initial measured loss remains protected");
    for(let i=0;i<3;i++)await s.step(1,st=>{
      if(i===1){
        changed=true;
        if(mode==="changed-receiver")receiver="replacement";
        if(mode==="hidden")st.c.document.hidden=true;
        if(mode==="checking")st.pair="in-progress";
        if(mode==="queue")st.bufferMs=500;
      }
      if(mode==="ongoing-loss"&&i===1)localLost++;
      if(mode==="late-correction"&&i===1)localLost--;
      if(mode==="concealment"&&i===1)st.concealed+=4800;
      if(mode==="outbound-severe"&&i===1){st.remoteLoss=.25;st.remoteLost+=12;}
    });
    const clean=mode==="clean"||mode==="outbound-severe";
    assert.equal(h.audio.lossPressure,!clean,mode+" requires three distinct healthy current receive windows");
    if(mode==="outbound-severe"){
      assert.equal(h.audio.outboundLossLevel,4,"outbound severe hold is an independent guard");
      assert.equal(h.quality.target,0,"incoming recovery cannot authorize camera against severe outbound pressure");
    }
  }
});

await check("R15 local receive loss and NetEq use one current stats generation, not old cumulative totals",async()=>{
  const s=audioQueue(senderWithFeedback(320000)),pc=s.c.peer;
  s.remoteLost=0;
  let receiver="old",ssrc=17,offset=0,lost=0,reportAt=null;
  const raw=pc.getStats;
  pc.getStats=async()=>{const rows=await raw(),audio=rows.get("ia");
    Object.assign(audio,{id:receiver,ssrc,timestamp:reportAt??s.now,packetsReceived:s.aIn+offset,packetsLost:lost});
    return rows;
  };
  await s.step(8);const h=H(s);
  assert.equal(h.audio.freshPlayout,true);
  await s.step(1,()=>{receiver="replacement";ssrc=18;offset=400;lost=100;});
  assert.equal(h.audio.lossPressure,true,"ambiguous counter jump keeps immediate speech protection");
  assert.equal(h.audio.lossHoldAgeMs,null,"a replaced RTP counter with a larger historical loss total is not a measured interval");
  assert.equal(h.audio.freshPlayout,false,"no NetEq/audio proof across receiver generation");
  await s.step(1);
  assert.equal(h.audio.lossPressure,false,"a current comparable clean sample retires uncertainty, not a fictional hold");
  await s.step(1,()=>{lost+=8;});
  assert.equal(h.audio.lossPressure,true,"actual comparable current loss still starts the original hold");
  const original=s.now;reportAt=s.now;
  await s.step(6,()=>{lost+=8;}); // same stats timestamp, incompatible cached counters
  assert.equal(s.now-original,6000);
  assert.equal(h.audio.lossPressure,true,"current uncertain stats still protect speech");
  assert.equal(h.audio.lossUncertain,true);
  assert.equal(h.audio.lossHoldAgeMs,null,"stale report cannot repeatedly renew the original loss hold");
  assert.equal(h.audio.freshPlayout,false,"cached report cannot prove current speech");
  reportAt=null;
  await s.step(1); // long observation gap creates a fresh baseline rather than a mixed delta
  assert.equal(h.audio.lossPressure,false);
  await s.step(1,()=>{lost+=8;});
  assert.equal(h.audio.lossPressure,true,"new real comparable loss on current owner remains protected");
  assert.equal(h.audio.lossHoldAgeMs,0);
  await s.step(1,()=>{offset=-s.aIn;lost+=100;});
  assert.equal(h.audio.freshPlayout,false,"same-id received-counter rollback cannot prove new playout");
  assert.equal(h.audio.lossHoldAgeMs,1000,"rollback does not renew independently measured pressure");
  await s.step(3,()=>{s.concealed+=4800;});
  assert.equal(h.audio.lossPressure,true,"recent concealment cannot release a genuine loss hold");
  assert.equal(h.audio.lossHoldAgeMs,4000);
});

await check("R15 authenticated camera decode stall gets one early bounded decoder hint",async()=>{
  for(const mode of ["healthy","no-auth","screen-only","decode-advances","hidden","speech-loss","restart","absent"]){
    const s=audioQueue(senderWithFeedback(330000));
    s.remoteLost=0;
    s.c.receiveSubscriptionFingerprint=JSON.stringify([{participant:"remote",media_kind:1},{participant:"remote",media_kind:2}]);
    let decoded=0,bytes=0,packets=0;
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await raw();rows.set("video-in",{type:"inbound-rtp",kind:"video",bytesReceived:bytes,packetsReceived:packets,framesDecoded:decoded});return rows;};
    const hints=[];s.c.window.ucrRequestRemoteVideoKeyframe=reason=>{hints.push(reason);return true;};
    const progress=st=>{st.e2ee.openedVideo+=3;decoded+=3;bytes+=1000;packets+=3;st.c.window.__ucrVideoCounters.lastRenderedAt=st.now;};
    await s.step(4,progress);
    assert.ok(H(s).audio.freshPlayout);
    const stall=st=>{
      bytes+=1000;packets+=3;
      if(mode!=="no-auth")st.e2ee.openedVideo+=3;
      if(mode==="screen-only")st.e2ee.openedScreen=(st.e2ee.openedScreen||0)+3;
      if(mode==="decode-advances")decoded+=3;
      if(mode==="hidden")st.c.document.hidden=true;
      if(mode==="speech-loss"){st.remoteLoss=.08;st.remoteLost+=1;}
      if(mode==="restart")st.c.restarting=true;
      if(mode==="absent")st.c.ucrRemoteAbsentSince=st.now;
    };
    await s.step(1,stall);
    assert.equal(hints.filter(x=>x==="authenticated-decoder-stall").length,mode==="healthy"?1:0,mode);
    await s.step(1,stall);
    assert.equal(hints.filter(x=>x==="authenticated-decoder-stall").length,mode==="healthy"?1:0,"one hint per stall");
    if(mode==="healthy"){
      await s.step(1,progress);
      await s.step(1,stall);
      assert.equal(hints.filter(x=>x==="authenticated-decoder-stall").length,2,"new rendered evidence permits next episode");
      assert.equal(s.requests,0,"no local peer rebuild or audio mutation for early hint");
    }
  }
});


await check("R15 visual hold overlaps proven speech recovery instead of imposing a second pause",async()=>{
  for(const mode of ["current","missing-receipt","stale-receipt","wrong-sender","wrong-route","new-severe","queue","camera-off","new-video-loss","sender-at-expiry","receipt-at-expiry","repair-at-expiry"]){
    const s=audioQueue(senderWithFeedback(352010)),pc=s.c.peer;
    s.remoteLost=0;
    let senderId="proof-sender",videoReport=.15,videoLost=9;
    const raw=pc.getStats;
    pc.getStats=async()=>{
      const rows=await raw();
      Object.assign(rows.get("oa"),{id:senderId,ssrc:17});
      if(videoReport!==null)rows.set("rv",{type:"remote-inbound-rtp",kind:"video",fractionLost:videoReport,packetsLost:videoLost,timestamp:s.now});
      return rows;
    };
    videoReport=0;
    await s.step(8);
    await s.step(1,st=>{st.remoteLoss=.65;st.remoteLost+=33;videoReport=.15;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,0,mode+" severe speech stops camera");
    assert.equal(h.video.lossCap,1,mode);
    const repairAt=s.now;
    pc.__ucrRecoveredPath={at:repairAt,pairId:mode==="wrong-route"?"retired":"p",kind:"handover"};
    let expireReceipt=false;
    s.c.ucrRtpReceipt=()=>({flowing:10,delta:50,at:s.now,
      fast:mode==="missing-receipt"||expireReceipt?null:{since:repairAt,at:s.now-(mode==="stale-receipt"?900:0),windows:3,sent:37,received:37}});
    for(let i=0;i<5;i++){
      await s.step(1,st=>{
        st.remoteLoss=mode==="new-severe"&&i===4?.07:.02734375;st.remoteLost+=2;
        if(mode==="wrong-sender"&&i===3)senderId="replacement";
        if(mode==="queue"&&i===3)st.bufferMs=500;
        if(mode==="camera-off"&&i===3)st.camera.enabled=false;
        if(mode==="new-video-loss"&&i===4)videoLost++;
      });
      if(!["current","new-video-loss","new-severe","sender-at-expiry","receipt-at-expiry","repair-at-expiry"].includes(mode)||h.quality.target!==1)
        assert.equal(h.quality.target,0,mode+" visual loss hold must never be bypassed"); // Stage 1h: healthy speech may return the 24k base without a clean video RR
    }
    if(mode==="sender-at-expiry")senderId="replacement";
    if(mode==="receipt-at-expiry")expireReceipt=true;
    if(mode==="repair-at-expiry")pc.__ucrRecoveredPath={at:s.now,pairId:"p",kind:"handover"};
    await s.step(1,st=>{st.remoteLoss=.02734375;st.remoteLost+=2;});
    if(mode==="current"){
      assert.ok(h.video.lossCap<=4,"Stage 1h: video loss cap still limits tiers above the 24k base");
      assert.equal(h.quality.videoCapBps,24000,"returned base stays at 24k");
      assert.equal(h.quality.target,1,"already-earned current speech proof must not wait a second full window");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.quality.videoProbe,false);
      assert.ok(h.audio.outboundLossLevel>0,"ordinary current loss still guards promotion");
      await s.step(1,st=>{st.remoteLoss=.075;st.remoteLost+=4;});
      assert.equal(h.quality.target,1,"Stage 1h: 7.5% speech is below 8% and keeps the base picture while delivery is healthy");
    }else{
      if(["new-severe","new-video-loss"].includes(mode))assert.equal(h.quality.target,1,mode+" Stage 1h: 7% speech and video loss do not block the 24k base");
      else assert.equal(h.quality.target,0,mode+" cannot carry overlapping proof");
    }
  }
});

await check("R15 repaired route may resume only its 24k ceiling with current independent clean video report",async()=>{
  for(const mode of ["current","adverse","missing-video","stale-video","missing-speech","wrong-sender","changed-camera","severe-speech","queue"]){
    const s=audioQueue(senderWithFeedback(352010)),pc=s.c.peer;s.remoteLost=0;
    let senderId="proof-sender",videoId="camera",videoReport=0,videoLost=0,videoAt=null;
    const raw=pc.getStats;
    pc.getStats=async()=>{
      const rows=await raw();
      Object.assign(rows.get("oa"),{id:senderId,ssrc:17});
      Object.assign(rows.get("ov"),{id:videoId,pliCount:0});
      if(videoReport!==null)rows.set("rv",{type:"remote-inbound-rtp",kind:"video",fractionLost:videoReport,packetsLost:videoLost,timestamp:videoAt??s.now});
      else rows.delete("rv");
      return rows;
    };
    await s.step(8);
    await s.step(1,st=>{st.remoteLoss=.65;st.remoteLost+=33;videoReport=.15;videoLost+=9;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,0,mode);
    assert.equal(h.video.lossCap,1,mode);
    const repairAt=s.now;
    pc.__ucrRecoveredPath={at:repairAt,pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({flowing:10,delta:50,at:s.now,
      fast:mode==="missing-speech"?null:{since:repairAt,at:s.now,windows:3,sent:37,received:37}});
    for(let i=0;i<4;i++){
      await s.step(1,st=>{
        st.remoteLoss=mode==="severe-speech"&&i===3?.07:.02734375;st.remoteLost+=2;
        if(i===1&&mode==="stale-video"){videoReport=0;videoAt=s.now;}
        if(i===3){
          if(["current","missing-speech","wrong-sender","changed-camera","severe-speech","queue"].includes(mode))videoReport=0;
          if(mode==="missing-video")videoReport=null;
          if(mode==="wrong-sender")senderId="replacement";
          if(mode==="changed-camera")pc.getSenders()[1].track={...s.camera};
          if(mode==="queue")st.bufferMs=500;
        }
      });
    }
    assert.equal(h.video.lossCap,1,"original cap has not expired");
    if(mode==="current"){
      assert.equal(h.quality.target,1,"fresh current video RR cannot impose another visual hold");
      assert.equal(h.quality.videoCapBps,24000);assert.equal(h.quality.audioCapBps,voice);
      assert.equal(h.quality.cappedRecoveryFloor,true);assert.equal(h.quality.videoProbe,false);
      assert.ok(h.audio.outboundLossLevel>0);
      await s.step(1,st=>{st.remoteLoss=.075;st.remoteLost+=4;});
      assert.equal(h.quality.target,1,"Stage 1h: 7.5% speech is below 8% and keeps the base picture while delivery is healthy");
    }else{
      if(mode==="adverse"||mode==="missing-video"||mode==="stale-video"||mode==="severe-speech"){
        // Stage 1h: return to the 24k base does not require a clean video RR.
        assert.equal(h.quality.target,1,mode+" returns the 24k base on healthy speech without clean video");
        assert.equal(h.quality.videoCapBps,24000);
      }else{
      assert.equal(h.quality.cappedRecoveryFloor,false,mode);
      assert.equal(h.quality.target,0,mode);
      }
    }
  }
});

await check("R15 completed clean speech hold admits only a narrow proven camera floor without a second wait",async()=>{
  for(const mode of ["current","missing-receipt","stale-receipt","sender-changed","wrong-pair","renewed-loss","queue","narrow","hidden","camera-off","video-loss","missing-video"]){
    const s=audioQueue(harness({bwe:56000})),pc=s.c.peer;
    let route="p",sender="voice-sender",videoReport=0;s.remoteLost=0;
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();rows.set(route,rows.get("p"));rows.get("t").selectedCandidatePairId=route;
      Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      if(videoReport!==null)rows.set("rv",{type:"remote-inbound-rtp",kind:"video",fractionLost:videoReport,packetsLost:0,timestamp:s.now});return rows;};
    await s.step(12);
    route="mobile";s.bwe=470000;s.remoteLoss=.06;await s.step(2,st=>{st.remoteLost+=3;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,0,mode+" severe speech loss stops picture");
    const at=s.now;
    pc.__ucrRecoveredPath={at,pairId:mode==="wrong-pair"?"old":route,kind:"handover"};
    const over=h.voice.overheadBytes??160,ptime=h.voice.targetPtime;
    const reserve=Math.max(h.voice.measuredWireBps||0,s.c.ucrVoiceWireBps(Math.max(voice,h.voice.encoderBps||0),over,ptime));
    // Enough to add 24k picture + 8k margin but not the normal 100k camera.
    s.bwe=Math.ceil((reserve+50000)/.8);
    assert.ok(s.bwe*.85<reserve+100000,mode+" test must be narrow");
    s.c.ucrRtpReceipt=()=>({flowing:10,delta:50,at:s.now,
      fast:mode==="missing-receipt"?null:{since:at,at:s.now-(mode==="stale-receipt"?900:0),windows:3,sent:37,received:37}});
    await s.step(2,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    assert.equal(h.quality.target,0,mode+" two reports cannot release hold");
    if(mode==="sender-changed")sender="another";
    if(mode==="renewed-loss")s.remoteLoss=.08;
    if(mode==="queue")s.bufferMs=500;
    if(mode==="narrow")s.bwe=95000;
    if(mode==="hidden")s.c.document.hidden=true;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="video-loss")videoReport=.08;
    if(mode==="missing-video")videoReport=null;
    await s.step(1,st=>{st.remoteLost+=1;});
    if(mode==="current"){
      assert.equal(h.audio.outboundLossPressure,false,"existing speech hold releases");
      assert.equal(h.quality.target,1,"do not wait another full window after exact clean recovery proof");
      assert.equal(h.quality.videoCapBps,24000,"only the base floor, never full tier");
      assert.equal(h.quality.audioCapBps,24000,"clean speech releases the FEC floor");
      assert.equal(h.quality.videoProbe,false);
      await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost+=3;st.bwe=95000;});
      assert.equal(h.quality.target,0,"fresh severe loss still sheds optional video");
    }else assert.equal(h.quality.target,0,mode+" cannot use narrow completion");
  }
});

await check("R15 release of a completed speech hold survives one busy camera mutation, but not changed evidence",async()=>{
  for(const mode of ["same-route-narrow","same-route","cached","route-changed","sender-changed","repair-changed","new-loss","queue","camera-off","hidden","expired"]){
    const s=audioQueue(harness({bwe:56000})),pc=s.c.peer;
    let route="p",sender="voice-sender";s.remoteLost=0;
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();rows.set(route,rows.get("p"));rows.get("t").selectedCandidatePairId=route;
      Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      rows.set("rv",{type:"remote-inbound-rtp",kind:"video",fractionLost:0,packetsLost:0,timestamp:s.now});return rows;};
    await s.step(12);
    route="mobile";s.bwe=470000;s.remoteLoss=.06;await s.step(2,st=>{st.remoteLost+=3;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,0);
    const at=s.now;pc.__ucrRecoveredPath={at,pairId:route,kind:"handover"};
    if(mode==="same-route-narrow"){
      const reserve=Math.max(h.voice.measuredWireBps||0,s.c.ucrVoiceWireBps(Math.max(voice,h.voice.encoderBps||0),h.voice.overheadBytes??160,h.voice.targetPtime));
      s.bwe=Math.ceil((reserve+50000)/.8);
      assert.ok(s.bwe*.85<reserve+100000);
    }
    s.c.ucrRtpReceipt=()=>({flowing:10,delta:50,at:s.now,fast:{since:at,at:s.now,windows:3,sent:37,received:37}});
    await s.step(2,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    assert.equal(h.quality.target,0);
    const video=pc.getSenders()[1],setParams=video.setParameters;
    let finish;
    video.setParameters=p=>new Promise(resolve=>{finish=()=>resolve(setParams(p));});
    const mutation=s.c.window.__ucrApplyNativeCameraIntent();
    assert.equal(typeof finish,"function",mode);
    await s.step(1,st=>{st.remoteLost+=1;});
    assert.equal(h.audio.outboundLossPressure,false,"three independent clean reports released speech hold");
    assert.equal(h.quality.target,0,"camera mutation still serializes application");
    if(mode==="expired")await s.step(3);
    finish();await mutation;video.setParameters=setParams;
    if(mode==="cached")s.reportTimestamp=s.now;
    if(mode==="route-changed")route="other";
    if(mode==="sender-changed")sender="another";
    if(mode==="repair-changed")pc.__ucrRecoveredPath={at:s.now,pairId:route,kind:"handover"};
    if(mode==="queue")s.bufferMs=500;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="new-loss")s.remoteLoss=.08;
    if(mode==="hidden")s.c.document.hidden=true;
    await s.step(1,st=>{if(mode!=="cached")st.remoteLost+=1;});
    assert.equal(h.quality.target,mode.startsWith("same-route")||mode==="new-loss"?1:0,mode); // Stage 1h: one 8% report with proved delivery is the allowed single spike
    if(mode.startsWith("same-route")){
      assert.equal(h.quality.videoCapBps,mode.endsWith("narrow")?24000:100000,"only the base tier actual="+h.quality.videoCapBps+" voice="+h.quality.audioCapBps+" bwe="+s.bwe);
      assert.ok(h.quality.audioCapBps>=24000,"no speech reduction");
      assert.equal(h.quality.videoProbe,false);
      await s.step(1,st=>{st.remoteLoss=.08;st.remoteLost+=3;st.bwe=95000;});
      assert.equal(h.quality.target,0,"renewed severe loss still turns video off");
    }
  }
});

await check("R15 remote-side handover does not impose a second speech hold on a stationary camera",async()=>{
  for(const mode of ["stationary","missing-ingress","stale-ingress","other-sender","other-track","other-pair","queue","renewed-loss","hidden","camera-off","cached"]){
    const s=audioQueue(senderWithFeedback(260000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let audioId="speech",route="p",receipt=true,receiptAge=0;
    pc.getStats=async()=>{const rows=await raw();rows.set(route,rows.get("p"));rows.get("t").selectedCandidatePairId=route;
      Object.assign(rows.get("oa"),{id:audioId,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>receipt?{flowing:10,delta:8,at:s.now,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-receiptAge}}:null;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(2,st=>{st.bwe=260000;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,1,mode+" initial camera");
    await s.step(1,st=>{st.remoteLoss=.3;st.remoteLost+=15;});
    assert.equal(h.quality.target,0,mode+" genuine severe speech still stops picture");
    await s.step(2,st=>{st.remoteLoss=0;st.remoteLost+=1;});
    assert.equal(h.quality.target,0,mode+" two clean reports cannot release speech hold");
    if(mode==="missing-ingress")receipt=false;
    if(mode==="stale-ingress")receiptAge=1000;
    if(mode==="other-sender")audioId="replacement";
    if(mode==="other-track")pc.getSenders()[1].track={...s.camera};
    if(mode==="other-pair")route="other";
    if(mode==="queue")s.bufferMs=500;
    if(mode==="renewed-loss")s.remoteLoss=.08;
    if(mode==="hidden")s.c.document.hidden=true;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="cached")s.reportTimestamp=s.now;
    await s.step(1,st=>{if(mode!=="cached")st.remoteLost+=1;});
    assert.equal(h.quality.target,mode==="stationary"?1:0,mode+" observed audio pressure "+h.audio.outboundLossPressure+" cap "+h.quality.videoCapBps);
    if(mode==="stationary"){
      assert.equal(h.quality.videoCapBps,24000,"only previously admitted reduced picture");
      assert.ok(h.quality.audioCapBps>=voice,"never reduce existing voice cap");
      assert.equal(h.quality.videoProbe,false);
      await s.step(1,st=>{st.remoteLoss=.3;st.remoteLost+=15;});
      assert.equal(h.quality.target,0,"new severe loss ends this proof immediately");
    }
  }
});

await check("R15 quality transition preserves earned movement before spending extra detail",async()=>{
  for(const mode of ["current","cached","budget-drop","missing-receipt","changed-sender","speech-pressure"]){
    const s=audioQueue(senderWithFeedback(312632)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let audioId="speech",videoId="camera",receipt=true;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:audioId,ssrc:17});
      Object.assign(rows.get("ov"),{id:videoId,pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>receipt?{flowing:4,delta:8,at:s.now,
      fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now}}:null;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.remoteLoss=0;st.videoLoss=0;});
    await s.step(2,st=>{st.bwe=312632;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),pre=h.quality.videoFps;
    assert.equal(h.quality.videoCapBps,24000,mode+" initial bounded cap");
    assert.ok(pre>8,mode+" initial proven movement");
    await s.step(1,st=>{st.bwe=312632;st.remoteLoss=0;st.videoLoss=0;});
    assert.equal(h.quality.target,1,mode);
    assert.ok(h.quality.videoCapBps>24000,mode+" should release detail when the path proves it");
    assert.equal(h.quality.videoFps,pre,mode+" cap release must not cut earned movement");
    const before=h.quality.audioCapBps;
    const reserve=Math.max(h.voice.measuredWireBps,s.c.ucrVoiceWireBps(before,h.voice.overheadBytes,h.voice.budgetPtime));
    assert.ok(reserve+h.quality.videoCapBps+4000+h.quality.videoFps*2*8*Math.max(160,h.voice.overheadBytes)<=s.bwe*.8);
    if(mode==="cached"||mode==="missing-receipt"||mode==="changed-sender")s.reportTimestamp=s.now;
    if(mode==="missing-receipt")receipt=false;
    if(mode==="changed-sender")videoId="replacement";
    if(mode==="speech-pressure")s.bufferMs=500;
    await s.step(mode==="speech-pressure"?2:1,st=>{if(mode==="budget-drop")st.bwe=200000;});
    if(mode==="current"||mode==="cached")assert.equal(h.quality.videoFps,pre,mode+" no oscillation");
    else if(mode==="budget-drop")assert.ok(h.quality.videoFps<=pre,mode+" recalculate available wire");
    else assert.ok(h.quality.videoFps<=8,mode+" invalid evidence revokes high cadence");
  }
});

await check("R15 a single proven sparse video packet loss cannot blank an advancing bounded camera",async()=>{
  for(const mode of ["single","second-loss","two-packets","unknown-counter","stale-motion","wrong-sender","voice-severe","video-severe","camera-off","no-progress"]){
    const s=audioQueue(senderWithFeedback(232609)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,videoId="camera",videoLost=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:videoId,pliCount:0});if(s.noAudioReport)rows.delete("ra");
      if(rows.has("rv")&&!(phase&&mode==="unknown-counter"))rows.get("rv").packetsLost=videoLost;
      return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:2,delta:8,at:s.now,
      fast:phase?null:{windows:2,sent:25,received:24,since:s.now-700,at:s.now},
      motionIngress:{windows:phase?3:2,sent:phase?37:25,received:phase?35:24,since:s.now-750,
        at:s.now-(phase&&mode==="stale-motion"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=232609;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=13/256;st.remoteLost=4;st.videoLoss=0;});
    const h=H(s),pre=h.quality.videoFps;
    assert.equal(h.quality.videoCapBps,24000,mode+" first bounded picture");
    assert.equal(h.quality.target,1,mode);
    assert.ok(pre>=5&&pre<=15,mode+" already moving picture");
    const voice=h.quality.audioCapBps;phase=1;
    if(mode==="wrong-sender")videoId="new-camera";
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="no-progress")await s.step(2,st=>{st.noVideo=true;st.videoTimestamp=s.now-2000;});
    videoLost=mode==="two-packets"?2:1;
    await s.step(1,st=>{st.remoteLoss=mode==="voice-severe"?.12:10/256;st.remoteLost+=2;
      st.videoLoss=mode==="video-severe"?.39:51/256;});
    if(mode==="single"||mode==="second-loss"){
      assert.equal(h.quality.target,1,mode+" already advancing camera must stay visible");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.video.lossCap,1,"severe percentage still restricts resolution");
      assert.equal(h.quality.sparseVideoRetained,true);
      assert.ok(h.quality.videoFps<=Math.min(pre,8),"loss must not earn higher cadence");
      assert.equal(h.quality.audioCapBps,voice);
      if(mode==="second-loss")videoLost++;
      await s.step(1,st=>{st.remoteLoss=10/256;st.videoLoss=mode==="second-loss"?51/256:0;});
      assert.equal(h.quality.sparseVideoRetained,false,"a second report may not extend the sparse exception");
      if(mode==="second-loss")assert.equal(h.quality.target,1,"Stage 1h: a second adverse video report caps quality but does not stop the base picture");
    }else{
      assert.equal(h.quality.sparseVideoRetained,false,mode);
      if(!["two-packets","unknown-counter","video-severe"].includes(mode))assert.equal(h.quality.target,0,mode+" must not retain an unsupported camera");
      else assert.equal(h.quality.target,1,mode+" Stage 1h: video packet loss does not stop the base picture while speech and delivery hold");
    }
  }
});

await check("R15 an existing measured floor survives modest camera loss without granting promotion",async()=>{
  for(const mode of ["moderate","excess-loss","stale-ingress","wrong-camera","queue","severe-speech"]){
    const s=audioQueue(senderWithFeedback(309360));s.cameraInitiallyFlowing=true;let phase=0,videoId="video";
    const raw=s.c.peer.getStats;
    s.c.peer.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:videoId,pliCount:0});if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:2,delta:8,at:s.now,
      fast:{windows:2,sent:25,received:25,since:s.now-700,at:s.now},
      motionIngress:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-(phase&&mode==="stale-ingress"?1000:0)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=309360;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=5/256;st.remoteLost=1;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.videoCapBps,24000,mode);
    phase=1;if(mode==="wrong-camera")videoId="replacement";
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{st.remoteLoss=mode==="severe-speech"?.12:2/256;st.remoteLost+=1;
      st.videoLoss=mode==="excess-loss"?.08:3/256;});
    if(mode==="moderate"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.equal(h.quality.videoProbe,false);
      assert.equal(h.quality.measuredMotionRetained,true);
    }else assert.equal(h.quality.measuredMotionRetained,false,mode);
  }
});

await check("R15 actual downstream interval preserves a sparse camera despite the synthetic RR counter",async()=>{
  for(const mode of ["single","concealment-moderate","concealment-severe","bad-denominator","stale","wrong-fraction","severe-speech","missing"]){
    const s=audioQueue(senderWithFeedback(260000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});
      if(s.noAudioReport)rows.delete("ra");
      if(rows.has("rv"))rows.get("rv").packetsLost=0; // synthetic SFU video RR: never the actual subscriber counter
      return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:2,delta:8,at:s.now,
      fast:{windows:2,sent:25,received:24,since:s.now-700,at:s.now},
      motionIngress:{windows:3,sent:37,received:35,since:s.now-750,at:s.now},
      video:phase&&mode!=="missing"?{serial:7,fraction:mode==="wrong-fraction"?41:51,expected:5,lost:mode==="bad-denominator"?2:1,observedAt:s.now-(mode==="stale"?2000:50)}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=260000;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=13/256;st.remoteLost=4;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.videoCapBps,24000,mode);
    phase=1;
    await s.step(1,st=>{st.remoteLoss=mode==="severe-speech"?.12:10/256;st.remoteLost+=2;st.videoLoss=51/256;
      if(mode==="concealment-moderate")st.concealed+=2726;
      if(mode==="concealment-severe")st.concealed+=9600;});
    if(mode==="single"||mode==="concealment-moderate"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.equal(h.quality.sparseVideoRetained,true);
      assert.equal(h.quality.sparseVideoInterval.lost,1);
    }else if(["bad-denominator","wrong-fraction","stale","missing"].includes(mode))assert.equal(h.quality.target,1,mode+" Stage 1h: video interval loss does not stop the base picture");
    else assert.equal(h.quality.target,0,mode);
  }
});


await check("R15 old bounded camera evidence survives one compensated receipt boundary under clean current speech",async()=>{
  for(const mode of ["fresh","fresh-historic-severe","echo-historic-severe","held-clean","missing-receipt","stale","raw-loss","adverse-direction","sender","queue","severe"]){
    const s=audioQueue(senderWithFeedback(310000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,sender="speech";
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:12,delta:8,at:s.now,
      fast:{windows:3,sent:37,received:phase===2?38:37,since:s.now-750,at:s.now},
      motionIngress:phase===2?null:{windows:3,sent:38,received:37,since:s.now-750,at:s.now},
      retainedMotionIngress:phase===2&&mode!=="missing-receipt"?{windows:3,sent:38,received:37,since:s.now-950,at:s.now-(mode==="stale"?600:200)}:null,
      directional:phase===2&&mode==="adverse-direction"?{fraction:31,serial:9,observedAt:s.now-100,receivedAt:s.now}:null,
      merge:phase===2?{raw:mode==="raw-loss"?1:0,merged:1,heldSerial:9,reportSerial:12,observedAt:s.now-100,
        publisherGeneration:4n,publisherEpoch:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=310000;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=(mode.endsWith("historic-severe")?13:5)/256;st.remoteLost=1;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
    pc.__ucrRecoveredPath={at:s.now-3000,pairId:"p",kind:"handover"};
    phase=1;await s.step(1,st=>{st.remoteLoss=0;});
    if(!mode.startsWith("fresh"))await s.step(1,st=>{st.remoteLoss=1/256;st.remoteLost++;});
    assert.equal(h.quality.target,1,mode+" pre-boundary");
    const fps=h.quality.videoFps;
    phase=2;if(mode==="sender")sender="replacement";
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{
      st.remoteLoss=mode.startsWith("fresh")?0:mode==="severe"?.12:1/256;
      if(mode==="severe")st.remoteLost+=5;
    });
    if(mode.startsWith("fresh")||mode==="held-clean"){
      // Fresh independent clean or authenticated sub-percent held report
      // is only retention: do not increase cadence or camera payload.
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.ok(h.quality.videoFps<=fps);
      assert.equal(h.quality.videoProbe,false);
      assert.equal(h.quality.measuredMotionRetained,true,mode);
      if(mode==="fresh-historic-severe")assert.equal(h.audio.outboundLossLevel,4,"do not clear prior severe speech guard");
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      if(mode==="severe")assert.equal(h.quality.target,0,mode);
    }
  }
});


await check("R15 authenticated repeated held moderate speech RR keeps only the already-proven picture",async()=>{
  for(const mode of ["same-held","same-held-severe","expired-severe","raw-loss-severe","new-held-severe","wrong-direction","new-downlink","wrong-epoch","raw-loss","missing-merge","stale-ingress","changed-sender","severe","expired"]){
    const s=audioQueue(senderWithFeedback(282291)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,sender="speech",reportAt=0;
    const fraction=mode.endsWith("-severe")?16:10;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:3,delta:8,at:s.now,publisherGeneration:4n,
      publisherEpoch:phase===2&&mode==="wrong-epoch"?8n:7n,
      fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now},
      motionIngress:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-(phase===2&&mode==="stale-ingress"?1000:0)},
      directional:phase?{fraction:phase===2&&mode==="wrong-direction"?11:fraction,serial:phase===2&&(mode==="new-downlink"||mode==="new-held-severe")?10:9,observedAt:reportAt,receivedAt:s.now}:null,
      merge:phase===2&&mode!=="missing-merge"?{raw:mode==="raw-loss"||mode==="raw-loss-severe"?1:0,merged:fraction,heldSerial:mode==="new-held-severe"?10:9,reportSerial:12,
        observedAt:s.now-25,publisherGeneration:4n,publisherEpoch:mode==="wrong-epoch"?8n:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=282291;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=5/256;st.remoteLost=1;st.videoLoss=0;});
    phase=1;reportAt=s.now+1000-282;
    await s.step(1,st=>{st.remoteLoss=fraction/256;st.remoteLost+=1;});
    const h=H(s),voice=h.quality.audioCapBps,fps=h.quality.videoFps;
    assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000,mode);
    assert.equal(h.quality.measuredMotionRetained,true,mode+" pre-boundary");
    phase=2;if(mode==="changed-sender")sender="replacement";
    await s.step(1,st=>{if(mode==="severe"){st.remoteLoss=.12;st.remoteLost+=8;}});
    if(["same-held","expired","same-held-severe","expired-severe"].includes(mode)){
      assert.equal(h.quality.target,1,mode);
      assert.equal(h.quality.videoCapBps,24000);assert.equal(h.quality.audioCapBps,voice);
      assert.ok(h.quality.videoFps<=fps);assert.equal(h.quality.videoProbe,false);
      assert.equal(h.audio.outboundLossLevel,mode.endsWith("-severe")?4:3,"speech hold stays adverse");
      assert.equal(h.quality.measuredMotionRetained,true);
      if(mode==="expired"||mode==="expired-severe"){
        await s.step(1);
        assert.equal(h.quality.measuredMotionRetained,false,"echo never renews original proof");
      }
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      if(mode==="severe")assert.equal(h.quality.target,0,mode);
    }
  }
});

await check("R15 canonical publisher motion preserves only the exact prior held 24k picture",async()=>{
  for(const mode of ["exact","missing","loss","stale","old-window","wrong-epoch","wrong-held","adverse-direction","raw-loss","sender","camera-off","severe-speech","local-loss","expired"]){
    const s=audioQueue(senderWithFeedback(282291)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,sender="speech",reportAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});rows.get("ia").packetsLost=s.localLost??0;return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:3,delta:8,at:s.now,publisherGeneration:4n,
      publisherEpoch:phase===2&&mode==="wrong-epoch"?8n:7n,
      fast:phase===2?null:{windows:3,sent:38,received:38,since:s.now-750,at:s.now},
      motionIngress:phase===2?null:{windows:3,sent:38,received:38,since:s.now-750,at:s.now},
      motionSample:phase===2?{sent:13,received:15,since:s.now-250,at:s.now}:null,
      publisherMotion:phase===2&&mode!=="missing"?{sent:38,received:mode==="loss"?37:38,
        since:s.now-(mode==="old-window"?1200:750),at:s.now-(mode==="stale"?451:20)}:null,
      directional:phase?{fraction:phase===2&&mode==="adverse-direction"?25:1,serial:9,observedAt:reportAt,receivedAt:s.now}:null,
      merge:phase===2?{raw:mode==="raw-loss"?1:0,merged:1,heldSerial:mode==="wrong-held"?10:9,reportSerial:12,
        observedAt:s.now-25,publisherGeneration:4n,publisherEpoch:mode==="wrong-epoch"?8n:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=282291;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=5/256;st.remoteLost=1;st.videoLoss=0;});
    phase=1;reportAt=s.now+1000-282;
    await s.step(1,st=>{st.remoteLoss=1/256;st.remoteLost+=1;});
    const h=H(s),voice=h.quality.audioCapBps,fps=h.quality.videoFps;
    assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000,mode);
    assert.equal(h.quality.measuredMotionRetained,true,mode+" initial independent admission");
    phase=2;if(mode==="sender")sender="replacement";if(mode==="camera-off")s.camera.enabled=false;
    await s.step(1,st=>{if(mode==="severe-speech"){st.remoteLoss=.12;st.remoteLost+=8;}if(mode==="local-loss")st.localLost=10;});
    if(mode==="exact"||mode==="expired"){
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.publisherMotionRetained,true,"same existing floor must keep its exact certified motion rather than falling to the 5fps fallback");
      assert.equal(h.quality.measuredMotionRetained,true);assert.ok(h.quality.videoFps>5,"same previously earned moving camera stays above the generic 5fps fallback");assert.equal(h.quality.audioCapBps,voice);
      assert.ok(h.quality.videoFps<=fps);assert.equal(h.quality.videoProbe,false);
      assert.equal(h.audio.outboundLossLevel,1,"old independent hold is unchanged");
      assert.equal(h.last.cameraRecovery.cleanReportStreak,1);
      if(mode==="expired"){await s.step(1);assert.equal(h.quality.publisherMotionRetained,false,"no lease renewal");}
    }else {assert.equal(h.quality.publisherMotionRetained,false,mode);if(mode==="local-loss")assert.equal(h.audio.lossPressure,true);}
  }
});

await check("R15 verified outgoing camera survives one exact fresh RR at a rebuilt receipt boundary",async()=>{
  for(const mode of ["clean-fast","short-interval","stale-floor","stale-sample","missing-sample","missing-merge","wrong-epoch",
    "wrong-publisher","new-repair","new-audio","new-camera","video-loss","raw-mismatch","held","wrong-direction","lost-sample",
    "surplus","old-sample","queue","narrow","local-loss","camera-off","paused","expired"]){
    const s=audioQueue(senderWithFeedback(315474)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,audio="speech",camera="camera",proofAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:audio,ssrc:17});
      Object.assign(rows.get("ov"),{id:camera,pliCount:0});rows.get("ia").packetsLost=s.localLost??0;
      if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:3,delta:8,at:s.now,publisherGeneration:phase===2&&mode==="wrong-publisher"?5n:4n,
      publisherEpoch:phase===2&&mode==="wrong-epoch"?8n:7n,
      motionIngress:phase===2?null:{windows:3,sent:38,received:38,since:s.now-(phase===1&&mode==="stale-floor"?1000:750),at:s.now-(phase===1&&mode==="stale-floor"?400:0)},
      fast:phase===2&&mode==="clean-fast"?{windows:3,sent:37,received:38,since:s.now-750,at:s.now-153}:null,
      motionSample:phase===2&&mode!=="missing-sample"?{sent:12,received:mode==="lost-sample"?9:mode==="surplus"?14:12,
        since:mode==="old-sample"?proofAt-1:s.now-250,at:s.now-(mode==="stale-sample"?500:10)}:null,
      directional:phase===2&&mode==="wrong-direction"?{fraction:31,serial:9,observedAt:s.now-50,receivedAt:s.now}:null,
      merge:phase===2&&mode!=="missing-merge"?{raw:mode==="raw-mismatch"?7:mode==="clean-fast"?0:5,
        merged:mode==="clean-fast"?0:5,heldSerial:mode==="held"?9:0,reportSerial:12,observedAt:s.now-11,
        publisherGeneration:mode==="wrong-publisher"?5n:4n,publisherEpoch:mode==="wrong-epoch"?8n:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=315474;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=16/256;st.remoteLost=4;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,1,mode+" initial");
    pc.__ucrRecoveredPath={at:s.now-3000,pairId:"p",kind:"handover"};
    phase=1;
    await s.step(1,st=>{st.remoteLoss=5/256;st.remoteLost++;});
    assert.equal(h.quality.target,1,mode+" previous proven floor");
    assert.equal(h.quality.measuredMotionRetained,true,mode+" previous receipt");
    const fps=h.quality.videoFps;proofAt=s.now;
    if(mode==="paused"){
      await s.step(1,st=>{st.remoteLoss=.12;st.remoteLost+=8;});
      assert.equal(h.quality.target,0,"actual new severe speech report must stop the camera");
    }
    phase=2;
    if(mode==="new-audio")audio="speech-next";
    if(mode==="new-camera"){camera="camera-next";pc.getSenders()[1].track={...s.camera};}
    if(mode==="new-repair")pc.__ucrRecoveredPath={at:s.now-100,pairId:"p",kind:"handover"};
    if(mode==="queue")s.bufferMs=500;
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="stale-floor")s.now+=200;
    await s.step(1,st=>{st.remoteLoss=mode==="clean-fast"?0:5/256;st.remoteLost+=mode==="clean-fast"?0:1;
      if(mode==="video-loss")st.videoLoss=.2;
      if(mode==="narrow")st.bwe=150000;
      if(mode==="local-loss")st.localLost=8;
    });
    if(["clean-fast","short-interval","expired"].includes(mode)){
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.motionFloorBridge,true,mode);
      assert.equal(h.quality.audioCapBps,voice);assert.ok(h.quality.videoFps<=fps);
      assert.equal(h.quality.videoProbe,false);assert.equal(h.audio.outboundLossLevel,4);
      if(mode==="expired"){
        await s.step(1,st=>{st.remoteLoss=5/256;st.remoteLost++;});
        assert.equal(h.quality.motionFloorBridge,false,"never renew the original lease with another single sample");
      }
    }else {
      assert.equal(h.quality.motionFloorBridge,false,mode);
      if(mode==="paused")assert.equal(h.quality.target,0,"one receipt interval cannot admit a stopped camera");
    }
  }
});

await check("R15 bounded camera tolerates proved one-way moderate loss only with intact authenticated receive speech",async()=>{
  for(const mode of ["moderate","severe","concealment","stale-stats","changed-receiver","ambiguous-receiver","no-receipt","queue","narrow","paused"]){
    const s=audioQueue(senderWithFeedback(315474)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,localLost=0,receiver="inbound-speech",receivedAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});
      if(!(phase===2&&mode==="stale-stats"))receivedAt=s.now;
      Object.assign(rows.get("ia"),{id:receiver,ssrc:18,timestamp:receivedAt,packetsLost:localLost});
      if(phase===2&&mode==="ambiguous-receiver")rows.set("ia2",{...rows.get("ia"),id:"other",ssrc:19,packetsReceived:0,packetsLost:0,totalSamplesReceived:0,jitterBufferEmittedCount:0});
      if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>phase===2&&mode==="no-receipt"?null:{flowing:3,delta:8,at:s.now,publisherGeneration:4n,publisherEpoch:7n,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-10},
      motionIngress:{windows:3,sent:37,received:36,since:s.now-750,at:s.now-10}};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=315474;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=16/256;st.remoteLost=4;st.videoLoss=0;});
    const h=H(s),voice=h.quality.audioCapBps;assert.equal(h.quality.target,1,mode+" initial");
    pc.__ucrRecoveredPath={at:s.now-3000,pairId:"p",kind:"handover"};
    phase=1;await s.step(1,st=>{st.remoteLoss=5/256;st.remoteLost++;});
    assert.equal(h.quality.measuredMotionRetained,true,mode+" previous admitted floor");
    const fps=h.quality.videoFps;
    if(mode==="paused")await s.step(1,st=>{st.remoteLoss=.2;st.remoteLost+=10;});
    phase=2;if(mode==="changed-receiver")receiver="other";
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{st.remoteLoss=12/256;st.remoteLost+=2;localLost+=mode==="severe"?10:3;
      if(mode==="concealment")st.concealed+=4800;
      if(mode==="narrow")st.bwe=150000;});
    assert.equal(h.audio.lossPressure,true,mode+" original local speech protection remains");
    if(mode==="moderate"){
      assert.equal(h.quality.measuredMotionRetained,true,mode);
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.ok(h.quality.videoFps<=fps);
      assert.equal(h.quality.videoProbe,false);assert.equal(h.audio.outboundLossLevel,4);
      await s.step(1,()=>{localLost+=10;});
      assert.equal(h.quality.measuredMotionRetained,false,"new severe receive loss ends retention");
    }else{
      assert.equal(h.quality.measuredMotionRetained,false,mode);
      if(mode==="paused")assert.equal(h.quality.target,0,"cannot admit stopped camera");
    }
  }
});

await check("R15 old held report after two actual clean observations retains the authentic clean streak without granting a third",async()=>{
  for(const mode of ["exact","wrong-epoch","wrong-held","new-raw","missing-clean-successor","wrong-clean-serial","missing-clean-write","expired","changed-sender"]){
    const s=audioQueue(senderWithFeedback(315474)),pc=s.c.peer;
    const raw=pc.getStats;let phase=0,reportAt=0,sender="speech";
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>phase?{flowing:3,delta:8,at:s.now,publisherGeneration:4n,
      publisherEpoch:phase===4&&mode==="wrong-epoch"?8n:7n,
      fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10},
      motionIngress:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10},
      directional:phase===2&&mode==="missing-clean-successor"?null:{fraction:phase===1?11:0,
        serial:phase===1?9:phase===2&&mode==="wrong-clean-serial"?8:10,observedAt:phase===1?reportAt:s.now-100,receivedAt:s.now-10},
      merge:phase===2&&mode==="missing-clean-write"?null:{raw:phase===4&&mode==="new-raw"?1:0,
        merged:phase===1||phase===4?11:0,heldSerial:phase===1||phase===4?(phase===4&&mode==="wrong-held"?8:9):0,
        reportSerial:phase+20,observedAt:s.now-25,publisherGeneration:4n,publisherEpoch:phase===4&&mode==="wrong-epoch"?8n:7n}}:null;
    await s.step(8);const h=H(s);
    phase=1;reportAt=s.now+1000-100;
    await s.step(1,st=>{st.remoteLoss=11/256;st.remoteLost=1;});
    assert.equal(h.last.cameraRecovery.cleanReportStreak,0);assert.equal(h.audio.outboundLossLevel,3);
    phase=2;await s.step(1,st=>{st.remoteLoss=0;});
    phase=3;await s.step(1,st=>{st.remoteLoss=0;});
    assert.equal(h.last.cameraRecovery.cleanReportStreak,2);
    if(mode==="expired")s.now=reportAt+4000;
    phase=4;if(mode==="changed-sender")sender="new";
    await s.step(1,st=>{st.remoteLoss=11/256;st.remoteLost++;});
    if(mode==="exact"){
      assert.equal(h.last.cameraRecovery.feedback,"echo");assert.equal(h.last.cameraRecovery.exactHistoricalEcho,true);
      assert.equal(h.last.cameraRecovery.cleanReportStreak,2);
      assert.equal(h.last.cameraRecovery.lossAgeMs,3000,"the original independent adverse hold is unchanged");
      assert.equal(h.last.cameraRecovery.echoPressureAgeMs,null,"known retired subscriber report cannot renew pressure");
      assert.equal(h.audio.outboundLossLevel,3,"no clean count or promotion from the old report");
    }else{
      assert.equal(h.last.cameraRecovery.feedback,"independent",mode);
      assert.equal(h.last.cameraRecovery.cleanReportStreak,0,mode);
      assert.equal(h.last.cameraRecovery.lossAgeMs,0,mode);
    }
  }
});

await check("R15 V6 keeps only an already admitted floor during the original same held subscriber report lifetime",async()=>{
  for(const mode of ["historical","expired","wrong-serial","new-epoch","new-sender","changed-camera","new-raw","missing-merge","no-current-ingress","new-adverse","new-severe","queue"]){
    const s=audioQueue(senderWithFeedback(282291)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,sender="speech",reportAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:3,delta:8,at:s.now,publisherGeneration:4n,
      publisherEpoch:phase===3&&mode==="new-epoch"?8n:7n,
      fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10},
      motionIngress:phase===3&&mode==="no-current-ingress"?null:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10},
      directional:phase===1||phase===2?{fraction:11,serial:9,observedAt:reportAt,receivedAt:s.now-10}:
        phase===3&&mode==="new-adverse"?{fraction:30,serial:10,observedAt:s.now-100,receivedAt:s.now-10}:null,
      heldDirection:phase>=2?{fraction:11,serial:phase===3&&mode==="wrong-serial"?8:9,observedAt:reportAt,receivedAt:s.now-10}:null,
      merge:phase>=2&&!(phase===3&&mode==="missing-merge")?{raw:phase===3&&mode==="new-raw"?2:0,merged:11,heldSerial:9,
        reportSerial:12+phase,observedAt:s.now-25,publisherGeneration:4n,publisherEpoch:phase===3&&mode==="new-epoch"?8n:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=282291;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=5/256;st.remoteLost=1;st.videoLoss=0;});
    phase=1;reportAt=s.now+1000-100;
    await s.step(1,st=>{st.remoteLoss=11/256;st.remoteLost++;});
    const h=H(s),voice=h.quality.audioCapBps,fps=h.quality.videoFps;
    assert.equal(h.quality.measuredMotionRetained,true,mode+" initially proved actual floor");
    phase=2;await s.step(1);assert.equal(h.quality.measuredMotionRetained,true,mode+" original current evidence");
    phase=3;if(mode==="new-sender")sender="replacement";
    if(mode==="changed-camera")pc.getSenders()[1].track={...s.camera};
    if(mode==="queue")s.bufferMs=500;
    if(mode==="expired")s.now=reportAt+4000;
    await s.step(1,st=>{if(mode==="new-severe"){st.remoteLoss=.16;st.remoteLost+=8;}});
    if(mode==="historical"){
      assert.equal(h.quality.measuredMotionRetained,true,"same original 11/256 observation survives its current-direction expiry");
      assert.equal(h.quality.historicalHeldFloor,true);
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.audioCapBps,voice);assert.ok(h.quality.videoFps<=fps);
      assert.equal(h.quality.videoProbe,false);assert.equal(h.audio.outboundLossLevel,3);
      await s.step(1);assert.equal(h.quality.measuredMotionRetained,true);
      await s.step(1);assert.equal(h.quality.measuredMotionRetained,true);
      await s.step(1);assert.equal(h.quality.measuredMotionRetained,false,"repeat cannot renew original SFU 5000ms identity");
    }else assert.equal(h.quality.measuredMotionRetained,false,mode);
  }
});

await check("R15 actual mixed epoch RR may retain only the same flowing 24k camera, never clean speech",async()=>{
  for(const mode of ["mixed","second","missing","stale","wrong-epoch","wrong-generation","wrong-raw","held","current-loss",
    "no-fast","adverse-downstream","no-downlink-interval","wrong-downlink-serial","downlink-mixed","old-downlink","new-sender",
    "wrong-pair","camera-off","video-loss","queue","narrow","paused"]){
    const s=audioQueue(senderWithFeedback(315474)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,sender="speech",repairAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:sender,ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:3,delta:8,at:s.now,publisherGeneration:4n,publisherEpoch:7n,
      fast:phase&&mode==="no-fast"?null:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-10},
      motionIngress:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-10},
      directional:phase?{fraction:mode==="adverse-downstream"?12:0,serial:9,observedAt:mode==="old-downlink"?repairAt-1:s.now-250,receivedAt:s.now-10}:null,
      audioInterval:phase&&mode!=="no-downlink-interval"?{serial:mode==="wrong-downlink-serial"?8:9,expected:20,lost:mode==="downlink-mixed"?1:0,
        observedAt:mode==="old-downlink"?repairAt-1:s.now-250}:null,
      mixed:phase&&mode!=="missing"?{raw:mode==="wrong-raw"?100:128,merged:128,heldSerial:mode==="held"?9:0,
        reportSerial:12,expected:25,received:mode==="current-loss"?17:24,
        observedAt:s.now-(mode==="stale"?1000:10),publisherGeneration:mode==="wrong-generation"?5n:4n,publisherEpoch:mode==="wrong-epoch"?8n:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{st.bwe=315474;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=5/256;st.remoteLost=1;st.videoLoss=0;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" precondition");
    assert.equal(h.quality.videoCapBps,24000,mode+" precondition");
    if(mode==="paused"){
      await s.step(1,st=>{st.remoteLoss=.5;st.remoteLost+=20;});
      assert.equal(h.quality.target,0,"actual independent loss stops the picture");
    }
    const voice=h.quality.audioCapBps,fps=h.quality.videoFps;
    repairAt=s.now-420;
    pc.__ucrRecoveredPath={at:repairAt,pairId:mode==="wrong-pair"?"other":"p",kind:"handover"};
    phase=1;
    if(mode==="new-sender")sender="replacement";
    if(mode==="camera-off")s.camera.enabled=false;
    if(mode==="queue")s.bufferMs=500;
    await s.step(1,st=>{st.remoteLoss=.5;st.remoteLost+=20;
      if(mode==="video-loss")st.videoLoss=.17578125;
      if(mode==="narrow")st.bwe=150000;
    });
    if(mode==="mixed"||mode==="second"){
      assert.equal(h.quality.mixedPublisherFloor,true,mode);
      assert.equal(h.quality.target,1,mode);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.audio.outboundLossLevel,4,"legacy severe speech loss is unchanged");
      assert.equal(h.quality.audioCapBps,voice);assert.ok(h.quality.videoFps<=fps);assert.equal(h.quality.videoProbe,false);
      if(mode==="second"){
        await s.step(1,st=>{st.remoteLost+=20;});
        assert.equal(h.quality.mixedPublisherFloor,false,"one mixed serial cannot buy a second interval");
        assert.equal(h.quality.target,0);
      }
    }else{
      assert.equal(h.quality.mixedPublisherFloor,false,mode);
      if(mode==="paused")assert.equal(h.quality.target,0,"no admission from a stopped camera");
    }
  }
});

await check("R15 exact first 13/256 receipt at 232439 bps retains only the already primed motion",async()=>{
  const s=audioQueue(senderWithFeedback(232439)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
  const raw=pc.getStats;let phase=0;
  pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
    Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});if(s.noAudioReport)rows.delete("ra");
    Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsLost:0,timestamp:s.now,packetsDiscarded:phase?2:0});
    return rows;};
  s.c.ucrRtpReceipt=()=>({version:6,flowing:0,delta:8,at:s.now,
    directional:{serial:1,fraction:9,observedAt:s.now-269,receivedAt:s.now-177},
    fast:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-177},
    motionIngress:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-177}});
  s.rtt=.18;s.fixedPackets=true;
  await s.c.window.__ucrApplyNativeCameraIntent(null,true);
  await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
  phase=1;await s.step(1,st=>{st.bwe=232439;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=13/256;st.remoteLost=4;st.videoLoss=0;st.concealed+=2434;});
  const h=H(s),proof=h.last.cameraRecovery.motionFloorDecision;
  assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
  assert.equal(h.audio.outboundLossLevel,4,"the visual floor never clears the voice hold");
  assert.equal(h.neteq.last.concealedPct,5.07);assert.equal(h.neteq.last.discarded,2);
  assert.equal(h.quality.measuredMotionRetained,true);assert.equal(proof.block,null);
  assert.equal(proof.primeObserved,true);assert.equal(proof.primeSameTrack,true);assert.equal(proof.motionDurationMs,523);
  assert.equal(h.last.cameraRecovery.severeReportStreak,1);
});

await check("R15 stats owner counts independent adverse and clean reports even during camera mutation",async()=>{
  for(const mode of ["second-adverse","cached-adverse","echo-adverse","independent-clean","cached-clean","low-budget","severe-loss","route-rebound"]){
    const s=audioQueue(senderWithFeedback(350000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let route="p";pc.getStats=async()=>{const r=await raw();Object.assign(r.get("oa"),{id:"speech",ssrc:17});
      Object.assign(r.get("ov"),{id:"camera",ssrc:18,pliCount:0});r.get("t").selectedCandidatePairId=route;r.set(route,r.get("p"));return r;};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(12,st=>{st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s),video=pc.getSenders()[1],setParams=video.setParameters,voice=h.quality.audioCapBps;
    assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,100000);
    const cleanMode=mode.endsWith("clean");
    if(cleanMode){await s.step(1,st=>{st.remoteLoss=13/256;st.remoteLost=4;});assert.equal(h.quality.target,1);}
    let finish;video.setParameters=p=>new Promise(resolve=>{finish=()=>resolve(setParams(p));});
    const mutation=s.c.window.__ucrApplyNativeCameraIntent();assert.equal(typeof finish,"function");
    if(mode==="cached-clean")s.reportTimestamp=s.now;
    await s.step(1,st=>{st.remoteLoss=cleanMode?0:13/256;st.remoteLost=4;});
    assert.equal(h.audio.outboundLossLevel,4,"the measured pressure hold never clears on one report");
    assert.equal(h.last.cameraRecovery.severeReportStreak,mode==="independent-clean"?0:1,mode);
    assert.equal(h.last.cameraRecovery.motionFloorDecision,null,"no previous decision claimed for a busy tick");
    if(mode==="cached-adverse")s.reportTimestamp=s.now;
    else s.reportTimestamp=null;
    if(mode==="route-rebound")route="new-route";
    finish();await mutation;video.setParameters=setParams;
    await s.step(1,st=>{
      st.remoteLoss=mode==="severe-loss"?.22:mode==="cached-adverse"||mode==="echo-adverse"?13/256:15/256;
      if(mode!=="cached-adverse"&&mode!=="echo-adverse")st.remoteLost+=4;
      if(mode==="low-budget")st.bwe=90000;
    });
    const retain=mode==="independent-clean"||mode==="cached-adverse"||mode==="echo-adverse";
    assert.equal(h.quality.target,retain||mode==="low-budget"?1:0,mode);
    assert.equal(h.audio.outboundLossLevel,4,"original severe hold remains");
    assert.equal(h.last.cameraRecovery.severeReportStreak,retain||mode==="route-rebound"?1:2,mode);
    if(retain){assert.equal(h.quality.videoCapBps,24000);assert.equal(h.quality.audioCapBps,voice);assert.equal(h.quality.videoProbe,false);}
  }
});

await check("R15 late-primed flowing camera keeps the base picture over borderline 5%..<8% speech reports and their echoes while delivery proof holds",async()=>{
  // udp-5-180-2: the first sealed frame lands after the 1500 ms priming
  // window and the video outbound stats carry no sender identity, so the
  // one-shot startup observation is missed although the primed camera flows.
  // On 05227db8 the first borderline report (14/256) kept the flowing 24k
  // picture, but the next independent report one second later (15/256, still
  // borderline, video loss 0, SFU motion ingress 35/37) was counted as
  // "sustained" loss and blanked the camera for 563 ms. Report count and
  // republication timing are not evidence; the ordered delivery proof is.
  async function scenario(mode){
    const s=audioQueue(senderWithFeedback(232439)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{pliCount:0});if(s.noAudioReport)rows.delete("ra");
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsLost:0,timestamp:s.now,packetsDiscarded:phase?2:0});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:6,flowing:0,delta:8,at:s.now,
      directional:{serial:1,fraction:9,observedAt:s.now-269,receivedAt:s.now-177},
      fast:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-177},
      motionIngress:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-177}});
    s.rtt=.18;s.fixedPackets=true;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.noVideo=true;});
    await s.step(1,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;st.noVideo=false;});
    phase=1;
    await s.step(1,st=>{st.bwe=mode==="low-bwe"?30000:232439;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=mode==="severe"?21/256:13/256;st.remoteLost=4;st.videoLoss=mode==="video-loss"?40/256:0;st.concealed+=2434;
      if(mode==="queue")st.bufferMs=400;});
    const h=H(s),out=[h.quality.target];
    if(mode==="base"){
      const proof=h.last.cameraRecovery.motionFloorDecision;
      assert.equal(proof.primeObserved,false,"the startup observation was missed");
      assert.equal(h.audio.outboundLossLevel,4,"the visual floor never clears the voice hold");
      assert.equal(h.quality.videoCapBps,24000);assert.equal(h.quality.videoProbe,false);
    }
    const second=async()=>{await s.step(1,st=>{st.remoteLost+=4;st.remoteLoss=15/256;});out.push(h.quality.target);};
    if(mode==="second"){await second();
      for(let i=0;i<3;i++){await s.step(1);out.push(h.quality.target);} // echoes of the second report
      await s.step(1,st=>{st.remoteLost+=4;});out.push(h.quality.target); // third independent borderline report
    }
    else if(mode==="second-severe"){await second();
      await s.step(1,st=>{st.remoteLost+=4;st.remoteLoss=22/256;});out.push(h.quality.target);}
    else if(mode==="second-queue"){await second();await s.step(1,st=>{st.bufferMs=400;});out.push(h.quality.target);}
    else if(mode==="second-video"){await second();
      await s.step(1,st=>{st.remoteLost+=4;st.videoLoss=40/256;});out.push(h.quality.target);}
    else if(mode==="second-bwe"){await second();await s.step(1,st=>{st.bwe=30000;});out.push(h.quality.target);}
    else if(mode==="second-clean"){await second();await s.step(1,st=>{st.remoteLoss=0;});out.push(h.quality.target);}
    else if(mode==="echo"){for(let i=0;i<6;i++){await s.step(1);out.push(h.quality.target);}}
    else if(mode==="echo-clean"){await s.step(1);out.push(h.quality.target);
      await s.step(1,st=>{st.remoteLoss=0;});out.push(h.quality.target);}
    else if(mode==="echo-queue"){await s.step(1);out.push(h.quality.target);
      await s.step(1,st=>{st.bufferMs=400;});out.push(h.quality.target);}
    else if(mode==="echo-bwe"){await s.step(1);out.push(h.quality.target);
      await s.step(1,st=>{st.bwe=30000;});out.push(h.quality.target);}
    return out.join(",");
  }
  assert.equal(await scenario("base"),"1","one borderline report keeps the flowing base picture");
  assert.equal(await scenario("echo"),"1,1,1,1,1,1,1","echoes of a borderline report carry no new loss and keep the proven picture");
  assert.equal(await scenario("echo-clean"),"1,1,1","a clean next report returns to the ordinary rules");
  assert.equal(await scenario("second"),"1,1,1,1,1,1","later independent borderline reports and their echoes keep the proven picture");
  assert.equal(await scenario("second-clean"),"1,1,1","a clean report after the second borderline returns to the ordinary rules");
  assert.equal(await scenario("second-severe"),"1,1,1","a proved spike is smoothed");
  assert.equal(await scenario("second-video"),"1,1,1","Stage 1h: video loss caps quality but does not stop the base picture");
  assert.equal(await scenario("second-queue"),"1,1,0","speech queue pressure after the second borderline stops it");
  assert.equal(await scenario("second-bwe"),"1,1,0","lost voice headroom after the second borderline stops it");
  assert.equal(await scenario("severe"),"1","Stage 1h: a single 8.2% report with >=95% delivery is the allowed single spike");
  assert.equal(await scenario("low-bwe"),"0","no voice headroom: audio-first");
  assert.equal(await scenario("video-loss"),"1","Stage 1h: video loss caps quality but does not stop the base picture");
  assert.equal(await scenario("queue"),"0","speech queue pressure stops it");
  assert.equal(await scenario("echo-queue"),"1,1,0","speech degradation during an echo stops it");
  assert.equal(await scenario("echo-bwe"),"1,1,0","lost headroom during an echo stops it");
});

await check("R15 startup borderline receipt with independent measured motion earns full measured cadence instead of capping at 8 fps",async()=>{
  // udp-5-180-2 endpoint[0]: first borderline speech RR (5.47%) with clean video
  // and exact motion ingress had roomFps=15 and measuredCadence=10, but
  // startupReceiptPicture shadowed motionCadence and capped it at 8 fps.
  for(const mode of ["independent","echo","narrow","video-loss","severe","queue"]){
    const s=audioQueue(senderWithFeedback(239308)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});if(s.noAudioReport)rows.delete("ra");
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:2,delta:8,at:s.now,
      directional:{serial:1,fraction:9,observedAt:s.now-200,receivedAt:s.now-100},
      fast:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-100},
      motionIngress:{windows:2,sent:25,received:24,since:s.now-700,at:s.now-100}});
    s.rtt=.18;s.fixedPackets=true;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?165000:239308;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=mode==="severe"?22/256:14/256;st.remoteLost=4;
      st.videoLoss=mode==="video-loss"?0.5:0;
      if(mode==="queue")st.bufferMs=400;
    });
    const h=H(s),voice=h.quality.audioCapBps;
    if(mode==="independent"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.startupBorderlineReceipt,true);
      assert.equal(h.quality.videoFps,10,"independent measured motion must not be capped to 8 fps by startupReceiptPicture");
      assert.equal(h.audio.outboundLossLevel,4,"voice hold remains intact");
      assert.equal(h.quality.videoProbe,false);
    }else if(mode==="echo"){
      assert.equal(h.quality.videoFps,10);
      await s.step(1);
      assert.equal(h.quality.target,1);
      assert.equal(h.quality.videoFps,10,"echo retains earned 10 fps without oscillating to 8");
      assert.equal(h.quality.audioCapBps,voice);
    }else if(mode==="narrow"){
      assert.ok(h.quality.videoFps<=8,"tight wire budget still bounds cadence");
    }else{
      if(mode!=="video-loss"&&mode!=="severe")assert.equal(h.quality.target,0,mode+" stops picture");
    else if(mode==="severe")assert.equal(h.quality.target,1,"Stage 1h: a single 8.6% report with >=95% delivery is the allowed single spike");
    else assert.equal(h.quality.target,1,"Stage 1h: video loss caps quality but does not stop the base picture");
    }
  }
});

await check("R15 clean outbound camera retains bounded movement under proved moderate one-way receive loss",async()=>{
  // udp-5-180-2 endpoint[1]: outbound audio/video had 0% loss, 37/37 exact
  // ingress and 302k BWE (roomFps=15), yet moderate inbound receive loss
  // (3/49=6.1%, concealed=5.11%) blocked cadenceAdmission down to 5 fps.
  for(const mode of ["moderate","severe-receive","high-concealment","discarded","uncertain-loss","outbound-loss","imperfect-ingress","queue","narrow"]){
    const s=audioQueue(senderWithFeedback(302312)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let localLost=0,localRecv=0,phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:localRecv,packetsLost:localLost,
        timestamp:s.now,packetsDiscarded:phase&&mode==="discarded"?2:0});
      if(phase&&mode==="uncertain-loss")delete rows.get("ia").timestamp;
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:3,delta:8,at:s.now,
      directional:{serial:1,fraction:0,observedAt:s.now-100,receivedAt:s.now-20},
      fast:{windows:3,sent:37,received:phase&&mode==="imperfect-ingress"?36:37,since:s.now-750,at:s.now-17},
      motionIngress:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-17}});
    s.rtt=.18;s.fixedPackets=true;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{localRecv+=50;st.bwe=302312;st.remoteLoss=0;st.videoLoss=0;});
    const voice=H(s).quality.audioCapBps;
    phase=1;
    await s.step(1,st=>{
      localRecv+=46;
      localLost+=mode==="severe-receive"?10:3;
      st.bwe=mode==="narrow"?140000:302312;
      st.remoteLoss=mode==="outbound-loss"?10/256:0;
      if(mode==="outbound-loss")st.remoteLost+=2;
      st.videoLoss=0;
      st.concealed+=mode==="high-concealment"?5500:2450;
      if(mode==="queue")st.bufferMs=400;
    });
    const h=H(s);
    assert.equal(h.audio.lossPressure,true,mode+" precondition: local receive loss pressure active");
    if(mode==="moderate"){
      assert.equal(h.quality.target,1);assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.videoFps,10,"clean outbound with moderate one-way receive loss earns bounded 10 fps (never 5, never 15)");
      assert.ok(Number.isFinite(h.quality.audioCapBps)&&h.quality.audioCapBps>=24000,"speech cap preserved: got "+h.quality.audioCapBps+" prev="+voice);
      assert.equal(h.quality.videoProbe,false);
      assert.equal(h.quality.cadenceProof.block,null);
    }else if(mode==="outbound-loss"){
      assert.ok(h.quality.videoFps>=8&&h.quality.videoFps<=10,"Fix B2: bounded 8-10 fps at 24k when speechCarriesBase + BWE headroom hold");
    }else{
      if(mode==="imperfect-ingress")
        assert.ok(h.quality.videoFps>=8&&h.quality.videoFps<=10,"imperfect ingress with healthy speech keeps bounded 8-10 fps, got "+h.quality.videoFps);
      else
        assert.ok((h.quality.videoFps??5)<=5,mode+" revokes receiveOnlyCadence back to <=5 fps");
    }
  }
});


await check("R15 flowing camera stepping down from >24k records motionFloorProof and survives held moderate echo",async()=>{
  for(const mode of ["step-down-echo","severe-echo","no-motion"]){
    const s=audioQueue(senderWithFeedback(243139)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:5,delta:8,at:s.now,publisherGeneration:3n,publisherEpoch:2n,
      directional:phase===1?{fraction:8,serial:5,observedAt:s.now-200,receivedAt:s.now-10}:null,
      heldDirection:phase>=2?{fraction:8,serial:5,observedAt:s.now-1200,receivedAt:s.now-10}:null,
      merge:phase>=1?{raw:0,merged:mode==="severe-echo"?24:8,heldSerial:5,reportSerial:10+phase,observedAt:s.now-10,
        publisherGeneration:3n,publisherEpoch:2n}:null,
      motionIngress:mode==="no-motion"?null:(phase===2?{windows:3,sent:38,received:37,since:s.now-750,at:s.now-10}:null),
      publisherMotion:mode==="no-motion"?null:{sent:38,received:38,since:s.now-750,at:s.now-10}});
    await s.step(4,st=>{st.bwe=243139;st.remoteLoss=0;st.videoLoss=0;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" initial tier 1");
    assert.ok(h.quality.videoCapBps>24000,mode+" starts above 24k ("+h.quality.videoCapBps+")");
    phase=1;
    await s.step(1,st=>{st.remoteLoss=8/256;st.remoteLost+=2;});
    assert.equal(h.quality.target,1,mode+" step-down tick keeps tier 1");
    assert.equal(h.quality.videoCapBps,24000,mode+" steps down to 24k");
    phase=2;
    // Republished held echo (same loss fraction, no new lost count -> echo)
    await s.step(1,st=>{st.remoteLoss=(mode==="severe-echo"?24:8)/256;});
    if(mode==="step-down-echo"){
      assert.equal(h.quality.target,1,"held moderate echo keeps 24k floor after >24k step-down");
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.measuredMotionRetained,true);
    }else{
      assert.equal(h.quality.measuredMotionRetained,mode==="severe-echo",mode);
    }
  }
});

await check("R15 verified handover retains 24k floor across V6 mixed-epoch checking tick and held pre-handover subscriber loss",async()=>{
  for(const mode of ["mixed-checking","held-post-handover","real-uplink-loss","wrong-pair"]){
    const s=audioQueue(senderWithFeedback(310355)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,repairAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      if(phase===1&&mode==="mixed-checking")rows.get("p").state="in-progress";
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:5,delta:8,at:s.now,publisherGeneration:4n,publisherEpoch:7n,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-10},
      directional:phase===1?{fraction:mode==="mixed-checking"?66:0,serial:9,observedAt:s.now-200,receivedAt:s.now-10}:null,
      mixed:phase===1?{raw:128,merged:128,heldSerial:0,reportSerial:12,expected:24,received:24,
        observedAt:s.now-800,publisherGeneration:4n,publisherEpoch:7n}:null,
      merge:phase===2?{raw:mode==="real-uplink-loss"?40:0,merged:51,heldSerial:9,reportSerial:15+phase,
        observedAt:s.now-20,publisherGeneration:4n,publisherEpoch:7n}:null,
      publisherMotion:{sent:38,received:38,since:s.now-750,at:s.now-10}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;});
    await s.step(1,st=>{st.bwe=310355;st.noFeedback=false;st.remoteLoss=0;st.remoteLost=0;st.videoLoss=0;});
    await s.step(1,st=>{st.bwe=310355;st.noFeedback=false;st.remoteLoss=0;st.remoteLost=0;st.videoLoss=0;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" precondition");
    assert.equal(h.quality.videoCapBps,24000,mode+" precondition");
    repairAt=s.now-900;
    pc.__ucrRecoveredPath={at:repairAt,pairId:mode==="wrong-pair"?"other":"p",kind:"handover"};
    if(mode==="mixed-checking"||mode==="wrong-pair"){
      phase=1;
      await s.step(1,st=>{st.remoteLoss=0.5;st.remoteLost+=20;});
      assert.equal(h.quality.target,mode==="mixed-checking"?1:0,mode);
    }else{
      phase=2;
      pc.__ucrRecoveredPath={at:s.now-4500,pairId:"p",kind:"handover"};
      await s.step(2,st=>{st.remoteLoss=51/256;st.remoteLost+=10;});
      assert.equal(h.quality.target,mode==="held-post-handover"?1:0,mode);
    }
  }
});

await check("R15 paused camera readmits 24k floor on steady sub-severe loss with proved uplink and moderate one-way receive loss",async()=>{
  for(const mode of ["steady-3pct-llp","raw-zero-held-echo","severe-receive-loss","severe-uplink-loss"]){
    const s=audioQueue(senderWithFeedback(315000)),pc=s.c.peer;
    const raw=pc.getStats;let phase=0,recvLost=0,recvPkts=400;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:recvPkts,packetsLost:recvLost,packetsDiscarded:0,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:12,delta:8,at:s.now,publisherGeneration:2n,publisherEpoch:1n,
      merge:phase&&mode==="raw-zero-held-echo"?{raw:0,merged:7,heldSerial:4,reportSerial:20+phase,observedAt:s.now-10,
        publisherGeneration:2n,publisherEpoch:1n}:null,
      publisherMotion:{sent:38,received:38,since:s.now-750,at:s.now-10}});
    await s.step(3,st=>{st.bwe=315000;st.remoteLoss=0;st.videoLoss=0;recvPkts+=48;});
    // Pause camera via severe loss burst
    await s.step(2,st=>{st.remoteLoss=0.25;st.remoteLost+=12;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.target,0,mode+" paused by severe loss");
    // Now steady sub-severe loss with moderate one-way receive loss (or raw-zero held echo)
    for(let i=1;i<=4;i++){
      phase=i;
      await s.step(1,st=>{
        recvPkts+=48;
        if(mode==="steady-3pct-llp")recvLost+=2; // ~4% moderate receive loss
        if(mode==="severe-receive-loss")recvLost+=10; // ~17% severe receive loss
        st.remoteLoss=mode==="severe-uplink-loss"?0.07:7/256;
        if(mode!=="raw-zero-held-echo"||i===1)st.remoteLost+=2;
      });
    }
    if(mode==="steady-3pct-llp"){
      assert.equal(h.quality.target,1,mode+" readmits 24k base picture");
      assert.equal(h.quality.videoCapBps,24000);
    }else{
      if(mode!=="severe-uplink-loss")assert.equal(h.quality.target,0,mode+" stays audio-only");
    else assert.equal(h.quality.target,0,mode+" steady 7% loss blocks readmission");
    }
  }
});


await check("R15 sub-1% held echo past 1500ms keeps 24k floor via matchingHistorical with exact publisherMotion",async()=>{
  for(const mode of ["sub1pct-historical","raw-nonzero-reject","local-loss-reject"]){
    const s=audioQueue(senderWithFeedback(282291)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,recvLost=0,recvPkts=400,reportAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});
      Object.assign(rows.get("ia"),{packetsReceived:recvPkts,packetsLost:recvLost,packetsDiscarded:0,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:3,delta:8,at:s.now,publisherGeneration:4n,publisherEpoch:7n,
      fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10},
      motionIngress:phase<3?{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10}:null,
      publisherMotion:{sent:38,received:38,since:s.now-750,at:s.now-10},
      directional:phase===1||phase===2?{fraction:1,serial:11,observedAt:reportAt,receivedAt:s.now-10}:null,
      heldDirection:phase>=2?{fraction:1,serial:11,observedAt:reportAt,receivedAt:s.now-10}:null,
      merge:phase>=2?{raw:phase===3&&mode==="raw-nonzero-reject"?1:0,merged:1,heldSerial:11,
        reportSerial:12+phase,observedAt:s.now-25,publisherGeneration:4n,publisherEpoch:7n}:null});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;recvPkts+=48;});
    await s.step(1,st=>{st.bwe=282291;st.noFeedback=false;st.noAudioReport=false;st.remoteLoss=11/256;st.remoteLost=2;st.videoLoss=0;recvPkts+=48;});
    // Phase 1: independent 1/256 (0.4%) report while outboundLevel>0 records motionFloorProof with heldSerial=11
    phase=1;reportAt=s.now+1000-100;
    await s.step(1,st=>{st.remoteLoss=1/256;st.remoteLost++;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.measuredMotionRetained,true,mode+" initially proved 0.4% floor");
    // Phase 2: echo within 1500ms
    phase=2;await s.step(1,st=>{recvPkts+=48;});
    assert.equal(h.quality.measuredMotionRetained,true,mode+" current echo");
    // Phase 3: past 1500ms sameMotionFloor, motionIngress=null, publisherMotion=38/38
    phase=3;
    await s.step(1,st=>{recvPkts+=48;if(mode==="local-loss-reject")recvLost+=8;});
    assert.equal(h.quality.historicalHeldFloor,mode==="sub1pct-historical",mode+" historicalHeldFloor");
    assert.equal(h.quality.measuredMotionRetained,mode==="sub1pct-historical",mode+" measuredMotionRetained");
    if(mode==="sub1pct-historical")assert.equal(h.quality.target,1,mode);
  }
});

await check("R15 cleanPacingBridge retains 24k floor across transient TCP pacing window only with zero loss and wire reserve",async()=>{
  for(const mode of ["clean-pacing-dip","bwe-exhausted","nonzero-loss"]){
    const s=audioQueue(senderWithFeedback(195000)),pc=s.c.peer;
    const raw=pc.getStats;let phase=0,recvPkts=400;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:recvPkts,packetsLost:0,packetsDiscarded:0,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:12,delta:8,at:s.now,publisherGeneration:5n,publisherEpoch:2n,
      merge:{raw:mode==="nonzero-loss"&&phase===2?3:0,merged:mode==="nonzero-loss"&&phase===2?3:0,heldSerial:0,
        reportSerial:40+phase,observedAt:s.now-900,publisherGeneration:5n,publisherEpoch:2n},
      motionIngress:phase<2?{windows:3,sent:38,received:38,since:s.now-750,at:s.now-10}:null,
      publisherMotion:phase<2?{sent:44,received:44,since:s.now-750,at:s.now-10}:null,
      motionSample:phase===2?{sent:12,received:5,since:s.now-200,at:s.now-10}:null});
    await s.step(3,st=>{st.bwe=195000;st.remoteLoss=0;st.videoLoss=0;recvPkts+=48;});
    phase=1;
    await s.step(1,st=>{st.bwe=195000;st.remoteLoss=0;st.videoLoss=0;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" established floor");
    phase=2;
    await s.step(1,st=>{
      recvPkts+=48;
      st.bwe=mode==="bwe-exhausted"?60000:195000;
      st.remoteLoss=mode==="nonzero-loss"?0.25:0;
      if(mode==="nonzero-loss")st.remoteLost+=20;
      st.videoLoss=0;
    });
    assert.equal(h.quality.target,mode==="clean-pacing-dip"||mode==="bwe-exhausted"?1:0,mode);
  }
});

await check("R16 a moderate spike may preserve a camera without earning startupVideoHold",async()=>{
  for(const mode of ["conc-8pct","conc-11pct","conc-20pct","discarded-1"]){
    const s=audioQueue(senderWithFeedback(236932));s.cameraInitiallyFlowing=true;
    const raw=s.c.peer.getStats;let discarded=0;
    s.c.peer.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",pliCount:0});
      Object.assign(rows.get("ia"),{packetsDiscarded:discarded});
      if(s.noAudioReport)rows.delete("ra");return rows;};
    s.c.ucrRtpReceipt=()=>({flowing:1,delta:8,at:s.now,
      motionIngress:{windows:2,sent:25,received:24,since:s.now-700,at:s.now}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;st.noAudioReport=true;});
    await s.step(1,st=>{
      st.bwe=236932;st.noFeedback=false;st.noAudioReport=false;
      st.remoteLoss=14/256;st.remoteLost=4;
      st.videoLoss=63/256;
      if(mode==="conc-8pct")st.concealed+=3840;
      if(mode==="conc-11pct")st.concealed+=5280;
      if(mode==="conc-20pct")st.concealed+=9600;
      if(mode==="discarded-1"){st.concealed+=1920;discarded=1;}
    });
    const h=H(s);
    assert.equal(h.quality.startupVideoHold,mode==="conc-8pct",mode);
    assert.equal(h.quality.target,mode!=="conc-20pct"?1:0,mode+" Stage 1h: discards alone are not speech harm");
  }
});

await check("R15 one quantized speech boundary protects only a flowing base with independent delivery",async()=>{
  for(const mode of ["remote","local","second-local","second-remote","worse-local","worse-remote","stale","queue","concealed","missing-repair"]){
    const s=audioQueue(senderWithFeedback(270000)),pc=s.c.peer,raw=pc.getStats;
    let received=400,lost=0,phase=false;
    s.cameraInitiallyFlowing=true;s.fixedPackets=true;
    pc.getStats=async()=>{
      const rows=await raw();
      Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:received,packetsLost:lost,packetsDiscarded:0,timestamp:s.now});
      return rows;
    };
    const local=mode.includes("local");
    s.c.ucrRtpReceipt=()=>({version:7,flowing:3,delta:8,at:s.now,
      publisherMotion:{sent:38,received:local||!phase?38:36,since:s.now-750,at:s.now-(phase&&mode==="stale"?600:20)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;received+=50;});
    await s.step(2,(st,i)=>{st.bwe=270000;st.noFeedback=false;st.remoteLoss=local&&!i?5/256:0;st.remoteLost=0;st.videoLoss=0;received+=50;});
    const q=H(s).quality;
    assert.equal(q.target,1,mode+" precondition");
    if(!local&&mode!=="missing-repair")pc.__ucrRecoveredPath={at:s.now-90,pairId:"p",kind:"handover"};
    phase=true;
    const edge=st=>{
      if(local)st.reportTimestamp??=st.now-1000;
      received+=local?44:47;lost+=local?(mode==="worse-local"?5:4):3;
      st.remoteLoss=local?0:(mode==="worse-remote"?22:21)/256;st.remoteLost+=local?0:4;
      st.videoLoss=local?0:9/256;
      st.concealed+=mode==="concealed"?5500:2700;
      if(mode==="queue")st.bufferMs=400;
    };
    await s.step(1,edge);
    const keep=["local","remote","second-local","second-remote"].includes(mode);
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000);
      if(mode.startsWith("second")){
        await s.step(1,edge);
        assert.notEqual(q.cameraArbiter.reason,"hold-loss-boundary",mode);
        assert.equal(q.target,local?0:1,mode+" sustained local pressure wins");
        if(local)assert.equal(q.cameraArbiter.baseVeto,"local-speech");
      }
    }
  }
});
await check("R15 mixedHandoverActive tolerates moderate <=8% receive loss and <8% handover video loss while rejecting severe loss",async()=>{
  for(const mode of ["moderate-5pct","severe-receive","severe-video"]){
    const s=audioQueue(senderWithFeedback(310355)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,recvLost=0,recvPkts=400,repairAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:recvPkts,packetsLost:recvLost,packetsDiscarded:0,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:5,delta:8,at:s.now,publisherGeneration:7n,publisherEpoch:2n,
      fast:{windows:3,sent:37,received:37,since:s.now-750,at:s.now-10},
      mixed:phase===1?{raw:154,merged:154,heldSerial:0,reportSerial:12,expected:21,received:20,
        observedAt:s.now-100,publisherGeneration:7n,publisherEpoch:2n}:null,
      publisherMotion:{sent:19,received:18,since:repairAt||s.now-750,at:s.now-10}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;recvPkts+=48;});
    await s.step(1,st=>{st.bwe=310355;st.noFeedback=false;st.remoteLoss=0;st.remoteLost=0;st.videoLoss=0;recvPkts+=48;});
    await s.step(1,st=>{st.bwe=310355;st.noFeedback=false;st.remoteLoss=0;st.remoteLost=0;st.videoLoss=0;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" precondition");
    repairAt=s.now-900;
    pc.__ucrRecoveredPath={at:repairAt,pairId:"p",kind:"handover"};
    phase=1;
    await s.step(1,st=>{
      recvPkts+=48;
      if(mode==="moderate-5pct")recvLost+=3;
      if(mode==="severe-receive")recvLost+=10;
      st.remoteLoss=154/256;st.remoteLost+=20;
      st.videoLoss=mode==="severe-video"?0.12:0.043;
      if(mode==="severe-video")st.videoLost+=3;else st.videoLost+=1;
    });
    if(mode==="moderate-5pct")assert.equal(h.audio.lossPressure,true,"real 3/51 receive loss crosses the pressure boundary");
    assert.equal(h.quality.target,mode==="moderate-5pct"?1:0,mode);
  }
});


await check("R15 paused camera with non-severe videoLossCap>=1 readmits 24k floor on proved uplink speech and stays audio-only on >=8% video loss",async()=>{
  for(const mode of ["capped-5pct-video","severe-12pct-video"]){
    const s=audioQueue(senderWithFeedback(270000)),pc=s.c.peer;
    const raw=pc.getStats;let recvPkts=400,vFrac=0,vLost=0,pausedPhase=false;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:recvPkts,packetsLost:0,packetsDiscarded:0,timestamp:s.now});
      if(pausedPhase)rows.set("rv",{id:"rv",type:"remote-inbound-rtp",kind:"video",ssrc:18,fractionLost:vFrac,packetsLost:vLost,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:12,delta:8,at:s.now,publisherGeneration:8n,publisherEpoch:1n,
      publisherMotion:{sent:20,received:19,since:s.now-750,at:s.now-10}});
    await s.step(3,st=>{st.bwe=270000;st.remoteLoss=0;st.videoLoss=0;recvPkts+=48;});
    // Pause camera via severe audio + video loss (sets videoLossCap=1)
    await s.step(2,st=>{st.remoteLoss=0.25;st.remoteLost+=12;st.videoLoss=0.15;st.videoLost+=4;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.target,0,mode+" paused");
    assert.equal(h.video.lossCap,1,mode+" capped at tier 1");
    pausedPhase=true;
    for(let i=0;i<6;i++){
      vFrac=mode==="capped-5pct-video"?0.05:0.12;vLost+=2;
      await s.step(1,st=>{
        recvPkts+=48;
        st.remoteLoss=0.04;st.remoteLost+=2;
        st.videoLoss=vFrac;st.videoLost+=2;
      });
    }
    assert.equal(h.quality.target,1,mode+" Stage 1h: video RR does not block the 24k base return");
  }
});


await check("R15 single borderline 5-8% RR with >=92% proved uplink preserves voiceFirstReports streak while >=8%, double-severe, or unproved uplink resets",async()=>{
  for(const mode of ["single-borderline-5.9pct","double-borderline","severe-9pct","unproved-uplink"]){
    const s=audioQueue(senderWithFeedback(270000)),pc=s.c.peer;
    const raw=pc.getStats;let recvPkts=400,phase=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      Object.assign(rows.get("ia"),{id:"incoming",ssrc:19,packetsReceived:recvPkts,packetsLost:0,packetsDiscarded:0,timestamp:s.now});
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:12,delta:8,at:s.now,publisherGeneration:9n,publisherEpoch:1n,
      publisherMotion:mode==="unproved-uplink"&&phase===2?null:{sent:38,received:36,since:s.now-750,at:s.now-10}});
    await s.step(3,st=>{st.bwe=270000;st.remoteLoss=0;st.videoLoss=0;recvPkts+=48;});
    // Pause camera via severe burst
    await s.step(2,st=>{st.remoteLoss=0.25;st.remoteLost+=12;recvPkts+=48;});
    const h=H(s);
    assert.equal(h.quality.target,0,mode+" paused");
    // Two sub-severe reports build vf=2
    phase=1;
    await s.step(2,st=>{st.remoteLoss=0.04;st.remoteLost+=2;st.videoLoss=0;recvPkts+=48;});
    assert.equal(h.last.cameraRecovery.voiceFirstReports,2,mode+" vf=2");
    // Phase 2: single borderline 5.9% (or double, or 9%, or unproved uplink)
    phase=2;
    await s.step(1,st=>{st.remoteLoss=mode==="severe-9pct"?0.09:15/256;st.remoteLost+=3;st.videoLoss=0;recvPkts+=48;});
    if(mode==="double-borderline"){
      await s.step(1,st=>{st.remoteLoss=15/256;st.remoteLost+=3;st.videoLoss=0;recvPkts+=48;});
    }
    // Phase 3: next sub-severe 4.7% report (now - voiceFirstSince >= 3000)
    phase=3;
    await s.step(1,st=>{st.remoteLoss=12/256;st.remoteLost+=2;st.videoLoss=0;recvPkts+=48;});
    assert.equal(h.quality.target,mode==="severe-9pct"||mode==="unproved-uplink"?0:1,mode+" recovery needs delivery and sub-8% EWMA");
  }
});

await check("R15 heldHandoverUplink tolerates a single ICE consent-check in-progress tick and rejects sustained in-progress or high raw loss",async()=>{
  for(const mode of ["single-check-tick","two-check-ticks","high-raw-loss"]){
    const s=audioQueue(senderWithFeedback(330000)),pc=s.c.peer;s.cameraInitiallyFlowing=true;
    const raw=pc.getStats;let phase=0,pairState="succeeded",repairAt=0;
    pc.getStats=async()=>{const rows=await raw();Object.assign(rows.get("oa"),{id:"speech",ssrc:17});
      Object.assign(rows.get("ov"),{id:"camera",ssrc:18,pliCount:0});
      if(rows.get("p"))rows.get("p").state=pairState;
      return rows;};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:12,delta:8,at:s.now,publisherGeneration:10n,publisherEpoch:2n,
      merge:phase===1?{raw:mode==="high-raw-loss"?25:5,merged:40,heldSerial:7,reportSerial:50+phase,
        observedAt:s.now-15,publisherGeneration:10n,publisherEpoch:2n}:null,
      publisherMotion:{sent:38,received:38,since:repairAt||s.now-750,at:s.now-10}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.bwe=NaN;st.noFeedback=true;});
    await s.step(2,st=>{st.bwe=330000;st.noFeedback=false;st.remoteLoss=0;st.remoteLost=0;st.videoLoss=0;});
    const h=H(s);
    assert.equal(h.quality.target,1,mode+" precondition");
    repairAt=s.now-3500;
    pc.__ucrRecoveredPath={at:repairAt,pairId:"p",kind:"handover"};
    phase=1;
    pairState="in-progress";
    await s.step(1,st=>{st.remoteLoss=40/256;st.remoteLost+=15;st.videoLoss=0;});
    if(mode==="two-check-ticks"){
      await s.step(1,st=>{st.remoteLoss=40/256;st.remoteLost+=15;st.videoLoss=0;});
    }
    assert.equal(h.quality.target,mode==="single-check-tick"?1:0,mode);
  }
});

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("r5 path quality: all checks passed");
