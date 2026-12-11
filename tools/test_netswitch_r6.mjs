#!/usr/bin/env node
// r6 network-switch regression (field dump 2026-12-10, Windows Chrome PC +
// Android Chrome phone, both behind VPNs, phone switched Wi-Fi -> mobile):
// the PC's OWN leg stayed healthy (pair succeeded, ICE/DTLS connected,
// rtt 104 ms, bytes going out) but because the phone went silent it ran
// 7 ICE-restart + 5 s verification + full-rebuild cycles in 2 minutes.
// A receive stall with fresh consent responses on our selected pair is the
// REMOTE sender being away: recovery is deferred with backoff (never
// disabled - a stale SFU route also looks like this), while a dead own leg
// still recovers at the old speed.
// Executes the ACTUAL client helpers and the ACTUAL native RTP health owner.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync(process.env.UCR_CLIENT_HTML||"crates/ucr-realtime-web/static/client.html","utf8").replace(/\r\n/g,"\n");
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
  const st={now:100000,resp:0,consentDead:false,tick:null,events:[],bwe,remoteLoss:0,pair:"succeeded",rtt:.05,aIn:0,aOut:0,inBytes:0,outBytes:0,
    concealed:0,samples:0,energy:0,sealed:0,sealedBytes:0,plainBytes:0,requests:0,changes:[],
    remote:{type:"offer",sdp:OFFER},signaling:"stable",gap:60,remotePtime:20,
    local:{candidateType:"host",protocol:"udp",address:"2a00:1::5"},remoteCand:{candidateType:"prflx"}};
  const track=kind=>({kind,enabled:true,readyState:"live"});
  st.micTrack=track("audio");
  const sender=t=>({track:t,getParameters:()=>({encodings:[{}]}),setParameters:async p=>{st.changes.push({at:st.now,kind:t.kind,...p.encodings[0]});}});
  const senders=[sender(st.micTrack),sender(track("video"))];
  const pc={connectionState:"connected",iceConnectionState:"connected",iceGatheringState:"complete",
    get signalingState(){return st.signaling;},get remoteDescription(){return st.remote;},localDescription:{type:"answer",sdp:"x"},
    async setRemoteDescription(d){if(d.type==="rollback"){st.signaling="stable";st.remote=st.stableRemote;return;}st.stableRemote=st.remote;st.remote=d;st.signaling="have-remote-offer";},
    async createAnswer(){return {type:"answer",sdp:"a"};},async setLocalDescription(){st.signaling="stable";},
    getSenders:()=>senders,getTransceivers:()=>[{receiver:{track:{kind:"audio"}},sender:senders[0]}],
    getStats:async()=>new Map([
      ["oa",{type:"outbound-rtp",kind:"audio",bytesSent:st.outBytes,packetsSent:st.aOut,targetBitrate:24000}],
      ["ra",{type:"remote-inbound-rtp",kind:"audio",fractionLost:st.remoteLoss,timestamp:st.reportTimestamp??st.now}],
      ["ms",{type:"media-source",kind:"audio",totalAudioEnergy:st.energy,audioLevel:0}],
      ["ia",{type:"inbound-rtp",kind:"audio",bytesReceived:st.inBytes,packetsReceived:st.aIn,totalSamplesReceived:st.samples,concealedSamples:st.concealed,
        silentConcealedSamples:0,removedSamplesForAcceleration:0,insertedSamplesForDeceleration:0,jitterBufferDelay:0,jitterBufferEmittedCount:0}],
      ["t",{type:"transport",selectedCandidatePairId:"p",dtlsState:"connected"}],
      ["p",{state:st.pair,responsesReceived:st.resp,availableOutgoingBitrate:st.bwe,currentRoundTripTime:st.rtt,localCandidateId:"lc",remoteCandidateId:"rc"}],
      ["lc",{type:"local-candidate",...st.local}],["rc",{type:"remote-candidate",...st.remoteCand}]])};
  const e2ee={get sealedAudio(){return st.sealed;},get sealedAudioBytes(){return st.sealedBytes;},get plainAudioBytes(){return st.plainBytes;},
    audioSealWindowMaxMs:1,audioOpenWindowMaxMs:1,audioRecvGapWindowMaxMs:0,lastAuthenticatedOpenAt:0,openedAudio:0,openedVideo:0};
  const c={peer:pc,mediaCaptureGeneration:1,sessionActive:true,mediaActive:true,restarting:false,webrtcNeedsPeerRebuild:false,
    navigator:{onLine:true},document:{hidden:false,getElementById:()=>null},claims,
    receiveSubscriptionFingerprint:null,ucrRemoteAbsentSince:0,localStream:null,setTimeout,clearTimeout,ucrIceGather:{turnHasUrls:true},
    ucrRecordDiagnostic:m=>st.events.push(m),ucrArchiveDiagnostics(){},scheduleWebRtcRetry:()=>{st.requests++;st.requestAt.push(st.now);},
    ucrLocalTrackFor:()=>st.micTrack,syncReceiveSubscriptions:async()=>{},
    window:{__ucrLoopPauses:{count:0,lastMs:0},__ucrNativeRtpE2ee:e2ee,__ucrVideoCounters:{lastRenderedAt:0},ucrRequestRemoteVideoKeyframe(){}},
    Date:{now:()=>st.now},setInterval:fn=>{st.tick=fn;return 1;},clearInterval(){}};
  st.requestAt=[];
  vm.runInNewContext(helpers+healthSrc+"\nthis.start=ucrStartNativeRtpHealth;",c);
  st.c=c;st.e2ee=e2ee;st.start=()=>c.start(pc);st.start();
  st.step=async(n,mutate)=>{for(let i=0;i<n;i++){st.now+=1000;
    mutate?.(st,i);
    if(!st.stalled){const pk=1000/st.remotePtime;st.aIn+=pk;st.inBytes+=pk*200;st.samples+=48000;}
    if(!st.consentDead)st.resp+=2;st.aOut+=50;st.outBytes+=50*200;st.sealed+=50;st.sealedBytes+=50*(158+60);st.plainBytes+=50*60;
    e2ee.audioRecvGapWindowMaxMs=st.gap;
    if(!st.stalled){e2ee.lastAuthenticatedOpenAt=st.now;e2ee.openedAudio+=50;}
    await st.tick();for(let k=0;k<8;k++)await Promise.resolve();}};
  return st;
}
const recov=st=>st.c.window.__ucrRecoveryTotals;

await check("ucrOwnLegAlive (pure)",async()=>{
  const c={};vm.runInNewContext(helpers+"\nthis.f=ucrOwnLegAlive;",c);
  assert.equal(typeof c.f,"function","ucrOwnLegAlive must exist");
  const ok={ice:"connected",dtls:"connected",pair:"succeeded",consentAgeMs:2000,outDelta:1000};
  assert.equal(c.f(ok),true);
  assert.equal(c.f({...ok,ice:"completed"}),true);
  assert.equal(c.f({...ok,consentAgeMs:7000}),false,"stale consent");
  assert.equal(c.f({...ok,consentAgeMs:Infinity}),false,"no consent seen");
  assert.equal(c.f({...ok,pair:"in-progress"}),false);
  assert.equal(c.f({...ok,ice:"disconnected"}),false);
  assert.equal(c.f({...ok,dtls:"connecting"}),false);
  assert.equal(c.f({...ok,outDelta:0}),false,"our send must advance");
  assert.equal(c.f(null),false);
});

await check("remote goes silent, own leg alive: no rebuild churn, deferred with backoff",async()=>{
  const st=harness();
  await st.step(12);
  const at=st.now;
  await st.step(15,s=>{s.stalled=true;});
  assert.equal(st.requests,0,"field dump: recovery fired ~7 s into the remote's silence ("+st.requestAt.map(x=>(x-at)/1000)+")");
  assert.ok(st.events.some(e=>/Receive stall with live own path - waiting for remote sender; transport kept/.test(e)),"logged once");
  assert.equal(st.events.filter(e=>/live own path/.test(e)).length,1);
  await st.step(10,s=>{s.stalled=true;});
  assert.equal(st.requests,1,"deferred, NOT disabled (stale SFU route looks the same)");
  const first=st.requestAt[0]-at;assert.ok(first>=20000&&first<=24000,"first at ~20 s, got "+first);
  await st.step(45,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"second after a doubled window");
  assert.ok(st.requestAt[1]-st.requestAt[0]>=40000,"backoff 40 s, got "+(st.requestAt[1]-st.requestAt[0]));
  await st.step(70,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"80 s window");
  await st.step(15,s=>{s.stalled=true;});
  assert.equal(st.requests,3);
});

await check("dead own leg (consent stopped) still recovers at the old speed",async()=>{
  const st=harness();
  await st.step(12);
  const at=st.now;
  await st.step(10,s=>{s.stalled=true;s.consentDead=true;});
  assert.ok(st.requests>=1,"recovery requested");
  assert.ok(st.requestAt[0]-at<=9000,"within ~8 s (ICE normally reports disconnected even earlier), got "+(st.requestAt[0]-at));
});

await check("unhealthy own pair recovers in ~2 s regardless of consent",async()=>{
  const st=harness();
  await st.step(5);
  const at=st.now;
  await st.step(8,(s,i)=>{s.stalled=true;s.pair=i%2?"in-progress":"succeeded";});
  assert.ok(st.requests>=1);
  assert.ok(st.requestAt[0]-at<=4000,"got "+(st.requestAt[0]-at));
});

await check("backoff resets when the remote is heard again",async()=>{
  const st=harness();
  await st.step(12);
  await st.step(24,s=>{s.stalled=true;});
  assert.equal(st.requests,1);
  await st.step(5,s=>{s.stalled=false;});
  assert.ok(st.events.some(e=>/RTP receive resumed/.test(e)));
  const at=st.now;
  await st.step(26,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"window back at 20 s after audio resumed");
  const d=st.requestAt[1]-at;assert.ok(d>=20000&&d<=24000,"got "+d);
});

await check("connect watchdog: a peer with no ICE pair (rebuilt during an outage) restarts ICE 12 s, +24 s, then every 30 s",async()=>{
  const st=harness();
  st.c.peer.iceConnectionState="checking";
  await st.step(11,s=>{s.stalled=true;});
  assert.equal(st.requests,0,"normal setup time is not a failure");
  await st.step(2,s=>{s.stalled=true;});
  assert.equal(st.requests,1,"harness 60 s outage: nothing ever retried after the network returned");
  assert.ok(st.events.some(e=>/^ICE checking for 1[23] s.*restarting ICE with fresh TURN credentials/.test(e)));
  await st.step(23,s=>{s.stalled=true;});
  assert.equal(st.requests,1);
  await st.step(2,s=>{s.stalled=true;});
  assert.equal(st.requests,2);
  await st.step(31,s=>{s.stalled=true;});
  assert.equal(st.requests,3,"capped at 30 s");
  st.c.peer.iceConnectionState="connected";
  await st.step(3,s=>{s.stalled=false;});
  const n=st.requests;
  await st.step(40);
  assert.equal(st.requests,n,"connected peer: watchdog quiet");
  assert.equal(st.c.window.__ucrRecoveryTotals?.lastReason??"transportRecoveryRequests:ice-not-connected","transportRecoveryRequests:ice-not-connected");
});

await check("connect watchdog stays quiet while offline or restarting",async()=>{
  const st=harness();
  st.c.peer.iceConnectionState="checking";
  st.c.navigator.onLine=false;
  await st.step(20,s=>{s.stalled=true;});
  assert.equal(st.requests,0,"offline: the online event owns recovery");
  st.c.navigator.onLine=true;st.c.restarting=true;
  await st.step(20,s=>{s.stalled=true;});
  assert.equal(st.requests,0,"an ICE restart/rebuild in progress is not interrupted");
});

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("netswitch r6 regression: all checks passed");
