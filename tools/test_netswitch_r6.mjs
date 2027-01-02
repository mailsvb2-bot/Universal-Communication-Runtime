#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
import {browserClientSource,mockNativeRtpProgress} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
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

await check("only ICE checks after verified flow accelerate a full receive stall",async()=>{
  for(const mode of ["none","old","current"]){
    const st=privateEndpoint("wifi");
    await st.step(12);
    if(mode==="old"){
      await st.step(1,s=>s.pair="in-progress");
      await st.step(1,s=>s.pair="succeeded");
      assert.equal(st.c.window.__ucrNativeRtpHealth?.audio?.freshPlayout,true,"fixture must restore audio");
    }
    await st.step(3,(s,i)=>{
      s.stalled=true;
      s.pair=mode==="current"&&i!==1?"in-progress":"succeeded";
    });
    assert.equal(st.requests,mode==="current"?1:0,mode);
  }
});

await check("local receipt enqueue failures retry with bounded backoff",async()=>{
  for(const mode of ["three-failures","always-fails"]){
    const s=privateEndpoint("wifi"),attempts=[],queued=[];
    Object.assign(s.c,{ucrNativeRtpMode:true,e2eeAdapterReady:true,TextEncoder,
      e2eeChannelV2:{readyState:"open",bufferedAmount:0,send(data){
        attempts.push(s.now);
        if(mode==="always-fails"||attempts.length<=3)throw new Error("local send failed");
        queued.push(new TextDecoder().decode(data));
      }}});
    await s.step(25);
    assert.deepEqual(attempts.slice(0,4).map(t=>t-attempts[0]),[0,1000,3000,7000],mode);
    assert.equal(queued.length,mode==="always-fails"?0:18,mode);
    assert.equal(attempts.length,mode==="always-fails"?4:21,mode);
    assert.deepEqual(queued,mode==="always-fails"?[]:Array.from({length:3},()=>["UCRMON06","UCRMON05","UCRMON04","UCRMON03","UCRMON02","UCRMON01"]).flat());
    assert.equal(s.requests,0,"absent telemetry is not a stun/receive stall");
  }
});

await check("receiver keeps one forced refresh behind an in-flight subscription write",async()=>{
  for(const retire of [false,true]){
    const sources=[{source_id:"fixture-remote",source_kind:1}];
    const channel={readyState:"open"};
    const queued=[];
    let release;
    const c={sessionActive:true,mediaActive:true,e2eeAdapterReady:true,claims:{participant_id:"fixture-local"},
      receiveRosterGeneration:1,receiveRosterInFlight:false,receiveSubscriptionInFlight:false,
      receiveSubscriptionDirty:false,receiveSubscriptionFingerprint:null,receiveRosterSources:sources,
      receiveSpeakerId:null,e2eeChannel:channel,e2eeAdapter:()=>null,appliedAdaptiveQuality:null,TextEncoder,
      ui:{status:{}},body:()=>({}),api:async(path,payload)=>{
        assert.equal(path,"/v1/realtime/subscriptions");
        queued.push(payload.subscriptions);
        if(queued.length===1)await new Promise(resolve=>{release=resolve;});
        return {ok:true,json:async()=>({ok:true})};
      }};
    vm.runInNewContext(section("function resetReceiveRoster(){","function updateReceiveActiveSpeaker(")+
      "\nthis.apply=applyReceiveSubscriptions;this.sync=syncReceiveSubscriptions;",c);
    const first=c.apply(sources,null,1,c.claims,channel);
    await c.sync({ok:true,sources},true);
    if(retire)c.receiveRosterGeneration++;
    release();
    await first;
    for(let i=0;i<8;i++)await Promise.resolve();
    assert.equal(queued.length,retire?1:2);
    if(!retire)assert.equal(JSON.stringify(queued[1]),JSON.stringify(queued[0]));
  }
});

await check("N04 audio-only repair remains queued behind the roster and subscription owners, but cancels after recovery",async()=>{
  for(const barrier of ["roster","subscription"]){
    for(const mode of ["missing","recovered","retired","absent","failed","denied","missing-ack","rejected-ack"]){
      const sources=[{source_id:"fixture-remote",source_kind:1}],channel={readyState:"open"};
      const writes=[],done=[],attempts=[];
      let release,answer,need=true;
      const c={sessionActive:true,mediaActive:true,e2eeAdapterReady:true,claims:{participant_id:"fixture-local"},
        receiveRosterGeneration:1,receiveRosterInFlight:false,receiveSubscriptionInFlight:false,
        receiveSubscriptionDirty:false,receiveSubscriptionFingerprint:null,receiveRosterSources:sources,
        receiveSpeakerId:null,e2eeChannel:channel,e2eeAdapter:()=>null,appliedAdaptiveQuality:null,TextEncoder,
        ui:{status:{}},body:()=>({}),ucrTransientControlFailure:error=>error.status===503,api:async(path,payload)=>{
          if(path.endsWith("receive-roster"))return new Promise(resolve=>{answer=resolve;});
          writes.push(payload.subscriptions);
          if(barrier==="subscription"&&writes.length===1)await new Promise(resolve=>{release=resolve;});
          if((mode==="failed"||mode==="denied")&&writes.length===(barrier==="subscription"?2:1))
            return {ok:false,status:mode==="failed"?503:409};
          if(writes.length===(barrier==="subscription"?2:1)){
            if(mode==="missing-ack")return {ok:true,json:async()=>{throw Error("truncated");}};
            if(mode==="rejected-ack")return {ok:true,json:async()=>({ok:false})};
          }
          return {ok:true,json:async()=>({ok:true})};
        }};
      vm.runInNewContext(section("function resetReceiveRoster(){","function updateReceiveActiveSpeaker(")+
        "\nthis.apply=applyReceiveSubscriptions;this.sync=syncReceiveSubscriptions;this.reset=resetReceiveRoster;",c);
      const fingerprint=JSON.stringify([{source_id:"fixture-remote",source_kind:1,media_kind:1,stream_id:null},
        {source_id:"fixture-remote",source_kind:1,media_kind:2,stream_id:null}]);
      const first=barrier==="roster"?c.sync():c.apply(sources,null,1,c.claims,channel);
      c.receiveSubscriptionFingerprint=fingerprint;
      const repair={needed:()=>need,attempt:()=>attempts.push(1),finish:result=>done.push(result)};
      const request=barrier==="roster"?c.sync(null,false,false,repair):c.sync({ok:true,sources},false,false,repair);
      if(mode==="recovered")need=false;
      if(mode==="retired")c.reset();
      if(mode==="absent"){need=false;}
      if(barrier==="roster")answer({json:async()=>({ok:true,sources:mode==="absent"?[]:sources})});
      else release();
      await Promise.allSettled([first,request]);
      for(let i=0;i<16;i++)await Promise.resolve();
      const shouldRepair=["missing","failed","denied","missing-ack","rejected-ack"].includes(mode);
      assert.equal(attempts.length,shouldRepair?1:0,barrier+":"+mode);
      if(mode==="missing")assert.deepEqual(done,["acknowledged"]);
      if(mode==="failed"||mode==="missing-ack")assert.deepEqual(done,["failed"]);
      if(mode==="denied"||mode==="rejected-ack")assert.deepEqual(done,["rejected"]);
      if(shouldRepair)assert.ok(writes.at(-1).some(row=>row.media_kind===1));
      if(mode==="recovered")assert.equal(writes.length,barrier==="subscription"?1:0);
    }
  }
});

await check("receive recovery waits for the roster instead of treating one second as a reply",async()=>{
  for(const mode of ["absent","unknown"]){
    const s=privateEndpoint("wifi"),c=s.c;
    let probes=0,resolvePresence;
    c.syncReceiveSubscriptions=()=>{probes++;return new Promise(r=>{resolvePresence=r;});};
    await s.step(12);
    s.stalled=true;
    for(let i=0;i<32&&!probes;i++)await s.step(1);
    assert.equal(probes,1);
    await s.step(1);
    assert.equal(s.requests,0,"the roster is still outstanding");
    if(mode==="absent"){c.ucrRemoteAbsentSince=s.now;resolvePresence("absent");}
    await s.step(1);
    assert.equal(s.requests,mode==="unknown"?1:0,"deadline must not make absence a transport failure");
  }
});

await check("roster presence shares one request and does not wait for the subscription ACK",async()=>{
  const sources=[{source_id:"fixture-remote",source_kind:1}],channel={readyState:"open"};
  let rosterReads=0,writes=0,answer,ack;
  const c={sessionActive:true,mediaActive:true,e2eeAdapterReady:true,claims:{participant_id:"fixture-local"},
    receiveRosterGeneration:1,receiveRosterInFlight:false,receiveSubscriptionInFlight:false,
    receiveSubscriptionDirty:false,receiveSubscriptionFingerprint:null,receiveRosterSources:sources,
    receiveSpeakerId:null,e2eeChannel:channel,e2eeAdapter:()=>null,appliedAdaptiveQuality:null,TextEncoder,
    ui:{status:{}},body:()=>({}),api:async(path)=>{
      if(path.endsWith("receive-roster")){rosterReads++;return new Promise(resolve=>{answer=resolve;});}
      writes++;return new Promise(resolve=>{ack=resolve;});
    }};
  vm.runInNewContext(section("function resetReceiveRoster(){","function updateReceiveActiveSpeaker(")+
    "\nthis.sync=syncReceiveSubscriptions;",c);
  let settled=false;
  const initial=c.sync().then(()=>{settled=true;});
  const probe=c.sync(null,false,true);
  answer({json:async()=>({ok:true,sources})});
  assert.equal(await probe,"present");
  assert.equal(rosterReads,1);
  assert.equal(writes,1);
  assert.equal(settled,false);
  ack({ok:true,json:async()=>({ok:true})});
  await initial;
});

await check("a confirmed recovery can be followed by one independent fast outage",async()=>{
  for(const mode of ["second","same-route","healthy-route","one-window","hangup"]){
    const s=privateEndpoint("wifi"),pc=s.c.peer;
    await s.step(12);
    await s.step(3,r=>{r.stalled=true;r.pair="in-progress";});
    assert.equal(s.requests,1);
    const first=s.requestAt[0];
    s.route++;s.local.networkType="cellular";
    pc.__ucrRecoveredPath={at:s.now+500,pairId:"route-2"};
    await s.step(mode==="one-window"?1:3,r=>{r.stalled=false;r.pair="succeeded";});
    if(mode!=="same-route"){
      s.route++;
      s.local.networkType="vpn";
    }
    await s.step(4,(r,i)=>{
      r.stalled=mode!=="healthy-route";r.pair=r.stalled?"in-progress":"succeeded";
      if(i===1&&mode==="hangup")r.c.sessionActive=false;
    });
    assert.equal(s.requests,mode==="second"?2:1,mode);
    if(mode==="second"){
      assert.ok(s.requestAt[1]<=first+8000);
      await s.step(5);
      assert.equal(s.requests,2,"do not repeat the same outage");
    }
  }
});

await check("network changes during one SDP exchange leave one latest route to verify",async()=>{
  for(const retire of [false,true]){
    const s=privateEndpoint("wifi"),c=s.c;
    await s.step(12);
    const attempt=c.restarting={ice:true};
    s.change("cellular");
    s.change("wifi");
    s.change("wifi"); // Same type can mean a different AP; still just a hint.
    assert.equal(s.requests,0,"an advisory event may not start a parallel exchange");
    assert.equal(attempt.routeHint.revision,3);
    c.restarting=false;
    if(retire)c.sessionLifecycleGeneration++;
    c.ucrRetainRouteCheck(attempt);
    assert.equal(c.peer.__ucrPendingRouteCheck?.revision,retire?undefined:3);
    await s.step(2);
    assert.equal(s.requests,0,"a functioning route must not be restarted");
    assert.equal(c.peer.__ucrPendingRouteCheck??null,null);
    if(!retire)assert.ok(s.events.some(e=>/Network route check verified/.test(e)));
  }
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
  assert.ok(!st.c.peer.__ucrPathStallAt,"silence with live consent does not prove a broken interface");
  const first=st.requestAt[0]-at;assert.ok(first>=20000&&first<=24000,"first at ~20 s, got "+first);
  await st.step(45,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"second after a doubled window");
  assert.ok(st.requestAt[1]-st.requestAt[0]>=40000,"backoff 40 s, got "+(st.requestAt[1]-st.requestAt[0]));
  await st.step(70,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"80 s window");
  await st.step(15,s=>{s.stalled=true;});
  assert.equal(st.requests,3);
});

await check("Field 29 Dec: a historical check and our own restart cannot reset a remote silence episode",async()=>{
  const st=privateEndpoint("ethernet");
  await st.step(12);const at=st.now;
  // The actual PC had connected DTLS, advancing own consent and no
  // authenticated remote audio. A single checking tick was historical by
  // the time the repeated recovery was requested.
  await st.step(15,(s,i)=>{s.stalled=true;s.pair=i===0?"in-progress":"succeeded";});
  assert.equal(st.requests,0,"old checking tick must not override proven current own leg");
  await st.step(10,s=>{s.stalled=true;});
  assert.equal(st.requests,1);assert.ok(st.requestAt[0]-at>=20000);
  const first=st.requestAt[0];
  // Our completed ICE restart changes the selected pair, but does not
  // resurrect the remote sender. Raw, unauthenticated traffic is not proof.
  await st.step(30,(s,i)=>{s.stalled=true;if(i===0)s.route++;if(i===4)s.inBytes+=200;});
  assert.equal(st.requests,1,"new own pair and isolated raw packets cannot erase silence backoff");
  await st.step(15,s=>{s.stalled=true;});
  assert.equal(st.requests,2,"remote silence cannot disable bounded recovery permanently");
  assert.ok(st.requestAt[1]-first>=40000);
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
  assert.equal(st.c.peer.__ucrPathStallAt,st.requestAt[0],"verified recovery may get one mixed report");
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


// Two independent endpoints, each running the real native media owner.
// Interface labels are synthetic. A VPN switch can keep the OS interface
// unchanged, and an ICE pair can change without raising a browser event.
function privateEndpoint(initial){
  const s=harness(),c=s.c,pc=c.peer,raw=pc.getStats;
  c.sessionLifecycleGeneration=7;c.suspendDirectNetworkMedia=()=>{};
  c.ucrReprobeSuspendedNow=()=>false; // HTTPS owner exercised in test_heartbeat_single_owner.mjs.
  c.navigator.connection={type:initial,addEventListener:(name,fn)=>{s.notify=fn;}};
  c.ui={joinedPrivacyMode:"private"};c.ucrIceGather.privacyMode="private";
  c.ucrOfferedIceKinds="turn";
  c.ucrPrivacyRouteSnapshot=()=>({privacyMode:"private",iceTransportPolicy:"relay"});
  c.window.__ucrRecoveryTotals={};
  s.policy="relay";s.route=1;s.stopped=0;
  pc.getConfiguration=()=>({iceTransportPolicy:s.policy});
  c.endUnverifiedMedia=async()=>{s.stopped++;};
  Object.assign(s.local,{candidateType:"relay",networkType:initial,relayProtocol:"udp"});
  pc.getStats=async()=>{
    const m=await raw(),id="route-"+s.route;
    m.get("ia").jitterBufferEmittedCount=s.samples;
    m.set(id,m.get("p"));m.get("t").selectedCandidatePairId=id;
    m.set("old",{type:"transport",dtlsState:"closed",selectedCandidatePairId:"other"});
    m.set("other",{type:"candidate-pair",state:"succeeded",localCandidateId:"host",nominated:true});
    m.set("host",{type:"local-candidate",candidateType:"host"});
    return m;
  };
  vm.runInNewContext(section("function ucrIceServerKinds(servers){",'// "pending" means')+
    section("function ucrResolvedIceServerKinds(pc){","function ucrJoinFailureMessage(")+
    section("const UCR_CANDIDATE_TYPES=","function ucrPersistMediaDiagnostics(")+
    section("const ucrNetworkConnection=",'window.addEventListener("offline"'),c);
  s.change=type=>{c.navigator.connection.type=type;s.notify();};
  return s;
}
await check("R15 eight PC / phone VPN and Wi-Fi / cellular states keep one private call",async()=>{
  const pc=privateEndpoint("ethernet"),phone=privateEndpoint("wifi");
  const matrix=[[true,"wifi",true],[true,"wifi",false],[true,"cellular",false],[true,"cellular",true],
    [false,"cellular",false],[false,"wifi",false],[false,"wifi",true],[false,"cellular",true]];
  for(const [desktopVpn,radio,phoneVpn] of matrix){
    for(const [s,vpn,iface] of [[pc,desktopVpn,"ethernet"],[phone,phoneVpn,radio]]){
      const fingerprint=iface+vpn;
      if(s.previous!==fingerprint)s.route++;
      s.previous=fingerprint;
      // The final radio switch keeps VPN enabled and the OS reports
      // the underlying radio. Earlier changes report a VPN interface.
      s.local.networkType=vpn&&!(s===phone&&!desktopVpn&&radio==="cellular")?"vpn":iface;
      s.local.relayProtocol=vpn?"tls":"udp";
      await s.step(2);
      s.change(iface);s.notify();
      await s.step(14);
      const h=s.c.window.__ucrNativeRtpHealth,snapshot=s.c.window.__ucrIceSnapshot;
      assert.equal(h.path.networkType,s.local.networkType);
      assert.equal(h.path.relayProtocol,s.local.relayProtocol);
      assert.equal(h.path.localType,snapshot.localCandidateType);
      assert.equal(snapshot.relayEvidence,"relay");assert.equal(snapshot.observedPolicy,"relay");
      assert.equal(snapshot.selectedAt,s.now);assert.equal(h.audio.freshPlayout,true);
      assert.equal(recov(s).unverifiedRelaySamples,0);assert.equal(s.stopped,0);
      assert.equal(s.requests,0,"verified new path must not be restarted");
    }
  }
  assert.equal(pc.c.window.__ucrNativeRtpHealth.path.changes,2);
  assert.equal(phone.c.window.__ucrNativeRtpHealth.path.changes,8);
  assert.equal(phone.events.filter(m=>m.includes("already verified")).length,3);
  assert.equal(pc.c.sessionLifecycleGeneration,7);assert.equal(phone.c.sessionLifecycleGeneration,7);
});
await check("R15 late interface hints need fresh authenticated audio and fresh consent on that interface",async()=>{
  for(const mode of ["missing-audio","missing-consent","expired","other-interface","failed","rebuild","same-path"]){
    const s=privateEndpoint("wifi");
    await s.step(5);
    if(mode!=="same-path"){s.route++;s.local.networkType="cellular";}
    if(mode==="missing-audio")s.stalled=true;
    if(mode==="missing-consent")s.consentDead=true;
    await s.step(2);
    if(mode==="expired")s.now+=2000;
    if(mode==="failed")s.c.peer.iceConnectionState="failed";
    if(mode==="rebuild")s.c.webrtcNeedsPeerRebuild=true;
    s.change(mode==="other-interface"?"vpn":"cellular");s.notify();
    assert.equal(s.requests,1,mode);
  }
});
await check("R15 no second restart for transition checks, no grace for a true receive stall",async()=>{
  for(const mode of ["id","same-id","same-transport","stall","persistent"]){
    const s=privateEndpoint("wifi");await s.step(20);
    if(mode==="same-transport")s.c.ucrIceGather={...s.c.ucrIceGather};
    else if(mode==="same-id")s.local.networkType="cellular";
    else s.route++;
    await s.step(1);
    if(mode==="stall"){
      s.stalled=true;s.pair="in-progress";await s.step(4);
      assert.equal(s.requests,1);continue;
    }
    await s.step(10,(s,i)=>s.pair=i<6?"in-progress":"succeeded");
    assert.equal(s.requests,0,mode);
    await s.step(14,(s,i)=>s.pair=mode==="persistent"&&i%2?"in-progress":"succeeded");
    assert.equal(s.requests,mode==="persistent"?1:0,mode);
  }
});
await check("R16 restore a stranded uplink even while authenticated incoming Opus still plays",async()=>{
  for(const mode of ["bandwidth","checks","healthy","consent","brief","late","new-pair","offline","absent","no-playout"]){
    const s=privateEndpoint("wifi"),pc=s.c.peer,raw=pc.getStats;
    let checks=0;
    pc.getStats=async()=>{
      const m=await raw();
      m.get("p").consentRequestsSent=checks;
      if(mode==="no-playout")m.get("ia").jitterBufferEmittedCount=0;
      return m;
    };
    s.bwe=713000;await s.step(8);
    s.consentDead=mode!=="consent";
    if(mode==="offline")s.c.navigator.onLine=false;
    if(mode==="absent")s.c.ucrRemoteAbsentSince=s.now;
    await s.step(3,(s,i)=>{
      s.pair=i===2&&mode==="brief"?"succeeded":"in-progress";
      if(mode==="checks")checks++;
      else if(mode!=="healthy")s.bwe=[713000,713000,570000][i];
      if(i===1&&mode==="late")s.now+=4000;
      if(i===1&&mode==="new-pair")s.route++;
    });
    const recover=mode==="checks"||mode==="bandwidth";
    assert.equal(s.requests,recover?1:0,mode);
    if(!recover)continue;
    assert.equal(s.c.window.__ucrNativeRtpHealth.audio.freshPlayout,true);
    assert.equal(s.c.webrtcNeedsPeerRebuild,false);
    assert.ok(s.events.some(e=>e.includes("uplink stalled")));
    s.pair="succeeded";s.consentDead=false;await s.step(8);
    assert.equal(s.requests,1);
  }
});
await check("R15 fast receipt proof needs contiguous actual ingress and cannot replay a route",async()=>{
  for(const mode of ["healthy","loss","overshoot","quiet","gap","late","dtx","old-peer","reset","expired","duplicate","legacy"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={readyState:"open",send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    assert.deepEqual(hints,["UCRMON06"]);
    const inject=(serial,count,quiet=60,version=2,from=channel)=>{
      const bytes=new Uint8Array(18);
      bytes.set(new TextEncoder().encode(version===2?"UCRRTP02":"UCRRTP01"));
      const view=new DataView(bytes.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,quiet);
      assert.equal(c.ucrReceiveRtpReceipt(from,bytes.buffer),true);
    };
    inject(1,100,60,mode==="legacy"?1:2);
    s.now+=250;s.sealed+=4;
    inject(2,104,60,mode==="legacy"?1:2);
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.fast,undefined,"one interval is not enough");
    s.now+=mode==="late"?800:250;
    s.sealed+=mode==="dtx"?0:4;
    inject(mode==="gap"?4:mode==="duplicate"?2:3,mode==="loss"?106:mode==="overshoot"?111:108,
      mode==="quiet"?200:60,mode==="legacy"?1:2,mode==="old-peer"?{...channel}:channel);
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    if(mode==="expired")s.now+=500;
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="healthy"){
      assert.equal(result.fast.sent,8);assert.equal(result.fast.received,8);
      assert.equal(result.fast.windows,2);
      inject(4,108,60,1);
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).fast.windows,2,"legacy fallback cannot downgrade negotiated V2");
    }else assert.equal(result?.fast,undefined,mode);
  }
});

await check("R15 measured modest ingress loss is distinct from strict clean speech proof",async()=>{
  for(const mode of ["moderate","excess-loss","overshoot","stale","reset","gap","quiet"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(serial,count,quiet=60)=>{
      const bytes=new Uint8Array(18);bytes.set(new TextEncoder().encode("UCRRTP02"));
      const view=new DataView(bytes.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,quiet);
      assert.equal(c.ucrReceiveRtpReceipt(channel,bytes.buffer),true);
    };
    inject(1,100);
    s.now+=250;s.sealed+=13;inject(2,112);
    s.now+=250;s.sealed+=13;inject(mode==="gap"?4:3,mode==="overshoot"?126:mode==="excess-loss"?123:124,mode==="quiet"?200:60);
    if(mode==="stale")s.now+=500;
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="moderate"){
      assert.equal(result.fast,undefined,"2 lost packets must never become strict speech proof");
      assert.equal(result.motionIngress.sent,26);assert.equal(result.motionIngress.received,24);
      assert.equal(result.motionIngress.windows,2);
    }else assert.equal(result?.motionIngress??null,null,mode);
  }
});

await check("R15 independent motion evidence spans a short burst without granting strict clean speech proof",async()=>{
  for(const mode of ["two-lost-one-window","three-lost-one-window","excess-aggregate","surplus","gap","late","quiet","reset","stale","zero-ingress"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(serial,count,quiet=60)=>{
      const bytes=new Uint8Array(18);bytes.set(new TextEncoder().encode("UCRRTP02"));
      const view=new DataView(bytes.buffer);view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,quiet);
      assert.equal(c.ucrReceiveRtpReceipt(channel,bytes.buffer),true);
    };
    inject(1,100);s.now+=250;s.sealed+=13;inject(2,113);
    const burst=mode==="three-lost-one-window"?10:mode==="excess-aggregate"?9:mode==="surplus"?14:mode==="zero-ingress"?0:11;
    s.now+=mode==="late"?800:250;s.sealed+=13;inject(mode==="gap"?4:3,113+burst,mode==="quiet"?200:60);
    s.now+=250;s.sealed+=13;inject(mode==="gap"?5:4,126+burst);
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    if(mode==="stale")s.now+=500;
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode!=="surplus")assert.equal(result?.fast,undefined,"a burst cannot become strict speech/transport proof: "+mode);
    if(mode==="two-lost-one-window"||mode==="three-lost-one-window"){
      assert.equal(result.motionIngress.sent,39,mode);
      assert.equal(result.motionIngress.received,26+burst,mode);
      assert.equal(result.motionIngress.windows,3);
      assert.equal(result.motionIngress.at-result.motionIngress.since,750);
    }else assert.equal(result?.motionIngress??null,null,mode+" is not valid bounded movement evidence");
  }
});

await check("R15 canonical publisher ingress is distinct from browser receipt-boundary overshoot",async()=>{
  const s=privateEndpoint("wifi"),c=s.c;
  const channel={readyState:"open",send(){}};
  Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
  vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);await s.step(1);
  const inject=(version,seq,count,{epoch=7n,expected=38,media=38,span=700,age=20,flag=1}={})=>{
    const wire=new Uint8Array(version===7?98:89);wire.set(new TextEncoder().encode("UCRRTP0"+version));const d=new DataView(wire.buffer);
    d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
    if(version===7&&flag){d.setUint8(89,flag);d.setUint16(90,expected);d.setUint16(92,media);d.setUint16(94,span);d.setUint16(96,age);}
    return c.ucrReceiveRtpReceipt(channel,wire.buffer);
  };
  inject(6,1,100);s.now+=250;s.sealed+=13;inject(6,2,111);
  s.now+=250;s.sealed+=13;inject(6,3,124);
  s.now+=250;s.sealed+=13;inject(6,4,139);
  // Exactly 39 ingress and 39 local seals in the complete window, but
  // the latest interval is 13 sealed vs 15 arrived. No exact timing or
  // path proof can be derived from this pair of arrival-clock deltas.
  const legacy=c.ucrRtpReceipt(c.peer,s.now,false);
  assert.equal(legacy.motionSample.sent,13);assert.equal(legacy.motionSample.received,15);
  assert.equal(legacy.motionIngress??null,null);assert.equal(legacy.fast,undefined);
  s.now+=250;s.sealed+=13;
  assert.equal(inject(7,5,152),true,"V7 negotiated packet must be recognized");
  const modern=c.ucrRtpReceipt(c.peer,s.now,false);
  assert.equal(modern.version,7,"real parsed receipt carries negotiated schema into its consumers");
  assert.equal(modern.publisherMotion.sent,38);assert.equal(modern.publisherMotion.received,38);
  assert.equal(modern.publisherMotion.at,s.now-20);assert.equal(modern.publisherMotion.at-modern.publisherMotion.since,700);
  assert.equal(modern.motionIngress??null,null,"not the legacy admission owner");
  assert.equal(modern.fast,undefined,"not strict speech evidence");
  // Drive the real fast return consumer from the real parsed receipt, not
  // a fixture that injects a version field missing from the production view.
  const source=section("async function tryFastSpeechReturn(stats,now){","function fastWireOverflowGuard(");
  assert.ok(source.includes("evaluateOwnedSpeechRecovery"));
  const now=s.now, sender={getParameters:()=>({encodings:[{active:false}]})};
  const stats=new Map([["in",{id:"in",ssrc:10,type:"inbound-rtp",kind:"audio",timestamp:now}],
    ["out",{id:"out",ssrc:11,type:"outbound-rtp",kind:"audio",packetsSent:25,totalPacketSendDelay:.01,timestamp:now}],
    ["rr",{type:"remote-inbound-rtp",kind:"audio",localId:"out",fractionLost:0,timestamp:now}],
    ["pair",{id:"pair",state:"succeeded",availableOutgoingBitrate:350962}],
    ["transport",{type:"transport",selectedCandidatePairId:"pair",dtlsState:"connected"}]]);
  for(const mode of ["recovered-receive-hold","queue","uncertain","outbound","no-current-proof","wrong-epoch","retired-schema"]){
    const calls=[],f={attempted:false,packets:10,sealedBytes:1000,audioDelay:0},pause={sender,fastSpeech:f,
      at:now-300,pair:"pair",audio:"out:11",parameterEpoch:2,generation:modern.publisherGeneration,
      publisherEpoch:mode==="wrong-epoch"?modern.publisherEpoch+1n:modern.publisherEpoch};
    const context=vm.createContext({floorPause:pause,fastSpeechScope:()=>true,qualityBusy:false,voice:{},mediaMutation:false,
      currentAudioObserver:{current:()=>mode==="no-current-proof"?null:{windows:2,spanMs:200,ageMs:0}},
      pc:{__ucrReadNativeRtpProgress:()=>({sealedAudioBytes:4000})},ucrSelectedIceTransport:()=>stats.get("transport"),ucrRtpReceipt:()=>mode==="retired-schema"?{...modern,version:6}:c.ucrRtpReceipt(c.peer,now,false),
      window:{__ucrNativeRtpE2ee:{sealedAudioBytes:4000}},mediaArbiter,videoLossCap:4,prev:null,Date:{now:()=>now},
      health:{path:{},audio:{lossPressure:true,queuePressure:mode==="queue",lossUncertain:mode==="uncertain",outboundLossPressure:mode==="outbound"},
        quality:{audioCapBps:48000},voice:{measuredWireBps:120000,encoderBps:48000,overheadBytes:160,transportHeaderBytes:40,ptime:20}},
      ucrVoiceWireBps:(opus,overhead,ptime,transport)=>mediaArbiter.computeVoiceWireBps(opus,overhead,ptime,transport),
      lastAppliedBudget:mediaArbiter.computeMediaBudget({target:0,audioTier:2,audioCap:48000,ptime:20}),
      applyCameraIntent:async(...args)=>calls.push(args)});
    vm.runInContext(source,context);await context.tryFastSpeechReturn(stats,now);
    assert.equal(calls.length,mode==="recovered-receive-hold"?1:0,mode);
    if(calls.length){assert.equal(calls[0][3].plan.budget.camera.maxBitrate,24000);assert.equal(calls[0][3].plan.budget.audio,context.lastAppliedBudget.audio);}
  }
});

await check("R15 canonical ingress V7 is opt-in and never proof-only or reusable across gaps",async()=>{
  for(const mode of ["exact","unsolicited","wrong-channel","wrong-call","bad-count","bad-age","bad-duration","loss","duplicate","no-advance","gap","epoch","missing","stale","downgrade","reset","event"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={readyState:"open",send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);await s.step(1);
    const frame=(version,seq,count,{epoch=7n,expected=38,media=38,span=700,age=20,flag=1,source=channel,proof=false}={})=>{
      const wire=new Uint8Array(version===7?98:89);wire.set(new TextEncoder().encode("UCRRTP0"+version));const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,proof?0:60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(proof){d.setUint8(38,2);d.setUint32(43,17);d.setUint16(41,20);}
      if(version===7&&flag){d.setUint8(89,flag);d.setUint16(90,expected);d.setUint16(92,media);d.setUint16(94,span);d.setUint16(96,age);}
      assert.equal(c.ucrReceiveRtpReceipt(source,wire.buffer),true);
    };
    frame(6,1,100);s.now+=250;s.sealed+=13;
    if(mode!=="unsolicited")c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="wrong-call")c.claims={call_id:"group-fixture"};
    frame(7,2,113,{source:mode==="wrong-channel"?{...channel}:channel,
      media:mode==="bad-count"?39:mode==="loss"?37:38,age:mode==="bad-age"?121:20,span:mode==="bad-duration"?399:700,
      flag:mode==="missing"?0:1});
    let row=c.ucrRtpReceipt(c.peer,s.now,false),pm=row?.publisherMotion;
    if(["unsolicited","wrong-channel","wrong-call","bad-count","bad-age","bad-duration","missing"].includes(mode)){
      assert.equal(pm??null,null,mode);continue;
    }
    assert.equal(pm.received,mode==="loss"?37:38,mode);assert.equal(pm.at,s.now-20);
    assert.equal(row.fast,undefined);assert.equal(row.motionIngress??null,null,mode);
    assert.ok(hints.includes("UCRMON07"));
    const previous=pm.at;
    s.now+=250;s.sealed+=13;
    if(mode==="event")frame(7,0,0,{proof:true});
    else if(mode==="duplicate")frame(7,2,126);
    else if(mode==="no-advance")frame(7,3,113);
    else if(mode==="gap")frame(7,4,126);
    else if(mode==="epoch")frame(7,3,126,{epoch:8n});
    else if(mode==="downgrade")frame(6,3,126);
    else if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    else if(mode==="stale")s.now+=201;
    else continue;
    row=c.ucrRtpReceipt(c.peer,s.now,false);
    if(["event","duplicate","downgrade"].includes(mode))assert.equal(row.publisherMotion.at,previous,"no renewal: "+mode);
    else assert.equal(row?.publisherMotion??null,null,mode);
  }
});

await check("R15 one boundary catch-up preserves only original clean camera evidence",async()=>{
  for(const mode of ["single","compensated","two-deficit","second","deficit","gap","reset","expired"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(serial,count)=>{
      const bytes=new Uint8Array(18);bytes.set(new TextEncoder().encode("UCRRTP02"));
      const view=new DataView(bytes.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,60);
      assert.equal(c.ucrReceiveRtpReceipt(channel,bytes.buffer),true);
    };
    inject(1,100);s.now+=200;s.sealed+=13;inject(2,113);
    s.now+=200;s.sealed+=12;const before=mode==="compensated"?124:mode==="two-deficit"?123:125;inject(3,before);
    const proved=c.ucrRtpReceipt(c.peer,s.now,false).motionIngress;
    s.now+=200;s.sealed+=12;inject(mode==="gap"?5:4,before+13);
    const catchup=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(catchup?.motionIngress??null,null);
    if(mode==="second"||mode==="deficit"){
      s.now+=200;s.sealed+=12;inject(5,mode==="second"?151:149);
    }
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    if(mode==="expired")s.now+=251;
    const retained=c.ucrRtpReceipt(c.peer,s.now,false)?.retainedMotionIngress??null;
    if(mode==="single"||mode==="compensated"){
      assert.equal(retained.sent,25);assert.equal(retained.received,mode==="single"?25:24);
      assert.equal(retained.at,proved.at);assert.equal(retained.since,proved.since);
    }else assert.equal(retained,null,mode);
  }
});

await check("R15 individual receipt interval can bridge only continuity, never become aggregate admission",async()=>{
  for(const mode of ["sample","late","gap","reset","expired","quiet","zero","duplicate"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(serial,count,quiet=60)=>{
      const bytes=new Uint8Array(18);bytes.set(new TextEncoder().encode("UCRRTP02"));
      const view=new DataView(bytes.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,quiet);
      assert.equal(c.ucrReceiveRtpReceipt(channel,bytes.buffer),true);
    };
    inject(1,100);
    s.now+=mode==="late"?800:250;s.sealed+=12;
    inject(mode==="gap"?3:2,mode==="zero"?100:112,mode==="quiet"?121:60);
    if(mode==="duplicate"){
      s.now+=200;s.sealed+=12;inject(2,124);
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).motionSample.at,s.now-200,"duplicate cannot extend interval evidence");
      continue;
    }
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    if(mode==="expired")s.now+=451;
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(result?.fast,undefined,mode);
    assert.equal(result?.motionIngress??null,null,mode);
    if(mode==="sample"){
      assert.equal(result.motionSample.sent,12);assert.equal(result.motionSample.received,12);
      assert.equal(result.motionSample.at-result.motionSample.since,250);
    }else assert.equal(result?.motionSample??null,null,mode);
  }
});

await check("R15 long Opus packet cadence keeps continuous measured ingress without fabricating clean evidence",async()=>{
  const s=privateEndpoint("wifi"),c=s.c;
  const channel={readyState:"open",send(){}};
  Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
  vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
  await s.step(1);
  const inject=(serial,count)=>{
    const bytes=new Uint8Array(18);bytes.set(new TextEncoder().encode("UCRRTP02"));
    const view=new DataView(bytes.buffer);view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,60);
    assert.equal(c.ucrReceiveRtpReceipt(channel,bytes.buffer),true);
  };
  inject(1,100);
  s.now+=250;s.sealed+=6;inject(2,106);
  s.now+=250;s.sealed+=6;inject(3,112);
  const result=c.ucrRtpReceipt(c.peer,s.now,false);
  assert.equal(result.motionIngress.sent,12);
  assert.equal(result.motionIngress.received,12);
  assert.equal(result.motionIngress.at-result.motionIngress.since,500);
  c.ucrRtpReceipt(c.peer,s.now,true);
  assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.motionIngress??null,null);
});

await check("R15 higher receipt negotiation survives loss and V1/V2 fallback without downgrading",async()=>{
  for(const mode of ["directional-retry","fast-only","legacy-only"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={readyState:"open",bufferedAmount:0,send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    const inject=(version,serial,count,downlink=null,generation=4n,epoch=7n)=>{
      const wire=new Uint8Array(version===3?38:18);
      wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const view=new DataView(wire.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,60);
      if(version===3){
        view.setBigUint64(18,generation);view.setBigUint64(26,epoch);
        if(downlink){view.setUint8(34,1);view.setUint8(35,downlink.fraction);view.setUint16(36,downlink.age);}
      }
      assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
    };
    await s.step(6);assert.deepEqual(hints,["UCRMON06","UCRMON05","UCRMON04","UCRMON03","UCRMON02","UCRMON01"]);
    // Higher-version hints were dropped; legacy still responds.
    inject(1,1,100);
    await s.step(5);
    assert.equal(hints.filter(x=>x==="UCRMON04").length,2,"retry V4 after V1");
    assert.equal(hints.filter(x=>x==="UCRMON03").length,2,"retry V3 after V1");
    assert.equal(hints.filter(x=>x==="UCRMON02").length,2,"retry V2 after V1");
    if(mode==="legacy-only"){
      await s.step(10);
      assert.equal(hints.filter(x=>x==="UCRMON03").length,3);
      assert.equal(hints.filter(x=>x==="UCRMON02").length,3);
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.fast,undefined);
      continue;
    }
    inject(2,2,150);
    s.now+=250;s.sealed+=4;inject(2,3,154);
    s.now+=250;s.sealed+=4;inject(2,4,158);
    const proof=c.ucrRtpReceipt(c.peer,s.now,false)?.fast;
    assert.equal(proof?.windows,2);assert.equal(proof?.received,8);
    await s.step(5);
    assert.equal(hints.filter(x=>x==="UCRMON03").length,3,"retry V3 even after confirmed V2");
    if(mode==="fast-only"){
      await s.step(8);
      assert.equal(hints.filter(x=>x==="UCRMON03").length,3);
      continue;
    }
    inject(3,5,200,{fraction:0,age:30});
    s.now+=250;s.sealed+=4;inject(3,6,204,{fraction:0,age:50});
    s.now+=250;s.sealed+=4;inject(3,7,208,{fraction:0,age:60});
    let combined=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(combined.fast.received,8);
    assert.equal(combined.directional.fraction,0);
    assert.equal(combined.directional.observedAt,s.now-60);
    inject(2,8,212); // exact older version cannot replace the V3 proof
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).directional.fraction,0);
    const oldHints=hints.filter(x=>x!=="UCRMON04"&&x!=="UCRMON05"&&x!=="UCRMON06").length;
    await s.step(8);
    assert.equal(hints.filter(x=>x!=="UCRMON04"&&x!=="UCRMON05"&&x!=="UCRMON06").length,oldHints,"higher-version negotiation must never restart older opt-ins");
    assert.equal(hints.filter(x=>x==="UCRMON05").length,3,"V5 retries stay bounded without a modern response");
    assert.equal(hints.filter(x=>x==="UCRMON04").length,3,"the new optional proof has bounded retries after V3");
    assert.equal(s.requests,0,"absent receipt is not a transport outage");
  }
});

await check("R15 directional receipt rejects old publisher epochs, gaps and missing or stale downstream evidence",async()=>{
  for(const mode of ["zero","loss","missing","stale","old-epoch","new-epoch","new-generation","reset","invalid-flag","wrong-peer"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send:()=>{}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(serial,count,opts={})=>{
      const wire=new Uint8Array(38);wire.set(new TextEncoder().encode("UCRRTP03"));
      const view=new DataView(wire.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);view.setUint16(16,60);
      view.setBigUint64(18,opts.generation??4n);view.setBigUint64(26,opts.epoch??7n);
      view.setUint8(34,opts.flag??1);view.setUint8(35,opts.fraction??0);
      view.setUint16(36,opts.age??60);
      assert.equal(c.ucrReceiveRtpReceipt(opts.channel??channel,wire.buffer),true);
    };
    inject(1,100);
    s.now+=250;s.sealed+=4;inject(2,104);
    s.now+=250;s.sealed+=4;inject(3,108);
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).fast.received,8);
    s.now+=250;s.sealed+=4;
    inject(4,112,{
      fraction:mode==="loss"?38:0,
      flag:mode==="missing"?0:mode==="invalid-flag"?2:1,
      age:mode==="missing"?0:mode==="stale"?1600:60,
      epoch:mode==="old-epoch"?6n:mode==="new-epoch"?8n:7n,
      generation:mode==="new-generation"?5n:4n,
      channel:mode==="wrong-peer"?{...channel}:channel
    });
    if(mode==="reset")c.ucrRtpReceipt(c.peer,s.now,true);
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(["missing","stale","reset"].includes(mode))assert.ok(!result?.directional,mode);
    else if(mode==="loss")assert.equal(result.directional.fraction,38);
    else if(["new-epoch","new-generation"].includes(mode))assert.ok(!result?.fast,"a new publisher route cannot reuse ingress windows");
    else if(["old-epoch","invalid-flag","wrong-peer"].includes(mode)){
      assert.equal(result.fast.received,8,"old or malformed evidence cannot extend the window");
      assert.equal(result.directional.observedAt,s.now-310);
    }else assert.equal(result.directional.fraction,0);
  }
});

await check("R15 negotiated unordered receipt lane survives handover without mixing or replaying old lane evidence",async()=>{
  for(const mode of ["modern","immediate-v6","legacy","malformed","failed-local-send","no-hello","legacy-busy","closed"]){
    const s=privateEndpoint("wifi"),c=s.c,legacyHints=[],audioHints=[];
    let fail=mode==="failed-local-send",misrouted=0;
    const legacy={readyState:"open",bufferedAmount:0,send:wire=>{
      const hint=new TextDecoder().decode(wire);
      if(fail&&hint.startsWith("UCRMAU"))throw Error("local send temporarily busy");
      legacyHints.push(hint);
    }};
    const audio={label:"ucr.e2ee.audio.v3",ordered:false,readyState:"connecting",bufferedAmount:0,send:wire=>{
      const hint=new TextDecoder().decode(wire);
      if(fail&&hint.startsWith("UCRMAU"))throw Error("local send temporarily busy");
      audioHints.push(hint);
    }};
    Object.assign(c,{TextEncoder,e2eeChannelV2:legacy,e2eeAudioChannel:null,e2eeAudioSelected:false,
      e2eeAudioHelloTimer:null,e2eeAdapterReady:true,ucrNativeRtpMode:true,e2eeChannel:{readyState:"open"},
      e2eeAdapter:()=>null,requireCompatibleE2eeAdapter:()=>{misrouted++;return null;}});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    vm.runInNewContext(section("function attachAudioE2eeDataChannel(","function attachE2eeDataChannel("),c);
    c.attachAudioE2eeDataChannel(audio);audio.readyState="open";
    if(mode!=="no-hello")audio.onmessage({data:new TextEncoder().encode("UCRAUD03").buffer});
    const frame=(seq,count,{proof=false,invalid=false,epoch=7n,report=17,version=4}={})=>{
      const wire=new Uint8Array(version===6?89:55);wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,proof?0:60);
      d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      d.setUint8(34,1);d.setUint8(35,0);d.setUint16(36,20);d.setUint32(51,9);
      d.setUint8(38,invalid?3:proof?2:1);d.setUint32(43,report);d.setUint16(41,40);
      return wire.buffer;
    };
    const inspect=()=>c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="legacy-busy")legacy.bufferedAmount=16000;
    inspect();
    if(mode==="legacy-busy"){assert.ok(audioHints.includes("UCRMAU06"));legacy.bufferedAmount=0;inspect();}
    assert.ok(legacyHints.includes("UCRMON06"),"modern proof must be negotiated on the existing control lane");
    if(mode==="immediate-v6"){
      assert.equal(legacyHints[0],"UCRMAU06","combined schema/lane opt-in precedes the independent legacy hint");
      audio.onmessage({data:frame(1,100,{version:6})});
      assert.equal(c.peer.__ucrReceipts.channel,audio);
      assert.equal(c.peer.__ucrReceipts.version,6);
      assert.equal(legacyHints.filter(h=>h==="UCRMON07").length,1,"request publisher counts on first numeric audio receipt");
      s.now+=250;s.sealed+=4;audio.onmessage({data:frame(2,104,{version:6})});
      s.now+=250;s.sealed+=4;audio.onmessage({data:frame(3,108,{version:6})});
      assert.equal(inspect().fast.received,8);
      assert.equal(legacyHints.filter(h=>h==="UCRMON07").length,1,"same request budget and cooldown");
      audio.onmessage({data:frame(4,999)});
      assert.equal(c.peer.__ucrReceipts.serial,3,"late V4 cannot downgrade the first V6 lane");
      assert.ok(!legacyHints.includes("UCRMAU04"));
      assert.equal(misrouted,0);continue;
    }
    c.ucrReceiveRtpReceipt(legacy,frame(1,100));
    s.now+=250;s.sealed+=4;c.ucrReceiveRtpReceipt(legacy,frame(2,104));
    s.now+=250;s.sealed+=4;c.ucrReceiveRtpReceipt(legacy,frame(3,108));
    assert.equal(inspect().fast.received,8);
    if(mode==="no-hello"){
      assert.equal(audioHints.length,0,"media HELLO cannot be fabricated");
      assert.ok(legacyHints.includes("UCRMAU06"),"known control path negotiates before delayed media HELLO");
      assert.equal(c.e2eeAudioSelected,false);
    }
    if(mode==="failed-local-send"){
      assert.equal(c.peer.__ucrReceipts.audioRequests,0,"failed send cannot consume opt-in");
      fail=false;s.now+=1000;inspect();
    }
    assert.ok([...audioHints,...legacyHints].includes("UCRMAU06"),"client must explicitly opt into the existing unordered audio lane");
    if(mode==="legacy"){
      s.now+=250;s.sealed+=4;c.ucrReceiveRtpReceipt(legacy,frame(4,112));
      assert.equal(inspect().fast.received,12);assert.equal(c.peer.__ucrReceipts.channel,legacy);
      assert.ok(legacyHints.includes("UCRMAU04"),"old SFU ignores combined hint and receives compatible V4 fallback");
      assert.ok(legacyHints.indexOf("UCRMAU06")<legacyHints.indexOf("UCRMAU04"));
      continue;
    }
    audio.onmessage({data:frame(0,0,{proof:true,report:18})});
    assert.equal(c.peer.__ucrReceipts.channel,legacy,"event-only report cannot adopt a new lane");
    audio.onmessage({data:frame(3,108)});
    assert.equal(c.peer.__ucrReceipts.channel,legacy,"duplicate serial cannot adopt a new lane");
    audio.onmessage({data:frame(4,112,{epoch:6n})});
    assert.equal(c.peer.__ucrReceipts.channel,legacy,"retired epoch cannot adopt a new lane");
    if(mode==="malformed"){
      audio.onmessage({data:frame(4,112,{invalid:true})});
      assert.equal(c.peer.__ucrReceipts.channel,legacy);assert.equal(misrouted,0);continue;
    }
    s.now+=250;s.sealed+=4;audio.onmessage({data:frame(4,112)});
    assert.equal(c.peer.__ucrReceipts.channel,audio);
    assert.equal(inspect().fast,undefined,"old lane ingress evidence cannot certify new lane");
    s.now+=250;s.sealed+=4;c.ucrReceiveRtpReceipt(legacy,frame(99,999));
    audio.onmessage({data:frame(5,116)});
    assert.equal(inspect().fast,undefined);
    s.now+=250;s.sealed+=4;audio.onmessage({data:frame(6,120)});
    assert.equal(inspect().fast.received,8);
    assert.equal(misrouted,0,"numeric receipt must never enter media decoding");
    if(mode==="closed"){
      audio.readyState="closed";audio.onclose();
      assert.equal(inspect(),null,"closed lane retires all evidence");
      assert.equal(c.peer.__ucrReceipts.channel,legacy);
      assert.equal(c.ucrReceiveRtpReceipt(audio,frame(7,124)),true);
      assert.equal(inspect(),null);
      c.ucrReceiveRtpReceipt(legacy,frame(7,124));
      assert.equal(inspect().fast,undefined,"fallback obtains a new baseline, not a restored old window");
    }
  }
});

await check("R15 merge provenance is opt-in, exact and invalidated by a new publisher epoch",async()=>{
  for(const mode of ["valid","unknown","old-version","bad-fraction","bad-held","stale","new-epoch","wrong-peer","older-periodic","older-periodic-adverse","older-periodic-old-direction","older-periodic-mutated-direction","same-serial-altered"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={label:"receipt-channel",readyState:"open",bufferedAmount:0,send:wire=>hints.push(new TextDecoder().decode(wire))};
    let misrouted=0;
    Object.assign(c,{TextEncoder,e2eeChannelV2:null,e2eeAdapterReady:true,ucrNativeRtpMode:true,
      E2EE_UNORDERED_CHANNEL_LABEL:"receipt-channel",isE2eeKeyframeRequest:()=>false,
      receiveE2eeChunkV2:()=>{misrouted++;return null;}});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    // Drive the real negotiated DataChannel handler, not just its parser.
    vm.runInNewContext(section("function attachUnorderedE2eeDataChannel(","// Aggregate encrypted transport pressure"),c);
    c.attachUnorderedE2eeDataChannel(channel);
    await s.step(1);assert.deepEqual(hints,["UCRMON06"]);
    const inject=(version,seq,count,opts={})=>{
      const wire=new Uint8Array(version===4?55:38);wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,opts.proofOnly?0:60);d.setBigUint64(18,4n);d.setBigUint64(26,opts.epoch??7n);
      d.setUint8(34,1);d.setUint8(35,opts.downlinkFraction??20);d.setUint16(36,60);
      if(version===4&&!opts.unknown){d.setUint8(38,opts.proofOnly?2:1);d.setUint8(39,opts.raw??2);d.setUint8(40,opts.merged??20);
        d.setUint16(41,opts.age??100);d.setUint32(43,opts.report??17);d.setUint32(47,opts.held??9);}
      if(version===4)d.setUint32(51,opts.downlinkSerial??9);
      if(opts.channel&&opts.channel!==channel){
        const live=c.e2eeChannelV2;c.e2eeChannelV2=opts.channel;
        channel.onmessage({data:wire.buffer});c.e2eeChannelV2=live;
      }else channel.onmessage({data:wire.buffer});
      assert.equal(misrouted,0,"negotiated receipt must never enter the encrypted-media reassembler");
    };
    inject(4,1,100);
    s.now+=250;s.sealed+=4;inject(4,2,104);
    s.now+=250;s.sealed+=4;inject(4,3,108);
    s.now+=250;s.sealed+=4;inject(4,4,112);
    const before=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(before.merge.reportSerial,17);assert.equal(before.merge.heldSerial,9);assert.equal(before.merge.raw,2);
    // Independently written RR proof arrives between normal 250 ms samples.
    // It may update the directional report, but never refreshes ingress evidence.
    s.now+=20;inject(4,0,0,{report:18,proofOnly:true});
    const event=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(event.merge.reportSerial,18);assert.equal(event.fast.at,before.fast.at);
    assert.equal(c.peer.__ucrReceipts.serial,4);assert.equal(c.peer.__ucrReceipts.last.at,before.at);
    inject(4,0,0,{report:19,proofOnly:true,epoch:8n});
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge.reportSerial,18);
    s.now+=230;s.sealed+=4;
    inject(mode==="old-version"?3:4,5,116,{report:mode.startsWith("older-periodic")?17:18,unknown:mode==="unknown",
      downlinkFraction:mode==="older-periodic-adverse"?70:mode==="older-periodic-old-direction"?0:mode==="older-periodic-mutated-direction"?0:20,downlinkSerial:mode==="older-periodic-adverse"?10:mode==="older-periodic-old-direction"?8:9,
      raw:mode==="bad-fraction"?21:mode==="same-serial-altered"?3:2,held:mode==="bad-held"?0:9,age:mode==="stale"?1501:100,
      epoch:mode==="new-epoch"?8n:7n,channel:mode==="wrong-peer"?{...channel}:channel});
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="unknown"){
      assert.ok(!result?.merge);
      inject(4,0,0,{report:20,proofOnly:true});
      assert.ok(!c.ucrRtpReceipt(c.peer,s.now,false)?.merge,"missing periodic proof cannot be resurrected by a delayed event");
      s.now+=250;s.sealed+=4;inject(4,6,120,{report:18});
      assert.ok(!c.ucrRtpReceipt(c.peer,s.now,false)?.merge,"unknown cannot be reversed by a duplicate report");
      s.now+=250;s.sealed+=4;inject(4,7,124,{report:21});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge.reportSerial,21,"new exact report can reestablish evidence");
    }
    else if(mode==="new-epoch"){assert.ok(!result?.fast);assert.equal(result?.merge?.publisherEpoch,8n);}
    else if(mode==="valid"){
      assert.equal(result.merge.reportSerial,18);
      assert.ok(result.merge.observedAt<=event.merge.observedAt,"same RR must not appear newer because of transport delivery delay");
    }
    else if(mode==="same-serial-altered")assert.ok(!result?.merge,"same serial cannot describe different receiver reports");
    else if(mode==="older-periodic"){
      assert.equal(result.merge.reportSerial,18,"older periodic report cannot retire newer write proof");
      assert.equal(result.merge.observedAt,event.merge.observedAt,"delayed packet cannot extend freshness");
      assert.equal(result.fast.received,12,"independent numeric receipt remains usable");
    }
    else if(mode==="older-periodic-adverse"){
      assert.ok(!result?.merge,"new downstream loss revokes the conflicting event proof");
      assert.equal(result.directional.fraction,70,"new adverse direction remains visible");
    }
    else if(mode==="older-periodic-old-direction"||mode==="older-periodic-mutated-direction"){
      assert.ok(!result?.merge,"conflicting direction revokes merge proof");
      assert.ok(!result?.directional,"a stale or mutated direction cannot certify clean downlink");
      inject(4,0,0,{report:20,proofOnly:true});
      assert.ok(!c.ucrRtpReceipt(c.peer,s.now,false)?.merge,"event alone cannot resurrect revoked proof");
    }
    else assert.equal(result.merge.reportSerial,18,"invalid/delayed feedback cannot replace a current event proof");
    assert.equal(c.peer.__ucrReceipts.version,4,"the actual channel dispatch completed V4 negotiation");
    assert.equal(hints[0],"UCRMON06","modern peer needs no lower-version negotiation before V6");
    assert.ok(hints.slice(1).length<=6&&hints.slice(1).every(hint=>hint==="UCRMON05"||hint==="UCRMON06"),
      "only bounded higher-version video provenance opt-ins after V4");
    const proof=c.ucrRtpReceipt(c.peer,s.now,false)?.merge?.reportSerial;
    channel.onmessage({data:new Uint8Array(55).buffer});
    assert.equal(misrouted,1,"equal-sized non-receipt remains with the existing media parser");
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.merge?.reportSerial,proof);
    assert.equal(s.requests,0,"numeric proof is not transport authority");
  }
});

await check("R15 initial modern receipt provides video interval before legacy fallback and cannot downgrade",async()=>{
  const s=privateEndpoint("wifi"),c=s.c,hints=[];
  const channel={readyState:"open",bufferedAmount:0,send:wire=>hints.push(new TextDecoder().decode(wire))};
  Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
  vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
  await s.step(1);
  assert.deepEqual(hints,["UCRMON06"]);
  const inject=(version,seq,count)=>{
    const wire=new Uint8Array(version===5?67:55);wire.set(new TextEncoder().encode("UCRRTP0"+version));
    const d=new DataView(wire.buffer);
    d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,7n);
    if(version===5){d.setUint8(55,1);d.setUint8(56,85);d.setUint16(57,3);d.setUint16(59,1);d.setUint16(61,50);d.setUint32(63,7);}
    assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
  };
  inject(5,1,100);
  let current=c.ucrRtpReceipt(c.peer,s.now,false);
  assert.equal(c.peer.__ucrReceipts.version,5);
  assert.equal(current.video.expected,3);assert.equal(current.video.lost,1);
  assert.equal(current.video.observedAt,s.now-50);
  inject(4,2,105);
  current=c.ucrRtpReceipt(c.peer,s.now,false);
  assert.equal(c.peer.__ucrReceipts.version,5,"late fallback cannot replace actual modern interval");
  assert.equal(current.video.serial,7);
  await s.step(1);assert.deepEqual(hints,["UCRMON06","UCRMON06"],"only newer bounded hints after actual V5 response");
  assert.equal(s.requests,0,"startup telemetry is not a transport outage");
});

await check("R15 V6 holds historical downlink identity until its original SFU deadline, never current direction",async()=>{
  for(const mode of ["exact","withdraw","replay","new-adverse","mutated","new-epoch","expired","raw-loss","wrong-held"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",bufferedAmount:0,send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const epochAt=s.now-100;
    let seq=0,received=100;
    const frame=({age=s.now-epochAt,epoch=7n,direction=9,fraction=11,held=9,raw=0}={})=>{
      const wire=new Uint8Array(89);wire.set(new TextEncoder().encode("UCRRTP06"));const d=new DataView(wire.buffer);
      d.setUint32(8,++seq);d.setUint32(12,received+=12);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(direction){d.setUint8(34,1);d.setUint8(35,fraction);d.setUint16(36,age);d.setUint32(51,direction);}
      d.setUint8(38,1);d.setUint8(39,raw);d.setUint8(40,11);d.setUint16(41,25);d.setUint32(43,seq+20);d.setUint32(47,held);
      assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
      return c.ucrRtpReceipt(c.peer,s.now,false);
    };
    const initial=frame();assert.equal(initial.directional.fraction,11);assert.equal(initial.heldDirection?.serial,9);
    for(let i=0;i<11;i++){s.now+=250;s.sealed+=12;frame();}
    const historical=frame();assert.ok(!historical.directional,"historical age never becomes current direction");
    assert.equal(historical.heldDirection?.serial,9);assert.ok(historical.heldDirection.observedAt<=epochAt);
    s.now+=250;s.sealed+=12;
    let result;
    if(mode==="withdraw"||mode==="replay"){
      result=frame({direction:0});assert.ok(!result.heldDirection);
      if(mode==="replay") {s.now+=250;s.sealed+=12;result=frame({age:10});}
    }else if(mode==="new-adverse")result=frame({direction:10,fraction:30,age:10});
    else if(mode==="mutated")result=frame({fraction:12,age:10});
    else if(mode==="new-epoch")result=frame({epoch:8n,direction:0});
    else if(mode==="expired"){s.now=epochAt+5000;s.sealed+=12;result=frame({age:1});}
    else if(mode==="raw-loss")result=frame({raw:2});
    else if(mode==="wrong-held")result=frame({held:8});
    else result=frame({age:1}); // lower advertised age cannot renew the original sample
    if(mode==="exact"){
      assert.equal(result.heldDirection.serial,9);assert.ok(result.heldDirection.observedAt<=epochAt);
      assert.ok(!result.directional);
    }else assert.ok(!result?.heldDirection,mode+" cannot reissue historical authority");
  }
});

await check("R15 V5 upgrade keeps established audio proof and independent direction advances without a new RR",async()=>{
  for(const mode of ["same","advance","adverse","first-direction","withdraw","replay","epoch","old","mutated"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const frame=(version,seq,{epoch=7n,report=17,direction=9,fraction=0,age=20,proof=false}={})=>{
      const wire=new Uint8Array(version===5?67:55);wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,proof?0:seq);d.setUint32(12,proof?0:100+seq*4);d.setUint16(16,proof?0:60);
      d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(direction){d.setUint8(34,1);d.setUint8(35,fraction);d.setUint16(36,age);d.setUint32(51,direction);}
      if(report){d.setUint8(38,proof?2:1);d.setUint16(41,age);d.setUint32(43,report);}
      return c.ucrReceiveRtpReceipt(channel,wire.buffer);
    };
    const inspect=()=>c.ucrRtpReceipt(c.peer,s.now,false);
    const initialDirection=mode==="first-direction"?0:9;
    frame(4,1,{direction:initialDirection});s.now+=250;s.sealed+=4;frame(4,2,{age:270,direction:initialDirection});
    s.now+=250;s.sealed+=4;frame(4,3,{age:520,direction:initialDirection});
    const old=inspect();assert.equal(old.fast.received,8);
    assert.equal(old.directional?.serial,initialDirection||undefined);
    s.now+=250;s.sealed+=4;
    frame(5,4,{direction:mode==="old"?8:["advance","adverse","first-direction"].includes(mode)?10:["withdraw","replay"].includes(mode)?0:9,
      fraction:["mutated","adverse"].includes(mode)?20:0,report:["advance","adverse","withdraw","replay"].includes(mode)?0:17,
      age:20,epoch:mode==="epoch"?8n:7n});
    const result=inspect();assert.equal(c.peer.__ucrReceipts.version,5);
    if(mode==="same"){
      assert.equal(result.fast.received,12);
      assert.equal(result.merge.reportSerial,17);
      assert.ok(result.merge.observedAt<=old.merge.observedAt);
      assert.ok(result.directional.observedAt<=old.directional.observedAt);
    }else if(mode==="advance"||mode==="adverse"||mode==="first-direction"){
      assert.equal(result.directional.serial,10);
      assert.equal(result.directional.fraction,mode==="adverse"?20:0);
      assert.equal(result.merge,null,"independent subscriber update cannot create a publisher RR");
    }else if(mode==="epoch"){
      assert.equal(result.fast,undefined);
      assert.equal(result.directional.serial,9);
      assert.ok(result.directional.observedAt>old.directional.observedAt);
    }else{
      assert.ok(!result.directional,mode+" must retire the old observation");
      if(mode==="replay"){
        s.now+=250;s.sealed+=4;frame(5,5);
        assert.ok(!inspect().directional,"duplicate after explicit withdrawal cannot become fresh");
      }
    }
  }
});

await check("R15 V5 video receipt is independent, route-bound and cannot replay a sparse denominator",async()=>{
  for(const mode of ["valid","changed","unknown","old-video","new-epoch","wrong-channel","stale","impossible","replayed"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const frame=(seq,{serial=7,expected=5,lost=1,fraction=51,age=20,epoch=7n,source=channel,absent=false}={})=>{
      const wire=new Uint8Array(67);wire.set(new TextEncoder().encode("UCRRTP05"));const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,100+seq*4);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(!absent){d.setUint8(55,1);d.setUint8(56,fraction);d.setUint16(57,expected);
        d.setUint16(59,lost);d.setUint16(61,age);d.setUint32(63,serial);}
      assert.equal(c.ucrReceiveRtpReceipt(source,wire.buffer),true);
    };
    frame(1);const first=c.ucrRtpReceipt(c.peer,s.now,false).video;
    assert.equal(first.expected,5);assert.equal(first.lost,1);
    s.now+=250;s.sealed+=4;
    frame(2,{serial:mode==="old-video"?6:7,expected:mode==="changed"?10:5,lost:mode==="changed"?2:mode==="impossible"?5:1,
      age:mode==="stale"?1600:0,epoch:mode==="new-epoch"?8n:7n,source:mode==="wrong-channel"?{...channel}:channel,absent:mode==="unknown"});
    let next=c.ucrRtpReceipt(c.peer,s.now,false).video;
    if(mode==="valid"||mode==="wrong-channel"||mode==="stale"||mode==="impossible")
      assert.ok(next&&next.observedAt<=first.observedAt,mode+" may retain only old evidence age");
    else if(mode==="new-epoch")assert.ok(next&&next.observedAt>first.observedAt,"new epoch may establish a new exact baseline");
    else if(mode==="replayed"){
      s.now+=250;frame(3,{absent:true});assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).video,undefined);
      s.now+=250;frame(4);assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).video,undefined);
    }else assert.ok(!next,mode);
  }
});

await check("R15 the first written RR can confirm its identity immediately after the numeric V4 baseline",async()=>{
  for(const mode of ["first","no-baseline","wrong-epoch","wrong-peer","expired-baseline","before-baseline","revoked","malformed-proof"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const frame=(seq,count,{proof=false,report=0,epoch=7n,source=channel,age=20,malformed=false}={})=>{
      const wire=new Uint8Array(55);wire.set(new TextEncoder().encode("UCRRTP04"));const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,proof?0:60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(report){d.setUint8(34,1);d.setUint8(35,7);d.setUint16(36,20);d.setUint32(51,9);
        d.setUint8(38,proof?2:1);d.setUint8(39,0);d.setUint8(40,7);d.setUint16(41,age);
        d.setUint32(43,report);d.setUint32(47,malformed?0:9);}
      assert.equal(c.ucrReceiveRtpReceipt(source,wire.buffer),true);
    };
    if(mode!=="no-baseline")frame(1,100,{report:mode==="revoked"?7:0});
    if(mode==="revoked"){s.now+=250;s.sealed+=4;frame(2,104);}
    if(mode==="expired-baseline")s.now+=1600;
    else s.now+=20;
    const before=c.ucrRtpReceipt(c.peer,s.now,false);
    frame(0,0,{proof:true,report:8,epoch:mode==="wrong-epoch"?8n:7n,source:mode==="wrong-peer"?{...channel}:channel,
      malformed:mode==="malformed-proof",age:mode==="before-baseline"?100:20});
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(result?.merge?.reportSerial,mode==="first"?8:undefined,mode);
    assert.equal(result?.fast,undefined);assert.equal(result?.motionIngress,undefined,"event must not create ingress proof");
    if(mode==="first"){
      assert.equal(result.at,before.at);assert.equal(c.peer.__ucrReceipts.serial,1);
      const originalAt=result.merge.observedAt;
      s.now+=20;frame(0,0,{proof:true,report:8});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge.observedAt,originalAt,"duplicate event cannot refresh provenance");
      frame(0,0,{proof:true,report:9});assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge.reportSerial,9,"next strictly newer actual RR may arrive before the numeric tick");
      s.now+=210;s.sealed+=4;frame(2,104); // unknown now explicitly retires the proof
      frame(0,0,{proof:true,report:10});assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge,undefined);
    }
  }
});

await check("R15 V6 mixed provenance is separate, bounded and never a second independent RR",async()=>{
  for(const mode of ["event","periodic","repeat","current","unknown","wrong-epoch","wrong-channel","stale","wrong-count","bad-audio",
    "merge-conflict","old-serial","retired","new-direction","old-direction","route-reset","legacy"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={readyState:"open",send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);assert.deepEqual(hints,["UCRMON06"]);
    const frame=(seq,count,{epoch=7n,report=0,mixed=false,proof=false,age=20,received=24,audio=true,downlink=9,
       conflict=false,wrong=false,directionFraction=0,source=channel,version=6}={})=>{
      const wire=new Uint8Array(version===6?89:67);wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,proof?0:60);
      d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      d.setUint8(34,1);d.setUint8(35,directionFraction);d.setUint16(36,20);d.setUint32(51,downlink);
      if(report&&(!mixed||conflict)){
        d.setUint8(38,proof?2:1);d.setUint32(43,report);d.setUint16(41,age);
      }
      if(version===6&&mixed){
        d.setUint8(67,proof?2:1);d.setUint8(68,128);d.setUint8(69,128);
        d.setUint16(70,age);d.setUint32(72,report);d.setUint16(80,25);d.setUint16(82,received);
      }
      if(version===6&&audio){d.setUint8(84,1);d.setUint16(85,20);d.setUint16(87,wrong?1:0);}
      assert.equal(c.ucrReceiveRtpReceipt(source,wire.buffer),true);
    };
    frame(1,100,{audio:false});
    s.now+=mode==="periodic"?250:20;s.sealed+=mode==="periodic"?12:0;
    const before=c.ucrRtpReceipt(c.peer,s.now,false);
    const bad=["wrong-epoch","wrong-channel","stale","wrong-count","bad-audio","merge-conflict","legacy"];
    frame(mode==="periodic"?2:0,mode==="periodic"?112:0,{report:12,mixed:true,proof:mode!=="periodic",
      epoch:mode==="wrong-epoch"?8n:7n,source:mode==="wrong-channel"?{...channel}:channel,
      age:mode==="stale"?1501:20,received:mode==="wrong-count"?26:24,wrong:mode==="bad-audio",conflict:mode==="merge-conflict",
      version:mode==="legacy"?5:6});
    let result=c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(result?.merge??null,null,mode+" mixed proof must never be ordinary merge");
    if(bad.includes(mode)){assert.equal(result?.mixed??null,null,mode);continue;}
    assert.equal(result.mixed.expected,25,mode);assert.equal(result.mixed.received,24);
    assert.equal(result.audioInterval.lost,0,mode);assert.equal(result.audioInterval.serial,9);
    const oldAt=result.mixed.observedAt;
    if(mode!=="periodic"){
      assert.equal(result.at,before.at);assert.equal(result?.fast,undefined);assert.equal(result?.motionIngress,undefined);
    }
    if(mode==="event"||mode==="periodic")continue;
    s.now+=230;s.sealed+=12;
    if(mode==="route-reset"){c.ucrRtpReceipt(c.peer,s.now,true);assert.equal(c.ucrRtpReceipt(c.peer,s.now,false),null);continue;}
    frame(2,112,{report:mode==="current"?13:mode==="old-serial"?11:mode==="unknown"?0:12,
      mixed:!["current","unknown"].includes(mode),audio:!["unknown","retired"].includes(mode),
      downlink:mode==="new-direction"?10:mode==="old-direction"?8:9});
    result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="repeat"){assert.equal(result.mixed.observedAt,oldAt,"repeat cannot extend original age");}
    else if(mode==="current"){assert.equal(result.merge.reportSerial,13);assert.equal(result?.mixed??null,null);}
    else if(mode==="retired"){assert.equal(result?.audioInterval??null,null);}
    else if(mode==="new-direction"){assert.equal(result.audioInterval.serial,10);}
    else if(mode==="old-direction"){assert.equal(result?.audioInterval??null,null);assert.equal(result?.mixed??null,null);}
    else assert.equal(result?.mixed??null,null,mode);
    if(mode==="unknown"){s.now+=250;s.sealed+=12;frame(3,124,{report:12,mixed:true});assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.mixed??null,null,"retired serial never resurrects");}
  }
});

await check("R15 a distinct clean subscriber successor preserves only the same actual held publisher write",async()=>{
  for(const mode of ["clean","adverse","wrong-held","raw-loss","old-direction","mutated-direction","unknown","expired","stale-direction","older-observation","changed-epoch","legacy"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send(){}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const v=mode==="legacy"?4:6;
    const frame=(seq,count,{direction=9,fraction=20,directionAge=20,age=20,raw=0,held=9,epoch=7n,absent=false,proof=false,report=17}={})=>{
      const wire=new Uint8Array(v===6?89:55);wire.set(new TextEncoder().encode("UCRRTP0"+v));const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,proof?0:60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      if(!absent){d.setUint8(34,1);d.setUint8(35,fraction);d.setUint16(36,directionAge);d.setUint32(51,direction);}
      if(report){d.setUint8(38,proof?2:1);d.setUint8(39,raw);d.setUint8(40,20);d.setUint16(41,age);d.setUint32(43,report);d.setUint32(47,held);}
      assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
    };
    const raw=mode==="raw-loss"?2:0,held=mode==="wrong-held"?8:9;
    frame(1,100,{raw,held});const first=c.ucrRtpReceipt(c.peer,s.now,false).merge;
    assert.equal(first.reportSerial,17);s.now+=mode==="expired"?1600:250;s.sealed+=12;
    frame(2,112,{raw,held,direction:mode==="old-direction"?8:mode==="mutated-direction"?9:10,
      fraction:mode==="adverse"?25:0,directionAge:mode==="stale-direction"?1600:mode==="older-observation"?300:20,
      absent:mode==="unknown",epoch:mode==="changed-epoch"?8n:7n});
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="clean"){
      assert.equal(result.merge.reportSerial,17,"independent clean successor does not erase the actual old write");
      assert.equal(result.merge.observedAt,first.observedAt,"no renewal of original write time");
      assert.equal(result.directional.serial,10);assert.equal(result.directional.fraction,0);
      assert.equal(result.fast,undefined,"not another numeric evidence window");
      s.now+=250;s.sealed+=12;frame(3,124,{direction:11,fraction:0});
      const next=c.ucrRtpReceipt(c.peer,s.now,false);
      assert.equal(next.merge.observedAt,first.observedAt);assert.equal(next.directional.serial,11);
      s.now+=250;s.sealed+=12;frame(4,136,{direction:12,fraction:0,report:0});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge??null,null);
      s.now+=250;s.sealed+=12;frame(5,148,{direction:13,fraction:0});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).merge??null,null,"retired write cannot resurrect");
    }else if(mode==="changed-epoch")assert.equal(result.merge.publisherEpoch,8n);
    else assert.equal(result?.merge??null,null,mode);
  }
});

await check("R15 same-epoch V3 to V4 negotiation preserves only contiguous ingress",async()=>{
  for(const mode of ["contiguous","gap","epoch","old-serial"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const channel={readyState:"open",send:()=>{}};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(1);
    const inject=(version,seq,count,epoch=7n)=>{
      const wire=new Uint8Array(version===4?55:38);wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,epoch);
      assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
    };
    inject(3,1,100);s.now+=250;s.sealed+=4;inject(3,2,104);s.now+=250;s.sealed+=4;inject(3,3,108);
    assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).fast.received,8);
    s.now+=250;s.sealed+=4;inject(4,mode==="gap"?5:mode==="old-serial"?2:4,112,mode==="epoch"?8n:7n);
    const result=c.ucrRtpReceipt(c.peer,s.now,false);
    if(mode==="contiguous")assert.equal(result.fast.received,12);
    else if(mode==="old-serial"){assert.equal(result.fast.received,8);assert.equal(c.peer.__ucrReceipts.version,3);}
    else assert.ok(!result?.fast,mode);
  }
});

await check("R16 SFU counts prove one-way loss before ICE notices, missing receipts never do",async()=>{
  for(const mode of ["stalled","early","short","moving","legacy","gap","duplicate","reordered","delayed","replaced","route",
    "restart","inactive","absent","offline","paused","dtx","no-prior-flow","wrap",
    "twice","wrong-pair","one-sample","unverified"]){
    const s=privateEndpoint("wifi"),c=s.c;
    const hints=[];
    const channel={readyState:"open",send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
    await s.step(6);
    assert.deepEqual(hints,["UCRMON06","UCRMON05","UCRMON04","UCRMON03","UCRMON02","UCRMON01"],"interleaving all bounded receipt versions");
    const inject=(serial,count,source=channel)=>{
      const bytes=new Uint8Array(18);
      bytes.set(new TextEncoder().encode("UCRRTP01"));
      const view=new DataView(bytes.buffer);
      view.setUint32(8,serial);view.setUint32(12,count);
      view.setUint16(16,mode==="short"?900:mode==="early"?1800:serial>=4?2000:1000);
      assert.equal(c.ucrReceiveRtpReceipt(source,bytes.buffer),true);
    };
    assert.equal(c.ucrReceiveRtpReceipt(channel,new ArrayBuffer(18)),false);
    assert.equal(c.ucrReceiveRtpReceipt(channel,new ArrayBuffer(17)),false);
    await s.step(mode==="early"?3:4,(s,i)=>{
      if(mode==="legacy")return;
      if(i===2){
        if(mode==="gap")return;
        if(mode==="delayed")s.now+=4000;
        if(mode==="replaced")c.e2eeChannelV2={...channel};
        if(mode==="route")s.route++;
        if(mode==="restart")c.restarting={ice:true};
        if(mode==="inactive")c.e2eeAdapterReady=false;
        if(mode==="absent")c.ucrRemoteAbsentSince=s.now;
        if(mode==="offline")c.navigator.onLine=false;
        if(mode==="paused")s.stalled=true;
        if(mode==="dtx")s.sealed-=48;
      }
      const serial=i===3&&mode==="duplicate"?3:i===3&&mode==="reordered"?2:i+1;
      const count=mode==="wrap"?0xffffff90+i*50:mode==="moving"?i*50:
        mode==="no-prior-flow"?100:i===0?50:100;
      inject(serial,count);
      if(i<3)assert.equal(s.requests,0,"a single quiet interval is insufficient");
    });
    const repeat=["twice","wrong-pair","one-sample","unverified"].includes(mode);
    assert.equal(s.requests,mode==="stalled"||mode==="early"||repeat?1:0,mode);
    if(repeat){
      s.route++;
      c.ucrIceGather={...c.ucrIceGather};
      if(mode!=="unverified")c.peer.__ucrRecoveredPath={at:s.now+500,pairId:mode==="wrong-pair"?"p":"route-2"};
      await s.step(1);
      await s.step(11,(_s,i)=>inject(5+i,100+50*Math.min(i,mode==="one-sample"?1:5)));
      assert.equal(s.requests,mode==="twice"?2:1,mode);
    }
    if(mode==="stalled"){
      const h=c.window.__ucrNativeRtpHealth;
      assert.equal(h.last.sfuAudioDelta,0);
      assert.equal(h.last.sfuAudioStallMs,2000);
      assert.equal(h.last.pair,"succeeded");
      await s.step(11,(_s,i)=>inject(5+i,100));
      assert.equal(s.requests,1,"respect the same per-Join cooldown");
    }
  }
});
await check("R15 live sampler notices same-ID relay changes and rejects actual direct selection",async()=>{
  const s=privateEndpoint("wifi");await s.step(4);
  s.local.candidateType="prflx";s.local.networkType="vpn";await s.step(1);
  assert.equal(s.c.window.__ucrIceSnapshot.relayEvidence,"turn-reported");assert.equal(s.stopped,0);
  assert.equal(recov(s).unverifiedRelaySamples,1);
  s.local.candidateType="relay";s.local.relayProtocol="tls";await s.step(1);
  assert.equal(s.c.window.__ucrNativeRtpHealth.path.localType,"relay");
  assert.equal(s.c.window.__ucrIceSnapshot.relayEvidence,"relay");
  assert.equal(recov(s).unverifiedRelaySamples,1,"restart must not erase a gap in proof");
  s.local.candidateType="host";await s.step(1);
  assert.equal(s.stopped,1);
});
await check("empty initial mandatory TURN gather retries once without preempting ICE checks",async()=>{
  for(const mode of ["empty","checking","pair","candidate","gathering","offline","negotiating","connected-before","all","late"]){
    const s=harness(),pc=s.c.peer,stats=pc.getStats;
    pc.iceConnectionState=mode==="checking"?"checking":"new";
    pc.connectionState="new";pc.__ucrEverConnected=mode==="connected-before";
    pc.iceGatheringState=mode==="gathering"?"gathering":"complete";
    s.c.navigator.onLine=mode!=="offline";
    s.signaling=mode==="negotiating"?"have-remote-offer":"stable";
    Object.assign(s.c.ucrIceGather,{iceTransportPolicy:mode==="all"?"all":"relay",firstRelayMs:null});
    pc.getStats=async()=>{
      const rows=await stats();
      if(mode!=="pair"){rows.delete("p");delete rows.get("t").selectedCandidatePairId;}
      return rows;
    };
    s.stalled=true;
    await s.step(4);assert.equal(s.requests,0,mode);
    if(mode==="late"||mode==="candidate")s.local.candidateType="relay";
    if(mode==="late")s.c.ucrIceGather.firstRelayMs=3800;
    await s.step(2);
    assert.equal(s.requests,mode==="empty"?1:0,mode);
    if(mode==="empty"){
      await s.step(20);assert.equal(s.requests,1,"preserve backoff");
      await s.step(4);assert.equal(s.requests,2);
    }
  }
});
await check("R20 V8 exact downstream recovery is opt-in and cannot overwrite the adverse RR",async()=>{
  for(const mode of ["live","unsolicited","bad-owner","bad-count","stale","overlap","no-merge","wrong-fraction","old-rr","missing","replay","epoch"]){
    const s=privateEndpoint("wifi"),c=s.c,hints=[];
    const channel={readyState:"open",send:wire=>hints.push(new TextDecoder().decode(wire))};
    Object.assign(c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
    vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);await s.step(1);
    const frame=(version,seq,count,edit={})=>{
      const wire=new Uint8Array(version===8?109:version===7?98:89);
      wire.set(new TextEncoder().encode("UCRRTP0"+version));
      const d=new DataView(wire.buffer);
      d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,60);d.setBigUint64(18,4n);d.setBigUint64(26,edit.epoch??7n);
      // Fixed adverse report and exact held write; original clocks age on
      // our advancing numeric sample, never renewed by delayed proof.
      d.setUint8(34,1);d.setUint8(35,35);d.setUint16(36,edit.dirAge??800);d.setUint32(51,9);
      if(!edit.noMerge){d.setUint8(38,1);d.setUint8(40,edit.fraction??35);d.setUint16(41,edit.mergeAge??350);d.setUint32(43,15);d.setUint32(47,9);}
      if(version>=7){d.setUint8(89,1);d.setUint16(90,38);d.setUint16(92,38);d.setUint16(94,700);d.setUint16(96,20);}
      if(version===8&&!edit.missing){d.setUint8(98,1);d.setUint32(99,edit.serial??9);d.setUint16(103,edit.expected??30);d.setUint16(105,edit.span??580);d.setUint16(107,edit.age??50);}
      assert.equal(c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
    };
    frame(6,1,100);s.now+=250;s.sealed+=13;c.ucrRtpReceipt(c.peer,s.now,false);
    frame(7,2,113,{dirAge:1050,mergeAge:600});s.now+=250;s.sealed+=13;
    if(mode!=="unsolicited")c.ucrRtpReceipt(c.peer,s.now,false);
    frame(8,3,126,{dirAge:mode==="old-rr"?1550:1300,mergeAge:850,serial:mode==="bad-owner"?10:9,
      expected:mode==="bad-count"?23:30,age:mode==="stale"?251:50,
      span:mode==="overlap"?1100:580,noMerge:mode==="no-merge",fraction:mode==="wrong-fraction"?34:35,missing:mode==="missing"});
    const row=c.ucrRtpReceipt(c.peer,s.now,false);
    const valid=["live","replay","epoch"].includes(mode);
    assert.equal(Boolean(row?.downlinkRecovery),valid,mode);
    if(!valid){
      if(mode!=="unsolicited"){
        assert.equal(c.peer.__ucrReceipts.version,8,mode);
        assert.equal(c.peer.__ucrReceipts.serial,3,mode+" optional proof cannot drop otherwise valid base");
        assert.equal(row?.publisherMotion?.received,38,mode+" ingress remains available");
      }
      continue;
    }
    assert.ok(hints.includes("UCRMON08"));
    assert.equal(row.directional.fraction,35);
    assert.equal(row.merge.merged,35);
    assert.equal(row.downlinkRecovery.expected,30);
    assert.equal(row.downlinkRecovery.observedAt,s.now-50);
    s.now+=150;s.sealed+=8;
    if(mode==="replay"){
      // Same original egress clock in a later numeric receipt may not rearm.
      frame(8,4,134,{dirAge:1450,mergeAge:1000,age:200});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.downlinkRecovery??null,null);
    }else if(mode==="epoch"){
      frame(8,4,134,{epoch:8n,dirAge:1450,mergeAge:1000});
      assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.downlinkRecovery??null,null);
    }
  }
});

await check("standby V9 capability resumes only exact acknowledged physical audio lane with new numeric baseline",async()=>{
 for(const mode of ["exact","missing","stale-offer","wrong-lane","early","early-audio-only"]){
  const s=privateEndpoint("wifi"),c=s.c;
  const legacy={readyState:"open",bufferedAmount:0,send(){}},audio={readyState:"open",ordered:false,bufferedAmount:0,send(){}},retired={...audio};
  Object.assign(c,{TextEncoder,e2eeChannelV2:legacy,e2eeAudioChannel:audio,e2eeAudioSelected:true,e2eeAdapterReady:true,ucrNativeRtpMode:true,startWebRtc:{offerId:"new-offer"}});
  if(mode!=="missing")c.peer.__ucrStandbyReceiptResume={version:9,offerId:mode==="stale-offer"?"old-offer":"new-offer",channel:mode==="wrong-lane"?retired:audio};
  vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),c);
  const early=mode.startsWith("early");
  if(mode==="early-audio-only")c.e2eeChannelV2=null;
  if(!early){
    c.ucrRtpReceipt(c.peer,s.now,false);
    assert.equal(c.peer.__ucrReceipts.version,0,mode);assert.equal(c.peer.__ucrReceipts.last,null,mode);
  }
  function wire(serial=1,flag=0){const bytes=new Uint8Array(117);bytes.set(new TextEncoder().encode("UCRRTP09"));const v=new DataView(bytes.buffer);v.setUint32(8,serial);v.setUint32(12,100);v.setUint16(16,60);v.setBigUint64(18,1n);v.setBigUint64(26,1n);v.setUint8(109,flag);return bytes.buffer;}
  c.ucrReceiveRtpReceipt(retired,wire());assert.equal(c.peer.__ucrReceipts?.serial??null,null,"retired lane");
  if(early){
    assert.equal(c.peer.__ucrReceipts,undefined,"old lane cannot initialize exact new receipt owner");
    c.e2eeAdapterReady=false;
    c.ucrReceiveRtpReceipt(audio,wire());
    assert.equal(c.peer.__ucrReceipts,undefined,"before E2EE readiness no sample is imported");
    c.e2eeAdapterReady=true;
  }
  c.ucrReceiveRtpReceipt(audio,wire(1,1));assert.equal(c.peer.__ucrReceipts.version,0,"malformed V9");
  c.ucrReceiveRtpReceipt(audio,wire());
  if(mode!=="exact"&&!early){assert.equal(c.peer.__ucrReceipts.version,0,mode);continue;}
  assert.equal(c.peer.__ucrReceipts.version,9);assert.equal(c.peer.__ucrReceipts.serial,1);assert.equal(c.peer.__ucrReceipts.resumeVersion,null);assert.equal(c.peer.__ucrStandbyReceiptResume,null);
  assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.fast,undefined,"no inherited cadence or loss proof");
  s.now+=250;c.ucrReceiveRtpReceipt(audio,wire(2));assert.equal(c.peer.__ucrReceipts.serial,2);
  const hints=[];c.peer.__ucrOnDownlinkCongestion=(...args)=>hints.push(args);
  const congestion=(serial,flag,cap,queue,loss,epoch=1n)=>{
    const b=wire(serial,flag),v=new DataView(b);v.setUint32(110,cap);v.setUint16(114,queue);v.setUint8(116,loss);v.setBigUint64(26,epoch);
    if(flag===2){v.setUint32(8,0);v.setUint32(12,0);v.setUint16(16,0);}return b;
  };
  // The actual V9 server can emit congestion-only events with no RR merge.
  // They may tighten the current path immediately, not establish new BWE,
  // fabricate a numeric window, or renew any proof.
  s.now+=25;assert.equal(c.ucrReceiveRtpReceipt(audio,congestion(0,2,90000,70,3)),true);
  assert.equal(hints.length,1);assert.equal(c.peer.__ucrReceipts.serial,2);
  assert.equal(c.ucrRtpReceipt(c.peer,s.now,false)?.downlinkCongestion??null,null);
  s.now+=225;c.ucrReceiveRtpReceipt(audio,congestion(3,1,200000,10,0));
  const numeric=c.peer.__ucrReceipts.downlinkCongestion.at;
  s.now+=20;assert.equal(c.ucrReceiveRtpReceipt(audio,congestion(0,2,100000,90,4)),true);
  let row=c.ucrRtpReceipt(c.peer,s.now,false);assert.equal(row.downlinkCongestion.capBps,100000);assert.equal(row.downlinkCongestion.queueDelayMs,90);
  assert.equal(row.downlinkCongestion.at,numeric);assert.equal(c.peer.__ucrReceipts.serial,3);
  const count=hints.length;s.now+=30;c.ucrReceiveRtpReceipt(audio,congestion(0,2,300000,0,0));
  assert.equal(hints.length,count);assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).downlinkCongestion.at,numeric);
  c.ucrReceiveRtpReceipt(audio,congestion(0,2,40000,120,5,2n));assert.equal(hints.length,count,"wrong epoch cannot tighten this path");
  s.now+=410;c.ucrReceiveRtpReceipt(audio,congestion(0,2,40000,120,5));assert.equal(hints.length,count,"event cannot renew an obsolete numeric sample");
  c.ucrReceiveRtpReceipt(audio,congestion(4,1,250000,5,0));assert.equal(c.ucrRtpReceipt(c.peer,s.now,false).downlinkCongestion.capBps,250000,"next numeric sample owns recovery");
  audio.readyState="closed";c.ucrRtpReceipt(c.peer,s.now,false);const replacement={...audio,readyState:"open"};c.e2eeAudioChannel=replacement;c.ucrRtpReceipt(c.peer,s.now,false);c.ucrReceiveRtpReceipt(replacement,wire());assert.notEqual(c.peer.__ucrReceipts?.version??0,9,"replacement cannot reuse the capability");
 }
});

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("netswitch r6 regression: all checks passed");
