#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
import {browserClientSource,mockNativeRtpProgress} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
// Executes the ACTUAL native-RTP health owner (ucrStartNativeRtpHealth) and
// endpoint gate against mocks. Regressions for audit findings P1-3/4/5/6/8
// (field dumps 2026-12-09, Android + Windows, native E2EE RTP):
//  P1-3 the RECEIVER rebuilt its own healthy peer when the bottleneck was the
//       SENDER (packets arrived but no authenticated frame opened);
//  P1-4 the E2EE endpoint vanished for the whole DataChannel reconnect window
//       after an owned peer rebuild, dropping every sealed/opened frame;
//  P1-5 the phone reported "not-subscribed" while opening video frames;
//  P1-6 a stall caused by the remote participant leaving triggered transport
//       recovery of a healthy path;
//  P1-8 a camera the user switched off was indistinguishable from lost video.
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
function section(begin,end){
  const from=html.indexOf(begin),to=html.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return html.slice(from,to);
}
const voiceSrc=html.includes("// Voice packetization (audio-quality)")?section("// Voice packetization (audio-quality)","function ucrStartNativeRtpHealth(pc){"):"";
const healthSrc=voiceSrc+section("function ucrStartNativeRtpHealth(pc){","function ucrShortHash(");
// Optional on older builds (absent helper = previous behaviour) so this file
// can be run against the base client to show which findings it reproduces.
const cameraIntentSrc=html.includes("function ucrNativeCameraIntent(){")?section("function ucrNativeCameraIntent(){","function ucrNativeRtpEndpoint(){"):"";
const videoSelection=JSON.stringify([{participant:"remote",media_kind:1},{participant:"remote",media_kind:2}]);

const bothSelection=JSON.stringify([...JSON.parse(videoSelection),{media_kind:1}]);
function harness({fingerprint=videoSelection,absentSince=0,cameraEnabled=true}={}){
  const st={now:100000,tick:null,requests:0,syncs:0,events:[],hints:0,changes:[],
    vIn:0,aIn:0,inBytes:0,outBytes:0,openedVideo:0,openedAudio:0,rendered:0,bwe:2000000,note:{textContent:"",hidden:true}};
  const sender=kind=>({track:{kind,enabled:true,readyState:"live"},getParameters:()=>({encodings:[{}]}),
    setParameters:async p=>{st.changes.push({kind,...p.encodings[0]});}});
  const senders=[sender("audio"),sender("video")];
  const pc={connectionState:"connected",iceConnectionState:"connected",iceGatheringState:"complete",
    getSenders:()=>senders,getTransceivers:()=>[],
    getStats:async()=>new Map([
      ["oa",{type:"outbound-rtp",kind:"audio",bytesSent:st.outBytes,packetsSent:st.outBytes}],
      ["ia",{type:"inbound-rtp",kind:"audio",bytesReceived:st.inBytes,packetsReceived:st.aIn}],
      ["iv",{type:"inbound-rtp",kind:"video",bytesReceived:st.vPayload??st.vIn*1000,packetsReceived:st.vIn,framesDecoded:st.decoded??0}],
      ["t",{type:"transport",selectedCandidatePairId:"p",dtlsState:"connected"}],
      ["p",{state:"succeeded",availableOutgoingBitrate:st.bwe,currentRoundTripTime:.05}]])};
  const e2ee={get lastAuthenticatedOpenAt(){return st.lastAuth||0;},get openedVideo(){return st.openedVideo;},get openedAudio(){return st.openedAudio;}};
  mockNativeRtpProgress(pc,e2ee);
  const c={peer:pc,mediaCaptureGeneration:1,sessionActive:true,mediaActive:true,restarting:false,webrtcNeedsPeerRebuild:false,
    navigator:{onLine:true},document:{hidden:false,getElementById:id=>id==="ucr-remote-video-note"?st.note:null},
    claims:{call_id:"fp-m-test"},receiveSubscriptionFingerprint:fingerprint,ucrRemoteAbsentSince:absentSince,
    localStream:{getVideoTracks:()=>[{enabled:cameraEnabled,readyState:"live"}]},
    setTimeout,clearTimeout,ucrIceGather:{turnHasUrls:true},
    ucrRecordDiagnostic:m=>st.events.push(m),ucrArchiveDiagnostics(){},
    scheduleWebRtcRetry:()=>st.requests++,ucrLocalTrackFor:()=>null,
    syncReceiveSubscriptions:async(_roster,_force,_presence,repair)=>{
      st.syncs++;
      if(repair&&repair.needed()){repair.attempt();repair.finish("acknowledged");}
    },
    window:{__ucrLoopPauses:{count:0,lastMs:0},__ucrNativeRtpE2ee:e2ee,
      get __ucrVideoCounters(){return {lastRenderedAt:st.rendered};},ucrRequestRemoteVideoKeyframe:()=>st.hints++},
    Date:{now:()=>st.now},setInterval:fn=>{st.tick=fn;return 1;},clearInterval(){}};
  c.mediaArbiter=mediaArbiter;
  installPeerStatsReader(c);
  vm.runInNewContext(cameraIntentSrc+healthSrc+"\nthis.start=ucrStartNativeRtpHealth;",c);
  c.start(pc);
  st.c=c;
  st.step=async(n,mutate)=>{for(let i=0;i<n;i++){st.now+=1000;st.outBytes+=100;mutate?.(st);await st.tick();await Promise.resolve();await Promise.resolve();}};
  return st;
}
const health=st=>st.c.window.__ucrNativeRtpHealth;
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}

await check("expected audio is checked promptly without disturbing live video",async()=>{
  for(const absent of [false,true]){
    const st=harness({fingerprint:bothSelection,absentSince:absent?50000:0});
    await st.step(12,s=>{s.vIn+=20;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=15;
      s.openedAudio+=50;s.rendered=s.now;s.lastAuth=s.now;});
    const syncs=st.syncs;
    await st.step(2,s=>{s.vIn+=20;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=15;
      s.rendered=s.now;s.lastAuth=s.now;});
    assert.equal(st.syncs,syncs+(absent?0:1),"check audio even if aggregate inbound traffic advances");
    assert.equal(st.requests,0,"audio-specific check does not reset video");
  }
});

// ---- P1-3: sender-side bottleneck must not rebuild the receiver's peer.
await check('P1-3',async()=>{
  const st=harness();
  // Audio and video packets arrive and audio opens, but no video frame is
  // ever authenticated (the sender cannot complete frames / keyframes).
  await st.step(25,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(st.requests,0,"P1-3: a starved SENDER never rebuilds the receiver's peer");
  assert.equal(st.c.webrtcNeedsPeerRebuild,false);
  assert.equal(health(st).recovery.videoState,"sender-starved");
  assert.ok(st.hints>0,"keyframe hints still ask the sender for recovery");
  assert.ok(st.events.some(e=>e.startsWith("Remote video starved at sender")));
  assert.ok(st.events.some(e=>/\d+ packets, \d+ payload bytes/.test(e)),"R9: packet and payload evidence is recorded");
});
await check("Only accepted hints count and throttling does not delay a retry",async()=>{
  const st=harness(),sent=[],counted=[];
  st.c.ucrCountRecovery=(key,reason)=>{if(key==="keyframeHints")counted.push(reason);};
  st.c.window.ucrRequestRemoteVideoKeyframe=()=>{
    if(st.now-(sent.at(-1)??0)<5000)return false;
    sent.push(st.now);return true;
  };
  const flow=s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;};
  await st.step(7,flow);
  assert.equal(health(st).recovery.keyframeHints,1);
  assert.equal(counted.length,1);
  await st.step(1,flow);
  assert.deepEqual(sent,[103000,108000]);
  assert.equal(health(st).recovery.keyframeHints,2);
  assert.equal(counted.length,2);
  assert.equal(st.requests,0);
});
await check("A working decoder with a stuck display does not need a keyframe",async()=>{
  const st=harness();
  st.c.ui={remoteVideo:{paused:false,requestVideoFrameCallback(){}}};
  await st.step(12,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;
    s.lastAuth=s.now;s.openedVideo+=10;s.decoded=(s.decoded??0)+10;});
  assert.equal(health(st).recovery.videoState,"render-stalled");
  assert.equal(st.hints,0);
  assert.equal(st.requests,0);
});
await check('R10 padding is not video payload',async()=>{
  const st=harness();
  await st.step(12,s=>{s.vIn+=50;s.vPayload=0;s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(health(st).recovery.videoState,"remote-video-paused");
  const hints=st.hints;await st.step(10,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(st.hints,hints);assert.equal(st.requests,0);
});
// ---- P1-3 control: authenticated frames that never render = local fault.
await check('P1-3 control',async()=>{
  const st=harness();
  await st.step(16,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=20;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(health(st).recovery.videoState,"decode-stalled");
  assert.equal(st.requests,1,"P1-3: local decode/render failure still rebuilds once via the peer owner");
  assert.equal(st.c.webrtcNeedsPeerRebuild,true);
});
// ---- P1-5: opened video without an acknowledged fingerprint is subscribed.
await check('P1-5',async()=>{
  const st=harness({fingerprint:null});
  await st.step(4,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=20;s.openedAudio+=50;s.rendered=s.now;s.lastAuth=s.now;});
  assert.equal(health(st).recovery.videoState,"flowing","P1-5: opened+rendered video is never reported not-subscribed");
  assert.equal(health(st).recovery.subscriptionAcked,false);
  assert.ok(st.syncs>=1,"P1-5: the canonical roster owner resynchronizes the ACK");
  const syncs=st.syncs;
  await st.step(3,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=20;s.openedAudio+=50;s.rendered=s.now;s.lastAuth=s.now;});
  assert.equal(st.syncs,syncs,"resync is rate-limited");
});
// ---- P1-6: remote participant absent -> no transport recovery.
await check('P1-6',async()=>{
  const st=harness({fingerprint:null,absentSince:50000});
  await st.step(2,s=>{s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  await st.step(20);   // nothing arrives: the peer left the call
  assert.equal(st.requests,0,"P1-6: no transport recovery for an absent participant");
  assert.ok(st.events.some(e=>e.startsWith("Receive stall while remote participant is absent")));
  // Presence returns but the path really is dead: recovery proceeds after
  // one bounded presence probe of the canonical roster.
  st.c.ucrRemoteAbsentSince=0;
  await st.step(12);
  assert.equal(st.requests,1,"P1-6: a present peer with a dead path still recovers");
  assert.ok(st.syncs>=1,"presence is probed through the canonical roster owner");
});
// ---- P1-8 receiver: camera off at the sender vs lost video.
await check('P1-8 receiver',async()=>{
  const st=harness();
  await st.step(3,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=20;s.openedAudio+=50;s.rendered=s.now;s.lastAuth=s.now;});
  // Remote disables the camera: audio continues, no video packet at all.
  await st.step(8,s=>{s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(health(st).recovery.videoState,"remote-video-paused","P1-8/r5: distinguishable from lost video, neutral about the cause");
  assert.equal(st.note.hidden,false);
  assert.match(st.note.textContent,/Видео собеседника приостановлено/);
  assert.doesNotMatch(st.note.textContent,/звук идёт/,"video notice does not infer actual sound from received packets");
  assert.doesNotMatch(st.note.textContent,/Камера собеседника выключена/,"r5: tier 0 pause must not claim camera off");
  const hints=st.hints;
  await st.step(10,s=>{s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  assert.equal(st.hints,hints,"no keyframe storm against a disabled camera");
  assert.equal(st.requests,0);
  // Camera back on.
  await st.step(2,s=>{s.vIn+=50;s.aIn+=50;s.inBytes+=5000;s.openedVideo+=20;s.openedAudio+=50;s.rendered=s.now;s.lastAuth=s.now;});
  assert.equal(health(st).recovery.videoState,"flowing");
  assert.equal(st.note.hidden,true);
});
// ---- P1-8 sender: a user-disabled camera stops the video encoding.
await check('P1-8 sender',async()=>{
  const st=harness({cameraEnabled:false});
  await st.step(6,s=>{s.aIn+=50;s.inBytes+=5000;s.openedAudio+=50;s.lastAuth=s.now;});
  const video=st.changes.filter(x=>x.kind==="video");
  assert.ok(video.length>0&&video.every(x=>x.active===false),"P1-8: camera off => video encoding inactive even at high bandwidth");
  assert.equal(typeof st.c.window.__ucrApplyNativeCameraIntent,"function");
  st.c.localStream={getVideoTracks:()=>[{enabled:true,readyState:"live"}]};
  st.changes.length=0;
  await st.c.window.__ucrApplyNativeCameraIntent();
  assert.ok(st.changes.some(x=>x.kind==="video"&&x.active===true),"camera on restarts the encoding immediately");
  assert.match(html,/track\.enabled=!track\.enabled;ucrRememberRecoveryDevices\(\);applyToggleLabels\(\);window\.__ucrApplyNativeCameraIntent\?\.\(\);/,"camera toggle applies intent");
});
await check('R16 a toggle during restart is applied even without another bandwidth estimate',async()=>{
  for(const on of [false,true]){
    const st=harness({cameraEnabled:!on});
    await st.step(5);
    st.c.restarting={ice:true};
    st.bwe=undefined;
    st.c.localStream={getVideoTracks:()=>[{enabled:on,readyState:"live"}]};
    st.changes.length=0;
    await st.c.window.__ucrApplyNativeCameraIntent();
    assert.deepEqual(st.changes,[]);
    st.c.restarting=false;
    await st.step(2);
    assert.deepEqual(st.changes.map(x=>[x.kind,x.active]),[["video",on]]);
    assert.equal(health(st).last.cameraIntent,on);
  }
});
await check("R16 foreground repair only resumes the current muted remote element with authenticated frames",async()=>{
  const stream={},events=[];
  const video={srcObject:stream,muted:true,paused:true,async play(){events.push("play");}};
  const c={ui:{remoteVideo:video},document:{hidden:false},sessionActive:true,mediaActive:true,
    ucrNativeRtpMode:true,e2eeAdapterReady:true,peer:{connectionState:"connected"},restarting:false,
    remoteStream:stream,Date:{now:()=>4000},window:{
      __ucrVideoCounters:{lastRenderedAt:1000},__ucrNativeRtpE2ee:{openedVideo:50},
      __ucrNativeRtpHealth:{last:{openedVideoDelta:3}},ucrRequestRemoteVideoKeyframe:()=>events.push("hint")}};
  mockNativeRtpProgress(c.peer,c.window.__ucrNativeRtpE2ee);
  vm.runInNewContext(section("function ucrResumeVisibleNativeVideo(","function policyAllows("),c);
  for(const [obj,key,value] of [[c.document,"hidden",true],[c,"sessionActive",false],[c,"mediaActive",false],
    [c,"e2eeAdapterReady",false],[c,"restarting",true],[c.window.__ucrNativeRtpE2ee,"openedVideo",0],
    [video,"muted",false],[video,"srcObject",{}],[c.peer,"connectionState","disconnected"]]){
    const saved=obj[key];obj[key]=value;c.ucrResumeVisibleNativeVideo();obj[key]=saved;
  }
  assert.deepEqual(events,[]);
  c.ucrResumeVisibleNativeVideo();
  assert.deepEqual(events,["play","hint"]);
  video.paused=false;
  c.window.__ucrNativeRtpHealth.last.openedVideoDelta=0;
  c.ucrResumeVisibleNativeVideo();
  assert.deepEqual(events,["play","hint"],"no hint against a paused source");
});
await check('R11 camera intent waits for owned quality mutation',async()=>{
  const st=harness();const sender=st.c.peer.getSenders()[1];
  let release,active=0,overlap=false,once=true;
  sender.setParameters=async p=>{active++;if(active>1)overlap=true;
    if(once){once=false;await new Promise(r=>release=r);}
    st.changes.push({kind:"video",...p.encodings[0]});active--;};
  await st.step(3);assert.equal(typeof release,"function");
  st.c.localStream={getVideoTracks:()=>[{enabled:false,readyState:"live"}]};
  await st.c.window.__ucrApplyNativeCameraIntent();assert.equal(active,1);
  release();for(let i=0;i<20;i++)await Promise.resolve();
  assert.equal(overlap,false);assert.equal(st.changes.filter(x=>x.kind==="video").at(-1).active,false);
});
for(const mode of ["route","gather","camera","rejected","screen"]){
  await check("pending audio write retires its video plan on "+mode+" change",async()=>{
    const s=harness(),pc=s.c.peer,[audio,video]=pc.getSenders();
    let finish,writes=0;
    const set=audio.setParameters;
    audio.setParameters=()=>{writes++;return new Promise((ok,fail)=>{finish=mode==="rejected"?()=>fail(Error("late")):ok;});};
    await s.step(3);
    assert.equal(typeof finish,"function");
    if(mode==="route"){
      const stats=pc.getStats;
      pc.getStats=async()=>{const m=await stats();m.get("t").selectedCandidatePairId="q";m.set("q",m.get("p"));return m;};
      await s.step(1);
    }else if(mode==="camera")video.track={...video.track};
    else if(mode==="screen")pc.getSenders().push({...video,__ucrScreen:true,track:{...video.track}});
    else s.c.ucrIceGather={...s.c.ucrIceGather};
    finish();await new Promise(r=>setImmediate(r));
    assert.equal(writes,1,"no stale fallback");
    assert.equal(s.changes.length,0,"no stale camera write");
    assert.equal(health(s).quality.changes,0);
    assert.equal(health(s).quality.retiredPlans,1);
    audio.setParameters=set;
    if(mode==="screen")pc.getSenders().pop();
    await s.step(4);
    assert.ok(s.changes.some(x=>x.kind==="video"),"next sample reconciles");
  });
}
await check("camera replacement leaves matching Opus encodings untouched and repairs drift",async()=>{
  const s=harness(),[audio,video]=s.c.peer.getSenders();
  let actual={encodings:[{},{}]},writes=0;
  audio.getParameters=()=>structuredClone(actual);
  audio.setParameters=async p=>{writes++;actual=structuredClone(p);};
  await s.step(3);assert.equal(writes,1);
  video.track={...video.track};await s.step(1);assert.equal(writes,1);
  actual.encodings[1].maxBitrate=1;
  video.track={...video.track};await s.step(1);assert.equal(writes,2);
  assert.equal(actual.encodings[1].maxBitrate,actual.encodings[0].maxBitrate);
});
await check("a completed camera write cannot commit the tier after an ICE restart",async()=>{
  const s=harness(),video=s.c.peer.getSenders()[1],set=video.setParameters;
  let finish;
  video.setParameters=()=>new Promise(ok=>{finish=ok;});
  await s.step(3);
  assert.equal(typeof finish,"function");
  s.c.ucrIceGather={...s.c.ucrIceGather};
  finish();await new Promise(r=>setImmediate(r));
  assert.equal(health(s).quality.changes,0);
  assert.equal(health(s).quality.retiredPlans,1);
  video.setParameters=set;
  await s.step(4);
  assert.ok(health(s).quality.changes>0);
});
// ---- P1-4: the endpoint survives an owned peer rebuild of the same session.
await check('P1-4',async()=>{
  const src=html.includes("let ucrNativeEndpointSession=null;")?section("let ucrNativeEndpointSession=null;","// Content-free RTP health watchdog")
    :section("function ucrNativeRtpEndpoint(){","// Content-free RTP health watchdog");
  const adapter={sealForNativeRtp(){},openFromNativeRtp(){}};
  const c={ucrNativeRtpMode:true,e2eeAdapterReady:true,e2eeAdapterStarted:true,sessionActive:true,mediaActive:true,
    claims:{call_id:"fp-m-1"},e2eeAdapter:()=>adapter};
  vm.runInNewContext(src+";this.ep=ucrNativeRtpEndpoint;this.bind=()=>{if(typeof ucrBindNativeEndpoint===\"function\")ucrBindNativeEndpoint();};"+
    "this.clear=()=>{if(typeof ucrBindNativeEndpoint===\"function\")ucrNativeEndpointSession=null;};",c);
  assert.equal(c.ep(),null,"a ready adapter alone has no authority over this Join");
  c.bind();
  assert.equal(c.ep(),adapter);
  c.mediaActive=false;assert.equal(c.ep(),null,"withdrawal must fence even a ready adapter");c.mediaActive=true;
  const bound=c.claims;c.claims={...bound};
  assert.equal(c.ep(),null,"a replacement Join cannot reuse the previous binding");
  c.claims=bound;
  c.e2eeAdapterReady=false;   // detachE2eeChannel during teardownPeer({keepAdapter:true})
  assert.equal(c.ep(),adapter,"P1-4: no endpoint gap while the DataChannel reconnects");
  c.mediaActive=false;assert.equal(c.ep(),null,"suspension/withdrawal still fences the endpoint");c.mediaActive=true;
  c.claims={call_id:"fp-m-2"};assert.equal(c.ep(),null,"a new joined session needs its own activation");
  c.claims={call_id:"fp-m-1"};c.e2eeAdapterStarted=false;assert.equal(c.ep(),null,"closed transport fences it");
  c.e2eeAdapterStarted=true;c.clear();assert.equal(c.ep(),null);
  const close=section("function closeE2eeTransport(){","\n}\n");
  assert.match(close,/ucrNativeEndpointSession=null/,"full close clears the binding");
  assert.equal((html.match(/ucrBindNativeEndpoint\(\);/g)||[]).length,2,"bound only by the two activation success branches");
});

const voice=s=>{s.aIn+=25;s.openedAudio+=25;s.inBytes+=4500;s.lastAuth=s.now;};
await check("R14 audio disappears behind live video, resubscribe without ICE restart",async()=>{
  const st=harness();
  const picture=s=>{s.vIn+=20;s.inBytes+=8000;s.openedVideo+=20;s.rendered=s.lastAuth=s.now;};
  await st.step(5,s=>{voice(s);picture(s);});
  assert.equal(st.syncs,0);
  await st.step(1,picture);assert.equal(st.syncs,0);
  await st.step(1,picture);assert.equal(st.syncs,1);
  await st.step(9,picture);assert.equal(st.syncs,1);
  await st.step(20,s=>{voice(s);picture(s);});
  assert.equal(st.syncs,1,"authenticated quiet audio does not need repair");
  assert.equal(st.requests,0,"working video transport must survive audio repair");
});
await check("R14 live video cannot mask missing audio from the first packet",async()=>{
  for(const mode of ["missing","unverified","absent","video-only","offline","restarting"]){
    const st=harness({fingerprint:mode==="video-only"?JSON.stringify([{participant:"remote",media_kind:2}]):videoSelection});
    if(mode==="absent")st.c.ucrRemoteAbsentSince=st.now;
    if(mode==="offline")st.c.navigator.onLine=false;
    if(mode==="restarting")st.c.restarting=true;
    const picture=s=>{
      s.vIn+=20;s.inBytes+=8000;s.openedVideo+=20;s.rendered=s.lastAuth=s.now;
      if(mode==="unverified")s.aIn+=25;
    };
    await st.step(1,picture);
    assert.equal(st.syncs,0,"allow initial delivery");
    await st.step(2,picture);
    assert.equal(st.syncs,mode==="unverified"?1:0,"faster repair requires arriving RTP");
    await st.step(1,picture);
    const expected=mode==="missing"||mode==="unverified"?1:0;
    assert.equal(st.syncs,expected,mode);
    await st.step(30,picture);
    assert.equal(st.syncs,expected,"no request loop while a microphone may be off");
    await st.step(6,s=>{voice(s);picture(s);});
    assert.equal(st.requests,0,"never restart ICE for this repair");
    if(mode==="unverified"){
      await st.step(4,picture);
      assert.equal(st.syncs,2,"authenticated speech followed by rejected packets");
    }
  }
});
await check("N04 failed audio repair retries once, and pending intent observes actual audio return",async()=>{
  for(const mode of ["retry","fails-twice","recovered"]){
    const st=harness(),attempts=[];let pending;
    const picture=s=>{s.aIn+=25;s.vIn+=20;s.openedVideo+=20;s.rendered=s.lastAuth=s.now;s.inBytes+=8000;};
    st.c.syncReceiveSubscriptions=async(_roster,_force,_presence,repair)=>{
      if(!repair)return;
      pending=repair;
      if(mode==="recovered")return;
      attempts.push(st.now);repair.attempt();
      repair.finish(mode==="fails-twice"||attempts.length===1?"failed":"acknowledged");
    };
    await st.step(5,s=>{voice(s);picture(s);});
    await st.step(3,picture);
    assert.ok(pending,mode);
    if(mode==="recovered"){
      assert.equal(health(st).recovery.audioRepairAttemptAt,undefined,"queueing is not an actual send");
      await st.step(1,s=>{voice(s);picture(s);});
      assert.equal(pending.needed(),false,"authentication recovered while queued");
      pending.finish("cancelled");
      assert.equal(health(st).recovery.audioRepairOutcome,"cancelled");
      await st.step(12,s=>{voice(s);picture(s);});
      assert.equal(attempts.length,0);
    }else{
      await st.step(15,picture);
      assert.equal(attempts.length,2,mode);
      assert.ok(attempts[1]-attempts[0]>=2000);
      assert.equal(health(st).recovery.audioRepairOutcome,mode==="retry"?"acknowledged":"failed");
      assert.equal(typeof health(st).recovery.audioRepairAckAt,mode==="retry"?"number":"undefined");
    }
    assert.equal(st.requests,0,"audio repair uses the existing subscription owner, not ICE");
  }
});

await check("R14 a fresh final video frame cannot erase an earlier foreground freeze",async()=>{
  let now=100000,next;
  const totals={},window={__ucrRecoveryTotals:totals};
  const c={window,ui:{remoteVideo:{requestVideoFrameCallback:f=>{next=f;}}},document:{hidden:false},
    ucrNativeRtpFrameLoop:0,ucrActivationStartedAt:0,Date:{now:()=>now},performance:{now:()=>now-100000}};
  vm.runInNewContext(section("function ucrWatchNativeRtpVideo(){","function policyAllows(kind){"),c);
  const frame=ms=>{now+=ms;next(now-100000-2,{width:640,height:480,presentationTime:now-100000-3});};
  c.ucrWatchNativeRtpVideo();
  frame(30);frame(40);
  assert.equal(totals.maxVideoRenderGapMs,40);
  assert.deepEqual(JSON.parse(JSON.stringify(window.__ucrVideoCounters.renderEvents)),[
    {seq:1,presentedAt:27,observedAt:30},{seq:2,presentedAt:67,observedAt:70}]);
  const retired=next;
  c.ucrWatchNativeRtpVideo();
  now+=2000;retired(0,{});frame(1500);frame(40);
  assert.equal(totals.maxVideoRenderGapMs,3500);
  c.document.hidden=true;frame(5000);
  c.document.hidden=false;window.__ucrVideoCounters.visibleSince=now+5000;frame(5040);
  assert.equal(totals.maxVideoRenderGapMs,3500,"do not count time spent hidden");
  window.__ucrRecoveryTotals={};c.ucrWatchNativeRtpVideo();frame(5000);frame(42);
  assert.equal(window.__ucrRecoveryTotals.maxVideoRenderGapMs,42);
  for(let i=0;i<80;i++)frame(40);
  const events=window.__ucrVideoCounters.renderEvents;
  assert.equal(events.length,64);
  assert.equal(events.at(-1).seq,window.__ucrVideoCounters.rendered);
  assert.equal(events[0].seq,events.at(-1).seq-63);
  assert.ok(events.every(e=>e.observedAt-e.presentedAt===3));
});
await check("R14 camera needs an enabled live track and current permission",async()=>{
  const c={localStream:null,policyAllows:()=>true};
  vm.runInNewContext(cameraIntentSrc,c);
  assert.equal(c.ucrNativeCameraIntent(),false);
  c.localStream={getVideoTracks:()=>[{enabled:true,readyState:"live"}]};
  assert.equal(c.ucrNativeCameraIntent(),true);
  c.policyAllows=()=>false;
  assert.equal(c.ucrNativeCameraIntent(),false);
});
const unrendered=s=>{voice(s);s.vIn+=20;s.openedVideo+=12;};
await check("R13 one late frame cannot rebuild a healthy audio connection",async()=>{
  for(const payload of [false,true]){
    const st=harness();
    await st.step(3,voice);
    await st.step(1,unrendered);
    await st.step(20,s=>{voice(s);if(payload)s.vIn+=15;});
    assert.equal(st.requests,0);
    assert.equal(st.c.webrtcNeedsPeerRebuild,false);
    assert.equal(health(st).recovery.videoState,payload?"sender-starved":"remote-video-paused");
    assert.equal(health(st).recovery.openWindows,0);
    await st.step(1,s=>{unrendered(s);s.rendered=s.now;});
    assert.equal(st.note.hidden,true);
  }
});
await check("R13 fresh decode progress repairs the video sink without touching audio",async()=>{
  const st=harness();let plays=0;
  st.c.ui={remoteVideo:{paused:true,srcObject:{},requestVideoFrameCallback(){},async play(){plays++;}}};
  st.c.peer.getStats=(original=>async()=>{
    const reports=await original();reports.get("iv").framesDecoded=st.openedVideo;return reports;
  })(st.c.peer.getStats);
  await st.step(15,unrendered);
  assert.equal(health(st).recovery.videoState,"render-stalled");
  assert.ok(plays>0&&plays<=3);
  assert.equal(st.requests,0);
  st.c.ui.remoteVideo.paused=false;
  delete st.c.ui.remoteVideo.requestVideoFrameCallback;
  await st.step(6,unrendered);
  assert.equal(health(st).recovery.videoState,"flowing");
});
await check("R13 hidden windows, an absent party and session cooldown fence video rebuilds",async()=>{
  const st=harness();
  await st.step(8,unrendered);
  st.c.document.hidden=true;await st.step(20,unrendered);
  st.c.document.hidden=false;await st.step(5,unrendered);
  assert.equal(st.requests,0);
  st.c.ucrRemoteAbsentSince=st.now;
  await st.step(20,unrendered);assert.equal(st.requests,0);
  st.c.ucrRemoteAbsentSince=0;
  await st.step(10,unrendered);assert.equal(st.requests,1);
  st.c.start(st.c.peer);
  await st.step(20,unrendered);assert.equal(st.requests,1);
});
await check("R13 an autoplay block on native audio remains actionable even with a running context",async()=>{
  const audio={paused:true,muted:false,volume:1,srcObject:{},async play(){throw Error("blocked");}};
  const button={addEventListener(_,fn){this.click=fn;}};
  const c={sessionActive:true,mediaActive:true,ucrNativeRtpMode:true,ucrNativeRtpAudio:audio,
    window:{ucrLocalRoomAudioContext:{state:"running"}},ui:{soundUnlock:button},tr:x=>x,ucrRecordDiagnostic(){}};
  vm.runInNewContext(section("function ucrPlaybackRunning(","function holdRoomPresence(")+
    section('ui.soundUnlock.addEventListener("click",','ui.micToggle.addEventListener("click",')+
    "this.play=ucrPlayRemoteAudio",c);
  c.play(false);await new Promise(r=>setImmediate(r));
  assert.equal(button.disabled,false);assert.equal(button.textContent,"enableSound");
  audio.play=async()=>{audio.paused=false;};button.click();await new Promise(r=>setImmediate(r));
  assert.equal(button.disabled,true);assert.equal(button.textContent,"soundEnabled");
  audio.paused=true;let done;
  audio.play=()=>new Promise(r=>done=r);button.click();
  audio.srcObject={};audio.paused=false;done();await new Promise(r=>setImmediate(r));
  assert.equal(button.disabled,false,"retired stream cannot claim successful playback");
});
await check("R15 returning to a live call retries the existing audio sink once and leaves autoplay to one button",async()=>{
  let n=0, deny;
  const audio={paused:true,muted:false,volume:1,srcObject:{getAudioTracks:()=>[{readyState:"live"}]},
    play(){n++;return new Promise((_done,reject)=>deny=reject);}};
  const button={addEventListener(_,fn){this.click=fn;}};
  const c={sessionActive:true,mediaActive:true,ucrNativeRtpMode:true,ucrNativeRtpAudio:audio,
    claims:{expires:Date.now()+60000},document:{hidden:false},
    window:{ucrLocalRoomAudioContext:{state:"running"}},ui:{soundUnlock:button},tr:x=>x,ucrRecordDiagnostic(){}};
  vm.runInNewContext(section("function ucrPlaybackRunning(","function holdRoomPresence(")+
    section('ui.soundUnlock.addEventListener("click",','ui.micToggle.addEventListener("click",')+
    "this.resumeVisible=ucrResumeVisibleNativeAudio",c);
  c.document.hidden=true;c.resumeVisible();assert.equal(n,0,"hidden tab does not resume output");
  c.document.hidden=false;c.resumeVisible();c.resumeVisible();assert.equal(n,1,"pageshow and visibility share one pending play");
  deny({name:"NotAllowedError"});await new Promise(r=>setImmediate(r));
  c.resumeVisible();assert.equal(n,1,"autoplay denial must not be retried behind the user's back");
  assert.equal(button.textContent,"enableSound");assert.equal(button.disabled,false);
  audio.play=async()=>{n++;audio.paused=false;};
  button.click();await new Promise(r=>setImmediate(r));
  assert.equal(n,2);assert.equal(button.disabled,true);
  audio.paused=true;audio.muted=true;c.resumeVisible();assert.equal(n,2,"muted sink stays muted");
  audio.muted=false;c.claims.expires=0;c.resumeVisible();assert.equal(n,2,"expired grant cannot restart playback");
  c.claims.expires=Date.now()+60000;c.mediaActive=false;c.resumeVisible();assert.equal(n,2,"suspended session cannot restart playback");
});
assert.deepEqual(failures,[],"failed: "+failures.join(", "));
console.log("PASS: sender-starved != local fault; opened video = subscribed; absent peer = no transport recovery; camera off is explicit on both ends; endpoint survives an owned peer rebuild");
