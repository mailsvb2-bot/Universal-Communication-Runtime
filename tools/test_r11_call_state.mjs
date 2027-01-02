// r11: canonical call-state owner (4 states from authenticated media only),
// server call_ended is terminal, screen m-line detection.
import {browserClientSource,mockNativeRtpProgress} from "./browser_client_source.mjs";
import fs from "node:fs";
import vm from "node:vm";
import assert from "node:assert/strict";
const html=browserClientSource();
const slice=(start,end)=>{const i=html.indexOf(start);assert.ok(i>=0,"missing "+start);const j=html.indexOf(end,i);assert.ok(j>i,"unterminated "+start);return html.slice(i,j+end.length);};
const failures=[];
async function check(name,fn){try{await fn();console.log("ok",name);}catch(e){failures.push(name);console.log("FAIL",name+":",e.message);}}

await check("call state comes from authenticated media, at most four states",async()=>{
  const src=slice("const UCR_CALL_STATE_TEXT=","};\n")+slice("const UCR_CALL_MEDIA_FRESH_MS=","\n")+
    slice("const ucrCallStateOwner=","};\n")+slice("function ucrNativeOutputRunning(audio){","\n}\n")+slice("function ucrComputeCallState(now){","\n}\n");
  const n={openedAudio:0,openedVideo:0,openedScreen:0};
  const c={window:{__ucrNativeRtpE2ee:n,__ucrNativeRtpHealth:{quality:{target:4},recovery:{videoState:"flowing"}}},
    sessionActive:true,ucrNativeRtpMode:true,claims:{},sessionLifecycleGeneration:1,suspendDirectNetworkMedia:{generation:null},
    ucrNativeCameraIntent:()=>true,ucrLocalTrackFor:()=>({})};
  mockNativeRtpProgress(c.peer??=( {} ),c.window.__ucrNativeRtpE2ee);
  vm.runInNewContext(src+"\nthis.f=ucrComputeCallState;this.o=ucrCallStateOwner;this.T=UCR_CALL_STATE_TEXT;",c);
  assert.equal(Object.keys(c.T).length,4);
  assert.equal(c.f(1000).state,null,"no state before the first authenticated frame (ICE alone is not 'connected')");
  n.openedAudio=10;n.openedVideo=10;assert.equal(c.f(1100).state,"connected");
  n.openedAudio=20;assert.equal(c.f(2000).state,"connected","audio fresh, video within window");
  n.openedAudio=30;c.window.__ucrNativeRtpHealth.recovery.videoState="sender-starved";
  assert.equal(c.f(3000).state,"videoLimited","audio ok, video stalled by the network");
  n.openedAudio=40;c.window.__ucrNativeRtpHealth.recovery.videoState="remote-video-paused";
  assert.equal(c.f(3500).state,"connected","a paused remote camera is not a network limit");
  assert.equal(c.f(6000).state,"recovering","no authenticated media for >=1.5 s");
  n.openedAudio=50;c.suspendDirectNetworkMedia.generation=1;assert.equal(c.f(6100).state,"recovering");
  c.sessionLifecycleGeneration=2;c.suspendDirectNetworkMedia.generation=null;
  assert.equal(c.f(6150).state,null,"old authenticated counters cannot prove a new session");
  n.openedVideo+=1;n.openedScreen+=1;assert.equal(c.f(6170).state,"connected","screen-only authenticated media is sufficient");
  c.o.ended=true;c.o.peerEnded=true;const e=c.f(6200);
  assert.equal(e.state,"ended");assert.equal(e.reason,"Собеседник завершил звонок");
});

await check("video stays available while a subscribed audio stream fails to open",async()=>{
  const src=slice("const UCR_CALL_STATE_TEXT=","};\n")+slice("const UCR_CALL_MEDIA_FRESH_MS=","\n")+
    slice("const ucrCallStateOwner=","};\n")+slice("function ucrNativeOutputRunning(audio){","\n}\n")+slice("function ucrComputeCallState(now){","\n}\n");
  const frames={openedAudio:0,openedVideo:0,openedScreen:0},audio={inPackets:0,freshPlayout:false};
  const c={window:{__ucrNativeRtpE2ee:frames,__ucrNativeRtpHealth:{audio}},
    sessionActive:true,ucrNativeRtpMode:true,claims:{},peer:{},sessionLifecycleGeneration:1,
    suspendDirectNetworkMedia:{generation:null},receiveSubscriptionFingerprint:'[{"media_kind":1}]',
    ucrNativeCameraIntent:()=>true,ucrLocalTrackFor:()=>({})};
  mockNativeRtpProgress(c.peer??=( {} ),c.window.__ucrNativeRtpE2ee);
  vm.runInNewContext(src+"\nthis.f=ucrComputeCallState;",c);
  c.f(1000);
  audio.inPackets=50;frames.openedAudio=50;frames.openedVideo=10;
  assert.equal(c.f(2000).state,"connected");
  for(const now of [3000,4000,5000]){
    audio.inPackets+=50;frames.openedVideo+=10;
    const state=c.f(now);
    assert.equal(state.state,now<5000?"connected":"recovering");
    if(now===5000)assert.equal(state.reason,"Восстанавливаем звук");
  }
  audio.playoutCounterAvailable=true;audio.playout={lastPlayoutAt:2000};
  audio.inPackets+=50;frames.openedAudio+=50;frames.openedVideo+=10;
  assert.equal(c.f(6000).state,"recovering","opened frames alone cannot confirm playout");
  audio.playout.lastPlayoutAt=7000;
  audio.inPackets+=50;frames.openedAudio+=50;frames.openedVideo+=10;
  assert.equal(c.f(7000).state,"recovering","a short burst cannot confirm recovery");
  audio.playout.lastPlayoutAt=8000;
  audio.inPackets+=50;frames.openedAudio+=50;frames.openedVideo+=10;
  assert.equal(c.f(8000).state,"connected","one continuous second of audio output confirms recovery");
  c.receiveSubscriptionFingerprint="[]";
  for(const now of [9000,10000,11000,12000]){
    audio.inPackets+=50;frames.openedVideo+=10;
    assert.equal(c.f(now).state,"connected","a video-only subscriber does not expect audio");
  }
});

await check("a paused audio output cannot be mistaken for healthy speech during video fallback",async()=>{
  const src=slice("const UCR_CALL_STATE_TEXT=","};\n")+slice("const UCR_CALL_MEDIA_FRESH_MS=","\n")+
    slice("const ucrCallStateOwner=","};\n")+slice("function ucrNativeOutputRunning(audio){","\n}\n")+slice("function ucrComputeCallState(now){","\n}\n");
  const frames={openedAudio:0,openedVideo:0,openedScreen:0};
  const audio={inPackets:0,playoutCounterAvailable:true,playout:{lastPlayoutAt:0}};
  const sink={srcObject:{},paused:false,muted:false,volume:1};
  const c={window:{__ucrNativeRtpE2ee:frames,__ucrNativeRtpHealth:{quality:{target:0},audio}},
    sessionActive:true,ucrNativeRtpMode:true,claims:{},peer:{},sessionLifecycleGeneration:1,
    receiveSubscriptionFingerprint:'[{"media_kind":1}]',ucrNativeRtpAudio:sink,
    ucrNativeCameraIntent:()=>true,ucrLocalTrackFor:()=>({}),ui:{soundUnlock:{disabled:false}},
    tr:key=>key==="enableSound"?"Включить звук":key};
  mockNativeRtpProgress(c.peer??=( {} ),c.window.__ucrNativeRtpE2ee);
  vm.runInNewContext(src+"\nthis.f=ucrComputeCallState;",c);
  c.f(1000);
  function tick(now,{sample=true,video=true}={}){
    audio.inPackets+=50;frames.openedAudio+=50;
    if(video)frames.openedVideo+=10;
    if(sample)audio.playout.lastPlayoutAt=now;
    return c.f(now);
  }
  assert.equal(tick(2000).state,"videoLimited");
  sink.paused=true; // existing output was interrupted while frames still arrive
  const pause=tick(2500,{sample:false,video:false});
  assert.equal(pause.state,"recovering");
  assert.match(pause.reason,/Включить звук/);
  sink.paused=false;
  assert.equal(tick(3000,{sample:false}).state,"recovering","click alone does not confirm output");
  assert.equal(tick(4000).state,"recovering","one sample is not renewed audio continuity");
  assert.equal(tick(5000).state,"videoLimited","the same call returns to the degraded video state after audio proof");
});

await check("a muted or zero-volume output never claims healthy sound even as playout counters rise",async()=>{
  const src=slice("const UCR_CALL_STATE_TEXT=","};\n")+slice("const UCR_CALL_MEDIA_FRESH_MS=","\n")+
    slice("const ucrCallStateOwner=","};\n")+slice("function ucrNativeOutputRunning(audio){","\n}\n")+slice("function ucrComputeCallState(now){","\n}\n");
  const frames={openedAudio:0,openedVideo:0,openedScreen:0};
  const audio={inPackets:0,playoutCounterAvailable:true,playout:{lastPlayoutAt:0}};
  const sink={srcObject:{},paused:false,muted:false,volume:1,error:null};
  const c={window:{__ucrNativeRtpE2ee:frames,__ucrNativeRtpHealth:{quality:{target:0},audio}},
    sessionActive:true,ucrNativeRtpMode:true,claims:{},peer:{},sessionLifecycleGeneration:1,
    receiveSubscriptionFingerprint:'[{"media_kind":1}]',ucrNativeRtpAudio:sink,
    ucrNativeCameraIntent:()=>true,ucrLocalTrackFor:()=>({}),ui:{soundUnlock:{disabled:false}},
    tr:key=>key==="enableSound"?"Включить звук":key};
  mockNativeRtpProgress(c.peer??=( {} ),c.window.__ucrNativeRtpE2ee);
  vm.runInNewContext(src+"\nthis.f=ucrComputeCallState;this.o=ucrCallStateOwner;",c);
  c.f(1000);
  function tick(now){
    audio.inPackets+=50;frames.openedAudio+=50;frames.openedVideo+=10;audio.playout.lastPlayoutAt=now;
    return c.f(now);
  }
  assert.equal(tick(2000).state,"videoLimited");
  sink.muted=true;
  const muted=tick(2500);assert.equal(muted.state,"recovering");assert.match(muted.reason,/Включить звук/);
  assert.equal(c.o.audioEvidence,"unknown");
  sink.muted=false;sink.volume=0;
  assert.equal(tick(3000).state,"recovering");
  sink.volume=1;
  assert.equal(tick(3500).state,"recovering","one valid sample cannot imply continuous output");
  assert.equal(tick(4500).state,"videoLimited");
});

await check("server call_ended is terminal and precedes network recovery",async()=>{
  const fn=slice("function ucrHandleHeartbeatFailure(generation,e){","\n}\n");
  const calls=[];
  const c={sessionActive:true,sessionLifecycleGeneration:3,claims:null,ucrActiveHeartbeatProbe:null,
    ucrPeerEndedCall:g=>calls.push("ended:"+g),suspendDirectNetworkMedia:()=>{calls.push("suspend");return true;},
    ucrTransientControlFailure:()=>true,endUnverifiedMedia:()=>calls.push("end"),joinedDirectMediaLifetime:()=>true,
    scheduleWebRtcRetry:()=>calls.push("retry")};
  vm.runInNewContext(fn+"\nthis.f=ucrHandleHeartbeatFailure;",c);
  c.f(3,{code:"call_ended",status:409});assert.deepEqual(calls,["ended:3"]);
  calls.length=0;c.f(3,{name:"TimeoutError"});assert.ok(!calls.includes("ended:3"),"a timeout is never call_ended");
  assert.ok(calls.includes("suspend"),"network loss still goes through recovery");
});

await check("screen m-line is found by its msid, never the camera",async()=>{
  const fn=slice("function ucrScreenMidOf(sdp){","\n}\n");
  const c={};vm.runInNewContext(fn+"\nthis.f=ucrScreenMidOf;",c);
  const sdp=["v=0","m=audio 9 UDP/TLS/RTP/SAVPF 111","a=mid:0","a=msid:ucr-e2ee audio","m=video 9 UDP/TLS/RTP/SAVPF 96","a=mid:1","a=msid:ucr-e2ee video",
    "m=video 9 UDP/TLS/RTP/SAVPF 96","a=mid:2","a=msid:ucr-e2ee screen",""].join("\r\n");
  assert.equal(c.f(sdp),"2");assert.equal(c.f(sdp.replace("ucr-e2ee screen","ucr-e2ee video2")),null);
});

await check("audio-only direct call blocks screen capture and native publication",async()=>{
  const policy=slice("function policyAllows(kind){","\n}\n");
  const publish=slice("async function ucrPublishScreenTrack(){","\n}\n");
  const start=slice("async function startScreenShare(){","\n}\n");
  let picker=0;
  const track={contentHint:"detail"};
  const sender={track,async replaceTrack(t){this.track=t;}};
  const c={claims:{call_id:"fp-m-test"},firstPartyAcceptedMediaKind:"audio",mediaPolicy:null,
    sessionActive:true,mediaActive:true,navigator:{mediaDevices:{getDisplayMedia(){picker++;}}},
    screenStream:{getVideoTracks:()=>[track]},ucrScreenTransceiver:()=>({sender}),window:{}};
  vm.runInNewContext(policy+publish+start+"\nthis.allow=policyAllows;this.start=startScreenShare;this.publish=ucrPublishScreenTrack;",c);
  assert.equal(c.allow("audio"),true);
  assert.equal(c.allow("camera"),false);
  assert.equal(c.allow("screen"),false);
  await assert.rejects(c.start(),/Screen sharing is not allowed/);
  assert.equal(picker,0);
  await c.publish();
  assert.equal(sender.track,null,"revoked screen must not be reattached");
  c.firstPartyAcceptedMediaKind=null;
  assert.equal(c.allow("screen"),false,"unverified acceptance also fails closed");
  c.firstPartyAcceptedMediaKind="video";
  assert.equal(c.allow("screen"),true);
  await c.publish();
  assert.equal(sender.track,track);
  c.mediaPolicy={screen_share_allowed:false};
  assert.equal(c.allow("screen"),false);
  await c.publish();
  assert.equal(sender.track,null);
  c.claims={call_id:"conference-test"};
  c.mediaPolicy={screen_share_allowed:true};
  assert.equal(c.allow("screen"),true,"conference policy remains authoritative");
});

assert.deepEqual(failures,[],"failed: "+failures.join(", "));
console.log("r11 call state: all checks passed");
