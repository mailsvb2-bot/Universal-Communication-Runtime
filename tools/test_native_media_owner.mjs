import {test} from "node:test";
import {installPeerStatsReader} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";
import {readFileSync} from "node:fs";
import {cameraStatsScope,requestFrameRecovery} from "../crates/ucr-realtime-web/static/video_controller.js";
const src=readFileSync(new URL("../crates/ucr-realtime-web/static/webrtc_session.js",import.meta.url),"utf8");
test("fast wire guard consumes selected transport only, never retired pair",async()=>{
 const begin=src.indexOf("  let fastSampling=false;"),end=src.indexOf("  const pauseBase=",begin);
 assert.ok(begin>=0&&end>begin);
 for(const selected of ["current","missing","changed","checking"]){
  const caps=[];let tick;
  const stats=new Map([["retired",{type:"candidate-pair",state:"succeeded",availableOutgoingBitrate:5000}],
    ["transport",{type:"transport",dtlsState:"connected",selectedCandidatePairId:selected==="changed"?"retired":selected==="missing"?"missing":"current"}],
    ["current",{type:"candidate-pair",state:selected==="checking"?"in-progress":"succeeded",availableOutgoingBitrate:500000}]]);
  const pc={connectionState:"connected",getStats:async()=>stats};
  const c={pc,peer:pc,generation:1,mediaCaptureGeneration:1,sampling:false,voice:{busy:false},mediaMutation:false,restarting:false,
    health:{voice:{ptime:20}},quality:1,watchCurrentSpeech:()=>false,Date:{now:()=>1000},lastFastWireAt:0,parameterEpoch:1,
    currentGather:()=>1,selectedPairId:"current",owned:()=>true,fastWireOverflowGuard:cap=>caps.push(cap),
    setInterval:fn=>{tick=fn;return 1},clearInterval(){},setTimeout,clearTimeout,ucrSelectedIceTransport:()=>stats.get("transport")};
  installPeerStatsReader(c);
  vm.runInNewContext(src.slice(begin,end),c);await tick();
  assert.deepEqual(caps,selected==="current"?[500000]:[],selected);
 }
});
test("camera stats follow exact negotiated transceiver, not screen or ambiguous report",()=>{
 const pc={__ucrScreenMid:"2",getTransceivers:()=>[
  {mid:"1",receiver:{track:{kind:"video",id:"camera-in"}},sender:{track:{id:"camera-out"}}},
  {mid:"2",receiver:{track:{kind:"video",id:"screen-in"}},sender:{track:{id:"screen-out"},__ucrScreen:true}}]};
 const out={id:"o",type:"outbound-rtp",kind:"video",mid:"1",mediaSourceId:"cam"};
 const screen={id:"s",type:"outbound-rtp",kind:"video",mid:"2"};
 const stats=new Map([["o",out],["s",screen],["cam",{trackIdentifier:"camera-out"}]]);
 const match=cameraStatsScope(pc,stats);
 assert.equal(match(out),true);assert.equal(match(screen),false);
 assert.equal(match({type:"inbound-rtp",kind:"video",trackIdentifier:"camera-in"}),true);
 assert.equal(match({type:"inbound-rtp",kind:"video",mid:"1",trackIdentifier:"screen-in"}),false);
 assert.equal(match({type:"inbound-rtp",kind:"video"}),false);
 assert.equal(match({type:"remote-inbound-rtp",kind:"video",localId:"o"}),true);
 assert.equal(match({type:"remote-inbound-rtp",kind:"video",localId:"s"}),false);
 assert.equal(match({type:"remote-inbound-rtp",kind:"video",localId:"missing"}),false);
});
test("unavailable keyframe actuator cannot consume recovery cooldown",()=>{
 const state={},empty={track:{kind:"video",enabled:true,readyState:"live"}};
 assert.equal(requestFrameRecovery({state,now:1000,senders:[empty]}).requested,false);
 assert.equal(state.lastAt,undefined);
 let calls=0;
 const actual={...empty,transform:{generateKeyFrame(){calls++;}}};
 assert.equal(requestFrameRecovery({state,now:1200,senders:[actual]}).requested,true);
 assert.equal(calls,1);
});

test("rejected async actuator releases pending recovery reservation without cooldown",async()=>{
 const state={},track={kind:"video",enabled:true,readyState:"live"};
 const reject={track,transform:{generateKeyFrame:()=>Promise.reject(Error("not supported"))}};
 const accept={track,transform:{generateKeyFrame:()=>Promise.resolve()}};
 assert.equal(requestFrameRecovery({state,now:1000,senders:[reject]}).requested,true);
 await Promise.resolve();await Promise.resolve();
 assert.equal(state.lastAt,undefined);
 assert.equal(state.pendingFrameRequest,null);
 assert.equal(requestFrameRecovery({state,now:1200,senders:[accept]}).requested,true);
 await Promise.resolve();await Promise.resolve();
 assert.equal(state.lastAt,1200);
});

test("camera resume falls back to the existing publisher PLI owner only without a local actuator",()=>{
 const track={kind:"video",enabled:true,readyState:"live"},state={};let requests=0;
 const sender={track};const requestPublisher=()=>{requests++;return true;};
 assert.equal(requestFrameRecovery({state,now:1000,senders:[sender],requestPublisher,minIntervalMs:250}).requested,true);
 assert.equal(state.lastAt,1000);assert.equal(requests,1);
 assert.equal(requestFrameRecovery({state,now:1249,senders:[sender],requestPublisher,minIntervalMs:250}).requested,false);
 const local={track,transform:{generateKeyFrame(){}}};
 assert.equal(requestFrameRecovery({state,now:1250,senders:[local],requestPublisher,minIntervalMs:250}).requested,true);
 assert.equal(requests,1,"native generation and server fallback are not duplicated");
 const absent={};assert.equal(requestFrameRecovery({state:absent,now:2000,senders:[sender],requestPublisher:()=>false}).requested,false);
 assert.equal(absent.lastAt,undefined);
});

test("publisher camera PLI hint is fenced to an active encrypted exact sender and current channel",()=>{
 const begin=src.indexOf('const E2EE_OWN_CAMERA_KEYFRAME_BYTES='),end=src.indexOf('window.ucrRequestRemoteVideoKeyframe=',begin);
 assert.ok(begin>=0&&end>begin);
 const sent=[],track={kind:"video",enabled:true,readyState:"live"};
 const channel={readyState:"open",send(bytes){sent.push(new TextDecoder().decode(bytes));}};
 const sender={track,getParameters:()=>({encodings:[{active:true}]})};
 const pc={connectionState:"connected",__ucrUnorderedChannel:channel,getSenders:()=>[sender]};
 const c={TextEncoder,peer:pc,sessionActive:true,mediaActive:true,e2eeAdapterReady:true,ucrNativeRtpMode:true,e2eeChannelV2:channel,pc,sender};
 vm.runInNewContext(src.slice(begin,end),c);
 assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),true);assert.deepEqual(sent,["UCRKFOWN"]);
 for(const key of ["sessionActive","mediaActive","e2eeAdapterReady","ucrNativeRtpMode"]){
  c[key]=false;assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),false,key);c[key]=true;
 }
 c.peer={};assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),false);c.peer=pc;
 c.e2eeChannelV2={...channel};assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),false);c.e2eeChannelV2=channel;
 sender.__ucrScreen=true;assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),false);sender.__ucrScreen=false;
 sender.getParameters=()=>({encodings:[{active:false}]});assert.equal(c.ucrRequestOwnCameraKeyframe(pc,sender),false);
 assert.equal(sent.length,1);
});
