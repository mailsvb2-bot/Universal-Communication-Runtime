#!/usr/bin/env node
import {readFileSync} from "node:fs";
// Execute the real canonical browser prefetch & activation owners: early ICE
// offer allocation is allowed after signed Join, but E2EE media never starts
// without finished MLS, and cancelled/stale offers must close by their own ID.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";

const html=browserClientSource();
const extract=(start,end)=>{
  const from=html.indexOf(start),to=html.indexOf(end,from);
  assert.ok(from>=0&&to>from,`missing browser owner: ${start}`);
  return html.slice(from,to);
};
const prefetchCode=extract("function prefetchFirstPartyWebRtcOffer()","// Serialize complete offer ownership");
const activateCode=extract("async function activateAdmittedMedia()","async function applyAdmissionState(");
const deviceState=extract("const ucrDeviceSwitch=","function ucrLocalTrackFor(");
const guardCode=extract("function requireCanonicalWebRtcOwners()","async function startWebRtcOnce(");

const offerId="a".repeat(43);
const controls={disabled:true,textContent:""};
let apiCalls=[],closed=[],events=[];
let offerResolve;
const offerGate=new Promise(resolve=>{offerResolve=resolve;});
const ctx={
  sessionActive:true,mediaActive:false,sessionLifecycleGeneration:7,mediaCaptureGeneration:4,
  claims:{call_id:"fp-m-call-7",expires:Date.now()+60_000},
  token:"signed-original",body:()=>({session:"one",call:"call-7"}),
  requireCanonicalMediaHostReady(){},
  api:async (path,body,_signal,_unused,token)=>{
    apiCalls.push({path,body,token});
    await offerGate;
    return {json:async()=>({offer_id:offerId,sdp_type:"offer",sdp:"test"})};
  },
  closeServerPeer:async (_skip,id,owner,token)=>{closed.push({id,owner,token});},
  ucrRecordDiagnostic:(safe)=>events.push(safe),
  ui:{
    privacyMode:{value:"secure"},status:controls,state:controls,handToggle:{disabled:true},
    reactionSend:{disabled:true},chatInput:{disabled:true},chatSend:{disabled:true}
  },
  earlyLocalCapture:false,ensureLocalMedia:async()=>{},
  ensureEndpointMlsReady:async()=>{},
  startRoomViewingCopy(){},startRoomRoster(){},refreshLocalMediaControls(){},
  reactionTimer:null,chatTimer:null,setInterval:()=>1,pollReactions:async()=>{},
  pollChat:async()=>{},policyAllows:()=>false,openStream:Object.assign(async()=>{}, {missing:false}),
  startWebRtc:async()=>{},startActiveSpeakerMonitoring:async()=>{},
  signedGrantRetired:false,appliedAdaptiveQuality:null,
  Date,Promise,
};
runInNewContext(prefetchCode+"\nthis.prefetch=prefetchFirstPartyWebRtcOffer;this.retire=retirePrefetchedWebRtcOffer;",ctx);
const prefetch=ctx.prefetch();
assert.ok(prefetch,"accepted first-party Join begins early server ICE offer");
assert.equal(apiCalls.length,1);
assert.equal(apiCalls[0].path,"/v1/realtime/webrtc/start");
assert.equal(apiCalls[0].token,"signed-original");
assert.equal(apiCalls[0].body.session,"one");
ctx.token="signed-replacement";
ctx.body=()=>({session:"replacement",call:"call-8"});
offerResolve();
const offer=await prefetch.promise;
assert.equal(offer.ok,true);
await ctx.retire(prefetch);
assert.equal(closed.length,1);
assert.deepEqual(closed[0],{id:offerId,owner:prefetch.owner.claims,token:"signed-original"},
  "never retire an old server peer using the replacement Device grant");
ctx.claims={call_id:"general-room",expires:Date.now()+60_000};
assert.equal(ctx.prefetch(),null,"never prefetch for a non-first-party call");
assert.equal(apiCalls.length,1);

const activationEvents=[];
let releaseMls;const mlsGate=new Promise(resolve=>{releaseMls=resolve;});
const accepted={...ctx,claims:{call_id:"fp-m-call-7",expires:Date.now()+60_000},
  token:"signed-original",body:()=>({session:"one",call:"call-7"}),
  sessionLifecycleGeneration:8,mediaActive:false,ensureEndpointMlsReady:async()=>{
    activationEvents.push("mls-start");await mlsGate;activationEvents.push("mls-ready");
  },
  prefetchFirstPartyWebRtcOffer:()=>{activationEvents.push("offer-prefetch");return {tag:"offer"};},
  startWebRtc:async (_force,prefetched)=>{activationEvents.push("webrtc-start");assert.equal(prefetched.tag,"offer");},
  ucrSetMediaActivationStage:()=>{},
  ucrRecordDiagnostic:safe=>activationEvents.push(safe),
  openStream:Object.assign(async()=>{}, {missing:false}),
  ui:{...ctx.ui,privacyMode:{value:"secure"},status:{textContent:""},state:{textContent:""},
      handToggle:{disabled:true},reactionSend:{disabled:true},chatInput:{disabled:true},chatSend:{disabled:true}},
};
const visualAsset=readFileSync(new URL("../crates/ucr-realtime-web/static/media_visual.js",import.meta.url),"utf8");
const ownerAssets=["transport_route.js","media_audio.js","media_recovery.js","media_rtp_observation.js"].map(name=>readFileSync(new URL("../crates/ucr-realtime-web/static/"+name,import.meta.url),"utf8")).join("\n");
runInNewContext(ownerAssets+visualAsset+deviceState+guardCode+activateCode+"\nthis.activate=activateAdmittedMedia;",accepted);
// The fixture models UI, not media source policy; keep existing mocked controls.
accepted.policyAllows=ctx.policyAllows;accepted.refreshLocalMediaControls=ctx.refreshLocalMediaControls;
const activation=accepted.activate();
await Promise.resolve();
assert.ok(activationEvents.includes("offer-prefetch"));
assert.ok(activationEvents.includes("mls-start"));
assert.ok(activationEvents.includes("webrtc-start"),
  "ICE/SDP may start while MLS restore is still running");
assert.equal(accepted.mediaActive,true,"transport start is allowed during MLS; E2EE still waits");
assert.ok(!activationEvents.includes("mls-ready"),
  "MLS must still be in flight while ICE is already starting");
releaseMls();
await activation;
assert.ok(activationEvents.includes("mls-ready"));
assert.equal(accepted.mediaActive,true);
assert.match(html,/const mls=await ensureEndpointMlsReady\(\);/,
  "E2EE adapter activation must still wait for finished MLS before sending media");
console.log("PASS first-party ICE offer prefetch overlaps MLS, fences ownership and preserves E2EE activation");
// The real accepted-media entry must stop before early capture or server-only
// offer allocation if any required script has failed loading/SRI.
for(const missing of ["ucrObserveSelectedIceRoute","recoverWebRtc","ucrApplyVoicePtime","device-owner","visual-owner","peer-owner","ucrCreateRtpObservation"]){
  let captures=0,offers=0;
  const blocked={...ctx,sessionActive:true,mediaActive:false,earlyLocalCapture:false,
    ensureLocalMedia:async()=>{captures++;},prefetchFirstPartyWebRtcOffer:()=>{offers++;},
    startWebRtc:async()=>{offers++;}};
  runInNewContext(ownerAssets+(missing==="visual-owner"?"":visualAsset)+(missing==="device-owner"?"":deviceState)+(missing==="peer-owner"?"":guardCode)+activateCode+"\nthis.activate=activateAdmittedMedia;",blocked);
  blocked[missing]=undefined;
  await assert.rejects(blocked.activate(),/Canonical WebRTC (route|recovery|audio|device|visual|peer|RTP observation) owner unavailable/);
  assert.equal(captures,0);assert.equal(offers,0);assert.equal(blocked.mediaActive,false);assert.equal(blocked.earlyLocalCapture,false);
}
console.log("PASS accepted-media startup checks the actual owners before early local capture or prefetch");

// Exercise the real activation, negotiation, cleanup and retry owners together.
// In particular, a failed peer's teardown must not invalidate the very owner
// that still has to act on an HTTP error after MLS resolves.
async function negotiate(stage,status){
  const calls=[],timers=[];
  let release,submitted;
  const mls=new Promise(resolve=>{release=resolve;});
  const signal=new Promise(resolve=>{submitted=resolve;});
  const c={...ctx,AbortSignal,sessionLifecycleGeneration:9,mediaCaptureGeneration:7,sessionActive:true,mediaActive:false,
    claims:{call_id:"fp-m-test",expires:Date.now()+60_000},navigator:{onLine:true},peer:null,
    ui:{...ctx.ui,webrtcState:{},remoteVideo:{}},token:"current",
    ensureEndpointMlsReady:()=>mls,ucrSetMediaActivationStage(){},ucrCaptureIceStats(){},ucrObserveSelectedIceRoute(){return true;},
    e2eeAdapterStarted:false,e2eeAdapterReady:false,closeE2eeTransport(){},
    ucrNativeRtpFrameLoop:0,ucrNativeRtpAudio:null,ucrOfferUsesNativeRtp:()=>false,remoteStream:null,
    webrtcRetryTimer:null,webrtcNeedsPeerRebuild:false,webrtcRecoveryAttempt:0,restarting:false,
    WEBRTC_RETRY_DELAYS_MS:[500,1000],joinedDirectMediaLifetime:()=>true,
    setTimeout(fn,ms){timers.push(ms);return timers.length;},
    retireRejectedFirstPartyMedia:async()=>{calls.push("retire");c.mediaActive=false;},
    MediaStream:class{},RTCPeerConnection:class{
      constructor(){this.connectionState="connecting";}
      async setRemoteDescription(){}
      async createAnswer(){return {sdp:"answer",type:"answer"};}
      async setLocalDescription(value){this.localDescription=value;}
      close(){this.connectionState="closed";}
    },
    api:async(path)=>{
      const step=path.split("/").pop();
      calls.push(step);
      if(step===stage){
        submitted();
        if(status)throw Object.assign(new Error("network test"),{status});
        c.scheduleWebRtcRetry(true);
        c.scheduleWebRtcRetry(true);
        assert.deepEqual(timers,[],"no restart may race the pending answer");
      }
      return {json:async()=>({offer_id:offerId,sdp_type:"offer",sdp:"test"})};
    }};
  runInNewContext(extract("function ucrCreateRtpObservation(","// End of canonical RTP observation owner.")+deviceState+visualAsset+extract("// Canonical audio owner:","// End of canonical media audio owner.")+extract("function teardownPeer(","// One controller per peer.")+extract("const ucrTunnelReplacementTried=","// End of canonical media recovery owner.")+activateCode,c);
  c.policyAllows=ctx.policyAllows;c.refreshLocalMediaControls=ctx.refreshLocalMediaControls;
  const activation=c.activateAdmittedMedia();
  await signal;
  await c.startWebRtc.pending;
  assert.equal(c.mediaCaptureGeneration,7,"peer failure is not an admission withdrawal");
  release();
  await activation;
  return {calls,timers,peer:c.peer};
}
for(const status of [401,403]){
  assert.deepEqual((await negotiate("start",status)).calls,["start","retire"],"never retry denied prefetch");
  const denied=await negotiate("remote-description",status);
  assert.deepEqual(denied.calls,["start","remote-description","close","retire"]);
  assert.deepEqual(denied.timers,[]);
}
const transient=await negotiate("remote-description",503);
assert.deepEqual(transient.calls,["start","remote-description","remote-description","close"]);
assert.equal(transient.peer,null);
assert.deepEqual(transient.timers,[500]);
const switching=await negotiate("remote-description");
assert.deepEqual(switching.calls,["start","remote-description"]);
assert.deepEqual(switching.timers,[500],"two early changes coalesce into one retry");
console.log("PASS delayed MLS preserves SDP failure handling and coalesces network changes during negotiation");

// Losing connectivity before the serialized turn begins cannot discard the
// only copy of the exact offer fence needed to retire a completed prefetch.
const retired=[];
const offline={...ctx,navigator:{onLine:false},mediaActive:true,
  closeServerPeer:async(_keep,id,identity,bearer)=>retired.push([id,identity,bearer])};
runInNewContext(extract("function prefetchFirstPartyWebRtcOffer()","// One controller per peer."),offline);
await offline.startWebRtc(false,prefetch);
assert.deepEqual(retired,[[offerId,prefetch.owner.claims,prefetch.owner.token]]);
console.log("PASS: an offline negotiation retires only the prefetched offer using its original authority");
