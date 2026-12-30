#!/usr/bin/env node
import {browserClientSource} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
const lifetimeStart=html.indexOf("function joinedDirectMediaLifetime(){");
const lifetimeEnd=html.indexOf("async function heartbeat(){",lifetimeStart);
assert.ok(lifetimeStart>=0&&lifetimeEnd>lifetimeStart);
const lifetime=html.slice(lifetimeStart,lifetimeEnd);
const start=html.indexOf("function ucrShowFreshFirstPartyAdmission(autoRecover=false){");
const end=html.indexOf("function ucrShowRelayRoute(",start);
assert.ok(start>=0&&end>start,"canonical fresh-grant action is missing");
const action=html.slice(start,end);
const status={children:[],replaceChildren(...items){this.children=items;}};
const join={disabled:false},state={textContent:""};
const dom={
 createElement(kind){
  assert.equal(kind,"a");
  return {href:"",textContent:""};
 },
 createTextNode(text){return {textContent:text};},
};
const ctx={document:dom,ui:{join,state,status}};
vm.runInNewContext(action+"\nthis.recover=ucrShowFreshFirstPartyAdmission;",ctx);
ctx.recover();
assert.equal(join.disabled,true,"an already-consumed Join grant must not be retried");
assert.equal(state.textContent,"Требуется новый допуск");
assert.equal(status.children.length,2);
assert.equal(status.children[1].href,"/start",
  "retry must return to the canonical authenticated Direct Call owner");
assert.doesNotMatch(action,/fetch\(|calls\.start|localStorage/,
  "a fresh session is obtained only by the authenticated canonical /start path");

// Client-side capture/Join must not start before confirmed media authorization.
// Failed accepted first-party Join is cleaned up without hanging up its parent
// Call, and its old signed grant cannot be reused (the observed HTTP 401).
const joinStart=html.indexOf("async function join(){");
const joinEnd=html.indexOf("function scheduleEntryRetry(){",joinStart);
assert.ok(joinStart>=0&&joinEnd>joinStart);
const joinLogic=html.slice(joinStart,joinEnd);
assert.match(joinLogic,/Object\.keys\(e2eeV2LossCounters\)/,
  "new Join must not inherit fragment loss counters from an older call");
assert.match(joinLogic,/const needsFreshFirstPartyGrant=firstPartyMediaGrant&&\s*\(sessionActive\|\|\(ucrMediaActivationStage==="REALTIME_JOIN"&&\[401,403,404\]\.includes\(e\?\.status\)\)\)/);
assert.match(joinLogic,/if\(sessionActive\)\{\s*try\{await leave\(\{retireGrant:false\}\)/);
assert.match(joinLogic,/if\(needsFreshFirstPartyGrant\)\{\s*[\s\S]*?signedGrantRetired=true;\s*ucrShowFreshFirstPartyAdmission\(\);\s*return;/);
assert.match(joinLogic,/ui\.join\.disabled=signedGrantRetired\|\|grantExpired/);
assert.match(html,/mediaActivationStage:ucrMediaActivationStage/);
// Losing accepted first-party access is terminal for the old grant and
// must expose the canonical fresh-admission link instead of a disabled dead end.
const endStart=html.indexOf("async function endUnverifiedMedia(generation,message,autoRecover=false){");
const endEnd=html.indexOf("async function hangupFirstPartyDirectCall(",endStart);
assert.ok(endStart>=0&&endEnd>endStart);
const endLogic=html.slice(endStart,endEnd);
assert.match(endLogic,/const cleanup=leave\(\{retireGrant:!firstPartyMediaGrant,networkRecovery:autoRecover&&firstPartyMediaGrant\}\)/);
assert.match(endLogic,/const firstPartyMediaGrant=claims\?\.call_id\?\.startsWith\("fp-m-"\)===true;/);
assert.match(endLogic,/if\(firstPartyMediaGrant\)\{[\s\S]*?signedGrantRetired=true;\s*ucrShowFreshFirstPartyAdmission\(autoRecover\);\s*return;/);
async function runEnd(firstParty,terminalOutcome){
 const ui={state:{textContent:""},status:{textContent:"",replaceChildren(...items){this.children=items;}},join:{disabled:false}};
 const c={ui,claims:{call_id:firstParty?"fp-m-call":"conf-call",expires:Date.now()+60000},
  sessionActive:true,sessionLifecycleGeneration:7,signedGrantRetired:false,Date,document:dom,
  ucrRecordDiagnostic:()=>{},leaveModes:[]};
 c.leave=async({retireGrant})=>{c.leaveModes.push(retireGrant);c.sessionActive=false;c.sessionLifecycleGeneration++;if(retireGrant)c.signedGrantRetired=true;return terminalOutcome;};
 vm.runInNewContext(action+endLogic+"\nthis.end=endUnverifiedMedia;",c);
 await c.end(7,"Network unavailable");
 return {ui,c};
}
const fpEnd=await runEnd(true);
assert.equal(fpEnd.ui.join.disabled,true);
assert.equal(fpEnd.c.signedGrantRetired,true);
assert.deepEqual(fpEnd.c.leaveModes,[false],"automatic first-party failure must preserve parent Call");
assert.equal(fpEnd.ui.state.textContent,"Требуется новый допуск");
assert.equal(fpEnd.ui.status.children?.[1]?.href,"/start");
for(const outcome of ["terminal-confirmed","terminal-pending"]){
 const ended=await runEnd(true,outcome);
 assert.equal(ended.ui.status.children,undefined,"terminal Call must not offer fresh admission");
 assert.deepEqual(ended.c.leaveModes,[false]);
}
const confEnd=await runEnd(false);
assert.equal(confEnd.ui.state.textContent,"Access ended");
assert.equal(confEnd.ui.join.disabled,true);
assert.deepEqual(confEnd.c.leaveModes,[true],"non-first-party failure remains fail closed");
for(const stage of ["PREFLIGHT","REALTIME_JOIN","MLS_RESTORE","WEBRTC_START","WEBRTC_OFFER","SDP_ICE_NEGOTIATION"]){
 assert.ok(html.includes('ucrSetMediaActivationStage("'+stage+'")'),"missing safe media stage "+stage);
}
// The diagnostics clock is local and monotonic: phase timings must never
// mistake clock skew between a phone and desktop for network latency.
const timingStart=html.indexOf('let ucrMediaActivationStage="NOT_STARTED";');
const timingEnd=html.indexOf("function ucrRememberFailure(",timingStart);
assert.ok(timingStart>=0&&timingEnd>timingStart,"canonical activation clock is missing");
let tick=100;
const clock={performance:{now:()=>tick}};
vm.runInNewContext(html.slice(timingStart,timingEnd)+
  "\nthis.advance=ucrSetMediaActivationStage;this.snapshot=ucrActivationTimingSnapshot;",clock);
clock.advance("PREFLIGHT");
tick=125;clock.advance("REALTIME_JOIN");
tick=175;clock.advance("MLS_RESTORE");
tick=235;clock.advance("WEBRTC_OFFER");
const phase=clock.snapshot();
assert.equal(phase.elapsedMs,135);
assert.equal(phase.phases.length,4);
assert.equal(phase.phases[0].durationMs,25);
assert.equal(phase.phases[1].durationMs,50);
assert.equal(phase.phases[2].durationMs,60);
tick=245;clock.advance("ICE_CONNECTING");
tick=252;clock.advance("ICE_CONNECTED");
tick=258;clock.advance("E2EE_SETUP");
tick=270;clock.advance("E2EE_ACTIVE");
tick=280;clock.advance("FIRST_VIDEO_RENDERED");
const measured=clock.snapshot();
assert.equal(measured.iceConnectedMs,152);
assert.equal(measured.e2eeActiveMs,170);
assert.equal(measured.firstVideoAfterE2eeMs,10);
assert.equal(measured.iceConnectionMs,7);
assert.equal(measured.e2eeSetupMs,12);
assert.equal(measured.sdpNegotiationMs,null,"stage absent from this Join is not fabricated");
assert.equal(measured.phases.find(x=>x.stage==="ICE_CONNECTING").durationMs,7);
assert.equal(measured.phases.find(x=>x.stage==="E2EE_SETUP").durationMs,12);
tick=280;clock.advance("PREFLIGHT");
assert.equal(clock.snapshot().phases.length,1,"new Join resets old phase attribution");
assert.equal(clock.snapshot().firstVideoMs,null);
assert.match(html,/mediaActivationTiming:ucrActivationTimingSnapshot\(\)/);
console.log("PASS: bounded monotonic MLS/ICE/first-video diagnosis resets per Join");
console.log("PASS: accepted first-party Join failure retires only the old media grant, offers canonical /start recovery, and records precise safe stage");

// A rejected first-party /webrtc/start is not recoverable by endlessly
// reusing the same consumed signed grant. Stop physical capture, then route
// through /start for a fresh canonical Device-bound media admission.
const reconnectStart=html.indexOf("async function restartWebRtc(forceMedia){");
const reconnectEnd=html.indexOf("function scheduleWebRtcRetryAfterRestart(){",reconnectStart);
assert.ok(reconnectStart>=0&&reconnectEnd>reconnectStart);
const reconnect=html.slice(reconnectStart,reconnectEnd);
assert.match(reconnect,/if\(\[401,403\]\.includes\(e\?\.status\)\)/);
assert.match(reconnect,/if\(claims\?\.call_id\?\.startsWith\("fp-m-"\)\)await retireRejectedFirstPartyMedia\(generation\)/);
assert.match(reconnect,/else await endUnverifiedMedia\(generation,/);
assert.match(reconnect,/await retireRejectedFirstPartyMedia\(generation\)/);
assert.match(reconnect,/return scheduleWebRtcRetryAfterRestart\(\)/,
  "retry must remain for transient non-authorization transport failures");
// Exercise the real replacement owner: a denied Close must never allocate
// another offer with the same rejected grant, even if the UI is still active.
async function exerciseDeniedClose(firstParty,changeGeneration=false){
  const events=[];
  const ctx={restarting:false,sessionActive:true,mediaActive:true,
    claims:{call_id:firstParty?"fp-m-test":"conference",expires:Date.now()+60000},
    sessionLifecycleGeneration:9,webrtcRetryTimer:null,Date,
    closeServerPeer:async()=>{
      events.push("close");
      if(changeGeneration)ctx.sessionLifecycleGeneration++;
      return "authorization_denied";
    },
    teardownPeer:()=>events.push("teardown"),
    startWebRtc:async()=>events.push("start"),
    retireRejectedFirstPartyMedia:async()=>events.push("retire"),
    endUnverifiedMedia:async()=>events.push("end")};
  vm.runInNewContext(lifetime+reconnect+"\nthis.run=restartWebRtc;",ctx);
  await ctx.run(false);
  assert.equal(ctx.restarting,false);
  return events;
}
assert.deepEqual(await exerciseDeniedClose(true),["close","retire"]);
assert.deepEqual(await exerciseDeniedClose(false),["close","end"]);
assert.deepEqual(await exerciseDeniedClose(true,true),["close"]);
console.log("PASS: denied Close stops replacement offer and cannot retire a newer Join");
// ICE restart authorization rejection must never reuse an already-consumed
// signed grant to allocate a replacement WebRTC offer. Transient failures
// retain the canonical restart path only while the Join remains valid.
const iceRecoverStart=html.indexOf("async function recoverWebRtc(){");
const iceRecoverEnd=html.indexOf("async function restartWebRtc(forceMedia){",iceRecoverStart);
assert.ok(iceRecoverStart>=0&&iceRecoverEnd>iceRecoverStart);
const recoveryState=html.slice(html.indexOf("const ucrTunnelReplacementTried="),html.indexOf("function scheduleWebRtcRetry("));
const iceRecover=recoveryState+html.slice(iceRecoverStart,iceRecoverEnd);
async function exerciseIceRestart(status,firstParty){
  const events=[];
  const ctx={restarting:false,sessionActive:true,mediaActive:true,
    claims:{call_id:firstParty?"fp-m-test":"conference",expires:Date.now()+(firstParty?-60000:60000)},
    navigator:{onLine:true},peer:{},webrtcNeedsPeerRebuild:false,
    sessionLifecycleGeneration:9,mediaCaptureGeneration:3,Date,
    restartIce:async()=>{const e=new Error("rejected");e.status=status;throw e;},
    restartWebRtc:async()=>{events.push("rebuild");},
    retireRejectedFirstPartyMedia:async()=>{events.push("retire");},
    endUnverifiedMedia:async()=>{events.push("end");},
    ucrRecordDiagnostic:()=>{},ui:{status:{textContent:""}}};
  vm.runInNewContext(lifetime+iceRecover+"\nthis.run=recoverWebRtc;",ctx);
  await ctx.run();return events;
}
assert.deepEqual(await exerciseIceRestart(401,true),["retire"]);
assert.deepEqual(await exerciseIceRestart(403,false),["end"]);
assert.deepEqual(await exerciseIceRestart(503,true),["rebuild"]);
console.log("PASS: rejected ICE restart never rebuilds a revoked grant; transient retry stays canonical");

// Execute the actual extracted recovery owner end-to-end through its
// authenticated restart, candidate ACK, verification deadline and Close
// entry point. The network/clock are deterministic synthetic observations.
// This is not a two-endpoint quality result.
async function tunnelRecoveryHarness({failureStage=null,ice="disconnected",transientProof=false,denied=false}={}){
  let now=10000,offers=0,probes=0,closes=0,retired=0,c;
  const events=[],identity={session_id:"current-session"},token="current-grant";
  const pc={connectionState:"disconnected",iceConnectionState:ice,iceGatheringState:"complete",
    signalingState:"stable",__ucrEverConnected:true,__ucrNativeRtpTransforms:true,__ucrTunnelHold:{},
    remoteDescription:{sdp:"old"},localDescription:{sdp:"answer",type:"answer"},
    async getStats(){return new Map();},setConfiguration(){},__ucrBeginIceGather(){},
    async setRemoteDescription(offer){this.remoteDescription=offer;},async createAnswer(){return {sdp:"answer",type:"answer"};},
    async setLocalDescription(answer){this.localDescription=answer;},
    async __ucrAcceptIceGather(){if(failureStage==="gather")throw new TypeError("gather failed");}};
  const startWebRtc=async()=>events.push("start");
  startWebRtc.offerId="a".repeat(43);startWebRtc.offerOwner={offerId:startWebRtc.offerId,claims:identity,token};
  c={peer:pc,sessionActive:true,mediaActive:true,navigator:{onLine:true},restarting:false,
    sessionLifecycleGeneration:1,mediaCaptureGeneration:1,claims:{call_id:"fp-m-tunnel"},
    joinedDirectMediaLifetime:()=>true,startWebRtc,webrtcRetryTimer:null,webrtcNeedsPeerRebuild:false,
    ucrNativeRtpMode:true,e2eeAdapterReady:true,receiveSubscriptionFingerprint:'[{"media_kind":1}]',
    window:{__ucrMediaStageMetrics:{audioAuthenticatedFrames:20,videoAuthenticatedFrames:10}},document:{hidden:false},
    ui:{state:{},webrtcState:{},status:{},joinedPrivacyMode:"private"},
    Date:{now:()=>now},setTimeout(fn,ms){now+=ms;queueMicrotask(fn);return 1;},clearTimeout(){},
    async api(path,payload,_signal,_keepalive,bearer){
      assert.equal(path,"/v1/realtime/webrtc/restart");assert.equal(bearer,token);
      assert.equal(payload.offer_id,startWebRtc.offerId);assert.equal(payload.session_id,identity.session_id);
      if(denied)throw Object.assign(new Error("denied"),{status:403});
      if(failureStage==="signal")throw new TypeError("lost restart reply");
      const offer_id=String.fromCharCode(98+offers++).repeat(43);
      return {json:async()=>({offer_id,sdp_type:"offer",sdp:"new",ice_servers:[{}]})};
    },rtcNetworkConfiguration(_servers,mode){assert.equal(mode,"private");return {iceTransportPolicy:"relay"};},
    ucrResetIceGather(){},ucrRequireRelay(){events.push("relay");},
    async ucrPostRemoteAnswer(payload,bearer){assert.equal(bearer,token);assert.equal(payload.offer_id,startWebRtc.offerId);
      if(failureStage==="answer")throw new TypeError("lost answer reply");},
    ucrRecordDiagnostic(message){events.push(message);},
    async ucrCaptureIceStats(p){
      probes++;
      if(transientProof&&probes===2){p.connectionState="connected";p.iceConnectionState="connected";p.__ucrIceProof={at:now,pairId:"current",emitted:0};}
      else if(transientProof&&probes===4){p.connectionState="disconnected";p.iceConnectionState="disconnected";p.__ucrIceProof=null;}
    },
    async closeServerPeer(){closes++;events.push("close");return "retry";}, // exact close unresolved: same peer remains
    async retireRejectedFirstPartyMedia(){retired++;},async endUnverifiedMedia(){throw new Error("unexpected retirement");},
    teardownPeer(){throw new Error("Close not acknowledged; never tear down");}};
  const recoveryOwner=html.slice(html.indexOf("const ucrTunnelReplacementTried="),html.indexOf("// End of canonical media recovery owner."));
  vm.runInNewContext(recoveryOwner,c);
  return {c,pc,events,get closes(){return closes;},get retired(){return retired;},get offers(){return offers;}};
}
{
  const h=await tunnelRecoveryHarness();
  await h.c.recoverWebRtc();
  assert.equal(h.offers,1);assert.equal(h.closes,1,"acknowledged negotiation with no selected route must admit one exact replacement");
  assert.equal(h.c.peer,h.pc);assert.equal(h.c.restarting,false);
  await h.c.recoverWebRtc();
  assert.equal(h.offers,2);assert.equal(h.closes,1,"unresolved Close must not repeatedly replace the same peer during a tunnel");
  h.c.ucrRecoveryRouteResumed(h.pc);
  await h.c.recoverWebRtc();assert.equal(h.closes,2,"only positive current route evidence can reset the bounded recovery episode");
  for(const options of [{failureStage:"signal"},{failureStage:"answer"},{failureStage:"gather"},
    {ice:"checking"},{transientProof:true}]){
    const guarded=await tunnelRecoveryHarness(options);await guarded.c.recoverWebRtc();
    assert.equal(guarded.closes,0,JSON.stringify(options));
  }
  const revoked=await tunnelRecoveryHarness({denied:true});await revoked.c.recoverWebRtc();
  assert.equal(revoked.closes,0);assert.equal(revoked.retired,1,"authorization rejection must never become transport replacement");
  console.log("PASS: negotiated dead ICE route admits one fenced replacement, never ambiguous signal/briefly verified route/revoked grant");
}

// A Direct Call keeps the same Join and bearer across network suspension.
// Retire one peer with the actual teardown code, install its replacement, then
// deliver the old HTTP reply while ANOTHER ICE recovery owns the new peer.
const transportCode=html.slice(html.indexOf("function teardownPeer("),html.indexOf("async function closeServerPeer("))+
  recoveryState+html.slice(html.indexOf("async function restartIce("),html.indexOf("// End of canonical media recovery owner."));
async function lateTransportReply(operation,outcome){
  const events=[],requests=[];
  const startWebRtc=async()=>events.push("start");
  const install=offerId=>{
    startWebRtc.offerId=offerId;
    startWebRtc.offerOwner={offerId,claims:{session_id:"same-session"},token:"same-grant"};
    return {connectionState:"connected",close(){this.connectionState="closed";}};
  };
  const old=install("a".repeat(43));
  const deferred=()=>new Promise((resolve,reject)=>requests.push({resolve,reject}));
  const c={sessionActive:true,mediaActive:true,restarting:false,navigator:{onLine:true},Date,
    sessionLifecycleGeneration:8,mediaCaptureGeneration:4,peer:old,claims:{call_id:"fp-m-joined"},
    ui:{webrtcState:{},state:{},status:{},remoteVideo:{}},remoteStream:{},
    webrtcRetryTimer:null,webrtcNeedsPeerRebuild:false,e2eeAdapterStarted:true,
    ucrNativeRtpFrameLoop:0,ucrNativeRtpAudio:null,resetReceiveRoster(){},detachE2eeChannel(){},
    closeE2eeTransport(){},startWebRtc,joinedDirectMediaLifetime:()=>true,
    api:deferred,closeServerPeer:(keepalive,id)=>id?events.push("close-"+id[0]):deferred(),
    ucrRecordDiagnostic(){},retireRejectedFirstPartyMedia:async()=>events.push("retire"),
    scheduleWebRtcRetry:()=>events.push("retry")};
  vm.runInNewContext(transportCode,c);
  const first=operation==="restart"?c.recoverWebRtc():c.restartWebRtc(false);
  assert.equal(requests.length,1);
  c.teardownPeer();
  assert.equal(c.restarting,false,"a retired peer cannot block recovery on the next path");
  c.peer=install("b".repeat(43));
  const second=c.restartIce(),owner=c.restarting;
  assert.equal(requests.length,2);
  if(typeof outcome==="number")requests[0].reject(Object.assign(new Error("late"),{status:outcome}));
  else if(operation==="restart")requests[0].resolve({json:async()=>({offer_id:"c".repeat(43)})});
  else requests[0].resolve(outcome);
  await first;
  assert.equal(c.restarting,owner,"a stale finally must not release another recovery");
  assert.equal(c.peer.connectionState,"connected");
  assert.equal(startWebRtc.offerId,"b".repeat(43));
  assert.deepEqual(events,outcome==="rotated"?["close-c"]:[],
    "a stale response cannot retire, tear down, start or retry a replacement");
  requests[1].reject(new Error("test complete"));
  await assert.rejects(second,/test complete/);
  assert.equal(c.restarting,false);
}
for(const outcome of [403,503,"rotated"])await lateTransportReply("restart",outcome);
for(const outcome of ["authorization_denied","retry",undefined])await lateTransportReply("close",outcome);
console.log("PASS: late ICE/close results cannot retire a re-admitted peer or unlock its recovery");

// Losing the restart response leaves the server with a *new* offer which the
// old scoped close cannot retire. Exercise the real chain through /start.
async function lostOffer({direct=true,codes=[409,409,409,409],newJoinAt=-1,code="webrtc_start_rejected"}={}){
  const calls=[],admissions=[],delays=[];
  const grant="joined",old="a".repeat(43),rotated="b".repeat(43),identity={session_id:"same-session"};
  let providerOffer=old,providerStarts=0;
  const c={sessionActive:true,mediaActive:true,navigator:{onLine:true},restarting:false,
    sessionLifecycleGeneration:8,mediaCaptureGeneration:4,token:grant,body:()=>identity,
    claims:{call_id:direct?"fp-m-joined":"room",expires:Date.now()+60_000},
    ui:{privacyMode:{value:"private"},webrtcState:{},state:{},status:{},remoteVideo:{}},
    peer:{connectionState:"disconnected",close(){}},remoteStream:{},
    webrtcRetryTimer:null,webrtcNeedsPeerRebuild:false,e2eeAdapterStarted:true,
    WEBRTC_RETRY_DELAYS_MS:[250,500,1000,2000],webrtcRecoveryAttempt:0,
    ucrNativeRtpFrameLoop:0,ucrNativeRtpAudio:null,resetReceiveRoster(){},detachE2eeChannel(){},
    requireCanonicalMediaHostReady(){},ucrSetMediaActivationStage(){},ucrRecordDiagnostic(){},
    ucrObserveSelectedIceRoute(){return true;},ucrCaptureIceStats(){},
    setTimeout(_fn,ms){delays.push(ms);return delays.length;},clearTimeout(){},
    endUnverifiedMedia:async(generation,_message,auto)=>{admissions.push([generation,auto]);},
    async api(path,payload,_signal,_keepalive,bearer){
      assert.equal(bearer,grant);
      const step=path.split("/").pop();
      calls.push(step);
      if(step==="restart"){
        assert.equal(payload.offer_id,providerOffer);
        providerOffer=rotated; // Server commits a new offer before the HTTP response is lost.
        throw new TypeError("response lost");
      }
      if(step==="close"){
        assert.equal(payload.offer_id,old,"no wildcard close");
        if(payload.offer_id===providerOffer)providerOffer=null;
        return {}; // Scoped close ACK also covers an already-retired offer.
      }
      assert.equal(step,"start");
      if(!providerOffer)providerStarts++;
      throw Object.assign(new Error("conflict"),{status:codes.shift(),code});
    }};
  vm.runInNewContext(lifetime+html.slice(html.indexOf("function ucrCreateRtpObservation("),html.indexOf("// End of canonical RTP observation owner."))+html.slice(html.indexOf("// Canonical visual owner:"),html.indexOf("// End of canonical media visual owner."))+html.slice(html.indexOf("const ucrDeviceSwitch="),html.indexOf("function ucrLocalTrackFor("))+html.slice(html.indexOf("// Canonical audio owner:"),html.indexOf("// End of canonical media audio owner."))+html.slice(html.indexOf("function teardownPeer("),
    html.indexOf("// One controller per peer."))+html.slice(html.indexOf("const ucrTunnelReplacementTried="),
    html.indexOf("// End of canonical media recovery owner.")),c);
  c.startWebRtc.offerId=old;
  c.startWebRtc.offerOwner={offerId:old,claims:identity,token:grant};
  for(let i=0;codes.length;i++){
    if(i===newJoinAt)c.sessionLifecycleGeneration++;
    const remaining=codes.length;
    await c.recoverWebRtc();
    assert.equal(codes.length,remaining-1);
    assert.equal(c.restarting,false);
  }
  assert.deepEqual(calls.slice(0,3),["restart","close","start"]);
  assert.ok(calls.slice(3).every(step=>step==="start"));
  assert.equal(providerOffer,rotated,"the stale close must not retire the restarted offer");
  assert.equal(providerStarts,0,"an occupied provider never starts a duplicate peer");
  return {admissions,delays};
}
assert.deepEqual(await lostOffer(),{admissions:[[8,true]],delays:[250,500,1000]});
for(const options of [{direct:false},{newJoinAt:2},{code:"webrtc_remote_rejected"},{codes:[409,409,503,409,409]}]){
  assert.deepEqual((await lostOffer(options)).admissions,[],"only consecutive start conflicts on one Direct Join qualify");
}
console.log("PASS: lost offer response gets bounded recovery without an unscoped close or signed Join replay");
const activationStart=html.indexOf("async function activateAdmittedMedia(){");
const activationEnd=html.indexOf("async function applyAdmissionState(state){",activationStart);
assert.ok(activationStart>=0&&activationEnd>activationStart);
const activation=html.slice(activationStart,activationEnd);
assert.match(activation,/claims\?\.call_id\?\.startsWith\("fp-m-"\)&&\[401,403\]\.includes\(e\?\.status\)/);
assert.match(activation,/await retireRejectedFirstPartyMedia\(generation\)/);
assert.match(html,/localMediaPolicy:\{[\s\S]*?acceptedCallMedia:[\s\S]*?microphoneAllowed:policyAllows\("audio"\),[\s\S]*?cameraAllowed:policyAllows\("camera"\),/);
console.log("PASS: terminal first-party media 401/403 retires grant, while transient transport retry and canonical video consent stay guarded");

// Regression: a refused media grant must NOT terminate the live parent Call.
// Explicit user Hangup is the only path that can stop that Direct Call here.
const rejectedStart=html.indexOf("async function retireRejectedFirstPartyMedia(generation){");
const rejectedEnd=html.indexOf("async function hangupFirstPartyDirectCall(callId){",rejectedStart);
assert.ok(rejectedStart>=0&&rejectedEnd>rejectedStart);
const rejected=html.slice(rejectedStart,rejectedEnd);
assert.match(rejected,/await leave\(\{retireGrant:false\}\)/);
assert.doesNotMatch(rejected,/hangupFirstPartyDirectCall\(/);
let stopCount=0,hangupCount=0,recoveryCount=0;
const rejectedContext={
 sessionActive:true,sessionLifecycleGeneration:12,signedGrantRetired:false,
 leave:async({retireGrant})=>{
   assert.equal(retireGrant,false,"media rejection must preserve parent Call");
   rejectedContext.sessionActive=false;
   rejectedContext.sessionLifecycleGeneration++;
   stopCount++;
 },
 ucrShowFreshFirstPartyAdmission:()=>{recoveryCount++},
 hangupFirstPartyDirectCall:()=>{hangupCount++},
};
vm.runInNewContext(rejected+"\nthis.retire=retireRejectedFirstPartyMedia;",rejectedContext);
await rejectedContext.retire(12);
assert.equal(stopCount,1);
assert.equal(hangupCount,0);
assert.equal(recoveryCount,1);
assert.equal(rejectedContext.signedGrantRetired,true);
await rejectedContext.retire(12);
assert.equal(stopCount,1,"old generation cannot end a new Call");
console.log("PASS: rejected WebRTC media retires one-time grant without hanging up parent Call");

// Production latency diagnosis: the per-device export must expose timestamped
// MLS completion, ICE connection and E2EE activation. No key or SDP is logged.
assert.match(html,/ucrRecordDiagnostic\("MLS admission ready","lifecycle"\)/);
assert.match(html,/ucrRecordDiagnostic\("WebRTC ICE connected","webrtc"\)/);
assert.equal((html.match(/ucrRecordDiagnostic\("Endpoint E2EE transport active","lifecycle"\)/g)||[]).length,2,
  "initial E2EE activation and authorized reconnection both emit timing marks");
console.log("PASS: safe timestamped MLS/ICE/E2EE milestones support call-start latency diagnosis");

// Distinguish slow server offer/permission/candidate exchange from ICE itself.
// A server health 200 and "WebRTC ICE connected" alone cannot locate 10+ s.
for(const event of [
  "WebRTC server offer received",
  "Local capture ready for WebRTC",
  "WebRTC remote SDP accepted"
])assert.ok(html.includes('ucrRecordDiagnostic("'+event+'","webrtc")'),
  "missing per-stage WebRTC timing marker: "+event);
console.log("PASS: timestamped offer/capture/SDP milestones locate ICE startup delay");


// First-pixel latency: once permitted capture has returned, UI device
// enumeration must not block the server offer/SDP. After E2EE opens, a
// bounded receive-side liveness recovery retries only canonical authorized
// subscriptions. First paint is not proof that later video cannot stall.
const localCaptureStart=html.indexOf("async function captureLocalMedia(force){");
const localCaptureEnd=html.indexOf("async function ensureLocalTrack(kind){",localCaptureStart);
assert.ok(localCaptureStart>=0&&localCaptureEnd>localCaptureStart);
const localCapture=html.slice(localCaptureStart,localCaptureEnd);
// r7: the not-awaited enumeration may chain the system-default check.
assert.match(localCapture,/void refreshDevices\(\)(?:\.then\([^;\n]*\))?\.catch\(\(\)=>\{\}\)/);
assert.doesNotMatch(localCapture,/await refreshDevices\(\)/,
  "enumerating device labels must not delay the first WebRTC SDP");
const firstFrameRecoveryStart=html.indexOf("function startInitialVideoRecovery(){");
const firstFrameRecoveryEnd=html.indexOf("async function syncReceiveSubscriptions(",firstFrameRecoveryStart);
assert.ok(firstFrameRecoveryStart>=0&&firstFrameRecoveryEnd>firstFrameRecoveryStart);
const firstFrameRecovery=html.slice(firstFrameRecoveryStart,firstFrameRecoveryEnd);
assert.match(firstFrameRecovery,/const activatedAt=Date\.now\(\)/);
assert.match(firstFrameRecovery,/const freshSince=Math\.max\(activatedAt,lastRenderedAt\)/,
  "reconnected call needs a freshly rendered frame, not historic firstRenderedAt");
assert.match(firstFrameRecovery,/if\(document\.hidden\)return;/,
  "hidden video must not be marked stalled when the browser suppresses rendering");
assert.match(firstFrameRecovery,/const cooldown=initial\?1000:8000/,
  "continuous video recovery must bound authenticated subscription polling");
assert.match(firstFrameRecovery,/syncReceiveSubscriptions\(null,true\)/,
  "a verified stall must explicitly request a canonical subscription refresh");
assert.match(firstFrameRecovery,/firstPartyAcceptedMediaKind!=="video"/,
  "explicit audio-only Direct Call must not poll video");
assert.doesNotMatch(firstFrameRecovery,/!policyAllows\("camera"\)/,
  "receive-only spectators must recover video without publisher camera permission");
assert.doesNotMatch(firstFrameRecovery,/\/v1\/realtime\/media\/publish|\.seal_wire\(/);
const firstPaintCallback=html.slice(html.indexOf("window.ucrFirstAuthenticatedVideoRendered=()=>{"),
  html.indexOf("function ucrIceServerKinds(",html.indexOf("window.ucrFirstAuthenticatedVideoRendered=()=>{")));
assert.doesNotMatch(firstPaintCallback,/stopInitialVideoRecovery\(/,
  "first rendered frame must not stop later stall recovery");
const firstFrameActivations=(html.match(/startInitialVideoRecovery\(\);/g)||[]).length;
assert.equal(firstFrameActivations,2,
  "initial and reconnected E2EE must each recover first-video subscriptions");
console.log("PASS: capture does not wait for enumeration; bounded authorized video recovery survives first render");


// Exercise the actual canonical receive-roster handler: one new admitted peer
// may ask the *local* encoder for a fresh reference frame; ordinary polling
// of an unchanged roster must not create a keyframe storm.
const rosterStart=html.indexOf("async function syncReceiveSubscriptions(");
const rosterEnd=html.indexOf("function updateReceiveActiveSpeaker(",rosterStart);
assert.ok(rosterStart>=0&&rosterEnd>rosterStart,"canonical roster handler missing");
const rosterCode=html.slice(rosterStart,rosterEnd);
let refreshes=0,subscriptions=0,rosterFetches=0,forcedSubscriptions=0;
const mediaSession={};
const channel={readyState:"open"};
const rosterCtx={
  sessionActive:true,mediaActive:true,e2eeAdapterReady:true,receiveRosterInFlight:false,
  receiveRosterGeneration:7,claims:mediaSession,e2eeChannel:channel,
  receiveSubscriptionFingerprint:"cached-selection",
  receiveRosterSources:[],receiveSpeakerId:null,
  body:()=>({}),api:async()=>{rosterFetches++;return {json:async()=>({ok:true,sources:[
    {source_id:"authenticated-peer",source_kind:1},
  ]})};},
  validReceiveRoster:result=>result.sources,
  applyReceiveSubscriptions:async(_sources,_speaker,_generation,_session,_channel,force)=>{subscriptions++;if(force)forcedSubscriptions++;},
  e2eeAdapter:()=>({requestPublishedVideoKeyframes:()=>{refreshes++}}),
};
vm.runInNewContext(rosterCode+"\nthis.sync=syncReceiveSubscriptions;",rosterCtx);
await rosterCtx.sync();
assert.equal(refreshes,1,"first admitted peer must request a local encoder keyframe");
assert.equal(subscriptions,1);
await rosterCtx.sync();
assert.equal(refreshes,1,"identical roster must not regenerate reference frames");
assert.equal(subscriptions,2);
assert.equal(rosterFetches,2);
rosterCtx.receiveSubscriptionFingerprint="cached-selection";
await rosterCtx.sync(null,true);
assert.equal(forcedSubscriptions,1,"stalled video must request one forced refresh");
assert.equal(rosterCtx.receiveSubscriptionFingerprint,"cached-selection",
  "the last acknowledged subscription remains visible until the replacement ACK");
assert.equal(subscriptions,3,
  "stalled video must reapply subscriptions even when roster did not change");
await rosterCtx.sync(Promise.resolve({ok:true,sources:[
  {source_id:"authenticated-peer",source_kind:1},
]}));
assert.equal(rosterFetches,3,
  "a valid early canonical roster must avoid an extra critical-path HTTP request");
await rosterCtx.sync(Promise.resolve(null));
assert.equal(rosterFetches,4,
  "failed early prefetch must re-read canonical authorization before subscribing");
rosterCtx.e2eeChannel={readyState:"closed"};
await rosterCtx.sync();
assert.equal(refreshes,1,"retired channel cannot request new frames");
console.log("PASS: only a newly admitted canonical peer requests one local encoder keyframe; stale channels and repeated polls do not");


/* The real call showed an active "Enable sound" button while the audio
 * playback context was already running. Preserve fast non-blocking media
 * startup, but accurately reflect the actual context state in both locales. */
const soundStart=html.indexOf("function resumeRoomAudio(audioContext){");
const soundEnd=html.indexOf("function holdRoomPresence(){",soundStart);
assert.ok(soundStart>=0&&soundEnd>soundStart,"canonical audio unlock owner is missing");
const soundButton={disabled:false,textContent:"Enable sound"};
const soundContext={state:"running",resume(){throw Error("running audio must not be resumed");},
  addEventListener(){}};
const soundWindow={ucrLocalRoomAudioContext:soundContext,
  addEventListener(){},removeEventListener(){}};
const soundCtx={
  ui:{soundUnlock:soundButton,status:{textContent:""}},window:soundWindow,
  tr:key=>({enableSound:"Включить звук",soundEnabled:"Звук включён"})[key]||key,
  sessionActive:true,setTimeout(){return 1;},
};
vm.runInNewContext(html.slice(soundStart,soundEnd)+
  "\nthis.activateSound=resumeRoomAudio;",soundCtx);
soundCtx.activateSound(soundContext);
assert.equal(soundButton.disabled,true,"running playback must not prompt for sound");
assert.equal(soundButton.textContent,"Звук включён");
let resolveResume;
const suspended={state:"suspended",resume(){return new Promise(resolve=>{resolveResume=resolve;});},
  addEventListener(){}};
soundWindow.ucrLocalRoomAudioContext=suspended;
soundCtx.activateSound(suspended);
assert.equal(soundButton.disabled,false,"suspended playback must offer user gesture");
assert.equal(soundButton.textContent,"Включить звук");
suspended.state="running";
resolveResume();
await Promise.resolve();
assert.equal(soundButton.disabled,true,"successful asynchronous resume updates the button");
assert.equal(soundButton.textContent,"Звук включён");
console.log("PASS: sound control reflects real running/suspended AudioContext without awaiting playback for video");

// The observed /webrtc/close 401 is not proof that the server peer closed.
// Do not present revoked media as cleaned up or reuse the old offer fence.
const closeStart=html.indexOf("async function closeServerPeer(");
const closeEnd=html.indexOf("function rtcNetworkConfiguration(",closeStart);
assert.ok(closeStart>=0&&closeEnd>closeStart);
const oldOwner={offerId:"old-offer",claims:{session:"previous"},token:"old-grant"};
const closeEvents=[];
let closeCalls=0;
const closeCtx={
 sessionActive:true,startWebRtc:function(){},String,
 api:async()=>{closeCalls++;const err=new Error("WEBRTC_CONNECTION_FAILURE");err.status=401;throw err;},
 ucrRecordDiagnostic:message=>closeEvents.push(message),
 ucrDiagnosticReason:message=>message,
};
closeCtx.startWebRtc.offerId=oldOwner.offerId;
closeCtx.startWebRtc.offerOwner=oldOwner;
vm.runInNewContext(html.slice(closeStart,closeEnd)+"\nthis.close=closeServerPeer;",closeCtx);
await closeCtx.close();
assert.equal(closeCalls,1);
assert.equal(closeCtx.startWebRtc.offerId,null,"revoked offer cannot be reused");
assert.ok(closeEvents.some(msg=>msg.includes("canonical provider cleanup required")));
assert.ok(!closeEvents.some(msg=>msg.includes("already retired")));
console.log("PASS: HTTP 401 close fences stale local offer without claiming server cleanup");

// Losing the HTTP acknowledgment cannot invalidate an exact Close retry.
// The provider mutates state at most once; a newer recording of the local
// offer must not be cleared by a late acknowledgment to that retry.
{
  const owner={offerId:"a".repeat(43),claims:{session_id:"original"},token:"original-grant"};
  const newer={offerId:"b".repeat(43),claims:{session_id:"replacement"},token:"replacement-grant"};
  let active=owner.offerId,providerCloses=0,finishRetry;
  const requests=[];
  const ctx={sessionActive:true,startWebRtc:{offerId:owner.offerId,offerOwner:owner},
    ucrRecordDiagnostic(){},ucrDiagnosticReason:()=> "transport_error",
    async api(path,payload,_signal,keepalive,token){
      assert.equal(path,"/v1/realtime/webrtc/close");
      requests.push({payload,keepalive,token});
      if(active===payload.offer_id){providerCloses++;active=null;}
      if(requests.length===1)throw new TypeError("response lost after Close");
      await new Promise(resolve=>{finishRetry=resolve;});
      return {};
    }};
  vm.runInNewContext(html.slice(closeStart,closeEnd)+"\nthis.close=closeServerPeer;",ctx);
  assert.equal(await ctx.close(),"retry");
  assert.equal(providerCloses,1);
  assert.equal(ctx.startWebRtc.offerId,owner.offerId,"keep original retry coordinates until acknowledged");
  const pending=ctx.close();
  assert.deepEqual(requests[0],requests[1],"the second close repeats the exact authenticated operation");
  ctx.startWebRtc.offerId=newer.offerId;ctx.startWebRtc.offerOwner=newer;active=newer.offerId;
  finishRetry();
  assert.equal(await pending,undefined);
  assert.equal(providerCloses,1);
  assert.equal(active,newer.offerId);
  assert.equal(ctx.startWebRtc.offerOwner,newer,"late Close only retires the exact original offer");
}
console.log("PASS: lost Close response retries the original offer without clearing its replacement");

// Exercise the existing liveness owner against a stalled, subscribed video.
{
  let now=10000,tick,requests=0,retries=0;
  const channel={readyState:"open"};
  const ctx={Date:{now:()=>now},sessionActive:true,mediaActive:true,e2eeAdapterReady:true,
    claims:{call_id:"fp-m-test"},firstPartyAcceptedMediaKind:"video",sessionLifecycleGeneration:1,
    e2eeChannel:channel,document:{hidden:false},receiveSubscriptionFingerprint:JSON.stringify([{media_kind:2}]),
    window:{__ucrVideoCounters:{lastRenderedAt:10000},ucrRequestRemoteVideoKeyframe:()=>requests++},
    setInterval:fn=>{tick=fn;return 1;},clearInterval(){},
    syncReceiveSubscriptions:async()=>{retries++;}};
  vm.runInNewContext("let initialVideoRecoveryTimer=null;"+html.slice(html.indexOf("function stopInitialVideoRecovery(){"),firstFrameRecoveryEnd)+"\nthis.start=startInitialVideoRecovery;",ctx);
  ctx.start();now=10350;tick();assert.equal(requests,0);
  now=10700;tick();assert.equal(requests,1);
  now=11050;tick();assert.equal(requests,1);
  now=11750;tick();assert.equal(requests,2);
  ctx.document.hidden=true;now=14000;tick();assert.equal(requests,2);
  ctx.document.hidden=false;ctx.receiveSubscriptionFingerprint=JSON.stringify([{media_kind:1}]);tick();assert.equal(requests,2);
  ctx.receiveSubscriptionFingerprint=JSON.stringify([{media_kind:2}]);
  ctx.sessionLifecycleGeneration++;now=15000;tick();assert.equal(requests,2);
}


// Execute the production renewal owner with a committed-but-lost response.
// The second request must carry identical credentials, revision and generation;
// no new Join, teardown or MLS setup is available in this harness.
{
 const start=html.indexOf("async function renewLiveDirectGrant(");
 const end=html.indexOf("async function renewLocalRoomGrant(",start);
 assert.ok(start>=0&&end>start);
 const source=html.slice(start,end);
 async function exercise(mode){
  const now=Date.now();
  const claims={tenant_id:"t",namespace_id:null,call_id:"fp-m-call",
   participant_kind:1,participant_id:"p",device_id:"d",session_id:"s",
   issued:now-180000,not_before:now-180000,expires:now+120000};
  const next={...claims,issued:now,not_before:now,expires:now+300000};
  const owner=Object.freeze({offerId:"offer",claims:{session_id:"s"},token:"old"});
  const requests=[],events=[];
  const ctx={claims,token:"old",activeSessionSequence:7,sessionActive:true,
   sessionLifecycleGeneration:3,restarting:false,e2eeAdapterReady:true,
   startWebRtc:{offerId:"offer",offerOwner:owner},
   window:{ucrCanonicalDeviceAuthority:{getDirectCall:async()=>({state:"active",revision:9})},
    ucrFirstPartyAuthenticatedBinding:{deviceId:"d"}},
   Date,URLSearchParams,AbortController,setTimeout,clearTimeout,
   ui:{expires:{textContent:""}},readGrant:()=>next,
   ucrRecordDiagnostic:m=>events.push(m),
   fetch:async(path,options)=>{
    requests.push(options.body);
    assert.equal(path,"/v1/first-party/call/renew-accepted");
    if(mode==="denied")return {ok:false,status:403};
    if(requests.length===1){
     if(mode==="stale")ctx.sessionLifecycleGeneration++;
     throw Error("lost response");
    }
    return {ok:true,status:200,json:async()=>({callId:"parent",sessionId:"s",
     sessionSequence:7,joinFragment:"#ucr_join=new"})};
   }};
  vm.runInNewContext(source+"\nthis.renew=renewLiveDirectGrant;",ctx);
  if(mode==="denied")await assert.rejects(ctx.renew("parent",3));
  else await ctx.renew("parent",3);
  assert.equal(ctx.claims,claims,"existing claims identity must survive");
  assert.equal(ctx.startWebRtc.offerId,"offer");
  if(mode==="lost"){
   assert.equal(requests.length,2);
   assert.equal(requests[0],requests[1]);
   assert.equal(ctx.token,"new");
   assert.equal(ctx.startWebRtc.offerOwner.token,"new");
   assert.equal(claims.expires,next.expires);
  }else{
   assert.equal(requests.length,1);
   assert.equal(ctx.token,"old");
   assert.equal(ctx.startWebRtc.offerOwner,owner);
  }
 }
 await exercise("lost");
 await exercise("denied");
 await exercise("stale");
}
console.log("PASS: live renewal retries lost response, rejects denial and fences stale lifecycle");

// Production regression: remote Hangup must acknowledge only a verified
// terminal parent, using Device authority instead of a revoked media bearer.
const stopStart=html.indexOf("async function hangupFirstPartyDirectCall(callId){");
const stopEnd=html.indexOf("async function leave(){",stopStart);
assert.ok(stopStart>=0&&stopEnd>stopStart);
async function exerciseCanonicalStop(state,terminalOnly,fail=false,wrongDevice=false){
 const signals=[];
 const ctx={claims:{tenant_id:"t",namespace_id:null,participant_id:"p",device_id:"d"},
  firstPartyCanonicalHttpHost:{
   resumeAuthenticatedDevice:async()=>({tenantId:"t",namespaceId:null,participantId:"p",deviceId:wrongDevice?"other":"d"}),
   getDirectCall:async(_user,callId)=>({callId,state,revision:7}),
   signalDirectCall:async(_user,input)=>{
    signals.push(input);
    if(fail)throw new Error("HTTP 503");
    return {callId:input.callId,state:"terminated",revision:state==="terminated"?7:8};
   }
  },window:{}};
 vm.runInNewContext(html.slice(stopStart,stopEnd)+"\nthis.confirm=confirmFirstPartyDirectCallStop;",ctx);
 const callId="fp-v-12345678-1234-1234-1234-123456789abc";
 const result=await ctx.confirm(callId,terminalOnly).catch(()=>"rejected");
 return {result,signals};
}
assert.equal((await exerciseCanonicalStop("active",true)).result,"not-terminal");
assert.equal((await exerciseCanonicalStop("active",true)).signals.length,0);
assert.equal((await exerciseCanonicalStop("terminated",true)).result,"terminal-confirmed");
assert.equal((await exerciseCanonicalStop("terminated",true,true)).result,"terminal-pending");
assert.equal((await exerciseCanonicalStop("terminated",true,false,true)).signals.length,0);
assert.equal((await exerciseCanonicalStop("active",false)).result,"terminal-confirmed");
console.log("PASS: terminal-only Device reconciliation never hangs up an active Call");


// Execute actual recovery owners, including a second outage while Close is
// pending, not merely a source-code match. No live media is claimed here.
{
  const events=[];
  let resolveClose;
  const c={sessionActive:true,mediaActive:true,claims:{call_id:"fp-m-call"},
    sessionLifecycleGeneration:5,heartbeatRequestGeneration:10,
    heartbeatWatchdog:null,heartbeatInFlight:true,webrtcRetryTimer:null,
    ucrHeartbeatController:null,ucrHeartbeatDeadlineAt:0,ucrActiveHeartbeatProbe:null,
    streamRetryTimer:null,streamAbort:null,navigator:{onLine:false},
    clearTimeout(){},stopBackgroundCallPolls(){},stopActiveSpeakerMonitoring(){},
    stopAdaptiveMediaMonitoring(){},screenStream:null,ucrArchiveDiagnostics(){},teardownPeer(options){assert.equal(options.keepAdapter,true,"network suspension must retain sequence owner");events.push("teardown");},
    stopLocalCapture(){events.push("stop");},refreshLocalMediaControls(){},
    ucrRememberRecoveryDevices(){events.push("remember");},ucrRecordDiagnostic(){},
    ui:{state:{},webrtcState:{},status:{}},
    closeServerPeer:()=>new Promise(resolve=>{resolveClose=resolve;}),
    applyAdmissionState:async state=>events.push(state),
    endUnverifiedMedia:async()=>events.push("retire")};
  vm.runInNewContext(lifetime+"\nthis.suspend=suspendDirectNetworkMedia;this.resume=recoverSuspendedDirectMedia;",c);
  assert.equal(c.suspend(5),true);
  assert.equal(c.mediaActive,false);
  assert.deepEqual(events,["remember","stop","teardown"]);
  c.navigator.onLine=true;
  const pending=c.resume(5,{admission_state:"admitted"},c.heartbeatRequestGeneration);
  c.navigator.onLine=false;
  c.suspend(5);
  c.navigator.onLine=true;
  resolveClose();
  await pending;
  assert.deepEqual(events,["remember","stop","teardown"],"late Close cannot reopen capture after second outage");
  c.closeServerPeer=async()=>"retry";
  await c.resume(5,{admission_state:"admitted"},c.heartbeatRequestGeneration);
  assert.equal(events.includes("admitted"),false,"unconfirmed close cannot open competing transport");
  c.closeServerPeer=async()=>undefined;
  await c.resume(5,{admission_state:"admitted"},c.heartbeatRequestGeneration);
  assert.equal(events.at(-1),"admitted");
  c.mediaActive=true;
  c.suspend(5);
  c.closeServerPeer=async()=>"authorization_denied";
  await c.resume(5,{admission_state:"admitted"},c.heartbeatRequestGeneration);
  assert.equal(events.at(-1),"retire");
}
// 29 Dec field: several admitted HTTPS responses started replacement offers
// on a sleeping mobile browser, with no authenticated playout in between.
// Never defer policy/authorization, only redundant device/offer restoration.
{
  let now=10000,closes=0,starts=0;const states=[];
  const c={sessionActive:true,mediaActive:true,claims:{call_id:"fp-m-call"},
    sessionLifecycleGeneration:5,heartbeatRequestGeneration:10,Date:{now:()=>now},
    document:{hidden:true},heartbeatWatchdog:null,heartbeatInFlight:true,webrtcRetryTimer:null,
    ucrHeartbeatController:null,ucrHeartbeatDeadlineAt:0,ucrActiveHeartbeatProbe:null,
    streamRetryTimer:null,streamAbort:null,navigator:{onLine:true},
    clearTimeout(){},stopBackgroundCallPolls(){},stopActiveSpeakerMonitoring(){},stopAdaptiveMediaMonitoring(){},
    screenStream:null,ucrArchiveDiagnostics(){},teardownPeer(){},stopLocalCapture(){},refreshLocalMediaControls(){},
    ucrRecordDiagnostic(){},ui:{state:{},webrtcState:{},status:{}},
    closeServerPeer:async()=>{closes++;},applyAdmissionState:async state=>{states.push(state);if(state==="admitted"){starts++;c.mediaActive=true;}},endUnverifiedMedia(){}};
  vm.runInNewContext(lifetime+"\nthis.suspend=suspendDirectNetworkMedia;this.resume=recoverSuspendedDirectMedia;",c);
  const admit=()=>c.resume(5,{admission_state:"admitted"},c.heartbeatRequestGeneration);
  c.suspend(5);await admit();assert.equal(starts,1);
  now+=19000;c.suspend(5);await admit();
  assert.equal(starts,1,"new admitted heartbeat cannot start a second unproved hidden offer immediately");assert.equal(closes,1);
  now+=3999;await admit();assert.equal(starts,1);
  now++;await admit();assert.equal(starts,2);
  now+=1000;c.suspend(5);await admit();assert.equal(starts,2);
  // Policy withdrawal remains immediate while local restoration is deferred.
  await c.resume(5,{admission_state:"closed"},c.heartbeatRequestGeneration);assert.equal(states.at(-1),"closed");
  c.mediaActive=true;c.suspend(5);c.document.hidden=false;await admit();assert.equal(starts,3,"foreground recovery does not inherit hidden backoff");
  // Proven replacement RTP ends the unproved-attempt episode, even if a
  // later ordinary outage occurs while the tab is hidden again.
  c.peer={__ucrNativeHealth:{audio:{playout:{lastPlayoutAt:now}}}};
  c.document.hidden=true;c.suspend(5);await admit();assert.equal(starts,4);
}
{
  const values=new Map();
  const audio={enabled:false,getSettings:()=>({deviceId:"selected-mic"})};
  const video={enabled:true,getSettings:()=>({deviceId:"selected-camera"})};
  const c={claims:{tenant_id:"t",namespace_id:null,participant_id:"p",device_id:"d",call_id:"fp-m-call"},
    sessionStorage:{getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v)},
    localStream:{getAudioTracks:()=>[audio],getVideoTracks:()=>[video]},
    ui:{mic:{value:"default"},camera:{value:"default"}}};
  values.set("ucrFirstPartyDirectCall","parent");
  const from=html.indexOf("function ucrRecoveryDeviceKey(){");
  const to=html.indexOf("async function capturePermittedMedia(",from);
  assert.ok(from>=0&&to>from);
  vm.runInNewContext(html.slice(from,to)+"\nthis.save=ucrRememberRecoveryDevices;this.read=ucrReadRecoveryDevices;",c);
  c.save();
  assert.equal(c.read().mic,false);
  assert.equal(c.read().video,true);
  // r6: the device a capture landed on is not a choice; "" = system default.
  assert.equal(c.read().audioId,"","implicit microphone is not pinned across a reload");
  assert.equal(c.read().videoId,"selected-camera");
  c.ucrMicExplicitId="selected-mic";c.save();
  assert.equal(c.read().audioId,"selected-mic","an explicit choice survives a reload");
  c.localStream=null;c.save();
  assert.equal(c.read().mic,false,"suspension cannot erase prior mute");
  c.claims={...c.claims,device_id:"another"};
  assert.equal(c.read(),null,"another Device cannot inherit this call's capture preference");
}
{
  const callId="fp-v-12345678-1234-1234-1234-123456789abc";
  const binding={tenantId:"t",namespaceId:null,participantId:"p",deviceId:"d"};
  const scope=JSON.stringify(["t",null,"p","d"]);
  const values=new Map([["ucrFirstPartyDirectCall",callId],
    ["ucr.first-party.active-call.v1",JSON.stringify({scope,callId})]]);
  let online,scheduled,navigations=0;
  const c={document:dom,ui:{join:{},state:{},status:{replaceChildren(){}}},
    sessionLifecycleGeneration:7,sessionActive:false,navigator:{onLine:false},
    sessionStorage:{getItem:k=>values.get(k)??null,setItem:(k,v)=>values.set(k,v),removeItem:k=>values.delete(k)},
    window:{ucrFirstPartyAuthenticatedBinding:binding,addEventListener:(type,fn)=>{online=fn;},removeEventListener(){}},
    setTimeout:fn=>{scheduled=fn;},location:{replace:path=>{assert.equal(path,"/start");navigations++;}}};
  vm.runInNewContext(action+"\nthis.resume=ucrShowFreshFirstPartyAdmission;",c);
  c.resume(true);scheduled();assert.equal(navigations,0);
  c.navigator.onLine=true;online();scheduled();assert.equal(navigations,1,"only one automatic canonical navigation");
  c.resume(true);
  values.set("ucr.first-party.active-call.v1",JSON.stringify({scope,callId,stopRequested:true}));
  scheduled();assert.equal(navigations,1,"explicit stop blocks delayed automatic re-admission");
}
console.log("PASS: repeated outage, exact heartbeat fence, device preferences and canonical automatic admission (mock browser)");

/* Actual native health owner: established path stalls even with healthy ICE,
 * downgrade sender budget, then fence all work on replacement. */
{
 let now=100000,tick,requests=0,bytes=100,openAt=now,bwe=117000;
 const changes=[];
 const sender=kind=>({track:{kind,enabled:true,readyState:"live"},getParameters:()=>({encodings:[{}]}),setParameters:async p=>{changes.push({kind,...p.encodings[0]});}});
 const senders=[sender("audio"),sender("video")];
 const pc={connectionState:"connected",iceConnectionState:"connected",iceGatheringState:"complete",
 getSenders:()=>senders,getTransceivers:()=>[],
 getStats:async()=>new Map([["o",{type:"outbound-rtp",kind:"audio",bytesSent:bytes,packetsSent:bytes}],
 ["i",{type:"inbound-rtp",kind:"audio",bytesReceived:100,packetsReceived:10}],
 ["t",{type:"transport",selectedCandidatePairId:"p",dtlsState:"connected"}],
 ["p",{state:"succeeded",availableOutgoingBitrate:bwe,currentRoundTripTime:.18}]])};
 const c={peer:pc,mediaCaptureGeneration:1,sessionActive:true,mediaActive:true,restarting:false,
 navigator:{onLine:true},document:{hidden:false},claims:{call_id:"fp-m-test"},firstPartyAcceptedMediaKind:"video",
 receiveRosterSources:[],receiveSubscriptionFingerprint:null,setTimeout,clearTimeout,ucrIceGather:{turnHasUrls:true},ucrRecordDiagnostic(){},ucrArchiveDiagnostics(){},
 scheduleWebRtcRetry:()=>requests++,ucrLocalTrackFor:()=>null,syncReceiveSubscriptions:async()=>{},
 window:{__ucrLoopPauses:{count:0,lastMs:0},__ucrNativeRtpE2ee:{lastAuthenticatedOpenAt:openAt,lastOpenAt:openAt}},
 Date:{now:()=>now},setInterval:fn=>{tick=fn;return 1;},clearInterval(){}};
 const from=html.indexOf("function ucrStartNativeRtpHealth(pc){"),to=html.indexOf("function ucrShortHash(",from);
 // Load the real shared tier and voice accounting entry points, not a
 // test-only fallback with different allocation policy.
 const ownerHelper=html.slice(html.indexOf("// Voice packetization (audio-quality)"),html.indexOf("// End of canonical media audio owner."))+html.slice(html.indexOf("// Native RTP path quality"),html.indexOf("// Subscriber RTCP and publisher RR writes"));
  c.mediaArbiter=mediaArbiter;
 vm.runInNewContext(html.slice(html.indexOf("function ucrCreateRtpObservation("),html.indexOf("// End of canonical RTP observation owner."))+ownerHelper+html.slice(from,to)+"\nthis.start=ucrStartNativeRtpHealth;",c);
 c.start(pc);
 for(let i=0;i<9;i++){now+=1000;bytes+=100;c.window.__ucrNativeRtpE2ee.lastOpenAt=now;await tick();await Promise.resolve();}
 assert.equal(requests,1,"authenticated receive stall must recover despite connected ICE");
 assert.ok(changes.some(x=>x.kind==="audio"&&x.maxBitrate===24000));
 assert.ok(changes.some(x=>x.kind==="video"&&x.active===false));
 bwe=2000000;
 // Stepping up needs >=10 s of a sustained higher tier (r5: tier flapping).
 for(let i=0;i<12;i++){now+=1000;bytes+=100;c.window.__ucrNativeRtpE2ee.lastAuthenticatedOpenAt=now;await tick();await Promise.resolve();}
 assert.ok(changes.some(x=>x.kind==="video"&&x.active===true),"video resumes after sustained recovery");
 assert.equal(c.window.__ucrNativeRtpHealth.turn.relayObserved,false);
 c.mediaCaptureGeneration++;
 now+=20000;await tick();assert.equal(requests,1);
}
{
 const data=new Map(),storage={getItem:k=>data.get(k)||null,setItem:(k,v)=>{data.set(k,v);storage[k]=v;},removeItem:k=>{data.delete(k);delete storage[k];}};
 const c={localStorage:storage,Date,ucrDiagnosticReport:()=>({capturedAt:new Date().toISOString(),preDisconnect:{old:true},recentEvents:[]})};
 const from=html.indexOf("const UCR_HISTORY_PREFIX="),to=html.indexOf("function ucrFreezePreLeaveSnapshot()",from);
 vm.runInNewContext(html.slice(from,to)+'\nthis.bind=(id,attempt)=>{ucrHistoryIdentity=id;ucrHistoryAttempt=attempt;};this.archive=ucrArchiveDiagnostics;',c);
 const key="ucr.call-diagnostics.v1:scope:call";
 c.bind(key,"a");for(let i=0;i<15;i++)c.archive("sample",true);
 c.bind(key,"b");c.archive("reconnect",true);
 const h=JSON.parse(data.get(key));
 assert.equal(h.attempts.length,2);
 assert.equal(h.attempts[0].snapshots.length,12);
 assert.equal(h.droppedSnapshots,3);
 assert.equal(h.attempts[1].snapshots[0].report.preDisconnect,undefined);
}
console.log("PASS: native RTP health, audio budget, stale owner fence and persistent call history");

/* Retained adapter must bind fresh capture before reporting readiness.
 * Test the real retained-owner branch, including revocation during await. */
{
 const from=html.indexOf("async function activateE2eeAdapter(){");
 const to=html.indexOf("  // Integration owner must supply authenticated MLS/media/signing state;",from);
 assert.ok(from>=0&&to>from);
 const branch=html.slice(from,to)+"\n}";
 for(const native of [false,true]){
  let release,updates=0;
  const adapter={},channel={readyState:"open"};
  const c={e2eeActivationGeneration:1,sessionLifecycleGeneration:1,token:"test",
    e2eeChannel:channel,e2eeAdapterStarted:true,e2eeAdapterReady:false,
    e2eeAdapter:()=>adapter,requireCompatibleE2eeAdapter:a=>a,
    sessionActive:true,mediaActive:true,ucrNativeRtpMode:native,
    syncEndpointMediaSources:()=>{updates++;return new Promise(r=>release=r);},
    cancelMediaStartupWatchdog(){},ucrSetMediaActivationStage(){},ucrRecordDiagnostic(){},
    webrtcNeedsPeerRebuild:true,webrtcRecoveryAttempt:1,startAdaptiveMediaMonitoring(){},
    startInitialVideoRecovery(){},syncReceiveSubscriptions:async()=>{},
    ui:{remoteVideo:{classList:{add(){}}},remoteCanvas:{classList:{remove(){}}},state:{},status:{}},
    refreshScreenShareControl(){},ucrMarkConferenceMediaActive(){}};
  vm.runInNewContext(branch+"\nthis.activate=activateE2eeAdapter;",c);
  const pending=c.activate();
  if(!native){assert.equal(updates,1);assert.equal(c.e2eeAdapterReady,false);release();}
  await pending;
  assert.equal(c.e2eeAdapterReady,true);
  assert.equal(updates,native?0:1);
  if(!native){
   c.e2eeAdapterReady=false;
   const retired=c.activate();
   c.e2eeActivationGeneration++;
   release();
   await assert.rejects(retired,/changed during startup/);
   assert.equal(c.e2eeAdapterReady,false);
  }
 }
}
console.log("PASS: retained adapter rebind and stale activation fence");
