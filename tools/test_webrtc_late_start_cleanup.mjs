#!/usr/bin/env node
// Execute the actual browser functions with deferred HTTP responses. A model
// server is used only for transport timing: this is NOT a live E2EE A/B call.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {runInNewContext} from "node:vm";

const source=browserClientSource();
// This test is already wired into Windows First-Party UI Contract CI.
// Keep the single canonical WebRTC worker responsive when stale encrypted
// media frames flood its bounded queue: control must be queued independently
// and polled BEFORE media. A timed-out Close retains a quarantined peer.
const engine=readFileSync("crates/ucr-webrtc/src/lib.rs","utf8");
const e2ee=readFileSync("crates/ucr-webrtc/src/e2ee_bridge.rs","utf8");
assert.match(engine,/media_tx: Option<tokio::sync::mpsc::Sender<LiveWebRtcCommand>>/);
assert.match(engine,/pub fn send_e2ee_fanout_if_offers_match\([\s\S]*?\.try_send\(LiveWebRtcCommand::SendE2ee/);
const prioritySelector=engine.slice(engine.indexOf("async fn next_live_media_command("),engine.indexOf("async fn run_live_webrtc_worker("));
const canonicalWorker=engine.slice(engine.indexOf("async fn run_live_webrtc_worker("));
assert.match(engine,/audio_tx: Option<tokio::sync::mpsc::Sender<LiveWebRtcCommand>>/);
assert.match(prioritySelector,/biased;[\s\S]*?audio\.recv\(\)[\s\S]*?video\.recv\(\)/,
  "audio must be selected before video");
assert.match(canonicalWorker,/biased;[\s\S]*?commands\.recv\(\)[\s\S]*?next_live_media_command\(&mut audio_commands, &mut media_commands\)/,
  "control must be selected before either media queue");
assert.match(canonicalWorker,/next_live_media_command\(&mut audio_commands, &mut media_commands\)[\s\S]*?controls\.contains_key\(&session_key\(session_id\)\)[\s\S]*?reject_live_control\(command\)[\s\S]*?handle_live_webrtc_command\(command,/,
  "both media queues must share the existing control-reservation and dispatch gate");
assert.match(engine,/async fn bounded_peer_close\(/);
assert.match(engine,/session\.shutdown_pending = true;[\s\S]*?bounded_peer_close\(&session\.peer_connection\)\.await/);
assert.match(engine,/close_rx: tokio::sync::broadcast::Receiver<LiveWebRtcCloseSignal>/);
assert.match(engine,/SendE2ee \{\s*admission: Arc<MediaHandoffAdmission>,\s*session_id: SessionId,\s*offer_id: String/);
assert.match(engine,/fn handle_live_send_e2ee\([\s\S]*?if command_expired\(deadline\) \|\| !admission\.begin\(\)/);
assert.match(engine,/fn await_receipt\([\s\S]*?if self\.cancel_before_start\(\)[\s\S]*?receipt\s*\.recv\(\)/);
assert.match(engine,/fn media_offer_id\([\s\S]*?cached_media_offer\(&self\.media_offer_cache,[\s\S]*?self\.request_on_with_timeout\([\s\S]*?LiveWebRtcCommand::GetOfferId[\s\S]*?false,\s*Duration::from_millis\(LIVE_WEBRTC_MEDIA_REQUEST_TIMEOUT_MILLIS\)/,
  "media offer caching must read the original worker-owned offer fence");
assert.match(engine,/let offer_id = self\.media_offer_id\(session_id\)\?;[\s\S]*?self\.send_e2ee_envelope_if_offer_matches/,
  "encrypted send must always use the worker-verified offer fence");
assert.match(engine,/pub fn send_e2ee_envelope_if_offer_matches\([\s\S]*?self\.send_e2ee_fanout_if_offers_match\([\s\S]*?Err\(WebRtcProviderError::SessionUnavailable \| WebRtcProviderError::Conflict\)[\s\S]*?self\.invalidate_media_offer\(session_id, Some\(offer_id\)\)/,
  "stale transport offers must be evicted on send rejection");
// The registry delegates admission to the session-local lane. Verify both
// rejection predicates before acquisition, and the actual send's use of that lane.
assert.match(engine,/fn try_begin_media_send\([\s\S]*?if self\.shutdown_pending \|\| self\.offer_id != offer_id \{\s*return Err\(WebRtcProviderError::SessionUnavailable\);\s*\}[\s\S]*?\.try_lock_owned\(\)/);
assert.match(engine,/fn handle_live_send_e2ee\([\s\S]*?\.and_then\(\|session\|\s*\{\s*session\.try_begin_media_send\(&offer_id, envelope\.frame\.header\.media_kind\)\s*\}\)[\s\S]*?tokio::spawn\(async move \{[\s\S]*?\.send\(&envelope, deadline, &mut close_rx, &key, &offer_id\)/);
assert.match(engine,/session\.shutdown_pending = true;[\s\S]*?channel\.lock\(\)\.await\.drain_before_close\(deadline\)\.await/);
assert.match(engine,/fn request_close\([\s\S]*?try_send\(LiveWebRtcCommand::Close[\s\S]*?close_tx\.send/);
assert.match(e2ee,/async fn wait_for_matching_close\(/);
assert.match(e2ee,/async fn cancellable_transport_operation</);
assert.match(e2ee,/async fn wait_for_buffered_amount_zero</);
assert.match(e2ee,/drain_before_close[\s\S]*?wait_for_buffered_amount_zero[\s\S]*?unordered\.channel\.buffered_amount/);
assert.match(engine,/let drained = match session\.e2ee_channel[\s\S]*?bounded_peer_close\(&session\.peer_connection\)\.await[\s\S]*?match \(drained, closed\)/);
assert.match(e2ee,/datachannel_drain_waits_for_accepted_ciphertext_before_close_ack/);
assert.match(e2ee,/datachannel_drain_fails_closed_when_ciphertext_never_leaves_buffer/);
assert.match(e2ee,/cancellable_transport_operation\([\s\S]*?channel\.send\(/);
assert.match(e2ee,/cancellable_transport_operation\([\s\S]*?channel\.buffered_amount\(\)/);
assert.match(e2ee,/matching_close_cancels_an_inflight_datachannel_acceptance/);
assert.match(e2ee,/stale_offer_close_does_not_cancel_the_current_datachannel_attempt/);

function section(begin,end){
  const from=source.indexOf(begin),to=source.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return source.slice(from,to);
}
// Whole pinned peer asset, with the same lexical session context. Existing
// tests below can still use deliberately isolated source slices where they
// model a transport method, but actual offer/ICE cleanup runs the full owner.
const peerAssetPath=new URL("../crates/ucr-realtime-web/static/media_peer.js",import.meta.url);
const peerAsset=readFileSync(peerAssetPath,"utf8"),peerPage=readFileSync(new URL("client.html",peerAssetPath),"utf8");
const peerPin=createHash("sha256").update(peerAsset).digest("base64");
assert.ok(peerPage.includes(`src="./media_peer.js" defer integrity="sha256-${peerPin}"`));
assert.ok(peerPage.indexOf('src="./media_devices.js"')<peerPage.indexOf('src="./media_peer.js"'));
assert.ok(peerPage.indexOf('src="./media_peer.js"')<peerPage.indexOf('src="./media_recovery.js"'));
assert.doesNotMatch(readFileSync(new URL("webrtc_session.js",peerAssetPath),"utf8"),/function (?:teardownPeer|closeServerPeer|startWebRtcOnce|startWebRtc)\(/);
const peerSupport=[
  section("function ucrCreateRtpObservation(","// End of canonical RTP observation owner."),
  section("// Canonical visual owner:","// End of canonical media visual owner."),
  section("const ucrDeviceSwitch=","function ucrLocalTrackFor("),
  section("// Canonical audio owner:","// End of canonical media audio owner."),
  "let ucrNativeRtpMode=false;",
  section("function ucrOfferUsesNativeRtp(","function ucrNativeRtpEndpoint("),
  section("async function api(","function endpointStateKey(")
].join("\n");
const recoveryAsset=readFileSync(new URL("media_recovery.js",peerAssetPath),"utf8");
function loadCompletePeer(context,offerId=null,offerOwner=null){
  runInNewContext(peerSupport,context);
  runInNewContext(peerAsset,context,{filename:"media_peer.js"});
  runInNewContext(recoveryAsset,context,{filename:"media_recovery.js"});
  assert.equal(typeof context.startWebRtc,"function");
  context.startWebRtc.offerId=offerId;context.startWebRtc.offerOwner=offerOwner;
  return context.startWebRtc;
}
const functions=[
  section("function ucrCreateRtpObservation(","// End of canonical RTP observation owner."),
  section("// Canonical visual owner:","// End of canonical media visual owner."),
  section("const ucrDeviceSwitch=","function ucrLocalTrackFor("),
  section("// Canonical audio owner:","// End of canonical media audio owner."),
  "let ucrNativeRtpMode=false;",
  section("function ucrOfferUsesNativeRtp(","function ucrNativeRtpEndpoint("),
  section("async function api(","function endpointStateKey("),
  section("async function closeServerPeer(","function rtcNetworkConfiguration("),
  section("function rtcNetworkConfiguration(","// First-party accepted Direct Call may overlap"),
  section("async function retirePrefetchedWebRtcOffer(","// Serialize complete offer ownership"),
  section("async function ucrPostRemoteAnswer(","// One controller per peer."),
  section("const ucrTunnelReplacementTried=","// End of canonical media recovery owner.")
].join("\n");

async function exercise({withdraw=false,replace=false,permissionDenied=false,peerConstructorDenied=false,missingRelay=false,missingRouteOwner=false,missingRecoveryOwner=false,missingAudioOwner=false}={}){
  const oldOffer="a".repeat(43),newOffer="b".repeat(43);
  const calls=[];
  let resolveStart,localMediaRequests=0,peerConstructors=0;
  const pendingStart=new Promise(resolve=>{resolveStart=resolve;});
  const oldClaims={tenant_id:"t",namespace_id:null,call_id:"old-call",session_id:"old-session"};
  const newClaims={tenant_id:"t",namespace_id:null,call_id:"new-call",session_id:"new-session"};
  const context={
    AbortController,AbortSignal,setTimeout,clearTimeout,
    sessionActive:true,mediaActive:true,mediaCaptureGeneration:7,
    navigator:{onLine:true},claims:{expires:Date.now()+60000},
    ui:{privacyMode:{value:"secure"},joinedPrivacyMode:missingRelay?"private":"secure"},
    token:"old-grant",startWebRtc:{offerId:replace?newOffer:null},peer:null,
    ucrDiagnosticAllowedPaths:new Set(),ucrRecordDiagnostic:()=>{}, ucrSetMediaActivationStage:()=>{}, ucrCaptureIceStats:async()=>{}, ucrObserveSelectedIceRoute:()=>true,
    body:()=>context.token==="old-grant"?oldClaims:newClaims,
    requireCanonicalMediaHostReady:()=>{},
    ensureLocalMedia:async()=>{
      localMediaRequests++;
      if(permissionDenied)throw Error("media permission denied");
    },
    RTCPeerConnection:class {
      constructor(){
        peerConstructors++;
        if(peerConstructorDenied)throw Error("peer creation denied");
      }
    },
    fetch:async(path,options)=>{
      calls.push({path,auth:options.headers.Authorization,payload:JSON.parse(options.body)});
      if(path==="/v1/realtime/webrtc/start")return pendingStart;
      if(path==="/v1/realtime/webrtc/close")return {ok:true};
      throw Error("Unexpected HTTP route: "+path);
    }
  };
  const peerFunction=loadCompletePeer(context,replace?newOffer:null);
  context.runLateStart=context.startWebRtcOnce;
  if(missingRouteOwner){
    delete context.ucrObserveSelectedIceRoute;
    await assert.rejects(context.runLateStart(),/Canonical WebRTC route owner unavailable/);
    assert.deepEqual(calls,[]);assert.equal(localMediaRequests,0);assert.equal(peerConstructors,0);
    return;
  }
  if(missingRecoveryOwner){
    context.recoverWebRtc=undefined;
    await assert.rejects(context.runLateStart(),/Canonical WebRTC recovery owner unavailable/);
    assert.deepEqual(calls,[]);assert.equal(localMediaRequests,0);assert.equal(peerConstructors,0);
    return;
  }
  if(missingAudioOwner){
    context.ucrApplyVoicePtime=undefined;
    await assert.rejects(context.runLateStart(),/Canonical WebRTC audio owner unavailable/);
    assert.deepEqual(calls,[]);assert.equal(localMediaRequests,0);assert.equal(peerConstructors,0);
    const prefetched={promise:Promise.resolve({ok:true,offer:{offer_id:oldOffer}}),owner:{claims:oldClaims,token:"original-prefetch"}};
    await assert.rejects(context.runLateStart(false,prefetched),/Canonical WebRTC audio owner unavailable/);
    assert.equal(calls.length,1);assert.equal(calls[0].path,"/v1/realtime/webrtc/close");
    assert.equal(calls[0].auth,"Bearer original-prefetch");assert.deepEqual(calls[0].payload,{...oldClaims,offer_id:oldOffer});
    assert.equal(localMediaRequests,0);assert.equal(peerConstructors,0);
    return;
  }
  const started=peerFunction();
  await Promise.resolve();
  assert.equal(context.startWebRtc,peerFunction);assert.ok(peerFunction.negotiation,"serialized owner is in flight");
  assert.equal(calls.length,1);
  assert.equal(calls[0].auth,"Bearer old-grant");
  if(withdraw){context.sessionActive=false;context.mediaActive=false;}
  if(replace){
    context.token="replacement-grant";
    context.mediaCaptureGeneration=8;
  }
  resolveStart({ok:true,json:async()=>({offer_id:oldOffer,ice_servers:[]})});
  await assert.rejects(started,withdraw||replace
    ?/WebRTC start cancelled/
    :missingRelay?/requires configured TURN/:permissionDenied?/media permission denied/:/peer creation denied/);
  assert.equal(context.startWebRtc,peerFunction);assert.equal(peerFunction.negotiation,null,"failed offer releases the same serialized owner");
  const closes=calls.filter(x=>x.path==="/v1/realtime/webrtc/close");
  assert.equal(closes.length,1,"Every allocated offer must receive an offer-scoped close");
  assert.equal(closes[0].payload.offer_id,oldOffer);
  assert.equal(closes[0].payload.call_id,oldClaims.call_id);
  assert.equal(closes[0].payload.session_id,oldClaims.session_id);
  assert.equal(closes[0].auth,"Bearer old-grant","Cleanup must not borrow a replacement grant");
  assert.equal(context.startWebRtc.offerId,replace?newOffer:null,
    "Late start must not install its stale offer over a replacement");
  if(withdraw||replace||missingRelay){
    assert.equal(localMediaRequests,0,"Revoked start must not request media");
    assert.equal(peerConstructors,0,"Revoked start must not allocate a peer");
  }
}

await exercise({withdraw:true});
await exercise({replace:true});
await exercise({permissionDenied:true});
await exercise({missingRelay:true});
await exercise({missingRouteOwner:true});
await exercise({missingRecoveryOwner:true});
await exercise({missingAudioOwner:true});
await exercise({peerConstructorDenied:true});
console.log("PASS: late WebRTC start response after Leave/replace and failed media/peer setup closes exact retired offer with original grant (MOCK HTTP, NOT live media)");

// The same real browser function must clean up a server offer if any later
// SDP/ICE step fails. A new grant must never inherit the retired offer's
// remote-description or ICE messages, even when token rotation races setup.
const relayServers=[{urls:["stun:example.invalid","turns:example.invalid"],username:"short-lived",credential:"test"}];
const validCandidate="candidate:1 1 udp 123 192.0.2.1 5555 typ relay raddr 0.0.0.0 rport 0";
const hostCandidate="candidate:2 1 udp 123 10.1.2.3 5555 typ host";
const policy={};
runInNewContext(section("function rtcNetworkConfiguration(","// First-party accepted Direct Call may overlap"),policy);
assert.throws(()=>policy.rtcNetworkConfiguration([{urls:"turn:invalid"}],"private"),/requires configured TURN/);
assert.throws(()=>policy.ucrRequireRelay({getConfiguration:()=>({iceTransportPolicy:"all"})}),/relay-only/);
assert.equal(policy.ucrRelayCandidate(validCandidate),true);
for(const line of [hostCandidate,validCandidate.replace("0.0.0.0","10.0.0.1"),
  validCandidate.replace("rport 0","rport 1234"),hostCandidate+" typ relay",validCandidate+"\r\n"+hostCandidate])
  assert.equal(policy.ucrRelayCandidate(line),false);
async function exerciseNegotiation({failAt=null,replace=false,rotateToken=false,privateMode=false}={}){
  const oldOffer="c".repeat(43),newOffer="d".repeat(43);
  const oldClaims={tenant_id:"t",namespace_id:null,call_id:"call-a",session_id:"session-a"};
  const newClaims={tenant_id:"t",namespace_id:null,call_id:"call-b",session_id:"session-b"};
  const calls=[];
  let createdPeer=null,closed=0,teardowns=0;
  const context={
    AbortController,AbortSignal,setTimeout,clearTimeout,
    sessionActive:true,mediaActive:true,mediaCaptureGeneration:7,
    navigator:{onLine:true},claims:{expires:Date.now()+60000},
    ui:{privacyMode:{value:"secure"},joinedPrivacyMode:privateMode?"private":"secure",remoteVideo:{srcObject:null},
      webrtcState:{textContent:""},state:{textContent:""},status:{textContent:""}},
    token:"original-grant",startWebRtc:{offerId:null},peer:null,
    ucrDiagnosticAllowedPaths:new Set(),ucrRecordDiagnostic:()=>{}, ucrSetMediaActivationStage:()=>{}, ucrCaptureIceStats:async()=>{}, ucrObserveSelectedIceRoute:()=>true,
    body:()=>context.token==="original-grant"?oldClaims:newClaims,
    requireCanonicalMediaHostReady:()=>{},
    ensureLocalMedia:async()=>{},
    MediaStream:class {},
    ucrDiagnosticReason:message=>message,
    teardownPeer:()=>{
      teardowns++;
      context.peer.close();
      context.peer=null;
      context.mediaCaptureGeneration++;
    },
    RTCPeerConnection:class {
      constructor(config){this.config=config;this.connectionState="connecting";createdPeer=this;}
      getConfiguration(){return this.config;}
      async setRemoteDescription(){
        if(replace){
          context.token="replacement-grant";
          context.mediaCaptureGeneration++;
          context.peer={connectionState:"connected"};
          context.startWebRtc.offerId=newOffer;
        }
        if(failAt==="remote")throw Error("remote SDP failed");
      }
      async createAnswer(){
        if(failAt==="answer")throw Error("answer failed");
        return {type:"answer",sdp:"answer"};
      }
      async setLocalDescription(answer){
        if(failAt==="local")throw Error("local SDP failed");
        this.localDescription=failAt==="privacy"?{type:"answer",sdp:"a="+hostCandidate}:answer;
        if(rotateToken)context.token="replacement-grant";
        if(privateMode)this.onicecandidate({candidate:{candidate:hostCandidate}});
        this.onicecandidate({candidate:{
          candidate:privateMode?validCandidate:"candidate:1",sdpMid:"0",sdpMLineIndex:0
        }});
      }
      close(){this.connectionState="closed";closed++;}
    },
    fetch:async(path,options)=>{
      calls.push({path,auth:options.headers.Authorization,
        payload:JSON.parse(options.body)});
      if(path==="/v1/realtime/webrtc/start")
        return {ok:true,json:async()=>({
          offer_id:oldOffer,ice_servers:privateMode?relayServers:[],sdp_type:"offer",sdp:"offer"
        })};
      if(path==="/v1/realtime/webrtc/close")return {ok:true};
      if(path==="/v1/realtime/webrtc/remote-description"){
        if(failAt==="submit")throw Error("remote description HTTP failed");
        return {ok:true};
      }
      if(path==="/v1/realtime/webrtc/ice"){
        if(failAt==="ice")throw Error("ICE HTTP failed");
        return {ok:true};
      }
      throw Error("Unexpected HTTP route: "+path);
    }
  };
  runInNewContext(functions+"\nglobalThis.runNegotiation=startWebRtcOnce;globalThis.runRestart=restartIce;",context);
  if(failAt||replace){
    await assert.rejects(context.runNegotiation(),
      replace?/WebRTC start cancelled/:new RegExp(
        failAt==="privacy"?"relay-only local description":
        failAt==="remote"?"remote SDP failed":
        failAt==="answer"?"answer failed":
        failAt==="local"?"local SDP failed":
        failAt==="submit"?"remote description HTTP failed":"ICE HTTP failed"));
  }else{
    await context.runNegotiation();
  }
  const closes=calls.filter(x=>x.path==="/v1/realtime/webrtc/close");
  const signals=calls.filter(x=>x.path==="/v1/realtime/webrtc/remote-description"||
    x.path==="/v1/realtime/webrtc/ice");
  if(privateMode){
    assert.equal(createdPeer.config.iceTransportPolicy,"relay","the locked Join wins over the visible selector");
    assert.deepEqual([...createdPeer.config.iceServers[0].urls],["turns:example.invalid"]);
    assert.doesNotMatch(JSON.stringify(signals),/10\.1\.2\.3/);
    if(failAt==="privacy")assert.equal(signals.length,0);
  }
  for(const item of signals){
    assert.equal(item.auth,"Bearer original-grant",
      "SDP and ICE must use the grant that allocated this exact offer");
    assert.equal(item.payload.call_id,oldClaims.call_id);
    assert.equal(item.payload.session_id,oldClaims.session_id);
    assert.equal(item.payload.offer_id,oldOffer);
  }
  if(failAt||replace){
    assert.equal(closes.length,1,"Failed SDP/ICE must retire its exact server offer");
    assert.equal(closes[0].auth,"Bearer original-grant");
    assert.equal(closes[0].payload.call_id,oldClaims.call_id);
    assert.equal(closes[0].payload.session_id,oldClaims.session_id);
    assert.equal(closes[0].payload.offer_id,oldOffer);
    assert.equal(closed,1,"Failed negotiation must close its local RTCPeerConnection");
    assert.equal(teardowns,replace?0:1,
      "Stale negotiation must not tear down a replacement peer");
    assert.equal(context.startWebRtc.offerId,replace?newOffer:null,
      "Failed old offer cannot clear a replacement offer");
  }else{
    assert.equal(closes.length,0);
    assert.equal(closed,0);
    assert.equal(signals.length,2,"Successful SDP must submit one answer and ICE candidate");
    assert.equal(context.startWebRtc.offerId,oldOffer);
    if(privateMode){
      // Run the real restart against the SAME peer. Hold the HTTP answer
      // while the browser emits old, new and forbidden candidates.
      const next="k".repeat(43),fetch=context.fetch;
      let acceptAnswer,notify;
      const pending=new Promise(resolve=>{acceptAnswer=resolve;});
      const submitted=new Promise(resolve=>{notify=resolve;});
      const frame={audioAuthenticatedFrames:2};
      Object.assign(context,{restarting:false,webrtcRetryTimer:null,e2eeAdapterReady:true,document:{hidden:false},
        window:{__ucrMediaStageMetrics:frame},receiveSubscriptionFingerprint:'[{"media_kind":1}]',
        ucrResetIceGather(){},setTimeout(fn){frame.audioAuthenticatedFrames++;queueMicrotask(fn);},
        fetch:async(path,options)=>{
          if(path.endsWith("/restart"))return {ok:true,json:async()=>({offer_id:next,ice_servers:relayServers,sdp_type:"offer",sdp:"offer"})};
          if(path.endsWith("/remote-description")){notify();return pending;}
          return fetch(path,options);
        }});
      const emit=(candidate,usernameFragment)=>createdPeer.onicecandidate({candidate:{candidate,usernameFragment,sdpMid:"0",sdpMLineIndex:0}});
      createdPeer.connectionState="connected";
      createdPeer.setConfiguration=config=>{createdPeer.config=config;};
      createdPeer.setLocalDescription=async()=>{
        createdPeer.localDescription={type:"answer",sdp:"v=0\r\na=ice-ufrag:second\r\n"};
        emit(validCandidate,"first");
        emit(validCandidate,"second");
      };
      const running=context.runRestart();
      await submitted;
      emit(hostCandidate,"second");
      emit(validCandidate+" ufrag first");
      emit(validCandidate+" ufrag second");
      const sent=()=>calls.filter(x=>x.path.endsWith("/ice")&&x.payload.offer_id===next);
      assert.equal(sent().length,0,"ICE must never precede its own answer acknowledgement");
      acceptAnswer({ok:true});
      assert.equal(await running,true);
      emit(validCandidate,"first");
      emit(validCandidate,"second");
      assert.deepEqual(sent().map(x=>x.payload.candidate),[validCandidate,validCandidate+" ufrag second",validCandidate]);
      assert.ok(sent().every(x=>x.auth==="Bearer original-grant"));
      return;
    }
    // Exercise the actual onicecandidate closure after a successful restart.
    // The original peer/grant is unchanged, but the server offer fence rotated.
    const restartOffer="h".repeat(43),owner=context.startWebRtc.offerOwner;
    context.startWebRtc.offerOwner=Object.freeze({
      offerId:restartOffer,claims:owner.claims,token:owner.token
    });
    context.startWebRtc.offerId=restartOffer;
    createdPeer.onicecandidate({candidate:{
      candidate:privateMode?validCandidate:"candidate:2",sdpMid:"0",sdpMLineIndex:0
    }});
    await new Promise(resolve=>setTimeout(resolve,0));
    const iceAfterRestart=calls.filter(item=>item.path.endsWith("/ice"));
    assert.equal(iceAfterRestart.length,2,"Restarted peer must publish ICE once");
    assert.equal(iceAfterRestart[1].payload.offer_id,restartOffer);
    assert.equal(iceAfterRestart[1].auth,"Bearer original-grant");
    // A replacement owner cannot borrow this peer's stale ICE callback.
    context.startWebRtc.offerOwner=Object.freeze({
      offerId:newOffer,claims:newClaims,token:"replacement-grant"
    });
    context.startWebRtc.offerId=newOffer;
    createdPeer.onicecandidate({candidate:{
      candidate:"candidate:3",sdpMid:"0",sdpMLineIndex:0
    }});
    await new Promise(resolve=>setTimeout(resolve,0));
    assert.equal(calls.filter(item=>item.path.endsWith("/ice")).length,2,
      "Stale peer ICE must not signal under replacement Call/Join");
  }
}
for(const failAt of ["remote","answer","local","submit","ice"]){
  await exerciseNegotiation({failAt});
}
await exerciseNegotiation({replace:true});
await exerciseNegotiation({rotateToken:true});
await exerciseNegotiation({privateMode:true});
await exerciseNegotiation({privateMode:true,failAt:"privacy"});
console.log("PASS: SDP/ICE failure retires exact original offer, closes old peer, preserves replacement, and never borrows renewed grant (MOCK HTTP, NOT live media)");


// ICE restart and ordinary Leave cleanup must never borrow a newer bearer
// grant for the old offer. This executes the actual browser functions with
// delayed restart responses and independently mutable Call/Join state.
async function exerciseIceOwnership({replace=false,rotatedOffer=false,missingMedia=false,privateMode=false}={}){
  const oldOffer="e".repeat(43),newOffer="f".repeat(43),restartOffer="g".repeat(43);
  const oldClaims={tenant_id:"t",namespace_id:null,call_id:"call-old",session_id:"session-old"};
  const newClaims={tenant_id:"t",namespace_id:null,call_id:"call-new",session_id:"session-new"};
  const oldOwner=Object.freeze({offerId:oldOffer,claims:oldClaims,token:"old-grant"});
  const newOwner=Object.freeze({offerId:newOffer,claims:newClaims,token:"new-grant"});
  let resolveRestart,configured=0,remoteDescriptions=0,clock=1000;
  const metrics={audioAuthenticatedFrames:10,videoAuthenticatedFrames:10};
  const pendingRestart=new Promise(resolve=>{resolveRestart=resolve;});
  const calls=[];
  const pc={
    connectionState:"connected",localDescription:null,
    setConfiguration(config){this.config=config;configured++;},
    getConfiguration(){return this.config;},
    async setRemoteDescription(){remoteDescriptions++;},
    async createAnswer(){return {type:"answer",sdp:"answer"};},
    async setLocalDescription(value){this.localDescription=value;}
  };
  const context={
    AbortController,AbortSignal,setTimeout,clearTimeout,
    sessionActive:true,mediaActive:true,restarting:false,
    navigator:{onLine:true},mediaCaptureGeneration:7,peer:pc,
    startWebRtc:{offerId:oldOffer,offerOwner:oldOwner},
    token:"old-grant",webrtcRetryTimer:null,
    ui:{webrtcState:{textContent:""},state:{textContent:""},status:{textContent:""},privacyMode:{value:"secure"},
      joinedPrivacyMode:privateMode?"private":"secure"},
    window:{__ucrMediaStageMetrics:metrics},document:{hidden:false},e2eeAdapterReady:true,
    receiveSubscriptionFingerprint:JSON.stringify([{media_kind:1},{media_kind:2}]),
    Date:{now:()=>clock},setTimeout:(fn,ms)=>{clock+=ms;if(!missingMedia){metrics.audioAuthenticatedFrames++;metrics.videoAuthenticatedFrames++;}queueMicrotask(fn);},
    body:()=>context.token==="old-grant"?oldClaims:newClaims,
    ucrResetIceGather:()=>{},
    ucrDiagnosticAllowedPaths:new Set(),ucrRecordDiagnostic:()=>{}, ucrSetMediaActivationStage:()=>{}, ucrCaptureIceStats:async()=>{}, ucrObserveSelectedIceRoute:()=>true,
    fetch:async(path,options)=>{
      calls.push({path,auth:options.headers.Authorization,payload:JSON.parse(options.body)});
      if(path==="/v1/realtime/webrtc/restart")return pendingRestart;
      if(path==="/v1/realtime/webrtc/remote-description"||
         path==="/v1/realtime/webrtc/close")return {ok:true};
      throw Error("Unexpected HTTP route: "+path);
    }
  };
  const peerFunction=loadCompletePeer(context,oldOffer,oldOwner);
  context.runIce=context.restartIce;context.runClose=context.closeServerPeer;
  const restarted=context.runIce();
  await Promise.resolve();
  assert.equal(calls.length,1);
  // Change the mutable global grant while the network response is delayed.
  context.token="new-grant";
  if(replace){
    context.startWebRtc.offerOwner=newOwner;
    context.startWebRtc.offerId=newOffer;
  }
  resolveRestart({ok:true,json:async()=>({
    offer_id:rotatedOffer?restartOffer:oldOffer,
    ice_servers:privateMode?relayServers:[],sdp_type:"offer",sdp:"offer"
  })});
  if(replace){
    await assert.rejects(restarted,/ICE restart cancelled/);
    assert.equal(configured,0,"Stale ICE response must not reconfigure the peer");
    assert.equal(remoteDescriptions,0,"Stale ICE response must not reach SDP");
    const staleClose=calls.find(item=>item.path.endsWith("/close"));
    assert.ok(staleClose,"Late rotated restart must retire its own server offer");
    assert.equal(staleClose.payload.offer_id,rotatedOffer?restartOffer:oldOffer);
    assert.equal(staleClose.payload.call_id,oldClaims.call_id);
    assert.equal(staleClose.auth,"Bearer old-grant");
  }else{
    assert.equal(await restarted,!missingMedia);
    assert.equal(context.ui.state.textContent,missingMedia?"Reconnecting":"Connected");
    assert.equal(configured,1);
    assert.equal(pc.config.iceTransportPolicy,privateMode?"relay":"all");
    assert.equal(remoteDescriptions,1);
    assert.equal(context.startWebRtc.offerId,rotatedOffer?restartOffer:oldOffer);
    assert.equal(context.startWebRtc.offerOwner.offerId,rotatedOffer?restartOffer:oldOffer);
    assert.equal(context.startWebRtc.offerOwner.token,"old-grant");
  }
  assert.equal(context.startWebRtc,peerFunction,"restart never replaces or clones the peer owner function");
  const signals=calls.filter(item=>item.path.endsWith("/restart")||
    item.path.endsWith("/remote-description"));
  for(const item of signals){
    assert.equal(item.auth,"Bearer old-grant",
      "ICE restart must use the original offer's grant after global token renewal");
    assert.equal(item.payload.call_id,oldClaims.call_id);
    assert.equal(item.payload.session_id,oldClaims.session_id);
    if(item.path.endsWith("/restart"))assert.equal(item.payload.offer_id,oldOffer);
    if(item.path.endsWith("/remote-description"))
      assert.equal(item.payload.offer_id,rotatedOffer?restartOffer:oldOffer);
  }
  if(!replace){
    // The same original authority is required when Leave closes this offer.
    await context.runClose();
    const close=calls.find(item=>item.path.endsWith("/close"));
    assert.ok(close,"Server-side WebRTC close must be attempted");
    assert.equal(close.auth,"Bearer old-grant");
    assert.equal(close.payload.call_id,oldClaims.call_id);
    assert.equal(close.payload.offer_id,rotatedOffer?restartOffer:oldOffer);
    assert.equal(context.startWebRtc.offerId,null);
    assert.equal(context.startWebRtc.offerOwner,null);
  }else{
    // Explicit stale-offer cleanup cannot clear a replacement's authority.
    await context.runClose(false,oldOffer,oldClaims,"old-grant");
    assert.equal(context.startWebRtc.offerId,newOffer);
    assert.equal(context.startWebRtc.offerOwner,newOwner);
  }
}
await exerciseIceOwnership();
await exerciseIceOwnership({privateMode:true,rotatedOffer:true});
await exerciseIceOwnership({replace:true});
await exerciseIceOwnership({rotatedOffer:true});
await exerciseIceOwnership({missingMedia:true});
await exerciseIceOwnership({replace:true,rotatedOffer:true});
console.log("PASS: rotated ICE restart fence follows the original grant for SDP/Leave; late responses close only their own offer after replacement (MOCK HTTP, NOT live media)");

const retrySource=section("async function ucrPostRemoteAnswer(","async function startWebRtcOnce(");
for(const scenario of ["lost","retired","denied","twice"]){
  const payload=Object.freeze({offer_id:"exact",session_id:"original",sdp_type:"answer",sdp:"original SDP"});
  const calls=[];
  let current=true;
  const context={AbortSignal,api:async(path,body,signal,keepalive,token)=>{
    calls.push({path,body,signal,keepalive,token});
    if(calls.length===1||scenario==="twice"){
      if(scenario==="retired")current=false;
      if(scenario==="denied")throw Object.assign(Error("denied"),{status:403});
      throw new TypeError("response lost");
    }
  }};
  runInNewContext(retrySource,context);
  const use=context.ucrPostRemoteAnswer(payload,"original grant",()=>{if(!current)throw Error("retired")});
  if(scenario==="lost")await use;else await assert.rejects(use);
  assert.equal(calls.length,["lost","twice"].includes(scenario)?2:1);
  assert.ok(calls.every(call=>call.body===payload&&call.token==="original grant"&&!call.keepalive));
}
console.log("PASS: lost SDP answer confirmation retries the exact proposal once, not after revocation or peer replacement");
