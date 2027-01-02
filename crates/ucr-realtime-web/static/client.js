"use strict";
const $=id=>document.getElementById(id);
setInterval(()=>{if(sessionActive)ucrArchiveDiagnostics("periodic");},10000);
document.getElementById("ucr-diagnostics-copy")?.addEventListener("click",async()=>{
  try{await navigator.clipboard.writeText(ucrDiagnosticJson());ucrRecordDiagnostic("Report copied","diagnostics");}
  catch(_){ucrRecordDiagnostic("Clipboard unavailable; use Save JSON","diagnostics");}
  ucrRenderDiagnostics();
});
function saveDiagnostics(json,name){
  const blob=new Blob([json],{type:"application/json"});
  const url=URL.createObjectURL(blob);
  const link=document.createElement("a");link.href=url;link.download=name;
  link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
document.getElementById("ucr-diagnostics-save")?.addEventListener("click",()=>{
  saveDiagnostics(ucrDiagnosticJson(),"ucr-call-diagnostics.json");
});
document.getElementById("ucr-field-save")?.addEventListener("click",()=>{
  saveDiagnostics(fieldDiagnostics.exportFieldDump(),"ucr-field-dump.json");
});
// UI-only polling (chat, reactions, active speaker, roster) is skipped while
// the tab is hidden; media, heartbeat, presence and membership refresh are NOT
// affected so a call keeps running in a background tab. Everything skipped is
// fetched once on visibilitychange. Browsers additionally clamp hidden-tab
// timers, so skipping avoids bursts of queued requests on return.
function ucrBackgroundIdle(){return typeof document!=="undefined"&&document.hidden===true;}
// UI-only audio evidence; no new capture or playback pipeline.
// The meters are sampled every 200 ms; speech is syllables and pauses, so a
// raw instantaneous reading is empty most of the time even while someone
// talks (r7 screenshot: both meters empty during a working call). Show a
// peak with a short decay (~1 s to a quarter) instead of the last sample.
const UCR_METER_DECAY=0.75;
function ucrMeterHold(previous,next){
  const p=Number(previous)||0,n=Math.max(0,Math.min(1,Number(next)||0));
  return n>=p*UCR_METER_DECAY?n:p*UCR_METER_DECAY;
}
const ucrMeterState={input:0,output:0};
function ucrUpdateLevelMeters(){
  const counters=window.__ucrAudioCounters,now=Date.now();
  const input=document.getElementById("ucr-input-meter");
  const output=document.getElementById("ucr-output-meter");
  const level=x=>Math.min(1,Math.sqrt(Math.max(0,Number(x)||0)));
  // Input: the analyser on the ACTUAL published local track (same owner on
  // both transports; follows every device switch). Output: what is really
  // played: decoded RTP receiver level, or the DataChannel playout peak.
  const live=sessionActive&&mediaActive;
  const inputLevel=live&&typeof ucrLocalInputLevel==="function"?ucrLocalInputLevel():null;
  const rawInput=!live?0:inputLevel!==null?level(inputLevel):
    counters&&now-(counters.lastInputAt||0)<1000?level(counters.inputPeak):0;
  const outputLevel=live&&typeof ucrRemoteRtpAudioLevel==="function"?ucrRemoteRtpAudioLevel():null;
  const rawOutput=!live?0:outputLevel!==null?level(outputLevel):
    counters&&now-(counters.lastPlayoutCompletedAt||0)<1000?level(counters.outputPeak):0;
  ucrMeterState.input=live?ucrMeterHold(ucrMeterState.input,rawInput):0;
  ucrMeterState.output=live?ucrMeterHold(ucrMeterState.output,rawOutput):0;
  if(input)input.value=ucrMeterState.input;
  if(output)output.value=ucrMeterState.output;
}
setInterval(ucrUpdateLevelMeters,200);
// Transport-independent suspension detector: a 1 s timer that fires late by
// more than 3 s means this page did not run (device sleep, tab freeze/
// throttling, VM pause). ICE/DTLS consent and TURN allocations expire while
// suspended, so a connection failure right after such a pause is reported as
// a local suspension, not as an unreachable relay. Only durations are kept.
const UCR_LOOP_PAUSE_MS=3000;
window.__ucrLoopPauses={count:0,maxMs:0,lastAt:0,lastMs:0};
{let lastTick=Date.now();
setInterval(()=>{
  const now=Date.now(),drift=now-lastTick-1000;lastTick=now;
  if(drift<=UCR_LOOP_PAUSE_MS)return;
  const lp=window.__ucrLoopPauses;
  lp.count++;lp.maxMs=Math.max(lp.maxMs,drift);lp.lastAt=now;lp.lastMs=drift;
  if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("Event loop paused "+Math.round(drift/1000)+"s (device sleep / tab freeze / VM pause)"+(document.hidden?" [tab hidden]":""),"webrtc");
},1000);}
function ucrRecentLoopPause(windowMs){
  const lp=window.__ucrLoopPauses;
  const age=lp&&lp.lastAt?Date.now()-lp.lastAt:-1;
  return age>=0&&age<=windowMs?lp.lastMs:0;
}
// Snapshot after top-level media state has finished initializing.
setInterval(()=>{
  if(document.hidden)return;
  const panel=document.getElementById("ucr-diagnostics-live");
  if(!panel||!panel.offsetParent||panel.closest("details:not([open])"))return;
  ucrRenderDiagnostics();
},1500);
const ui={
  join:$("join"),leave:$("leave"),state:$("state"),webrtcState:$("webrtc-state"),
  packets:$("packets"),expires:$("expires"),status:$("status"),
  brandLogo:$("brand-logo"),brandName:$("brand-name"),intro:$("intro"),
  stateLabel:$("state-label"),webrtcLabel:$("webrtc-label"),packetsLabel:$("packets-label"),expiresLabel:$("expires-label"),
  localLabel:$("local-label"),screenLabel:$("screen-label"),remoteLabel:$("remote-label"),footerNote:$("footer-note"),chatCard:$("chat-card"),
  localVideo:$("local-video"),screenVideo:$("screen-video"),screenCard:$("screen-card"),remoteVideo:$("remote-video"),remoteCanvas:$("remote-e2ee-canvas"),
  privacyMode:$("privacy-mode"),mic:$("microphone"),camera:$("camera"),micToggle:$("mic-toggle"),soundUnlock:$("sound-unlock"),cameraToggle:$("camera-toggle"),screenToggle:$("screen-toggle"),handToggle:$("hand-toggle"),reaction:$("reaction"),reactionSend:$("reaction-send"),reactions:$("reactions"),activeSpeaker:$("active-speaker"),chatMessages:$("chat-messages"),chatInput:$("chat-input"),chatSend:$("chat-send")
};
if(plConsumerPrefs().relayOnly)ui.privacyMode.value="private";
async function activateAdmittedMedia(){
  if(!sessionActive||mediaActive)return;
  const generation=sessionLifecycleGeneration;
  const captureGeneration=typeof mediaCaptureGeneration==="number"?mediaCaptureGeneration:null;
  requireCanonicalMediaHostReady();
  if((ui.joinedPrivacyMode??ui.privacyMode.value)==="maximum")throw new Error("Independent privacy relay is not configured");
  if((ui.joinedPrivacyMode??ui.privacyMode.value)==="secure"){
    if(typeof earlyLocalCapture!=="undefined")earlyLocalCapture=true;
    if(typeof ensureLocalMedia==="function")ensureLocalMedia(false).catch(()=>{});
  }
  ui.status.textContent="Загружаем защиту звонка. На компьютере первая загрузка модуля может занять до минуты…";
  ucrSetMediaActivationStage("MLS_RESTORE");
  // Overlap ICE/SDP with MLS restore. A prefetched offer already arrives
  // seconds before MLS finishes on a late joiner; waiting to start ICE until
  // after MLS added ~1 s, and the peer waited the whole MLS interval for the
  // first frame. E2EE adapter activation still calls ensureEndpointMlsReady
  // and will not send media before MLS is ready. Capture remains local-only.
  const prefetchedOffer=typeof prefetchFirstPartyWebRtcOffer==="function"
    ?prefetchFirstPartyWebRtcOffer():null;
  mediaActive=true;
  ucrSetMediaActivationStage("WEBRTC_START");
  // Observe rejection immediately while MLS is pending. The start owner
  // already closes its exact abandoned offer; never close a replacement.
  const iceReady=startWebRtc(false,prefetchedOffer).then(
    ()=>({ok:true}),error=>({ok:false,error}));
  const current=()=>generation===sessionLifecycleGeneration&&sessionActive&&mediaActive&&
    (captureGeneration===null||captureGeneration===mediaCaptureGeneration);
  try{await ensureEndpointMlsReady();}
  catch(error){
    if(current()){
      mediaActive=false;
      if(typeof earlyLocalCapture!=="undefined")earlyLocalCapture=false;
      const owner=startWebRtc.offerOwner;
      if(typeof teardownPeer==="function")teardownPeer();
      if(typeof stopLocalCapture==="function")stopLocalCapture();
      if(owner)await closeServerPeer(false,owner.offerId,owner.claims,owner.token);
    }
    await iceReady;
    if(generation!==sessionLifecycleGeneration||!sessionActive)return;
    throw error;
  }
  if(!current())return;
  ucrRecordDiagnostic("MLS admission ready","lifecycle");
  if(typeof earlyLocalCapture!=="undefined")earlyLocalCapture=false;
  if(typeof startRoomViewingCopy==="function")startRoomViewingCopy();
  if(typeof startRoomRoster==="function")startRoomRoster();
  if(typeof e2eeAdapterReady==="undefined"||!e2eeAdapterReady)ui.state.textContent="Connecting";ui.handToggle.disabled=false;ui.reactionSend.disabled=false;ui.chatInput.disabled=false;ui.chatSend.disabled=false;refreshLocalMediaControls();
  if(!reactionTimer){reactionTimer=setInterval(()=>{if(ucrBackgroundIdle())return;pollReactions().catch(()=>{});},1000);}
  if(!chatTimer){chatTimer=setInterval(()=>{if(ucrBackgroundIdle())return;pollChat().catch(()=>{});},1000);}
  pollReactions().catch(()=>{});
  pollChat().catch(()=>{});
  // Quality sampling must start only after activateE2eeAdapter succeeds.
  ui.status.textContent=policyAllows("audio")||policyAllows("camera")?"The host has started the conference. Requesting permitted camera/microphone access…":"The host has started the conference. Viewing mode does not request camera or microphone access.";
  openStream.missing=false;
  openStream().catch(e=>{if(e.name!=="AbortError"&&mediaActive&&!(typeof e2eeAdapterReady!=="undefined"&&e2eeAdapterReady))ui.status.textContent="Realtime stream closed: "+e.message;});
  try{const result=await iceReady;if(!current())return;if(!result.ok)throw result.error;}catch(e){
    if(!current())return;
    if(claims?.call_id?.startsWith("fp-m-")&&[401,403].includes(e?.status)){
      ucrRecordDiagnostic("WebRTC initial authorization rejected","webrtc");
      await retireRejectedFirstPartyMedia(generation);
      return;
    }
    ui.webrtcState.textContent="Retrying";
    ui.status.textContent="WebRTC start failed: "+e.message;
    scheduleWebRtcRetry();
  }
  await startActiveSpeakerMonitoring();
}
async function applyAdmissionState(state){
  if(state==="waiting_room"){
    // Withdrawal must stop real camera/microphone capture, not just the E2EE
    // transport. A later re-admission can request devices afresh.
    mediaActive=false;teardownPeer();retireEndpointMlsState();stopLocalCapture();
    if(typeof stopRoomViewingCopy==="function")stopRoomViewingCopy();
    if(streamAbort){streamAbort.abort();streamAbort=null;}
    if(streamRetryTimer){clearTimeout(streamRetryTimer);streamRetryTimer=null;}
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    ui.handToggle.disabled=true;ui.reactionSend.disabled=true;ui.chatInput.disabled=true;ui.chatSend.disabled=true;if(reactionTimer){clearInterval(reactionTimer);reactionTimer=null;}if(chatTimer){clearInterval(chatTimer);chatTimer=null;}stopAdaptiveMediaMonitoring();stopActiveSpeakerMonitoring();refreshLocalMediaControls();ui.state.textContent="Waiting";ui.webrtcState.textContent="Waiting";
    ui.status.textContent=waitCopy("waitingRoom");
    return;
  }
  if(state==="closed"){
    mediaActive=false;teardownPeer();retireEndpointMlsState();stopLocalCapture();if(typeof stopRoomViewingCopy==="function")stopRoomViewingCopy();ui.handToggle.disabled=true;ui.reactionSend.disabled=true;ui.chatInput.disabled=true;ui.chatSend.disabled=true;if(reactionTimer){clearInterval(reactionTimer);reactionTimer=null;}if(chatTimer){clearInterval(chatTimer);chatTimer=null;}stopAdaptiveMediaMonitoring();stopActiveSpeakerMonitoring();
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    if(streamRetryTimer){clearTimeout(streamRetryTimer);streamRetryTimer=null;}
    if(streamAbort){streamAbort.abort();streamAbort=null;}
    refreshLocalMediaControls();
    ui.state.textContent="Ended";ui.status.textContent="The conference is no longer accepting realtime media.";
    return;
  }
  if(state==="admitted"||!state)await activateAdmittedMedia();
}
function joinedDirectMediaLifetime(){
  return sessionActive&&claims?.call_id?.startsWith("fp-m-")===true;
}
// A paused transport is not a new Join or a new Call. Retain the joined
// session and MLS provider only; stop all physical capture synchronously.
// The heartbeat owner alone can release this fence after server admission.
function suspendDirectNetworkMedia(generation){
  if(generation!==sessionLifecycleGeneration||!joinedDirectMediaLifetime())return false;
  const alreadySuspended=suspendDirectNetworkMedia.generation===generation;
  suspendDirectNetworkMedia.generation=generation;
  ++heartbeatRequestGeneration;
  ucrHeartbeatController?.abort();ucrHeartbeatController=null;ucrHeartbeatDeadlineAt=0;
  ucrActiveHeartbeatProbe=null;
  clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;heartbeatInFlight=false;
  if(alreadySuspended&&!mediaActive)return true;
  // Count actual replacement attempts without authenticated playout, not
  // the number of failed heartbeat probes or elapsed wall-clock time. An
  // SDP answer is NOT an observed return of speech. Keep admission probing
  // independent of local offer/capture backoff while a mobile tab is hidden.
  const now=Date.now(),old=suspendDirectNetworkMedia.restoreBudget;
  const priorMedia=typeof peer!=="undefined"&&peer?.__ucrNativeHealth?.audio?.playout?.lastPlayoutAt;
  const budget=old?.generation===generation&&!Number.isFinite(priorMedia)?old:{generation,starts:0,nextAt:0};
  budget.nextAt=budget.starts>0&&typeof document!=="undefined"&&document.hidden?
    now+[4000,8000,15000][Math.min(2,budget.starts-1)]:0;
  suspendDirectNetworkMedia.restoreBudget=budget;
  ucrArchiveDiagnostics("network-suspension",true);
  if(typeof ucrRememberRecoveryDevices==="function")ucrRememberRecoveryDevices();
  mediaActive=false;
  if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
  if(streamRetryTimer){clearTimeout(streamRetryTimer);streamRetryTimer=null;}
  if(streamAbort){streamAbort.abort();streamAbort=null;}
  stopBackgroundCallPolls();
  stopActiveSpeakerMonitoring();stopAdaptiveMediaMonitoring();
  stopLocalCapture();
  // MediaStreamTrack.stop() fires no "ended": reset the screen UI here too.
  if(screenStream){screenStream.getTracks().forEach(track=>track.stop());screenStream=null;setScreenUi(false);}
  teardownPeer({keepAdapter:true});
  refreshLocalMediaControls();
  ui.state.textContent="Reconnecting";ui.webrtcState.textContent="Reconnecting";
  ui.status.textContent="Сеть недоступна. Камера и микрофон остановлены до подтверждения допуска.";
  ucrRecordDiagnostic("Network suspension; joined authority and MLS retained","lifecycle");
  suspendDirectNetworkMedia.since=Date.now();
  if(typeof ucrCountRecovery==="function")ucrCountRecovery("suspensions","network");
  if(typeof ucrScheduleSuspendedResume==="function")ucrScheduleSuspendedResume(generation);
  return true;
}
async function recoverSuspendedDirectMedia(generation,data,request){
  if(suspendDirectNetworkMedia.generation!==generation)return false;
  const current=()=>sessionActive&&generation===sessionLifecycleGeneration&&
    request===heartbeatRequestGeneration&&navigator.onLine;
  if(!current())return true;
  if(data.admission_state!=="admitted"){
    suspendDirectNetworkMedia.generation=null;
    await applyAdmissionState(data.admission_state);
    return true;
  }
  const budget=suspendDirectNetworkMedia.restoreBudget;
  if(budget?.generation===generation&&typeof document!=="undefined"&&document.hidden&&Date.now()<budget.nextAt){
    // This admitted heartbeat remains real. Do not start a new offer in a
    // repeatedly frozen hidden tab until its bounded local restore window.
    return true;
  }
  // Close the exact old offer before allocating its replacement. A rejected
  // Close is not permission to start another offer with the same bearer.
  const result=await closeServerPeer();
  if(!current())return true;
  if(result==="authorization_denied"){
    await endUnverifiedMedia(generation,"Joined media authority rejected.",true);
    return true;
  }
  if(result==="retry"||result==="superseded")return true;
  // Release only this exact verified heartbeat. Capture/negotiation owners
  // have their own generation fences if the network drops again.
  const suspendedSince=suspendDirectNetworkMedia.since;
  if(budget?.generation===generation)budget.starts++;
  suspendDirectNetworkMedia.generation=null;
  await applyAdmissionState(data.admission_state);
  if(!current()||!mediaActive||suspendDirectNetworkMedia.generation===generation)return true;
  if(typeof ucrRecordResume==="function")ucrRecordResume(suspendedSince);
  ucrArchiveDiagnostics("admission-recovered",true);
  return true;
}
let ucrLastHeartbeatOkAt=0;
let ucrLastHeartbeatOkGeneration=null;
let ucrHeartbeatCadenceMs=15000;
let ucrHeartbeatController=null;
let ucrHeartbeatDeadlineAt=0;
let ucrActiveHeartbeatProbe=null;
let ucrHeartbeatBackoff={generation:-1,until:0};
const UCR_ROUTE_PROBE_MS=2500;
// A failed HTTPS heartbeat is not evidence that the encrypted RTP leg died.
// Only the CURRENT native peer's actual authenticated playout can carry an
// ordinary transient failure into the existing, absolute authorization budget.
// Offline, a retired peer, stale stats and explicit denial never qualify.
function ucrContinuationHeartbeatDeadline(generation,now,requestDeadline){
  if(!joinedDirectMediaLifetime()||!mediaActive||!e2eeAdapterReady||
     typeof navigator==="undefined"||navigator.onLine!==true||
     ucrLastHeartbeatOkGeneration!==generation||!ucrLastHeartbeatOkAt||
     now<ucrLastHeartbeatOkAt||typeof peer==="undefined"||!peer||
     peer.connectionState!=="connected"||
     !["connected","completed"].includes(peer.iceConnectionState))return null;
  const h=peer.__ucrNativeHealth,a=h?.audio,at=a?.playout?.lastPlayoutAt,last=h?.last;
  if(!h||!a?.freshPlayout||a.recvStalled||!Number.isFinite(at)||now<at||now-at>UCR_ROUTE_PROBE_MS||
     !last||last.dtls!=="connected"||last.pair!=="succeeded"||
     !Number.isFinite(last.consentAgeMs)||last.consentAgeMs<0||last.consentAgeMs+now-at>6000||
     !(last.openedAudioDelta>0))return null;
  const deadline=Math.min(requestDeadline,ucrLastHeartbeatOkAt+ucrHeartbeatCadenceMs+HEARTBEAT_AUTH_TIMEOUT_MS);
  return now<deadline?deadline:null;
}
function ucrReprobeSuspendedNow(reason){
  const generation=sessionLifecycleGeneration;
  if(!sessionActive||(typeof navigator!=="undefined"&&!navigator.onLine))return false;
  const suspended=suspendDirectNetworkMedia.generation===generation;
  if(!suspended&&(!mediaActive||!joinedDirectMediaLifetime()))return false;
  if(ucrHeartbeatBackoff.generation===generation&&Date.now()<ucrHeartbeatBackoff.until)return true;
  const activeProbe=ucrActiveHeartbeatProbe?.generation===generation?ucrActiveHeartbeatProbe:null;
  if(!suspended&&activeProbe&&(reason!=="network interface changed"||!heartbeatInFlight))return true;
  if(heartbeatInFlight){
    // Once the response has arrived, the owner may be applying policy or
    // closing the exact old offer. Do not start a competing restoration.
    if(!ucrHeartbeatController)return true;
    const previous=ucrHeartbeatController;ucrHeartbeatController=null;
    ++heartbeatRequestGeneration;clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;heartbeatInFlight=false;
    previous.abort();
  }
  // An old in-flight authorization budget is never restarted by a route hint.
  if(!suspended&&!activeProbe){
    const now=Date.now();
    ucrActiveHeartbeatProbe={generation,attempt:0,deadline:Math.min(now+HEARTBEAT_AUTH_TIMEOUT_MS,
      ucrHeartbeatDeadlineAt>0?ucrHeartbeatDeadlineAt:Infinity),retryAt:now};
  }
  ucrRecordDiagnostic("Re-probing admission now ("+reason+")","lifecycle");
  if(typeof ucrCountRecovery==="function")ucrCountRecovery("networkReprobes",reason);
  ucrHeartbeatTick();
  if(suspended)ucrScheduleSuspendedResume(generation,0);
  return true;
}
async function heartbeat(){
  if(!sessionActive||heartbeatInFlight)return;
  if(typeof navigator!=="undefined"&&!navigator.onLine&&joinedDirectMediaLifetime())return;
  const generation=sessionLifecycleGeneration,now=Date.now();
  if(ucrHeartbeatBackoff.generation===generation&&now<ucrHeartbeatBackoff.until)return;
  const routeProbe=ucrActiveHeartbeatProbe?.generation===generation?ucrActiveHeartbeatProbe:null;
  if(routeProbe&&now<routeProbe.retryAt)return;
  const suspended=suspendDirectNetworkMedia.generation===generation;
  if(routeProbe&&now>=routeProbe.deadline){
    ucrActiveHeartbeatProbe=null;
    if(!suspendDirectNetworkMedia(generation))
      void endUnverifiedMedia(generation,"Conference authorization timed out; media capture stopped.",true);
    return;
  }
  heartbeatInFlight=true;
  const request=++heartbeatRequestGeneration;
  const controller=new AbortController();ucrHeartbeatController=controller;
  const networkBudget=routeProbe?Math.min(UCR_ROUTE_PROBE_MS,routeProbe.deadline-now):
    suspended?UCR_ROUTE_PROBE_MS:HEARTBEAT_AUTH_TIMEOUT_MS;
  ucrHeartbeatDeadlineAt=now+networkBudget;
  // Local watchdog is independent of fetch: a hung control plane cannot
  // silently extend permission to capture or publish media indefinitely.
  heartbeatWatchdog=setTimeout(()=>{
    if(sessionActive&&generation===sessionLifecycleGeneration&&request===heartbeatRequestGeneration){
      if(routeProbe){
        // Abort only transport, after fencing any late result (including admitted).
        ++heartbeatRequestGeneration;ucrHeartbeatController=null;ucrHeartbeatDeadlineAt=0;
        heartbeatWatchdog=null;heartbeatInFlight=false;controller.abort();
        ucrHandleHeartbeatFailure(generation,{name:"TimeoutError"});
        return;
      }
      controller.abort();
      if(suspendDirectNetworkMedia.generation===generation){
        ucrNoteSuspendedHeartbeatFailure({name:"TimeoutError"});
      }
      if(!suspendDirectNetworkMedia(generation))
        void endUnverifiedMedia(generation,"Conference authorization timed out; media capture stopped.",true);
      else {
        // A second timed-out heartbeat must release its own in-flight guard,
        // even while the transport is already suspended.
        ++heartbeatRequestGeneration;
        heartbeatWatchdog=null;heartbeatInFlight=false;
      }
    }
  },networkBudget);
  // Ignore out-of-order concurrent heartbeats: an older "admitted" response
  // must not override newer waiting-room / revoked admission.
  const current=()=>sessionActive&&generation===sessionLifecycleGeneration&&
    request===heartbeatRequestGeneration;
  try{
    // A sleeping local room may require a refreshed grant, but a stale
    // heartbeat must never override a newer lifecycle or join generation.
    if(!joinedDirectMediaLifetime()&&typeof renewLocalRoomGrant==="function")await renewLocalRoomGrant();
    if(!current())return;
    const r=await api("/v1/realtime/heartbeat",{...body(),expected_session_sequence:activeSessionSequence},controller.signal);
    if(!current())return;
    // Headers alone are not a heartbeat. A restarting gateway can return a
    // generic page or incomplete body despite HTTP 200. Keep the existing
    // probe budget and do not publish policy until the runtime acknowledges.
    let data;
    try{data=await r.json();}catch(error){
      if(error?.name!=="SyntaxError")throw error;
    }
    if(!current())return;
    if(data?.ok!==true||data.code!=="alive"||
       !["admitted","waiting_room","closed"].includes(data.admission_state)){
      throw Object.assign(new Error("Incomplete runtime heartbeat response"),{code:"heartbeat_response_unavailable"});
    }
    ucrHeartbeatController=null;ucrHeartbeatDeadlineAt=0;
    if(routeProbe&&ucrActiveHeartbeatProbe===routeProbe)ucrActiveHeartbeatProbe=null;
    ucrLastHeartbeatOkAt=Date.now();
    ucrLastHeartbeatOkGeneration=generation;
    // The response has arrived: a slow local device must not be reported as
    // a failed HTTP authorization. Bound restoration separately, using the
    // same request and lifecycle fence. Never extend a local-room grant.
    clearTimeout(heartbeatWatchdog);
    const mediaDeadline=joinedDirectMediaLifetime()?HEARTBEAT_MEDIA_TIMEOUT_MS:
      Math.max(0,Math.min(HEARTBEAT_MEDIA_TIMEOUT_MS,Number.isFinite(claims?.expires)?claims.expires-Date.now():0));
    heartbeatWatchdog=setTimeout(()=>{
      if(!current())return;
      if(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires){
        void endUnverifiedMedia(generation,"Signed session expired during media restoration; capture stopped.");
        return;
      }
      // Invalidate before invoking the owner so a late local completion
      // cannot record success or refresh a replacement session.
      ++heartbeatRequestGeneration;heartbeatWatchdog=null;heartbeatInFlight=false;
      const error=new Error("Media restoration deadline");error.code="local_media_failure";error.stage="heartbeat_restore";
      ucrHandleHeartbeatFailure(generation,error);
      if(sessionActive&&generation===sessionLifecycleGeneration&&!joinedDirectMediaLifetime())
        void endUnverifiedMedia(generation,"Media restoration timed out; capture stopped.");
    },mediaDeadline);
    try{
      if(data.admission_state==="closed"||data.admission_state==="waiting_room"){
        suspendDirectNetworkMedia.generation=null;
        await applyAdmissionState(data.admission_state);
        if(!current())return;
        await applyMediaPolicy(data.media_policy);
        return;
      }
      await applyMediaPolicy(data.media_policy);
      if(!current())return;
      const recovered=await recoverSuspendedDirectMedia(generation,data,request);
      if(!current())return;
      if(!recovered)await applyAdmissionState(data.admission_state);
    }catch(localError){
      if(!current())return;
      // An explicit server status from a nested canonical call stays a
      // server verdict; everything else here is local media restoration.
      const tagged=localError instanceof Error?localError:new Error(String(localError));
      if(typeof tagged.status!=="number"){tagged.code="local_media_failure";tagged.stage=typeof ucrMediaActivationStage==="string"?ucrMediaActivationStage:"activation";}
      throw tagged;
    }
    if(current()&&typeof ucrLocalMediaFailureStreak==="number")ucrLocalMediaFailureStreak=0;
    if(current()&&mediaActive&&e2eeAdapterReady&&typeof refreshLocalRoomEndpointAuthority==="function"){
      refreshLocalRoomEndpointAuthority().catch(e=>{if(current())ui.status.textContent="Encrypted media membership refresh failed: "+e.message;});
    }
    if(current()&&mediaActive&&e2eeAdapterReady){
      syncReceiveSubscriptions().catch(e=>{if(current()&&e2eeAdapterReady)ui.status.textContent="Protected receive subscription unavailable: "+e.message;});
    }
  }catch(error){
    // A failed heartbeat from a retired/replaced session must not invoke the
    // UI's heartbeat_rejected handler and terminate a newer active session.
    const grantExpired=claims&&typeof claims.expires==="number"&&Date.now()>=claims.expires;
    if(current()&&!joinedDirectMediaLifetime()&&grantExpired&&typeof renewLocalRoomGrant==="function"){
      await renewLocalRoomGrant();
      if(!current()||(sessionActive&&Date.now()<claims.expires))return;
    }
    if(current()){
      // Field: a hidden phone had fresh encrypted audio and consent, but one
      // 107 ms HTTPS transport error immediately stopped its tracks. Reuse
      // the same route-probe owner instead of destroying a live peer. The
      // original request watchdog and last admitted heartbeat bound the retry.
      if(!routeProbe&&!suspended&&ucrTransientControlFailure(error)){
        const failedAt=Date.now();
        const deadline=ucrContinuationHeartbeatDeadline(generation,failedAt,now+networkBudget);
        if(deadline!==null&&!ucrActiveHeartbeatProbe){
          ucrActiveHeartbeatProbe={generation,attempt:0,deadline,retryAt:failedAt};
          ucrRecordDiagnostic("HTTPS heartbeat interrupted; retaining current encrypted RTP within authorization deadline","lifecycle");
        }
      }
      throw error;
    }
  }finally{
    if(ucrHeartbeatController===controller){ucrHeartbeatController=null;ucrHeartbeatDeadlineAt=0;}
    if(generation===sessionLifecycleGeneration&&request===heartbeatRequestGeneration){
      clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;heartbeatInFlight=false;
    }
  }
}
// ONE heartbeat owner. The periodic timer, the bounded fast resume after a
// network suspension, the browser "online" event and tab re-show all run this
// tick / failure path, so every outcome is classified exactly once.
function ucrHeartbeatTick(){
  const generation=sessionLifecycleGeneration;
  if(sessionActive&&claims&&!joinedDirectMediaLifetime()&&Date.now()>=claims.expires){
    // A renewal may be in flight when the timer ticks; let it complete
    // within the existing heartbeat authorization watchdog, never publish
    // or capture beyond the watchdog if the signed handoff stalls.
    if(renewLocalRoomGrant.busy)return;
    void renewLocalRoomGrant().then(()=>{
      if(generation!==sessionLifecycleGeneration||!sessionActive)return;
      if(Date.now()>=claims.expires){
        void endUnverifiedMedia(generation,
          "Signed session expired without renewal; media capture stopped.");
      }
    }).catch(()=>endUnverifiedMedia(generation,
      "Signed session renewal rejected; media capture stopped."));
    return;
  }
  heartbeat().catch(e=>ucrHandleHeartbeatFailure(generation,e));
}
// Consecutive local (post-response) media failures; reset by a fully
// processed heartbeat. Bounded so a broken device cannot loop forever.
let ucrLocalMediaFailureStreak=0;
let ucrLocalMediaFailureGeneration=null;
const UCR_LOCAL_MEDIA_FAILURE_LIMIT=3;
function ucrHandleHeartbeatFailure(generation,e){
  if(!sessionActive||generation!==sessionLifecycleGeneration)return;
  // r11: the server confirmed (over this session's authenticated heartbeat)
  // that the other participant explicitly hung up. Terminal: no network
  // recovery, no fresh admission. Timeouts/network loss never carry this code.
  if(e?.code==="call_ended"){void ucrPeerEndedCall(generation);return;}
  // Re-authorize before a rejected heartbeat when the room's grant expired.
  // Never allow an old response to retain capture after a newer Leave.
  const expired=claims&&typeof claims.expires==="number"&&Date.now()>=claims.expires;
  if(!joinedDirectMediaLifetime()&&e?.code==="heartbeat_rejected"&&expired&&typeof renewLocalRoomGrant==="function"){
    void renewLocalRoomGrant().then(()=>{
      if(generation!==sessionLifecycleGeneration||!sessionActive)return;
      heartbeat().catch(()=>endUnverifiedMedia(generation,"Conference authorization could not be verified; media capture stopped."));
    }).catch(()=>endUnverifiedMedia(generation,"Conference access ended by host or server policy."));
    return;
  }
  // The server ALREADY admitted this heartbeat; the failure happened while
  // restoring local media (capture, MLS restore, offer, transforms). That is
  // not an authorization verdict: suspend under the retained joined authority
  // and retry, and only after a bounded streak re-enter through canonical
  // fresh admission (never with the same grant, never silently).
  if(e?.code==="local_media_failure"){
    if(ucrLocalMediaFailureGeneration!==generation){
      ucrLocalMediaFailureGeneration=generation;
      ucrLocalMediaFailureStreak=0;
    }
    ucrLocalMediaFailureStreak++;
    if(typeof ucrCountRecovery==="function")ucrCountRecovery("localMediaFailures",e.stage||"activation");
    ucrRecordDiagnostic("Local media restore failed after admitted heartbeat ("+ucrLocalMediaFailureStreak+"/"+UCR_LOCAL_MEDIA_FAILURE_LIMIT+")","lifecycle");
    if(ucrLocalMediaFailureStreak<UCR_LOCAL_MEDIA_FAILURE_LIMIT){
      if(suspendDirectNetworkMedia(generation))return;
      scheduleWebRtcRetry(true);
      return;
    }
    void endUnverifiedMedia(generation,"Media could not be restored on this device; reopening the call.",true);
    return;
  }
  const transient=ucrTransientControlFailure(e);
  if(e?.code==="heartbeat_response_unavailable")
    ucrRecordDiagnostic("HTTPS heartbeat response incomplete","http");
  if(e?.status===429&&Number.isFinite(e.retryAfterMs)&&e.retryAfterMs>0)
    ucrHeartbeatBackoff={generation,until:Date.now()+e.retryAfterMs};
  const probe=ucrActiveHeartbeatProbe?.generation===generation?ucrActiveHeartbeatProbe:null;
  if(probe){
    if(transient&&Date.now()<probe.deadline){
      const delay=UCR_RESUME_PROBE_MS[Math.min(probe.attempt++,UCR_RESUME_PROBE_MS.length-1)];
      const notBefore=ucrHeartbeatBackoff.generation===generation?ucrHeartbeatBackoff.until:0;
      probe.retryAt=Math.max(Date.now()+delay+Math.floor(Math.random()*121),notBefore);
      ucrScheduleSuspendedResume(generation,0,probe);
      return;
    }
    ucrActiveHeartbeatProbe=null;
  }
  if(suspendDirectNetworkMedia.generation===generation&&transient)ucrNoteSuspendedHeartbeatFailure(e);
  if(transient&&suspendDirectNetworkMedia(generation))return;
  const fresh=joinedDirectMediaLifetime()&&e?.code==="heartbeat_session_lost";
  const reason=e?.code==="heartbeat_join_superseded"?"This call is already open in another session.":
    e?.code==="heartbeat_rejected"?"Conference access ended by host or server policy.":
    fresh?"The previous media connection has expired.":"Conference authorization could not be verified; media capture stopped.";
  void endUnverifiedMedia(generation,reason,transient||fresh);
}
// Bounded fast resume after a network suspension: probe the SAME heartbeat
// tick at 1, 2, 4, 4, ... s instead of waiting up to a full interval (15 s).
// Stops as soon as the suspension is released or the session changes; no
// request is sent while the browser reports offline.
const UCR_RESUME_PROBE_MS=[1000,2000,4000];
let ucrResumeTimer=null;
function ucrScheduleSuspendedResume(generation,attempt=0,probe=null){
  if(ucrResumeTimer){clearTimeout(ucrResumeTimer);ucrResumeTimer=null;}
  if(probe){
    ucrResumeTimer=setTimeout(()=>{
      ucrResumeTimer=null;
      if(!sessionActive||generation!==sessionLifecycleGeneration||ucrActiveHeartbeatProbe!==probe)return;
      if(Date.now()>=probe.deadline){
        ucrActiveHeartbeatProbe=null;
        if(!suspendDirectNetworkMedia(generation))
          void endUnverifiedMedia(generation,"Conference authorization timed out; media capture stopped.",true);
      }else if(typeof navigator!=="undefined"&&!navigator.onLine){
        probe.retryAt=probe.deadline;
        ucrScheduleSuspendedResume(generation,0,probe);
      }else if(!heartbeatInFlight)ucrHeartbeatTick();
    },Math.max(0,Math.min(probe.deadline,probe.retryAt)-Date.now()));
    return;
  }
  ucrResumeTimer=setTimeout(()=>{
    ucrResumeTimer=null;
    if(!sessionActive||generation!==sessionLifecycleGeneration||
       suspendDirectNetworkMedia.generation!==generation)return;
    if(!heartbeatInFlight&&(typeof navigator==="undefined"||navigator.onLine)){
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("resumeProbes","suspended");
      ucrHeartbeatTick();
    }
    ucrScheduleSuspendedResume(generation,attempt+1);
  },UCR_RESUME_PROBE_MS[Math.min(attempt,UCR_RESUME_PROBE_MS.length-1)]);
}
// While suspended, every failed resume probe used to return silently, so a
// dump showed no events for the whole outage (field 2026-12-10: 222 s; 2026-12-11:
// 30 s after "online"). Record the outcome class, rate-limited to one line per
// 30 s per suspension, so a hung control connection is told apart from a
// refused one. Counters only; no request content.
const ucrSuspendedHeartbeat={since:0,failures:0,notedAt:0};
function ucrNoteSuspendedHeartbeatFailure(e){
  const s=ucrSuspendedHeartbeat,now=Date.now(),since=suspendDirectNetworkMedia.since||now;
  if(s.since!==since){s.since=since;s.failures=0;s.notedAt=0;}
  s.failures++;
  if(s.notedAt&&now-s.notedAt<30000)return;
  s.notedAt=now;
  const kind=typeof e?.status==="number"?"HTTP "+e.status:
    (e?.name==="TimeoutError"||e?.name==="AbortError")?"timeout":e instanceof TypeError?"network error":"error";
  ucrRecordDiagnostic("Heartbeat still failing while suspended: "+kind+" (failure "+s.failures+", "+
    Math.round((now-since)/1000)+" s since suspension, online="+(typeof navigator==="undefined"||navigator.onLine)+")","lifecycle");
}
// Canonical Device registration belongs before signed Join issuance. A host
// with independent Device/Trust authority may also verify the already-registered
// signer before redeeming a join grant. NEVER promote the fragment to Device
// registration authority: inspect/approve MUST authenticate independently.
async function prepareCanonicalDeviceAfterJoin(generation,beforeJoin=false){
  const current=()=>generation===sessionLifecycleGeneration&&
    (beforeJoin?!sessionActive:sessionActive);
  // Never invoke host enrollment code after Leave / session retirement.
  if(!current())throw new Error("Device enrollment completed after conference session retired");
  if(!claims.device_id)throw new Error("Canonical Device identifier is required for trusted enrollment");
  let prepare=window.ucrPrepareCanonicalDevice;
  const authority=window.ucrCanonicalDeviceAuthority;
  // A legacy explicit one-argument hook may REGISTER a Device and silently
  // ignore requireExistingTrust. It is allowed ONLY before Join. Once the
  // server accepted Join, inspection must use the canonical authenticated
  // authority and never invoke a caller-supplied enrollment override.
  if(!beforeJoin&&!authority){
    throw new Error("Authenticated canonical Device/Trust authority required after Join");
  }
  // The room commit already proved this signer and returned the confirming
  // trust image with the grant. A seconds-fresh receipt for this session is
  // enough before redeeming the grant. After Join, the canonical descriptor
  // is still read once so a revocation lands before media, without another
  // Ed25519 ceremony. A pasted grant has no receipt and falls through.
  if(authority&&typeof localRoomTrustReceipt!=="undefined"&&localRoomTrustReceipt&&
     localRoomTrustReceipt.deviceId===claims.device_id&&
     localRoomTrustReceipt.sessionId===claims.session_id&&
     typeof localRoomTrustReceipt.checkedAt==="number"&&
     Date.now()-localRoomTrustReceipt.checkedAt<60000){
    if(beforeJoin){
      requireCanonicalMediaHostReady();
      return;
    }
    const inspected=await authority.inspect({
      tenantId:claims.tenant_id,
      namespaceId:claims.namespace_id??null,
      deviceId:claims.device_id,
      participantId:claims.participant_id,
      callId:claims.call_id,
      sessionId:claims.session_id
    });
    if(!current())throw new Error("Device enrollment completed after conference session retired");
    const approved=localRoomTrustReceipt.publicKey;
    const currentKey=inspected&&inspected.activeKey&&inspected.activeKey.publicKey;
    // A missing or malformed descriptor must never count as a matching
    // canonical trust receipt. Fail closed even if the key IDs coincide.
    let sameKey=approved instanceof Uint8Array&&currentKey instanceof Uint8Array&&
      approved.length===32&&currentKey.length===32;
    if(sameKey){
      let difference=0;
      for(let i=0;i<32;i++)difference|=approved[i]^currentKey[i];
      sameKey=difference===0;
    }
    if(!inspected||inspected.deviceRevoked||!inspected.deviceActive||!inspected.activeKey||
       (localRoomTrustReceipt.keyId&&inspected.activeKey.keyId!==localRoomTrustReceipt.keyId)||
       !sameKey){
      throw new Error("canonical Device revoked or trust unavailable");
    }
    requireCanonicalMediaHostReady();
    return;
  }
  if(authority&&(!beforeJoin||typeof prepare!=="function")){
    // The host must provide independently authenticated Device/Trust
    // authority. Only the local protected signer is provided by UCR itself.
    // Never create canonical Device trust from a realtime join fragment.
    const module=await import("./endpoint-media/reference_browser_media_installer.js");
    if(!current()){
      throw new Error("Device enrollment completed after conference session retired");
    }
    if(typeof module.createUcrCanonicalDevicePreparation!=="function"||
       typeof module.createUcrBrowserProtectedDeviceVault!=="function"){
      throw new Error("Canonical Device enrollment runtime unavailable");
    }
    if(!window.ucrProtectedDeviceKeyVault){
      window.ucrProtectedDeviceKeyVault=module.createUcrBrowserProtectedDeviceVault();
    }
    prepare=module.createUcrCanonicalDevicePreparation(
      authority,window.ucrProtectedDeviceKeyVault);
    // Preserve explicit pre-Join enrollment, but post-Join ALWAYS use the
    // independently authenticated, inspection-only canonical preparation.
    if(beforeJoin)window.ucrPrepareCanonicalDevice=prepare;
  }
  if(typeof prepare!=="function")return;
  await prepare(Object.freeze({
    tenantId:claims.tenant_id,
    namespaceId:claims.namespace_id??null,
    deviceId:claims.device_id,
    participantId:claims.participant_id,
    callId:claims.call_id,
    sessionId:claims.session_id
  }),!beforeJoin);
  if(!current()){
    throw new Error("Device enrollment completed after conference session retired");
  }
  // Enrollment success is not proof of signing authority. The independently
  // authorized media resolver validates device key, MLS epoch and revocation.
  requireCanonicalMediaHostReady();
}
async function join(){
  ucrSetMediaActivationStage("PREFLIGHT");
  if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("Join requested","lifecycle");
  if(signedGrantRetired){
    ui.state.textContent="Access ended";
    ui.status.textContent="This session grant has ended. Open a fresh authorized call link.";
    ui.join.disabled=true;
    return;
  }
  if(Date.now()<claims.not_before){scheduleWaitingRoom();return;}
  // Every fresh Join owns its local loss window; never mix earlier calls.
  for(const metric of Object.keys(e2eeV2LossCounters))e2eeV2LossCounters[metric]=0;
  // A signed join URL alone does not provision an authorized media signer.
  // Reject before opening a realtime session/heartbeat when the host omitted
  // the canonical Device media authority; the user may retry after setup.
  const preflightGeneration=sessionLifecycleGeneration,preflightToken=token;
  try{
    await installFirstPartyDeviceAuthority();
    requireCanonicalMediaHostReady();
    // Auto-Join verifies the accepted media kind first. If the user instead
    // presses Join manually with an existing authenticated Direct Call handoff,
    // recover the SAME canonical consent rather than silently forcing
    // camera-unavailable from the unverified default. Never infer video from
    // saved preferences or the signed media fragment alone.
    if(claims?.call_id?.startsWith("fp-m-")&&firstPartyAcceptedMediaKind===null){
      const hintedCall=sessionStorage.getItem("ucrFirstPartyDirectCall");
      if(/^fp-[av]-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(hintedCall||""))
        await verifyFirstPartyAutoJoinHandoff(hintedCall,claims);
    }
    prewarmAuthorizedMediaRuntime();
    try{await ucrBindDiagnosticHistory();}catch(_){}
  }
  catch(error){
    if(signedGrantRetired||preflightGeneration!==sessionLifecycleGeneration||
       preflightToken!==token)return;
    ui.state.textContent="Secure media unavailable";
    ui.status.textContent=error.message;
    ui.join.disabled=false;
    return;
  }
  // Leave or the retiring grant's watchdog may have fired while imports or
  // first-party authority initialization were pending. Never resurrect it.
  if(signedGrantRetired||preflightGeneration!==sessionLifecycleGeneration||
     preflightToken!==token)return;
  const generation=++sessionLifecycleGeneration;
  try{
    ui.join.disabled=true;ui.state.textContent="Joining";ui.status.textContent="Confirming independently authorized Device trust…";
    // A pre-existing canonical host may register/restore the Device while the
    // realtime session is still absent. Join URL is not an enrollment grant.
    await prepareCanonicalDeviceAfterJoin(generation,true);
    if(generation!==sessionLifecycleGeneration)return;
    ui.status.textContent="Authenticating signed session grant…";
    ucrSetMediaActivationStage("REALTIME_JOIN");
    const r=await ucrJoinRealtime(generation);const data=await r.json();
    if(generation!==sessionLifecycleGeneration)return;
    if(!data.ok)throw new Error(data.message||"Join rejected");
    if(!Number.isSafeInteger(data.session_sequence)||data.session_sequence<=0)
      throw new Error("Join was not bound to a valid canonical session generation");
    activeSessionSequence=data.session_sequence;
    sessionActive=true;ui.leave.disabled=false;ui.privacyMode.disabled=true;
    // Freeze the selected transport for the entire Join, including retries.
    ui.joinedPrivacyMode=ui.privacyMode.value;
    if(typeof ucrResetIceGather==="function")ucrResetIceGather(null,ui.joinedPrivacyMode);
    // Complete approved enrollment/recovery before media admission can prompt
    // for camera/microphone. This is not authorized by the URL alone.
    await prepareCanonicalDeviceAfterJoin(generation);
    if(generation!==sessionLifecycleGeneration)return;
    await applyMediaPolicy(data.media_policy);
    if(generation!==sessionLifecycleGeneration)return;
    // Overlap Welcome/context/restore with remaining Join admission work
    // and later ICE. ensureEndpointMlsReady is single-flight.
    if(data.admission_state==="admitted"&&typeof ensureEndpointMlsReady==="function")
      void ensureEndpointMlsReady().catch(()=>{});
    const handoff=pendingRenewalHandoff;
    if(handoff&&handoff.generation===generation&&handoff.token===token){
      // A successful replacement Join is independently authenticated only
      // after the canonical Device/Trust inspection and media policy checks.
      // Never let the retiring grant's expiry kill this fresh authorization.
      // A stalled MLS/WebRTC startup remains bounded by the NEW signed grant.
      const newGrantDeadlineMs=Math.max(0,Math.min(
        HEARTBEAT_AUTH_TIMEOUT_MS,claims.expires-Date.now()));
      if(newGrantDeadlineMs===0)throw new Error("Renewed Join expired before media startup");
      armMediaStartupWatchdog(generation,handoff.token,newGrantDeadlineMs);
      handoff.trusted=true;
    }
    if(data.expires_at_unix_ms)ui.expires.textContent=new Date(data.expires_at_unix_ms).toLocaleTimeString();
    const interval=Math.max(5000,Number(data.heartbeat_interval_ms||15000));
    ucrHeartbeatCadenceMs=interval;
    heartbeatTimer=setInterval(ucrHeartbeatTick,interval);
    await applyAdmissionState(data.admission_state);
  }catch(e){
    if(generation!==sessionLifecycleGeneration)return;
    if(e.code==="waiting_room"&&!sessionActive){scheduleEntryRetry();return;}
    // The server may already have accepted the join when MLS or admission
    // activation fails. Never leave heartbeat, camera or an authorized
    // session running behind a misleading "Rejected" Join button.
    const category=typeof ucrDiagnosticReason==="function"
      ?ucrDiagnosticReason(e.message):"MEDIA_ACTIVATION_FAILURE";
    if(typeof ucrRememberFailure==="function")ucrRememberFailure(category);
    if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("Join failed at "+ucrMediaActivationStage+": "+category,"lifecycle");
    const firstPartyMediaGrant=claims?.call_id?.startsWith("fp-m-")===true;
    // Realtime Join is one-time. Once the server accepted it, even a failed
    // MLS/ICE activation followed by Leave requires a FRESH grant from /start.
    // A terminal 401 at /join likewise must never suggest replaying its token.
    const needsFreshFirstPartyGrant=firstPartyMediaGrant&&
      (sessionActive||(ucrMediaActivationStage==="REALTIME_JOIN"&&[401,403,404].includes(e?.status)));
    if(sessionActive){
      try{await leave({retireGrant:false});}catch(cleanupError){
        // Local revocation must precede any best-effort remote Leave.
        ++sessionLifecycleGeneration;++mediaCaptureGeneration;
        mediaActive=false;sessionActive=false;
        retireEndpointMlsState();teardownPeer();stopLocalCapture();
        if(heartbeatTimer){clearInterval(heartbeatTimer);heartbeatTimer=null;}
        ui.leave.disabled=true;ui.privacyMode.disabled=false;
      }
    }
    if(needsFreshFirstPartyGrant){
      // A failed accepted Join never silently hangs up the parent Direct
      // Call. /start inspects it through the canonical BFF, then requests a
      // fresh Device-bound signed Join if that Call is still ACTIVE.
      signedGrantRetired=true;
      ucrShowFreshFirstPartyAdmission();
      return;
    }
    const grantExpired=claims&&typeof claims.expires==="number"&&Date.now()>=claims.expires;
    if(grantExpired)signedGrantRetired=true;
    ui.state.textContent="Rejected";
    ui.status.textContent=grantExpired
      ?"Срок ссылки входа истёк. Откройте новое приглашение или вернитесь на страницу начала звонка."
      :(typeof ucrJoinFailureMessage==="function"?ucrJoinFailureMessage(e):String(e&&e.message||e));
    ui.join.disabled=signedGrantRetired||grantExpired;
  }finally{
    // SDP negotiation may finish while the encrypted DataChannel and MLS
    // adapter are still pending. Keep the deadline armed across asynchronous
    // WebRTC retries until the endpoint E2EE adapter is actually ready.
    if(!sessionActive||!mediaActive||e2eeAdapterReady)
      cancelMediaStartupWatchdog(generation);
    // An already-expired new grant must not keep physical capture when a
    // fast media-startup path cancels its watchdog before the timer fires.
    if(generation===sessionLifecycleGeneration&&sessionActive&&
       claims&&!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)
      void endUnverifiedMedia(generation,
        "Renewed Join expired during media startup; local capture stopped.");
  }
}
// Realtime Join with the same bounded transient-gateway retry as MLS
// admission (100 ms, x1.25 backoff, at most UCR_TRANSIENT_GATEWAY_RETRIES).
// A repeated Join is re-authenticated by the canonical server; an already
// joined session answers with its normal conflict, never a second session.
async function ucrJoinRealtime(generation){
  let retryDelayMs=100;
  for(let attempt=0;;attempt++){
    try{return await api("/v1/realtime/join",body());}
    catch(error){
      if(!ucrTransientGatewayFailure(error)||attempt>=UCR_TRANSIENT_GATEWAY_RETRIES||
         generation!==sessionLifecycleGeneration)throw error;
      await new Promise(resolve=>setTimeout(resolve,retryDelayMs));
      if(generation!==sessionLifecycleGeneration)throw error;
      retryDelayMs=Math.min(450,Math.round(retryDelayMs*1.25));
    }
  }
}
function scheduleEntryRetry(){
  if(signedGrantRetired){ui.join.disabled=true;return;}
  if(Date.now()>=claims.expires){fail("Join grant has expired");return;}
  ui.state.textContent="Waiting";ui.join.disabled=true;ui.status.textContent=waitCopy("waitingEntry");
  if(entryRetryTimer)clearTimeout(entryRetryTimer);
  entryRetryTimer=setTimeout(()=>{entryRetryTimer=null;join();},ENTRY_RETRY_MS);
}
async function ucrPeerEndedCall(generation){
  if(!sessionActive||generation!==sessionLifecycleGeneration)return;
  ucrRecordDiagnostic("Server reported call_ended (explicit hangup by the other participant)","lifecycle");
  if(typeof ucrCallStateOwner!=="undefined")ucrCallStateOwner.peerEnded=true;
  signedGrantRetired=true;
  // Media-only retirement: the parent Call is already terminal on the server;
  // leave() confirms it through the canonical BFF owner and stops capture.
  try{await leave({retireGrant:false});}catch(_){}
  if(generation+1!==sessionLifecycleGeneration)return;
  if(typeof ucrMarkCallEnded==="function")ucrMarkCallEnded(true);
}
async function endUnverifiedMedia(generation,message,autoRecover=false){
  if(!sessionActive||generation!==sessionLifecycleGeneration)return;
  const grantExpired=claims&&typeof claims.expires==="number"&&Date.now()>=claims.expires;
  const firstPartyMediaGrant=claims?.call_id?.startsWith("fp-m-")===true;
  // Loss of verified admission is terminal for this signed grant. A hung
  // heartbeat or Leave must never allow same-token Join to regain media.
  // Media authorization failure is not an authenticated user Hangup.
  // Preserve the parent Direct Call for fresh Device-bound recovery.
  ucrRecordDiagnostic("Automatic media retirement: "+String(message||"Authorization ended."),"lifecycle");
  signedGrantRetired=true;
  if(autoRecover&&firstPartyMediaGrant&&typeof ucrRememberRecoveryDevices==="function")ucrRememberRecoveryDevices();
  const cleanup=leave({retireGrant:!firstPartyMediaGrant,networkRecovery:autoRecover&&firstPartyMediaGrant});
  const status=String(message||"Authorization ended.")+" Open a fresh authorized call link.";
  ui.state.textContent="Access ended";ui.status.textContent=status;
  // A transient network failure must not block recovery behind remote cleanup.
  // leave() has already fenced capture and advances the lifecycle synchronously.
  // For this path, bounded exact-session cleanup must finish before navigation.
  const terminalOutcome=autoRecover&&firstPartyMediaGrant
    ?await Promise.race([cleanup,new Promise(resolve=>setTimeout(()=>resolve(null),11000))])
    :await cleanup;
  if(generation+1!==sessionLifecycleGeneration)return;
  if(terminalOutcome==="terminal-confirmed"||terminalOutcome==="terminal-pending")return;
  ui.state.textContent="Access ended";
  ui.join.disabled=signedGrantRetired||grantExpired;
  if(firstPartyMediaGrant){
    // A retired one-time grant remains retired; /start performs fresh
    // canonical Call and Device authorization before granting media again.
    signedGrantRetired=true;
    ucrShowFreshFirstPartyAdmission(autoRecover);
    return;
  }
  if(signedGrantRetired)return;
  ui.status.textContent=status;
}
// Only the one-time encrypted media grant is rejected. A canonical Direct
// Call remains ACTIVE and must not be hung up by a WebRTC 401/403: the BFF
// owner on /start can then inspect it and issue fresh Device-bound admission.
async function retireRejectedFirstPartyMedia(generation){
  if(generation!==sessionLifecycleGeneration||!sessionActive)return;
  signedGrantRetired=true;
  try{
    // Locally fence capture and remote media before waiting on HTTP cleanup.
    // retireGrant:false is intentional: leave() otherwise hangs up the parent
    // Direct Call for both users, preventing any authorized recovery.
    const terminalOutcome=await leave({retireGrant:false});
    if(terminalOutcome==="terminal-confirmed"||terminalOutcome==="terminal-pending")return;
  }catch(_){
    // The canonical Leave already revokes local capture synchronously.
    // Failure to acknowledge remote cleanup never authorizes old-grant reuse.
  }
  if(generation+1!==sessionLifecycleGeneration||sessionActive)return;
  signedGrantRetired=true;
  ucrShowFreshFirstPartyAdmission(true);
}
async function hangupFirstPartyDirectCall(callId){
  const result=await confirmFirstPartyDirectCallStop(callId,false);
  if(result!=="terminal-confirmed")throw new Error("Canonical Direct Call stop was not confirmed");
}
// The same authenticated BFF boundary owns explicit Hangup and terminal-only
// acknowledgement. Automatic retirement may NEVER terminate an active Call.
async function confirmFirstPartyDirectCallStop(callId,terminalOnly){
  const host=firstPartyCanonicalHttpHost||window.ucrCanonicalDeviceAuthority;
  if(!host||!/^fp-[av]-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(callId||"")){
    throw new Error("Authenticated first-party Call authority unavailable");
  }
  let user;
  try{
    user=await host.resumeAuthenticatedDevice();
  }catch(error){
    if(!/HTTP 401\b/.test(String(error?.message||error)))throw error;
    const reauthenticate=window.ucrRefreshFirstPartyDeviceSession;
    if(typeof reauthenticate!=="function")throw error;
    await reauthenticate();
    user=await host.resumeAuthenticatedDevice();
  }
  if(!claims||user.tenantId!==claims.tenant_id||
     user.namespaceId!==(claims.namespace_id??null)||
     user.participantId!==claims.participant_id||
     user.deviceId!==claims.device_id){
    throw new Error("Authenticated Device changed before Call Hangup");
  }
  const before=await host.getDirectCall(user,callId);
  if(!before||before.callId!==callId||!Number.isSafeInteger(before.revision)||before.revision<0){
    throw new Error("Canonical Direct Call revision unavailable");
  }
  if(terminalOnly&&before.state!=="terminated")return "not-terminal";
  if(before.state!=="terminated"&&!["active","reconnecting"].includes(before.state)){
    throw new Error("Canonical Direct Call is not active or terminal");
  }
  // The BFF Hangup is idempotent for a terminal Call and awaits the exact
  // derived media Call's provider-close/placement acknowledgement.
  try{
    const result=await host.signalDirectCall(user,{
      callId,expectedRevision:before.revision,action:"hangup"
    });
    if(!result||result.callId!==callId||result.state!=="terminated"||
       (before.state==="terminated"
         ?result.revision!==before.revision
         :result.revision<=before.revision)){
      throw new Error("Canonical Direct Call stop was not confirmed");
    }
    return "terminal-confirmed";
  }catch(error){
    if(terminalOnly&&before.state==="terminated")return "terminal-pending";
    throw error;
  }
}
async function leave(){
  if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("Leave requested","lifecycle");
  ucrRecordDiagnostic(arguments[0]?.retireGrant===false?"Media-only retirement":"Explicit or terminal Leave","lifecycle");
  if(sessionActive&&arguments[0]?.retireGrant!==false)ucrPersistMediaDiagnostics(true);
  cancelSoftNetworkGrace();
  const wasActive=sessionActive;
  // DOM click events must never opt out of grant retirement.
  const options=arguments[0];
  const retireGrant=!(options&&options.retireGrant===false);
  if(wasActive)ucrFreezePreLeaveSnapshot();
  const leavingClaims=wasActive?body():null;
  const leavingToken=token;
  const leavingSequence=activeSessionSequence;
  const leavingOfferId=startWebRtc.offerId;
  const firstPartyDirectMedia=claims?.call_id?.startsWith("fp-m-")===true;
  const isFirstPartyDirectCall=retireGrant&&firstPartyDirectMedia;
  const directCallId=firstPartyDirectMedia
    ?sessionStorage.getItem("ucrFirstPartyDirectCall"):null;
  cancelMediaStartupWatchdog();
  // A late Leave from this grant must never compete with another Join using
  // the same session identity. Explicit Leave retires; retryable local failures do not.
  if(retireGrant){
    signedGrantRetired=true;
    try{const key=ucrRecoveryDeviceKey();if(key)sessionStorage.removeItem(key);}catch(_){}
    if(isFirstPartyDirectCall&&directCallId){
      try{
        const key="ucr.first-party.active-call.v1";
        const hint=JSON.parse(sessionStorage.getItem(key)||"null");
        const binding=window.ucrFirstPartyAuthenticatedBinding;
        if(hint&&binding&&hint.callId===directCallId&&
           hint.scope===JSON.stringify([binding.tenantId,binding.namespaceId,binding.participantId,binding.deviceId]))
          sessionStorage.setItem(key,JSON.stringify({...hint,stopRequested:true}));
      }catch(_){}
    }
  }
  activeSessionSequence=0;
  sessionActive=false; // Revoke local authority before any awaited cleanup.
  // Invalidate late joins, heartbeats and permission prompts synchronously.
  ++sessionLifecycleGeneration;++mediaCaptureGeneration;++heartbeatRequestGeneration;mediaActive=false;
  const leaveGeneration=sessionLifecycleGeneration;
  ucrHeartbeatController?.abort();ucrHeartbeatController=null;ucrHeartbeatDeadlineAt=0;
  ucrActiveHeartbeatProbe=null;
  clearTimeout(ucrResumeTimer);ucrResumeTimer=null;
  clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;heartbeatInFlight=false;
  // Stop session-bound polls before any await so a peer Hangup cannot 409
  // in-flight telemetry or start a second retirement.
  if(typeof stopAdaptiveMediaMonitoring==="function")stopAdaptiveMediaMonitoring();
  if(typeof stopActiveSpeakerMonitoring==="function")stopActiveSpeakerMonitoring();
  if(typeof stopRoomViewingCopy==="function")stopRoomViewingCopy();
  if(reactionTimer){clearInterval(reactionTimer);reactionTimer=null;}
  if(chatTimer){clearInterval(chatTimer);chatTimer=null;}
  retireEndpointMlsState();
  if(heartbeatTimer){clearInterval(heartbeatTimer);heartbeatTimer=null;}
  if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
  // Device tracks must stop before the first await on explicit Leave.
  teardownPeer();
  stopLocalCapture();
  // Stop screen tracks synchronously, even if remote cleanup never resolves.
  if(screenStream){screenStream.getTracks().forEach(track=>track.stop());screenStream=null;setScreenUi(false);}
  // Capture is already stopped. A terminal parent Call owns provider cleanup;
  // do not send Close/Leave with its already revoked media bearer.
  let terminalOutcome=null;
  if(firstPartyDirectMedia&&!retireGrant&&directCallId&&!options?.networkRecovery){
    try{
      terminalOutcome=await confirmFirstPartyDirectCallStop(directCallId,true);
    }catch(_){}
    if(leaveGeneration!==sessionLifecycleGeneration)return;
    if(terminalOutcome==="terminal-confirmed"||terminalOutcome==="terminal-pending"){
      signedGrantRetired=true;
      if(sessionStorage.getItem("ucrFirstPartyDirectCall")===directCallId){
        sessionStorage.removeItem("ucrFirstPartyDirectCall");
        sessionStorage.removeItem("ucrFirstPartyJoinPrefs");
      }
      ucrRecordDiagnostic(terminalOutcome==="terminal-confirmed"
        ?"Canonical terminal Call cleanup confirmed":"Canonical Call ended; provider cleanup pending","lifecycle");
    }
  }
  const terminalCall=terminalOutcome==="terminal-confirmed"||terminalOutcome==="terminal-pending";
  // Local grant retirement alone is not proof of server-side revocation.
  if(!isFirstPartyDirectCall&&!terminalCall&&leavingOfferId&&leavingClaims){
    try{await closeServerPeer(false,leavingOfferId,leavingClaims,leavingToken);}catch(_){}
  }
  let remoteStopConfirmed=!wasActive||!leavingClaims||leavingSequence<=0;
  if(terminalCall){
    remoteStopConfirmed=terminalOutcome==="terminal-confirmed";
  }else if(isFirstPartyDirectCall){
    if(directCallId){
      ui.status.textContent="Завершаем защищённый вызов и подтверждаем закрытие медиасессии…";
      try{
        await hangupFirstPartyDirectCall(directCallId);
        remoteStopConfirmed=true;
        if(sessionStorage.getItem("ucrFirstPartyDirectCall")===directCallId){
          sessionStorage.removeItem("ucrFirstPartyDirectCall");
          sessionStorage.removeItem("ucrFirstPartyJoinPrefs");
        }
      }catch(_){
        remoteStopConfirmed=false;
        // The local capture is already stopped. Best-effort exact-session Leave
        // is still useful if BFF Hangup failed before revocation; it does not
        // count as confirmation that the whole Direct Call has stopped.
        if(wasActive&&leavingClaims&&leavingSequence>0){
          try{
            await api("/v1/realtime/leave",{
              ...leavingClaims,expected_session_sequence:leavingSequence
            });
          }catch(__){}
        }
      }
    }else{
      remoteStopConfirmed=false;
      if(wasActive&&leavingClaims&&leavingSequence>0){
        try{
          await api("/v1/realtime/leave",{
            ...leavingClaims,expected_session_sequence:leavingSequence
          });
        }catch(_){}
      }
    }
  }else if(wasActive&&leavingClaims&&leavingSequence>0){
    if(leaveGeneration!==sessionLifecycleGeneration)return;
    ui.status.textContent="Закрываем медиасессию на сервере…";
    try{
      await api("/v1/realtime/leave",{
        ...leavingClaims,expected_session_sequence:leavingSequence
      },undefined,false,leavingToken);
      remoteStopConfirmed=true;
    }catch(_){}
  }
  if(!remoteStopConfirmed&&typeof ucrRecordDiagnostic==="function"){
    ucrRecordDiagnostic("Local capture stopped; server provider-close confirmation unavailable","lifecycle");
  }
  // The remote Close/Leave may finish after a replacement Join has already
  // installed new tracks, timers and authority. Only the lifecycle that began
  // this cleanup may finalize shared browser state.
  if(leaveGeneration!==sessionLifecycleGeneration)return;
  if(options?.networkRecovery){refreshLocalMediaControls();return terminalOutcome;}
  ui.privacyMode.disabled=false;
  sessionActive=false;mediaActive=false;handRaised=false;reactionCursor=0;reactionPollInFlight=false;chatCursor=0;chatPollInFlight=false;pendingChatPayload=null;stopAdaptiveMediaMonitoring();stopActiveSpeakerMonitoring();ui.handToggle.textContent="Raise hand";ui.leave.disabled=true;ui.micToggle.disabled=true;ui.cameraToggle.disabled=true;ui.screenToggle.disabled=true;ui.handToggle.disabled=true;ui.reactionSend.disabled=true;if(reactionTimer){clearInterval(reactionTimer);reactionTimer=null;}if(chatTimer){clearInterval(chatTimer);chatTimer=null;}
  if(heartbeatTimer)clearInterval(heartbeatTimer);if(waitTimer)clearTimeout(waitTimer);if(entryRetryTimer)clearTimeout(entryRetryTimer);if(streamRetryTimer)clearTimeout(streamRetryTimer);if(streamAbort)streamAbort.abort();
  // Local capture is retired synchronously. A "Left" confirmation is shown
  // only after the canonical BFF/Realtime owner confirms provider cleanup.
  if(leaveGeneration===sessionLifecycleGeneration){
    ui.state.textContent=remoteStopConfirmed?"Left":"Local media stopped";
    ui.status.textContent=remoteStopConfirmed
      ?(isFirstPartyDirectCall||terminalCall
        ?"Вызов завершён. Сервер подтвердил закрытие медиасессии."
        :"Сеанс конференции закрыт. Сервер подтвердил закрытие медиасессии.")
      :"Локальные камера и микрофон выключены. Сервер пока не подтвердил закрытие медиасессии; повторная очистка продолжается. Этот сеанс нельзя использовать повторно.";
    if(terminalCall&&!remoteStopConfirmed){
      ui.state.textContent="Ended";
      ui.status.textContent="Вызов завершён. Камера и микрофон выключены. Серверная очистка ещё не подтверждена.";
    }
    ui.join.disabled=signedGrantRetired;
    // A terminal Call this side did not hang up was ended by the peer.
    if((retireGrant||terminalCall)&&typeof ucrMarkCallEnded==="function")
      ucrMarkCallEnded(!retireGrant&&(terminalCall||ucrCallStateOwner.peerEnded));
  }
  return terminalOutcome;
}
function scheduleWaitingRoom(){
  if(signedGrantRetired){ui.join.disabled=true;return true;}
  const delay=claims.not_before-Date.now();
  if(delay<=0){ui.state.textContent="Ready";ui.status.textContent="Signed grant active. Ready to join.";ui.join.disabled=false;return false;}
  ui.state.textContent="Waiting";ui.join.disabled=true;ui.status.textContent=waitCopy("waitingScheduled");
  if(waitTimer)clearTimeout(waitTimer);
  waitTimer=setTimeout(()=>{waitTimer=null;ui.join.disabled=false;join();},delay);
  return true;
}
// The server projects accepted sources from the canonical Call; the browser can
// only select within that bounded, authorized roster. No second roster/room owner.
// This reference UI has one remote video canvas: exactly one video source at a time.
// Honest call state from the canonical receive roster; no second presence or
// recovery owner. A Direct Call peer that is temporarily out of the call
// (media-only retirement, network recovery) leaves an empty roster: this
// side must not keep showing a bare "Connected" with zero inbound media.
// Field dump 2026-12-09: PC showed "Connected" for ~167 s after the phone left.
// r11: the ONE owner of the user-facing call state (#ucr-call-state). Local
// only, never sent anywhere. Computed from authenticated, decrypted media
// counters (frames that passed WASM signature/AEAD/anti-replay), never from
// ICE state alone. At most four states. Existing #state/#status writers stay
// as detailed diagnostics; this owner does not write them (except the
// final peer-ended status line in ucrMarkCallEnded).
const UCR_CALL_STATE_TEXT={connected:"Подключено",videoLimited:"Звук в порядке, видео ограничено сетью",
  recovering:"Восстанавливаем связь…",ended:"Звонок завершён"};
const UCR_CALL_MEDIA_FRESH_MS=1500;
const ucrCallStateOwner={state:null,reason:"",e2ee:false,relay:false,screen:false,timer:null,session:null,
  audio:0,video:0,screenFrames:0,lastAudioAt:0,lastVideoAt:0,lastScreenAt:0,generation:-1,videoSeen:false,mediaSeen:false,
  peer:null,route:0,gather:null,audioIngress:0,lastIngressAt:0,audioBlockedSince:0,
  recoverAudio:false,outputProofSince:0,outputProofAt:0,audioEvidence:"unknown",
  ended:false,endedLifecycle:-1,peerEnded:false};
function ucrMarkCallEnded(byPeer){
  const o=ucrCallStateOwner;
  o.ended=true;o.endedLifecycle=sessionLifecycleGeneration;
  o.peerEnded=!!byPeer;
  if(byPeer){
    ucrRecordDiagnostic("Call ended by the other participant","lifecycle");
    ui.status.textContent="Собеседник завершил звонок.";
  }
  ucrCallStateTick();
}
function ucrComputeCallState(now){
  const o=ucrCallStateOwner;
  if(o.ended)return {state:"ended",reason:o.peerEnded?"Собеседник завершил звонок":""};
  if(!sessionActive||!ucrNativeRtpMode)return {state:null,reason:""};
  const n=window.__ucrNativeRtpE2ee||{};
  const audio=Number(n.openedAudio)||0,video=Math.max(0,(Number(n.openedVideo)||0)-(Number(n.openedScreen)||0));
  const screenFrames=Number(n.openedScreen)||0;
  const h=window.__ucrNativeRtpHealth;
  const currentPeer=typeof peer==="undefined"?null:peer;
  const route=Number(h?.path?.changes)||0,gather=typeof ucrIceGather==="undefined"?null:ucrIceGather;
  const ingress=Number(h?.audio?.inPackets)||0;
  const sameCall=o.session===claims&&o.generation===sessionLifecycleGeneration;
  if(!sameCall||o.peer!==currentPeer||o.route!==route||o.gather!==gather){
    const wasPlaying=sameCall&&o.mediaSeen;
    o.session=claims;o.generation=sessionLifecycleGeneration;o.peer=currentPeer;o.route=route;o.gather=gather;
    o.audio=audio;o.video=video;o.screenFrames=screenFrames;o.lastAudioAt=0;o.lastVideoAt=0;o.lastScreenAt=0;o.videoSeen=false;o.mediaSeen=wasPlaying;
    o.audioIngress=ingress;o.lastIngressAt=0;o.audioBlockedSince=0;
    o.recoverAudio=wasPlaying;o.outputProofSince=0;o.outputProofAt=0;o.audioEvidence="unknown";
  }
  const expectedAudio=typeof receiveSubscriptionFingerprint==="string"&&
    JSON.parse(receiveSubscriptionFingerprint).some(s=>s.media_kind===1);
  const outputCounter=h?.audio?.playoutCounterAvailable===true;
  const outputAt=Number(h?.audio?.playout?.lastPlayoutAt)||0;
  const sink=typeof ucrNativeRtpAudio==="undefined"?null:ucrNativeRtpAudio;
  const sinkBlocked=!!sink?.srcObject&&!ucrNativeOutputRunning(sink);
  const outputFresh=outputAt>0&&now>=outputAt&&now-outputAt<UCR_CALL_MEDIA_FRESH_MS&&!sinkBlocked;
  const opened=audio>o.audio;
  const outputBlocked=sinkBlocked||(outputCounter&&!outputFresh);
  if(!expectedAudio||opened&&!outputBlocked||ingress<o.audioIngress||now-o.lastIngressAt>=2500)o.audioBlockedSince=0;
  if(ingress>o.audioIngress){
    o.lastIngressAt=now;
    if(expectedAudio&&(!opened||outputBlocked)&&!o.audioBlockedSince)o.audioBlockedSince=now;
  }
  if(!expectedAudio){o.recoverAudio=false;o.outputProofAt=o.outputProofSince=0;}
  o.audioEvidence=outputFresh?"jitter-buffer":!outputCounter&&!sinkBlocked&&(opened||o.lastAudioAt>0&&now-o.lastAudioAt<UCR_CALL_MEDIA_FRESH_MS)?"authenticated-only":"unknown";
  if(o.recoverAudio){
    const sample=opened&&!outputBlocked?(outputCounter?outputAt:now):0;
    if(outputBlocked||now-o.outputProofAt>UCR_CALL_MEDIA_FRESH_MS)o.outputProofSince=o.outputProofAt=0;
    if(sample>o.outputProofAt){
      if(!o.outputProofSince)o.outputProofSince=sample;
      o.outputProofAt=sample;
      if(sample-o.outputProofSince>=1000)o.recoverAudio=false;
    }
  }
  o.audioIngress=ingress;
  if(audio>o.audio){o.lastAudioAt=now;o.mediaSeen=true;}
  if(video>o.video){o.lastVideoAt=now;o.videoSeen=true;o.mediaSeen=true;}
  if(screenFrames>o.screenFrames){o.lastScreenAt=now;o.mediaSeen=true;}
  o.audio=audio;o.video=video;o.screenFrames=screenFrames;
  // Before the first authenticated frame the call is still connecting; the
  // detailed #state owns that phase.
  if(!o.mediaSeen)return {state:null,reason:""};
  const suspended=typeof suspendDirectNetworkMedia!=="undefined"&&suspendDirectNetworkMedia.generation===sessionLifecycleGeneration;
  const audioOk=o.lastAudioAt>0&&now-o.lastAudioAt<UCR_CALL_MEDIA_FRESH_MS;
  const videoOk=o.lastVideoAt>0&&now-o.lastVideoAt<UCR_CALL_MEDIA_FRESH_MS;
  const screenOk=o.lastScreenAt>0&&now-o.lastScreenAt<UCR_CALL_MEDIA_FRESH_MS;
  if(suspended||(!audioOk&&!videoOk&&!screenOk)){
    if(expectedAudio)o.recoverAudio=true;
    return {state:"recovering",reason:""};
  }
  // Browser output can stop while the network and jitter buffer still advance.
  // Never claim audible playback from those counters alone.
  if(expectedAudio&&sinkBlocked){
    o.recoverAudio=true;
    const canUnlock=!sink.error&&!sink.ended&&typeof ui!=="undefined"&&ui.soundUnlock&&!ui.soundUnlock.disabled;
    return {state:"recovering",reason:canUnlock?'Нажмите «'+tr("enableSound")+'»':"Восстанавливаем звук"};
  }
  if(expectedAudio&&(!audioOk||outputBlocked)&&o.audioBlockedSince&&now-o.audioBlockedSince>=2000)
    o.recoverAudio=true;
  if(o.recoverAudio)return {state:"recovering",reason:"Восстанавливаем звук"};
  const remoteVideo=h?.recovery?.videoState;
  const ownCameraWanted=(typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent())&&!!ucrLocalTrackFor("video");
  // Network-limited video: our sender is in the audio-only tier, or the
  // remote video we were receiving stalled with packets/decoder evidence
  // (a paused remote camera is "remote-video-paused" and is not a network limit).
  const limited=audioOk&&((h?.quality?.target===0&&ownCameraWanted)||
    (o.videoSeen&&!videoOk&&["sender-starved","decode-stalled","source-unconfirmed"].includes(remoteVideo)));
  return {state:limited?"videoLimited":"connected",reason:""};
}
function ucrCallStateTick(){
  const o=ucrCallStateOwner,now=Date.now();
  if(o.ended&&sessionActive&&sessionLifecycleGeneration!==o.endedLifecycle){o.ended=false;o.peerEnded=false;o.session=null;}
  const {state,reason}=ucrComputeCallState(now);
  // A standby ACK proves transport ownership, not rendered/heard media.
  // The existing call-state owner alone clears this presentation fence.
  if(typeof peer!=="undefined"&&peer?.__ucrStandbyAwaitingMedia&&(state==="connected"||state==="videoLimited")){
    peer.__ucrStandbyAwaitingMedia=false;
    ui.state.textContent=ucrConnectedLabel();
    ucrRecordDiagnostic("Standby transport verified by current call media","webrtc");
  }
  window.__ucrNativeCallState=state?{state,reason,audioEvidence:o.audioEvidence}:null;
  // Shown only while frames are actually being authenticated end to end.
  const e2ee=(state==="connected"||state==="videoLimited")&&now-Math.max(o.lastAudioAt,o.lastVideoAt,o.lastScreenAt)<3000;
  const relay=sessionActive&&ui.joinedPrivacyMode==="private"&&!!peer&&
    peer.getConfiguration?.().iceTransportPolicy==="relay";
  const screen=sessionActive&&ucrNativeRtpMode&&o.lastScreenAt>0&&now-o.lastScreenAt<2500;
  if(state!==o.state||reason!==o.reason){
    o.state=state;o.reason=reason;
    const banner=document.getElementById("ucr-call-banner");
    const label=document.getElementById("ucr-call-state"),why=document.getElementById("ucr-call-reason");
    if(label)label.textContent=state?UCR_CALL_STATE_TEXT[state]:"";
    if(why)why.textContent=reason;
    if(banner)banner.hidden=!state;
    if(state&&typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("Call state "+state,"lifecycle");
  }
  if(e2ee!==o.e2ee){o.e2ee=e2ee;const el=document.getElementById("ucr-e2ee-verified");if(el)el.hidden=!e2ee;}
  if(relay!==o.relay){o.relay=relay;const el=document.getElementById("ucr-relay-only");if(el)el.hidden=!relay;}
  if(screen!==o.screen){
    o.screen=screen;
    document.getElementById("ucr-remote-screen-card")?.classList.toggle("hidden",!screen);
    if(!screen){const el=document.getElementById("ucr-remote-screen");if(el&&!sessionActive)el.srcObject=null;}
  }
  // One timer; it stops itself once the call is over and idle.
  if(!sessionActive&&o.timer){clearInterval(o.timer);o.timer=null;}
}
function ucrStartCallStateOwner(){
  const o=ucrCallStateOwner;
  if(!o.timer)o.timer=setInterval(ucrCallStateTick,500);
  ucrCallStateTick();
}
let ucrRemoteAbsentSince=0,ucrRemoteAbsentSession=null;
const UCR_REMOTE_ABSENT_STATE="Ожидание собеседника";
function ucrConnectedLabel(){
  if(typeof peer!=="undefined"&&peer?.__ucrStandbyAwaitingMedia)return "Reconnecting";
  return ucrRemoteAbsentSince&&ucrRemoteAbsentSession===claims&&joinedDirectMediaLifetime()
    ?UCR_REMOTE_ABSENT_STATE:"Connected";
}
function ucrReflectRemotePresence(present){
  if(!sessionActive||!mediaActive||!joinedDirectMediaLifetime())return;
  // Absence evidence belongs to one joined session only.
  if(ucrRemoteAbsentSession!==claims){ucrRemoteAbsentSince=0;ucrRemoteAbsentSession=claims;}
  if(!present){
    if(!ucrRemoteAbsentSince){
      ucrRemoteAbsentSince=Date.now();
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("remoteAbsentPeriods","roster-empty");
      ucrRecordDiagnostic("Remote participant absent from canonical receive roster","lifecycle");
    }
    // Never override Reconnecting/Access ended: only the connected label.
    if(ui.state.textContent==="Connected"||ui.state.textContent===UCR_REMOTE_ABSENT_STATE){
      ui.state.textContent=UCR_REMOTE_ABSENT_STATE;
      ui.status.textContent="Собеседник сейчас не в звонке (сеть или переподключение). Звонок не завершён, ждём его возвращения.";
    }
    return;
  }
  if(!ucrRemoteAbsentSince)return;
  ucrRecordDiagnostic("Remote participant present after "+Math.round((Date.now()-ucrRemoteAbsentSince)/1000)+" s","lifecycle");
  ucrRemoteAbsentSince=0;
  if(ui.state.textContent===UCR_REMOTE_ABSENT_STATE){
    ui.state.textContent=ucrConnectedLabel();
    ui.status.textContent="Encrypted media transport connected.";
  }
}
function resetReceiveRoster(){
  receiveRosterInFlight?.audioRepair?.finish("cancelled");
  receiveSubscriptionDirty?.audioRepair?.finish("cancelled");
  ++receiveRosterGeneration;receiveRosterInFlight=false;
  receiveSubscriptionInFlight=false;receiveSubscriptionDirty=false;
  receiveSubscriptionFingerprint=null;receiveRosterSources=[];
  receiveSpeakerId=null;receiveSpeakerCandidate=null;receiveSpeakerSamples=0;
}
function validReceiveRoster(value){
  if(!value||value.ok!==true||!Array.isArray(value.sources)||value.sources.length>1024)return null;
  const sources=[],seen=new Set();
  for(const source of value.sources){
    if(!source||typeof source.source_id!=="string"||source.source_id.length<1||
        new TextEncoder().encode(source.source_id).length>128||
        /[\u0000-\u001f\u007f]/.test(source.source_id)||
        !Number.isInteger(source.source_kind)||source.source_kind<1||source.source_kind>8||
        seen.has(source.source_kind+":"+source.source_id))return null;
    seen.add(source.source_kind+":"+source.source_id);
    if(source.source_id!==claims?.participant_id)sources.push({
      source_id:source.source_id,source_kind:source.source_kind
    });
  }
  return sources;
}
function planReceiveSubscriptions(sources,preferredId,adapter=e2eeAdapter()){
  // One video canvas; subscriber receives only what the canonical SFU approves.
  const video=sources.find(s=>s.source_id===preferredId)||sources[0]||null;
  let videoStreams=video?[null]:[];
  if(video&&appliedAdaptiveQuality){
    let target=null;
    try{target=JSON.parse(appliedAdaptiveQuality);}catch(_){}
    if(target&&typeof target.stage==="string"&&!target.stage.startsWith("video_")){
      videoStreams=[];
    }else if(target&&typeof adapter?.getVerifiedReceiveVideoStreams==="function"&&
             typeof adapter?.getActiveReceiveVideoStreams==="function"){
      const verified=adapter.getVerifiedReceiveVideoStreams();
      const active=adapter.getActiveReceiveVideoStreams();
      if(Array.isArray(verified)&&Array.isArray(active)){
        const current=active.find(x=>x&&x.sourceId===video.source_id&&
          typeof x.streamId==="string"&&typeof x.sourceDeviceId==="string");
        if(current){
          const full=current.streamId.endsWith("-low")?
            current.streamId.slice(0,-4):current.streamId;
          const low=full+"-low";
          // No synthetic layers: both precise IDs must first arrive as
          // authenticated ciphertext from this source/device, else wildcard.
          const known=id=>verified.some(x=>x&&x.sourceId===video.source_id&&
            x.sourceDeviceId===current.sourceDeviceId&&x.streamId===id);
          const layers=/-m[0-9a-f]{8}$/.test(full)?[full,full+"-svc1",full+"-svc2"]:null;
          if(layers&&layers.every(known)&&typeof adapter.prepareReceiveTemporalUpgrade==="function"){
            videoStreams=layers.slice(0,target.stage==="video_1080p"?3:target.stage==="video_720p"?2:1);
          }else if(known(full)&&known(low)){
            const desired=target.stage==="video_1080p"?full:low;
            videoStreams=current.streamId===desired?[desired]:[current.streamId,desired];
          }
        }
      }
    }
  }
  const audioSources=sources.slice(0,32-videoStreams.length);
  // Reserve one audio subscription for the selected video/active speaker,
  // including when they fall beyond the 32-entry SFU cap. Never add a 33rd.
  if(video&&audioSources.length&&!audioSources.some(s=>
     s.source_id===video.source_id&&s.source_kind===video.source_kind)){
    audioSources[audioSources.length-1]=video;
  }
  const audio=audioSources.map(s=>({
    source_id:s.source_id,source_kind:s.source_kind,media_kind:1,stream_id:null
  }));
  for(const stream of videoStreams){
    audio.push({source_id:video.source_id,source_kind:video.source_kind,
      media_kind:2,stream_id:stream});
  }
  return audio;
}
function receiveRepairFailure(error){
  if(error?.code==="subscription_ack_unavailable")return "failed";
  // A denied/stale grant is not a temporary transport error. In particular
  // do not retry an explicit subscription rejection or a provider rate limit.
  return error?.status!==429&&typeof ucrTransientControlFailure==="function"&&
    ucrTransientControlFailure(error)?"failed":"rejected";
}
async function applyReceiveSubscriptions(sources,preferredId,generation,session,channel,force=false,audioRepair=null){
  const current=()=>sessionActive&&mediaActive&&e2eeAdapterReady&&generation===receiveRosterGeneration&&
      claims===session&&e2eeChannel===channel&&channel?.readyState==="open";
  if(!current()){audioRepair?.finish("cancelled");return;}
  const subscriptions=planReceiveSubscriptions(sources,preferredId);
  const fingerprint=JSON.stringify(subscriptions);
  if(audioRepair&&(!subscriptions.some(s=>s.media_kind===1)||!audioRepair.needed())){
    audioRepair.finish("cancelled");audioRepair=null;
  }
  if(receiveSubscriptionInFlight){
    const previous=receiveSubscriptionDirty;
    // The existing dirty bit becomes the single coalesced pending request.
    // Generic video recovery and cancellable audio repair remain distinct.
    let priorAudio=previous?.audioRepair;
    if(priorAudio&&!priorAudio.needed()){priorAudio.finish("cancelled");priorAudio=null;}
    receiveSubscriptionDirty={force:!!(force||previous?.force),audioRepair:priorAudio||audioRepair};
    return;
  }
  if(!force&&!audioRepair&&fingerprint===receiveSubscriptionFingerprint)return;
  receiveSubscriptionInFlight=true;
  try{
    // Fence newly restored authenticated enhancement subscriptions BEFORE
    // publishing the new plan. The base subscription stays live. A failed
    // or ambiguous ACK never lifts the decoder fence or grants authority.
    const adapter=e2eeAdapter();
    const previous=receiveSubscriptionFingerprint?JSON.parse(receiveSubscriptionFingerprint):[];
    const restored=subscriptions.filter(s=>s.media_kind===2&&
      typeof s.stream_id==="string"&&/-m[0-9a-f]{8}-svc[12]$/.test(s.stream_id)&&
      previous.some(p=>p.media_kind===2&&p.source_id===s.source_id&&
        p.source_kind===s.source_kind&&p.stream_id===s.stream_id.slice(0,-5))&&
      !previous.some(p=>p.media_kind===2&&p.source_id===s.source_id&&
        p.source_kind===s.source_kind&&(p.stream_id===null||p.stream_id===s.stream_id)));
    for(const s of restored)adapter?.prepareReceiveTemporalUpgrade?.(s.source_id,s.stream_id);
    audioRepair?.attempt();
    const response=await api("/v1/realtime/subscriptions",{...body(),subscriptions});
    if(!response.ok){
      const error=new Error("canonical receive subscriptions rejected");error.status=response.status;throw error;
    }
    let acknowledgement;
    try{acknowledgement=await response.json();}
    catch(_){const error=new Error("canonical subscription acknowledgement unavailable");error.code="subscription_ack_unavailable";throw error;}
    if(acknowledgement?.ok!==true)throw new Error("canonical subscription acknowledgement rejected");
    if(current()){
      receiveSubscriptionFingerprint=fingerprint;
      // Request one current publisher reference only after the canonical SFU
      // acknowledges the new plan. The receiving adapter holds any missing
      // enhancement dependencies until that authenticated base keyframe.
      if(restored.length)window.ucrRequestRemoteVideoKeyframe?.();
      audioRepair?.finish("acknowledged");
    }else audioRepair?.finish("cancelled");
  }catch(e){audioRepair?.finish(current()?receiveRepairFailure(e):"cancelled");throw e;}
  finally{
    if(generation===receiveRosterGeneration){
      receiveSubscriptionInFlight=false;
      if(receiveSubscriptionDirty){
        const pending=receiveSubscriptionDirty;
        receiveSubscriptionDirty=false;
        // Recompute latest speaker + roster; never submit an older preference
        // concurrently and overwrite the new participant's subscriptions.
        Promise.resolve().then(()=>{
          if(!current()){pending.audioRepair?.finish("cancelled");return;}
          return applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,generation,session,channel,pending.force,pending.audioRepair);
        }).catch(e=>{if(current())ui.status.textContent="Protected subscription synchronization failed: "+e.message;});
      }
    }
  }
}
// The canonical SFU roster is sometimes projected after E2EE activation.
// One initial HTTP response cannot prove that the other endpoint is ready.
// Retry only the existing authenticated roster/subscription operation while
// first video is missing; never invent a source, signature, or media grant.
let initialVideoRecoveryTimer=null;
function stopInitialVideoRecovery(){
  if(initialVideoRecoveryTimer!==null){
    clearInterval(initialVideoRecoveryTimer);
    initialVideoRecoveryTimer=null;
  }
}
function startInitialVideoRecovery(){
  stopInitialVideoRecovery();
  if(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode)return;
  // Receiving video is independent of local permission to PUBLISH a camera.
  // Spectators and camera-disabled recipients must still recover their first
  // subscribed frame. Do not poll video for an explicitly audio-only Direct Call.
  if(!sessionActive||!mediaActive||!e2eeAdapterReady||
      (claims?.call_id?.startsWith("fp-m-")&&firstPartyAcceptedMediaKind!=="video"))return;
  const session=claims,channel=e2eeChannel,generation=sessionLifecycleGeneration;
  const activatedAt=Date.now();
  // A frame from the previous transport is not recovery proof. Keep checking
  // actual rendering throughout the live call, not just for the first 12s.
  // Periodic authenticated roster synchronization is bounded and does NOT
  // request a different sender's keyframe without its authorization.
  let lastRenderedAt=Number(window.__ucrVideoCounters?.lastRenderedAt)||0;
  let lastRecoveryAt=0,lastKeyframeRecoveryAt=0;
  initialVideoRecoveryTimer=setInterval(()=>{
    if(generation!==sessionLifecycleGeneration||claims!==session||
        !sessionActive||!mediaActive||!e2eeAdapterReady||
        e2eeChannel!==channel||channel?.readyState!=="open"){
      stopInitialVideoRecovery();return;
    }
    // Hidden-tab painting is deliberately suppressed by WebCodecs.
    if(document.hidden)return;
    const now=Date.now();
    const currentRenderAt=Number(window.__ucrVideoCounters?.lastRenderedAt)||0;
    if(currentRenderAt>lastRenderedAt)lastRenderedAt=currentRenderAt;
    const freshSince=Math.max(activatedAt,lastRenderedAt);
    const initial=lastRenderedAt<activatedAt&&now-activatedAt<12000;
    // An early roster can be empty before the second peer joins.
    // Revalidate promptly through the SAME canonical authenticated operation.
    // Only an acknowledged subscription can trigger the existing SFU hint.
    // Keep the slower canonical roster retry as a separate fallback.
    if(now-freshSince>=500&&now-lastKeyframeRecoveryAt>=1000&&receiveSubscriptionFingerprint){
      const subscribed=JSON.parse(receiveSubscriptionFingerprint);
      if(subscribed.some(s=>s.media_kind===2)){
        lastKeyframeRecoveryAt=now;
        window.ucrRequestRemoteVideoKeyframe?.();
      }
    }
    if(now-freshSince<(initial?750:3000))return;
    const cooldown=initial?1000:8000;
    if(now-lastRecoveryAt<cooldown)return;
    lastRecoveryAt=now;
    // Reuse canonical authenticated subscriptions; never invent a peer,
    // bypass MLS, or pretend a roster retry is remote-keyframe feedback.
    syncReceiveSubscriptions(null,true).catch(()=>{});
  },350);
}
async function syncReceiveSubscriptions(preparedRoster=null,recoverStalledVideo=false,presenceOnly=false,audioRepair=null){
  if(!sessionActive||!mediaActive||!e2eeAdapterReady||e2eeChannel?.readyState!=="open"){
    audioRepair?.finish("cancelled");return "unknown";
  }
  const generation=receiveRosterGeneration,session=claims,channel=e2eeChannel;
  if(receiveRosterInFlight){
    if(recoverStalledVideo)receiveRosterInFlight.force=true;
    if(audioRepair){
      const prior=receiveRosterInFlight.audioRepair;
      if(prior&&!prior.needed()){prior.finish("cancelled");receiveRosterInFlight.audioRepair=null;}
      if(!receiveRosterInFlight.audioRepair)receiveRosterInFlight.audioRepair=audioRepair;
    }
    return presenceOnly?receiveRosterInFlight.presence:receiveRosterInFlight.work;
  }
  let finishPresence;
  const flight=receiveRosterInFlight={force:recoverStalledVideo,audioRepair,
    presence:new Promise(resolve=>{finishPresence=resolve;}),work:null};
  const takeAudio=()=>{const intent=flight.audioRepair;flight.audioRepair=null;return intent;};
  flight.work=(async()=>{
    let validRoster=false;
    try{
      const prepared=preparedRoster?await preparedRoster:null;
      // Failure of an early read falls back to a freshly authorized roster.
      const data=prepared??await (await api("/v1/realtime/receive-roster",body())).json();
      const sources=validReceiveRoster(data);
      if(!sources)throw new Error("invalid canonical receive roster");
      if(!sessionActive||!mediaActive||!e2eeAdapterReady||
          generation!==receiveRosterGeneration||claims!==session||
          e2eeChannel!==channel||channel?.readyState!=="open")return;
      // One already-authorized endpoint may have started its camera before
      // the new recipient completed MLS/subscribe. Do not leave the recipient
      // waiting for the source's next 3-second periodic reference frame.
      // A new canonical roster member can request ONE local producer refresh;
      // frames still pass the existing E2EE signing and publication authority.
      const peerArrived=sources.some(source=>!receiveRosterSources.some(old=>
        old.source_id===source.source_id&&old.source_kind===source.source_kind));
      validRoster=true;
      receiveRosterSources=sources;
      if(typeof ucrReflectRemotePresence==="function")ucrReflectRemotePresence(sources.length>0);
      finishPresence(sources.length?"present":"absent");
      // A stalled call with an unchanged roster must still resend its canonical
      // SFU subscription. The ordinary fingerprint fast-path otherwise turns
      // every liveness retry into a no-op while the receiver stays black.
      // The existing generation/channel fences and 8s cooldown remain intact.
      const force=flight.force;flight.force=false;
      await applyReceiveSubscriptions(sources,receiveSpeakerId,generation,session,channel,force&&sources.length>0,takeAudio());
      if(flight.force||flight.audioRepair){
        const extraForce=flight.force;flight.force=false;
        await applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,generation,session,channel,extraForce&&receiveRosterSources.length>0,takeAudio());
      }
      if(peerArrived&&sessionActive&&mediaActive&&e2eeAdapterReady&&
          generation===receiveRosterGeneration&&claims===session&&
          e2eeChannel===channel&&channel?.readyState==="open"){
        e2eeAdapter()?.requestPublishedVideoKeyframes?.();
      }
    }catch(error){
      takeAudio()?.finish(receiveRepairFailure(error));throw error;
    }finally{
      finishPresence("unknown");
      if(receiveRosterInFlight===flight)receiveRosterInFlight=false;
      const late=takeAudio();
      if(late){
        if(validRoster&&generation===receiveRosterGeneration&&claims===session&&e2eeChannel===channel)
          applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,generation,session,channel,false,late).catch(()=>{});
        else late.finish("cancelled");
      }
    }
  })();
  if(presenceOnly){flight.work.catch(()=>{});return flight.presence;}
  return flight.work;
}
function updateReceiveActiveSpeaker(principalId){
  if(typeof principalId!=="string"||!receiveRosterSources.some(s=>s.source_id===principalId)){
    receiveSpeakerCandidate=null;receiveSpeakerSamples=0;return;
  }
  if(receiveSpeakerCandidate===principalId)receiveSpeakerSamples++;
  else{receiveSpeakerCandidate=principalId;receiveSpeakerSamples=1;}
  if(receiveSpeakerSamples<2||receiveSpeakerId===principalId)return;
  receiveSpeakerId=principalId;
  if(e2eeChannel?.readyState==="open"&&e2eeAdapterReady){
    applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,
      receiveRosterGeneration,claims,e2eeChannel).catch(e=>{
        if(sessionActive&&e2eeAdapterReady)ui.status.textContent="Protected speaker selection unavailable: "+e.message;
      });
  }
}
function stopAdaptiveMediaMonitoring(){
  ++adaptiveMediaGeneration;
  if(adaptiveMediaTimer){clearInterval(adaptiveMediaTimer);adaptiveMediaTimer=null;}
  adaptiveMediaReportInFlight=false;
}
function validAdaptiveMediaTelemetry(value){
  if(!value||typeof value!=="object")return null;
  const integer=(name,min,max)=>Number.isInteger(value[name])&&value[name]>=min&&value[name]<=max?value[name]:null;
  const estimated_bandwidth_bps=integer("estimated_bandwidth_bps",0,Number.MAX_SAFE_INTEGER);
  const packet_loss_basis_points=integer("packet_loss_basis_points",0,10000);
  const jitter_ms=integer("jitter_ms",0,60000);
  const rtt_ms=integer("rtt_ms",0,60000);
  const cpu_utilization_percent=integer("cpu_utilization_percent",0,100);
  const battery_percent=integer("battery_percent",0,100);
  const gpu=value.gpu_utilization_percent==null?null:integer("gpu_utilization_percent",0,100);
  const thermal=String(value.thermal_state||"").toLowerCase();
  if(estimated_bandwidth_bps==null||packet_loss_basis_points==null||jitter_ms==null||rtt_ms==null||cpu_utilization_percent==null||battery_percent==null||gpu===null&&value.gpu_utilization_percent!=null||!["nominal","elevated","serious","critical"].includes(thermal)||typeof value.external_power!=="boolean")return null;
  return {estimated_bandwidth_bps,packet_loss_basis_points,jitter_ms,rtt_ms,cpu_utilization_percent,gpu_utilization_percent:gpu,battery_percent,external_power:value.external_power,thermal_state:thermal};
}
// A bounded target is advisory to the E2EE endpoint codec, never an authorization grant
// or permission to publish unencrypted media. Room labels/participant thresholds are not inputs.
function validAdaptiveQualityTarget(value){
  if(!value||value.ok!==true||typeof value.stage!=="string")return null;
  const stages=["video_1080p","video_720p","video_480p","video_low_fps","audio","audio_low_bitrate","eventual_fallback_required"];
  if(!stages.includes(value.stage))return null;
  const videoStage=value.stage.startsWith("video_");
  const video=value.video;
  if(videoStage){
    if(!video||typeof video!=="object")return null;
    for(const [field,min,max] of [["width",1,7680],["height",1,4320],["frame_rate",1,120],["target_bitrate_bps",1,100000000]]){
      if(!Number.isInteger(video[field])||video[field]<min||video[field]>max)return null;
    }
    if(typeof video.codec_capability_id!=="string"||video.codec_capability_id.length===0||video.codec_capability_id.length>128)return null;
  }else if(video!=null)return null;
  if(value.opus_target_bitrate_bps!=null&&(!Number.isInteger(value.opus_target_bitrate_bps)||value.opus_target_bitrate_bps<6000||value.opus_target_bitrate_bps>510000))return null;
  return {
    stage:value.stage,
    video:videoStage?{
      codec_capability_id:video.codec_capability_id,width:video.width,height:video.height,
      frame_rate:video.frame_rate,target_bitrate_bps:video.target_bitrate_bps
    }:null,
    opus_target_bitrate_bps:value.opus_target_bitrate_bps??null
  };
}
async function reportAdaptiveMedia(){
  if(!sessionActive||!mediaActive||adaptiveMediaReportInFlight||!e2eeAdapterReady||e2eeChannel?.readyState!=="open")return;
  const adapter=e2eeAdapter();
  if(!adapter||typeof adapter.getReceiveMediaTelemetry!=="function"||typeof adapter.applyReceiveMediaDecision!=="function")return;
  adaptiveMediaReportInFlight=true;
  const session=claims,channel=e2eeChannel,generation=adaptiveMediaGeneration;
  const current=()=>sessionActive&&mediaActive&&e2eeAdapterReady&&claims===session&&
    e2eeChannel===channel&&channel?.readyState==="open"&&adaptiveMediaGeneration===generation;
  try{
    const telemetry=validAdaptiveMediaTelemetry(await adapter.getReceiveMediaTelemetry());
    if(!telemetry||!current())return;
    const response=await api("/v1/realtime/adaptive-media",{...body(),...telemetry});
    if(!response.ok)throw new Error("Adaptive media policy rejected telemetry");
    const decision=await response.json();
    const target=validAdaptiveQualityTarget(decision);
    if(!target)throw new Error("Invalid adaptive media quality target");
    if(!current())return;
    // Never restart ICE/WebRTC just to change resolution: that breaks an otherwise good call.
    // Only the authenticated subscriber endpoint may adjust receive/decode subscriptions; never change the publisher encoder based on this viewer's downlink.
    if(typeof adapter.applyReceiveMediaDecision!=="function")return;
    const fingerprint=JSON.stringify(target);
    if(appliedAdaptiveQuality===fingerprint){
      // Decode readiness may arrive *after* the quality decision; only then
      // replace two temporary SFU layers with the newly displayed one.
      if(receiveRosterSources.length){
        applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,
          receiveRosterGeneration,claims,e2eeChannel).catch(()=>{});
      }
      return;
    }
    await adapter.applyReceiveMediaDecision(target);
    if(current()){
      appliedAdaptiveQuality=fingerprint;
      if(receiveRosterSources.length){
        applyReceiveSubscriptions(receiveRosterSources,receiveSpeakerId,
          receiveRosterGeneration,claims,e2eeChannel).catch(()=>{});
      }
    }
  }catch(_){
    if(current())ui.status.textContent="Protected media quality adjustment unavailable; media encryption remains required.";
  }finally{
    if(adaptiveMediaGeneration===generation)adaptiveMediaReportInFlight=false;
  }
}
function startAdaptiveMediaMonitoring(){
  stopAdaptiveMediaMonitoring();
  if(!sessionActive||!mediaActive)return;
  const adapter=e2eeAdapter();
  if(!adapter||typeof adapter.getReceiveMediaTelemetry!=="function"||typeof adapter.applyReceiveMediaDecision!=="function")return;
  adaptiveMediaTimer=setInterval(()=>{reportAdaptiveMedia().catch(()=>{});},2000);
  reportAdaptiveMedia().catch(()=>{});
}
function stopActiveSpeakerMonitoring(){
  if(audioLevelTimer){clearInterval(audioLevelTimer);audioLevelTimer=null;}
  if(activeSpeakerTimer){clearInterval(activeSpeakerTimer);activeSpeakerTimer=null;}
  audioLevelReportInFlight=false;activeSpeakerPollInFlight=false;
  if(audioLevelSource){try{audioLevelSource.disconnect();}catch(_){}audioLevelSource=null;}
  audioLevelAnalyser=null;audioLevelBuffer=null;
  if(audioLevelContext){audioLevelContext.close().catch(()=>{});audioLevelContext=null;}
  if(ui.activeSpeaker)ui.activeSpeaker.textContent=tr("activeSpeakerNone");
}
async function reportLocalAudioLevel(){
  if(!sessionActive||!mediaActive||audioLevelReportInFlight)return;
  audioLevelReportInFlight=true;
  const generation=sessionLifecycleGeneration;
  try{
    const track=localStream&&localStream.getAudioTracks()[0];
    let level=0;
    if(track&&track.enabled&&track.readyState==="live"&&audioLevelAnalyser&&audioLevelBuffer){
      audioLevelAnalyser.getByteTimeDomainData(audioLevelBuffer);
      let sum=0;
      for(const sample of audioLevelBuffer){const normalized=(sample-128)/128;sum+=normalized*normalized;}
      const rms=Math.sqrt(sum/audioLevelBuffer.length);
      level=Math.max(0,Math.min(100,Math.round(rms*200)));
    }
    await api("/v1/realtime/audio-level",{...body(),level});
  }catch(error){
    if(generation!==sessionLifecycleGeneration||!sessionActive||!mediaActive)return;
    throw error;
  }finally{
    if(generation===sessionLifecycleGeneration)audioLevelReportInFlight=false;
  }
}
async function pollActiveSpeaker(){
  if(document.hidden)return;
  if(!sessionActive||!mediaActive||activeSpeakerPollInFlight)return;
  activeSpeakerPollInFlight=true;
  const generation=sessionLifecycleGeneration,ownedClaims=claims;
  const current=()=>generation===sessionLifecycleGeneration&&sessionActive&&
    mediaActive&&claims===ownedClaims;
  try{
    const r=await api("/v1/realtime/active-speaker",body());
    if(!current())return;
    const data=await r.json();
    if(!current())return;
    const value=data.participant_id_b64;
    ui.activeSpeaker.textContent=value?tr("activeSpeakerPrefix")+value.slice(0,12)+(value.length>12?"…":""):tr("activeSpeakerNone");
    let speakerId=null;
    if(typeof value==="string"&&value.length<=256){
      try{speakerId=new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(value),c=>c.charCodeAt(0)));}catch(_){}
    }
    if(current())updateReceiveActiveSpeaker(speakerId);
  }catch(error){
    // HTTP 401/409 after a confirmed Leave must not be misreported as an
    // active call error or overwrite a replacement session's UI.
    if(!current())return;
    throw error;
  }finally{
    if(generation===sessionLifecycleGeneration)activeSpeakerPollInFlight=false;
  }
}
async function startActiveSpeakerMonitoring(){
  stopActiveSpeakerMonitoring();
  if(!sessionActive||!mediaActive)return;
  const track=localStream&&localStream.getAudioTracks()[0];
  const AudioContextCtor=window.AudioContext||window.webkitAudioContext;
  if(track&&AudioContextCtor){
    audioLevelContext=new AudioContextCtor();
    audioLevelAnalyser=audioLevelContext.createAnalyser();
    // 2048 samples = 42.7 ms at 48 kHz per read (256 = 5.3 ms, i.e. the
    // 200 ms meter and the 750 ms level report saw ~3 % / ~1 % of the
    // signal). One getByteTimeDomainData per tick - negligible CPU.
    audioLevelAnalyser.fftSize=2048;
    audioLevelBuffer=new Uint8Array(audioLevelAnalyser.fftSize);
    audioLevelSource=audioLevelContext.createMediaStreamSource(new MediaStream([track]));
    audioLevelSource.connect(audioLevelAnalyser);
  }
  audioLevelTimer=setInterval(()=>{reportLocalAudioLevel().catch(()=>{});},750);
  activeSpeakerTimer=setInterval(()=>{if(ucrBackgroundIdle())return;pollActiveSpeaker().catch(()=>{});},1000);
  reportLocalAudioLevel().catch(()=>{});
  pollActiveSpeaker().catch(()=>{});
}
function newOpaqueId(){
  const bytes=new Uint8Array(16);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes,b=>b.toString(16).padStart(2,"0")).join("");
}
function appendChatMessage(item){
  const row=document.createElement("div");
  row.setAttribute("data-message-id",item.message_id);
  const author=document.createElement("b");
  author.textContent=(item.author_id_b64||"participant").slice(0,12);
  row.appendChild(author);
  row.appendChild(document.createTextNode(": "+item.content));
  ui.chatMessages.appendChild(row);
}
async function sendChat(){
  if(!sessionActive||!mediaActive)return;
  const content=ui.chatInput.value;
  if(!content.trim())return;
  const payload=pendingChatPayload&&pendingChatPayload.content===content
    ?pendingChatPayload
    :(()=>{const message_id=newOpaqueId();return {...body(),message_id,created_at_unix_ms:Date.now(),correlation_id:newOpaqueId(),idempotency_key:message_id,content};})();
  pendingChatPayload=payload;
  await api("/v1/realtime/chat/send",payload);
  pendingChatPayload=null;
  ui.chatInput.value="";
  await pollChat();
}
async function pollChat(){
  if(document.hidden)return;
  if(!sessionActive||!mediaActive||chatPollInFlight)return;
  chatPollInFlight=true;
  try{
    const r=await api("/v1/realtime/chat/list",{...body(),after_sequence:chatCursor,max_items:64});
    const data=await r.json();
    if(!data.ok||!Array.isArray(data.messages))return;
    for(const item of data.messages){
      const sequence=Number(item.sequence||0);
      if(sequence<=chatCursor)continue;
      appendChatMessage(item);
    }
    chatCursor=Math.max(chatCursor,Number(data.next_sequence||0));
  }finally{
    chatPollInFlight=false;
  }
}
ui.chatSend.addEventListener("click",()=>{sendChat().catch(e=>{ui.status.textContent="Chat failed: "+e.message;});});
ui.chatInput.addEventListener("keydown",event=>{if(event.key==="Enter"&&!event.shiftKey){event.preventDefault();sendChat().catch(e=>{ui.status.textContent="Chat failed: "+e.message;});}});
async function publishReaction(){
  if(!sessionActive||!mediaActive)return;
  const reaction=ui.reaction.value;
  await api("/v1/realtime/reactions/publish",{...body(),reaction});
}
async function pollReactions(){
  if(document.hidden)return;
  if(!sessionActive||!mediaActive||reactionPollInFlight)return;
  reactionPollInFlight=true;
  try{
    const r=await api("/v1/realtime/reactions/list",{...body(),after_sequence:reactionCursor,max_items:64});
    const data=await r.json();
    if(!data.ok||!Array.isArray(data.reactions))return;
    for(const item of data.reactions){
      const sequence=Number(item.sequence||0);
      if(sequence<=reactionCursor)continue;
      reactionCursor=sequence;
      const chip=document.createElement("span");
      chip.textContent=item.reaction;
      chip.setAttribute("data-sequence",String(sequence));
      ui.reactions.appendChild(chip);
      setTimeout(()=>{chip.remove();},5000);
    }
  }finally{
    reactionPollInFlight=false;
  }
}
ui.reactionSend.addEventListener("click",()=>{publishReaction().catch(e=>{ui.status.textContent="Reaction failed: "+e.message;});});
async function toggleRaisedHand(){
  if(!sessionActive||!mediaActive)return;
  const next=!handRaised;
  await api("/v1/realtime/raised-hand",{...body(),raised:next});
  handRaised=next;
  ui.handToggle.textContent=handRaised?tr("lowerHand"):tr("raiseHand");
  ui.status.textContent=handRaised?tr("handRaised"):tr("handLowered");
}
ui.handToggle.addEventListener("click",()=>{toggleRaisedHand().catch(e=>{ui.status.textContent="Raised hand failed: "+e.message;});});
ui.soundUnlock.addEventListener("click",()=>{
  if(sessionActive&&ucrNativeRtpMode&&ucrNativeRtpAudio?.srcObject){
    ucrPlayRemoteAudio(true);
    return;
  }
  const context=window.ucrLocalRoomAudioContext;
  if(!sessionActive||!context||context.state==="closed"){
    ui.status.textContent="Audio playback is unavailable until secure media joins.";
    return;
  }
  const pending=context.resume();
  if(pending&&typeof pending.then==="function"){
    pending.then(()=>{
      if(!sessionActive)return;
      ui.soundUnlock.textContent=tr("soundEnabled");
      ui.soundUnlock.disabled=true;
      ui.status.textContent="Audio playback context is running.";
    }).catch(e=>{if(sessionActive)ui.status.textContent="Audio playback failed: "+e.message;});
  }
});
ui.micToggle.addEventListener("click",async()=>{try{let track=localStream&&localStream.getAudioTracks()[0];if(!track){await ensureLocalTrack("audio");ucrRememberRecoveryDevices();return;}track.enabled=!track.enabled;if(microphoneBinding?.output)microphoneBinding.output.enabled=track.enabled;void import("./audio_denoise.js").then(m=>m.syncDenoiseCaptureMute(track)).catch(()=>{});ucrRememberRecoveryDevices();applyToggleLabels();}catch(e){ui.status.textContent="Microphone failed: "+e.message;}});
$("denoise").addEventListener("change",async()=>{
  const input=ucrLocalTrackFor("audio");
  if(!input)return;
  try{
    // Keep browser noise reduction until the neural processor actually owns
    // the outgoing track. The shared ordered controller restores it on failure.
    const {setBrowserNoiseSuppression,refreshDenoiseCapture}=await import("./audio_denoise.js");
    if(input!==ucrLocalTrackFor("audio"))return;
    await setBrowserNoiseSuppression(input,$("denoise").value==="auto");
    if(input===ucrLocalTrackFor("audio"))void refreshDenoiseCapture(input);
  }catch(_){}
  if(input===ucrLocalTrackFor("audio")&&peer?.__ucrNativeRtpTransforms){
    try{await ucrPublishLocalTracks("audio");}
    catch(_){ucrRecordDiagnostic("Microphone processing switch failed","media");}
  }
});
ui.cameraToggle.addEventListener("click",async()=>{try{let track=localStream&&localStream.getVideoTracks()[0];if(!track){await ensureLocalTrack("camera");ucrRememberRecoveryDevices();window.__ucrApplyNativeCameraIntent?.();return;}track.enabled=!track.enabled;ucrRememberRecoveryDevices();applyToggleLabels();window.__ucrApplyNativeCameraIntent?.();}catch(e){ui.status.textContent="Camera failed: "+e.message;}});
ui.screenToggle.addEventListener("click",async()=>{try{if(screenStream){await stopScreenShare(true);ui.status.textContent="Screen sharing stopped.";}else{await startScreenShare();ui.status.textContent="Screen sharing active through the endpoint E2EE adapter.";}}catch(e){ui.status.textContent="Screen sharing failed: "+e.message;}});
ui.mic.addEventListener("change",()=>{ucrMicExplicitId=ui.mic.value||"";if(sessionActive&&mediaActive)replaceLocalTrack("audio").catch(e=>{ui.status.textContent="Microphone switch failed: "+e.message;});});
ui.camera.addEventListener("change",()=>{if(sessionActive&&mediaActive)replaceLocalTrack("camera").catch(e=>{ui.status.textContent="Camera switch failed: "+e.message;});});
function bytesToBase64(bytes){
  let binary="";
  for(let offset=0;offset<bytes.length;offset+=0x8000){
    binary+=String.fromCharCode(...bytes.subarray(offset,Math.min(bytes.length,offset+0x8000)));
  }
  return btoa(binary);
}
function endpointAuthorityFingerprint(context){
  const keys=Array.isArray(context.trusted_device_keys)?context.trusted_device_keys:[];
  const roster=keys.map(key=>[key.device_id,key.key_id,key.public_key_base64].join(":")).sort().join("|");
  return String(context.group_crypto_epoch)+"|"+roster;
}
async function refreshLocalRoomEndpointAuthority(){
  if(localRoomAuthorityRefresh||restarting||!sessionActive||!mediaActive||!e2eeAdapterReady)return;
  const generation=sessionLifecycleGeneration;
  const run=(async()=>{
    const context=await fetchEndpointMlsContext();
    if(generation!==sessionLifecycleGeneration||!sessionActive||!mediaActive||!e2eeAdapterReady||restarting)return;
    const fingerprint=endpointAuthorityFingerprint(context);
    if(fingerprint===localRoomAuthorityFingerprint)return;
    // Membership changed. Advance MLS and install a new adapter on the open
    // DataChannel. Rebuilding the peer would wait for ICE again.
    const channel=e2eeChannel;
    e2eeAdapterReady=false;
    e2eeAdapterStarted=false;
    const adapter=e2eeAdapter();
    if(adapter&&typeof adapter.stop==="function"){
      try{await Promise.resolve(adapter.stop());}catch(_){}
    }
    if(adapter&&window.ucrE2eeEndpoint===adapter)delete window.ucrE2eeEndpoint;
    if(adapter&&adapter===e2eeManagedAdapter)e2eeManagedAdapter=null;
    retireEndpointMlsState();
    if(generation!==sessionLifecycleGeneration||!sessionActive||!mediaActive||
       channel!==e2eeChannel||channel?.readyState!=="open"){
      startWebRtc.retireEndpointMls=true;
      webrtcNeedsPeerRebuild=true;
      await restartWebRtc(false);
      return;
    }
    ui.status.textContent="A participant joined. Refreshing encrypted media for the new conference epoch.";
    try{
      await activateE2eeAdapterSerialized();
    }catch(error){
      if(generation!==sessionLifecycleGeneration||!sessionActive||!mediaActive)return;
      // The DataChannel stays open, so nothing else will reconnect encryption.
      // Rebuild the peer; its retry loop keeps going if this attempt fails.
      startWebRtc.retireEndpointMls=true;
      webrtcNeedsPeerRebuild=true;
      ui.status.textContent="Encrypted media refresh failed. Reconnecting the protected transport: "+(error&&error.message||error);
      if(restarting){scheduleWebRtcRetry();return;}
      await restartWebRtc(false);
    }
  })();
  localRoomAuthorityRefresh=run;
  try{await run;}finally{if(localRoomAuthorityRefresh===run)localRoomAuthorityRefresh=null;}
}
function resumeRoomAudio(audioContext){
  if(!audioContext||audioContext.state==="closed")return;
  // A resumed AudioContext already produces sound. Never display an active
  // "Enable sound" button when playback is running (as observed in the real
  // 2026-11-19 two-device call). Never await a gesture-gated resume promise:
  // it can stay pending and must not block the E2EE video pipeline.
  const updateSound=()=>{
    if(window.ucrLocalRoomAudioContext!==audioContext)return;
    ucrUpdateSoundControl();
  };
  updateSound();
  const attempt=()=>{
    if(audioContext.state==="running"){updateSound();return;}
    const pending=audioContext.resume();
    if(pending&&typeof pending.then==="function")
      pending.then(updateSound,()=>{});
  };
  attempt();
  if(resumeRoomAudio.bound===audioContext)return;
  resumeRoomAudio.bound=audioContext;
  audioContext.addEventListener?.("statechange",updateSound);
  const unlock=()=>{
    attempt();
    if(audioContext.state==="running"){
      updateSound();
      window.removeEventListener("pointerdown",unlock,true);
      window.removeEventListener("keydown",unlock,true);
    }
  };
  window.addEventListener("pointerdown",unlock,true);
  window.addEventListener("keydown",unlock,true);
  setTimeout(()=>{
    if(audioContext.state==="suspended"&&sessionActive&&!ucrPlaybackRunning(audioContext)){
      ui.status.textContent="Encrypted video is connected, but audio playback is suspended. Click "+tr("enableSound")+".";
    }
  },800);
}
function ucrPlaybackRunning(context){
  if(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode&&ucrNativeRtpAudio?.srcObject)
    return ucrNativeOutputRunning(ucrNativeRtpAudio);
  return context?.state==="running";
}
function ucrNativeOutputRunning(audio){
  return !audio.paused&&!audio.ended&&!audio.muted&&audio.volume>0&&!audio.error;
}
function ucrUpdateSoundControl(){
  if(!sessionActive)return;
  const running=ucrPlaybackRunning(window.ucrLocalRoomAudioContext);
  ui.soundUnlock.textContent=tr(running?"soundEnabled":"enableSound");
  ui.soundUnlock.disabled=running;
}
// Only the acknowledged replacement of this exact peer may reuse the
// existing playback stream. Keep the element and its browser playback
// context; do not retain or mix the retired remote audio track.
function ucrPrepareNativeAudioSinkHandoff(old,tracks){
  const binding=old?.__ucrNativeAudioSink,audio=ucrNativeRtpAudio;
  const incoming=tracks.filter(event=>event.track?.kind==="audio"&&event.track.readyState==="live"&&
    event.transceiver?.receiver?.track===event.track);
  if(!binding||binding.audio!==audio||audio?.srcObject!==binding.stream||incoming.length!==1||
     binding.stream?.getAudioTracks?.().length!==1||binding.stream.getAudioTracks()[0]!==binding.track||
     incoming[0].track===binding.track)return null;
  return Object.freeze({...binding,nextTrack:incoming[0].track});
}
function ucrBindNativeAudioOutputTrack(pc,track){
  const audio=ucrNativeRtpAudio;
  if(!audio||peer!==pc||track?.kind!=="audio"||track.readyState!=="live")return false;
  const handoff=pc.__ucrNativeAudioSinkHandoff;pc.__ucrNativeAudioSinkHandoff=null;
  const reused=!!handoff&&handoff.audio===audio&&audio.srcObject===handoff.stream&&handoff.nextTrack===track&&
     handoff.stream.getAudioTracks().length===1&&handoff.stream.getAudioTracks()[0]===handoff.track;
  if(reused){
    // The old physical peer has already been closed. Swap within one JS
    // turn; the browser's element/source object and gesture state stay put.
    handoff.stream.addTrack(track);handoff.stream.removeTrack(handoff.track);handoff.track.stop();
  }else{if(handoff)handoff.track.stop();audio.srcObject=new MediaStream([track]);}
  pc.__ucrNativeAudioSink={audio,stream:audio.srcObject,track};
  ucrNativeAudioPlayAttempt=null;
  return true;
}
// Keep browser playback attempts tied to the current native audio stream.
let ucrNativeAudioPlayAttempt=null;
function ucrPlayRemoteAudio(gesture){
  const audio=ucrNativeRtpAudio,stream=audio?.srcObject;
  const current=()=>sessionActive&&mediaActive&&ucrNativeRtpMode&&stream&&audio===ucrNativeRtpAudio&&audio.srcObject===stream;
  if(!current())return;
  const previous=ucrNativeAudioPlayAttempt;
  const same=previous?.audio===audio&&previous?.stream===stream;
  if(!gesture&&(audio.muted||audio.volume===0||(same&&(previous.pending||previous.needsGesture)))){
    ucrUpdateSoundControl();
    return;
  }
  if(gesture){
    audio.muted=false;
    if(audio.volume===0)audio.volume=1;
    const context=window.ucrLocalRoomAudioContext;
    if(context?.state==="suspended")context.resume().catch(()=>{});
  }
  const attempt={audio,stream,pending:true,needsGesture:false};
  ucrNativeAudioPlayAttempt=attempt;
  ucrUpdateSoundControl();
  const finish=error=>{
    if(ucrNativeAudioPlayAttempt!==attempt||!current())return;
    attempt.pending=false;
    attempt.needsGesture=error?.name==="NotAllowedError";
    ucrUpdateSoundControl();
    if(error)ucrRecordDiagnostic("Remote RTP audio playback blocked","media");
  };
  try{Promise.resolve(audio.play()).then(()=>finish(null),finish);}
  catch(error){finish(error);}
}
function ucrResumeVisibleNativeAudio(){
  if(document.hidden||!sessionActive||!mediaActive||!ucrNativeRtpMode||!Number.isFinite(claims?.expires)||Date.now()>=claims.expires)return;
  const audio=ucrNativeRtpAudio;
  if(!audio?.paused||audio.ended||audio.error||!audio.srcObject?.getAudioTracks?.().some(track=>track.readyState==="live"))return;
  ucrPlayRemoteAudio(false);
}
function holdRoomPresence(){
  try{
    const id=sessionStorage.getItem("ucrRoomUser");
    if(!id)return;
    const all=JSON.parse(localStorage.getItem("ucrRoomPresence")||"{}");
    if(!all||typeof all!=="object")return;
    all[id]=Date.now();
    localStorage.setItem("ucrRoomPresence",JSON.stringify(all));
  }catch(_){}
}
// A local-room grant cannot be extended in place. Ask for the next
// one-minute issuance before this one expires, then move the open call
// onto that session without dropping the camera the page already holds.
// The First-party BFF independently authenticates the Device and accepted
// parent Call. A media bearer by itself cannot renew authority.
async function renewLiveDirectGrant(directCallId,generation){
  const host=window.ucrCanonicalDeviceAuthority;
  const binding=window.ucrFirstPartyAuthenticatedBinding;
  if(!host||!binding)throw new Error("Authenticated Device authority unavailable");
  const oldToken=token,oldClaims=claims,sequence=activeSessionSequence;
  const current=()=>sessionActive&&generation===sessionLifecycleGeneration&&
    claims===oldClaims&&token===oldToken&&activeSessionSequence===sequence;
  let call;
  try{call=await host.getDirectCall(binding,directCallId);}
  catch(error){
    if(!/HTTP 401\b/.test(String(error?.message||error))||
       typeof window.ucrRefreshFirstPartyDeviceSession!=="function")throw error;
    await window.ucrRefreshFirstPartyDeviceSession();
    if(!current())return;
    call=await host.getDirectCall(binding,directCallId);
  }
  if(!current())return;
  if(call.state!=="active"||!Number.isSafeInteger(call.revision))
    throw new Error("Direct Call is no longer active");
  // Do not rotate credentials while a transport restart still owns the old
  // offer token. The next heartbeat can retry inside the existing deadline.
  if(restarting||!e2eeAdapterReady||!startWebRtc.offerOwner)return;
  ucrRecordDiagnostic("Live grant renewal started","lifecycle");
  const payload=JSON.stringify({binding,callId:directCallId,expectedRevision:call.revision,
    expectedSessionSequence:sequence,currentGrant:oldToken});
  let result;
  // Retry only ambiguous delivery failures, with the exact same request.
  // The canonical server returns the already-committed lease on replay.
  for(let attempt=0;attempt<2;attempt++){
    if(!current())return;
    if(Date.now()>=oldClaims.expires)throw new Error("Live grant expired");
    const controller=new AbortController();
    const timeout=setTimeout(()=>controller.abort(),Math.min(3500,oldClaims.expires-Date.now()));
    try{
      const response=await fetch("/v1/first-party/call/renew-accepted",{
        method:"POST",credentials:"same-origin",cache:"no-store",signal:controller.signal,
        headers:{"Content-Type":"application/json","X-UCR-First-Party-Request":"v1"},
        body:payload
      });
      ucrRecordDiagnostic("/v1/first-party/call/renew-accepted HTTP "+response.status,"http");
      if(!current())return;
      if(!response.ok){
        if(attempt===0&&[502,503,504].includes(response.status))continue;
        throw Object.assign(new Error("Live grant renewal rejected"),{terminal:true});
      }
      result=await response.json();
      break;
    }catch(error){
      if(!current())return;
      if(error?.terminal||attempt===1)throw error;
      ucrRecordDiagnostic("Live grant renewal response unavailable; retry","lifecycle");
    }finally{clearTimeout(timeout);}
  }
  if(!current())return;
  if(!result||result.callId!==directCallId||result.sessionId!==oldClaims.session_id||
     result.sessionSequence!==sequence)
    throw new Error("Live grant renewal rejected");
  const next=new URLSearchParams(String(result.joinFragment||"").replace(/^#/,"")).get("ucr_join");
  if(!next||next===oldToken)throw new Error("Missing renewed media grant");
  const nextClaims=readGrant(next);
  for(const key of ["tenant_id","namespace_id","call_id","participant_kind","participant_id","device_id","session_id"]){
    if(nextClaims[key]!==oldClaims[key])throw new Error("Renewal changed canonical identity");
  }
  if(nextClaims.issued<=oldClaims.issued||nextClaims.expires<=oldClaims.expires||
     nextClaims.not_before>Date.now()||Date.now()>=nextClaims.expires)
    throw new Error("Invalid renewed validity window");
  // Preserve the claims object's identity: existing subscription, recovery
  // and adaptive-media closures belong to this same live transport.
  const owner=startWebRtc.offerOwner;
  if(!owner||owner.token!==oldToken||owner.offerId!==startWebRtc.offerId)
    throw new Error("WebRTC offer changed during grant renewal");
  UcrTransportLegOwner.renew(startWebRtc,owner,oldToken,next);
  Object.assign(oldClaims,nextClaims);
  token=next;
  ui.expires.textContent=new Date(claims.expires).toLocaleTimeString();
  ucrRecordDiagnostic("Live media grant renewed without transport restart","lifecycle");
}

async function renewLocalRoomGrant(){
  if(joinedDirectMediaLifetime())return;
  if(typeof sessionStorage==="undefined"||typeof fetch!=="function")return;
  const isLocalRoom=sessionStorage.getItem("ucrLocalRoom")==="1";
  const directCallId=!isLocalRoom&&claims?.call_id?.startsWith("fp-")
    ? sessionStorage.getItem("ucrFirstPartyDirectCall"):null;
  if((!isLocalRoom&&!directCallId)||!sessionActive||!claims)return;
  if(typeof claims.expires!=="number"||renewLocalRoomGrant.busy)return;
  // Also run after expiry. A sleeping laptop misses the last two minutes,
  // and the next heartbeat is rejected before the old end-of-success hook.
  const remaining=claims.expires-Date.now();
  if(remaining>120000)return;
  const roomApi=isLocalRoom?sessionStorage.getItem("ucrRoomApi"):null;
  const user=isLocalRoom?sessionStorage.getItem("ucrRoomUser"):null;
  if(isLocalRoom&&(!roomApi||!user))return;
  renewLocalRoomGrant.busy=true;
  const generation=sessionLifecycleGeneration;
  // Renewal can stall before a replacement grant is even issued. The
  // heartbeat's busy guard must not let expired authorization hold capture.
  // Never grant the pending request extra camera/microphone time after the
  // current signed grant's own expiry, including after laptop sleep.
  const preflightDeadlineMs=Math.max(0,Math.min(HEARTBEAT_AUTH_TIMEOUT_MS,remaining));
  const preflightWatchdog=setTimeout(()=>{
    if(generation===sessionLifecycleGeneration&&sessionActive)
      void endUnverifiedMedia(generation,
        "Call renewal authorization timed out; local media capture stopped.");
  },preflightDeadlineMs);
  let handoffWatchdog=null,handoffState=null;
  try{
    if(!isLocalRoom&&claims.call_id.startsWith("fp-m-")){
      if(remaining<=0)throw new Error("Live media grant already expired");
      await renewLiveDirectGrant(directCallId,generation);
      return;
    }
    let data;
    if(isLocalRoom){
      const response=await fetch(localRoomRequestUrl("/v1/room/join"),{
        method:"POST",
        headers:{"content-type":"application/json"},
        body:JSON.stringify({externalUserId:user})
      });
      data=await response.json().catch(()=>null);
      if(!response.ok||!data||data.ok!==true)throw new Error("Room Join renewal rejected");
    }else{
      // Re-enter the canonical Call owner. Neither the fragment nor the
      // derived MLS Group Call can mint new identity or device authority.
      const host=window.ucrCanonicalDeviceAuthority;
      const binding=window.ucrFirstPartyAuthenticatedBinding;
      if(!host||!binding)throw new Error("Authenticated Device authority unavailable");
      let call;
      try{
        call=await host.getDirectCall(binding,directCallId);
      }catch(error){
        // Only an expired BFF login may trigger a new signed Device proof.
        // Policy, revocation, conflicts and server failures stay fatal.
        if(!/HTTP 401\b/.test(String(error?.message||error)))throw error;
        const reauthenticate=window.ucrRefreshFirstPartyDeviceSession;
        if(typeof reauthenticate!=="function")throw error;
        await reauthenticate();
        if(generation!==sessionLifecycleGeneration||!sessionActive)return;
        call=await host.getDirectCall(binding,directCallId);
      }
      if(call.state!=="active"||!Number.isSafeInteger(call.revision))
        throw new Error("Direct Call is no longer active");
      data=await host.issueSignedJoinForAcceptedCall(binding,{
        callId:directCallId,expectedRevision:call.revision
      });
      if(data.callId!==directCallId)
        throw new Error("Direct Call renewal returned a foreign Call");
    }
    if(generation!==sessionLifecycleGeneration||!sessionActive||!data)return;
    const fragment=typeof data.joinFragment==="string"?data.joinFragment:"";
    const next=new URLSearchParams(fragment.startsWith("#")?fragment.slice(1):fragment).get("ucr_join");
    if(!next||next===token)return;
    let nextClaims;
    try{nextClaims=readGrant(next);}catch(_){return;}
    if(!nextClaims||nextClaims.session_id===claims.session_id||nextClaims.expires<=claims.expires)return;
    // The newly signed grant must preserve the exact canonical tenant,
    // participant, Device and media Group Call. Cross-principal handoff is
    // forbidden even if an authenticated response is malformed or stale.
    if(nextClaims.tenant_id!==claims.tenant_id||
       nextClaims.namespace_id!==claims.namespace_id||
       nextClaims.call_id!==claims.call_id||
       nextClaims.participant_kind!==claims.participant_kind||
       nextClaims.participant_id!==claims.participant_id||
       nextClaims.device_id!==claims.device_id){
      throw new Error("Renewed Join changed canonical Call or Device identity");
    }
    if(generation!==sessionLifecycleGeneration||!sessionActive)return;
    // Drop in-flight heartbeats before the session id changes. join() advances
    // the generation again for the replacement session.
    clearTimeout(preflightWatchdog);
    ++sessionLifecycleGeneration;
    const handoff=sessionLifecycleGeneration;
    // A heartbeat begun on the old generation cannot release its own in-flight
    // guard after handoff. Retire it so the new Join can heartbeat normally.
    clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;
    heartbeatInFlight=false;++heartbeatRequestGeneration;
    const oldToken=token;
    const oldBody=body();
    handoffState={generation:handoff+1,token:next,trusted:false};
    pendingRenewalHandoff=handoffState;
    // A stalled handoff must not retain capture beyond the retiring grant's
    // signed expiry, even when the remaining lifetime is under 12 seconds.
    const handoffDeadlineMs=Math.max(0,Math.min(HEARTBEAT_AUTH_TIMEOUT_MS,claims.expires-Date.now()));
    // A replacement Join can hang before sessionActive becomes true. Watch
    // both the retiring session and the one replacement generation; never
    // allow a late watchdog to close an unrelated newer call.
    handoffWatchdog=setTimeout(()=>{
      if((sessionLifecycleGeneration!==handoff&&
          sessionLifecycleGeneration!==handoff+1)||
         (token!==oldToken&&token!==next))return;
      // The replacement's own independently authenticated Device/Trust
      // admission transfers capture responsibility to its NEW grant deadline.
      // Do not revoke a valid replacement because the OLD grant expired.
      if(pendingRenewalHandoff!==handoffState||handoffState.trusted)return;
      // leave() revokes in-flight joins and stops all physical tracks before
      // its first asynchronous boundary, even if no new Join was accepted.
      signedGrantRetired=true;
      void leave();
      ui.state.textContent="Access ended";
      ui.status.textContent="Call renewal timed out; local media capture stopped.";
      ucrRecordDiagnostic("Renewal Join watchdog stopped local capture","lifecycle");
    },handoffDeadlineMs);
    await closeServerPeer();
    teardownPeer();
    retireEndpointMlsState();
    mediaActive=false;
    if(streamAbort){streamAbort.abort();streamAbort=null;}
    if(streamRetryTimer){clearTimeout(streamRetryTimer);streamRetryTimer=null;}
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    try{
      await fetch("/v1/realtime/leave",{
        method:"POST",
        headers:{"Authorization":"Bearer "+oldToken,"Content-Type":"application/json"},
        body:JSON.stringify(oldBody),
        keepalive:true
      });
    }catch(_){}
    if(handoff!==sessionLifecycleGeneration)return;
    token=next;
    claims=nextClaims;
    sessionActive=false;
    if(heartbeatTimer){clearInterval(heartbeatTimer);heartbeatTimer=null;}
    ui.expires.textContent=new Date(claims.expires).toLocaleTimeString();
    ui.status.textContent="Renewing authorized call access before the signed grant expires.";
    try{
      await join();
    }finally{
      // Both a rejected preflight returning normally and a thrown Join failure
      // must release old camera/microphone capture after the old peer retires.
      // The lifecycle fence prevents stopping a newer unrelated session.
      if(!sessionActive&&
         (sessionLifecycleGeneration===handoff||sessionLifecycleGeneration===handoff+1)){
        stopLocalCapture();
        ui.status.textContent+=" Camera/microphone capture stopped pending fresh authorization.";
        ucrRecordDiagnostic("Renewal Join not authorized; local capture stopped","lifecycle");
      }
    }
  }catch(e){
    if(generation===sessionLifecycleGeneration&&sessionActive){
      if(!isLocalRoom&&claims.call_id.startsWith("fp-m-")){
        ucrRecordDiagnostic("Live renewal failed: "+ucrDiagnosticReason(e?.message),"lifecycle");
        await endUnverifiedMedia(generation,"Live media authorization renewal failed; capture stopped.");
      }
      else ui.status.textContent="Call access renewal failed: "+e.message;
    }
  }finally{
    clearTimeout(preflightWatchdog);
    clearTimeout(handoffWatchdog);
    if(pendingRenewalHandoff===handoffState)pendingRenewalHandoff=null;
    // A rejected or invalid renewal can settle before its watchdog runs.
    // Cancelling the timer must never preserve capture on an expired grant.
    if(generation===sessionLifecycleGeneration&&sessionActive&&
       claims&&!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)
      void endUnverifiedMedia(generation,
        "Signed session expired without renewal; media capture stopped.");
    renewLocalRoomGrant.busy=false;
  }
}
function releaseRoomPresence(){
  try{
    const id=sessionStorage.getItem("ucrRoomUser");
    if(!id)return;
    const all=JSON.parse(localStorage.getItem("ucrRoomPresence")||"{}");
    if(!all||typeof all!=="object")return;
    delete all[id];
    localStorage.setItem("ucrRoomPresence",JSON.stringify(all));
  }catch(_){}
}
function installLocalRoomMediaHost(){
  if(sessionStorage.getItem("ucrLocalRoom")!=="1")return;
  localRoomMediaHost=true;
  // Presence means this tab is inside the call. Starting it before the room
  // has reserved a user makes a retry in the same tab look like a second person.
  if(typeof token==="string"&&token){
    holdRoomPresence();
    if(!installLocalRoomMediaHost.presence)installLocalRoomMediaHost.presence=setInterval(holdRoomPresence,2000);
  }
  if(!installLocalRoomMediaHost.watching){
    installLocalRoomMediaHost.watching=true;
    setInterval(()=>{
      if(sessionActive&&mediaActive&&e2eeAdapterReady){
        refreshLocalRoomEndpointAuthority().catch(e=>{if(sessionActive)ui.status.textContent="Encrypted media membership refresh failed: "+e.message;});
      }
    },300);
  }
  const roomApi=sessionStorage.getItem("ucrRoomApi")||"";
  if(!roomApi)throw new Error("Local room API address is missing");
  const roomPost=async(path,payload)=>{
    const response=await fetch(localRoomRequestUrl(path),{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify(payload)
    });
    const data=await response.json();
    if(!response.ok||!data.ok)throw new Error(data.message||"Local room request failed");
    return data;
  };
  window.ucrCanonicalDeviceAuthority={
    async inspect(binding){
      const data=await roomPost("/v1/room/inspect",{deviceId:binding.deviceId});
      return {
        deviceActive:data.deviceActive===true,
        deviceRevoked:data.deviceRevoked===true,
        activeKey:data.keyId&&data.publicKeyBase64?{
          keyId:data.keyId,
          publicKey:endpointBase64ToBytes(data.publicKeyBase64)
        }:null
      };
    },
    async approveNewDevice(_binding,signer){
      await roomPost("/v1/room/trust",{
        externalUserId:sessionStorage.getItem("ucrRoomUser")||"",
        keyId:signer.keyId,
        publicKeyBase64:bytesToBase64(signer.publicKey)
      });
    }
  };
  window.ucrCanonicalMediaAdmissionResolver=createEndpointAdmissionResolver();
}
// ONE admission resolver for the local room and first-party Calls: trust comes
// from the canonical mls-context trusted_device_keys of the media Group Call.
// For a first-party direct Call, the expected MLS peer is NOT inferred from
// SFU frames, Welcome or a join URL. The independently authenticated BFF
// resolves the two committed Device IDs against live canonical Identity/Trust.
async function verifiedFirstPartyPeerDevice(bootstrap,context){
  if(!bootstrap.claims.callId.startsWith("fp-m-"))return null;
  const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
  const host=firstPartyCanonicalHttpHost;
  if(!host||!callId||!/^[A-Za-z0-9_.:@-]{1,128}$/.test(callId)){
    throw new Error("First-party accepted Call authority unavailable");
  }
  const user=await host.resumeAuthenticatedDevice();
  if(!sessionActive||!claims||claims.session_id!==bootstrap.claims.sessionId||
     user.tenantId!==bootstrap.claims.tenantId||
     user.namespaceId!==bootstrap.claims.namespaceId||
     user.participantId!==bootstrap.claims.participantId||
     user.deviceId!==bootstrap.claims.deviceId){
    throw new Error("First-party Device changed during MLS admission");
  }
  const call=await host.getDirectCall(user,callId);
  if(call.state!=="active"||!Number.isSafeInteger(call.revision)){
    throw new Error("Canonical direct Call is no longer active");
  }
  const descriptor=await host.describeAcceptedCallMls(user,{
    callId,expectedRevision:call.revision
  });
  const peer=descriptor.expectedPeerDeviceId;
  if(!sessionActive||!claims||claims.session_id!==bootstrap.claims.sessionId||
     descriptor.mediaCallId!==bootstrap.claims.callId||
     descriptor.groupId!==bootstrap.groupId||
     descriptor.deviceId!==bootstrap.claims.deviceId||
     descriptor.cryptoEpoch!==Number(bootstrap.state.crypto_epoch())||
     descriptor.cryptoStateRef!==bootstrap.state.crypto_state_ref()||
     !peer||peer===bootstrap.claims.deviceId){
    throw new Error("Committed canonical MLS peer Device does not match this Call");
  }
  const keys=Array.isArray(context.trusted_device_keys)?context.trusted_device_keys:[];
  if(keys.filter(key=>key.device_id===peer).length!==1){
    throw new Error("Expected MLS peer has no unique current trusted signing key");
  }
  return peer;
}
function createEndpointAdmissionResolver(){
  return async bootstrap=>{
    const context=await fetchEndpointMlsContext();
    if(!context.media_negotiation_ref||!context.media_negotiation_generation){
      throw new Error("Canonical media negotiation is not active yet");
    }
    const epoch=bootstrap.state.crypto_epoch();
    if(BigInt(context.group_crypto_epoch)!==BigInt(epoch)){
      throw new Error("Endpoint MLS epoch differs from the canonical conference epoch");
    }
    const keys=Array.isArray(context.trusted_device_keys)?context.trusted_device_keys:[];
    const expectedPeerDeviceId=await verifiedFirstPartyPeerDevice(bootstrap,context);
    const local=keys.find(key=>key.device_id===bootstrap.claims.deviceId);
    if(!local)throw new Error("This device has no active trusted signing key");
    if(!window.ucrProtectedDeviceKeyVault){
      const module=await import("./endpoint-media/reference_browser_media_installer.js");
      window.ucrProtectedDeviceKeyVault=module.createUcrBrowserProtectedDeviceVault();
    }
    const vault=window.ucrProtectedDeviceKeyVault;
    const scope={
      tenantId:bootstrap.claims.tenantId,
      namespaceId:bootstrap.claims.namespaceId,
      deviceId:bootstrap.claims.deviceId
    };
    let bridgeInstalled=false;
    const seed=await vault.withAuthorizedSeed(
      scope,
      async()=>sessionActive,
      async value=>value.slice(),
      ()=>{bridgeInstalled=true;}
    );
    if(bridgeInstalled)throw new Error("Canonical device trust changed before media start");
    const audioContext=window.ucrLocalRoomAudioContext||new AudioContext();
    window.ucrLocalRoomAudioContext=audioContext;
    resumeRoomAudio(audioContext);
    const keyById=new Map(keys.map(key=>[key.key_id,endpointBase64ToBytes(key.public_key_base64)]));
    localRoomAuthorityFingerprint=endpointAuthorityFingerprint(context);
    return {
      sessionId:bootstrap.claims.sessionId,
      deviceId:bootstrap.claims.deviceId,
      participantId:bootstrap.claims.participantId,
      principalKindCode:bootstrap.claims.participantKind,
      binding:{
        tenantId:bootstrap.claims.tenantId,
        namespaceId:bootstrap.claims.namespaceId,
        callId:bootstrap.claims.callId,
        groupId:bootstrap.groupId,
        negotiationRef:context.media_negotiation_ref,
        negotiationGeneration:BigInt(context.media_negotiation_generation),
        cryptoEpoch:BigInt(epoch)
      },
      signingKeyId:local.key_id,
      signingSeed:seed,
      trustedLocalVerifyingKey:endpointBase64ToBytes(local.public_key_base64),
      ...(expectedPeerDeviceId?{expectedPeerDeviceId}:{}),
      trustedKeys:{
        resolve(_header,keyId){
          const key=keyById.get(keyId);
          if(!key)throw new Error("Unknown device signing key");
          return key;
        }
      },
      audioContext,
      remoteVideoCanvas:document.getElementById("remote-e2ee-canvas"),
      isCurrent:()=>sessionActive&&!!claims&&claims.session_id===bootstrap.claims.sessionId,
      authorizeFrame:()=>sessionActive,
      authorizePublish:()=>sessionActive
    };
  };
}
// The room API is injected only into the /room document. A pasted conference
// grant never sees a loopback address here, and this string is not a secret.
function localRoomRequestUrl(path){
  const api=typeof sessionStorage!=="undefined"?sessionStorage.getItem("ucrRoomApi")||"":"";
  if(api==="same-origin")return path;
  if(api.startsWith("http://"))return api+path;
  return path;
}
function roomTrustImage(data){
  const key=data&&data.keyId&&typeof data.publicKeyBase64==="string"?{
    keyId:data.keyId,
    publicKey:endpointBase64ToBytes(data.publicKeyBase64)
  }:null;
  return {
    deviceActive:!!(data&&data.deviceActive===true),
    deviceRevoked:!!(data&&data.deviceRevoked===true),
    activeKey:key
  };
}
function sameRoomTrustKey(proved,data){
  if(!proved||!data||data.deviceActive!==true||data.deviceRevoked===true)return false;
  if(data.keyId!==proved.keyId||typeof data.publicKeyBase64!=="string")return false;
  const bytes=endpointBase64ToBytes(data.publicKeyBase64);
  if(bytes.length!==proved.publicKey.length)return false;
  let difference=0;
  for(let i=0;i<bytes.length;i++)difference|=bytes[i]^proved.publicKey[i];
  return difference===0;
}
// The room document posts to its own origin. The gateway forwards those
// calls to the loopback room API, so the browser does not preflight each one.
// An absolute loopback URL remains valid for a grant renewal that still has
// the previous address stored.
function configuredLocalRoomApi(){
  const configured = document.documentElement.dataset.roomApi || "";
  if(configured==="same-origin")return configured;
  return configured.startsWith("http://")?configured:"";
}
function readRememberedRoomDevice(){
  try{
    const value=JSON.parse(localStorage.getItem("ucrRoomDevice")||"null");
    if(!value||typeof value.externalUserId!=="string"||typeof value.role!=="string")return null;
    return value;
  }catch(_){return null;}
}
function roomPresenceFresh(externalUserId){
  try{
    const all=JSON.parse(localStorage.getItem("ucrRoomPresence")||"{}");
    const at=all&&typeof all==="object"?all[externalUserId]:null;
    return typeof at==="number"&&Date.now()-at<8000;
  }catch(_){return false;}
}
function rememberRoomDevice(device){
  localStorage.setItem("ucrRoomDevice",JSON.stringify(device));
}
function startRoomPresence(){
  holdRoomPresence();
  if(!installLocalRoomMediaHost.presence)installLocalRoomMediaHost.presence=setInterval(holdRoomPresence,2000);
}
// The click that enters the room is the click that opens the camera. The
// MediaStream is attached to this document's video element and later published.
// A second getUserMedia after a navigation used to add the whole camera startup
// again, after trust and MLS had already been waited out.
function startRoomGestureCapture(){
  if(localStream||localMediaPromise)return;
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)return;
  const epoch=roomGestureEpoch;
  const preference=plConsumerPrefs();
  const preferred=preference.video?preferredCameraCapture(""):false;
  const microphone=preference.mic?preferredMicCapture(ucrMicExplicitId):false;
  if(!preferred&&!microphone)return;
  const capture=(async()=>{
    try{
      const stream=await ucrGetUserMedia({audio:microphone,video:preferred},()=>epoch===roomGestureEpoch);
      if(epoch!==roomGestureEpoch){
        stream.getTracks().forEach(track=>track.stop());
        return null;
      }
      localStream=stream;
      ui.localVideo.srcObject=stream;
      const playing=ui.localVideo.play();
      if(playing&&typeof playing.catch==="function")playing.catch(()=>{});
      return stream;
    }catch(error){
      if(epoch===roomGestureEpoch)ui.status.textContent="Камера не открылась: "+error.message;
      return null;
    }
  })();
  localMediaPromise=capture;
  capture.finally(()=>{if(localMediaPromise===capture)localMediaPromise=null;});
}
function resumeLocalRoomPlayback(){
  const existing=window.ucrLocalRoomAudioContext;
  const audioContext=existing&&existing.state!=="closed"?existing:new AudioContext();
  window.ucrLocalRoomAudioContext=audioContext;
  const resumed=audioContext.resume();
  if(resumed&&typeof resumed.catch==="function")resumed.catch(()=>{});
}
let roomRosterTimer=null;
let viewingRecorder=null;
let viewingStream=null;
let viewingOwned=[];
let viewingChunks=[];
let viewingBytes=0;
let viewingTimer=null;
let viewingCopyStarting=false;
function startRoomRoster(){
  if(typeof sessionStorage==="undefined"||sessionStorage.getItem("ucrLocalRoom")!=="1")return;
  if(roomRosterTimer)return;
  refreshRoomRoster().catch(()=>{});
  roomRosterTimer=setInterval(()=>{if(ucrBackgroundIdle())return;refreshRoomRoster().catch(()=>{});},3000);
}
async function refreshRoomRoster(){
  if(!token)return;
  const list=document.getElementById("room-people-list");
  if(!list)return;
  const response=await fetch(localRoomRequestUrl("/v1/room/roster"),{
    method:"POST",
    headers:{"content-type":"application/json","authorization":"Bearer "+token},
    body:"{}"
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok||!data.ok){
    list.textContent=data.message||"Список участников недоступен";
    return;
  }
  list.replaceChildren();
  const people=Array.isArray(data.people)?data.people:[];
  const selfId=sessionStorage.getItem("ucrRoomUser");
  if(data.selfRole&&selfId&&sessionActive){
    const self=people.find(person=>person.externalUserId===selfId);
    if(!self||self.active===false){
      const blocked=!!(self&&self.blocked);
      if(typeof leave==="function")leave().catch(()=>{});
      ui.state.textContent="Access ended";
      ui.status.textContent=blocked?"Вас заблокировали в этой комнате.":"Вас выгнали из комнаты.";
      return;
    }
  }
  if(!people.length){
    list.textContent="В комнате пока только вы.";
    return;
  }
  for(const person of people){
    const row=document.createElement("div");
    row.className="person";
    const name=document.createElement("b");
    name.textContent=person.displayName||person.externalUserId||"Участник";
    row.appendChild(name);
    const meta=document.createElement("span");
    const role=person.role==="speaker"?"спикер":"зритель";
    const flags=[];
    if(person.blocked)flags.push("заблокирован");
    else if(person.active)flags.push("в эфире");
    else flags.push("не в эфире");
    if(typeof person.silencedUntil==="number"&&person.silencedUntil>Date.now()){
      flags.push("чат до "+new Date(person.silencedUntil).toLocaleTimeString());
    }
    meta.textContent=" · "+role+" · "+flags.join(", ");
    row.appendChild(meta);
    if(data.selfRole==="speaker"&&person.role==="attendee"){
      const actions=person.blocked?[["unblock","Разблокировать"]]:[
        ["kick","Выгнать"],
        ["block","Заблокировать"],
        ["silence","Чат на 5 мин",5],
        ["silence","Чат на 15 мин",15],
        ["silence","Чат на 60 мин",60],
        ["unsilence","Разрешить чат"]
      ];
      for(const [action,label,minutes] of actions){
        const button=document.createElement("button");
        button.type="button";
        button.className="secondary";
        button.textContent=label;
        button.addEventListener("click",()=>{
          roomModerate(action,person.externalUserId,minutes).catch(error=>{
            ui.status.textContent=error&&error.message?error.message:"Комната не ответила";
          });
        });
        row.appendChild(button);
      }
    }
    list.appendChild(row);
  }
}
async function roomModerate(action,externalUserId,silenceMinutes){
  const response=await fetch(localRoomRequestUrl("/v1/room/moderate"),{
    method:"POST",
    headers:{"content-type":"application/json","authorization":"Bearer "+token},
    body:JSON.stringify({action,externalUserId,silenceMinutes})
  });
  const data=await response.json().catch(()=>({}));
  if(!response.ok||!data.ok)throw new Error(data.message||"Комната не ответила");
  await refreshRoomRoster();
}
function viewingCopyId(){
  const raw=claims&&typeof claims.session_id==="string"?claims.session_id:"";
  const id=raw.replace(/[^A-Za-z0-9_-]/g,"").slice(0,80);
  return id;
}
function startRoomViewingCopy(){
  if(typeof sessionStorage==="undefined"||sessionStorage.getItem("ucrLocalRoom")!=="1")return;
  if(viewingCopiesDisabled)return;
  if(viewingRecorder||viewingCopyStarting)return;
  if(typeof MediaRecorder==="undefined")return;
  viewingCopyStarting=true;
  const generation=sessionLifecycleGeneration;
  const waitAndRecord=async()=>{
    // Never capture decoded media until the opt-in endpoint has admitted
    // this exact room bearer. Default-off means no local recorder either.
    const admissionToken=token;
    if(!admissionToken)return;
    const permission=await fetch("/room/viewings",{headers:{authorization:"Bearer "+admissionToken},cache:"no-store"});
    if(!permission.ok){if([401,403,404].includes(permission.status))viewingCopiesDisabled=true;return;}
    if(token!==admissionToken||!mediaActive||generation!==sessionLifecycleGeneration)return;
    for(let attempt=0;attempt<10;attempt++){
      if(!mediaActive||generation!==sessionLifecycleGeneration)return;
      const canvas=ui.remoteCanvas;
      if(canvas&&!canvas.classList.contains("hidden"))break;
      if(attempt>=6&&localStream&&localStream.getVideoTracks().length)break;
      await new Promise(resolve=>setTimeout(resolve,500));
    }
    if(token!==admissionToken||!mediaActive||generation!==sessionLifecycleGeneration||viewingRecorder)return;
    const tracks=[];
    viewingOwned=[];
    const canvas=ui.remoteCanvas;
    let video=null;
    if(canvas&&!canvas.classList.contains("hidden")&&typeof canvas.captureStream==="function"){
      const captured=canvas.captureStream(15);
      viewingOwned.push(captured);
      video=captured.getVideoTracks()[0]||null;
    }
    if(!video&&localStream)video=localStream.getVideoTracks()[0]||null;
    if(video&&typeof video.clone==="function")tracks.push(video.clone());
    const remoteAudio=typeof remoteStream!=="undefined"&&remoteStream?remoteStream.getAudioTracks()[0]:null;
    const localAudio=localStream?localStream.getAudioTracks()[0]:null;
    const audio=remoteAudio||localAudio;
    if(audio&&typeof audio.clone==="function")tracks.push(audio.clone());
    if(!tracks.length)return;
    const stream=new MediaStream(tracks);
    let recorder;
    try{
      const mime=MediaRecorder.isTypeSupported("video/webm;codecs=vp8,opus")?"video/webm;codecs=vp8,opus":"video/webm";
      recorder=new MediaRecorder(stream,{mimeType:mime});
    }catch(_){
      try{recorder=new MediaRecorder(stream);}catch(__){stream.getTracks().forEach(track=>track.stop());return;}
    }
    viewingChunks=[];
    viewingBytes=0;
    recorder.ondataavailable=event=>{
      if(!event.data||!event.data.size)return;
      if(viewingBytes+event.data.size>32*1024*1024)return;
      viewingChunks.push(event.data);
      viewingBytes+=event.data.size;
    };
    if(token!==admissionToken||!mediaActive||generation!==sessionLifecycleGeneration){
      stream.getTracks().forEach(track=>{if(track.readyState==="live")track.stop();});
      return;
    }
    recorder.start(4000);
    viewingRecorder=recorder;
    viewingStream=stream;
    viewingTimer=setInterval(()=>{uploadViewingCopy().catch(()=>{});},8000);
    if(!mediaActive||generation!==sessionLifecycleGeneration)stopRoomViewingCopy();
  };
  waitAndRecord().catch(()=>{}).finally(()=>{viewingCopyStarting=false;});
}
let viewingCopiesDisabled=false;
const roomViewingObjectUrls=[];
async function uploadViewingCopy(){
  if(!viewingChunks.length||viewingCopiesDisabled||!token)return;
  const id=viewingCopyId();
  if(!id)return;
  const blob=new Blob(viewingChunks,{type:"video/webm"});
  // Viewing copies hold decrypted media: the server keeps them only when the
  // operator enabled them, and only for an authenticated room member.
  const response=await fetch("/v1/room/viewing",{
    method:"POST",
    headers:{"content-type":"video/webm","x-ucr-viewing-id":id,"authorization":"Bearer "+token},
    body:blob
  });
  if([401,403,404,507].includes(response.status)){
    viewingCopiesDisabled=true;
    stopRoomViewingCopy();
    return;
  }
  refreshRoomViewings().catch(()=>{});
}
function stopRoomViewingCopy(){
  if(viewingTimer){clearInterval(viewingTimer);viewingTimer=null;}
  const recorder=viewingRecorder;
  const stream=viewingStream;
  const owned=viewingOwned;
  viewingRecorder=null;
  viewingStream=null;
  viewingOwned=[];
  const release=()=>{
    if(stream)stream.getTracks().forEach(track=>{if(track.readyState==="live")track.stop();});
    for(const item of owned){
      if(item&&typeof item.getTracks==="function")item.getTracks().forEach(track=>{if(track.readyState==="live")track.stop();});
    }
    uploadViewingCopy().catch(()=>{});
  };
  if(recorder&&recorder.state!=="inactive"){
    recorder.onstop=release;
    recorder.stop();
    return;
  }
  release();
}
async function refreshRoomViewings(){
  const list=document.getElementById("room-viewings-list");
  if(!list)return;
  if(!token)return;
  const auth={authorization:"Bearer "+token};
  const response=await fetch("/room/viewings",{headers:auth});
  const data=await response.json().catch(()=>({}));
  if(!response.ok||!data.ok||!Array.isArray(data.viewings)){
    list.textContent="Записи просмотра недоступны.";
    return;
  }
  // Rows are rebuilt after every upload: release earlier object URLs.
  for(const url of roomViewingObjectUrls)URL.revokeObjectURL(url);
  roomViewingObjectUrls.length=0;
  list.replaceChildren();
  if(!data.viewings.length){
    list.textContent="Пока нет записи просмотра.";
    return;
  }
  for(const item of data.viewings){
    if(!item||typeof item.id!=="string"||!/^[A-Za-z0-9_-]{1,80}$/.test(item.id))continue;
    const row=document.createElement("div");
    row.className="viewing";
    const title=document.createElement("span");
    const when=typeof item.updatedAt==="number"?new Date(item.updatedAt).toLocaleString():item.id;
    title.textContent="Просмотр "+when;
    row.appendChild(title);
    const video=document.createElement("video");
    video.controls=true;
    video.playsInline=true;
    // Download a copy (up to 32 MiB) only when the user asks for it.
    const open=document.createElement("button");
    open.type="button";
    open.textContent="Открыть";
    open.addEventListener("click",()=>{
      open.disabled=true;
      fetch("/room/viewings/"+item.id,{headers:auth}).then(r=>r.ok?r.blob():null).then(blob=>{
        if(!blob||!video.isConnected){open.disabled=false;return;}
        const url=URL.createObjectURL(blob);
        roomViewingObjectUrls.push(url);
        video.src=url;
        open.remove();
      }).catch(()=>{open.disabled=false;});
    });
    row.appendChild(open);
    row.appendChild(video);
    list.appendChild(row);
  }
}
function beginLocalRoomLobby(){
  const api=configuredLocalRoomApi();
  const lobby=document.getElementById("room-lobby");
  if(!api||!lobby)return false;
  applyLocale("ru");
  document.title="Комната UCR";
  ui.brandName.textContent="Комната UCR";
  lobby.classList.remove("hidden");
  ui.join.classList.add("hidden");
  // Do not offer a Join button when the room backend is missing. /readyz
  // checks the gateway, not the separate Room API. This probe is only
  // network readiness; admission, MLS and media still require full verification.
  const roomSubmit=document.getElementById("room-submit");
  if(roomSubmit)roomSubmit.disabled=true;
  ui.status.textContent="Проверяем доступность эфира…";
  fetch("/v1/room/status",{cache:"no-store"}).then(async response=>{
    if(!response.ok)throw new Error("room_unavailable");
    const result=await response.json();
    if(result.ok!==true||result.transport!=="canonical-room-ready")throw new Error("room_unavailable");
    if(roomSubmit)roomSubmit.disabled=false;
    ui.status.textContent="Эфир доступен. Укажите имя и нажмите «Подключиться».";
  }).catch(()=>{
    if(roomSubmit)roomSubmit.disabled=true;
    ui.status.textContent="Эфир временно недоступен: production-сервис комнаты не готов. Звонки продолжают работать.";
  });
  ui.footerNote.textContent="Камера и микрофон спикера открываются этим нажатием и остаются на этой странице. Экран спикер показывает кнопкой «Показать экран».";
  // Availability status is owned by the /v1/room/status preflight above.
  // Compile the endpoint runtime while the name is typed, beside the click,
  // not after a second document has thrown the first camera away.
  loadEndpointWasmModule().catch(()=>{});
  const people=document.getElementById("room-people");
  const viewings=document.getElementById("room-viewings");
  if(people)people.classList.remove("hidden");
  if(viewings)viewings.classList.remove("hidden");
  refreshRoomViewings().catch(()=>{});
  const installerReady=import("./endpoint-media/reference_browser_media_installer.js");
  lobby.addEventListener("submit",event=>{
    submitLocalRoom(event,api,installerReady).catch(error=>{
      // The room is the same document as the preview: failed enrollment
      // must not leave an open microphone/camera behind a retry button.
      stopLocalCapture();
      releaseRoomPresence();
      localRoomTrustReceipt=null;
      ui.status.textContent=error&&error.message?error.message:"Комната не ответила";
      const submit=document.getElementById("room-submit");
      if(submit)submit.disabled=false;
    });
  });
  return true;
}
async function submitLocalRoom(event,api,installerReady){
  event.preventDefault();
  const name=document.getElementById("room-name").value.trim();
  const role=document.getElementById("room-role").value;
  const submit=document.getElementById("room-submit");
  if(!name||!submit||submit.disabled)return;
  submit.disabled=true;
  const lobby=document.getElementById("room-lobby");
  let entered=false;
  try{
  // The form leaves immediately. Status stays on enrollment until encrypted
  // media is up; this is not a Connected claim. Playback resumes inside the
  // gesture, and the speaker camera opens once at the call resolution.
  if(lobby)lobby.classList.add("hidden");
  resumeLocalRoomPlayback();
  sessionStorage.setItem("ucrLocalRoom","1");
  sessionStorage.setItem("ucrRoomApi",api);
  installLocalRoomMediaHost();
  if(role==="speaker")startRoomGestureCapture();
  else stopLocalCapture();
  ui.state.textContent="Joining";
  ui.status.textContent="Подтверждаем ключ устройства. Камера, если вы спикер, уже открывается.";
  const module=await installerReady;
  if(!module||typeof module.createUcrCanonicalDevicePreparation!=="function"||
     typeof module.createUcrBrowserProtectedDeviceVault!=="function"){
    throw new Error("Сборка медиаустройства недоступна");
  }
  if(!window.ucrProtectedDeviceKeyVault){
    window.ucrProtectedDeviceKeyVault=module.createUcrBrowserProtectedDeviceVault();
  }
  const roomPost=async(path,payload)=>{
    const response=await fetch(localRoomRequestUrl(path),{
      method:"POST",
      headers:{"content-type":"application/json"},
      body:JSON.stringify(payload)
    });
    const data=await response.json().catch(()=>({}));
    if(!response.ok||!data.ok)throw new Error(data.message||"Комната не ответила");
    return data;
  };
  const remembered=readRememberedRoomDevice();
  const own=sessionStorage.getItem("ucrRoomUser");
  const samePerson=remembered&&remembered.role===role&&
    (!remembered.displayName||remembered.displayName===name)&&
    (own===remembered.externalUserId||!roomPresenceFresh(remembered.externalUserId));
  // Opening image and the later grant are two calls. The possession proof
  // runs between them against the opening image. Commit is the authoritative
  // re-read: its trust image has to match the key that was just proved.
  const opened=await roomPost("/v1/room/enter",{
    phase:"open",
    displayName:name,
    role,
    externalUserId:samePerson?remembered.externalUserId:undefined,
    deviceId:remembered&&typeof remembered.deviceId==="string"?remembered.deviceId:undefined
  });
  if(!opened.deviceId||!opened.participantId||!opened.tenantId||!opened.externalUserId){
    throw new Error("Комната не выдала устройство");
  }
  sessionStorage.setItem("ucrRoomUser",opened.externalUserId);
  rememberRoomDevice({
    externalUserId:opened.externalUserId,
    deviceId:opened.deviceId,
    role,
    displayName:name
  });
  startRoomPresence();
  const binding=Object.freeze({
    tenantId:opened.tenantId,
    namespaceId:opened.namespaceId??null,
    participantId:opened.participantId,
    deviceId:opened.deviceId
  });
  let trustImage=roomTrustImage(opened);
  const preparationAuthority={
    async inspect(){
      const key=trustImage.activeKey;
      return {
        deviceActive:trustImage.deviceActive===true,
        deviceRevoked:trustImage.deviceRevoked===true,
        activeKey:key?{keyId:key.keyId,publicKey:key.publicKey.slice()}:null
      };
    },
    async approveNewDevice(_binding,signer){
      if(!signer||typeof signer.keyId!=="string"||!(signer.publicKey instanceof Uint8Array)||signer.publicKey.length!==32){
        throw new Error("Ключ устройства не подтверждён");
      }
      trustImage={
        deviceActive:true,
        deviceRevoked:false,
        activeKey:{keyId:signer.keyId,publicKey:signer.publicKey.slice()}
      };
    }
  };
  const prepare=module.createUcrCanonicalDevicePreparation(
    preparationAuthority,window.ucrProtectedDeviceKeyVault);
  await prepare(binding);
  const proved=trustImage.activeKey;
  if(!proved)throw new Error("Ключ устройства не подтверждён");
  const committed=await roomPost("/v1/room/enter",{
    phase:"commit",
    externalUserId:opened.externalUserId,
    deviceId:opened.deviceId,
    keyId:proved.keyId,
    publicKeyBase64:bytesToBase64(proved.publicKey)
  });
  if(!sameRoomTrustKey(proved,committed)){
    throw new Error("Ключ устройства не совпал с ответом комнаты");
  }
  const fragment=typeof committed.joinFragment==="string"?committed.joinFragment:"";
  const next=new URLSearchParams(fragment.startsWith("#")?fragment.slice(1):fragment).get("ucr_join");
  if(!next)throw new Error("Сервер не выдал подписанный вход");
  const issued=readGrant(next);
  if(issued.device_id!==binding.deviceId||issued.participant_id!==binding.participantId){
    throw new Error("Подписанный вход выдан другому устройству");
  }
  if(Date.now()>=issued.expires)throw new Error("Join grant has expired");
  token=next;
  claims=issued;
  entered=true;
  if(typeof startRoomRoster==="function")startRoomRoster();
  localRoomTrustReceipt={
    deviceId:claims.device_id,
    sessionId:claims.session_id,
    keyId:committed.keyId,
    publicKey:endpointBase64ToBytes(committed.publicKeyBase64),
    checkedAt:Date.now()
  };
  ui.join.classList.remove("hidden");
  ui.expires.textContent=new Date(claims.expires).toLocaleTimeString();
  ui.status.textContent="Вход подтверждён. Подключаем защищённое медиа.";
  if(!scheduleWaitingRoom()){
    await join();
    // join() handles its own rejected admission. It can return without
    // throwing (for example, when the media authority is unavailable).
    // A rejected Join is not permission to keep the preview capturing.
    if(!sessionActive&&
       (ui.state.textContent==="Rejected"||ui.state.textContent==="Secure media unavailable")){
      throw new Error(ui.status.textContent||"Защищённое подключение отклонено");
    }
  }
  }catch(error){
    // Cancel an in-flight permission prompt as well as already-open tracks.
    // The capture epoch prevents a late getUserMedia success from reviving it.
    stopLocalCapture();
    releaseRoomPresence();
    localRoomTrustReceipt=null;
    if(!entered){
      // The camera opened on the click. A failed enrollment has to release
      // those tracks; this page no longer navigates away from them.
      stopLocalCapture();
      if(lobby)lobby.classList.remove("hidden");
      ui.join.classList.add("hidden");
      submit.disabled=false;
    }
    throw error;
  }
}
// An old same-tab Direct Call hint cannot authorize auto-joining an
// unrelated signed media grant. The canonical Call/Device owner must bind
// this exact direct Call to this exact derived media Call BEFORE join() can
// start permission prompts or local capture.
async function verifyFirstPartyAutoJoinHandoff(directCall,grant){
  if(!grant||typeof directCall!=="string"||
     !/^fp-[av]-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(directCall)||
     typeof grant.call_id!=="string"||!grant.call_id.startsWith("fp-m-"))
    throw new Error("No verified first-party direct Call handoff");
  await installFirstPartyDeviceAuthority();
  const host=firstPartyCanonicalHttpHost;
  if(!host)throw new Error("Authenticated first-party Call authority unavailable");
  const user=await host.resumeAuthenticatedDevice();
  if(user.tenantId!==grant.tenant_id||
     user.namespaceId!==(grant.namespace_id??null)||
     user.participantId!==grant.participant_id||
     user.deviceId!==grant.device_id)
    throw new Error("First-party media grant Device mismatch");
  const activeCall=await host.getDirectCall(user,directCall);
  if(activeCall.state!=="active"||!Number.isSafeInteger(activeCall.revision))
    throw new Error("First-party direct Call no longer accepted");
  const binding=await host.describeAcceptedCallMls(user,{
    callId:directCall,expectedRevision:activeCall.revision
  });
  if(binding.mediaCallId!==grant.call_id||binding.deviceId!==grant.device_id||
     sessionStorage.getItem("ucrFirstPartyDirectCall")!==directCall||
     claims!==grant||signedGrantRetired||Date.now()>=grant.expires)
    throw new Error("First-party auto-Join media Call binding mismatch");
  if(!["audio","video"].includes(activeCall.media))
    throw new Error("Canonical Direct Call media kind unavailable");
  // Verified against the active canonical Call, same Device, revision and
  // exactly the signed media Call; NEVER infer video from user preferences.
  firstPartyAcceptedMediaKind=activeCall.media;
}
try{
  const params=new URLSearchParams(location.hash.slice(1));applyBrandingFromFragment(params);token=params.get("ucr_join")||"";
  // Signed fragment grants are not shared media secrets.
  // /room has no grant yet. The form and the call share this document, so the
  // click's MediaStream is the call stream. A pasted grant still joins below.
  if(!(!token&&((typeof beginLocalRoomLobby==="function"&&beginLocalRoomLobby())||ucrResumeFirstPartyCallAfterReload()))){
  if(!token)throw new Error("Missing #ucr_join grant");
  claims=readGrant(token);firstPartyAcceptedMediaKind=null;
  if(Date.now()>=claims.expires)throw new Error("Join grant has expired");
  if(window.history&&typeof window.history.replaceState==="function"){
    window.history.replaceState(window.history.state,"",location.pathname+location.search);
  }
  ui.expires.textContent=new Date(claims.expires).toLocaleTimeString();
  installLocalRoomMediaHost();
  if(sessionStorage.getItem("ucrLocalRoom")==="1"){
    if(!scheduleWaitingRoom()){
      resumeRoomAudio(window.ucrLocalRoomAudioContext);
      join().catch(e=>{fail(e.message);});
    }
  }else if(!scheduleWaitingRoom()){
    // /start already obtained explicit acceptance and a Device-bound signed
    // Join. Continue that SAME first-party Call without a redundant click.
    // A pasted conference grant alone MUST NOT trigger microphone/camera.
    const directCall=sessionStorage.getItem("ucrFirstPartyDirectCall");
    const acceptedFirstPartyHandoff=claims.call_id.startsWith("fp-m-")&&
      /^fp-[av]-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(directCall||"");
    if(acceptedFirstPartyHandoff){
      ui.status.textContent="Принятый вызов: сверяем допуск и точную привязку к медиа…";
      const handoffClaims=claims,handoffToken=token;
      void verifyFirstPartyAutoJoinHandoff(directCall,handoffClaims).then(()=>{
        // A slow verification must not resurrect an expired, replaced or
        // explicitly retired grant after navigation or Logout.
        if(claims!==handoffClaims||token!==handoffToken||signedGrantRetired)return;
        resumeRoomAudio(window.ucrLocalRoomAudioContext);
        return join();
      }).catch(error=>{
        ui.state.textContent="Verification required";
        ui.status.textContent="Автовход не подтверждён. Откройте действующий вызов через PetrelLink.";
        if(typeof ucrRecordDiagnostic==="function")
          ucrRecordDiagnostic("First-party auto-Join refused: "+
            ucrDiagnosticReason(String(error?.message||error)),"lifecycle");
      });
    }else{
      ui.status.textContent="Signed grant loaded. Ready to join.";
    }
  }
  }
}catch(e){fail(e.message);}
// Hosts installing trust before client startup benefit from an idle preload.
// Hosts installing trust later may call this hook once authorized.
window.ucrPrewarmAuthorizedMediaRuntime=prewarmAuthorizedMediaRuntime;
prewarmAuthorizedMediaRuntime();
ui.join.addEventListener("click",()=>{
  resumeRoomAudio(window.ucrLocalRoomAudioContext);
  join();
});ui.leave.addEventListener("click",leave);
if(navigator.mediaDevices&&typeof navigator.mediaDevices.addEventListener==="function"){
  navigator.mediaDevices.addEventListener("devicechange",()=>{handleMediaDeviceChange();});
}
// Connection API is an advisory signal, not authorization or proof of loss.
const ucrNetworkConnection=navigator.connection||navigator.mozConnection||navigator.webkitConnection;
let ucrNetworkFingerprint=ucrNetworkConnection?String(ucrNetworkConnection.type||"unknown"):null;
let ucrNetworkRevision=0;
function ucrRetainRouteCheck(attempt){
  const hint=attempt?.routeHint;
  if(!hint||!sessionActive||!mediaActive||hint.generation!==sessionLifecycleGeneration||
     typeof peer==="undefined"||!peer)return;
  peer.__ucrPendingRouteCheck={...hint,readyAt:Date.now()};
}
ucrNetworkConnection?.addEventListener?.("change",()=>{
  const next=String(ucrNetworkConnection.type||"unknown"),changed=next!==ucrNetworkFingerprint;
  ucrNetworkFingerprint=next;
  if(!sessionActive||!navigator.onLine)return;
  if(changed)ucrRecordDiagnostic("Network interface changed; revalidating media route","webrtc");
  if(changed)ucrReprobeSuspendedNow("network interface changed");
  if(suspendDirectNetworkMedia.generation!==sessionLifecycleGeneration&&mediaActive){
    const hint={revision:++ucrNetworkRevision,generation:sessionLifecycleGeneration,networkType:next};
    if(typeof restarting!=="undefined"&&restarting){
      restarting.routeHint=hint;
      if(changed&&typeof startWebRtc!=="undefined"&&startWebRtc.negotiation&&
         startWebRtc.negotiation.generation===mediaCaptureGeneration)scheduleWebRtcRetry(true);
      return;
    }
    if(!changed){
      ucrRetainRouteCheck({routeHint:hint});
      return;
    }
    const live=typeof peer!=="undefined"&&peer?.__ucrVerifiedHandover;
    const age=live?Date.now()-live.at:Infinity;
    if(live&&age>=0&&age<=1250&&["wifi","cellular","ethernet","vpn"].includes(next)&&
       live.networkType===next&&peer.connectionState==="connected"&&
       (peer.iceConnectionState==="connected"||peer.iceConnectionState==="completed")&&
       !webrtcNeedsPeerRebuild){
      peer.__ucrVerifiedHandover=null;
      ucrRecordDiagnostic("Network change already verified by encrypted audio and consent","webrtc");
      return;
    }
    // Keep an authenticated, still-flowing old route during a bounded
    // opt-in standby preflight. Existing failure recovery can preempt it.
    if(typeof ucrPreflightTransportHint==="function"&&ucrPreflightTransportHint()){
      ucrRetainRouteCheck({routeHint:hint});return;
    }
    scheduleWebRtcRetry(true);
  }
});
window.addEventListener("offline",()=>{
  if(!sessionActive)return;
  ucrRecordDiagnostic("Browser network offline","webrtc");
  const generation=sessionLifecycleGeneration;
  ui.webrtcState.textContent="Offline";
  if(suspendDirectNetworkMedia(generation))return;
  if(ucrSoftNetworkRecoveryEnabled()){
    beginSoftNetworkGrace(generation);
    return;
  }
  void endUnverifiedMedia(generation,"Network unavailable; capture stopped until fresh authorization.",true);
});
window.addEventListener("online",()=>{
  if(!sessionActive)return;
  cancelSoftNetworkGrace();
  ucrRecordDiagnostic("Browser network online","webrtc");
  resumeRoomAudio(window.ucrLocalRoomAudioContext);
  ui.status.textContent="Network restored. Reconnecting media…";
  const generation=sessionLifecycleGeneration;
  if(!ucrReprobeSuspendedNow("browser online"))heartbeat().catch(e=>ucrHandleHeartbeatFailure(generation,e));
  scheduleStreamRetry();
  scheduleWebRtcRetry(true);
});
document.addEventListener("visibilitychange",()=>{
  if(!document.hidden&&sessionActive&&!mediaActive&&suspendDirectNetworkMedia.generation===sessionLifecycleGeneration){
    const generation=sessionLifecycleGeneration;
    const budget=suspendDirectNetworkMedia.restoreBudget;
    if(budget?.generation===generation)budget.nextAt=0;
    if(!ucrReprobeSuspendedNow("page visible"))heartbeat().catch(e=>ucrHandleHeartbeatFailure(generation,e));
  }
  if(!document.hidden&&sessionActive&&mediaActive){
    resumeRoomAudio(window.ucrLocalRoomAudioContext);
    ucrResumeVisibleNativeAudio();
    ucrResumeVisibleNativeVideo();
    // Catch up immediately on everything skipped while hidden.
    pollChat().catch(()=>{});pollReactions().catch(()=>{});pollActiveSpeaker().catch(()=>{});
    if(typeof refreshRoomRoster==="function"&&roomRosterTimer)refreshRoomRoster().catch(()=>{});
    ucrRenderDiagnostics();
    if(window.__ucrVideoCounters)window.__ucrVideoCounters.firstVisibleUnrenderedDecodeAt=0;
  }
});
window.addEventListener("pageshow",()=>{
  if(sessionActive&&mediaActive){
    resumeRoomAudio(window.ucrLocalRoomAudioContext);
    ucrResumeVisibleNativeAudio();
  }
});
window.addEventListener("pagehide",()=>{cancelSoftNetworkGrace();releaseRoomPresence();if(typeof stopRoomViewingCopy==="function")stopRoomViewingCopy();const leavingSequence=activeSessionSequence;activeSessionSequence=0;if(sessionActive)signedGrantRetired=true;++sessionLifecycleGeneration;++mediaCaptureGeneration;++heartbeatRequestGeneration;++roomGestureEpoch;clearTimeout(heartbeatWatchdog);heartbeatWatchdog=null;heartbeatInFlight=false;retireEndpointMlsState();if(sessionActive){ucrFreezePreLeaveSnapshot();closeServerPeer(true);if(leavingSequence>0)api("/v1/realtime/leave",{...body(),expected_session_sequence:leavingSequence},undefined,true).catch(()=>{});}sessionActive=false;mediaActive=false;stopAdaptiveMediaMonitoring();stopActiveSpeakerMonitoring();if(reactionTimer)clearInterval(reactionTimer);reactionTimer=null;if(chatTimer)clearInterval(chatTimer);chatTimer=null;if(waitTimer)clearTimeout(waitTimer);if(entryRetryTimer)clearTimeout(entryRetryTimer);if(streamRetryTimer)clearTimeout(streamRetryTimer);if(webrtcRetryTimer)clearTimeout(webrtcRetryTimer);if(streamAbort)streamAbort.abort();teardownPeer();if(screenStream)screenStream.getTracks().forEach(track=>track.stop());screenStream=null;stopLocalCapture();});


/* BEGIN PETRELLINK-CONSUMER-20261113-V3 - presentation, no independent Call/Join executor */
(function plCallConsumerView(){
 'use strict';
 const safe=id=>document.getElementById(id),status=safe('status');
 const labels=[['join','Подключиться'],['leave','Завершить'],['mic-toggle','Микрофон'],['camera-toggle','Камера'],['sound-unlock','Включить звук'],['screen-toggle','Показать экран'],['hand-toggle','Поднять руку']];
 function sync(){
  const join=safe('join'),leave=safe('leave');
  if(join)join.setAttribute('aria-label',join.disabled?'Подключение недоступно':'Подключиться к защищённому звонку');
  if(leave)leave.setAttribute('aria-label',leave.disabled?'Завершение недоступно':'Завершить звонок');
  for(const [id,name] of labels){const b=safe(id);if(b&&!b.title)b.title=name;}
  document.body.classList.toggle('pl-call-live',Boolean(leave&&!leave.disabled));
  if(status)status.setAttribute('aria-live','polite');
 }
 for(const b of document.querySelectorAll('#pl-call-primary button,#pl-call-actions button')){
  new MutationObserver(sync).observe(b,{attributes:true,attributeFilter:['disabled','hidden']});
 }
 // In-call toggles belong to the current media owner. Only the pre-call
 // controls change defaults for future calls, even if a device fails to open.
 sync();
})();
/* END PETRELLINK-CONSUMER-20261113-V3 */
