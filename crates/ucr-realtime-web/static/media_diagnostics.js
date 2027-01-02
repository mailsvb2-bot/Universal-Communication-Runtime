"use strict";
// Bounded, privacy-preserving local diagnostics. No bearer tokens, join grants,
// participant IDs, device IDs, SDP, room messages, local paths or media payloads.
const ucrDiagnosticsEvents=[];
const ucrDiagnosticsHead=[];
let ucrPreLeaveSnapshot=null;
const UCR_HISTORY_PREFIX="ucr.call-diagnostics.v1:";
let ucrHistoryIdentity=null, ucrHistoryAttempt=null, ucrHistoryLastWrite=0;
let ucrTimeline=null;
// The RTP sampler and this control-plane log share performance.now(), so a
// diagnosis can distinguish a failed HTTPS request from stopped media output.
const ucrControlRoutes=new Map([
  ["/v1/realtime/heartbeat","heartbeat"],["/v1/realtime/webrtc/start","start"],
  ["/v1/realtime/webrtc/restart","restart"],["/v1/realtime/webrtc/standby","standby"],["/v1/realtime/webrtc/remote-description","answer"],
  ["/v1/realtime/webrtc/close","close"],["/v1/realtime/receive-roster","roster"],
  ["/v1/realtime/subscriptions","subscriptions"]
]);
let ucrControlTimeline=null;
function ucrBeginControlTrace(path){
  const operation=ucrControlRoutes.get(path);
  if(!ucrHistoryAttempt||!operation||typeof performance==="undefined")return null;
  if(ucrControlTimeline?.attempt!==ucrHistoryAttempt)
    ucrControlTimeline={attempt:ucrHistoryAttempt,next:0,dropped:0,rows:[]};
  const trace=ucrControlTimeline;
  const row={n:++trace.next,operation,startedMs:Math.round(performance.now()),result:"pending"};
  trace.rows.push(row);
  if(trace.rows.length>96){trace.rows.shift();trace.dropped++;}
  return row;
}
function ucrFinishControlTrace(row,result){
  if(!row||ucrControlTimeline?.attempt!==ucrHistoryAttempt||!ucrControlTimeline.rows.includes(row))return;
  row.durationMs=Math.max(0,Math.round(performance.now())-row.startedMs);
  if(typeof result==="number"){
    row.httpStatus=Number.isInteger(result)&&result>=100&&result<=599?result:null;
    row.result=result>=200&&result<300?"headers-ok":
      result===401||result===403?"http-denied":result>=500?"http-server-error":"http-rejected";
    return;
  }
  row.result=result?.name==="TimeoutError"?"timeout":
    result?.name==="AbortError"?"cancelled":"transport-error";
}
function ucrControlTraceSnapshot(){
  const trace=ucrControlTimeline;
  if(!trace||trace.attempt!==ucrHistoryAttempt)return null;
  return {clock:"navigation-monotonic-ms",dropped:trace.dropped,rows:trace.rows.map(row=>({...row}))};
}
function ucrRecordRtpSample(now,h){
  if(!ucrHistoryAttempt)return;
  if(ucrTimeline?.attempt!==ucrHistoryAttempt)
    ucrTimeline={attempt:ucrHistoryAttempt,rows:[],dropped:0,columns:["timeMs","peerSample","bweKbps","rttMs","tier","videoCapBps","voicePtime","outAudioLoss","outVideoLoss","concealedPct","bufferMs","decodedFps","receivedKbps","videoState","hidden",
      "freshPlayout","concealedTotalPct","silentConcealedPct","audioGapMs","audioCapBps","audioWireKbps","videoProbe","staleFrames","pairChanged","localCandidateType","relayProtocol","relayEvidence","networkType","interfaceType","iceRestarting",
      "pairState","consentAgeMs","audioReportFresh","videoReportFresh","measuredAudioWireKbps","sealedVideoDelta","openedAudioDelta","openedVideoDelta",
      "cameraIntent","cameraSourceMuted","videoEncodingActive","sourceVideoDelta","encodedVideoDelta",
      "sfuAudioDelta","sfuAudioStallMs","fecPackets","detailBlock","upProbeBlock","captureLevel","inAudioRms",
      "appliedCameraCapBps","appliedScreenCapBps","transportRecoveryPhase","routeTrafficAdvancing","jitterOutput",
      "videoSendDelayMs","routeBaselineRttMs","sendQueueState","bufferTargetMs","bufferMinimumMs","playoutFloorMs","fecPacketsDiscarded","cameraTargetFps","retainedRepairHighCadence","playoutFloorReleaseReason"]};
  const w=h.neteq?.last;
  const recovery=typeof restarting!=="undefined"?restarting:null;
  const recoveryPhase=recovery?(recovery.ice===true?"ice-restart":"peer-rebuild"):
    typeof webrtcRetryTimer!=="undefined"&&webrtcRetryTimer?"backoff":"idle";
  ucrTimeline.rows.push([now,h.samples,h.last.bweKbps,h.last.rttMs,h.quality.target,h.quality.videoCapBps,
    h.voice.ptime,h.voice.remoteLoss,h.video.remoteLoss,h.audio.freshPlayout?w.concealedPct:null,
    h.audio.freshPlayout?w.jbMs:null,h.video.decodedFps,h.video.receivedKbps,h.recovery.videoState,!!document.hidden,
    h.audio.freshPlayout,h.audio.sampledNetEq?w.concealedTotalPct:null,h.audio.sampledNetEq?w.silentConcealedPct:null,
    h.audio.gapMs??null,h.quality.audioCapBps??null,h.voice.wireKbps??null,h.quality.videoProbe??false,
    h.staleThisWindow??null,h.pairChanged??false,window.__ucrIceSnapshot?.localCandidateType??null,
    window.__ucrIceSnapshot?.relayProtocol??null,window.__ucrIceSnapshot?.relayEvidence??null,
    h.path?.networkType??null,typeof ucrNetworkType==="function"&&typeof navigator!=="undefined"?
      ucrNetworkType((navigator.connection||navigator.mozConnection||navigator.webkitConnection)?.type):null,
    recoveryPhase==="ice-restart",h.last.pair??null,h.last.consentAgeMs??null,
    h.last.audioReportFresh??null,h.last.videoReportFresh??null,
    Number.isFinite(h.voice.measuredWireBps)?Math.ceil(h.voice.measuredWireBps/1000):null,
    h.last.sealedVideoDelta??null,h.last.openedAudioDelta??null,h.last.openedVideoDelta??null,
    h.last.cameraIntent??null,h.last.cameraSourceMuted??null,h.last.videoEncodingActive??null,
    h.last.sourceVideoDelta??null,h.last.encodedVideoDelta??null,
    h.last.sfuAudioDelta??null,h.last.sfuAudioStallMs??null,
    h.audio.sampledNetEq?w.fec??null:null,h.quality.detailBlock??null,h.quality.upProbeBlock??null,
    Number.isFinite(h.audio.captureLevel)?Math.round(h.audio.captureLevel*10000)/10000:null,
    Number.isFinite(h.audio.inRms)?Math.round(h.audio.inRms*10000)/10000:null,
    h.quality.appliedCameraCapBps??null,h.quality.appliedScreenCapBps??null,
    recoveryPhase,window.__ucrIceSnapshot?.routeTrafficAdvancing??null,h.audio.jitterOutput??null,
    h.quality.videoSendDelayMs??null,h.quality.routeBaselineRttMs??null,h.quality.sendQueueState??null,
    h.audio.sampledNetEq?w.jbTargetMs??null:null,h.audio.sampledNetEq?w.jbMinimumMs??null:null,
    h.audio.playoutFloorMs??null,h.audio.sampledNetEq?w.fecDiscarded??null:null,
    h.quality.videoFps??null,h.quality.cadenceProof?.retainedRepairHigh??null,
    h.audio.playoutFloorReleaseReason??null]);
  if(ucrTimeline.rows.length>1200){ucrTimeline.rows.shift();ucrTimeline.dropped++;}
}
async function ucrBindDiagnosticHistory(){
  const binding=window.ucrFirstPartyAuthenticatedBinding;
  const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
  if(!binding||!callId||!claims?.call_id?.startsWith("fp-m-"))return;
  const scope=JSON.stringify([binding.tenantId,binding.namespaceId,binding.participantId,binding.deviceId]);
  const digest=async value=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))),x=>x.toString(16).padStart(2,"0")).join("");
  const generation=sessionLifecycleGeneration;
  const [scopeHash,callHash]=await Promise.all([digest(scope),digest(scope+"\n"+callId)]);
  if(generation!==sessionLifecycleGeneration||binding!==window.ucrFirstPartyAuthenticatedBinding||callId!==sessionStorage.getItem("ucrFirstPartyDirectCall"))return;
  ucrHistoryIdentity=UCR_HISTORY_PREFIX+scopeHash+":"+callHash;
  ucrHistoryAttempt=Array.from(crypto.getRandomValues(new Uint8Array(16)),x=>x.toString(16).padStart(2,"0")).join("");
}
function ucrArchiveDiagnostics(reason,force=false){
  if(!ucrHistoryIdentity||!ucrHistoryAttempt)return;
  const now=Date.now();
  if(!force&&now-ucrHistoryLastWrite<10000)return;
  try{
    const report=ucrDiagnosticReport();
    // Only the existing sanitized report enters durable storage. Avoid
    // recursive preDisconnect copies; each boundary gets its own snapshot.
    delete report.preDisconnect;
    // The page owns its call history while the call runs: keep the parsed
    // object instead of re-parsing ~0.5 MB from storage every 10 s (a
    // main-thread stall on phones that delays the E2EE audio transform).
    const cached=ucrArchiveDiagnostics.cache;
    const memoryOnly=typeof ui!=="undefined"&&ui.joinedPrivacyMode==="private";
    const history=cached&&cached.identity===ucrHistoryIdentity&&cached.memoryOnly===memoryOnly?cached.history:
      ((!memoryOnly&&JSON.parse(localStorage.getItem(ucrHistoryIdentity)||"null"))||
       {schema:"ucr-call-history-v1",startedAt:report.capturedAt,attempts:[],droppedSnapshots:0});
    ucrArchiveDiagnostics.cache={identity:ucrHistoryIdentity,memoryOnly,history};
    let attempt=history.attempts.find(a=>a.id===ucrHistoryAttempt);
    if(!attempt){attempt={id:ucrHistoryAttempt,snapshots:[]};history.attempts.push(attempt);}
    if(ucrTimeline?.attempt===ucrHistoryAttempt)attempt.timeline=ucrTimeline;
    // Repeated manual saves must not displace in-call or outage evidence.
    if(reason==="manual-export"&&attempt.snapshots.at(-1)?.reason===reason)attempt.snapshots.pop();
    attempt.snapshots.push({reason,report});
    // Bound storage even during lengthy calls; preserve first and latest
    // checkpoints and count any omitted intermediate evidence.
    while(attempt.snapshots.length>12){
      const periodic=attempt.snapshots.findIndex((s,i)=>i>0&&i<attempt.snapshots.length-1&&s.reason==="periodic");
      attempt.snapshots.splice(periodic<0?1:periodic,1);history.droppedSnapshots++;
    }
    while(history.attempts.length>8){history.attempts.shift();history.droppedSnapshots++;}
    history.updatedAt=report.capturedAt;
    if(memoryOnly){ucrHistoryLastWrite=now;return;}
    // Other calls' histories do not change during this call: scan (full
    // JSON parse of every stored history) once per call, not every 10 s.
    let entries=ucrArchiveDiagnostics.others;
    if(!entries||ucrArchiveDiagnostics.othersFor!==ucrHistoryIdentity){
      const keys=Object.keys(localStorage).filter(k=>k.startsWith(UCR_HISTORY_PREFIX)&&k!==ucrHistoryIdentity);
      entries=keys.map(k=>{try{return {k,t:JSON.parse(localStorage.getItem(k)).updatedAt||""};}catch{return {k,t:""};}});
      entries.sort((a,b)=>a.t.localeCompare(b.t));
      while(entries.length>=20)localStorage.removeItem(entries.shift().k);
      ucrArchiveDiagnostics.others=entries;ucrArchiveDiagnostics.othersFor=ucrHistoryIdentity;
    }
    const encoded=JSON.stringify(history);
    // Browser quota differs; evict only diagnostic history, never keys,
    // settings or account state. A storage failure cannot block media.
    for(;;){
      try{localStorage.setItem(ucrHistoryIdentity,encoded);break;}
      catch(error){if(!entries.length)throw error;localStorage.removeItem(entries.shift().k);}
    }
    ucrHistoryLastWrite=now;
  }catch(_){}
}
function ucrFreezePreLeaveSnapshot(){
  // Observability is best-effort; it must NEVER veto security revocation,
  // synchronous track stop, or authenticated Leave on a partially torn-down UI.
  if( ucrPreLeaveSnapshot )return;
  try {
    ucrPreLeaveSnapshot=ucrDiagnosticReport();
    ucrArchiveDiagnostics("before-disconnect",true);
    ucrRecordDiagnostic("Pre-disconnect media snapshot captured","lifecycle");
  } catch (_) {
    ucrRecordDiagnostic("Pre-disconnect snapshot unavailable","lifecycle");
  }
}
// This list is for non-secret HTTP status diagnostics only. Keep it aligned
// with the canonical route switch in ucr-realtime-web/src/main.rs: obsolete
// /webrtc/offer and /webrtc/answer never existed in production, while their
// actual /start, /remote-description, /ice and /restart failures were hidden.
const ucrDiagnosticAllowedPaths=new Set([
 "/v1/realtime/join","/v1/realtime/heartbeat","/v1/realtime/leave",
 "/v1/realtime/mls-context","/v1/realtime/mls-key-package",
 "/v1/realtime/mls-bootstrap","/v1/realtime/media/publish",
 "/v1/realtime/media/stream","/v1/realtime/receive-roster",
 "/v1/realtime/subscriptions","/v1/realtime/adaptive-media",
 "/v1/realtime/audio-level","/v1/realtime/active-speaker",
 "/v1/realtime/chat/send","/v1/realtime/chat/get","/v1/realtime/chat/list",
 "/v1/realtime/reactions/publish","/v1/realtime/reactions/list",
 "/v1/realtime/webrtc/start","/v1/realtime/webrtc/remote-description",
 "/v1/realtime/webrtc/ice","/v1/realtime/webrtc/restart","/v1/realtime/webrtc/standby",
 "/v1/realtime/webrtc/close"
]);
function ucrRecordDiagnostic(event,category="runtime"){
  const safe=String(event).replace(/[^a-zA-Z0-9_ .:()/-]/g,"?").slice(0,180);
  const monotonic=typeof performance!=="undefined"?performance.now():null;
  if(event==="Join requested"||!Number.isFinite(ucrRecordDiagnostic.origin))
    ucrRecordDiagnostic.origin=monotonic;
  const elapsedMs=Number.isFinite(monotonic)&&Number.isFinite(ucrRecordDiagnostic.origin)?
    Math.max(0,Math.round(monotonic-ucrRecordDiagnostic.origin)):null;
  const entry={time:new Date().toISOString(),elapsedMs,category,safe};
  if(event==="Join requested"){
    fieldDiagnostics.reset();
    ucrDiagnosticsHead.length=0;ucrDiagnosticsEvents.length=0;ucrPreLeaveSnapshot=null;
    ucrHistoryIdentity=ucrHistoryAttempt=ucrTimeline=null;ucrHistoryLastWrite=0;
    ucrArchiveDiagnostics.cache=null;
    window.__ucrIceSnapshot=null;
    if(typeof ucrResetIceGather==="function"){
      ucrOfferedIceKinds="pending";
      ucrResetIceGather(null,ui.privacyMode.value);
    }
    window.__ucrRecoveryTotals={transportRecoveryRequests:0,peerRebuildRequests:0,lastReason:null,lastAt:null};
    if(typeof ucrShortHash==="function")ucrShortHash.aliases=null;
  }
  // Keep the first events of the current admission as well as the
  // rolling tail: a long call otherwise loses its own start (audit P2-3).
  if(ucrDiagnosticsHead.length<40)ucrDiagnosticsHead.push(entry);
  ucrDiagnosticsEvents.push(entry);
  if(ucrDiagnosticsEvents.length>80)ucrDiagnosticsEvents.shift();
}
// Rendering is the real user-visible success boundary, not DataChannel open.
window.ucrFirstAuthenticatedVideoRendered=()=>{
  if(sessionActive&&mediaActive){
    if(ucrActivationStartedAt&&ucrActivationFirstVideoMs===null){
      ucrActivationFirstVideoMs=Math.max(0,Math.round(performance.now()-ucrActivationStartedAt));
      ucrSetMediaActivationStage("FIRST_VIDEO_RENDERED");
    }
    ucrRecordDiagnostic("First authenticated video rendered","media");
    // A first frame ends startup latency, but MUST NOT disable the ongoing
    // bounded liveness monitor; video may stall again after transport loss.
  }
};
function ucrIceServerKinds(servers){
  const list=Array.isArray(servers)?servers:[];
  let stun=false,turn=false;
  for(const server of list){
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    if(!Array.isArray(urls))continue;
    for(const url of urls){
      if(typeof url!=="string")continue;
      if(/^turns?:/i.test(url))turn=true;
      else if(/^stuns?:/i.test(url))stun=true;
    }
  }
  return turn&&stun?"both":turn?"turn":stun?"stun":"none";
}
// "pending" means WebRTC start has not supplied iceServers yet.
// "none" means a real offer/configuration returned no ICE servers.
let ucrOfferedIceKinds="pending";
let ucrIceGather={
  startedAt:0, firstSrflxMs:null, firstRelayMs:null,
  errors:[], servers:[], turnHasUrls:false, turnHasCredentials:false,
  turnExpiresAtUnix:null, turnRemainingSecAtGather:null,
  serversAppliedBeforeGather:false, privacyMode:null, iceTransportPolicy:null
};
function ucrSanitizeIceUrl(url){
  if(typeof url!=="string")return null;
  const trimmed=url.trim();
  const m=trimmed.match(/^(turns?|stuns?):([^?]*)(?:\?(.*))?$/i);
  if(!m)return null;
  const scheme=m[1].toLowerCase();
  let host=m[2];
  // Drop userinfo if a malformed URL ever includes it.
  if(host.includes("@"))host=host.slice(host.lastIndexOf("@")+1);
  if(!/^(?:[a-zA-Z0-9.-]+|\[[0-9a-fA-F:]+\])(?::[0-9]{1,5})?$/.test(host)||host.length>253)return null;
  let transport=null;
  if(m[3]){
    for(const part of m[3].split("&")){
      const [key,value]=part.split("=");
      if(key&&key.toLowerCase()==="transport"&&value)
        transport=/^(udp|tcp)$/i.test(value)?value.toLowerCase():null;
    }
  }
  return transport?scheme+":"+host+"?transport="+transport:scheme+":"+host;
}
function ucrTurnCredentialMeta(servers){
  const list=Array.isArray(servers)?servers:[];
  let turnHasUrls=false,turnHasCredentials=false,expiresAtUnix=null;
  for(const server of list){
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    if(!Array.isArray(urls)||!urls.some(url=>typeof url==="string"&&/^turns?:/i.test(url)))continue;
    turnHasUrls=true;
    const user=typeof server.username==="string"?server.username:"";
    const cred=typeof server.credential==="string"?server.credential:"";
    if(user&&cred){
      turnHasCredentials=true;
      const stamp=Number(user.split(":")[0]);
      if(Number.isFinite(stamp)&&stamp>0)
        expiresAtUnix=expiresAtUnix===null?stamp:Math.min(expiresAtUnix,stamp);
    }
  }
  return {turnHasUrls,turnHasCredentials,expiresAtUnix};
}
function ucrDeviceClass(){
  const nav=typeof navigator==="undefined"?null:navigator;
  let platform=null,mobile=null,brands=null;
  try{
    const uaData=nav&&nav.userAgentData;
    if(uaData){
      platform=typeof uaData.platform==="string"?uaData.platform.slice(0,32):null;
      mobile=typeof uaData.mobile==="boolean"?uaData.mobile:null;
      if(Array.isArray(uaData.brands))
        brands=uaData.brands.map(item=>String(item.brand||"").replace(/[^A-Za-z0-9 ._-]/g,"").slice(0,40)).filter(Boolean).slice(0,6);
    }
  }catch(_){}
  const ua=nav&&typeof nav.userAgent==="string"?nav.userAgent:"";
  if(platform===null){
    if(/Windows/i.test(ua))platform="Windows";
    else if(/Android/i.test(ua))platform="Android";
    else if(/iPhone|iPad|iPod/i.test(ua))platform="iOS";
    else if(/Mac OS X|Macintosh/i.test(ua))platform="macOS";
    else if(/Linux/i.test(ua))platform="Linux";
  }
  if(mobile===null)mobile=/Android|iPhone|iPad|iPod/i.test(ua);
  // Product family only: no full UA string (avoids extra fingerprinting in dumps).
  let family="unknown";
  if(/Edg\//.test(ua))family="Edge";
  else if(/Chrome\//.test(ua)||(brands&&brands.some(b=>/Chrome|Chromium/i.test(b))))family="Chrome";
  else if(/Firefox\//.test(ua))family="Firefox";
  else if(/Safari\//.test(ua))family="Safari";
  return {platform,mobile,family,touchPoints:nav?Number(nav.maxTouchPoints)||0:0};
}
// r13: scheme/transport/port of an ICE URL without the host (e.g.
// "turn/udp/3478", "turns/tcp/443"), kept even in private mode so a dump
// shows WHICH relay transport failed (phone on VPN: UDP relay gathered 0).
function ucrIceUrlKind(url){
  const m=/^(stuns?|turns?):(?:\[[^\]]*\]|[^:?]*)(?::(\d+))?(?:\?(.*))?$/i.exec(String(url||""));
  if(!m)return null;
  const scheme=m[1].toLowerCase();
  const t=/(?:^|&)transport=(udp|tcp)(?:&|$)/i.exec(m[3]||"");
  const transport=t?t[1].toLowerCase():scheme==="turns"||scheme==="stuns"?"tcp":"udp";
  return scheme+"/"+transport+"/"+(m[2]||(scheme==="turns"||scheme==="stuns"?"5349":"3478"));
}
function ucrResetIceGather(config,privacyMode){
  if(typeof window!=="undefined")window.__ucrIceSnapshot=null;
  if(typeof ucrShowRelayRoute==="function")ucrShowRelayRoute(privacyMode==="private"?"unverified":null);
  const servers=config&&Array.isArray(config.iceServers)?config.iceServers:[];
  const meta=ucrTurnCredentialMeta(servers);
  const nowUnix=Math.floor(Date.now()/1000);
  const urlSet=[];
  for(const server of servers){
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    if(!Array.isArray(urls))continue;
    for(const url of urls){
      const safe=ucrSanitizeIceUrl(url);
      if(safe&&!urlSet.some(item=>item.url===safe))
        urlSet.push({url:safe,kind:ucrIceUrlKind(safe),gathered:0,errorCodes:[]});
    }
  }
  ucrIceGather={
    startedAt:0, firstSrflxMs:null, firstRelayMs:null,
    errors:[], servers:urlSet, turnHasUrls:meta.turnHasUrls,
    turnHasCredentials:meta.turnHasCredentials,
    turnExpiresAtUnix:meta.expiresAtUnix,
    turnRemainingSecAtGather:meta.expiresAtUnix!==null?meta.expiresAtUnix-nowUnix:null,
    serversAppliedBeforeGather:ucrOfferedIceKinds!=="pending"&&ucrOfferedIceKinds!=="none",
    privacyMode:privacyMode||null,
    iceTransportPolicy:config&&config.iceTransportPolicy||null
  };
}
function ucrNoteLocalCandidateType(type){
  if(!ucrIceGather.startedAt)return;
  const elapsed=Math.max(0,Math.round(performance.now()-ucrIceGather.startedAt));
  if(type==="srflx"&&ucrIceGather.firstSrflxMs===null)ucrIceGather.firstSrflxMs=elapsed;
  if(type==="relay"&&ucrIceGather.firstRelayMs===null)ucrIceGather.firstRelayMs=elapsed;
}
function ucrIceUrlMatchesCandidate(safeUrl,urlHint){
  // Attribute only when Chrome reports the server URL. A typ relay/srflx
  // line must not increment every turn:/stun: entry in the list.
  const hint=ucrSanitizeIceUrl(urlHint||"")||"";
  if(!hint)return false;
  if(hint===safeUrl)return true;
  return false; // No transport attribution without an exact server URL.
}
function ucrNoteIceCandidateError(event){
  const url=ucrSanitizeIceUrl(event&&event.url||"");
  const code=Number(event&&event.errorCode);
  // Repeated interface failures on one server should not displace media
  // events or errors on other routes. Never persist free-form browser text.
  const repeated=ucrIceGather.errors.find(e=>e.url===url&&e.errorCode===code);
  if(repeated){repeated.count=(repeated.count||1)+1;return;}
  const text=null; // Browser error text can include private network addresses.
  if(ucrIceGather.errors.length<16){
    ucrIceGather.errors.push({
      url, errorCode:Number.isFinite(code)?code:null, errorText:text||null,
      timeMs:ucrIceGather.startedAt?Math.max(0,Math.round(performance.now()-ucrIceGather.startedAt)):null
    });
  }
  if(url){
    const row=ucrIceGather.servers.find(item=>item.url===url);
    if(row&&Number.isFinite(code)&&row.errorCodes.length<8)row.errorCodes.push(code);
  }
  if(typeof ucrRecordDiagnostic==="function")
    ucrRecordDiagnostic("ICE server error "+(Number.isFinite(code)?code:"?")+" "+
      (ucrIceGather.privacyMode==="private"?"relay":url||"unknown"),"webrtc");
}
function ucrAttachIceGatherDiagnostics(pc,config,privacyMode){
  if(!pc)return;
  ucrResetIceGather(config,privacyMode);
  try{
    const actual=pc.getConfiguration&&pc.getConfiguration();
    if(actual&&actual.iceTransportPolicy)
      ucrIceGather.iceTransportPolicy=actual.iceTransportPolicy;
  }catch(_){}
  const start=()=>{
    if(peer!==pc)return;
    if(!ucrIceGather.startedAt)ucrIceGather.startedAt=performance.now();
  };
  if(typeof pc.addEventListener==="function"){
    pc.addEventListener("icegatheringstatechange",()=>{
      if(pc.iceGatheringState==="gathering"||pc.iceGatheringState==="complete")start();
    });
    pc.addEventListener("icecandidateerror",event=>{if(peer===pc)ucrNoteIceCandidateError(event);});
  }else{
    pc.onicecandidateerror=event=>{if(peer===pc)ucrNoteIceCandidateError(event);};
  }
}
function ucrPrivacyRouteSnapshot(){
  const mode=ucrIceGather.privacyMode||"secure";
  const canonical=mode==="private"?"elevated":mode==="maximum"?"maximum":"normal";
  return {
    privacyMode:mode,
    privacyRoute:canonical,
    iceTransportPolicy:ucrIceGather.iceTransportPolicy,
    turnHasUrls:ucrIceGather.turnHasUrls,
    turnHasCredentials:ucrIceGather.turnHasCredentials,
    turnExpiresAtUnix:ucrIceGather.turnExpiresAtUnix,
    turnRemainingSecAtGather:ucrIceGather.turnRemainingSecAtGather,
    serversAppliedBeforeGather:ucrIceGather.serversAppliedBeforeGather,
    firstSrflxMs:ucrIceGather.firstSrflxMs,
    firstRelayMs:ucrIceGather.firstRelayMs,
    candidateErrors:ucrIceGather.errors.map(row=>({...row,url:mode==="private"?null:row.url})),
    iceServers:ucrIceGather.servers.map(row=>({...row,url:mode==="private"?null:row.url,kind:row.kind??(typeof ucrIceUrlKind==="function"?ucrIceUrlKind(row.url):null),errorCodes:[...row.errorCodes]})),
    deviceClass:typeof ucrDeviceClass==="function"?ucrDeviceClass():null
  };
}
let ucrLastFailure=null,ucrLastActivationError=null;
// Safe, bounded stage marker. A generic WebRTC category cannot tell whether
// the offer/SDP/ICE phase was actually reached; never expose keys or SDP.
let ucrMediaActivationStage="NOT_STARTED";
// Local monotonic durations identify the slow MLS/offer/ICE/media stage without
// correlating unsynchronized wall clocks across endpoints. Never store tokens,
// grants, SDP, MLS material, identities or peer addresses in this trace.
let ucrActivationStartedAt=0;
let ucrActivationPhaseAt=0;
let ucrActivationPhases=[];
let ucrActivationFirstVideoMs=null;
let ucrActivationOps={};
function ucrActivationOpStart(name){
  const now=performance.now();
  if(!ucrActivationStartedAt){
    ucrActivationStartedAt=now;
    ucrActivationPhaseAt=now;
    ucrActivationPhases=[];
    ucrActivationFirstVideoMs=null;
    ucrActivationOps={};
  }
  const existing=ucrActivationOps[name];
  if(existing&&existing.endMs===null){
    existing.depth=(existing.depth||1)+1;
    return existing;
  }
  ucrActivationOps[name]={name,startedAt:now,startMs:Math.max(0,Math.round(now-ucrActivationStartedAt)),endMs:null,durationMs:null,depth:1};
  return ucrActivationOps[name];
}
function ucrActivationOpEnd(op){
  if(!op||ucrActivationOps[op.name]!==op)return;
  if(!op||op.endMs!==null)return;
  op.depth=(op.depth||1)-1;
  if(op.depth>0)return;
  const now=performance.now();
  op.endMs=Math.max(0,Math.round(now-ucrActivationStartedAt));
  op.durationMs=Math.max(0,Math.round(now-op.startedAt));
}
function ucrSetMediaActivationStage(stage){
  const now=performance.now();
  if(stage==="PREFLIGHT"||!ucrActivationStartedAt){
    ucrActivationStartedAt=now;
    ucrActivationPhaseAt=now;
    ucrActivationPhases=[];
    ucrActivationFirstVideoMs=null;
    ucrActivationOps={};
  }else if(ucrActivationPhases.length){
    ucrActivationPhases[ucrActivationPhases.length-1].durationMs=
      Math.max(0,Math.round(now-ucrActivationPhaseAt));
  }
  ucrMediaActivationStage=stage;
  ucrActivationPhaseAt=now;
  ucrActivationPhases.push({stage,startMs:Math.max(0,Math.round(now-ucrActivationStartedAt)),durationMs:null});
  if(ucrActivationPhases.length>48)ucrActivationPhases.splice(12,1);
}
function ucrActivationTimingSnapshot(){
  const now=performance.now();
  const phases=ucrActivationPhases.map((phase,index)=>({
    stage:phase.stage,startMs:phase.startMs,
    durationMs:index===ucrActivationPhases.length-1?
      Math.max(0,Math.round(now-ucrActivationPhaseAt)):phase.durationMs
  }));
  const started=stage=>phases.find(phase=>phase.stage===stage)?.startMs??null;
  const duration=stage=>phases.find(phase=>phase.stage===stage)?.durationMs??null;
  const e2eeAt=started("E2EE_ACTIVE"),firstAt=started("FIRST_VIDEO_RENDERED");
  return {elapsedMs:ucrActivationStartedAt?Math.max(0,Math.round(now-ucrActivationStartedAt)):null,
    firstVideoMs:ucrActivationFirstVideoMs,
    sdpNegotiationMs:duration("SDP_ICE_NEGOTIATION"),
    iceConnectionMs:duration("ICE_CONNECTING"),
    iceConnectedMs:started("ICE_CONNECTED"),
    e2eeSetupMs:duration("E2EE_SETUP"),
    e2eeActiveMs:e2eeAt,
    firstVideoAfterE2eeMs:e2eeAt!==null&&firstAt!==null?Math.max(0,firstAt-e2eeAt):null,
    phases,
    operations:Object.values(ucrActivationOps).map(op=>({
      name:op.name,startMs:op.startMs,endMs:op.endMs,durationMs:op.durationMs??
        (op.startedAt?Math.max(0,Math.round(now-op.startedAt)):null)
    })),
    mlsContextMs:ucrActivationOps.MLS_CONTEXT?.durationMs??null,
    mlsWelcomeMs:ucrActivationOps.MLS_WELCOME?.durationMs??null,
    mlsRestoreMs:ucrActivationOps.MLS_RESTORE?.durationMs??null,
    cryptoStateLoadMs:ucrActivationOps.CRYPTO_STATE?.durationMs??null,
    wasmLoadMs:ucrActivationOps.WASM_LOAD?.durationMs??null,
    mlsAdmissionMs:ucrActivationOps.MLS_ADMISSION?.durationMs??null};
}
function ucrRememberFailure(category){
  const safe=String(category||"unknown").replace(/[^A-Z0-9_]/g,"").slice(0,80);
  ucrLastFailure={category:safe||"unknown",at:new Date().toISOString()};
}
function ucrResolvedIceServerKinds(pc){
  return ucrConfiguredIceKinds(pc?.getConfiguration?.());
}
function ucrConfiguredIceKinds(config){
  const live=ucrIceServerKinds(config?.iceServers);
  return live==="none"?ucrOfferedIceKinds||"pending":live;
}
function ucrJoinFailureMessage(error){
  const raw=String(error&&error.message||error||"");
  const category=ucrDiagnosticReason(raw);
  if(category==="MEDIA_MODULE_LOAD_FAILURE")
    return "Не удалось загрузить модуль защиты звонка. На компьютере первая загрузка может занять до минуты. Нажмите «Войти в конференцию» ещё раз.";
  if(/not saved before Join|handoff unavailable|Initiator MLS|sealed local snapshot/i.test(raw))
    return "На этом устройстве нет сохранённой защиты звонка. Вернитесь на страницу начала звонка и войдите снова, затем нажмите «Войти в конференцию».";
  if(category==="MLS_EPOCH_MISMATCH"||/epoch|revision|canonical Group|canonical epoch/i.test(raw))
    return "Защита звонка не совпала с другой стороной. Нажмите «Войти в конференцию» ещё раз.";
  if(category==="GRANT_INVALID_OR_EXPIRED")
    return "Срок ссылки входа истёк. Откройте новое приглашение или вернитесь на страницу начала звонка.";
  if(category==="DEVICE_PERMISSION_DENIED")
    return "Нет доступа к камере или микрофону. Разрешите устройства в браузере и нажмите «Войти в конференцию».";
  if(category==="SESSION_CONFLICT")
    return "Сессия уже используется. Подождите секунду и нажмите «Войти в конференцию» ещё раз.";
  if(category==="WEBRTC_CONNECTION_FAILURE")
    return "Не удалось установить защищённое соединение. Проверьте сеть и повторите вход.";
  if(category==="MEDIA_TRANSPORT_CONGESTION")
    return "Канал передачи занят: снижаем видео, звук сохраняем. Звонок не прерывается.";
  return "Вход в конференцию не завершился ("+category+"). Можно нажать «Войти в конференцию» ещё раз.";
}
// A previously accepted one-time realtime Join MUST NOT be retried with the
// same grant after provider cleanup. Returning through /start rechecks the
// existing canonical Direct Call and trusted Device and, only if still active,
// issues a NEW signed media grant. Neither the old fragment nor a local hint
// authorizes a new Join.
function ucrShowFreshFirstPartyAdmission(autoRecover=false){
  ui.join.disabled=true;
  ui.state.textContent="Требуется новый допуск";
  const link=document.createElement("a");
  link.href="/start";
  // Restore the existing same-tab locator, not a second Call owner. The
  // start page still inspects the exact Call under authenticated Device authority.
  try{
    const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
    const binding=window.ucrFirstPartyAuthenticatedBinding;
    if(callId&&binding&&/^fp-[av]-[0-9a-f-]{36}$/i.test(callId)){
      const key="ucr.first-party.active-call.v1";
      const scope=JSON.stringify([binding.tenantId,binding.namespaceId,binding.participantId,binding.deviceId]);
      const raw=sessionStorage.getItem(key);
      const hint=raw?JSON.parse(raw):null;
      if(!hint)sessionStorage.setItem(key,JSON.stringify({scope,callId}));
      // Do not overwrite another Call or a persisted explicit stop intent.
      sessionStorage.removeItem("ucrConferenceMediaActive");
    }
  }catch(_){}
  link.textContent="Проверить и восстановить звонок";
  if(autoRecover){
    // No grant or MLS authority is created here. /start independently verifies
    // the same Device, accepted Call, stop intent and sealed MLS state.
    const generation=sessionLifecycleGeneration;
    let locator=null;
    try{locator=sessionStorage.getItem("ucr.first-party.active-call.v1");}catch(_){}
    let navigating=false;
    const resume=()=>{
      if(navigating||sessionActive||generation!==sessionLifecycleGeneration||!navigator.onLine)return;
      try{
        const raw=sessionStorage.getItem("ucr.first-party.active-call.v1");
        const hint=JSON.parse(raw||"null");
        const binding=window.ucrFirstPartyAuthenticatedBinding;
        if(!locator||raw!==locator||!binding||!hint||hint.stopRequested||
           hint.callId!==sessionStorage.getItem("ucrFirstPartyDirectCall")||
           hint.scope!==JSON.stringify([binding.tenantId,binding.namespaceId,binding.participantId,binding.deviceId]))return;
        // Bound automatic re-admission across page navigations. A permanent
        // failure must not create an infinite /start -> client redirect loop.
        const key="ucr.recovery.attempt.v1:"+hint.scope+":"+hint.callId;
        const now=Date.now();
        const previous=JSON.parse(sessionStorage.getItem(key)||"null");
        const attempts=previous&&now-previous.at<60000?previous.count:0;
        if(attempts>=3)return;
        sessionStorage.setItem(key,JSON.stringify({at:now,count:attempts+1}));
        navigating=true;
        window.removeEventListener("online",resume);
        location.replace("/start");
      }catch(_){}
    };
    window.addEventListener("online",resume,{once:true});
    setTimeout(resume,0);
  }
  ui.status.replaceChildren(
    document.createTextNode("Этот медиадопуск уже использован или отклонён. Повторный вход с ним недопустим. "),
    link
  );
}
// A reload strips the one-time #ucr_join fragment (replaceState above), so an
// accepted Direct Call would otherwise dead-end on "Missing #ucr_join grant"
// while the peer waits. Route ONLY through the canonical /start re-admission:
// it re-authenticates the Device, inspects the exact Call and issues a fresh
// grant. The same-tab locator authorizes nothing; attempts share the bounded
// recovery counter so a permanent failure cannot loop.
function ucrResumeFirstPartyCallAfterReload(){
  try{
    if(sessionStorage.getItem("ucrLocalRoom")==="1"||!navigator.onLine)return false;
    const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
    if(!/^fp-[av]-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(callId||""))return false;
    const hint=JSON.parse(sessionStorage.getItem("ucr.first-party.active-call.v1")||"null");
    if(!hint||hint.stopRequested||hint.callId!==callId||typeof hint.scope!=="string")return false;
    const key="ucr.recovery.attempt.v1:"+hint.scope+":"+hint.callId;
    const now=Date.now();
    const previous=JSON.parse(sessionStorage.getItem(key)||"null");
    const attempts=previous&&now-previous.at<60000?previous.count:0;
    if(attempts>=3)return false;
    sessionStorage.setItem(key,JSON.stringify({at:now,count:attempts+1}));
    ui.join.disabled=true;
    ui.status.textContent="Восстанавливаем звонок после перезагрузки страницы…";
    location.replace("/start");
    return true;
  }catch(_){return false;}
}
const UCR_CANDIDATE_TYPES=new Set(["host","srflx","prflx","relay"]);
function ucrSanitizeCandidateType(value){
  return UCR_CANDIDATE_TYPES.has(value)?value:null;
}
// ICE event handlers and the native RTP sampler publish the same stats view.
// A nominated or successful, but not selected, pair is never route evidence.
function ucrShowRelayRoute(state,protocol){
  const node=typeof document!=="undefined"&&document.getElementById?.("ucr-turn-route");
  if(!node)return;
  node.hidden=!state;
  const en=typeof locale!=="undefined"&&locale==="en";
  const suffix=protocol?" ("+protocol.toUpperCase()+")":"";
  const label=!state?"":state==="relay"?(en?"TURN relay":"Через TURN")+suffix:
    state==="turn-reported"?(en?"Browser reports TURN":"Браузер сообщает TURN")+suffix+" · prflx":
    state==="blocked"?(en?"Direct route blocked":"Прямой маршрут заблокирован"):
    (en?"TURN route not yet confirmed":"Маршрут TURN пока не подтверждён");
  if(node.textContent!==label)node.textContent=label;
}
function ucrUpdateIceSnapshot(pc,stats,transport,at){
  const pair=transport?.selectedCandidatePairId?stats.get(transport.selectedCandidatePairId):null;
  const local=pair&&stats.get(pair.localCandidateId),remote=pair&&stats.get(pair.remoteCandidateId);
  const localType=ucrSanitizeCandidateType(local?.candidateType);
  const relayProtocol=["udp","tcp","tls"].includes(local?.relayProtocol)?local.relayProtocol:null;
  const gathered={host:0,srflx:0,prflx:0,relay:0};
  let emitted=null,emittedKeyKnown=true,emittedComplete=true;
  const directNative=pc.__ucrNativeRtpTransforms===true&&typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-");
  const directEvidence=directNative&&typeof mediaArbiter!=="undefined"?mediaArbiter?.audioRecoveryEvidence(pc,stats):null;
  const emittedOwners=[];
  stats.forEach(c=>{
    if(c.type==="local-candidate"&&UCR_CANDIDATE_TYPES.has(c.candidateType))gathered[c.candidateType]++;
    if(!directNative&&c.type==="inbound-rtp"&&c.kind==="audio"){
      // An aggregate counter needs the same set of underlying receivers.
      // Keep these opaque stats identities only on this peer, never in the
      // public diagnostics or ICE signaling.
      if(Number.isFinite(c.jitterBufferEmittedCount)&&c.jitterBufferEmittedCount>=0){
        emitted=(emitted??0)+c.jitterBufferEmittedCount;
        if(typeof c.id==="string"&&Number.isInteger(c.ssrc))emittedOwners.push([c.id,c.ssrc]);
        else emittedKeyKnown=false;
      }else{emittedKeyKnown=false;emittedComplete=false;}
    }
  });
  if(!emittedComplete)emitted=null;
  const emittedKey=directNative?directEvidence?.emittedKey??null:
    emittedKeyKnown&&emittedOwners.length?JSON.stringify(emittedOwners.sort((a,b)=>a[0].localeCompare(b[0])||a[1]-b[1])):null;
  if(directNative)emitted=directEvidence?.emitted??null;
  const emittedUncertain=directNative&&(!directEvidence||directEvidence.emittedUncertain);
  const elevated=ucrIceGather.privacyMode==="private"||(typeof ui!=="undefined"&&ui.joinedPrivacyMode==="private");
  const live=pc.connectionState==="connected"&&transport?.dtlsState==="connected"&&pair?.state==="succeeded";
  // During an ICE restart getStats can still select the previous allocation.
  // Retain only the verdict in diagnostics, never the username or pair ID.
  const matches=(description,fragment)=>!fragment||
    (description?.sdp||"").split(/\r?\n/).includes("a=ice-ufrag:"+fragment);
  const current=matches(pc.localDescription,local?.usernameFragment)&&
    matches(pc.localDescription,transport?.iceLocalUsernameFragment)&&
    matches(pc.remoteDescription,remote?.usernameFragment);
  let policy=null,kinds="pending";
  try{
    const config=pc.getConfiguration?.();
    const configured=config?.iceTransportPolicy;
    if(configured==="relay"||configured==="all")policy=configured;
    kinds=ucrConfiguredIceKinds(config);
  }catch(_){}
  // Byte progression only proves traffic on the browser-selected pair:
  // it is not E2EE playout or verified TURN. Never export the pair identifier.
  const sent=pair?.bytesSent,received=pair?.bytesReceived;
  const countable=live&&current&&[sent,received].every(n=>Number.isSafeInteger(n)&&n>=0);
  const previous=pc.__ucrIceTraffic;
  const same=previous?.gather===ucrIceGather&&previous.pairId===transport?.selectedCandidatePairId;
  const comparable=countable&&same&&sent>=previous.sent&&received>=previous.received;
  const traffic=comparable?(sent>previous.sent||received>previous.received):null;
  pc.__ucrIceTraffic=countable?{gather:ucrIceGather,pairId:transport.selectedCandidatePairId,sent,received}:null;
  // Some browser reports carry prflx and a TURN protocol together. Preserve
  // both fields. Neither a relay elsewhere in the list nor a policy setting
  // alone proves this pair used TURN. Do not infer direct traffic from prflx,
  // but fail closed if live traffic advances on a prflx pair with no TURN
  // relayProtocol in elevated privacy mode.
  const directPrflxTraffic=live&&current&&localType==="prflx"&&!relayProtocol&&traffic===true;
  const blocked=elevated&&(policy==="all"||(live&&(localType==="host"||localType==="srflx"))||directPrflxTraffic);
  const route=blocked?"blocked":!live||!current||policy!=="relay"?"unverified":
    localType==="relay"?"relay":localType==="prflx"&&relayProtocol?"turn-reported":"unverified";
  const priorProof=pc.__ucrIceProof;
  pc.__ucrIceProof=live&&current&&(!elevated||route==="relay"||route==="turn-reported")
    ?{at,pairId:transport.selectedCandidatePairId,emitted,emittedKey,emittedUncertain}:null;
  window.__ucrIceSnapshot={
    connectionState:pc.connectionState||null,iceConnectionState:pc.iceConnectionState||null,
    iceGatheringState:pc.iceGatheringState||null,sdpComplete:!!(pc.localDescription&&pc.remoteDescription),
    iceServerKinds:kinds,offeredIceServerKinds:ucrOfferedIceKinds||"pending",
    localCandidateType:localType,remoteCandidateType:ucrSanitizeCandidateType(remote?.candidateType),
    gatheredLocalTypes:gathered,relayProtocol,observedPolicy:policy,selectedAt:at,
    relayEvidence:elevated?route:null,routeTrafficAdvancing:traffic,...ucrPrivacyRouteSnapshot()
  };
  const totals=window.__ucrRecoveryTotals;
  if(elevated&&totals&&(pc.connectionState==="connected"||blocked)){
    totals.relaySamples=(totals.relaySamples||0)+1;
    // Keep the release check conservative for old and new dashboards: all
    // non-verified samples still count against relay-only certification.
    totals.unverifiedRelaySamples=(totals.unverifiedRelaySamples||0)+(route==="relay"?0:1);
    const key={relay:"confirmedRelaySamples","turn-reported":"turnReportedSamples",
      unverified:"unknownRelaySamples",blocked:"blockedRelaySamples"}[route];
    totals[key]=(totals[key]||0)+1;
    if(route!=="relay"&&traffic===true)totals.unverifiedRelayTrafficSamples=(totals.unverifiedRelayTrafficSamples||0)+1;
  }
  ucrShowRelayRoute(elevated?route:null,relayProtocol);
  if(blocked&&typeof peer!=="undefined"&&peer===pc&&sessionActive&&mediaActive){
    ucrRecordDiagnostic("Private route violation: retiring media","webrtc");
    void endUnverifiedMedia(sessionLifecycleGeneration,"TURN relay required.").catch(()=>{});
    return false;
  }
  // Notification only: the restart owner still verifies authenticated frames,
  // receiver identity and new playout. A fresh timestamp alone is not progress.
  const proof=pc.__ucrIceProof;
  if((!!proof!==!!priorProof)||proof&&(proof.pairId!==priorProof?.pairId||
      proof.emittedKey!==priorProof?.emittedKey||proof.emitted!==priorProof?.emitted||proof.emittedUncertain!==priorProof?.emittedUncertain))
    pc.__ucrIceVerifyWake?.();
  return true;
}
async function ucrCaptureIceStats(pc,verifyOnly=false){
  if(!pc||typeof pc.getStats!=="function")return;
  const gather=ucrIceGather,prior=window.__ucrIceSnapshot,at=Date.now();
  try{
    const stats=await UcrPeerStats.read(pc,500,verifyOnly);
    if(!stats)return;
    if((typeof peer!=="undefined"&&peer!==pc)||gather!==ucrIceGather||prior!==window.__ucrIceSnapshot)return;
    if(!ucrUpdateIceSnapshot(pc,stats,ucrSelectedIceTransport(stats),at)||verifyOnly)return;
    ucrPersistMediaDiagnostics();
    ucrArchiveDiagnostics("ice-snapshot");
  }catch(_){}
}
// The /start session report shows this record after the call. It was written
// only on ICE events, so a call that ended during an ICE restart stayed
// "Reconnecting" forever (2026-12-11, phone after the PC hung up). Leave
// writes the terminal state once; the last live state is kept beside it.
function ucrPersistMediaDiagnostics(ended=false){
  if(ui.joinedPrivacyMode==="private")return;
  try{
    const report=ucrDiagnosticReport();
    sessionStorage.setItem("ucrSessionMediaDiagnostics",JSON.stringify({
      schema:"ucr-local-diagnostics-v1",
      capturedAt:report.capturedAt,
      webrtc:ended?"ended":report.webrtc,
      lastLiveWebrtc:report.webrtc,
      endedAt:ended?report.capturedAt:null,
      grantPresent:report.grantPresent===true,
      ice:report.ice||null
    }));
  }catch(_){}
}
function ucrDiagnosticReason(value){
  const message=String(value||"").toLowerCase();
  // The canonical WebCodecs adapter emits bounded, non-sensitive stage codes.
  // Distinguish capture/encoder failure from decoder/render failure; neither
  // is evidence that MLS, TURN, or the authenticated peer has failed.
  if(message==="ucr_media_codec_producer_failure")return "MEDIA_CODEC_PRODUCER_FAILURE";
  if(message==="ucr_media_codec_consumer_failure")return "MEDIA_CODEC_CONSUMER_FAILURE";
  if(message==="ucr_media_video_decoder_failure")return "MEDIA_VIDEO_DECODER_FAILURE";
  if(message==="ucr_media_video_render_failure")return "MEDIA_VIDEO_RENDER_FAILURE";
  if(message==="ucr_media_video_decoder_config_failure")return "MEDIA_VIDEO_DECODER_CONFIG_FAILURE";
  if(message==="ucr_media_audio_decoder_failure")return "MEDIA_AUDIO_DECODER_FAILURE";
  if(message==="ucr_media_audio_playback_failure")return "MEDIA_AUDIO_PLAYBACK_FAILURE";
  const stage=message.match(/ucr_media_(outbound|inbound)_(publish_authorization|seal_wire|datachannel_send|receive_authorization|signing_key_resolution|verify_and_decrypt|decode_and_play)/);
  if(stage)return "MEDIA_"+stage[1].toUpperCase()+"_"+stage[2].toUpperCase();
  if(/epoch/.test(message))return "MLS_EPOCH_MISMATCH";
  if(/trusted|revoked|device signer|device trust/.test(message))return "DEVICE_TRUST_REJECTED";
  if(/codec|audioencoder|audiodecoder|webcodecs/.test(message))return "MEDIA_CODEC_FAILURE";
  if(/wasm|module|import/.test(message))return "MEDIA_MODULE_LOAD_FAILURE";
  if(/expired|grant/.test(message))return "GRANT_INVALID_OR_EXPIRED";
  if(/409|conflict/.test(message))return "SESSION_CONFLICT";
  if(/congest|buffered|queue capacity/.test(message))return "MEDIA_TRANSPORT_CONGESTION";
  if(/replayed endpoint media frame/.test(message))return "MEDIA_REPLAY_REJECTED";
  if(/channel is not open/.test(message))return "MEDIA_TRANSPORT_CHANNEL_CLOSED";
  if(/publish authorization/.test(message))return "MEDIA_PUBLISH_REJECTED";
  // Permission errors take priority over generic mention of the microphone.
  if(/permission|notallowed/.test(message))return "DEVICE_PERMISSION_DENIED";
  if(/encoded media|opus|microphone|pcm/.test(message))return "AUDIO_ENCODE_OR_PUBLISH_FAILURE";
  // A message alone is not proof of the selected ICE route. Classify only
  // explicit protocol-stage failures, never infer TURN from generic WebRTC.
  if(/turn.{0,24}(unauthorized|authentication|credential|401|438)|turn authentication/.test(message))
    return "TURN_AUTHENTICATION_FAILURE";
  if(/dtls.{0,24}(handshake|alert|failed)|dtls handshake/.test(message))
    return "DTLS_HANDSHAKE_FAILURE";
  if(/(?:^|[^a-z])tls.{0,24}(certificate|handshake|verify)|certificate.{0,24}turn/.test(message))
    return "TURN_TLS_FAILURE";
  if(/sdp.{0,24}(parse|invalid|setlocal|setremote|answer|offer)|invalid session description/.test(message))
    return "WEBRTC_SDP_NEGOTIATION_FAILURE";
  // The word "device" contains "ice": a failed Device-bound MLS context
  // must never be mislabeled as an ICE/WebRTC transport failure. MLS is
  // inspected before the peer/SDP offer is even allocated.
  if(/\bmls\b|mls[_ -]context|keypackage|key package|\bwelcome\b/.test(message))
    return "MLS_ADMISSION_UNAVAILABLE";
  if(/\bice(?:connection|gathering)?(?:state)?\b.{0,25}(failed|timeout|disconnected|gather)|no candidate pair/.test(message))
    return "WEBRTC_ICE_FAILURE";
  if(/\b(?:ice|webrtc)\b|peer ?connection|datachannel/.test(message))
    return "WEBRTC_CONNECTION_FAILURE";
  if(/(?:failed to fetch|load failed|networkerror|network error|err_network|err_internet_disconnected|connection reset|connection refused)/.test(message))
    return "CONTROL_NETWORK_FAILURE";
  if(/(?:signal timed out|the operation was aborted|\baborterror\b|\btimeouterror\b|\btimed out\b)/.test(message))
    return "CONTROL_REQUEST_TIMEOUT";
  return "MEDIA_ACTIVATION_FAILURE";
}
// Receive failures from the actual codec/MLS media owner. Never log raw
// exception strings: they may contain sensitive internal context.
let ucrLastMediaError="",ucrLastMediaErrorAt=0;
let ucrMediaFailureCount=0,ucrMediaFailureWindowStart=0,ucrMediaFailureStopped=false;
let ucrCongestionNoticeAt=0;
window.ucrEndpointMediaCongestion=kind=>{
  const now=Date.now();
  if(now-ucrCongestionNoticeAt<3000)return;
  ucrCongestionNoticeAt=now;
  const media=kind==="audio"||kind==="video"?kind:"media";
  ucrRecordDiagnostic("Encrypted media backpressure ("+media+"); call stays connected","media");
  const status=document.getElementById("status");
  if(status)status.textContent=kind==="audio"
    ?"Канал передачи занят: часть звука временно не отправлена, звонок продолжается."
    :"Канал передачи занят: снижаем видео, звук сохраняем. Звонок не прерывается.";
};
window.ucrEndpointMediaError=error=>{
  const category=ucrDiagnosticReason(error?.message||"");
  const now=Date.now();
  // Congestion is backpressure, not an authentication or E2EE failure.
  if(category==="MEDIA_TRANSPORT_CONGESTION"){
    window.ucrEndpointMediaCongestion("media");
    return;
  }
  if(category==="MEDIA_TRANSPORT_CHANNEL_CLOSED"||category==="MEDIA_REPLAY_REJECTED")return;
  if(now-ucrMediaFailureWindowStart>20000){ucrMediaFailureWindowStart=now;ucrMediaFailureCount=0;}
  ucrMediaFailureCount++;
  if(ucrMediaFailureCount>=8&&!ucrMediaFailureStopped){
    ucrMediaFailureStopped=true;
    ucrRecordDiagnostic("Protected media fail-closed after repeated "+category,"media");
    if(typeof sessionLifecycleGeneration!=="undefined"&&typeof endUnverifiedMedia==="function"){
      void endUnverifiedMedia(sessionLifecycleGeneration,
        "Protected media stopped after repeated "+category+". Retry the call after checking device authorization.");
    }
  }
  if(category===ucrLastMediaError&&now-ucrLastMediaErrorAt<2000)return;
  ucrLastMediaError=category;ucrLastMediaErrorAt=now;
  ucrRecordDiagnostic("Protected media pipeline failure: "+category,"media");
  const status=document.getElementById("status");
  if(status)status.textContent="Protected media pipeline error: "+category;
};
function ucrDiagnosticTrack(track){
  if(!track)return null;
  const out={state:track.readyState,enabled:track.enabled,muted:track.muted};
  // Content-free capture geometry (no deviceId/groupId): needed to tell a
  // cropped/zoomed mobile capture from a remote rendering problem.
  if(track.kind==="video"&&typeof track.getSettings==="function"){
    try{
      const v=track.getSettings();
      out.settings={width:v.width??null,height:v.height??null,frameRate:v.frameRate??null,
        aspectRatio:typeof v.aspectRatio==="number"?Math.round(v.aspectRatio*1000)/1000:null,
        facingMode:v.facingMode??null,resizeMode:v.resizeMode??null,zoom:v.zoom??null};
    }catch(_){}
  }
  return out;
}
// Session-cumulative recovery evidence. Per-peer health resets on every
// rebuild; these totals survive peer recreation within one page lifetime.
window.__ucrRecoveryTotals=window.__ucrRecoveryTotals||{transportRecoveryRequests:0,peerRebuildRequests:0,lastReason:null,lastAt:null};
function ucrCountRecovery(kind,reason){
  const t=window.__ucrRecoveryTotals;
  t[kind]=(t[kind]||0)+1;t.lastReason=kind+":"+reason;t.lastAt=new Date().toISOString();
}
// Suspension -> media re-admitted, in ms (last / max / count).
function ucrRecordResume(since){
  if(typeof since!=="number"||since<=0)return;
  const t=window.__ucrRecoveryTotals,ms=Math.max(0,Date.now()-since);
  t.resumes=(t.resumes||0)+1;t.lastResumeMs=ms;t.maxResumeMs=Math.max(t.maxResumeMs||0,ms);
}
function ucrDiagnosticReport(){
  const activeChannel=ucrActiveE2eeMediaChannel();
  const local=typeof localStream!=="undefined"?localStream:null;
  const audio=typeof local?.getAudioTracks==="function"?local.getAudioTracks()[0]||null:null;
  const video=typeof local?.getVideoTracks==="function"?local.getVideoTracks()[0]||null:null;
  const context=window.ucrLocalRoomAudioContext;
  const grant=typeof claims!=="undefined"?claims:null;
  return {
    schema:"ucr-local-diagnostics-v1",
    // Which client a field dump came from. Public, no secrets; bump with
    // every client change so a dump can be matched to a patch series.
    clientBuild:UCR_CLIENT_BUILD,
    releaseEvidence:ucrReleaseEvidence(),
    capturedAt:new Date().toISOString(),
    preDisconnect:ucrPreLeaveSnapshot,
    page:"conference",
    grantPresent:typeof token==="string"&&token.length>0,
    ice:window.__ucrIceSnapshot||{
      connectionState:typeof peer!=="undefined"&&peer?peer.connectionState||null:null,
      iceConnectionState:typeof peer!=="undefined"&&peer?peer.iceConnectionState||null:null,
      iceGatheringState:typeof peer!=="undefined"&&peer?peer.iceGatheringState||null:null,
      sdpComplete:typeof peer!=="undefined"&&peer?!!(peer.localDescription&&peer.remoteDescription):false,
      iceServerKinds:typeof peer!=="undefined"&&peer?ucrResolvedIceServerKinds(peer):ucrOfferedIceKinds||"pending",
      offeredIceServerKinds:ucrOfferedIceKinds||"pending",
      localCandidateType:null,
      remoteCandidateType:null,
      gatheredLocalTypes:null,
      ...ucrPrivacyRouteSnapshot()
    },
    lastFailure:ucrLastFailure,
    lastActivationError:ucrLastActivationError,
    mediaActivationStage:ucrMediaActivationStage,
    mediaActivationTiming:ucrActivationTimingSnapshot(),
    // Safe consent diagnostics: no Device ID, grant, key material or SDP.
    localMediaPolicy:{
      acceptedCallMedia:firstPartyAcceptedMediaKind==="video"?"video":firstPartyAcceptedMediaKind==="audio"?"audio":"unverified",
      microphoneAllowed:policyAllows("audio"),
      cameraAllowed:policyAllows("camera"),
      userMicPreference:plConsumerPrefs().mic,
      userVideoPreference:plConsumerPrefs().video
    },
    state:document.getElementById("state")?.textContent||"unknown",
    webrtc:document.getElementById("webrtc-state")?.textContent||"unknown",
    conversation:window.__ucrNativeCallState??null,
    encryptedPackets:Number(document.getElementById("packets")?.textContent)||0,
    authorization:{sessionActive:typeof sessionActive!=="undefined"&&sessionActive,
      mediaActive:typeof mediaActive!=="undefined"&&mediaActive,
      expiresInSeconds:grant?.expires?Math.round((grant.expires-Date.now())/1000):null,
      // A joined Direct Call is not bounded by the Join grant's expiry: the
      // server re-checks the joined session, durable revocation, Device and
      // Call on every heartbeat. A negative expiresInSeconds is then expected.
      lifetimeAuthority:typeof joinedDirectMediaLifetime==="function"&&joinedDirectMediaLifetime()?"joined-session":"join-grant-expiry",
      lastHeartbeatOkAgoMs:typeof ucrLastHeartbeatOkAt==="number"&&ucrLastHeartbeatOkAt>0?Date.now()-ucrLastHeartbeatOkAt:null,
      sessionSequenceValid:typeof activeSessionSequence!=="undefined"&&activeSessionSequence>0},
    unorderedV2Loss:typeof e2eeV2LossCounters!=="undefined"?{...e2eeV2LossCounters}:null,
    crypto:{adapterReady:typeof e2eeAdapterReady!=="undefined"&&e2eeAdapterReady,
      transportOpen:activeChannel!==null,
      // Transport mode is public protocol metadata, not an MLS secret.
      // A closed/rebuilding transport has no mode. Reporting the reset
      // default "ordered-v1" there misread as a v2->v1 downgrade.
      transportMode:!activeChannel?"none":
        activeChannel===e2eeChannelV2?"unordered-v2":"ordered-v1",
      lastActiveTransportMode:typeof e2eeLastActiveMode!=="undefined"?e2eeLastActiveMode:null,
      v2Offered:typeof e2eeChannelV2!=="undefined"&&!!e2eeChannelV2,
      audioStreamNegotiated:e2eeAudioSelected,
      audioStreamOpen:e2eeAudioChannel?.readyState==="open",
      audioStreamBufferedBytes:e2eeAudioChannel?.readyState==="open"?e2eeAudioChannel.bufferedAmount:null,
      audioChannelOrdered:typeof e2eeAudioChannel?.ordered==="boolean"?e2eeAudioChannel.ordered:null,
      audioChannelLifetimeMs:typeof e2eeAudioChannel?.maxPacketLifeTime==="number"?e2eeAudioChannel.maxPacketLifeTime:null,
      audioChannelMaxRetransmits:typeof e2eeAudioChannel?.maxRetransmits==="number"?e2eeAudioChannel.maxRetransmits:null,
      // Negotiated SCTP reliability of the currently open channel only.
      // A short lifetime may be an explicit server configuration, not an old build.
      channelOrdered:activeChannel?activeChannel.ordered===true:null,
      channelLifetimeMs:typeof activeChannel?.maxPacketLifeTime==="number"?activeChannel.maxPacketLifeTime:null},
    microphone:ucrDiagnosticTrack(audio),
    camera:ucrDiagnosticTrack(video),
    // Content-free audio path evidence for BOTH transports: capture level,
    // per-Join device aliases, sender binding, contexts, RTP audio counters.
    audioPath:typeof ucrAudioDiagnostics==="function"?ucrAudioDiagnostics():null,
    audioPlayback:ucrNativeRtpMode&&ucrNativeRtpAudio?.srcObject?
      (ucrPlaybackRunning(context)?"running":"suspended"):context?context.state:"unavailable",
    mediaStageMetrics:window.__ucrMediaStageMetrics?{
      authorizationMs:window.__ucrMediaStageMetrics.authorizationMs,
      authorizationMaxMs:window.__ucrMediaStageMetrics.authorizationMaxMs,
      expiredBeforeSeal:window.__ucrMediaStageMetrics.expiredBeforeSeal,
      outboundFrames:window.__ucrMediaStageMetrics.outboundFrames,
      sealAndSendMs:window.__ucrMediaStageMetrics.sealAndSendMs,
      audioExpired:window.__ucrMediaStageMetrics.audioExpired,
      audioQueueFull:window.__ucrMediaStageMetrics.audioQueueFull,
      audioAuthorizationRejected:window.__ucrMediaStageMetrics.audioAuthorizationRejected,
      audioSealFailure:window.__ucrMediaStageMetrics.audioSealFailure,
      audioTransportFailure:window.__ucrMediaStageMetrics.audioTransportFailure,
      audioDecodeFailure:window.__ucrMediaStageMetrics.audioDecodeFailure,
      videoExpired:window.__ucrMediaStageMetrics.videoExpired,
      videoQueueFull:window.__ucrMediaStageMetrics.videoQueueFull,
      videoKeyframeRequests:window.__ucrMediaStageMetrics.videoKeyframeRequests,
      videoSequenceGaps:window.__ucrMediaStageMetrics.videoSequenceGaps,
      videoEnhancementSequenceGaps:window.__ucrMediaStageMetrics.videoEnhancementSequenceGaps,
      videoEnhancementDeferred:window.__ucrMediaStageMetrics.videoEnhancementDeferred,
      videoDeltaDiscardedAfterGap:window.__ucrMediaStageMetrics.videoDeltaDiscardedAfterGap,
      videoKeyframeResyncs:window.__ucrMediaStageMetrics.videoKeyframeResyncs,
      videoLateReorderedDiscarded:window.__ucrMediaStageMetrics.videoLateReorderedDiscarded,
      sendChannelClosed:window.__ucrMediaStageMetrics.sendChannelClosed,
      sendQueueCongested:window.__ucrMediaStageMetrics.sendQueueCongested,
      audioSendQueueCongested:window.__ucrMediaStageMetrics.audioSendQueueCongested,
      videoSendQueueCongested:window.__ucrMediaStageMetrics.videoSendQueueCongested,
      sendInvalidEnvelope:window.__ucrMediaStageMetrics.sendInvalidEnvelope,
      sendUnexpectedFailure:window.__ucrMediaStageMetrics.sendUnexpectedFailure,
      sendUnavailable:window.__ucrMediaStageMetrics.sendUnavailable,
      replayRejected:window.__ucrMediaStageMetrics.replayRejected,
      replayDuplicate:window.__ucrMediaStageMetrics.replayDuplicate,
      replayStale:window.__ucrMediaStageMetrics.replayStale,
      decryptFailure:window.__ucrMediaStageMetrics.decryptFailure||0,
      epochReject:window.__ucrMediaStageMetrics.epochReject||0,
      transportSendAccepted:window.__ucrMediaStageMetrics.transportSendAccepted||0,
      audioTransportSendAccepted:window.__ucrMediaStageMetrics.audioTransportSendAccepted||0,
      audioDcMessages:window.__ucrMediaStageMetrics.audioDcMessages||0,
      videoDcMessages:window.__ucrMediaStageMetrics.videoDcMessages||0,
      lastRxAudio:window.__ucrMediaStageMetrics.lastRxAudio,
      lastRxVideo:window.__ucrMediaStageMetrics.lastRxVideo,
      audioAuthenticatedFrames:window.__ucrMediaStageMetrics.audioAuthenticatedFrames||0,
      videoAuthenticatedFrames:window.__ucrMediaStageMetrics.videoAuthenticatedFrames||0
    }:null,
    replay:window.__ucrMediaStageMetrics?{
      rejected:window.__ucrMediaStageMetrics.replayRejected||0,
      duplicate:window.__ucrMediaStageMetrics.replayDuplicate||0,
      stale:window.__ucrMediaStageMetrics.replayStale||0,
      lastRxAudio:window.__ucrMediaStageMetrics.lastRxAudio||0,
      lastRxVideo:window.__ucrMediaStageMetrics.lastRxVideo||0
    }:null,
    audioFrames:(window.__ucrAudioCounters?{
      captured:window.__ucrAudioCounters.captured,
      encoded:window.__ucrAudioCounters.encoded,
      transportQueued:window.__ucrAudioCounters.transportQueued,
      received:window.__ucrAudioCounters.received,
      decoded:window.__ucrAudioCounters.decoded,
      scheduled:window.__ucrAudioCounters.scheduled,
      dropped:window.__ucrAudioCounters.dropped,
      inputPeak:window.__ucrAudioCounters.inputPeak,
      outputPeak:window.__ucrAudioCounters.outputPeak,
      playoutQueuedMs:window.__ucrAudioCounters.playoutQueuedMs,
      playoutJitterMs:window.__ucrAudioCounters.playoutJitterMs,
      playoutRebases:window.__ucrAudioCounters.playoutRebases,
      playoutCompleted:window.__ucrAudioCounters.playoutCompleted??0,
      playoutCompletedNonSilent:window.__ucrAudioCounters.playoutCompletedNonSilent??0,
      playoutCancelled:window.__ucrAudioCounters.playoutCancelled??0,
      playoutSuspendedDrops:window.__ucrAudioCounters.playoutSuspendedDrops??0,
      lastInputAt:window.__ucrAudioCounters.lastInputAt??0,
      lastPlayoutCompletedAt:window.__ucrAudioCounters.lastPlayoutCompletedAt??0,
      transportPressureSkipped:window.__ucrAudioCounters.transportPressureSkipped??0,
      encoderPressureSkipped:window.__ucrAudioCounters.encoderPressureSkipped??0,
      pendingPublishSkipped:window.__ucrAudioCounters.pendingPublishSkipped??0,
      sendAccepted:window.__ucrAudioCounters.sendAccepted??0,
      sendRejected:window.__ucrAudioCounters.sendRejected??0,
      sendBufferedPeak:window.__ucrAudioCounters.sendBufferedPeak??0
    }:null),
    mediaTransportHop:{
      audioDcMessages:window.__ucrMediaStageMetrics?.audioDcMessages||0,
      videoDcMessages:window.__ucrMediaStageMetrics?.videoDcMessages||0,
      audioTransportSendAccepted:window.__ucrMediaStageMetrics?.audioTransportSendAccepted||0,
      transportSendAccepted:window.__ucrMediaStageMetrics?.transportSendAccepted||0,
      decryptFailure:window.__ucrMediaStageMetrics?.decryptFailure||0,
      epochReject:window.__ucrMediaStageMetrics?.epochReject||0,
      replayRejected:window.__ucrMediaStageMetrics?.replayRejected||0,
      replayDuplicate:window.__ucrMediaStageMetrics?.replayDuplicate||0,
      replayStale:window.__ucrMediaStageMetrics?.replayStale||0,
      audioSendQueueCongested:window.__ucrMediaStageMetrics?.audioSendQueueCongested||0
    },
    videoAdaptation:(window.__ucrVideoAdaptation?{
      stage:window.__ucrVideoAdaptation.stage,
      changes:window.__ucrVideoAdaptation.changes,
      bufferedBytes:window.__ucrVideoAdaptation.bufferedBytes,
      encoderQueued:window.__ucrVideoAdaptation.encoderQueued,
      encodeLatencyMs:window.__ucrVideoAdaptation.encodeLatencyMs,
      encodeLatencyMaxMs:window.__ucrVideoAdaptation.encodeLatencyMaxMs,
      encodeReconfigures:window.__ucrVideoAdaptation.encodeReconfigures||0,
      encodeSizeReconfigures:window.__ucrVideoAdaptation.encodeSizeReconfigures||0,
      encodeReconfigureDeferred:window.__ucrVideoAdaptation.encodeReconfigureDeferred||0,
      encodePostConfigureLatencyMs:window.__ucrVideoAdaptation.encodePostConfigureLatencyMs||0,
      encodePostConfigureMaxMs:window.__ucrVideoAdaptation.encodePostConfigureMaxMs||0,
      transportPressureSkipped:window.__ucrVideoAdaptation.transportPressureSkipped,
      targetBps:window.__ucrVideoAdaptation.targetBps,
      drainBps:window.__ucrVideoAdaptation.drainBps,
      queueDelayMs:window.__ucrVideoAdaptation.queueDelayMs,
      lossFeedback:window.__ucrVideoAdaptation.lossFeedback,
      requestedKeyframesDeferred:window.__ucrVideoAdaptation.requestedKeyframesDeferred
    }:null),
    videoFrames:(window.__ucrVideoCounters?{
      captured:window.__ucrVideoCounters.captured,
      encoded:window.__ucrVideoCounters.encoded,
      received:window.__ucrVideoCounters.received,
      decoded:window.__ucrVideoCounters.decoded,
      rendered:window.__ucrVideoCounters.rendered,
      // Browser-local wall clock: source and receiver timestamps must NOT be
      // subtracted across devices without external clock synchronization.
      firstEncodedAt:window.__ucrVideoCounters.firstEncodedAt||null,
      firstReceivedAt:window.__ucrVideoCounters.firstReceivedAt||null,
      firstDecodedAt:window.__ucrVideoCounters.firstDecodedAt||null,
      firstRenderedAt:window.__ucrVideoCounters.firstRenderedAt||null,
      lastRenderedAt:window.__ucrVideoCounters.lastRenderedAt,
      lastDecodedAt:window.__ucrVideoCounters.lastDecodedAt,
      firstVisibleUnrenderedDecodeAt:window.__ucrVideoCounters.firstVisibleUnrenderedDecodeAt,
      hiddenRenderSkips:window.__ucrVideoCounters.hiddenRenderSkips,
      droppedStale:window.__ucrVideoCounters.droppedStale||0,
      // A hidden tab intentionally skips canvas drawing: it is not a media stall.
      renderStallMs:document.hidden?null:window.__ucrVideoCounters.lastRenderedAt?
        Math.max(0,Date.now()-Math.max(window.__ucrVideoCounters.lastRenderedAt,window.__ucrVideoCounters.visibleSince||0)):null,
      keyframes:window.__ucrVideoCounters.keyframes,
      encodedCodec:window.__ucrVideoCounters.encodedCodec||"unknown",
      receivedCodec:window.__ucrVideoCounters.receivedCodec||"unknown",
      decoderFailures:window.__ucrVideoCounters.decoderFailures||0,
      decoderAsyncFailures:window.__ucrVideoCounters.decoderAsyncFailures||0,
      decoderDecodeFailures:window.__ucrVideoCounters.decoderDecodeFailures||0,
      decoderConfigFailures:window.__ucrVideoCounters.decoderConfigFailures||0,
      videoRenderFailures:window.__ucrVideoCounters.videoRenderFailures||0
    }:null),
    videoVisibility:{
      hidden:document.hidden,
      hiddenSince:window.__ucrVideoCounters?.hiddenSince||null,
      hiddenTotalMs:(window.__ucrVideoCounters?.hiddenTotalMs||0)+
        (document.hidden&&window.__ucrVideoCounters?.hiddenSince?
          Math.max(0,Date.now()-window.__ucrVideoCounters.hiddenSince):0),
      visibleSince:document.hidden?null:(window.__ucrVideoCounters?.visibleSince||null),
      // Start at the FIRST decoded frame that has not been drawn, not the
      // latest decode: a failing canvas must accumulate the full stall time.
      visibleDecodeWithoutRenderMs:!document.hidden&&window.__ucrVideoCounters?.firstVisibleUnrenderedDecodeAt?
          Math.max(0,Date.now()-Math.max(window.__ucrVideoCounters.firstVisibleUnrenderedDecodeAt,
            window.__ucrVideoCounters.visibleSince||0)):null
    },
    mediaFailure:{category:ucrLastMediaError||null,count:ucrMediaFailureCount,stopped:ucrMediaFailureStopped},
    mediaTransport:ucrNativeRtpMode?"native-e2ee-rtp":"e2ee-datachannel",
    nativeRtpE2ee:ucrNativeRtpMode&&window.__ucrNativeRtpE2ee?{...window.__ucrNativeRtpE2ee}:null,
    recoveryTotals:window.__ucrRecoveryTotals?{...window.__ucrRecoveryTotals}:null,
    nativeRtpHealth:ucrNativeRtpMode&&window.__ucrNativeRtpHealth?JSON.parse(JSON.stringify(window.__ucrNativeRtpHealth)):null,
    loopPauses:window.__ucrLoopPauses?{...window.__ucrLoopPauses}:null,
    remoteVideo:{hasStream:!!document.getElementById("remote-video")?.srcObject,
      canvasVisible:!document.getElementById("remote-e2ee-canvas")?.classList.contains("hidden")},
    firstEvents:ucrDiagnosticsHead.slice(),
    controlPlane:ucrControlTraceSnapshot(),
    recentEvents:ucrDiagnosticsEvents.slice()
  };
}
function ucrRenderDiagnostics(){
  const area=document.getElementById("ucr-diagnostics-live");
  if(!area)return;
  area.textContent=JSON.stringify(ucrDiagnosticReport(),null,2);
}
function ucrDiagnosticJson(){
  const report=ucrDiagnosticReport();
  ucrArchiveDiagnostics("manual-export",true);
  const cached=ucrArchiveDiagnostics.cache;
  if(ucrHistoryIdentity&&cached?.identity===ucrHistoryIdentity)report.callHistory=cached.history;
  return JSON.stringify(report,null,2);
}

// Keep raw RTC identifiers only in the short-lived comparison baseline.
// Export a bounded numeric projection, never the RTCStatsReport or session metadata.
class MediaDiagnosticsCollector {
  #history = new Array(300);
  #written = 0;
  #previous = null;
  #video = new Map();

  get samples() {
    const n = Math.min(this.#written, this.#history.length);
    return Array.from({length:n}, (_, i) =>
      this.#history[(this.#written - n + i) % this.#history.length]);
  }

  resetInterval() { this.#previous = null; this.#video.clear(); }

  _computeEncodeTimeMs(current) {
    let frames = 0, seconds = 0;
    for (const [id, row] of current) {
      const prior = this.#video.get(id);
      if (!prior || row.ssrc !== prior.ssrc || row.frames <= prior.frames || row.time < prior.time) continue;
      frames += row.frames - prior.frames;
      seconds += row.time - prior.time;
    }
    this.#video = current;
    return frames ? Number((1000 * seconds / frames).toFixed(2)) : 0;
  }
  reset() {
    this.resetInterval();
    this.#written = 0;
    this.#history.fill(undefined);
  }

  collect(report, context = {}) {
    const at = Date.now();
    let transport, nominated, audio;
    const video = new Map();
    let videoFramesEncoded = 0, videoBytesSent = 0, audioBytesSent = 0;
    const count = v => Number.isSafeInteger(v) && v >= 0 ? v : 0;
    report.forEach(s => {
      if (s.type === "transport" && s.selectedCandidatePairId &&
          (!transport || s.dtlsState === "connected")) transport = s;
      if (s.type === "candidate-pair" && s.nominated && s.state !== "failed") nominated = s;
      const kind = s.kind ?? s.mediaType;
      if (s.type === "inbound-rtp" && kind === "audio" &&
          (!audio || s.packetsReceived > audio.packetsReceived)) audio = s;
      if (s.type !== "outbound-rtp") return;
      if (kind === "video") {
        videoBytesSent += count(s.bytesSent);
        videoFramesEncoded += count(s.framesEncoded);
        if (Number.isFinite(s.totalEncodeTime) && s.totalEncodeTime >= 0 && Number.isSafeInteger(s.framesEncoded))
          video.set(s.id ?? s.ssrc, {ssrc:s.ssrc, frames:s.framesEncoded, time:s.totalEncodeTime});
      }
      if (kind === "audio") audioBytesSent += count(s.bytesSent);
    });
    const pair = transport ? report.get(transport.selectedCandidatePairId) : nominated;
    const prev = this.#previous;
    const elapsed = at - prev?.at;
    const current = audio ? {
      at, pair:pair?.id, id:audio.id, ssrc:audio.ssrc, received:audio.packetsReceived,
      lost:audio.packetsLost, samples:audio.totalSamplesReceived, concealed:audio.concealedSamples,
      delay:audio.jitterBufferDelay, emitted:audio.jitterBufferEmittedCount,
    } : null;
    this.#previous = current;
    let localReceiveInterval = null, concealedPct = 0, jitterBufferMs = 0;
    if (current && prev && prev.id === current.id && prev.ssrc === current.ssrc &&
        prev.pair === current.pair && elapsed >= 500 && elapsed <= 3000 &&
        current.received >= prev.received) {
      const delta = k => Number.isFinite(current[k]) && Number.isFinite(prev[k])
        ? current[k] - prev[k] : NaN;
      const received = delta("received"), lost = delta("lost");
      if (Number.isSafeInteger(received) && Number.isSafeInteger(lost))
        localReceiveInterval = Object.freeze({exact:true, elapsed, received, lost:Math.max(0, lost)});
      if (delta("samples") > 0 && delta("concealed") >= 0)
        concealedPct = Math.round(10000 * delta("concealed") / delta("samples")) / 100;
      if (delta("emitted") > 0 && delta("delay") >= 0)
        jitterBufferMs = Math.round(1000 * delta("delay") / delta("emitted"));
    }
    const snapshot = Object.freeze({
      at, pairState:["frozen","waiting","in-progress","failed","succeeded"].includes(pair?.state)
        ? pair.state : "unknown",
      rttMs:Number.isFinite(pair?.currentRoundTripTime) ? Math.round(pair.currentRoundTripTime * 1000) : null,
      availableOutgoingBitrate:Number.isFinite(pair?.availableOutgoingBitrate) ? pair.availableOutgoingBitrate : null,
      avgEncodeTimeMs:this._computeEncodeTimeMs(video),
      localReceiveInterval, concealedPct, jitterBufferMs, videoFramesEncoded, videoBytesSent, audioBytesSent,
      arbiterMode:["AUDIO_ONLY_LOCKED","AUDIO_ONLY_HOLD","SLIDE_1FPS","BASE_24K","ADAPTIVE_HD","TUNNEL_HOLD","RURAL_SLIDE_05FPS"]
        .includes(context.arbiterMode) ? context.arbiterMode : null,
      hwVideoActive:context.hwVideoActive === true,
    });
    this.#history[this.#written++ % this.#history.length] = snapshot;
    return snapshot;
  }

  exportFieldDump({capabilities = {}} = {}) {
    const samples = this.samples;
    const flags = {};
    for (const key of ["webCodecs","audioWorklet","encodedTransform"])
      if (typeof capabilities?.[key] === "boolean") flags[key] = capabilities[key];
    return JSON.stringify({schema:"ucr.field-dump.v1", exportedAt:new Date().toISOString(),
      capabilities:flags, sampleCount:samples.length, samples}, null, 2);
  }
}
globalThis.UcrMediaDiagnostics = Object.freeze({MediaDiagnosticsCollector});
const fieldDiagnostics = new MediaDiagnosticsCollector();
