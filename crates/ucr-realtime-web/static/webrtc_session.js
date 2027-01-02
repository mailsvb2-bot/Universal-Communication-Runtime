"use strict";
let mediaArbiter;
// The physical microphone (not an ICE/DTLS leg) owns the DSP graph and its
// stable output. Transport replacement only rebinds that output. The shared
// capture graph owns RNNoise readiness/bypass/retry and browser NS ordering.
let microphoneBinding=null;
function ucrLoadNativeDenoise(){return import("./audio_denoise.js");}
function ucrDetachDenoiseSender(){
  const binding=microphoneBinding;
  if(!binding)return;
  if(binding.pc?.__ucrMicBinding===binding)binding.pc.__ucrMicBinding=null;
  binding.pc=null;binding.sender=null;
}
function ucrStopDenoise(){
  const binding=microphoneBinding;
  ucrDetachDenoiseSender();microphoneBinding=null;
  binding?.graph?.stop();
}
function ucrNativeMicrophoneTrack(input){
  const binding=microphoneBinding;
  const output=binding?.input===input&&binding.lifecycle===sessionLifecycleGeneration?binding.graph?.track:null;
  if(output?.readyState==="live"){output.enabled=input.enabled;return output;}
  return input;
}
function ucrBindDenoise(pc,sender,input){
  if(pc!==peer||input!==ucrLocalTrackFor("audio"))return;
  if(!input||input.readyState!=="live"){ucrStopDenoise();return;}
  if(typeof AudioWorkletNode==="undefined")return;
  if(microphoneBinding?.input!==input||microphoneBinding.lifecycle!==sessionLifecycleGeneration){
    // Called after the new raw/processed device has actually been bound.
    // The old DSP graph must not be retired while its track is still in use.
    ucrStopDenoise();
    const lifecycle=sessionLifecycleGeneration;
    microphoneBinding={input,lifecycle,graph:null,loading:false,pc:null,sender:null,
      get output(){return this.graph?.track??null;},
      get status(){return this.graph?.status??"browser";}};
  }
  const binding=microphoneBinding;
  if(binding.pc!==pc)ucrDetachDenoiseSender();
  binding.pc=pc;binding.sender=sender;pc.__ucrMicBinding=binding;
  const current=()=>microphoneBinding===binding&&sessionActive&&mediaActive&&
    binding.lifecycle===sessionLifecycleGeneration&&input.readyState==="live"&&ucrLocalTrackFor("audio")===input;
  const publish=async()=>{
    if(!current())return;
    const owner=binding.pc,boundSender=binding.sender,output=ucrNativeMicrophoneTrack(input);
    if(!owner||owner!==peer||!boundSender||output===input||boundSender.track!==input)return;
    try{await boundSender.replaceTrack(output);}catch(_){
      // A graph that cannot be published never replaces the live raw source.
      if(current()&&binding.pc===owner&&binding.sender===boundSender&&boundSender.track===input){
        binding.graph?.stop();binding.graph=null;
      }
    }
  };
  if(binding.graph){void publish();return;}
  if(binding.loading)return;
  binding.loading=true;
  ucrLoadNativeDenoise().then(module=>{
    if(!current())return;
    binding.graph=module.createDenoiseCapture(input,window.ucrLocalRoomAudioContext,
      ()=>$("denoise").value!=="off",()=>{
        if(!current())return;
        binding.graph=null;
        // A failed/suspended graph uses the existing exact publication owner,
        // never a new capture or a retry on a retired peer.
        if(binding.pc===peer&&binding.sender)void ucrPublishLocalTracks("audio").catch(()=>{});
      });
    if(!binding.graph){return;}
    void publish();
  }).catch(()=>{}).finally(()=>{binding.loading=false;});
}
let token="",claims=null,heartbeatTimer=null,waitTimer=null,entryRetryTimer=null,streamAbort=null,streamRetryTimer=null,reactionTimer=null,reactionPollInFlight=false,chatTimer=null,chatPollInFlight=false,audioLevelTimer=null,activeSpeakerTimer=null,audioLevelReportInFlight=false,activeSpeakerPollInFlight=false,adaptiveMediaTimer=null,adaptiveMediaReportInFlight=false,adaptiveMediaGeneration=0;
let packetCount=0,sessionActive=false,mediaActive=false,peer=null,localStream=null,screenStream=null,remoteStream=null,webrtcRetryTimer=null,restarting=false,screenShareBusy=false,mediaPolicy=null;
// The signed media grant alone has no audio/video kind. The authoritative
// accepted Direct Call provides it after authenticated, revision-fenced
// inspection. Until then, first-party camera capture fails closed.
let firstPartyAcceptedMediaKind=null;
let localMediaPromise=null,earlyLocalCapture=false;
let e2eeChannel=null,e2eePending=null,e2eeMessageId=1,e2eeManagedAdapter=null,e2eeActivationGeneration=0;
let e2eeAudioChannel=null,e2eeAudioSelected=false,e2eeAudioHelloTimer=null;
let e2eeChannelV2=null,e2eeV2Pending=new Map(),e2eeV2ForgetThrough=null,e2eeV2Completed=new Set(),e2eeV2Selected=false,e2eeLastActiveMode=null;
// Aggregate protocol loss accounting only: never record ciphertext or peer IDs.
let e2eeV2LossCounters={pendingEvictions:0,keyframeEvictions:0,pressureRejectedDeltas:0,staleFragments:0,duplicateFragments:0,pendingPeak:0,keyframeRequestsSent:0,keyframeRequestsReceived:0};
let mediaCaptureGeneration=0,sessionLifecycleGeneration=0,heartbeatRequestGeneration=0;
let heartbeatInFlight=false,heartbeatWatchdog=null;
// A retiring Join may fence only the unauthenticated replacement preflight.
// Once the new canonical Device/Trust checks pass, its own startup deadline wins.
let pendingRenewalHandoff=null;
// A startup deadline belongs to one signed Join, not to later MLS epoch refreshes.
let pendingMediaStartupWatchdog=null;
function cancelMediaStartupWatchdog(generation=null,grantToken=null){
  const watchdog=pendingMediaStartupWatchdog;
  if(!watchdog||(generation!==null&&watchdog.generation!==generation)||
     (grantToken!==null&&watchdog.token!==grantToken))return;
  pendingMediaStartupWatchdog=null;
  clearTimeout(watchdog.timer);
}
function armMediaStartupWatchdog(generation,grantToken,deadlineMs){
  cancelMediaStartupWatchdog();
  const watchdog={generation,token:grantToken,timer:null};
  pendingMediaStartupWatchdog=watchdog;
  watchdog.timer=setTimeout(()=>{
    if(pendingMediaStartupWatchdog!==watchdog)return;
    pendingMediaStartupWatchdog=null;
    if(sessionActive&&generation===sessionLifecycleGeneration&&
       token===grantToken&&!e2eeAdapterReady)
      void endUnverifiedMedia(generation,
        "Renewed Join media startup timed out; local capture stopped.");
  },deadlineMs);
}
// This signed session grant is retired after any accepted session leaves.
// Rejoining must start with a newly issued canonical Call/Session grant.
let signedGrantRetired=false,activeSessionSequence=0;
const HEARTBEAT_AUTH_TIMEOUT_MS=12000;
const HEARTBEAT_MEDIA_TIMEOUT_MS=12000;
let appliedAdaptiveQuality=null,e2eeAdapterReady=false,e2eeAdapterStarted=false;
let receiveRosterGeneration=0,receiveRosterInFlight=false,receiveSubscriptionFingerprint=null;
let receiveSubscriptionInFlight=false,receiveSubscriptionDirty=false;
let receiveRosterSources=[],receiveSpeakerId=null,receiveSpeakerCandidate=null,receiveSpeakerSamples=0;
let handRaised=false,reactionCursor=0,chatCursor=0,pendingChatPayload=null,audioLevelContext=null,audioLevelAnalyser=null,audioLevelSource=null,audioLevelBuffer=null;
const E2EE_CHANNEL_LABEL="ucr.e2ee.media.v1";
const E2EE_UNORDERED_CHANNEL_LABEL="ucr.e2ee.media.v2";
const E2EE_AUDIO_CHANNEL_LABEL="ucr.e2ee.audio.v3";
const UCR_CLIENT_BUILD="r17-session-diagnostics";
const E2EE_ENDPOINT_CONTRACT_VERSION="ucr.endpoint-e2ee.v1";
const ENDPOINT_STATE_STORE_CONTRACT_VERSION="ucr.endpoint-state-store.v1";
const ENDPOINT_WRAPPING_KEY_STORE_CONTRACT_VERSION="ucr.endpoint-wrapping-key.v1";
const ENDPOINT_WASM_CONTRACT_VERSION="ucr.endpoint-wasm.v1";
const ENDPOINT_WASM_MODULE_URL="./endpoint-wasm/ucr_endpoint_wasm.js";
// Revision-addressed E2EE assets (see /start): the gateway's import map
// remaps and SRI-pins the modules; the WASM binary is fetched with SRI from
// its immutable revision URL. Absent: the no-store logical URLs.
// Public source/asset binding comes only from the gateway's verified release
// metadata, not a local browser flag or the handover manifest.
function ucrReleaseEvidence(){
  try{
    const node=document.getElementById("ucr-asset-revision");
    const value=node?JSON.parse(node.textContent||"null"):null;
    const assetRevision=/^[a-f0-9]{32}$/.test(value?.revision||"")?value.revision:null;
    const sourceSha=/^[a-f0-9]{40}$/.test(value?.sourceSha||"")?value.sourceSha:null;
    return {assetRevision,sourceSha:assetRevision?sourceSha:null};
  }catch(_){return {assetRevision:null,sourceSha:null};}
}
function revisionedAsset(route){
  try{
    const node=document.getElementById("ucr-asset-revision");
    const asset=node?JSON.parse(node.textContent||"null")?.assets?.[route]:null;
    if(!asset||typeof asset.url!=="string"||!asset.url.startsWith("/r/")||
       !/^sha256-[A-Za-z0-9+/]{43}=$/.test(String(asset.integrity)))return null;
    return {url:asset.url,integrity:asset.integrity};
  }catch(_){return null;}
}
function endpointWasmSource(){
  const wasm=revisionedAsset("/endpoint-wasm/ucr_endpoint_wasm_bg.wasm");
  return wasm?{module_or_path:fetch(wasm.url,{
    integrity:wasm.integrity,credentials:"same-origin",
  })}:undefined;
}
let endpointWasmModulePromise=null,endpointMlsState=null,endpointMlsGroupId=null;
let endpointMlsInvalidationGeneration=0,endpointMlsBootstrapPromise=null;
let endpointMlsBootstrapAbort=null;
const ENDPOINT_STATE_DB_NAME="ucr-endpoint-state-v1";
const ENDPOINT_STATE_DB_VERSION=2;
const ENDPOINT_STATE_OBJECT_STORE="sealed-snapshots";
const ENDPOINT_WRAPPING_KEY_OBJECT_STORE="wrapping-key-vault";
const ENDPOINT_WRAPPING_KEY_BYTES=32;
const ENDPOINT_WRAPPING_KEY_IV_BYTES=12;
const ENDPOINT_WRAPPING_KEY_RECORD_VERSION=1;
const ENDPOINT_WRAPPING_KEY_AAD_DOMAIN="UCR-ENDPOINT-WRAPPING-KEY-V1\0";
const ENDPOINT_STATE_KEY_MAX=512;
const ENDPOINT_STATE_SNAPSHOT_MAX=4*1024*1024;
const E2EE_CHUNK_MAGIC="UCRCHK01";
const E2EE_CHUNK_HEADER_BYTES=24;
const E2EE_DATA_MESSAGE_BYTES=16000;
const E2EE_CHUNK_PAYLOAD_BYTES=E2EE_DATA_MESSAGE_BYTES-E2EE_CHUNK_HEADER_BYTES;
const E2EE_V2_CHUNK_MAGIC="UCRCHK02";
const E2EE_V2_HEADER_BYTES=25;
const E2EE_V2_PAYLOAD_BYTES=E2EE_DATA_MESSAGE_BYTES-E2EE_V2_HEADER_BYTES;
const E2EE_V2_PENDING_LIMIT=32;
const E2EE_V2_COMPLETED_MEMORY=64;
const E2EE_MAX_WIRE_BYTES=2*1024*1024+8192;
const ENTRY_RETRY_MS=2000;
const STREAM_RETRY_MS=1500;
// Recovery is bounded; only a newly authenticated E2EE DataChannel resets it.
const WEBRTC_RETRY_DELAYS_MS=[250,500,1000,2000,4000,8000,15000];
let webrtcRecoveryAttempt=0,webrtcNeedsPeerRebuild=false;
let localRoomMediaHost=false,localRoomAuthorityFingerprint=null,localRoomAuthorityRefresh=null,localRoomTrustReceipt=null,roomGestureEpoch=0;
const BRANDING_FRAGMENT_KEY="ucr_brand";
const BRANDING_MAX_JSON_BYTES=4096;
const BRAND_NAME_MAX=80;
const BRAND_WAITING_TEXT_MAX=240;
const BRAND_LOGO_URL_MAX=2048;
const BRAND_COLOR=/^#[0-9a-fA-F]{6}$/;
const COPY={
  en:{
    defaultTitle:"Конференция PetrelLink",intro:"Secure realtime session. Join credentials remain in this page fragment and are never placed in the request URL.",
    state:"State",webrtc:"WebRTC",packets:"Encrypted packets",expires:"Expires",ready:"Ready",idle:"Idle",
    you:"You",yourScreen:"Your screen",remote:"Remote",microphone:"Microphone",camera:"Camera",
    defaultMicrophone:"Default microphone",defaultCamera:"Default camera",muteMicrophone:"Mute microphone",unmuteMicrophone:"Unmute microphone",startMicrophone:"Start microphone",microphoneUnavailable:"Microphone unavailable",
    turnCameraOff:"Turn camera off",turnCameraOn:"Turn camera on",startCamera:"Start camera",cameraUnavailable:"Camera unavailable",
    shareScreen:"Share screen",raiseHand:"Raise hand",lowerHand:"Lower hand",reaction:"Reaction",react:"React",
    activeSpeakerNone:"Active speaker: none",activeSpeakerPrefix:"Active speaker: ",chat:"Conference chat",message:"Message",send:"Send",
    join:"Join conference",leave:"Leave",readingGrant:"Reading signed join grant…",
    enableSound:"Enable sound",soundEnabled:"Sound enabled",
    footer:"Media permission is requested only after joining. Recording is a отдельная возможность PetrelLink with consent and retention policy.",
    waitingRoom:"You are in the waiting room. Media will start automatically when the host starts the conference.",
    waitingEntry:"Waiting for the host to open conference entry…",
    waitingScheduled:"The conference has not started yet. This page will join automatically when entry opens.",
    handRaised:"Your hand is raised.",handLowered:"Your hand is lowered."
  },
  ru:{
    defaultTitle:"Конференция PetrelLink",intro:"Защищённая сессия в реальном времени. Данные входа остаются во фрагменте этой страницы и не передаются в URL запросов.",
    state:"Состояние",webrtc:"WebRTC",packets:"Зашифрованные пакеты",expires:"Доступ до",ready:"Готово",idle:"Ожидание",
    you:"Вы",yourScreen:"Ваш экран",remote:"Участники",microphone:"Микрофон",camera:"Камера",
    defaultMicrophone:"Микрофон по умолчанию",defaultCamera:"Камера по умолчанию",muteMicrophone:"Выключить микрофон",unmuteMicrophone:"Включить микрофон",startMicrophone:"Включить микрофон",microphoneUnavailable:"Микрофон недоступен",
    turnCameraOff:"Выключить камеру",turnCameraOn:"Включить камеру",startCamera:"Включить камеру",cameraUnavailable:"Камера недоступна",
    shareScreen:"Показать экран",raiseHand:"Поднять руку",lowerHand:"Опустить руку",reaction:"Реакция",react:"Отправить реакцию",
    activeSpeakerNone:"Активный спикер: нет",activeSpeakerPrefix:"Активный спикер: ",chat:"Чат конференции",message:"Сообщение",send:"Отправить",
    join:"Войти в конференцию",leave:"Выйти",readingGrant:"Проверка ссылки для входа…",
    enableSound:"Включить звук",soundEnabled:"Звук включён",
    footer:"Доступ к камере и микрофону запрашивается только после входа. Запись — отдельная возможность PetrelLink с согласием участников и политикой хранения.",
    waitingRoom:"Вы в комнате ожидания. Медиа включится автоматически, когда ведущий начнёт конференцию.",
    waitingEntry:"Ожидание открытия входа ведущим…",
    waitingScheduled:"Конференция ещё не началась. Страница подключится автоматически, когда вход откроется.",
    handRaised:"Ваша рука поднята.",handLowered:"Ваша рука опущена."
  }
};
const PETRELLINK_LANGUAGE_KEY="petrellink.language.v1";
function savedPetrelLinkLanguage(){
  try {
    const lang=localStorage.getItem(PETRELLINK_LANGUAGE_KEY);
    return lang==="en"?"en":"ru";
  } catch (_) {return "ru";}
}
let locale=savedPetrelLinkLanguage(),brandNameOverride="",brandWaitingText="";

function tr(key){return (COPY[locale]&&COPY[locale][key])||COPY.en[key]||key;}
function boundedBrandText(value,max){return typeof value==="string"&&value.trim().length>0&&value.trim().length<=max?value.trim():null;}
function normalizeBrandColor(value){return typeof value==="string"&&BRAND_COLOR.test(value)?value.toLowerCase():null;}
function brandAccentText(hex){
  const r=parseInt(hex.slice(1,3),16),g=parseInt(hex.slice(3,5),16),b=parseInt(hex.slice(5,7),16);
  return (r*299+g*587+b*114)/1000>=150?"#0f172a":"#f8fafc";
}
function normalizeBrandLogo(value){
  if(typeof value!=="string"||value.trim().length===0||value.trim().length>BRAND_LOGO_URL_MAX)return null;
  try{
    const url=new URL(value.trim(),location.origin);
    if(url.username||url.password)return null;
    if(url.protocol==="https:")return url.toString();
    const loopback=["localhost","127.0.0.1","[::1]"].includes(location.hostname);
    return location.protocol==="http:"&&loopback&&url.protocol==="http:"&&url.origin===location.origin?url.toString():null;
  }catch(_){return null;}
}
function applyLocale(language){
  locale=language==="ru"?"ru":"en";
  document.documentElement.lang=locale;
  ui.brandName.textContent=brandNameOverride||tr("defaultTitle");
  document.title=brandNameOverride||tr("defaultTitle");
  ui.intro.textContent=tr("intro");ui.stateLabel.textContent=tr("state");ui.webrtcLabel.textContent=tr("webrtc");ui.packetsLabel.textContent=tr("packets");ui.expiresLabel.textContent=tr("expires");
  ui.localLabel.textContent=tr("you");ui.screenLabel.textContent=tr("yourScreen");ui.remoteLabel.textContent=tr("remote");
  document.getElementById("ucr-input-label").textContent=tr("microphone");
  document.getElementById("ucr-output-label").textContent=locale==="ru"?"Собеседник":"Remote audio";
  ui.mic.setAttribute("aria-label",tr("microphone"));ui.camera.setAttribute("aria-label",tr("camera"));ui.reaction.setAttribute("aria-label",tr("reaction"));
  if(ui.mic.options.length)ui.mic.options[0].textContent=tr("defaultMicrophone");
  if(ui.camera.options.length)ui.camera.options[0].textContent=tr("defaultCamera");
  ui.screenToggle.textContent=tr("shareScreen");ui.handToggle.textContent=tr("raiseHand");ui.reactionSend.textContent=tr("react");
  ui.activeSpeaker.textContent=tr("activeSpeakerNone");ui.chatCard.setAttribute("aria-label",tr("chat"));ui.chatInput.placeholder=tr("message");ui.chatSend.textContent=tr("send");
  ui.join.textContent=tr("join");ui.leave.textContent=tr("leave");ui.footerNote.textContent=tr("footer");ui.status.textContent=tr("readingGrant");
  ui.soundUnlock.textContent=ucrPlaybackRunning(window.ucrLocalRoomAudioContext)?
    tr("soundEnabled"):tr("enableSound");
  if(ui.state.textContent==="Ready")ui.state.textContent=tr("ready");
  if(ui.webrtcState.textContent==="Idle")ui.webrtcState.textContent=tr("idle");
  applyToggleLabels();
}
function waitCopy(key){return brandWaitingText||tr(key);}
function applyBrandingFromFragment(params){
  const raw=params.get(BRANDING_FRAGMENT_KEY);
  if(!raw||raw.length>BRANDING_MAX_JSON_BYTES){applyLocale(savedPetrelLinkLanguage());return;}
  let branding;
  try{branding=JSON.parse(raw);}catch(_){applyLocale(savedPetrelLinkLanguage());return;}
  if(!branding||typeof branding!=="object"||Array.isArray(branding)){applyLocale(savedPetrelLinkLanguage());return;}
  const name=boundedBrandText(branding.name,BRAND_NAME_MAX);if(name)brandNameOverride=name;
  const waiting=boundedBrandText(branding.waitingText,BRAND_WAITING_TEXT_MAX);if(waiting)brandWaitingText=waiting;
  const accent=normalizeBrandColor(branding.accentColor);
  if(accent){document.documentElement.style.setProperty("--ucr-accent",accent);document.documentElement.style.setProperty("--ucr-accent-text",brandAccentText(accent));}
  const background=normalizeBrandColor(branding.backgroundColor);
  if(background){document.documentElement.style.setProperty("--ucr-background",background);const meta=document.querySelector('meta[name="theme-color"]');if(meta)meta.setAttribute("content",background);}
  const logo=normalizeBrandLogo(branding.logoUrl);
  if(logo){ui.brandLogo.src=logo;ui.brandLogo.classList.remove("hidden");}
  applyLocale(branding.language==="ru"||branding.language==="en"?branding.language:savedPetrelLinkLanguage());
}

function fail(message){ui.state.textContent="Error";ui.status.textContent=message;ui.join.disabled=true;}
function b64url(s){s=s.replace(/-/g,"+").replace(/_/g,"/");while(s.length%4)s+="=";return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
function readGrant(raw){
  const payload=raw.split(".")[0];if(!payload)throw new Error("Malformed join token");
  const b=b64url(payload);let p=0;
  const u8=()=>{if(p>=b.length)throw new Error("Malformed grant");return b[p++];};
  const id=()=>{if(p+2>b.length)throw new Error("Malformed grant");const n=(b[p]<<8)|b[p+1];p+=2;if(p+n>b.length)throw new Error("Malformed grant");const v=new TextDecoder().decode(b.slice(p,p+n));p+=n;return v;};
  const version=u8();if(version!==1&&version!==2)throw new Error("Unsupported join token version");
  const tenant_id=id();const hasNs=u8();const namespace_id=hasNs===1?id():null;
  const call_id=id();const participant_kind=u8();const participant_id=id();const hasDevice=u8();const device_id=hasDevice===1?id():null;
  const session_id=id();const remaining=b.length-p;
  if((version===1&&remaining!==16)||(version===2&&remaining!==25))throw new Error("Malformed grant");
  const view=new DataView(b.buffer,b.byteOffset+p,remaining);
  const issued=Number(view.getBigInt64(0,false));const expires=Number(view.getBigInt64(8,false));
  const not_before=version===2?Number(view.getBigInt64(16,false)):issued;
  return {tenant_id,namespace_id,call_id,participant_kind,participant_id,device_id,session_id,issued,not_before,expires};
}
function body(){return {tenant_id:claims.tenant_id,namespace_id:claims.namespace_id,call_id:claims.call_id,session_id:claims.session_id};}
function stopBackgroundCallPolls(){
  if(reactionTimer){clearInterval(reactionTimer);reactionTimer=null;}
  if(chatTimer){clearInterval(chatTimer);chatTimer=null;}
  reactionPollInFlight=false;
  chatPollInFlight=false;
}
// Canonical control-plane failure classifier. Only an explicit server verdict
// (heartbeat_rejected or an HTTP status outside the retryable set) may end
// media authorization. api()'s own deadline rejects with DOMException
// "TimeoutError" (AbortSignal.timeout), which is local transport evidence
// exactly like a network TypeError or the heartbeat watchdog's AbortError.
// Field dump 2026-12-09: one >10 s heartbeat on a degraded mobile path was
// misread as "authorization could not be verified" and retired the phone.
function ucrTransientControlFailure(e){
  if(!e||e.code==="heartbeat_rejected")return false;
  if(typeof e.status==="number")return [408,429,500,502,503,504].includes(e.status);
  return e.code==="heartbeat_response_unavailable"||e instanceof TypeError||e.name==="AbortError"||e.name==="TimeoutError";
}
async function api(path,payload,signal,keepalive=false,bearerToken=token){
  const cleanup=path==="/v1/realtime/leave"||path==="/v1/realtime/webrtc/close";
  // Keep the deadline attached to the response body as well as headers.
  // Caller cancellation must remain effective during negotiation.
  const deadline=AbortSignal.timeout(cleanup?5000:10000);
  const requestSignal=signal?AbortSignal.any([signal,deadline]):deadline;
  const trace=typeof ucrBeginControlTrace==="function"?ucrBeginControlTrace(path):null;
  let r;
  try{
    r=await fetch(path,{method:"POST",headers:{"Authorization":"Bearer "+bearerToken,"Content-Type":"application/json"},body:JSON.stringify(payload),signal:requestSignal,keepalive});
  }catch(error){
    if(trace)ucrFinishControlTrace(trace,error);
    throw error;
  }
  if(trace)ucrFinishControlTrace(trace,r.status);
  if(!r.ok){
    if(ucrDiagnosticAllowedPaths.has(path))ucrRecordDiagnostic(path+" HTTP "+r.status,"http");
    let detail=null;try{detail=await r.clone().json();}catch(_){}
    // Telemetry/chat conflicts after grant retirement must not create an
    // unbounded request storm or display a stale "Connected" status.
    // Fail closed, but only for control-plane session-bound polling endpoints.
    if(r.status===409&&sessionActive&&bearerToken===token&&
       !renewLocalRoomGrant.busy&&
       ["/v1/realtime/audio-level","/v1/realtime/active-speaker",
        "/v1/realtime/chat/list","/v1/realtime/reactions/list"].includes(path)){
      const generation=sessionLifecycleGeneration;
      // Stop telemetry immediately so a peer Hangup cannot queue more 409s
      // or a WebRTC close with an already-revoked bearer.
      stopBackgroundCallPolls();
      if(typeof stopActiveSpeakerMonitoring==="function")stopActiveSpeakerMonitoring();
      if(typeof stopAdaptiveMediaMonitoring==="function")stopAdaptiveMediaMonitoring();
      if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
      if(!api.retiringConflictGeneration||api.retiringConflictGeneration!==generation){
        api.retiringConflictGeneration=generation;
        queueMicrotask(()=>{
          if(generation===sessionLifecycleGeneration&&sessionActive&&bearerToken===token&&
             !renewLocalRoomGrant.busy){
            void endUnverifiedMedia(generation,
              "Realtime session ended: audio/video stopped. Start a new authorized call.");
          }
        });
      }
    }
    const error=new Error(detail&&detail.message?detail.message:"Request failed: "+r.status);
    error.code=detail&&detail.code?detail.code:"request_failed";
    error.status=r.status;
    if(path==="/v1/realtime/heartbeat"&&r.status===429){
      const retry=r.headers.get("Retry-After")?.trim();
      const until=retry&&/^\d+$/.test(retry)?Date.now()+Number(retry)*1000:Date.parse(retry);
      if(Number.isFinite(until))error.retryAfterMs=Math.max(0,until-Date.now());
    }
    throw error;
  }
  return r;
}
function endpointStateKey(value){
  if(typeof value!=="string"||value.length===0||value.length>ENDPOINT_STATE_KEY_MAX)throw new Error("Invalid endpoint state persistence key");
  return value;
}
function endpointStateBytes(value){
  const bytes=value instanceof Uint8Array?value:new Uint8Array(value);
  if(bytes.length===0||bytes.length>ENDPOINT_STATE_SNAPSHOT_MAX)throw new Error("Invalid sealed endpoint state size");
  return bytes;
}
function openEndpointStateDb(){
  if(!globalThis.indexedDB)return Promise.reject(new Error("IndexedDB is unavailable"));
  return new Promise((resolve,reject)=>{
    const request=indexedDB.open(ENDPOINT_STATE_DB_NAME,ENDPOINT_STATE_DB_VERSION);
    let settled=false;
    request.onupgradeneeded=()=>{
      // A blocked version upgrade may succeed after its caller has already
      // rejected. Never mutate storage or leak that late database handle.
      if(settled){try{request.transaction?.abort();}catch(_){}return;}
      const db=request.result;
      if(!db.objectStoreNames.contains(ENDPOINT_STATE_OBJECT_STORE))db.createObjectStore(ENDPOINT_STATE_OBJECT_STORE);
      if(!db.objectStoreNames.contains(ENDPOINT_WRAPPING_KEY_OBJECT_STORE))db.createObjectStore(ENDPOINT_WRAPPING_KEY_OBJECT_STORE);
    };
    request.onsuccess=()=>{
      const db=request.result;
      if(settled){db.close();return;}
      settled=true;resolve(db);
    };
    request.onerror=()=>{
      if(settled)return;
      settled=true;reject(request.error||new Error("IndexedDB open failed"));
    };
    request.onblocked=()=>{
      if(settled)return;
      settled=true;reject(new Error("IndexedDB upgrade blocked"));
    };
  });
}
async function saveEndpointState(key,value,expectedExisting=undefined){
  key=endpointStateKey(key);const bytes=endpointStateBytes(value);
  // For the canonical first-party MLS state, the snapshot observed before
  // Welcome/epoch restore is a CAS precondition. A second tab (or /start.js)
  // may have advanced it while this tab was waiting on authenticated BFF.
  // Never overwrite that newer private OpenMLS epoch with a stale snapshot.
  const expected=expectedExisting===undefined?undefined:
    expectedExisting===null?null:endpointStateBytes(expectedExisting).slice();
  const persist=async()=>{
    const db=await openEndpointStateDb();
    try{
      await new Promise((resolve,reject)=>{
        const tx=db.transaction(ENDPOINT_STATE_OBJECT_STORE,"readwrite");
        const store=tx.objectStore(ENDPOINT_STATE_OBJECT_STORE);
        let stale=false;
        if(expected===undefined){
          store.put(Array.from(bytes),key);
        }else{
          const read=store.get(key);
          read.onsuccess=()=>{
            try{
              const stored=read.result;
              const previous=stored===undefined?null:
                endpointStateBytes(Array.isArray(stored)?new Uint8Array(stored):stored);
              const same=previous===null?expected===null:
                expected!==null&&previous.length===expected.length&&
                previous.every((byte,index)=>byte===expected[index]);
              if(!same){stale=true;tx.abort();return;}
              store.put(Array.from(bytes),key);
            }catch(_){stale=true;tx.abort();}
          };
        }
        tx.oncomplete=()=>resolve();
        tx.onerror=()=>reject(tx.error||new Error("IndexedDB write failed"));
        tx.onabort=()=>reject(stale?
          new Error("Endpoint MLS snapshot changed during restore; retry canonical admission"):
          tx.error||new Error("IndexedDB write aborted"));
      });
    }finally{db.close();}
  };
  // A second tab must not overwrite the pre-Join creator/recipient state
  // while the canonical Commit is being accepted and locally merged.
  if(key.startsWith("ucr-e2ee-state:fp-v1:")){
    if(!navigator.locks?.request)
      throw new Error("Cross-tab MLS persistence lock unavailable");
    return navigator.locks.request("ucr-first-party-mls:"+key,{mode:"exclusive"},persist);
  }
  return persist();
}
async function loadEndpointState(key){
  const opCRYPTO_STATE=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("CRYPTO_STATE"):null;
  try{
  return await loadEndpointStateUnmetered(key);
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opCRYPTO_STATE);}
}
async function loadEndpointStateUnmetered(key){
  key=endpointStateKey(key);const db=await openEndpointStateDb();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction(ENDPOINT_STATE_OBJECT_STORE,"readonly");
      const request=tx.objectStore(ENDPOINT_STATE_OBJECT_STORE).get(key);
      request.onsuccess=()=>{
        if(request.result===undefined){resolve(null);return;}
        try{
          const stored=request.result;
          const bytes=Array.isArray(stored)?new Uint8Array(stored):endpointStateBytes(stored);
          resolve(endpointStateBytes(bytes).slice());
        }catch(error){reject(error);}
      };
      request.onerror=()=>reject(request.error||new Error("IndexedDB read failed"));
      tx.onabort=()=>reject(tx.error||new Error("IndexedDB read aborted"));
    });
  }finally{db.close();}
}
async function removeEndpointState(key){
  key=endpointStateKey(key);const db=await openEndpointStateDb();
  try{
    await new Promise((resolve,reject)=>{
      const tx=db.transaction(ENDPOINT_STATE_OBJECT_STORE,"readwrite");
      tx.objectStore(ENDPOINT_STATE_OBJECT_STORE).delete(key);
      tx.oncomplete=()=>resolve();
      tx.onerror=()=>reject(tx.error||new Error("IndexedDB delete failed"));
      tx.onabort=()=>reject(tx.error||new Error("IndexedDB delete aborted"));
    });
  }finally{db.close();}
}
window.ucrEndpointStateStore=Object.freeze({
  contractVersion:ENDPOINT_STATE_STORE_CONTRACT_VERSION,
  save:saveEndpointState,
  load:loadEndpointState,
  remove:removeEndpointState
});
function endpointWrappingKeyAad(key){
  return new TextEncoder().encode(ENDPOINT_WRAPPING_KEY_AAD_DOMAIN+endpointStateKey(key));
}
function endpointWrappingKeyBytes(value){
  const bytes=value instanceof Uint8Array?value:new Uint8Array(value);
  if(bytes.length!==ENDPOINT_WRAPPING_KEY_BYTES)throw new Error("Invalid endpoint wrapping key size");
  if(bytes.every(byte=>byte===0))throw new Error("Invalid all-zero endpoint wrapping key");
  return bytes;
}
function endpointWrappingKeyRecord(record){
  if(!record||typeof record!=="object"||record.version!==ENDPOINT_WRAPPING_KEY_RECORD_VERSION)throw new Error("Invalid endpoint wrapping-key record");
  const key=record.kek;
  if(!key||key.type!=="secret"||key.extractable!==false||!key.algorithm||key.algorithm.name!=="AES-GCM")throw new Error("Invalid endpoint wrapping KEK");
  const iv=record.iv instanceof Uint8Array?record.iv:new Uint8Array(record.iv);
  const wrapped=record.wrapped instanceof Uint8Array?record.wrapped:new Uint8Array(record.wrapped);
  if(iv.length!==ENDPOINT_WRAPPING_KEY_IV_BYTES||wrapped.length<=ENDPOINT_WRAPPING_KEY_BYTES)throw new Error("Invalid wrapped endpoint key material");
  return {version:record.version,kek:key,iv,wrapped};
}
async function readEndpointWrappingKeyRecord(key){
  key=endpointStateKey(key);const db=await openEndpointStateDb();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction(ENDPOINT_WRAPPING_KEY_OBJECT_STORE,"readonly");
      const request=tx.objectStore(ENDPOINT_WRAPPING_KEY_OBJECT_STORE).get(key);
      request.onsuccess=()=>{
        if(request.result===undefined){resolve(null);return;}
        try{resolve(endpointWrappingKeyRecord(request.result));}catch(error){reject(error);}
      };
      request.onerror=()=>reject(request.error||new Error("IndexedDB wrapping-key read failed"));
      tx.onabort=()=>reject(tx.error||new Error("IndexedDB wrapping-key read aborted"));
    });
  }finally{db.close();}
}
async function addEndpointWrappingKeyRecord(key,record){
  key=endpointStateKey(key);record=endpointWrappingKeyRecord(record);const db=await openEndpointStateDb();
  try{
    await new Promise((resolve,reject)=>{
      const tx=db.transaction(ENDPOINT_WRAPPING_KEY_OBJECT_STORE,"readwrite");
      // add(), not put(): two tabs must never replace an existing KEK and
      // make an already sealed endpoint MLS snapshot permanently unreadable.
      const insertion=tx.objectStore(ENDPOINT_WRAPPING_KEY_OBJECT_STORE).add({
        version:record.version,
        kek:record.kek,
        iv:Array.from(record.iv),
        wrapped:Array.from(record.wrapped)
      },key);
      tx.oncomplete=()=>resolve();
      // The request has the exact ConstraintError; tx.error may still be
      // null while the request error bubbles, so preserve the losing-race
      // classification for the canonical winner recovery path.
      insertion.onerror=()=>reject(insertion.error||new Error("IndexedDB wrapping-key insert failed"));
      tx.onerror=()=>reject(insertion.error||tx.error||new Error("IndexedDB wrapping-key write failed"));
      tx.onabort=()=>reject(insertion.error||tx.error||new Error("IndexedDB wrapping-key write aborted"));
    });
  }finally{db.close();}
}
async function createEndpointWrappingKeyRecord(key){
  if(!globalThis.crypto||!crypto.subtle||typeof crypto.getRandomValues!=="function")throw new Error("WebCrypto is unavailable");
  key=endpointStateKey(key);
  const kek=await crypto.subtle.generateKey({name:"AES-GCM",length:256},false,["encrypt","decrypt"]);
  const wrappingKey=crypto.getRandomValues(new Uint8Array(ENDPOINT_WRAPPING_KEY_BYTES));
  endpointWrappingKeyBytes(wrappingKey);
  const iv=crypto.getRandomValues(new Uint8Array(ENDPOINT_WRAPPING_KEY_IV_BYTES));
  try{
    const wrapped=new Uint8Array(await crypto.subtle.encrypt(
      {name:"AES-GCM",iv,additionalData:endpointWrappingKeyAad(key)},
      kek,
      wrappingKey
    ));
    const record={version:ENDPOINT_WRAPPING_KEY_RECORD_VERSION,kek,iv,wrapped};
    await addEndpointWrappingKeyRecord(key,record);
    return {record:endpointWrappingKeyRecord(record),wrappingKey};
  }catch(error){
    wrappingKey.fill(0);
    throw error;
  }
}
async function getEndpointWrappingKey(key,{requireExisting=false}={}){
  key=endpointStateKey(key);
  let record=await readEndpointWrappingKeyRecord(key);
  if(record===null){
    // Never create a replacement KEK while restoring an existing sealed MLS
    // snapshot. That would permanently orphan its original encryption key.
    if(requireExisting)throw new Error("Sealed endpoint MLS wrapping key is missing");
    try{
      const created=await createEndpointWrappingKeyRecord(key);
      return endpointWrappingKeyBytes(created.wrappingKey);
    }catch(error){
      // A competing tab may have committed the only canonical wrapping key
      // after our initial read. Discard our losing plaintext and use its
      // committed winner; never rotate or overwrite the stored key.
      if(!error||error.name!=="ConstraintError")throw error;
      record=await readEndpointWrappingKeyRecord(key);
      if(record===null)throw new Error("Endpoint wrapping-key race has no committed winner");
    }
  }
  const plaintext=new Uint8Array(await crypto.subtle.decrypt(
    {name:"AES-GCM",iv:record.iv,additionalData:endpointWrappingKeyAad(key)},
    record.kek,
    record.wrapped
  ));
  return endpointWrappingKeyBytes(plaintext);
}
function createEndpointWrappingKeyProvider(identity=claims){
  const key=endpointPersistenceStorageKey(identity);
  if(!key)throw new Error("Endpoint wrapping-key identity requires a device");
  return Object.freeze({
    getWrappingKey:()=>getEndpointWrappingKey(key)
  });
}
window.ucrEndpointWrappingKeyVault=Object.freeze({
  contractVersion:ENDPOINT_WRAPPING_KEY_STORE_CONTRACT_VERSION,
  createProvider:createEndpointWrappingKeyProvider,
  getWrappingKey:getEndpointWrappingKey
});
async function loadEndpointWasmModule(){
  const opWASM_LOAD=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("WASM_LOAD"):null;
  try{
  return await loadEndpointWasmModuleUnmetered();
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opWASM_LOAD);}
}
async function loadEndpointWasmModuleUnmetered(){
  if(endpointWasmModulePromise)return endpointWasmModulePromise;
  endpointWasmModulePromise=(async()=>{
    const module=await import(ENDPOINT_WASM_MODULE_URL);
    if(!module||typeof module.default!=="function"||typeof module.endpoint_wasm_contract_version!=="function"||typeof module.EndpointMlsState!=="function"){
      throw new Error("Invalid endpoint WASM package");
    }
    await module.default(endpointWasmSource());
    const contract=module.endpoint_wasm_contract_version();
    if(contract!==ENDPOINT_WASM_CONTRACT_VERSION){
      throw new Error("Unsupported endpoint WASM contract version");
    }
    return module;
  })().catch(error=>{
    endpointWasmModulePromise=null;
    throw error;
  });
  return endpointWasmModulePromise;
}
window.ucrEndpointWasm=Object.freeze({
  contractVersion:ENDPOINT_WASM_CONTRACT_VERSION,
  load:loadEndpointWasmModule
});
function endpointBytesToBase64(value){
  const bytes=value instanceof Uint8Array?value:new Uint8Array(value);
  let binary="";const chunk=0x8000;
  for(let offset=0;offset<bytes.length;offset+=chunk){
    binary+=String.fromCharCode(...bytes.subarray(offset,Math.min(bytes.length,offset+chunk)));
  }
  return btoa(binary);
}
function endpointBase64ToBytes(value){
  if(typeof value!=="string"||value.length===0)throw new Error("Invalid endpoint MLS Base64 payload");
  const binary=atob(value),bytes=new Uint8Array(binary.length);
  for(let i=0;i<binary.length;i++)bytes[i]=binary.charCodeAt(i);
  return bytes;
}
// A gateway hop (edge/BFF/your reverse proxy -> realtime gRPC) can fail once
// while the canonical server is healthy: HTTP 502/504 with a transport code,
// or an HTML/empty body from a proxy. Such a request never reached (or never
// finished in) canonical admission, so one bounded re-send re-runs the full
// server-side session/Device/MLS checks. Integrity or policy denials that the
// canonical runtime reports as 502 (invalid_mls_context, mls_context_rejected,
// any *_rejected envelope) stay terminal and fail closed.
const UCR_TRANSIENT_GATEWAY_CODES=new Set(["upstream_rejected","first_party_unreachable","first_party_timeout","room_timeout","request_failed"]);
const UCR_TRANSIENT_GATEWAY_RETRIES=3;
function ucrTransientGatewayFailure(error){
  return (error?.status===502||error?.status===504)&&UCR_TRANSIENT_GATEWAY_CODES.has(error?.code);
}
async function fetchEndpointMlsContext(signal){
  const opMLS_CONTEXT=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_CONTEXT"):null;
  try{
  return await fetchEndpointMlsContextUnmetered(signal);
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_CONTEXT);}
}
async function fetchEndpointMlsContextUnmetered(signal){
  // Both signed first-party grants may be issued before both realtime Join
  // requests finish. The server returns 503 (not a grant) while waiting for
  // the peer to join; retry only this bounded pending-peer condition. Every
  // attempt rechecks canonical Call, Device, roster and MLS state server-side.
  const firstParty=claims?.call_id?.startsWith("fp-m-") &&
    sessionStorage.getItem("ucrFirstPartyDirectCall");
  // A real recipient may need to wake/unlock a phone and accept an incoming
  // Call after the initiator's realtime Join. Seven seconds caused an actual
  // pre-SDP failure before the second device could Join. Keep one bounded
  // 60-second rendezvous window within the signed grant's own expiry; every
  // 503 retry re-enters the canonical server's session/Device/MLS admission.
  const deadline=Date.now()+Math.min(60000,Math.max(0,claims.expires-Date.now()));
  // Limit canonical admission checks for a waiting phone; retain the signed deadline.
  // Both pages usually navigate from the same accepted rendezvous, so the peer's
  // Join lands within ~100-200 ms: start short, then back off to the same cap.
  let retryDelayMs=100,transientRetries=0;
  for(;;){
    if(signal?.aborted)throw new DOMException("MLS admission cancelled","AbortError");
    try{
      const response=await api("/v1/realtime/mls-context",body(),signal);
      const context=await response.json();
      if(!context||context.ok!==true||typeof context.group_id!=="string"||context.group_id.length===0)
        throw new Error("Invalid MLS admission context");
      if(!["register","restore","legacy_server_owned"].includes(context.endpoint_state_mode))
        throw new Error("Invalid MLS endpoint state mode");
      return context;
    }catch(error){
      // Never retry revoked grants, 401/403, malformed contexts or non-first-
      // party calls. No microphone/camera permission while the peer is pending.
      // A transient gateway failure (see ucrTransientGatewayFailure) gets the
      // same backoff and deadline, but at most UCR_TRANSIENT_GATEWAY_RETRIES.
      const waitMs=Math.min(retryDelayMs,deadline-Date.now());
      const transient=ucrTransientGatewayFailure(error)&&
        transientRetries++<UCR_TRANSIENT_GATEWAY_RETRIES;
      const pendingPeer=firstParty&&error?.status===503;
      if(!(pendingPeer||transient)||waitMs<50||signal?.aborted)
        throw error;
      ui.status.textContent=transient?"Сервер отвечает с задержкой. Повторяем проверку доступа…":
        "Собеседник подключается. Проверяем защищённый доступ…";
      await new Promise(resolve=>setTimeout(resolve,waitMs));
      // A 2 s backoff left the joined peer unseen for seconds after the other
      // device published its key. Stay on a short poll for the whole rendezvous.
      retryDelayMs=Math.min(450,Math.round(retryDelayMs*1.25));
    }
  }
}
async function fetchEndpointMlsBootstrap(signal){
  const opMLS_WELCOME=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_WELCOME"):null;
  try{
  const response=await api("/v1/realtime/mls-bootstrap",body(),signal);
  const bootstrap=await response.json();
  if(!bootstrap||bootstrap.ok!==true||typeof bootstrap.group_id!=="string"||!bootstrap.welcome_crypto_state||!bootstrap.current_crypto_state||!Array.isArray(bootstrap.subsequent_commits))throw new Error("Invalid MLS bootstrap");
  return bootstrap;
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_WELCOME);}
}
function endpointBootstrapStates(bootstrap){
  const states=[bootstrap.welcome_crypto_state];
  for(const commit of bootstrap.subsequent_commits){
    if(!commit||!commit.next_crypto_state)throw new Error("Invalid MLS bootstrap commit state");
    states.push(commit.next_crypto_state);
  }
  return states;
}
function endpointApplyBootstrapCommits(state,bootstrap,startCommitIndex=0){
  for(let index=startCommitIndex;index<bootstrap.subsequent_commits.length;index++){
    const commit=bootstrap.subsequent_commits[index];
    state.process_commit(
      endpointBase64ToBytes(commit.commit_base64),
      BigInt(commit.next_crypto_state.crypto_epoch),
      commit.next_crypto_state.crypto_state_ref
    );
  }
}
async function restoreEndpointMlsSnapshot(module,groupId,snapshot,bootstrap){
  const opMLS_RESTORE=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_RESTORE"):null;
  try{
  return await restoreEndpointMlsSnapshotUnmetered(module,groupId,snapshot,bootstrap);
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_RESTORE);}
}
async function restoreEndpointMlsSnapshotUnmetered(module,groupId,snapshot,bootstrap){
  const key=endpointPersistenceStorageKey();
  if(!key)throw new Error("Endpoint MLS persistence requires a Device-bound identity");
  const wrappingKey=await getEndpointWrappingKey(key,{requireExisting:true});
  try{
    const states=endpointBootstrapStates(bootstrap);
    for(let index=states.length-1;index>=0;index--){
      const candidate=states[index];
      let restored=null;
      try{
        restored=module.EndpointMlsState.restore(
          claims.tenant_id,
          claims.namespace_id??undefined,
          groupId,
          claims.device_id,
          wrappingKey,
          snapshot,
          BigInt(candidate.crypto_epoch),
          candidate.crypto_state_ref
        );
        endpointApplyBootstrapCommits(restored,bootstrap,index);
        return restored;
      }catch(error){
        if(restored&&typeof restored.free==="function")restored.free();
      }
    }
    throw new Error("Sealed endpoint MLS state does not match the canonical bootstrap chain");
  }finally{
    wrappingKey.fill(0);
  }
}
async function sealEndpointMlsSnapshot(state,expectedExisting=undefined){
  const key=endpointPersistenceStorageKey();
  if(!key)throw new Error("Endpoint MLS persistence requires a Device-bound identity");
  const wrappingKey=await getEndpointWrappingKey(key);
  try{
    await saveEndpointState(key,state.seal_snapshot(wrappingKey),expectedExisting);
  }finally{
    wrappingKey.fill(0);
  }
}
// An old Welcome/bootstrap must never publish a new MLS signer after Leave,
// withdrawal, or a newer session's admission. No duplicate concurrent bootstrap
// for the same Device; a replaced generation waits for old cleanup.
function retireEndpointMlsState(){
  ++endpointMlsInvalidationGeneration;
  // Abort obsolete requests, so a new admission cannot be held by a lost Welcome.
  if(endpointMlsBootstrapAbort){endpointMlsBootstrapAbort.abort();endpointMlsBootstrapAbort=null;}
  if(endpointMlsState&&typeof endpointMlsState.free==="function"){
    try{endpointMlsState.free();}catch(_){}
  }
  endpointMlsState=null;endpointMlsGroupId=null;
  delete window.ucrEndpointMlsSession;
}
async function ensureEndpointMlsReady(){
  if(endpointMlsState)return endpointMlsState;
  const opMLS_ADMISSION=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_ADMISSION"):null;
  try{
  return await ensureEndpointMlsReadyUnmetered();
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_ADMISSION);}
}
async function ensureEndpointMlsReadyUnmetered(){
  if(endpointMlsState)return endpointMlsState;
  const generation=endpointMlsInvalidationGeneration;
  const pending=endpointMlsBootstrapPromise;
  if(pending){
    if(pending.generation===generation)return pending.promise;
    // Never run two simultaneous Device MLS registrations or snapshot writes.
    try{await pending.promise;}catch(_){}
    if(generation!==endpointMlsInvalidationGeneration){
      throw new Error("Endpoint MLS bootstrap cancelled by admission withdrawal");
    }
    return ensureEndpointMlsReady();
  }
  const controller=new AbortController();
  endpointMlsBootstrapAbort=controller;
  const promise=bootstrapEndpointMlsForCurrentAdmission(generation,controller.signal);
  const entry={generation,promise};
  endpointMlsBootstrapPromise=entry;
  try{return await promise;}
  finally{
    if(endpointMlsBootstrapPromise===entry)endpointMlsBootstrapPromise=null;
    if(endpointMlsBootstrapAbort===controller)endpointMlsBootstrapAbort=null;
  }
}
// The first-party accepted Call has its OWN authenticated MLS descriptor and
// recipient-bound Welcome. Never fetch a legacy realtime registration package
// or create a new KeyPackage after the signed Join has been issued.
async function restoreAuthenticatedFirstPartyMls(module,context,identity,sealed,signal,requireCurrent){
  const opMLS_RESTORE=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_RESTORE"):null;
  try{
  const host=firstPartyCanonicalHttpHost;
  const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
  if(!host||!callId||!identity.call_id.startsWith("fp-m-")||signal.aborted){
    throw new Error("Authenticated first-party MLS handoff unavailable");
  }
  const user=await host.resumeAuthenticatedDevice();
  requireCurrent();
  if(user.tenantId!==identity.tenant_id||
     user.namespaceId!==(identity.namespace_id??null)||
     user.participantId!==identity.participant_id||
     user.deviceId!==identity.device_id){
    throw new Error("First-party Device changed before MLS restoration");
  }
  const call=await host.getDirectCall(user,callId);
  requireCurrent();
  if(call.state!=="active")throw new Error("Canonical direct Call ended before MLS restoration");
  const descriptor=await host.describeAcceptedCallMls(user,{
    callId,expectedRevision:call.revision
  });
  requireCurrent();
  if(descriptor.mediaCallId!==identity.call_id||
     descriptor.groupId!==context.group_id||
     descriptor.deviceId!==identity.device_id||
     descriptor.cryptoEpoch===null||!descriptor.cryptoStateRef||
     Number(context.group_crypto_epoch)!==descriptor.cryptoEpoch){
    throw new Error("First-party MLS Group/epoch is not canonically committed");
  }
  const key=endpointPersistenceStorageKey(identity);
  if(!key||sealed===null)throw new Error("First-party private MLS state was not saved before Join");
  const opCRYPTO_STATE=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("CRYPTO_STATE"):null;
  let wrappingKey=null,restored=null;
  try{
    wrappingKey=await getEndpointWrappingKey(key,{requireExisting:true});
    requireCurrent();
    try{
      restored=module.EndpointMlsState.restore(
        identity.tenant_id,identity.namespace_id??undefined,context.group_id,
        identity.device_id,wrappingKey,sealed,
        BigInt(descriptor.cryptoEpoch),descriptor.cryptoStateRef
      );
    }catch(_){
      if(descriptor.creatorPrincipalId===user.participantId){
        throw new Error("Initiator MLS state is missing after canonical Commit");
      }
      // Only the independently authenticated recipient may use the durable
      // Welcome for the exact KeyPackage previously published by this Device.
      const opMLS_WELCOME=typeof ucrActivationOpStart==="function"?ucrActivationOpStart("MLS_WELCOME"):null;
      let handoff;
      try{
      handoff=await host.fetchEndpointMlsBootstrap(user,{
        callId,expectedRevision:call.revision
      });
      }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_WELCOME);}
      requireCurrent();
      if(handoff.groupId!==descriptor.groupId||
         handoff.cryptoEpoch!==descriptor.cryptoEpoch||
         handoff.cryptoStateRef!==descriptor.cryptoStateRef){
        throw new Error("Recipient MLS Welcome differs from canonical Group");
      }
      restored=module.EndpointMlsState.restore_unjoined_key_package(
        identity.tenant_id,identity.namespace_id??undefined,context.group_id,
        identity.device_id,wrappingKey,sealed
      );
      restored.join_from_welcome(handoff.welcome,BigInt(handoff.welcomeEpoch),
        handoff.welcomeStateRef);
      for(const item of handoff.commits){
        restored.process_commit(item.commit,BigInt(item.cryptoEpoch),item.cryptoStateRef);
      }
    }
    requireCurrent();
    if(BigInt(restored.crypto_epoch())!==BigInt(descriptor.cryptoEpoch)||
       restored.crypto_state_ref()!==descriptor.cryptoStateRef){
      throw new Error("Restored first-party MLS state does not match canonical epoch");
    }
    const state=restored;
    restored=null;
    return {state,bootstrap:{current_crypto_state:{
      crypto_epoch:descriptor.cryptoEpoch,crypto_state_ref:descriptor.cryptoStateRef
    }}};
  }finally{
    wrappingKey?.fill(0);
    if(restored&&typeof restored.free==="function")restored.free();
    if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opCRYPTO_STATE);
  }
  }finally{if(typeof ucrActivationOpEnd==="function")ucrActivationOpEnd(opMLS_RESTORE);}
}
async function bootstrapEndpointMlsForCurrentAdmission(generation,signal){
  const sessionGeneration=sessionLifecycleGeneration;
  const identity=claims;
  const current=()=>sessionActive&&claims===identity&&
    sessionGeneration===sessionLifecycleGeneration&&
    generation===endpointMlsInvalidationGeneration;
  const requireCurrent=()=>{
    if(!current())throw new Error("Endpoint MLS bootstrap cancelled by admission withdrawal");
  };
  requireCurrent();
  if(window.ucrEndpointMlsSession?.mode==="legacy_server_owned")return null;
  if(!identity||!identity.device_id)throw new Error("Endpoint-owned MLS requires a Device-bound join grant");
  let state=null;
  try{
    // Loading public code and reading the sealed local snapshot do not grant
    // media authority. Overlap them with the canonical peer rendezvous.
    // Observe rejection immediately; consume results only after admission.
    const firstParty=identity.call_id.startsWith("fp-m-");
    const persistenceKey=endpointPersistenceStorageKey(identity);
    const preparation=firstParty&&persistenceKey
      ?Promise.all([loadEndpointWasmModule(),loadEndpointState(persistenceKey)])
        .then(value=>({value}),error=>({error}))
      :null;
    const context=await fetchEndpointMlsContext(signal);
    requireCurrent();
    if(context.endpoint_state_mode==="legacy_server_owned"){
      if(identity.call_id.startsWith("fp-m-")){
        throw new Error("Server-owned MLS is forbidden for first-party E2EE Calls");
      }
      endpointMlsGroupId=context.group_id;
      window.ucrEndpointMlsSession=Object.freeze({
        contractVersion:ENDPOINT_WASM_CONTRACT_VERSION,
        groupId:context.group_id,
        mode:"legacy_server_owned",
        state:null
      });
      return null;
    }
    if(!persistenceKey)throw new Error("Endpoint MLS persistence requires a Device-bound identity");
    let module,sealed;
    if(preparation){
      const prepared=await preparation;
      requireCurrent();
      if("error" in prepared)throw prepared.error;
      [module,sealed]=prepared.value;
    }else{
      module=await loadEndpointWasmModule();
      requireCurrent();
      sealed=await loadEndpointState(persistenceKey);
    }
    requireCurrent();
    let bootstrap;
    if(identity.call_id.startsWith("fp-m-")){
      const restored=await restoreAuthenticatedFirstPartyMls(
        module,context,identity,sealed,signal,requireCurrent
      );
      state=restored.state;
      bootstrap=restored.bootstrap;
    }else if(context.endpoint_state_mode==="restore"){
      if(sealed===null)throw new Error("Endpoint-owned MLS state is already admitted but its sealed local snapshot is missing");
      bootstrap=await fetchEndpointMlsBootstrap(signal);
      requireCurrent();
      if(bootstrap.group_id!==context.group_id)throw new Error("MLS bootstrap Group does not match admission context");
      state=await restoreEndpointMlsSnapshot(module,context.group_id,sealed,bootstrap);
      requireCurrent();
    }else if(context.endpoint_state_mode==="register"){
      if(sealed!==null)throw new Error("Unexpected sealed endpoint MLS state exists before canonical admission");
      state=new module.EndpointMlsState(
        identity.tenant_id,identity.namespace_id??undefined,context.group_id,identity.device_id
      );
      const keyPackage=state.key_package();
      const registered=await api("/v1/realtime/mls-key-package",{
        ...body(),key_package_base64:endpointBytesToBase64(keyPackage)
      },signal);
      requireCurrent();
      const folded=registered&&typeof registered.json==="function"?await registered.json():null;
      requireCurrent();
      if(folded&&typeof folded.welcome_base64==="string"&&folded.welcome_base64.length>0){
        bootstrap=folded;
      }else{
        bootstrap=await fetchEndpointMlsBootstrap(signal);
      }
      requireCurrent();
      if(bootstrap.group_id!==context.group_id)throw new Error("MLS bootstrap Group does not match admission context");
      state.join_from_welcome(
        endpointBase64ToBytes(bootstrap.welcome_base64),
        BigInt(bootstrap.welcome_crypto_state.crypto_epoch),
        bootstrap.welcome_crypto_state.crypto_state_ref
      );
      endpointApplyBootstrapCommits(state,bootstrap,0);
    }else{
      throw new Error("Unsupported MLS endpoint state mode");
    }
    requireCurrent();
    if(BigInt(state.crypto_epoch())!==BigInt(bootstrap.current_crypto_state.crypto_epoch)){
      throw new Error("Endpoint MLS epoch does not match canonical current state");
    }
    // A first-party Call must not roll back a newer endpoint MLS snapshot
    // saved by /start.js or another active tab during asynchronous restoration.
    await sealEndpointMlsSnapshot(state,
      identity.call_id.startsWith("fp-m-")?sealed:undefined);
    requireCurrent();
    endpointMlsState=state;
    endpointMlsGroupId=context.group_id;
    window.ucrEndpointMlsSession=Object.freeze({
      contractVersion:ENDPOINT_WASM_CONTRACT_VERSION,
      groupId:context.group_id,
      mode:context.endpoint_state_mode,
      state
    });
    state=null; // transferred to the current, revocable session owner
    return endpointMlsState;
  }finally{
    if(state&&typeof state.free==="function"){
      try{state.free();}catch(_){}
    }
  }
}
function endpointPersistence(adapter){
  if(!adapter||adapter.contractVersion!==E2EE_ENDPOINT_CONTRACT_VERSION||adapter.persistence===undefined)return null;
  const persistence=adapter.persistence;
  if(!persistence||typeof persistence!=="object"||typeof persistence.restoreSealedState!=="function"||typeof persistence.sealState!=="function"){
    throw new Error("Endpoint E2EE persistence requires restoreSealedState and sealState hooks");
  }
  return persistence;
}
function endpointPersistenceStorageKey(identity=claims){
  if(!identity||!identity.device_id)return null;
  // /start.js and client.html MUST refer to the same sealed, endpoint-owned
  // MLS state before and after signed Join. The direct-call key derives only
  // from the independently authenticated canonical Device/Call binding, not
  // from a fragment's session ID or a second identity/key registry.
  const direct=identity.call_id?.startsWith("fp-m-");
  const key=(direct?"ucr-e2ee-state:fp-v1:":"ucr-e2ee-state:")+JSON.stringify(
    direct?[
      identity.tenant_id,identity.namespace_id,identity.call_id,
      identity.participant_id,identity.device_id
    ]:[
      identity.tenant_id,identity.namespace_id,identity.call_id,
      identity.participant_kind,identity.participant_id,identity.device_id
    ]
  );
  return key.length>0&&key.length<=ENDPOINT_STATE_KEY_MAX?key:null;
}
// The media adapter may persist its own opaque transport state, but it MUST
// never overwrite the canonical OpenMLS provider snapshot in the same DB.
function endpointAdapterPersistenceStorageKey(identity=claims){
  const key=endpointPersistenceStorageKey(identity);
  if(!key)return null;
  if(!identity?.call_id?.startsWith("fp-m-"))return key;
  const separate=key+":media-adapter-v1";
  return separate.length<=ENDPOINT_STATE_KEY_MAX?separate:null;
}
async function restoreEndpointPersistedState(adapter,identity=claims){
  const persistence=endpointPersistence(adapter),key=endpointAdapterPersistenceStorageKey(identity);
  if(!persistence||!key)return "unavailable";
  const snapshot=await loadEndpointState(key);
  if(snapshot===null)return "empty";
  const accepted=await persistence.restoreSealedState(snapshot);
  if(accepted===false){
    await removeEndpointState(key);
    return "rejected";
  }
  return "restored";
}
async function persistEndpointState(adapter,identity=claims){
  const persistence=endpointPersistence(adapter),key=endpointAdapterPersistenceStorageKey(identity);
  if(!persistence||!key)return false;
  const snapshot=await persistence.sealState();
  if(snapshot===null||snapshot===undefined)return false;
  await saveEndpointState(key,endpointStateBytes(snapshot));
  return true;
}
function e2eeAdapter(){
  const adapter=window.ucrE2eeEndpoint;
  return adapter&&typeof adapter==="object"?adapter:null;
}
function requireCompatibleE2eeAdapter(adapter){
  if(!adapter)return null;
  // RT0 protected media requires the revocable v1 contract; accepting an
  // unversioned legacy object here could mark an unverified media path as live.
  if(adapter.contractVersion!==E2EE_ENDPOINT_CONTRACT_VERSION||
     typeof adapter.start!=="function"||typeof adapter.onEnvelope!=="function"||
     typeof adapter.stop!=="function"){
    throw new Error("Protected endpoint E2EE adapter v1 with revocation is required");
  }
  endpointPersistence(adapter);
  return adapter;
}
// Do not ask a user for microphone/camera permission, create an MLS key
// package, or begin signalling when the product has supplied no trusted
// Device media signer/authorization integration. Presence is not proof of
// trust: actual per-frame authority is still checked at adapter activation.
// First-party calls use the SAME authenticated Device/Trust owner as /start.
// Never use the local-room authority for a first-party Call, and never infer
// trust from a Join URL or a browser-side key alone.
let firstPartyDeviceAuthorityPromise=null,firstPartyCanonicalHttpHost=null;
async function installFirstPartyDeviceAuthority(){
  if(!claims||typeof claims.call_id!=="string"||!claims.call_id.startsWith("fp-")||
     sessionStorage.getItem("ucrLocalRoom")==="1")return;
  if(firstPartyDeviceAuthorityPromise)return firstPartyDeviceAuthorityPromise;
  firstPartyDeviceAuthorityPromise=(async()=>{
    const module=await import("./endpoint-media/reference_browser_media_installer.js");
    const vault=module.createUcrBrowserProtectedDeviceVault();
    const host=module.createUcrFirstPartyHttpHost(vault,{origin:location.origin});
    const claimedBinding={
      tenantId:claims.tenant_id,namespaceId:claims.namespace_id??null,
      participantId:claims.participant_id,deviceId:claims.device_id
    };
    // The conference is a separate page. Its HTTP-only session cookie may
    // expire between Call acceptance and Join; recover only by proving
    // possession of the already-enrolled, protected Device signing key.
    let user;
    try{user=await host.resumeAuthenticatedDevice();}
    catch(error){
      // Only an explicitly expired/missing session (401) may trigger fresh
      // possession proof. A 403/revocation, 429, 5xx or network failure must
      // never silently mint another cookie or mask unavailable authority.
      if(!/\bHTTP 401\b/.test(String(error?.message||"")))throw error;
      user=await module.authenticateUcrFirstPartyDevice(
        vault,{origin:location.origin},claimedBinding);
    }
    if(user.tenantId!==claims.tenant_id||
       user.namespaceId!==(claims.namespace_id??null)||
       user.participantId!==claims.participant_id||
       user.deviceId!==claims.device_id){
      throw new Error("Signed Join does not match authenticated first-party Device");
    }
    const scope={tenantId:user.tenantId,namespaceId:user.namespaceId,deviceId:user.deviceId};
    const signer=await vault.load(scope);
    const trust=await host.inspect(user);
    // Commit point: trust is consumed only after a GET /session sent after
    // the inspect response confirms the same authenticated Device.
    await host.confirmAuthenticatedDevice(user);
    if(!trust.deviceActive||trust.deviceRevoked||!signer||!trust.activeKey||
       signer.keyId!==trust.activeKey.keyId||
       signer.publicKey.length!==trust.activeKey.publicKey.length||
       signer.publicKey.some((byte,index)=>byte!==trust.activeKey.publicKey[index])){
      throw new Error("Authenticated Device signer is not currently trusted");
    }
    firstPartyCanonicalHttpHost=host;
    window.ucrProtectedDeviceKeyVault=vault;
    window.ucrCanonicalDeviceAuthority=host;
    window.ucrFirstPartyAuthenticatedBinding=user;
    // The BFF's HTTP-only login cookie expires independently of a live
    // signed media grant. Renewal must prove possession of the same enrolled
    // Device key; a media fragment alone cannot authenticate this session.
    window.ucrRefreshFirstPartyDeviceSession=async()=>{
      const authenticated=await module.authenticateUcrFirstPartyDevice(
        vault,{origin:location.origin},claimedBinding);
      if(authenticated.tenantId!==user.tenantId||
         authenticated.namespaceId!==user.namespaceId||
         authenticated.participantId!==user.participantId||
         authenticated.deviceId!==user.deviceId){
        throw new Error("Device reauthentication changed first-party principal");
      }
      const trustNow=await host.inspect(authenticated);
      await host.confirmAuthenticatedDevice(authenticated);
      if(!trustNow.deviceActive||trustNow.deviceRevoked||
         !trustNow.activeKey||trustNow.activeKey.keyId!==signer.keyId||
         trustNow.activeKey.publicKey.length!==signer.publicKey.length||
         trustNow.activeKey.publicKey.some((byte,index)=>byte!==signer.publicKey[index])){
        throw new Error("Device signer is no longer trusted");
      }
      return authenticated;
    };
    // The server binds an ACTIVE, fully accepted direct Call to a derived
    // two-member MLS media Group Call; its canonical mls-context names the
    // trusted Device keys. Use the same resolver as the local room unless a
    // host injected its own media integration.
    if(typeof window.ucrCanonicalMediaAdmissionResolver!=="function"&&
       typeof window.ucrCanonicalAuthorizedMediaFactory!=="function"&&
       typeof window.ucrInstallAuthorizedMediaEndpoint!=="function"){
      window.ucrCanonicalMediaAdmissionResolver=createEndpointAdmissionResolver();
    }
  })().catch(error=>{firstPartyDeviceAuthorityPromise=null;throw error;});
  return firstPartyDeviceAuthorityPromise;
}
function requireCanonicalMediaHostReady(){
  const adapter=e2eeAdapter();
  if(adapter){requireCompatibleE2eeAdapter(adapter);return;}
  if(typeof window.ucrInstallAuthorizedMediaEndpoint==="function"||
     typeof window.ucrCanonicalAuthorizedMediaFactory==="function"||
     typeof window.ucrCanonicalMediaAdmissionResolver==="function")return;
  throw new Error("Canonical Device signing/trust integration is unavailable; secure audio/video cannot start");
}
function ucrMarkConferenceMediaActive(active){
  try{
    if(active)sessionStorage.setItem("ucrConferenceMediaActive","1");
    else sessionStorage.removeItem("ucrConferenceMediaActive");
  }catch(_){}
}
function detachE2eeChannel(){
  stopInitialVideoRecovery();
  ++e2eeActivationGeneration;
  if(e2eeChannel){
    e2eeChannel.onopen=null;e2eeChannel.onmessage=null;e2eeChannel.onclose=null;e2eeChannel.onerror=null;
    try{e2eeChannel.close();}catch(_){}
  }
  if(e2eeChannelV2){
    e2eeChannelV2.onopen=null;e2eeChannelV2.onmessage=null;
    e2eeChannelV2.onclose=null;e2eeChannelV2.onerror=null;
    try{e2eeChannelV2.close();}catch(_){}
  }
  if(e2eeAudioHelloTimer!==null){clearInterval(e2eeAudioHelloTimer);e2eeAudioHelloTimer=null;}
  if(e2eeAudioChannel){
    e2eeAudioChannel.onopen=null;e2eeAudioChannel.onmessage=null;
    e2eeAudioChannel.onclose=null;e2eeAudioChannel.onerror=null;
    try{e2eeAudioChannel.close();}catch(_){}
  }
  e2eeAudioChannel=null;e2eeAudioSelected=false;
  e2eeChannelV2=null;e2eeV2Pending.clear();e2eeV2ForgetThrough=null;e2eeV2Completed.clear();e2eeV2Selected=false;
  e2eeChannel=null;e2eePending=null;
  e2eeAdapterReady=false;
}
function closeE2eeTransport(){
  if(typeof ucrBindNativeEndpoint==="function")ucrNativeEndpointSession=null;
  stopAdaptiveMediaMonitoring();
  resetReceiveRoster();
  appliedAdaptiveQuality=null;e2eeAdapterReady=false;
  ucrMarkConferenceMediaActive(false);
  if(ui.remoteCanvas){
    const context=ui.remoteCanvas.getContext("2d");
    if(context)context.clearRect(0,0,ui.remoteCanvas.width,ui.remoteCanvas.height);
    ui.remoteCanvas.classList.add("hidden");
    ui.remoteVideo.classList.remove("hidden");
  }
  detachE2eeChannel();
  // A retired adapter must never change the UI of a newly joined session.
  const teardownLifecycle=sessionLifecycleGeneration;
  const teardownActivation=e2eeActivationGeneration;
  const teardownStillCurrent=()=>sessionActive&&
    teardownLifecycle===sessionLifecycleGeneration&&
    teardownActivation===e2eeActivationGeneration;
  ui.screenToggle.disabled=true;
  if(screenStream){
    const current=screenStream;screenStream=null;setScreenUi(false);
    current.getTracks().forEach(track=>track.stop());
  }
  const adapter=e2eeAdapter();
  e2eeAdapterStarted=false;
  if(adapter&&typeof adapter.stop==="function"){
    try{
      // stop() retires crypto immediately, but media cleanup can reject later.
      // Observe the Promise so failed device teardown never becomes an unhandled error.
      Promise.resolve(adapter.stop()).catch(()=>{
        if(teardownStillCurrent())ui.status.textContent="Encrypted media cleanup failed; rejoin required.";
      });
    }catch(_){
      if(teardownStillCurrent())ui.status.textContent="Encrypted media cleanup failed; rejoin required.";
    }
  }
  // The canonical bridge revokes permanently on stop. Never reuse a retired
  // adapter on reconnection: reconstruct it from fresh authoritative admission.
  if(adapter&&adapter===e2eeManagedAdapter){
    if(window.ucrE2eeEndpoint===adapter)delete window.ucrE2eeEndpoint;
    e2eeManagedAdapter=null;
  }
}
function readAscii(bytes,start,length){
  let value="";for(let i=0;i<length;i++)value+=String.fromCharCode(bytes[start+i]);return value;
}
function receiveE2eeChunk(data){
  const bytes=data instanceof Uint8Array?data:new Uint8Array(data);
  if(bytes.length<E2EE_CHUNK_HEADER_BYTES||bytes.length>E2EE_DATA_MESSAGE_BYTES)throw new Error("Invalid encrypted media chunk size");
  if(readAscii(bytes,0,8)!==E2EE_CHUNK_MAGIC)throw new Error("Invalid encrypted media chunk");
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  const messageId=view.getBigUint64(8,false);
  const chunkIndex=view.getUint16(16,false),chunkCount=view.getUint16(18,false),totalLength=view.getUint32(20,false);
  if(chunkCount===0||chunkIndex>=chunkCount||totalLength===0||totalLength>E2EE_MAX_WIRE_BYTES)throw new Error("Invalid encrypted media chunk header");
  const payload=bytes.slice(E2EE_CHUNK_HEADER_BYTES);
  if(chunkIndex===0){
    if(e2eePending)throw new Error("Overlapping encrypted media messages");
    e2eePending={messageId,chunkCount,totalLength,next:0,parts:[],received:0};
  }
  const pending=e2eePending;
  if(!pending||pending.messageId!==messageId||pending.chunkCount!==chunkCount||pending.totalLength!==totalLength||pending.next!==chunkIndex)throw new Error("Out-of-order encrypted media chunk");
  pending.parts.push(payload);pending.received+=payload.length;pending.next++;
  if(pending.received>pending.totalLength){e2eePending=null;throw new Error("Oversized encrypted media message");}
  if(pending.next!==pending.chunkCount)return null;
  e2eePending=null;
  if(pending.received!==pending.totalLength)throw new Error("Incomplete encrypted media message");
  const wire=new Uint8Array(pending.totalLength);let offset=0;
  for(const part of pending.parts){wire.set(part,offset);offset+=part.length;}
  return wire;
}

/** v2 is offered by the canonical Rust peer only when the operator enables
 * UCR_WEBRTC_E2EE_UNORDERED. The default reliable v1 channel remains the
 * sole authorization/adapter owner and backward-compatible fallback.
 * v2 transports the SAME signed/MLS-sealed frames, never plaintext.
 */
function e2eeV2Oldest(values){
  let oldest=null;
  for(const value of values){
    if(oldest===null||value<oldest)oldest=value;
  }
  return oldest;
}
function e2eeV2RememberCompleted(sequence){
  e2eeV2Completed.add(sequence);
  while(e2eeV2Completed.size>E2EE_V2_COMPLETED_MEMORY){
    e2eeV2Completed.delete(e2eeV2Oldest(e2eeV2Completed));
  }
}
function e2eeV2Abandon(sequence){
  if(e2eeV2ForgetThrough===null||sequence>e2eeV2ForgetThrough)e2eeV2ForgetThrough=sequence;
  for(const value of [...e2eeV2Completed]){
    if(value<=sequence)e2eeV2Completed.delete(value);
  }
}
function isE2eeKeyframeRequest(data){
  const bytes=data instanceof Uint8Array?data:new Uint8Array(data instanceof ArrayBuffer?data:[]);
  return bytes.length===8&&readAscii(bytes,0,8)==="UCRKFRQ1";
}
function noteE2eeKeyframeRequest(){
  e2eeV2LossCounters.keyframeRequestsReceived++;
  const now=Date.now();
  // A loss burst must not force a keyframe on every unordered packet.
  if(now-(noteE2eeKeyframeRequest.at||0)<200)return;
  noteE2eeKeyframeRequest.at=now;
  const adapter=e2eeAdapter();
  if(ucrNativeRtpMode&&peer&&sessionActive&&mediaActive){
    for(const sender of peer.getSenders()){
      if(sender.track?.kind==="video"&&sender.track.enabled&&typeof sender.transform?.generateKeyFrame==="function"){
        try{Promise.resolve(sender.transform.generateKeyFrame()).catch(()=>{});}catch(_){}
      }
    }
  }else if(adapter&&typeof adapter.requestPublishedVideoKeyframes==="function")
    adapter.requestPublishedVideoKeyframes();
}
// Receiver-driven keyframe request (E2EE analogue of RTCP PLI). After an
// authenticated video sequence gap, ask the SFU to hint the publisher instead
// of freezing until its periodic keyframe. 8 public bytes, no keys or ids;
// at most one per 250 ms, matching the server's per-publisher throttle.
const E2EE_KEYFRAME_REQUEST_BYTES=new TextEncoder().encode("UCRKFRQ1");
const E2EE_OWN_CAMERA_KEYFRAME_BYTES=new TextEncoder().encode("UCRKFOWN");
function ucrRequestOwnCameraKeyframe(pc,sender){
  const channel=pc?.__ucrUnorderedChannel,track=sender?.track;
  if(!ucrNativeRtpMode||peer!==pc||!sessionActive||!mediaActive||!e2eeAdapterReady||
     pc.connectionState!=="connected"||channel!==e2eeChannelV2||channel?.readyState!=="open"||
     !track||track.kind!=="video"||!track.enabled||track.readyState!=="live"||sender.__ucrScreen||
     !pc.getSenders().includes(sender)||!sender.getParameters()?.encodings?.some(e=>e.active!==false))return false;
  try{channel.send(E2EE_OWN_CAMERA_KEYFRAME_BYTES);return true;}
  catch(_){return false;}
}

window.ucrRequestRemoteVideoKeyframe=(reason,pictureProof)=>{
  const channel=e2eeChannelV2;
  if(!channel||channel.readyState!=="open")return false;
  const now=Date.now();
  const native=typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode;
  // Independent authenticated decode-stall evidence may need a new picture
  // before the general 5 s reconnect hint cools down. The receiver owner
  // admits it once per rendered-picture episode; SFU still enforces 250 ms.
  const owner=typeof peer==="undefined"?null:peer;
  const firstPicture=reason==="standby-first-picture";
  if(firstPicture&&(!native||!pictureProof||owner?.__ucrStandbyFirstPicture!==pictureProof||!pictureProof.active()))return false;
  const interval=native?(firstPicture?pictureProof.intervalMs:reason==="authenticated-decoder-stall"?1000:5000):250;
  if(window.ucrRequestRemoteVideoKeyframe.peer===owner&&
     now-(window.ucrRequestRemoteVideoKeyframe.at||0)<interval)return false;
  window.ucrRequestRemoteVideoKeyframe.peer=owner;
  window.ucrRequestRemoteVideoKeyframe.at=now;
  try{channel.send(E2EE_KEYFRAME_REQUEST_BYTES);e2eeV2LossCounters.keyframeRequestsSent++;return true;}
  catch(_){return false;/* a hint; recovery falls back to the periodic keyframe */}
};
function receiveE2eeChunkV2(data){
  const bytes=data instanceof Uint8Array?data:new Uint8Array(data);
  if(bytes.length<=E2EE_V2_HEADER_BYTES||bytes.length>E2EE_DATA_MESSAGE_BYTES)
    throw new Error("Invalid unordered E2EE chunk size");
  if(readAscii(bytes,0,8)!==E2EE_V2_CHUNK_MAGIC)
    throw new Error("Invalid unordered E2EE protocol");
  const view=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
  const sequence=view.getBigUint64(8,false);
  const index=view.getUint16(16,false),count=view.getUint16(18,false);
  const total=view.getUint32(20,false),flags=view.getUint8(24);
  if(total===0||total>E2EE_MAX_WIRE_BYTES||count===0||
     count!==Math.ceil(total/E2EE_V2_PAYLOAD_BYTES)||index>=count||
     (flags&~1)!==0)throw new Error("Invalid unordered E2EE header");
  const expected=index===count-1?total-index*E2EE_V2_PAYLOAD_BYTES:
    E2EE_V2_PAYLOAD_BYTES;
  if(bytes.length-E2EE_V2_HEADER_BYTES!==expected)
    throw new Error("Invalid unordered E2EE fragment length");
  // Audio and video share this sequence. A finished Opus frame must not
  // discard an in-flight keyframe: that stall lasted until the next periodic
  // keyframe and showed up as multi-second video delay.
  if((e2eeV2ForgetThrough!==null&&sequence<=e2eeV2ForgetThrough)||e2eeV2Completed.has(sequence)){
    e2eeV2LossCounters.staleFragments++;
    return null;
  }
  let pending=e2eeV2Pending.get(sequence);
  if(!pending&&count===1){
    // One SCTP message already contains the WHOLE encrypted envelope.
    // Do not evict an unfinished video keyframe to make room for a single
    // Opus frame. It follows the same adapter.onEnvelope -> MLS/replay path.
    const wire=bytes.slice(E2EE_V2_HEADER_BYTES);
    e2eeV2RememberCompleted(sequence);
    return wire;
  }
  if(!pending){
    if(e2eeV2Pending.size>=E2EE_V2_PENDING_LIMIT){
      const oldest=e2eeV2Oldest(e2eeV2Pending.keys());
      if(oldest===null||sequence<oldest){
        if(oldest!==null)e2eeV2Abandon(sequence);
        return null;
      }
      // An incomplete authenticated reference frame is more valuable to the
      // decoder than an arriving dependent delta. At bounded capacity, drop
      // the new multi-fragment delta instead of evicting the oldest keyframe.
      // Completed single-chunk Opus already bypasses this buffer entirely.
      // No new replay, MLS or media publication path is introduced.
      if((e2eeV2Pending.get(oldest)?.flags&1)!==0&&(flags&1)===0){
        e2eeV2LossCounters.pressureRejectedDeltas++;
        return null;
      }
      if((e2eeV2Pending.get(oldest)?.flags&1)!==0)e2eeV2LossCounters.keyframeEvictions++;
      e2eeV2LossCounters.pendingEvictions++;
      e2eeV2Pending.delete(oldest);
      e2eeV2Abandon(oldest);
      if(e2eeV2ForgetThrough!==null&&sequence<=e2eeV2ForgetThrough)return null;
    }
    pending={total,count,flags,parts:new Array(count).fill(null),received:0};
    e2eeV2Pending.set(sequence,pending);
    e2eeV2LossCounters.pendingPeak=Math.max(e2eeV2LossCounters.pendingPeak,e2eeV2Pending.size);
  }
  if(pending.total!==total||pending.count!==count||pending.flags!==flags)
    throw new Error("Inconsistent unordered E2EE envelope");
  if(pending.parts[index]!==null){e2eeV2LossCounters.duplicateFragments++;return null;}
  pending.parts[index]=bytes.slice(E2EE_V2_HEADER_BYTES);
  pending.received++;
  if(pending.received!==count)return null;
  const wire=new Uint8Array(total);let offset=0;
  for(const part of pending.parts){wire.set(part,offset);offset+=part.length;}
  e2eeV2Pending.delete(sequence);
  e2eeV2RememberCompleted(sequence);
  return wire;
}
function attachUnorderedE2eeDataChannel(channel){
  if(e2eeChannelV2||channel.label!==E2EE_UNORDERED_CHANNEL_LABEL){
    channel.close();return;
  }
  e2eeChannelV2=channel;
  if(peer)peer.__ucrUnorderedChannel=channel;
  channel.binaryType="arraybuffer";
  channel.onopen=()=>{
    if(e2eeChannelV2!==channel)return;
    ucrRecordDiagnostic("Optional lossy E2EE DataChannel v2 ready","webrtc");
  };
  channel.onmessage=event=>{
    if(e2eeChannelV2!==channel)return;
    try{
      // The receipt parser is the single wire discriminator. Duplicating
      // its length list here silently discarded V4 after opt-in, leaving
      // a live call without any current SFU audio evidence.
      if(ucrReceiveRtpReceipt(channel,event.data))return;
      if(isE2eeKeyframeRequest(event.data)){noteE2eeKeyframeRequest();return;}
      if(typeof window!=="undefined"&&window.__ucrMediaStageMetrics)window.__ucrMediaStageMetrics.videoDcMessages=(window.__ucrMediaStageMetrics.videoDcMessages||0)+1;
      const wire=receiveE2eeChunkV2(event.data);if(!wire)return;
      if(!e2eeAdapterReady||!e2eeChannel||e2eeChannel.readyState!=="open")return;
      const adapter=requireCompatibleE2eeAdapter(e2eeAdapter());
      if(!adapter||typeof adapter.onEnvelope!=="function")return;
      packetCount++;ui.packets.textContent=String(packetCount);
      Promise.resolve(adapter.onEnvelope(wire)).catch(error=>{
        if(ucrDiagnosticReason(error?.message)==="MEDIA_REPLAY_REJECTED")return;
        ucrRecordDiagnostic("Lossy encrypted frame rejected: "+
          ucrDiagnosticReason(error?.message),"media");
      });
    }catch(error){
      // Loss and out-of-order fragments are normal for maxRetransmits=0.
      // Discard this bounded message; do not retire Device signer/MLS keys.
      ucrRecordDiagnostic("Discarded invalid lossy encrypted frame","media");
    }
  };
  const closed=()=>{
    if(e2eeChannelV2!==channel)return;
    e2eeChannelV2=null;e2eeV2Pending.clear();e2eeV2ForgetThrough=null;e2eeV2Completed.clear();
    channel.onopen=null;channel.onmessage=null;channel.onerror=null;channel.onclose=null;
    if(e2eeV2Selected&&sessionActive&&mediaActive&&!ucrNativeRtpMode){
      // The server may have observed v2 capability and be sending only v2.
      // Rebuild its offer; silently reverting a one-sided peer to v1 would
      // stop reception while falsely displaying an E2EE-active call.
      webrtcNeedsPeerRebuild=true;scheduleWebRtcRetry();
    }
    e2eeV2Selected=false;
  };
  channel.onclose=closed;
  channel.onerror=()=>{if(channel.readyState==="closed")closed();};
}

// Aggregate encrypted transport pressure only: no ciphertext, keys or peers.
window.ucrEncryptedTransportBufferedAmount=(kind="video")=>{
  if(!e2eeChannel||e2eeChannel.readyState!=="open")return Number.POSITIVE_INFINITY;
  if(kind==="audio"&&e2eeAudioSelected)
    return e2eeAudioChannel?.readyState==="open"?e2eeAudioChannel.bufferedAmount:Number.POSITIVE_INFINITY;
  return e2eeChannelV2?.readyState==="open"
    ?e2eeChannelV2.bufferedAmount:e2eeChannel.bufferedAmount;
};
// C5: aggregate path stats for the opt-in loss/RTT controller input
// (window.ucrLossRttBwe===true; default off). Polls getStats() at most 1/s and
// returns the last measured sample synchronously: rttMs from the nominated
// candidate pair; lossFraction from remote-inbound-rtp when RTP exists, else 0
// (DataChannel-only paths expose no loss, so the input is RTT-only there).
let ucrPathStatsSample=null;
function ucrInstallPathStats(pc){
  ucrPathStatsSample=null;
  fieldDiagnostics.resetInterval();
  const controller=pc.__ucrSession=new WebRtcSessionController({
    pc, diagnostics:fieldDiagnostics,
    onStateChange:({snapshot,report})=>{
      if(window.ucrLossRttBwe!==true||peer!==pc)return;
      let loss=0;
      report.forEach(stat=>{
        if(stat.type==="remote-inbound-rtp"&&Number.isFinite(stat.fractionLost))loss=Math.max(loss,stat.fractionLost);
      });
      const rttMs=snapshot.rttMs;
      ucrPathStatsSample=rttMs>0?{lossFraction:loss,rttMs}:null;
    }
  });
  // Native RTP already has a single-flight 1 Hz getStats sampler.
  if(!ucrNativeRtpMode)controller.startTelemetryLoop();
}
window.ucrEncryptedTransportPathStats=()=>ucrPathStatsSample;
const ucrAdmittedBytesByChannel=new WeakMap();
window.ucrEncryptedTransportAdmittedBytes=()=>ucrAdmittedBytesByChannel.get(ucrActiveE2eeMediaChannel())||0;
function ucrTransportError(code,message){const error=new Error(message);error.code=code;return error;}
function ucrActiveE2eeMediaChannel(){
  if(typeof e2eeChannel==="undefined"||e2eeChannel?.readyState!=="open")return null;
  return typeof e2eeChannelV2!=="undefined"&&e2eeChannelV2?.readyState==="open"?e2eeChannelV2:e2eeChannel;
}
function sendE2eeEnvelope(wire,mediaKind,keyframe=false){
  const channel=ucrActiveE2eeMediaChannel();
  if(!channel)throw ucrTransportError("UCR_TRANSPORT_CHANNEL_CLOSED","Encrypted media channel is not open");
  const bytes=wire instanceof Uint8Array?wire:new Uint8Array(wire);
  if(bytes.length===0||bytes.length>E2EE_MAX_WIRE_BYTES)throw ucrTransportError("UCR_TRANSPORT_INVALID_ENVELOPE","Encrypted media envelope exceeds transport bounds");
  // Once negotiated, never silently send audio on the old video stream.
  if(mediaKind==="audio"&&typeof e2eeAudioSelected!=="undefined"&&e2eeAudioSelected){
    const audio=e2eeAudioChannel;
    if(!audio||audio.readyState!=="open")
      throw ucrTransportError("UCR_TRANSPORT_CHANNEL_CLOSED","Audio stream closed");
    if(bytes.length>16000||audio.bufferedAmount+bytes.length>16000)
      throw ucrTransportError("UCR_TRANSPORT_QUEUE_CONGESTED","Audio stream congested");
    try{audio.send(bytes);}catch(error){
      if(window.__ucrAudioCounters)window.__ucrAudioCounters.sendRejected++;
      throw error;
    }
    if(window.__ucrAudioCounters){
      window.__ucrAudioCounters.sendAccepted++;
      window.__ucrAudioCounters.sendBufferedPeak=Math.max(window.__ucrAudioCounters.sendBufferedPeak,audio.bufferedAmount||0);
    }
    ucrAdmittedBytesByChannel.set(audio,(ucrAdmittedBytesByChannel.get(audio)||0)+bytes.byteLength);
    if(typeof packetCount==="number"){packetCount++;if(typeof ui!=="undefined"&&ui.packets)ui.packets.textContent=String(packetCount);}
    if(window.__ucrAudioCounters)window.__ucrAudioCounters.transportQueued++;
    return;
  }
  const v2=typeof e2eeChannelV2!=="undefined"&&channel===e2eeChannelV2;
  const header=v2?E2EE_V2_HEADER_BYTES:E2EE_CHUNK_HEADER_BYTES;
  const payloadSize=v2?E2EE_V2_PAYLOAD_BYTES:E2EE_CHUNK_PAYLOAD_BYTES;
  // The shared data channel reserves 128 KiB beyond the video ceiling for
  // small encrypted Opus frames, even during keyframe bursts.
  // This is a congestion preference, NEVER an authorization bypass.
  // Bound queueing delay on the shared reliable ordered channel: large video
  // backlogs block subsequent Opus even when the audio packets are small.
  const ceiling=mediaKind==="video"?256*1024:384*1024;
  if(channel.bufferedAmount+bytes.length+Math.ceil(bytes.length/payloadSize)*header>ceiling){
    throw ucrTransportError("UCR_TRANSPORT_QUEUE_CONGESTED","Encrypted media transport congested; frame not queued");
  }
  const count=Math.ceil(bytes.length/payloadSize);
  if(count>65535)throw ucrTransportError("UCR_TRANSPORT_INVALID_ENVELOPE","Encrypted media envelope requires too many chunks");
  const messageId=BigInt(e2eeMessageId++);
  if(v2){e2eeV2Selected=true;e2eeLastActiveMode="unordered-v2";} // Server may see even the first valid fragment.
  else if(typeof e2eeV2Selected==="undefined"||!e2eeV2Selected)e2eeLastActiveMode="ordered-v1";
  for(let index=0;index<count;index++){
    const start=index*payloadSize,end=Math.min(bytes.length,start+payloadSize);
    const chunk=new Uint8Array(header+(end-start));
    chunk.set(new TextEncoder().encode(v2?E2EE_V2_CHUNK_MAGIC:E2EE_CHUNK_MAGIC),0);
    const view=new DataView(chunk.buffer);
    view.setBigUint64(8,messageId,false);view.setUint16(16,index,false);view.setUint16(18,count,false);view.setUint32(20,bytes.length,false);
    if(v2)view.setUint8(24,mediaKind==="video"&&keyframe===true?1:0);
    chunk.set(bytes.subarray(start,end),header);
    try{
      channel.send(chunk);
      if(mediaKind==="audio"&&typeof window!=="undefined"&&window.__ucrAudioCounters){
        window.__ucrAudioCounters.sendAccepted=(window.__ucrAudioCounters.sendAccepted||0)+1;
        const buffered=channel.bufferedAmount||0;
        window.__ucrAudioCounters.sendBufferedPeak=Math.max(window.__ucrAudioCounters.sendBufferedPeak||0,buffered);
      }
    }catch(_err){
      if(mediaKind==="audio"&&typeof window!=="undefined"&&window.__ucrAudioCounters)
        window.__ucrAudioCounters.sendRejected=(window.__ucrAudioCounters.sendRejected||0)+1;
      throw _err;
    }
    ucrAdmittedBytesByChannel.set(channel,(ucrAdmittedBytesByChannel.get(channel)||0)+chunk.byteLength);
  }
  if(typeof packetCount==="number"){
    packetCount++;
    if(typeof ui!=="undefined"&&ui.packets)ui.packets.textContent=String(packetCount);
  }
  if(mediaKind==="audio"&&typeof window!=="undefined"&&window.__ucrAudioCounters)window.__ucrAudioCounters.transportQueued++;
}
function endpointMediaSources(){
  // PROTOTYPE native E2EE RTP: camera/microphone ride the RTP senders through
  // encoded transforms; the WebCodecs DataChannel producer gets no tracks.
  if(ucrNativeRtpMode)return {stream:new MediaStream(),cameraStream:new MediaStream(),screenStream:null};
  return {stream:localStream,cameraStream:localStream,screenStream};
}
// PROTOTYPE (server UCR_MEDIA_TRANSPORT=rtp, default off). The server offer
// marks forwarding tracks with msid "ucr-e2ee"; without it nothing changes.
let ucrNativeRtpMode=false,ucrNativeRtpAudio=null,ucrNativeRtpFrameLoop=0;
function ucrOfferUsesNativeRtp(sdp){return typeof sdp==="string"&&/^a=msid:ucr-e2ee /m.test(sdp);}
// The native RTP endpoint is the SAME authenticated MLS/E2EE adapter that was
// activated for this joined session. An owned peer rebuild (keepAdapter)
// replaces only ICE/DTLS; it must not drop every sealed/opened frame until the
// control DataChannel reopens (field dump 2026-12-09: 12.6 s, 2005 frames).
// Fenced by session, media authority and a completed activation; a full
// transport close or a new Join clears it. The SFU still authorizes the RTP
// route per session and every frame is still sealed/opened in WASM.
let ucrNativeEndpointSession=null;
function ucrBindNativeEndpoint(){ucrNativeEndpointSession=claims;}
// Local camera intent for the native RTP sender: a user-disabled (or ended)
// camera track stops the video encoding rather than sending black frames.
function ucrNativeCameraIntent(){
  const track=typeof localStream!=="undefined"&&localStream&&typeof localStream.getVideoTracks==="function"
    ?localStream.getVideoTracks()[0]:null;
  return !!track&&track.enabled&&track.readyState==="live"&&
    (typeof policyAllows!=="function"||policyAllows("camera"));
}
function ucrNativeRtpEndpoint(){
  if(!ucrNativeRtpMode||!sessionActive||!mediaActive||!ucrNativeEndpointSession||
     ucrNativeEndpointSession!==claims)return null;
  const adapter=e2eeAdapterReady||e2eeAdapterStarted?e2eeAdapter():null;
  return adapter&&typeof adapter.sealForNativeRtp==="function"&&typeof adapter.openFromNativeRtp==="function"?adapter:null;
}
// Content-free RTP health watchdog (native E2EE RTP only): once per second
// compares getStats deltas and the local event-loop clock so a dump tells
// "encoder/transform stopped" apart from "network/ICE/TURN lost" and from
// "this device/tab was suspended" (event loop did not run). No payloads,
// addresses or identifiers are recorded; only states, counts and durations.
// Voice packetization (audio-quality). Every sealed Opus frame carries a
// fixed E2EE cost (Ed25519 signature 64 B, XChaCha nonce 24 B, AEAD tag 16 B,
// compact header; canonical envelope periodically) plus IP/UDP/RTP/SRTP
// headers, ~200 B measured per packet. At 20 ms that is ~80 kbit/s on top of
// the codec, so a 24 kbit/s voice tier costs ~105 kbit/s on the wire and
// saturates a 56-100 kbit/s mobile uplink (queueing, lost consent checks,
// "pair in-progress" receive stalls, concealment: the quacking voice).
// The sender therefore chooses the SHORTEST Opus packet duration whose wire
// rate fits the voice budget. The packet duration is a receive preference of
// the SFU offer (a=ptime); only our own sender reads it, so the current
// remote offer is re-applied locally with a different a=ptime and answered
// again: no server round-trip, ICE/DTLS/E2EE transforms are untouched and
// the crypto format is unchanged. The SDP owner stays the SFU offer.
const UCR_VOICE_PTIMES=[20,40,60];

function ucrVoiceAudioSection(sdp){
  const text=String(sdp||""),start=text.search(/(^|\r\n)m=audio /);
  if(start<0)return null;
  const from=start===0?0:start+2,next=text.indexOf("\r\nm=",from+1);
  return {from,to:next<0?text.length:next+2};
}
function ucrVoicePtimeOf(sdp){
  const section=ucrVoiceAudioSection(sdp);
  if(!section)return 20;
  const match=/(^|\r\n)a=ptime:(\d+)/.exec(String(sdp).slice(section.from,section.to));
  return match?Number(match[2]):20;
}
function ucrOpusProtection(sdp,continuousVoice=false){
  if(!sdp)return sdp;
  const section=ucrVoiceAudioSection(sdp);
  if(!section)return sdp;
  const lines=sdp.slice(section.from,section.to).split("\r\n");
  for(let i=0;i<lines.length;i++){
    const opus=/^a=rtpmap:(\d+) opus\/48000\/2$/i.exec(lines[i]);
    if(!opus)continue;
    const prefix="a=fmtp:"+opus[1]+" ";
    const index=lines.findIndex(line=>line.startsWith(prefix));
    const params=index<0?[]:lines[index].slice(prefix.length).split(";")
      .map(value=>value.trim()).filter(value=>value&&!/^(useinbandfec|usedtx)\s*=/i.test(value));
    // The native direct-call recovery and base-camera arbiter require actual
    // intervals of RTP delivery. DTX makes a silent but healthy microphone
    // emit only a few packets per second, starving this evidence and locking
    // video. Retain the fully budgeted voice cadence on this transport; other
    // call types keep the existing DTX policy. FEC is always unchanged.
    params.push("useinbandfec=1",continuousVoice?"usedtx=0":"usedtx=1");
    if(index<0)lines.splice(i+1,0,prefix+params.join(";"));
    else lines[index]=prefix+params.join(";");
  }
  return sdp.slice(0,section.from)+lines.join("\r\n")+sdp.slice(section.to);
}
function ucrVoicePtimeSdp(sdp,ptime){
  const text=String(sdp||""),section=ucrVoiceAudioSection(text);
  if(!section||!UCR_VOICE_PTIMES.includes(ptime))return text;
  let body=text.slice(section.from,section.to).replace(/a=ptime:\d+\r\n/g,"");
  const rtpmap=/a=rtpmap:(\d+) opus\/48000\/2\r\n/i.exec(body);
  if(rtpmap){
    // RFC 7587 §6.1: without minptime=<ptime>, Chrome's AudioNetworkAdaptor
    // overrides a=ptime:60 back to 20 ms whenever an unimpaired sender sees
    // relayed downlink loss on a high-BWE uplink, tripling wire overhead.
    const pt=rtpmap[1],targetMin=ptime===20?10:ptime;
    body=body.replace(new RegExp("(a=fmtp:"+pt+" [^\\r\\n]*?minptime=)\\d+"),"$1"+targetMin);
    if(ptime!==20){
      const at=rtpmap.index+rtpmap[0].length;
      body=body.slice(0,at)+"a=ptime:"+ptime+"\r\n"+body.slice(at);
    }
  }else if(ptime!==20)return text;
  return text.slice(0,section.from)+body+text.slice(section.to);
}
function ucrVoiceWireBps(opusBps,overheadBytes,ptime,transportHeaderBytes){
  return mediaArbiter.computeVoiceWireBps(opusBps,overheadBytes,ptime,transportHeaderBytes);
}
// Last chosen duration of THIS joined session: a rebuilt peer starts with it.
let ucrVoicePtimeCarry=null;
function ucrVoiceCarriedPtime(){
  return ucrVoicePtimeCarry&&typeof claims!=="undefined"&&ucrVoicePtimeCarry.session===claims?ucrVoicePtimeCarry.ptime:20;
}
// Native RTP path quality (r5, field dumps 2026-12-09, PC + Android).
// Quality tiers. The video cap of a tier must fit what the estimate leaves
// AFTER the measured E2EE voice wire rate: field dump r5 tier 1 = 100k video
// + ~82k voice on a 164k estimate flapped 0<->1 four times per minute.
const UCR_AUDIO_TIER_BPS=[24000,40000,48000,56000,64000];
const UCR_VIDEO_TIER_FLOOR_BPS=[0,100000,300000,700000,1500000];
// A small video cap fits residual bandwidth without forcing a full 100k tier.
function ucrNativeVideoBudget(bwe,audioBps,overhead,ptime,measured=0,transportHeaderBytes){
  if(!Number.isFinite(bwe)||bwe<0)return 0;
  const over=Number.isFinite(overhead)?overhead:160;
  const p=UCR_VOICE_PTIMES.includes(ptime)?ptime:20;
  const voice=Math.max(ucrVoiceWireBps(audioBps,over,p,transportHeaderBytes),Number.isFinite(measured)?measured:0);
  return Math.max(0,Math.floor((0.85*bwe-voice)/1000)*1000);
}
function ucrNativeTierFor(bwe,overheadBytes,ptime,measured=0,transportHeaderBytes){
  if(!Number.isFinite(bwe)||bwe<0)return null;
  const over=Number.isFinite(overheadBytes)?overheadBytes:160,p=UCR_VOICE_PTIMES.includes(ptime)?ptime:20;
  for(let tier=UCR_VIDEO_TIER_FLOOR_BPS.length-1;tier>0;tier--)
    if(ucrNativeVideoBudget(bwe,UCR_AUDIO_TIER_BPS[tier],over,p,measured,transportHeaderBytes)>=UCR_VIDEO_TIER_FLOOR_BPS[tier])return tier;
  return 0;
}
// A receive gap is "slow" relative to the sender's packet duration (40/60 ms
// packets arrive 40/60 ms apart by design).
function ucrSlowRecvGapMs(remotePtime){
  return Math.max(120,2*(UCR_VOICE_PTIMES.includes(remotePtime)?remotePtime:20)+60);
}
// Degraded-path evidence over the last 10 one-second ticks of the health
// owner. Field dump r5: the phone sat ~75 s on a pair that was in-progress
// in 44 % of ticks with 12-29 % relayed uplink loss while the PC heard it
// "quacking"; only the later full stall triggered recovery, which then found
// a clean path (BWE 853k, RTT 39 ms). Receive-side concealment alone is NOT
// own-path evidence (the PC concealed because of the PHONE's uplink), so it
// counts only together with this device's own pair degrading.
function ucrPathDegradedReason(ticks){
  if(!Array.isArray(ticks)||ticks.length<10)return null;
  const last=ticks.slice(-10);
  // Ticks right after our own rate change (startup burst, tier/packet switch)
  // are not path evidence: queueing they cause delays consent checks too.
  const inProgress=last.filter(t=>t.inProgress&&t.settled!==false&&t.voiceFits!==false).length;
  const losses=last.map(t=>t.loss).filter(Number.isFinite);
  const meanLoss=losses.length>=4?losses.reduce((a,b)=>a+b,0)/losses.length:0;
  const tail=last.slice(-2);
  const concealing=tail.every(t=>t.audioIn&&Number.isFinite(t.concealedPct)&&t.concealedPct>=10);
  // With video already off and the actual encrypted 60 ms speech rate
  // well below capacity, varying the Opus cap can keep resetting the normal
  // ten-second settling period. Require independent *new* loss reports
  // plus a concurrent, sustained receive queue. Never act on jitter alone.
  const speech=last.slice(-6);
  // After a route change the sender may still be switching packet duration.
  // Three distinct adverse reports must coincide with damaged incoming speech
  // and a sustained high RTT. A muted source or stale report cannot qualify.
  if(speech.every(t=>t.speechOnlyFits)&&speech.at(-1).speechLoss>=0.10&&
     speech.filter(t=>t.speechLoss>=0.10).length>=3&&speech.filter(t=>t.receiveDamage).length>=3&&
     tail.every(t=>t.receiveDamage)&&speech.slice(-3).every(t=>t.rttMs>=120))
    return "two-way-speech-loss";
  if(speech.every(t=>t.speechOnlyFits&&(t.longPackets||t.shortProtected))&&speech.at(-1).speechLoss>=0.12&&
     speech.filter(t=>t.speechLoss>=0.12).length>=3&&
     speech.slice(-3).every(t=>t.bufferMs>=300))return "speech-loss-and-queue";
  // At 60 ms even one missing Opus packet in a second is ~6% loss.
  // Don't wait for three double losses if both directions have suffered
  // for ten seconds on a queued path running well below its send budget.
  if(last.every(t=>t.speechOnlyFits&&t.longPackets&&t.rttMs>=100&&t.bufferMs>=200)&&
     last.filter(t=>t.receiveDamage).length>=6&&tail.every(t=>t.receiveDamage)&&
     last.filter(t=>t.speechLoss>=0.02).length>=3&&last.filter(t=>t.speechLoss>=0.05).length>=2&&
     last.at(-1).speechLoss>=0.05)return "sustained-speech-damage";
  // Historical checks must not restart an already healthy new path.
  if(inProgress>=3&&!last.slice(-3).every(t=>t.verifiedFlow))return "pair-in-progress-"+inProgress+"/10";
  if(meanLoss>=0.10&&losses.at(-1)>=0.05)return "relayed-loss-"+Math.round(meanLoss*100)+"%";
  if(concealing&&(inProgress>=2||last.filter(t=>t.rttMs>=1000&&t.settled!==false&&t.voiceFits!==false).length>=2))return "concealment-own-path";
  return null;
}
// Own leg to the SFU proven alive (r6 field dump 2026-12-10: the PC rebuilt
// its healthy leg 7 times in 2 min - pair succeeded, ICE/DTLS connected,
// rtt 104 ms, bytes going out - while the PHONE was switching Wi-Fi->mobile
// behind a VPN; each rebuild only added churn). A fresh STUN consent
// response is proof the SFU answers us on the selected pair right now.
function ucrOwnLegAlive(s){
  if(!s)return false;
  return (s.ice==="connected"||s.ice==="completed")&&s.dtls==="connected"&&s.pair==="succeeded"&&
    Number.isFinite(s.consentAgeMs)&&s.consentAgeMs<=6000&&s.outDelta>0;
}
// Degraded-path recoveries of THIS joined session survive a rebuilt peer:
// at most one per backoffMs (45 s, then 3 min, then 10 min while the path
// keeps degrading; reset after 60 s healthy), so loss that a new path does
// not cure (harness: 15 % random loss, ~2 s gap per ICE restart) cannot make
// the call flap.
let ucrPathRecoveryCarry=null;
function ucrPathRecoveryState(){
  const session=typeof claims!=="undefined"?claims:null;
  if(!ucrPathRecoveryCarry||ucrPathRecoveryCarry.session!==session)
    ucrPathRecoveryCarry={session,lastAt:0,backoffMs:45000,healthySince:0,requests:0,earlyAt:0};
  return ucrPathRecoveryCarry;
}
// A browser SDP operation cannot be cancelled by racing its Promise. Keep
// its exact peer lease until it really settles, but release dependent policy
// timers on deadline. Never send a new server offer while it remains pending.
async function ucrAwaitVoiceRenegotiation(pc,deadlineMs=500){
  const operation=pc.__ucrVoiceReneg;
  if(!operation)return {settled:true,ok:true};
  let timer;
  try{
    return await Promise.race([
      operation.then(()=>({settled:true,ok:true}),error=>({settled:true,ok:false,error})),
      new Promise(resolve=>{timer=setTimeout(()=>resolve({settled:false,ok:false}),deadlineMs);}),
    ]);
  }finally{clearTimeout(timer);}
}
// Local re-answer of the CURRENT remote offer with another a=ptime. Single
// in-flight operation per peer. Failure rolls back; a deadline does not
// authorize a second SDP operation on this physical peer.
async function ucrApplyVoicePtime(pc,ptime){
  if(pc.signalingState!=="stable"||pc.remoteDescription?.type!=="offer"||!pc.localDescription||pc.__ucrVoiceReneg)return false;
  const current=pc.remoteDescription.sdp,sdp=ucrVoicePtimeSdp(current,ptime);
  if(sdp===current)return ucrVoicePtimeOf(current)===ptime;
  const run=(async()=>{
    await pc.setRemoteDescription({type:"offer",sdp});
    try{
      const answer=await pc.createAnswer();
      await pc.setLocalDescription({type:answer.type,sdp:ucrOpusProtection(answer.sdp,pc.__ucrContinuousVoice===true)});
    }catch(error){
      if(pc.signalingState==="have-remote-offer"){try{await pc.setRemoteDescription({type:"rollback"});}catch(_){}}
      throw error;
    }
  })();
  pc.__ucrVoiceReneg=run;
  const release=()=>{if(pc.__ucrVoiceReneg===run)pc.__ucrVoiceReneg=null;};
  void run.then(release,release);
  const completed=await ucrAwaitVoiceRenegotiation(pc);
  if(completed.settled&&!completed.ok)throw completed.error;
  return completed.settled&&completed.ok&&ucrVoicePtimeOf(pc.remoteDescription?.sdp)===ptime;
}
// A cumulative inbound RTP counter is meaningful only across the same
// explicitly identified stats generation. Old engines that do not identify
// either sample retain the conservative legacy aggregate (never exact proof).
function ucrComparableInboundAudio(prev,cur){
  if(!prev||cur.at<=prev.at||cur.at-prev.at>3000)return false;
  if(!prev.audioReceiver&&!cur.audioReceiver)return true;
  return !!cur.audioReceiver&&cur.audioReceiver===prev.audioReceiver&&
    Number.isFinite(cur.audioReceiveReportAt)&&Number.isFinite(prev.audioReceiveReportAt)&&
    cur.audioReceiveReportAt>prev.audioReceiveReportAt;
}
// Per-window (health tick) receive playout evidence: what NetEq actually did
// to the remote voice. Rates in percent of received samples; keeps the worst
// of the last 30 windows plus totals. Counts only, no audio content.
function ucrRecordNetEqWindow(health,prev,cur){
  if(!ucrComparableInboundAudio(prev,cur))return;
  const a=prev.neteq,b=cur.neteq,samples=b.samples-a.samples,elapsed=cur.at-prev.at;
  if(!(elapsed>0&&elapsed<=3000&&samples>0)||b.jbEmitted<a.jbEmitted||b.jbDelay<a.jbDelay||
     b.discarded<a.discarded||b.removed<a.removed||b.inserted<a.inserted||
     b.events<a.events||cur.aConcealed<prev.aConcealed||b.silentConcealed<a.silentConcealed)return;
  const pct=x=>Math.round(10000*Math.max(0,x)/samples)/100;
  const emitted=b.jbEmitted-a.jbEmitted;
  // These optional accumulators share the emitted-sample denominator. A
  // missing/reset counter is unknown and cannot invalidate real playout.
  const meanDelay=key=>emitted>0&&Number.isFinite(a[key])&&a[key]>=0&&
    Number.isFinite(b[key])&&b[key]>=a[key]?Math.round(1000*(b[key]-a[key])/emitted):null;
  // NetEq may discard redundant audio in a later window than it arrived.
  // Neither received nor received minus discarded is a recovery count.
  const fecDelta=key=>Number.isSafeInteger(a[key])&&a[key]>=0&&
    Number.isSafeInteger(b[key])&&b[key]>=a[key]?b[key]-a[key]:null;
  const concealed=cur.aConcealed-prev.aConcealed,silent=b.silentConcealed-a.silentConcealed;
  // Different reporting generations can otherwise manufacture clean speech.
  if(silent>concealed||concealed>samples)return;
  // NetEq may keep accounting for synthetic silence with no audio leaving
  // the jitter buffer. Preserve speech distortion and total outage separately.
  const w={concealedPct:pct(concealed-silent),concealedTotalPct:pct(concealed),silentConcealedPct:pct(silent),
    accelPct:pct(b.removed-a.removed),decelPct:pct(b.inserted-a.inserted),events:b.events-a.events,
    jbMs:emitted>0?Math.round(1000*(b.jbDelay-a.jbDelay)/emitted):null,
    jbTargetMs:meanDelay("jbTarget"),jbMinimumMs:meanDelay("jbMinimum"),
    discarded:b.discarded-a.discarded,fec:fecDelta("fec"),fecDiscarded:fecDelta("fecDiscarded"),jitterMs:b.jitterMs};
  const q=health.neteq||(health.neteq={windows:0,stretchedWindows:0,last:null,worst:null,recent:[],totals:null});
  q.windows++;q.last=w;
  if(w.concealedPct>=2||w.accelPct+w.decelPct>=2)q.stretchedWindows++;
  q.recent.push(w.concealedPct+w.accelPct+w.decelPct);if(q.recent.length>30)q.recent.shift();
  const score=x=>x?x.concealedPct+x.accelPct+x.decelPct:-1;
  if(score(w)>score(q.worst))q.worst=w;
  q.totals={samples:b.samples,silentConcealed:b.silentConcealed,events:b.events,inserted:b.inserted,removed:b.removed,
    discarded:b.discarded,fec:b.fec,fecDiscarded:b.fecDiscarded};
}
// Subscriber RTCP and publisher RR writes have independent serial spaces.
// A new downstream observation may arrive before the next write (or while
// no publisher RR is available). Keep its own monotonic watermark; unknown
// retires evidence, and a repeated serial never refreshes its age.
function ucrObserveReceiptDirection(state,direction,now){
  if(!direction){state.directional=null;return;}
  if(direction.serial==null){state.directional={...direction,at:now};return;}
  const prior=state.directional,watermark=state.directionWatermark;
  const step=watermark==null?null:(direction.serial-watermark)>>>0;
  if(step===null||step>0&&step<0x80000000){
    state.directionWatermark=direction.serial;
    state.directional={...direction,at:now};
  }else if(step===0&&prior&&prior.serial===direction.serial&&prior.fraction===direction.fraction&&now>=prior.at){
    const ageMs=Math.max(direction.ageMs,prior.ageMs+now-prior.at);
    // The SFU can still publish a held adverse report for 5000ms.
    // Preserve its immutable identity internally for that original deadline
    // in V6. The public *current* directional proof remains limited to
    // 1500ms, and expiry/withdrawal cannot be reversed by a duplicate.
    const heldIdentity=state.version>=6&&direction.fraction>0;
    state.directional=(heldIdentity?ageMs<5000:ageMs<=1500)?{...direction,ageMs,at:now}:null;
  }else{
    state.directional=null;
    return step!==0||!!prior; // distinguish illegal rollback/mutation from expired/retired evidence
  }
  return false;
}
// V6 mixed writes share the actual publisher-report serial watermark,
// but are never exposed as ordinary independent merge provenance.
function ucrObserveMixedReport(state,mixed,now){
  const prior=state.mixed,step=state.mergeWatermark==null?null:(mixed.reportSerial-state.mergeWatermark)>>>0;
  if(step===null||step>0&&step<0x80000000){
    state.mergeWatermark=mixed.reportSerial;state.merge=state.eventProof=null;
    state.mixed={...mixed,at:now};
  }else if(step===0&&prior&&prior.raw===mixed.raw&&prior.merged===mixed.merged&&
     prior.heldSerial===mixed.heldSerial&&prior.expected===mixed.expected&&prior.received===mixed.received&&now>=prior.at){
    const ageMs=Math.max(mixed.ageMs,prior.ageMs+now-prior.at);
    state.mixed=ageMs<=1500?{...mixed,ageMs,at:now}:null;
  }else state.mixed=null;
}
// Same independent subscriber serial must own both counts and its
// direction. Expiry or withdrawal cannot be resurrected by a replay.
function ucrObserveAudioInterval(state,interval,now){
  const direction=state.directional,prior=state.audioInterval;
  if(!interval||!direction||interval.serial!==direction.serial){state.audioInterval=null;return;}
  const step=state.audioIntervalWatermark==null?null:(interval.serial-state.audioIntervalWatermark)>>>0;
  if(step===null||step>0&&step<0x80000000){
    state.audioIntervalWatermark=interval.serial;state.audioInterval={...interval,ageMs:direction.ageMs,at:now};
  }else if(step===0&&prior&&prior.expected===interval.expected&&prior.lost===interval.lost&&now>=prior.at){
    const ageMs=Math.max(direction.ageMs,prior.ageMs+now-prior.at);
    state.audioInterval=ageMs<=1500?{...interval,ageMs,at:now}:null;
  }else state.audioInterval=null;
}
// Event-only V9 congestion has no numeric observation serial of its own.
// Bind it to the last accepted numeric path sample and only tighten. It may
// trigger immediate protection, never create/renew positive BWE evidence.
function ucrObserveDownlinkCongestionHint(state,row,now){
  const at=state.raw?.at;
  if(!row||!Number.isFinite(at)||now<at||now-at>450||state.serial==null)return;
  const numeric=state.downlinkCongestion;
  const previous=state.downlinkCongestionHint;
  const prior=previous?.serial===state.serial?previous:null;
  const capBps=Math.min(row.capBps,numeric?.capBps??Infinity,prior?.capBps??Infinity);
  const queueDelayMs=Math.max(row.queueDelayMs,numeric?.queueDelayMs??0,prior?.queueDelayMs??0);
  const lossFraction=Math.max(row.lossFraction,numeric?.lossFraction??0,prior?.lossFraction??0);
  if(prior&&prior.capBps===capBps&&prior.queueDelayMs===queueDelayMs&&prior.lossFraction===lossFraction)return;
  state.downlinkCongestionHint={serial:state.serial,capBps,queueDelayMs,lossFraction};
  // Without a numeric remote ceiling, the hint must not become one: the
  // main arbiter otherwise interprets remote-only capacity as admission.
  if(numeric)state.downlinkCongestion={capBps,queueDelayMs,lossFraction,at:numeric.at};
  peer?.__ucrOnDownlinkCongestion?.(capBps,queueDelayMs,now);
}
// SFU ingress feedback on the existing DTLS channel. This is path evidence
// only. It never authenticates a media frame or grants a subscription.
function ucrReceiveRtpReceipt(channel,data){
  if(![18,38,55,67,89,98,109,117].includes(data?.byteLength))return false;
  const magic=readAscii(new Uint8Array(data),0,8),version=magic==="UCRRTP01"?1:magic==="UCRRTP02"?2:magic==="UCRRTP03"?3:magic==="UCRRTP04"?4:magic==="UCRRTP05"?5:magic==="UCRRTP06"?6:magic==="UCRRTP07"?7:magic==="UCRRTP08"?8:magic==="UCRRTP09"?9:0;
  if(!version||data.byteLength!==(version===9?117:version===8?109:version===7?98:version===6?89:version===5?67:version===4?55:version===3?38:18))return false;
  const audio=typeof e2eeAudioChannel!=="undefined"?e2eeAudioChannel:null;
  const active=peer;
  const resume=active?.__ucrStandbyReceiptResume;
  // The actual authenticated V9 lane is ready before the slow sampler's
  // first tick. Initialize the existing receipt owner on that first
  // post-promotion event, not on a one-second polling boundary. No
  // preflight sample or unnegotiated receipt can establish authority.
  if(!active?.__ucrReceipts&&version===9&&resume?.version===9&&resume.channel===channel&&channel===audio&&
     audio?.ordered===false&&audio.readyState==="open"&&
     typeof startWebRtc!=="undefined"&&startWebRtc.offerId===resume.offerId&&
     typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")&&
     sessionActive&&mediaActive&&ucrNativeRtpMode&&e2eeAdapterReady&&!restarting)
    ucrRtpReceipt(active,Date.now(),false);
  const state=active?.__ucrReceipts;
  // Only an explicitly attempted unordered lane may replace the existing
  // receipt stream, and only with a valid numeric V4 receipt. An early
  // event proof or a delayed legacy message cannot select the lane.
  const adoptingAudio=!!state&&state.channel!==channel&&channel===audio&&
    state.audioCandidate===channel&&state.audioRequests>0&&version>=4&&
    channel?.ordered===false&&channel.readyState==="open";
  if(!state||(!adoptingAudio&&state.channel!==channel)||(channel!==e2eeChannelV2&&channel!==audio)||
     !sessionActive||!mediaActive||!ucrNativeRtpMode||!e2eeAdapterReady||restarting)return true;
  if(state.version>version)return true; // delayed fallback cannot downgrade negotiated evidence
  // Ordinary peers still require every explicit schema upgrade. Only the
  // exact acknowledged standby physical lease may resume the already proved
  // V9 capability on its fresh audio lane; the first numeric sample must
  // independently pass every wire check and establishes a new baseline.
  const resumedV9=version===9&&state.resumeVersion===9&&state.version===0&&state.serial===null&&
    channel===audio&&state.channel===audio&&audio?.ordered===false&&audio.readyState==="open";
  if(version>=7&&(!resumedV9&&(state.version<version-1||!state.requests?.[version])||
     typeof claims==="undefined"||!claims?.call_id?.startsWith("fp-m-")))return true;
  const wire=new DataView(data),serial=wire.getUint32(8),received=wire.getUint32(12);
  let generation=null,epoch=null,direction=null,merge=null,video=null,mixed=null,audioInterval=null,publisherMotion=null,downlinkRecovery=null,downlinkCongestion=null,proofOnly=false,congestionProofOnly=false;
  if(version>=3){
    generation=wire.getBigUint64(18);epoch=wire.getBigUint64(26);
    const flag=wire.getUint8(34),fraction=wire.getUint8(35),ageMs=wire.getUint16(36);
    if(flag>1||(!flag&&(fraction!==0||ageMs!==0))||(flag&&ageMs>=5000))return true;
    if(state.version>=3&&(generation<state.publisherGeneration||epoch<state.publisherEpoch))return true;
    if(flag)direction={fraction,ageMs};
  }
  if(version>=4){
    const flag=wire.getUint8(38),raw=wire.getUint8(39),merged=wire.getUint8(40),ageMs=wire.getUint16(41);
    const reportSerial=wire.getUint32(43),heldSerial=wire.getUint32(47),downlinkSerial=wire.getUint32(51);
    if(Boolean(direction)!==Boolean(downlinkSerial))return true;
    if(direction)direction.serial=downlinkSerial;
    if(flag>2||(!flag&&(raw||merged||ageMs||reportSerial||heldSerial))||
       (flag&&(!reportSerial||ageMs>1500||merged<raw||((merged>raw)!==Boolean(heldSerial)))))return true;
    if(flag)merge={raw,merged,ageMs,reportSerial,heldSerial};
    proofOnly=flag===2;
  }
  if(version>=5){
    const flag=wire.getUint8(55),fraction=wire.getUint8(56),expected=wire.getUint16(57);
    const lost=wire.getUint16(59),ageMs=wire.getUint16(61),serial=wire.getUint32(63);
    if(flag>1||(!flag&&(fraction||expected||lost||ageMs||serial))||
       (flag&&(!serial||!expected||expected>512||lost>=expected||ageMs>1500||
         Math.abs(Math.floor(lost*256/expected)-fraction)>1)))return true;
    if(flag)video={fraction,expected,lost,ageMs,serial};
  }
  if(version>=6){
    const flag=wire.getUint8(67),raw=wire.getUint8(68),merged=wire.getUint8(69),ageMs=wire.getUint16(70);
    const reportSerial=wire.getUint32(72),heldSerial=wire.getUint32(76),expected=wire.getUint16(80),received=wire.getUint16(82);
    if(flag>2||(!flag&&(raw||merged||ageMs||reportSerial||heldSerial||expected||received))||
       (flag&&(merge||proofOnly||!reportSerial||ageMs>1500||merged<raw||((merged>raw)!==Boolean(heldSerial))||
         !expected||expected>512||!received||received>expected)))return true;
    if(flag){mixed={raw,merged,ageMs,reportSerial,heldSerial,expected,received};proofOnly=flag===2;}
    const audioFlag=wire.getUint8(84),audioExpected=wire.getUint16(85),lost=wire.getUint16(87);
    if(audioFlag>1||(!audioFlag&&(audioExpected||lost))||
       (audioFlag&&(!direction||!audioExpected||audioExpected>512||lost>=audioExpected||
         Math.abs(Math.floor(lost*256/audioExpected)-direction.fraction)>1||direction.ageMs>1500)))return true;
    if(audioFlag)audioInterval={serial:direction.serial,expected:audioExpected,lost};
  }
  if(version>=7){
    const flag=wire.getUint8(89),expected=wire.getUint16(90),media=wire.getUint16(92),duration=wire.getUint16(94),ageMs=wire.getUint16(96);
    if(flag>1||(!flag&&(expected||media||duration||ageMs))||
       (flag&&(proofOnly||expected<12||expected>512||media<12||media>expected||duration<400||duration>750||ageMs>120)))return true;
    if(flag)publisherMotion={expected,media,duration,ageMs};
  }
  if(version>=8){
    const flag=wire.getUint8(98),heldSerial=wire.getUint32(99),expected=wire.getUint16(103);
    const duration=wire.getUint16(105),ageMs=wire.getUint16(107);
    const recoveryValid=flag===1&&!proofOnly&&heldSerial>0&&expected>=24&&expected<=64&&
      duration>=450&&duration<=800&&ageMs<=250&&direction?.serial===heldSerial&&
      direction.fraction>=21&&direction.fraction<64&&direction.ageMs<=1500&&
      merge?.raw===0&&merge.merged===direction.fraction&&merge.heldSerial===heldSerial&&
      ageMs<merge.ageMs&&ageMs+duration<direction.ageMs;
    // This optional observation is orthogonal to the validated V7 base.
    // Malformed/stale proof grants nothing and is withdrawn by this numeric
    // sample. Never discard the independently valid adverse RR or primary
    // ingress counts merely because this optional proof has gone stale.
    if(recoveryValid)downlinkRecovery={heldSerial,expected,duration,ageMs,reportSerial:merge.reportSerial};
  }
  if(version>=9){
    const flag=wire.getUint8(109),capBps=wire.getUint32(110),queueDelayMs=wire.getUint16(114),lossFraction=wire.getUint8(116);
    if(flag>2||(!flag&&(capBps||queueDelayMs||lossFraction))||(flag&&capBps===0)||
       flag===1&&proofOnly||flag===2&&(publisherMotion||downlinkRecovery))return true;
    if(flag){downlinkCongestion={capBps,queueDelayMs,lossFraction};congestionProofOnly=flag===2;}
  }
  if(adoptingAudio){
    if(proofOnly||congestionProofOnly)return true;
    // DataChannel delivery may reorder the last old-lane sample. Never
    // use its cadence, RR watermark or receipt age as evidence on this lane.
    // The new sample becomes a baseline; future receipts must advance it.
    if(state.serial!==null&&generation===state.publisherGeneration&&epoch===state.publisherEpoch){
      const advance=(serial-state.serial)>>>0;
      if(!advance||advance>=0x80000000)return true;
    }
    const sameVideoEpoch=state.version>=5&&version>=5&&generation===state.publisherGeneration&&epoch===state.publisherEpoch;
    const videoWatermark=sameVideoEpoch?state.videoWatermark:null;
    state.channel=channel;state.serial=null;state.last=null;state.raw=null;state.fastWindows=[];state.motionWindows=[];state.motionHold=null;
    state.directional=null;state.directionWatermark=null;state.merge=null;state.mergeWatermark=null;state.eventProof=null;state.video=null;state.videoWatermark=videoWatermark;
    state.mixed=null;state.audioInterval=null;state.audioIntervalWatermark=null;state.publisherMotion=null;state.downlinkRecovery=null;state.downlinkRecoveryWatermark=null;
  }
  if(proofOnly||congestionProofOnly){
    // Same-channel, same-epoch proof of an RR that has actually gone out,
    // never an extra cadence sample or readiness/transport signal.
    const now=Date.now();
    if(state.version!==version||generation!==state.publisherGeneration||epoch!==state.publisherEpoch||
       serial||received||wire.getUint16(16)||!state.last||now<state.last.at||now-state.last.at>1500)return true;
    if(congestionProofOnly)ucrObserveDownlinkCongestionHint(state,downlinkCongestion,now);
    // The congestion-only event carries no RR-write proof. A periodic
    // merge field in the same event cannot silently become an RR event.
    if(!proofOnly)return true;
    // During startup the first numeric V4 receipt may arrive before the
    // first actual RR has been written. Accept that first timely write
    // event on this already-established epoch immediately: requiring a
    // previous merged RR defeats the very reason for a write event.
    // Distinguish never-observed from explicitly retired proof using the
    // existing watermark. An unknown periodic sample after a known RR (or
    // a conflicting direction) cannot be resurrected by an event alone.
    if(mixed){
      // A mixed event may follow the numeric epoch baseline, not a
      // current-path proof or an explicitly retired same-serial event.
      if(state.merge||state.eventProof||state.mergeWatermark!=null||now-mixed.ageMs<state.last.at)return true;
      if(ucrObserveReceiptDirection(state,direction,now)){state.mixed=null;return true;}
      ucrObserveMixedReport(state,mixed,now);ucrObserveAudioInterval(state,audioInterval,now);
      return true;
    }
    const prior=state.mergeWatermark??state.merge?.reportSerial??null;
    const first=prior===null&&!state.merge&&!state.eventProof&&now-merge.ageMs>=state.last.at;
    const afterMixed=state.mixed&&now-merge.ageMs>=state.mixed.at-state.mixed.ageMs;
    if(!state.merge&&!state.eventProof&&!first&&!afterMixed)return true;
    if(prior!==null){
      const step=(merge.reportSerial-prior)>>>0;
      if(!step||step>=0x80000000)return true;
    }
    state.mergeWatermark=merge.reportSerial;state.mixed=null;
    const conflictingDirection=ucrObserveReceiptDirection(state,direction,now);
    state.eventProof=conflictingDirection?null:{merge:{...merge,at:now},direction:state.directional};
    if(version>=6)ucrObserveAudioInterval(state,conflictingDirection?null:audioInterval,now);
    return true;
  }
  const changedEpoch=version>=3&&(generation!==state.publisherGeneration||epoch!==state.publisherEpoch);
  // V4 extends V3 without changing numeric ingress semantics. Same-epoch
  // upgrades keep the rolling proof only if the existing serial/clock
  // checks below still pass. Every other version or epoch change retires it.
  const sameEpochUpgrade=(state.version>=3&&version>state.version)&&!changedEpoch;
  const upgradeStep=(serial-state.serial)>>>0;
  if(sameEpochUpgrade&&state.serial!==null&&(!upgradeStep||upgradeStep>=0x80000000))return true;
  if(state.version!==version||changedEpoch){
    const audioWireUnchanged=state.version>=4&&version>=5&&!changedEpoch;
    const videoWireUnchanged=state.version>=5&&version>=6&&!changedEpoch;
    if(!sameEpochUpgrade){state.serial=null;state.last=null;state.raw=null;state.fastWindows=[];state.motionWindows=[];state.motionHold=null;}
    state.version=version;
    state.publisherGeneration=generation;state.publisherEpoch=epoch;
    // V5 adds video fields to the established V4 audio wire. On the same
    // lane/epoch keep immutable audio provenance (including its original
    // age and retirement watermark). A new audio lane already retired it.
    if(!audioWireUnchanged){
      state.directional=null;state.directionWatermark=null;state.merge=null;state.mergeWatermark=null;state.eventProof=null;
    }
    if(!videoWireUnchanged){state.video=null;state.videoWatermark=null;}
    state.mixed=null;state.audioInterval=null;state.audioIntervalWatermark=null;state.publisherMotion=null;state.downlinkRecovery=null;state.downlinkRecoveryWatermark=null;
  }
  const step=(serial-state.serial)>>>0;
  if(state.serial!==null&&(!step||step>=0x80000000))return true;
  state.serial=serial;state.resumeVersion=null;
  const now=Date.now(),prev=state.last;
  state.downlinkCongestionHint=null;
  if(version>=9){
    state.downlinkCongestion=downlinkCongestion?{...downlinkCongestion,at:now}:null;
    if(downlinkCongestion&&downlinkCongestion.capBps>0)peer?.__ucrOnDownlinkCongestion?.(downlinkCongestion.capBps,downlinkCongestion.queueDelayMs,now);
  }else if(state.downlinkCongestion){state.downlinkCongestion=null;}
  // Do not wait another full health tick after the first actual V6
  // audio-lane receipt. Spend the first existing V7 request here. The
  // normal negotiation owner retains the retry budget and backoff.
  if(version>=6&&version<=8&&channel===audio&&audio?.ordered===false&&state.requests?.[version+1]===0&&
     typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")&&
     e2eeChannelV2?.readyState==="open"&&now>=state.nextHintAt[version+1])
    ucrRequestReceiptVersion(state,e2eeChannelV2,version+1,now);
  // The numeric receipt serial and the independent subscriber observation
  // serial are separate. Repeated proof cannot renew age or resurrect an
  // interval withdrawn by a newer unknown sample.
  if(version>=5){
    const vstep=video&&state.videoWatermark!=null?(video.serial-state.videoWatermark)>>>0:null;
    const old=state.video;
    if(!video)state.video=null;
    else if(vstep===null||vstep>0&&vstep<0x80000000){
      state.video={...video,at:now};state.videoWatermark=video.serial;
    }else if(vstep===0){
      const age=old&&now>=old.at?Math.max(video.ageMs,old.ageMs+now-old.at):Infinity;
      state.video=old&&old.serial===video.serial&&old.fraction===video.fraction&&
        old.expected===video.expected&&old.lost===video.lost&&age<=1500?{...video,ageMs:age,at:now}:null;
    }else state.video=null;
  }

  // Numeric ingress samples and actual RR-write proof have independent
  // sequence spaces on this unordered channel. A delayed periodic sample
  // may legitimately advance ingress while carrying the *previous* RR.
  // Never regress the RR watermark or refresh its original observation
  // time. Preserve newer proof only if the independent subscriber
  // observation agrees exactly; unknown, changed or conflicting evidence
  // still revokes it immediately. This is not a new loss/cadence window.
  if(mixed){
    if(ucrObserveReceiptDirection(state,direction,now)){
      const step=state.mergeWatermark==null?null:(mixed.reportSerial-state.mergeWatermark)>>>0;
      if(step===null||step>0&&step<0x80000000)state.mergeWatermark=mixed.reportSerial;
      state.mixed=null;state.merge=state.eventProof=null;
    }else ucrObserveMixedReport(state,mixed,now);
  }else{
  state.mixed=null;
  const priorDirection=state.directional;
  const mergeStep=merge&&state.mergeWatermark!=null?((merge.reportSerial-state.mergeWatermark)>>>0):null;
  const olderMerge=mergeStep!==null&&mergeStep>=0x80000000;
  if(olderMerge){
    const newest=state.eventProof??(state.merge?{merge:state.merge,direction:state.directional}:null);
    const d=newest?.direction;
    const sameDirection=!!d&&!!direction&&d.serial===direction.serial&&d.fraction===direction.fraction;
    if(!newest||!sameDirection||newest.merge.reportSerial!==state.mergeWatermark||
       now<newest.merge.at||now-newest.merge.at>450||newest.merge.ageMs+now-newest.merge.at>1500){
      state.eventProof=null;state.merge=null;
      const directionStep=d&&direction?((direction.serial-d.serial)>>>0):0;
      // A newer independent downstream RR is useful even if this packet's
      // publisher RR was older. A regressed/mutated observation cannot
      // supply clean proof (or refresh loss), and absence stays unknown.
      state.directional=directionStep>0&&directionStep<0x80000000?{...direction,at:now}:null;
    }
    // If retained, neither proof nor direction acquires a newer timestamp.
  }else if(mergeStep===0){
    // A repeat may confirm delivery of the same immutable RR but cannot
    // refresh its observation time, change its fractions, or resurrect an
    // observation that an unknown sample already retired.
    const newest=state.eventProof??(state.merge?{merge:state.merge,direction:state.directional}:null);
    const m=newest?.merge,d=newest?.direction;
    const same=!!m&&m.reportSerial===merge.reportSerial&&m.raw===merge.raw&&m.merged===merge.merged&&m.heldSerial===merge.heldSerial;
    const sameDirection=!!d&&!!direction&&d.serial===direction.serial&&d.fraction===direction.fraction;
    const directionStep=d&&direction?((direction.serial-d.serial)>>>0):0;
    state.eventProof=null;
    const age=same?Math.max(merge.ageMs,m.ageMs+now-m.at):Infinity;
    // A publisher RR write and its subscriber RR have separate serials.
    // The SAME immutable raw-zero held write can arrive again after a newer
    // independent zero subscriber RR. Preserve the write solely for held
    // attribution, without extending its age. A newer adverse/missing,
    // reverted, mutated or unknown direction still retires that proof.
    const heldSuccessorStep=m&&direction?((direction.serial-m.heldSerial)>>>0):0;
    const priorSuccessorStep=m&&d?((d.serial-m.heldSerial)>>>0):0;
    const cleanHeldSuccessor=version>=6&&same&&m.raw===0&&m.heldSerial>0&&d&&direction&&
      direction.fraction===0&&direction.ageMs<=1500&&now>=d.at&&now-direction.ageMs>=d.at-d.ageMs&&
      directionStep>0&&directionStep<0x80000000&&heldSuccessorStep>0&&heldSuccessorStep<0x80000000&&
      (d.serial===m.heldSerial&&d.fraction===m.merged||
       d.fraction===0&&priorSuccessorStep>0&&priorSuccessorStep<0x80000000);
    state.merge=same&&now>=m.at&&age<=1500&&(sameDirection||!d&&!direction||cleanHeldSuccessor)?{...merge,ageMs:age,at:now}:null;
    state.directional=sameDirection&&now>=d.at?{...direction,ageMs:Math.max(direction.ageMs,d.ageMs+now-d.at),at:now}:
      directionStep>0&&directionStep<0x80000000?{...direction,at:now}:null;
  }else{
    state.eventProof=null; // a periodic unknown or changed route revokes event proof
    if(merge)state.mergeWatermark=merge.reportSerial;
    // Always replace this observation, including unknown. Never resurrect
    // earlier clean subscriber feedback after a changed route or gap.
    state.directional=direction&&{...direction,at:now};
    state.merge=merge&&{...merge,at:now};
  }
  if(version>=4){
    // The branch above reconciles RR-write identity; it must not discard
    // a strictly newer independent subscriber observation simply because
    // the publisher RR is absent or has the same serial.
    state.directional=priorDirection;
    if(ucrObserveReceiptDirection(state,direction,now)){state.eventProof=null;state.merge=null;}
  }
  }
  if(version>=6)ucrObserveAudioInterval(state,audioInterval,now);
  const sealed=Number(peer?.__ucrReadNativeRtpProgress?.()?.sealedAudio)||0,quietMs=wire.getUint16(16);
  let contiguous=step===1;
  if(version>=2){
    // Fast receipts are actual increasing publisher-leg audio sequences,
    // not merely local enqueue counters. Keep a bounded, rolling set of
    // independent intervals; any gap, delayed receipt, loss or quiet period
    // destroys the evidence. Never bank backlog or DTX as good speech.
    const raw=state.raw;
    contiguous=!!raw&&step===1&&now-raw.at>=150&&now-raw.at<=450;
    const sent=contiguous?sealed-raw.sealed:0;
    const delta=contiguous?(received-raw.received)>>>0:0;
    const measured=contiguous&&Number.isSafeInteger(sent)&&sent>=2&&sent<=60&&delta>0&&quietMs<=120;
    // V7 current publisher observations use the SFU clock, not the local
    // sealed/receipt boundary. Accept only a distinct contiguous numeric
    // sample with advancing actual nonempty ingress. The legacy fast and
    // motion evidence below is unchanged; no event or repeated count can
    // grant or renew publisher motion.
    state.publisherMotion=version>=7&&publisherMotion&&contiguous&&delta>0&&delta<=512&&quietMs<=120&&
      (!state.publisherMotion||now-publisherMotion.ageMs>state.publisherMotion.observedAt)?
      {...publisherMotion,at:now,observedAt:now-publisherMotion.ageMs}:null;
    const previousRecovery=state.downlinkRecoveryWatermark;
    // Ground the new window on the original retained subscriber observation.
    // Replayed/delayed numeric frames cannot renew its age by arrival time.
    const directionBase=state.directional;
    const recoveryAt=downlinkRecovery&&direction&&directionBase?.serial===direction.serial?
      directionBase.at-directionBase.ageMs+direction.ageMs-downlinkRecovery.ageMs:null;
    state.downlinkRecovery=version>=8&&downlinkRecovery&&contiguous&&delta>0&&delta<=512&&quietMs<=120&&
      recoveryAt!==null&&now>=recoveryAt&&now-recoveryAt<=250&&
      (!previousRecovery||recoveryAt>previousRecovery.observedAt)?
      {...downlinkRecovery,observedAt:recoveryAt}:null;
    if(state.downlinkRecovery)state.downlinkRecoveryWatermark=state.downlinkRecovery;
    if(measured&&Math.abs(delta-sent)<=1){
      state.fastWindows.push({since:raw.at,at:now,sent,delta});
      if(state.fastWindows.length>3)state.fastWindows.shift();
    }else state.fastWindows=[];
    // Strict speech/transport proof intentionally resets for a burst of
    // two lost packets. The bounded-picture motion measurement has its
    // own aggregate delivery contract (>=92% over >=400ms). Do not throw
    // away a real contiguous sample merely because one subinterval had
    // two losses. No reordered surplus, quiet/zero ingress, sequence gap,
    // delayed sample, or route/epoch change can enter this window.
    if(measured&&delta<=sent){
      state.motionWindows.push({since:raw.at,at:now,sent,delta});
      if(state.motionWindows.length>3)state.motionWindows.shift();
      // A new deficit must retire a boundary hold, not hide new loss.
      if(delta!==sent)state.motionHold=null;
    }else{
      // One late packet can cross a sample boundary on a healthy path.
      // Do not count it, advance or extend proof. The previous fully clean
      // observed interval may still be used solely to retain its camera
      // until the original 450ms freshness deadline. All other invalid
      // samples retire it, including a second surplus or a new deficit.
      const priorMotion=ucrBoundedMotionWindow(state.motionWindows,now);
      // A late packet may compensate the previously observed one-packet
      // deficit. Keep only the original bounded interval; never count
      // the surplus as new delivery or move its observation deadline.
      state.motionHold=measured&&delta===sent+1&&!state.motionHold&&priorMotion&&
        priorMotion.sent-priorMotion.received<=1?priorMotion:null;
      state.motionWindows=[];
    }
    // This individual interval is diagnostic/continuity evidence only.
    // It may bridge an already admitted floor while the aggregate window
    // rebuilds; it cannot grant speech, restart or camera admission proof.
    state.raw={at:now,received,sealed,motionSample:measured?{since:raw.at,at:now,sent,received:delta}:null};
    if(!contiguous){
      state.last={at:now,received,sealed,delta:null,sent:0,quietMs:0,moving:false,flowing:0,windows:0};
      return true;
    }
    // Preserve the established one-second stall signal; fast observations
    // do not count as extra loss windows or trigger earlier ICE restarts.
    if(!prev||now-prev.at<700)return true;
  }
  const continuous=prev&&contiguous&&now-prev.at>=600&&now-prev.at<=1750;
  const delta=continuous?(received-prev.received)>>>0:null;
  const sent=continuous?sealed-prev.sealed:0;
  const flat=continuous&&delta===0&&sent>=8&&prev.moving;
  state.last={at:now,since:continuous?prev.at:null,received,sealed,delta,sent,quietMs:flat&&prev.sent>=8?quietMs:0,
    moving:flat||(delta>0&&delta<0x80000000),
    flowing:continuous&&sent>=8&&delta>=8&&delta<0x80000000?prev.flowing+1:0,
    windows:flat?prev.windows+1:0};
  return true;
}
function ucrBoundedMotionWindow(windows,now,cleanOnly=false){
  if(windows.length<2||now<windows.at(-1).at||now-windows.at(-1).at>450)return null;
  const motion={since:windows[0].since,at:windows.at(-1).at,
    sent:windows.reduce((sum,w)=>sum+w.sent,0),received:windows.reduce((sum,w)=>sum+w.delta,0),windows:windows.length};
  return motion.sent>=12&&motion.at-motion.since>=400&&motion.received<=motion.sent&&
    motion.received/motion.sent>=0.92&&(!cleanOnly||motion.received===motion.sent)?motion:null;
}
function ucrRequestReceiptVersion(state,legacy,hint,now){
  const channel=state.channel;
  const hintChannel=legacy&&(!legacy.bufferedAmount)?legacy:null;
  if(hintChannel&&(channel===legacy||hint>=5)&&hint&&state.sendFailures<4&&now>=state.nextRequestAt){
    try{
      hintChannel.send(new TextEncoder().encode("UCRMON0"+hint));
      state.requests[hint]++;state.nextHintAt[hint]=now+(hint>1?750:0);
      state.sendFailures=0;state.nextRequestAt=0;
    }catch(_){
      state.sendFailures++;
      state.nextRequestAt=now+1000*2**(state.sendFailures-1);
    }
  }
}
function ucrRtpReceipt(pc,now,reset){
  const legacy=typeof e2eeChannelV2!=="undefined"&&e2eeChannelV2?.readyState==="open"?e2eeChannelV2:null;
  const direct=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true;
  const audio=direct&&typeof e2eeAudioChannel!=="undefined"&&e2eeAudioChannel?.readyState==="open"&&
    e2eeAudioChannel.ordered===false?e2eeAudioChannel:null;
  const resume=pc.__ucrStandbyReceiptResume;
  const resumeV9=resume?.version===9&&audio&&resume.channel===audio&&pc===peer&&
    typeof startWebRtc!=="undefined"&&startWebRtc.offerId===resume.offerId&&direct;
  if((!legacy&&(!audio||pc.__ucrReceipts?.channel!==audio&&!resumeV9))||
     typeof ucrNativeRtpMode==="undefined"||!ucrNativeRtpMode||!e2eeAdapterReady||!sessionActive||!mediaActive){
    pc.__ucrReceipts=null;return null;
  }
  // Old servers and not-yet-negotiated peers keep the v2 path. Select
  // audio ONLY after actual V4+ delivery or the exact acknowledged V9
  // successor capability; return to legacy only if the channel closed.
  const channel=(pc.__ucrReceipts?.channel===audio&&audio||resumeV9)?audio:legacy;
  if(pc.__ucrReceipts?.channel!==channel){
    pc.__ucrReceipts={channel,version:0,serial:null,last:null,raw:null,fastWindows:[],motionWindows:[],motionHold:null,
      resumeVersion:resumeV9?9:null,
      publisherGeneration:null,publisherEpoch:null,directional:null,directionWatermark:null,merge:null,mergeWatermark:null,eventProof:null,video:null,videoWatermark:null,
      audioCandidate:null,audioRequests:0,audioFailures:0,audioNextHintAt:0,
      mixed:null,audioInterval:null,audioIntervalWatermark:null,publisherMotion:null,downlinkRecovery:null,downlinkRecoveryWatermark:null,downlinkCongestion:null,
      requests:[0,0,0,0,0,0,0,0,0,0],nextHintAt:[0,0,0,0,0,0,0,0,0,0],sendFailures:0,nextRequestAt:0};
    // Capability-only handoff is one-shot. A closed/replaced lane cannot
    // subsequently reuse it or inherit the previous physical observations.
    // The preflight actually sent UCRMON09; preserve that explicit request
    // marker for subsequent V9 samples as well as the first baseline.
    if(resumeV9)pc.__ucrReceipts.requests[9]=1;
    if(resumeV9||resume&&audio)pc.__ucrStandbyReceiptResume=null;
  }
  const state=pc.__ucrReceipts;
  if(state.audioCandidate!==audio){
    state.audioCandidate=audio;state.audioRequests=0;state.audioFailures=0;state.audioNextHintAt=0;
  }
  if(reset||restarting){state.last=null;state.raw=null;state.fastWindows=[];state.motionWindows=[];state.motionHold=null;state.directional=null;state.merge=null;state.eventProof=null;state.mergeWatermark=null;state.video=null;state.mixed=null;state.audioInterval=null;state.audioIntervalWatermark=null;state.publisherMotion=null;state.downlinkRecovery=null;state.downlinkRecoveryWatermark=null;state.downlinkCongestion=null;state.downlinkCongestionHint=null;return null;}
  // Negotiate on the already working control channel even if the optional
  // audio media HELLO was delayed. The peer's unordered channel must be open;
  // only an actual fresh V4+ sample can adopt it. This is not a media HELLO.
  // The audio path is a bounded fallback when legacy control is congested.
  const audioOptIn=legacy&&legacy.bufferedAmount<16000?legacy:
    audio&&typeof e2eeAudioSelected!=="undefined"&&e2eeAudioSelected&&audio.bufferedAmount<16000?audio:null;
  if(audio&&audioOptIn&&state.channel!==audio&&state.audioRequests<3&&state.audioFailures<4&&
     now>=state.audioNextHintAt){
    try{
      // One message selects both V6 schema and the existing audio receipt lane.
      // Use the legacy lane opt-in on subsequent bounded retries for old SFUs.
      const laneHint=state.audioRequests===0?"UCRMAU06":"UCRMAU04";
      audioOptIn.send(new TextEncoder().encode(laneHint));state.audioRequests++;state.audioFailures=0;
      state.audioNextHintAt=now+750;
    }catch(_){
      state.audioFailures++;state.audioNextHintAt=now+1000*2**(state.audioFailures-1);
    }
  }
  // Each higher receipt version has its own bounded retries; a successful
  // legacy or V2 fallback must not stop negotiation of directional proof.
  // Interleave the least-tried available hints (higher version wins ties).
  // A modern direct endpoint can opt into V6 immediately. Waiting for a
  // V4 roundtrip first deprives the first real video RR of its interval proof.
  // Older SFUs still receive each compatible fallback on bounded later ticks.
  const desired=direct?(state.resumeVersion===9||state.version>=8?[9]:state.version>=7?[8]:state.version>=6?[7]:[6,5,4,3,2,1]):[1];
  const hint=desired.filter(v=>state.version<v&&state.requests[v]<3&&now>=state.nextHintAt[v])
    .reduce((best,v)=>!best||state.requests[v]<state.requests[best]?v:best,0);
  ucrRequestReceiptVersion(state,legacy,hint,now);
  const row=state.last;
  if(!row||now<row.at||now-row.at>1500)return null;
  const event=state.eventProof;
  const eventFresh=event&&now>=event.merge.at&&now-event.merge.at<=450&&event.merge.ageMs+now-event.merge.at<=1500;
  const d=state.directional;
  const directional=d&&now>=d.at&&now-d.at<=450&&d.ageMs+now-d.at<=1500?
    {fraction:d.fraction,serial:d.serial??null,observedAt:d.at-d.ageMs,receivedAt:d.at}:null;
  const latestDirectional=d&&now>=d.at&&now-d.at<=2000&&d.ageMs<=5000?
    {fraction:d.fraction,serial:d.serial??null}:null;
  const m=eventFresh?event.merge:state.merge;
  const merge=m&&now>=m.at&&now-m.at<=450&&m.ageMs+now-m.at<=1500?
    {...m,observedAt:m.at-m.ageMs,publisherGeneration:state.publisherGeneration,publisherEpoch:state.publisherEpoch}:null;
  // An old independent subscriber interval is not current downlink proof.
  // The actual new SFU write may, however, explicitly identify the SAME
  // historical observation as its raw-zero held component. Expose that
  // identity separately, with the original 5000ms maximum and no renewal.
  const heldDirection=state.version>=6&&d&&d.serial>0&&d.fraction>0&&d.fraction/256<0.08&&
    merge?.raw===0&&merge.heldSerial===d.serial&&merge.merged===d.fraction&&
    now>=d.at&&now-d.at<=450&&d.ageMs+now-d.at<5000?
      {fraction:d.fraction,serial:d.serial,observedAt:d.at-d.ageMs,receivedAt:d.at}:null;
  const observedWindow=windows=>{
    if(state.version<2||windows.length<2||now<windows.at(-1).at||now-windows.at(-1).at>450)return null;
    return {since:windows[0].since,at:windows.at(-1).at,
      sent:windows.reduce((sum,w)=>sum+w.sent,0),received:windows.reduce((sum,w)=>sum+w.delta,0),windows:windows.length};
  };
  const v=state.video;
  const video=v&&now>=v.at&&now-v.at<=450&&v.ageMs+now-v.at<=1500?
    {...v,observedAt:v.at-v.ageMs}:null;
  const strict=observedWindow(state.fastWindows);
  // Retain the old fast predicate verbatim. Actual aggregate motion is
  // separately bounded by time, packet count and ratio; it does not count
  // as clean speech proof or grant a transport/restart/camera admission.
  const motionIngress=state.version>=2?ucrBoundedMotionWindow(state.motionWindows,now):null;
  const h=state.motionHold;
  const retainedMotionIngress=h&&now>=h.at&&now-h.at<=450?h:null;
  const sample=state.raw?.motionSample;
  const motionSample=sample&&now>=sample.at&&now-sample.at<=450?sample:null;
  const x=state.mixed,ai=state.audioInterval;
  const mixed=x&&now>=x.at&&now-x.at<=450&&x.ageMs+now-x.at<=1500?
    {...x,observedAt:x.at-x.ageMs,publisherGeneration:state.publisherGeneration,publisherEpoch:state.publisherEpoch}:null;
  const audioInterval=ai&&directional?.serial===ai.serial&&now>=ai.at&&now-ai.at<=450&&ai.ageMs+now-ai.at<=1500?
    {...ai,observedAt:ai.at-ai.ageMs}:null;
  const pm=state.publisherMotion;
  const publisherMotion=state.version>=7&&pm&&now>=pm.at&&now-pm.observedAt<=450?
    {sent:pm.expected,received:pm.media,since:pm.observedAt-pm.duration,at:pm.observedAt}:null;
  const recovery=state.downlinkRecovery;
  const downlinkRecovery=state.version>=8&&recovery&&directional?.serial===recovery.heldSerial&&
    merge?.reportSerial===recovery.reportSerial&&merge.heldSerial===recovery.heldSerial&&merge.raw===0&&
    merge.merged===directional.fraction&&now>=recovery.observedAt&&now-recovery.observedAt<=250?
    {...recovery,since:recovery.observedAt-recovery.duration}:null;
  const dc=state.downlinkCongestion;
  const downlinkCongestion=state.version>=9&&dc&&now>=dc.at&&now-dc.at<=1500?dc:null;
  // Expose the negotiated schema on every numeric view. The raw cadence row
  // intentionally has no schema field; consumers must not silently lose V7+
  // evidence when the independently validated publisher interval is present.
  const publisher={version:state.version,publisherGeneration:state.publisherGeneration,publisherEpoch:state.publisherEpoch,
    ...(publisherMotion?{publisherMotion}:{}),...(mixed?{mixed}:{}),...(audioInterval?{audioInterval}:{}),...(heldDirection?{heldDirection}:{}),...(downlinkRecovery?{downlinkRecovery}:{}),...(downlinkCongestion?{downlinkCongestion}:{}),...(latestDirectional?{latestDirectional}:{})};
  if(strict&&strict.sent>=8&&Math.abs(strict.received-strict.sent)<=1)
    return {...row,...publisher,directional,merge,video,fast:strict,motionIngress,retainedMotionIngress,motionSample};
  if(motionIngress||retainedMotionIngress)
    return {...row,...publisher,directional,merge,video,motionIngress,retainedMotionIngress,motionSample};
  if(directional||latestDirectional||merge||video||mixed||audioInterval||publisherMotion||downlinkCongestion)return {...row,...publisher,directional,merge,video,motionSample};
  return motionSample?{...row,...publisher,motionSample}:{...row,...publisher};
}
function ucrStartNativeRtpHealth(pc){
  // Match an actual SFU-written receiver report to one fresh browser
  // measurement, with conservative RTT uncertainty. A repeated held
  // subscriber observation is not a second independent downstream loss.
  function ucrCurrentHeldAudioReport(cur,receipt,now){
    const m=receipt?.merge,d=receipt?.directional;
    // The wire identity, not the magnitude of the merged loss or a
    // changed browser cumulative counter, identifies a held observation.
    // Moderate held reports can arrive on the *stationary* peer too. An
    // echo is eligible for matching only; it is never a new independent
    // observation. A real new downstream serial or raw ingress loss is
    // handled by the existing independent-report rules.
    // Publisher RR writes and subscriber readings have independent serials.
    // The authenticated actual-write receipt identifies which held sample
    // contributed to this RR even if its independent downstream receipt
    // expired or advanced to clean by the time getStats observes the RR.
    // This is attribution only: an ambiguous/new adverse direction cannot
    // support a duplicate classification, and it can never earn the
    // current-direction proof used by the bounded camera.
    const delta=d&&m?((d.serial-m.heldSerial)>>>0):0;
    const matchingDirection=!!d&&!!m&&d.serial===m.heldSerial&&d.fraction===m.merged;
    const cleanSuccessor=!!d&&delta>0&&delta<0x80000000&&d.fraction===0;
    if((!cur.aRemoteFresh&&!cur.aRemoteEcho)||!Number.isFinite(cur.aRemoteLoss)||!m||
       (d&&!matchingDirection&&!cleanSuccessor)||!m.heldSerial||
       m.raw/256>=0.01||m.merged/256<0.01||
       Math.abs(cur.aRemoteLoss-m.merged/256)>1e-8||!Number.isFinite(cur.rtt)||cur.rtt<0||cur.rtt>0.5||
       !Number.isFinite(m.observedAt)||m.observedAt>now||now-m.observedAt>1500||
       (Number.isFinite(cur.aRemotePriorAt)&&m.observedAt-Math.max(100,cur.rtt*1000)<=cur.aRemotePriorAt))return null;
    return {...m,matchingDirection,cleanSuccessor};
  }
  function ucrCurrentBorrowedAudioReport(m){
    return m?.matchingDirection&&m.merged/256<0.08?m:null;
  }

  if(typeof ucrStartCallStateOwner==="function")ucrStartCallStateOwner();
  const health=window.__ucrNativeRtpHealth={samples:0,sendStalls:0,recvStalls:0,bweZero:0,
    loopPauses:0,maxLoopPauseMs:0,pairStates:{},last:null,
    audio:{outPackets:0,inPackets:0,captureEnergy:null,captureLevel:null,inEnergy:0,inLevel:null,inRms:0,inRmsAt:0,
      concealedSamples:0,sendStalls:0,recvStalls:0,sendStalled:false,recvStalled:false,silentSeconds:0,silentCapture:0}};
  // The heartbeat owner may inspect this exact peer's canonical sampler; a
  // replaced peer cannot borrow the previous peer's window-level evidence.
  pc.__ucrNativeHealth=health;
  let prev=null,sendStalled=false,recvStalled=false,sampling=false;
  let receiveStallSince=0,lastRecoveryAt=0,lastVideoRepairCheckAt=0,lastFastDecoderHintAt=0;
  let lastAuthenticatedAt=0,lastVideoAt=0,staleVideoSince=0,lastRosterRetryAt=0;
  let lastVideoRecoveryAt=0,lastLossPressureAt=0,lastOutboundLossPressureAt=0;
  let lastRenderRepairAt=0,visibleAt=0;
  const videoWindows=[];
  const recovery=typeof ucrPathRecoveryState==="function"?ucrPathRecoveryState():{};
  function resetVideoEvidence(){
    videoWindows.length=0;videoRepairAttempts=0;staleVideoSince=0;starvedNoted=false;
  }
  let cleanReports=0,outboundModerateSamples=0,lastOutboundReductionAt=0,lastOutboundSevereAt=0,lastOutboundProbeAbortAt=0;
  let inboundCleanWindows=0,inboundLossBaseline=null;
  let echoPressureAt=0,echoPressureLevel=0,lastHandledRepair=null;
  let isolatedAudioLoss=false,firstAdverseReport=false;
  const remoteReports=new Map();
  let videoLossCap=4,videoLossUntil=0,lastVideoPressure=0;
  // Use one observation period for the transform and the browser counters.
  // A replaced peer may share the admission's cumulative E2EE counters, but
  // its jitter buffer starts over. A pair change alone keeps the same RTP streams.
  let lastConfirmedPlayoutAt=null;
  let startupPlayoutSeen=false,startupPlayoutWindows=0;
  function observeInboundPacketInterval(cur){
    const known=!!cur.audioReceiver;
    // A changed pair or changed receiver starts a baseline; neither a
    // reset to zero nor a larger historical counter earns another hold.
    if(health.pairChanged||!prev){inboundLossBaseline=known?cur:null;return null;}
    let baseline=known?inboundLossBaseline:prev;
    if(known){
      if(!baseline||baseline.audioReceiver!==cur.audioReceiver){inboundLossBaseline=cur;return null;}
      // Do not advance the trusted baseline on a cached/nonadvancing
      // stats timestamp, even if a browser returns inconsistent counters.
      if(!(cur.audioReceiveReportAt>baseline.audioReceiveReportAt))return null;
      inboundLossBaseline=cur;
    }else inboundLossBaseline=null;
    if(!ucrComparableInboundAudio(baseline,cur)||cur.aIn<baseline.aIn)return null;
    const received=cur.aIn-baseline.aIn,lost=cur.aLost-baseline.aLost;
    if(!Number.isFinite(received)||!Number.isFinite(lost))return null;
    // Only the same immediately preceding exact sample can release a
    // speech hold or retain a camera. A valid longer distinct interval
    // can still report actual adverse loss conservatively.
    return {received,lost,exact:known&&baseline===prev,elapsed:cur.at-baseline.at};
  }
  function recordAudioPlayout(cur){
    const a=health.audio,w=a.playout;
    const before=health.neteq?.last;
    if(prev&&typeof ucrRecordNetEqWindow==="function")ucrRecordNetEqWindow(health,prev,cur);
    a.sampledNetEq=before!==health.neteq?.last;
    a.freshPlayout=false;
    a.jitterOutput=null;
    a.gapMs=null;
    if(lastConfirmedPlayoutAt!==null&&cur.at<lastConfirmedPlayoutAt)lastConfirmedPlayoutAt=null;
    if(!prev||!w||!ucrComparableInboundAudio(prev,cur)||cur.oA<prev.oA||cur.aIn<prev.aIn||
       cur.neteq.samples<prev.neteq.samples||cur.neteq.jbEmitted<prev.neteq.jbEmitted||
       cur.aConcealed<prev.aConcealed||(typeof e2eeAdapterReady!=="undefined"&&!e2eeAdapterReady)){
      a.playout={startedAt:cur.at,endedAt:cur.at,authenticatedFrames:0,authenticatedMs:0,
        emittedSamples:0,concealedSamples:0,lastPlayoutAt:null};
      return null;
    }
    const packets=cur.aIn-prev.aIn,samples=cur.neteq.samples-prev.neteq.samples;
    const opened=cur.oA-prev.oA,emitted=cur.neteq.jbEmitted-prev.neteq.jbEmitted;
    if(prev.neteq.outputAvailable&&cur.neteq.outputAvailable)
      a.jitterOutput=emitted>0?"advancing":"flat";
    // Estimate the remote packet duration per interval, including a change
    // between 20/40/60 ms. Unknown intervals only earn the minimum duration.
    const concealed=cur.aConcealed-prev.aConcealed;
    const ms=packets>=5&&samples>concealed?(samples-concealed)/48/packets:null;
    const ptime=ms===null?null:ms>=50?60:ms>=30?40:20;
    w.endedAt=cur.at;w.authenticatedFrames+=opened;w.authenticatedMs+=opened*(ptime??20);
    w.emittedSamples+=emitted;w.concealedSamples+=concealed;
    a.freshPlayout=a.sampledNetEq&&emitted>0&&opened>0&&samples>concealed;
    if(a.freshPlayout)lastConfirmedPlayoutAt=w.lastPlayoutAt=cur.at;
    // Count distinct NetEq windows from the first confirmed playout of this
    // peer. The first such window is the startup concealment sample; later
    // sampled windows are steady state. An unsampled tick repeats the last
    // window and is not a second confirmation.
    if(a.freshPlayout&&!startupPlayoutSeen){startupPlayoutSeen=true;startupPlayoutWindows=1;}
    else if(startupPlayoutSeen&&a.sampledNetEq)startupPlayoutWindows++;
    // Per-peer counters never cross an SSRC reset. For the entire Join,
    // a fresh interval only proves output from its own baseline onwards.
    // Include unobserved time between peers without crediting it as audio.
    if(lastConfirmedPlayoutAt!==null){
      a.gapMs=cur.at-lastConfirmedPlayoutAt;
      a.maxGapMs=Math.max(a.maxGapMs||0,a.gapMs);
    }
    const totals=window.__ucrRecoveryTotals;
    if(totals){
      if(Number.isFinite(totals.lastAudioPlayoutAt)){
        const until=a.freshPlayout?prev.at:cur.at;
        totals.maxAudioPlayoutGapMs=Math.max(totals.maxAudioPlayoutGapMs||0,until-totals.lastAudioPlayoutAt);
      }
      if(a.freshPlayout){
        totals.lastAudioPlayoutAt=cur.at;
        totals.maxAudioPlayoutGapMs??=0;
      }
    }
    return ptime;
  }
  const repairBursts=[];
  let lastDecisionAt=0;
  let videoRepairPending=false,videoRepairSelection=null,videoRepairAttempts=0;
  // Authenticated (opened) frames per kind are the receive truth; the
  // subscription fingerprint is only the acknowledged selection.
  let lastAudioOpenAt=0,lastVideoOpenAt=0,lastPresenceProbeAt=0;
  let presenceProbe=null;
  let lastAudioRepairAt=0,lastSinkResumeAt=0,queuedAudioWindows=0,prevAudioBufferMs=null,drainingAudioBufferTicks=0;
  let audioRepairIntent=null,audioRepairEpisode=null;
  let lastSelectionResyncAt=0,videoNote=null,starvedNoted=false,absentNoted=false;
  let replayStaleSeen=null,replayNotedAt=0;
  const startedAt=Date.now();
  let quality=null,qualityAudioTier=null,qualityVideoCap=null,qualityVideoFps=null,qualityProbing=false,lastAppliedBudget=null,budgetStability={pendingKey:null,pendingTicks:0},previousDecision=null,qualityBusy=false;
  health.recovery={requests:0,keyframeHints:0,fastDecoderHints:0,authenticatedStallMs:0,videoStallMs:0};
  health.quality={target:null,changes:0,failures:0,retiredPlans:0,unchangedSenders:0};
  health.turn={checked:false,relayObserved:false};
  // Selected pair, content-free (types, protocols, address family only).
  health.path={localType:null,remoteType:null,protocol:null,relayProtocol:null,networkType:null,family:null,changes:0,
    degraded:null,degradedRequests:0};
  let speechHistory=null,arbiterState=null;
  const pathTicks=[];let selectedPairId=null,lastRateChangeAt=0;
  let lastHandoverAt=null,priorGather;
  // A pair ID can return after a gap, or survive a restart. Invalidate
  // pending writes independently of the longer-lived handover evidence.
  let parameterEpoch=0,slowTransformWindows=0,clearTransformWindows=0;
  const currentGather=()=>typeof ucrIceGather!=="undefined"?ucrIceGather:null;
  let recoveredRoute=null,independentOutage=null;
  // Own-leg liveness (r6 netswitch): consent responses on the selected pair
  // prove OUR leg to the SFU works; a receive stall then means the remote
  // sender is gone (e.g. switching networks), not that our path broke.
  let lastConsentAt=0,prevConsentResponses=null,ownAliveStallMs=20000,ownAliveNoted=false;
  // Connect watchdog (r6 netswitch harness, relay-only, 60 s outage): a peer
  // rebuilt while the network was down gathered no relay candidate; with no
  // candidate pair ICE never reports "failed", so nothing ever retried after
  // the network returned (both clients silent for good). A peer that is not
  // ICE-connected for 12 s asks the canonical owner for an ICE restart
  // (fresh TURN credentials, fresh gather); 12 s, 24 s, then every 30 s.
  let notConnectedSince=0,connectWatchMs=12000;
  // The arbiter owns packet duration. This session serializes SDP writes.
  health.voice={ptime:20,switches:0,failures:0,reason:null,overheadBytes:null,wireKbps:null,remoteLoss:null,transportHeaderBytes:mediaArbiter.UNKNOWN_TRANSPORT_HEADER_BYTES};
  const voice={busy:false,retryAt:0,plan:null,shareUnsupported:false,
    sealed:0,sealedBytes:0,plainBytes:0};
  // Respect browser/application defaults. A small, reversible floor only
  // helps late arrivals, never missing packets alone. Do not mix receivers.
  let playoutReceiver=null,playoutTarget=null,lateWindows=0,stableWindows=0,cleanLatencyWindows=0;
  function releasePlayout(){
    try{
      if(playoutTarget!==null&&playoutReceiver?.jitterBufferTarget===playoutTarget)
        playoutReceiver.jitterBufferTarget=null;
    }catch(_){}
    playoutReceiver=playoutTarget=null;lateWindows=stableWindows=cleanLatencyWindows=0;
    health.audio.playoutFloorMs=null;
  }
  function updatePlayout(cur){
    health.audio.playoutFloorReleaseReason=null;
    if(typeof pc.getReceivers!=="function")return;
    const audio=pc.getReceivers().filter(r=>r.track?.kind==="audio"&&r.track.readyState!=="ended");
    const receiver=audio.length===1?audio[0]:null;
    if(!receiver||!("jitterBufferTarget" in receiver)||!cur.audioReceiver||
       !ucrComparableInboundAudio(prev,cur)||cur.routeTransition||cur.pair!=="succeeded"||
       cur.dtls!=="connected"||!["connected","completed"].includes(cur.ice)||cur.verifiedRepair!==prev.verifiedRepair||
       (playoutReceiver&&receiver!==playoutReceiver))return releasePlayout();
    playoutReceiver=receiver;
    if(!cur.neteq.floorCounters||!prev.neteq.floorCounters)return releasePlayout();
    const w=health.audio.freshPlayout?health.neteq?.last:null;
    if(!w){
      lateWindows=stableWindows=cleanLatencyWindows=0;
      if(health.audio.gapMs>=10000)releasePlayout();
      return;
    }
    const late=w.discarded>0&&w.concealedPct>=2&&w.jitterMs>=15;
    try{
      if(playoutTarget!==null){
        // NetEq's network-only minimum excludes our own hint and A/V sync.
        // Retire a redundant hint promptly. Preserve an application override.
        stableWindows=late?0:stableWindows+1;
        cleanLatencyWindows=mediaArbiter.cleanPlayoutForLatency(w,health.audio)?cleanLatencyWindows+1:0;
        const retireReason=receiver.jitterBufferTarget!==playoutTarget?"application-override":
          w.jbMinimumMs>=playoutTarget?"network-minimum":cleanLatencyWindows>=3?"verified-clean-path":
          stableWindows>=10?"stable-windows":null;
        if(retireReason){health.audio.playoutFloorReleaseReason=retireReason;releasePlayout();}
        return;
      }
      const target=Math.min(80,Math.max(40,2*w.jitterMs));
      const useful=late&&target>Math.max(w.jbMs,w.jbTargetMs??0,w.jbMinimumMs??0);
      lateWindows=useful?lateWindows+1:0;
      if(lateWindows!==3)return;
      if(receiver.jitterBufferTarget!=null)return;
      receiver.jitterBufferTarget=target;
      playoutTarget=target;health.audio.playoutFloorMs=target;
    }catch(_){health.audio.playoutUnsupported=true;}
  }
  const owned=()=>peer===pc&&generation===mediaCaptureGeneration&&sessionActive&&mediaActive;
  // Tier 0 turns video off to protect voice. Chrome's congestion controller
  // does not raise its estimate far above the traffic it actually sends
  // (~1.5x acknowledged rate): r5 PC stayed at BWE 110k with ~66k of voice for
  // the whole call and never left tier 0. A bounded probe re-enables tier 1
  // (the raised allocation makes the sender probe), keeps it if the estimate
  // supports it after 8 s, and backs off 30 s .. 5 min otherwise. Relayed or
  // local audio loss ends a probe at once.
  const audioTierBps=typeof UCR_AUDIO_TIER_BPS!=="undefined"?UCR_AUDIO_TIER_BPS:[24000,40000,48000,56000,64000];
  const tierFloors=typeof UCR_VIDEO_TIER_FLOOR_BPS!=="undefined"?UCR_VIDEO_TIER_FLOOR_BPS:[0,100000,300000,700000,1500000];
  const tierReadySince=tierFloors.map(()=>0),fastTierSince=tierFloors.map(()=>0);
  let tierRecovery=null;
  let videoReadySince=0,videoReadyReportAt=0,cameraDirty=false,mediaMutation=null;
  let voiceFirstPicture=false,voiceFirstSince=0,voiceFirstReportAt=0,voiceFirstReports=0,startupBaseUntil=0,startupVideoGraceAt=0;
  let voiceFirstOverlapOwner=null,videoReadyFloorOwner=null,deferredSpeechRelease=null,stationaryPause=null;
  let startupCameraProven=false,startupPrimedTrack=null,startupPrimedSender=null,startupVideoReports=0,startupVideoReportAt=0,startupVideoProgressAt=0;
  let borderlineBaseHold=null;
  let startupBorderlineHold=null,borrowedVisualHold=null,heldSpeechObservation=null,motionFloorProof=null,mixedFloorUsed=null;
  let sparseVideoLossHold=null,sparseVideoLossUsed=false;
  let speechBoundaryState=null;
  let tcpPause=null;
  let floorPause=null,constrainedFloorOwner=null,verifiedReceiptHoldRepair=null,canonicalReturnSince=0,canonicalWireLowSince=0,canonicalWireLowTicks=0,verificationBoundActive=false,canonicalOwnerSender=null,canonicalOwnerTrack=null,canonicalLastVeto=null,lowDeliveryTicks=0,highReceiveLossTicks=0;
  let startupPrimeAt=0,startupPrimeSealed=0,startupPrimeObserved=false;
  let standbyPrimeBaseline=null;
  const mediaApplier=new mediaArbiter.MediaApplier();
  const frameRecoveryState={lastAt:0,count:0,lastReason:null};
  const boundedCamera=mediaArbiter.BOUNDED_CAMERA_GEOMETRY;
  const startupCameraBps=mediaArbiter.STARTUP_CAMERA_BPS,startupCameraFps=mediaArbiter.STARTUP_CAMERA_FPS;
  const startupMotionFps=mediaArbiter.STARTUP_MOTION_FPS;
  const routeCamera={at:null,tier:1,baseCap:100000,healthySince:0};
  let restartVideoPressure=null,restartCameraGuard=null,handoverLossReceiptHold=null,screenParamsBusy=false,screenParamsDirty=false;
  let lastScreenTrack=null,screenCapPlan=null,appliedScreen=null,screenRetry=null;
  const screenCaps=mediaArbiter.SCREEN_TIER_CAPS;
  const configuredTracks=new WeakMap();
  const tierProbe=mediaArbiter.createTierProbeState();
  // A 74 kbit/s estimate can be self-limiting when the only traffic is
  // encrypted Opus. A 2 fps thumbnail costs 16k plus ~4k of framing.
  // Reserve the larger of measured and configured speech, including headers.
  // Only keep the picture with fresh receiver feedback and actual output.
  let smallPicture=false,retiredSmall=false,lastCleanVideoAt=0,lastSentVideoAt=0;
  // Stage 1d: when the applied camera last came back from tier 0 (audio-only)
  // to a picture, and the independent return proof it had earned by then.
  let baseReturnAt=0,baseReturnProof=null;
  let detailSince=0,detailActive=false,detailBps=0,detailLastProofAt=0,detailProvenAt=0,severeLossTicks=0;
  // r14: a detail phase that held >=10 s on the selected pair and tier.
  const detailMemory={pairId:null,target:0,at:0};
  // r13: bounded upward probe from the lowest picture tier (single owner:
  // this controller). Audio first: any loss, queue, concealment or RTT rise
  // ends it at once and doubles the back-off (30 s .. 5 min).
  const upProbe={until:0,nextAt:0,backoffMs:30000,cap:0,startBwe:0,startVoiceReserve:0,startRtt:null,startConceal:null,applied:0,hist:[]};
  // Intermediate caps use spare bandwidth between the existing tiers.
  // Never raise capture constraints or create another sender.
  const detailCaps=mediaArbiter.CAMERA_DETAIL_CAPS;
  const thumbnailBps=16000,thumbnailWireBps=20000;
  function canSendCamera(){
    return (typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent())&&
      pc.getSenders().some(s=>s.track?.kind==="video"&&!s.__ucrScreen&&s.track.enabled&&!s.track.muted&&s.track.readyState==="live");
  }
  // One identity check is shared by the stats sampler and immediate
  // camera intent changes. A different live source cannot inherit a pause,
  // even when a user changes it and changes back between stats windows.
  function ownsPausedTcpCamera(pause,videoSenders=pc.getSenders().filter(s=>s.track?.kind==="video"&&s.track.readyState==="live")){
    return !!pause&&!document.hidden&&canSendCamera()&&videoSenders.length===1&&videoSenders[0]===pause.sender&&
      !pause.sender.__ucrScreen&&pause.sender.track===pause.track;
  }
  health.quality.probes=0;health.quality.probeFailures=0;
  // Only an established transport can enter a tunnel. Startup, authorization
  // failures and an absent peer retain their existing owners and deadlines.
  let lastResponseAt=0,tunnelTimer=null,noise=null,resumeCamera=false,hiddenCameraResume=false,hidden=false;
  let lastRuralKeyAt=0,thermalStep=0;
  function comfortNoise(on){
    if(!on){
      if(!noise)return;
      const {ctx,gain,source,own}=noise;
      noise=null;
      const t=ctx.currentTime;
      gain.gain.cancelScheduledValues(t);
      gain.gain.setTargetAtTime(0,t,0.008);
      source.onended=()=>{source.disconnect();gain.disconnect();if(own)void ctx.close().catch(()=>{});};
      source.stop(t+0.05);
      return;
    }
    if(noise||typeof AudioContext==="undefined")return;
    const shared=window.ucrLocalRoomAudioContext;
    const own=!shared||shared.state==="closed";
    let ctx;
    try{
      ctx=own?new AudioContext():shared;
      const source=ctx.createBufferSource(),gain=ctx.createGain();
      const buffer=ctx.createBuffer(1,ctx.sampleRate*2,ctx.sampleRate);
      const samples=buffer.getChannelData(0);
      let energy=0,low=0,mid=0;
      for(let i=0;i<samples.length;i++){
        const white=Math.random()*2-1;
        low=0.997*low+0.03*white;mid=0.95*mid+0.12*white;
        const y=low+mid+0.2*white;
        samples[i]=y;energy+=y*y;
      }
      source.buffer=buffer;source.loop=true;
      gain.gain.value=0;
      gain.gain.setTargetAtTime(10**(-54/20)/Math.sqrt(energy/samples.length),ctx.currentTime,0.01);
      // Local playout only. Never feed generated noise to the microphone.
      source.connect(gain);gain.connect(ctx.destination);source.start();
      noise={ctx,gain,source,own};
      void ctx.resume().catch(()=>{});
    }catch{if(own&&ctx)void ctx.close().catch(()=>{});}
  }
  function stopTunnel(){
    clearTimeout(tunnelTimer);tunnelTimer=null;
    if(!pc.__ucrTunnelHold)return;
    pc.__ucrTunnelHold=null;
    comfortNoise(false);
    const note=document.getElementById("ucr-tunnel-note");
    if(note)note.hidden=true;
    health.quality.extremeMode=null;
  }
  function armProbe(first=false){
    const hold=pc.__ucrTunnelHold;
    if(!hold||tunnelTimer!==null)return;
    // Silence may already have consumed the first probe interval. The
    // disconnect callback can also arrive before that interval expires.
    // Later attempts are always spaced from the preceding probe.
    const silentFor=first&&lastResponseAt?Math.max(0,Date.now()-lastResponseAt):0;
    tunnelTimer=setTimeout(()=>{
      tunnelTimer=null;
      if(!owned()||pc.__ucrTunnelHold!==hold)return;
      if(navigator.onLine&&!restarting&&scheduleWebRtcRetry(true,true)!==false)health.recovery.requests++;
      armProbe();
    },Math.max(0,hold.probeIntervalMs-silentFor));
  }
  function updateTunnel(condition,canResume){
    if(condition?.mode!==mediaArbiter.Mode.TUNNEL_HOLD){
      if(pc.__ucrTunnelHold){
        stopTunnel();
        resumeCamera=canResume;cameraDirty=true;parameterEpoch++;
        // A failed bounded resume must not reuse the pre-tunnel high tier.
        // Keep the already-paused sender inactive until the normal owner
        // commits a new admissible camera budget from current path evidence.
        if(!canResume){quality=0;qualityVideoCap=0;qualityVideoFps=0;qualityProbing=false;}
        tierReadySince.fill(0);fastTierSince.fill(0);
      }
      return false;
    }
    const hold=pc.__ucrTunnelHold;
    if(!hold){
      releasePlayout();
      pc.__ucrTunnelHold=condition;
      parameterEpoch++;cameraDirty=true;
      const note=document.getElementById("ucr-tunnel-note");
      if(note)note.hidden=false;
      comfortNoise(true);
      health.quality.extremeMode=condition.mode;
      health.quality.cameraArbiter={mode:condition.mode,reason:"transport-silence"};
      void applyCameraIntent();
      void applyScreenParams();
    }else if(hold.probeIntervalMs!==condition.probeIntervalMs){
      hold.probeIntervalMs=condition.probeIntervalMs;
      clearTimeout(tunnelTimer);tunnelTimer=null;
    }
    armProbe(!hold);
    return true;
  }
  function onVisibility(){
    if(!owned()||hidden===document.hidden)return;
    hidden=document.hidden;
    parameterEpoch++;cameraDirty=true;
    tierReadySince.fill(0);fastTierSince.fill(0);
    if(!hidden){
      const routeAlive=!prev||(prev.dtls==="connected"&&(prev.ice==="connected"||prev.ice==="completed")&&prev.pair==="succeeded");
      const canResume=quality!==0||mediaArbiter.shouldResumeCameraOnVisibility({
        hadCameraBeforeHidden:hiddenCameraResume,
        canSendCamera:canSendCamera(),
        hidden,
        tunnelHold:!!pc.__ucrTunnelHold,
        restarting:!!restarting,
        held:Boolean(arbiterState?.held),
        audioQueuePressure:Boolean(health.audio.queuePressure),
        audioLossPressure:Boolean(health.audio.lossPressure),
        audioOutboundLossPressure:Boolean(health.audio.outboundLossPressure),
        aRemoteLoss:prev?.aRemoteLoss??null,
        bwe:prev?.bwe??null,
        voiceWireBps:health.voice.measuredWireBps||0,
        routeAlive,
        cpuLimited:Boolean(prev?.videoCpuLimited),
      });
      hiddenCameraResume=false;
      resumeCamera=canResume;
      if(canResume){
        health.quality.deviceGuard=null;
        Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"visibility-resume"}));
      }
    }else{
      hiddenCameraResume=quality!==0&&canSendCamera();
      health.quality.deviceGuard="pocket-hidden-audio-only";
    }
    void applyCameraIntent();
    void applyScreenParams();
  }
  function stopDeviceGuards(){
    pc.__ucrEnterTunnel=null;
    document.removeEventListener?.("visibilitychange",onVisibility);
    stopTunnel();
  }
  function requestRuralKey(now){
    if(hidden||pc.__ucrTunnelHold)return;
    const sender=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&s.track.enabled);
    if(!sender)return;
    const pipeline=window.UcrWebCodecs?.HardwareVideoPipeline?.forCamera?.(sender.track);
    const res=mediaArbiter.requestFrameRecovery({
      senders:[sender],hwPipeline:pipeline,now,state:frameRecoveryState,minIntervalMs:2000,reason:"rural-keyframe"
    });
    if(res.requested)lastRuralKeyAt=now;
  }
  async function adaptNativeSender(cur,now,outboundLevel,receipt,speechHoldReleased,heldReport){
    let bwe=mediaArbiter.effectivePathBwe(cur.bwe,receipt);
    if(!owned()||qualityBusy||voice.busy||mediaMutation)return;
    if(restarting){
      fastTierSince.fill(0);
      videoReadySince=videoReadyReportAt=voiceFirstSince=voiceFirstReportAt=voiceFirstReports=0;voiceFirstOverlapOwner=null;videoReadyFloorOwner=null;
      handoverLossReceiptHold=null;startupBorderlineHold=null;borrowedVisualHold=null;motionFloorProof=null;mixedFloorUsed=null;health.quality.historicHandoverReceipt=false;
      const attempt=restarting;
      const voiceCap=Math.max(health.quality.audioCapBps??audioTierBps[0],health.voice.encoderBps||0);
      if(!attempt.ice||attempt.phase!=="verify"||pc.signalingState!=="stable"){
        restartVideoPressure=null;return;
      }
      // The old selected path's HD allocation is not evidence about the
      // new path. During verification start with the already-existing 24k
      // direct camera base. Change neither voice nor camera intent; never
      // wake a stopped encoding or spend a screen share's budget. A real
      // pressure window still takes precedence and can pause the picture.
      const direct=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true;
      const camera=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video");
      const screen=pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live");
      if(direct&&!screen&&camera&&canSendCamera()&&quality!==0&&
         (restartCameraGuard?.attempt!==attempt||restartCameraGuard?.track!==camera.track||!restartCameraGuard.applied)){
        const intentInvalidated=restartCameraGuard?.attempt===attempt&&restartCameraGuard.intentInvalidated===true;
        const guard=restartCameraGuard={attempt,track:camera.track,applied:false,intentInvalidated};
        guard.applied=await applyCameraIntent(attempt,false,true)===true;
        if(!owned()||restarting!==attempt)return;
      }
      if(!Number.isFinite(bwe)||bwe<=0||
         ucrNativeVideoBudget(bwe,voiceCap,health.voice.overheadBytes,
           health.voice.budgetPtime??health.voice.ptime,health.voice.measuredWireBps,
           health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path))>0){
        restartVideoPressure=null;return;
      }
      const last=restartVideoPressure;
      const contiguous=last?.attempt===attempt&&last.pairId===selectedPairId&&now-last.at>=500&&now-last.at<=2000;
      const pressure=restartVideoPressure={attempt,pairId:selectedPairId,at:now,
        windows:contiguous?last.windows+1:1,paused:contiguous&&last.paused};
      if(pressure.windows>=2&&!pressure.paused){
        pressure.paused=true;
        await applyCameraIntent(attempt);
        if(owned()&&restarting===attempt&&selectedPairId===pressure.pairId)await applyScreenParams(attempt);
      }
      return;
    }
    const completedCameraGuard=restartCameraGuard;
    restartVideoPressure=null;restartCameraGuard=null;
    // A throttled tab or a stalled stats request supplies no sustained
    // capacity evidence. Require consecutive observations again.
    const decisionGap=lastDecisionAt&&(now-lastDecisionAt>3000||now<lastDecisionAt);
    if(decisionGap){
      previousDecision=null;tierReadySince.fill(0);fastTierSince.fill(0);videoReadySince=videoReadyReportAt=startupBaseUntil=startupVideoGraceAt=0;
      handoverLossReceiptHold=null;startupBorderlineHold=null;borrowedVisualHold=null;motionFloorProof=null;
      voiceFirstSince=voiceFirstReportAt=voiceFirstReports=0;voiceFirstOverlapOwner=null;videoReadyFloorOwner=null;canonicalWireLowSince=canonicalWireLowTicks=0;
      tierProbe.smallSince=0;tierProbe.retrySmall=false;
      // r13: a late stats tick is missing evidence, not adverse evidence;
      // it must not drop an active detail phase back to the tier cap.
      if(!detailActive)detailSince=0;
      health.quality.decisionGaps=(health.quality.decisionGaps||0)+1;
    }
    lastDecisionAt=now;
    const validBwe=Number.isFinite(bwe)&&bwe>=0;
    // An absent estimate is not adverse evidence by itself. But a severe
    // independent speech loss report still requires shedding optional video
    // on this path, including an ordinary camera (not just active probes).
    // No capacity estimate means no proof that an existing voice rate needs
    // to change or that any optional video budget remains.
    const lossWithoutBwe=!validBwe&&outboundLevel>=4;
    const premiumActive=health.quality.audioCapBps>64000;
    if(!validBwe){
      previousDecision=null;tierReadySince.fill(0);fastTierSince.fill(0);videoReadySince=videoReadyReportAt=0;tierProbe.smallSince=detailSince=0;
      if(!lossWithoutBwe&&!premiumActive&&!tierProbe.until&&!qualityProbing&&!smallPicture&&!detailActive&&!upProbe.applied&&!voiceFirstPicture)return;
    }
    const packetMs=health.voice.budgetPtime??health.voice.ptime;
    if(!validBwe)bwe=0;
    const voiceCap=health.quality.audioCapBps??audioTierBps[0];
    // Before the first setParameters call applies an Opus maxBitrate, Chromium
    // reports an unconstrained default targetBitrate (~100 kbps) even though
    // actual audio on the wire is ~24 kbps. Do not add phantom unconfigured
    // encoder target above the planned cap before audioCapBps is applied;
    // measuredWireBps still reserves every actual wire byte.
    const appliedEncoderBps=Number.isFinite(health.quality.audioCapBps)?(health.voice.encoderBps||0):0;
    const transportHeaderBytes=health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path);
    const reserve=cap=>typeof ucrVoiceWireBps==="function"?
      Math.max(health.voice.measuredWireBps??0,ucrVoiceWireBps(
        Math.max(cap,appliedEncoderBps),health.voice.overheadBytes??160,packetMs,transportHeaderBytes)):Infinity;
    const tierFor=!validBwe&&(detailActive||premiumActive)&&!lossWithoutBwe?quality:typeof ucrNativeTierFor==="function"?
      ucrNativeTierFor(bwe,health.voice?.overheadBytes,packetMs,Number.isFinite(health.voice.measuredWireBps)?
        Math.max(0,health.voice.measuredWireBps-(health.quality.audioUpliftWireBps||0)):health.voice.measuredWireBps,transportHeaderBytes)
      :bwe<160000?0:bwe<400000?1:bwe<900000?2:bwe<1800000?3:4;
    // Severe outbound audio loss caps video at tier 1 but never takes
    // voice below the tier the link fits: random loss is not cured by a lower
    // Opus rate, and tier 0 (24 kbit/s Opus) measurably hurt speech under loss.
    const residual=typeof ucrNativeVideoBudget==="function"?ucrNativeVideoBudget(
      bwe,audioTierBps[0],health.voice.overheadBytes,packetMs,health.voice.measuredWireBps,transportHeaderBytes):0;
    const videoProgress=lastSentVideoAt>0&&lastCleanVideoAt>0&&now-lastSentVideoAt<3000&&now-lastCleanVideoAt<6000;
    // Retaining a flowing picture at 24k needs less than starting one.
    // Permit a direct step down from HD as well as an existing low cap.
    const healthyPicture=quality>=1&&videoProgress&&canSendCamera()&&!cur.videoCpuLimited&&
      !health.pairChanged&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&outboundLevel===0&&cleanReports>=3&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&health.voice.measuredWireBps>0;
    const repaired=pc.__ucrRecoveredPath;
    // On the first real capacity estimate after a switch the audio sample
    // still reflects the old, higher Opus cap. Reduce audio FIRST and keep
    // just 24k of a working picture. Even the old cap must fit, including
    // 4k of framing. Once audio is at its floor this cannot repeat.
    const upliftNow=health.quality.audioUpliftWireBps||0;
    const lowerBothCaps=healthyPicture&&tierFor===0&&residual<24000&&voiceCap>audioTierBps[0]&&
      repaired?.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=8000&&
      cur.aRemoteFresh&&health.audio.freshPlayout&&!health.audio.queuePressure&&
      // r14: an optional speech uplift is revoked on this same tick; the
      // measured traffic must still fit.
      reserve(voiceCap)-upliftNow+28000<=bwe&&health.voice.measuredWireBps+28000<=0.95*bwe&&
      ucrVoiceWireBps(audioTierBps[0],health.voice.overheadBytes??160,packetMs,transportHeaderBytes)+28000<=0.85*bwe;
    const flowingPicture=healthyPicture&&(lowerBothCaps||bwe*0.85>=reserve(audioTierBps[0])+24000);
    const established=!qualityProbing&&!smallPicture&&
      ((quality===1&&qualityVideoCap!==null)||flowingPicture);
    const lowVideo=lowerBothCaps||(tierFor===0&&residual>=(established?24000:32000));
    const initialTarget=lowVideo?1:tierFor;
    // Outbound loss constrains video first; keep the voice rate supported by
    // the bandwidth estimate. A fixed cap relative to tierFor avoids a
    // staircase down on repeated samples of the same loss.
    // A reduced picture already using the residual need not jump straight
    // to black for 2% loss. Never spend the voice reserve or start a probe.
    // On a stable 330k path one lost interval toggled video off for six
    // seconds at a time. Cut an already flowing picture to 24k instead. A
    // second adverse report, lost video or a shrinking voice reserve ends it.
    // A single checking tick with a new clean RTCP report is insufficient
    // to switch a reduced picture off. Never start or promote on this evidence.
    const checking=cur.pair==="in-progress"&&prev?.pair==="succeeded"&&
      cur.aRemoteFresh&&cur.aRemoteLoss<0.01&&health.audio.freshPlayout;
    const keepPicture=outboundLevel>=3&&isolatedAudioLoss&&videoProgress&&
      canSendCamera()&&!cur.videoCpuLimited&&!health.pairChanged&&(cur.pair==="succeeded"||checking)&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&health.voice.measuredWireBps>0&&
      bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000;
    // The first RR after a transport outage may count the whole old hole.
    // Keep an existing picture at 24k only on the newly verified transport.
    // Another adverse report, lost playout or a thin budget cancels this.
    // The health sampler may see that RR one tick *before* restartIce
    // finishes checking playout. Match it only after verification, on the
    // same route, and never extend the allowance to a second bad report.
    const directMedia=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true;
    // Two clean independent speech reports can straddle verification while
    // the old loss hold is still running. On the verified pair, keep only
    // an already advancing camera at the same reduced cap. Do not clear
    // the speech hold or readmit a stopped camera on that evidence.
    const screenSender=pc.getSenders().find(s=>s.__ucrScreen&&s.track?.readyState==="live");
    const earlyCleanAfterRepair=directMedia&&!screenSender&&cur.aRemoteFresh&&cur.aRemoteLoss<0.01&&cleanReports>=2&&
      repaired&&repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=2500&&
      !health.pairChanged&&!document.hidden&&videoProgress&&lastSentVideoAt===now&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&!health.audio.lossPressure&&
      health.neteq?.last?.concealedPct<5&&health.voice.measuredWireBps>0&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    // A receiver report whose preceding independent observation was before
    // the verified handover can include the old route's hole. Do not ignore
    // it on RTT or bitrate alone. Only fresh, independently received audio
    // sequence progress after verification can preserve an EXISTING 24k
    // camera at its floor; no promotion or speech hold release.
    const fast=receipt?.fast;
    // Voice bitrate/hold still sees the full merged RR. Only the existing
    // reduced camera may retain its first bounded loss window when the SFU
    // proves that a second RR borrowed the exact SAME subscriber observation
    // and original uplink loss is clean. No stopped camera, probe, promotion,
    // extra grace time, or absent/old/route-mixed evidence is admitted.
    const borrowed=ucrCurrentBorrowedAudioReport(heldReport);
    const borrowReady=!!borrowed&&directMedia&&!screenSender&&validBwe&&quality!==0&&
      !decisionGap&&!document.hidden&&!health.pairChanged&&cur.audioSender&&cur.audioSender===prev?.audioSender&&
      cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      canSendCamera()&&!cur.videoCpuLimited&&!qualityProbing&&!smallPicture&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      health.neteq?.last?.concealedPct<5&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      fast&&fast.windows>=2&&fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&now>=fast.at&&now-fast.at<=450&&
      videoProgress&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&health.voice.measuredWireBps>0&&
      bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000;
    const prevBorrow=borrowedVisualHold;
    const sameBorrow=borrowReady&&!!prevBorrow&&prevBorrow.sender===cur.audioSender&&prevBorrow.pairId===selectedPairId&&
      prevBorrow.generation===borrowed.publisherGeneration&&prevBorrow.epoch===borrowed.publisherEpoch&&
      prevBorrow.heldSerial===borrowed.heldSerial;
    const repeatedBorrow=!!sameBorrow&&quality===1&&qualityVideoCap===24000&&
      ((borrowed.reportSerial-prevBorrow.reportSerial)>>>0)>0&&((borrowed.reportSerial-prevBorrow.reportSerial)>>>0)<0x80000000&&
      now>=prevBorrow.at&&now-prevBorrow.at<=1500;
    if(borrowReady){
      if(!sameBorrow)borrowedVisualHold={sender:cur.audioSender,pairId:selectedPairId,generation:borrowed.publisherGeneration,
        epoch:borrowed.publisherEpoch,heldSerial:borrowed.heldSerial,reportSerial:borrowed.reportSerial,at:now};
      else if(repeatedBorrow)borrowedVisualHold={...prevBorrow,reportSerial:borrowed.reportSerial};
    }else if(cur.aRemoteFresh||cur.aRemoteRepeatedHeld||health.pairChanged||cur.audioSender!==prev?.audioSender)borrowedVisualHold=null;
    health.quality.borrowedLossRetained=repeatedBorrow;

    const currentUplinkEvidence=directMedia&&!screenSender&&repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&
      now>=repaired.at&&now-repaired.at<=6000&&!health.pairChanged&&fast&&fast.windows>=2&&
      fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&fast.since>=repaired.at&&
      now>=fast.at&&now-fast.at<=450&&cur.aRemoteLoss!==null&&!cur.aRemoteEcho&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      health.neteq?.last?.concealedPct<5&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01;
    const currentUplink=currentUplinkEvidence&&now-repaired.at<=2500;
    // Transfer the already-running floor from the short recovery grace to
    // current evidence, not another time-only exception. In the 0% handover
    // trace the third zero-loss RR arrived at 2999ms (the speech hold
    // legitimately needs 3000ms), just after the 2500ms repair grace.
    // The sender blacked out even though all 38 recent uplink packets and
    // current camera frames were received. Keep only the existing 24k floor
    // while paired ingress and independent clean RR stay fresh; the ordinary
    // speech hold still owns promotion. A new loss, missing proof, changed
    // sender, narrow budget or stalled camera cannot reuse this permission.
    const continuingCleanFloor=currentUplinkEvidence&&fast.received===fast.sent&&
      cleanReports>=2&&cur.aRemoteLoss<0.01&&Number.isFinite(cur.aRemoteAgeMs)&&cur.aRemoteAgeMs<=1500&&
      quality===1&&qualityVideoCap===24000&&!qualityProbing&&!smallPicture&&
      !decisionGap&&!document.hidden&&videoProgress&&lastSentVideoAt===now&&
      now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    const cleanAfterRepair=earlyCleanAfterRepair||continuingCleanFloor;
    // The merged RR contains both legs. Below the historical 20% marker
    // a fresh current uplink alone cannot distinguish remote downlink loss
    // from a mixed old-path interval. A V3 subscriber RR must be explicitly
    // clean, recent and post-repair even allowing a full RTT of delivery
    // uncertainty. This only preserves a running floor; Opus/loss hold and
    // admission for a stopped camera remain owned by the existing policy.
    const direction=receipt?.directional;
    const downstreamAdverse=!!direction&&direction.fraction>0;
    const currentDownlink=!!currentUplink&&!!direction&&direction.fraction===0&&
      Number.isFinite(cur.rtt)&&cur.rtt>=0&&cur.rtt<=0.5&&
      Number.isFinite(direction.observedAt)&&Number.isFinite(direction.receivedAt)&&
      direction.observedAt<=direction.receivedAt&&now>=direction.receivedAt&&now-direction.receivedAt<=450&&
      now-direction.observedAt<=1500&&direction.observedAt-Math.max(100,cur.rtt*1000)>=repaired.at;
    const directionalFloor=currentDownlink&&quality>=1&&!qualityProbing&&!smallPicture&&
      !decisionGap&&!document.hidden&&videoProgress&&now>=lastSentVideoAt&&now-lastSentVideoAt<=400&&canSendCamera()&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    // A real legacy RR may span the retired publisher epoch even when
    // browser report-arrival timestamps both fall after verification.
    // V6 proves the exact current suffix, separately from the mixed raw
    // fraction. Only a previously flowing 24k picture may cross that
    // one interval, with post-repair actual ingress AND independently
    // measured zero subscriber loss. The real speech loss/hold is never
    // changed, and unknown, severe current loss or ambiguous proof stops it.
    const mixed=receipt?.mixed,audioInterval=receipt?.audioInterval;
    const mixedBase=!!directionalFloor&&!!mixed&&!!audioInterval&&
      directMedia&&!screenSender&&validBwe&&quality===1&&qualityVideoCap===24000&&!qualityProbing&&!smallPicture&&
      cur.aRemoteFresh&&!cur.aRemoteEcho&&cur.aRemoteLoss!==null&&cur.aRemoteLoss>=0.05&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&
      mixed.raw===mixed.merged&&mixed.heldSerial===0&&Math.abs(cur.aRemoteLoss-mixed.raw/256)<1e-8&&
      Number.isInteger(mixed.reportSerial)&&mixed.reportSerial>0&&
      mixed.publisherGeneration===receipt.publisherGeneration&&mixed.publisherEpoch===receipt.publisherEpoch&&
      typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"&&
      Number.isFinite(mixed.observedAt)&&mixed.observedAt>=repaired.at&&now>=mixed.observedAt&&now-mixed.observedAt<=450&&
      Number.isInteger(mixed.expected)&&mixed.expected>=12&&mixed.expected<=512&&Number.isInteger(mixed.received)&&
      mixed.received<=mixed.expected&&mixed.received/mixed.expected>=0.92&&
      audioInterval.serial===direction.serial&&audioInterval.lost===0&&audioInterval.expected>=8&&
      audioInterval.observedAt===direction.observedAt&&
      (!mixedFloorUsed||mixedFloorUsed.repair!==repaired)&&
      lastSentVideoAt===now&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      bwe*0.75>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000;
    if(mixedBase)mixedFloorUsed={repair:repaired}; // single-use on the verified route
    health.quality.mixedPublisherFloor=mixedBase;
    const mixedHandoverSpan=!!repaired&&!!mixed&&cur.aRemoteLoss>0.20&&!cur.aRemoteEcho&&
      mixed.raw===mixed.merged&&mixed.heldSerial===0&&Math.abs(cur.aRemoteLoss-mixed.raw/256)<1e-8&&
      Number.isInteger(mixed.reportSerial)&&mixed.reportSerial>0&&
      mixed.publisherGeneration===receipt.publisherGeneration&&mixed.publisherEpoch===receipt.publisherEpoch&&
      typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"&&
      Number.isFinite(mixed.observedAt)&&mixed.observedAt>=repaired.at&&now>=mixed.observedAt&&now-mixed.observedAt<=1500&&
      Number.isInteger(mixed.expected)&&mixed.expected>=12&&mixed.expected<=512&&Number.isInteger(mixed.received)&&
      mixed.received<=mixed.expected&&mixed.received/mixed.expected>=0.92;
    // All receive-pressure decisions use the same exact current packet
    // interval. The historical health.audio.lossRate was never published
    // by the stats owner; that dead field silently disabled this branch.
    const moderateRecvEval=mediaArbiter.evaluateModerateReceiveLoss({
      receivePressure:health.audio.lossPressure,
      inboundPacketInterval:cur.inboundPacketInterval,
      freshPlayout:health.audio.freshPlayout,
      queuePressure:health.audio.queuePressure,
      jbMs:health.neteq?.last?.jbMs,
      concealedPct:health.neteq?.last?.concealedPct,
      concealedTotalPct:health.neteq?.last?.concealedTotalPct,
    });
    const mixedHandoverActive=mixedHandoverSpan&&directMedia&&!screenSender&&repaired?.kind==="handover"&&
      repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=2500&&!health.pairChanged&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&health.audio.freshPlayout&&!health.audio.queuePressure&&
      (!health.audio.lossPressure||!health.audio.lossUncertain&&moderateRecvEval.moderateOk&&health.neteq?.last?.discarded===0)&&Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10&&Number.isFinite(health.neteq?.last?.jbMs)&&
      health.neteq?.last.jbMs<300&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.08;
    if(cur.aRemoteFresh&&firstAdverseReport&&
       ((currentUplink&&!downstreamAdverse&&(cur.aRemoteLoss>0.20||directionalFloor)&&
          Number.isFinite(cur.aRemotePriorAt)&&cur.aRemotePriorAt<=repaired.at)||mixedHandoverActive)){
      handoverLossReceiptHold={repair:repaired,pairId:selectedPairId,reportAt:now,until:now+1000,
        directional:cur.aRemoteLoss<=0.20,mixedSpan:mixedHandoverSpan};
    }
    // When the repair is verified between independent reports, the first
    // clean report may arrive after an old-path hole. Only an already
    // advancing floor camera with exact fresh post-repair ingress may
    // bridge that report interval. No admission of a stopped camera, no
    // reduction in the required speech reserve, no clearing the speech hold.
    if(currentUplink&&cur.aRemoteFresh&&cur.aRemoteLoss<0.01&&cleanReports===1&&outboundLevel>=3&&
       quality===1&&qualityVideoCap===24000&&!qualityProbing&&!smallPicture&&videoProgress&&
       lastSentVideoAt===now&&fast.received===fast.sent&&lastOutboundLossPressureAt>0){
      handoverLossReceiptHold={repair:repaired,pairId:selectedPairId,reportAt:lastOutboundLossPressureAt,
        until:now+1000,cleanOnly:true};
    }
    const hold=handoverLossReceiptHold;
    const historicHandoverReceipt=!!hold&&(!!currentUplink||hold.mixedSpan)&&(!downstreamAdverse||hold.mixedSpan)&&hold.repair===repaired&&
      hold.pairId===selectedPairId&&now<=hold.until&&lastOutboundLossPressureAt===hold.reportAt&&
      (!hold.directional||directionalFloor)&&(!hold.cleanOnly||(cur.aRemoteLoss<0.01&&cleanReports>=1));
    if(!historicHandoverReceipt)handoverLossReceiptHold=null;
    const checkingHandover=historicHandoverReceipt&&cur.pair==="in-progress"&&prev?.pair==="succeeded"&&
      !health.pairChanged&&cur.aRemoteFresh&&health.audio.freshPlayout;
    const heldHandoverUplink=directMedia&&!screenSender&&validBwe&&repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&
      now>=repaired.at&&now-repaired.at<=8000&&!health.pairChanged&&!document.hidden&&
      quality===1&&qualityVideoCap===24000&&!qualityProbing&&!smallPicture&&
      (cur.pair==="succeeded"||(cur.pair==="in-progress"&&prev?.pair==="succeeded"&&!health.pairChanged))&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      canSendCamera()&&!cur.videoCpuLimited&&health.audio.freshPlayout&&!health.audio.queuePressure&&
      bwe*0.75>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000&&
      Number.isInteger(receipt?.merge?.raw)&&receipt.merge.raw/256<0.05&&Number.isInteger(receipt.merge.heldSerial)&&receipt.merge.heldSerial>0&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.25&&Math.abs(cur.aRemoteLoss-receipt.merge.merged/256)<1e-8&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      ((!!receipt?.publisherMotion&&receipt.publisherMotion.since>=repaired.at&&receipt.publisherMotion.sent>=12&&
          receipt.publisherMotion.received<=receipt.publisherMotion.sent&&receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
          now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450)||
        (!!fast&&fast.windows>=2&&fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&
          fast.since>=repaired.at&&now>=fast.at&&now-fast.at<=450));
    const recoveringPicture=((firstAdverseReport&&repaired?.kind!=="handover")||cleanAfterRepair||historicHandoverReceipt)&&outboundLevel>=3&&quality>=1&&
      repaired?.pairId===selectedPairId&&(cur.pair==="succeeded"||checking||checkingHandover)&&
      lastOutboundLossPressureAt>=repaired.at-1250&&lastOutboundLossPressureAt<=repaired.at+2500&&
      (cur.ice==="connected"||cur.ice==="completed")&&cur.dtls==="connected"&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&canSendCamera()&&!cur.videoCpuLimited&&
      // The 100k tier may not fit even though this 24k picture does.
      bwe*0.75>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000&&
      (now-lastOutboundLossPressureAt<=2000||cleanReports>0);
    // r14 (field dump r13b 23:05:38: one 10.5 % report at a 299k estimate
    // switched the PC camera off; the report also carries the far
    // receiver's downlink loss through the SFU): outbound audio loss alone,
    // while local playout is healthy and the estimate still fits a picture,
    // keeps a 24k picture instead of black at any tier. A second
    // independent report >=5 %, >=20 % loss, video loss, local audio harm,
    // a failing estimate or a checking pair still turn video off. Right
    // after a path repair or handover the R16 rules below own the decision.
    const settledPath=!(repaired&&now-repaired.at<=10000)&&!(lastHandoverAt!==null&&now-lastHandoverAt<=10000);
    const lossLowHold=settledPath&&outboundLevel>=2&&(severeLossTicks<2||repeatedBorrow)&&cur.aRemoteLoss<0.20&&tierFor===1&&
      quality!==null&&quality>=1&&videoProgress&&canSendCamera()&&!cur.videoCpuLimited&&health.audio.freshPlayout&&
      !health.audio.queuePressure&&!health.audio.lossPressure&&!health.pairChanged&&cur.pair==="succeeded"&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&health.voice.measuredWireBps>0;
    // A wide, proven voice path can stay stuck on tier zero when each
    // fresh report has modest packet loss. Readmit only the bounded base
    // picture: never use this evidence for ordinary promotion or probing.
    // A verified repair can leave a historic severe RR in the speech
    // hold while current reports have only sub-severe loss. Keep the hold
    // for voice, probing and HD. The *existing* 24k picture admission may
    // earn current proof on that same selected route, even at tier one
    // when the measured reserve fits. A fresh severe/echoed report is not
    // such proof; this does not relax the severe-loss cut.
    // A sub-severe echo neither establishes nor advances a current
    // repair proof. But it must not erase a preceding independent report
    // when the same audio sender provides fresh actual uplink receipts
    // on that verified route. Severe echoes and any lost proof still
    // discard the window; only fresh independent RR increments it.
    // Current-route ingress over 400 ms can distinguish a modest held
    // loss fraction from a fresh deteriorating uplink. The 3–5% case
    // still requires actual measured packet delivery; it only preserves
    // an already earned independent proof window, never increments it.
    const repairMotion=receipt?.motionIngress;
    const verifiedRepairMotion=!!repaired&&repaired.pairId===selectedPairId&&
      repairMotion&&repairMotion.since>=repaired.at&&repairMotion.windows>=2&&
      repairMotion.at-repairMotion.since>=400&&repairMotion.sent>=12&&
      repairMotion.received<=repairMotion.sent&&repairMotion.received/repairMotion.sent>=0.92&&
      now>=repairMotion.at&&now-repairMotion.at<=450;
    const calmRepairEcho=cur.aRemoteEcho&&cur.aRemoteLoss!==null&&
      (cur.aRemoteLoss<0.03||(cur.aRemoteLoss<0.05&&verifiedRepairMotion))&&
      voiceFirstReports>0&&now>=voiceFirstReportAt&&now-voiceFirstReportAt<=2400&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&fast&&fast.windows>=2&&
      fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&fast.since>=repaired?.at&&
      now>=fast.at&&now-fast.at<=450;
    const repairedModerate=!!repaired&&repaired.pairId===selectedPairId&&now>=repaired.at&&
      !health.pairChanged&&(!cur.aRemoteEcho||calmRepairEcho)&&severeLossTicks===0&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05;
    // A repair-driven video tier ceiling (1..3) constrains resolution,
    // not the already admitted 24k floor. Treating every ceiling below
    // four as a prohibition blacked out a flowing camera even with
    // sufficient speech reserve. Retain only the exact existing picture
    // with current encoded progress and recent clean video feedback;
    // it supplies no new admission or promotion proof.
    const retainedCappedBase=voiceFirstPicture&&quality===1&&qualityVideoCap===24000&&
      !qualityProbing&&!smallPicture&&videoLossCap>=1&&videoLossCap<4&&videoProgress&&
      lastSentVideoAt===now&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01;
    const vfRecvSpeech=cur.inboundPacketInterval?.received,vfMissSpeech=cur.inboundPacketInterval?.lost;
    const vfProvedInboundInterval=cur.inboundPacketInterval?.exact&&cur.inboundPacketInterval.elapsed>=700&&cur.inboundPacketInterval.elapsed<=1500&&
      Number.isInteger(vfRecvSpeech)&&vfRecvSpeech>=10&&Number.isInteger(vfMissSpeech)&&vfMissSpeech>=0&&
      vfMissSpeech/(vfRecvSpeech+vfMissSpeech)<=0.08&&prev&&cur.oA>prev.oA&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&
      Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10&&
      Number.isFinite(health.neteq?.last?.concealedTotalPct)&&health.neteq?.last.concealedTotalPct<10&&
      health.neteq?.last?.discarded===0;
    const vfModerateReceive=health.audio.lossPressure&&!health.audio.lossUncertain&&vfProvedInboundInterval;
    const vfReceiveConcealmentOk=vfProvedInboundInterval&&vfMissSpeech>0;
    const vfMeasuredUplink=(!!repairMotion&&repairMotion.windows>=2&&repairMotion.sent>=12&&
        repairMotion.at-repairMotion.since>=400&&repairMotion.received<=repairMotion.sent&&
        repairMotion.received/repairMotion.sent>=0.92&&now>=repairMotion.at&&now-repairMotion.at<=450)||
      (!!receipt?.publisherMotion&&receipt.publisherMotion.sent>=12&&
        receipt.publisherMotion.received<=receipt.publisherMotion.sent&&
        receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
        now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450);
    const vfFreshHeldClean=cur.aRemoteEcho&&receipt?.merge?.raw===0&&Number.isInteger(receipt.merge.heldSerial)&&receipt.merge.heldSerial>0&&
      Number.isFinite(receipt.merge.observedAt)&&now>=receipt.merge.observedAt&&now-receipt.merge.observedAt<=1500&&vfMeasuredUplink;
    const vfHeldSubSevere=!!receipt?.merge&&Number.isInteger(receipt.merge.heldSerial)&&receipt.merge.heldSerial>0&&
      Number.isInteger(receipt.merge.raw)&&receipt.merge.raw>=0&&receipt.merge.raw/256<0.05&&
      cur.aRemoteLoss!==null&&Math.abs(cur.aRemoteLoss-receipt.merge.merged/256)<1e-8&&
      Number.isFinite(receipt.merge.observedAt)&&now>=receipt.merge.observedAt&&now-receipt.merge.observedAt<=1500&&
      vfMeasuredUplink&&(cur.vRemoteLoss===null||cur.vRemoteLoss<0.04);
    const vfBorderlineDelivery=severeLossTicks<=1&&!cur.aRemoteEcho&&cur.aRemoteLoss!==null&&cur.aRemoteLoss>=0.05&&cur.aRemoteLoss<0.08&&!!receipt?.publisherMotion&&receipt.publisherMotion.sent>=12&&receipt.publisherMotion.received<=receipt.publisherMotion.sent&&receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450&&(cur.vRemoteLoss===null||cur.vRemoteLoss<0.01);
    const vfRouteFreshUplink=(!!repairMotion&&repairMotion.windows>=2&&repairMotion.sent>=12&&
        repairMotion.at-repairMotion.since>=400&&repairMotion.received<=repairMotion.sent&&
        repairMotion.received/repairMotion.sent>=0.92&&now>=repairMotion.at&&now-repairMotion.at<=450&&
        (!repaired||repairMotion.since>=repaired.at))||
      (!!receipt?.publisherMotion&&receipt.publisherMotion.sent>=12&&
        receipt.publisherMotion.received<=receipt.publisherMotion.sent&&
        receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
        now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450&&
        (!repaired||receipt.publisherMotion.since>=repaired.at));
    const vfProvedEcho=cur.aRemoteEcho&&severeLossTicks===0&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&
      vfRouteFreshUplink&&(cur.vRemoteLoss===null||cur.vRemoteLoss<0.08);
    const currentSubSevereSpeech=((severeLossTicks===0&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05)||vfBorderlineDelivery||vfHeldSubSevere)&&(!cur.aRemoteEcho||vfFreshHeldClean||vfProvedEcho||vfHeldSubSevere)&&vfMeasuredUplink;
    const singleConsentCheck=cur.pair==="in-progress"&&prev?.pair==="succeeded"&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&!health.pairChanged;
    const voiceFirstSpeechProof=directMedia&&!screenSender&&(quality===0||voiceFirstPicture)&&outboundLevel>0&&
      (outboundLevel<4||repairedModerate||currentSubSevereSpeech)&&
      (tierFor>=2||((repairedModerate||vfMeasuredUplink)&&(tierFor>=1||lowVideo)))&&
      validBwe&&bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000&&
      cur.aRemoteLoss!==null&&(cur.aRemoteLoss<0.05||vfBorderlineDelivery||vfHeldSubSevere)&&
      (cur.pair==="succeeded"||(singleConsentCheck&&vfMeasuredUplink&&cur.aRemoteLoss<0.08))&&cur.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&!health.pairChanged&&!document.hidden&&
      canSendCamera()&&!cur.videoCpuLimited&&!health.audio.queuePressure&&
      (!health.audio.lossPressure||vfModerateReceive)&&
      health.audio.freshPlayout&&(health.neteq?.last?.concealedPct<5||vfReceiveConcealmentOk)&&
      health.voice.measuredWireBps>0&&receipt?.flowing>=2;
    // Loss/repair may legitimately hold a paused camera below a visual
    // ceiling for six seconds. That ceiling is not evidence that the
    // *speech* path is still unproven. Accumulate the SAME independent
    // voice-first proof during the hold only on the verified route, with
    // current actual SFU ingress from the same audio sender. The visual
    // ceiling remains in force; only its own bounded floor may recover with
    // a fresh current zero video report below. A
    // changed sender, missing/stale ingress, severe report or local
    // pressure discards the overlapping proof, never grants a probe.
    const overlapIngress=!!repaired&&((fast&&fast.windows>=2&&fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&
        fast.since>=repaired.at&&now>=fast.at&&now-fast.at<=450)||
      verifiedRepairMotion||
      (!!receipt?.publisherMotion&&receipt.publisherMotion.since>=repaired.at&&
        receipt.publisherMotion.sent>=12&&receipt.publisherMotion.received<=receipt.publisherMotion.sent&&
        receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
        now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450));
    const currentOverlapEvidence=voiceFirstSpeechProof&&quality===0&&repairedModerate&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&overlapIngress&&
      Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300;
    const cappedSpeechProof=currentOverlapEvidence&&videoLossCap<4;
    // A reduced visual *ceiling* does not forbid its lowest tier. On a
    // verified repaired route a paused camera cannot produce new clean
    // picture counters, but the subscriber may already have published a
    // zero-loss report on that route. Require its original current age,
    // a configured same camera, and the same accumulated independent
    // speech proof; a stale/unknown/adverse video report still waits for
    // the visual hold to expire. This never clears the video ceiling
    // or the speech hold, and cannot grant a probe or higher tier.
    const cappedRecoveryFloor=cappedSpeechProof&&!decisionGap&&
      cur.vRemoteLoss===0&&Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&
      now-cur.vRemoteAgeMs>=repaired.at&&cur.aRemoteFresh&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    const vfCappedFloor=(quality===0||(voiceFirstPicture&&quality===1&&qualityVideoCap===24000))&&videoLossCap>=1&&vfMeasuredUplink&&(cur.vRemoteLoss===null||cur.vRemoteLoss<0.08);
    const voiceFirstCandidate=voiceFirstSpeechProof&&(videoLossCap===4||retainedCappedBase||cappedRecoveryFloor||vfCappedFloor);
    // At the exact transition out of a visual hold, do not hand the old
    // proof to a replacement audio sender or to a different verified repair.
    // The ordinary candidate does not otherwise require fast receipts.
    const overlapRetired=!!voiceFirstOverlapOwner&&(!currentOverlapEvidence||
      voiceFirstOverlapOwner.sender!==cur.audioSender||voiceFirstOverlapOwner.repair!==repaired||
      voiceFirstOverlapOwner.pairId!==selectedPairId);
    if(cappedSpeechProof)voiceFirstOverlapOwner={sender:cur.audioSender,repair:repaired,pairId:selectedPairId};
    else voiceFirstOverlapOwner=null;
    const priorVoiceFirstSince=!outboundLevel&&voiceFirstReports>=3&&voiceFirstSince>0&&
      now>=voiceFirstReportAt&&now-voiceFirstReportAt<=2400?voiceFirstSince:0;
    const accumulateVoiceProof=voiceFirstCandidate||cappedSpeechProof;
    health.quality.visualHoldSpeechProof=!!cappedSpeechProof;
    // Stage 1d: the return proof belongs to the speech path, not to the picture.
    // If the freshly returned picture is dropped again for a non-severe reason
    // inside its first RTCP RR interval, keep the proof it returned with, so the
    // next return does not have to re-earn three reports from zero. Current
    // severe speech (>=8%), a retired overlap owner, or an expired proof window
    // still clears it.
    const keepReturnProof=!!baseReturnProof&&baseReturnAt>0&&now>=baseReturnAt&&now-baseReturnAt<=1500&&
      !overlapRetired&&!(cur.aRemoteLoss!==null&&cur.aRemoteLoss>=0.08)&&
      now>=baseReturnProof.reportAt&&now-baseReturnProof.reportAt<=2400;
    if(overlapRetired||!accumulateVoiceProof||now<voiceFirstReportAt||now-voiceFirstReportAt>2400){
      if(keepReturnProof&&voiceFirstReports<baseReturnProof.reports){
        voiceFirstSince=baseReturnProof.since;voiceFirstReportAt=baseReturnProof.reportAt;
        voiceFirstReports=baseReturnProof.reports;
      }else if(!keepReturnProof){
        voiceFirstSince=voiceFirstReportAt=voiceFirstReports=0;
      }
    }
    if(accumulateVoiceProof&&(cur.aRemoteFresh||vfFreshHeldClean||vfHeldSubSevere)){
      voiceFirstSince=voiceFirstSince||now;voiceFirstReportAt=now;
      voiceFirstReports=Math.min(4,voiceFirstReports+1);
    }else if(accumulateVoiceProof&&vfProvedEcho&&voiceFirstSince>0){
      voiceFirstReportAt=now;
    }
    // Before the first bitrate decision the live sender may already be
    // delivering camera frames. A first moderate speech report on a wide
    // path must not treat that camera as a new probe or blank it outright.
    // A throttled sender already emitting frames can use the same reduced
    // picture at tier 1 or in a measured 32k residual at tier zero if it
    // has clean video feedback. A 230k path can afford the existing 24k
    // picture after ~109k encrypted speech, but cannot afford the regular
    // 100k tier. This is only initial admission: unprimed cameras and
    // repaired paths still need their own proof. Severe speech loss
    // continues to stop the picture.
    const primedLowStartup=(tierFor===1||(tierFor===0&&lowVideo))&&startupPrimedTrack&&settledPath&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track===startupPrimedTrack)&&
      !repaired&&lastHandoverAt===null&&now-startedAt<=8000&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01;
    // A throttled encoder and independent receiver report need not advance
    // in the same getStats sample. One recent same-track picture is evidence
    // for retention, not renewed admission after a stall or route change.
    // Video and speech reports are independent RTCP streams. A recent
    // clean video RR on the same live sender may precede the fresh speech
    // report by one stats interval. Require the RR object still exists
    // (primedLowStartup), bounded actual progress and the original track;
    // a missing, adverse or stale video report is never renewed by audio.
    const recentPrimedPicture=primedLowStartup&&!decisionGap&&lastSentVideoAt>0&&lastCleanVideoAt>0&&
      now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      cur.aRemoteFresh&&!cur.aRemoteEcho&&!health.pairChanged;
    // Loss-profile traces: the first 5.47–6.25% RR at call startup blanked
    // the already primed 24k sender, even with 24/25 independently received
    // uplink packets, zero video RR loss and a 109k speech wire on a 250k
    // path. Do not start a camera or clear the severe speech hold. Retain
    // only this already flowing thumbnail for one borderline first report;
    // another adverse RR, missing receipt, or local voice pressure stops it.
    const startupReceiptReady=directMedia&&!screenSender&&validBwe&&primedLowStartup&&
      (quality===null||(quality===1&&qualityVideoCap===24000&&!qualityProbing&&!smallPicture))&&
      !decisionGap&&!document.hidden&&!health.pairChanged&&(!cur.aRemoteEcho||repeatedBorrow)&&cur.audioSender&&cur.audioSender===prev?.audioSender&&
      cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      canSendCamera()&&!cur.videoCpuLimited&&health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      health.neteq?.last?.concealedPct<5&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&lastCleanVideoAt>0&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      fast&&fast.windows>=2&&fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&fast.since>=startupPrimeAt&&
      now>=fast.at&&now-fast.at<=450&&health.voice.measuredWireBps>0&&
      bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000;
    const firstBorderline=!!startupReceiptReady&&quality===null&&outboundLevel===4&&cur.aRemoteFresh&&
      firstAdverseReport&&severeLossTicks===1&&cur.aRemoteLoss>=0.05&&cur.aRemoteLoss<0.08&&
      !Number.isFinite(cur.aRemotePriorAt);
    if(firstBorderline)startupBorderlineHold={track:startupPrimedTrack,reportAt:now,until:now+3000,borrowedHeld:borrowReady?borrowed.heldSerial:null};
    const startupHold=startupBorderlineHold;
    const sameFirstBorderline=!!startupHold&&cur.aRemoteLoss>=0.05&&cur.aRemoteLoss<0.08&&now-startupHold.reportAt<=1500&&
      ((severeLossTicks===1&&lastOutboundLossPressureAt===startupHold.reportAt)||
       (repeatedBorrow&&startupHold.borrowedHeld===borrowed.heldSerial));
    const cleanAfterBorderline=!!startupHold&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&
      lastOutboundLossPressureAt===startupHold.reportAt&&now>=startupHold.reportAt;
    const startupReceiptPicture=!!startupHold&&!!startupReceiptReady&&startupHold.track===startupPrimedTrack&&
      now<=startupHold.until&&(sameFirstBorderline||cleanAfterBorderline);
    if(!startupReceiptPicture)startupBorderlineHold=null;
    health.quality.startupBorderlineReceipt=startupReceiptPicture;
    const startupFlow=directMedia&&!screenSender&&validBwe&&outboundLevel>0&&outboundLevel<4&&
      (tierFor>=2||primedLowStartup)&&bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+32000&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&cur.vRemoteLoss!==null&&
      (lastSentVideoAt===now||recentPrimedPicture)&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&!health.pairChanged&&!document.hidden&&
      canSendCamera()&&!cur.videoCpuLimited&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      ((health.audio.freshPlayout&&(health.neteq?.last?.concealedPct<5||vfReceiveConcealmentOk))||
        (quality===null&&primedLowStartup&&lastConfirmedPlayoutAt===null&&cur.oA>0&&!health.neteq?.last))&&
      health.voice.measuredWireBps>0;
    const cleanStartupVideo=cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.04;
    // Keep an already running 24k picture over ONE moderate video report,
    // never start one from it. Only with low speech loss, current
    // playout, voice reserve and recent SFU flow; a second fresh report,
    // stale evidence or any speech pressure ends the exception.
    const shortVideoGrace=startupFlow&&!cleanStartupVideo&&cur.vRemoteLoss<0.05&&
      voiceFirstPicture&&quality===1&&qualityVideoCap===24000&&now<startupBaseUntil&&
      cur.aRemoteLoss<0.03&&receipt?.flowing>=1;
    let holdStartupVideo=false;
    if(shortVideoGrace){
      if(!startupVideoGraceAt&&cur.vRemoteFresh&&cur.aRemoteFresh){
        startupVideoGraceAt=now;holdStartupVideo=true;
      }else if(startupVideoGraceAt&&!cur.vRemoteFresh&&now-startupVideoGraceAt<=1500)holdStartupVideo=true;
    }
    const admitStartupVideo=startupFlow&&(cleanStartupVideo||holdStartupVideo);
    if(!admitStartupVideo)startupBaseUntil=0;
    else if(quality===null&&cur.aRemoteFresh&&now-startedAt<=8000&&!startupBaseUntil)startupBaseUntil=now+6000;
    const startupBase=admitStartupVideo&&now<startupBaseUntil;
    const historicSevere=outboundLevel>=4;
    const repairProofNeeded=historicSevere||tierFor<2;
    const vfBoundedEchoReturn=vfProvedEcho&&voiceFirstSince>0&&voiceFirstReports>=1&&now-voiceFirstSince>=5000;
    const currentRepairProof=(repairedModerate||currentSubSevereSpeech)&&(voiceFirstReports>=3||vfBoundedEchoReturn)&&
      (voiceFirstPicture||cur.aRemoteFresh||vfFreshHeldClean||vfProvedEcho||vfHeldSubSevere)&&(!historicSevere||now-lastOutboundSevereAt>=3000||(vfMeasuredUplink&&cur.aRemoteLoss!==null&&(cur.aRemoteLoss<0.05||vfHeldSubSevere)&&(voiceFirstReports>=3||vfBoundedEchoReturn)));
    const resumeBase=voiceFirstCandidate&&cur.aRemoteLoss!==null&&(cur.aRemoteLoss<0.08||vfHeldSubSevere)&&voiceFirstSince>0&&now-voiceFirstSince>=3000&&
      (!calmRepairEcho||voiceFirstPicture||vfProvedEcho)&&(!repairProofNeeded||currentRepairProof);
    health.quality.floorCapRetained=retainedCappedBase&&resumeBase;
    health.quality.cappedRecoveryFloor=!!cappedRecoveryFloor&&resumeBase;
    const retainLow=!qualityProbing&&!smallPicture&&residual>=32000&&
      (recoveringPicture||lossLowHold||((outboundLevel===2||keepPicture)&&quality===1&&tierFor<=1));
    // The existing voice-first 24k picture must not bypass the verified
    // repair exception and fall straight to audio-only. Keep that same
    // picture without clearing the speech hold or permitting promotion.
    health.quality.historicHandoverReceipt=historicHandoverReceipt&&recoveringPicture&&retainLow;
    health.quality.firstCleanHandoverReceipt=health.quality.historicHandoverReceipt&&hold?.cleanOnly===true;
    health.quality.repairEchoCarried=!!calmRepairEcho&&voiceFirstCandidate;
    const retainRepairedBase=voiceFirstPicture&&(cleanAfterRepair||historicHandoverReceipt)&&recoveringPicture&&retainLow;
    const retainBorrowedBase=settledPath&&voiceFirstPicture&&repeatedBorrow&&lossLowHold&&retainLow;
    // One continuity rule for an already admitted direct camera. The
    // normal speech hold remains severe: this is retention of 24k only,
    // never admission from black, a bitrate probe, or a wider picture.
    // Independently measured delivery through the current SFU can show
    // 5–8% random loss without a congestion/voice starvation episode.
    // Require a substantial fresh interval, current encoded motion and
    // clean video feedback, full speech reserve plus RTP framing under a
    // 85% budget (75% for faster cadence), and no local loss/queue pressure. Missing proof,
    // sender/route changes, or actual severe loss stop the exception.
    // The previous clean ingress interval is never new motion, repair or
    // admission evidence. It may preserve only the existing picture while
    // the current RR and independent direction are actually clean.
    // A sub-percent echoed RR may hold the old loss pressure without
    // describing new harm. Only an authenticated actual-write receipt
    // matching that tiny fraction, from a clean publisher leg, may carry
    // existing 24k motion at the original deadline. The severe hold is
    // deliberately ineligible for this echoed observation.
    const calmLowEcho=cur.aRemoteEcho&&outboundLevel===1&&cleanReports>=2&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&receipt?.merge?.raw===0&&receipt.merge.heldSerial>0&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&Math.abs(cur.aRemoteLoss-receipt.merge.merged/256)<1e-8&&
      Number.isFinite(receipt.merge.observedAt)&&now>=receipt.merge.observedAt&&now-receipt.merge.observedAt<=1500&&
      (!direction||direction.fraction===0||direction.fraction===receipt.merge.merged&&direction.serial===receipt.merge.heldSerial);
    const independentBoundary=cur.aRemoteFresh&&cleanReports>=2&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      (!direction||direction.fraction===0)&&fast&&fast.windows>=2&&fast.sent>=8&&
      Math.abs(fast.received-fast.sent)<=1&&now>=fast.at&&now-fast.at<=450;
    const boundaryMotion=quality===1&&qualityVideoCap===24000&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
      ((!cur.aRemoteEcho&&direction?.fraction===0)||independentBoundary||calmLowEcho)?receipt.retainedMotionIngress:null;
    const pubMotionFallback=cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&
      receipt?.publisherMotion&&receipt.publisherMotion.sent>=12&&
      receipt.publisherMotion.at-receipt.publisherMotion.since>=400&&
      receipt.publisherMotion.received<=receipt.publisherMotion.sent&&
      receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
      now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450?
      {...receipt.publisherMotion,windows:2}:null;
    const motion=receipt?.motionIngress??boundaryMotion??pubMotionFallback;
    const canonicalRouteSince=repaired?repaired.at:0;
    const deliveryEvidence=mediaArbiter.readPublisherDelivery({
      now,routeSince:repaired?repaired.at:null,routeMatches:!repaired||repaired.pairId===selectedPairId,
      publisherMotion:receipt?.publisherMotion,motionIngress:receipt?.motionIngress,
      fastIngress:receipt?.fast,fallback:motion,
    });
    const motionOverhead=2*8*Math.max(160,health.voice.overheadBytes??160);
    const boundedMotionTrack=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&
      configuredTracks.get(s)===s.track&&s.track.enabled&&s.track.readyState==="live")?.track??null;
    // A held, authenticated subscriber observation can be reported twice
    // without new loss. If the preceding independent RR already proved
    // the same moving base picture, the second publication must not
    // revoke it solely because the stats owner classifies it as an echo.
    // Require actual current exact ingress, raw-zero written RR and the
    // same independent downstream serial. This is a one-interval lease
    // anchored to the prior independent report, not a renewed source of
    // admission, speech relief, or faster cadence.
    const echoFloor=motionFloorProof,echoMerge=receipt?.merge,echoDirection=receipt?.directional;
    const sameMotionOwner=!!echoFloor&&now>=echoFloor.at&&
      echoFloor.pairId===selectedPairId&&echoFloor.repair===repaired&&
      echoFloor.audio===cur.audioSender&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      echoFloor.video===cur.videoSender&&echoFloor.track===boundedMotionTrack&&
      typeof receipt?.publisherGeneration==="bigint"&&typeof receipt?.publisherEpoch==="bigint"&&
      echoFloor.generation===receipt.publisherGeneration&&echoFloor.epoch===receipt.publisherEpoch;
    const sameMotionFloor=sameMotionOwner&&now-echoFloor.at<=1500;
    const currentPublisherMotion=receipt?.publisherMotion;
    const canonicalHeldMotion=!!sameMotionFloor&&!!currentPublisherMotion&&
      Number.isFinite(cur.rtt)&&cur.rtt>=0&&cur.rtt<=0.5&&
      currentPublisherMotion.since-Math.max(100,cur.rtt*1000)>=echoFloor.motionAt&&
      currentPublisherMotion.received===currentPublisherMotion.sent&&now>=currentPublisherMotion.at&&now-currentPublisherMotion.at<=450&&
      !health.audio.lossPressure&&(!repaired||currentPublisherMotion.since-Math.max(100,cur.rtt*1000)>=repaired.at);
    // A held observation and a *current* directional RR have distinct
    // lifetimes. An already admitted camera may retain its floor through
    // the original authenticated moderate held observation (SFU 5000ms)
    // with an exact new raw-zero write, current numeric speech ingress and
    // original track/route. Never treat the historical identity as current
    // downlink evidence, renew the visual lease, or readmit from black.
    const historicalDirection=receipt?.heldDirection;
    const matchingHistorical=sameMotionOwner&&!!historicalDirection&&Number.isFinite(echoFloor.heldObservedAt)&&
      historicalDirection.serial===echoFloor.heldSerial&&historicalDirection.fraction/256===echoFloor.loss&&
      Number.isFinite(historicalDirection.observedAt)&&historicalDirection.observedAt<=echoFloor.heldObservedAt&&
      now>=historicalDirection.observedAt&&now-historicalDirection.observedAt<5000&&
      now>=echoFloor.heldObservedAt&&now-echoFloor.heldObservedAt<5000&&
      Number.isFinite(historicalDirection.receivedAt)&&historicalDirection.observedAt<=historicalDirection.receivedAt&&
      now>=historicalDirection.receivedAt&&now-historicalDirection.receivedAt<=450&&
      (!echoDirection||echoDirection.serial===historicalDirection.serial&&echoDirection.fraction===historicalDirection.fraction);
    // The full independent loss hold is unchanged. An identical held
    // 5-8% subscriber observation is also not a SECOND severe interval.
    // Only the actual previously admitted measured picture may retain it.
    const retainedModerateEcho=(sameMotionFloor||matchingHistorical)&&cur.aRemoteEcho&&
      cur.aRemoteLoss===echoFloor.loss&&cur.aRemoteLoss>0&&cur.aRemoteLoss<0.08&&
      (cur.aRemoteLoss>=0.01||canonicalHeldMotion||(matchingHistorical&&!!currentPublisherMotion&&currentPublisherMotion.sent>=12&&currentPublisherMotion.received===currentPublisherMotion.sent&&now>=currentPublisherMotion.at&&now-currentPublisherMotion.at<=450&&!health.audio.lossPressure))&&
      Number.isInteger(echoFloor.heldSerial)&&echoFloor.heldSerial>0&&
      echoMerge?.publisherGeneration===receipt.publisherGeneration&&echoMerge.publisherEpoch===receipt.publisherEpoch&&
      echoMerge.raw===0&&Number.isInteger(echoMerge.heldSerial)&&echoMerge.heldSerial>0&&
      Number.isInteger(echoMerge.reportSerial)&&echoMerge.reportSerial>0&&
      Math.abs(echoMerge.merged/256-cur.aRemoteLoss)<1e-8&&Number.isFinite(echoMerge.observedAt)&&
      now>=echoMerge.observedAt&&now-echoMerge.observedAt<=450&&
      (matchingHistorical&&historicalDirection.serial===echoMerge.heldSerial&&historicalDirection.fraction===echoMerge.merged||
       sameMotionFloor&&echoDirection?.serial===echoMerge.heldSerial&&echoDirection.serial===echoFloor.heldSerial&&
       echoDirection.fraction===echoMerge.merged&&Number.isFinite(echoDirection.observedAt)&&
       echoDirection.observedAt<=echoFloor.at&&now-echoDirection.observedAt<=1500&&
       Number.isFinite(echoDirection.receivedAt)&&echoDirection.observedAt<=echoDirection.receivedAt&&
       now>=echoDirection.receivedAt&&now-echoDirection.receivedAt<=450)&&
      (!!receipt.motionIngress&&receipt.motionIngress.sent>=12&&receipt.motionIngress.received<=receipt.motionIngress.sent&&receipt.motionIngress.received/receipt.motionIngress.sent>=0.92||
       !!currentPublisherMotion&&currentPublisherMotion.sent>=12&&currentPublisherMotion.received===currentPublisherMotion.sent&&now>=currentPublisherMotion.at&&now-currentPublisherMotion.at<=450||
       canonicalHeldMotion);
    // The primed camera already encoded and sealed frames BEFORE the
    // controller's first tier assignment. Treat that exact still-live
    // track as an existing bounded picture, not an unstarted camera.
    // Current startup receipt and encoded-frame proof are mandatory.
    // The one-shot startup observation can be missed: when the first sealed
    // frame arrives after the 1500 ms priming window, the late proof also
    // needs a unique stats sender identity, which is unavailable whenever
    // that identity cannot be formed. The primed sender itself is still the
    // owner: it is bound to the exact sender object and track, and recent
    // encoded AND sealed progress on it is direct evidence that this camera
    // is an existing flowing picture, not an unstarted one.
    const primedFlowing=!startupPrimeObserved&&startupPrimedSender!==null&&quality===null&&
      now-startedAt<=8000&&prev&&prev.at>=startupPrimeAt&&now-prev.at>=700&&now-prev.at<=1500&&
      cur.sealedVideo>prev.sealedVideo&&cur.hasEncodedCounter&&prev.hasEncodedCounter&&cur.framesEncoded>prev.framesEncoded&&
      !health.pairChanged&&lastHandoverAt===null&&!pc.__ucrRecoveredPath&&!document.hidden&&
      (cur.primeVideoSender===null&&prev.primeVideoSender===null||
        !!cur.primeVideoSender&&cur.primeVideoSender===prev.primeVideoSender)&&
      pc.getSenders().some(s=>s===startupPrimedSender&&!s.__ucrScreen&&s.track===startupPrimedTrack);
    const primedMotion=quality===null&&primedLowStartup&&(startupPrimeObserved||primedFlowing)&&
      motion&&motion.since>=startupPrimeAt&&cur.sealedVideo>startupPrimeSealed&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track===startupPrimedTrack&&s.track.enabled&&s.track.readyState==="live");
    const existingMotion=quality===1&&qualityVideoCap>=24000&&qualityVideoCap<=100000&&!qualityProbing&&!smallPicture&&boundedMotionTrack;
    // The verified new route can carry a 24k picture despite a modest
    // remote video RR. A tier-3 ceiling is a reduction of the maximum
    // resolution, not a veto of tier 1. This only retains an already
    // configured sending track with new encoded progress and a fresh
    // same-route RR plus measured SFU speech ingress. A ceiling of 1/2,
    // a severe speech report, new/paused camera or stale proof is excluded.
    const cappedRepairMotion=existingMotion&&repairedModerate&&verifiedRepairMotion&&
      videoLossCap>=3&&now-repaired.at<=15000&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.04&&Number.isFinite(cur.vRemoteAgeMs)&&
      cur.vRemoteAgeMs<=1500&&now-cur.vRemoteAgeMs>=repaired.at&&
      lastSentVideoAt===now&&lastSentVideoAt>=repaired.at;
    // Stage 1d: a camera that has just returned from tier 0 restarts its encoder
    // from idle. Its first clean (<1%) video RR can only follow the first frames
    // it sends, i.e. up to one full RTCP RR interval later, and the clean video
    // clock from before the pause is stale by construction. Judging the fresh
    // picture by that stale clock dropped it again ~1 s after the return
    // (udp-3-100-1). For one full RR interval after the applied return, actual
    // encoded progress of the returned 24k picture stands in for the clean
    // video clock. Every speech, route, delivery and wire guard still applies,
    // and after that interval the ordinary clean-progress rule decides again.
    const returnedBaseRamp=baseReturnAt>0&&now>=baseReturnAt&&now-baseReturnAt<=1500&&
      existingMotion&&quality===1&&qualityVideoCap===24000&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&lastSentVideoAt>=baseReturnAt;
    // A current sub-4% video observation is a detail constraint, not
    // proof that an already configured 24k picture must stop. Reuse the
    // same sender, recent clean baseline and measured speech reserve.
    // This cannot start a camera, earn cadence or relax severe speech.
    const mildExistingMotion=existingMotion&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      cur.vRemoteLoss>=0.01&&cur.vRemoteLoss<0.04&&videoLossCap>=3&&
      Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&lastSentVideoAt===now;
    // Stage 1d: a remote video RR fraction describes the subscriber's view of a
    // sparse 24k stream (one missing packet out of a few is already >4%, and a
    // reduced video ceiling follows from it). It is not evidence that the
    // outgoing picture stopped being delivered. On an already flowing 24k base
    // picture the video-feedback guard therefore yields only to measured harm:
    // remote speech no longer healthy (>=5%), local playout/queue trouble, or
    // actual outgoing delivery below 92% in the current SFU motion window.
    // While speech is healthy and outgoing motion is delivered, the bare video
    // fraction (whatever its size) does not stop the picture. This retains an
    // existing picture only: it never admits from black, promotes or probes.
    const flowingOutgoingMotion=!!receipt?.publisherMotion&&receipt.publisherMotion.sent>=12&&
      receipt.publisherMotion.received<=receipt.publisherMotion.sent&&
      receipt.publisherMotion.received/receipt.publisherMotion.sent>=0.92&&
      now>=receipt.publisherMotion.at&&now-receipt.publisherMotion.at<=450&&
      (!repaired||!(receipt.publisherMotion.since<repaired.at));
    const deliveredExistingMotion=existingMotion&&quality===1&&qualityVideoCap===24000&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&
      cur.vRemoteLoss!==null&&videoLossCap>=1&&
      Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&flowingOutgoingMotion;
    // Independently sampled counters sometimes rebuild after an isolated
    // dropped receipt or a one-packet boundary surplus. Do not equate that
    // absence of an aggregate with a new camera failure. During the next
    // independent exact RR only, the SAME previously admitted floor may
    // use a newly measured contiguous ingress interval. This is bounded
    // by the original evidence's deadline and never starts a stopped
    // encoder, counts an additional clean report, extends an adverse
    // lease, or earns an increased cadence.
    const bridgeSample=receipt?.fast??receipt?.motionSample;
    const floorBridge=sameMotionFloor&&existingMotion&&!receipt?.motionIngress&&
      cur.aRemoteFresh&&!cur.aRemoteEcho&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.03&&
      cur.vRemoteLoss===0&&Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&
      now>=echoFloor.motionAt&&now-echoFloor.motionAt<=1500&&
      echoMerge?.publisherGeneration===receipt.publisherGeneration&&echoMerge.publisherEpoch===receipt.publisherEpoch&&
      Number.isInteger(echoMerge.reportSerial)&&echoMerge.reportSerial>0&&
      echoMerge.raw===echoMerge.merged&&echoMerge.heldSerial===0&&
      Math.abs(echoMerge.raw/256-cur.aRemoteLoss)<1e-8&&Number.isFinite(echoMerge.observedAt)&&
      echoMerge.observedAt>echoFloor.at&&now>=echoMerge.observedAt&&now-echoMerge.observedAt<=450&&
      (!echoDirection||echoDirection.fraction<=echoMerge.raw)&&
      bridgeSample&&Number.isFinite(bridgeSample.since)&&bridgeSample.since>=echoFloor.motionAt&&
      Number.isFinite(bridgeSample.at)&&bridgeSample.at>echoFloor.motionAt&&now>=bridgeSample.at&&now-bridgeSample.at<=450&&
      Number.isInteger(bridgeSample.sent)&&bridgeSample.sent>=6&&Number.isInteger(bridgeSample.received)&&
      bridgeSample.received<=bridgeSample.sent+1&&bridgeSample.received/bridgeSample.sent>=0.92&&
      (!repaired||bridgeSample.since>=repaired.at);
    const cleanPacingBridge=sameMotionFloor&&existingMotion&&!receipt?.motionIngress&&
      !cur.aRemoteEcho&&cur.aRemoteLoss===0&&cur.vRemoteLoss===0&&cleanReports>=2&&
      Number.isFinite(cur.aRemoteAgeMs)&&cur.aRemoteAgeMs<=1500&&
      Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&
      now>=echoFloor.motionAt&&now-echoFloor.motionAt<=1500&&
      echoMerge?.publisherGeneration===receipt.publisherGeneration&&echoMerge.publisherEpoch===receipt.publisherEpoch&&
      Number.isInteger(echoMerge.reportSerial)&&echoMerge.reportSerial>0&&
      echoMerge.raw===0&&echoMerge.merged===0&&echoMerge.heldSerial===0&&
      Number.isFinite(echoMerge.observedAt)&&now>=echoMerge.observedAt&&now-echoMerge.observedAt<=1500&&
      (!echoDirection||echoDirection.fraction===0);
    const independentMotion=deliveryEvidence.valid(motion)&&motion.windows>=2&&motion.sent>=12&&
      motion.at-motion.since>=400&&motion.received<=motion.sent&&motion.received/motion.sent>=0.92&&
      (deliveryEvidence.source!=="publisher"||deliveryEvidence.publisherCurrent);
    // Incoming packet loss is not evidence that our outgoing encoder is
    // consuming the speech reservation. The 5%/180ms trace showed
    // fresh authenticated playout and no audible concealment while the
    // local loss flag remained active; this guard can blank the floor.
    // Preserve that
    // flag and every new-camera/promotion/probe restriction. Only the exact
    // already flowing camera may retain its applied floor while the SAME
    // receiver supplies a fresh moderate (<=8%) observed packet interval,
    // intact authenticated output, and independent current outgoing motion.
    const receivedSpeech=cur.inboundPacketInterval?.received,missingSpeech=cur.inboundPacketInterval?.lost;
    const receiveSpeechFloor=!!existingMotion&&independentMotion&&moderateRecvEval.moderateOk&&
      cur.oA>prev.oA&&health.neteq?.last?.discarded===0;
    const publisherDelivered=deliveryEvidence.publisherCurrent;
    const moderateReceiveBase=!!existingMotion&&quality===1&&qualityVideoCap===24000&&
      (independentMotion||publisherDelivered)&&moderateRecvEval.moderateOk;
    const ewmaRemoteSpeechLoss=speechHistory?.loss??null;
    const sending24kCamera=quality===1&&qualityVideoCap===24000&&!!boundedMotionTrack&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500;
    const arbiterActive24k=!!existingMotion&&sending24kCamera;
    // A reduced floor is not a new low-quality admission owner. It remains
    // tied to an actually applied camera, exact track, senders, route and
    // intent epoch, and loses authority on any replacement or interruption.
    const constrainedOwned=!!constrainedFloorOwner&&quality===1&&qualityVideoCap===constrainedFloorOwner.cap&&
      !!boundedMotionTrack&&boundedMotionTrack===constrainedFloorOwner.track&&selectedPairId===constrainedFloorOwner.pair&&
      repaired===constrainedFloorOwner.repair&&parameterEpoch===constrainedFloorOwner.parameterEpoch&&
      cur.audioSender===constrainedFloorOwner.audio&&cur.videoSender===constrainedFloorOwner.video&&
      !health.pairChanged&&!document.hidden&&canSendCamera();
    if(constrainedFloorOwner&&!constrainedOwned)constrainedFloorOwner=null;
    // ICE checks can span several samples after a verified handover. Only
    // retain a flowing base camera with delivery measured on this path.
    const protectedVoice=ewmaRemoteSpeechLoss>0.02||cur.aRemoteLoss>0.02?28000:0;
    const voiceWireBps=reserve(Math.max(24000,protectedVoice));
    const signals=mediaArbiter.normalizeMetrics({
      now,bwe,voiceWireBps,pairId:selectedPairId,pairChanged:health.pairChanged,repair:repaired,
      pair:cur.pair,ice:cur.ice,dtls:cur.dtls,audioSender:cur.audioSender,videoSender:cur.videoSender,
      previousAudioSender:prev?.audioSender,previousVideoSender:prev?.videoSender,
      playoutHealth:cur.playoutHealth,
      cameraConsent:cur.pair==="in-progress"&&(sending24kCamera||constrainedOwned)?{activeBase:directMedia&&!screenSender&&canSendCamera()&&validBwe&&!health.quality.transformPressure&&
          !qualityProbing&&!smallPicture&&!decisionGap&&!document.hidden&&!cur.videoCpuLimited,
        previousAt:prev?.at,responses:cur.resp,previousResponses:prev?.resp,lastConsentAt,
        freshPlayout:health.audio.freshPlayout,queuePressure:health.audio.queuePressure,
        lossUncertain:health.audio.lossUncertain,receive:cur.inboundPacketInterval,
        concealedPct:health.neteq?.last?.concealedPct,jbMs:health.neteq?.last?.jbMs,
        authenticatedAudioProgress:!!prev&&cur.oA>prev.oA,
        encryptedAudioProgress:!!prev&&cur.aOut>prev.aOut&&cur.sealedAudioBytes>prev.sealedAudioBytes,
        encodedVideoProgress:!!prev&&cur.framesEncoded>prev.framesEncoded&&cur.sealedVideo>prev.sealedVideo,
        remoteFresh:cur.aRemoteFresh,remoteEcho:cur.aRemoteEcho||cur.aRemoteRepeatedHeld===true,remoteLoss:cur.aRemoteLoss}:null,
      publisherMotion:receipt?.publisherMotion,motionIngress:receipt?.motionIngress,fastIngress:receipt?.fast
    },speechHistory,deliveryEvidence);
    // A verified handover can retain an existing picture at 90% delivery.
    // Keep the 92% gate for new pictures and speech recovery.
    const handoverDelivery=signals.inProgress&&signals.routeAlive;
    const handoverInProgress=cur.pair==="in-progress"&&sending24kCamera&&
      repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&
      !!cur.videoSender&&cur.videoSender===prev?.videoSender&&
      (independentMotion||handoverDelivery)&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08&&
      health.audio.freshPlayout&&!health.audio.queuePressure;
    const motionPairOk=cur.pair==="succeeded"||handoverInProgress||signals.activeConsentHold;
    const remoteSpeechSpike=mediaArbiter.evaluateRemoteSpeechSpike({
      sending24kCamera,arbiterActive24k,audioSenderMatches:cur.audioSender===prev?.audioSender,
      outboundLevel,remoteFresh:cur.aRemoteFresh,remoteEcho:cur.aRemoteEcho,
      remoteLoss:cur.aRemoteLoss,ewmaRemoteSpeechLoss,severeLossTicks,
      videoLoss:cur.vRemoteLoss,deliverySource:deliveryEvidence.source,
      deliveryRatio:deliveryEvidence.ratio,publisherDelivered,
      publisherCoversRoute:!repaired||receipt?.publisherMotion?.since>=repaired.at,
      hasPublisherMotion:!!receipt?.publisherMotion,independentMotion,
    });
    const provedSpeechSpike=remoteSpeechSpike.proved;
    const motionFloorBlock=!directMedia||screenSender?"scope":!validBwe?"estimate":
      !(existingMotion||primedMotion)?"camera-owner":
      qualityProbing||smallPicture||decisionGap||document.hidden||health.pairChanged?"decision-context":
      !cur.audioSender||cur.audioSender!==prev?.audioSender||!motionPairOk||cur.dtls!=="connected"||
      (cur.ice!=="connected"&&cur.ice!=="completed")?"route-owner":
      !canSendCamera()||cur.videoCpuLimited?"camera-intent":
      !health.audio.freshPlayout||health.audio.queuePressure||(health.audio.lossPressure&&!receiveSpeechFloor&&!moderateReceiveBase)||
      !Number.isFinite(health.neteq?.last?.concealedPct)||health.neteq?.last.concealedPct>=10||
      !Number.isFinite(health.neteq?.last?.jbMs)||health.neteq?.last.jbMs>=300?"local-speech":
      cur.aRemoteLoss===null||!(cur.aRemoteLoss<0.08||provedSpeechSpike)||!( !cur.aRemoteEcho||
        (calmLowEcho||retainedModerateEcho)&&existingMotion||cappedRepairMotion&&calmRepairEcho||
        repeatedBorrow&&cur.aRemoteLoss<0.05)?"remote-speech":
      cur.vRemoteLoss===null||!(cur.vRemoteLoss<0.01||cappedRepairMotion||mildExistingMotion||deliveredExistingMotion)?"video-feedback":
      !(lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500)||
      !(cappedRepairMotion||returnedBaseRamp||lastCleanVideoAt>0&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500)?"video-progress":
      !(independentMotion||floorBridge||cleanPacingBridge||canonicalHeldMotion&&retainedModerateEcho||
        (!!existingMotion&&quality===1&&qualityVideoCap===24000&&(publisherDelivered||handoverInProgress&&handoverDelivery)&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08))?"motion-sample":
      !(health.voice.measuredWireBps>0&&bwe*0.85>=reserve(primedMotion?Math.max(voiceCap,audioTierBps[tierFor]):voiceCap)+28000+5*motionOverhead)?"wire-reserve":null;
    // One borderline speech report (5%..8%) is a single sample of a lossy
    // path, not proof that the base picture must stop. The grace it earns is
    // owned here and ends at the next independent speech report: a clean one
    // returns the camera to the ordinary rules, another >=5% one is sustained
    // loss and stops the picture. Between those reports the same RR may be
    // republished (echo) without being new evidence either way; that
    // republication keeps the already retained floor only until the original
    // deadline of one report interval. Nothing here admits a stopped camera,
    // promotes, probes, or relaxes the speech hold.
    const borderlineLiveTrack=boundedMotionTrack??pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&
      s.track.enabled&&s.track.readyState==="live")?.track??null;
    const borderlineBand=cur.aRemoteLoss!==null&&cur.aRemoteLoss>=0.05&&cur.aRemoteLoss<0.08;
    const borderlineOwnerSame=!!borderlineBaseHold&&borderlineBaseHold.pairId===selectedPairId&&borderlineBaseHold.repair===repaired&&
      borderlineBaseHold.audio===cur.audioSender&&!!borderlineLiveTrack&&borderlineBaseHold.track===borderlineLiveTrack&&
      !health.pairChanged&&quality===1&&qualityVideoCap===24000;
    if(borderlineBaseHold&&!borderlineOwnerSame)borderlineBaseHold=null;
    const borderlineNextIndependent=!!borderlineBaseHold&&cur.aRemoteFresh&&now>borderlineBaseHold.at;
    // A second consecutive independent report >=5% is sustained loss: the
    // borderline grace never survives it.
    // CI udp-5-180-2 on 05227db8: after the first borderline report kept the
    // flowing 24k base picture (14/256, 10 fps), the next independent report
    // one second later was 15/256. It was still inside the same borderline
    // band, video loss was 0 and SFU motion ingress was 35/37, yet counting
    // reports declared "sustained" loss and blanked the camera for 563 ms.
    // The count of reports is not evidence of harm: random 5% loss produces
    // consecutive 5-8% samples on a path that still carries speech and
    // motion. Loss LEAVING the band (>=8%) is caught by the remote-speech
    // guard above (boundedMotionProof=false); missing delivery, playout,
    // headroom, route or sender proof likewise ends retention. So a repeated
    // independent borderline report is judged by the same ordered proof as
    // the first one, never by its ordinal.
    // A later independent report still inside the borderline band is the
    // same class of evidence as the first one; it keeps the owner record so
    // republications of THAT report stay attributable to the same camera.
    if(borderlineNextIndependent&&!borderlineBand)borderlineBaseHold=null;
    // The echo only excuses the repeated speech report itself. Every guard
    // that follows the speech report in the ordered decision (video
    // feedback, video progress, motion sample, wire reserve) is re-checked
    // here, because the first failed guard would otherwise hide them.
    const borderlineEchoRest=!!existingMotion&&
      !(cur.vRemoteLoss===null||!(cur.vRemoteLoss<0.01||cappedRepairMotion||mildExistingMotion||deliveredExistingMotion))&&
      !(!(lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500)||
        !(cappedRepairMotion||returnedBaseRamp||lastCleanVideoAt>0&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500))&&
      !(!(independentMotion||floorBridge||canonicalHeldMotion&&retainedModerateEcho))&&
      health.voice.measuredWireBps>0&&bwe*0.85>=reserve(voiceCap)+28000+5*motionOverhead;
    // A republication (echo) of a borderline report carries no new loss
    // evidence, whether it repeats the first or a later independent
    // borderline report. It keeps the already retained flowing picture
    // while the same owner holds and every later guard still passes; it
    // never admits a stopped camera. The former one-report/2.5 s lease made
    // the picture depend on RR publication timing rather than on evidence.
    const borderlineEchoContinuation=!!borderlineBaseHold&&borderlineOwnerSame&&!cur.aRemoteFresh&&cur.aRemoteEcho&&borderlineBand&&
      !!existingMotion&&motionFloorBlock==="remote-speech"&&borderlineEchoRest&&
      now>=borderlineBaseHold.at;
    const boundedMotionProof=motionFloorBlock===null||borderlineEchoContinuation;
    const retainMeasuredMotion=boundedMotionProof&&outboundLevel>0&&(videoLossCap===4||cappedRepairMotion||mildExistingMotion||deliveredExistingMotion||returnedBaseRamp);
    cur.motionFloorDecision={block:motionFloorBlock??(outboundLevel===0?"no-pressure":
      retainMeasuredMotion?null:"video-ceiling"),primed:!!primedLowStartup,primeObserved:startupPrimeObserved,
      primeSameTrack:!!startupPrimedTrack&&pc.getSenders().some(s=>s===startupPrimedSender&&s.track===startupPrimedTrack),
      primeSealedProgress:cur.sealedVideo>startupPrimeSealed,primeWindow:!!motion&&motion.since>=startupPrimeAt,
      motionDurationMs:motion&&Number.isFinite(motion.at)&&Number.isFinite(motion.since)?Math.max(0,Math.min(3000,motion.at-motion.since)):null};
    health.quality.measuredMotionRetained=retainMeasuredMotion;
    health.quality.historicalHeldFloor=!!(retainMeasuredMotion&&retainedModerateEcho&&matchingHistorical);
    health.quality.directionalReceiveFloor=!!(retainMeasuredMotion&&receiveSpeechFloor);
    health.quality.motionFloorBridge=!!(retainMeasuredMotion&&floorBridge&&!independentMotion);
    health.quality.publisherMotionRetained=!!(retainMeasuredMotion&&canonicalHeldMotion&&retainedModerateEcho);
    if(retainMeasuredMotion&&existingMotion&&cur.aRemoteFresh&&!cur.aRemoteEcho&&(receipt?.motionIngress||pubMotionFallback)&&independentMotion&&
       cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08&&typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"){
      const held=Number.isInteger(direction?.serial)&&direction.serial>0&&Math.abs(direction.fraction/256-cur.aRemoteLoss)<1e-8&&
        Number.isFinite(direction.observedAt)&&now>=direction.observedAt&&now-direction.observedAt<=1500?direction.serial:null;
      motionFloorProof={at:now,motionAt:motion.at,loss:cur.aRemoteLoss,pairId:selectedPairId,repair:repaired,
        audio:cur.audioSender,video:cur.videoSender,track:boundedMotionTrack,generation:receipt.publisherGeneration,
        epoch:receipt.publisherEpoch,heldSerial:held,heldObservedAt:held===null?null:direction.observedAt};
    }else if(!retainMeasuredMotion||cur.aRemoteFresh&&!floorBridge||cur.aRemoteEcho&&!retainedModerateEcho)motionFloorProof=null;
    if(retainMeasuredMotion&&borderlineBand&&cur.aRemoteFresh&&!cur.aRemoteEcho&&
       (quality===null||borderlineBaseHold)){
      if(!borderlineBaseHold)borderlineBaseHold={at:now,until:now+2500,pairId:selectedPairId,repair:repaired,
        audio:cur.audioSender,track:boundedMotionTrack??borderlineLiveTrack};
    }else if(!retainMeasuredMotion)borderlineBaseHold=null;
    // A sparse 24k camera can report 20% video loss for one missing RTP
    // packet out of five. Keep the existing picture over ONE such report
    // only when the RTCP cumulative counter proves one actual lost packet,
    // current independently measured speech ingress still carries the
    // stream, and the same camera is advancing with safe voice headroom.
    // The video loss ceiling remains tier 1; neither a second bad RR nor
    // missing/changed counters, a new track, a dead camera, or real speech
    // damage can renew this allowance. Never readmit a camera from black.
    const sparseTrack=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track)?.track;
    const interval=receipt?.video;
    const currentVideoDownlink=!!interval&&Number.isFinite(interval.observedAt)&&now>=interval.observedAt&&now-interval.observedAt<=1500&&
      interval.serial>0&&Number.isFinite(cur.rtt)&&cur.rtt>=0&&cur.rtt<=0.5&&
      (!cur.vRemoteFresh||cur.vFreshReports===1&&(!Number.isFinite(cur.vRemotePriorAt)||
        interval.observedAt-Math.max(100,cur.rtt*1000)>cur.vRemotePriorAt))&&
      Math.abs(cur.vRemoteLoss-interval.fraction/256)<1e-8;
    const provenSparse=currentVideoDownlink&&interval.lost===1&&interval.expected>=4&&interval.expected<=12;
    const sparseReady=directMedia&&!screenSender&&validBwe&&existingMotion&&!!sparseTrack&&
      !qualityProbing&&!smallPicture&&!decisionGap&&!document.hidden&&!health.pairChanged&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      canSendCamera()&&!cur.videoCpuLimited&&health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10&&(health.neteq?.last?.discarded||0)===0&&
      Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&!cur.aRemoteEcho&&cur.vRemoteLoss>=0.08&&cur.vRemoteLoss<=0.25&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      lastCleanVideoAt>0&&now>=lastCleanVideoAt&&now-lastCleanVideoAt<=1500&&
      motion&&motion.windows>=2&&motion.sent>=12&&motion.at-motion.since>=400&&motion.received<=motion.sent&&motion.received/motion.sent>=0.92&&
      now>=motion.at&&now-motion.at<=450&&(!repaired||motion.since>=repaired.at)&&
      health.voice.measuredWireBps>0&&bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+28000+5*motionOverhead;
    // The priming operation already sends at most 24k / 5 fps before any
    // RR can arrive. At 5%/180ms, a first 13/256 speech RR and 63/256 or
    // 85/256 video RR made the *first* bitrate decision turn that exact
    // camera off despite 24/25 actual uplink speech packets and an intact
    // local decoder. The denominator of the first video RR may be unknown
    // (even V5 needs a prior subscriber RR). Do not label it a proven
    // sparse loss. Allow one existing startup sample, never a camera
    // admission or additional motion, while the independent speech hold
    // remains intact. A second fresh report, stale/missing ingress, local
    // pressure, or inadequate wire reserve retires the lease.
    const startupVideoIdentity=directMedia&&!screenSender&&validBwe&&(tierFor>=1||lowVideo)&&settledPath&&
      !decisionGap&&!document.hidden&&!health.pairChanged&&!repaired&&lastHandoverAt===null&&
      startupPrimedTrack&&(startupPrimeObserved||primedFlowing)&&now-startedAt<=8000&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track===startupPrimedTrack&&s.track.enabled&&s.track.readyState==="live")&&
      cur.sealedVideo>startupPrimeSealed&&cur.audioSender&&cur.audioSender===prev?.audioSender&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&
      cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      canSendCamera()&&!cur.videoCpuLimited&&!qualityProbing&&!smallPicture&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10&&(health.neteq?.last?.discarded||0)===0&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      motion&&motion.windows>=2&&motion.sent>=12&&motion.at-motion.since>=400&&motion.received<=motion.sent&&
      motion.received/motion.sent>=0.95&&motion.since>=startupPrimeAt&&now>=motion.at&&now-motion.at<=450&&
      health.voice.measuredWireBps>0&&bwe*0.85>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+28000+5*motionOverhead;
    const startupVideoFirst=!!startupVideoIdentity&&quality===null&&cur.aRemoteFresh&&firstAdverseReport&&severeLossTicks===1&&
      !Number.isFinite(cur.aRemotePriorAt)&&cur.aRemoteLoss>=0.05&&cur.aRemoteLoss<0.08&&
      cur.vRemoteFresh&&cur.vFreshReports===1&&!Number.isFinite(cur.vRemotePriorAt)&&cur.vRemoteLoss>=0.08&&cur.vRemoteLoss<=0.34&&
      // A genuine V5 interval proving more than one lost packet is not an
      // uncertainty. Keep its adverse meaning, not this startup bridge.
      (!interval||currentVideoDownlink&&interval.lost===1);
    if(!sparseVideoLossUsed&&startupVideoFirst){
      sparseVideoLossUsed=true;sparseVideoLossHold={at:now,track:startupPrimedTrack,pairId:selectedPairId,
        startupPending:true,audio:cur.audioSender,video:cur.videoSender};
    }
    const startupVideoHold=!!sparseVideoLossHold?.startupPending&&!!startupVideoIdentity&&
      sparseVideoLossHold.track===startupPrimedTrack&&sparseVideoLossHold.pairId===selectedPairId&&
      sparseVideoLossHold.audio===cur.audioSender&&sparseVideoLossHold.video===cur.videoSender&&
      now>=sparseVideoLossHold.at&&now-sparseVideoLossHold.at<=1000&&
      (sparseVideoLossHold.at===now||
        quality===1&&qualityVideoCap===24000&&!cur.aRemoteFresh&&!cur.aRemoteEcho&&!cur.vRemoteFresh)&&
      (!interval||currentVideoDownlink&&interval.lost===1);
    health.quality.startupVideoHold=startupVideoHold;
    if(!sparseVideoLossUsed&&sparseReady&&cur.vRemoteFresh&&(provenSparse||cur.vSinglePacketLoss)){
      sparseVideoLossUsed=true;sparseVideoLossHold={at:now,track:sparseTrack,pairId:selectedPairId};
    }
    const sparseVideoRetained=!!sparseVideoLossHold&&!sparseVideoLossHold.startupPending&&!!sparseReady&&sparseVideoLossHold.track===sparseTrack&&
      sparseVideoLossHold.pairId===selectedPairId&&now>=sparseVideoLossHold.at&&now-sparseVideoLossHold.at<=1000&&
      (!cur.vRemoteFresh||sparseVideoLossHold.at===now);
    if(!sparseVideoRetained&&!startupVideoHold)sparseVideoLossHold=null;
    health.quality.sparseVideoRetained=sparseVideoRetained;
    health.quality.sparseVideoInterval=provenSparse?{serial:interval.serial,expected:interval.expected,lost:interval.lost}:null;
    // Canonical Stage-1 camera arbiter for the bounded 24k base picture.
    // Hard veto: never hold across broken transport, confirmed local audio harm,
    // insufficient wire reserve, or sustained severe remote speech loss.
    const arbiterPairOk=motionPairOk||(singleConsentCheck&&vfMeasuredUplink&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08);
    const arbiterTransportOk=directMedia&&!screenSender&&validBwe&&!decisionGap&&!document.hidden&&!health.pairChanged&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&arbiterPairOk&&
      canSendCamera()&&!cur.videoCpuLimited&&!qualityProbing&&!smallPicture&&
      cur.audioSender&&cur.audioSender===prev?.audioSender;
    const arbiterPlayoutOk=health.audio.freshPlayout&&!health.audio.queuePressure&&
      (!health.audio.lossPressure||vfModerateReceive||receiveSpeechFloor)&&
      Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10;
    const arbiterAudioOk=arbiterPlayoutOk&&((health.neteq?.last?.discarded||0)===0||health.neteq?.last.concealedPct<2);
    const arbiterDirectWireOk=health.voice.measuredWireBps>0&&
      bwe*0.8>=reserve(Math.max(voiceCap,audioTierBps[tierFor]))+28000;
    // A constrained path can drop the Opus uplift in the same decision.
    // Only the base-voice step-down may anticipate mandatory wire savings.
    const basePlan=mediaArbiter.selectVoicePacketization({
      bwe,overheadBytes:health.voice.overheadBytes??160,currentPtime:packetMs,opusBps:audioTierBps[0],
      baseAudioBps:audioTierBps[0],hasActiveCamera:true,smoothedSpeechLoss:ewmaRemoteSpeechLoss,
      remoteLoss:cur.aRemoteLoss,localLossPressure:health.audio.lossPressure,
      queuePressure:health.audio.queuePressure,sinceRepairMs:repaired?now-repaired.at:Infinity,
      transportHeaderBytes
    });
    const arbiterBaseVoiceWire=mediaArbiter.computeVoiceWireBps(audioTierBps[0],
      health.voice.overheadBytes??160,Math.max(packetMs,basePlan.targetPtime),transportHeaderBytes);
    const arbiterPubMotion=deliveryEvidence.publisherCurrent;
    const arbiterLosslessUplink=deliveryEvidence.losslessPublisher;
    const arbiterFastLossless=deliveryEvidence.valid(fast)&&fast.windows>=2&&fast.sent>=12&&fast.received>=fast.sent;
    const arbiterCleanMergeRaw=receipt?.merge?.raw===0&&Number.isInteger(receipt.merge.heldSerial)&&receipt.merge.heldSerial>0&&
      cur.aRemoteLoss!==null&&Math.abs(cur.aRemoteLoss-receipt.merge.merged/256)<1e-8&&
      Number.isFinite(receipt.merge.observedAt)&&now>=receipt.merge.observedAt&&now-receipt.merge.observedAt<=1500;
    const arbiterStepDownVoice=!arbiterDirectWireOk&&health.voice.measuredWireBps>0&&
      bwe>=100000&&!health.audio.lossPressure&&health.neteq?.last?.concealedPct<5&&
      arbiterBaseVoiceWire+28000<=bwe*0.85&&arbiterCleanMergeRaw&&arbiterLosslessUplink;
    const arbiterWireOk=arbiterDirectWireOk||arbiterStepDownVoice;
    const arbiterSingleSpeechSpike=remoteSpeechSpike.arbiterSingle;
    const arbiterBriefConsent=arbiterActive24k&&outboundLevel>0&&singleConsentCheck&&vfMeasuredUplink&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08;
    const arbiterHandoverProvedUplink=arbiterActive24k&&outboundLevel>0&&videoLossCap>=1&&
      (cur.vRemoteLoss===null||cur.vRemoteLoss<0.04)&&
      ((arbiterCleanMergeRaw&&arbiterPubMotion)||
        (repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=4000&&
          ((arbiterLosslessUplink&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.25)||
            (severeLossTicks<=1&&arbiterPubMotion&&arbiterFastLossless&&fast.since>=repaired.at))));
    const arbiterVideoFeedbackHold=arbiterActive24k&&outboundLevel>0&&arbiterPubMotion&&videoLossCap>=1&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&cur.vRemoteLoss!==null&&(cur.vRemoteLoss>0||videoLossCap<4);
    // The primed startup fallback remains legitimate only when it is
    // the selected current observation, never to mask a measured deficit.
    const arbiterStartupIngress=arbiterPubMotion||(deliveryEvidence.source!=="publisher"&&
      deliveryEvidence.sample===motion&&deliveryEvidence.valid(motion)&&motion.windows>=2&&motion.sent>=12&&
      motion.received<=motion.sent&&deliveryEvidence.ratio>=0.92);
    const arbiterStartupVideoOk=cur.vRemoteLoss!==null&&cur.vRemoteLoss<=85/256&&
      (!interval||(Number.isInteger(interval.lost)&&interval.lost<=1&&Number.isInteger(interval.fraction)&&Math.abs(interval.fraction/256-cur.vRemoteLoss)<1e-8&&Number.isFinite(interval.observedAt)&&now>=interval.observedAt&&now-interval.observedAt<=1500));
    // A single audio packet may cross the local sampling boundary before
    // the two-window aggregate is available. Preserve only a primed, actively
    // encoding floor for this first decision. This sample never authorizes
    // return, promotion, new speech proof or a second window of grace.
    const boundary=receipt?.motionSample;
    const primedRecvOk=!health.audio.lossPressure||
      (!health.audio.lossUncertain&&moderateRecvEval.lossRatio!==null&&moderateRecvEval.lossRatio<=0.08);
    const primedSample=!motion&&!receipt?.motionIngress&&!receipt?.publisherMotion&&!receipt?.fast&&
      !!boundary&&Number.isInteger(boundary.sent)&&boundary.sent>=8&&boundary.sent<=60&&
      boundary.since>=startupPrimeAt&&boundary.at-boundary.since>=150&&boundary.at-boundary.since<=450&&
      now>=boundary.at&&now-boundary.at<=450&&lastSentVideoAt===now&&cur.sealedVideo>prev?.sealedVideo&&
      cur.pair==="succeeded"&&arbiterDirectWireOk&&primedRecvOk;
    const primedBoundary=primedSample&&(boundary.received===boundary.sent||boundary.received===boundary.sent+1)&&
      health.neteq?.last?.concealedPct<5&&health.neteq?.last?.discarded===0&&
      cur.aRemoteFresh&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.08&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.05;
    // Before the two-window aggregate exists, allow one packet of
    // sampling skew only with a separate current subscriber report and
    // fresh A/V feedback. No admission, re-entry or sustained loss credit.
    const primedDirection=primedSample&&boundary.sent>=12&&Number.isInteger(boundary.received)&&
      boundary.received<=boundary.sent&&(boundary.received+1)/boundary.sent>=0.92&&
      direction?.serial>0&&direction.fraction>=0&&direction.fraction/256<0.05&&
      direction.observedAt>=startupPrimeAt&&now>=direction.observedAt&&now-direction.observedAt<=450&&
      cur.aRemoteFresh&&cur.vRemoteFresh&&cur.vRemoteLoss===0&&
      cur.inboundPacketInterval?.exact&&cur.inboundPacketInterval.lost<=0&&
      health.neteq?.last?.discarded<=cur.inboundPacketInterval.received*0.08;
    // A first RR may overlap setup. Beyond a single rounding step,
    // require the SFU's own interval and low concealment. Both cases
    // require a separate current subscriber observation. Startup only.
    const startupWindow=receipt?.publisherMotion??receipt?.motionIngress;
    const primedEdge=cur.aRemoteLoss>=0.08&&cur.aRemoteLoss<0.12&&severeLossTicks===1&&
      (cur.aRemoteLoss===Math.ceil(0.08*256)/256||
        (receipt?.publisherMotion&&health.neteq?.last?.concealedPct<5))&&
      (receipt?.publisherMotion||startupWindow?.windows>=2)&&startupWindow.sent>=24&&
      startupWindow.received<=startupWindow.sent&&startupWindow.received/startupWindow.sent>=0.92&&
      startupWindow.since>=startupPrimeAt&&now>=startupWindow.at&&now-startupWindow.at<=450&&
      direction?.serial>0&&direction.fraction>=0&&direction.fraction/256<0.05&&
      direction.observedAt>=startupPrimeAt&&now>=direction.observedAt&&now-direction.observedAt<=450&&
      cur.aRemoteFresh&&cur.vRemoteFresh&&cur.vRemoteLoss===0&&!health.audio.lossPressure&&
      cur.inboundPacketInterval?.exact&&cur.inboundPacketInterval.lost<=0&&
      health.neteq?.last?.discarded<=cur.inboundPacketInterval.received*0.08;
    const arbiterPrimedStartup=quality===null&&startupPrimedSender!==null&&!!startupPrimedTrack&&!repaired&&lastHandoverAt===null&&
      now-startedAt<=8000&&prev&&prev.at>=startupPrimeAt&&now-prev.at<=1500&&
      cur.sealedVideo>startupPrimeSealed&&lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      (cur.primeVideoSender===null&&prev.primeVideoSender===null||
        !!cur.primeVideoSender&&cur.primeVideoSender===prev.primeVideoSender)&&
      pc.getSenders().some(s=>s===startupPrimedSender&&!s.__ucrScreen&&s.track===startupPrimedTrack&&s.track.enabled&&s.track.readyState==="live")&&
      outboundLevel>0&&!cur.aRemoteEcho&&severeLossTicks<=1&&cur.aRemoteLoss!==null&&(cur.aRemoteLoss<0.08||primedEdge)&&
      videoLossCap>=1&&arbiterStartupVideoOk&&(arbiterStartupIngress||primedBoundary||primedDirection);
    const arbiterHoldReason=!(arbiterTransportOk&&arbiterWireOk&&arbiterPlayoutOk)?null:
      arbiterPrimedStartup&&primedEdge?"hold-primed-edge":
      arbiterPrimedStartup&&primedDirection&&!primedBoundary?"hold-primed-direction":
      !arbiterAudioOk?null:
      (arbiterSingleSpeechSpike||provedSpeechSpike&&arbiterActive24k&&outboundLevel>0)?"hold-single-remote-speech":
      arbiterHandoverProvedUplink?"hold-handover-proved-uplink":
      arbiterBriefConsent?"hold-brief-consent-check":
      arbiterVideoFeedbackHold?"hold-video-feedback":
      arbiterPrimedStartup?(primedBoundary?"hold-primed-boundary":"hold-startup-primed"):null;
    const arbiterHoldBase=arbiterHoldReason!==null;
    // Stage 1h: one canonical base-camera verdict. Physical ownership is the
    // live camera sender/track, not quality (null/1/0), not a clean video RR,
    // and not the one-shot startupPrimeObserved latch. Speech survivability is
    // playout, queue, jitter buffer and concealment, plus current remote speech
    // and freshly measured SFU delivery. NetEq discarded is not speech harm.
    // Video RR and videoLossCap do not decide whether the 24k base survives.
    const canonicalLiveSender=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&
      s.track.enabled&&!s.track.muted&&s.track.readyState==="live")??null;
    const canonicalTrack=canonicalLiveSender?.track??null;
    if(!canonicalOwnerTrack&&canonicalLiveSender&&lastSentVideoAt===now){canonicalOwnerSender=canonicalLiveSender;canonicalOwnerTrack=canonicalTrack;}
    const canonicalOwnerChanged=!!canonicalOwnerTrack&&!!canonicalTrack&&
      (canonicalTrack!==canonicalOwnerTrack||canonicalLiveSender!==canonicalOwnerSender)&&
      configuredTracks.get(canonicalLiveSender)!==canonicalTrack;
    const canonicalForeign=canonicalOwnerChanged||(!!startupPrimedTrack&&!!canonicalTrack&&
      (canonicalTrack!==startupPrimedTrack||(!!startupPrimedSender&&canonicalLiveSender!==startupPrimedSender))&&
      configuredTracks.get(canonicalLiveSender)!==canonicalTrack);
    const canonicalProgress=lastSentVideoAt===now&&cur.sealedVideo>0;
    const canonicalSameSender=!prev?.videoSender||!cur.videoSender||cur.videoSender===prev.videoSender;
    const canonicalStartupOwned=quality!==null||!!startupPrimedTrack&&canonicalTrack===startupPrimedTrack;
    const cameraTrackOwned=directMedia&&!screenSender&&!!canonicalTrack&&canSendCamera()&&!canonicalForeign&&canonicalSameSender&&canonicalStartupOwned;
    const existingCamera=cameraTrackOwned&&canonicalProgress;
    const canonicalFlowing=existingCamera&&quality!==0;
    const consentInFlight=canonicalFlowing&&!health.pairChanged&&cur.pair==="in-progress"&&prev?.pair==="succeeded";
    const routeContext=mediaArbiter.evaluateCameraObservationContext({
      pair:cur.pair,dtls:cur.dtls,ice:cur.ice,pairChanged:health.pairChanged,
      repairMatches:!repaired||repaired.pairId===selectedPairId,
      consentProved:singleConsentCheck||consentInFlight||(canonicalFlowing&&(handoverInProgress||signals.activeConsentHold)),
      direct:directMedia,screen:screenSender,estimateValid:validBwe,hidden:document.hidden,
      intent:canSendCamera(),cpuLimited:cur.videoCpuLimited,qualityProbing,smallPicture,
      audioSenderMatches:!!cur.audioSender&&cur.audioSender===prev?.audioSender,decisionGap,
    });
    const {contextConnected:canonicalConnected,liveRoute:canonicalLiveRoute,
      transportOk:canonicalTransportOk}=routeContext;
    const canonicalRecv=cur.inboundPacketInterval;
    const canonicalRecvRatio=moderateRecvEval.lossRatio;
    const canonicalConcealmentOk=Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10;
    // A single NetEq adjustment can preserve a flowing camera. It cannot
    // authorize a paused camera or override an independent severe receive loss.
    const startupConcealmentHold=!canonicalConcealmentOk&&startupPlayoutWindows===1&&
      existingCamera&&quality!==0&&signals.localAudioHealthy&&!health.audio.lossPressure;
    // Before the first local NetEq/playout window completes at startup on a
    // high-RTT link, absence of a playout sample is not proof of local speech
    // harm. Preserve an already-flowing startup camera (quality===null) while
    // there is zero receive/queue/outbound pressure; never admit a paused camera.
    const startupUnmeasuredPlayout=quality===null&&canonicalFlowing&&startupPlayoutWindows===0&&
      !cur.inboundPacketInterval&&!health.audio.sampledNetEq&&!health.audio.freshPlayout&&
      !health.audio.lossPressure&&!health.audio.queuePressure;
    const {valid:canonicalFresh,sample:canonicalDeliverySample,
      measured:canonicalDeliveryMeasured,ratio:canonicalDeliveryRatio}=deliveryEvidence;
    const canonicalDeliveryOk=canonicalDeliveryMeasured&&(canonicalDeliveryRatio>=0.92||handoverInProgress&&handoverDelivery);
    const canonicalLoss=cur.aRemoteLoss;
    const canonicalEcho=!!cur.aRemoteEcho||cur.aRemoteRepeatedHeld===true;
    const speechQuorum=mediaArbiter.evaluateSpeechQuorum({
      transportOk:canonicalTransportOk,localHealthy:signals.localAudioHealthy||startupUnmeasuredPlayout,
      receiveLossRatio:canonicalRecvRatio,receivePressure:health.audio.lossPressure,
      receiveUncertain:health.audio.lossUncertain,concealmentOk:canonicalConcealmentOk,
      startupConcealmentHold:startupConcealmentHold||startupUnmeasuredPlayout,remoteLoss:canonicalLoss,remoteEcho:canonicalEcho,severeLossTicks,
      deliveryMeasured:canonicalDeliveryMeasured,deliveryRatio:canonicalDeliveryRatio,
      deliveryOk:canonicalDeliveryOk,quality,provedSpeechSpike,
    });
    const {severeReceive:canonicalSevereReceive,localOk:canonicalLocalOk,
      remoteOk:canonicalRemoteOk,healthy:canonicalSpeechHealthy}=speechQuorum;
    // Use the same wire contract for hold, restart, voice packetization and diagnostics.
    const baseVoiceReserve=reserve(Math.max(voiceCap,audioTierBps[0]));
    // Freeze the same measured/planned speech reservation and packet costs
    // for early recovery as for the final cadence plan. A stopped camera
    // cannot use the already-admitted camera's unbudgeted 5 fps fallback.
    const cameraVoiceReserve=cap=>Math.max(baseVoiceReserve,reserve(cap),health.voice.measuredWireBps);
    const cameraBudgetForVoice=cap=>mediaArbiter.createCameraWireBudget({bwe,
      voiceReserveBps:cameraVoiceReserve(cap),overheadPerFrameBps:2*8*Math.max(160,health.voice.overheadBytes??160)});
    const baseWireEval=mediaArbiter.evaluateBaseCameraWire({
      bwe:validBwe?bwe:0,voiceReserveBps:baseVoiceReserve,cameraBps:startupCameraBps,
      active:canonicalFlowing,speechHealthy:canonicalSpeechHealthy,
    });
    const baseWireCost=baseWireEval.requiredWireBps;
    const canonicalWireRawOk=health.voice.measuredWireBps>0&&validBwe&&baseWireEval.ok;
    let canonicalWireOk=canonicalWireRawOk;
    if(canonicalWireRawOk){
      canonicalWireLowSince=0;canonicalWireLowTicks=0;
    }else if(existingCamera&&quality>=1&&canonicalSpeechHealthy&&health.voice.measuredWireBps>0&&validBwe&&bwe>=health.voice.measuredWireBps*0.75){
      if(!canonicalWireLowSince){canonicalWireLowSince=now;canonicalWireLowTicks=1;}
      else canonicalWireLowTicks++;
      // Require sustained BWE shortage across three windows (>=2 s) before
      // zeroing an already-active 24k base camera while speech is proven
      // healthy; a transient GCC loss dip must not stall the picture.
      canonicalWireOk=!(canonicalWireLowTicks>=3&&now-canonicalWireLowSince>=2000);
    }else{
      canonicalWireLowSince=0;canonicalWireLowTicks=0;
      canonicalWireOk=false;
    }
    const speechCarriesBase=canonicalSpeechHealthy&&canonicalWireOk;
    const decisionContextReasons=routeContext.reasons;
    const currentBaseVeto=routeContext.veto??(
      !canonicalLocalOk?"local-speech":
      !canonicalRemoteOk?"remote-speech":
      !canonicalDeliveryOk?"motion-sample":
      !canonicalWireOk?"wire-reserve":null);
    // Keep hold authority tied to actual moving media. Report a paused OWNED
    // camera's current reason honestly, but never let that diagnostic make
    // the track eligible for the existing-camera recovery exceptions.
    const canonicalVeto=!existingCamera?"camera-owner":currentBaseVeto;
    const diagnosticVeto=quality===0&&cameraTrackOwned?(currentBaseVeto??"return-window"):canonicalVeto;
    // A picture stopped solely for bandwidth can reclaim its *existing*
    // floor on the same transport. A new camera still needs cold-start room.
    // Invalidate ownership even if the old track later reappears.
    if(floorPause&&(quality!==0||!canonicalTransportOk||canonicalForeign||
        canonicalTrack!==floorPause.track||canonicalLiveSender!==floorPause.sender||
        cur.audioSender!==floorPause.audio||selectedPairId!==floorPause.pair||
        repaired!==floorPause.repair||parameterEpoch!==floorPause.parameterEpoch||!canSendCamera()))floorPause=null;
    const floorReady=!!floorPause&&floorPause.cause==="wire-reserve"&&canonicalSpeechHealthy&&cur.pair==="succeeded"&&
      health.voice.measuredWireBps>0&&mediaArbiter.evaluateBaseCameraWire({
        bwe,voiceReserveBps:baseVoiceReserve,cameraBps:startupCameraBps,active:true,
      }).ok&&
      outboundLevel===0&&videoLossCap===4&&!health.audio.lossPressure&&
      cur.aRemoteFresh&&!canonicalEcho&&canonicalLoss<0.01&&canonicalDeliveryRatio>=0.98&&
      health.neteq?.last.concealedPct<5&&cleanReports>=3;
    if(floorPause){
      if(!floorReady)floorPause.since=0;
      else if(!floorPause.since)floorPause.since=now;
    }
    const resumeFloor=floorReady&&now-floorPause.since>=3000&&initialTarget===0;
    if(quality===0&&speechCarriesBase&&canonicalTrack){
      if(!canonicalReturnSince)canonicalReturnSince=now;
    }else canonicalReturnSince=0;
    const canonicalReturn=quality===0&&speechCarriesBase&&canonicalReturnSince>0&&
      now-canonicalReturnSince>=3000&&!!canonicalTrack&&canSendCamera()&&!canonicalForeign&&canonicalSameSender;
    // Preserve a proved picture for one buffer adjustment. This is not
    // clean speech evidence for a promotion, a return or another hold.
    const playoutHold=canonicalFlowing&&!canonicalConcealmentOk&&signals.localAudioHealthy&&
      !canonicalSevereReceive&&canonicalTransportOk&&canonicalRemoteOk&&canonicalDeliveryOk&&canonicalWireRawOk;
    const canonicalBaseHold=playoutHold||canonicalFlowing&&speechCarriesBase&&(outboundLevel>0||initialTarget===0);
    // Startup concealment hold must keep the already-encoding camera even when
    // outboundLevel is 0, and even if another speech proof is missing, but only
    // for that first unconfirmed window. It does not admit a paused camera.
    const startupConcealmentBase=(startupConcealmentHold||startupUnmeasuredPlayout&&canonicalTransportOk&&canonicalRemoteOk&&canonicalWireOk)&&canonicalFlowing;
    // decision-context (stats gap, hidden document, probing, small picture,
    // audio sender identity) is absence of confirmation, not proof of harm.
    // An already-encoding base camera on a live route with healthy local and
    // remote speech and wire reserve is held at the 24k base instead of being
    // zeroed. route-owner, local-speech, remote-speech and wire-reserve stay
    // hard vetoes, and a paused camera (quality===0) never returns via this hold.
    // Only pure context gaps qualify. A missing/changed audio sender, a
    // disabled camera intent or an encoder CPU limit is not mere absence of
    // confirmation, so those keep the previous fail-closed drop.
    const decisionContextHold=canonicalVeto==="decision-context"&&routeContext.absenceOnly&&canonicalFlowing&&
      canonicalLocalOk&&canonicalRemoteOk&&canonicalWireOk;
    // A one-second speech interval can straddle 8% by less than one
    // packet (4/48), or a single RR step (21/256). Keep only the live
    // 24k floor for one decision. Never count it as clean admission proof.
    const freshBoundaryClean=canonicalSpeechHealthy&&cur.aRemoteFresh&&canonicalLoss<0.05&&
       !health.audio.lossPressure&&canonicalConcealmentOk;
    // A publisher RR written just after verification can cover the
    // outage. A newer full SFU window and an independent subscriber
    // interval must BOTH show recovery. Spend the same one-shot hold as
    // a rounding edge, never change the loss level or admit a camera.
    const recoveredSpike=mediaArbiter.evaluateSpeechRecovery({
      veto:canonicalVeto,firstAdverse:firstAdverseReport,severeLossTicks,
      fresh:cur.aRemoteFresh,echo:canonicalEcho,remoteLoss:canonicalLoss,receiveRatio:canonicalRecvRatio,
      videoLoss:cur.vRemoteLoss,now,repairAt:repaired?.at,repairCurrent:repaired?.pairId===selectedPairId,
      mixed,generation:receipt?.publisherGeneration,epoch:receipt?.publisherEpoch,
      publisher:currentPublisherMotion,publisherCurrent:canonicalDeliverySample===currentPublisherMotion&&arbiterPubMotion,
      deliveryRatio:canonicalDeliveryRatio,direction,interval:audioInterval,
    });
    // Distinguish a held subscriber fraction from new uplink loss.
    // The full one-packet tolerance requires both SFU measurements to
    // show zero outgoing loss. Local playout and the one-shot limit stay binding.
    // A first publication can also be attributed when the exact current
    // subscriber counts agree with the SFU write. It remains an adverse
    // report for speech and cannot build clean readiness.
    const measuredDownlink=cur.aRemoteFresh&&borrowed&&audioInterval&&
      audioInterval.serial===borrowed.heldSerial&&audioInterval.observedAt===direction?.observedAt&&
      audioInterval.observedAt>=canonicalRouteSince&&now>=audioInterval.observedAt&&now-audioInterval.observedAt<=1500&&
      audioInterval.expected>=8&&audioInterval.lost>0&&audioInterval.lost/audioInterval.expected<0.08&&
      Math.abs(Math.floor(256*audioInterval.lost/audioInterval.expected)-borrowed.merged)<=1;
    const cleanPublisher=(canonicalEcho||measuredDownlink)&&canonicalLoss!==null&&canonicalLoss<0.08&&arbiterCleanMergeRaw&&
      now-receipt.merge.observedAt<=450&&receipt.merge.publisherGeneration!=null&&
      receipt.merge.publisherGeneration===receipt.publisherGeneration&&receipt.merge.publisherEpoch!=null&&
      receipt.merge.publisherEpoch===receipt.publisherEpoch&&arbiterLosslessUplink&&
      canonicalDeliverySample===receipt.publisherMotion&&cur.vRemoteLoss===0;
    const speechBoundary=mediaArbiter.evaluateSpeechBoundary({
      veto:canonicalVeto,provedSpeechSpike,remoteFresh:cur.aRemoteFresh,remoteEcho:canonicalEcho,severeLossTicks,
      remoteLoss:canonicalLoss,repairCurrent:repaired?.pairId===selectedPairId,repairAt:repaired?.at,now,
      receiveRatio:canonicalRecvRatio,receiveInterval:canonicalRecv,cleanPublisher,deliveryRatio:canonicalDeliveryRatio,
    });
    // One evidence owner validates timestamps/identities and advances the
    // preceding publisher observation. No route, readiness or camera
    // promotion is inferred from this evidence. The speech-boundary owner
    // below alone can grant the one-shot hold.
    const publisherReport=mediaArbiter.readPublisherReport({receipt,now,routeSince:canonicalRouteSince,
      remoteLoss:canonicalLoss,fresh:cur.aRemoteFresh,echo:canonicalEcho,
      routeMatches:!repaired||repaired.pairId===selectedPairId});
    const {rrWrite,currentWrite,matchedWrite,directWrite}=publisherReport;
    const pm=currentPublisherMotion;
    const priorFloor=prev?.deliveredFloor;
    const publisherCovers=ms=>mediaArbiter.publisherIntervalCovers(pm,ms,packetMs,health.voice.packetsPerSecond);
    const floorEvidence=mediaArbiter.advancePublisherFloor({
      previous:priorFloor,previousAt:prev?.at,now,receipt,report:publisherReport,delivery:deliveryEvidence,
      scope:{track:canonicalTrack,sender:canonicalLiveSender,pair:selectedPairId,repair:repaired,
        videoSender:cur.videoSender,audioSender:cur.audioSender,parameterEpoch,generation:receipt?.publisherGeneration,
        epoch:receipt?.publisherEpoch},
      rtt:cur.rtt,packetMs,packetsPerSecond:health.voice.packetsPerSecond,
      cameraActive:canonicalFlowing&&quality===1&&qualityVideoCap===startupCameraBps,
      speechHealthy:canonicalSpeechHealthy,wireOk:canonicalWireRawOk,concealmentOk:canonicalConcealmentOk,
      routeConnected:routeContext.verifiedRoute,
      decisionGapOnly:decisionContextHold&&routeContext.decisionGapOnly,
      receive:{exact:canonicalRecv?.exact,elapsed:canonicalRecv?.elapsed,ratio:canonicalRecvRatio},
      localOk:canonicalLocalOk,remoteOk:canonicalRemoteOk,freshPlayout:health.audio.freshPlayout,
      queuePressure:health.audio.queuePressure,lossUncertain:health.audio.lossUncertain,
      concealedPct:health.neteq?.last?.concealedPct,discarded:health.neteq?.last?.discarded,
      remoteFresh:cur.aRemoteFresh,remoteEcho:canonicalEcho,remoteLoss:canonicalLoss,
      videoFresh:cur.vRemoteFresh,videoLoss:cur.vRemoteLoss,severeLossTicks,veto:canonicalVeto,
    });
    cur.deliveredFloor=floorEvidence.next;
    const {reportAdvance,advancingWrite,sameFloor,disjoint,pooledDelivery}=floorEvidence;
    // A consent check can interrupt RR writes even when the SFU received
    // every packet. Keep this one post-repair window separate from ordinary
    // RR history. It can cover one rounding deficit, never another repair.
    if(signals.inProgress&&arbiterHandoverProvedUplink&&canonicalSpeechHealthy&&
       canonicalFlowing&&quality===1&&qualityVideoCap===startupCameraBps&&canonicalWireRawOk&&
       repaired?.kind==="handover"&&receipt?.version>=7&&canonicalDeliverySample===pm&&
       arbiterLosslessUplink&&publisherCovers(600)&&cur.videoSender&&
       typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint")
      cur.repairWindow={pm,repair:repaired,generation:receipt.publisherGeneration,epoch:receipt.publisherEpoch,
        track:canonicalTrack,sender:canonicalLiveSender};
    const check=prev?.repairWindow;
    const repairDelivery=check&&check.repair===repaired&&canonicalVeto==="motion-sample"&&
      receipt?.version>=7&&receipt.publisherGeneration===check.generation&&receipt.publisherEpoch===check.epoch&&
      canonicalTrack===check.track&&canonicalLiveSender===check.sender&&cur.videoSender===prev.videoSender&&
      now>prev.at&&now-prev.at<=1500&&directWrite&&rrWrite.observedAt>prev.at&&canonicalLoss<0.03&&
      canonicalDeliverySample===pm&&publisherCovers(600)&&pm.since>=check.pm.at&&
      pm.received>=Math.floor(pm.sent*0.92)&&(pm.received+check.pm.received)/(pm.sent+check.pm.sent)>=0.92&&
      canonicalFresh(fast)&&fast.windows>=2&&fast.sent>=20&&fast.received>=fast.sent*0.95&&
      fast.received<=fast.sent&&fast.since>=pm.since&&fast.at>=pm.at&&health.neteq?.last?.concealedPct<5;
    // During one ICE consent poll the SFU publisher count can miss
    // the 92% boundary by one packet. Require a second complete local
    // interval on the repaired route plus an independent receiver report.
    // These measurements may overlap, so never pool their counts.
    const consentDelivery=singleConsentCheck&&canonicalTransportOk&&repaired?.kind==="handover"&&
      now>=repaired.at&&now-repaired.at<=2500&&canonicalVeto==="motion-sample"&&
      canonicalDeliverySample===pm&&publisherCovers(600)&&pm.received>=Math.floor(pm.sent*0.92)&&
      directWrite&&rrWrite.observedAt>prev.at&&canonicalLoss<0.05&&cur.vRemoteLoss===0&&
      receipt.version>=7&&receipt.flowing>0&&receipt.sent>=30&&receipt.delta<=receipt.sent&&
      receipt.delta/receipt.sent>=0.92&&receipt.since>=repaired.at&&receipt.at-receipt.since>=600&&
      receipt.at>prev.at&&receipt.at<=now&&now-receipt.at<=750&&
      canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&canonicalRecv.received>=30;
    // A publisher RR describes an earlier interval. A first adverse
    // write may already have cleared on the wire. Require an advancing
    // direct write and newer independent SFU progress, with at most a
    // one-packet rounding difference from the 95% spike criterion.
    // The full unrounded 92% safety floor still applies to both samples.
    const newerDelivery=canonicalVeto==="remote-speech"&&severeLossTicks===1&&
      canonicalLoss>=0.08&&canonicalLoss<0.12&&advancingWrite&&!priorFloor.mixedAnchor&&disjoint&&
      rrWrite.heldSerial===0&&rrWrite.raw===rrWrite.merged&&canonicalDeliverySample===pm&&
      arbiterPubMotion&&publisherCovers(600)&&pm.at-rrWrite.observedAt>=600&&
      pm.received>=Math.floor(pm.sent*0.95)&&canonicalDeliveryRatio>1-canonicalLoss&&
      canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&cur.vRemoteFresh;
    const shortProgress=directWrite&&sameFloor&&priorFloor.directWrite&&
      boundary?.since>=prev.at&&boundary.at-boundary.since>=150&&boundary.at-boundary.since<=450&&
      now>=boundary.at&&now-boundary.at<=450&&boundary.received>=8&&boundary.received<boundary.sent&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.05;
    // A matching held report can only cover a missing interval. A short
    // deficit requires an advancing, unmerged RR plus prior SFU proof.
    // A subinterval can undercount when delivery bunches up. Use the
    // complete advancing interval ending at the same instant, only with
    // matching independent audio counts on the two legs. Never substitute
    // this for a negative publisher measurement, or for speech readiness.
    const completeInterval=matchedWrite&&rrWrite.heldSerial>0&&rrWrite.raw>=0&&rrWrite.raw<rrWrite.merged&&
      direction?.serial===rrWrite.heldSerial&&direction.fraction===rrWrite.merged&&
      audioInterval?.serial===direction.serial&&audioInterval.observedAt===direction.observedAt&&
      direction.observedAt>=canonicalRouteSince&&now>=direction.observedAt&&now-direction.observedAt<=1500&&
      audioInterval.expected>=30&&audioInterval.lost>0&&
      Math.abs(Math.floor(256*audioInterval.lost/audioInterval.expected)-rrWrite.merged)<=1&&
      Number.isFinite(receipt.since)&&receipt.since>=canonicalRouteSince&&receipt.at-receipt.since>=700&&receipt.at-receipt.since<=1500&&
      receipt.at===boundary?.at&&boundary.since>=receipt.since&&boundary.received>0&&
      receipt.sent>=30&&receipt.delta<=receipt.sent&&canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.2&&health.neteq?.last?.concealedPct<5;
    const matchedReportGap=canonicalVeto==="motion-sample"&&!canonicalDeliveryMeasured&&
      !receipt?.publisherMotion&&!receipt?.motionIngress&&!receipt?.fast&&matchedWrite&&canonicalLoss<0.05&&
      receipt.at>=canonicalRouteSince&&now>=receipt.at&&now-receipt.at<=1500&&
      receipt.flowing>0&&receipt.sent>=8&&receipt.delta>=8&&receipt.delta<=receipt.sent+1&&
      receipt.delta/receipt.sent>=0.92&&
      (completeInterval||shortProgress||!receipt.motionSample&&rrWrite.heldSerial>0&&rrWrite.raw>=0&&rrWrite.raw<rrWrite.merged);
    // Count only complete post-verification samples. A mixed pair-change
    // tick is not a failed consent check on the verified route. Keep the
    // first actual interval only if both directions prove media progress.
    const postRepairCheck=canonicalLiveRoute&&cur.pair==="in-progress"&&prev?.pair==="in-progress"&&
      prev.routeTransition&&repaired?.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=2500&&
      canonicalLocalOk&&canonicalRecvRatio===0&&cur.aRemoteFresh&&!canonicalEcho&&canonicalLoss!==null&&
      canonicalLoss<0.05&&canonicalDeliverySample===pm&&arbiterPubMotion&&pm.sent>=30&&
      direction?.fraction===0&&direction.serial>0&&audioInterval?.serial===direction.serial&&
      audioInterval.lost===0&&audioInterval.expected>=8&&audioInterval.observedAt===direction.observedAt&&
      direction.observedAt>=repaired.at&&now>=direction.observedAt&&now-direction.observedAt<=450;
    // NetEq counts concealment in samples, not packets. A single delayed
    // packet can straddle two windows. Only a lossless current publisher
    // and a repeated subscriber report can bridge this receive-only edge.
    // The local loss hold and the unmodified NetEq measurement remain live.
    const playout=health.neteq?.last;
    if(canonicalFlowing&&canonicalTransportOk&&canonicalLocalOk&&canonicalConcealmentOk&&
       playout.discarded===0&&canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08)
      cur.floorPlayout={track:canonicalTrack,sender:canonicalLiveSender,pair:selectedPairId,repair:repaired,
        receiver:cur.audioReceiver,concealed:playout.concealedPct};
    const priorPlayout=prev?.floorPlayout;
    const receiveEdge=canonicalVeto==="local-speech"&&cleanPublisher&&canonicalEcho&&
      priorPlayout&&priorPlayout.pair===selectedPairId&&priorPlayout.repair===repaired&&
      priorPlayout.sender===canonicalLiveSender&&priorPlayout.track===canonicalTrack&&
      cur.audioReceiver&&cur.audioReceiver===priorPlayout.receiver&&now>prev.at&&now-prev.at<=1500&&
      priorPlayout.concealed<5&&canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&
      canonicalRecv.received>=30&&playout?.concealedPct>=10&&
      playout.concealedPct<10+100/(canonicalRecv.received+canonicalRecv.lost);
    const heldDownlinkRecovery=mediaArbiter.evaluateHeldDownlinkRecovery({
      receipt,now,remoteLoss:canonicalLoss,remoteFresh:cur.aRemoteFresh,remoteEcho:canonicalEcho,
      firstAdverse:firstAdverseReport,severeLossTicks,localReceiveRatio:canonicalRecvRatio,
      localHealthy:canonicalLocalOk&&!health.audio.lossPressure&&!health.audio.queuePressure&&playout?.concealedPct<5,
      publisherCurrent:canonicalDeliverySample===currentPublisherMotion&&arbiterLosslessUplink,
      routeCurrent:canonicalConnected&&cur.pair==="succeeded"&&(!decisionGap||prev?.routeTransition),
      videoLoss:cur.vRemoteLoss,
    });
    // Video RR is not a speech observation. A single exact local packet
    // rounding edge can spend the existing one-shot floor even if the
    // independent video RR is moderately adverse, but only when the current
    // publisher is lossless, the new direct speech RR and local playout are
    // proved, and the same prior healthy camera/receiver owns the observation.
    // Severe video loss, another packet, a stale report or a new track still
    // cannot use the hold. This does not reclassify either loss as clean.
    const localRoundingWithMotion=speechBoundary.local&&canonicalDeliverySample===pm&&
      arbiterLosslessUplink&&publisherCovers(600)&&directWrite&&rrWrite.observedAt>prev.at&&
      priorPlayout&&priorPlayout.pair===selectedPairId&&priorPlayout.repair===repaired&&
      priorPlayout.track===canonicalTrack&&priorPlayout.sender===canonicalLiveSender&&
      cur.audioReceiver&&priorPlayout.receiver===cur.audioReceiver&&priorPlayout.concealed<5&&
      canonicalRecv.received>=30&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
      cur.oA>prev.oA&&cur.vRemoteFresh;
    const boundaryVideoLimit=matchedReportGap?(completeInterval?0.2:0.08):localRoundingWithMotion?0.08:0.05;
    const boundaryEligible=outboundLevel>0&&
      canonicalFlowing&&quality===1&&health.quality.videoCapBps===startupCameraBps&&
      (canonicalTransportOk&&cur.pair==="succeeded"||postRepairCheck||consentDelivery||heldDownlinkRecovery)&&canonicalWireRawOk&&
      (postRepairCheck||consentDelivery||repairDelivery||pooledDelivery||newerDelivery||matchedReportGap||
        (speechBoundary.holdOnly||recoveredSpike||receiveEdge||heldDownlinkRecovery)&&canonicalDeliveryOk&&canonicalDeliverySample.sent>=30)&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&
      !health.audio.lossUncertain&&(canonicalConcealmentOk||receiveEdge)&&health.neteq?.last.jbMs<300&&
      health.neteq?.last.discarded===0&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<boundaryVideoLimit&&videoLossCap>=1;
    speechBoundaryState=mediaArbiter.stepSpeechBoundary(speechBoundaryState,{
      freshClean:freshBoundaryClean,eligible:!!boundaryEligible,
    });
    const boundaryLossHold=speechBoundaryState.hold;
    // The other endpoint can disappear briefly while our own path
    // keeps delivering. NetEq then conceals *incoming* audio. Pausing
    // this sender cannot repair that gap and prevents the SFU from
    // servicing the returning subscriber's keyframe request.
    //
    // Anchor continuity to the last actual two-way sample. Only the
    // already flowing floor may survive, for at most two health ticks.
    // Recheck current publisher delivery, transport, queue and budget
    // every tick. Neither the speech verdict nor return credit changes.
    const priorDuplex=prev?.duplexFloor;
    const liveFloorPath=canonicalTransportOk&&canonicalFlowing&&quality===1&&
      qualityVideoCap===startupCameraBps&&cur.pair==="succeeded"&&canonicalWireRawOk&&
      !health.quality.transformPressure&&cur.videoSender&&cur.audioReceiver&&
      canonicalDeliverySample===pm&&arbiterPubMotion&&publisherCovers(480)&&
      typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"&&
      canonicalLoss!==null&&canonicalLoss<0.08&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.08&&
      !(rrWrite?.raw>=0.08*256)&&!(direction?.fraction>=0.08*256)&&videoLossCap>=1&&
      canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
      !health.audio.lossUncertain&&!health.audio.queuePressure&&health.audio.sampledNetEq&&
      Number.isFinite(playout?.jbMs)&&playout.jbMs<300;
    if(liveFloorPath&&canonicalLocalOk&&canonicalConcealmentOk&&cur.oA>prev.oA&&cur.oV>prev.oV){
      cur.duplexFloor={track:canonicalTrack,sender:canonicalLiveSender,pair:selectedPairId,repair:repaired,
        generation:receipt.publisherGeneration,epoch:receipt.publisherEpoch,at:now,through:pm.at,
        audio:cur.oA-prev.oA,video:cur.oV-prev.oV,elapsed:canonicalRecv.elapsed,held:0};
    }
    const sameDuplex=liveFloorPath&&priorDuplex&&priorDuplex.track===canonicalTrack&&
      priorDuplex.sender===canonicalLiveSender&&priorDuplex.pair===selectedPairId&&priorDuplex.repair===repaired&&
      priorDuplex.generation===receipt.publisherGeneration&&priorDuplex.epoch===receipt.publisherEpoch&&
      cur.audioReceiver===prev.audioReceiver&&cur.videoSender===prev.videoSender&&
      pm.at>prev.at&&pm.since>=priorDuplex.through&&now>priorDuplex.at&&now-priorDuplex.at<=2500&&
      priorDuplex.held<2&&cur.oA>=prev.oA&&cur.oV>=prev.oV;
    // Interarrival maxima are updated only when the NEXT frame arrives.
    // Include the in-flight gap on the same clock as authenticated opens.
    // A missing timestamp, clock jump or stale peer is not gap evidence.
    const lastOpen=pc.__ucrReadNativeRtpProgress?.()?.lastAuthenticatedAudioOpenAt;
    const gapLimit=typeof ucrSlowRecvGapMs==="function"?ucrSlowRecvGapMs(health.audioTransform?.remotePtime):200;
    const openGap=sameDuplex&&Number.isFinite(lastOpen)&&lastOpen>=priorDuplex.at&&now-lastOpen>=gapLimit;
    const incomingBreak=sameDuplex&&playout.concealedPct>=10&&(
      openGap||cur.oV===prev.oV||health.audioTransform?.last?.recvGapMaxMs>=300||
      ((cur.oA-prev.oA)*priorDuplex.elapsed<priorDuplex.audio*canonicalRecv.elapsed*0.8&&
       (cur.oV-prev.oV)*priorDuplex.elapsed<priorDuplex.video*canonicalRecv.elapsed*0.8));
    // Use the same 92% delivery floor on both paths. If the uplink is
    // also losing packets require agreement from the current publisher
    // RR and the SFU sample. A cached RR cannot authorize it.
    const sendingWell=sameDuplex&&(arbiterLosslessUplink&&!(rrWrite?.raw>0)||
      matchedWrite&&rrWrite.observedAt>prev.at&&rrWrite.raw>0&&canonicalDeliveryOk&&
        (directWrite||rrWrite.heldSerial>0&&rrWrite.raw<rrWrite.merged)&&
        cur.vRemoteFresh&&cur.vRemoteLoss<0.05);
    const receiveInterruption=!!(sendingWell&&canonicalVeto==="local-speech"&&
      (incomingBreak||priorDuplex.held===1&&health.audio.freshPlayout));
    if(receiveInterruption)cur.duplexFloor={...priorDuplex,through:pm.at,held:priorDuplex.held+1};
    // A long ICE restart skips sender decisions while stats keep advancing.
    // The first RR after verification can still carry a subscriber sample
    // older than the entire current media interval. Separate its observation
    // clock from the publisher write. Require fresh lossless progress on
    // this route in both directions. The normal speech hold remains active.
    const verifiedGap=decisionGap&&prev?.routeTransition&&canonicalConnected&&cur.pair==="succeeded"&&
      canonicalVeto==="decision-context"&&canonicalFlowing&&quality===1&&qualityVideoCap===startupCameraBps&&
      cur.videoSender&&cur.videoSender===prev.videoSender&&!health.quality.transformPressure&&
      canonicalWireRawOk&&canonicalLocalOk&&canonicalRecvRatio===0&&canonicalRecv.elapsed>=700&&
      canonicalRecv.elapsed<=1500&&!health.audio.lossPressure&&playout.concealedPct<5&&playout.discarded===0&&
      cur.oA>prev.oA&&cur.oV>prev.oV&&cur.vRemoteFresh&&cur.vRemoteLoss===0&&
      Number.isFinite(cur.aRemotePriorAt)&&now-cur.aRemotePriorAt>3000&&currentWrite&&
      rrWrite.heldSerial>0&&rrWrite.raw===0&&rrWrite.merged>0&&rrWrite.observedAt>prev.at&&
      direction?.serial>0&&Number.isFinite(cur.rtt)&&cur.rtt>=0&&
      direction.observedAt+Math.max(100,cur.rtt*1000)<=prev.at&&
      canonicalDeliverySample===pm&&arbiterLosslessUplink&&publisherCovers(600)&&
      pm.since>=prev.at&&arbiterFastLossless&&fast.received===fast.sent&&fast.since>=prev.at;
    // A stats-decision gap immediately after a verified handover is
    // different from a broken route. If full 24k no longer fits, preserve
    // ONLY the old live camera using a smaller fully budgeted picture.
    // The first window may be missing the publisher sample (not a measured
    // deficit); subsequent windows need independent fresh current delivery.
    // No receiver/consent proof ever creates a new camera or changes voice
    // safety. The final cadence owner reprices against the applied audio.
    const constrainedSpeech=canonicalLocalOk&&canonicalRemoteOk&&cur.aRemoteFresh&&!canonicalEcho&&
      canonicalLoss!==null&&canonicalLoss<0.08&&health.audio.freshPlayout&&!health.audio.queuePressure&&
      !health.audio.lossUncertain&&canonicalConcealmentOk&&playout?.jbMs<300&&
      canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
      canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&cur.oA>prev?.oA&&cur.oV>prev?.oV&&
      cur.aOut>prev?.aOut&&cur.sealedAudioBytes>prev?.sealedAudioBytes&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.05;
    const narrowGap=canonicalFlowing&&quality===1&&qualityVideoCap===startupCameraBps&&
      canonicalVeto==="decision-context"&&routeContext.decisionGapOnly&&canonicalConnected&&routeContext.pairOk&&
      prev?.routeTransition&&repaired?.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=1500&&
      (!canonicalDeliveryMeasured||canonicalDeliveryOk);
    const fullCadenceFits=constrainedOwned&&cameraBudgetForVoice(Math.max(voiceCap,protectedVoice))
      .ledger(mediaArbiter.WIRE_HOLD_SHARE,startupCameraBps,5).fits;
    const narrowRenew=constrainedOwned&&canonicalFlowing&&canonicalTransportOk&&canonicalDeliveryOk&&
      (!fullCadenceFits||signals.inProgress);
    // A real bandwidth shortage can stop the existing camera. Once Opus
    // packetization actually reduces wire usage and GCC recovers, reclaim
    // only a narrow picture on that same owner. Two independent current
    // observations must pay the stricter admission share; a 40k estimate,
    // stale publisher receipt, changed sender or fresh user enable never can.
    // A verified repair can retire the entire measurement window without
    // retiring the actual camera owner. Only a fresh post-pause publisher
    // interval may bind its new generation; the next window must match it.
    const repairPauseUnbound=!!floorPause&&floorPause.cause==="repair-measurement"&&floorPause.generation===null&&floorPause.publisherEpoch===null;
    const pausedPublisher=!!floorPause&&canonicalDeliverySample===receipt?.publisherMotion&&canonicalDeliveryOk&&
      typeof receipt?.publisherGeneration==="bigint"&&typeof receipt?.publisherEpoch==="bigint"&&
      (repairPauseUnbound||receipt.publisherGeneration===floorPause.generation&&receipt.publisherEpoch===floorPause.publisherEpoch)&&
      canonicalDeliverySample.sent>=12&&canonicalDeliverySample.since>=floorPause.at&&canonicalDeliverySample.at>prev?.at;
    const pausedSpeechReady=mediaArbiter.pausedCameraSpeechRecovery({
      speechHealthy:canonicalSpeechHealthy,remoteFresh:cur.aRemoteFresh,remoteEcho:canonicalEcho,remoteLoss:canonicalLoss,
      receive:canonicalRecv,receiveRatio:canonicalRecvRatio,bufferMs:playout?.jbMs,freshPlayout:health.audio.freshPlayout,
      queuePressure:health.audio.queuePressure,lossUncertain:health.audio.lossUncertain,
      authenticatedAudioProgress:cur.oA>prev?.oA,encryptedAudioProgress:cur.aOut>prev?.aOut&&cur.sealedAudioBytes>prev?.sealedAudioBytes,
      wireMeasured:health.voice.measuredWireBps>0,videoLossCap,videoFresh:cur.vRemoteFresh,videoLoss:cur.vRemoteLoss,
    });
    const pausedWireReady=!!floorPause?.priorBase&&quality===0&&cameraTrackOwned&&canonicalTransportOk&&signals.routeAlive&&cur.pair==="succeeded"&&
      now>=floorPause.at&&now-floorPause.at<=(floorPause.cause==="repair-measurement"?4000:15000)&&cur.videoSender===floorPause.video&&configuredTracks.get(canonicalLiveSender)===canonicalTrack&&
      !cameraDirty&&!pc.__ucrTunnelHold&&!cur.rural&&(!cur.sendQueue||cur.sendQueue.state==="normal")&&!health.quality.transformPressure&&!cur.videoCpuLimited&&!document.hidden&&!screenSender&&
      pausedSpeechReady&&pausedPublisher;
    const pausedWirePlan=pausedWireReady?mediaArbiter.planConstrainedCamera(cameraBudgetForVoice(Math.max(voiceCap,protectedVoice)),startupCameraBps,true):null;
    const pausedRecovery=mediaArbiter.advancePausedCameraReturn(floorPause,{plan:pausedWirePlan,generation:receipt?.publisherGeneration,
      epoch:receipt?.publisherEpoch,sample:canonicalDeliverySample,unbound:repairPauseUnbound,now,previousAt:prev?.at});
    floorPause=pausedRecovery.pause;
    const constrainedReturn=pausedRecovery.plan;
    // The verified route may finish before a complete new publisher interval
    // is available. That is not a measured delivery deficit. Keep only the
    // old moving base for the first current decision, with fresh same-leg
    // consent, direct speech report, actual authenticated A/V progress and
    // the complete camera ledger. Old or malformed evidence cannot rearm it.
    const missingPublisher=deliveryEvidence.source==="missing"&&!!repaired&&
      [receipt?.publisherMotion,receipt?.motionIngress,receipt?.fast,motion].every(sample=>!sample||
        Number.isFinite(sample.at)&&sample.at<repaired.at);
    const partialPublisher=receipt?.motionSample;
    const noCurrentPartialDeficit=!partialPublisher||Number.isFinite(partialPublisher.at)&&partialPublisher.at<repaired?.at||
      Number.isFinite(partialPublisher.at)&&partialPublisher.at>=repaired?.at&&partialPublisher.at<=now&&now-partialPublisher.at<=450&&
      Number.isInteger(partialPublisher.sent)&&partialPublisher.sent>0&&Number.isInteger(partialPublisher.received)&&
      partialPublisher.received<=partialPublisher.sent&&partialPublisher.received/partialPublisher.sent>=0.92;
    // Do not mistake the missing first measurement after verified ICE repair
    // for a new camera intent. Keep only the identity of the already applied
    // base track, never its old wire/loss allowance. The ordinary audio-only
    // decision still applies until two complete current windows pay the
    // existing constrained-return ledger on that same owner and route.
    // Keep decision and diagnostic evidence attached to the same owner.
    // The mask projected by the test sidecar uses this exact ordered vector;
    // transport readiness for actual sending remains separately observable.
    const repairAdmissionEvidence=[quality===1,qualityVideoCap===startupCameraBps,cameraTrackOwned,
      !canonicalFlowing,canonicalOwnerSender===canonicalLiveSender&&canonicalOwnerTrack===canonicalTrack,
      !!lastAppliedBudget?.camera?.active,configuredTracks.get(canonicalLiveSender)===canonicalTrack,
      completedCameraGuard?.applied===true,completedCameraGuard?.track===canonicalTrack,!completedCameraGuard?.intentInvalidated,
      !qualityProbing&&!smallPicture&&!document.hidden&&!screenSender&&!cur.videoCpuLimited&&!health.quality.transformPressure,
      repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=1500,
      mediaArbiter.canRememberVerifiedRepairCameraOwner({repair:repaired,selectedPairId,now,
        previousRouteTransition:prev?.routeTransition===true,pair:cur.pair,dtls:cur.dtls,ice:cur.ice}),
      !!cur.audioSender&&cur.audioSender===prev?.audioSender&&!!cur.videoSender&&cur.videoSender===prev?.videoSender,
      canonicalLocalOk&&canonicalRemoteOk&&cur.aRemoteFresh&&!canonicalEcho&&canonicalConcealmentOk&&health.audio.freshPlayout,
      !health.audio.queuePressure&&!health.audio.lossUncertain&&!health.audio.lossPressure,
      health.voice.measuredWireBps===null,(!canonicalDeliveryMeasured?missingPublisher&&noCurrentPartialDeficit:canonicalDeliveryOk)];
    const repairMeasurementPause=repairAdmissionEvidence.every(Boolean);
    const verifiedReceiptGap=canonicalFlowing&&quality===1&&qualityVideoCap===startupCameraBps&&canonicalVeto==="motion-sample"&&
      missingPublisher&&noCurrentPartialDeficit&&canonicalTransportOk&&cur.pair==="succeeded"&&
      repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&repaired!==verifiedReceiptHoldRepair&&
      prev?.routeTransition&&now>=repaired.at&&now-repaired.at<=1500&&now-prev.at>=700&&now-prev.at<=1500&&
      cur.audioSender===prev?.audioSender&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      Number.isSafeInteger(cur.resp)&&Number.isSafeInteger(prev?.resp)&&cur.resp>prev.resp&&
      configuredTracks.get(canonicalLiveSender)===canonicalTrack&&playout?.discarded===0;
    const constrainedKeep=(narrowGap&&!canonicalWireRawOk||narrowRenew||verifiedReceiptGap)&&constrainedSpeech&&
      !cur.rural&&!health.quality.transformPressure&&!cur.videoCpuLimited&&!document.hidden&&!screenSender&&
      health.voice.measuredWireBps>0?mediaArbiter.planConstrainedCamera(cameraBudgetForVoice(Math.max(voiceCap,protectedVoice)),
        constrainedOwned?qualityVideoCap:startupCameraBps):null;
    if(verifiedReceiptGap&&constrainedKeep)verifiedReceiptHoldRepair=repaired;
    const constrainedHold=constrainedReturn||constrainedKeep;
    const canonicalBase=verifiedGap||receiveInterruption||boundaryLossHold||canonicalBaseHold||resumeFloor||!!constrainedHold||(canonicalReturn&&outboundLevel>0);
    const currentPlayoutGate={
      proof:cur.fastPlayoutProof,ownedBase:canonicalFlowing&&quality>=1&&
        canonicalOwnerSender===canonicalLiveSender&&canonicalOwnerTrack===canonicalTrack&&
        lastAppliedBudget?.camera?.active===true&&lastAppliedBudget.camera.baseMaxBitrate>=startupCameraBps&&
        directMedia&&!screenSender&&!qualityProbing&&!smallPicture&&!document.hidden&&!cur.videoCpuLimited,
      localVeto:canonicalVeto==="local-speech"&&!canonicalConcealmentOk,routeOk:canonicalTransportOk&&cur.pair==="succeeded",
      currentPlayout:health.audio.freshPlayout,receiveExact:canonicalRecv?.exact===true,receiveLoss:canonicalRecvRatio,
      remoteLoss:canonicalLoss,remoteFresh:Number.isFinite(cur.aRemoteAgeMs)&&cur.aRemoteAgeMs<=1500,remoteEcho:canonicalEcho,deliveryMeasured:canonicalDeliveryMeasured,
      deliveryRatio:canonicalDeliveryRatio,strictWireOk:health.voice.measuredWireBps>0&&validBwe&&
        mediaArbiter.evaluateBaseCameraWire({bwe,voiceReserveBps:cameraVoiceReserve(voiceCap),cameraBps:startupCameraBps,active:false}).ok,
      // A completed or measured receive-only loss episode must not prevent
      // arming the observation of a paused camera. Retention still rejects
      // this hold, and actual return requires new zero-loss playout windows.
      receiveLossHold:health.audio.lossPressure,
      queueOrLossPressure:health.audio.queuePressure||health.audio.lossUncertain||
        health.audio.outboundLossPressure||health.quality.transformPressure||cur.sendQueue&&cur.sendQueue.state!=="normal"||outboundLevel!==0,
      videoHealthy:videoLossCap===4&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.05,
      uplinkProgress:!!prev&&cur.aOut>prev.aOut&&cur.sealedAudioBytes>prev.sealedAudioBytes,
    };
    // The first comparison after a physical peer promotion has no prior
    // sender/counter window by construction. Do not equate that absence with
    // a changed active sender. Retain the exact already applied new-leg prime
    // only when the current authenticated baseline pays its actual wire cost.
    let standbyPrimePause=false;
    if(standbyPrimeBaseline&&prev===null&&quality===null){
      const baseline=standbyPrimeBaseline;standbyPrimeBaseline=null;
      const encodings=canonicalLiveSender?.getParameters()?.encodings;
      const encoding=encodings?.length===1?encodings[0]:null;
      const elapsed=now-baseline.at,bytes=cur.sealedAudioBytes-baseline.audioBytes;
      const measured=elapsed>0&&Number.isSafeInteger(cur.aOut)&&cur.aOut>0&&bytes>0?
        Math.ceil((bytes+cur.aOut*transportHeaderBytes)*8000/elapsed):null;
      const observedLoss=cur.exactAudioLoss===true&&cur.aIn>0&&Number.isInteger(cur.aLost)&&cur.aLost>=0?cur.aLost/(cur.aIn+cur.aLost):null;
      const observedConcealment=cur.exactAudioConcealment===true&&cur.neteq.samples>0&&Number.isFinite(cur.aConcealed)?cur.aConcealed/cur.neteq.samples:null;
      // Selecting the first pair initializes the parameter epoch once. A
      // real subsequent route change, gather or intent change cannot qualify.
      const firstPairBound=baseline.pair===null?selectedPairId!==null&&!health.pairChanged&&parameterEpoch===baseline.epoch+1:
        baseline.pair===selectedPairId&&baseline.epoch===parameterEpoch;
      // The first acknowledged prime has its own new physical baseline.
      // A prior loss-level classification is for optional video/detail, not
      // an independent speech veto when the *current* canonical quorum is
      // complete. Require a wholly post-prime publisher interval; absence,
      // stale delivery, severe loss, or real local damage keeps the veto.
      const primeDelivery=mediaArbiter.readPublisherDelivery({now,routeSince:baseline.at,
        publisherMotion:receipt?.version>=7&&typeof receipt.publisherGeneration==="bigint"&&
          typeof receipt.publisherEpoch==="bigint"?receipt.publisherMotion:null});
      const primeSpeech=mediaArbiter.evaluateSpeechQuorum({
        transportOk:routeContext.physicalConnected,localHealthy:observedLoss!==null&&observedLoss<0.08,
        receiveLossRatio:observedLoss,receivePressure:health.audio.lossPressure,receiveUncertain:health.audio.lossUncertain,
        concealmentOk:observedConcealment!==null&&observedConcealment<0.10,startupConcealmentHold:false,
        remoteLoss:canonicalLoss,remoteEcho:canonicalEcho,severeLossTicks,
        deliveryMeasured:primeDelivery.publisherCurrent,deliveryRatio:primeDelivery.ratio,
        deliveryOk:primeDelivery.publisherCurrent,quality:null,provedSpeechSpike:false});
      const baselineGate={firstBaseline:true,ownedPrime:cameraTrackOwned&&canonicalFlowing&&
        startupPrimeObserved&&canonicalLiveSender===baseline.sender&&canonicalTrack===baseline.track&&
        baseline.gather===currentGather()&&firstPairBound&&startupPrimeAt===baseline.at&&
        encoding?.active!==false&&!!encoding&&directMedia&&!screenSender&&!document.hidden&&!cameraDirty,
        routeOk:mediaArbiter.standbyPrimeRouteReady({physicalConnected:routeContext.physicalConnected,pair:cur.pair,
          pairId:selectedPairId,pairNominated:cur.pairNominated,consentResponses:cur.resp,tunnelHold:!!pc.__ucrTunnelHold}),
        elapsed,authenticated:cur.oA>baseline.openedAudio&&bytes>0&&cur.sealedVideo>startupPrimeSealed,
        audioCounters:!!cur.audioSender&&!!cur.audioReceiver&&cur.neteq.outputAvailable===true&&cur.neteq.jbEmitted>0,
        receiveLoss:observedLoss,concealedRatio:observedConcealment,
        remoteFresh:cur.aRemoteFresh&&Number.isFinite(cur.aRemoteAgeMs)&&cur.aRemoteAgeMs<=1500&&!canonicalEcho,
        remoteLoss:canonicalLoss,blocked:health.audio.queuePressure||health.audio.lossPressure||health.quality.transformPressure||
          cur.videoCpuLimited||videoLossCap<1||outboundLevel>=4&&!primeSpeech.healthy||
          cur.sendQueue&&cur.sendQueue.state!=="normal"||
          canonicalDeliveryMeasured&&canonicalDeliveryRatio<0.92||
          receipt?.latestDirectional&&receipt.latestDirectional.fraction/256>=0.08||
          receipt?.downlinkCongestion&&(receipt.downlinkCongestion.queueDelayMs>=40||receipt.downlinkCongestion.lossFraction/256>=0.08),
        bwe,voiceReserveBps:measured>0?Math.max(measured,cameraVoiceReserve(voiceCap)):null,
        overheadPerFrameBps:2*8*Math.max(160,health.voice.overheadBytes??160),cap:encoding?.maxBitrate,fps:encoding?.maxFramerate};
      const standbyBaselineHold=mediaArbiter.canRetainStandbyPrimeBaseline(baselineGate);
      // A real pressure veto still stops video. The acknowledged prime is
      // not a cold camera, though: preserve the exact physical owner for the
      // existing two-window recovery, never a previous-route receipt.
      standbyPrimePause=!standbyBaselineHold&&cur.pair==="succeeded"&&
        mediaArbiter.canRememberStandbyPrimeOwner(baselineGate);
      if(standbyBaselineHold){
        health.quality.cameraArbiter={mode:mediaArbiter.Mode.BASE,reason:"hold-standby-first-baseline"};
        health.quality.videoCapBps=encoding.maxBitrate;health.quality.videoFps=encoding.maxFramerate;
        return;
      }
    }
    const fastPlayoutHold=mediaArbiter.retainBaseAfterCurrentPlayoutRecovery(currentPlayoutGate);
    const existingBasePicture=fastPlayoutHold||mixedBase||heldHandoverUplink||startupBase||startupReceiptPicture||resumeBase||retainRepairedBase||retainBorrowedBase||retainMeasuredMotion||sparseVideoRetained||startupVideoHold||arbiterHoldBase||canonicalBase||startupConcealmentBase||decisionContextHold;
    const sendPressure=!!cur.sendQueue&&cur.sendQueue.state!=="normal";
    const canonicalHandoverWindow=!!repaired&&repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=1000;
    const rawPubMotion=receipt?.publisherMotion;
    const handoverPubValid=canonicalHandoverWindow&&!!rawPubMotion&&Number.isFinite(rawPubMotion.at)&&
      rawPubMotion.at<=now&&now-rawPubMotion.at<=450&&
      Number.isInteger(rawPubMotion.sent)&&rawPubMotion.sent>=12&&
      Number.isInteger(rawPubMotion.received)&&rawPubMotion.received>=0&&rawPubMotion.received<=rawPubMotion.sent;
    if(health.pairChanged||!cur.audioSender||cur.audioSender!==prev?.audioSender){lowDeliveryTicks=0;highReceiveLossTicks=0;}
    if(canonicalDeliveryMeasured){lowDeliveryTicks=canonicalDeliveryRatio<0.92?Math.min(10,lowDeliveryTicks+1):0;}
    if(canonicalRecvRatio!==null){highReceiveLossTicks=health.audio.lossPressure&&canonicalRecvRatio>0.08?Math.min(10,highReceiveLossTicks+1):0;}

    const admittingIntoQueue=directMedia&&quality===0&&health.neteq?.last?.jbMs>=300&&!health.audio.drainingJitterBuffer;
    const promotionBlock=document.hidden?"background":cur.videoCpuLimited?"encoder-cpu":
      health.audio.queuePressure||admittingIntoQueue?"speech-buffer":sendPressure?"send-queue":null;
    health.quality.promotionBlock=promotionBlock;
    const probeRoom=validBwe?Math.floor(bwe-reserve(audioTierBps[0])):0;
    const probeFits=probeRoom>=24000&&videoLossCap===4&&(voiceCap!==16000||bwe>=80000);
    const pathReady=!promotionBlock&&validBwe&&health.voice.measuredWireBps!==null&&cleanReports>=3&&outboundLevel===0&&
      videoLossCap===4&&cur.dtls==="connected"&&cur.pair==="succeeded"&&
      (cur.ice==="connected"||cur.ice==="completed")&&canSendCamera();
    const roomForSmall=pathReady&&packetMs===60&&bwe>=72000&&bwe*0.98>=reserve(voiceCap)+thumbnailWireBps&&
      (cur.vRemoteLoss===null||cur.vRemoteLoss<0.02);
    const earlySmallFits=bwe>=80000&&bwe*0.90>=reserve(audioTierBps[0])+thumbnailWireBps;
    const rural=cur.rural&&packetMs===60&&validBwe&&canSendCamera()&&!screenSender&&!promotionBlock&&
      !health.audio.lossPressure&&!cur.videoCpuLimited&&cur.pair==="succeeded"&&!restarting&&
      health.voice.measuredWireBps>0&&reserve(16000)+cur.rural.videoCapBps<=bwe;
    const curRttMs=Number.isFinite(cur.rtt)&&cur.rtt>0?cur.rtt*1000:null;
    const probeLocalAudioOk=health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&!health.audio.outboundLossPressure;
    const voiceStarved=directMedia&&!screenSender&&validBwe&&speechHistory.severeSince!==null&&
      now-speechHistory.severeSince>3000&&bwe<voiceWireBps;
    const directionalRemoteCollapse=directMedia&&!screenSender&&!!speechHistory?.directionalCollapse;
    const screenOnNow=pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live");

    // Stage 2: Single canonical evidence normalization (computed ONCE per tick).
    const cameraEvidence=mediaArbiter.buildCameraEvidence({
      directMedia,screenSender,screenOn:screenOnNow,canSendCamera:canSendCamera(),
      quality,qualityVideoCap,qualityVideoFps,existingCamera,canonicalFlowing,cameraTrackOwned,
      videoLossCap,vRemoteLoss:cur.vRemoteLoss,lowVideo,flowingPicture,
      rural:rural?cur.rural:null,
      routeContext,pairChanged:health.pairChanged,restarting,decisionGap,
      handoverWindow:canonicalHandoverWindow,activeConsentHold:signals.activeConsentHold,
      settledPath,pathReady,
      localHealthy:signals.localAudioHealthy,freshPlayout:health.audio.freshPlayout,
      concealmentOk:canonicalConcealmentOk,startupConcealmentHold,startupUnmeasuredPlayout,
      inboundPacketInterval:cur.inboundPacketInterval,receiveLossRatio:canonicalRecvRatio,
      receivePressure:health.audio.lossPressure,receiveUncertain:health.audio.lossUncertain,
      highReceiveLossTicks,
      jbMs:health.neteq?.last?.jbMs,concealedPct:health.neteq?.last?.concealedPct,
      concealedTotalPct:health.neteq?.last?.concealedTotalPct,discarded:health.neteq?.last?.discarded,
      remoteLoss:canonicalLoss,remoteSampleCount:Math.max(10,Math.round(1000/Math.max(10,packetMs||20))),
      remoteEcho:canonicalEcho,elevatedRemoteReports:speechHistory?.elevatedReports??0,
      severeLossTicks,outboundLevel,
      deliveryMeasured:canonicalDeliveryMeasured,deliveryRatio:canonicalDeliveryRatio,
      deliverySampleCount:canonicalDeliverySample?.sent??0,deliveryOk:canonicalDeliveryOk,
      lowDeliveryTicks,
      handoverDeliveryRatio:handoverPubValid?rawPubMotion.received/rawPubMotion.sent:null,
      handoverDeliveryCount:handoverPubValid?rawPubMotion.sent:0,
      voiceStarved,directionalRemoteCollapse,remoteCollapse:!!speechHistory?.remoteCollapse,
      speechQuorum,
      validBwe,bwe,tierFor,baseVoiceReserve,cameraBps:startupCameraBps,baseWireEval,
      measuredWireBps:health.voice.measuredWireBps,wireRawOk:canonicalWireRawOk,wireOk:canonicalWireOk,
      wireLowTicks:canonicalWireLowTicks,residual,probeRoom,probeFits,constrainedHold,
      sendQueue:cur.sendQueue,sendQueuePressure:sendPressure,queuePressure:health.audio.queuePressure,
      admittingIntoQueue,rttMs:curRttMs,
      hidden:document.hidden,tunnelHold:!!pc.__ucrTunnelHold,
      cameraIntent:typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent(),
      cpuLimited:Boolean(cur.videoCpuLimited),hasEncodeTiming:Boolean(cur.hasEncodeTiming),
      avgEncodeTimeMs:cur.avgEncodeTimeMs,thermalStep,promotionBlock,
      existingBasePicture,canonicalReturn,voiceFirstPicture,retainLow,
      canonicalBaseHold,resumeFloor,constrainedReturn,arbiterHoldBase:arbiterHoldBase||fastPlayoutHold,arbiterHoldReason:fastPlayoutHold?"hold-current-playout":arbiterHoldReason,
      boundaryLossHold,receiveInterruption,verifiedGap,verifiedReceiptGap,matchedReportGap,
      startupConcealmentBase,decisionContextHold,motionFloorBlock,
    });
    const nonCongestiveLossHold=cameraEvidence.holds.nonCongestiveLossHold;
    const basePicture=cameraEvidence.holds.basePicture;

    const hwPipeline=window.UcrWebCodecs?.HardwareVideoPipeline?.forCamera?.(canonicalTrack);
    const cleanCameraBase=!!canonicalTrack&&!canonicalForeign&&!screenSender&&canSendCamera()&&videoProgress&&
      signals.routeAlive&&!signals.inProgress&&signals.localAudioHealthy&&!promotionBlock&&
      !health.audio.lossPressure&&!health.audio.outboundLossPressure&&!health.quality.transformPressure&&
      outboundLevel===0&&videoLossCap===4&&!cur.aRemoteEcho&&cur.aRemoteLoss===0&&
      cur.aRemoteAgeMs<=1500&&cur.vRemoteAgeMs<=1500;
    const link={bwe,smoothedSpeechLoss:ewmaRemoteSpeechLoss,videoLoss:cur.vRemoteLoss,
      localAudioHealthy:signals.localAudioHealthy};
    const dipHoldEligible=validBwe&&settledPath&&quality!==null&&quality>=1&&!qualityProbing&&!smallPicture&&
      outboundLevel===0&&videoLossCap===4&&videoProgress&&!cur.videoCpuLimited&&health.audio.freshPlayout&&
      !health.audio.queuePressure&&!health.audio.lossPressure&&!health.pairChanged&&cur.pair==="succeeded"&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&health.voice.measuredWireBps>0&&
      health.voice.measuredWireBps<=0.85*bwe&&canSendCamera();

    // Stage 2: Single canonical camera decision owner (mediaArbiter.decideCamera).
    const cameraDecision=mediaArbiter.decideCamera(
      {arbiterState,previousDecision,thermalStep,canonicalLastVeto,tierProbe},
      cameraEvidence,
      {
        now,
        tierFloors,
        signals,
        dipHoldEligible,
        releaseHeadroomOnDip:Boolean(detailActive||upProbe.applied||upliftNow),
        tierReadySince,
        tierRecovery,
        probe:{
          clearRetrySmall:!validBwe||packetMs!==60||!canSendCamera()||cur.videoCpuLimited||(cur.aRemoteFresh&&cur.aRemoteLoss>=0.01),
          roomForSmall,
          earlySmallFits,
          smallPicture,
          retiredSmall,
          videoProgress,
          canRetrySmall:tierProbe.backoffMs===30000&&videoProgress&&cur.aRemoteFresh&&
            cur.aRemoteLoss>=0.01&&cur.aRemoteLoss<0.10&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
            validBwe&&packetMs===60&&canSendCamera()&&!cur.videoCpuLimited,
          probeTransportAlive:cur.pair==="succeeded"&&cur.dtls==="connected"&&canSendCamera()&&!cur.videoCpuLimited,
          currentVideoCapBps:health.quality.videoCapBps,
          probeLocalAudioOk,
          cleanReports,
          selectedPairId,
        },
        onPostProbeTarget:(postProbeTarget)=>{
          const cleanCamera=cleanCameraBase;
          if(!cleanCamera)fastTierSince.fill(0);
          const fastReadyAt=[];
          const hwVideoActive=!!hwPipeline?.isActive();
          for(let i=1;i<tierReadySince.length;i++){
            if(tierRecovery&&tierRecovery.since===null)continue;
            tierReadySince[i]=!promotionBlock&&i<=postProbeTarget?(tierReadySince[i]||now):0;
            const hold=!tierRecovery&&cleanCamera&&i<=postProbeTarget?mediaArbiter.computeTierHoldMs({
              ...link,requiredWireBps:reserve(Math.max(voiceCap,audioTierBps[i]))+tierFloors[i],
              rttMs:cur.rtt==null?null:cur.rtt*1000,hwVideoActive,cpuLimited:!!cur.videoCpuLimited,
              sinceRepairMs:repaired?now-repaired.at:Infinity,
            }):10000;
            fastTierSince[i]=hold<10000?(fastTierSince[i]||now):0;
            if(fastTierSince[i])fastReadyAt[i]=fastTierSince[i]+hold;
          }
          return fastReadyAt;
        },
        evaluateReadiness:(postDipTarget)=>{
          const pictureFits=tierFor>=1||(lowVideo&&health.voice.measuredWireBps>0&&
            bwe*0.8>=reserve(audioTierBps[0])+32000);
          const lateHandoverWindow=lastHandoverAt!==null&&now-lastHandoverAt<=15000&&
            lastOutboundLossPressureAt>=lastHandoverAt&&outboundLevel>0&&
            !health.audio.lossPressure&&health.neteq?.last?.concealedPct<5;
          const recoverySpeech=quality===0&&pictureFits&&lastHandoverAt!==null&&
            !health.pairChanged&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
            (cur.ice==="connected"||cur.ice==="completed")&&health.audio.freshPlayout&&
            !health.audio.queuePressure&&!health.audio.lossPressure&&health.neteq?.last?.concealedPct<5&&
            cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&!cur.aRemoteEcho&&
            !cur.videoCpuLimited&&canSendCamera();
          const cleanHandover=recoverySpeech&&(now-lastHandoverAt<=10000||lateHandoverWindow);
          const stationarySender=pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video");
          if(stationaryPause&&(!stationarySender||stationaryPause.track!==stationarySender.track||
             stationaryPause.sender!==cur.audioSender||stationaryPause.pairId!==selectedPairId||
             lastHandoverAt!==null||health.pairChanged||repaired||!canSendCamera()||document.hidden||
             now<stationaryPause.at||now-stationaryPause.at>15000))stationaryPause=null;
          if(stationaryPause&&health.audio.queuePressure)stationaryPause.queued=true;
          const priorQueue=prev?.queueDelivery;
          const cleanQueueSample=stationaryPause?.queued&&canonicalTransportOk&&
            canonicalDeliverySample===pm&&arbiterLosslessUplink&&publisherCovers(600)&&
            pm.since>=stationaryPause.at&&pm.since>=prev.at&&canonicalLoss===0&&!canonicalEcho&&
            cur.vRemoteLoss===0&&canonicalRecvRatio===0&&canonicalRecv.received>=30&&
            canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
            health.audio.freshPlayout&&playout?.discarded===0&&playout.concealedPct===0&&
            !health.audio.lossUncertain&&!health.quality.transformPressure&&canonicalWireRawOk&&
            typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"&&
            (!rrWrite||rrWrite.raw===0&&rrWrite.merged===0&&rrWrite.heldSerial===0&&
              rrWrite.publisherGeneration===receipt.publisherGeneration&&rrWrite.publisherEpoch===receipt.publisherEpoch);
          if(cleanQueueSample){
            const serial=directWrite&&rrWrite.observedAt>prev.at?rrWrite.reportSerial:0;
            const advance=priorQueue&&serial?(serial-priorQueue.serial)>>>0:0;
            const same=priorQueue&&priorQueue.pause===stationaryPause&&priorQueue.generation===receipt.publisherGeneration&&
              priorQueue.epoch===receipt.publisherEpoch&&(!serial||!priorQueue.serial||advance>0&&advance<0x80000000)&&
              cur.audioReceiver===prev.audioReceiver&&now>prev.at&&now-prev.at<=1500;
            cur.queueDelivery={pause:stationaryPause,generation:receipt.publisherGeneration,
              epoch:receipt.publisherEpoch,serial:serial||(same?priorQueue.serial:0),
              confirmedAt:serial?now:same?priorQueue.confirmedAt:null,
              from:same?priorQueue.from:now-canonicalRecv.elapsed,windows:same?Math.min(3,priorQueue.windows+1):1};
          }
          const queueRecovered=cur.queueDelivery?.windows===3&&now-cur.queueDelivery.from>=2800&&
            cur.queueDelivery.confirmedAt!==null&&now-cur.queueDelivery.confirmedAt<=1500&&cur.aRemoteFresh&&
            fast&&fast.windows>=2&&fast.sent>=20&&fast.received>=fast.sent&&fast.received<=fast.sent+1&&
            fast.since>=stationaryPause.at&&now>=fast.at&&now-fast.at<=450;
          const stationarySpeech=directMedia&&!screenSender&&quality===0&&!!stationaryPause&&
            configuredTracks.get(stationarySender)===stationaryPause.track&&pictureFits&&
            cur.audioSender&&cur.audioSender===prev?.audioSender&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
            (cur.ice==="connected"||cur.ice==="completed")&&!decisionGap&&!cur.videoCpuLimited&&
            health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
            health.neteq?.last?.concealedPct<5&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
            cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&!cur.aRemoteEcho&&
            (cur.vRemoteLoss===null||cur.vRemoteLoss<0.01)&&videoLossCap===4&&
            !(receipt?.directional?.fraction>0)&&(queueRecovered||fast&&fast.windows>=2&&fast.sent>=8&&fast.received===fast.sent&&
            fast.since>=stationaryPause.at&&now>=fast.at&&now-fast.at<=450)&&
            health.voice.measuredWireBps>0&&validBwe&&bwe*.8>=reserve(voiceCap)+32000;
          if(stationaryPause?.queued){
            const drained=stationarySpeech&&!outboundLevel&&cur.aRemoteFresh&&
              cur.inboundPacketInterval?.exact&&cur.inboundPacketInterval.lost===0&&
              cur.inboundPacketInterval.received>=30&&health.neteq?.last.discarded===0;
            stationaryPause.drained=drained?Math.min(3,(stationaryPause.drained||0)+1):0;
          }
          const cleanReadiness=cleanHandover||stationarySpeech;
          const currentReadiness=recoverySpeech||stationarySpeech;
          const narrowFloorProof=stationarySpeech||directMedia&&!screenSender&&recoverySpeech&&
            (cleanHandover||speechHoldReleased)&&repaired?.pairId===selectedPairId&&
            repaired.at>=lastHandoverAt-1500&&now>=repaired.at&&now-repaired.at<=15000&&
            cur.audioSender&&cur.audioSender===prev?.audioSender&&fast&&fast.windows>=2&&fast.sent>=8&&
            fast.received===fast.sent&&fast.since>=repaired.at&&now>=fast.at&&now-fast.at<=450&&
            Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
            videoLossCap===4&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
            !decisionGap&&!document.hidden&&health.voice.measuredWireBps>0&&
            bwe*0.8>=reserve(voiceCap)+32000;
          const priorFloor=videoReadyFloorOwner;
          const floorScope=stationarySpeech?stationaryPause:repaired;
          const sameFloor=priorFloor&&priorFloor.sender===cur.audioSender&&
            priorFloor.repair===floorScope&&priorFloor.pairId===selectedPairId&&
            now>=priorFloor.reportAt&&now-priorFloor.reportAt<=2400;
          if(!narrowFloorProof)videoReadyFloorOwner=null;
          else if(cur.aRemoteFresh)videoReadyFloorOwner={sender:cur.audioSender,repair:floorScope,pairId:selectedPairId,
            reportAt:now,reports:Math.min(3,sameFloor?priorFloor.reports+1:1)};
          else if(!sameFloor)videoReadyFloorOwner=null;

          if(basePicture){
            videoReadySince=videoReadyReportAt=0;videoReadyFloorOwner=null;
            return null;
          }
          if(quality===0&&postDipTarget>0&&!outboundLevel&&!promotionBlock){
            const cleanReturnAudioOk=cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
              health.audio.freshPlayout&&!health.audio.queuePressure&&(!health.audio.lossPressure||vfModerateReceive)&&
              (health.neteq?.last?.concealedPct<5||vfReceiveConcealmentOk)&&canSendCamera();
            const cleanReturnSample=cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&!cur.aRemoteEcho&&cleanReturnAudioOk;
            const cleanReturnEcho=cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&cur.aRemoteEcho&&vfMeasuredUplink&&cleanReturnAudioOk;
            if(videoReadyReportAt){
              if((!currentReadiness&&!cleanReturnSample&&!cleanReturnEcho)||now-videoReadyReportAt>2400)
                videoReadySince=videoReadyReportAt=0;
              else if(!cur.aRemoteFresh&&!cleanReturnEcho){cur.cameraWait="report";return {wait:"report"};}
              else videoReadyReportAt=now;
            }
            if(!videoReadySince)videoReadySince=(priorVoiceFirstSince&&(cleanReturnSample||cleanReturnEcho))?priorVoiceFirstSince:now;
            const queueDrained=stationaryPause?.drained===3&&now-videoReadySince>=2000;
            const stationaryCompleted=stationarySpeech&&cur.aRemoteFresh&&cleanReports>=3&&
              (queueRecovered||(speechHoldReleased&&videoReadyReportAt>0||queueDrained)&&videoReadyFloorOwner?.reports>=3);
            const completedSpeechHold=stationaryCompleted||directMedia&&!screenSender&&speechHoldReleased&&
              recoverySpeech&&videoReadyReportAt>0&&cur.aRemoteFresh&&cleanReports>=3&&
              repaired?.pairId===selectedPairId&&repaired.at>=lastHandoverAt-1500&&now>=repaired.at&&now-repaired.at<=15000&&
              health.neteq?.last?.jbMs!==null&&health.neteq?.last?.jbMs<300&&
              videoLossCap===4&&health.voice.measuredWireBps>0;
            const fullBaseFits=completedSpeechHold&&!stationaryCompleted&&bwe*0.85>=reserve(voiceCap)+100000;
            const chFloor=!!(completedSpeechHold&&!fullBaseFits&&narrowFloorProof&&(queueRecovered||videoReadyFloorOwner?.reports>=3));
            const chPicture=!!(fullBaseFits||chFloor);
            if(now-videoReadySince<3000&&!chPicture){
              const tcpRoute=tcpPause&&directMedia&&!screenSender&&repaired?.kind==="stall"&&repaired===prev?.verifiedRepair&&
                repaired.pairId===selectedPairId&&selectedPairId!==tcpPause.pair&&
                (!repaired.previousPairId||repaired.previousPairId===tcpPause.pair)&&
                repaired.at>=tcpPause.at&&repaired.at>=lastHandoverAt-1500&&
                prev.at>=repaired.at&&now-repaired.at<=4000&&prev.queueEpoch===cur.queueEpoch&&
                prev.pair==="succeeded"&&prev.dtls==="connected"&&
                health.path.localType==="relay"&&health.path.relayProtocol==="tcp"&&
                configuredTracks.get(canonicalLiveSender)===canonicalTrack&&signals.routeAlive&&
                !cameraDirty&&!pc.__ucrTunnelHold&&!health.quality.transformPressure;
              const delivered=tcpRoute&&directWrite&&canonicalLoss===0&&rrWrite.observedAt>prev.at&&
                typeof receipt.publisherGeneration==="bigint"&&typeof receipt.publisherEpoch==="bigint"&&
                !(receipt.directional?.fraction>0)&&canonicalDeliverySample===pm&&
                arbiterLosslessUplink&&publisherCovers(600)&&pm.since>=prev.at;
              const tcpWireFits=delivered&&cameraBudgetForVoice(Math.max(voiceCap,protectedVoice))
                .ledger(mediaArbiter.WIRE_ADMIT_SHARE,startupCameraBps,5).fits;
              const tcpReady=delivered&&recoverySpeech&&speechCarriesBase&&canonicalWireRawOk&&
                tcpWireFits&&!mixedBase&&!startupVideoHold&&!sparseVideoRetained&&!receiveInterruption&&!boundaryLossHold&&
                videoLossCap===4&&(cur.vRemoteLoss===null||cur.vRemoteLoss===0)&&
                canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
                canonicalRecv.lost===0&&canonicalRecv.received>=12&&cur.oA>prev.oA&&
                !health.audio.lossUncertain&&health.audio.sampledNetEq&&playout?.discarded===0&&
                Number.isFinite(playout.jbMs)&&playout.jbMs<300;
              if(!tcpReady){
                cur.cameraWait="readiness";
                if(tcpPause)cur.tcpWait=!tcpRoute?"route":!delivered?"delivery":!tcpWireFits?"wire-budget":"speech-or-budget";
                return {wait:"readiness"};
              }
              cur.tcpFloorReturn=true;
              videoReadyReportAt=0;videoReadyFloorOwner=null;deferredSpeechRelease=null;
              return {wait:null,completedHoldPicture:true,completedHoldFloor:true};
            }
            videoReadyReportAt=0;videoReadyFloorOwner=null;
            if(chPicture)deferredSpeechRelease=null;
            return {wait:null,completedHoldPicture:chPicture,completedHoldFloor:chFloor};
          }
          if(!promotionBlock&&cleanReadiness&&cur.aRemoteFresh){
            if(!videoReadyReportAt||now-videoReadyReportAt>2400)videoReadySince=now;
            videoReadyReportAt=now;
          }else if(promotionBlock||!cleanReadiness||!videoReadyReportAt||now-videoReadyReportAt>2400){
            videoReadySince=videoReadyReportAt=0;
          }
          return null;
        },
        admissionExtra:{
          protectedInterval:fastPlayoutHold||boundaryLossHold||receiveInterruption||verifiedGap||!!constrainedHold||startupConcealmentBase||singleConsentCheck||
            (cur.routeTransition&&cur.pair==="in-progress"&&cur.dtls==="connected"&&quality===1),
          partial:!cur.audioSender||!cur.videoSender||!prev?.audioSender||!prev?.videoSender||
            !health.neteq?.last||!cur.dtls||!cur.ice||!cur.pair,
          baseWireShortage:canonicalSpeechHealthy&&!canonicalWireOk&&health.voice.measuredWireBps>0&&
            validBwe&&bwe>=health.voice.measuredWireBps*0.75,
          canSlide:!constrainedHold&&quality===1&&canonicalFlowing&&canonicalTransportOk&&!!boundedMotionTrack&&
            validBwe&&bwe>=60000,
          isolatedSpike:cur.aRemoteFresh&&!cur.aRemoteEcho&&cur.aRemoteLoss>=0.09&&
            cur.aRemoteLoss<=0.10&&ewmaRemoteSpeechLoss!==null&&ewmaRemoteSpeechLoss<0.08,
        },
      }
    );

    // Apply pure state transitions returned by decideCamera.
    thermalStep=health.quality.thermalStep=cameraDecision.nextState.thermalStep;
    const guard=cameraDecision.thermalGuard;
    health.quality.deviceGuard=guard.reason;
    if(cameraDecision.probeFailedDelta>0)health.quality.probeFailures+=cameraDecision.probeFailedDelta;
    Object.assign(tierProbe,cameraDecision.nextState.tierProbe);
    if(cameraDecision.resetVideoTimestamps){lastCleanVideoAt=lastSentVideoAt=0;}
    if(rural){tierReadySince.fill(0);fastTierSince.fill(0);}
    previousDecision=cameraDecision.nextState.previousDecision;
    arbiterState=cameraDecision.nextState.arbiterState;
    canonicalLastVeto=cameraDecision.nextState.canonicalLastVeto;
    if(cameraDecision.earlyReturn)return;

    // Single immutable camera decision outputs (no downstream target mutations).
    const {
      target,
      probing,
      abortProbe,
      thumbnail,
      slideMode,
      beforeVideoLoss,
      sendLimited,
      completedHoldPicture,
      completedHoldFloor,
      arbiterDecision:decision,
    }=cameraDecision;
    const cleanCamera=cleanCameraBase&&!probing&&!abortProbe;
    if(!cleanCamera)fastTierSince.fill(0);
    if(cur.tcpFloorReturn&&target!==1)cur.tcpFloorReturn=false;
    health.quality.extremeMode=rural?cur.rural.mode:null;
    health.quality.cameraArbiter={
      ...cameraDecision.arbiterDiag,
      signals,
      completeInterval:!!(boundaryLossHold&&matchedReportGap&&completeInterval),
      postRepairCheck:!!(boundaryLossHold&&postRepairCheck),receiveEdge:!!(boundaryLossHold&&receiveEdge),
      duplexAnchor:!!priorDuplex,duplexCurrent:!!sameDuplex,openGap:!!openGap,sendConfirmed:!!sendingWell,
      consentDelivery:!!(boundaryLossHold&&consentDelivery),repairDelivery:!!(boundaryLossHold&&repairDelivery),newerDelivery:!!(boundaryLossHold&&newerDelivery),
      priorFloor:!!priorFloor,reportAdvanced:reportAdvance>0&&reportAdvance<0x80000000,heldDownlinkRecovery:!!(boundaryLossHold&&heldDownlinkRecovery),
      shortDownshift:!!(boundaryLossHold&&shortProgress),pooledDelivery:!!(boundaryLossHold&&pooledDelivery),
      floorReadyMs:floorReady?now-floorPause.since:0,
    };
    const arbiterStepDownAudio=arbiterHoldBase&&arbiterStepDownVoice;
    let audioTier=lowVideo||probing||thumbnail||arbiterStepDownAudio?0:outboundLevel>0?Math.max(target,tierFor):
      videoLossCap<beforeVideoLoss||sendLimited?Math.max(target,Math.min(qualityAudioTier??tierFor,tierFor)):target;
    // A transient high estimate during an outage cannot justify a higher
    // regular Opus tier. The emergency 16k cap has its own release below.
    if((target===0||recoveringPicture)&&outboundLevel&&qualityAudioTier!==null)audioTier=Math.min(audioTier,qualityAudioTier);
    // With 60 ms packets and ~158 B of envelope, even the lowest regular
    // Opus tier consumes ~51 kbit/s. Reserve speech headroom on the mobile
    // tail. Release the emergency cap with hysteresis before enabling video.
    // r14 audio first (field dumps r13b: the PC sent 40k Opus for 224 of
    // 281 s at a 385k median estimate because the Opus tier followed the
    // picture tier; the phone sent up to 64k): spare capacity at the
    // CURRENT picture tier goes to speech before optional detail. The
    // tier's minimum detail rate must still fit and a higher Opus tier needs
    // 16k of margin. Outbound loss
    // never raises it (loss is not cured by a lower Opus rate either, so an
    // applied tier that still fits is kept); queue, probes and residual
    // pictures keep the regular tier.
    let upliftWire=0;
    // First low-picture admission must still install the normal voice tier;
    // a camera cap is not a reason to leave Opus at its startup fallback.
    health.quality.completedHoldFloor=completedHoldFloor;
    const preserveBaseVoice=!arbiterStepDownAudio&&(completedHoldPicture||(basePicture&&((!primedLowStartup&&!startupVideoHold)||qualityAudioTier!==null))||(voiceFirstPicture&&!validBwe));
    const preserveUnmeasuredVoice=lossWithoutBwe&&qualityAudioTier!==null;
    if(preserveBaseVoice||preserveUnmeasuredVoice)audioTier=qualityAudioTier??audioTier;
    if(!basePicture&&!completedHoldPicture&&validBwe&&target>=1&&!lowVideo&&!probing&&!thumbnail&&videoLossCap===4&&
       health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
       typeof ucrVoiceWireBps==="function"&&typeof UCR_VIDEO_TIER_FLOOR_BPS!=="undefined"){
      const over=health.voice.overheadBytes??160,hold=outboundLevel>0||retainLow;
      const excess=Math.max(0,(health.voice.measuredWireBps??0)-ucrVoiceWireBps(Math.max(voiceCap,health.voice.encoderBps||0),over,packetMs,transportHeaderBytes));
      const keep=retainLow?24000:Math.round((UCR_VIDEO_TIER_FLOOR_BPS[target]||0)*1.15);
      const base=audioTier;
      for(let a=audioTierBps.length-1;a>base;a--){
        if(hold&&a>(qualityAudioTier??0))continue;
        if(0.85*bwe-(ucrVoiceWireBps(audioTierBps[a],over,packetMs,transportHeaderBytes)+excess)>=keep+(a>(qualityAudioTier??0)?16000:0)){
          audioTier=a;upliftWire=Math.max(0,ucrVoiceWireBps(audioTierBps[a],over,packetMs,transportHeaderBytes)-ucrVoiceWireBps(audioTierBps[base],over,packetMs,transportHeaderBytes));break;
        }
      }
    }
    const remoteDownlinkCollapsed=target===0&&directMedia&&!screenSender&&!!speechHistory?.remoteCollapse;
    health.voice.remoteCollapse=remoteDownlinkCollapsed;
    const voiceWire24At60=mediaArbiter.computeVoiceWireBps(audioTierBps[0],health.voice.overheadBytes??160,60,transportHeaderBytes);
    const speechOnly=rural||remoteDownlinkCollapsed||target===0&&validBwe&&bwe>0&&bwe*0.85<(health.quality.audioCapBps<=16000?Math.max(68000,voiceWire24At60+12000):voiceWire24At60);
    const collapseAudioCap=(remoteDownlinkCollapsed||(validBwe&&bwe>0&&bwe<(health.quality.audioCapBps<=6000?42000:36000)))?6000:(validBwe&&bwe>0&&bwe<(health.quality.audioCapBps<=10000?55000:45000))?10000:16000;
    const plannedVoice=thumbnail||preserveBaseVoice||preserveUnmeasuredVoice?voiceCap:speechOnly?collapseAudioCap:audioTierBps[audioTier];
    // Never carry the optional 96k rate into a preserved baseline plan.
    // On proven low-BWE audio-only collapse (speechOnly) or proven remote
    // downlink collapse, do not let protectedVoice (28k) clobber the emergency
    // cap; below 45k BWE (or remote collapse) use 10k so 10k + 60ms E2EE
    // framing fits inside a 30 kbps channel.
    let audioCap=(rural||speechOnly)?collapseAudioCap:Math.min(64000,Math.max(protectedVoice,quality===0&&target>0?voiceCap:0,slideMode?audioTierBps[0]:plannedVoice));
    // A wide estimate alone is not evidence that the first HD burst is
    // safe. On a direct call, keep the already admitted picture small
    // until playout and independent speech reports corroborate it.
    // This is a camera cap, not a change to the Opus tier or the loss rule.
    // The primed direct camera starts before the first actual path sample.
    // CI on 180 ms routes showed that even a 100k first picture can compete
    // with encrypted Opus during probing. Stay at the existing 24k base
    // picture until independent speech AND camera receipts agree. Elapsed
    // setup time alone cannot release that cap.
    const primedCamera=directMedia&&!!startupPrimedTrack&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track===startupPrimedTrack);
    const verifyingStartupCamera=directMedia&&lastHandoverAt===null&&(primedCamera||now-startedAt<=8000);
    if(verifyingStartupCamera&&health.pairChanged)startupCameraProven=false;
    if(!primedCamera||health.pairChanged||decisionGap||document.hidden||!canSendCamera()||
       cur.vRemoteLoss===null||cur.vRemoteLoss>=0.01||now-startupVideoReportAt>2500){
      startupVideoReports=startupVideoReportAt=0;
    }
    // Each distinct clean video RR must be paired with a newly encoded,
    // sealed frame since the last counted report. Sender progress and the
    // receiver RR may arrive on adjacent samples, but a single frame
    // cannot satisfy two reports or survive a stale feedback interval.
    const recentStartupFrame=lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500;
    if(primedCamera&&!health.pairChanged&&!decisionGap&&!document.hidden&&canSendCamera()&&
       cur.vRemoteFresh&&cur.vRemoteLoss<0.01&&recentStartupFrame&&lastSentVideoAt>startupVideoProgressAt){
      startupVideoReports=Math.min(2,startupVideoReports+1);startupVideoReportAt=now;startupVideoProgressAt=lastSentVideoAt;
    }
    const wasStartupProven=startupCameraProven;
    if(verifyingStartupCamera&&outboundLevel===0&&cur.aRemoteFresh&&cleanReports>=3&&!health.pairChanged&&!document.hidden&&
       cur.pair==="succeeded"&&health.audio.freshPlayout&&!health.audio.queuePressure&&
       !health.audio.lossPressure&&health.neteq?.last?.concealedPct<5&&
       (!primedCamera||(startupVideoReports>=2&&now-startupVideoReportAt<=2500&&
         cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&recentStartupFrame)))startupCameraProven=true;
    const startupProofCompleted=!wasStartupProven&&startupCameraProven&&primedCamera;
    const startupCameraCap=verifyingStartupCamera&&!startupCameraProven&&!screenSender&&target>=(primedCamera?1:2)&&!probing;
    // ICE readiness and a large estimate do not prove that the *new* path
    // can carry the old HD allocation. Lower an already running direct-call
    // camera first, then earn each step on this path with fresh A/V evidence.
    if(lastHandoverAt!==routeCamera.at){
      // A handover is a downgrade boundary, never evidence for a raise.
      // Keep the actual reduced picture if it was already below tier 1;
      // the new route must prove the 100k step before any higher tier.
      const currentCap=health.quality.videoCapBps;
      const baseCap=Number.isFinite(currentCap)&&currentCap>0?Math.min(tierFloors[1],currentCap):tierFloors[1];
      Object.assign(routeCamera,{at:lastHandoverAt,tier:1,baseCap,healthySince:0});
    }
    if(cur.tcpFloorReturn&&target===1){
      // A stopped sender has a zero cap. Do not inherit the 100k default
      // on the next tick. Earn that step with the normal A/V proof below.
      routeCamera.baseCap=startupCameraBps;
      routeCamera.healthySince=0;
    }
    if(directMedia&&routeCamera.at!==null&&routeCamera.tier<4){
      const proving=!sendPressure&&!screenSender&&!health.pairChanged&&!decisionGap&&!document.hidden&&validBwe&&
        health.voice.measuredWireBps>0&&bwe*0.85>=reserve(audioCap)+tierFloors[routeCamera.tier]&&
        cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
        outboundLevel===0&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
        !cur.videoCpuLimited&&canSendCamera()&&health.audio.freshPlayout&&!health.audio.queuePressure&&
        !health.audio.lossPressure&&health.neteq?.last?.concealedPct<5&&
        lastCleanVideoAt>routeCamera.at&&now-lastCleanVideoAt<=2500&&lastSentVideoAt===now;
      routeCamera.healthySince=proving?(routeCamera.healthySince||now):0;
      if(proving&&cur.aRemoteFresh&&cleanReports>=3&&now-routeCamera.healthySince>=3000&&
         health.quality.videoCapBps>0&&health.quality.videoCapBps<=tierFloors[routeCamera.tier]&&
         pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track)){
        if(routeCamera.baseCap<tierFloors[1])routeCamera.baseCap=tierFloors[1];
        else routeCamera.tier++;
        routeCamera.healthySince=now;
      }
    }
    const routeCameraLimit=directMedia&&routeCamera.at!==null&&routeCamera.tier<4&&!screenSender&&target>=routeCamera.tier&&!probing;
    const requestedCameraCap=target===0?0:thumbnail?thumbnailBps:basePicture||completedHoldFloor||retainLow||lowerBothCaps?24000:
      startupCameraCap&&primedCamera?Math.min(startupCameraBps,lowVideo?Math.floor(residual/8000)*8000:startupCameraBps):
      lowVideo&&!probing?Math.min(100000,Math.floor(residual/8000)*8000):startupCameraCap?100000:null;
    // Stage 1h: a camera bounded to 24k for ICE verification stays at 24k
    // after verification until this path is ready. The bound is a ceiling,
    // not a tier change, and it ends only on pathReady.
    if(verificationBoundActive&&pathReady)verificationBoundActive=false;
    const verificationCeiling=verificationBoundActive&&!pathReady&&target>=1&&!screenSender;
    const routeCap=routeCamera.tier===1?routeCamera.baseCap:tierFloors[routeCamera.tier];
    let videoCap=routeCameraLimit&&(requestedCameraCap??tierFloors[target])>routeCap?
      routeCap:requestedCameraCap;
    if(slideMode)videoCap=decision.cap;
    if(guard.reason==="thermal-throttling-guard"&&target===guard.tier)
      videoCap=Math.min(videoCap??tierFloors[target],guard.videoCapBps);
    if(verificationCeiling||signals.activeConsentHold&&target>0)videoCap=Math.min(videoCap??startupCameraBps,startupCameraBps);
    if(constrainedHold&&target===1)videoCap=Math.min(videoCap??startupCameraBps,constrainedHold.payloadBps);
    if(sendPressure&&target>0&&qualityVideoCap!==null)
      videoCap=Math.min(videoCap??tierFloors[target],qualityVideoCap);
    // Check the actual bounded picture before spending residual bandwidth
    // on Opus. Include the uplift in subsequent detail and wire estimates.
    const pictureBps=videoCap??tierFloors[target];
    if(cleanCamera&&!cur.tcpFloorReturn&&validBwe&&bwe*0.85>=reserve(96000)+pictureBps){
      const premium=mediaArbiter.selectPremiumVoiceBps({...link,basePlannedBps:audioCap,
        queuePressure:health.audio.queuePressure,targetVideoTier:target,videoCapBps:pictureBps,currentAudioBps:health.quality.audioCapBps??0});
      upliftWire+=premium-audioCap;
      audioCap=premium;
    }
    // A stable 324k link can carry more than 8 fps but cannot yet afford
    // the next full 300k tier. Earn the extra detail on the current peer
    // only, then drop it immediately if CPU, feedback or the budget changes.
    const extra=detailCaps[target];
    // r12: between tiers the cap may grow from 15 % above the tier's own
    // rate (not only from the fixed detail cap), so no tier boundary can
    // lock a clean call (harness: tier 2 at a flat 610k estimate).
    const nextFloor=tierFloors[target+1];
    const detailMinBps=!extra?0:nextFloor?Math.min(extra.maxBitrate,Math.round(tierFloors[target]*1.15)):extra.maxBitrate;
    // r13 (r12 run after-rc3: cap 224k -> 100k for 18 s at a clean 482k
    // estimate): one tick without fresh evidence (consent check "in-progress",
    // no new RR, a late stats tick) reset the 10 s window and restored the
    // tier cap. Adverse evidence (loss, queue, CPU, budget, tier) still ends
    // the detail phase at once; an evidence gap ends it only after 6 s.
    // The first failing check is exported (names only, no content).
    const detailChecks=[["no-extra",!!extra],["send-queue",!sendPressure],["thermal",!thermalStep],["target",target===quality],["tier",tierFor>=target],
      ["video-cap",videoCap===null&&!routeCameraLimit],["probe",!probing],["queue",!health.audio.queuePressure],
      ["cpu",!cur.videoCpuLimited],["outbound-loss",outboundLevel===0&&videoLossCap===4],
      ["video-loss",cur.vRemoteLoss===null||cur.vRemoteLoss<0.01],
      ["budget",validBwe&&bwe*0.85>=reserve(audioCap)+detailMinBps],
      ["transport",!health.pairChanged&&cur.dtls==="connected"&&cur.pair!=="failed"&&
        (cur.ice==="connected"||cur.ice==="completed")&&canSendCamera()],
      ["audio-transform",!health.quality.transformPressure]];
    const detailHardFail=detailChecks.find(c=>!c[1]);
    const detailFailed=detailHardFail||[["path",pathReady],["video-progress",videoProgress],
      ["video-report",cur.vRemoteLoss!==null]].find(c=>!c[1]);
    const canImprove=!detailFailed;
    if(canImprove)detailLastProofAt=now;
    else if(detailHardFail)detailLastProofAt=0;
    const keepDetail=detailActive&&!detailHardFail&&detailLastProofAt>0&&now>=detailLastProofAt&&now-detailLastProofAt<6000;
    health.quality.detailBlock=detailFailed?detailFailed[0]:null;
    if(detailActive&&!canImprove&&!keepDetail&&detailSince&&!(quality!==null&&target>quality)){
      health.quality.detailDrops=(health.quality.detailDrops||0)+1;health.quality.detailDropReason=detailFailed[0];
      // A phase that held >=10 s may return quickly on this pair; a quick
      // relapse forgets it (no oscillation every few seconds).
      if(!health.pairChanged&&detailProvenAt&&now-detailProvenAt>=10000)Object.assign(detailMemory,{pairId:selectedPairId,target:quality,at:now});
      else detailMemory.pairId=null;
    }
    detailSince=canImprove||keepDetail?(detailSince||now):0;
    // r14 (field dumps r13b: detail ran 49 of 281 s in five short phases,
    // each hiccup cost another 10 s at 8 fps): re-earn a proven phase on the
    // same selected pair and tier within 60 s after 3 s of passing checks.
    const detailRemembered=detailMemory.pairId!==null&&detailMemory.pairId===selectedPairId&&
      detailMemory.target===target&&now-detailMemory.at<=60000;
    const improve=detailSince>0&&now-detailSince>=(detailRemembered?3000:10000);
    // r12 (field dumps 2026-12-17): the PC sat 12 min at tier 1 (100-144k
    // video, 8-12 fps on the phone) with a clean 400-500k estimate. Chrome's
    // estimate does not grow far above what is actually sent, and the next
    // tier needs a 2-3x jump, so a fixed detail cap locks the call between
    // tiers. While improving, the cap follows the measured budget up to the
    // next tier's floor; the larger allocation itself makes the sender probe,
    // and normal promotion takes over once the estimate supports the tier.
    // Any loss, queue, CPU or budget drop ends "improve" and restores the
    // tier cap at once (same owner, no extra loop, no new transport work).
    const budgetCap=extra?Math.floor((bwe*0.85-reserve(audioCap))/8000)*8000:0;
    const candidateDetailBps=!extra?0:nextFloor?Math.min(nextFloor,Math.max(detailMinBps,budgetCap)):extra.maxBitrate;
    // Missing evidence can retain or reduce an allocation, never raise it.
    const extraBps=keepDetail&&!canImprove?Math.min(detailBps,candidateDetailBps):candidateDetailBps;
    // Decreases must not wait behind the upward hysteresis: an already
    // applied optional cap can otherwise crowd speech after a budget drop.
    const detailStep=improve&&detailActive&&(extraBps<detailBps||
      (extraBps-detailBps>=Math.max(16000,0.15*detailBps)&&now-lastRateChangeAt>=5000));
    // r13 (weak cellular, r12 run after-ns: 214k estimate flat for 90 s at
    // the 100k cap): Chrome's estimate does not grow above what is sent, and
    // the detail phase needs a budget the estimate never reaches. Raise the
    // lowest picture tier's cap by half for 8 s only when the full voice
    // reserve at the CURRENT Opus cap plus 64k of video fits the estimate,
    // speech is clean and the estimate is flat. Any loss, queue, concealment
    // or RTT rise aborts it at
    // once (cap restored on this tick); failures back off 30 s .. 5 min.
    // The Opus cap and the audio tier are never touched by the probe.
    // The low tier is capped either at its floor (detail budget not reached)
    // or at the measured residual (lowVideo); both are app-limited.
    const upResidual=!startupCameraCap&&videoCap!==null&&target===1&&lowVideo&&!thumbnail&&!retainLow&&!lowerBothCaps&&!probing;
    const upBase=upResidual?videoCap:tierFloors[1];
    const upConceal=health.audio.freshPlayout&&Number.isFinite(health.neteq?.last?.concealedPct)?health.neteq?.last.concealedPct:null;
    const upRtt=Number.isFinite(cur.rtt)?cur.rtt*1000:null;
    const upPathReady=pathReady&&!health.pairChanged&&!decisionGap&&videoProgress&&cur.vRemoteLoss!==null&&
      cur.aRemoteLoss===0;
    const upVoiceReserve=reserve(audioCap);
    const upVoiceFits=validBwe&&bwe>=upVoiceReserve+Math.min(64000,0.8*upBase);
    const upCandidateCap=Math.min(tierFloors[2]||300000,Math.round(upBase*1.5/8000)*8000);
    // Admission may spend limited speculative video headroom, but never
    // retain it when a shorter audio cadence raises the voice reservation
    // or the live residual base shrinks. Revoke before applying parameters.
    const upVoiceIncreased=upProbe.until>0&&upVoiceReserve>upProbe.startVoiceReserve;
    const upCapShrank=upProbe.until>0&&upCandidateCap<upProbe.cap;
    if(!upPathReady||!upVoiceFits)upProbe.hist.length=0;
    else{upProbe.hist.push({at:now,bwe});while(upProbe.hist.length&&now-upProbe.hist[0].at>20000)upProbe.hist.shift();}
    const upAdverse=!validBwe||!upPathReady||!upVoiceFits||upVoiceIncreased||upCapShrank||outboundLevel>0||videoLossCap!==4||health.audio.queuePressure||health.audio.outboundLossPressure||
      cur.videoCpuLimited||(cur.aRemoteFresh&&cur.aRemoteLoss>0)||(cur.vRemoteLoss!==null&&cur.vRemoteLoss>=0.01)||
      target!==1||(videoCap!==null&&!upResidual)||probing||thumbnail||improve||
      (upProbe.until>0&&((upConceal!==null&&upProbe.startConceal!==null&&upConceal>upProbe.startConceal+1)||
        (upConceal===null&&upProbe.startConceal!==null)||
        mediaArbiter.rttAboveBaseline(upRtt,upProbe.startRtt)||
        bwe<upProbe.startBwe*0.9));
    if(upAdverse)upProbe.hist.length=0;
    if(upProbe.until){
      const grew=!upAdverse&&now>=upProbe.until&&bwe>=upProbe.startBwe*1.2;
      if(upAdverse||now>=upProbe.until){
        if(upAdverse){health.quality.upProbeAborts=(health.quality.upProbeAborts||0)+1;
          health.quality.upProbeAbortReason=!validBwe?"bwe":outboundLevel>0||videoLossCap!==4||health.audio.outboundLossPressure||(cur.aRemoteFresh&&cur.aRemoteLoss>0)||(cur.vRemoteLoss!==null&&cur.vRemoteLoss>=0.01)?"loss":
            health.audio.queuePressure?"queue":cur.videoCpuLimited?"cpu":target!==1||improve||probing||thumbnail||(videoCap!==null&&!upResidual)?"tier":
            upVoiceIncreased?"voice-reserve":!upVoiceFits||upCapShrank?"budget":!upPathReady?"path":
            (upProbe.startConceal!==null&&(upConceal===null||upConceal>upProbe.startConceal+1))?"concealment":bwe<upProbe.startBwe*0.9?"bwe-drop":"rtt";}
        if(grew)health.quality.upProbeWins=(health.quality.upProbeWins||0)+1;
        upProbe.backoffMs=grew?30000:Math.min(300000,upProbe.backoffMs*2);
        upProbe.nextAt=now+upProbe.backoffMs;upProbe.until=0;upProbe.cap=0;
      }
    }
    const upFlat=upProbe.hist.length>1&&now-upProbe.hist[0].at>=15000&&Math.max(...upProbe.hist.map(h=>h.bwe))<=Math.min(...upProbe.hist.map(h=>h.bwe))*1.1;
    if(!upProbe.until&&!upAdverse&&quality===1&&pathReady&&videoProgress&&now>=upProbe.nextAt&&upFlat&&
       (upConceal===null||upConceal<1)&&cur.aRemoteFresh&&cur.aRemoteLoss===0&&!canImprove&&
       (upResidual||detailFailed?.[0]==="budget")&&upBase>=32000&&upVoiceFits){
      upProbe.until=now+8000;upProbe.cap=upCandidateCap;
      upProbe.startBwe=bwe;upProbe.startVoiceReserve=upVoiceReserve;upProbe.startRtt=upRtt;upProbe.startConceal=upConceal;
      health.quality.upProbes=(health.quality.upProbes||0)+1;
    }
    // r14: the first reason a low-tier probe did not start (names only).
    health.quality.upProbeBlock=upProbe.until||quality!==1?null:upAdverse?"adverse":!pathReady?"path":
      !videoProgress?"video-progress":now<upProbe.nextAt?"backoff":!upFlat?"bwe-not-flat":canImprove?"detail":
      !(upResidual||detailFailed?.[0]==="budget")?"not-budget-limited":upBase<32000?"base":!upVoiceFits?"voice":
      upConceal!==null&&upConceal>=1?"concealment":!(cur.aRemoteFresh&&cur.aRemoteLoss===0)?"no-fresh-clean-rr":null;
    const upCap=upProbe.until?upProbe.cap:0;
    const upChanged=upCap!==upProbe.applied;
    // A permission grant or switch can attach a track after we already
    // reached a stable tier. Empty sender encodings are not applied caps.
    // The screen sender has its own parameter owner (applyScreenParams).
    const senders=pc.getSenders().filter(s=>!s.__ucrScreen&&(s.track?.kind==="audio"||s.track?.kind==="video"));
    const screenTrack=screenSender?.track??null,screenOn=!!screenTrack;
    const availableVideo=screenOn&&validBwe?ucrNativeVideoBudget(bwe,audioCap,health.voice.overheadBytes,
      packetMs,health.voice.measuredWireBps):null;
    const previousScreen=appliedScreen?.track===screenTrack?appliedScreen.cap:0;
    const screenBps=screenOn?Math.min(screenCaps[target]?.maxBitrate??0,availableVideo??previousScreen):0;
    let cameraRoom=availableVideo===null?null:Math.max(0,availableVideo-screenBps);
    if(lastScreenTrack===screenTrack&&screenCapPlan?.cap===screenBps&&cameraRoom!==null&&
       screenCapPlan.remainder!==null&&cameraRoom>screenCapPlan.remainder&&now-lastRateChangeAt<10000)
      cameraRoom=screenCapPlan.remainder;
    const compositionChanged=lastScreenTrack!==screenTrack||screenCapPlan?.cap!==screenBps||
      screenCapPlan?.remainder!==cameraRoom;
    // A 5 fps thumbnail loses >=600 ms of visible motion if two frames
    // are lost. Keep the 24k encoded payload and the existing, measured
    // voice reserve. Derive a bounded cadence from the actual residual
    // wire budget instead of jumping 5→8 or doing nothing when only 6–7
    // fps fits. Count two RTP packets/frame at at least 160 bytes overhead
    // and reserve the same 4k extra margin used by the former 8fps gate.
    // Freeze one speech reservation for camera admission/cadence accounting.
    // Never spend a smaller value than the canonical base reservation, the
    // final Opus plan, or the actually measured speech wire rate.
    const voiceReserveForCadence=cameraVoiceReserve(audioCap);
    const cameraWireBudget=cameraBudgetForVoice(audioCap);
    const budgetedCadence=cameraWireBudget.maxFps;
    const currentCadenceReceipt=fast&&fast.windows>=2&&fast.sent>=8&&Math.abs(fast.received-fast.sent)<=1&&
      now>=fast.at&&now-fast.at<=450;
    // The existing one-way concealment exception stays restricted to a
    // primed startup camera, proven outgoing speech and stronger reserve.
    // Unknown or harmful local playout cannot borrow the outgoing budget.
    const concealment=health.neteq?.last?.concealedPct;
    const directionalCadence=primedCamera&&lastHandoverAt===null&&!pc.__ucrRecoveredPath&&now-startedAt<=8000&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&concealment>=5&&concealment<20&&
      outboundLevel===0&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
      currentCadenceReceipt&&fast.received===fast.sent&&fast.since>=startupPrimeAt&&
      health.voice.measuredWireBps>0&&budgetedCadence(0.65)>5;
    // Moderate proved one-way receive loss on an independently clean outbound
    // path is not evidence that our outgoing encoder is crowding speech.
    // Allow bounded movement (capped at 10 fps on a strict 0.75 wire reserve)
    // only while the exact inbound interval is moderate (<=8%), NetEq playout
    // stays intact (<10% concealment, no discards, jbMs<300), and outbound
    // speech+video are independently clean with exact current ingress.
    const receiveOnlyCadence=health.audio.lossPressure&&!health.audio.lossUncertain&&
      cur.inboundPacketInterval?.exact&&cur.inboundPacketInterval.elapsed>=700&&cur.inboundPacketInterval.elapsed<=1500&&
      Number.isInteger(cur.inboundPacketInterval.received)&&cur.inboundPacketInterval.received>=10&&
      Number.isInteger(cur.inboundPacketInterval.lost)&&cur.inboundPacketInterval.lost>=0&&
      cur.inboundPacketInterval.lost/(cur.inboundPacketInterval.received+cur.inboundPacketInterval.lost)<=0.08&&
      prev&&cur.oA>prev.oA&&
      Number.isFinite(concealment)&&concealment<10&&
      Number.isFinite(health.neteq?.last?.concealedTotalPct)&&health.neteq?.last.concealedTotalPct<10&&
      health.neteq?.last?.discarded===0&&
      outboundLevel===0&&cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.01&&
      currentCadenceReceipt&&fast.received===fast.sent&&
      cur.audioSender&&cur.audioSender===prev.audioSender&&
      health.voice.measuredWireBps>0&&budgetedCadence(0.75,10)>5;
    const existingBoundedCamera=quality===1&&health.quality.videoCapBps>=24000&&health.quality.videoCapBps<=100000&&
      pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    // Releasing the startup/route cap must not silently reset an earned
    // movement rate to the generic 8 fps detail preset. A wider picture is
    // eligible only on the already configured, progressing same senders.
    // Compute its payload/framing allocation below from the SAME speech
    // reservation, not the old hard-coded 24k payload.
    const wideCadenceMode=(videoCap===null||videoCap>startupCameraBps&&videoCap<=100000)&&existingBoundedCamera&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&cur.videoSender&&cur.videoSender===prev?.videoSender&&lastSentVideoAt===now&&!upCap;
    const cadenceSpeechOk=health.audio.freshPlayout&&!health.audio.queuePressure&&
      (!health.audio.lossPressure||receiveOnlyCadence||moderateReceiveBase);
    const cadenceAdmission=directMedia&&!screenOn&&target===1&&(videoCap===24000||wideCadenceMode)&&!probing&&!thumbnail&&!improve&&
      validBwe&&(primedCamera||existingBoundedCamera)&&videoProgress&&
      !health.pairChanged&&!decisionGap&&!document.hidden&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&canSendCamera()&&!cur.videoCpuLimited&&
      cadenceSpeechOk&&(concealment<5||directionalCadence||receiveOnlyCadence||moderateReceiveBase)&&
      Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.05&&outboundLevel<4&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<0.04&&
      health.voice.measuredWireBps>0;
    const freshCadenceProof=currentCadenceReceipt||(cleanReports>=2&&cur.aRemoteFresh);
    // Cached clean reports may retain or reduce an already-earned cadence,
    // but cannot promote it. Any adverse condition immediately returns to 5.
    // The new 10–15 fps motion floor is not an entitlement. Earn it only
    // on an independently clean, current outbound path, with exact receipt
    // delivery and the same two-packet-per-frame overhead plus speech margin.
    const higherCadenceProof=cadenceAdmission&&!directionalCadence&&!receiveOnlyCadence&&!moderateReceiveBase&&currentCadenceReceipt&&
      fast.received===fast.sent&&cleanReports>=2&&cur.aRemoteFresh&&outboundLevel===0&&
      cur.aRemoteLoss<0.01&&cur.vRemoteLoss<0.01;
    // The independently earned frame cadence belongs to the applied live
    // camera and speech sender, not to the latest RR arrival. A cached
    // clean report is not a new vote, but dropping 15 -> 8 -> 15 fps at
    // every RTCP interval needlessly disturbs the encoder and receiver.
    // Keep only the already applied ceiling, with *current* exact ingress,
    // recent clean reports in both directions and the same configured
    // track/route. Recompute the wire budget every sample. Missing proof,
    // a replaced sender, changed route, or actual pressure ends retention.
    const retainedHighCadence=cadenceAdmission&&!directionalCadence&&!receiveOnlyCadence&&!moderateReceiveBase&&currentCadenceReceipt&&
      fast.received>=fast.sent-1&&fast.received<=fast.sent&&cleanReports>=2&&outboundLevel===0&&!cur.aRemoteEcho&&
      cur.aRemoteLoss<0.01&&cur.vRemoteLoss<0.01&&existingBoundedCamera&&
      qualityVideoFps>8&&qualityVideoFps<=15&&cur.audioSender&&cur.audioSender===prev?.audioSender&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&Number.isFinite(cur.aRemoteAgeMs)&&
      cur.aRemoteAgeMs<=1500&&Number.isFinite(cur.vRemoteAgeMs)&&cur.vRemoteAgeMs<=1500&&
      lastSentVideoAt===now&&pc.getSenders().some(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    const retainedCadence=quality===1&&qualityVideoCap===24000&&qualityVideoFps>=6&&qualityVideoFps<=8&&cleanReports>=2;
    const earnedCadence=higherCadenceProof?15:retainedHighCadence?qualityVideoFps:freshCadenceProof?8:retainedCadence?qualityVideoFps:5;
    health.quality.highCadenceRetained=!!retainedHighCadence&&!higherCadenceProof;
    // A verified, bounded picture may retain movement with measured
    // modest loss, but gets a stricter wire budget than a clean path.
    // Do not turn that evidence into a bitrate or speech-tier promotion.
    const motionCadence=!!boundedMotionProof&&videoLossCap===4&&cur.vRemoteLoss<0.01&&(outboundLevel>0||cur.aRemoteLoss>=0.01)&&target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve;
    // A held observation may retain the applied moving floor, never raise
    // its frame cadence. Only independent measured evidence earns more.
    const motionCeiling=cur.aRemoteLoss>=0.05?10:15;
    const motionRetainOnly=cur.aRemoteEcho||(!receipt?.motionIngress&&!pubMotionFallback)||receiveSpeechFloor;
    const startupCadenceUnobserved=directMedia&&!screenOn&&target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve&&
      validBwe&&primedCamera&&lastConfirmedPlayoutAt===null&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      !health.pairChanged&&!decisionGap&&!document.hidden&&cur.pair==="succeeded"&&canSendCamera()&&!cur.videoCpuLimited&&
      (cur.vRemoteLoss===null||cur.vRemoteLoss<0.04)&&outboundLevel<4;
    // Bounded 8–10 fps is a property of an active tier=1/24k camera when
    // speech is healthy and the wire budget covers speech + 24k plus framing.
    // It does not depend on outboundLevel, and decision-context (a stats gap
    // or a hidden document) does not block it while the route is live.
    // cadenceAdmission may already have chosen 5; take the bounded cadence
    // when it is higher, and fall back to 5 when BWE is tight or speech is
    // under pressure. Payload stays 24k.
    const boundedBaseSpeechOk=health.audio.freshPlayout&&!health.audio.queuePressure&&
      !canonicalSevereReceive&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq?.last.concealedPct<10&&
      (health.neteq?.last?.discarded??0)===0&&canonicalRemoteOk;
    const boundedBaseRouteLive=directMedia&&!screenOn&&cur.pair==="succeeded"&&cur.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&!health.pairChanged&&canSendCamera();
    // Loss recovery needs the next frame to expose a missing sequence.
    // Halving a proven 10 fps floor to 5 doubles that wait before NACK.
    // Keep the 24k payload fixed and reserve extra room for retransmits.
    // The pair owner accepts a single pending consent check or renews
    // pending checks with current independent consent and media evidence.
    // Carry only the applied cadence, not the right to promote or restart.
    const retainConsent=(singleConsentCheck||signals.activeConsentHold)&&canonicalTransportOk&&existingBoundedCamera&&
      qualityVideoCap===startupCameraBps&&cur.videoSender&&cur.videoSender===prev?.videoSender&&
      !health.audio.lossUncertain;
    // A first video RR on the repaired pair may include losses from the
    // switch. Preserve only the applied cadence so NACK can surface the
    // next missing packet. A second high RR or pending ICE ends the hold.
    const transitionSpike=arbiterVideoFeedbackHold&&cur.pair==="succeeded"&&
      repaired?.kind==="handover"&&repaired.pairId===selectedPairId&&now>=repaired.at&&now-repaired.at<=2500&&
      prev?.vRemoteLoss!==null&&prev?.vRemoteLoss<0.08&&cur.vRemoteLoss<0.20;
    // Current video loss can be real without implying speech congestion.
    // Keep an already applied motion ceiling when a 5 fps repair cycle
    // would itself miss the continuity envelope. No extra payload, no
    // promotion, and the final visual owner must pay every framing byte.
    const retainedRepairInterval=existingBoundedCamera&&canonicalFlowing&&canonicalSpeechHealthy&&
      boundedBaseRouteLive&&cur.aRemoteFresh&&!canonicalEcho&&canonicalRecv?.exact&&canonicalRecvRatio!==null&&canonicalRecvRatio<=0.08&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&videoProgress&&!health.audio.lossUncertain&&
      !cur.videoCpuLimited&&!thermalStep&&!sendPressure&&!document.hidden&&
      mediaArbiter.shouldRetainRepairCadence(qualityVideoFps,Number.isFinite(cur.rtt)?cur.rtt*1000:null,cur.vRemoteLoss);
    const repairCadence=canonicalFlowing&&speechCarriesBase&&canonicalLoss<0.08&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&(retainConsent||cur.vRemoteLoss>=0.01)&&
      (cur.vRemoteLoss<0.08||transitionSpike||retainedRepairInterval)&&
      !health.quality.transformPressure&&canonicalDeliverySample===receipt?.publisherMotion&&arbiterPubMotion;
    // Only retain an already earned high cadence during a current repair:
    // exact publisher progress, active same encoder, healthy speech and
    // reserved framing budget. Never promote on loss or CPU/queue pressure.
    const priorCadenceProof=health.quality.cadenceProof;
    const retainRepairHigh=repairCadence&&existingBoundedCamera&&qualityVideoFps>10&&
      priorCadenceProof?.boundedChosen===qualityVideoFps&&
      (priorCadenceProof.independentHigh||priorCadenceProof.retainedHigh||priorCadenceProof.retainedRepairHigh)&&
      cur.videoSender===prev?.videoSender&&videoProgress&&cur.vRemoteLoss<0.08&&
      !cur.videoCpuLimited&&!thermalStep&&!sendPressure&&!document.hidden;
    const boundedBaseEvidence=(boundedBaseRouteLive||retainConsent&&repairCadence&&!screenOn)&&
      target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve&&
      boundedBaseSpeechOk&&canonicalWireRawOk&&cur.vRemoteFresh&&cur.vRemoteLoss!==null
      ?{repairing:repairCadence,appliedFps:qualityVideoFps,videoLoss:cur.vRemoteLoss,
        speechLoss:cur.aRemoteLoss,moderateReceive:canonicalFlowing&&moderateReceiveBase,preserveProvenHigh:retainRepairHigh}
      :null;
    // The primed sender already runs at up to 12 fps. A first sparse
    // picture report has no previous cadence baseline. Preserve at most
    // 10 fps for this decision when two actual speech windows arrived,
    // with the same conservative framing reserve as ongoing repairs.
    const primedRepair=quality===null&&primedCamera&&!repaired&&lastHandoverAt===null&&
      boundedBaseRouteLive&&target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve&&
      canonicalFlowing&&speechCarriesBase&&canonicalWireRawOk&&!health.quality.transformPressure&&
      cur.aRemoteFresh&&canonicalLoss!==null&&cur.vRemoteFresh&&cur.vRemoteLoss>=0.01&&arbiterStartupVideoOk&&
      currentCadenceReceipt&&fast.since>=startupPrimeAt&&
      canonicalConcealmentOk&&!health.audio.lossPressure&&canonicalRecv?.exact&&canonicalRecv.lost<=0&&
      health.neteq?.last.discarded<=canonicalRecv.received*0.08;
    const primedLimit=primedRepair?mediaArbiter.primedCadenceLimit({
      speechLoss:canonicalLoss,fast,primeAt:startupPrimeAt,concealed:concealment,
      publisher:arbiterPubMotion&&canonicalDeliverySample===receipt?.publisherMotion?canonicalDeliverySample:null
    }):5;
    // The camera owner already admits the primed 24k picture during one
    // first NetEq adjustment. Do not independently halve its cadence while
    // the same fresh, almost-complete outgoing publisher interval and the
    // conservative framing budget still cover it. This is a startup-only
    // retention of <=8 fps (primed at 12), not a new speech-health decision.
    // A second adverse window, positive receive loss, unsafe discards,
    // changed route/track, pressure or missing proof gets no extra cadence.
    const startupAdjustmentCadence=quality===null&&primedCamera&&!repaired&&lastHandoverAt===null&&
      startupConcealmentHold&&health.audio.sampledNetEq&&health.audio.freshPlayout&&
      boundedBaseRouteLive&&canonicalTransportOk&&canonicalFlowing&&speechCarriesBase&&canonicalWireRawOk&&
      target===1&&videoCap===24000&&!probing&&!thumbnail&&!improve&&videoProgress&&
      cur.videoSender&&cur.videoSender===prev?.videoSender&&!health.quality.transformPressure&&!thermalStep&&!sendPressure&&
      !canonicalSevereReceive&&!health.audio.lossPressure&&!health.audio.lossUncertain&&!health.audio.queuePressure&&
      canonicalRecv?.exact&&canonicalRecv.elapsed>=700&&canonicalRecv.elapsed<=1500&&
      Number.isInteger(canonicalRecv.received)&&canonicalRecv.received>=10&&
      Number.isInteger(canonicalRecv.lost)&&canonicalRecv.lost<=0&&
      Number.isFinite(concealment)&&concealment<20&&Number.isFinite(health.neteq?.last?.jbMs)&&health.neteq?.last.jbMs<300&&
      Number.isFinite(health.neteq?.last?.discarded)&&health.neteq?.last.discarded<=canonicalRecv.received*0.08&&
      cur.aRemoteFresh&&!canonicalEcho&&canonicalLoss!==null&&canonicalLoss>=0&&canonicalLoss<0.08&&
      cur.vRemoteFresh&&cur.vRemoteLoss!==null&&cur.vRemoteLoss>=0&&cur.vRemoteLoss<0.01&&
      currentCadenceReceipt&&fast.received<=fast.sent&&fast.received>=fast.sent-1&&Number.isFinite(fast.since)&&fast.since>=startupPrimeAt&&
      canonicalDeliveryMeasured&&canonicalDeliverySample===receipt?.publisherMotion&&canonicalDeliverySample.sent>=30&&
      canonicalDeliverySample.sent>fast.sent&&canonicalDeliverySample.received<=canonicalDeliverySample.sent&&
      canonicalDeliverySample.received>=canonicalDeliverySample.sent-1&&
      Number.isFinite(canonicalDeliverySample.since)&&canonicalDeliverySample.since>=startupPrimeAt&&canonicalDeliverySample.since<=fast.since;
    // One final visual wire plan owns the payload/cadence pair. All
    // earlier conditions above establish evidence only; none can spend
    // budget independently or bypass an interruption ceiling.
    const boundedPicture=directMedia&&!screenOn&&target===1&&!probing&&!thumbnail&&!improve&&!slideMode;
    const visualPlan=mediaArbiter.planVisualCadence({budget:cameraWireBudget,payloadBps:videoCap,target,
      baseAdmitted:boundedPicture&&videoCap===24000,
      boundedPicture:boundedPicture&&videoCap!==null&&videoCap<80000,
      appliedFps:qualityVideoFps,startupCameraFps,startupMotionFps,earnedCadence,
      mixedBase,startupVideoHold,sparseVideoRetained,startupReceiptPicture:startupReceiptPicture&&currentCadenceReceipt,
      motionCadence,motionCeiling,motionRetainOnly,cadenceAdmission,moderateReceive:moderateReceiveBase,
      receiveOnly:receiveOnlyCadence,directional:directionalCadence,startupUnobserved:startupCadenceUnobserved,
      baseEvidence:boundedBaseEvidence,primedLimit,startupAdjustment:startupAdjustmentCadence,
      verifiedTcpReturn:cur.tcpFloorReturn===true,
      receiveHold:receiveInterruption||boundaryLossHold&&(shortProgress||pooledDelivery||newerDelivery),
      wideAdmitted:wideCadenceMode&&(higherCadenceProof||retainedHighCadence),wideFallbackCap:tierFloors[1],
      rttMs:Number.isFinite(cur.rtt)?cur.rtt*1000:null,rttRepairAllowed:canonicalSpeechHealthy&&!canonicalSevereReceive,
      rttLoss:{videoLoss:cur.vRemoteLoss,speechLoss:cur.aRemoteLoss,
        // Current, exact V9 publisher delivery precedes delayed RTCP RR.
        // It can price the already active movement floor but cannot grant
        // camera admission or override present local speech damage.
        publisherLoss:canonicalFlowing&&canonicalWireRawOk&&health.audio.freshPlayout&&canonicalConcealmentOk&&
          !health.audio.queuePressure&&!health.audio.lossUncertain&&receipt?.version===9&&arbiterPubMotion&&
          canonicalDeliverySample===currentPublisherMotion&&Number.isFinite(canonicalDeliveryRatio)&&
          canonicalDeliveryRatio>=0.92&&canonicalDeliveryRatio<=1?1-canonicalDeliveryRatio:null},
      constrainedHold:!!constrainedHold&&target===1,constrainedReturn:!!constrainedReturn&&target===1});
    const finalDecision=mediaArbiter.finalizeCameraDecisionWithCadence(cameraDecision,visualPlan,{
      constrainedHold:!!constrainedHold,
      managed:directMedia&&!screenSender&&quality!==null,
    });
    if(finalDecision!==cameraDecision){
      arbiterState=finalDecision.nextState.arbiterState;
      Object.assign(health.quality.cameraArbiter,finalDecision.arbiterDiag);
    }
    {
    const {target,probing,thumbnail}=finalDecision;
    const {lowFps:lowCameraFps,wideFps:wideMotionFps,baseFps:boundedBaseCadence,startupAdjustmentFps}=visualPlan;
    videoCap=visualPlan.payloadBps;
    const boundedFps=slideMode?decision.fps:wideMotionFps??(videoCap===null||videoCap>=80000?boundedCamera.maxFramerate:lowCameraFps);
    const fasterLowCamera=lowCameraFps>5;
    health.quality.directionalCadence=fasterLowCamera&&!!directionalCadence;
    // Record the actual controller decision, not a reconstruction from
    // later browser counters. The fixture can distinguish loss, a stale
    // report, a shrinking wire budget, and a real encoder limitation.
    health.quality.cadenceProof={appliedBefore:qualityVideoFps,boundedChosen:target===1&&videoCap!==null?boundedFps:null,
      receiptCurrent:!!currentCadenceReceipt,independentHigh:!!higherCadenceProof,
      retainedHigh:!!retainedHighCadence,retainedRepairHigh:!!retainRepairHigh&&boundedBaseCadence>10,measuredMotion:!!motionCadence,
      startupAdjustment:startupAdjustmentFps>5,
      visualPlanMode:visualPlan.mode,wirePlan:visualPlan.wire,recoveryEstimate:visualPlan.recovery,
      roomFps:validBwe&&Number.isFinite(voiceReserveForCadence)?budgetedCadence(0.8,15):null,block:cadenceAdmission||motionCadence||startupAdjustmentFps>5?null:
        !directMedia||screenOn||target!==1||(videoCap!==24000&&!wideCadenceMode)||probing||thumbnail||improve?"picture-mode":
        !validBwe?"unknown-budget":!videoProgress?"no-encoded-progress":
        health.pairChanged||decisionGap||document.hidden||cur.pair!=="succeeded"||cur.dtls!=="connected"||
        !(cur.ice==="connected"||cur.ice==="completed")?"route":
        !canSendCamera()||cur.videoCpuLimited?"encoder-or-intent":
        !cadenceSpeechOk?"speech-pressure":
        !(concealment<5||directionalCadence||receiveOnlyCadence||moderateReceiveBase)||!(health.neteq?.last?.jbMs<300)?"speech-playout":
        cur.aRemoteLoss===null||cur.aRemoteLoss>=0.05||outboundLevel>=4?"speech-report":
        cur.vRemoteLoss===null||cur.vRemoteLoss>=0.04?"video-report":"unproven-picture"};
    const cadenceChanged=target>0&&!probing&&!thumbnail&&qualityVideoFps!==boundedFps&&
      (videoCap!==null&&videoCap<80000||wideMotionFps!==null||directMedia&&target===1&&existingBoundedCamera&&qualityVideoFps>8);
    if(rural&&qualityVideoCap===10000)requestRuralKey(now);
    const configured=senders.every(sender=>configuredTracks.get(sender)===sender.track);
    if(configured&&!compositionChanged&&!cameraDirty&&!cadenceChanged&&screenParamsDirty&&target===quality&&
       audioTier===qualityAudioTier&&audioCap===health.quality.audioCapBps&&videoCap===qualityVideoCap){
      await applyScreenParams(null,true);return;
    }
    if(configured&&!compositionChanged&&!cameraDirty&&!screenParamsDirty&&!cadenceChanged&&target===quality&&audioTier===qualityAudioTier&&audioCap===health.quality.audioCapBps&&
       videoCap===qualityVideoCap&&probing===qualityProbing&&improve===detailActive&&!detailStep&&!upChanged)return;
    // Do not chase noisy residual estimates upward every second.
    if(configured&&!compositionChanged&&!cameraDirty&&!screenParamsDirty&&!cadenceChanged&&!smallPicture&&target===quality&&audioTier===qualityAudioTier&&audioCap===health.quality.audioCapBps&&videoCap!==null&&qualityVideoCap!==null&&videoCap>qualityVideoCap&&now-lastRateChangeAt<10000&&!upChanged&&!startupProofCompleted&&!(routeCameraLimit&&videoCap===routeCap))return;
    const enteringAudioOnly=target===0&&quality!==0;
    const pausedTcpCamera=enteringAudioOnly&&quality>=1&&!qualityProbing&&!smallPicture&&!health.pairChanged&&
      directMedia&&!screenOn&&canonicalTrack&&canSendCamera()&&!canonicalForeign&&!document.hidden&&
      health.path.localType==="relay"&&health.path.relayProtocol==="tcp"&&selectedPairId&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      cur.audioSender&&cur.videoSender&&canonicalSameSender&&
      senders.filter(s=>s.track?.kind==="video").length===1&&configuredTracks.get(canonicalLiveSender)===canonicalTrack;
    const pausedSender=enteringAudioOnly&&directMedia&&!screenOn&&quality===1&&!qualityProbing&&!smallPicture&&
      (outboundLevel>0||health.audio.lossPressure||health.neteq?.last?.jbMs>=300)&&lastHandoverAt===null&&!repaired&&!health.pairChanged&&cur.audioSender&&
      cur.audioSender===prev?.audioSender&&canSendCamera()&&cur.vRemoteLoss!==null&&cur.vRemoteLoss<.01&&
      lastSentVideoAt>0&&now>=lastSentVideoAt&&now-lastSentVideoAt<=1500&&
      pc.getSenders().find(s=>!s.__ucrScreen&&s.track?.kind==="video"&&configuredTracks.get(s)===s.track);
    // setParameters can span several stats windows. A successful write
    // cannot be cancelled, but it must not authorize the rest of an old
    // plan, a fallback on a replacement track, or a stale tier commit.
    const epoch=parameterEpoch,gather=currentGather();
    const planned=new Map(senders.map(sender=>[sender,sender.track]));
    const planCurrent=()=>{
      if(!owned()||restarting||epoch!==parameterEpoch||gather!==currentGather())return false;
      const live=pc.getSenders();
      if(live.find(s=>s.__ucrScreen&&s.track?.readyState==="live")!==screenSender||
         (screenSender?.track??null)!==screenTrack)return false;
      let count=0;
      for(const sender of live){
        if(sender.__ucrScreen||!["audio","video"].includes(sender.track?.kind))continue;
        if(planned.get(sender)!==sender.track)return false;
        count++;
      }
      return count===planned.size;
    };
    const retirePlan=()=>{
      if(!owned())return;
      for(const sender of planned.keys())configuredTracks.delete(sender);
      screenCapPlan=null;
      health.quality.retiredPlans++;
    };
    qualityBusy=true;cameraDirty=false;
    try{
      const priorPlan=screenCapPlan;
      screenCapPlan={sender:screenSender,track:screenTrack,cap:screenBps,tier:target,remainder:cameraRoom};
      const reducingScreen=screenOn&&previousScreen>screenBps;
      const screenReduced=!reducingScreen||await applyScreenParams(null,true);
      if(!planCurrent())return retirePlan();
      const rawBudget=mediaArbiter.computeMediaBudget({
        target,audioTier,audioCap,
        improve,extraBps,videoCap,boundedFps,wideMotionFps,fasterLowCamera,
        upCap,routeCameraLimit,upResidual,thumbnail,probing,probeRoom,residual,
        slideMode,slideCap:decision?.cap??startupCameraBps,slideFps:decision?.fps??1,
        screenOn,screenBps,screenReduced,previousScreen,availableVideo,cameraRoom,
        priorScreenCameraCap:priorPlan?.track===screenTrack?priorPlan.cameraCap:0,
        hidden:document.hidden,tunnelHold:!!pc.__ucrTunnelHold,
        cameraIntent:typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent(),
        trackLive:true,
      });
      const budget=mediaArbiter.stabilizeMediaBudget(lastAppliedBudget,rawBudget,{
        now,lastChangeAt:lastRateChangeAt,
        detailActive:Boolean(detailStep||improve!==detailActive),
        stabilityState:budgetStability,
        adverse:outboundLevel>0||health.audio.lossPressure||health.audio.queuePressure||health.pairChanged||
          cur.pair!=="succeeded"||cur.dtls!=="connected"||!currentCadenceReceipt||
          (cur.aRemoteLoss!==null&&cur.aRemoteLoss>=0.01)||(cur.vRemoteLoss!==null&&cur.vRemoteLoss>=0.01)||
          !!rural||!!slideMode||probing||thumbnail||!!cur.videoCpuLimited||!!pc.__ucrTunnelHold||document.hidden,
      });
      const upApplies=budget.upApplied;
      const cameraCap=budget.camera.maxBitrate;
      screenCapPlan.cameraCap=cameraCap;
      let cameraSettled=true;
      for(const sender of senders.sort((a,b)=>Number(b.track?.kind==="audio")-Number(a.track?.kind==="audio"))){
        if(!planCurrent())return retirePlan();
        const track=sender.track,kind=track?.kind;
        if(kind!=="audio"&&kind!=="video")continue;
        configuredTracks.delete(sender);
        const result=kind==="video"
          ? await mediaApplier.applyCamera(sender,
              mediaArbiter.buildCameraEncodingSpec(budget.camera,{
                track,hidden:document.hidden,tunnelHold:!!pc.__ucrTunnelHold,
                cameraIntent:typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent(),
              }),
              {isCurrent:planCurrent})
          : await mediaApplier.applyAudio(sender,budget.audio,{isCurrent:planCurrent});
        if(!planCurrent())return retirePlan();
        if(result.status==="no-encodings"){if(kind==="video"&&track.enabled)cameraSettled=false;continue;}
        if(result.status==="unchanged"){
          configuredTracks.set(sender,track);
          health.quality.unchangedSenders++;
          continue;
        }
        configuredTracks.set(sender,track);
      }
      if(planCurrent()){
        if(screenOn&&cameraSettled&&(!screenReduced||!reducingScreen||screenParamsDirty)&&
           (compositionChanged||screenParamsDirty||quality!==target))await applyScreenParams(null,true);
        else if(!screenOn)appliedScreen=null;
        if(!planCurrent())return retirePlan();
        if(cameraSettled)lastScreenTrack=screenTrack;
        // Only configure the encoder already bound to this track. Native
        // encoded transforms own VP8 and cannot accept arbitrary AVC chunks.
        if(cameraSettled&&target>=1&&cameraCap>0&&canonicalTrack&&planned.get(canonicalLiveSender)===canonicalTrack){
          await mediaArbiter.syncHardwareEncoderBudget({hwPipeline,track:canonicalTrack,cameraVerdict:budget.camera});
          if(!planCurrent())return retirePlan();
        }
        // OFF/ON or source selection may arrive during an asynchronous
        // setParameters. Do not recreate the old pause after the newer
        // intent handler has invalidated it. Ordinary readiness owns return.
        if(enteringAudioOnly||target>0)tcpPause=pausedTcpCamera&&cameraSettled&&!cameraDirty&&canSendCamera()?
          {sender:canonicalLiveSender,track:canonicalTrack,audio:cur.audioSender,video:cur.videoSender,
            pair:selectedPairId,at:now}:null;
        if(pausedSender&&pausedSender.track?.enabled&&pausedSender.track?.readyState==="live")
          stationaryPause={track:pausedSender.track,sender:cur.audioSender,pairId:selectedPairId,at:now,queued:health.audio.queuePressure};
        else if(enteringAudioOnly||target>0)stationaryPause=null;
        if(quality===0&&target>=1&&!probing&&!thumbnail){
          baseReturnAt=now;
          baseReturnProof=voiceFirstReports>0&&voiceFirstSince>0?
            {reports:voiceFirstReports,since:voiceFirstSince,reportAt:voiceFirstReportAt}:null;
        }
        // A genuine receive-speech veto stops video immediately. Preserve
        // only the identity of an already applied base camera on the same
        // route, so its recovery cannot depend on the peer's paused video.
        const localSpeechPause=quality>=1&&canonicalFlowing&&canonicalVeto==="local-speech"&&
          canonicalTransportOk&&canonicalOwnerSender===canonicalLiveSender&&canonicalOwnerTrack===canonicalTrack&&!!lastAppliedBudget?.camera?.active&&
          !!cur.audioSender&&!!cur.videoSender&&configuredTracks.get(canonicalLiveSender)===canonicalTrack&&
          directMedia&&!screenSender&&!qualityProbing&&!smallPicture;
        const speechSender=senders.find(s=>s.track?.kind==="audio");
        // Preserve the same existing floor identity even when the previous
        // paid camera was more detailed. The explicit local-speech-only
        // episode is short, one-shot, and never carries an old audio window.
        const armFastSpeech=localSpeechPause&&mediaArbiter.canObserveOwnedSpeechRecovery(currentPlayoutGate)&&
          speechSender?.track?.readyState==="live"&&typeof receipt?.publisherGeneration==="bigint"&&
          typeof receipt?.publisherEpoch==="bigint"&&Number.isSafeInteger(cur.aOut)&&Number.isSafeInteger(cur.sealedAudioBytes);
        if(enteringAudioOnly&&(repairMeasurementPause||standbyPrimePause||localSpeechPause||quality!==null&&quality>=1&&canonicalFlowing&&canonicalVeto==="wire-reserve"&&canonicalSpeechHealthy)&&
           videoLossCap===4&&cameraSettled&&!cameraDirty&&canSendCamera()&&canonicalLiveSender.track===canonicalTrack){
          floorPause={cause:repairMeasurementPause||standbyPrimePause?"repair-measurement":localSpeechPause?"speech-recovery":"wire-reserve",sender:canonicalLiveSender,track:canonicalTrack,audio:cur.audioSender,video:cur.videoSender,
            pair:selectedPairId,repair:repaired,parameterEpoch,at:now,narrowAt:0,narrowThrough:null,since:0,priorBase:standbyPrimePause||quality===1&&qualityVideoCap===startupCameraBps,
            generation:repairMeasurementPause||standbyPrimePause?null:receipt?.publisherGeneration,publisherEpoch:repairMeasurementPause||standbyPrimePause?null:receipt?.publisherEpoch,
            fastSpeech:armFastSpeech&&!repairMeasurementPause?{gather:currentGather(),audioSender:speechSender,audioTrack:speechSender.track,
              packets:cur.aOut,sealedBytes:cur.sealedAudioBytes,audioDelay:cur.audioSendDelay,attempted:false}:null};
        }else if(target!==0)floorPause=null;
        if(constrainedHold&&target===1&&videoCap>0&&cameraSettled&&canonicalTrack&&canSendCamera()){
          constrainedFloorOwner={track:canonicalTrack,pair:selectedPairId,repair:repaired,
            parameterEpoch,audio:cur.audioSender,video:cur.videoSender,cap:videoCap};
        }else constrainedFloorOwner=null;
        if(rural)requestRuralKey(now);
        if(quality===0&&target>=1&&budget.camera.active&&canonicalLiveSender){
          mediaArbiter.requestFrameRecovery({
            senders:[canonicalLiveSender],hwPipeline,requestPublisher:()=>ucrRequestOwnCameraKeyframe(pc,canonicalLiveSender),
            now,state:frameRecoveryState,minIntervalMs:2500,reason:"camera-resume"
          });
        }
        const prevSlideMode=Boolean(health.quality.slideMode);
        health.quality.slideMode=!!slideMode;
        lastAppliedBudget=budget;quality=target;qualityAudioTier=audioTier;qualityVideoCap=budget!==rawBudget?budget.camera.maxBitrate:videoCap;qualityVideoFps=budget.camera.maxFramerate;qualityProbing=probing;health.quality.videoCapBps=target===0?0:budget.camera.baseMaxBitrate;health.quality.videoFps=target===0?0:qualityVideoFps;health.quality.audioTier=audioTier;health.quality.audioCapBps=audioCap;health.quality.target=target;if(budget===rawBudget){health.quality.changes++;lastRateChangeAt=now;}
        smallPicture=thumbnail;voiceFirstPicture=basePicture;retiredSmall=false;
        health.quality.voiceFirstBasePicture=basePicture;health.quality.videoProbe=probing;health.quality.thumbnail=thumbnail;
        if(improve&&!detailActive)detailProvenAt=now;else if(!improve)detailProvenAt=0;
        detailActive=health.quality.extraDetail=improve;detailBps=improve?extraBps:0;health.quality.detailBps=detailBps;
        health.quality.audioUpliftWireBps=upliftWire;
        upProbe.applied=upApplies?upCap:0;health.quality.upProbeCapBps=upProbe.applied;
        if(target>=1&&validBwe&&bwe>=150000&&selectedPairId)Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"video-proven",pairId:selectedPairId}));
        if(probing){
          Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"probe-started",now,durationMs:8000,small:thumbnail,recovery:tierProbe.recovery,rttMs:Number.isFinite(cur.rtt)&&cur.rtt>0?cur.rtt*1000:null,bwe:validBwe?bwe:null}));
          health.quality.probes++;
        }
        // Changes to the Opus cap or track while already audio-only must
        // not perpetually postpone a scheduled picture probe.
        else if(enteringAudioOnly&&!document.hidden){
          const exitingSlideOnRise=prevSlideMode&&!rural&&validBwe&&bwe>=60000&&outboundLevel===0&&!health.audio.lossPressure&&!health.audio.queuePressure;
          Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"enter-audio-only",now,nonFailureStop:exitingSlideOnRise}));
        }
        ucrRecordDiagnostic("Native RTP quality tier "+target+(probing?" (probe)":abortProbe?" (probe ended)":""),"media");
      }else retirePlan();
    }catch(_){
      if(!planCurrent())return retirePlan();
      health.quality.failures++;cameraDirty=true;
    }
    finally{qualityBusy=false;if(cameraDirty&&owned())void applyCameraIntent();if(voice.pending&&owned()){const p=voice.pending;voice.pending=null;applyVoicePtimeChange(p.target,p.reason,p.current,p.now);}}
    }
  }
  // A user-disabled camera stops the video encoding instead of sending
  // black frames, so receivers can tell "camera off" (audio continues, no
  // video packets) from lost video. Re-enabling restarts it with a keyframe.
  async function applyCameraIntent(pauseFor=null,primeStartup=false,boundForVerification=false,fastReturn=null){
    if(!owned()||(boundForVerification&&(!pauseFor||primeStartup)))return;
    if(fastReturn&&(!fastReturn.current()||pauseFor||primeStartup||boundForVerification||qualityBusy||voice.busy||mediaMutation||restarting||cameraDirty))return;
    if(tcpPause&&!ownsPausedTcpCamera(tcpPause))tcpPause=null;
    // An explicit camera-off intent invalidates the previously retained
    // picture evidence even if it is switched on again between polls.
    if(!canSendCamera()){
      floorPause=null;constrainedFloorOwner=null;standbyPrimeBaseline=null;
      // A user-off transition retires the handover's prior camera identity,
      // even if the same track is enabled again before the next health poll.
      if(restarting&&restartCameraGuard?.attempt!==restarting)
        restartCameraGuard={attempt:restarting,track:null,applied:false,intentInvalidated:true};
      else if(restartCameraGuard)restartCameraGuard.intentInvalidated=true;
      if(prev)prev.deliveredFloor=null;
    }
    if(primeStartup&&(quality!==null||typeof claims==="undefined"||
       claims?.call_id?.startsWith("fp-m-")!==true||
       pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live")))return;
    cameraDirty=true;
    const verify=()=>restarting===pauseFor&&pauseFor?.phase==="verify"&&pc.signalingState==="stable";
    if(qualityBusy||voice.busy||mediaMutation||(pauseFor?!verify():!!restarting))return;
    cameraDirty=false;
    const paused=document.hidden||!!pc.__ucrTunnelHold;
    const restore=(resumeCamera||!!fastReturn)&&!paused&&!pauseFor;
    if(!paused&&!pauseFor)resumeCamera=false;
    if(primeStartup){startupBorderlineHold=null;startupPrimedTrack=startupPrimedSender=null;health.quality.latePrimedMotion=false;startupVideoReports=startupVideoReportAt=startupVideoProgressAt=startupPrimeAt=startupPrimeSealed=0;startupPrimeObserved=false;standbyPrimeBaseline=null;}
    const run=(async()=>{
      let bounded=false;
      for(const sender of pc.getSenders()){
        if(!owned()||(pauseFor&&!verify()))return;
        if(sender.track?.kind!=="video"||sender.__ucrScreen)continue;
        const track=sender.track;
        const currentEncodings=sender.getParameters()?.encodings;
        if(!currentEncodings?.length)continue;
        if(stationaryPause&&(stationaryPause.track!==track||!track.enabled||track.readyState!=="live"||
           (typeof ucrNativeCameraIntent==="function"&&!ucrNativeCameraIntent())))stationaryPause=null;
        const trackLive=track.enabled&&track.readyState==="live";
        const cameraIntent=typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent();
        if(boundForVerification&&(!trackLive||!cameraIntent||currentEncodings.every(e=>e.active===false)))continue;
        const intentBudget=fastReturn?fastReturn.plan.intent:mediaArbiter.computeCameraIntentBudget({
          paused,pauseFor:!!pauseFor,restore,primeStartup,boundForVerification,
          currentQuality:quality,trackLive,cameraIntent,
        });
        if(fastReturn&&(!fastReturn.current()||sender!==fastReturn.pause.sender||!trackLive||!cameraIntent)){cameraDirty=true;return;}
        const on=intentBudget.on;
        try{
          const result=await mediaApplier.applyCamera(sender,intentBudget.camera,{
            isCurrent:()=>owned()&&(!pauseFor||verify())&&(!fastReturn||fastReturn.current()),
            preserveActive:intentBudget.preserveActive,
            clampStrict:intentBudget.clampStrict,
          });
          if(result.status==="no-encodings"||result.status==="stale"||fastReturn&&!fastReturn.current()){
            if(fastReturn&&owned())cameraDirty=true;
            continue;
          }
          if(owned()&&sender.track===track&&(paused||restore)){
            configuredTracks.delete(sender);
            health.quality.target=on?1:0;
            health.quality.videoCapBps=on?startupCameraBps:0;
            health.quality.videoFps=on?startupCameraFps:0;
            if(intentBudget.arbiterStatePatch){
              arbiterState={...arbiterState,...intentBudget.arbiterStatePatch};
            }
            if(paused){lastAppliedBudget=null;budgetStability.pendingKey=null;budgetStability.pendingTicks=0;}
            if(restore&&on){
              lastAppliedBudget=null;budgetStability.pendingKey=null;budgetStability.pendingTicks=0;quality=1;qualityVideoCap=startupCameraBps;qualityVideoFps=startupCameraFps;
              health.quality.deviceGuard=null;
              health.quality.cameraArbiter={mode:mediaArbiter.Mode.BASE,reason:fastReturn?"resume-current-speech":"resume-base"};
              if(fastReturn){
                configuredTracks.set(sender,track);lastAppliedBudget=fastReturn.plan.budget;
                floorPause=null;constrainedFloorOwner=null;baseReturnAt=lastRateChangeAt=Date.now();
                if(result.status==="applied")health.quality.changes++;
              }
              const hwPipeline=window.UcrWebCodecs?.HardwareVideoPipeline?.forCamera?.(track);
              mediaArbiter.requestFrameRecovery({
                senders:[sender],hwPipeline,requestPublisher:()=>ucrRequestOwnCameraKeyframe(pc,sender),
                now:Date.now(),state:frameRecoveryState,minIntervalMs:fastReturn?250:2500,reason:"camera-resume"
              });
            }
          }
          if(boundForVerification&&owned()&&sender.track===track){
            verificationBoundActive=true;
            // Preserve truthful applied caps and camera ownership; promotion
            // above 24k remains gated by pathReady and fresh route evidence.
            configuredTracks.set(sender,track);
            const applied=result.appliedBitrate;
            health.quality.videoCapBps=applied;
            qualityVideoCap=applied;qualityVideoFps=startupCameraFps;
            bounded=true;
          }
          if(primeStartup&&on&&owned()&&sender.track===track){
            startupPrimedTrack=track;startupPrimedSender=sender;startupPrimeAt=Date.now();
            startupPrimeSealed=Number(pc.__ucrReadNativeRtpProgress?.()?.sealedCamera)||0;
            if(pc.__ucrStandbyFirstPicture)standbyPrimeBaseline={sender,track,gather:currentGather(),epoch:parameterEpoch,pair:selectedPairId,at:startupPrimeAt,
              audioBytes:Number(pc.__ucrReadNativeRtpProgress?.()?.sealedAudioBytes)||0,openedAudio:Number(pc.__ucrReadNativeRtpProgress?.()?.openedAudio)||0};
          }
        }catch(_){if(owned()){health.quality.failures++;if(fastReturn)cameraDirty=true;}}
      }
      return bounded;
    })();
    mediaMutation=run;
    let bounded=false;
    try{bounded=await run;}finally{if(mediaMutation===run)mediaMutation=null;}
    if(pauseFor&&owned())cameraDirty=true;
    else if(cameraDirty&&owned())await applyCameraIntent();
    return bounded;
  }
  window.__ucrApplyNativeCameraIntent=(pauseFor,primeStartup,boundForVerification)=>applyCameraIntent(pauseFor,primeStartup,boundForVerification);
  // r11: the ONE owner of the separate E2EE screen sender's encoding. Text
  // and UI detail first: full resolution, low frame rate, medium priority
  // (audio high > screen medium > camera low). Audio-only tier (0) pauses it:
  // never force video onto a link that cannot carry audio.
  async function applyScreenParams(pauseFor=null,fromQuality=false){
    if(!owned())return;
    const verify=()=>restarting===pauseFor&&pauseFor?.phase==="verify"&&pc.signalingState==="stable";
    const sender=pc.getSenders().find(s=>s.__ucrScreen),track=sender?.track;
    if(!track){screenParamsDirty=false;screenRetry=null;return false;}
    if(screenParamsBusy||(pauseFor?!verify():!!restarting)||qualityBusy&&!fromQuality){
      screenParamsDirty=true;return false;
    }
    const plan=screenCapPlan?.sender===sender&&screenCapPlan.track===track?screenCapPlan:null;
    // Uncommitted camera reductions cannot fund a screen increase.
    const committed=appliedScreen?.track===track?appliedScreen.cap:0;
    const bps=pauseFor||document.hidden||pc.__ucrTunnelHold?0:fromQuality?(plan?.cap??0):Math.min(plan?.cap??0,committed);
    const screenVerdict=plan&&bps>0?{
      active:true,maxBitrate:bps,
      maxFramerate:screenCaps[plan.tier]?.maxFramerate??null,
      priority:"medium",networkPriority:"medium",
      degradationPreference:"maintain-resolution",
    }:{active:false,maxBitrate:0,priority:"medium",networkPriority:"medium",degradationPreference:"maintain-resolution"};
    const screenSpec=mediaArbiter.buildScreenEncodingSpec(screenVerdict,{pauseFor:!!pauseFor});
    if(screenRetry?.track!==track||screenRetry?.bps!==bps)screenRetry={track,bps,failures:0,nextAt:0};
    const retry=screenRetry;
    if(retry.failures>=4)return false;
    if(Date.now()<retry.nextAt){screenParamsDirty=true;return false;}
    screenParamsBusy=true;screenParamsDirty=!!pauseFor||!plan;
    const epoch=parameterEpoch,gather=currentGather();
    const current=()=>owned()&&sender.track===track&&gather===currentGather()&&
      (pauseFor?verify():!restarting&&epoch===parameterEpoch);
    try{
      const result=await mediaApplier.applyScreen(sender,screenSpec,{
        isCurrent:current,
        preserveWhenInactive:!!pauseFor,
      });
      const written=result.status==="applied"||result.status==="unchanged";
      if(!current()){
        // An in-flight increase can still have reached the encoder. Reserve
        // it until the next sample confirms a reduction on that track.
        if(owned()){
          if(written&&sender.track===track)appliedScreen={track,cap:Math.max(committed,bps)};
          screenParamsDirty=true;
        }
        return false;
      }
      if(!written){screenParamsDirty=true;return false;}
      appliedScreen={track,cap:bps};
      retry.failures=0;retry.nextAt=0;health.quality.screenParamsIssue=null;
      return true;
    }catch(_){
      if(current()){
        health.quality.failures++;
        retry.failures++;
        retry.nextAt=Date.now()+1000*2**(retry.failures-1);
        screenParamsDirty=retry.failures<4;
        health.quality.screenParamsIssue=screenParamsDirty?"retrying":"rejected";
      }
      return false;
    }
    finally{screenParamsBusy=false;}
  }
  window.__ucrApplyNativeScreenParams=applyScreenParams;
  function adaptVoicePacketization(cur,now,receipt){
    const n=pc.__ucrReadNativeRtpProgress?.();
    if(!owned()||voice.busy||pc.connectionState!=="connected"||!n||typeof ucrVoicePtimeOf!=="function")return;
    // Measured per-frame E2EE cost of OUR audio (sealed minus plain bytes).
    const sealed=Number(n.sealedAudio)||0,sb=Number(n.sealedAudioBytes)||0,pb=Number(n.plainAudioBytes)||0;
    if(sealed-voice.sealed>=10&&sb>voice.sealedBytes){
      health.voice.overheadBytes=Math.round((sb-voice.sealedBytes-(pb-voice.plainBytes))/(sealed-voice.sealed));
      voice.sealed=sealed;voice.sealedBytes=sb;voice.plainBytes=pb;
    }
    const overhead=health.voice.overheadBytes;
    const opus=Math.max(health.quality.audioCapBps??audioTierBps[qualityAudioTier??0],Number.isFinite(cur.aTarget)&&cur.aTarget>0?cur.aTarget:0);
    const current=ucrVoicePtimeOf(pc.remoteDescription?.sdp);
    health.voice.ptime=current;health.voice.remoteLoss=cur.aRemoteLoss;
    const transportHeaderBytes=health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path);
    if(overhead!==null)health.voice.wireKbps=Math.round(ucrVoiceWireBps(opus,overhead,health.voice.budgetPtime??current,transportHeaderBytes)/1000);
    const repaired=pc.__ucrRecoveredPath;
    const effBwe=mediaArbiter.effectivePathBwe(cur.bwe,receipt);
    const plan=mediaArbiter.stepVoicePacketization(voice.plan,{
      now,bwe:effBwe,overheadBytes:overhead,currentPtime:current,opusBps:opus,baseAudioBps:audioTierBps[0],
      smoothedSpeechLoss:speechHistory?.loss??cur.aRemoteLoss,remoteLoss:cur.aRemoteLoss,
      localLossPressure:health.audio.lossPressure,queuePressure:health.audio.queuePressure,
      sinceRepairMs:repaired?now-repaired.at:Infinity,
      arbiterMode:cur.rural?.mode??health.quality.cameraArbiter?.mode??mediaArbiter.Mode.BASE,
      hasActiveCamera:canSendCamera(),wasRemoteCollapse:health.voice.reason==="remote-downlink-collapse",
      allowSharing:!voice.shareUnsupported&&!health.audio.outboundLossPressure&&quality>=2,
      remoteDownlinkCollapsed:!!health.voice.remoteCollapse,
      audioOnly:quality===0||!canSendCamera(),
      transportHeaderBytes
    });
    voice.plan=plan.state;
    health.voice.targetPtime=plan.state.targetPtime;
    health.voice.targetReason=plan.state.reason;
    const {apply:target,reason}=plan;
    if(target===null||mediaMutation||restarting||now<voice.retryAt)return;
    if(qualityBusy){if(reason==="remote-downlink-collapse"||reason==="wire-budget")voice.pending={target,reason,current,now};return;}
    voice.pending=null;
    applyVoicePtimeChange(target,reason,current,now);
  }
  function applyVoicePtimeChange(target,reason,current,now){
    if(!owned()||voice.busy||qualityBusy||mediaMutation||restarting||now<voice.retryAt)return;
    voice.busy=true;voice.plan=null;
    ucrApplyVoicePtime(pc,target).then(applied=>{
      if(!applied||!owned()){
        if(!applied){
          if(owned()&&pc.__ucrVoiceReneg){
            health.voice.failures++;
            ucrRecordDiagnostic("Voice SDP deadline; pending operation retains peer ownership","media");
          }
          if(reason==="shared-video-budget")voice.shareUnsupported=true;
          voice.retryAt=now+30000;
        }
        return;
      }
      health.voice.ptime=target;health.voice.switches++;health.voice.reason=reason;lastRateChangeAt=Date.now();
      if(typeof claims!=="undefined")ucrVoicePtimeCarry={session:claims,ptime:target};
      ucrRecordDiagnostic("Voice packets "+current+"→"+target+" ms ("+reason+")","media");
    }).catch(()=>{if(owned()){
      if(reason==="shared-video-budget")voice.shareUnsupported=true;
      voice.retryAt=now+30000;health.voice.failures++;
    }})
      .finally(()=>{voice.busy=false;if(cameraDirty&&owned())void applyCameraIntent();});
  }
  const generation=mediaCaptureGeneration;
  pc.__ucrStopDeviceGuards=stopDeviceGuards;
  pc.__ucrEnterTunnel=()=>{
    if(owned())updateTunnel(mediaArbiter.evaluateExtremeCondition({routeAlive:false}));
  };
  document.addEventListener?.("visibilitychange",onVisibility);
  onVisibility();
  let fastVideoPausing=false;
  const currentAudioObserver=globalThis.UcrAudioPlayoutObserver?.create();
  let lastFastWireAt=0;
  function fastSpeechScope(pause){
    const live=pc.getSenders(),f=pause?.fastSpeech;
    return !!f&&floorPause===pause&&pause.cause==="speech-recovery"&&quality===0&&owned()&&!restarting&&
      pause.parameterEpoch===parameterEpoch&&pause.pair===selectedPairId&&pause.repair===pc.__ucrRecoveredPath&&
      f.gather===currentGather()&&pc.connectionState==="connected"&&pc.signalingState==="stable"&&
      (pc.iceConnectionState==="connected"||pc.iceConnectionState==="completed")&&
      live.filter(s=>s.track?.kind==="video").length===1&&live.includes(pause.sender)&&pause.sender.track===pause.track&&
      configuredTracks.get(pause.sender)===pause.track&&live.filter(s=>s.track?.kind==="audio").length===1&&
      live.includes(f.audioSender)&&f.audioSender.track===f.audioTrack&&f.audioTrack?.readyState==="live"&&
      canSendCamera()&&!document.hidden&&!cameraDirty&&!pc.__ucrTunnelHold&&!health.quality.transformPressure;
  }
  function watchCurrentSpeech(){
    return canSendCamera()&&!document.hidden&&!prev?.videoCpuLimited&&!health.quality.transformPressure&&
      typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true&&
      (!qualityProbing&&!smallPicture&&quality>=1&&lastAppliedBudget?.camera?.active===true&&
        !pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live")||
        fastSpeechScope(floorPause)&&!floorPause.fastSpeech.attempted);
  }
  async function tryFastSpeechReturn(stats,now){
    const pause=floorPause,f=pause?.fastSpeech;
    if(!fastSpeechScope(pause)||f.attempted||qualityBusy||voice.busy||voice.pending||mediaMutation||
       now<pause.at||now-pause.at>1500)return;
    const encoding=pause.sender.getParameters()?.encodings;
    if(!encoding?.length||!encoding.every(row=>row.active===false))return;
    const audioStats=mediaArbiter.audioStatsScope(pc,stats);
    const r=audioStats.inbound,o=audioStats.outbound;
    const proof=r&&currentAudioObserver?.current({pairId:pause.pair,epoch:pause.parameterEpoch,at:now,
      receiver:r.id+":"+r.ssrc,reportAt:r.timestamp,afterAt:pause.at});
    const transport=ucrSelectedIceTransport(stats),pair=stats.get(pause.pair);
    const routeCurrent=transport?.selectedCandidatePairId===pause.pair&&transport.dtlsState==="connected"&&pair?.state==="succeeded";
    const exactAudio=o&&o.id+":"+o.ssrc===pause.audio;
    const sealed=Number(pc.__ucrReadNativeRtpProgress?.()?.sealedAudioBytes);
    const packets=exactAudio&&Number.isSafeInteger(o.packetsSent)?o.packetsSent-f.packets:0,elapsed=now-pause.at;
    const uplinkProgress=!!exactAudio&&packets>=3&&elapsed>=120&&Number.isSafeInteger(sealed)&&sealed>f.sealedBytes;
    const rr=audioStats.remote;
    const remoteCurrent=!!(rr&&o&&r&&(rr.localId!==undefined?rr.localId===o.id:rr.ssrc===o.ssrc)&&
      Number.isFinite(rr.fractionLost)&&rr.fractionLost>=0&&rr.fractionLost<0.01&&
      Number.isFinite(r.timestamp)&&Number.isFinite(rr.timestamp)&&r.timestamp>=rr.timestamp&&r.timestamp-rr.timestamp<=1500);
    const receipt=ucrRtpReceipt(pc,now,false);
    const publisher=receipt?.version>=7&&receipt.publisherGeneration===pause.generation&&receipt.publisherEpoch===pause.publisherEpoch?
      receipt.publisherMotion:null;
    const remoteProof=remoteCurrent&&(!receipt?.merge||receipt.merge.heldSerial===0&&receipt.merge.raw/256<0.01&&receipt.merge.merged/256<0.01)&&
      (!receipt?.latestDirectional||receipt.latestDirectional.fraction/256<0.01);
    const dc=receipt?.downlinkCongestion;
    const delayPressure=Number.isFinite(f.audioDelay)&&Number.isFinite(o?.totalPacketSendDelay)&&packets>0&&
      (o.totalPacketSendDelay<f.audioDelay||1000*(o.totalPacketSendDelay-f.audioDelay)/packets>=40);
    const cameraStats=mediaArbiter.cameraStatsScope(pc,stats);
    const videoRows=[...stats.values()].filter(row=>row.type==="remote-inbound-rtp"&&cameraStats(row));
    const videoHealthy=videoLossCap===4&&videoRows.every(row=>Number.isFinite(row.fractionLost)&&
      row.fractionLost>=0&&row.fractionLost<0.05);
    // The slow receive hold is intentionally not an active outgoing queue
    // signal here. The arbiter requires two wholly post-pause, zero-loss,
    // authenticated playout windows before this exact camera can return.
    // Unknown receive loss, outbound loss, congestion and wire still veto.
    const pressure=health.audio.queuePressure||health.audio.lossUncertain||
      health.audio.outboundLossPressure||health.quality.transformPressure||prev?.sendQueue&&prev.sendQueue.state!=="normal"||
      delayPressure||dc&&(dc.queueDelayMs>=40||dc.lossFraction/256>=0.01);
    const transportBytes=health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path,health.voice.rtpHeaderBytes);
    const currentWire=uplinkProgress?Math.ceil((sealed-f.sealedBytes+packets*transportBytes)*8000/elapsed):null;
    const audioCap=health.quality.audioCapBps,overheadBytes=health.voice.overheadBytes;
    const measuredWire=health.voice.measuredWireBps;
    const cadence=packets>0&&elapsed>0&&packets*1000/elapsed>30?20:health.voice.budgetPtime??health.voice.ptime;
    const voiceReserveBps=currentWire>0&&measuredWire>0&&Number.isFinite(audioCap)&&audioCap>0&&
      Number.isFinite(overheadBytes)&&overheadBytes>=0&&[20,40,60].includes(cadence)?
      Math.max(currentWire,measuredWire,ucrVoiceWireBps(Math.max(audioCap,health.voice.encoderBps||0),overheadBytes,cadence,transportBytes)):null;
    const bwe=mediaArbiter.effectivePathBwe(pair?.availableOutgoingBitrate??null,receipt);
    const decision=mediaArbiter.evaluateOwnedSpeechRecovery({armed:true,scopeCurrent:routeCurrent,attempted:f.attempted,
      pausedAt:pause.at,now,proof,publisher,remoteCurrent:remoteProof===true,uplinkProgress,
      queueOrLossPressure:!!pressure,videoHealthy,bwe,voiceReserveBps,
      overheadPerFrameBps:2*8*Math.max(160,overheadBytes??160),pausedBudget:lastAppliedBudget});
    const plan=decision.plan;
    if(!plan)return;
    const current=()=>fastSpeechScope(pause)&&Date.now()>=now&&Date.now()-now<=125&&floorPause.fastSpeech===f;
    if(!current())return;
    f.attempted=true;
    await applyCameraIntent(null,false,false,{pause,plan,current});
  }

  function fastWireOverflowGuard(capBps,now){
    if(!owned()||mediaMutation||restarting||pc.connectionState!=="connected")return;
    if(!Number.isFinite(capBps)||capBps<=0||typeof ucrVoicePtimeOf!=="function")return;
    const overhead=health.voice.overheadBytes;
    if(!Number.isFinite(overhead)||overhead<0)return;
    const opus=Math.max(health.quality.audioCapBps??audioTierBps[qualityAudioTier??0],health.voice.encoderBps||0);
    const transportHeaderBytes=health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path);
    const current=ucrVoicePtimeOf(pc.remoteDescription?.sdp);
    const wire=mediaArbiter.computeVoiceWireBps(opus,overhead,current,transportHeaderBytes);
    const margin=Math.round(mediaArbiter.computeVoiceWireBps(0,overhead,current,transportHeaderBytes)*0.1);
    if(wire<=capBps-margin)return;
    // Voice wire itself overflows path capacity: pause video immediately too
    // so video cannot keep filling the queue while ptime switches to 60 ms.
    if(current<60&&!qualityBusy&&!fastVideoPausing&&canSendCamera()&&quality>=1){
      const videoSender=pc.getSenders().find(s=>s.track?.kind==="video"&&s.track.enabled&&!isScreenTrack(s.track));
      if(videoSender){
        // This fast protection is a camera transition too. Use the same
        // parameter owner/fence and the same canonical recovery scheduler;
        // never leave quality=0 without a committed audio-only entry.
        const track=videoSender.track,epoch=parameterEpoch,gather=currentGather();
        const wasProbing=qualityProbing,peakRttMs=tierProbe.maxRttMs;
        const pauseCurrent=()=>owned()&&!restarting&&!mediaMutation&&epoch===parameterEpoch&&
          gather===currentGather()&&videoSender.track===track&&pc.getSenders().includes(videoSender)&&canSendCamera();
        fastVideoPausing=true;qualityBusy=true;
        const pauseBudget=mediaArbiter.buildCameraEncodingSpec(
          {active:false,maxBitrate:12000,maxFramerate:3,scaleResolutionDownBy:4},
          {track,hidden:document.hidden,tunnelHold:!!pc.__ucrTunnelHold,
            cameraIntent:typeof ucrNativeCameraIntent!=="function"||ucrNativeCameraIntent()}
        );
        void mediaApplier.applyCamera(videoSender,pauseBudget,{isCurrent:pauseCurrent})
          .then(res=>{
            if(!pauseCurrent()||!["applied","unchanged"].includes(res.status)){
              if(owned()){configuredTracks.delete(videoSender);cameraDirty=true;}
              return;
            }
            const committedAt=Date.now();
            Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{
              reason:"wire-protective-stop",now:committedAt,wasProbing,bwe:capBps,peakRttMs
            }));
            quality=0;qualityVideoCap=0;qualityVideoFps=0;qualityProbing=false;lastAppliedBudget=null;
            budgetStability.pendingKey=null;budgetStability.pendingTicks=0;
            smallPicture=false;voiceFirstPicture=false;retiredSmall=false;
            detailActive=false;detailBps=0;detailProvenAt=0;
            health.quality.videoCapBps=0;health.quality.videoFps=0;health.quality.target=0;
            health.quality.videoProbe=false;health.quality.thumbnail=false;health.quality.voiceFirstBasePicture=false;
            health.quality.extraDetail=false;health.quality.detailBps=0;health.quality.slideMode=false;
            if(res.status==="applied"){health.quality.changes++;lastRateChangeAt=committedAt;}
          })
          .catch(()=>{if(owned()){health.quality.failures++;cameraDirty=true;}})
          .finally(()=>{
            fastVideoPausing=false;qualityBusy=false;
            if(voice.pending&&owned()){const p=voice.pending;voice.pending=null;applyVoicePtimeChange(p.target,p.reason,p.current,p.now);}
            if(cameraDirty&&owned())void applyCameraIntent();
          });
      }
    }
    if(voice.busy||now<voice.retryAt||current>=60)return;
    const target=mediaArbiter.selectVoicePacketization({
      bwe:capBps,overheadBytes:overhead,currentPtime:current,opusBps:opus,baseAudioBps:audioTierBps[0],
      transportHeaderBytes
    }).targetPtime;
    if(target<=current)return;
    if(qualityBusy){voice.pending={target,reason:"wire-budget",current,now};return;}
    applyVoicePtimeChange(target,"wire-budget",current,now);
  }
  pc.__ucrOnDownlinkCongestion=(capBps,_queueDelayMs,now)=>fastWireOverflowGuard(capBps,now);
  let fastSampling=false;
  const fastTimer=setInterval(async()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||pc.connectionState==="closed"){clearInterval(fastTimer);return;}
    if(fastSampling||sampling||voice.busy||mediaMutation||restarting||pc.connectionState!=="connected")return;
    if((health.voice.ptime??20)>=60&&quality===0&&!fastSpeechScope(floorPause))return;
    const watchBase=watchCurrentSpeech();
    const sampleAt=Date.now();
    if(!watchBase&&sampleAt>=lastFastWireAt&&sampleAt-lastFastWireAt<200)return;
    const observationEpoch=parameterEpoch,observationGather=currentGather(),observationPair=selectedPairId;
    fastSampling=true;
    try{
      const stats=await UcrPeerStats.read(pc,250);
      if(!stats)return;
      if(!owned()||restarting||mediaMutation||observationEpoch!==parameterEpoch||observationGather!==currentGather()||
        observationPair!==selectedPairId)return;
      const observedAt=Date.now();
      if(watchBase)currentAudioObserver?.observe(stats,{pairId:observationPair,epoch:observationEpoch,at:observedAt,
        opened:Number(pc.__ucrReadNativeRtpProgress?.()?.openedAudio),valid:watchCurrentSpeech()&&e2eeAdapterReady});
      if(watchBase&&quality===0)await tryFastSpeechReturn(stats,observedAt);
      if(observedAt>=lastFastWireAt&&observedAt-lastFastWireAt<200)return;
      lastFastWireAt=observedAt;
      const transport=ucrSelectedIceTransport(stats);
      const pair=transport?.selectedCandidatePairId?stats.get(transport.selectedCandidatePairId):null;
      if(transport?.dtlsState==="connected"&&transport.selectedCandidatePairId===observationPair&&
         pair?.state==="succeeded"&&Number.isFinite(pair.availableOutgoingBitrate))
        fastWireOverflowGuard(pair.availableOutgoingBitrate,observedAt);
    }catch(_){}
    finally{fastSampling=false;}
  },100);
  const pauseBase=window.__ucrLoopPauses.count;
  let lastPauseCount=pauseBase;
  const timer=setInterval(async()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||pc.connectionState==="closed"){stopDeviceGuards();releasePlayout();clearInterval(fastTimer);clearInterval(timer);return;}
    if(sampling)return;
    sampling=true;
    const sampleStartedAt=Date.now(),lp=window.__ucrLoopPauses;
    health.loopPauses=lp.count-pauseBase;
    if(lp.count!==lastPauseCount){health.maxLoopPauseMs=Math.max(health.maxLoopPauseMs,lp.lastMs);lastPauseCount=lp.count;}
    let stats;
    const sampledGather=typeof ucrIceGather!=="undefined"?ucrIceGather:null;
    const sampledSnapshot=window.__ucrIceSnapshot;
    try{stats=await UcrPeerStats.read(pc,2500,true);}
    catch{return;}finally{sampling=false;}
    if(!stats)return;
    if(peer!==pc||generation!==mediaCaptureGeneration||pc.connectionState==="closed"||
       (sampledGather&&sampledGather!==ucrIceGather)||
       (sampledSnapshot!==window.__ucrIceSnapshot&&window.__ucrIceSnapshot?.selectedAt>=sampleStartedAt))return;
    // Stats are asynchronous; DTLS receipt messages can arrive during the
    // pending read. Evaluate all evidence against one observation timestamp,
    // while still rejecting an ICE change since the read started.
    const now=Date.now();
    if(now<sampleStartedAt)return;
    const snapshot=pc.__ucrSession?.collect(stats,pc.__ucrTunnelHold?.mode??arbiterState?.mode);
    const progress=pc.__ucrReadNativeRtpProgress?.();
    const cur={at:now,outBytes:0,framesEncoded:0,inBytes:0,framesDecoded:0,pair:null,rtt:null,bwe:null,ice:pc.iceConnectionState,dtls:null,
      aOut:0,aSrcEnergy:null,aSrcLevel:null,aIn:0,aInEnergy:0,aInDuration:0,aInLevel:null,aConcealed:0,aLost:0,vIn:0,vPayload:0,
      oA:Number(progress?.openedAudio)||0,oV:Number(progress?.openedCamera)||0,
      oScreen:Number(progress?.openedScreen)||0,
      sealedAudio:Number(progress?.sealedAudio)||0,
      sealedAudioBytes:Number(progress?.sealedAudioBytes)||0,
      sealedVideo:Number(progress?.sealedCamera)||0,
      video:null,videoBytes:new Map(),aTarget:null,aRemoteLoss:null,aRemoteFresh:false,aRemoteEcho:false,
      neteq:{samples:0,silentConcealed:0,events:0,inserted:0,removed:0,jbDelay:0,jbTarget:null,jbMinimum:null,
        jbEmitted:0,outputAvailable:false,discarded:0,fec:null,fecDiscarded:null,jitterMs:0}};
    cur.vRemoteLoss=null;cur.vRemoteFresh=false;cur.vFreshReports=0;cur.vSinglePacketLoss=false;cur.pli=null;cur.videoSender=null;
    const seenReports=new Set();
    const cameraStats=mediaArbiter.cameraStatsScope(pc,stats);
    const audioStats=mediaArbiter.audioStatsScope(pc,stats);
    let bestDelta=-1,hasRelayCandidate=false,videoRtp;
    stats.forEach(r=>{
      if(r.type==="local-candidate"&&r.candidateType==="relay")hasRelayCandidate=true;
      if(r.type==="remote-inbound-rtp"&&(r===audioStats.remote||cameraStats(r))&&
         Number.isFinite(r.fractionLost)&&Number.isFinite(r.timestamp)){
        const id=r.kind+":"+(r.id??r.localId??r.ssrc??"default"),prior=remoteReports.get(id);
        seenReports.add(id);
        if(!prior||r.timestamp>prior.timestamp){
          const raw=Math.max(0,Math.min(1,r.fractionLost)),lost=Number.isFinite(r.packetsLost)?r.packetsLost:null;
          // A paused direct camera can retain a receiver stats object with a
          // newer timestamp but exactly the same nonzero fraction and loss
          // count. This is not a new loss interval: advance only the watermark,
          // not the evidence age. Real changed loss still restarts the hold;
          // active camera and screen feedback retain their existing rules.
          const pausedVideoEcho=r.kind==="video"&&quality===0&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost&&
            typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true&&
            !pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live");
          if(pausedVideoEcho){remoteReports.set(id,{...prior,timestamp:r.timestamp,observed:now});return;}
          // A repeated audio fraction with unchanged cumulative loss may
          // be the SFU's held downlink report. It is neither independent
          // adverse evidence nor a clean report. Video has no such hold.
          const echo=r.kind==="audio"&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost;
          remoteReports.set(id,{kind:r.kind,timestamp:r.timestamp,observed:now,at:now,reportedAt:now,loss:raw,raw,lost});
          if(r.kind==="audio"){
            if(echo)cur.aRemoteEcho=true;
            else{
              cur.aRemotePriorAt=cur.aRemoteFresh?null:prior?.reportedAt??null;
              cur.aRemoteFresh=true;
            }
          }else{
            cur.vRemotePriorAt=cur.vRemoteFresh?null:prior?.reportedAt??null;
            cur.vRemoteFresh=true;cur.vFreshReports++;
            cur.vSinglePacketLoss=cur.vFreshReports===1&&raw>=0.08&&raw<=0.25&&
              Number.isInteger(lost)&&Number.isInteger(prior?.lost)&&lost===prior.lost+1;
          }
        }
      }
      if(r.kind==="audio"){
        if(r===audioStats.outbound){
          // A second sender makes the aggregate cadence ambiguous.
          cur.audioSender=cur.audioSender===undefined&&r.id&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;
          cur.audioSendDelay=Number.isFinite(r.totalPacketSendDelay)&&r.totalPacketSendDelay>=0?r.totalPacketSendDelay:null;
          cur.aOut+=r.packetsSent||0;cur.aHeaderBytes=(cur.aHeaderBytes||0)+(r.headerBytesSent||0);
          if(Number.isFinite(r.targetBitrate))cur.aTarget=r.targetBitrate;
        }
        else if(r===audioStats.source){cur.aSrcEnergy=r.totalAudioEnergy??null;cur.aSrcLevel=r.audioLevel??null;}
        else if(r===audioStats.inbound){
          // A single, known receive stream and its own distinct getStats
          // observation anchor any early release of incoming speech pressure.
          cur.audioReceiver=cur.audioReceiver===undefined&&r.id&&Number.isInteger(r.ssrc)&&
            Number.isFinite(r.packetsReceived)&&Number.isFinite(r.packetsLost)&&Number.isFinite(r.timestamp)?r.id+":"+r.ssrc:null;
          cur.audioReceiveReportAt=r.timestamp;
          cur.aIn+=r.packetsReceived||0;cur.aInEnergy+=r.totalAudioEnergy||0;cur.aInDuration+=r.totalSamplesDuration||0;
          const uniqueAudio=!!cur.audioReceiver;
          cur.exactAudioLoss=uniqueAudio&&Number.isSafeInteger(r.packetsLost)&&r.packetsLost>=0;
          cur.exactAudioConcealment=uniqueAudio&&Number.isSafeInteger(r.concealedSamples)&&r.concealedSamples>=0&&
            Number.isSafeInteger(r.totalSamplesReceived)&&r.totalSamplesReceived>0;
          cur.aInLevel=Math.max(cur.aInLevel??0,r.audioLevel??0);cur.aConcealed+=r.concealedSamples||0;cur.aLost+=r.packetsLost||0;
          const q=cur.neteq;q.samples+=r.totalSamplesReceived||0;q.silentConcealed+=r.silentConcealedSamples||0;q.events+=r.concealmentEvents||0;
          q.inserted+=r.insertedSamplesForDeceleration||0;q.removed+=r.removedSamplesForAcceleration||0;q.jbDelay+=r.jitterBufferDelay||0;
          q.jbEmitted+=r.jitterBufferEmittedCount||0;q.discarded+=r.packetsDiscarded||0;
          q.floorCounters=!!cur.audioReceiver&&[r.jitter,r.jitterBufferDelay,r.jitterBufferEmittedCount,
            r.packetsDiscarded,r.concealedSamples].every(v=>Number.isFinite(v)&&v>=0);
          q.jbTarget=cur.audioReceiver?r.jitterBufferTargetDelay??null:null;
          q.jbMinimum=cur.audioReceiver?r.jitterBufferMinimumDelay??null:null;
          if(Number.isFinite(r.jitterBufferEmittedCount))q.outputAvailable=true;
          q.fec=cur.audioReceiver&&Number.isSafeInteger(r.fecPacketsReceived)?r.fecPacketsReceived:null;
          q.fecDiscarded=cur.audioReceiver&&Number.isSafeInteger(r.fecPacketsDiscarded)?r.fecPacketsDiscarded:null;
          q.jitterMs=Math.max(q.jitterMs,Math.round((r.jitter||0)*1000));}
      }
      if(r.type==="media-source"&&r.kind==="video"&&Number.isFinite(r.frames))
        cur.sourceFrames=(cur.sourceFrames??0)+r.frames;
      if(r.type==="outbound-rtp"&&cameraStats(r)){
        if(r.active!==false)videoRtp=videoRtp===undefined?r:null;
        if(typeof r.active==="boolean")cur.encodingActive=cur.encodingActive||r.active;
        if(Number.isFinite(r.framesEncoded)){
          cur.hasEncodedCounter=true;
          // Distinguish an actual current encoder from lifetime totals or
          // summed stats for multiple video SSRCs in delayed startup.
          const id=typeof r.id==="string"&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;
          cur.primeVideoSender=cur.primeVideoSender===undefined?id:null;
        }
        if(Number.isFinite(r.totalEncodeTime))cur.hasEncodeTiming=true;
        if(r.qualityLimitationReason==="cpu")cur.videoCpuLimited=true;
        if(Number.isFinite(r.pliCount)){cur.pli=r.pliCount;cur.videoSender=r.id??r.ssrc;}
      }
      if(r.type==="inbound-rtp"&&cameraStats(r)){
        cur.vIn+=r.packetsReceived||0;cur.vPayload+=r.bytesReceived||0;
        // A retired SSRC can have much higher lifetime counters than its
        // replacement. Prefer the stream delivering data this interval.
        const id=r.id??r.ssrc,bytes=r.bytesReceived??0;
        const prior=prev?.videoBytes.get(id);
        cur.videoBytes.set(id,bytes);
        const delta=prior===undefined?0:Math.max(0,bytes-prior);
        const preferred=prev?.video?id===(prev.video.id??prev.video.ssrc):bytes>(cur.video?.bytesReceived??0);
        if(delta>bestDelta||(delta===bestDelta&&preferred)){
          cur.video=r;bestDelta=delta;
        }
      }
      if(r.type==="outbound-rtp"){cur.outBytes+=r.bytesSent||0;if(cameraStats(r))cur.framesEncoded+=r.framesEncoded||0;}
      else if(r.type==="inbound-rtp"){cur.inBytes+=r.bytesReceived||0;if(cameraStats(r))cur.framesDecoded+=r.framesDecoded||0;}
    });
    const transport=ucrSelectedIceTransport(stats);
    if(typeof ucrUpdateIceSnapshot==="function"&&!ucrUpdateIceSnapshot(pc,stats,transport,now))return;
    const pairId=transport?.selectedCandidatePairId,pair=pairId?stats.get(pairId):null;
    const local=pair&&stats.get(pair.localCandidateId),remote=pair&&stats.get(pair.remoteCandidateId);
    const networkType=ucrNetworkType(local?.networkType);
    const relayProtocol=["udp","tcp","tls"].includes(local?.relayProtocol)?local.relayProtocol:null;
    const moved=(old,next)=>old&&next&&old!=="unknown"&&next!=="unknown"&&old!==next;
    const switched=!!pair&&selectedPairId!==null&&(pairId!==selectedPairId||
      !!moved(health.path.networkType,networkType)||!!moved(health.path.relayProtocol,relayProtocol));
    // A restart may keep the browser's pair ID. Discard its mixed evidence
    // even if the whole exchange took place between consecutive stats polls.
    const reconfigured=priorGather!==undefined&&priorGather!==sampledGather;
    if(reconfigured)health.turn={checked:false,relayObserved:false};
    health.pairChanged=switched||reconfigured;
    cur.routeTransition=health.pairChanged||!!restarting;
    if(health.pairChanged||!pair||restarting||selectedPairId===null)parameterEpoch++;
    if(pair)priorGather=sampledGather;
    if(health.pairChanged||restarting){
      // A new route can earn one fast retry only after recovery had settled
      // on the previous route, not from a pair churn during our own exchange.
      independentOutage=switched&&!reconfigured&&!restarting&&recoveredRoute?.windows>=2&&
        now>=recoveredRoute.lastAt&&now-recoveredRoute.lastAt<=2500?{fromAttempt:lastRecoveryAt}:null;
      recoveredRoute=null;
      lastHandoverAt=now;
      sparseVideoLossHold=null;sparseVideoLossUsed=false;
      pathTicks.length=0;
      pc.__ucrVerifiedHandover=null;
    }
    cur.dtls=transport?.dtlsState??null;
    const receipt=typeof ucrRtpReceipt==="function"?
      ucrRtpReceipt(pc,now,health.pairChanged||!pair||cur.dtls!=="connected"):null;
    if(pair){
      cur.pair=["frozen","waiting","in-progress","failed","succeeded"].includes(pair.state)?pair.state:null;
      cur.rtt=pair.currentRoundTripTime??null;
      cur.bwe=pair.availableOutgoingBitrate??null;cur.resp=pair.responsesReceived??null;cur.pairNominated=pair.nominated===true;
      cur.checks=pair.consentRequestsSent??pair.requestsSent??null;
    }
    for(const [id,report] of remoteReports){
      // A single missing stats object must not let cached feedback replay.
      // Expire absent identities after a minute, without retaining their loss.
      if(!seenReports.has(id)){
        report.at=-Infinity;
        if(now-report.observed>60000)remoteReports.delete(id);
      }else report.observed=now;
    }
    health.samples++;
    if(pair){
      const changed=selectedPairId===null||switched;
      if(changed||reconfigured){
        if(selectedPairId!==null){
          // Keep the RTCP timestamp watermark. A cached report from the
          // old interface is not evidence about the new transport.
          lastLossPressureAt=0;inboundCleanWindows=0;
          // Keep the RTP counters for this peer. Changing only the selected
          // pair neither proves a recovery nor invalidates NetEq playout.
          resetVideoEvidence();lastVideoOpenAt=0;visibleAt=now;
          lastConsentAt=0;prevConsentResponses=null;
          // A restart may itself change the selected pair. Only renewed
          // authenticated remote media can end a remote-silence episode.
          cleanReports=outboundModerateSamples=severeLossTicks=0;
          detailMemory.pairId=null;detailProvenAt=0;
          isolatedAudioLoss=firstAdverseReport=false;
          videoLossCap=4;videoLossUntil=lastVideoPressure=0;repairBursts.length=0;
          lastOutboundLossPressureAt=lastOutboundReductionAt=lastOutboundProbeAbortAt=lastOutboundSevereAt=0;
          echoPressureAt=echoPressureLevel=0;heldSpeechObservation=null;
          for(const report of remoteReports.values())if(report.at!==now)report.at=-Infinity;
          previousDecision=null;tierReadySince.fill(0);fastTierSince.fill(0);videoReadySince=videoReadyReportAt=0;voiceFirstPicture=false;voiceFirstSince=voiceFirstReportAt=voiceFirstReports=startupBaseUntil=startupVideoGraceAt=0;startupBorderlineHold=null;voiceFirstOverlapOwner=null;videoReadyFloorOwner=null;
          retiredSmall=smallPicture;
          Object.assign(tierProbe,mediaArbiter.stepTierProbeSchedule(tierProbe,{reason:"pair-changed",now,oldPairId:selectedPairId,newPairId:pairId,quality}));
          lastSentVideoAt=lastCleanVideoAt=detailSince=detailLastProofAt=0;motionFloorProof=null;mixedFloorUsed=null;
          upProbe.hist.length=0;
          releasePlayout();
        }
        floorPause=null;canonicalReturnSince=0;
        selectedPairId=pairId;
      }
      const p=health.path;
      const family=c=>typeof c?.address==="string"&&c.address?(c.address.includes(":")?"ipv6":"ipv4"):null;
      const kind=c=>["host","srflx","prflx","relay"].includes(c?.candidateType)?c.candidateType:null;
      Object.assign(p,{localType:kind(local),remoteType:kind(remote),
        protocol:["udp","tcp"].includes(local?.protocol)?local.protocol:null,
        relayProtocol,networkType,family:family(local)??family(remote)});
      health.voice.transportHeaderBytes=mediaArbiter.computeTransportOverheadBytes(p,health.voice.rtpHeaderBytes);
      if(changed){
        p.changes++;
        ucrRecordDiagnostic("Selected path "+(p.localType||"?")+"/"+(p.protocol||"?")+(p.relayProtocol?"(relay "+p.relayProtocol+")":"")+
          " "+(p.family||"?")+(p.networkType?" "+p.networkType:"")+" -> "+(p.remoteType||"?"),"webrtc");
      }
    }else{
      Object.assign(health.path,{localType:null,remoteType:null,protocol:null,relayProtocol:null,networkType:null,family:null});
      health.voice.transportHeaderBytes=mediaArbiter.UNKNOWN_TRANSPORT_HEADER_BYTES;
    }
    for(const report of remoteReports.values()){
      // A fresh report for one SSRC must not refresh another SSRC's loss.
      // Keep old timestamps as watermarks even after their values retire.
      const audio=report.kind==="audio";
      if((audio?cur.aRemoteFresh:cur.vRemoteFresh)&&report.at!==now)report.at=-Infinity;
      const key=audio?"aRemoteLoss":"vRemoteLoss";
      if(now-report.at<6000){
        cur[key]=Math.max(cur[key]??0,report.loss);
        if(audio)cur.aRemoteAgeMs=Math.max(cur.aRemoteAgeMs??0,now-report.at);
        else cur.vRemoteAgeMs=Math.max(cur.vRemoteAgeMs??0,now-report.at);
      }
    }
    // Loss at the remote video receiver can be high while the sender's
    // link to the SFU looks perfect. One severe or two independent moderate
    // reports limit only video. Don't repeatedly step down on a cached RR.
    if(now>=videoLossUntil)videoLossCap=4;
    if(cur.vRemoteFresh&&cur.vRemoteLoss>=0.02){
      if(cur.vRemoteLoss>=0.08||(lastVideoPressure&&now-lastVideoPressure<6000)){
        videoLossCap=Math.min(videoLossCap,cur.vRemoteLoss>=0.08?1:cur.vRemoteLoss>=0.04?2:3);
        videoLossUntil=now+6000;
      }
      lastVideoPressure=now;
    }
    // A receiver may lose reference frames even with little packet loss.
    // Repeated picture loss requests are useful when ordinary SFU reports
    // obscure downstream loss. Count distinct intervals, never startup PLI.
    if(!prev||cur.videoSender!==prev.videoSender||cur.pli===null||cur.pli<prev.pli||
       now-prev.at>3000||quality===0)repairBursts.length=0;
    else if(prev.pli!==null&&cur.pli>prev.pli){
      const camera=pc.getSenders().find(s=>s.track?.kind==="video"&&!s.__ucrScreen)?.track;
      const hwPipeline=window.UcrWebCodecs?.HardwareVideoPipeline?.forCamera?.(camera);
      if(hwPipeline?.isActive())hwPipeline.requestKeyFrame();
      if(now-startedAt>=5000)repairBursts.push(now);
    }
    while(repairBursts.length&&now-repairBursts[0]>=8000)repairBursts.shift();
    if(repairBursts.length>=3&&repairBursts.at(-1)===now){
      videoLossCap=Math.min(videoLossCap,repairBursts.length>=5?1:2);
      videoLossUntil=now+6000;
    }
    if(!health.turn.checked&&pc.iceGatheringState==="complete"){
      health.turn.checked=true;
      health.turn.relayObserved=hasRelayCandidate;
      if(!health.turn.relayObserved&&ucrIceGather.turnHasUrls)
        ucrRecordDiagnostic("TURN configured but no relay candidate gathered","webrtc");
    }
    // Audio loss takes precedence over optimistic outgoing bandwidth estimates.
    cur.inboundPacketInterval=observeInboundPacketInterval(cur);
    const adverseReceive=interval=>{
      if(!interval)return false;
      const {received,lost:delta}=interval,lost=Math.max(0,delta);
      // >=10 packets: a 60 ms voice stream sends ~17 per second.
      return received>=0&&received+lost>=10&&lost/(received+lost)>=0.05;
    };
    if(adverseReceive(cur.inboundPacketInterval)){lastLossPressureAt=now;inboundCleanWindows=0;}
    // An ambiguous raw counter jump is still a reason not to risk the
    // camera in THIS sample. It cannot certify a fresh measured loss
    // interval or extend a six-second hold on every stale report. Once
    // a trustworthy current observation returns, the actual hold clock
    // (if any) alone determines continued protection.
    const uncertainReceiveLoss=audioStats.inboundUncertain||!cur.inboundPacketInterval&&prev&&!health.pairChanged&&
      adverseReceive({received:cur.aIn-prev.aIn,lost:cur.aLost-prev.aLost});
    // Remote inbound RTCP reports describe our outgoing audio, not the
    // audio we receive. Keep probes suppressed for a short quiet window.
    const remoteLoss=cur.aRemoteLoss;
    cur.verifiedRepair=pc.__ucrRecoveredPath??null;
    // Compare one unambiguous active camera only. Store counter baselines
    // privately even on ticks when setParameters is still in flight.
    cur.queueEpoch=parameterEpoch;
    const sameQueue=prev&&cur.queueEpoch===prev.queueEpoch&&cur.verifiedRepair===prev.verifiedRepair;
    const videoSenders=pc.getSenders().filter(s=>s.track?.kind==="video"&&s.track.readyState==="live");
    const queueTrack=videoSenders.length===1&&!videoSenders[0].__ucrScreen?videoSenders[0].track:null;
    // A user action, different sender or multiple video sources invalidate
    // the old camera even while ICE or a parameter write owns the sender.
    // Once we have seen the post-pause verification, retire it permanently
    // on a second reset, even if the browser keeps the same pair ID.
    if(tcpPause&&(now<tcpPause.at||now-tcpPause.at>10000||!ownsPausedTcpCamera(tcpPause,videoSenders)||
       (prev?.verifiedRepair?.at>=tcpPause.at&&!sameQueue)||
       cur.audioSender!==tcpPause.audio||cur.videoSender!==tcpPause.video))tcpPause=null;
    const queueEligible=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")&&
      !cur.routeTransition&&!document.hidden&&!pc.__ucrTunnelHold&&cur.pair==="succeeded"&&
      cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&queueTrack&&canSendCamera();
    cur.sendQueue=queueEligible?mediaArbiter.observeSendQueue(sameQueue?prev.sendQueue:null,{
      now,pairId,track:queueTrack,rtp:videoRtp,responses:cur.resp,rttMs:cur.rtt==null?null:cur.rtt*1000,tier:quality
    }):null;
    health.quality.videoSendDelayMs=cur.sendQueue?.delayMs??null;
    health.quality.routeBaselineRttMs=cur.sendQueue?.baselineMs==null?null:Math.round(cur.sendQueue.baselineMs);
    health.quality.sendQueueState=cur.sendQueue?.delayMs==null?null:cur.sendQueue.state;
    // Sender replacement retires readiness, never the existing conservative
    // loss hold. A fresh report on the replacement starts a new window.
    if(prev&&(cur.audioSender!==prev.audioSender||
       prev.verifiedRepair&&cur.verifiedRepair!==prev.verifiedRepair)){
      cleanReports=0;videoReadySince=videoReadyReportAt=0;videoReadyFloorOwner=null;
      voiceFirstSince=voiceFirstReportAt=voiceFirstReports=0;voiceFirstOverlapOwner=null;
      deferredSpeechRelease=null;borrowedVisualHold=null;heldSpeechObservation=null;
    }
    // Chrome's cumulative loss can change while the SFU writes a new RR
    // carrying the SAME held subscriber observation (e.g. old-route TCP
    // downlink loss). Preserve adverse pressure, but do not grant the
    // observation a second independent six-second lifetime. An actual raw
    // publisher-leg loss, different subscriber observation, ambiguous/missing
    // provenance, changed sender or epoch remains independent evidence.
    const heldReport=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")&&
      cur.audioSender&&!health.pairChanged?ucrCurrentHeldAudioReport(cur,receipt,now):null;
    const validHeld=heldReport&&heldReport.raw===0&&
      typeof heldReport.publisherGeneration==="bigint"&&typeof heldReport.publisherEpoch==="bigint"&&
      Number.isInteger(heldReport.reportSerial)&&heldReport.reportSerial>0&&
      Number.isInteger(heldReport.heldSerial)&&heldReport.heldSerial>0;
    const previousHeld=heldSpeechObservation;
    const serialStep=validHeld&&previousHeld?((heldReport.reportSerial-previousHeld.reportSerial)>>>0):0;
    const sameHeldOwner=!!(validHeld&&previousHeld&&previousHeld.sender===cur.audioSender&&
      previousHeld.pairId===selectedPairId&&previousHeld.generation===heldReport.publisherGeneration&&
      previousHeld.epoch===heldReport.publisherEpoch&&previousHeld.heldSerial===heldReport.heldSerial&&
      previousHeld.fraction===heldReport.merged);
    // A real clean RR may retire the *current* held loss before a delayed
    // actual write carrying the original held serial arrives. Keep the
    // old attribution only through an independently clean subscriber
    // successor AND raw-zero actual current write on the same owner. Do
    // not refresh its original age or let it become directional proof.
    const currentDirection=receipt?.directional,currentMerge=receipt?.merge;
    const cleanDirectionStep=previousHeld&&currentDirection?((currentDirection.serial-previousHeld.heldSerial)>>>0):0;
    const cleanWriteStep=previousHeld&&currentMerge?((currentMerge.reportSerial-previousHeld.reportSerial)>>>0):0;
    const currentCleanSuccessor=!!previousHeld&&previousHeld.sender===cur.audioSender&&previousHeld.pairId===selectedPairId&&
      currentMerge?.publisherGeneration===previousHeld.generation&&currentMerge.publisherEpoch===previousHeld.epoch&&
      cur.aRemoteFresh&&remoteLoss===0&&!health.pairChanged&&
      Number.isFinite(previousHeld.observedAt)&&now>=previousHeld.observedAt&&now-previousHeld.observedAt<5000&&
      currentDirection?.fraction===0&&cleanDirectionStep>0&&cleanDirectionStep<0x80000000&&
      Number.isFinite(currentDirection.observedAt)&&currentDirection.observedAt>=previousHeld.observedAt&&
      now>=currentDirection.observedAt&&now-currentDirection.observedAt<=1500&&
      Number.isFinite(currentDirection.receivedAt)&&currentDirection.observedAt<=currentDirection.receivedAt&&
      now>=currentDirection.receivedAt&&now-currentDirection.receivedAt<=450&&
      currentMerge.raw===0&&currentMerge.merged===0&&currentMerge.heldSerial===0&&cleanWriteStep>0&&cleanWriteStep<0x80000000&&
      Number.isFinite(currentMerge.observedAt)&&currentMerge.observedAt>=previousHeld.observedAt&&
      now>=currentMerge.observedAt&&now-currentMerge.observedAt<=1500;
    const returnedHistorical=sameHeldOwner&&previousHeld.cleanSuccessor&&heldReport.cleanSuccessor&&
      Number.isFinite(previousHeld.observedAt)&&now>=previousHeld.observedAt&&now-previousHeld.observedAt<5000;
    cur.aRemoteRepeatedHeld=!!(sameHeldOwner&&serialStep>0&&serialStep<0x80000000&&
      now>=previousHeld.at&&(now-previousHeld.at<=1500||returnedHistorical));
    cur.aRemoteHistoricalHeld=!!(cur.aRemoteRepeatedHeld&&returnedHistorical);
    if(validHeld){
      const observedAt=sameHeldOwner?previousHeld.observedAt:heldReport.matchingDirection?receipt.directional.observedAt:null;
      heldSpeechObservation={sender:cur.audioSender,pairId:selectedPairId,generation:heldReport.publisherGeneration,
        epoch:heldReport.publisherEpoch,heldSerial:heldReport.heldSerial,fraction:heldReport.merged,
        reportSerial:heldReport.reportSerial,at:now,observedAt,cleanSuccessor:!!returnedHistorical};
    }else if(currentCleanSuccessor){
      heldSpeechObservation={...previousHeld,cleanSuccessor:true};
    }else if(cur.aRemoteFresh||health.pairChanged)heldSpeechObservation=null;
    // Normalize once at the stats owner. All subsequent speech experiment,
    // camera, path-repair and diagnostics consumers must see the same
    // independent-vs-held distinction. Preserve the authenticated raw wire
    // receipt separately for the existing bounded-camera retention path.
    if(cur.aRemoteRepeatedHeld){
      cur.aRemoteFresh=false;
      cur.aRemoteEcho=true;
    }
    if(health.pairChanged||cur.audioSender!==prev?.audioSender||cur.verifiedRepair!==prev?.verifiedRepair){
      arbiterState=null;voice.plan=null;
    }
    speechHistory=mediaArbiter.observeSpeech(speechHistory,{
      now,pairId:selectedPairId,pairChanged:health.pairChanged,audioSender:cur.audioSender,
      repair:cur.verifiedRepair,loss:cur.aRemoteLoss,fresh:cur.aRemoteFresh,echo:cur.aRemoteEcho,
      directionalSerial:(receipt?.latestDirectional??receipt?.directional)?.serial??null,
      directionalLoss:Number.isFinite((receipt?.latestDirectional??receipt?.directional)?.fraction)?(receipt?.latestDirectional??receipt?.directional).fraction/256:null,
      queuePressure:!!health.audio.queuePressure
    });
    // Observe loss even when a pending sender write skips adaptation.
    // Every positive sample resets every tier. The conservative window
    // starts at the first normalized report, never at the last bad one.
    if(speechHistory.loss>0||cur.aRemoteLoss>0||cur.vRemoteLoss>0){
      tierRecovery={since:null,video:cur.vRemoteLoss>0||!!tierRecovery?.video};
    }
    if(tierRecovery){
      const quiet=!(speechHistory.loss>0)&&cur.aRemoteLoss===0&&!cur.aRemoteEcho&&cur.aRemoteAgeMs<=1500&&
        (!tierRecovery.video||cur.vRemoteLoss===0&&cur.vRemoteAgeMs<=1500)&&
        !health.pairChanged&&!restarting&&prev&&now>=prev.at&&now-prev.at<=3000;
      if(!quiet||tierRecovery.since===null){
        tierReadySince.fill(now);fastTierSince.fill(0);
        tierRecovery.since=quiet?now:null;
      }else if(now-tierRecovery.since>=10000)tierRecovery=null;
    }
    health.audio.ewmaRemoteSpeechLoss=speechHistory.loss;
    // Observe pressure once at the normalized stats owner, even when a
    // pending camera/voice mutation prevents applying a decision this tick.
    // No repeated/held/missing report may create or clear a consecutive
    // adverse sample. The original six-second loss hold remains separate.
    // A verified path switch to a different candidate pair retires the old
    // transport's 6-second hold timers so dead-route pressure cannot veto a
    // healthy new route; any fresh loss on the new route below still sets
    // new timers and triggers protection normally.
    if(cur.verifiedRepair&&cur.verifiedRepair!==lastHandledRepair&&
       cur.verifiedRepair.pairId===selectedPairId&&
       cur.verifiedRepair.previousPairId&&cur.verifiedRepair.previousPairId!==selectedPairId){
      lastHandledRepair=cur.verifiedRepair;
      const repairAt=cur.verifiedRepair.at;
      if(lastOutboundLossPressureAt<=repairAt)lastOutboundLossPressureAt=0;
      if(lastOutboundReductionAt<=repairAt)lastOutboundReductionAt=0;
      if(lastOutboundProbeAbortAt<=repairAt)lastOutboundProbeAbortAt=0;
      if(lastOutboundSevereAt<=repairAt)lastOutboundSevereAt=0;
      if(echoPressureAt<=repairAt){echoPressureAt=0;echoPressureLevel=0;}
      if(lastLossPressureAt<=repairAt){lastLossPressureAt=0;inboundCleanWindows=0;}
      if(!lastOutboundLossPressureAt){
        outboundModerateSamples=severeLossTicks=0;
        isolatedAudioLoss=firstAdverseReport=false;
      }
    }
    if(cur.aRemoteFresh)severeLossTicks=remoteLoss>=0.05?Math.min(2,severeLossTicks+1):0;
    if(cur.aRemoteFresh){
      // A genuinely independent measurement supersedes an echoed fraction,
      // including a clean RR. Keep the original measured loss timers below;
      // stale echo pressure must not survive a fresh zero-loss report.
      echoPressureAt=echoPressureLevel=0;
      if(remoteLoss>=0.01)firstAdverseReport=remoteLoss>=0.03&&!lastOutboundLossPressureAt;
      if(remoteLoss>=0.01)isolatedAudioLoss=remoteLoss>=0.03&&remoteLoss<0.20&&
        cleanReports>=3&&(!lastOutboundLossPressureAt||now-lastOutboundLossPressureAt>=6000);
      cleanReports=remoteLoss<0.01?cleanReports+1:0;
      if(remoteLoss>=0.01){
        lastOutboundLossPressureAt=now;
      }
      outboundModerateSamples=remoteLoss>=0.02?outboundModerateSamples+1:0;
      if(outboundModerateSamples>=2)lastOutboundReductionAt=now;
      if(remoteLoss>=0.03)lastOutboundProbeAbortAt=now;
      if(remoteLoss>=0.05)lastOutboundSevereAt=now;
    }else if(cur.aRemoteEcho&&remoteLoss>=0.01){
      // Sustained loss still blocks optional video and promotion, but does
      // not increment the independent-report counters or prove recovery.
      // A repeated exact old serial with a newer independently clean
      // subscriber observation and actual raw-zero write cannot invalidate
      // prior independent clean reports. Nor may it ADD a clean report or
      // clear the original hold. Unknown/adverse successors still reset it.
      if(!(cur.aRemoteRepeatedHeld&&heldReport.cleanSuccessor))cleanReports=0;
      // Preserve the original real loss hold. When the current subscriber
      // has independently reported clean and the actual write proves this
      // is just another publication of an already counted old held serial,
      // it must not start another six-second echo hold. Unknown or still
      // adverse downstream evidence keeps the ordinary fail-closed policy.
      if(!(cur.aRemoteRepeatedHeld&&heldReport.cleanSuccessor)){
        echoPressureAt=now;
        echoPressureLevel=remoteLoss>=0.05?4:remoteLoss>=0.03?3:1;
      }
      if(cur.aRemoteRepeatedHeld)firstAdverseReport=isolatedAudioLoss=false;
      // Do not renew independent loss timers on every echoed RR. Once
      // a genuinely new, lower-loss report arrives, the old echo must
      // not keep video black for another full six seconds.
    }else if(remoteLoss===null){outboundModerateSamples=0;cleanReports=0;}
    const recent=t=>t>0&&now-t<6000;
    // A quiet interval with three distinct clean receiver reports can
    // release the loss hold early. Missing or repeated reports cannot.
    const speechHoldReleased=cur.aRemoteFresh&&cur.aRemoteLoss<0.01&&cleanReports>=3&&
      lastOutboundLossPressureAt>0&&now-lastOutboundLossPressureAt>=3000;
    if(speechHoldReleased){
      lastOutboundLossPressureAt=lastOutboundReductionAt=lastOutboundProbeAbortAt=lastOutboundSevereAt=0;
      echoPressureAt=echoPressureLevel=0;
    }
    const independentLevel=recent(lastOutboundSevereAt)?4:
      recent(lastOutboundProbeAbortAt)?3:
      recent(lastOutboundReductionAt)?2:recent(lastOutboundLossPressureAt)?1:0;
    const outboundLevel=Math.max(independentLevel,recent(echoPressureAt)?echoPressureLevel:0);
    const outboundPressure=outboundLevel>0;
    health.audio.outboundLossPressure=outboundPressure;
    health.audio.outboundLossLevel=outboundLevel;
    health.audio.packetsLost=cur.aLost;
    health.audio.playoutCounterAvailable=cur.neteq.outputAvailable;
    const observedAudioPtime=recordAudioPlayout(cur);
    const bufferMs=health.audio.freshPlayout?health.neteq?.last?.jbMs??null:null;
    if(health.pairChanged||!prev||now<=prev.at||now-prev.at>3000){
      queuedAudioWindows=0;prevAudioBufferMs=null;drainingAudioBufferTicks=0;
    }
    // After a 1 s bottleneck clears, NetEq's time-stretch drains jitterBufferDelay
    // at ~50 ms/s (~15 s to drop from 1100 ms to <300 ms) even when the network
    // queue is already empty. Distinguish active bufferbloat from clean monotonic
    // NetEq drain: require >=3 consecutive ticks falling by >=25 ms/tick with
    // <1% concealment, zero loss pressure, no remote collapse, and RTT <300 ms.
    const cleanDrainStep=Number.isFinite(bufferMs)&&bufferMs>=300&&
      Number.isFinite(prevAudioBufferMs)&&bufferMs<=prevAudioBufferMs-25&&
      Number.isFinite(health.neteq?.last?.concealedPct)&&health.neteq.last.concealedPct<1&&
      !health.audio.lossPressure&&!outboundPressure&&
      !speechHistory?.remoteCollapse&&!speechHistory?.directionalCollapse&&
      Number.isFinite(cur.rtt)&&cur.rtt>0&&cur.rtt<0.300;
    drainingAudioBufferTicks=cleanDrainStep?Math.min(10,drainingAudioBufferTicks+1):0;
    prevAudioBufferMs=Number.isFinite(bufferMs)?bufferMs:null;
    const drainingJitterBuffer=drainingAudioBufferTicks>=3;
    health.audio.drainingJitterBuffer=drainingJitterBuffer;
    queuedAudioWindows=bufferMs>=300&&!drainingJitterBuffer?queuedAudioWindows+1:0;
    health.audio.queuePressure=queuedAudioWindows>=2;
    // A one-way incoming packet burst can otherwise retain a stale camera
    // restriction for six seconds after the authenticated receive path has
    // recovered. Apply the SAME quiet duration/three-independent-observation
    // rule used for outgoing speech, but require actual received packets
    // without new loss, a distinct current receiver observation and genuine
    // NetEq playout with low distortion. Missing counters/DTX, counter
    // rollback, another loss, replaced receiver, hidden or checking path,
    // queue/poor playout terminate this proof. No outgoing speech hold or
    // bandwidth admission is affected; this only releases a completed local
    // receive-loss episode, never weakens current protection.
    const inboundQuiet=typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")===true&&
      lastLossPressureAt>0&&cur.inboundPacketInterval?.exact&&
      cur.inboundPacketInterval.elapsed>=700&&cur.inboundPacketInterval.elapsed<=1500&&
      cur.inboundPacketInterval.received>=10&&cur.inboundPacketInterval.lost===0&&!health.pairChanged&&!document.hidden&&!restarting&&
      cur.pair==="succeeded"&&cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&Number.isFinite(bufferMs)&&bufferMs<300&&
      health.neteq?.last?.concealedPct<5&&health.neteq?.last?.concealedTotalPct<5;
    inboundCleanWindows=inboundQuiet?Math.min(3,inboundCleanWindows+1):0;
    if(inboundCleanWindows>=3&&now-lastLossPressureAt>=3000){
      lastLossPressureAt=0;inboundCleanWindows=0;
    }
    const measuredReceiveHold=lastLossPressureAt>0&&now-lastLossPressureAt<6000;
    health.audio.lossPressure=!!uncertainReceiveLoss||measuredReceiveHold;
    health.audio.lossUncertain=!!uncertainReceiveLoss;
    health.audio.lossHoldAgeMs=measuredReceiveHold?now-lastLossPressureAt:null;
    health.audio.lossInterval=cur.inboundPacketInterval?{...cur.inboundPacketInterval}:null;
    // SDP is a request. Reserve actual packet overhead if the browser
    // keeps sending shorter packets. Never infer savings from silence.
    const requested=typeof ucrVoicePtimeOf==="function"?ucrVoicePtimeOf(pc.remoteDescription?.sdp):20;
    const elapsed=prev?now-prev.at:0;
    const packets=prev?cur.aOut-prev.aOut:0;
    const wireBytes=prev?cur.sealedAudioBytes-prev.sealedAudioBytes:0;
    // A verified ICE repair can change the pair without changing the Opus
    // encoder. Do not double its packet overhead for one tick and blank an
    // existing reduced picture. Validate the local cadence on both sides of
    // the switch. No old bandwidth, loss or playout evidence is carried over.
    const repair=pc.__ucrRecoveredPath;
    const sameCadence=health.pairChanged&&quality===1&&qualityVideoCap!==null&&!smallPicture&&!qualityProbing&&
      repair&&repair.pairId===pairId&&now>=repair.at&&now-repair.at<=2500&&
      requested>20&&health.voice.budgetPtime===requested&&health.voice.measuredWireBps>0&&
      cur.audioSender&&cur.audioSender===prev?.audioSender&&elapsed>=700&&elapsed<=1800&&
      packets>=8&&wireBytes>0&&Math.abs(packets-elapsed/requested)<=2&&
      Math.abs(cur.sealedAudio-prev.sealedAudio-packets)<=2;
    const pps=(!health.pairChanged||sameCadence)&&elapsed>=500&&elapsed<=3000&&packets>0?packets*1000/elapsed:null;
    health.voice.packetsPerSecond=pps===null?null:Math.round(pps);
    health.voice.budgetPtime=pps===null||pps>30?20:Math.min(requested,pps>20?40:60);
    const hdrDelta=prev&&cur.aHeaderBytes>0&&prev.aHeaderBytes>=0?cur.aHeaderBytes-prev.aHeaderBytes:0;
    if(packets>=5&&hdrDelta>=packets*12&&hdrDelta<=packets*96){
      health.voice.rtpHeaderBytes=Math.round(hdrDelta/packets);
      health.voice.transportHeaderBytes=mediaArbiter.computeTransportOverheadBytes(health.path,health.voice.rtpHeaderBytes);
    }
    const voiceTransportBytes=health.voice.transportHeaderBytes??mediaArbiter.computeTransportOverheadBytes(health.path,health.voice.rtpHeaderBytes);
    health.voice.measuredWireBps=pps!==null&&wireBytes>0&&Number.isFinite(voiceTransportBytes)?
      Math.ceil((wireBytes+packets*voiceTransportBytes)*8000/elapsed):null;
    // Sample per-frame E2EE overhead from the same stats window BEFORE
    // adaptNativeSender computes baseVoiceReserve, so a startup canonical-header
    // burst (~350 B) cannot stay stale into the first steady-state compact window.
    {
      const n=pc.__ucrReadNativeRtpProgress?.();
      if(n){
        const sealed=Number(n.sealedAudio)||0,sb=Number(n.sealedAudioBytes)||0,pb=Number(n.plainAudioBytes)||0;
        if(sealed-voice.sealed>=10&&sb>voice.sealedBytes){
          health.voice.overheadBytes=Math.round((sb-voice.sealedBytes-(pb-voice.plainBytes))/(sealed-voice.sealed));
          voice.sealed=sealed;voice.sealedBytes=sb;voice.plainBytes=pb;
        }
      }
    }
    health.voice.encoderBps=cur.aTarget;
    if(cur.vRemoteFresh&&cur.vRemoteLoss<0.01)lastCleanVideoAt=now;
    // Applying a sender cap precedes actual DTLS/MLS media readiness. If
    // the first frame arrives after the original 1500ms priming window,
    // do not infer progress from lifetime counts or extend that clock.
    // Instead accept only a fresh encoded AND sealed delta across two
    // actual samples of the exact bound sender during the existing startup
    // phase, with the same settled path and no ambiguous stats/clock gap.
    const latePrimeProgress=now-startupPrimeAt>1500&&now-startedAt<=8000&&prev&&
      prev.at>=startupPrimeAt&&now-prev.at>=700&&now-prev.at<=1500&&
      cur.primeVideoSender&&cur.primeVideoSender===prev.primeVideoSender&&
      cur.hasEncodedCounter&&prev.hasEncodedCounter&&cur.framesEncoded>prev.framesEncoded&&cur.sealedVideo>prev.sealedVideo&&
      cur.pair==="succeeded"&&prev.pair==="succeeded"&&cur.dtls==="connected"&&prev.dtls==="connected"&&
      (cur.ice==="connected"||cur.ice==="completed")&&!document.hidden;
    const primeProgress=!startupPrimeObserved&&quality===null&&startupPrimedTrack&&startupPrimeAt>0&&
      now>=startupPrimeAt&&(now-startupPrimeAt<=1500||latePrimeProgress)&&!health.pairChanged&&lastHandoverAt===null&&
      !pc.__ucrRecoveredPath&&cur.sealedVideo>startupPrimeSealed&&cur.hasEncodedCounter&&cur.framesEncoded>0&&
      pc.getSenders().some(s=>s===startupPrimedSender&&!s.__ucrScreen&&s.track===startupPrimedTrack)&&canSendCamera();
    // Both paths establish the same single primed-camera observation, not
    // a second admission mechanism. The normal receipt, speech and video
    // guards still decide whether the existing capped encoder can remain.
    if(primeProgress){startupPrimeObserved=true;lastSentVideoAt=now;health.quality.latePrimedMotion=!!latePrimeProgress;}
    if(prev&&!health.pairChanged&&cur.sealedVideo>prev.sealedVideo&&cur.framesEncoded>prev.framesEncoded)lastSentVideoAt=now;
    // Loss release is an event observed by the stats owner. A concurrent
    // setParameters/voice operation may make the camera owner skip that
    // sample. Keep the release for one subsequent independent, clean RR
    // from the exact sender and verified repair, without admitting on a
    // cache, extending a loss hold, or borrowing the old path's evidence.
    const releaseRepair=cur.verifiedRepair;
    const releaseScope=quality===0&&cur.audioSender&&cur.audioSender===prev?.audioSender&&
      releaseRepair?.pairId===selectedPairId&&now>=releaseRepair.at&&now-releaseRepair.at<=15000&&
      lastHandoverAt!==null&&releaseRepair.at>=lastHandoverAt-1500&&!health.pairChanged&&!restarting&&
      cur.dtls==="connected"&&cur.pair==="succeeded"&&(cur.ice==="connected"||cur.ice==="completed")&&
      cur.aRemoteLoss!==null&&cur.aRemoteLoss<0.01&&!cur.aRemoteEcho&&!outboundLevel&&
      cleanReports>=3&&health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&
      Number.isFinite(bufferMs)&&bufferMs<300&&health.neteq?.last?.concealedPct<5&&!document.hidden&&
      canSendCamera()&&!pc.getSenders().some(s=>s.__ucrScreen&&s.track?.readyState==="live");
    if(!releaseScope||deferredSpeechRelease&&
       (deferredSpeechRelease.sender!==cur.audioSender||deferredSpeechRelease.repair!==releaseRepair||
        deferredSpeechRelease.pairId!==selectedPairId||now-deferredSpeechRelease.at>2400||now<deferredSpeechRelease.at)){
      deferredSpeechRelease=null;
    }
    if(speechHoldReleased&&releaseScope)deferredSpeechRelease={sender:cur.audioSender,repair:releaseRepair,pairId:selectedPairId,at:now};
    const currentSpeechRelease=speechHoldReleased||!!deferredSpeechRelease&&!!releaseScope&&cur.aRemoteFresh;
    {// Per-window transform timing (reset each window by this owner only).
      const w=pc.__ucrTakeNativeRtpTiming?.();
      const measured=!!w;
      if(!measured||health.pairChanged||restarting||elapsed<=0||elapsed>3000){
        slowTransformWindows=clearTransformWindows=0;
        health.quality.transformPressure=false;
      }
      if(measured){
        const t=health.audioTransform||(health.audioTransform={windows:0,last:null,worst:null,slowWindows:0,remotePtime:null});
        if(observedAudioPtime!==null)t.remotePtime=observedAudioPtime;
        t.windows++;t.last=w;
        const slowGap=typeof ucrSlowRecvGapMs==="function"?ucrSlowRecvGapMs(t.remotePtime):120;
        if(w.openMaxMs>20||w.sealMaxMs>20||w.recvGapMaxMs>slowGap)t.slowWindows++;
        // Interarrival gaps can be network loss. Only repeated local
        // transform delays veto optional detail, never speech or recovery.
        if(!health.pairChanged&&!restarting&&elapsed>0&&elapsed<=3000){
          const slow=w.openMaxMs>20||w.sealMaxMs>20;
          slowTransformWindows=slow?Math.min(2,slowTransformWindows+1):0;
          clearTransformWindows=slow?0:Math.min(3,clearTransformWindows+1);
          if(slowTransformWindows===2)health.quality.transformPressure=true;
          if(clearTransformWindows===3)health.quality.transformPressure=false;
        }
        if(!t.worst||Math.max(w.openMaxMs,w.sealMaxMs,w.recvGapMaxMs/6)>Math.max(t.worst.openMaxMs,t.worst.sealMaxMs,t.worst.recvGapMaxMs/6))t.worst=w;
      }}
    // Count each stats window exactly once, including ticks when the
    // camera is busy. Never transfer a streak across receivers or gaps.
    const samePlayout=prev&&cur.audioReceiver===prev.audioReceiver&&now>prev.at&&now-prev.at<=3000;
    cur.playoutHealth=mediaArbiter.evaluateLocalAudioHealth({
      playout:health.audio.freshPlayout,queuePressure:health.audio.queuePressure,
      concealedPct:health.neteq?.last?.concealedPct,jbMs:health.neteq?.last?.jbMs,
      prevBadPlayoutTicks:samePlayout&&prev.playoutFresh?prev.playoutHealth.badTicks:0,
      drainingJitterBuffer
    });
    cur.playoutFresh=health.audio.freshPlayout;
    currentAudioObserver?.observe(stats,{pairId:selectedPairId,epoch:parameterEpoch,at:now,opened:cur.oA,
      valid:watchCurrentSpeech()&&!health.pairChanged&&!restarting&&e2eeAdapterReady});
    cur.fastPlayoutProof=currentAudioObserver?.current({pairId:selectedPairId,epoch:parameterEpoch,at:now,
      receiver:cur.audioReceiver,reportAt:cur.audioReceiveReportAt})??null;
    cur.avgEncodeTimeMs=health.quality.avgEncodeTimeMs=snapshot?.avgEncodeTimeMs??0;
    cur.transportReceived=pair?.bytesReceived;
    const reply=prev&&(cur.aIn>prev.aIn||cur.vIn>prev.vIn||cur.transportReceived>prev.transportReceived||
      cur.resp>prev.resp||cur.aRemoteFresh||cur.vRemoteFresh||receipt?.delta>0);
    const establishedCall=pc.__ucrEverConnected===true&&pc.connectionState!=="new";
    const alive=!establishedCall||!!pair&&cur.dtls==="connected"&&cur.pair!=="failed"&&
      !["disconnected","failed","closed"].includes(cur.ice);
    if(!lastResponseAt||alive&&reply||!establishedCall)lastResponseAt=now;
    const mediaBwe=mediaArbiter.effectivePathBwe(cur.bwe,receipt);
    const condition=mediaArbiter.evaluateExtremeCondition({
      callActive:owned(),routeAlive:alive,silenceDurationMs:now-lastResponseAt,bwe:mediaBwe,
      localAudioHealthy:cur.playoutHealth.healthy&&!health.audio.queuePressure&&cur.aRemoteAgeMs<=1500,
      smoothedSpeechLoss:speechHistory?.loss??cur.aRemoteLoss
    });
    const resumeFits=canSendCamera()&&!document.hidden&&!health.audio.queuePressure&&
      (cur.aRemoteLoss===null||cur.aRemoteLoss<0.08)&&(!Number.isFinite(mediaBwe)||
      mediaBwe>=(health.voice.measuredWireBps||0)+startupCameraBps);
    if(updateTunnel(condition,resumeFits)){
      prev=cur;
      return;
    }
    cur.rural=condition?.mode===mediaArbiter.Mode.RURAL_SLIDE_05FPS?condition:null;
    if(resumeCamera&&!document.hidden&&!restarting){
      await applyCameraIntent();
      if(!owned())return;
      prev=cur;
      return;
    }
    health.audio.concealmentStreak=cur.playoutHealth.badTicks;
    void adaptNativeSender(cur,now,outboundLevel,receipt,currentSpeechRelease,heldReport);
    onVisibility();
    // A user toggle may have arrived mid-restart. Even when the estimate
    // disappears or a promotion is waiting, apply the current camera intent.
    if(cameraDirty)void applyCameraIntent();
    adaptVoicePacketization(cur,now,receipt);
    if(prev)updatePlayout(cur);
    const authenticated=Number(pc.__ucrReadNativeRtpProgress?.()?.lastAuthenticatedOpenAt)||0;
    const rendered=Number(window.__ucrVideoCounters?.lastRenderedAt)||0;
    if(authenticated>=startedAt&&authenticated>lastAuthenticatedAt)lastAuthenticatedAt=authenticated;
    if(rendered>=startedAt&&rendered>lastVideoAt){lastVideoAt=rendered;resetVideoEvidence();}
    if(document.hidden||elapsed>3000||elapsed<0){visibleAt=now;resetVideoEvidence();}
    if(prev&&cur.oA>prev.oA)lastAudioOpenAt=now;
    // Late packets around a route switch and a sender sequence reset can
    // both cross the replay window. Never infer the cause or relax the cursor.
    const staleTotal=Number(window.__ucrMediaStageMetrics?.replayStale)||0;
    const staleDelta=replayStaleSeen===null?0:Math.max(0,staleTotal-replayStaleSeen);replayStaleSeen=staleTotal;
    health.replayStale=(health.replayStale||0)+staleDelta;
    health.staleThisWindow=staleDelta;
    if(staleDelta>=25&&now-replayNotedAt>=30000){
      replayNotedAt=now;
      ucrRecordDiagnostic("Inbound stale frames rejected by anti-replay: "+staleDelta+
        (health.pairChanged?" during route change":" in sample"),"media");
    }
    const videoOpened=prev&&cur.oV>prev.oV?cur.oV-prev.oV:0;
    if(videoOpened>0)lastVideoOpenAt=now;
    // A repair temporarily invalidates the ACK. Retain the expected selection
    // only within this owned health loop, not as a transport acknowledgement.
    if(typeof receiveSubscriptionFingerprint==="string"&&videoRepairSelection!==receiveSubscriptionFingerprint){
      videoRepairSelection=receiveSubscriptionFingerprint;
      resetVideoEvidence();
    }
    const selection=typeof videoRepairSelection==="string"?JSON.parse(videoRepairSelection):[];
    const ackedVideo=selection.some(source=>Number(source.media_kind)===2);
    const ackedAudio=selection.some(source=>Number(source.media_kind)===1);
    // Authenticated video proves an active SFU subscription even when this
    // loop has no acknowledged fingerprint (dump 2026-12-09: Android showed
    // "not-subscribed" while 172 frames were opened). Resynchronize the ACK
    // through the canonical roster owner instead of reporting a false state.
    const openedVideoRecently=lastVideoOpenAt>0&&now-lastVideoOpenAt<3000;
    if(!ackedVideo&&openedVideoRecently&&owned()&&now-lastSelectionResyncAt>=6000&&typeof syncReceiveSubscriptions==="function"){
      lastSelectionResyncAt=now;
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("subscriptionResyncs","video-opened-without-ack");
      ucrRecordDiagnostic("Authenticated video without acknowledged subscription - resynchronizing","webrtc");
      syncReceiveSubscriptions(null,true).catch(()=>{});
    }
    const subscribedVideo=ackedVideo||openedVideoRecently;
    const element=typeof ui!=="undefined"?ui.remoteVideo:null;
    const decoded=!!(prev&&cur.framesDecoded>prev.framesDecoded);
    // Without a presentation callback use decode progress as a fallback.
    if(element&&typeof element.requestVideoFrameCallback!=="function"&&decoded&&!element.paused)lastVideoAt=now;
    const absent=typeof ucrRemoteAbsentSince!=="undefined"&&ucrRemoteAbsentSince>0;
    // A genuine new authenticated camera frame with a previously working
    // decoder that now makes no progress is stronger evidence than packets,
    // a generic reconnect or a user-disabled camera. Ask the same SFU PLI
    // owner early, once per rendered episode, only while speech is healthy.
    const openedCamera=videoOpened;
    const earlyDecoderStall=prev&&prev.framesDecoded>0&&cur.framesDecoded===prev.framesDecoded&&openedCamera>0&&
      lastVideoAt>0&&lastVideoAt>=visibleAt&&now-lastVideoAt>=850&&lastVideoAt>lastFastDecoderHintAt&&
      elapsed>=500&&elapsed<=1500&&ackedVideo&&!absent&&!document.hidden&&owned()&&!restarting&&navigator.onLine&&
      !health.pairChanged&&cur.pair==="succeeded"&&(cur.ice==="connected"||cur.ice==="completed")&&
      health.audio.freshPlayout&&!health.audio.queuePressure&&!health.audio.lossPressure&&outboundLevel===0&&
      health.neteq?.last?.concealedPct<5;
    if(earlyDecoderStall&&window.ucrRequestRemoteVideoKeyframe?.("authenticated-decoder-stall")===true){
      lastFastDecoderHintAt=lastVideoRepairCheckAt=now;health.recovery.keyframeHints++;health.recovery.fastDecoderHints++;
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("keyframeHints","authenticated-decoder-stall");
    }
    // Repair an audio-only outage even when video masks it in aggregate
    // byte counts. Reuse the authorized roster and shared subscription lock.
    // A silent microphone with authenticated Opus packets is healthy.
    // No earlier audio is available after some starts and handoffs. Even
    // receiving packets does not imply they authenticated. Ask once per
    // episode while video is opening, without touching replay state or ICE.
    const audioBaseline=Math.max(startedAt,lastAudioOpenAt);
    const incomingAudio=prev&&cur.aIn>prev.aIn;
    const missingBehindVideo=ackedVideo&&videoOpened>0&&now-audioBaseline>=(incomingAudio?2000:4000)&&
      lastAudioRepairAt<audioBaseline;
    const stoppedAudio=lastAudioOpenAt&&now-lastAudioOpenAt>=2000&&prev&&cur.aIn===prev.aIn;
    // A deferred request belongs to this still-missing audio episode.
    // Check authenticated advances again at the actual subscription write,
    // not merely when the health sample noticed the stall.
    if(audioRepairEpisode?.baseline!==audioBaseline)audioRepairEpisode=null;
    const retry=audioRepairEpisode?.failed===true&&audioRepairEpisode.attempts<2&&now>=audioRepairEpisode.nextAt;
    if(ackedAudio&&!absent&&(stoppedAudio||missingBehindVideo||retry)&&
       owned()&&!restarting&&navigator.onLine&&!audioRepairIntent&&
       (retry||now-lastAudioRepairAt>=12000&&now-lastRosterRetryAt>=6000)&&
       !videoRepairPending&&typeof syncReceiveSubscriptions==="function"){
      const episode=audioRepairEpisode??{baseline:audioBaseline,attempts:0,failed:false,nextAt:0};
      if(episode.attempts<2&&(!episode.attempts||retry)){
        audioRepairEpisode=episode;episode.attempts++;episode.failed=false;
        const queuedOpened=Number(pc.__ucrReadNativeRtpProgress?.()?.openedAudio)||0;
        const rosterGeneration=typeof receiveRosterGeneration==="number"?receiveRosterGeneration:null;
        const intent=audioRepairIntent={
          needed:()=>owned()&&!restarting&&navigator.onLine&&
            !(typeof ucrRemoteAbsentSince!=="undefined"&&ucrRemoteAbsentSince>0)&&
            (rosterGeneration===null||receiveRosterGeneration===rosterGeneration)&&
            Number(pc.__ucrReadNativeRtpProgress?.()?.openedAudio||0)===queuedOpened&&lastAudioOpenAt<=audioBaseline,
          attempt:()=>{
            if(audioRepairIntent!==intent)return;
            lastAudioRepairAt=lastRosterRetryAt=Date.now();
            health.recovery.audioRepairAttemptAt=lastAudioRepairAt;
            if(typeof ucrCountRecovery==="function")ucrCountRecovery("audioResyncs","missing-audio");
          },
          finish:result=>{
            if(audioRepairIntent!==intent)return;
            audioRepairIntent=null;
            if(result==="acknowledged")health.recovery.audioRepairAckAt=Date.now();
            else if(result==="failed"&&intent.needed()){episode.failed=true;episode.nextAt=Date.now()+2000;}
            else if(result==="cancelled"&&audioRepairEpisode===episode)audioRepairEpisode=null;
            health.recovery.audioRepairOutcome=result;
          }
        };
        health.recovery.audioRepairQueuedAt=now;
        syncReceiveSubscriptions(null,false,false,intent).catch(error=>intent.finish(
          typeof receiveRepairFailure==="function"?receiveRepairFailure(error):"rejected"));
      }
    }
    // A previously playing native output can pause after a mobile handoff.
    // Never override a user mute, request new hardware, or retry autoplay
    // indefinitely on an element that has never been allowed to play.
    const sink=typeof ucrNativeRtpAudio!=="undefined"?ucrNativeRtpAudio:null;
    if(owned()&&!absent&&health.audio.freshPlayout&&sink?.srcObject&&sink.paused&&
       sink.currentTime>0&&!sink.ended&&!sink.muted&&sink.volume>0&&!document.hidden&&
       now-lastSinkResumeAt>=10000&&typeof ucrPlayRemoteAudio==="function"){
      lastSinkResumeAt=now;ucrPlayRemoteAudio(false);
    }
    const videoStalled=subscribedVideo&&!absent&&!document.hidden&&now-Math.max(startedAt,lastVideoAt,visibleAt)>=3000;
    if(!videoStalled)resetVideoEvidence();
    else{
      if(!staleVideoSince)staleVideoSince=now;
      // A single late delta or padding packet must age out. Keep only the
      // current stall on this path and only fresh intervals of observation.
      videoWindows.push({at:now,opened:videoOpened,decoded,bytes:Math.max(0,bestDelta),
        packets:prev?Math.max(0,cur.vIn-prev.vIn):0});
      while(videoWindows.length>4||now-videoWindows[0].at>=4000)videoWindows.shift();
    }
    const videoPacketsSince=videoWindows.reduce((n,w)=>n+w.packets,0);
    const videoPayloadSince=videoWindows.reduce((n,w)=>n+w.bytes,0);
    const openWindows=videoWindows.filter(w=>w.opened>0).length;
    const decoderActive=videoWindows.some(w=>w.decoded);
    const sustainedOpen=openWindows>=3&&openedVideoRecently&&now-lastVideoOpenAt<=1500;
    health.recovery.openWindows=openWindows;
    health.recovery.decoderActive=decoderActive;
    health.recovery.videoStallMs=staleVideoSince?now-staleVideoSince:0;
    health.recovery.authenticatedStallMs=lastAuthenticatedAt?Math.max(0,now-lastAuthenticatedAt):0;
    const audioAlive=lastAudioOpenAt>0&&now-lastAudioOpenAt<2000;
    const remoteCameraOff=videoStalled&&!videoPayloadSince&&!openWindows&&audioAlive&&now-staleVideoSince>=2000;
    const senderStarved=videoStalled&&videoPayloadSince>0&&!openWindows;
    const renderStalled=videoStalled&&decoderActive;
    health.recovery.videoState=absent?"absent":!subscribedVideo?"not-subscribed":document.hidden?"hidden":!videoStalled?"flowing":
      renderStalled?"render-stalled":sustainedOpen?"decode-stalled":senderStarved?"sender-starved":
      remoteCameraOff?"remote-video-paused":"source-unconfirmed";
    health.recovery.subscriptionAcked=ackedVideo;
    const english=typeof locale!=="undefined"&&locale==="en";
    // r12: "paused" is inferred (no video payload while authenticated audio
    // plays): the other side minimized the browser (mobile browsers stop the
    // camera), turned the camera off, or its sender is protecting voice on a
    // weak link. Say so instead of implying a fault on this side.
    const note=remoteCameraOff?(english?"Remote video paused (app minimized, camera off or weak network)":"Видео собеседника приостановлено (свёрнуто приложение, выключена камера или слабая сеть)"):
      videoStalled?(english?"Restoring video…":"Восстанавливаем видео…"):null;
    if(note!==videoNote&&owned()){
      videoNote=note;
      const el=document.getElementById?.("ucr-remote-video-note");
      if(el){el.textContent=note||"";el.hidden=!note;}
      ucrRecordDiagnostic("Remote video state "+health.recovery.videoState,"media");
    }
    // Visibility can return before the route does. The first current
    // authenticated frame can arrive later while the same muted sink is
    // still paused. Resume that sink without a second roster or ICE action.
    if(owned()&&!absent&&!health.pairChanged&&videoOpened>0&&element?.paused&&
       now-lastRenderRepairAt>=6000&&typeof ucrResumeVisibleNativeVideo==="function"&&
       ucrResumeVisibleNativeVideo(false)){
      lastRenderRepairAt=now;
      health.recovery.renderRepairs=(health.recovery.renderRepairs||0)+1;
    }
    // Repair just the muted video sink while native audio and DTLS continue.
    if(owned()&&renderStalled&&element?.srcObject&&now-lastRenderRepairAt>=6000){
      lastRenderRepairAt=now;
      if(!element.paused)element.srcObject=element.srcObject;
      element.play?.().catch(()=>{});
      health.recovery.renderRepairs=(health.recovery.renderRepairs||0)+1;
    }
    if(senderStarved&&!starvedNoted&&now-staleVideoSince>=3000){
      starvedNoted=true;
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("senderStarvedEpisodes","video-packets-not-opened");
      ucrRecordDiagnostic("Remote video starved at sender/path (packets without authenticated frames: "+videoPacketsSince+" packets, "+
        videoPayloadSince+" payload bytes) - keyframe only and no local rebuild","webrtc");
    }
    const repairVideo=owned()&&videoStalled&&!remoteCameraOff&&(videoPayloadSince>0||videoRepairAttempts<2);
    // The channel owns the send cooldown. A denied hint must not consume
    // another roster interval. Decode progress calls for local sink repair.
    if(repairVideo&&!decoded&&lastFastDecoderHintAt!==now&&window.ucrRequestRemoteVideoKeyframe?.()===true){
      health.recovery.keyframeHints++;
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("keyframeHints","video-stalled");
    }
    if(repairVideo&&now-lastVideoRepairCheckAt>=3000){
      lastVideoRepairCheckAt=now;
      if(!videoRepairPending&&now-staleVideoSince>=2000&&now-lastRosterRetryAt>=6000){
        lastRosterRetryAt=now;videoRepairPending=true;videoRepairAttempts++;
        syncReceiveSubscriptions(null,true).catch(()=>{}).finally(()=>{videoRepairPending=false;});
      }
    }
    // Escalate only for sustained, current authenticated delivery without
    // decode progress, after keyframe and subscription repair. Apply the
    // cooldown to the joined session even if this peer gets replaced.
    if(owned()&&videoStalled&&sustainedOpen&&!decoderActive&&!videoRepairPending&&videoRepairAttempts>0&&
       now-staleVideoSince>=6000&&navigator.onLine&&!restarting&&now-lastVideoRecoveryAt>=15000&&
       (!recovery.lastVideoRebuildAt||now-recovery.lastVideoRebuildAt>=45000)){
      recovery.lastVideoRebuildAt=lastVideoRecoveryAt=lastRecoveryAt=now;health.recovery.requests++;
      if(typeof ucrCountRecovery==="function")ucrCountRecovery("peerRebuildRequests","authenticated-video-without-render");
      webrtcNeedsPeerRebuild=true;
      ucrRecordDiagnostic("Authenticated RTP video frames arrive without rendering - rebuilding owned peer","webrtc");
      scheduleWebRtcRetry(true);
    }
    if(cur.ice==="connected"||cur.ice==="completed"){notConnectedSince=0;connectWatchMs=12000;}
    else{
      if(!notConnectedSince)notConnectedSince=now;
      // During initial relay-only setup a completed gather with no
      // candidate cannot perform checks. Confirm across consecutive polls
      // before requesting the existing ICE owner once. Keep normal backoff.
      const emptyGather=connectWatchMs===12000&&!lastRecoveryAt&&!pc.__ucrEverConnected&&
        cur.ice==="new"&&!pairId&&pc.signalingState==="stable"&&pc.iceGatheringState==="complete"&&
        sampledGather?.iceTransportPolicy==="relay"&&sampledGather.turnHasUrls&&
        sampledGather.firstRelayMs===null&&!hasRelayCandidate&&!health.turn.relayObserved;
      if(emptyGather)cur.emptyGather=sampledGather;
      const confirmedEmpty=emptyGather&&prev?.emptyGather===sampledGather&&elapsed>0&&elapsed<=1500;
      const waitMs=confirmedEmpty?4000:connectWatchMs;
      if(owned()&&navigator.onLine&&!restarting&&now-notConnectedSince>=waitMs&&now-lastRecoveryAt>=waitMs){
        const waitedS=Math.round((now-notConnectedSince)/1000);
        lastRecoveryAt=now;notConnectedSince=now;connectWatchMs=Math.min(30000,connectWatchMs*2);
        health.recovery.requests++;
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("transportRecoveryRequests","ice-not-connected");
        ucrRecordDiagnostic("ICE "+cur.ice+" for "+waitedS+" s"+(health.turn.checked&&!health.turn.relayObserved?" (no relay candidate)":"")+
          "; restarting ICE with fresh TURN credentials","webrtc");
        scheduleWebRtcRetry(true);
      }
    }
    if(cur.pair)health.pairStates[cur.pair]=(health.pairStates[cur.pair]||0)+1;
    if(cur.bwe===0)health.bweZero++;
    // Judge stalls only once media has flowed in that direction (the first
    // seconds before ICE/DTLS complete are setup, not a stall).
    if(prev&&cur.outBytes>=prev.outBytes&&cur.inBytes>=prev.inBytes){
      const out=prev.outBytes>0?cur.outBytes-prev.outBytes:1,enc=cur.framesEncoded-prev.framesEncoded,inb=prev.inBytes>0?cur.inBytes-prev.inBytes:1;
      const why="pair="+cur.pair+" ice="+cur.ice+" dtls="+cur.dtls+" bwe="+(cur.bwe==null?"na":Math.round(cur.bwe/1000)+"k")+
        " sealInFlight="+(window.__ucrNativeRtpE2ee?.sealInFlight??"na");
      if(out<=0&&!sendStalled){sendStalled=true;health.sendStalls++;ucrRecordDiagnostic("RTP send stalled: bytes+0 framesEncoded+"+enc+" "+why,"webrtc");}
      else if(out>0&&sendStalled){sendStalled=false;ucrRecordDiagnostic("RTP send resumed","webrtc");}
      if(inb<=0&&!recvStalled){recvStalled=true;health.recvStalls++;ucrRecordDiagnostic("RTP receive stalled "+why,"webrtc");}
      else if(inb>0&&recvStalled){recvStalled=false;ucrRecordDiagnostic("RTP receive resumed","webrtc");}
      const authenticatedProgress=cur.oA>prev.oA||cur.oV>prev.oV;
      if(authenticatedProgress){receiveStallSince=0;ownAliveStallMs=20000;ownAliveNoted=false;}
      else if(prev.inBytes>0&&!receiveStallSince)receiveStallSince=now;
      // Do not infer a broken network from a muted remote source alone.
      // Combine missing packets with ICE/path degradation and coalesce through
      // the existing transport owner; never start another Call.
      // Path evidence of the last 10 ticks (degraded-path owner below).
      const w=health.audio.sampledNetEq?health.neteq?.last:null;
      // Relayed loss and pair checks are path evidence only when NOT explained
      // by our own rate: the voice wire rate fits the estimate (loss) and no
      // tier/packet change happened in the last 10 s (harness, 90k uplink:
      // the startup burst echoed as 18 % RR loss / in-progress checks and
      // rebuilt a path that was merely saturated by us).
      const voiceFits=Number.isFinite(health.voice?.wireKbps)&&Number.isFinite(cur.bwe)&&health.voice.wireKbps*1000<=0.8*cur.bwe;
      const settled=now-Math.max(lastRateChangeAt,startedAt)>=10000;
      if(elapsed<=0||elapsed>3000)pathTicks.length=0;
      const speechOnlyFits=quality===0&&cur.framesEncoded===prev.framesEncoded&&
        voiceFits&&health.voice.measuredWireBps!==null&&
        health.voice.measuredWireBps<=cur.bwe*0.8&&cur.dtls==="connected"&&!restarting;
      pathTicks.push({inProgress:cur.pair==="in-progress",settled,voiceFits,loss:voiceFits&&settled&&cur.aRemoteFresh?cur.aRemoteLoss:null,rttMs:cur.rtt==null?null:cur.rtt*1000,
        speechOnlyFits,longPackets:health.voice.budgetPtime===60,
        shortProtected:health.voice.budgetPtime===20&&health.voice.targetReason==="loss-protects-short-packets",
        speechLoss:speechOnlyFits&&cur.aRemoteFresh?cur.aRemoteLoss:null,bufferMs,
        receiveDamage:health.audio.freshPlayout&&w?.concealedPct>=10,
        audioIn:cur.aIn>prev.aIn,concealedPct:w&&w!==pathTicks.lastNetEq?w.concealedPct:null});
      pathTicks.lastNetEq=w;
      if(pathTicks.length>10)pathTicks.shift();
      const authenticatedMissing=now-Math.max(startedAt,lastAuthenticatedAt)>=6000;
      if(Number.isFinite(cur.resp)){
        if(prevConsentResponses!==null&&cur.resp>prevConsentResponses)lastConsentAt=now;
        if(cur.resp<prevConsentResponses)lastConsentAt=0;
        prevConsentResponses=cur.resp;
      }else{lastConsentAt=0;prevConsentResponses=null;}
      const ownLegAlive=typeof ucrOwnLegAlive==="function"&&ucrOwnLegAlive({ice:cur.ice,dtls:cur.dtls,pair:cur.pair,consentAgeMs:lastConsentAt?now-lastConsentAt:Infinity,outDelta:out});
      // Only a newly selected and independently working leg can make a
      // *late* browser interface notification redundant. Never postpone an
      // outage, a changed interface, or a request by another recovery owner.
      const verifiedFlow=ownLegAlive&&inb>0&&health.audio.freshPlayout&&cur.aOut>prev.aOut&&
        cur.sealedAudioBytes>prev.sealedAudioBytes&&!restarting;
      pathTicks.at(-1).verifiedFlow=verifiedFlow;
      const routeCheck=pc.__ucrPendingRouteCheck;
      if(routeCheck&&!restarting){
        if(now>routeCheck.readyAt&&verifiedFlow&&routeCheck.networkType===networkType){
          pc.__ucrPendingRouteCheck=null;
          ucrRecordDiagnostic("Network route check verified by fresh playout and consent","webrtc");
        }else if(now-routeCheck.readyAt>=4000){
          pc.__ucrPendingRouteCheck=null;
          // The hint is not outage evidence. The normal stats owner decides.
          ucrRecordDiagnostic("Network route hint expired without verification","webrtc");
        }
      }
      // Keep the full history for degraded-path decisions. For a full stall,
      // only slow ICE checks since the last verified flow on this route count.
      const recentPath=pathTicks.slice(-5);
      const verifiedAt=recentPath.findLastIndex(t=>t.verifiedFlow);
      // A fresh consent plus advancing outbound traffic on the current leg
      // disproves a historical check as independent *own-path* failure.
      // It does not prove remote audio, so the bounded receive-stall owner
      // still probes after its original backoff. Current hard failure wins.
      const unhealthy=cur.ice==="disconnected"||cur.ice==="failed"||
        cur.pair==="failed"||(!ownLegAlive&&recentPath.slice(verifiedAt+1).some(t=>t.inProgress))||(cur.rtt!==null&&cur.rtt>=3);
      pc.__ucrVerifiedHandover=verifiedFlow&&lastHandoverAt!==null&&now>lastHandoverAt&&
        now-lastHandoverAt<=3000?{at:now,networkType}:null;
      // A healthy own leg does not prove the SFU still routes to us (stale
      // route after a restart), so recovery is DEFERRED with backoff, never
      // disabled: 20 s, 40 s, 80 s, 160 s while the remote stays silent.
      const stallWindowMs=unhealthy?2000:(ownLegAlive?ownAliveStallMs:5000);
      if(!unhealthy&&ownLegAlive&&authenticatedMissing&&receiveStallSince&&now-receiveStallSince>=5000&&
         now-receiveStallSince<stallWindowMs&&!ownAliveNoted){
        ownAliveNoted=true;
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("recoverySkippedOwnPathAlive","receive-stall");
        ucrRecordDiagnostic("Receive stall with live own path - waiting for remote sender; transport kept","webrtc");
      }
      const pathStalled=receiveStallSince&&now-receiveStallSince>=stallWindowMs&&
        (unhealthy||authenticatedMissing);
      // A VPN can black-hole just the uplink. Incoming Opus still plays
      // and the browser keeps counting packets handed to its local socket.
      // Require a previously responsive pair, three continuous windows of
      // unanswered checks and independent evidence of a failing send path.
      const tick=pathTicks.at(-1);
      const uplinkBase=!health.pairChanged&&!restarting&&
        cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
        lastConsentAt>0&&cur.resp===prev.resp&&elapsed>=500&&elapsed<=2000&&
        health.audio.freshPlayout&&cur.aOut>prev.aOut&&cur.sealedAudioBytes>prev.sealedAudioBytes;
      tick.uplinkSuspect=cur.pair==="in-progress"&&uplinkBase;
      // Chrome 161+ keeps candidate-pair state "succeeded" while RFC 7675
      // consent checks go unanswered. Track unanswered checks separately and
      // require no flowing SFU audio receipt so a saturated-but-flowing queue
      // cannot trigger a false ICE restart.
      tick.uplinkSucceededQuiet=cur.pair==="succeeded"&&uplinkBase&&!(receipt?.flowing>0);
      tick.bwe=cur.bwe;
      tick.unanswered=Number.isFinite(cur.checks)&&Number.isFinite(prev.checks)?Math.max(0,cur.checks-prev.checks):0;
      const checks=pathTicks.slice(-3);
      const unansweredChecks=checks.reduce((n,t)=>n+t.unanswered,0);
      const consentStalled=checks.length===3&&now-lastConsentAt>=2500&&(
        (checks.every(t=>t.uplinkSuspect)&&
          (unansweredChecks>=2||
            (checks[0].bwe>0&&Number.isFinite(cur.bwe)&&cur.bwe<=checks[0].bwe*0.8)))||
        (checks.every(t=>t.uplinkSuspect||t.uplinkSucceededQuiet)&&unansweredChecks>=2));
      const receiptStalled=receipt?.windows>=1&&receipt.quietMs>=1700&&
        cur.dtls==="connected"&&(cur.ice==="connected"||cur.ice==="completed")&&
        cur.aOut-prev.aOut>=8&&health.audio.freshPlayout&&cur.oA>prev.oA&&
        cur.sealedAudioBytes>prev.sealedAudioBytes&&elapsed>=500&&elapsed<=2000;
      // Re-arm for a second switch only after a verified restart AND two
      // independent intervals of renewed SFU ingress on that pair. The
      // shared ten-second guard still limits transport churn.
      const restored=pc.__ucrRecoveredPath;
      if(verifiedFlow)independentOutage=null;
      const receiptExpected=pc.__ucrReceipts?.serial!=null;
      if(lastRecoveryAt&&restored?.at>=lastRecoveryAt&&restored.pairId===selectedPairId&&
         verifiedFlow&&elapsed>=500&&elapsed<=2000&&
         (!receiptExpected||(receipt?.delta>0&&receipt.delta<0x80000000&&receipt.at!==recoveredRoute?.receiptAt))){
        const prior=recoveredRoute?.restored===restored&&now-recoveredRoute.lastAt<=2000?recoveredRoute.windows:0;
        recoveredRoute={restored,windows:Math.min(2,prior+1),lastAt:now,receiptAt:receipt?.at};
      }else recoveredRoute=null;
      if(recovery.lastUplinkAt&&restored?.at>=recovery.lastUplinkAt&&restored.pairId===selectedPairId&&
         receipt?.flowing>=2&&health.audio.freshPlayout&&cur.pair==="succeeded")
        recovery.lastUplinkAt=0;
      const uplinkStalled=(receiptStalled||consentStalled)&&
        (lastHandoverAt===null||now-lastHandoverAt>=5000)&&
        (!recovery.lastUplinkAt||now-recovery.lastUplinkAt>=30000);
      const routeBudget=typeof ucrPathRecoveryState==="function"?ucrPathRecoveryState():null;
      const early=routeBudget&&independentOutage?.fromAttempt===lastRecoveryAt&&pathStalled&&unhealthy&&
        (!routeBudget.earlyAt||now-routeBudget.earlyAt>=10000);
      const recoveryWanted=(uplinkStalled||pathStalled||(staleVideoSince&&now-staleVideoSince>=8000&&authenticatedMissing&&unhealthy))&&
         owned()&&navigator.onLine&&!restarting&&(now-lastRecoveryAt>=10000||early);
      // A peer that left the Call also produces a receive stall. Ask the
      // canonical roster owner first (one bounded probe), and never rebuild a
      // healthy transport for a participant that is not in the call.
      const remoteAbsent=typeof ucrRemoteAbsentSince!=="undefined"&&ucrRemoteAbsentSince>0;
      let presenceKnown=true;
      if(recoveryWanted&&!uplinkStalled&&!remoteAbsent&&!unhealthy&&typeof syncReceiveSubscriptions==="function"){
        if(now-lastPresenceProbeAt>=10000){
          lastPresenceProbeAt=now;
          const probe=presenceProbe={deadline:now+2000,result:"unknown"};
          syncReceiveSubscriptions(null,false,true).then(result=>{
            if(owned()&&presenceProbe===probe&&(result==="present"||result==="absent"))probe.result=result;
          }).catch(()=>{});
        }
        if(presenceProbe&&now<presenceProbe.deadline)presenceKnown=presenceProbe.result==="present";
      }
      if(recoveryWanted&&remoteAbsent&&!absentNoted){
        absentNoted=true;
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("recoverySkippedRemoteAbsent","receive-stall");
        ucrRecordDiagnostic("Receive stall while remote participant is absent - transport kept","webrtc");
      }
      if(!remoteAbsent)absentNoted=false;
      const fired=recoveryWanted&&!remoteAbsent&&presenceKnown&&scheduleWebRtcRetry(true)!==false;
      if(fired){
        if(early&&now-lastRecoveryAt<10000)routeBudget.earlyAt=now;
        independentOutage=null;recoveredRoute=null;
        if(ownLegAlive&&!unhealthy){ownAliveStallMs=Math.min(160000,ownAliveStallMs*2);ownAliveNoted=false;receiveStallSince=now;}
        lastRecoveryAt=now;health.recovery.requests++;
        if(uplinkStalled)recovery.lastUplinkAt=now;
        // A dead downlink can also yield a mixed first sender report.
        // Remote silence alone must not qualify for the allowance.
        if(uplinkStalled||(pathStalled&&unhealthy))pc.__ucrPathStallAt=now;
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("transportRecoveryRequests",uplinkStalled?"rtp-uplink-stalled":"rtp-path-stalled");
        ucrArchiveDiagnostics("rtp-recovery-request",true);
        ucrRecordDiagnostic((uplinkStalled?"RTP uplink stalled during live playout":"RTP path stalled")+"; requesting canonical transport recovery","webrtc");
      }
      // Degraded (not yet stalled) own path: the same canonical recovery
      // (ICE restart first, peer rebuild only if that fails), bounded per
      // joined session by ucrPathRecoveryState.
      // Keep the fast stall path above. For degradation, the first three
      // seconds of checks on the new interface do not belong to the ten
      // stable observation windows needed to justify another ICE restart.
      const settledRoute=lastHandoverAt===null||now-lastHandoverAt>=13000;
      const degraded=settledRoute&&typeof ucrPathDegradedReason==="function"?ucrPathDegradedReason(pathTicks):null;
      health.path.degraded=degraded;
      if(typeof ucrPathRecoveryState==="function"){
        const carry=ucrPathRecoveryState();
        if(degraded)carry.healthySince=0;
        else{if(!carry.healthySince)carry.healthySince=now;if(now-carry.healthySince>=60000)carry.backoffMs=45000;}
        if(!fired&&degraded&&!remoteAbsent&&owned()&&navigator.onLine&&!restarting&&cur.ice==="connected"&&
           now-lastRecoveryAt>=10000&&now-startedAt>=10000&&(!carry.lastAt||now-carry.lastAt>=carry.backoffMs)){
          if(carry.lastAt)carry.backoffMs=Math.min(600000,carry.backoffMs*4);
          carry.lastAt=now;carry.requests++;
          lastRecoveryAt=now;health.recovery.requests++;health.path.degradedRequests++;pathTicks.length=0;
          if(typeof ucrCountRecovery==="function")ucrCountRecovery("transportRecoveryRequests","rtp-path-degraded");
          ucrArchiveDiagnostics("rtp-degraded-request",true);
          ucrRecordDiagnostic("RTP path degraded ("+degraded+"); requesting canonical transport recovery","webrtc");
          scheduleWebRtcRetry(true);
        }
      }
      // Audio-specific evidence: video can keep flowing while the audio
      // sender is bound to an ended track or the microphone delivers silence.
      const a=health.audio,sender=pc.getTransceivers().find(t=>t.receiver.track?.kind==="audio")?.sender;
      const senderTrack=sender?.track||null;
      const aOut=cur.aOut-prev.aOut,aIn=cur.aIn-prev.aIn;
      if(prev.aOut>0&&aOut<=0&&!a.sendStalled){a.sendStalled=true;a.sendStalls++;
        ucrRecordDiagnostic("RTP audio send stalled senderTrack="+(senderTrack?senderTrack.readyState+(senderTrack===ucrLocalTrackFor("audio")||senderTrack===pc.__ucrMicBinding?.output?"/published":"/stale"):"none"),"webrtc");}
      else if(aOut>0&&a.sendStalled){a.sendStalled=false;ucrRecordDiagnostic("RTP audio send resumed","webrtc");}
      if(prev.aIn>0&&aIn<=0&&!a.recvStalled){a.recvStalled=true;a.recvStalls++;ucrRecordDiagnostic("RTP audio receive stalled "+why,"webrtc");}
      else if(aIn>0&&a.recvStalled){a.recvStalled=false;ucrRecordDiagnostic("RTP audio receive resumed","webrtc");}
      const flat=aOut>0&&senderTrack&&senderTrack.enabled&&cur.aSrcEnergy!==null&&prev.aSrcEnergy!==null&&cur.aSrcEnergy-prev.aSrcEnergy<=0;
      // Android noise suppression outputs exact zeros in speech pauses (r5:
      // five false "privacy mute" warnings while the phone microphone worked).
      // Only a track that has NEVER delivered energy is reported as silent
      // capture; after speech, a long silence is informational only.
      if(senderTrack&&cur.aSrcEnergy!==null&&prev.aSrcEnergy!==null&&cur.aSrcEnergy-prev.aSrcEnergy>0)senderTrack.__ucrEnergySeen=true;
      const spoke=senderTrack?.__ucrEnergySeen===true;
      a.silentSeconds=flat?a.silentSeconds+1:0;
      if(a.silentSeconds===5&&!spoke){a.silentCapture++;ucrRecordDiagnostic("Microphone delivers digital silence for 5 s (device/driver or OS privacy mute)","media");}
      else if(a.silentSeconds===5)a.silentPauses=(a.silentPauses||0)+1;
      if(a.silentSeconds===60&&spoke)ucrRecordDiagnostic("Microphone silent for 60 s after speech (pause, noise suppression or OS mute)","media");
      const dDur=cur.aInDuration-prev.aInDuration;
      a.inRms=dDur>0?Math.sqrt(Math.max(0,cur.aInEnergy-prev.aInEnergy)/dDur):0;
      a.inRmsAt=now;
    }
    {const a=health.audio;
      a.outPackets=cur.aOut;a.inPackets=cur.aIn;a.captureEnergy=cur.aSrcEnergy==null?null:Math.round(cur.aSrcEnergy*1000)/1000;
      a.captureLevel=cur.aSrcLevel;a.inEnergy=Math.round(cur.aInEnergy*1000)/1000;a.inLevel=cur.aInLevel;a.concealedSamples=cur.aConcealed;}
    // Keep only content-free counters for the dominant incoming video.
    // Unknown, replaced and reset counters are distinct from a measured zero.
    const v=cur.video,last=prev?.video;
    const rate=(key,scale)=>v&&last&&(v.id??v.ssrc)===(last.id??last.ssrc)&&elapsed>0&&elapsed<=3000&&
      Number.isFinite(v[key])&&Number.isFinite(last[key])&&v[key]>=last[key]
      ?Math.round((v[key]-last[key])*scale/elapsed):null;
    health.video={remoteLoss:cur.vRemoteLoss,lossCap:videoLossCap,pliWindows:repairBursts.length,decodedFps:rate("framesDecoded",1000),receivedKbps:rate("bytesReceived",8),
      width:v?.frameWidth??null,height:v?.frameHeight??null,dropped:v?.framesDropped??null,
      freezes:v?.freezeCount??null,freezeMs:Number.isFinite(v?.totalFreezesDuration)?Math.round(v.totalFreezesDuration*1000):null};
    const delta=key=>prev&&elapsed>0&&elapsed<=3000&&Number.isFinite(cur[key])&&
      Number.isFinite(prev[key])&&cur[key]>=prev[key]?cur[key]-prev[key]:null;
    const camera=pc.getSenders().find(sender=>sender.track?.kind==="video"&&!sender.__ucrScreen)?.track;
    // Use this sampler's clock and pair rather than re-reading mutable
    // restart globals in the browser test. No addresses or IDs leave it.
    const sampledRepair=pc.__ucrRecoveredPath;
    const age=t=>Number.isFinite(t)&&t>0&&now>=t?now-t:null;
    const cameraRecovery={
      // A pending return can exit before the arbiter replaces the last
      // applied verdict. Expose this sample separately from that verdict.
      tcpFloorReturn:cur.tcpFloorReturn===true,tcpWait:cur.tcpWait??null,
      wait:cur.cameraWait??null,readyMs:age(videoReadySince),pairChanged:health.pairChanged,
      feedback:cur.aRemoteRepeatedHeld||cur.aRemoteEcho?"echo":cur.aRemoteFresh?"independent":cur.aRemoteLoss===null?"missing":"cached",
      exactHistoricalEcho:cur.aRemoteHistoricalHeld===true,motionFloorDecision:cur.motionFloorDecision??null,
      cleanReportStreak:cleanReports,severeReportStreak:severeLossTicks,
      lossAgeMs:age(lastOutboundLossPressureAt),echoPressureAgeMs:age(echoPressureAt),independentLossLevel:independentLevel,
      repairAgeMs:age(sampledRepair?.at),
      repairOnSampledPair:sampledRepair&&pair&&age(sampledRepair.at)!==null?sampledRepair.pairId===pairId:null,
      priorAudioReportAgeMs:age(cur.aRemotePriorAt),
      fastIngress:receipt?.fast?{windows:receipt.fast.windows,sent:receipt.fast.sent,received:receipt.fast.received,ageMs:age(receipt.fast.at)}:null,
      motionIngress:receipt?.motionIngress?{windows:receipt.motionIngress.windows,sent:receipt.motionIngress.sent,received:receipt.motionIngress.received,ageMs:age(receipt.motionIngress.at)}:null,
      publisherMotion:receipt?.publisherMotion?{sent:receipt.publisherMotion.sent,received:receipt.publisherMotion.received,ageMs:age(receipt.publisherMotion.at)}:null,publisherMotionRetained:health.quality.publisherMotionRetained===true,
      measuredMotionRetained:health.quality.measuredMotionRetained===true,motionFloorBridge:health.quality.motionFloorBridge===true,
      directionalReceiveFloor:health.quality.directionalReceiveFloor===true,historicalHeldFloor:health.quality.historicalHeldFloor===true,
      latePrimedMotion:health.quality.latePrimedMotion===true,
      deliveryInterval:receipt?.sent>0?{sent:receipt.sent,received:receipt.delta,ageMs:age(receipt.at)}:null,
      motionSample:receipt?.motionSample?{sent:receipt.motionSample.sent,received:receipt.motionSample.received,ageMs:age(receipt.motionSample.at)}:null,
      sparseVideoRetained:health.quality.sparseVideoRetained===true,startupVideoHold:health.quality.startupVideoHold===true,videoSinglePacketLoss:cur.vSinglePacketLoss===true,
      cadenceProof:health.quality.cadenceProof??null,
      downlink:receipt?.directional?{fraction:receipt.directional.fraction,ageMs:age(receipt.directional.observedAt)}:null,
      historicalDownlink:receipt?.heldDirection?{fraction:receipt.heldDirection.fraction,ageMs:age(receipt.heldDirection.observedAt)}:null,
      downlinkRecovery:receipt?.downlinkRecovery?{
        expected:receipt.downlinkRecovery.expected,durationMs:receipt.downlinkRecovery.duration,
        ageMs:age(receipt.downlinkRecovery.observedAt)
      }:null,
      receiptVersion:pc.__ucrReceipts?.version??null,
      receiptLane:typeof e2eeAudioChannel!=="undefined"&&e2eeAudioChannel&&pc.__ucrReceipts?.channel===e2eeAudioChannel?"audio":pc.__ucrReceipts?.channel?"legacy":null,
      mergedAudioReport:receipt?.merge?{raw:receipt.merge.raw,merged:receipt.merge.merged,ageMs:age(receipt.merge.observedAt),held:!!receipt.merge.heldSerial}:null,
      mixedPublisherFloor:health.quality.mixedPublisherFloor===true,
      mixedPublisherReport:receipt?.mixed?{raw:receipt.mixed.raw,merged:receipt.mixed.merged,expected:receipt.mixed.expected,
        received:receipt.mixed.received,ageMs:age(receipt.mixed.observedAt)}:null,
      audioInterval:receipt?.audioInterval?{expected:receipt.audioInterval.expected,lost:receipt.audioInterval.lost,
        ageMs:age(receipt.audioInterval.observedAt)}:null,
      historicLossRetained:health.quality.historicHandoverReceipt===true,
      firstCleanReceipt:health.quality.firstCleanHandoverReceipt===true,
      echoProofCarried:health.quality.repairEchoCarried===true,
      startupBorderlineReceipt:health.quality.startupBorderlineReceipt===true,
      videoLossCap,voiceFirstReports,completedHoldFloor:health.quality.completedHoldFloor===true,floorCapRetained:health.quality.floorCapRetained===true,cappedRecoveryFloor:health.quality.cappedRecoveryFloor===true,visualHoldSpeechProof:health.quality.visualHoldSpeechProof===true,arbiter:health.quality.cameraArbiter??null,
    };
    health.last={cameraRecovery,outBytes:cur.outBytes,framesEncoded:cur.framesEncoded,inBytes:cur.inBytes,framesDecoded:cur.framesDecoded,
      audioReportFresh:cur.aRemoteFresh,videoReportFresh:cur.vRemoteFresh,
      sfuAudioDelta:receipt?.delta??null,sfuAudioStallMs:receipt?.quietMs||null,
      consentAgeMs:lastConsentAt?Math.max(0,now-lastConsentAt):null,
      cameraIntent:typeof ucrNativeCameraIntent==="function"?ucrNativeCameraIntent():null,
      cameraSourceMuted:typeof camera?.muted==="boolean"?camera.muted:null,
      videoEncodingActive:cur.encodingActive??null,sourceVideoDelta:delta("sourceFrames"),
      encodedVideoDelta:cur.hasEncodedCounter&&prev?.hasEncodedCounter?delta("framesEncoded"):null,
      sealedVideoDelta:delta("sealedVideo"),openedAudioDelta:delta("oA"),openedVideoDelta:delta("oV"),
      pair:cur.pair,rttMs:cur.rtt==null?null:Math.round(cur.rtt*1000),bweKbps:cur.bwe==null?null:Math.round(cur.bwe/1000),ice:cur.ice,dtls:cur.dtls};
    const episode=typeof recoverWebRtc==="function"?recoverWebRtc.budget:null;
    if(episode&&episode.generation===sessionLifecycleGeneration){
      const verified=!webrtcNeedsPeerRebuild&&!restarting&&mediaArbiter.hasFreshAuthenticatedMedia(pc,now);
      episode.healthyWindows=verified?Math.min(2,episode.healthyWindows+1):0;
      if(episode.healthyWindows===2)episode.controller.markHealthy();
    }
    prev=cur;
    if(typeof ucrRecordRtpSample==="function"){
      // Report read-back caps, not the tier ceiling or measured wire rate.
      const readCap=screen=>{
        const senders=pc.getSenders().filter(s=>s.track?.kind==="video"&&!!s.__ucrScreen===screen);
        if(!senders.length)return null;
        let sum=0;
        for(const sender of senders){
          let encodings;
          try{encodings=sender.getParameters().encodings;}catch(_){return null;}
          if(!encodings?.length)return null;
          for(const enc of encodings){
            if(enc.active===false)continue;
            if(!Number.isFinite(enc.maxBitrate)||enc.maxBitrate<0)return null;
            sum+=enc.maxBitrate;
          }
        }
        return sum;
      };
      health.quality.appliedCameraCapBps=readCap(false);
      health.quality.appliedScreenCapBps=readCap(true);
      ucrRecordRtpSample(now,health);
    }
  },1000);
}
function ucrNetworkType(value){
  return ["bluetooth","cellular","ethernet","wifi","wimax","vpn","none","other","unknown"].includes(value)?value:null;
}
// The bundled media transport owns the selected pair. A closed transport
// can linger in getStats() after an ICE restart.
function ucrSelectedIceTransport(stats){
  let transport=null;
  stats.forEach(r=>{
    if(r.type==="transport"&&(!transport||r.dtlsState==="connected"&&
       (transport.dtlsState!=="connected"||r.selectedCandidatePairId&&!transport.selectedCandidatePairId)))transport=r;
  });
  return transport;
}
// Diagnostic aliases are scoped to one Join. Keep the existing field shape
// for readers, without exporting a stable fingerprint of a device or label.
function ucrShortHash(value){
  if(typeof value!=="string"||!value)return null;
  const aliases=ucrShortHash.aliases??=new Map();
  if(!aliases.has(value)){
    if(aliases.size>=64)return null;
    aliases.set(value,(aliases.size+1).toString(16).padStart(8,"0"));
  }
  return aliases.get(value);
}
const ucrInputLevelState={last:0,max:0,samples:0,nonSilent:0,lastNonSilentAt:0,rebinds:0};
// Peak amplitude (0..1) of the ACTUAL published local microphone track, from
// the active-speaker analyser (one capture-level owner for both transports).
// null = no analyser yet (caller may fall back); 0 = muted/ended/no track.
function ucrLocalInputLevel(){
  const track=ucrLocalTrackFor("audio");
  if(!track||track.readyState!=="live"||!track.enabled)return 0;
  if(!audioLevelAnalyser||!audioLevelBuffer)return null;
  const bound=audioLevelSource&&audioLevelSource.mediaStream&&audioLevelSource.mediaStream.getAudioTracks()[0];
  if(bound&&bound!==track){
    // Self-heal: never meter a replaced (stopped) track.
    ucrInputLevelState.rebinds++;startActiveSpeakerMonitoring().catch(()=>{});return 0;
  }
  if(audioLevelContext&&audioLevelContext.state==="suspended")audioLevelContext.resume().catch(()=>{});
  audioLevelAnalyser.getByteTimeDomainData(audioLevelBuffer);
  let peak=0;
  for(const v of audioLevelBuffer){const amp=Math.abs(v-128)/128;if(amp>peak)peak=amp;}
  const st=ucrInputLevelState;
  st.last=peak;st.samples++;if(peak>st.max)st.max=peak;
  if(peak>0.02){st.nonSilent++;st.lastNonSilentAt=Date.now();}
  return peak;
}
// Level actually decoded from the remote RTP audio (0..1). Synchronization
// sources give it per packet when available; otherwise the 1 s receiver
// getStats energy delta (RMS) from the health sampler.
function ucrRemoteRtpAudioLevel(){
  if(!ucrNativeRtpMode||!peer)return null;
  let level=null;
  for(const receiver of peer.getReceivers()){
    if(receiver.track?.kind!=="audio"||typeof receiver.getSynchronizationSources!=="function")continue;
    for(const source of receiver.getSynchronizationSources())
      if(typeof source.audioLevel==="number")level=Math.max(level??0,source.audioLevel);
  }
  if(level!==null)return level;
  const a=window.__ucrNativeRtpHealth?.audio;
  return a&&Date.now()-a.inRmsAt<2500?Math.min(1,a.inRms*1.4142):0;
}
function ucrAudioDiagnostics(){
  const track=ucrLocalTrackFor("audio"),settings=track&&typeof track.getSettings==="function"?track.getSettings():{};
  const switchView=slot=>({count:slot.count,failures:slot.failures,superseded:slot.superseded,breakBeforeMake:slot.breakBeforeMake,
    lastResult:slot.lastResult,lastMs:slot.lastMs,lastAgoMs:slot.lastAt?Date.now()-slot.lastAt:null});
  const st=ucrInputLevelState;
  const element=typeof ucrNativeRtpAudio!=="undefined"?ucrNativeRtpAudio:null;
  const elementTrack=element&&element.srcObject&&element.srcObject.getAudioTracks?element.srcObject.getAudioTracks()[0]:null;
  const graphStatus=track&&typeof window.ucrDenoiseCaptureStatus==="function"?window.ucrDenoiseCaptureStatus(track):"off";
  const effectiveDenoise=microphoneBinding?.status??(graphStatus!=="off"?graphStatus:settings.noiseSuppression?"browser":"off");
  return {
    transport:ucrNativeRtpMode?"native-e2ee-rtp":"e2ee-datachannel",
    input:track?{state:track.readyState,enabled:track.enabled,muted:track.muted,
      deviceHash:ucrShortHash(settings.deviceId),groupHash:ucrShortHash(settings.groupId),labelHash:ucrShortHash(track.label),
      selected:typeof ucrMicExplicitId==="string"&&ucrMicExplicitId?ucrShortHash(ucrMicExplicitId):"default",
      sampleRate:settings.sampleRate??null,channelCount:settings.channelCount??null,
      echoCancellation:settings.echoCancellation??null,autoGainControl:settings.autoGainControl??null,noiseSuppression:settings.noiseSuppression??null}:null,
    inputDevices:Math.max(0,ui.mic.options.length-1),
    captureLevel:{last:Math.round(st.last*1000)/1000,max:Math.round(st.max*1000)/1000,samples:st.samples,nonSilent:st.nonSilent,
      lastNonSilentAgoMs:st.lastNonSilentAt?Date.now()-st.lastNonSilentAt:null,rebinds:st.rebinds,
      analyserBound:!!(audioLevelSource&&audioLevelSource.mediaStream&&audioLevelSource.mediaStream.getAudioTracks()[0]===track&&track),
      contextState:audioLevelContext?audioLevelContext.state:"none",contextSampleRate:audioLevelContext?audioLevelContext.sampleRate:null},
    denoise:["loading","rnnoise","bypass","browser","off"].includes(effectiveDenoise)?effectiveDenoise:"off",
    rtpAudioSenders:ucrNativeRtpMode&&peer?peer.getTransceivers().filter(t=>t.receiver.track?.kind==="audio").map(t=>({
      direction:t.currentDirection||t.direction,trackState:t.sender.track?t.sender.track.readyState:"none",
      publishesCurrentTrack:!!track&&(t.sender.track===track||!!t.sender.track&&peer.__ucrMicBinding?.input===track&&peer.__ucrMicBinding.output===t.sender.track)})):null,
    rtpAudio:ucrNativeRtpMode&&window.__ucrNativeRtpHealth?JSON.parse(JSON.stringify(window.__ucrNativeRtpHealth.audio)):null,
    playback:{rtpElement:element?{paused:element.paused,muted:element.muted,volume:element.volume,trackState:elementTrack?elementTrack.readyState:"none",trackMuted:elementTrack?elementTrack.muted:null}:null,
      roomContext:window.ucrLocalRoomAudioContext?window.ucrLocalRoomAudioContext.state:"none",
      outputLevel:ucrNativeRtpMode?Math.round((ucrRemoteRtpAudioLevel()||0)*1000)/1000:null},
    deviceSwitch:{audio:switchView(ucrDeviceSwitch.audio),camera:switchView(ucrDeviceSwitch.camera)}
  };
}
function ucrWatchNativeRtpVideo(){
  const video=ui.remoteVideo;
  if(!video||typeof video.requestVideoFrameCallback!=="function")return;
  const loop=++ucrNativeRtpFrameLoop;
  const counters=window.__ucrVideoCounters||(window.__ucrVideoCounters={rendered:0,received:0,decoded:0});
  const step=(_now,meta)=>{
    if(loop!==ucrNativeRtpFrameLoop)return;
    const at=Date.now();
    // The final frame age and average FPS both miss a freeze followed
    // by smooth video. Keep the longest visible interval across peers.
    const totals=window.__ucrRecoveryTotals;
    if(totals&&!document.hidden){
      if(Number.isFinite(totals.lastVideoRenderAt)){
        const baseline=Math.max(totals.lastVideoRenderAt,counters.visibleSince||0);
        totals.maxVideoRenderGapMs=Math.max(totals.maxVideoRenderGapMs||0,at-baseline);
      }
      totals.lastVideoRenderAt=at;
    }
    counters.rendered=(counters.rendered||0)+1;counters.decoded=(counters.decoded||0)+1;counters.received=(counters.received||0)+1;
    if(!counters.firstRenderedAt){counters.firstRenderedAt=at;counters.firstReceivedAt=at;counters.firstDecodedAt=at;}
    counters.lastRenderedAt=at;counters.lastDecodedAt=at;
    // rVFC's frame timestamp may precede a stats poll even when the callback
    // executes after it. Preserve both clocks and every callback index rather
    // than assigning the newest timestamp to several intervening frames.
    const observed=performance.now();
    const presented=Number.isFinite(meta?.presentationTime)?meta.presentationTime:
      Number.isFinite(_now)?_now:null;
    counters.lastRenderedPerfMs=presented;
    const events=counters.renderEvents||(counters.renderEvents=[]);
    events.push({seq:counters.rendered,presentedAt:presented,observedAt:observed});
    if(events.length>64)events.shift();
    if(meta&&meta.width)counters.nativeRtpResolution=meta.width+"x"+meta.height;
    if(ucrActivationStartedAt&&ucrActivationFirstVideoMs===null&&e2eeAdapterReady&&
       peer?.__ucrReadNativeRtpProgress?.()?.openedCamera>0)window.ucrFirstAuthenticatedVideoRendered();
    video.requestVideoFrameCallback(step);
  };
  video.requestVideoFrameCallback(step);
}
// Mobile browsers may suspend the muted video element while switching to
// the VPN app. Resume only this Join's existing authenticated receive path.
// Neither device permissions nor the local camera are touched here.
function ucrResumeVisibleNativeVideo(requestHint=true){
  const video=ui.remoteVideo;
  if(document.hidden||!sessionActive||!mediaActive||!ucrNativeRtpMode||!e2eeAdapterReady||
     restarting||peer?.connectionState!=="connected"||!remoteStream||video?.srcObject!==remoteStream||
     !video.muted||video.ended||!peer?.__ucrReadNativeRtpProgress?.()?.openedCamera)return false;
  const resume=video.paused&&typeof video.play==="function";
  if(resume)video.play().catch(()=>{});
  const last=window.__ucrVideoCounters?.lastRenderedAt;
  if(requestHint&&last&&Date.now()-last>=1500&&window.__ucrNativeRtpHealth?.last?.openedVideoDelta>0)
    window.ucrRequestRemoteVideoKeyframe?.();
  return resume;
}
function policyAllows(kind){
  // First-party Direct Calls require a verified VIDEO acceptance for every
  // video source, including screen sharing. This restriction precedes any
  // generic conference policy, device picker, or native RTP publication.
  if((kind==="camera"||kind==="screen")&&claims?.call_id?.startsWith("fp-m-")&&
     firstPartyAcceptedMediaKind!=="video")return false;
  if(!mediaPolicy)return true;
  if(kind==="audio")return mediaPolicy.publish_audio_allowed===true;
  if(kind==="camera")return mediaPolicy.publish_camera_allowed===true;
  if(kind==="screen")return mediaPolicy.screen_share_allowed===true;
  return false;
}
function ucrScreenTransceiver(){
  const mid=peer?.__ucrScreenMid;
  if(!(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode)||!peer||!peer.__ucrNativeRtpTransforms||mid==null)return null;
  return peer.getTransceivers().find(t=>t.mid===mid&&!t.stopped&&t.direction!=="stopped")||null;
}
// r11: native E2EE RTP publishes the screen on its OWN sender (the server's
// third m-line, msid "ucr-e2ee screen"): own SSRC and track, sealed in WASM
// as video source screen_share. The camera track is never replaced.
async function ucrPublishScreenTrack(){
  const transceiver=ucrScreenTransceiver();
  if(!transceiver)return 0;
  transceiver.sender.__ucrScreen=true;
  const track=policyAllows("screen")?(screenStream?.getVideoTracks()[0]||null):null;
  if(track&&track.contentHint!=="detail")track.contentHint="detail";
  if(transceiver.sender.track!==track)await transceiver.sender.replaceTrack(track);
  if(track)await window.__ucrApplyNativeScreenParams?.();
  return 1;
}
function ucrScreenMidOf(sdp){
  let mid=null,found=null;
  for(const line of String(sdp||"").split(/\r?\n/)){
    if(line.startsWith("m="))mid=null;
    else if(line.startsWith("a=mid:"))mid=line.slice(6).trim();
    else if(/^a=msid:ucr-e2ee screen(\s|$)/.test(line)&&mid!==null)found=mid;
    if(found!==null)return found;
  }
  return null;
}
async function ucrSyncScreenSource(){
  if((typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode)){
    if(!await ucrPublishScreenTrack()&&screenStream)throw new Error("Native RTP screen sender is unavailable on this transport");
    return;
  }
  await syncEndpointMediaSources();
}
function screenShareSupported(){
  if((typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode))return !!(navigator.mediaDevices&&typeof navigator.mediaDevices.getDisplayMedia==="function"&&ucrScreenTransceiver());
  const adapter=e2eeAdapter();
  return !!(navigator.mediaDevices&&typeof navigator.mediaDevices.getDisplayMedia==="function"&&adapter&&typeof adapter.updateSources==="function");
}
function refreshScreenShareControl(){
  ui.screenToggle.disabled=screenShareBusy||!sessionActive||!mediaActive||!policyAllows("screen")||!e2eeChannel||e2eeChannel.readyState!=="open"||!screenShareSupported();
}
function refreshLocalMediaControls(){
  const audioAllowed=mediaActive&&policyAllows("audio"),cameraAllowed=mediaActive&&policyAllows("camera");
  ui.mic.disabled=!audioAllowed;ui.camera.disabled=!cameraAllowed;
  ui.micToggle.disabled=!sessionActive||!audioAllowed;
  ui.cameraToggle.disabled=!sessionActive||!cameraAllowed;
  applyToggleLabels();
  refreshScreenShareControl();
}
async function applyMediaPolicy(value){
  mediaPolicy=value&&typeof value==="object"?value:null;
  if(!policyAllows("screen"))++screenPolicyEpoch;
  let sourcesChanged=false;
  for(const kind of ["audio","camera"])if(!policyAllows(kind))retireDeviceSwitch(kind);
  if(localStream){
    if(!policyAllows("audio")){
      for(const track of localStream.getAudioTracks()){localStream.removeTrack(track);track.stop();sourcesChanged=true;}
    }
    if(!policyAllows("camera")){
      for(const track of localStream.getVideoTracks()){localStream.removeTrack(track);track.stop();sourcesChanged=true;}
    }
  }
  // Stop physical capture even while a source update is pending; the codec
  // owner serializes generation-bound updates so stale sources cannot return.
  if(!policyAllows("screen")&&screenStream)await stopScreenShare(true,screenShareBusy);
  if(sourcesChanged){
    await ucrPublishLocalTracks("audio");
    await ucrPublishLocalTracks("camera");
  }
  refreshLocalMediaControls();
}
function setScreenUi(active){
  ui.screenCard.classList.toggle("hidden",!active);
  ui.screenVideo.srcObject=active?screenStream:null;
  ui.screenToggle.textContent=active?"Stop sharing":"Share screen";
}
async function syncEndpointMediaSources(){
  const adapter=e2eeAdapter();
  if(!adapter||typeof adapter.updateSources!=="function")throw new Error("Endpoint E2EE adapter does not support screen source updates");
  await adapter.updateSources(endpointMediaSources());
}
async function stopScreenShare(notifyAdapter=true,alreadyBusy=false){
  if(screenShareBusy&&!alreadyBusy)return;
  if(!alreadyBusy){screenShareBusy=true;refreshScreenShareControl();}
  const current=screenStream;
  try{
    if(!current){setScreenUi(false);return;}
    screenStream=null;setScreenUi(false);
    current.getTracks().forEach(track=>track.stop());
    if(notifyAdapter)await (typeof ucrSyncScreenSource==="function"?ucrSyncScreenSource():syncEndpointMediaSources());
  }finally{
    if(!alreadyBusy){screenShareBusy=false;refreshScreenShareControl();}
  }
}
let screenPolicyEpoch=0;
async function startScreenShare(){
  if(!sessionActive||!mediaActive)throw new Error("Join the live conference before sharing your screen");
  if(!policyAllows("screen"))throw new Error("Screen sharing is not allowed for this participant");
  if(screenShareBusy)throw new Error("Screen sharing is already changing");
  if(!screenShareSupported())throw new Error("Screen sharing is unavailable in this browser or endpoint E2EE adapter");
  screenShareBusy=true;refreshScreenShareControl();
  const lifecycle=sessionLifecycleGeneration,capture=mediaCaptureGeneration;
  const permission=screenPolicyEpoch;
  const current=()=>permission===screenPolicyEpoch&&lifecycle===sessionLifecycleGeneration&&capture===mediaCaptureGeneration;
  let captured=null;
  try{
    // Screen content: detail over motion (higher resolution, low frame rate).
    captured=await navigator.mediaDevices.getDisplayMedia((typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode)
      ?{video:{frameRate:{ideal:5,max:15},width:{max:1920},height:{max:1080}},audio:false}
      :{video:true,audio:false});
    if(!current()||!sessionActive||!mediaActive||!policyAllows("screen")){
      throw new Error("Screen sharing authorization changed while choosing capture");
    }
    if(!e2eeChannel||e2eeChannel.readyState!=="open")throw new Error("Encrypted media transport changed while screen capture was being selected");
    const track=captured.getVideoTracks()[0];
    if(!track)throw new Error("Screen capture returned no video track");
    try{track.contentHint="detail";}catch(_){}
    screenStream=captured;setScreenUi(true);
    await (typeof ucrSyncScreenSource==="function"?ucrSyncScreenSource():syncEndpointMediaSources());
    if(!current()||track.readyState==="ended"||screenStream!==captured||
       !sessionActive||!mediaActive||!policyAllows("screen")||
       !e2eeChannel||e2eeChannel.readyState!=="open"){
      if(screenStream===captured)await stopScreenShare(true,true);
      throw new Error("Screen sharing ended or authorization changed before publication became active");
    }
    track.addEventListener("ended",()=>{if(screenStream===captured)stopScreenShare(true).catch(e=>{ui.status.textContent="Screen-share cleanup failed: "+e.message;});},{once:true});
  }catch(e){
    if(captured&&screenStream===captured){
      screenStream=null;setScreenUi(false);
      try{await (typeof ucrSyncScreenSource==="function"?ucrSyncScreenSource():syncEndpointMediaSources());}catch(_){}
    }
    if(captured)captured.getTracks().forEach(value=>value.stop());
    throw e;
  }finally{
    screenShareBusy=false;refreshScreenShareControl();
  }
}
let referenceMediaInstallerPromise=null;
async function requireAuthorizedMediaInstaller(){
  // A product integration may supply the exact canonical installer before
  // startup. Otherwise load UCR's bundled reference adapter code on demand.
  if(typeof window.ucrInstallAuthorizedMediaEndpoint==="function"){
    return window.ucrInstallAuthorizedMediaEndpoint;
  }
  if(!referenceMediaInstallerPromise){
    referenceMediaInstallerPromise=import("./endpoint-media/reference_browser_media_installer.js")
      .then(module=>{
        if(typeof module.installUcrReferenceBrowserMedia!=="function"){
          throw new Error("Invalid UCR endpoint media installer bundle");
        }
        return module.installUcrReferenceBrowserMedia;
      }).catch(error=>{
        referenceMediaInstallerPromise=null;
        throw error;
      });
  }
  return referenceMediaInstallerPromise;
}
// Warm only public, revision-pinned code, never secrets, signing seeds,
// permission prompts, signalling or MLS registration. An authenticated host
// remains the sole source of canonical Device media authority.
function prewarmAuthorizedMediaRuntime(){
  const installed=e2eeAdapter();
  if(installed){
    // Warmup is optional: an incompatible injected adapter must be rejected
    // by the Join preflight, not crash initialization of the whole page.
    try{requireCompatibleE2eeAdapter(installed);}catch(_){return;}
    loadEndpointWasmModule().catch(()=>{});
    return;
  }
  if(typeof window.ucrCanonicalAuthorizedMediaFactory!=="function"&&
     typeof window.ucrCanonicalMediaAdmissionResolver!=="function"&&
     typeof window.ucrInstallAuthorizedMediaEndpoint!=="function")return;
  Promise.all([loadEndpointWasmModule(),requireAuthorizedMediaInstaller()]).catch(()=>{
    // A failed warmup is not an admission decision. The guarded on-demand
    // loader retries and reports any real failure when the user joins.
  });
}
// One activation at a time. Two concurrent activations (channel open racing a
// membership refresh or a transport replacement) both passed the "no adapter
// yet" check across their MLS/HTTP awaits; the installer then rejected the
// second with "installation already active" and the onopen handler ended the
// whole call, burning its single-use grant. This was measured on a lossy TURN
// path with 100 ms RTT. Serialize, never skip: a queued activation re-reads
// the current channel and returns via the fast path if one already succeeded.
let e2eeActivationTail=Promise.resolve();
function activateE2eeAdapterSerialized(){
  const run=e2eeActivationTail.catch(()=>{}).then(()=>activateE2eeAdapter());
  e2eeActivationTail=run;
  return run;
}
// Activation races are transport-lifecycle conditions, not authorization
// failures: recover by rebuilding the peer (bounded by the WebRTC retry
// backoff). Denied grants, untrusted keys and malformed state still end media.
function isRecoverableE2eeActivationRace(error){
  const message=String(error?.message||error||"");
  return /installation already active|installed during asynchronous setup|epoch differs from the canonical conference epoch|no longer active|retired before installer load|changed during (?:adapter installation|restore|startup)/.test(message);
}
async function activateE2eeAdapter(){
  const generation=e2eeActivationGeneration;
  const sessionGeneration=sessionLifecycleGeneration,sessionToken=token;
  const channel=e2eeChannel;
  const isCurrent=()=>generation===e2eeActivationGeneration&&channel===e2eeChannel&&channel?.readyState==="open";
  if(!isCurrent())throw new Error("Encrypted media transport no longer active");
  if(e2eeAdapterStarted&&e2eeAdapter()){
    const retained=requireCompatibleE2eeAdapter(e2eeAdapter());
    // Capture was recreated before SDP negotiation. Rebind the existing
    // WebCodecs producer before reporting recovery; preserve its signer and
    // sequence owner. Native RTP tracks are bound during negotiation.
    if(!ucrNativeRtpMode){
      await syncEndpointMediaSources();
      if(!isCurrent()||!sessionActive||!mediaActive||e2eeAdapter()!==retained)
        throw new Error("Encrypted media session changed during startup");
    }
    e2eeAdapterReady=true;
    cancelMediaStartupWatchdog(sessionGeneration,sessionToken);
    if(typeof ucrBindNativeEndpoint==="function")ucrBindNativeEndpoint();
    ucrSetMediaActivationStage("E2EE_ACTIVE");
    ucrRecordDiagnostic("Endpoint E2EE transport active","lifecycle");
    webrtcNeedsPeerRebuild=false;webrtcRecoveryAttempt=0;
    startAdaptiveMediaMonitoring();
    if(typeof startInitialVideoRecovery==="function")startInitialVideoRecovery();
    syncReceiveSubscriptions().catch(e=>{if(sessionActive)ui.status.textContent="Protected receive subscription unavailable: "+e.message;});
    if(!ucrNativeRtpMode){ui.remoteVideo.classList.add("hidden");ui.remoteCanvas.classList.remove("hidden");}
    refreshScreenShareControl();
    ucrMarkConferenceMediaActive(true);
    ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected";
    ui.status.textContent="Encrypted media transport reconnected; epoch signer retained.";
    return;
  }
  e2eeAdapterReady=false;
  // Integration owner must supply authenticated MLS/media/signing state; the
  // browser must never invent a default device key or silently send plaintext.
  if(!e2eeAdapter()){
    const install=await requireAuthorizedMediaInstaller();
    if(!isCurrent())throw new Error("Encrypted media session retired before installer load");
    let installed=null;
    for(let attempt=0;attempt<3;attempt++){
      const mls=await ensureEndpointMlsReady();
      if(!mls)throw new Error("Endpoint-owned MLS required for encrypted media");
      // A second participant can advance the group epoch while this handshake
      // is still running. Roll the local MLS state forward before the adapter
      // is built, and retry if the epoch moves again during installation.
      if(typeof fetchEndpointMlsContext==="function"){
        const context=await fetchEndpointMlsContext();
        if(!isCurrent())throw new Error("Encrypted media session retired before installer load");
        if(BigInt(context.group_crypto_epoch)!==BigInt(mls.crypto_epoch())){
          if(attempt===2)throw new Error("Endpoint MLS epoch differs from the canonical conference epoch");
          if(typeof retireEndpointMlsState==="function")retireEndpointMlsState();
          continue;
        }
      }
      if(!isCurrent())throw new Error("Encrypted media session retired before installer load");
      try{
        installed=await install(Object.freeze({
          state:mls,
          claims:Object.freeze({
            tenantId:claims.tenant_id,
            namespaceId:claims.namespace_id??null,
            callId:claims.call_id,
            deviceId:claims.device_id,
            participantId:claims.participant_id,
            participantKind:claims.participant_kind,
            sessionId:claims.session_id
          }),
          groupId:endpointMlsGroupId,
          loadWasm:loadEndpointWasmModule
        }));
        break;
      }catch(error){
        const message=String(error&&error.message||error);
        if(attempt===2||!/epoch/.test(message))throw error;
        if(installed&&typeof installed.stop==="function"){try{await installed.stop();}catch(_){}}
        if(installed&&window.ucrE2eeEndpoint===installed)delete window.ucrE2eeEndpoint;
        installed=null;
        if(typeof retireEndpointMlsState==="function")retireEndpointMlsState();
      }
    }
    if(!isCurrent()){
      if(installed&&typeof installed.stop==="function")await installed.stop();
      if(window.ucrE2eeEndpoint===installed)delete window.ucrE2eeEndpoint;
      throw new Error("Encrypted media session changed during adapter installation");
    }
    if(installed&&typeof installed==="object"&&!e2eeAdapter()){
      window.ucrE2eeEndpoint=installed;
    }
    if(installed&&window.ucrE2eeEndpoint===installed)e2eeManagedAdapter=installed;
  }
  const adapter=requireCompatibleE2eeAdapter(e2eeAdapter());
  if(!adapter||typeof adapter.start!=="function"||typeof adapter.onEnvelope!=="function"){
    throw new Error("Authorized endpoint E2EE media adapter unavailable; refusing plaintext media");
  }
  // Canonical read-only roster may overlap endpoint state restoration and
  // WebCodecs initialization. Subscriptions still require the live E2EE gate.
  const preparedReceiveRoster=
    typeof AbortController==="function"&&typeof setTimeout==="function"
      ?(()=>{
        const controller=new AbortController();
        const deadline=setTimeout(()=>controller.abort(),1200);
        return api("/v1/realtime/receive-roster",body(),controller.signal)
          .then(response=>response.json()).catch(()=>null)
          .finally(()=>clearTimeout(deadline));
      })()
      :Promise.resolve(null);
  ucrSetMediaActivationStage("E2EE_SETUP");
  const restoreState=await restoreEndpointPersistedState(adapter);
  if(!isCurrent())throw new Error("Encrypted media session changed during restore");
  await adapter.start({...endpointMediaSources(),sendEnvelope:sendE2eeEnvelope});
  if(!isCurrent()){
    await adapter.stop();
    throw new Error("Encrypted media session changed during startup");
  }
  const persisted=await persistEndpointState(adapter);
  if(!isCurrent())return;
  e2eeAdapterReady=true;
  e2eeAdapterStarted=true;
  if(typeof ucrBindNativeEndpoint==="function")ucrBindNativeEndpoint();
  cancelMediaStartupWatchdog(sessionGeneration,sessionToken);
  ucrSetMediaActivationStage("E2EE_ACTIVE");
  ucrRecordDiagnostic("Endpoint E2EE transport active","lifecycle");
  ucrMediaFailureCount=0;ucrMediaFailureWindowStart=Date.now();ucrMediaFailureStopped=false;
  ucrMarkConferenceMediaActive(true);
  ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected"; // only authenticated E2EE media is a connected call
  // A connected ICE transport alone is never evidence of recovered E2EE.
  webrtcNeedsPeerRebuild=false;webrtcRecoveryAttempt=0;
  // Admission happens before the protected DataChannel opens. Only now do we
  // have a live, authorized decoder and measured downlink telemetry provider.
  startAdaptiveMediaMonitoring();
  if(typeof startInitialVideoRecovery==="function")startInitialVideoRecovery();
  syncReceiveSubscriptions(preparedReceiveRoster).catch(e=>{if(sessionActive)ui.status.textContent="Protected receive subscription unavailable: "+e.message;});
  if(!ucrNativeRtpMode){ui.remoteVideo.classList.add("hidden");ui.remoteCanvas.classList.remove("hidden");}
  refreshScreenShareControl();
  ui.status.textContent=restoreState==="restored"
    ?"Endpoint E2EE media transport restored from sealed local state. Media keys remain on this endpoint."
    :persisted
      ?"Endpoint E2EE media transport active and sealed state persisted locally. Media keys remain on this endpoint."
      :"Endpoint E2EE media transport active. Media keys remain on this endpoint.";
}
function attachAudioE2eeDataChannel(channel){
  if(e2eeAudioChannel){channel.close();return;}
  e2eeAudioChannel=channel;channel.binaryType="arraybuffer";
  const hello=new TextEncoder().encode("UCRAUD03");
  const stopHello=()=>{
    if(e2eeAudioChannel===channel&&e2eeAudioHelloTimer!==null){
      clearInterval(e2eeAudioHelloTimer);e2eeAudioHelloTimer=null;
    }
  };
  const announce=()=>{
    if(e2eeAudioChannel!==channel||channel.readyState!=="open"||e2eeAudioSelected)return;
    if(channel.bufferedAmount+hello.byteLength>16000)return;
    try{channel.send(hello);}catch(_){}
  };
  const opened=()=>{
    if(e2eeAudioChannel!==channel||e2eeAudioSelected)return;
    if(e2eeAudioHelloTimer===null)e2eeAudioHelloTimer=setInterval(announce,250);
    announce();
  };
  channel.onopen=opened;
  channel.onmessage=event=>{
    if(e2eeAudioChannel!==channel)return;
    const wire=new Uint8Array(event.data);
    if(wire.length===8&&readAscii(wire,0,8)==="UCRAUD03"){
      e2eeAudioSelected=true;stopHello();return;
    }
    if(typeof ucrReceiveRtpReceipt==="function"&&ucrReceiveRtpReceipt(channel,event.data))return;
    if(typeof window!=="undefined"&&window.__ucrMediaStageMetrics)window.__ucrMediaStageMetrics.audioDcMessages=(window.__ucrMediaStageMetrics.audioDcMessages||0)+1;
    if(!e2eeAudioSelected||!e2eeAdapterReady||
       !e2eeChannel||e2eeChannel.readyState!=="open"||
       !wire.length||wire.length>16000)return;
    const adapter=requireCompatibleE2eeAdapter(e2eeAdapter());
    if(!adapter||typeof adapter.onEnvelope!=="function")return;
    packetCount++;ui.packets.textContent=String(packetCount);
    Promise.resolve(adapter.onEnvelope(wire)).catch(error=>{
      if(ucrDiagnosticReason(error?.message)!=="MEDIA_REPLAY_REJECTED")
        ucrRecordDiagnostic("Audio envelope rejected: "+ucrDiagnosticReason(error?.message),"media");
    });
  };
  const closed=()=>{
    if(e2eeAudioChannel!==channel)return;
    stopHello();e2eeAudioChannel=null;
    if(e2eeAudioSelected&&sessionActive&&mediaActive&&!ucrNativeRtpMode){
      webrtcNeedsPeerRebuild=true;scheduleWebRtcRetry();
    }
  };
  channel.onclose=closed;
  channel.onerror=()=>{if(channel.readyState==="closed")closed();};
  if(channel.readyState==="open")opened();
}
function attachE2eeDataChannel(channel){
  if(typeof E2EE_AUDIO_CHANNEL_LABEL!=="undefined"&&channel.label===E2EE_AUDIO_CHANNEL_LABEL){
    attachAudioE2eeDataChannel(channel);return;
  }
  if(typeof E2EE_UNORDERED_CHANNEL_LABEL!=="undefined"&&
     channel.label===E2EE_UNORDERED_CHANNEL_LABEL){
    attachUnorderedE2eeDataChannel(channel);return;
  }
  if(channel.label!==E2EE_CHANNEL_LABEL){channel.close();return;}
  // The server may announce unordered v2 before reliable v1. Do not
  // destroy the optional transport while binding the canonical v1 owner.
  // A replacement v1 must still retire the previous full transport pair.
  if(typeof e2eeChannel!=="undefined"&&e2eeChannel)detachE2eeChannel();
  e2eeChannel=channel;e2eeChannel.binaryType="arraybuffer";
  channel.onopen=()=>{activateE2eeAdapterSerialized().catch(e=>{
    if(e2eeChannel!==channel)return;
    if(isRecoverableE2eeActivationRace(e)&&sessionActive&&mediaActive&&
       webrtcRecoveryAttempt<WEBRTC_RETRY_DELAYS_MS.length-1){
      // Same recovery as a failed membership refresh: no media flows until a
      // fresh activation completes on a rebuilt peer; nothing is weakened.
      ucrRecordDiagnostic("E2EE activation race; rebuilding protected transport: "+
        ucrDiagnosticReason(e?.message),"crypto");
      ucrLastActivationError={at:new Date().toISOString(),recovered:true,
        message:String(e?.message||e||"").replace(/[^A-Za-z _:.-]/g,"").slice(0,120)};
      startWebRtc.retireEndpointMls=true;
      webrtcNeedsPeerRebuild=true;
      ui.status.textContent="Encrypted media setup raced a transport change. Reconnecting the protected transport…";
      scheduleWebRtcRetry();
      return;
    }
    closeE2eeTransport();ui.webrtcState.textContent="E2EE unavailable";
    ui.state.textContent="Protected media unavailable";
    ui.status.textContent="Endpoint E2EE adapter failed; encrypted transport closed: "+e.message;
    ucrRecordDiagnostic("E2EE adapter activation failed: "+ucrDiagnosticReason(e?.message),"crypto");
    // The generic category hid which activation step failed in field dumps.
    // Keep only a short, character-whitelisted code-message (no ids/keys).
    ucrLastActivationError={at:new Date().toISOString(),
      message:String(e?.message||e||"").replace(/[^A-Za-z _:.-]/g,"").slice(0,120)};
    // An opened peer transport is not proof of an authorized E2EE media
    // pipeline. Retire the complete capture/call session on activation failure.
    const generation=sessionLifecycleGeneration;
    void endUnverifiedMedia(generation,
      "Protected media activation failed ("+ucrDiagnosticReason(e?.message)+"); media capture stopped.");
  });};
  channel.onmessage=event=>{
    if(e2eeChannel!==channel)return;
    try{
      if(typeof window!=="undefined"&&window.__ucrMediaStageMetrics)window.__ucrMediaStageMetrics.videoDcMessages=(window.__ucrMediaStageMetrics.videoDcMessages||0)+1;
      const wire=receiveE2eeChunk(event.data);if(!wire)return;
      packetCount++;ui.packets.textContent=String(packetCount);
      const adapter=requireCompatibleE2eeAdapter(e2eeAdapter());if(!adapter||typeof adapter.onEnvelope!=="function")return;
      // Endpoint MLS and sealed restart state are persisted at session/epoch
      // boundaries, never after every encoded video/audio frame. Per-frame
      // IndexedDB writes inflate latency, flash wear and battery consumption.
      Promise.resolve(adapter.onEnvelope(wire))
        .catch(e=>{
          if(ucrDiagnosticReason(e?.message)==="MEDIA_REPLAY_REJECTED")return;
          ui.status.textContent="Encrypted media frame rejected: "+e.message;
        });
    }catch(e){e2eePending=null;ui.status.textContent="Encrypted media transport rejected data: "+e.message;}
  };
  // Recover only after terminal closure. A transient DataChannel error
  // does not authorize discarding the endpoint's authenticated MLS state.
  let terminalHandled=false;
  const recoverTerminalEncryptedChannel=()=>{
    if(terminalHandled||e2eeChannel!==channel)return;
    if(channel.readyState!=="closed"&&channel.readyState!=="closing")return;
    terminalHandled=true;
    webrtcNeedsPeerRebuild=true;
    detachE2eeChannel();
    if(sessionActive&&mediaActive){
      ui.state.textContent="Reconnecting";
      scheduleWebRtcRetry();
    }
  };
  channel.onerror=()=>{
    if(e2eeChannel!==channel||terminalHandled)return;
    ucrRecordDiagnostic("Encrypted DataChannel error ("+channel.readyState+")","webrtc");
    if(channel.readyState==="closing"||channel.readyState==="closed"){
      recoverTerminalEncryptedChannel();
      return;
    }
    // Leave ICE restart to the existing peer recovery owner.
    if(sessionActive&&mediaActive&&peer&&
       (peer.connectionState==="failed"||peer.iceConnectionState==="failed")){
      scheduleWebRtcRetry();
    }
  };
  channel.onclose=()=>{
    if(e2eeChannel!==channel||terminalHandled)return;
    // A close event is terminal even if the browser lags updating readyState.
    terminalHandled=true;
    webrtcNeedsPeerRebuild=true;
    detachE2eeChannel();
    if(sessionActive&&mediaActive){
      ui.state.textContent="Reconnecting";
      scheduleWebRtcRetry();
    }
  };
  if(channel.readyState==="open")channel.onopen();
}
function scheduleStreamRetry(){
  if(!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires))return;
  if(!navigator.onLine){ui.state.textContent="Reconnecting";ui.status.textContent="Network unavailable. Realtime streams will reconnect automatically.";return;}
  if(streamRetryTimer)clearTimeout(streamRetryTimer);
  streamRetryTimer=setTimeout(()=>{streamRetryTimer=null;openStream();},STREAM_RETRY_MS);
}
async function openStream(){
  // The legacy plaintext SSE downlink carries no call media in native RTP
  // mode (the server answers 404); never open it there (audit P3-1).
  if(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode)return;
  if(!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)||streamAbort)return;
  const controller=new AbortController();streamAbort=controller;
  try{
    const r=await api("/v1/realtime/media/stream",body(),controller.signal);
    const reader=r.body.getReader();const decoder=new TextDecoder();let buffer="";
    while(true){
      const {done,value}=await reader.read();if(done)break;buffer+=decoder.decode(value,{stream:true});
      let cut;while((cut=buffer.indexOf("\n\n"))>=0){const event=buffer.slice(0,cut);buffer=buffer.slice(cut+2);
        if(event.startsWith("event: media")){/* SSE is not encrypted DataChannel media */}
      }
    }
  }catch(e){
    // This plaintext downlink is not the encrypted call. A missing stream must
    // not replace the E2EE status, and a 404 must not retry for the whole grant.
    const encrypted=typeof e2eeAdapterReady!=="undefined"&&e2eeAdapterReady;
    if(e.name!=="AbortError"&&sessionActive&&!encrypted)ui.status.textContent="Realtime stream interrupted: "+e.message;
    if(e.status===404)openStream.missing=true;
  }finally{
    if(streamAbort===controller){streamAbort=null;if(sessionActive&&!openStream.missing)scheduleStreamRetry();}
  }
}
// Opt-in soft network recovery for brief mobile offline blips. Default off:
// production security still retires the signed grant on navigator offline.
function ucrSoftNetworkRecoveryEnabled(){
  try{
    const root=typeof window!=="undefined"?window:undefined;
    if(root&&root.ucrSoftNetworkRecovery===true)return true;
    if(root&&root.ucrSoftNetworkRecovery===false)return false;
    if(typeof localStorage==="undefined")return false;
    return localStorage.getItem("ucrSoftNetworkRecovery")==="1";
  }catch(_){return false;}
}
const UCR_SOFT_NETWORK_GRACE_MS=20000;
let ucrSoftNetworkTimer=null,ucrSoftNetworkGeneration=0;
function cancelSoftNetworkGrace(){
  if(ucrSoftNetworkTimer){clearTimeout(ucrSoftNetworkTimer);ucrSoftNetworkTimer=null;}
}
function beginSoftNetworkGrace(generation){
  cancelSoftNetworkGrace();
  ucrSoftNetworkGeneration=generation;
  ui.webrtcState.textContent="Offline";
  ui.state.textContent="Reconnecting";
  ui.status.textContent="Network interrupted. Waiting briefly before ending the call…";
  ucrSoftNetworkTimer=setTimeout(()=>{
    ucrSoftNetworkTimer=null;
    if(!sessionActive||generation!==sessionLifecycleGeneration)return;
    if(navigator.onLine)return;
    void endUnverifiedMedia(generation,
      "Network unavailable; capture stopped until fresh authorization.",true);
  },UCR_SOFT_NETWORK_GRACE_MS);
}
// Coarse mobile heuristic for capture caps. Override with window.ucrMobileCaptureCaps.
function ucrMobileCaptureHost(){
  try{
    const root=typeof window!=="undefined"?window:undefined;
    if(root&&typeof root.ucrMobileCaptureCaps==="boolean")return root.ucrMobileCaptureCaps;
    const touch=(typeof navigator!=="undefined"&&(navigator.maxTouchPoints||0)>1);
    const coarse=!!(root&&root.matchMedia&&root.matchMedia("(pointer:coarse)").matches);
    return !!(touch&&coarse);
  }catch(_){return false;}
}
// Prefer real Full HD source capture where the camera and browser can provide it.
// 'ideal' is deliberately non-mandatory: a 720p-only camera must still work.
// Mobile defaults stay lower to limit heat and CPU with software VP8 fallback.
function preferredCameraCapture(deviceId){
  const mobile=ucrMobileCaptureHost();
  const video=mobile
    ?{width:{ideal:960,max:1280},height:{ideal:720,max:1280},resizeMode:{ideal:"none"},frameRate:{ideal:24,max:30},facingMode:{ideal:"user"}}
    :{width:{ideal:1280,max:1920},height:{ideal:720,max:1080},frameRate:{ideal:30,max:30}};
  if(deviceId)video.deviceId={exact:deviceId};
  return video;
}
// ONE microphone constraint owner (r6 field dump 2026-12-10, Windows PC:
// the call captured a concrete NON-default device, hash f8151b6c, and the
// microphone stayed silent until the user picked "Default - built-in
// microphone array" by hand). Chrome scores EVERY input device by fitness
// distance to the ideal constraints and the system default only wins ties:
// the old ideal channelCount:1 / sampleRate:48000 made any mono/48 kHz
// device (headset, virtual cable, webcam mic) beat a multi-channel built-in
// array. Without an explicit user choice we now ask for the system default
// only ("default" is Chrome's id that follows the OS default; browsers
// without it tie and pick their default). AEC/NS/AGC stay on; the voice
// pipeline downmixes/resamples itself, so nothing else is lost.
// ucrMicExplicitId is set ONLY by the user's own selection (or its saved
// value after a reload); the device a capture happened to get never becomes
// a "choice".
let ucrMicExplicitId="";
// r7 field dump 2026-12-10 20:28 MSK (Windows Chrome, clientBuild
// netswitch-r1): with {ideal:"default"} the call STILL captured f8151b6c and
// the user again picked the default by hand 23 s in. Since Chrome M123 the
// microphone chosen in Chrome's permission prompt / site settings overrides
// any non-exact deviceId (crbug 370332086: "if the app wants a specific
// device it must use exact"). So without a user choice we ask for the
// system default EXACTLY whenever the browser exposes its "default" input
// (Chrome desktop and Android); browsers without that id (Firefox, Safari)
// keep the browser's own choice. null = not enumerated yet (no ids before
// the first permission grant).
let ucrSystemDefaultMic=null;
function ucrNoteSystemDefaultMic(devices){
  const inputs=(devices||[]).filter(d=>d&&d.kind==="audioinput"&&d.deviceId);
  if(inputs.length)ucrSystemDefaultMic=inputs.some(d=>d.deviceId==="default");
  return ucrSystemDefaultMic;
}
function preferredMicCapture(explicitId){
  // "default" is the browser's moving alias, not a physical input choice.
  const id=typeof explicitId==="string"&&explicitId!=="default"?explicitId:"";
  return {echoCancellation:true,noiseSuppression:typeof $!=="function"||$("denoise")?.value!=="off",autoGainControl:true,
    deviceId:id?{exact:id}:ucrSystemDefaultMic===true?{exact:"default"}:{ideal:"default"}};
}
// One getUserMedia owner for the exact system default: if "default" vanished
// between enumeration and capture, retry once letting the browser choose
// (never fail a call over it), with a diagnostic.
async function ucrGetUserMedia(constraints,isCurrent){
  if(typeof isCurrent==="function"&&!isCurrent())throw new Error("Media capture authorization changed before device access");
  try{return await navigator.mediaDevices.getUserMedia(constraints);}
  catch(error){
    const audio=constraints&&constraints.audio;
    if(error?.name!=="OverconstrainedError"||!audio||typeof audio!=="object"||audio.deviceId?.exact!=="default")throw error;
    if(typeof isCurrent==="function"&&!isCurrent())throw error;
    ucrSystemDefaultMic=false;
    if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("System default microphone id unavailable; letting the browser choose","media");
    return await navigator.mediaDevices.getUserMedia({...constraints,audio:{...audio,deviceId:{ideal:"default"}}});
  }
}
// After the FIRST capture of a page (no ids before the permission grant the
// request could only be ideal) the browser may have put us on its preferred
// device. Without a user choice, move once to the system default - unless it
// is the same physical device (same groupId).
function ucrCapturedMicNeedsDefault(track,devices){
  if(!track||track.readyState!=="live"||ucrMicExplicitId)return false;
  const settings=track.getSettings?.()||{};
  if(settings.deviceId==="default")return false;
  const def=(devices||[]).find(d=>d&&d.kind==="audioinput"&&d.deviceId==="default");
  if(!def)return false;
  if(def.groupId&&settings.groupId&&def.groupId===settings.groupId)return false;
  return true;
}
let ucrDefaultMicCheckedTrack=null;
async function ucrEnsureSystemDefaultMic(devices){
  const track=localStream&&localStream.getAudioTracks()[0];
  if(!track||ucrDefaultMicCheckedTrack===track||!sessionActive||!mediaActive||!policyAllows("audio"))return false;
  ucrDefaultMicCheckedTrack=track;
  if(!ucrCapturedMicNeedsDefault(track,devices))return false;
  if(typeof ucrRecordDiagnostic==="function")
    ucrRecordDiagnostic("Captured microphone "+ucrShortHash(track.getSettings?.().deviceId)+" is not the system default (browser preference); switching to the system default","media");
  await replaceLocalTrack("audio");
  return true;
}
function ucrPrimeSystemDefaultMic(){
  try{navigator.mediaDevices?.enumerateDevices?.().then(ucrNoteSystemDefaultMic).catch(()=>{});}catch(_){}
}
ucrPrimeSystemDefaultMic();
// A saved/explicit microphone that is no longer present falls back to the
// system default - loudly (diagnostic), never to some other device. Device
// lists without ids (no permission yet) cannot disprove the id: keep it.
function ucrResolveMicId(id,devices){
  if(!id||id==="default")return "";
  const inputs=(devices||[]).filter(d=>d&&d.kind==="audioinput");
  if(!inputs.some(d=>d.deviceId))return id;
  if(inputs.some(d=>d.deviceId===id))return id;
  if(typeof ucrRecordDiagnostic==="function")
    ucrRecordDiagnostic("Selected microphone "+(typeof ucrShortHash==="function"?ucrShortHash(id):"?")+" is gone; using the system default","media");
  return "";
}
async function ucrValidatedMicId(id){
  if(!id||id==="default")return "";
  if(!navigator.mediaDevices?.enumerateDevices)return id;
  try{return ucrResolveMicId(id,await navigator.mediaDevices.enumerateDevices());}catch(_){return id;}
}
// One click should establish an audio conversation even when a user's camera
// is absent, disconnected, or held by another application. Never reinterpret
// a permission denial as a recoverable hardware failure.
function plConsumerPrefs(){
  // These are capture preferences only. The authenticated Direct Call,
  // media policy and active admission still authorize every device.
  try{
    const callId=typeof sessionStorage!=="undefined"&&sessionStorage.getItem("ucrFirstPartyDirectCall");
    const raw=callId&&sessionStorage.getItem("ucrFirstPartyJoinPrefs");
    if(raw){
      const p=JSON.parse(raw);
      if(p?.callId===callId)return {mic:p.mic===true,video:p.video===true,relayOnly:p.relayOnly!==false,fromHandoff:true};
      return {mic:false,video:false,relayOnly:true,fromHandoff:true};
    }
  }catch(_){return {mic:false,video:false,relayOnly:true,fromHandoff:true};}
  try{
    const x=JSON.parse(localStorage.getItem("petrellink.ui.preferences.v1")||"{}");
    return {mic:x?.mic!==false,video:x?.video!==false,relayOnly:x?.relayOnly===true};
  }catch(_){return {mic:false,video:false,relayOnly:false};}
}
// Preferences only; no bearer, key or admission authority is persisted.
function ucrRecoveryDeviceKey(){
  try{
    const callId=sessionStorage.getItem("ucrFirstPartyDirectCall");
    if(!claims?.call_id?.startsWith("fp-m-")||!callId||!claims.device_id)return null;
    return "ucr.recovery.devices.v1:"+JSON.stringify([claims.tenant_id,claims.namespace_id??null,
      claims.participant_id,claims.device_id,claims.call_id,callId]);
  }catch(_){return null;}
}
function ucrReadRecoveryDevices(){
  try{
    const key=ucrRecoveryDeviceKey();
    const value=key?JSON.parse(sessionStorage.getItem(key)||"null"):null;
    if(!value||typeof value.mic!=="boolean"||typeof value.video!=="boolean"||
       typeof value.audioId!=="string"||typeof value.videoId!=="string")return null;
    return value;
  }catch(_){return null;}
}
function ucrRememberRecoveryDevices(){
  try{
    const key=ucrRecoveryDeviceKey();
    if(!key||!localStream)return;
    const audio=localStream.getAudioTracks()[0],video=localStream.getVideoTracks()[0];
    const previous=ucrReadRecoveryDevices();
    const micOn=!!audio?.enabled,cameraOn=!!video?.enabled;
    sessionStorage.setItem(key,JSON.stringify({
      mic:micOn,video:cameraOn,
      // Only an explicit user choice is remembered: "" = follow the system default.
      audioId:typeof ucrMicExplicitId==="string"?ucrMicExplicitId:"",
      videoId:video?.getSettings?.().deviceId||previous?.videoId||ui.camera.value||""
    }));
    // A successful explicit in-call change survives a same-tab reconnect.
    // Never change global defaults or inherit another call's opt-in.
    const handoff=JSON.parse(sessionStorage.getItem("ucrFirstPartyJoinPrefs")||"null");
    if(handoff?.callId&&handoff.callId===sessionStorage.getItem("ucrFirstPartyDirectCall"))
      sessionStorage.setItem("ucrFirstPartyJoinPrefs",JSON.stringify({
        callId:handoff.callId,mic:micOn,video:cameraOn,relayOnly:handoff.relayOnly!==false
      }));
  }catch(_){}
}
async function capturePermittedMedia(audio,video,isCurrent){
  try{
    return {stream:await ucrGetUserMedia({audio,video},isCurrent),audioOnlyFallback:false};
  }catch(error){
    if(!audio||!video||
       !["NotFoundError","NotReadableError","OverconstrainedError",
         "DevicesNotFoundError","TrackStartError"].includes(error?.name)){
      throw error;
    }
    // A pending camera permission request may reject after Leave/revocation.
    // Never start a second device capture after the session loses ownership.
    if(!isCurrent())throw new Error("Media capture authorization changed while device access was pending");
    // Canonical policy must already authorize audio. No second user action
    // is needed; the same protected media adapter receives an audio-only stream.
    return {stream:await ucrGetUserMedia({audio,video:false},isCurrent),audioOnlyFallback:true};
  }
}
async function ensureLocalMedia(force=false){
  const early=typeof earlyLocalCapture!=="undefined"&&earlyLocalCapture;
  if(!mediaActive&&!early)throw new Error("Conference media is not admitted yet");
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)throw new Error("Camera/microphone access is unavailable in this browser");
  if(localStream&&!force)return localStream;
  // The room click may already be opening this document's camera. Wait for
  // that stream. If it was cancelled or failed, capture once more.
  if(typeof localMediaPromise!=="undefined"&&localMediaPromise&&!force){
    const pending=localMediaPromise;
    await pending;
    if(localStream&&!force)return localStream;
    if(localMediaPromise===pending)localMediaPromise=null;
  }
  if(localStream&&!force)return localStream;
  const run=captureLocalMedia(force);
  if(typeof localMediaPromise==="undefined")return run;
  localMediaPromise=run;
  try{return await run;}finally{if(localMediaPromise===run)localMediaPromise=null;}
}
async function captureLocalMedia(force){
  if(force&&localStream){ucrStopDenoise();localStream.getTracks().forEach(track=>track.stop());localStream=null;}
  const audioAllowed=policyAllows("audio"),cameraAllowed=policyAllows("camera");
  const recovery=typeof ucrReadRecoveryDevices==="function"?ucrReadRecoveryDevices():null;
  const choices=plConsumerPrefs();
  const preferred=recovery&&choices.fromHandoff?
    {mic:recovery.mic&&choices.mic,video:recovery.video&&choices.video}:recovery||choices;
  const requestAudio=audioAllowed&&preferred.mic,requestCamera=cameraAllowed&&preferred.video;
  if(!requestAudio&&!requestCamera){
    localStream=new MediaStream();ui.localVideo.srcObject=localStream;refreshLocalMediaControls();return localStream;
  }
  const videoId=recovery?.videoId||ui.camera.value;
  const generation=mediaCaptureGeneration;
  const audioEpoch=ucrDeviceSwitch.audio.epoch,cameraEpoch=ucrDeviceSwitch.camera.epoch;
  const captureCurrent=()=>generation===mediaCaptureGeneration&&sessionActive&&
    (!requestAudio||audioEpoch===ucrDeviceSwitch.audio.epoch)&&
    (!requestCamera||cameraEpoch===ucrDeviceSwitch.camera.epoch)&&
    (mediaActive||(typeof earlyLocalCapture!=="undefined"&&earlyLocalCapture))&&
    audioAllowed===policyAllows("audio")&&cameraAllowed===policyAllows("camera")&&!localStream;
  if(!captureCurrent())throw new Error("Media capture authorization changed before device access");
  // Removed hardware falls back to the system default; mute and policy never do.
  if(recovery&&typeof recovery.audioId==="string")ucrMicExplicitId=recovery.audioId;
  const requestedMic=ucrMicExplicitId;
  if(requestAudio&&requestedMic){
    const validatedMic=await ucrValidatedMicId(requestedMic);
    if(!captureCurrent()||ucrMicExplicitId!==requestedMic)
      throw new Error("Media capture authorization changed while validating microphone");
    ucrMicExplicitId=validatedMic;
  }else if(requestAudio&&ucrSystemDefaultMic===null&&navigator.mediaDevices?.enumerateDevices){
    // One enumeration per page, only until it has ids: decides exact "default".
    try{ucrNoteSystemDefaultMic(await navigator.mediaDevices.enumerateDevices());}catch(_){}
    if(!captureCurrent()||ucrMicExplicitId!==requestedMic)
      throw new Error("Media capture authorization changed while enumerating microphones");
  }
  const audio=requestAudio?preferredMicCapture(ucrMicExplicitId):false;
  const video=requestCamera?preferredCameraCapture(videoId):false;
  if(video&&recovery?.videoId&&typeof video==="object")video.deviceId={ideal:videoId};
  if(!captureCurrent())throw new Error("Media capture authorization changed before device access");
  const capture=await capturePermittedMedia(audio,video,captureCurrent);
  const captured=capture.stream;
  // Permission prompts can outlive Leave, admission withdrawal and a peer
  // replacement. Never publish or retain a track from a stale capture.
  if(!captureCurrent()){
    captured.getTracks().forEach(track=>track.stop());
    throw new Error("Media capture authorization changed while device access was pending");
  }
  localStream=captured;ui.localVideo.srcObject=captured;
  if(typeof ucrRememberRecoveryDevices==="function")ucrRememberRecoveryDevices();
  if(capture.audioOnlyFallback){
    ui.status.textContent="Camera unavailable; continuing the protected audio call automatically.";
  }
  refreshLocalMediaControls();
  // enumerateDevices is UI housekeeping, not a prerequisite for already
  // authorized getUserMedia. Awaiting it holds the first SDP/ICE handshake.
  void refreshDevices().then(devices=>devices&&localStream===captured&&ucrEnsureSystemDefaultMic(devices)).catch(()=>{});
  return localStream;
}
async function ensureLocalTrack(kind){
  return queueLocalDevice(kind,true);
}
async function openMissingLocalTrack(kind,slot,epoch){
  if(!sessionActive||!mediaActive||!policyAllows(kind))return null;
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)throw new Error("Media capture is unavailable in this browser");
  if(!localStream){localStream=new MediaStream();ui.localVideo.srcObject=localStream;}
  const existing=kind==="audio"?localStream.getAudioTracks()[0]:localStream.getVideoTracks()[0];
  if(existing&&existing.readyState==="live")return existing;
  if(existing){localStream.removeTrack(existing);existing.stop();}
  const saved=typeof ucrReadRecoveryDevices==="function"?ucrReadRecoveryDevices():null;
  const constraint=ucrCaptureConstraint(kind);
  if(kind!=="audio"){
    const savedId=saved?.videoId;
    if(!ui.camera.value&&savedId&&constraint&&typeof constraint==="object")constraint.deviceId={ideal:savedId};
  }
  const generation=mediaCaptureGeneration,ownerStream=localStream;
  const current=()=>slot.epoch===epoch&&generation===mediaCaptureGeneration&&sessionActive&&mediaActive&&
    policyAllows(kind)&&localStream===ownerStream;
  const captured=await ucrGetUserMedia(kind==="audio"?{audio:constraint,video:false}:{audio:false,video:constraint},current);
  if(!current()){
    captured.getTracks().forEach(track=>track.stop());
    throw new Error("Media track authorization changed while device access was pending");
  }
  const track=kind==="audio"?captured.getAudioTracks()[0]:captured.getVideoTracks()[0];
  if(!track){captured.getTracks().forEach(value=>value.stop());throw new Error("Requested media device returned no track");}
  localStream.addTrack(track);
  for(const extra of captured.getTracks()){if(extra!==track)extra.stop();}
  try{await ucrPublishLocalTracks(kind);}
  catch(error){
    ownerStream.removeTrack(track);
    if(track.readyState!=="ended")track.stop();
    if(current())await ucrPublishLocalTracks(kind).catch(()=>{});
    throw error;
  }
  if(!current())return null;
  await refreshDevices().catch(()=>{});
  if(!current())return null;
  refreshLocalMediaControls();
  if(kind==="audio"&&sessionActive&&mediaActive)startActiveSpeakerMonitoring().catch(()=>{});
  return track;
}
// Canonical local-device owner for BOTH media transports.
// - "Which local track does each transport publish" has one answer:
//   ucrPublishLocalTracks() binds the current localStream track to every live
//   native-RTP sender (replaceTrack keeps the sender's encoded E2EE transform:
//   the transform belongs to the RTCRtpSender, not to the track) AND to the
//   DataChannel endpoint sources.
// - Device switches are serialized per kind and last-wins (a generation
//   token per request); a superseded capture is stopped, never published.
// - Make-before-break: the old device keeps sending until the new track is
//   captured AND attached; it is stopped only after that. If the new capture
//   fails the call keeps the old device. Only a device that cannot be opened
//   twice (NotReadableError/AbortError while the old one is live, typical
//   for some Windows drivers) falls back to break-before-make.
const ucrDeviceSwitch={
  audio:{seq:0,epoch:0,rollback:null,chain:Promise.resolve(),count:0,failures:0,superseded:0,breakBeforeMake:0,lastResult:"none",lastMs:null,lastAt:0},
  camera:{seq:0,epoch:0,rollback:null,chain:Promise.resolve(),count:0,failures:0,superseded:0,breakBeforeMake:0,lastResult:"none",lastMs:null,lastAt:0}
};
// A make-before-break switch holds a live rollback track outside localStream.
// Revoke both ownership and pending work synchronously, even if replaceTrack
// or a browser permission prompt never settles. Transport resets keep capture.
function retireDeviceSwitch(kind){
  const slot=ucrDeviceSwitch[kind];
  ++slot.epoch;++slot.seq;
  slot.chain=Promise.resolve();
  const previous=slot.rollback;
  slot.rollback=null;
  if(previous&&previous.readyState!=="ended")previous.stop();
}
function ucrLocalTrackFor(kind){
  if(!localStream)return null;
  return (kind==="audio"?localStream.getAudioTracks()[0]:localStream.getVideoTracks()[0])||null;
}
function ucrCaptureConstraint(kind){
  if(kind==="audio")return preferredMicCapture(ucrMicExplicitId);
  return preferredCameraCapture(ui.camera.value);
}
function ucrNativeRtpTransceivers(kind){
  if(!ucrNativeRtpMode||!peer||!peer.__ucrNativeRtpTransforms)return [];
  return peer.getTransceivers().filter(t=>t.receiver.track?.kind===kind&&!t.stopped&&t.direction!=="stopped"&&
    (peer.__ucrScreenMid==null||t.mid!==peer.__ucrScreenMid));
}
async function ucrPublishLocalTracks(kind){
  const rtpKind=kind==="audio"?"audio":"video";
  const track=ucrLocalTrackFor(rtpKind);
  let rtpSenders=0;
  const owner=typeof peer==="undefined"?null:peer;
  for(const transceiver of ucrNativeRtpTransceivers(rtpKind)){
    // Also queue a raw replacement when the previous worklet is still
    // attaching and sender.track has not yet changed.
    const attaching=owner?.__ucrMicBinding;
    const published=rtpKind==="audio"?ucrNativeMicrophoneTrack(track):track;
    if(transceiver.sender.track!==published||attaching?.input!==track&&attaching?.sender===transceiver.sender)
      await transceiver.sender.replaceTrack(published);
    if(rtpKind==="audio"&&typeof ucrBindDenoise==="function"&&owner===peer&&track===ucrLocalTrackFor("audio"))
      ucrBindDenoise(owner,transceiver.sender,track);
    rtpSenders++;
    if(track&&!/send/.test(transceiver.currentDirection||transceiver.direction||""))
      ucrRecordDiagnostic("Native RTP "+rtpKind+" sender is "+(transceiver.currentDirection||transceiver.direction)+"; publication needs renegotiation","webrtc");
  }
  if(e2eeChannel&&e2eeChannel.readyState==="open"){
    const adapter=e2eeAdapter();if(adapter&&typeof adapter.updateSources==="function")await syncEndpointMediaSources();
  }
  return rtpSenders;
}
function replaceLocalTrack(kind){
  return queueLocalDevice(kind,false);
}
function queueLocalDevice(kind,onlyMissing){
  const slot=ucrDeviceSwitch[kind],epoch=slot.epoch,lifecycle=sessionLifecycleGeneration;
  const seq=onlyMissing?slot.seq:++slot.seq;
  const run=slot.chain.then(()=>{
    if(epoch!==slot.epoch||lifecycle!==sessionLifecycleGeneration){slot.superseded++;return null;}
    if(onlyMissing)return openMissingLocalTrack(kind,slot,epoch);
    return ucrSwitchLocalDevice(kind,seq);
  });
  slot.chain=run.catch(()=>{});
  return run;
}
async function ucrSwitchLocalDevice(kind,seq){
  const slot=ucrDeviceSwitch[kind];
  if(seq!==slot.seq){slot.superseded++;return;}
  if(!sessionActive||!mediaActive||!policyAllows(kind))return;
  if(!navigator.mediaDevices||!navigator.mediaDevices.getUserMedia)throw new Error("Media capture is unavailable in this browser");
  if(!localStream)return openMissingLocalTrack(kind,slot,slot.epoch);
  const started=performance.now(),label=kind==="audio"?"Microphone":"Camera";
  const owner=localStream,generation=sessionLifecycleGeneration,epoch=slot.epoch;
  let old=ucrLocalTrackFor(kind==="audio"?"audio":"video");
  let wasEnabled=old?old.enabled:true;
  const current=()=>epoch===slot.epoch&&generation===sessionLifecycleGeneration&&sessionActive&&mediaActive&&
    policyAllows(kind)&&localStream===owner;
  const request=()=>ucrGetUserMedia(kind==="audio"?{audio:ucrCaptureConstraint("audio"),video:false}:{audio:false,video:ucrCaptureConstraint("camera")},()=>seq===slot.seq&&current());
  let captured;
  try{
    captured=await request();
  }catch(error){
    const busy=error&&(error.name==="NotReadableError"||error.name==="AbortError");
    if(!busy||!old||old.readyState!=="live"||seq!==slot.seq||!current()){
      slot.failures++;slot.lastResult="capture-failed:"+(error&&error.name||"error");
      ucrRecordDiagnostic(label+" switch failed ("+(error&&error.name||"error")+"); previous device kept","media");
      throw error;
    }
    // The driver cannot open a second stream: release the old device first.
    slot.breakBeforeMake++;
    wasEnabled=old.enabled;
    owner.removeTrack(old);old.stop();old=null;
    try{captured=await request();}
    catch(retry){
      slot.failures++;slot.lastResult="capture-failed:"+(retry&&retry.name||"error");
      ucrRecordDiagnostic(label+" switch failed after releasing the previous device ("+(retry&&retry.name||"error")+")","media");
      if(current()){
        await ucrPublishLocalTracks(kind).catch(()=>{});
        refreshLocalMediaControls();
      }
      throw retry;
    }
  }
  const track=kind==="audio"?captured.getAudioTracks()[0]:captured.getVideoTracks()[0];
  for(const extra of captured.getTracks()){if(extra!==track)extra.stop();}
  if(!track){slot.failures++;slot.lastResult="no-track";throw new Error("Requested media device returned no track");}
  if(seq!==slot.seq||!current()){
    track.stop();slot.superseded++;
    if(!old&&localStream===owner)await ucrPublishLocalTracks(kind).catch(()=>{});
    return;
  }
  track.enabled=old?old.enabled:wasEnabled;
  if(old){slot.rollback=old;localStream.removeTrack(old);}
  localStream.addTrack(track);
  let rtpSenders=0;
  const publishingPeer=peer;
  try{
    rtpSenders=await ucrPublishLocalTracks(kind);
  }catch(error){
    if(current()&&peer!==publishingPeer){
      try{rtpSenders=await ucrPublishLocalTracks(kind);}
      catch(retry){if(current()&&peer&&peer.connectionState!=="closed"){
        owner.removeTrack(track);track.stop();
        if(old&&old.readyState==="live"){old.enabled=track.enabled;owner.addTrack(old);}
        await ucrPublishLocalTracks(kind).catch(()=>{});
        throw retry;
      }}
    }else{
    // Roll back to the previous, still-live device: never leave the call
    // publishing nothing because a switch half-completed.
    owner.removeTrack(track);if(track.readyState!=="ended")track.stop();
    if(current()){
      if(old&&old.readyState==="live"){old.enabled=track.enabled;owner.addTrack(old);}
      await ucrPublishLocalTracks(kind).catch(()=>{});
    }else if(old&&old.readyState!=="ended")old.stop();
    slot.failures++;slot.lastResult="attach-failed";
    ucrRecordDiagnostic(label+" switch attach failed; previous device kept","media");
    throw error;
    }
  }finally{
    if(slot.rollback===old)slot.rollback=null;
  }
  if(old&&old.readyState!=="ended")old.stop();
  if(!current()){
    owner.removeTrack(track);
    if(track.readyState!=="ended")track.stop();
    slot.superseded++;
    return;
  }
  if(typeof ucrRememberRecoveryDevices==="function")ucrRememberRecoveryDevices();
  slot.count++;slot.lastResult="ok";slot.lastMs=Math.round(performance.now()-started);slot.lastAt=Date.now();
  ucrRecordDiagnostic(label+" switched device="+ucrShortHash(track.getSettings?.().deviceId)+" rtpSenders="+rtpSenders+" in "+slot.lastMs+"ms","media");
  await refreshDevices().catch(()=>{});refreshLocalMediaControls();
  if(kind==="audio"&&sessionActive&&mediaActive)startActiveSpeakerMonitoring().catch(()=>{});
}
async function refreshDevices(){
  const lifecycle=sessionLifecycleGeneration,owner=localStream,choice=ucrMicExplicitId;
  if(!navigator.mediaDevices||!navigator.mediaDevices.enumerateDevices)return;
  const devices=await navigator.mediaDevices.enumerateDevices();
  if(lifecycle!==sessionLifecycleGeneration||owner!==localStream||choice!==ucrMicExplicitId)return;
  if(typeof ucrNoteSystemDefaultMic==="function")ucrNoteSystemDefaultMic(devices);
  const saved=typeof ucrReadRecoveryDevices==="function"?ucrReadRecoveryDevices():null;
  // The select shows the user's CHOICE ("" = system default), not whatever
  // device a capture landed on - otherwise an implicit device looks chosen.
  ucrMicExplicitId=ucrResolveMicId(ucrMicExplicitId,devices);
  const selectedMic=ucrMicExplicitId,
    selectedCamera=localStream?.getVideoTracks()[0]?.getSettings?.().deviceId||saved?.videoId||ui.camera.value;
  // The built-in option already represents the same browser default alias.
  fillDevices(ui.mic,devices.filter(d=>d.kind==="audioinput"&&d.deviceId!=="default"),tr("defaultMicrophone"),selectedMic);
  fillDevices(ui.camera,devices.filter(d=>d.kind==="videoinput"),tr("defaultCamera"),selectedCamera);
  return devices;
}
async function handleMediaDeviceChange(){
  const lifecycle=sessionLifecycleGeneration,owner=localStream;
  const current=()=>sessionActive&&mediaActive&&owner&&owner===localStream&&lifecycle===sessionLifecycleGeneration;
  try{
    const devices=await refreshDevices();
    if(!devices||!current())return;
    const audio=localStream.getAudioTracks()[0],video=localStream.getVideoTracks()[0];
    if(policyAllows("audio")&&audio&&audio.readyState==="live"&&ucrMicNeedsFollow(audio,devices))
      await replaceLocalTrack("audio");
    else if(policyAllows("audio")&&audio&&audio.readyState==="ended")await replaceLocalTrack("audio");
    if(!current())return;
    if(policyAllows("camera")&&video&&video.readyState==="ended")await replaceLocalTrack("camera");
    refreshLocalMediaControls();
  }catch(e){
    if(current())ui.status.textContent="Media device change failed: "+e.message;
  }
}
// devicechange: the live microphone must be the user's choice, or - without
// one - the CURRENT system default (headset plugged in, OS default changed).
// Chrome keeps an open "default" track on the old physical device.
function ucrMicNeedsFollow(track,devices){
  const settings=track?.getSettings?.()||{};
  const inputs=(devices||[]).filter(d=>d&&d.kind==="audioinput"&&d.deviceId);
  if(!inputs.length)return false;
  if(ucrMicExplicitId)return settings.deviceId!==ucrMicExplicitId;
  const def=inputs.find(d=>d.deviceId==="default");
  if(!def)return false;
  if(settings.deviceId==="default"&&!settings.groupId)return false;
  if(def.groupId&&settings.groupId&&def.groupId===settings.groupId)return false;
  if(typeof ucrRecordDiagnostic==="function")ucrRecordDiagnostic("System default microphone changed; following it","media");
  return true;
}
function fillDevices(select,devices,fallback,selected){
  select.textContent="";
  const first=document.createElement("option");first.value="";first.textContent=fallback;select.appendChild(first);
  devices.forEach((device,index)=>{const option=document.createElement("option");option.value=device.deviceId;option.textContent=device.label||fallback+" "+(index+1);select.appendChild(option);});
  if([...select.options].some(option=>option.value===selected))select.value=selected;
}
function applyToggleLabels(){
  const audio=localStream&&localStream.getAudioTracks()[0],video=localStream&&localStream.getVideoTracks()[0];
  ui.micToggle.textContent=!policyAllows("audio")?tr("microphoneUnavailable"):audio?(audio.enabled?tr("muteMicrophone"):tr("unmuteMicrophone")):tr("startMicrophone");
  ui.cameraToggle.textContent=!policyAllows("camera")?tr("cameraUnavailable"):video?(video.enabled?tr("turnCameraOff"):tr("turnCameraOn")):tr("startCamera");
}
function stopLocalCapture(){
  if(typeof ucrStopDenoise==="function")ucrStopDenoise();
  retireDeviceSwitch("audio");retireDeviceSwitch("camera");
  ++mediaCaptureGeneration;
  if(typeof roomGestureEpoch==="number")roomGestureEpoch++;
  if(typeof earlyLocalCapture!=="undefined")earlyLocalCapture=false;
  if(typeof localMediaPromise!=="undefined")localMediaPromise=null;
  if(localStream){localStream.getTracks().forEach(track=>track.stop());localStream=null;}
  ui.localVideo.srcObject=null;
}
function teardownPeer(options){
  if(typeof ucrRetireStandbyForTeardown==="function")ucrRetireStandbyForTeardown(peer);
  peer?.__ucrIceVerifyWake?.();
  peer?.__ucrStopDeviceGuards?.();
  if(sessionActive&&mediaActive&&localStream)ucrDetachDenoiseSender();
  else if(typeof ucrStopDenoise==="function")ucrStopDenoise();
  // An SDP failure retires only that unready peer. Its admission owner must
  // still observe the rejection, including 401/403, after concurrent MLS work.
  if(!options?.failedNegotiation){
    ++mediaCaptureGeneration;
    if(restarting!==options?.recovery)restarting=false;
  }
  if(options&&options.keepAdapter===true&&sessionActive&&e2eeAdapterStarted&&(mediaActive||suspendDirectNetworkMedia.generation===sessionLifecycleGeneration))
    {
      // SFU acknowledgement belongs to the retired transport, not MLS.
      resetReceiveRoster();
      detachE2eeChannel();
    }
  else closeE2eeTransport();
  if(typeof ucrShowRelayRoute==="function")ucrShowRelayRoute(null);
  if(peer){peer.onicecandidate=null;peer.ontrack=null;peer.ondatachannel=null;peer.onconnectionstatechange=null;if(peer.__ucrSession)peer.__ucrSession.close();else peer.close();peer=null;}
  ucrNativeRtpFrameLoop++;if(ucrNativeRtpAudio)ucrNativeRtpAudio.srcObject=null;
  if(typeof ucrNativeAudioPlayAttempt!=="undefined")ucrNativeAudioPlayAttempt=null;
  remoteStream=null;ui.remoteVideo.srcObject=null;ui.webrtcState.textContent="Idle";
  const note=typeof document!=="undefined"&&document.getElementById?.("ucr-remote-video-note");
  if(note){note.hidden=true;note.textContent="";}
}
async function closeServerPeer(keepalive=false,retiredOfferId=null,retiredClaims=null,retiredToken=null){
  // Only an offer's owner can retire that attempt. An absent token must not
  // issue a session-wide close that could erase a new peer in another tab.
  const offerId=retiredOfferId||startWebRtc.offerId;
  if((!sessionActive&&!retiredOfferId)||!offerId)return;
  // The original offer owner, not a later session's mutable global token,
  // authorizes cleanup after Leave, renewal, or a competing Join.
  const owner=startWebRtc.offerOwner?.offerId===offerId?startWebRtc.offerOwner:null;
  const closeClaims=retiredClaims||owner?.claims;
  const closeToken=retiredToken??owner?.token;
  if(!closeClaims||!closeToken){
    ucrRecordDiagnostic("WebRTC close refused: original offer authority missing","webrtc");
    return;
  }
  try{
    await api("/v1/realtime/webrtc/close",{...closeClaims,offer_id:offerId},undefined,keepalive,closeToken);
    if(!UcrTransportLegOwner.retire(startWebRtc,owner,{offerId,claims:closeClaims,token:closeToken,confirmed:true})&&startWebRtc.offerId)return "superseded";
  }catch(error){
    const message=String(error?.message||error);
    const denied=[401,403].includes(error?.status)||
      /\b401\b|\b403\b|unauthorized|forbidden/i.test(message);
    const missing=error?.status===404||/\b404\b|not_found|offer_not_found/i.test(message);
    if(denied||missing){
      // The revoked local offer is fenced immediately, but provider closure
      // remains the responsibility of canonical server Leave/cleanup.
      if(!UcrTransportLegOwner.retire(startWebRtc,owner,{offerId,claims:closeClaims,token:closeToken,confirmed:missing})&&startWebRtc.offerId){
        ucrRecordDiagnostic("WebRTC close superseded by current transport","webrtc");
        return "superseded";
      }
      ucrRecordDiagnostic(denied
        ?"WebRTC close denied; canonical provider cleanup required"
        :"WebRTC offer already retired on close","webrtc");
      if(denied)return "authorization_denied";
    }else{
      const detail=error?.name==="TimeoutError"||error?.name==="AbortError"?"signal timed out":message;
      ucrRecordDiagnostic("WebRTC close failed: "+ucrDiagnosticReason(detail),"webrtc");
      return "retry";
    }
  }
}
function scheduleWebRtcRetry(immediate=false,tunnelProbe=false){
  if(typeof peer!=="undefined"&&peer?.__ucrTunnelHold&&!tunnelProbe)return false;
  if(!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)||!navigator.onLine)return false;
  const negotiation=startWebRtc.negotiation;
  if(negotiation&&negotiation.generation===mediaCaptureGeneration){
    // Never submit an ICE restart between an initial offer and its answer.
    negotiation.retry=true;
    return false;
  }
  if(restarting)return false;
  if(webrtcRetryTimer){
    if(!immediate)return false; // repeated ICE notifications cannot postpone recovery.
    clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;
  }
  ui.webrtcState.textContent="Reconnecting";
  const delay=immediate?0:WEBRTC_RETRY_DELAYS_MS[Math.min(webrtcRecoveryAttempt,WEBRTC_RETRY_DELAYS_MS.length-1)];
  if(!immediate)webrtcRecoveryAttempt=Math.min(webrtcRecoveryAttempt+1,WEBRTC_RETRY_DELAYS_MS.length-1);
  const capture=mediaCaptureGeneration;
  webrtcRetryTimer=setTimeout(()=>{
    webrtcRetryTimer=null;
    if(capture!==mediaCaptureGeneration)return;
    if(tunnelProbe!==Boolean(typeof peer!=="undefined"&&peer?.__ucrTunnelHold))return;
    recoverWebRtc().catch(e=>{
      if(capture!==mediaCaptureGeneration||!sessionActive||!mediaActive)return;
      ui.status.textContent="Secure media reconnection failed: "+e.message;
      scheduleWebRtcRetry();
    });
  },delay);
  return true;
}
function rtcNetworkConfiguration(iceServers,mode){
  if(mode!=="secure"&&mode!=="private")throw new Error("Requested privacy mode requires unavailable infrastructure");
  if(!Array.isArray(iceServers))throw new Error("Invalid canonical ICE server configuration");
  if(mode==="private"){
    iceServers=iceServers.flatMap(server=>{
      const urls=[].concat(server?.urls||[]).filter(url=>typeof url==="string"&&/^turns?:[^\s]+$/i.test(url));
      if(!urls.length||typeof server.username!=="string"||!server.username.trim()||
         typeof server.credential!=="string"||!server.credential.trim())return [];
      return [{urls,username:server.username,credential:server.credential}];
    });
  }
  const hasTurn=iceServers.some(server=>{
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^turns?:/i.test(url));
  });
  const hasStun=iceServers.some(server=>{
    const urls=typeof server.urls==="string"?[server.urls]:server.urls;
    return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^stuns?:/i.test(url));
  });
  if(mode==="private"&&!hasTurn)throw new Error("Higher privacy requires configured TURN relay; refusing direct network fallback");
  if(mode==="secure"&&!hasTurn&&!hasStun){
    ucrRecordDiagnostic("Secure mode ICE has no STUN/TURN; only same-LAN host candidates will work","webrtc");
  }
  return {iceServers,iceTransportPolicy:mode==="private"?"relay":"all",bundlePolicy:"max-bundle",
    // Continuously gather so mobile network switches can surface new candidates.
    iceCandidatePoolSize:0};
}
// Check both signaling paths. A browser ignoring relay policy must not send
// a host/reflexive candidate (or a relay's unmasked base address) upstream.
function ucrRelayCandidate(candidate){
  if(typeof candidate!=="string"||/[\r\n]/.test(candidate))return false;
  const fields=candidate.trim().toLowerCase().split(/\s+/);
  if(!fields[0].startsWith("candidate:")||fields[6]!=="typ"||fields[7]!=="relay")return false;
  for(let i=8;i<fields.length;i+=2){
    if(fields[i]==="raddr"&&!["0.0.0.0","::"].includes(fields[i+1]))return false;
    if(fields[i]==="rport"&&fields[i+1]!=="0")return false;
  }
  return true;
}
function ucrRequireRelay(pc,sdp){
  if(pc.getConfiguration?.()?.iceTransportPolicy!=="relay"||
     (sdp&&sdp.split(/\r?\n/).some(line=>/^a=candidate:/i.test(line)&&!ucrRelayCandidate(line.slice(2)))))
    throw new Error("Higher privacy requires a relay-only local description");
}
// A restart rotates the server offer AND the local ICE username fragment.
// Browser events from the previous gather may arrive after either rotation.
// Only the current BUNDLE credentials may be signalled under the new offer.
function ucrIceCandidateCurrent(pc,candidate){
  const fragment=candidate.usernameFragment||/(?:^|\s)ufrag\s+(\S+)/i.exec(candidate.candidate)?.[1];
  if(!fragment)return true; // Older engines supply no generation identifier.
  const sdp=pc.localDescription?.sdp||"";
  return sdp.split(/\r?\n/).some(line=>line==="a=ice-ufrag:"+fragment);
}
async function ucrDrainIceCandidates(pendingCandidates,ensureOwnedPeer,sendCandidate){
  const initialCandidates=pendingCandidates.splice(0);
  for(let offset=0;offset<initialCandidates.length;offset+=4){
    ensureOwnedPeer();
    const settled=await Promise.allSettled(
      initialCandidates.slice(offset,offset+4).map(candidate=>sendCandidate(candidate)));
    ensureOwnedPeer();
    const rejected=settled.find(result=>result.status==="rejected");
    if(rejected)throw rejected.reason;
  }
}
// First-party accepted Direct Call may overlap the *server-only* ICE offer
// preparation with endpoint MLS bootstrap. Neither capture nor E2EE data
// transport is authorized by a prefetched offer. One immutable Join owner
// scopes the offer, and any abandoned offer is closed with that original owner.
function prefetchFirstPartyWebRtcOffer(){
  if(!sessionActive||mediaActive||!claims?.call_id?.startsWith("fp-m-")||startWebRtc.negotiation)return null;
  requireCanonicalMediaHostReady();
  const owner=Object.freeze({
    generation:sessionLifecycleGeneration,
    claims:Object.freeze({...body()}),
    token
  });
  const promise=api("/v1/realtime/webrtc/start",owner.claims,
    undefined,false,owner.token).then(response=>response.json()).then(offer=>{
      if(owner.generation===sessionLifecycleGeneration&&sessionActive&&
         typeof ucrRecordDiagnostic==="function")
        ucrRecordDiagnostic("WebRTC server offer received","webrtc");
      return {ok:true,offer};
    },error=>({ok:false,error}));
  return Object.freeze({owner,promise});
}
async function retirePrefetchedWebRtcOffer(prefetched){
  if(!prefetched)return;
  const result=await prefetched.promise;
  if(result.ok&&typeof result.offer?.offer_id==="string"&&
     /^[A-Za-z0-9_-]{43}$/.test(result.offer.offer_id)){
    await closeServerPeer(false,result.offer.offer_id,
      prefetched.owner.claims,prefetched.owner.token);
  }
}
// Serialize complete offer ownership, including asynchronous orphan cleanup.
// A close RPC is session-scoped and must finish before another start creates
// a replacement offer for that same participant.
async function startWebRtc(forceMedia=false,prefetchedOffer=null){
  const requestedGeneration=mediaCaptureGeneration;
  const preceding=startWebRtc.pending||Promise.resolve();
  let release;
  startWebRtc.pending=new Promise(resolve=>{release=resolve;});
  await preceding;
  const negotiation={generation:requestedGeneration,retry:false};
  try{
    if(requestedGeneration!==mediaCaptureGeneration){
      if(prefetchedOffer)await retirePrefetchedWebRtcOffer(prefetchedOffer);
      return;
    }
    startWebRtc.negotiation=negotiation;
    await startWebRtcOnce(forceMedia,prefetchedOffer);
    if(negotiation.retry&&requestedGeneration===mediaCaptureGeneration&&peer){
      if(restarting)restarting.retry=true;
      else if(webrtcNeedsPeerRebuild||peer.connectionState!=="connected"){
        startWebRtc.negotiation=null;
        scheduleWebRtcRetry();
      }
    }
  }
  finally{
    if(startWebRtc.negotiation===negotiation)startWebRtc.negotiation=null;
    release();
  }
}
async function ucrPostRemoteAnswer(payload,bearer,ensureCurrent){
  const path="/v1/realtime/webrtc/remote-description";
  ensureCurrent();
  try{
    await api(path,payload,AbortSignal.timeout(6500),false,bearer);
  }catch(error){
    ensureCurrent();
    // One exact retry only when the reply is ambiguous. Explicit rejections
    // still follow the existing retirement path, not another SDP mutation.
    if(!([408,502,503,504].includes(error?.status)||
         (error?.status==null&&["TypeError","TimeoutError","AbortError"].includes(error?.name))))throw error;
    await api(path,payload,AbortSignal.timeout(3000),false,bearer);
  }
  ensureCurrent();
}
// Only the active physical peer may bind UI, media, control and ICE. A
// pre-negotiated standby enters this same boundary after exact promotion ACK.
function ucrBindActivePeerHandlers(pc,{generation,mode,rtcConfig,startingClaims,startingToken,startingOwner,acknowledged=false}){
  let remoteDescriptionAccepted=acknowledged,pendingCandidates=[];
  const sendCandidate=async(candidate,offerId)=>{
    // ICE belongs to the grant and offer that allocated this peer, never to
    // a replacement session that happened to become current while awaiting SDP.
    if(!sessionActive||!mediaActive||peer!==pc||
       generation!==mediaCaptureGeneration)return;
    // ICE restart rotates the server's SDP-hash offer fence. Use the latest
    // fence only while this exact peer still holds the ORIGINAL grant/claims.
    const currentOwner=startWebRtc.offerOwner;
    if(!currentOwner||currentOwner.claims!==startingOwner.claims||
       (currentOwner.token!==startingToken&&currentOwner.token!==token)||
       currentOwner.offerId!==startWebRtc.offerId||currentOwner.offerId!==offerId||
       !ucrIceCandidateCurrent(pc,candidate))return;
    await api("/v1/realtime/webrtc/ice",
      {...startingClaims,offer_id:currentOwner.offerId,candidate:candidate.candidate,
       sdp_mid:candidate.sdpMid,sdp_mline_index:candidate.sdpMLineIndex},
      undefined,false,currentOwner.token);
  };
  // The initial negotiation and every restart share one SDP acknowledgement
  // boundary. A candidate from an older batch cannot borrow a later offer.
  pc.__ucrSendActiveCandidate=sendCandidate;
  pc.__ucrBeginIceGather=()=>{
    pc.__ucrRtpObservationEpoch=(pc.__ucrRtpObservationEpoch??0)+1;
    remoteDescriptionAccepted=false;
    pendingCandidates=[];
  };
  pc.__ucrAcceptIceGather=async(offerId,ensure)=>{
    ensure();
    if(startWebRtc.offerId!==offerId)throw new Error("ICE gather superseded");
    remoteDescriptionAccepted=true;
    await ucrDrainIceCandidates(pendingCandidates,ensure,candidate=>sendCandidate(candidate,offerId));
  };
  pc.ondatachannel=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||!sessionActive||!mediaActive){event.channel.close();return;}
    attachE2eeDataChannel(event.channel);
  };
  pc.ontrack=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration||!sessionActive||!mediaActive){event.track.stop();return;}
    if(ucrNativeRtpMode&&peer===pc){
      // Remote tracks appear at setRemoteDescription; the receiver E2EE
      // transforms are installed before the answer, i.e. before any media
      // can flow, and a failed installation tears this peer down.
      if(pc.__ucrScreenMid!=null&&event.transceiver?.mid===pc.__ucrScreenMid){
        const el=document.getElementById("ucr-remote-screen");
        if(el){el.srcObject=new MediaStream([event.track]);el.play?.().catch(()=>{});}
        return;
      }
      remoteStream.addTrack(event.track);
      if(event.track.kind==="video"){ui.remoteVideo.srcObject=remoteStream;ui.remoteVideo.play?.().catch(()=>{});ucrWatchNativeRtpVideo();}
      else{
        if(!ucrNativeRtpAudio){ucrNativeRtpAudio=document.createElement("audio");ucrNativeRtpAudio.autoplay=true;ucrNativeRtpAudio.hidden=true;document.body.appendChild(ucrNativeRtpAudio);}
        ucrNativeRtpAudio.onplaying=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onpause=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onvolumechange=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onended=ucrUpdateSoundControl;
        ucrNativeRtpAudio.onerror=ucrUpdateSoundControl;
        if(ucrBindNativeAudioOutputTrack(pc,event.track))ucrPlayRemoteAudio(false);
      }
      return;
    }
    event.track.stop();if(typeof e2eeAdapterReady==="undefined"||!e2eeAdapterReady)ui.status.textContent="Unexpected RTP track rejected; conference media must use endpoint E2EE transport.";};
  pc.onicecandidate=event=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    if(mode==="private"&&event.candidate&&!ucrRelayCandidate(event.candidate.candidate))return;
    if(typeof ucrIceGather!=="undefined"&&event.candidate&&event.candidate.candidate){
      const typ=(event.candidate.candidate.match(/ typ (host|srflx|prflx|relay)\b/)||[])[1];
      if(typ){
        ucrNoteLocalCandidateType(typ);
        const url=ucrSanitizeIceUrl(event.candidate.url||event.candidate.relatedAddress||"");
        const row=ucrIceGather.servers.find(item=>ucrIceUrlMatchesCandidate(item.url,event.candidate.url));
        if(row)row.gathered++;
        else if(url){
          const existing=ucrIceGather.servers.find(item=>item.url===url);
          if(existing)existing.gathered++;
        }
      }
    }
    if(!event.candidate||!sessionActive||!mediaActive||peer!==pc||
       generation!==mediaCaptureGeneration)return;
    if(!remoteDescriptionAccepted){pendingCandidates.push(event.candidate);return;}
    const candidateOwner=startWebRtc.offerOwner;
    sendCandidate(event.candidate,candidateOwner?.offerId).catch(e=>{
      if(peer===pc&&generation===mediaCaptureGeneration&&sessionActive&&mediaActive&&startWebRtc.offerOwner===candidateOwner)
        ui.status.textContent="ICE candidate rejected: "+e.message;
    });
  };
  pc.onicegatheringstatechange=()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    if(typeof ucrIceGather==="undefined")return;
    if(pc.iceGatheringState==="gathering"&&!ucrIceGather.startedAt)
      ucrIceGather.startedAt=performance.now();
    if(pc.iceGatheringState==="complete"){
      void ucrCaptureIceStats(pc);
      if(rtcConfig.iceTransportPolicy==="relay"&&ucrIceGather.firstRelayMs===null){
        // Relay policy is the enforcement owner. Do not close on a stale or
        // incomplete stats snapshot; ordinary ICE failure uses canonical retry.
        ucrRecordDiagnostic("Mandatory TURN gather completed without observed relay","webrtc");
        ui.status.textContent="Повышенная приватность требует TURN. Прямой маршрут запрещён.";
      }
    }
  };
  pc.onconnectionstatechange=()=>{
    if(peer!==pc||generation!==mediaCaptureGeneration)return;
    void ucrCaptureIceStats(pc);
    const state=pc.connectionState;ui.webrtcState.textContent=state||"Connecting";
    if(state==="connected"){
      const wasConnected=pc.__ucrEverConnected===true;
      pc.__ucrEverConnected=true;
      if(wasConnected&&ucrNativeRtpMode){window.ucrRequestRemoteVideoKeyframe?.();ucrArchiveDiagnostics("transport-reconnected",true);}
      if(ucrMediaActivationStage==="ICE_CONNECTING")ucrSetMediaActivationStage("ICE_CONNECTED");
      ucrRecordDiagnostic("WebRTC ICE connected","webrtc");
      if(webrtcRetryTimer&&!webrtcNeedsPeerRebuild){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
      ui.state.textContent=restarting?.ice?"Reconnecting":e2eeAdapterReady?(typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected"):"Securing";
      if(restarting?.ice){
        ui.webrtcState.textContent="Reconnecting";
        ui.status.textContent="Verifying encrypted media after ICE restart.";
      }else{
        ui.status.textContent=e2eeAdapterReady?"Encrypted media transport connected.":"WebRTC signalling connected; waiting for authorized encrypted media.";
      }
    }
    // A path that was connected and then failed did reach the relay; blame the
    // loss on what preceded it instead of reporting the relay as unreachable.
    const pausedMs=state==="failed"&&typeof ucrRecentLoopPause==="function"?ucrRecentLoopPause(30000):0;
    if(state==="failed"&&pc.__ucrEverConnected){
      const relay=pc.getConfiguration().iceTransportPolicy==="relay"?"relay-only ":"";
      if(pausedMs){
        ui.status.textContent="Media connection dropped after a local execution pause of about "+Math.round(pausedMs/1000)+" s.";
        ucrRecordDiagnostic("ICE "+relay+"connection lost after "+Math.round(pausedMs/1000)+"s local execution pause","webrtc");
      }else{
        ui.status.textContent="Media connection dropped after it was established (network change or relay lost).";
        ucrRecordDiagnostic("ICE "+relay+"connection lost after connect","webrtc");
      }
    }else if(state==="failed"&&pc.getConfiguration().iceTransportPolicy==="relay"){
      ui.status.textContent="Private mode could not reach the TURN relay. Check the relay or switch privacy mode to secure.";
      ucrRecordDiagnostic("Relay-only ICE failed (TURN unreachable)","webrtc");
    }else if(state==="failed"){
      const cfg=pc.getConfiguration();
      const servers=Array.isArray(cfg.iceServers)?cfg.iceServers:[];
      const hasTurn=servers.some(server=>{
        const urls=typeof server.urls==="string"?[server.urls]:server.urls;
        return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^turns?:/i.test(url));
      });
      const hasStun=servers.some(server=>{
        const urls=typeof server.urls==="string"?[server.urls]:server.urls;
        return Array.isArray(urls)&&urls.some(url=>typeof url==="string"&&/^stuns?:/i.test(url));
      });
      if(!hasTurn&&!hasStun){
        ui.status.textContent="ICE failed with only host candidates. Cross-network (phone↔PC) calls need STUN/TURN (UDP + TCP, preferably turns:443).";
        ucrRecordDiagnostic("ICE failed without STUN/TURN servers","webrtc");
      }else if(!hasTurn){
        ui.status.textContent="ICE failed after STUN. Carrier/symmetric NAT often needs TURN (UDP + TCP/TLS 443).";
        ucrRecordDiagnostic("ICE failed with STUN but no TURN","webrtc");
      }
    }
    if(state==="failed"||state==="disconnected"||state==="closed"){
      if(state!=="closed"&&pc.__ucrEverConnected&&pc.__ucrEnterTunnel)pc.__ucrEnterTunnel();
      else scheduleWebRtcRetry(state==="failed");
    }
  };
}
async function ucrAttachActiveNativeTracks(pc,ensureOwnedPeer){
  for(const transceiver of pc.getTransceivers()){
    const kind=transceiver.receiver.track?.kind;
    if(kind!=="audio"&&kind!=="video")continue;
    if(pc.__ucrScreenMid!=null&&transceiver.mid===pc.__ucrScreenMid){
      // Separate screen sender: sendrecv only when policy allows it; an
      // active share (e.g. across a peer rebuild) is re-attached here.
      transceiver.sender.__ucrScreen=true;
      const screenAllowed=policyAllows("screen");
      const screen=screenAllowed?(screenStream?.getVideoTracks()[0]||null):null;
      transceiver.direction=screenAllowed?"sendrecv":"recvonly";
      if(screen){try{screen.contentHint="detail";}catch(_){}await transceiver.sender.replaceTrack(screen);ensureOwnedPeer();}
      continue;
    }
    const track=ucrLocalTrackFor(kind);
    // A permitted kind stays sendrecv even without a track (sender with
    // a null track sends nothing). A later microphone/camera start or
    // device switch is then one replaceTrack, never a renegotiation.
    transceiver.direction=track||policyAllows(kind==="audio"?"audio":"camera")?"sendrecv":"recvonly";
    if(track){await transceiver.sender.replaceTrack(kind==="audio"?ucrNativeMicrophoneTrack(track):track);ensureOwnedPeer();}
    if(kind==="audio"&&typeof ucrBindDenoise==="function")ucrBindDenoise(pc,transceiver.sender,track);
  }
}
async function startWebRtcOnce(forceMedia=false,prefetchedOffer=null){
  if(!sessionActive||!mediaActive||!navigator.onLine){
    if(prefetchedOffer)await retirePrefetchedWebRtcOffer(prefetchedOffer);
    return;
  }
  if(startWebRtc.retireEndpointMls){
    startWebRtc.retireEndpointMls=false;
    retireEndpointMlsState();
  }
  const mode=ui.joinedPrivacyMode??ui.privacyMode.value;
  if(mode==="maximum")throw new Error("Independent privacy relay is not configured");
  // Reject missing canonical trust before reading a grant or allocating an offer.
  // The preflight must remain earlier than body() even in isolated SDK tests.
  requireCanonicalMediaHostReady();
  const generation=mediaCaptureGeneration;
  // Bind cleanup to the exact grant that allocated this WebRTC offer. A late
  // start response after Leave must not inherit a replacement grant/token.
  const startingClaims=body(),startingToken=token;
  const ensureCurrent=()=>{
    if(generation!==mediaCaptureGeneration||!sessionActive||!mediaActive||!navigator.onLine){
      throw new Error("WebRTC start cancelled by conference media teardown");
    }
  };
  // Network/privacy validation precedes browser device permissions.
  let offer,rtcConfig,serverPeerOpened=false,startingOwner=null;
  try{
    ucrSetMediaActivationStage("WEBRTC_OFFER");
    if(prefetchedOffer){
      const result=await prefetchedOffer.promise;
      const original=prefetchedOffer.owner;
      const matches=original.generation===sessionLifecycleGeneration&&
        original.token===startingToken&&
        JSON.stringify(original.claims)===JSON.stringify(startingClaims);
      if(!result.ok&&matches&&[401,403].includes(result.error?.status))throw result.error;
      if(result.ok&&matches){
        serverPeerOpened=true;
        offer=result.offer;
      }else if(result.ok){
        // Never let a stale prefetch allocate an unowned peer. Close it using
        // its own original signed claims, not the replacement session.
        await retirePrefetchedWebRtcOffer(prefetchedOffer);
      }
    }
    if(!serverPeerOpened){
      const response=await api("/v1/realtime/webrtc/start",startingClaims,
        undefined,false,startingToken);
      serverPeerOpened=true;
      offer=await response.json();
      if(generation===mediaCaptureGeneration&&sessionActive&&
         typeof ucrRecordDiagnostic==="function")
        ucrRecordDiagnostic("WebRTC server offer received","webrtc");
    }
    if(!offer||typeof offer.offer_id!=="string"||!/^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      throw new Error("Canonical WebRTC offer is missing its transport attempt identity");
    }
    // A revoked or replaced grant may receive a successful, delayed start
    // response. Do not install its offer as the current peer owner.
    ensureCurrent();
    startWebRtc.conflict=null;
    UcrTransportLegOwner.install(startWebRtc,offer.offer_id,startingClaims,startingToken);
    startingOwner=startWebRtc.offerOwner;
    if(typeof ucrIceServerKinds==="function"){
      ucrOfferedIceKinds=ucrIceServerKinds(offer.ice_servers||[]);
      if(ucrOfferedIceKinds==="none"&&typeof ucrRecordDiagnostic==="function"){
        ucrRecordDiagnostic("WebRTC start returned no STUN/TURN; only same-LAN host candidates","webrtc");
      }
    }
    rtcConfig=rtcNetworkConfiguration(offer.ice_servers||[],mode);
    await ensureLocalMedia(forceMedia);
    ensureCurrent();
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("Local capture ready for WebRTC","webrtc");
  }catch(error){
    // Admission withdrawal invalidates physical capture, not the authenticated
    // realtime session. Close the server peer even if mediaActive was revoked.
    // Never send a stale close after a different client peer has taken ownership.
    if(serverPeerOpened&&offer&&typeof offer.offer_id==="string"&&
       /^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      // Offer-scoped close is safe even after Leave or a replacement Join.
      // Without it, a late /start response can orphan the remote provider.
      await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    }
    throw error;
  }
  let pc;
  try{
    ucrNativeRtpMode=ucrOfferUsesNativeRtp(offer.sdp);
    if(!ucrNativeRtpMode)ucrStopDenoise();
    // Chrome's encoded-transform API must be enabled at construction.
    pc=new RTCPeerConnection(ucrNativeRtpMode?{...rtcConfig,encodedInsertableStreams:true}:rtcConfig);
    pc.__ucrContinuousVoice=ucrNativeRtpMode&&startingClaims?.call_id?.startsWith("fp-m-")===true;
    if(mode==="private")ucrRequireRelay(pc);
    if(typeof ucrAttachIceGatherDiagnostics==="function")
      ucrAttachIceGatherDiagnostics(pc,rtcConfig,mode);
    if(typeof ucrInstallPathStats==="function")ucrInstallPathStats(pc);
  }catch(error){
    pc?.close();
    // The server allocated an offer, but the browser rejected peer creation.
    // No local peer owns that offer; release the server session for retry.
    await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    throw error;
  }
  peer=pc;remoteStream=new MediaStream();ui.remoteVideo.srcObject=remoteStream;
  const ensureOwnedPeer=()=>{
    ensureCurrent();
    if(peer!==pc||pc.connectionState==="closed")throw new Error("WebRTC peer retired during negotiation");
  };
  ucrBindActivePeerHandlers(pc,{generation,mode,rtcConfig,startingClaims,startingToken,startingOwner});
  try{
    ucrSetMediaActivationStage("SDP_ICE_NEGOTIATION");
    // A rebuilt peer of the same joined session starts with the voice packet
    // duration last chosen by the native RTP quality owner (local only).
    const voicePtime=typeof ucrVoiceCarriedPtime==="function"&&ucrNativeRtpMode&&offer.sdp_type==="offer"?ucrVoiceCarriedPtime():20;
    if(ucrNativeRtpMode)pc.__ucrScreenMid=ucrScreenMidOf(offer.sdp);
    const protectOpus=typeof ucrOpusProtection==="function"?sdp=>ucrOpusProtection(sdp,pc.__ucrContinuousVoice===true):sdp=>sdp;
    const offerSdp=pc.__ucrSession?pc.__ucrSession.prepareRemoteSdp(offer.sdp,voicePtime):
      protectOpus(voicePtime!==20?ucrVoicePtimeSdp(offer.sdp,voicePtime):offer.sdp);
    await pc.setRemoteDescription({type:offer.sdp_type,sdp:offerSdp});
    ensureOwnedPeer();
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC remote offer applied","webrtc");
    if(ucrNativeRtpMode){
      // Sender AND receiver E2EE transforms first; only then attach tracks.
      const module=await import("./endpoint-media/reference_browser_media_installer.js");
      ensureOwnedPeer();
      const mediaTransceivers=pc.getTransceivers().filter(t=>["audio","video"].includes(t.receiver.track?.kind));
      if(pc.__ucrScreenMid!=null&&mediaTransceivers.filter(t=>t.mid===pc.__ucrScreenMid&&t.receiver.track.kind==="video").length!==1)throw new Error("Invalid screen transceiver");
      if(mediaTransceivers.length<2||module.installUcrNativeRtpE2ee(pc,()=>peer===pc&&generation===mediaCaptureGeneration?ucrNativeRtpEndpoint():null,{screenMid:pc.__ucrScreenMid,observationScope:()=>pc.__ucrRtpObservationEpoch??0})!==mediaTransceivers.length)throw new Error("Native E2EE RTP transforms incomplete; refusing plaintext RTP");
      pc.__ucrNativeRtpTransforms=true;
      mediaArbiter=await import("./media_arbiter.js");
      ensureOwnedPeer();
      ucrStartNativeRtpHealth(pc);
      await ucrAttachActiveNativeTracks(pc,ensureOwnedPeer);
      ucrRecordDiagnostic("Native E2EE RTP transforms installed","webrtc");
    }
    const answer=await pc.createAnswer();
    ensureOwnedPeer();
    if(typeof ucrIceGather!=="undefined"&&!ucrIceGather.startedAt)ucrIceGather.startedAt=performance.now();
    await pc.setLocalDescription({type:answer.type,sdp:protectOpus(answer.sdp)});
    ensureOwnedPeer();
    // Bound the already attached direct-call camera before remote answer
    // acceptance, rather than letting it burst until the first stats tick.
    if(ucrNativeRtpMode){await window.__ucrApplyNativeCameraIntent?.(null,true);ensureOwnedPeer();}
    if(mode==="private")ucrRequireRelay(pc,pc.localDescription.sdp);
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC local answer ready","webrtc");
    await ucrPostRemoteAnswer(
      {...startingClaims,offer_id:offer.offer_id,
       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},
      startingToken,ensureOwnedPeer);
    if(typeof ucrRecordDiagnostic==="function")
      ucrRecordDiagnostic("WebRTC remote SDP accepted","webrtc");
    ucrSetMediaActivationStage("ICE_CONNECTING");
    if(pc.connectionState==="connected")ucrSetMediaActivationStage("ICE_CONNECTED");
    void ucrCaptureIceStats(pc);
    // ICE candidates are independent once the canonical SDP fence exists.
    // Serial HTTP posting held readiness behind N network round-trips.
    // Dispatch a bounded batch concurrently, await ALL completions before
    // cleanup, and keep exactly the original offer/Device authority fences.
    await pc.__ucrAcceptIceGather(offer.offer_id,ensureOwnedPeer);
    ensureOwnedPeer();
    // SDP completion must not overwrite a later ICE/DTLS state.
    ui.webrtcState.textContent=pc.connectionState||"Connecting";
  }catch(error){
    // Any failed SDP/ICE stage must release the exact server-side offer,
    // including after Leave or grant replacement. Never tear down a newer peer.
    try{
      if(peer===pc)teardownPeer({keepAdapter:true,failedNegotiation:true});
      else pc.close();
    }catch(cleanupError){
      ucrRecordDiagnostic("WebRTC local negotiation cleanup failed: "+
        ucrDiagnosticReason(String(cleanupError?.message||cleanupError)),"webrtc");
    }finally{
      await closeServerPeer(false,offer.offer_id,startingClaims,startingToken);
    }
    throw error;
  }
}
async function restartIce(){
  if(typeof peer!=="undefined"&&(peer?.__ucrStandbyRecoveryBusy||peer?.__ucrStandbyFlight?.phase()==="promoting"))return false;
  if(restarting||!sessionActive||!mediaActive||!navigator.onLine||!peer)return false;
  const generation=mediaCaptureGeneration,pc=peer;
  const previousPairId=pc.__ucrIceProof?.pairId;
  const previousPlayoutKnown=Number.isFinite(pc.__ucrIceProof?.emitted)||pc.__ucrIceProof?.emittedUncertain===true;
  let owner=startWebRtc.offerOwner;
  // An ICE restart is not a new Call or Join. It must retain the exact
  // authenticated owner of the original server-side WebRTC offer.
  if(!owner||owner.offerId!==startWebRtc.offerId)
    throw new Error("ICE restart requires the original WebRTC offer authority");
  const ensureCurrent=()=>{
    if(!sessionActive||!mediaActive||!navigator.onLine||
       generation!==mediaCaptureGeneration||peer!==pc||pc.connectionState==="closed"||
       startWebRtc.offerOwner!==owner||startWebRtc.offerId!==owner.offerId){
      throw new Error("ICE restart cancelled by conference media teardown");
    }
  };
  const attempt={ice:true};
  restarting=attempt;
  try{
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    ui.webrtcState.textContent="ICE restart";
    if(ui.state)ui.state.textContent="Reconnecting";
    // Drain the local offer BEFORE mutating the server's canonical SDP fence.
    // On a hung browser operation the recovery controller must decide whether
    // to retain live media or retire the physical peer; never overlap offers.
    if(pc.__ucrVoiceReneg){
      const voice=await ucrAwaitVoiceRenegotiation(pc);
      ensureCurrent();
      if(!voice.settled)
        throw new Error("Local voice SDP operation has not settled");
    }
    if(pc.signalingState!=="stable")
      throw new Error("Local SDP signaling is not stable");
    const response=await api("/v1/realtime/webrtc/restart",
      {...owner.claims,offer_id:owner.offerId},undefined,false,owner.token);
    const offer=await response.json();
    if(!offer||typeof offer.offer_id!=="string"||
       !/^[A-Za-z0-9_-]{43}$/.test(offer.offer_id)){
      throw new Error("ICE restart returned an invalid WebRTC offer fence");
    }
    // The live provider rotates its SDP-hash offer fence on restart. Preserve
    // the original grant/claims, but install the returned fence before SDP,
    // ICE or Leave can address the restarted transport.
    try{ensureCurrent();}
    catch(error){
      // A late response after Leave/replacement still owns a server peer.
      // Retire only its returned fence with the ORIGINAL grant, never a
      // replacement session's token or current offer.
      await closeServerPeer(false,offer.offer_id,owner.claims,owner.token);
      throw error;
    }
    owner=UcrTransportLegOwner.rotate(startWebRtc,owner,offer.offer_id);
    pc.__ucrRecoveredPath=null;
    pc.__ucrBeginIceGather?.();
    const mode=ui.joinedPrivacyMode??ui.privacyMode.value;
    const config=rtcNetworkConfiguration(offer.ice_servers||[],mode);
    ucrResetIceGather(config,mode);
    // setConfiguration must restate every construction-time field: a native
    // RTP peer is created with encodedInsertableStreams, and omitting it is an
    // "unsupported modification" that made every ICE restart throw and fall
    // back to a full peer rebuild. Only ICE servers/policy are refreshed.
    pc.setConfiguration(typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode?{...config,encodedInsertableStreams:true}:config);
    if(mode==="private")ucrRequireRelay(pc);
    ucrRecordDiagnostic("ICE restart refreshed canonical TURN configuration","webrtc");
    const voicePtime=typeof ucrVoicePtimeOf==="function"&&typeof ucrNativeRtpMode!=="undefined"&&ucrNativeRtpMode&&offer.sdp_type==="offer"?ucrVoicePtimeOf(pc.remoteDescription?.sdp):20;
    const protectOpus=typeof ucrOpusProtection==="function"?sdp=>ucrOpusProtection(sdp,pc.__ucrContinuousVoice===true):sdp=>sdp;
    const offerSdp=pc.__ucrSession?pc.__ucrSession.prepareRemoteSdp(offer.sdp,voicePtime):
      protectOpus(voicePtime!==20?ucrVoicePtimeSdp(offer.sdp,voicePtime):offer.sdp);
    await pc.setRemoteDescription({type:offer.sdp_type,sdp:offerSdp});
    ensureCurrent();
    const answer=await pc.createAnswer();
    ensureCurrent();
    await pc.setLocalDescription({type:answer.type,sdp:protectOpus(answer.sdp)});
    ensureCurrent();
    if(mode==="private")ucrRequireRelay(pc,pc.localDescription.sdp);
    await ucrPostRemoteAnswer(
      {...owner.claims,offer_id:owner.offerId,
       sdp_type:pc.localDescription.type,sdp:pc.localDescription.sdp},
      owner.token,ensureCurrent);
    await pc.__ucrAcceptIceGather?.(owner.offerId,ensureCurrent);
    ensureCurrent();
    ui.webrtcState.textContent="Reconnecting";
    ui.state.textContent="Reconnecting";
    ui.status.textContent="Verifying encrypted media after ICE restart.";
    attempt.phase="verify";
    // Snapshot AFTER negotiation: old frames cannot satisfy recovery.
    const native=pc.__ucrNativeRtpTransforms===true;
    const metrics=()=>native?{
      audioAuthenticatedFrames:pc.__ucrReadNativeRtpProgress?.()?.openedAudio,
      videoAuthenticatedFrames:pc.__ucrReadNativeRtpProgress?.()?.openedCamera,
    }:window.__ucrMediaStageMetrics||{};
    const baseline=metrics();
    let audio=Number(baseline.audioAuthenticatedFrames)||0;
    let video=Number(baseline.videoAuthenticatedFrames)||0;
    const subscribed=JSON.parse(receiveSubscriptionFingerprint||"[]");
    // A subscription refresh temporarily clears the ACK. A call that was
    // already receiving audio still needs proof from the same media kind.
    const expectAudio=subscribed.some(s=>s.media_kind===1)||
      (!subscribed.length&&Number(window.__ucrNativeRtpHealth?.audio?.inPackets)>0);
    let firstAudioProgress=null;
    const expectVideo=subscribed.some(s=>s.media_kind===2)&&!document.hidden;
    // Audio RTP counters right after negotiation tell "remote sender silent"
    // (offline / suspended peer: nothing to verify, a rebuild cannot help)
    // from "packets arrive but never authenticate" (rebuild as before).
    const rtpAudio=async()=>{
      let aIn=0,aOut=0;
      try{
        const stats=await UcrPeerStats.read(pc,500,true);if(!stats)return null;
        if(typeof claims!=="undefined"&&claims?.call_id?.startsWith("fp-m-")){
          const evidence=mediaArbiter?.audioRecoveryEvidence(pc,stats);
          return evidence&&evidence.aIn!==null&&evidence.aOut!==null?evidence:null;
        }
        // Non-direct conference transport can have multiple independent
        // audio receivers; retain its existing aggregate behavior.
        stats.forEach(r=>{
          if(r.kind==="audio"&&r.type==="inbound-rtp")aIn+=r.packetsReceived||0;
          if(r.kind==="audio"&&r.type==="outbound-rtp")aOut+=r.packetsSent||0;
        });
      }catch(_){return null;}
      return {aIn,aOut};
    };
    const rtp0=native&&expectAudio?await rtpAudio():null;
    ensureCurrent();
    const after=Date.now(),deadline=after+5000;
    let path=null,lastProof=null,probing=false,requiresPlayout=previousPlayoutKnown;
    if(native)pc.__ucrIceProof=null;
    // Route/verified stats progress can wake this attempt sooner than the
    // periodic fallback. No event is itself evidence of recovered media.
    let wake=null,pendingWake=false,nextProbeAt=after;
    const notify=()=>{pendingWake=true;wake?.();};
    const waitForProgress=async()=>{
      if(pendingWake){pendingWake=false;return;}
      await new Promise(resolve=>{
        let timer;
        const done=()=>{
          if(wake!==done)return;
          wake=null;
          if(timer!==undefined)clearTimeout(timer);
          resolve();
        };
        wake=done;
        timer=setTimeout(done,Math.min(200,Math.max(0,deadline-Date.now()),
          native&&!probing?Math.max(0,nextProbeAt-Date.now()):200));
      });
      pendingWake=false;
    };
    const iceTransports=new Set();
    pc.__ucrIceVerifyWake=notify;
    try{
    pc.addEventListener?.("iceconnectionstatechange",notify);
    pc.addEventListener?.("connectionstatechange",notify);
    // Browser support differs; retain the state events and bounded fallback
    // when the selected-pair event is unavailable.
    for(const endpoint of [...(pc.getSenders?.()||[]),...(pc.getReceivers?.()||[])])
      if(endpoint.transport?.iceTransport)iceTransports.add(endpoint.transport.iceTransport);
    for(const transport of iceTransports)
      transport.addEventListener?.("selectedcandidatepairchange",notify);
    while(Date.now()<deadline){
      ensureCurrent();
      if(typeof webrtcNeedsPeerRebuild!=="undefined"&&webrtcNeedsPeerRebuild)return false;
      const current=metrics();
      const proof=pc.__ucrIceProof;
      const routeReady=proof&&proof.at>=after&&Date.now()-proof.at<=1250&&
        (pc.iceConnectionState==="connected"||pc.iceConnectionState==="completed");
      const connected=pc.connectionState==="connected"&&e2eeAdapterReady&&(!native||routeReady);
      const audioNow=Number(current.audioAuthenticatedFrames)||0;
      const videoNow=Number(current.videoAuthenticatedFrames)||0;
      if(native){
        // Restart proof belongs to one *selected* ICE generation. Discard
        // queued old media, including a burst while the pair is in progress.
        // A selected ICE pair can stay unchanged while the inbound RTP
        // stats object/NetEq counter starts a new generation (including
        // rollback with the same stats ID). Comparing its new cumulative
        // output to the retired receiver's first total can never verify,
        // even while current protected audio is flowing. Reset BOTH media
        // baselines at this exact boundary; only later authenticated media
        // and actual new playout on the same receiver can verify the route.
        const hasPlayout=connected&&Number.isFinite(proof.emitted);
        if(hasPlayout||connected&&proof.emittedUncertain===true)requiresPlayout=true;
        const counterBoundary=connected&&lastProof&&lastProof.pairId===proof.pairId&&
          (lastProof.emittedKey!==proof.emittedKey||lastProof.emittedUncertain!==proof.emittedUncertain||
           Number.isFinite(lastProof.emitted)!==Number.isFinite(proof.emitted)||
           hasPlayout&&proof.emitted<lastProof.emitted);
        if(!connected||path?.pairId!==proof.pairId||counterBoundary){
          path=connected?proof:null;
          audio=audioNow;video=videoNow;firstAudioProgress=null;
        }
        lastProof=connected?proof:null;
        // Never block the verification deadline on a hung getStats().
        if(!probing&&Date.now()>=nextProbeAt){
          probing=true;
          nextProbeAt=Date.now()+200;
          void ucrCaptureIceStats(pc,true).finally(()=>{probing=false;});
        }
      }
      // A late burst at one poll is not sustained recovery. Require another
      // authenticated advance while connected before declaring audio back.
      if(!connected||audioNow<=audio)firstAudioProgress=null;
      else if(firstAudioProgress===null)firstAudioProgress=audioNow;
      const played=native?(Number.isFinite(path?.emitted)&&Number.isFinite(proof?.emitted)?proof.emitted>path.emitted:!requiresPlayout):true;
      const audioFlowing=firstAudioProgress!==null&&audioNow>firstAudioProgress&&played;
      const videoFlowing=videoNow>video;
      // ONE bundled transport (bundlePolicy max-bundle): new authenticated
      // audio proves the restarted ICE/DTLS path and the E2EE context. Video
      // is the proof only when no audio is expected - the remote SENDER may
      // have paused video (bandwidth tier 0 / camera off). r7 field dump: the
      // phone's restart had audio back in 1 s but waited for video the PC was
      // not sending (sealedVideo unchanged 11 s), "timed out" and rebuilt the
      // peer for nothing. Video starvation has its own keyframe owner.
      const verified=expectAudio?audioFlowing:(!expectVideo||document.hidden||videoFlowing);
      if(connected&&verified){
        if(native&&audioFlowing){
          const at=Date.now();
          const stalled=pc.__ucrPathStallAt&&at>=pc.__ucrPathStallAt&&at-pc.__ucrPathStallAt<=10000;
          // A verified switch can occur without a prior stall alarm. Record
          // the new selected pair only after current authenticated playout;
          // this is not permission to disregard a first adverse report.
          if(stalled||(previousPairId&&previousPairId!==proof.pairId))
            pc.__ucrRecoveredPath={at,pairId:proof.pairId,previousPairId:previousPairId&&previousPairId!==proof.pairId?previousPairId:null,kind:stalled?"stall":"handover"};
        }
        pc.__ucrPathStallAt=0;
        ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected";ui.webrtcState.textContent="connected";
        ui.status.textContent="Encrypted media transport connected.";
        ucrRecordDiagnostic("ICE restart verified current encrypted media","webrtc");
        if(typeof ucrCaptureIceStats==="function")void ucrCaptureIceStats(pc);
        if(expectVideo&&!videoFlowing)window.ucrRequestRemoteVideoKeyframe?.();
        return true;
      }
      await waitForProgress();
    }
    }finally{
      if(pc.__ucrIceVerifyWake===notify)delete pc.__ucrIceVerifyWake;
      pc.removeEventListener?.("iceconnectionstatechange",notify);
      pc.removeEventListener?.("connectionstatechange",notify);
      for(const transport of iceTransports)
        transport.removeEventListener?.("selectedcandidatepairchange",notify);
      wake?.();
    }
    ensureCurrent();
    // The selected pair is proven and our audio leaves, but nothing arrives.
    const proofNow=pc.__ucrIceProof;
    const routeUp=proof=>native&&pc.connectionState==="connected"&&e2eeAdapterReady&&
      (pc.iceConnectionState==="connected"||pc.iceConnectionState==="completed")&&
      proof&&proof.at>=after&&Date.now()-proof.at>=0&&Date.now()-proof.at<=1250&&
      !(typeof webrtcNeedsPeerRebuild!=="undefined"&&webrtcNeedsPeerRebuild);
    if(rtp0&&routeUp(proofNow)){
      const rtp1=await rtpAudio();
      ensureCurrent();
      const latest=pc.__ucrIceProof;
      // Stats collection is asynchronous: do not certify a changed route or
      // override a rebuild requested while the counters were being read.
      if(routeUp(latest)&&latest.pairId===proofNow.pairId&&
         rtp1&&rtp1.inboundKey===rtp0.inboundKey&&rtp1.outboundKey===rtp0.outboundKey&&
         rtp1.aOut>rtp0.aOut&&rtp1.aIn===rtp0.aIn){
        // Field 2026-12-11 14:54:23Z: the PC rebuilt its peer while the phone
        // was offline. Our leg is verified (consent on the selected pair) and
        // sending; keep it. The receive-stall owner keeps watching the remote.
        ui.state.textContent=typeof ucrConnectedLabel==="function"?ucrConnectedLabel():"Connected";ui.webrtcState.textContent="connected";
        ui.status.textContent="Encrypted media transport connected; waiting for the other participant's media.";
        if(typeof ucrCountRecovery==="function")ucrCountRecovery("remoteSilentKept","ice-restart");
        ucrRecordDiagnostic("ICE restart: own leg up, remote sender silent - transport kept, no rebuild","webrtc");
        return true;
      }
    }
    ensureCurrent();
    ucrRecordDiagnostic("ICE restart media verification timed out","webrtc");
    return false;
  }finally{
    if(restarting===attempt){
      restarting=false;
      if(typeof ucrRetainRouteCheck==="function")ucrRetainRouteCheck(attempt);
    }
  }
}
async function recoverWebRtc(){
  if(restarting||!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires)||!navigator.onLine)return;
  if(typeof renewLocalRoomGrant!=="undefined"&&renewLocalRoomGrant.busy){scheduleWebRtcRetry();return;}
  const generation=sessionLifecycleGeneration,capture=mediaCaptureGeneration,expectedPeer=peer;
  const current=()=>generation===sessionLifecycleGeneration&&capture===mediaCaptureGeneration&&
    expectedPeer===peer&&sessionActive&&mediaActive;
  if(typeof ucrTryStandbyRecovery==="function"&&await ucrTryStandbyRecovery(expectedPeer))return;
  if(!current())return;
  // The rebuild budget belongs to the joined session, never to the
  // disposable PeerConnection. Missing peer still uses the existing
  // bounded offer-admission/close reconciliation (not a peer rebuild).
  let rc=null;
  if(peer&&(typeof ucrNativeRtpMode==="undefined"||ucrNativeRtpMode)&&
     typeof mediaArbiter!=="undefined"&&mediaArbiter?.RecoveryController){
    const previous=recoverWebRtc.budget;
    if(previous?.generation!==generation)
      recoverWebRtc.budget={generation,controller:new mediaArbiter.RecoveryController({transport:1,peer_rebuild:1}),healthyWindows:0};
    recoverWebRtc.budget.healthyWindows=0;
    rc=recoverWebRtc.budget.controller;
  }
  const plan=explicit=>rc?.planNextStep({
    component:mediaArbiter.RecoveryLayer.TRANSPORT,
    authenticatedMediaFlowing:!explicit&&mediaArbiter.hasFreshAuthenticatedMedia(peer),
    explicitPeerRebuildRequired:explicit,
    peerRebuildReason:explicit?"explicit-peer-rebuild":"ice-restart-exhausted",
  });
  const held=step=>{
    if(!step?.blocked)return false;
    ucrRecordDiagnostic("Peer recovery deferred: "+step.reason,"webrtc");
    return true;
  };
  const rebuild=async()=>{
    await restartWebRtc(false);
    // Exact close/start reconciliation can defer a rebuild before the old
    // physical peer is retired. That is not another physical rebuild; keep
    // the existing retry owner able to finish the same fenced close.
    if(rc&&current()&&peer===expectedPeer)rc.markHealthy(mediaArbiter.RecoveryLayer.PEER_REBUILD);
  };
  if(!peer?.__ucrTunnelHold&&webrtcNeedsPeerRebuild){
    if(held(plan(true)))return;
    await rebuild();return;
  }
  const step=peer&&!peer.__ucrTunnelHold?plan(false):null;
  if(held(step))return;
  if(peer&&(!step||step.action==="transport")){
    try{
      if(await restartIce()){
        if(current())rc?.markHealthy(mediaArbiter.RecoveryLayer.TRANSPORT);
        return;
      }
    }catch(e){
      if(!current())return;
      // Rejected Join/Device authority is not transient ICE loss.
      // Reusing the signed grant to build another offer must fail closed.
      if([401,403].includes(e?.status)){
        ucrRecordDiagnostic("ICE restart authorization rejected","webrtc");
        if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
        else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
        return;
      }
      if(peer?.__ucrTunnelHold)return;
      ui.status.textContent="ICE restart failed; rebuilding only the WebRTC transport: "+e.message;
    }
  }
  if(!current()||!navigator.onLine||peer?.__ucrTunnelHold)return;
  if(step?.action!=="peer_rebuild"&&held(plan(Boolean(webrtcNeedsPeerRebuild))))return;
  await rebuild();
}
async function restartWebRtc(forceMedia){
  if(typeof peer!=="undefined"&&(peer?.__ucrStandbyRecoveryBusy||peer?.__ucrStandbyFlight?.phase()==="promoting")){
    scheduleWebRtcRetry(false,Boolean(peer?.__ucrTunnelHold));return;
  }
  if(restarting||!sessionActive||!mediaActive||(!joinedDirectMediaLifetime()&&Date.now()>=claims.expires))return;
  if(typeof renewLocalRoomGrant!=="undefined"&&renewLocalRoomGrant.busy){scheduleWebRtcRetry();return;}
  const generation=sessionLifecycleGeneration,attempt={};
  restarting=attempt;
  const current=()=>restarting===attempt&&generation===sessionLifecycleGeneration&&sessionActive&&mediaActive;
  try{
    if(webrtcRetryTimer){clearTimeout(webrtcRetryTimer);webrtcRetryTimer=null;}
    const closeResult=await closeServerPeer();
    if(!current())return;
    if(closeResult==="authorization_denied"){
      if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
      else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
      return;
    }
    if(closeResult==="superseded")return;
    if(closeResult==="retry")return scheduleWebRtcRetryAfterRestart();
    teardownPeer({keepAdapter:true,recovery:attempt});
    if(typeof ucrCountRecovery==="function")ucrCountRecovery("peerRebuilds",webrtcNeedsPeerRebuild?"rebuild":"restart");
    await startWebRtc(forceMedia);
    if(current()&&peer)startWebRtc.conflict=null;
    if(current()&&attempt.retry&&peer&&(webrtcNeedsPeerRebuild||peer.connectionState!=="connected"))
      return scheduleWebRtcRetryAfterRestart();
  }catch(e){
    if(current()){
      // A canonical 401/403 is a rejected signed media grant, not packet loss.
      // Retrying /webrtc/start with the same one-time session cannot recover;
      // retire it and return to the independently authenticated Call owner.
      if([401,403].includes(e?.status)){
        ucrRecordDiagnostic("WebRTC reauthorization required","webrtc");
        if(claims?.call_id?.startsWith("fp-m-"))await retireRejectedFirstPartyMedia(generation);
        else await endUnverifiedMedia(generation,"WebRTC authorization rejected; media capture stopped.");
        return;
      }
      // If the HTTP offer response was lost, its new fence is unknowable.
      // The old offer cannot close it. Allow brief creation races to clear,
      // then use the existing bounded Direct Call readmission path. Never
      // issue a wildcard close or retry Join with the consumed signed grant.
      if(e?.status===409&&e.code==="webrtc_start_rejected"&&joinedDirectMediaLifetime()&&
         !peer&&!startWebRtc.offerId&&!startWebRtc.offerOwner){
        const previous=startWebRtc.conflict;
        const count=previous?.generation===generation?previous.count+1:1;
        startWebRtc.conflict={generation,count};
        if(count>=4){
          ucrRecordDiagnostic("Repeated WebRTC offer conflict; fresh admission required","webrtc");
          await endUnverifiedMedia(generation,"Media transport could not be reclaimed.",true);
          return;
        }
      }else startWebRtc.conflict=null;
      ui.webrtcState.textContent="Retrying";
      ui.status.textContent="WebRTC reconnect failed: "+e.message;
      // scheduled in finally after restarting is reset.
      return scheduleWebRtcRetryAfterRestart();
    }
  }finally{
    if(restarting===attempt){
      restarting=false;
      if(typeof ucrRetainRouteCheck==="function")ucrRetainRouteCheck(attempt);
    }
  }
}
// Avoid retrying inside the restarting guard; schedule one bounded retry
// after the current restart attempt has relinquished ownership.
function scheduleWebRtcRetryAfterRestart(){
  // A microtask runs after restartWebRtc's finally has reset restarting.
  const capture=mediaCaptureGeneration;
  Promise.resolve().then(()=>{if(capture===mediaCaptureGeneration)scheduleWebRtcRetry();});
}

// One controller per peer. A retired peer must never publish an in-flight
// stats result into the next call or keep a polling timer alive.
class WebRtcSessionController {
  constructor({pc = null, diagnostics, onStateChange = () => {}}) {
    this.pc = pc;
    this.diagnostics = diagnostics;
    this.onStateChange = onStateChange;
    this.statsTimer = null;
  }

  prepareRemoteSdp(sdp, ptime = 20) {
    return ucrOpusProtection(ptime === 20 ? sdp : ucrVoicePtimeSdp(sdp, ptime),this.pc?.__ucrContinuousVoice===true);
  }

  collect(report, arbiterMode) {
    if (!this.pc || this.pc.connectionState === "closed") return;
    const snapshot = this.diagnostics.collect(report, {arbiterMode});
    this.onStateChange({type:"telemetry", snapshot, report});
    return snapshot;
  }

  startTelemetryLoop(intervalMs = 1000) {
    this.stopTelemetryLoop();
    let busy = false;
    const timer = this.statsTimer = setInterval(async () => {
      const pc = this.pc;
      if (!pc || pc.connectionState === "closed") return this.stopTelemetryLoop();
      if (busy) return;
      busy = true;
      try {
        const report = await UcrPeerStats.read(pc);
        if (report && pc === this.pc && this.statsTimer === timer) this.collect(report);
      } catch {
        // Closing a peer can reject getStats.
      } finally { busy = false; }
    }, intervalMs);
  }

  stopTelemetryLoop() {
    clearInterval(this.statsTimer);
    this.statsTimer = null;
  }

  close() {
    this.stopTelemetryLoop();
    const pc = this.pc;
    this.pc = null;
    pc?.close();
  }
}
globalThis.UcrWebRtcSession = Object.freeze({
  WebRtcSessionController, ucrVoiceAudioSection, ucrOpusProtection, ucrVoicePtimeSdp,
});
