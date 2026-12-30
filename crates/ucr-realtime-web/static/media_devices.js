"use strict";
// Canonical physical device owner; session admission, peer and lifecycle
// generations remain authoritative in webrtc_session.js. No duplicated
// capture or sender state. This deferred asset runs after session declarations
// and before consumer activation. All async capture/publish paths retain the
// existing permission, policy, epoch and exact stream-owner fences.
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
  if(force&&localStream){localStream.getTracks().forEach(track=>track.stop());localStream=null;}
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
    if(transceiver.sender.track!==track||attaching?.output&&attaching.sender===transceiver.sender)
      await transceiver.sender.replaceTrack(track);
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
// End of canonical media device owner.
