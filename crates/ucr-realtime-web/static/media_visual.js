"use strict";
// Canonical visual owner: source intent, screen publication and visible
// frame observation. Session owns peer/admission/lifecycle; the arbiter owns
// allocation. No new capture, transport, or adaptive policy is introduced.
// Local camera intent for the native RTP sender: a user-disabled (or ended)
// camera track stops the video encoding rather than sending black frames.
function ucrNativeCameraIntent(){
  const track=typeof localStream!=="undefined"&&localStream&&typeof localStream.getVideoTracks==="function"
    ?localStream.getVideoTracks()[0]:null;
  return !!track&&track.enabled&&track.readyState==="live"&&
    (typeof policyAllows!=="function"||policyAllows("camera"));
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
       window.__ucrNativeRtpE2ee?.openedVideo>0)window.ucrFirstAuthenticatedVideoRendered();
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
     !video.muted||video.ended||!window.__ucrNativeRtpE2ee?.openedVideo)return false;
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
// End of canonical media visual owner.
