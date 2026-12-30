"use strict";
// Canonical audio owner: capture graph binding, local microphone settings,
// Opus packetization, and comparable NetEq evidence. No network ownership.
let microphoneBinding=null;
function ucrStopDenoise(){
  if(microphoneBinding){microphoneBinding.pc.__ucrMicBinding=null;clearTimeout(microphoneBinding.retryTimer);}
  microphoneBinding?.controller.abort();
  microphoneBinding=null;
}
function ucrBindDenoise(pc,sender,input,attempt=0){
  ucrStopDenoise();
  if(!input||$("denoise").value==="off"||typeof AudioWorkletNode==="undefined")return;
  const controller=new AbortController();
  const binding=pc.__ucrMicBinding=microphoneBinding={pc,controller,signal:controller.signal,input,sender,status:"loading",
    current:()=>microphoneBinding===binding&&pc===peer&&input.readyState==="live"&&
      ucrLocalTrackFor("audio")===input,
    shouldRestore:()=>input.readyState==="live"&&ucrLocalTrackFor("audio")===input,
    noiseRequested:()=>$("denoise").value!=="off",
    retryTimer:null,retryAttempt:attempt,
    onFallbackUnavailable:()=>{
      if(binding.current()&&!binding.signal.aborted)ucrRecordDiagnostic("Microphone raw fallback not confirmed after bounded retries","media");
    },
    onBypass:delay=>{
      if(!binding.current()||!binding.noiseRequested()||sender.track!==input)return;
      binding.retryTimer=setTimeout(()=>{
        if(binding.current()&&binding.noiseRequested()&&sender.track===input)ucrBindDenoise(pc,sender,input,attempt+1);
      },delay);
    }};
  input.addEventListener("ended",()=>{if(microphoneBinding===binding)ucrStopDenoise();},
    {once:true,signal:controller.signal});
  ucrLoadDenoiseModule().then(m=>m.connectDenoise(binding)).catch(()=>{
    // Loading the optional DSP module is not a transport failure. Keep the
    // raw microphone, and spend only the same first bounded local retry.
    if(!binding.current()||binding.signal.aborted)return;
    binding.status="bypass";
    if(attempt===0)binding.onBypass(10000);
  });
}
// Only the audio owner reads or writes its actual microphone binding.
function ucrLoadDenoiseModule(){return import("./audio_denoise.js");}
function ucrNativeDenoiseStatus(){return microphoneBinding?.status??null;}
function ucrSyncLocalDenoiseMute(input){
  if(microphoneBinding?.input===input&&microphoneBinding.output)microphoneBinding.output.enabled=input.enabled;
  void ucrLoadDenoiseModule().then(m=>{
    if(input===ucrLocalTrackFor("audio"))m.syncDenoiseCaptureMute(input);
  }).catch(()=>{});
}
let denoisePreferenceEpoch=0;
async function ucrChangeDenoisePreference(){
  const input=ucrLocalTrackFor("audio"),epoch=++denoisePreferenceEpoch;
  if(!input)return;
  const desired=$("denoise").value==="auto",generation=mediaCaptureGeneration;
  const current=()=>epoch===denoisePreferenceEpoch&&generation===mediaCaptureGeneration&&input===ucrLocalTrackFor("audio");
  try{
    // Browser noise reduction stays until the neural processor owns the
    // outgoing track; the DSP module serializes physical constraints.
    const {setBrowserNoiseSuppression,refreshDenoiseCapture}=await ucrLoadDenoiseModule();
    if(!current())return;
    await setBrowserNoiseSuppression(input,desired);
    if(current())void refreshDenoiseCapture(input);
  }catch(_){}
  if(current()&&peer?.__ucrNativeRtpTransforms){
    try{await ucrPublishLocalTracks("audio");}
    catch(_){if(current())ucrRecordDiagnostic("Microphone processing switch failed","media");}
  }
}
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
  if(ptime!==20){
    const rtpmap=/a=rtpmap:\d+ opus\/48000\/2\r\n/i.exec(body);
    if(!rtpmap)return text;
    const at=rtpmap.index+rtpmap[0].length;
    body=body.slice(0,at)+"a=ptime:"+ptime+"\r\n"+body.slice(at);
  }
  return text.slice(0,section.from)+body+text.slice(section.to);
}
function ucrVoiceWireBps(opusBps,overheadBytes,ptime){
  return mediaArbiter.computeVoiceWireBps(opusBps,overheadBytes,ptime);
}
// Last chosen duration of THIS joined session: a rebuilt peer starts with it.
let ucrVoicePtimeCarry=null;
function ucrVoiceCarriedPtime(){
  return ucrVoicePtimeCarry&&typeof claims!=="undefined"&&ucrVoicePtimeCarry.session===claims?ucrVoicePtimeCarry.ptime:20;
}
// A receive gap is "slow" relative to the sender's packet duration (40/60 ms
// packets arrive 40/60 ms apart by design).
function ucrSlowRecvGapMs(remotePtime){
  return Math.max(120,2*(UCR_VOICE_PTIMES.includes(remotePtime)?remotePtime:20)+60);
}
// Local re-answer of the CURRENT remote offer with another a=ptime. Single
// in-flight operation per peer; an ICE restart awaits it before applying a
// server offer. Failure rolls back and keeps the previous duration.
async function ucrApplyVoicePtime(pc,ptime){
  if(pc.signalingState!=="stable"||pc.remoteDescription?.type!=="offer"||!pc.localDescription||pc.__ucrVoiceReneg)return false;
  const current=pc.remoteDescription.sdp,sdp=ucrVoicePtimeSdp(current,ptime);
  if(sdp===current)return ucrVoicePtimeOf(current)===ptime;
  const run=(async()=>{
    try{
      await pc.setRemoteDescription({type:"offer",sdp});
      const answer=await pc.createAnswer();
      await pc.setLocalDescription({type:answer.type,sdp:ucrOpusProtection(answer.sdp,pc.__ucrContinuousVoice===true)});
    }catch(error){
      if(pc.signalingState==="have-remote-offer"){try{await pc.setRemoteDescription({type:"rollback"});}catch(_){}}
      throw error;
    }
  })();
  pc.__ucrVoiceReneg=run;
  try{await run;}
  finally{if(pc.__ucrVoiceReneg===run)pc.__ucrVoiceReneg=null;}
  return ucrVoicePtimeOf(pc.remoteDescription?.sdp)===ptime;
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
// End of canonical media audio owner.
