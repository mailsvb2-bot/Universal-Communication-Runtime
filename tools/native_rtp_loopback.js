// WebDriver only, disposable localhost origin. Exercise the shipped transforms
// with real codecs and an ephemeral OpenMLS group. No microphone, camera,
// external ICE servers, accounts or call grants are involved in this probe.
const done=arguments[arguments.length-1];
(async()=>{
  const wasm=await window.ucrEndpointWasm.load();
  const media=await import(new URL("/endpoint-media/reference_browser_media_installer.js",location.href).href);
  const counters=media.ucrNativeRtpE2eeCounters;
  const state=new wasm.EndpointMlsState("rtp-tenant","rtp-namespace","rtp-group","rtp-device");
  state.create_endpoint_group();
  const bridge=state.media_bridge("rtp-call","rtp-offer",1n,"rtp-user",1,"rtp-key",crypto.getRandomValues(new Uint8Array(32)));
  const key=bridge.local_verifying_key();
  const sequence={audio:0n,video:0n};
  let active=true;
  const endpoint={
    async sealForNativeRtp(f){
      const video=f.mediaKind==="video";
      return bridge.seal_wire(f.streamId,video?2:1,video?1:0,++sequence[f.mediaKind],f.timestamp,f.keyframe,f.bytes);
    },
    async openFromNativeRtp(wire){return bridge.open_wire(wire,key);}
  };
  const makePeer=()=>new RTCPeerConnection({encodedInsertableStreams:true,iceServers:[]});
  const tx=makePeer(),rx=makePeer(),ctx=new AudioContext(),tone=ctx.createOscillator();
  const dest=ctx.createMediaStreamDestination();
  const canvas=document.createElement("canvas");
  canvas.width=320;canvas.height=240;
  const draw=canvas.getContext("2d");
  let x=0,painted=0;
  const timer=setInterval(()=>{
    draw.fillStyle="#174775";draw.fillRect(0,0,320,240);
    draw.fillStyle="#f0dd71";draw.fillRect((x+=5)%280,60,40,120);
  },66);
  const picture=canvas.captureStream(15);
  const sink=document.createElement("video"),speaker=document.createElement("audio");
  speaker.autoplay=true;speaker.hidden=true;
  document.body.appendChild(speaker);
  const analyser=ctx.createAnalyser();
  const pcm=new Float32Array(analyser.fftSize);
  sink.muted=true;sink.autoplay=true;sink.playsInline=true;
  sink.style.cssText="position:fixed;inset:0 auto auto 0;width:320px;height:240px;z-index:9999";
  document.body.appendChild(sink);
  const onFrame=()=>{painted++;if(active)sink.requestVideoFrameCallback(onFrame);};
  const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  const deadline=performance.now()+21000;
  async function until(fn,stage){
    while(!await fn()){
      if(performance.now()>deadline)throw Error(stage+" timed out, opened A/V "+counters.openedAudio+"/"+counters.openedVideo+" "+JSON.stringify(await received()));
      await delay(80);
    }
  }
  async function negotiate(from,to,description){
    await from.setLocalDescription(description);
    await until(()=>from.iceGatheringState==="complete","ICE gathering");
    await to.setRemoteDescription(from.localDescription);
  }
  const install=pc=>{
    if(media.installUcrNativeRtpE2ee(pc,()=>active?endpoint:null)!==2)throw Error("missing audio/video transform");
  };
  async function received(){
    const stats=await rx.getStats();
    const rows=[...stats.values()].filter(r=>r.type==="inbound-rtp");
    const a=rows.find(r=>r.kind==="audio"),v=rows.find(r=>r.kind==="video");
    analyser.getFloatTimeDomainData(pcm);
    const rms=Math.sqrt(pcm.reduce((sum,value)=>sum+value*value,0)/pcm.length);
    return {rms,paused:speaker.paused,playbackTime:speaker.currentTime,decoded:v?.framesDecoded??0,painted,audioSamples:a?.totalSamplesReceived??0,
      energy:a?.totalAudioEnergy??0,concealed:a?.concealedSamples??0,
      audioCodec:stats.get(a?.codecId)?.mimeType,videoCodec:stats.get(v?.codecId)?.mimeType};
  }
  try{
    await ctx.resume();tone.connect(dest);tone.start();
    const audio=tx.addTransceiver("audio",{direction:"sendonly"});
    const video=tx.addTransceiver("video",{direction:"sendonly"});
    for(const [kind,t,codec] of [["audio",audio,"audio/opus"],["video",video,"video/vp8"]]){
      t.setCodecPreferences(RTCRtpSender.getCapabilities(kind).codecs.filter(c=>c.mimeType.toLowerCase()===codec));
    }
    install(tx);
    await audio.sender.replaceTrack(dest.stream.getAudioTracks()[0]);
    await video.sender.replaceTrack(picture.getVideoTracks()[0]);
    await negotiate(tx,rx,await tx.createOffer());install(rx);
    const tracks=rx.getReceivers().map(r=>r.track);
    // Drive Chromium's WebRTC audio output via the same dedicated element
    // as the client. A zero-gain WebAudio graph alone may never pull NetEq.
    speaker.srcObject=new MediaStream(tracks.filter(t=>t.kind==="audio"));
    const source=ctx.createMediaStreamSource(speaker.srcObject);
    source.connect(analyser);
    sink.srcObject=new MediaStream(tracks.filter(t=>t.kind==="video"));
    sink.requestVideoFrameCallback(onFrame);
    await negotiate(rx,tx,await rx.createAnswer());
    await speaker.play();
    await until(async()=>{
      const v=await received();
      const progress=rx.__ucrReadNativeRtpProgress?.();
      return painted>=6&&progress?.openedCamera>=6&&progress?.openedAudio>0&&!v.paused&&v.audioSamples>0&&(v.energy>0||v.rms>0.001);
    },"initial decode");
    const before=await received();
    const setVideo=async enabled=>{
      const p=video.sender.getParameters();
      Object.assign(p.encodings[0],{active:enabled,maxBitrate:100000,maxFramerate:8,scaleResolutionDownBy:2});
      await video.sender.setParameters(p);
    };
    await setVideo(false);await delay(600);
    const a=await received(),sealed=counters.sealedVideo;
    await delay(1200);
    const b=await received();
    if(counters.sealedVideo!==sealed||b.decoded!==a.decoded)throw Error("video failed to pause");
    if(b.paused||b.playbackTime<=a.playbackTime||b.audioSamples-a.audioSamples<24000||
       (b.energy<=a.energy&&b.rms<=0.001))throw Error("audio stopped during video pause "+JSON.stringify({a,b}));
    await setVideo(true);
    await until(async()=>painted>=b.painted+5&&(await received()).decoded>=b.decoded+5,"resume");
    const after=await received();
    if(after.audioCodec?.toLowerCase()!=="audio/opus"||after.videoCodec?.toLowerCase()!=="video/vp8"||
       !counters.openedCompact||!counters.openedAudio||!counters.openedVideo||counters.clearPrefixMismatch||
       tx.connectionState!=="connected"||rx.connectionState!=="connected")throw Error("loopback contract failed");
    return {ok:true,kind:"synthetic-local-encrypted-rtp-loopback",before,after,
      samplesDuringPause:b.audioSamples-a.audioSamples,openedAudio:counters.openedAudio,
      openedVideo:counters.openedVideo,openedCompact:counters.openedCompact};
  }finally{
    active=false;clearInterval(timer);tx.close();rx.close();sink.srcObject=null;sink.remove();
    for(const track of [...dest.stream.getTracks(),...picture.getTracks()])track.stop();
    speaker.srcObject=null;speaker.remove();tone.stop();await ctx.close();bridge.revoke();bridge.free();state.free();
  }
})().then(done,error=>done({ok:false,reason:String(error)}));
