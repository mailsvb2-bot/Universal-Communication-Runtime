// Test-only synthetic RTP loopback. Reuses the shipped native E2EE transforms
// and one ephemeral OpenMLS bridge/sequence owner for both independently
// connected relay pairs. No real call admission, physical device, or SFU path.
async (selectorFactory)=>{
  const wasm=await import("/endpoint-wasm/ucr_endpoint_wasm.js");
  await wasm.default("/endpoint-wasm/ucr_endpoint_wasm_bg.wasm");
  if(wasm.endpoint_wasm_contract_version()!=="ucr.endpoint-wasm.v1")throw Error("WASM contract mismatch");
  const media=await import("/endpoint-media/reference_browser_media_installer.js");
  const state=new wasm.EndpointMlsState("warm-fixture-tenant","warm-fixture-namespace","warm-fixture-group","warm-fixture-device");
  state.create_endpoint_group();
  const bridge=state.media_bridge("warm-fixture-call","warm-fixture-offer",1n,"warm-fixture-user",1,"warm-fixture-key",crypto.getRandomValues(new Uint8Array(32)));
  const key=bridge.local_verifying_key(),sequence={audio:0n,video:0n};
  const ctx=new AudioContext(),tone=ctx.createOscillator(),dest=ctx.createMediaStreamDestination();
  await ctx.resume();tone.connect(dest);tone.start();
  const canvas=document.createElement("canvas");canvas.width=320;canvas.height=240;
  const draw=canvas.getContext("2d");let position=0;
  const paint=setInterval(()=>{draw.fillStyle="#174775";draw.fillRect(0,0,320,240);draw.fillStyle="#f0dd71";draw.fillRect((position+=5)%280,60,40,120);},66);
  const picture=canvas.captureStream(15),tracks=[dest.stream.getAudioTracks()[0],picture.getVideoTracks()[0]];
  const handles=[];let active=true;
  const sleep=ms=>new Promise(r=>setTimeout(r,ms));
  const until=async(test,ms)=>{const end=performance.now()+ms;while(performance.now()<end){if(await test())return true;await sleep(50);}return false;};
  const normalized=url=>typeof url==="string"?url.toLowerCase().replace(/\?transport=udp$/,""):null;
  const ownedRelay=async(pc,server)=>{
    const stats=await pc.getStats(),t=[...stats.values()].find(x=>x.type==="transport"&&x.selectedCandidatePairId);
    const pair=stats.get(t?.selectedCandidatePairId),l=stats.get(pair?.localCandidateId),r=stats.get(pair?.remoteCandidateId);
    return pc.getConfiguration().iceTransportPolicy==="relay"&&pair?.state==="succeeded"&&
      l?.candidateType==="relay"&&r?.candidateType==="relay"&&normalized(l.url)===normalized(server.urls);
  };
  const makeProbe=async(servers,observe)=>{
    const route=handles.length;
    const tx=new RTCPeerConnection({encodedInsertableStreams:true,iceServers:servers,iceTransportPolicy:"relay"});
    const rx=new RTCPeerConnection({encodedInsertableStreams:true,iceServers:servers,iceTransportPolicy:"relay"});
    const video=document.createElement("video"),speaker=document.createElement("audio");
    video.autoplay=true;video.playsInline=true;video.muted=true;
    video.style.cssText="width:320px;height:240px;display:inline-block";
    speaker.autoplay=true;speaker.hidden=true;speaker.muted=route!==0;
    document.body.append(video,speaker);
    let stopped=false,opened=0,sealed=0,painted=0,lastAudio=0,pollTimer=null,polling=false;
    const analyser=ctx.createAnalyser(),silent=ctx.createGain(),pcm=new Float32Array(analyser.fftSize);
    silent.gain.value=0;analyser.connect(silent);silent.connect(ctx.destination);
    let source=null;
    const decodedSignal=()=>{analyser.getFloatTimeDomainData(pcm);return Math.sqrt(pcm.reduce((sum,v)=>sum+v*v,0)/pcm.length)>0.001;};
    // A distinct wire-context wrapper per leg; both delegate to the same
    // bridge and monotonic source sequence counters. No second group or key.
    const endpoint={
      async sealForNativeRtp(f){
        const isVideo=f.mediaKind==="video";
        const wire=bridge.seal_wire(f.streamId,isVideo?2:1,isVideo?1:0,++sequence[f.mediaKind],f.timestamp,f.keyframe,f.bytes);
        if(wire instanceof Uint8Array)sealed++;
        return wire;
      },
      async openFromNativeRtp(wire){
        const plain=bridge.open_wire(wire,key);if(plain instanceof Uint8Array)opened++;return plain;
      }
    };
    const stats=async()=>{
      const rows=await rx.getStats(),inbound=[...rows.values()].filter(r=>r.type==="inbound-rtp");
      const a=inbound.find(r=>r.kind==="audio"),v=inbound.find(r=>r.kind==="video");
      return {audioSamples:a?.totalSamplesReceived??0,audioPackets:a?.packetsReceived??0,videoPackets:v?.packetsReceived??0,
        decoded:v?.framesDecoded??0,painted,sealed,opened,audioEnergy:(a?.totalAudioEnergy??0)>0,
        audioPlaying:!speaker.paused&&speaker.currentTime>0,decodedAudioSignal:decodedSignal(),outputMuted:speaker.muted,
        opus:rows.get(a?.codecId)?.mimeType?.toLowerCase()==="audio/opus",
        vp8:rows.get(v?.codecId)?.mimeType?.toLowerCase()==="video/vp8",
        relaySelected:await ownedRelay(tx,servers[0])&&await ownedRelay(rx,servers[0])};
    };
    const handle={sample:stats,speaker,stop(){stopped=true;if(pollTimer!==null)clearInterval(pollTimer);tx.close();rx.close();source?.disconnect();analyser.disconnect();silent.disconnect();speaker.srcObject=null;video.srcObject=null;speaker.remove();video.remove();}};
    handles.push(handle);globalThis.ucrWarmProbe=handle;
    let stage="setup-failed";
    const negotiate=async(from,to,description)=>{
      await from.setLocalDescription(description);stage="gather-timeout";
      if(!await until(()=>from.iceGatheringState==="complete",10000))throw Error("gather");
      stage="setup-failed";await to.setRemoteDescription(from.localDescription);
    };
    try{
      const a=tx.addTransceiver("audio",{direction:"sendonly"}),v=tx.addTransceiver("video",{direction:"sendonly"});
      for(const [kind,t,codec] of [["audio",a,"audio/opus"],["video",v,"video/vp8"]])
        t.setCodecPreferences(RTCRtpSender.getCapabilities(kind).codecs.filter(c=>c.mimeType.toLowerCase()===codec));
      if(media.installUcrNativeRtpE2ee(tx,()=>active&&!stopped?endpoint:null)!==2)throw Error("sender transforms");
      await a.sender.replaceTrack(tracks[0]);await v.sender.replaceTrack(tracks[1]);
      await negotiate(tx,rx,await tx.createOffer());
      if(media.installUcrNativeRtpE2ee(rx,()=>active&&!stopped?endpoint:null)!==2)throw Error("receiver transforms");
      const sinks=rx.getReceivers().map(r=>r.track);
      speaker.srcObject=new MediaStream(sinks.filter(t=>t.kind==="audio"));
      source=ctx.createMediaStreamSource(speaker.srcObject);source.connect(analyser);
      video.srcObject=new MediaStream(sinks.filter(t=>t.kind==="video"));
      const videoFrame=()=>{if(stopped)return;painted++;observe(1,performance.now());video.requestVideoFrameCallback(videoFrame);};
      video.requestVideoFrameCallback(videoFrame);
      await negotiate(rx,tx,await rx.createAnswer());
      stage="connect-timeout";
      if(!await until(()=>tx.connectionState==="connected"&&rx.connectionState==="connected",10000))throw Error("connect");
      await speaker.play();await video.play();
      // This is sampled authenticated inbound audio progress, not an acoustic
      // microphone/speaker or physical-device playout measurement.
      pollTimer=setInterval(async()=>{
        if(stopped||polling)return;polling=true;
        try{
          const rows=await rx.getStats();
          const audio=[...rows.values()].find(r=>r.type==="inbound-rtp"&&r.kind==="audio");
          const samples=audio?.totalSamplesReceived??0;
          if(!stopped&&opened>0&&samples>lastAudio&&decodedSignal()&&!speaker.paused&&speaker.currentTime>0){
            lastAudio=samples;observe(0,performance.now());
          }
        }catch(_){}finally{polling=false;}
      },30);
      stage="no-baseline-progress";
      if(!await until(async()=>{const s=await stats();return s.relaySelected&&s.opus&&s.vp8&&s.painted>=8&&s.audioSamples>=4800&&s.decodedAudioSignal&&s.audioPlaying&&s.opened>0&&s.sealed>0;},10000))throw Error("media progress");
      return {state:"baseline-connected",sample:await stats()};
    }catch(_){return {state:stage,sample:await stats()};}
  };
  const selector=selectorFactory(makeProbe);
  return {
    setup:servers=>selector.setup(servers),sample:()=>selector.sample(),
    beginCut(){selector.beginCut();handles[0].speaker.muted=true;},
    selectStandby(){selector.selectStandby();handles[1].speaker.muted=false;},
    finish:()=>selector.finish(),
    async stop(){active=false;selector.stop();clearInterval(paint);for(const t of tracks)t.stop();tone.stop();await ctx.close();bridge.revoke();bridge.free();state.free();}
  };
}
