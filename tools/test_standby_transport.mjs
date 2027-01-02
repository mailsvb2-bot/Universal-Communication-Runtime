import {test} from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const root=new URL("../crates/ucr-realtime-web/static/",import.meta.url);
const script=name=>readFileSync(new URL(name,root),"utf8");
const deferred=()=>{let resolve,reject;const promise=new Promise((yes,no)=>{resolve=yes;reject=no;});return {promise,resolve,reject};};
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const labels={control:"control",audio:"audio",unordered:"unordered"};
const first="a".repeat(43),second="b".repeat(43),third="c".repeat(43);
const good={ok:true,code:"webrtc_standby_acknowledged"};
const offer={ok:true,code:"webrtc_standby_prepared",offer_id:second,sdp_type:"offer",sdp:"canonical offer",ice_servers:[]};
const claims={tenant_id:"t",namespace_id:"n",call_id:"c",participant_kind:"HUMAN",participant_id:"p",device_id:"d",session_id:"s"};
function fakeChannel(label){
  return {label,ordered:label!==labels.audio,readyState:"open",bufferedAmount:0,sent:[],close(){this.closed=true;},send(bytes){this.sent.push(new TextDecoder().decode(bytes));}};
}
function fixture({requestHook,transformHook,requireAudio=true,requireReceipts=true}={}){
  const sandbox={TextEncoder,TextDecoder,ArrayBuffer,Uint8Array,setInterval:()=>1,clearInterval:()=>{}};
  runInNewContext(script("transport_leg_owner.js")+"\n"+script("standby_transport.js"),sandbox);
  const state={},lease=sandbox.UcrTransportLegOwner;
  lease.install(state,first,claims,"old");
  const calls=[],events=[],promoted=[],superseded=[],channels=Object.fromEntries(Object.values(labels).map(label=>[label,fakeChannel(label)]));
  let current=true,installed=false;
  const pc={connectionState:"connected",iceConnectionState:"connected",localDescription:null,
    async setRemoteDescription(){events.push("remote");},
    async createAnswer(){assert.ok(installed,"encoded transforms must precede answer");events.push("answer");return {type:"answer",sdp:"protected answer"};},
    async setLocalDescription(answer){this.localDescription=answer;this.onicecandidate({candidate:{candidate:"candidate:one",sdpMid:"0",sdpMLineIndex:0}});},
    close(){this.closed=true;}};
  const flight=sandbox.UcrStandbyTransport.create({state,lease,current:()=>current,
    request:async(payload,bearer)=>{
      calls.push({payload,bearer});
      return requestHook?.(payload,bearer)??(payload.operation==="prepare"?offer:good);
    },
    buildPeer:async()=>({pc,config:{iceTransportPolicy:"all"}}),
    installTransforms:async()=>{events.push("transforms");await transformHook?.();installed=true;},
    prepareSdp:(_pc,sdp)=>sdp,prepareAnswer:(_pc,answer)=>answer,
    checkLocalDescription:()=>{},candidateAllowed:()=>true,
    drainCandidates:async(queue,check,send)=>{for(const entry of queue.splice(0)){check();await send(entry);}},
    labels,requiredAudio:requireAudio,requiredReceipts:requireReceipts,
    onPromoted:async prepared=>{promoted.push(prepared);},
    onSupersededPromotion:async(id,owner)=>superseded.push({id,token:owner.token})
  });
  const controlReady=()=>{
    for(const channel of Object.values(channels))pc.ondatachannel({channel});
    const hello=new TextEncoder().encode("UCRAUD03");
    channels.audio.onmessage({data:hello.buffer});
  };
  return {state,lease,flight,pc,calls,events,promoted,superseded,channels,controlReady,invalidate(){current=false;}};
}
test("standby SDP, trickle and control preflight never replace old lease or expose media; exact ACK promotes once",async()=>{
  const confirmation=deferred();
  const f=fixture({requestHook:payload=>payload.operation==="promote"?confirmation.promise:undefined});
  await f.flight.prepare();
  assert.deepEqual(f.events,["remote","transforms","answer"]);
  assert.deepEqual(f.calls.map(x=>x.payload.operation),["prepare","answer","ice"]);
  assert.equal(f.state.offerId,first);
  assert.equal(f.flight.ready(),false,"ICE connected alone is insufficient");
  f.controlReady();
  assert.equal(f.flight.ready(),true);
  assert.ok(f.channels.audio.sent.every(x=>x==="UCRAUD03"));
  assert.ok(f.channels.unordered.sent.includes("UCRMAU06"));
  assert.ok(f.channels.unordered.sent.includes("UCRMON09"));
  assert.deepEqual(f.channels.control.sent,[]);
  // No media payload is forwarded by the preflight message handler.
  f.channels.audio.onmessage({data:new TextEncoder().encode("not a hello").buffer});
  const track={kind:"video",stop(){this.stopped=true;}};
  f.pc.ontrack({track,transceiver:{}});
  assert.equal(f.promoted.length,0);
  const firstAttempt=f.flight.promote(),duplicate=f.flight.promote();
  assert.equal(firstAttempt,duplicate);
  await tick();
  assert.equal(f.state.offerId,first);assert.equal(f.promoted.length,0);
  assert.equal(f.calls.filter(x=>x.payload.operation==="promote").length,1);
  confirmation.resolve(good);
  assert.equal(await firstAttempt,"promoted");
  assert.equal(f.state.offerId,second);assert.equal(f.promoted.length,1);
  assert.equal(f.promoted[0].tracks[0].track,track);
  assert.equal(f.promoted[0].receiptResume.version,9);
  assert.equal(f.promoted[0].receiptResume.offerId,second);
  assert.equal(f.promoted[0].receiptResume.channel,f.channels.audio);
  assert.equal(Object.keys(f.promoted[0].receiptResume).length,3,"no old receipt observation crosses the swap");
  assert.equal(f.channels.audio.onmessage,null);
  assert.equal(f.pc.closed,undefined);
});
test("lost promotion ACK must replay the exact operation, never abort or fallback",async()=>{
  let count=0;
  const f=fixture({requestHook:payload=>payload.operation==="promote"&&++count===1?Promise.reject(Error("lost ACK")):undefined});
  await f.flight.prepare();f.controlReady();
  assert.equal(await f.flight.promote(),"unconfirmed");
  assert.equal(f.state.offerId,first);assert.equal(await f.flight.retire(),false);
  assert.equal(f.pc.closed,undefined);assert.equal(f.flight.phase(),"promoting");
  const old=f.state.offerOwner;f.lease.renew(f.state,old,"old","renewed");
  assert.equal(await f.flight.promote(),"promoted");
  const attempts=f.calls.filter(x=>x.payload.operation==="promote");
  assert.equal(attempts.length,2);
  assert.deepEqual(attempts[0].payload,attempts[1].payload);
  assert.deepEqual(attempts.map(x=>x.bearer),["old","renewed"]);
  assert.equal(f.state.offerOwner.token,"renewed");assert.equal(f.state.offerId,second);
});
test("late prepare after replacement is retired with original authority, without touching successor",async()=>{
  const pending=deferred(),f=fixture({requestHook:payload=>payload.operation==="prepare"?pending.promise:undefined});
  const preparing=f.flight.prepare();
  f.lease.install(f.state,third,{...claims,session_id:"replacement"},"another");
  f.invalidate();pending.resolve(offer);
  await assert.rejects(preparing,/after retirement/);
  const abort=f.calls.find(x=>x.payload.operation==="abort");
  assert.equal(abort.bearer,"old");assert.equal(abort.payload.active_offer_id,first);
  assert.equal(abort.payload.standby_offer_id,second);assert.equal(f.state.offerId,third);
  assert.equal(f.promoted.length,0);
});
test("failed transform refuses answer and releases only exact standby after abort confirmation",async()=>{
  const pending=deferred(),f=fixture({transformHook:()=>{throw Error("transform refused");},requestHook:payload=>payload.operation==="abort"?pending.promise:undefined});
  const preparing=f.flight.prepare();await tick();
  assert.equal(f.pc.closed,true);assert.equal(f.state.offerId,first);
  assert.equal(f.state.standbyOwner.phase,"retiring");
  assert.equal(f.calls.some(x=>x.payload.operation==="answer"),false);
  pending.resolve(good);await assert.rejects(preparing,/transform refused/);
  assert.equal(f.state.standbyOwner,null);assert.equal(f.promoted.length,0);
});
test("late confirmed promotion after logical replacement closes exact promoted leg, never binds it",async()=>{
  const confirmation=deferred(),f=fixture({requestHook:payload=>payload.operation==="promote"?confirmation.promise:undefined});
  await f.flight.prepare();f.controlReady();const promoting=f.flight.promote();await tick();
  f.lease.install(f.state,third,{...claims,session_id:"replacement"},"another");f.invalidate();
  confirmation.resolve(good);
  assert.equal(await promoting,"superseded");assert.equal(f.pc.closed,true);
  assert.equal(f.state.offerId,third);assert.equal(f.promoted.length,0);
  assert.deepEqual(f.superseded,[{id:second,token:"old"}]);
});
test("candidate preflight ignores duplicate channels and rejects promotion without required capability",async()=>{
  const f=fixture();await f.flight.prepare();
  f.pc.ondatachannel({channel:f.channels.control});
  const duplicate=fakeChannel("control");f.pc.ondatachannel({channel:duplicate});
  const unknown=fakeChannel("unexpected");f.pc.ondatachannel({channel:unknown});
  assert.equal(duplicate.closed,true);assert.equal(unknown.closed,true);
  assert.equal(await f.flight.promote(),"not-ready");
  assert.equal(await f.flight.retire(),true);
  assert.equal(f.state.offerId,first);assert.equal(f.state.standbyOwner,null);
});
test("an ambiguous promotion permits legacy recovery only after exact abort proves old active and closed standby",async()=>{
  const retired=deferred();
  const f=fixture({requestHook:payload=>payload.operation==="promote"?Promise.reject(Error("lost ACK")):
    payload.operation==="abort"?retired.promise:undefined});
  await f.flight.prepare();f.controlReady();
  assert.equal(await f.flight.promote(),"unconfirmed");
  assert.equal(await f.flight.promote(),"unconfirmed");
  const third=f.flight.promote();await tick();
  assert.equal(f.flight.phase(),"promoting");assert.equal(f.pc.closed,undefined);
  retired.resolve(good);assert.equal(await third,"not-ready");
  assert.equal(f.state.offerId,first);assert.equal(f.state.standbyOwner,null);assert.equal(f.pc.closed,true);
  assert.equal(await f.flight.retire(),true);
  assert.equal(f.calls.filter(x=>x.payload.operation==="abort").length,1);
});
test("authorization rejection of current grant fails closed without promoting or falling back",async()=>{
  const f=fixture({requestHook:payload=>payload.operation==="promote"?Promise.reject(Object.assign(Error("denied"),{status:403})):undefined});
  await f.flight.prepare();f.controlReady();
  assert.equal(await f.flight.promote(),"authorization-denied");
  assert.equal(f.pc.closed,true);assert.equal(f.state.offerId,first);assert.equal(f.promoted.length,0);
});

test("first-picture recovery uses fresh authenticated deltas, exact owner and bounded publisher cadence",()=>{
  const sandbox={TextEncoder,TextDecoder,ArrayBuffer,Uint8Array,setInterval:()=>1,clearInterval:()=>{}};
  runInNewContext(script("standby_transport.js"),sandbox);
  let now=10000,current=true,rendered=false,requests=0;
  const p=sandbox.UcrStandbyTransport.createFirstPictureRecovery({now:()=>now,current:()=>current,rendered:()=>rendered,request:()=>{requests++;return true;}});
  assert.equal(p.observe("unknown"),false);assert.equal(p.observe("delta"),true);assert.equal(requests,1);
  now+=100;assert.equal(p.observe("key"),false);
  now+=149;assert.equal(p.observe("delta"),false);
  now+=100;assert.equal(p.observe("delta"),false,"allow the authenticated keyframe time to render");
  now+=1;assert.equal(p.observe("delta"),true);assert.equal(requests,2);
  now+=250;assert.equal(p.observe("delta"),true);assert.equal(requests,3);
  now+=250;assert.equal(p.observe("delta"),false);assert.equal(requests,3);
  const q=sandbox.UcrStandbyTransport.createFirstPictureRecovery({now:()=>now,current:()=>current,rendered:()=>rendered,request:()=>{requests++;return true;}});
  rendered=true;assert.equal(q.observe("delta"),false);rendered=false;current=false;assert.equal(q.observe("delta"),false);
  current=true;now+=1000;assert.equal(q.observe("delta"),false);assert.equal(requests,3);
});

test("acknowledged first-picture request shares the bounded delta retry episode",()=>{
  const sandbox={TextEncoder,TextDecoder,ArrayBuffer,Uint8Array,setInterval:()=>1,clearInterval:()=>{}};
  runInNewContext(script("standby_transport.js"),sandbox);
  let now=10000,current=false,rendered=false,requests=0;
  const p=sandbox.UcrStandbyTransport.createFirstPictureRecovery({now:()=>now,current:()=>current,rendered:()=>rendered,request:()=>{requests++;return true;}});
  assert.equal(p.begin(),false,"no hint before exact promotion");current=true;
  assert.equal(p.begin(),true);assert.equal(p.begin(),false);assert.equal(p.observe("delta"),false);
  now+=250;assert.equal(p.observe("delta"),true);now+=250;assert.equal(p.observe("delta"),true);
  now+=250;assert.equal(p.observe("delta"),false);assert.equal(requests,3);
  const q=sandbox.UcrStandbyTransport.createFirstPictureRecovery({now:()=>now,current:()=>current,rendered:()=>rendered,request:()=>{requests++;return true;}});
  rendered=true;assert.equal(q.begin(),false);assert.equal(requests,3);
});

test("active audio receiver gets a fresh stream without reusing retired receiver state",()=>{
  const source=script("client.js"),start=source.indexOf("function ucrBindNativeAudioOutputTrack("),end=source.indexOf("// Keep browser playback attempts tied",start);
  assert.ok(start>=0&&end>start);
  const track=()=>({kind:"audio",readyState:"live"});
  class Stream{constructor(tracks){this.tracks=Array.from(tracks);}getAudioTracks(){return [...this.tracks];}}
  const oldTrack=track(),nextTrack=track(),oldStream=new Stream([oldTrack]),audio={srcObject:oldStream,volume:.6,muted:false};
  const old={getReceivers:()=>[{track:oldTrack}]},pc={getReceivers:()=>[{track:nextTrack}]};
  const c={ucrNativeRtpAudio:audio,ucrNativeAudioPlayAttempt:{pending:true},peer:old,MediaStream:Stream};
  runInNewContext(source.slice(start,end),c);
  assert.equal(c.ucrBindNativeAudioOutputTrack(pc,nextTrack),false);
  assert.equal(audio.srcObject,oldStream);c.peer=pc;
  assert.equal(c.ucrBindNativeAudioOutputTrack(pc,oldTrack),false);
  assert.equal(c.ucrBindNativeAudioOutputTrack(pc,nextTrack),true);
  assert.notEqual(audio.srcObject,oldStream);assert.equal(audio.srcObject.getAudioTracks()[0],nextTrack);
  assert.equal(oldStream.getAudioTracks()[0],oldTrack);assert.equal(audio.volume,.6);assert.equal(audio.muted,false);
  assert.equal(pc.__ucrNativeAudioSink.stream,audio.srcObject);assert.equal(c.ucrNativeAudioPlayAttempt,null);
  assert.equal(c.ucrBindNativeAudioOutputTrack(old,oldTrack),false);
  const ambiguous={getReceivers:()=>[{track:nextTrack},{track:nextTrack}]};c.peer=ambiguous;
  assert.equal(c.ucrBindNativeAudioOutputTrack(ambiguous,nextTrack),false);
});

test("standby first-picture hint can use fast cadence only with the current physical episode",()=>{
  const source=script("webrtc_session.js");const start=source.indexOf('const E2EE_KEYFRAME_REQUEST_BYTES=');const end=source.indexOf('function receiveE2eeChunkV2(',start);
  assert.ok(start>=0&&end>start);
  let now=10000,sent=0,active=true;
  const proof={active:()=>active,intervalMs:250};
  const sandbox={window:{},peer:{__ucrStandbyFirstPicture:proof},TextEncoder,Date:{now:()=>now},ucrNativeRtpMode:true,e2eeChannelV2:{readyState:"open",send(){sent++;}},e2eeV2LossCounters:{keyframeRequestsSent:0}};
  runInNewContext(source.slice(start,end),sandbox);
  const request=sandbox.window.ucrRequestRemoteVideoKeyframe;
  assert.equal(request("standby-first-picture"),false);assert.equal(request("standby-first-picture",{...proof}),false);
  assert.equal(request("standby-first-picture",proof),true);now+=249;assert.equal(request("standby-first-picture",proof),false);
  now+=1;assert.equal(request("standby-first-picture",proof),true);assert.equal(sent,2);
  active=false;now+=250;assert.equal(request("standby-first-picture",proof),false);
  assert.equal(request(),false,"ordinary recovery keeps its existing 5s bound");
});

test("native transform notifies only current authenticated camera frames, never content or stale endpoint",async()=>{
  const {installUcrNativeRtpE2ee,ucrSealNativeRtpFrame}=await import("../sdk/typescript/src/native_rtp_e2ee.ts");
  const {encodeSfuForwardEnvelopeWire}=await import("../sdk/typescript/src/sfu_forward_wire.ts");
  function fixtureEndpoint(openHook){let plain;return {
    async sealForNativeRtp(frame){plain=frame.bytes.slice();return encodeSfuForwardEnvelopeWire({frame:{header:{
      tenantId:"fixture-tenant",namespaceId:"fixture-namespace",callId:"fixture-call",groupId:"fixture-group",streamId:frame.streamId,
      source:{principalId:"fixture-principal",kind:"person"},sourceDeviceId:"fixture-device",negotiationRef:"fixture-negotiation",
      negotiationGeneration:1n,cryptoEpoch:1n,cryptoStateRef:"fixture-state",cryptoSuite:"ucr.v1",headerVersion:frame.videoSourceKind==="screen_share"?2:1,mediaKind:frame.mediaKind,videoSourceKind:frame.videoSourceKind??null,sequence:1n,mediaTimestamp:1n,keyframe:frame.keyframe},
      nonce:new Uint8Array(24).fill(3),ciphertext:Uint8Array.of(7,8,9),sourceSignature:{keyId:"fixture-key",algorithmId:"ed25519",algorithmVersion:1,signature:new Uint8Array(64).fill(5)}}});},
    async openFromNativeRtp(){await openHook?.();return plain;}};}
  for(const mode of ["key","delta","observer-failure","screen","rejected","retired","route-change","audio","audio-retired","audio-route-change"]){
    let owner,scope=0;const endpoint=fixtureEndpoint(mode.endsWith("retired")?()=>{owner=null;}:mode.endsWith("route-change")?()=>{scope++;}:null);owner=endpoint;
    const audio=mode.startsWith("audio");
    const type=mode==="delta"||audio?"delta":"key",route=audio?"audio":mode==="screen"?"screen":"video";
    const frame={data:new Uint8Array(16).fill(42).buffer,type,timestamp:2};
    const sealed=await ucrSealNativeRtpFrame(endpoint,route,frame);assert.ok(sealed);
    const input={...frame,data:mode==="rejected"?new Uint8Array(1).buffer:sealed};
    const observed=[],delivered=[],closed=deferred();
    const sender={createEncodedStreams:()=>({readable:new ReadableStream({start(c){c.close();}}),writable:new WritableStream()})};
    const receiver={track:{kind:audio?"audio":"video"},createEncodedStreams:()=>({readable:new ReadableStream({start(c){c.enqueue(input);c.close();}}),writable:new WritableStream({write(value){delivered.push(value);},close(){closed.resolve();}})})};
    const mid=mode==="screen"?"screen":"camera";
    const physical={getTransceivers:()=>[{sender,receiver,mid}]};
    assert.equal(installUcrNativeRtpE2ee(physical,()=>owner,{screenMid:"screen",observationScope:()=>scope,onAuthenticatedCameraFrame(...args){observed.push(args);if(mode==="observer-failure")throw Error("test observer failure");}}),1);
    await Promise.race([closed.promise,new Promise((_,reject)=>setTimeout(()=>reject(Error("native hook did not finish")),2000))]);
    const valid=mode!=="rejected"&&!mode.endsWith("retired");
    assert.equal(delivered.length,valid?1:0,mode);
    const progress=physical.__ucrReadNativeRtpProgress();
    const current=valid&&!mode.endsWith("route-change");
    assert.equal(progress.openedCamera,current&&mode!=="screen"&&!audio?1:0,mode);
    assert.equal(progress.openedScreen,valid&&mode==="screen"?1:0,mode);
    assert.equal(progress.openedAudio,current&&audio?1:0,mode);
    assert.equal(progress.lastAuthenticatedAudioOpenAt>0,current&&audio,mode);
    assert.equal(progress.lastAuthenticatedCameraOpenAt>0,current&&mode!=="screen"&&!audio,mode);
    const timing=physical.__ucrTakeNativeRtpTiming();
    if(current&&audio){
      assert.ok(timing&&Number.isFinite(timing.openMaxMs));
      assert.ok(Object.isFrozen(timing));
    }else assert.equal(timing,null,"retired/changed scope cannot contribute current timing");
    assert.equal(physical.__ucrTakeNativeRtpTiming(),null,"window consumed once");

    assert.ok(Object.isFrozen(progress));

    assert.deepEqual(observed,current&&mode!=="screen"&&!audio?[[type]]:[],mode);
    if(valid)assert.deepEqual(new Uint8Array(delivered[0].data),new Uint8Array(frame.data),"observer cannot change accepted plaintext");
  }
});

test("preflight uses the canonical current media proof and exposes the exact denied owner",async()=>{
  const mediaArbiter=await import(new URL("media_arbiter.js",root));
  const now=10000,channel={readyState:"open"};
  const pc={connectionState:"connected",iceConnectionState:"connected",__ucrReceipts:{version:9,channel,last:{at:now}},
    __ucrNativeHealth:{audio:{freshPlayout:true,recvStalled:false,playout:{lastPlayoutAt:now}},
      last:{dtls:"connected",pair:"succeeded",consentAgeMs:100,openedAudioDelta:1}}};
  const context={window:{ucrStandbyTransportEnabled:true},peer:pc,sessionActive:true,mediaActive:true,navigator:{onLine:true},
    ucrNativeRtpMode:true,e2eeAdapterReady:true,claims:{call_id:"fp-m-test"},restarting:false,
    startWebRtc:{offerOwner:{}},screenStream:null,mediaArbiter,e2eeAudioChannel:channel};
  runInNewContext(script("standby_transport.js"),context);
  const blocked=()=>context.ucrStandbyPreflightBlocker(pc,now);
  assert.equal(blocked(),null);
  assert.equal(mediaArbiter.hasFreshAuthenticatedMedia(pc,now),true);
  const last=pc.__ucrNativeHealth.last,audio=pc.__ucrNativeHealth.audio;
  for(const [object,key,value,reason] of [[audio,"freshPlayout",false,"playout"],[last,"pair","in-progress","selected-pair"],
      [last,"consentAgeMs",null,"consent"],[last,"openedAudioDelta",0,"authenticated-audio"]]){
    const old=object[key];object[key]=value;
    assert.equal(blocked(),reason);assert.equal(mediaArbiter.hasFreshAuthenticatedMedia(pc,now),false);object[key]=old;
  }
  pc.__ucrReceipts.version=8;assert.equal(blocked(),"receipt-version");pc.__ucrReceipts.version=9;
  pc.__ucrReceipts.last.at=now-1501;assert.equal(blocked(),"receipt-age");pc.__ucrReceipts.last.at=now;
  context.startWebRtc.standbyOwner={};assert.equal(blocked(),"lease");
});
