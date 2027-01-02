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
