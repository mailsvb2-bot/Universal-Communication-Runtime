#!/usr/bin/env node
// Executes the ACTUAL heartbeat owners from client.html against mocks.
// Regressions for audit findings (field dumps 2026-12-09):
//  P1-1 a LOCAL failure while restoring media after the server had already
//       admitted the heartbeat (capture / MLS restore / offer) surfaced as
//       "Conference authorization could not be verified" and ended the call;
//  P1-2 after a network suspension media waited for the next periodic
//       heartbeat (up to 15 s) instead of a bounded 1/2/4 s resume.
// Server verdicts (401/403/409/heartbeat_rejected) must stay terminal.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
function section(begin,end){
  const from=html.indexOf(begin),to=html.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return html.slice(from,to);
}
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+String(e.message||e).split("\n")[0]);}
}
const classifier=section("function ucrTransientControlFailure(","async function api(");

function heartbeatContext({restoreError=null,policyError=null,apiError=null}={}){
  const c={sessionActive:true,mediaActive:false,e2eeAdapterReady:false,sessionLifecycleGeneration:1,heartbeatRequestGeneration:0,
    heartbeatInFlight:false,heartbeatWatchdog:null,HEARTBEAT_AUTH_TIMEOUT_MS:12000,HEARTBEAT_MEDIA_TIMEOUT_MS:12000,activeSessionSequence:1,
    claims:{call_id:"fp-m-1",expires:Date.now()+3600e3},navigator:{onLine:true},ucrMediaActivationStage:"LOCAL_CAPTURE",
    ui:{status:{}},body:()=>({}),setTimeout:()=>0,clearTimeout(){},AbortController,Date,Error,
    suspendDirectNetworkMedia:Object.assign(()=>false,{generation:null}),
    joinedDirectMediaLifetime:()=>true,
    api:async()=>{if(apiError)throw apiError;return {json:async()=>({ok:true,code:"alive",admission_state:"admitted",media_policy:{}})};},
    applyMediaPolicy:async()=>{if(policyError)throw policyError;},
    recoverSuspendedDirectMedia:async()=>{if(restoreError)throw restoreError;return true;},
    applyAdmissionState:async()=>{}};
  const from=html.indexOf("let ucrLastHeartbeatOkAt=0;"),to=html.indexOf("\n}\n",html.indexOf("async function heartbeat(){",from));
  assert.ok(from>=0&&to>from,"Missing actual browser function: heartbeat()");
  vm.runInNewContext(classifier+html.slice(from,to)+"\n}\n;this.hb=heartbeat;this.reprobe=ucrReprobeSuspendedNow;this.ok=()=>ucrLastHeartbeatOkAt;",c);
  return c;
}

await check("P1-1 local failure is not an authorization verdict",async()=>{
  const c=heartbeatContext({restoreError:Object.assign(new Error("Could not start video source"),{name:"NotReadableError"})});
  let thrown=null;await c.hb().catch(e=>{thrown=e;});
  assert.ok(thrown,"failure is reported to the heartbeat owner");
  assert.equal(thrown.code,"local_media_failure","P1-1: post-admission local failure is tagged as local");
  assert.equal(thrown.stage,"LOCAL_CAPTURE");
  assert.ok(c.ok()>0,"the server DID admit this heartbeat");
});
await check("P1-1 nested server status stays a server verdict",async()=>{
  const c=heartbeatContext({policyError:Object.assign(new Error("forbidden"),{status:403})});
  let thrown=null;await c.hb().catch(e=>{thrown=e;});
  assert.equal(thrown.status,403);assert.notEqual(thrown.code,"local_media_failure");
  const d=heartbeatContext({apiError:Object.assign(new Error("unauthorized"),{status:401})});
  let t2=null;await d.hb().catch(e=>{t2=e;});
  assert.equal(t2.status,401);assert.notEqual(t2.code,"local_media_failure");
});

await check("E01: incomplete gateway response never completes the heartbeat",async()=>{
  for(const response of [
    new Response("<html>Temporarily unavailable</html>"),
    Response.json({ok:true,code:"alive"}),
    Response.json({ok:true,code:"alive",admission_state:"unknown"}),
  ]){
    const c=heartbeatContext(),states=[];
    c.ucrRecordDiagnostic=()=>{};
    c.api=async()=>response;
    c.applyMediaPolicy=async()=>states.push("policy");
    c.applyAdmissionState=async state=>states.push(state);
    await assert.rejects(c.hb(),error=>error.code==="heartbeat_response_unavailable");
    assert.equal(c.ok(),0);
    assert.deepEqual(states,[]);
    assert.equal(c.heartbeatInFlight,false);
  }
});

await check("R12: local restore deadline is independent of HTTP authorization",async()=>{
  const c=heartbeatContext();const timers=new Map();let id=0,release,failures=[];
  c.setTimeout=(fn,ms)=>{timers.set(++id,{fn,ms});return id;};c.clearTimeout=id=>timers.delete(id);
  c.ucrHandleHeartbeatFailure=(g,e)=>failures.push(e.code);
  c.recoverSuspendedDirectMedia=()=>new Promise(r=>release=r);
  const run=c.hb();for(let i=0;i<10;i++)await Promise.resolve();
  assert.equal(typeof release,"function");assert.equal(timers.size,1);
  assert.ok(c.ok()>0);assert.equal(c.heartbeatWatchdog,2);
  timers.get(2).fn();assert.deepEqual(failures,["local_media_failure"]);
  assert.equal(c.heartbeatInFlight,false);release(true);await run;
});
await check("R12: withdrawal precedes asynchronous policy publication",async()=>{
  const c=heartbeatContext();const order=[];
  c.api=async()=>({json:async()=>({ok:true,code:"alive",admission_state:"closed",media_policy:{}})});
  c.applyAdmissionState=async()=>{order.push("closed");};c.applyMediaPolicy=async()=>{order.push("policy");};
  await c.hb();assert.deepEqual(order,["closed","policy"]);
});
function ownerContext(){
  const st={ended:[],suspended:0,retries:0,counts:[],events:[],ticks:0,timers:[]};
  const c={sessionActive:true,sessionLifecycleGeneration:7,claims:{call_id:"fp-m-1",expires:Date.now()+3600e3},
    heartbeatInFlight:false,navigator:{onLine:true},Date,
    ucrHeartbeatDeadlineAt:0,ucrActiveHeartbeatProbe:null,ucrHeartbeatBackoff:{generation:-1,until:0},HEARTBEAT_AUTH_TIMEOUT_MS:12000,
    joinedDirectMediaLifetime:()=>c.claims.call_id.startsWith("fp-m-"),
    endUnverifiedMedia:(g,msg,auto)=>{st.ended.push({msg,auto:!!auto});},
    suspendDirectNetworkMedia:Object.assign(()=>{st.suspended++;return c.joinedDirectMediaLifetime();},{generation:null}),
    scheduleWebRtcRetry:()=>st.retries++,renewLocalRoomGrant:async()=>{},
    ucrCountRecovery:(k,r)=>st.counts.push(k),ucrRecordDiagnostic:m=>st.events.push(m),
    heartbeat:async()=>{st.ticks++;},
    setTimeout:(fn,ms)=>{st.timers.push({fn,ms});return st.timers.length;},clearTimeout(){}};
  vm.runInNewContext(classifier+section("function ucrHeartbeatTick(){","// Canonical Device registration")+
    ";this.fail=ucrHandleHeartbeatFailure;this.resume=ucrScheduleSuspendedResume;this.tick=ucrHeartbeatTick;",c);
  st.c=c;return st;
}
await check("P1-1 owner: suspend+retry, bounded, then fresh admission",async()=>{
  const st=ownerContext();
  const local=()=>Object.assign(new Error("x"),{code:"local_media_failure",stage:"OFFER"});
  st.c.fail(7,local());st.c.fail(7,local());
  assert.equal(st.ended.length,0,"P1-1: no call end for local media failures");
  assert.equal(st.suspended,2);
  assert.equal(st.counts.filter(k=>k==="localMediaFailures").length,2);
  st.c.fail(7,local());
  assert.equal(st.ended.length,1,"bounded: the third consecutive failure re-enters fresh admission");
  assert.equal(st.ended[0].auto,true,"auto-recover through canonical fresh admission");
  assert.doesNotMatch(st.ended[0].msg,/authoriz/i,"P1-1: never reported as an authorization failure");
});
await check("new session has its own local retry budget",async()=>{
  const st=ownerContext(),e={code:"local_media_failure"};
  st.c.fail(7,e);st.c.fail(7,e);
  st.c.sessionLifecycleGeneration=8;
  st.c.fail(8,e);st.c.fail(7,e);st.c.fail(8,e);
  assert.equal(st.ended.length,0);
  st.c.fail(8,e);assert.equal(st.ended.length,1);
});
await check("P1-1 owner: server verdicts unchanged",async()=>{
  const st=ownerContext();
  st.c.fail(7,Object.assign(new Error("x"),{status:403}));
  assert.equal(st.ended[0].auto,false,"403 is terminal");
  st.c.fail(7,Object.assign(new Error("x"),{code:"heartbeat_rejected"}));
  assert.match(st.ended[1].msg,/ended by host or server policy/);
  st.c.fail(7,Object.assign(new Error("t"),{name:"TimeoutError"}));
  assert.equal(st.ended.length,2,"transient = suspend");
  st.c.fail(6,Object.assign(new Error("x"),{status:403}));
  assert.equal(st.ended.length,2,"stale generation ignored");
  // One owner for timer, online and visibility.
  assert.match(html,/heartbeatTimer=setInterval\(ucrHeartbeatTick,interval\);/);
  assert.equal((html.match(/heartbeat\(\)\.catch\(e=>ucrHandleHeartbeatFailure\(generation,e\)\)/g)||[]).length,3);
});
await check("C04: only confirmed lost admission permits fresh Join",async()=>{
  for(const [code,auto] of [["heartbeat_session_lost",true],["heartbeat_join_superseded",false],
                           ["heartbeat_rejected",false],["request_failed",false]]){
    const st=ownerContext();
    st.c.fail(7,{status:409,code});
    assert.equal(st.ended.length,1);
    assert.equal(st.ended[0].auto,auto,code);
  }
  const st=ownerContext();
  st.c.fail(7,{status:503,code:"heartbeat_unavailable"});
  assert.equal(st.ended.length,0,"backend unavailability is not session expiry");
  assert.equal(st.suspended,1);
});

await check("P1-2 fast resume 1/2/4 s",async()=>{
  const st=ownerContext();
  st.c.suspendDirectNetworkMedia.generation=7;
  st.c.resume(7);
  const delays=[];
  for(let i=0;i<5;i++){const t=st.timers.shift();delays.push(t.ms);t.fn();await Promise.resolve();}
  assert.deepEqual(delays,[1000,2000,4000,4000,4000],"P1-2: bounded fast probes instead of the 15 s interval");
  assert.equal(st.ticks,5,"each probe runs the single heartbeat tick");
  st.c.heartbeatInFlight=true;{const t=st.timers.shift();t.fn();}
  assert.equal(st.ticks,5,"never overlaps an in-flight heartbeat");
  st.c.heartbeatInFlight=false;st.c.navigator.onLine=false;{const t=st.timers.shift();t.fn();}
  assert.equal(st.ticks,5,"no request while offline");
  st.c.navigator.onLine=true;st.c.suspendDirectNetworkMedia.generation=null;
  {const t=st.timers.shift();t.fn();}
  assert.equal(st.timers.length,0,"stops once the suspension is released");
  const susp=section("function suspendDirectNetworkMedia(generation){","async function recoverSuspendedDirectMedia(");
  assert.match(susp,/ucrScheduleSuspendedResume\(generation\)/,"every new suspension starts the fast resume");
});
await check("R9: suspended heartbeat diagnostics are bounded and content-free",async()=>{
  const st=ownerContext(),c=st.c;
  let now=100000;
  c.Date={now:()=>now};
  c.suspendDirectNetworkMedia.generation=7;
  c.suspendDirectNetworkMedia.since=now-1000;
  const error=()=>Object.assign(new Error("private request contents"),{name:"TimeoutError"});
  c.fail(7,error());
  assert.match(st.events[0],/Heartbeat still failing while suspended: timeout.*failure 1/);
  assert.doesNotMatch(st.events[0],/private request contents/);
  now+=1000;c.fail(7,error());assert.equal(st.events.length,1);
  now+=29000;c.fail(7,error());assert.match(st.events[1],/failure 3/);
  c.fail(6,error());assert.equal(st.events.length,2);
  now+=1000;c.suspendDirectNetworkMedia.since=now;c.fail(7,error());
  assert.match(st.events[2],/failure 1/);
});
await check("R9: interface change wakes suspended canonical heartbeat",async()=>{
  const st=ownerContext(),c=st.c;
  let listener,routeRetries=0;
  c.navigator.connection={type:"wifi",addEventListener:(name,fn)=>{assert.equal(name,"change");listener=fn;}};
  c.mediaActive=false;c.scheduleWebRtcRetry=()=>routeRetries++;
  // r10: a suspended interface change re-probes through ucrReprobeSuspendedNow,
  // which supersedes a hung probe and still runs the ONE heartbeat tick.
  vm.runInNewContext(section("function ucrReprobeSuspendedNow(reason){","\nasync function heartbeat(){"),c);
  vm.runInNewContext(section("const ucrNetworkConnection=","window.addEventListener(\"offline\""),c);
  c.suspendDirectNetworkMedia.generation=7;
  c.navigator.connection.type="cellular";listener();assert.equal(st.ticks,1);
  listener();assert.equal(st.ticks,1,"unchanged interface must not wake twice");
  c.navigator.onLine=false;c.navigator.connection.type="wifi";listener();assert.equal(st.ticks,1);
  c.navigator.onLine=true;c.suspendDirectNetworkMedia.generation=null;c.mediaActive=true;
  c.navigator.connection.type="cellular";listener();assert.equal(routeRetries,1);
});
await check("B02: an active route change fences a hung fetch without interrupting good media",async()=>{
  const c=heartbeatContext();const requests=[],timers=new Map();let id=0,applied=0;
  c.mediaActive=true;c.setTimeout=(fn,ms)=>{timers.set(++id,{fn,ms});return id;};
  c.clearTimeout=id=>timers.delete(id);
  c.ucrRecordDiagnostic=()=>{};
  const runs=[];c.ucrHeartbeatTick=()=>{runs.push(c.hb());};
  c.api=async(_path,_body,signal)=>new Promise(resolve=>requests.push({resolve,signal}));
  c.applyMediaPolicy=async()=>{applied++;};
  const admitted={json:async()=>({ok:true,code:"alive",admission_state:"admitted",media_policy:{}})};
  const older=c.hb();
  assert.equal(requests.length,1);
  assert.equal(c.reprobe("network interface changed"),true);
  assert.equal(requests.length,2,"new HTTPS request begins within the same event");
  assert.equal(requests[0].signal.aborted,true);
  assert.equal(requests[1].signal.aborted,false);
  assert.equal(c.mediaActive,true);
  assert.equal([...timers.values()][0].ms,2500);
  c.reprobe("browser online");
  assert.equal(requests.length,2,"do not overlap the active probe");
  ++c.sessionLifecycleGeneration;++c.heartbeatRequestGeneration;c.sessionActive=false;
  requests[0].resolve(admitted);requests[1].resolve(admitted);
  await Promise.all([older,...runs]);
  assert.equal(applied,0,"neither request can apply a late admission after Leave");
});

await check("B02: Retry-After retains healthy media only inside the original absolute deadline",async()=>{
  const c=heartbeatContext();let now=10000,writes=0,stops=0,timerId=0;
  const timers=new Map();
  c.Date={now:()=>now};
  c.mediaActive=true;c.ucrRecordDiagnostic=()=>{};
  c.setTimeout=(fn,ms)=>{timers.set(++timerId,{fn,ms,at:now+ms});return timerId;};
  c.clearTimeout=id=>timers.delete(id);
  c.suspendDirectNetworkMedia=Object.assign(()=>{stops++;c.mediaActive=false;return true;},{generation:null});
  c.api=async()=>{
    writes++;
    throw Object.assign(new Error("rate limited"),{status:429,retryAfterMs:20000});
  };
  vm.runInNewContext(section("function ucrHeartbeatTick(){","// Canonical Device registration"),c);
  c.reprobe("network interface changed");
  for(let n=0;n<10;n++)await Promise.resolve();
  assert.equal(writes,1);assert.equal(stops,0);assert.equal(c.mediaActive,true);
  assert.equal(timers.size,1);
  const [[id,timer]]=[...timers];
  assert.equal(timer.at,22000,"Retry-After cannot extend capture authorization");
  now=14000;c.reprobe("browser online");
  assert.equal(writes,1,"do not bypass provider backoff on another network hint");
  now=22000;timers.delete(id);timer.fn();
  assert.equal(writes,1);assert.equal(stops,1);assert.equal(c.mediaActive,false);
});

await check("B02: bounded failed HTTPS attempts do not tear down still-authorized RTP",async()=>{
  const c=heartbeatContext();let now=10000,writes=0,stops=0,timerId=0,applied=0;
  const timers=new Map(),settle=async()=>{for(let n=0;n<16;n++)await Promise.resolve();};
  c.Date={now:()=>now};
  c.Math={min:Math.min,max:Math.max,floor:Math.floor,random:()=>0};
  c.mediaActive=true;c.ucrRecordDiagnostic=()=>{};
  c.setTimeout=(fn,ms)=>{timers.set(++timerId,{fn,at:now+ms});return timerId;};
  c.clearTimeout=id=>timers.delete(id);
  c.suspendDirectNetworkMedia=Object.assign(()=>{stops++;return true;},{generation:null});
  c.applyMediaPolicy=async()=>{applied++;};
  c.api=async()=>{
    if(++writes===2)return new Response("<html>Gateway restarting</html>");
    if(writes<=3)throw Object.assign(new Error("network timeout"),{name:"TimeoutError"});
    return {json:async()=>({ok:true,code:"alive",admission_state:"admitted",media_policy:{}})};
  };
  vm.runInNewContext(section("function ucrHeartbeatTick(){","// Canonical Device registration"),c);
  c.reprobe("network interface changed");await settle();
  for(const delay of [1000,2000,4000]){
    assert.equal(timers.size,1);
    const [[id,timer]]=[...timers];
    assert.equal(timer.at-now,delay);
    now=timer.at;timers.delete(id);timer.fn();await settle();
  }
  assert.equal(writes,4);assert.equal(stops,0);assert.equal(applied,1);
  assert.equal(c.mediaActive,true);assert.equal(timers.size,0);
});

await check("Field 29 Dec: ordinary HTTPS interruption keeps the proven current RTP leg within its original budget",async()=>{
  const c=heartbeatContext();let now=10000,writes=0,stops=0,timerId=0,applied=0;
  const timers=new Map(),settle=async()=>{for(let n=0;n<16;n++)await Promise.resolve();};
  c.Date={now:()=>now};c.Math={min:Math.min,max:Math.max,floor:Math.floor,random:()=>0};
  c.mediaActive=true;c.ucrRecordDiagnostic=()=>{};c.syncReceiveSubscriptions=async()=>{};
  c.setTimeout=(fn,ms)=>{timers.set(++timerId,{fn,at:now+ms});return timerId;};
  c.clearTimeout=id=>timers.delete(id);
  c.suspendDirectNetworkMedia=Object.assign(()=>{stops++;c.mediaActive=false;return true;},{generation:null});
  c.applyMediaPolicy=async()=>{applied++;};
  c.api=async()=>{
    writes++;
    if(writes===2)throw Object.assign(new Error("network error"),{name:"TimeoutError"});
    return {json:async()=>({ok:true,code:"alive",admission_state:"admitted",media_policy:{}})};
  };
  vm.runInNewContext(section("function ucrHeartbeatTick(){","// Canonical Device registration"),c);
  await c.hb();assert.equal(applied,1);
  now=25022;c.e2eeAdapterReady=true;
  c.peer={connectionState:"connected",iceConnectionState:"connected",__ucrNativeHealth:{
    audio:{freshPlayout:true,recvStalled:false,playout:{lastPlayoutAt:now-127}},
    last:{dtls:"connected",pair:"succeeded",consentAgeMs:2001,openedAudioDelta:45}}};
  c.ucrHeartbeatTick();await settle();
  assert.equal(stops,0,"a transport error alone must not destroy working encrypted audio");
  assert.equal(c.mediaActive,true);assert.equal(timers.size,1);
  const [[id,timer]]=[...timers];assert.equal(timer.at,now+1000);
  now=timer.at;timers.delete(id);timer.fn();await settle();
  assert.equal(writes,3);assert.equal(applied,2);assert.equal(stops,0);assert.equal(timers.size,0);
});
await check("Field: ordinary heartbeat retry cannot use stale/replaced media or outlive prior authorization",async()=>{
  for(const caseName of ["stale","no-open","no-consent","offline","new-peer","expired","denied","budget"]){
    const c=heartbeatContext();let now=10000,stops=0,ended=0,timerId=0,writes=0;
    const timers=new Map(),settle=async()=>{for(let n=0;n<16;n++)await Promise.resolve();};
    c.Date={now:()=>now};c.Math={min:Math.min,max:Math.max,floor:Math.floor,random:()=>0};
    c.mediaActive=true;c.ucrRecordDiagnostic=()=>{};c.syncReceiveSubscriptions=async()=>{};
    c.endUnverifiedMedia=()=>{ended++;};
    c.setTimeout=(fn,ms)=>{timers.set(++timerId,{fn,at:now+ms});return timerId;};c.clearTimeout=id=>timers.delete(id);
    c.suspendDirectNetworkMedia=Object.assign(()=>{stops++;c.mediaActive=false;return true;},{generation:null});
    c.api=async()=>{if(++writes===1)return {json:async()=>({ok:true,code:"alive",admission_state:"admitted",media_policy:{}})};
      if(caseName==="offline"){c.navigator.onLine=false;}
      if(caseName==="denied")throw Object.assign(new Error("forbidden"),{status:403});
      throw Object.assign(new Error("network"),{name:"TimeoutError"});};
    vm.runInNewContext(section("function ucrHeartbeatTick(){","// Canonical Device registration"),c);
    await c.hb();now=caseName==="expired"?38000:25022;c.e2eeAdapterReady=true;
    c.peer={connectionState:"connected",iceConnectionState:"connected",__ucrNativeHealth:{
      audio:{freshPlayout:true,recvStalled:false,playout:{lastPlayoutAt:now-(caseName==="stale"?3000:127)}},
      last:{dtls:"connected",pair:"succeeded",consentAgeMs:caseName==="no-consent"?6001:2001,openedAudioDelta:caseName==="no-open"?0:45}}};
    if(caseName==="new-peer")delete c.peer.__ucrNativeHealth;
    c.ucrHeartbeatTick();await settle();
    if(caseName==="budget"){
      assert.equal(stops,0);assert.equal(timers.size,1);
      // A hung tab can wake after the absolute deadline; no late retries.
      const [[id,timer]]=[...timers];now=37000;timers.delete(id);timer.fn();await settle();
      assert.equal(stops,1);assert.equal(writes,2);
    }else if(caseName==="denied"){assert.equal(ended,1);assert.equal(stops,0);}
    else{assert.equal(stops,1,caseName);assert.equal(timers.size,0);}
  }
});

await check("diagnostics: resume duration",async()=>{
  const c={window:{__ucrRecoveryTotals:{}},Date};
  vm.runInNewContext(section("function ucrCountRecovery(kind,reason){","\n}\n")+"\n}\n"+section("function ucrRecordResume(since){","\n}\n")+"\n}\nthis.r=ucrRecordResume;",c);
  c.r(Date.now()-3200);
  const t=c.window.__ucrRecoveryTotals;
  assert.equal(t.resumes,1);assert.ok(t.lastResumeMs>=3200&&t.maxResumeMs>=3200);
});
assert.deepEqual(failures,[],"failed: "+failures.join(", "));
console.log("PASS: local media failures are not authorization verdicts and are bounded; server verdicts stay terminal; one heartbeat owner; suspension resumes at 1/2/4 s");
