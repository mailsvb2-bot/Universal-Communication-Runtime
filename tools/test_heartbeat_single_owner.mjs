#!/usr/bin/env node
// Executes the ACTUAL heartbeat owners from client.html against mocks.
// Regressions for audit findings (field dumps 2026-12-09):
//  P1-1 a LOCAL failure while restoring media after the server had already
//       admitted the heartbeat (capture / MLS restore / offer) surfaced as
//       "Conference authorization could not be verified" and ended the call;
//  P1-2 after a network suspension media waited for the next periodic
//       heartbeat (up to 15 s) instead of a bounded 1/2/4 s resume.
// Server verdicts (401/403/409/heartbeat_rejected) must stay terminal.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync(process.env.UCR_CLIENT_HTML||"crates/ucr-realtime-web/static/client.html","utf8").replace(/\r\n/g,"\n");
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
    api:async()=>{if(apiError)throw apiError;return {json:async()=>({admission_state:"admitted",media_policy:{}})};},
    applyMediaPolicy:async()=>{if(policyError)throw policyError;},
    recoverSuspendedDirectMedia:async()=>{if(restoreError)throw restoreError;return true;},
    applyAdmissionState:async()=>{}};
  const from=html.indexOf("let ucrLastHeartbeatOkAt=0;"),to=html.indexOf("\n}\n",html.indexOf("async function heartbeat(){",from));
  assert.ok(from>=0&&to>from,"Missing actual browser function: heartbeat()");
  vm.runInNewContext(classifier+html.slice(from,to)+"\n}\n;this.hb=heartbeat;this.ok=()=>ucrLastHeartbeatOkAt;",c);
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
  c.api=async()=>({json:async()=>({admission_state:"closed",media_policy:{}})});
  c.applyAdmissionState=async()=>{order.push("closed");};c.applyMediaPolicy=async()=>{order.push("policy");};
  await c.hb();assert.deepEqual(order,["closed","policy"]);
});
function ownerContext(){
  const st={ended:[],suspended:0,retries:0,counts:[],events:[],ticks:0,timers:[]};
  const c={sessionActive:true,sessionLifecycleGeneration:7,claims:{call_id:"fp-m-1",expires:Date.now()+3600e3},
    heartbeatInFlight:false,navigator:{onLine:true},Date,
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
await check("diagnostics: resume duration",async()=>{
  const c={window:{__ucrRecoveryTotals:{}},Date};
  vm.runInNewContext(section("function ucrCountRecovery(kind,reason){","\n}\n")+"\n}\n"+section("function ucrRecordResume(since){","\n}\n")+"\n}\nthis.r=ucrRecordResume;",c);
  c.r(Date.now()-3200);
  const t=c.window.__ucrRecoveryTotals;
  assert.equal(t.resumes,1);assert.ok(t.lastResumeMs>=3200&&t.maxResumeMs>=3200);
});
assert.deepEqual(failures,[],"failed: "+failures.join(", "));
console.log("PASS: local media failures are not authorization verdicts and are bounded; server verdicts stay terminal; one heartbeat owner; suspension resumes at 1/2/4 s");
