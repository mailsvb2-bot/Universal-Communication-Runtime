#!/usr/bin/env node
// Executes the ACTUAL client.html owners against mocks. Regression for the
// field dumps of 2026-12-09 (Android + Windows, native RTP):
//  1. a heartbeat that exceeded api()'s own 10 s deadline rejected with
//     DOMException "TimeoutError" and was classified as an authorization
//     failure: the phone was retired ("Conference authorization could not be
//     verified") instead of suspending media and recovering;
//  2. the PC then kept a bare "Connected" for ~167 s with an empty canonical
//     receive roster and zero inbound media.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/client.html","utf8").replace(/\r\n/g,"\n");
function section(begin,end){
  const from=source.indexOf(begin),to=source.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return source.slice(from,to);
}

// --- 1. control-plane failure classification ---------------------------
const classifier=section("function ucrTransientControlFailure(","async function api(");
const c={};
runInNewContext(classifier+";globalThis.f=ucrTransientControlFailure;globalThis.NetTypeError=TypeError;",c);
const f=c.f;
const domError=name=>Object.assign(new Error(name),{name});
assert.equal(f(domError("TimeoutError")),true,"api() deadline (AbortSignal.timeout) is transport evidence");
assert.equal(f(domError("AbortError")),true,"heartbeat watchdog abort is transport evidence");
assert.equal(f(new c.NetTypeError("Failed to fetch")),true,"network failure is transport evidence");
for(const status of [408,429,500,502,503,504])
  assert.equal(f(Object.assign(new Error("x"),{status})),true,`HTTP ${status} is retryable`);
for(const status of [400,401,403,404,409])
  assert.equal(f(Object.assign(new Error("x"),{status})),false,`HTTP ${status} is a server verdict`);
assert.equal(f(Object.assign(domError("TimeoutError"),{code:"heartbeat_rejected"})),false,
  "an explicit heartbeat rejection is never transient");
assert.equal(f(new Error("activation failed")),false,"unknown local errors stay fail-closed");
assert.equal(f(null),false);

// One heartbeat failure owner uses the single classifier; the timer, the
// browser online event and tab re-show all route to it.
const failureOwner=section("function ucrHandleHeartbeatFailure(","// Bounded fast resume");
assert.match(failureOwner,/const transient=ucrTransientControlFailure\(e\);\s*\n\s*if\(transient&&suspendDirectNetworkMedia\(generation\)\)return;/);
assert.match(source,/heartbeatTimer=setInterval\(ucrHeartbeatTick,interval\);/);
assert.equal((source.match(/heartbeat\(\)\.catch\(e=>ucrHandleHeartbeatFailure\(generation,e\)\)/g)||[]).length,3,"timer, online, visibility share one owner");
assert.doesNotMatch(source,/e instanceof TypeError\|\|e\.name==="AbortError"\|\|\[408/,"no second, divergent classifier");
// api()'s local deadline is still shorter than the heartbeat watchdog, so the
// TimeoutError path is the one a slow heartbeat actually takes.
const api=section("async function api(","function endpointStateKey(");
assert.match(api,/AbortSignal\.timeout\(cleanup\?5000:10000\)/);
assert.match(source,/const HEARTBEAT_AUTH_TIMEOUT_MS=12000;/);

// --- 2. honest remote presence from the canonical roster ---------------
const presence=section("let ucrRemoteAbsentSince=0","function resetReceiveRoster(");
const events=[];
const ctx={
  sessionActive:true,mediaActive:true,claims:{call_id:"fp-m-1"},
  joinedDirectMediaLifetime(){return ctx.sessionActive&&ctx.claims?.call_id?.startsWith("fp-m-")===true;},
  ucrRecordDiagnostic(message){events.push(message);},
  ui:{state:{textContent:"Connected"},status:{textContent:""}},
  Date,Math
};
runInNewContext(presence+";globalThis.api={ucrReflectRemotePresence,ucrConnectedLabel};",ctx);
const p=ctx.api;
p.ucrReflectRemotePresence(true);
assert.equal(ctx.ui.state.textContent,"Connected");
assert.equal(events.length,0);
p.ucrReflectRemotePresence(false);
assert.equal(ctx.ui.state.textContent,"Ожидание собеседника","empty roster must not stay a bare Connected");
assert.match(ctx.ui.status.textContent,/не завершён/);
assert.equal(p.ucrConnectedLabel(),"Ожидание собеседника","transport reconnects keep the honest label");
p.ucrReflectRemotePresence(false);
assert.equal(events.filter(e=>e.startsWith("Remote participant absent")).length,1,"absence is recorded once");
p.ucrReflectRemotePresence(true);
assert.equal(ctx.ui.state.textContent,"Connected");
assert.equal(p.ucrConnectedLabel(),"Connected");
assert.ok(events.some(e=>e.startsWith("Remote participant present after")));
// Recovery/terminal states are owned elsewhere and are never overridden.
ctx.ui.state.textContent="Reconnecting";p.ucrReflectRemotePresence(false);
assert.equal(ctx.ui.state.textContent,"Reconnecting");
p.ucrReflectRemotePresence(true);ctx.ui.state.textContent="Connected";
// A non-Direct conference roster is not a two-party presence signal.
ctx.claims={call_id:"room-1"};ctx.ui.state.textContent="Connected";
p.ucrReflectRemotePresence(false);
assert.equal(ctx.ui.state.textContent,"Connected");
// Absence evidence never leaks into a new joined session.
ctx.claims={call_id:"fp-m-1"};p.ucrReflectRemotePresence(false);
ctx.claims={call_id:"fp-m-2"};
assert.equal(p.ucrConnectedLabel(),"Connected");
// The canonical roster owner is the only caller.
const sync=section("async function syncReceiveSubscriptions(","function updateReceiveActiveSpeaker(");
assert.match(sync,/receiveRosterSources=sources;\n\s*if\(typeof ucrReflectRemotePresence==="function"\)ucrReflectRemotePresence\(sources\.length>0\);/);
assert.equal((source.match(/ucrReflectRemotePresence\(/g)||[]).length,2,"one definition, one canonical caller");

// --- 3. diagnostics that the 2026-12-09 dumps lacked --------------------
assert.match(source,/lifetimeAuthority:/);
assert.match(source,/lastHeartbeatOkAgoMs:/);
assert.match(source,/recoveryTotals:window\.__ucrRecoveryTotals/);
const track=section("function ucrDiagnosticTrack(","function ucrDiagnosticReport(");
const t={window:{}};
runInNewContext(track+";globalThis.d=ucrDiagnosticTrack;",t);
const cam=t.d({kind:"video",readyState:"live",enabled:true,muted:false,
  getSettings:()=>({deviceId:"secret",groupId:"secret",width:720,height:960,frameRate:24,aspectRatio:0.75,facingMode:"user",resizeMode:"none",zoom:1})});
assert.deepEqual({...cam.settings},{width:720,height:960,frameRate:24,aspectRatio:0.75,facingMode:"user",resizeMode:"none",zoom:1});
assert.equal(JSON.stringify(cam).includes("secret"),false,"no device identifiers in dumps");
console.log("PASS: TimeoutError/abort/network = suspend+recover; server verdicts stay terminal; empty Direct-Call roster is shown honestly; dumps carry lifetime authority, recovery totals and camera geometry");
