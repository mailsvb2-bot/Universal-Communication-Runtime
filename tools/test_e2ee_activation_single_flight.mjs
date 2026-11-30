#!/usr/bin/env node
// Encrypted media activation is single-flight, and only lifecycle races (not
// authorization failures) are treated as recoverable by a peer rebuild.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const start=html.indexOf("let e2eeActivationTail=Promise.resolve();");
const end=html.indexOf("async function activateE2eeAdapter(){",start);
assert.ok(start>=0&&end>start,"single-flight wrapper must precede the canonical activation");
const vmCtx=vm.createContext({Promise,String,setTimeout,active:0,peak:0,order:[]});
vm.runInContext(html.slice(start,end)+`
async function activateE2eeAdapter(){
  active++;peak=Math.max(peak,active);order.push("start");
  await new Promise(r=>setTimeout(r,5));
  order.push("end");active--;
  if(order.length===2)throw new Error("first fails");
}`,vmCtx);
const a=vm.runInContext("activateE2eeAdapterSerialized()",vmCtx);
const b=vm.runInContext("activateE2eeAdapterSerialized()",vmCtx);
await assert.rejects(a,/first fails/);
await b;
assert.equal(vmCtx.peak,1,"activations never overlap");
assert.deepEqual(vmCtx.order,["start","end","start","end"],"a failed activation does not cancel the queued one");
const race=vm.runInContext("isRecoverableE2eeActivationRace",vmCtx);
for(const m of ["authorized media endpoint installation already active",
  "Endpoint MLS epoch differs from the canonical conference epoch",
  "Encrypted media transport no longer active"]) assert.equal(race(new Error(m)),true,m);
for(const m of ["canonical Device revoked or trust unavailable",
  "Authorized endpoint E2EE media adapter unavailable; refusing plaintext media",
  "Endpoint-owned MLS required for encrypted media","HTTP 403"]) assert.equal(race(new Error(m)),false,m);
assert.match(html,/channel\.onopen=\(\)=>\{activateE2eeAdapterSerialized\(\)/,"channel open uses the single-flight path");
assert.match(html,/await activateE2eeAdapterSerialized\(\);/,"membership refresh uses the single-flight path");
console.log("PASS: E2EE activation single-flight and recoverable-race classification");
