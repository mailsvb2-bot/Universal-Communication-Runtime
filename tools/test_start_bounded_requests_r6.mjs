#!/usr/bin/env node
// r6 regression (field dump 2026-12-10, phone /start recovery after a
// Wi-Fi -> mobile switch behind a VPN): begin_media "started" and then
// nothing. A first-party request on a connection that died with the old
// network never settled; refresh() awaits beginMedia() and beginMedia()
// returns early while mlsPreparation is set, so the page could never retry.
// Executes the ACTUAL start.js request bound; checks the lock wait bound.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const js=readFileSync(process.env.UCR_START_JS||"crates/ucr-realtime-web/static/start.js","utf8").replace(/\r\n/g,"\n");
const failures=[];
// Node unrefs AbortSignal.timeout timers; keep the loop alive meanwhile.
const keepAlive=setInterval(()=>{},1000);
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
function section(begin,end){
  const from=js.indexOf(begin),to=js.indexOf(end,from+begin.length);
  return from>=0&&to>from?js.slice(from,to):"";
}

await check("the first-party host gets a bounded fetch",async()=>{
  assert.match(js,/createUcrFirstPartyHttpHost\(vault, \{origin:location\.origin,fetchImpl:ucrBoundedFetch\}\)/);
});

await check("a request on a dead connection settles (TimeoutError), a long-poll keeps its own signal",async()=>{
  const src=section("const UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS=","const host = createUcrFirstPartyHttpHost(");
  assert.ok(src,"ucrBoundedFetch missing");
  const calls=[];
  // A fetch that never answers unless aborted (dead pooled connection).
  const hang=(url,init)=>{calls.push(init);return new Promise((_,reject)=>{
    init?.signal?.addEventListener("abort",()=>reject(init.signal.reason));});};
  const c={fetch:hang,AbortSignal,setTimeout,clearTimeout};
  vm.runInNewContext(src.replace(/UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS=\d+/,"UCR_FIRST_PARTY_REQUEST_TIMEOUT_MS=50")+
    "\nthis.f=ucrBoundedFetch;",c);
  const t0=Date.now();
  await assert.rejects(c.f("/v1/first-party/session",{method:"GET",headers:{a:"b"}}),e=>e.name==="TimeoutError");
  assert.ok(Date.now()-t0<1000);
  assert.equal(calls[0].method,"GET");assert.deepEqual(calls[0].headers,{a:"b"},"request init preserved");
  const own=new AbortController();
  const p=c.f("/x",{signal:own.signal});
  assert.equal(calls[1].signal,own.signal,"caller's signal is kept");
  own.abort();await assert.rejects(p);
});

await check("timeouts are a named, retryable category",async()=>{
  assert.match(js,/error\.name==="TimeoutError"\|\|error\.name==="AbortError"\)\)return "REQUEST_TIMEOUT";/);
});

await check("the MLS lock wait is bounded and diagnosed",async()=>{
  const tail=section("  // Bounded wait for the lock","async function beginMedia(");
  assert.ok(tail,"bounded lock section missing");
  assert.match(tail,/lockOptions\.signal=AbortSignal\.timeout\(/);
  assert.match(tail,/navigator\.locks\.request\("ucr-first-party-mls:"\+key,lockOptions,/);
  assert.match(tail,/mlsPhase:"lock_wait"/);
  assert.match(js,/"prestage","lock_wait"\]\);/,"lock_wait is a valid diagnostic phase");
  assert.doesNotMatch(js,/navigator\.locks\.request\("ucr-first-party-mls:"\+key,\{mode:"exclusive"\},operation\)/);
});

clearInterval(keepAlive);
if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("start bounded requests r6: all checks passed");
