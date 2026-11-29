#!/usr/bin/env node
// Item C6: the incoming-call wake loop (server default ON, `=0` opts out)
// must (a) stop on 404 (opted out) leaving periodic polling, pause and
// re-probe after repeated failures (periodic polling is the fallback), (b) call refresh() only on a real change,
// (c) never put a query string on /v1/first-party/* (edge proxy denies it),
// (d) stop when the auth generation changes (logout).
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/start.js","utf8");
const start=source.indexOf("let incomingWakeGeneration");
const end=source.indexOf('el("device-login")',start);
assert.ok(start>0&&end>start,"wake loop present");
const code=source.slice(start,end);
assert.doesNotMatch(code,/\?since=/,"no query strings through the edge proxy");
assert.match(source,/startIncomingCallWake\(\);\n\}/,"started after periodic poller");

async function run(responses,{logoutAfter=Infinity,mlsWait=false,fireLong=false}={}){
  const urls=[];let refreshes=0;const delays=[];
  const ctx={uiAuthGeneration:1,accountScope:"tenant:device",busy:false,navigating:false,
    encodeURIComponent,AbortController,woke:false,
    // A rendezvous sleep (60 s here) must only end through the wake-up.
    setTimeout:(f,ms)=>{delays.push(ms);if(ms>=60000&&!(fireLong&&ms===60000))return 0;f();return 0;},clearTimeout(){},authDiagnostic(){},
    refresh:async()=>{refreshes+=1;},
    fetch:async(url)=>{urls.push(url);if(urls.length>=logoutAfter)ctx.uiAuthGeneration+=1;
      const r=responses.shift();if(!r)return {status:404,ok:false};
      if(r==="throw")throw new Error("net");
      return {status:r.status??200,ok:(r.status??200)===200,json:async()=>r.body};}};
  runInNewContext(code+(mlsWait?";mlsPeerWait(60000).then(()=>{woke=true;});":"")+
    ";startIncomingCallWake();",ctx);
  for(let i=0;i<50;i+=1)await new Promise(r=>setImmediate(r));
  return {urls,refreshes,woke:ctx.woke,delays};
}

let r=await run([{status:404}]);
assert.deepEqual(r.urls,["/v1/first-party/call/wait"]);assert.equal(r.refreshes,0);

r=await run([{body:{revision:"5",changed:false}},{body:{revision:"5",changed:false}},{body:{revision:"9",changed:true}}]);
assert.deepEqual(r.urls.slice(0,3),["/v1/first-party/call/wait","/v1/first-party/call/wait/5","/v1/first-party/call/wait/5"]);
assert.equal(r.refreshes,1,"refresh only on change");

r=await run(["throw","throw","throw",{body:{revision:"1",changed:false}}]);
assert.equal(r.urls.length,3,"pauses after repeated failures");
assert.deepEqual(r.delays,[2500,5000,60000],"backoff, then a 60 s pause (periodic polling covers it)");

// Fallback: HTTP errors (e.g. 503 from a restarting BFF) behave the same, and
// after the pause the wake-up re-probes and resumes on success.
r=await run([{status:503},{status:502},{status:503},{body:{revision:"4",changed:false}},{body:{revision:"6",changed:true}}],{fireLong:true});
assert.deepEqual(r.urls.slice(0,5),["/v1/first-party/call/wait","/v1/first-party/call/wait","/v1/first-party/call/wait",
  "/v1/first-party/call/wait","/v1/first-party/call/wait/4"],"re-probes after the pause");
assert.equal(r.refreshes,1,"resumed wake-up refreshes on a real change");

// Opt-out (404) is final for this page: no retries, no refresh.
r=await run([{status:404},{body:{revision:"1",changed:true}}],{fireLong:true});
assert.equal(r.urls.length,1,"opt-out is not re-probed");assert.equal(r.refreshes,0);

// A null / malformed answer is fail-closed: stop, periodic polling stays.
r=await run([{body:null},{body:{revision:"1",changed:true}}],{fireLong:true});
assert.equal(r.urls.length,1,"null body stops the wake-up");assert.equal(r.refreshes,0);
r=await run([{body:{revision:"bad",changed:true}}]);
assert.equal(r.urls.length,1,"rejects malformed revision");

r=await run([{body:{revision:"1",changed:false}},{body:{revision:"2",changed:true}}],{logoutAfter:1});
assert.equal(r.urls.length,1);assert.equal(r.refreshes,0,"logout stops loop");
r=await run([{body:{revision:"1",changed:false}},{body:{revision:"1",changed:false}}],{mlsWait:true});
assert.equal(r.woke,false,"an unchanged revision never ends an MLS rendezvous sleep");
r=await run([{body:{revision:"1",changed:false}},{body:{revision:"2",changed:true}}],{mlsWait:true});
assert.equal(r.woke,true,"a canonical revision change ends the MLS rendezvous sleep");
console.log("incoming-call wake loop: ok");
