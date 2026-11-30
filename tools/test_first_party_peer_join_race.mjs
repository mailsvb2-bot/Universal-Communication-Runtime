#!/usr/bin/env node
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const src=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const first=src.indexOf("const UCR_TRANSIENT_GATEWAY_CODES=");
const last=src.indexOf("async function fetchEndpointMlsBootstrap(signal){",first);
assert.ok(first>=0 && last>first,"canonical MLS rendezvous retry is missing");
const implementation=src.slice(first,last);
assert.match(src,/acceptedFirstPartyHandoff/,"accepted Device-bound calls autojoin");
assert.match(src,/claims\.call_id\.startsWith\("fp-m-"\)/,"autojoin is scoped to signed first-party media Calls");
assert.match(src,/sessionStorage\.getItem\("ucrFirstPartyDirectCall"\)/,"autojoin requires handoff from authenticated /start");

async function runScenario({responses,firstParty=true,aborted=false,advanceMs=0,grantTtlMs=120000,advanceByDelay=false,codes=[]}) {
 let requests=0,virtualNow=Date.now();
 const startedAt=virtualNow;
 const context={
  claims:{call_id:firstParty?"fp-m-test-call":"conference-call",expires:virtualNow+grantTtlMs},
  sessionStorage:{getItem:()=>firstParty?"fp-v-test-call":null},
  ui:{status:{textContent:""}},
  Date:{now:()=>virtualNow},Math,DOMException,Error,
  setTimeout:(fn,ms)=>{virtualNow+=advanceByDelay?ms:advanceMs;return setTimeout(fn,0);},
  body:()=>({call_id:"test"}),
  async api(){
   const entry=responses[Math.min(requests,responses.length-1)];
   requests++;
   const code=codes[Math.min(requests-1,codes.length-1)];
   if(entry!==200)throw Object.assign(new Error("rejected"),{status:entry,code});
   return {json:async()=>({ok:true,group_id:"fp-mg-test",endpoint_state_mode:"restore"})};
  }
 };
 runInNewContext(implementation+"\nthis.fetchContext=fetchEndpointMlsContext;",context);
 let value=null,error=null;
 try{value=await context.fetchContext({aborted});}catch(e){error=e;}
 return {value,error,requests,elapsedMs:virtualNow-startedAt};
}
const pending=await runScenario({responses:[503,503,503,200]});
assert.equal(pending.requests,4);
assert.equal(pending.value?.endpoint_state_mode,"restore");
assert.equal(pending.error,null);
// The real 2026-11-17 call failed after ~8 seconds: the peer began joining
// only after the old 7-second deadline. Simulate 12 seconds of elapsed time,
// without sleeping in CI, and verify the first grant stays in its admitted
// canonical rendezvous instead of being needlessly retired.
const delayedPeer=await runScenario({
 responses:[503,503,503,503,503,503,503,503,503,503,503,503,200],
 advanceMs:1000,
});
assert.equal(delayedPeer.error,null,"recipient arrival after 7 seconds must succeed");
assert.equal(delayedPeer.requests,13);
assert.equal(delayedPeer.value?.endpoint_state_mode,"restore");
// Never turn the bounded wait into unbounded 503 polling, or extend an
// expired signed grant. Other HTTP errors still fail immediately.
const expiredWindow=await runScenario({
 responses:Array(80).fill(503),advanceMs:1000,grantTtlMs:30000,
});
assert.equal(expiredWindow.error?.status,503);
assert.ok(expiredWindow.requests<=31,"signed grant expiry must cap waiting");
const boundedWindow=await runScenario({
 responses:Array(80).fill(503),advanceMs:1000,grantTtlMs:120000,
});
assert.equal(boundedWindow.error?.status,503);
assert.ok(boundedWindow.requests<=61,"rendezvous must stop within 60 seconds");
// The 60-second rendezvous stays on a sub-second poll. A 2 s backoff hid a
// peer who had already joined (call 44 waited through 2.1 s gaps). The cap is
// the request count of a 450 ms poll across the same 60 s deadline.
const backoff=await runScenario({responses:Array(400).fill(503),advanceByDelay:true});
assert.equal(backoff.error?.status,503);
assert.ok(backoff.requests<=140,"sub-second MLS poll must still stop at 60s; requests="+backoff.requests);
assert.ok(backoff.elapsedMs<=60000&&backoff.elapsedMs>=59000,"keep 60s deadline");
// Both peers navigate from the same accepted /start rendezvous, so the peer's
// Join usually lands ~100-200 ms later: the first re-check must not idle 250 ms.
{
 const delays=[];
 const context={
  claims:{call_id:"fp-m-test-call",expires:Date.now()+120000},
  sessionStorage:{getItem:()=>"fp-v-test-call"},ui:{status:{textContent:""}},
  Date,Math,DOMException,Error,body:()=>({}),
  setTimeout:(fn,ms)=>{delays.push(ms);return setTimeout(fn,0);},
  async api(){throw Object.assign(new Error("pending"),{status:delays.length<12?503:401});}
 };
 runInNewContext(implementation+"\nthis.fetchContext=fetchEndpointMlsContext;",context);
 await assert.rejects(context.fetchContext({aborted:false}));
 assert.equal(delays[0],100,"first pending-peer re-check after 100 ms");
 assert.ok(delays.every((ms,i)=>i===0||ms>=delays[i-1]),"delays never shrink");
 assert.equal(Math.max(...delays),450,"backoff keeps the 450 ms cap");
}
const lateRecipient=await runScenario({responses:[...Array(30).fill(503),200],advanceByDelay:true});
assert.equal(lateRecipient.error,null,"late recipient must still join");
assert.ok(lateRecipient.elapsedMs<60000);
for(const code of [401,403,502]){
 const denied=await runScenario({responses:[code,200]});
 assert.equal(denied.requests,1,"must never retry terminal authorization or integrity denial");
 assert.equal(denied.error?.status,code);
}
const other=await runScenario({responses:[503,200],firstParty:false});
assert.equal(other.requests,1,"conference calls must not enter direct-Call retry policy");
assert.equal(other.error?.status,503);
const cancelled=await runScenario({responses:[503,200],aborted:true});
assert.equal(cancelled.requests,0,"revoked local admission must stop before network");
// Transient gateway failures (edge/BFF/proxy -> gRPC) are retried with the
// same backoff, bounded; canonical integrity/policy 502s stay terminal.
for(const [status,code] of [[502,"upstream_rejected"],[504,"first_party_timeout"],[502,"request_failed"],[502,"first_party_unreachable"]]){
 const flaky=await runScenario({responses:[status,200],codes:[code]});
 assert.equal(flaky.error,null,`${status}/${code} must be retried`);
 assert.equal(flaky.requests,2);
 const flakyConference=await runScenario({responses:[status,200],codes:[code],firstParty:false});
 assert.equal(flakyConference.requests,2,"gateway transients are not a direct-Call-only policy");
}
for(const code of ["invalid_mls_context","mls_context_rejected",undefined]){
 const integrity=await runScenario({responses:[502,200],codes:[code]});
 assert.equal(integrity.requests,1,`502 ${code} is a canonical denial and must fail closed`);
}
const gatewayDown=await runScenario({responses:Array(50).fill(502),codes:["upstream_rejected"],advanceByDelay:true});
assert.equal(gatewayDown.error?.status,502);
assert.equal(gatewayDown.requests,4,"at most 3 transient re-sends, never a loop");
const mixed=await runScenario({responses:[503,502,503,504,503,200],codes:["",  "upstream_rejected","","first_party_timeout","",""],advanceByDelay:true});
assert.equal(mixed.error,null,"transients inside the pending-peer rendezvous keep its deadline");
const cancelledTransient=await runScenario({responses:[502,200],codes:["upstream_rejected"],aborted:true});
assert.equal(cancelledTransient.requests,0);
// Realtime Join shares the same bounded transient policy.
{
 const joinStart=src.indexOf("async function ucrJoinRealtime(generation){");
 const joinEnd=src.indexOf("function scheduleEntryRetry(){",joinStart);
 assert.ok(joinStart>=0&&joinEnd>joinStart,"ucrJoinRealtime missing");
 assert.match(src,/const r=await ucrJoinRealtime\(generation\);/,"Join must use the canonical retry owner");
 const predicate=src.slice(first,src.indexOf("async function fetchEndpointMlsContext(signal){"));
 async function join(responses,codes,{bumpGeneration=false}={}){
  let requests=0;
  const ctx={Math,Error,sessionLifecycleGeneration:1,body:()=>({}),
   setTimeout:(fn)=>setTimeout(fn,0),
   async api(path){
    assert.equal(path,"/v1/realtime/join");
    const entry=responses[Math.min(requests,responses.length-1)],code=codes[Math.min(requests,codes.length-1)];
    requests++;
    if(bumpGeneration)ctx.sessionLifecycleGeneration++;
    if(entry!==200)throw Object.assign(new Error("x"),{status:entry,code});
    return {ok:true};
   }};
  runInNewContext(predicate+src.slice(joinStart,joinEnd)+"\nthis.join=ucrJoinRealtime;",ctx);
  let error=null;try{await ctx.join(1);}catch(e){error=e;}
  return {requests,error};
 }
 assert.deepEqual(await join([502,200],["upstream_rejected"]),{requests:2,error:null});
 const down=await join(Array(9).fill(504),["first_party_timeout"]);
 assert.equal(down.requests,4);assert.equal(down.error.status,504);
 assert.equal((await join([502,200],["invalid_mls_context"])).requests,1);
 assert.equal((await join([401,200],["unauthorized"])).requests,1);
 assert.equal((await join([502,200],["upstream_rejected"],{bumpGeneration:true})).requests,1,"Leave/renewal stops the retry");
}
console.log("PASS: transient gateway 502/504 on mls-context and Join retried at most 3 times; canonical 502 denials fail closed");
console.log("PASS: first-party MLS pending-peer rendezvous retries only 503; terminal denies, non-first-party grants, and cancellation fail closed");
