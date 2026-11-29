#!/usr/bin/env node
// Call-setup waits on /start: the MLS rendezvous poll and the caller's
// accept watch. Exercises the ACTUAL start.js functions with stubbed
// canonical reads; not a network, MLS or media proof.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/start.js","utf8");
function slice(from,to){
  const begin=source.indexOf(from),end=source.indexOf(to,begin);
  assert.ok(begin>=0&&end>begin,"missing "+from);
  return source.slice(begin,end);
}

// 1. MLS rendezvous: one fenced probe first; between sleeps only the cheap
//    server-authorized progress read; the fenced probe again on progress or
//    on a failed progress read; bounded window.
const poll=slice("  const pollMlsPeer=async(","  // Unfenced progress reads;");
async function rendezvous(progressPlan,{fencedResult=()=>null,now=null}={}){
  const log=[];let clock=0;
  const ctx={log,authDiagnostic(){},message(){},
    setTimeout:(f)=>{f();return 0;},
    mlsPeerWait:async ms=>{log.push("sleep:"+ms);clock+=ms;},
    Date:{now:()=>now?now(clock):clock},
    plan:[...progressPlan],fencedResult};
  runInNewContext(poll+`
    this.run=()=>pollMlsPeer("wait_offer",async()=>{log.push("fenced");return fencedResult(log);},
      async()=>{const next=plan.shift();log.push("progress");
        if(next==="throw")throw Error("403");return next;});`,ctx);
  return {result:await ctx.run(),log};
}
let r=await rendezvous([false,false,true],{fencedResult:log=>
  log.filter(x=>x==="fenced").length===2?"offer":null});
assert.equal(r.result,"offer");
assert.deepEqual(r.log.filter(x=>!x.startsWith("sleep")),
  ["fenced","progress","progress","progress","fenced"],
  "no fenced Device/Call re-check while the peer has not progressed");
assert.equal(r.log[1],"sleep:100","first re-read after 100 ms, not 200+ ms");
r=await rendezvous(["throw"],{fencedResult:log=>
  log.filter(x=>x==="fenced").length===2?"canonical":null});
assert.equal(r.result,"canonical","a failed progress read defers to the fenced probe");
r=await rendezvous(Array(500).fill(false));
assert.equal(r.result,null,"bounded rendezvous window ends with no result");
const waited=r.log.filter(x=>x.startsWith("sleep")).reduce((a,x)=>a+Number(x.slice(6)),0);
assert.ok(waited>=8600&&waited<9000,"same ~8.6 s window: "+waited);
assert.ok(r.log.filter(x=>x==="fenced").length===1,"one fenced probe without progress");

// 2. Caller accept watch: one Call read per ~300 ms while OUR call rings;
//    hand over to the fenced refresh() on any change; stop on error/leave.
const watch=slice("async function watchOutgoingAnswer(","// Incoming alerts reflect");
async function caller(states,{inspectThrows=false}={}){
  const ctx={accountScope:"s",uiAuthGeneration:1,navigating:false,refreshes:0,reads:0,
    sleeps:[],authDiagnostic(){},
    active:{call:{callId:"c1",state:"inviting"}},
    setTimeout:(f,ms)=>{ctx.sleeps.push(ms);f();return 0;},
    calls:{inspect:async id=>{ctx.reads++;if(inspectThrows)throw Error("503");
      return {callId:id,state:states.shift()??"inviting"};}},
    refresh:async()=>{ctx.refreshes++;}};
  runInNewContext(watch+";this.run=()=>watchOutgoingAnswer('c1');",ctx);
  await ctx.run();
  return ctx;
}
let c=await caller(["inviting","ringing"]);
assert.equal(c.reads,2);assert.equal(c.refreshes,1,"state change hands over to refresh()");
assert.ok(c.sleeps.every(ms=>ms===300),"~300 ms accept detection instead of 2.4 s");
c=await caller([],{inspectThrows:true});
assert.equal(c.reads,1);assert.equal(c.refreshes,0,"errors leave periodic polling only");
c=await caller(["active"]);
assert.equal(c.refreshes,1,"ACCEPT is noticed on the first read");
console.log("PASS: /start call-setup waits: cheap progress reads, fenced mutation probe, 300 ms accept watch");
