import assert from "node:assert/strict";
import test from "node:test";
import {createHandoverSampler} from "./rtp_turn_sampler.mjs";

function fixture(defaultCadence=false){
  let time=0,serial=0;
  const timers=new Map(),requests=[];
  const setTimer=(fn,ms)=>{const id=++serial;timers.set(id,{fn,at:time+ms});return id;};
  const clearTimer=id=>timers.delete(id);
  async function flush(){for(let i=0;i<10;i++)await Promise.resolve();}
  async function advance(to){
    while(true){
      const due=[...timers].filter(([,v])=>v.at<=to).sort((a,b)=>a[1].at-b[1].at)[0];
      if(!due)break;
      timers.delete(due[0]);time=Math.max(time,due[1].at);due[1].fn();await flush();
    }
    time=to;await flush();
  }
  const sampler=createHandoverSampler({now:()=>time,setTimer,clearTimer,...(defaultCadence?{}:{cadenceMs:100}),
    collect:timing=>new Promise((resolve,reject)=>requests.push({timing,resolve,reject}))});
  async function fireNextLate(delay){
    const due=Math.min(...[...timers.values()].map(v=>v.at));
    time=due+delay;await advance(time);
  }
  return {sampler,requests,advance,flush,fireNextLate,now:()=>time};
}

test("parallel readers never produce extra stats, all completed samples are retained",async()=>{
  const f=fixture(),{sampler,requests}=f;
  sampler.start();sampler.start();
  const first=sampler.read(r=>r.cursor>0),second=sampler.read(r=>r.cursor>0);
  await f.advance(0);assert.equal(requests.length,1);
  await f.advance(80);assert.equal(requests.length,1,"reader and timer cannot overlap getStats");
  requests[0].resolve({cursor:1,t:f.now(),attempt:0});await f.flush();
  assert.equal((await first).cursor,1);assert.equal(await second,await first);
  const next=sampler.read(r=>r.cursor>1);
  await f.advance(99);assert.equal(requests.length,1);
  await f.advance(100);assert.equal(requests.length,2);
  requests[1].resolve({cursor:2,t:f.now(),attempt:0});await f.flush();
  // Even a fast following result is not discarded due to a secondary poll.
  assert.equal((await next).cursor,2);sampler.stop();
});

test("a 369ms delayed collection remains a real gap; no catch-up polling",async()=>{
  const f=fixture(),{sampler,requests}=f;
  sampler.start();await f.advance(0);
  requests[0].resolve({cursor:1,t:0,attempt:0});await f.flush();
  const observed=sampler.read(r=>r.cursor>1);
  await f.advance(100);assert.equal(requests.length,2);
  await f.advance(369);assert.equal(requests.length,2,"only one slow collection is in flight");
  assert.deepEqual(requests[1].timing,{startedAt:100,scheduledAt:100});
  requests[1].resolve({cursor:2,t:369,attempt:0});await f.flush();
  assert.equal((await observed).t,369,"late evidence must retain actual time");
  await f.advance(369);assert.equal(requests.length,3,"one new sample, not catch-up bursts");
  sampler.stop();requests[2].resolve(null);await f.flush();
});

test("an old attempt discarded during getStats cannot be inherited by a new reader",async()=>{
  const f=fixture(),{sampler,requests}=f;
  sampler.start();await f.advance(0);
  const newAttempt=sampler.read(r=>r.attempt===1);
  requests[0].resolve(null);await f.flush();
  await f.advance(100);assert.equal(requests.length,2);
  requests[1].resolve({cursor:1,t:100,attempt:1});await f.flush();
  assert.deepEqual(await newAttempt,{cursor:1,t:100,attempt:1});sampler.stop();
});

test("a hung collection fails the reader and stops the producer",async()=>{
  const f=fixture(),{sampler,requests}=f;
  sampler.start();const pending=assert.rejects(sampler.read(()=>true),/stats deadline/);
  await f.advance(2500);await pending;
  await assert.rejects(sampler.read(()=>true),/stats deadline/);
  await f.advance(5000);assert.equal(requests.length,1);
  requests[0].resolve({cursor:1,t:5000,attempt:0});await f.flush();sampler.stop();
});

test("default fixture samples sooner to preserve actual 230ms proof under the observed 144ms scheduler delay",async()=>{
  const f=fixture(true),{sampler,requests}=f;
  sampler.start();await f.advance(0);
  requests[0].resolve({cursor:1,t:0,attempt:0});await f.flush();
  const next=sampler.read(r=>r.cursor>1);
  await f.fireNextLate(144);
  assert.equal(requests.length,2);
  assert.equal(requests[1].timing.scheduledAt,80);
  requests[1].resolve({cursor:2,t:f.now(),attempt:0});await f.flush();
  assert.equal((await next).t,224,"record the real observation timestamp, not a fictional earlier result");
  const third=sampler.read(r=>r.cursor>2);
  await f.fireNextLate(180);
  requests[2].resolve({cursor:3,t:f.now(),attempt:0});await f.flush();
  assert.equal((await third).t-224,260,"a larger actual observation gap stays visible to the unchanged hard proof");
  assert.equal(requests.length,3,"never catch up with synthetic or concurrent observations");
  sampler.stop();
});
