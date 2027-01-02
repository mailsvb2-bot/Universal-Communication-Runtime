import {test} from "node:test";
import assert from "node:assert/strict";
import {installPeerStatsReader} from "./browser_client_source.mjs";

test("one physical stats operation, unknown on timeout, no late sample reuse",async()=>{
  const context={setTimeout,clearTimeout};installPeerStatsReader(context);
  const read=context.UcrPeerStats.read;
  let finish,calls=0;
  const old={connectionState:"connected",getStats(){calls++;return new Promise(resolve=>{finish=resolve;});}};
  const first=read(old,10);
  assert.equal(await read(old,10),null);
  assert.equal(await first,null);
  assert.equal(calls,1);
  for(let i=0;i<20;i++)assert.equal(await read(old,10),null);
  assert.equal(calls,1);
  const successor={connectionState:"connected",getStats:async()=>new Map([["current",1]])};
  assert.equal((await read(successor,100)).get("current"),1);
  finish(new Map([["retired",1]]));
  await new Promise(resolve=>setImmediate(resolve));
  old.getStats=async()=>new Map([["next",2]]);
  assert.equal((await read(old,100)).get("next"),2);
});
test("closed peer and rejected report never become measurements",async()=>{
  const context={setTimeout,clearTimeout};installPeerStatsReader(context);
  const read=context.UcrPeerStats.read;
  const pc={connectionState:"connected",getStats:async()=>{throw Error("browser failure");}};
  assert.equal(await read(pc),null);
  let finish;
  pc.getStats=()=>new Promise(resolve=>{finish=resolve;});
  const result=read(pc,100);
  await Promise.resolve();
  pc.connectionState="closed";finish(new Map([["stale",1]]));
  assert.equal(await result,null);
  assert.equal(await read(pc),null);
});

test("phase-aligned fast poll cannot starve the canonical sample or reuse its report",async()=>{
  const context={setTimeout,clearTimeout};installPeerStatsReader(context);
  const read=context.UcrPeerStats.read;
  let releases=[],calls=0;
  const pc={connectionState:"connected",getStats(){calls++;return new Promise(resolve=>releases.push(resolve));}};
  const fast=read(pc,1000);
  const canonical=read(pc,1000,true);
  assert.equal(await read(pc,1000,true),null,"one bounded reservation only");
  assert.equal(await read(pc,1000),null);
  assert.equal(calls,1);
  releases.shift()(new Map([["generation",1]]));
  assert.equal((await fast).get("generation"),1);
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls,2,"essential sampler receives a newly requested physical stats report");
  assert.equal(await read(pc,1000),null);
  releases.shift()(new Map([["generation",2]]));
  assert.equal((await canonical).get("generation"),2);
});
test("an essential waiter cannot outlive its deadline or start another hung request",async()=>{
  const context={setTimeout,clearTimeout};installPeerStatsReader(context);
  const read=context.UcrPeerStats.read;
  let finish,calls=0;
  const pc={connectionState:"connected",getStats(){calls++;return new Promise(resolve=>{finish=resolve;});}};
  const first=read(pc,10);
  const waiting=read(pc,10,true);
  assert.equal(await first,null);
  assert.equal(await waiting,null);
  assert.equal(calls,1);
  finish(new Map());
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls,1,"expired waiter cannot start a second request after settlement");
});

test("one immutable native observation has stable rows across every consumer",async()=>{
  const context={setTimeout,clearTimeout};installPeerStatsReader(context);
  const read=context.UcrPeerStats.read;
  let calls=0,enumerations=0;
  const pc={connectionState:"connected",getStats:async()=>{
    const generation=++calls;
    return {entries(){enumerations++;return [["rtp",{id:"rtp",generation}],["rr",{id:"rr",localId:"rtp"}]][Symbol.iterator]();}};
  }};
  const first=await read(pc),selected=first.get("rtp");
  assert.equal(first.get("rtp"),selected);
  assert.equal([...first.values()][0],selected);
  first.forEach((value,key)=>{if(key==="rtp")assert.equal(value,selected);});
  assert.equal(first.get(first.get("rr").localId),selected);
  const next=await read(pc);
  assert.notEqual(next.get("rtp"),selected);assert.equal(next.get("rtp").generation,2);
  assert.equal(calls,2);assert.equal(enumerations,2);
  pc.getStats=async()=>({entries(){throw Error("unreadable native observation");}});
  assert.equal(await read(pc),null);
  pc.getStats=async()=>new Map([["rtp",{id:"rtp"}]]);
  assert.equal((await read(pc)).get("rtp").id,"rtp","invalid snapshot retires only its own read slot");
});
