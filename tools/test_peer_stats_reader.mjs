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
