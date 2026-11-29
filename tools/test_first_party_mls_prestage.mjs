#!/usr/bin/env node
// Ringing-time caller MLS preparation (instant connect) and its cleanup.
// Contract test of the ACTUAL /start.js functions against an in-memory
// WASM/IndexedDB model; not a browser storage or media proof.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/start.js","utf8");
const begin=source.indexOf("async function firstPartyMediaRuntimeDigest(");
const end=source.indexOf("async function prepareFirstPartyEndpointMls(",begin);
assert.ok(begin>=0&&end>begin,"ringing-time MLS prestage is missing");
const implementation=source.slice(begin,end);
assert.match(source,/watchOutgoingAnswer\(call\.callId\);\n  void prestageCallerMls\(session,call\.callId\)/,
  "the caller prestages right after creating its outgoing Call");
// Every place where the caller's Call is observed terminated retires the
// unanswered Group; the app start sweeps stale ones.
for(const hook of [
  /call\.state==="terminated"\) \{\n      forgetActiveCall\(locator\);\n      void discardCallerPrestage\(scope,call\)/,
  /clearRetryKey\(fresh\);\n        void discardCallerPrestage\(inspectedScope,fresh\)/,
  /clearRetryKey\(result\);\n      void discardCallerPrestage\(scope,result\)/,
  /rememberBinding\(user\);\n  void sweepStaleMlsPrestages\(\)/,
])assert.match(source,hook,"cleanup hook missing: "+hook);

const SNAP="sealed-snapshots",WRAP="wrapping-key-vault";
const db=new Map();
const id=(store,key)=>store+"|"+key;
let groups=0,locks=0,busy=new Set(),freed=0;
class EndpointMlsState{
  constructor(tenant,namespace,group,device){Object.assign(this,{tenant,namespace,group,device});}
  create_endpoint_group(){groups++;this.created=true;}
  seal_unpublished_group(){return new TextEncoder().encode(JSON.stringify({kind:"unpublished",group:this.group,device:this.device}));}
  // The real WASM opens only the matching AAD domain, group and device.
  static restore_unpublished_group(_t,_n,group,device,wrapping,sealed){
    const value=JSON.parse(new TextDecoder().decode(sealed));
    if(value.kind!=="unpublished"||value.group!==group||value.device!==device||
       !wrapping.some(byte=>byte!==0))throw Error("not an unpublished Group");
    return Object.assign(Object.create(EndpointMlsState.prototype),{group,device});
  }
  free(){freed++;}
}
const context={
  TextEncoder,DataView,Uint8Array,BigInt,Array,Error,JSON,Number,Date,
  crypto:globalThis.crypto,indexedDB:{},
  SNAP,MLS_SNAPSHOTS:SNAP,MLS_WRAPPING:WRAP,
  navigator:{locks:{request:async(key,options,operation)=>{
    locks++;
    if(busy.has(key)){
      assert.equal(options.ifAvailable,true,"a waiting request would block here");
      return operation(null);
    }
    return operation({name:key});
  }}},
  mlsStateKey:(user,descriptor)=>JSON.stringify([user.tenantId,user.namespaceId,descriptor.mediaCallId,user.participantId,user.deviceId]),
  mlsSnapshot:async key=>db.get(id(SNAP,key))??null,
  mlsSave:async(key,value,first)=>{
    assert.equal(first,true,"prestage writes only the FIRST snapshot");
    if(db.has(id(SNAP,key)))throw Error("duplicate initial snapshot");
    db.set(id(SNAP,key),value);
  },
  mlsRecord:async(store,key,write,record)=>{
    if(write){db.set(id(store,key),structuredClone(record));return;}
    return db.get(id(store,key))??null;
  },
  mlsDelete:async entries=>{for(const [store,key] of entries)db.delete(id(store,key));},
  mlsSnapshotKeys:async()=>[...db.keys()].filter(k=>k.startsWith(SNAP+"|")).map(k=>k.slice(SNAP.length+1)),
  mlsTransition:async key=>db.get(id(SNAP,key+":pending-commit-v1"))??null,
  mlsWrappingKey:async(key,{requireExisting=false}={})=>{
    if(!db.has(id(WRAP,key))){
      if(requireExisting)throw Error("Existing MLS snapshot has no wrapping key");
      db.set(id(WRAP,key),"wrapping");
    }
    const bytes=new Uint8Array(32).fill(7);context.lastWrapping=bytes;return bytes;
  },
  mlsWasm:async()=>({EndpointMlsState}),
  // No host/calls: prestage and cleanup never touch the network or authority.
};
runInNewContext(implementation+`
this.digest=firstPartyMediaRuntimeDigest;this.prestage=prestageCallerMls;
this.discard=discardCallerPrestage;this.sweep=sweepStaleMlsPrestages;`,context);

// Shared vectors with ucr-runtime media_runtime_ids (first_party_media.rs).
assert.equal(await context.digest("public-self-service",null,"fp-v-vector-call"),
  "6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d");
assert.equal(await context.digest("tenant-x","ns-y","fp-a-1"),
  "e207757fe4f770aa6e725551f58c6c98f37bb7a010ff94cafb68304e77363b08");

const alice={tenantId:"public-self-service",namespaceId:null,participantId:"alice",deviceId:"device-a"};
const aliceScope=JSON.stringify([alice.tenantId,alice.namespaceId,alice.participantId,alice.deviceId]);
const keyOf=async callId=>context.mlsStateKey(alice,
  {mediaCallId:"fp-m-"+await context.digest(alice.tenantId,null,callId)});

// 1. Prestage: local-only sealed epoch-0 Group, idempotent, locked, marked.
assert.equal(await context.prestage(alice,"fp-v-vector-call"),true);
const key=await keyOf("fp-v-vector-call");
assert.ok(db.has(id(SNAP,key)),"sealed under the canonical media Call's state key");
assert.equal(JSON.parse(new TextDecoder().decode(db.get(id(SNAP,key)))).group,
  "fp-mg-6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d");
const mark=db.get(id(SNAP,key+":prestage-v1"));
assert.equal(mark.version,1);assert.ok(Number.isFinite(mark.createdAt));
assert.equal(mark.groupId,"fp-mg-6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d");
assert.equal(JSON.stringify(Object.keys(mark).sort()),
  JSON.stringify(["createdAt","deviceId","groupId","namespaceId","tenantId","version"]),
  "the marker holds public bookkeeping only, never key material");
assert.ok(context.lastWrapping.every(byte=>byte===0),"wrapping key is zeroized");
assert.equal(await context.prestage(alice,"fp-v-vector-call"),false,"idempotent: never a second Group");
assert.equal(groups,1);
assert.equal(locks,2,"always under the same cross-tab MLS lock as prepare");

// 2. Unanswered (rejected / cancelled / timed out = terminated) caller Call:
//    the unpublished Group, its wrapping key and the marker are removed.
const terminated=callId=>({callId,state:"terminated",callerIdentityId:"alice",calleeIdentityId:"bob"});
assert.equal(await context.discard(aliceScope,{...terminated("fp-v-vector-call"),state:"ringing"}),false,
  "a ringing Call keeps its prestaged Group");
assert.equal(await context.discard(aliceScope,{...terminated("fp-v-vector-call"),state:"active"}),false,
  "an active Call's keys are never touched");
const bobScope=JSON.stringify([alice.tenantId,null,"bob","device-b"]);
assert.equal(await context.discard(bobScope,terminated("fp-v-vector-call")),false,"callee: not its Group");
assert.ok(db.has(id(SNAP,key)));
assert.equal(await context.discard(aliceScope,terminated("fp-v-vector-call")),true);
assert.ok(!db.has(id(SNAP,key))&&!db.has(id(WRAP,key))&&!db.has(id(SNAP,key+":prestage-v1")),
  "snapshot, wrapping key and marker removed together");
assert.equal(await context.discard(aliceScope,terminated("fp-v-vector-call")),false,"idempotent");

// 3. A PUBLISHED / joined Group (the Call was answered) survives, even when
//    its Call later terminates; so does a Group with a pending Commit journal.
await context.prestage(alice,"fp-published");
const publishedKey=await keyOf("fp-published");
db.set(id(SNAP,publishedKey),new TextEncoder().encode(JSON.stringify({kind:"joined",epoch:1})));
assert.equal(await context.discard(aliceScope,terminated("fp-published")),false);
assert.ok(db.has(id(SNAP,publishedKey))&&db.has(id(WRAP,publishedKey)),
  "published/active-call state and its wrapping key survive");
assert.ok(!db.has(id(SNAP,publishedKey+":prestage-v1")),"only the public marker is retired");
await context.prestage(alice,"fp-journal");
const journalKey=await keyOf("fp-journal");
db.set(id(SNAP,journalKey+":pending-commit-v1"),{version:1});
assert.equal(await context.discard(aliceScope,terminated("fp-journal")),false);
assert.ok(db.has(id(SNAP,journalKey)),"a Group with a pending Commit journal is kept");

// 4. App start: unpublished Groups older than 24 h are removed; fresh ones,
//    published ones and ones locked by a live MLS operation stay.
const DAY=24*60*60*1000,now=Date.now()+2*DAY;
await context.prestage(alice,"fp-stale");await context.prestage(alice,"fp-locked");
const staleKey=await keyOf("fp-stale"),lockedKey=await keyOf("fp-locked");
await context.prestage(alice,"fp-fresh");
const freshKey=await keyOf("fp-fresh");
db.get(id(SNAP,freshKey+":prestage-v1")).createdAt=now-1000;
await context.prestage(alice,"fp-stale-published");
const stalePublishedKey=await keyOf("fp-stale-published");
db.set(id(SNAP,stalePublishedKey),new TextEncoder().encode(JSON.stringify({kind:"joined",epoch:1})));
busy.add("ucr-first-party-mls:"+lockedKey);
assert.equal(await context.sweep(now),1+0,"only the stale unpublished, unlocked Group goes");
assert.ok(!db.has(id(SNAP,staleKey))&&!db.has(id(WRAP,staleKey)));
assert.ok(db.has(id(SNAP,freshKey)),"a fresh (< 24 h) prestage stays");
assert.ok(db.has(id(SNAP,lockedKey)),"a Group under a live MLS lock is not raced");
assert.ok(db.has(id(SNAP,stalePublishedKey))&&db.has(id(WRAP,stalePublishedKey)),
  "a stale but published Group is kept");
assert.ok(db.has(id(SNAP,journalKey)),"journaled Group kept by the sweep too");
busy.clear();
assert.equal(await context.sweep(now),1,"the formerly locked Group goes once free");
console.log("PASS: ringing-time caller MLS prestage + cleanup: shared id vectors, local-only sealed Group, unanswered Call removal, 24 h sweep, published/active/journaled state survives (MOCK)");
