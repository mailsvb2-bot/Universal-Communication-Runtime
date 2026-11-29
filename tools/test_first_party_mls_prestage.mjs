#!/usr/bin/env node
// Ringing-time caller MLS preparation (instant connect). Contract test of the
// ACTUAL /start.js functions against an in-memory WASM/IndexedDB model.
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

const snapshots=new Map();
let groups=0,locks=0,wrappingFilled=false;
class EndpointMlsState{
  constructor(tenant,namespace,group,device){Object.assign(this,{tenant,namespace,group,device});}
  create_endpoint_group(){groups++;this.created=true;}
  seal_unpublished_group(){return new TextEncoder().encode(JSON.stringify({kind:"unpublished",group:this.group}));}
  free(){}
}
const context={
  TextEncoder,DataView,Uint8Array,BigInt,Array,Error,
  crypto:globalThis.crypto,
  navigator:{locks:{request:async(_key,_options,operation)=>{locks++;return operation();}}},
  mlsStateKey:(user,descriptor)=>JSON.stringify([user.deviceId,descriptor.mediaCallId]),
  mlsSnapshot:async key=>snapshots.get(key)??null,
  mlsSave:async(key,value,first)=>{
    assert.equal(first,true,"prestage writes only the FIRST snapshot");
    if(snapshots.has(key))throw Error("duplicate initial snapshot");
    snapshots.set(key,value);
  },
  mlsWrappingKey:async()=>{const key=new Uint8Array(32).fill(7);context.lastWrapping=key;return key;},
  mlsWasm:async()=>({EndpointMlsState}),
  // No host/calls: the prestage must never touch the network or any authority.
};
runInNewContext(implementation+"\nthis.digest=firstPartyMediaRuntimeDigest;this.prestage=prestageCallerMls;",context);

// Shared vectors with ucr-runtime media_runtime_ids (first_party_media.rs).
assert.equal(await context.digest("public-self-service",null,"fp-v-vector-call"),
  "6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d");
assert.equal(await context.digest("tenant-x","ns-y","fp-a-1"),
  "e207757fe4f770aa6e725551f58c6c98f37bb7a010ff94cafb68304e77363b08");

const user={tenantId:"public-self-service",namespaceId:null,participantId:"alice",deviceId:"device-a"};
assert.equal(await context.prestage(user,"fp-v-vector-call"),true);
const key=JSON.stringify(["device-a","fp-m-6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d"]);
assert.ok(snapshots.has(key),"sealed under the canonical media Call's state key");
assert.equal(JSON.parse(new TextDecoder().decode(snapshots.get(key))).group,
  "fp-mg-6d3b8293f60b5c2b1f1555a72a7a22a17725390eec00104bb2916e491583bb0d");
assert.ok(context.lastWrapping.every(byte=>byte===0),"wrapping key is zeroized");
assert.equal(await context.prestage(user,"fp-v-vector-call"),false,"idempotent: never a second Group");
assert.equal(groups,1);
assert.equal(locks,2,"always under the same cross-tab MLS lock as prepare");
console.log("PASS: ringing-time caller MLS prestage: shared id vectors, local-only sealed epoch-0 Group, idempotent, locked (MOCK)");
