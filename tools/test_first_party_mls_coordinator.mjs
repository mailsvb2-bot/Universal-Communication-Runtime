#!/usr/bin/env node
// Contract-level test of the ACTUAL /start.js coordinator against an isolated
// in-memory BFF/WASM model. Not a physical media, TLS, TURN or E2EE proof.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/start.js","utf8");
// A recipient KeyPackage offer carries an Ed25519 signature of EXACTLY 64 bytes.
// Omitting the length argument silently rejects every otherwise canonical offer.
const firstPartyHttp=readFileSync("sdk/typescript/src/first_party_browser_http.ts","utf8");
assert.match(firstPartyHttp,/decodeBase64Url\(recipientSignatureBase64Url,\s*64\)/,
  "MLS offer signatures must be checked against the explicit 64-byte Ed25519 length");
assert.doesNotMatch(firstPartyHttp,/decodeBase64Url\(recipientSignatureBase64Url\s*\)/,
  "omitted decoder length strands accepted calls at MLS epoch zero");
const begin=source.indexOf("async function prepareFirstPartyEndpointMls(");
const end=source.indexOf("async function beginMedia(",begin);
assert.ok(begin>=0&&end>begin,"real pre-Join MLS coordinator is missing");
const guardStart=source.indexOf("function checkedMlsTransition(");
const guardEnd=source.indexOf("function mlsWrappingRecord(",guardStart);
assert.ok(guardStart>=0&&guardEnd>guardStart,"durable MLS transition validator missing");
const implementation=source.slice(guardStart,guardEnd)+source.slice(begin,end);
const directCall={callId:"call-1",revision:2,state:"active"};
const canonical={epoch:null,revision:null,ref:null,offers:[],peerDevice:null};
const snapshots=new Map();
const transitions=new Map();
const order=[];
let rejectFirstOffer=true,recipientPackage=null,recipientGenerations=0;
let rejectGroupBeforeCommit=true,rejectGroupAfterCommit=true,creatorGenerations=0;
let wrongCanonicalCreatorRef=false;
let loseCommitAcknowledgement=true;

function encode(value){return new TextEncoder().encode(JSON.stringify(value));}
function decode(value){return JSON.parse(new TextDecoder().decode(value));}
class MockEndpointMlsState {
  constructor(_tenant,_namespace,_group,device){
    this.device=device;this.epoch=null;this.ref=null;this.peer=null;
    if(device==="device-b")recipientGenerations++;
  }
  static restore(_t,_n,_g,device,_key,snapshot,epoch,ref){
    const value=decode(snapshot);
    if(value.kind!=="joined"||value.device!==device||
       value.epoch!==Number(epoch)||value.ref!==ref)
      throw Error("not a matching joined snapshot");
    const state=Object.create(this.prototype);
    Object.assign(state,{device,epoch:value.epoch,ref:value.ref,peer:value.peer});
    return state;
  }
  static restore_unpublished_group(_t,_n,_g,device,_key,snapshot){
    const value=decode(snapshot);
    if(value.kind!=="unpublished"||value.device!==device||value.epoch!==0)
      throw Error("not a matching unpublished creator snapshot");
    const state=Object.create(this.prototype);
    Object.assign(state,{device,epoch:value.epoch,ref:value.ref,peer:null});
    return state;
  }
  static restore_unjoined_key_package(_t,_n,_g,device,_key,snapshot){
    const value=decode(snapshot);
    if(value.kind!=="unjoined"||value.device!==device)
      throw Error("not a matching unjoined snapshot");
    const state=Object.create(this.prototype);
    Object.assign(state,{device,epoch:null,ref:null,peer:null});
    return state;
  }
  key_package(){return Uint8Array.of(this.device==="device-b"?2:1);}
  create_endpoint_group(){creatorGenerations++;this.epoch=0;this.ref="ref-0";}
  crypto_state_ref(){return this.ref;}
  crypto_epoch(){return BigInt(this.epoch);}
  seal_snapshot(){return encode({kind:"joined",device:this.device,epoch:this.epoch,ref:this.ref,peer:this.peer});}
  seal_unpublished_group(){
    if(this.epoch!==0||this.peer)throw Error("not an unpublished Group");
    return encode({kind:"unpublished",device:this.device,epoch:this.epoch,ref:this.ref});
  }
  seal_unjoined_key_package(){return encode({kind:"unjoined",device:this.device});}
  stage_add_device(peer,bytes){
    assert.equal(peer,"device-b");assert.equal(bytes[0],2);
    this.pendingPeer=peer;return Uint8Array.of(7);
  }
  pending_epoch(){return 1n;}
  pending_state_ref(){return "ref-1";}
  pending_welcome(){return Uint8Array.of(8);}
  merge_endpoint_transition(epoch,ref){
    assert.equal(Number(epoch),1);assert.equal(ref,"ref-1");
    this.epoch=1;this.ref=ref;this.peer=this.pendingPeer;
  }
  join_from_welcome(bytes,epoch,ref){
    assert.equal(bytes[0],8);assert.equal(Number(epoch),1);
    order.push("welcome");
    this.epoch=1;this.ref=ref;this.peer="device-a";
  }
  process_commit(){throw Error("unexpected mock commit");}
  authorize_direct_call_roster(peer){
    if(this.epoch!==1||this.peer!==peer)throw Error("wrong canonical MLS roster");
  }
  free(){}
}
const module={EndpointMlsState:MockEndpointMlsState};
const requests=[];
function createEndpoint(user){
  const scope=JSON.stringify([user.tenantId,user.namespaceId,user.participantId,user.deviceId]);
  const describe=input=>{
    assert.equal(input.callId,directCall.callId);
    return {
      callId:input.callId,expectedRevision:input.expectedRevision,
      deviceId:user.deviceId,groupId:"fp-mg-1",mediaCallId:"fp-m-1",
      creatorPrincipalId:"alice",peerPrincipalId:user.participantId==="alice"?"bob":"alice",
      groupRevision:canonical.revision,cryptoEpoch:canonical.epoch,
      cryptoStateRef:wrongCanonicalCreatorRef&&user.deviceId==="device-a"
        ?"wrong-epoch-zero-ref":canonical.ref,
      expectedPeerDeviceId:canonical.epoch===1
        ?(user.deviceId==="device-a"?canonical.peerDevice:"device-a"):null,
      requiresEndpointOwnedCommit:true
    };
  };
  const welcome=()=>({
    groupId:"fp-mg-1",cryptoEpoch:1,cryptoStateRef:"ref-1",
    welcome:Uint8Array.of(8),welcomeEpoch:1,welcomeStateRef:"ref-1",commits:[]
  });
  // Mirrors the server's piggybacked step: descriptor + the next step's data.
  const stepFor=input=>{
    const descriptor=describe(input);
    const creator=descriptor.creatorPrincipalId===user.participantId;
    return {descriptor,
      offers:creator&&descriptor.cryptoEpoch===0?canonical.offers.slice():null,
      bootstrap:!creator&&descriptor.cryptoEpoch>=1&&canonical.peerDevice===user.deviceId?welcome():null};
  };
  const next=input=>input.includeNext===true?stepFor(input):undefined;
  const context={
    atob:globalThis.atob,
    // The coordinator runs in isolation: stage diagnostics do not own trust.
    rememberCallInfo(){},
    authDiagnostic(){},
    callRoleOf(snapshot){
      if(snapshot?.identity===snapshot?.call?.callerIdentityId)return "caller";
      if(snapshot?.identity===snapshot?.call?.calleeIdentityId)return "callee";
      return null;
    },
    accountScope:scope,navigating:false,
    active:{call:{...directCall},terminating:false},
    activeCallLocator:()=>"call-hint",
    principalScope:identity=>JSON.stringify([
      identity.tenantId,identity.namespaceId,identity.participantId,identity.deviceId
    ]),
    mlsStateKey:(_user,descriptor)=>descriptor.groupId+":"+user.deviceId,
    mlsWasm:async()=>module,
    mlsSnapshot:async key=>snapshots.get(key)??null,
    MLS_MAX_SNAPSHOT:4*1024*1024,
    mlsTransition:async(key,record)=>{
      if(record===undefined)return transitions.get(key)??null;
      if(record===null){transitions.delete(key);return;}
      transitions.set(key,structuredClone(record));
    },
    mlsSave:async(key,value,first=false)=>{
      if(first&&snapshots.has(key))throw Error("duplicate initial snapshot");
      snapshots.set(key,new Uint8Array(value));
    },
    mlsWrappingKey:async()=>new Uint8Array(32).fill(7),
    navigator:{locks:{request:async(_key,_options,operation)=>operation()}},
    crypto:{randomUUID:()=>"event-1"},
    calls:{inspect:async()=>({...directCall})},
    host:{
      resumeAuthenticatedDevice:async()=>user,
      describeAcceptedCallMls:async(_binding,input)=>{requests.push("describe");return describe(input);},
      describeAcceptedCallMlsStep:async(_binding,input)=>{requests.push("step");return stepFor(input);},
      publishEndpointMlsGroup:async(_binding,input)=>{
        assert.equal(user.participantId,"alice");
        assert.equal(input.cryptoStateRef,"ref-0");
        assert.equal(canonical.epoch,null);
        if(rejectGroupBeforeCommit){
          rejectGroupBeforeCommit=false;throw Error("HTTP 503: create not committed");
        }
        canonical.epoch=0;canonical.revision=0;canonical.ref="ref-0";
        order.push("create");requests.push("create");
        if(rejectGroupAfterCommit){
          rejectGroupAfterCommit=false;throw Error("HTTP 503: committed create reply lost");
        }
        return next(input);
      },
      publishEndpointMlsOffer:async(_binding,input)=>{
        assert.equal(user.participantId,"bob");
        assert.equal(canonical.epoch,0,"recipient offer requires existing canonical Group");
        const bytes=new Uint8Array(input.keyPackage);
        if(recipientPackage)assert.deepEqual([...bytes],[...recipientPackage]);
        recipientPackage=bytes;
        if(rejectFirstOffer){rejectFirstOffer=false;throw Error("HTTP 503: lost response");}
        canonical.offers=[{
          recipientDeviceId:"device-b",recipientSignerKeyId:"key-b",
          recipientKeyPackageBase64Url:"Ag",
          recipientSignatureBase64Url:"signed-by-b"
        }];
        order.push("offer");requests.push("offer");
        return next(input);
      },
      listEndpointMlsOffers:async()=>{requests.push("offers");return canonical.offers;},
      addEndpointMlsPeer:async(_binding,input)=>{
        assert.equal(user.participantId,"alice");
        assert.equal(input.groupRevision,0);
        assert.equal(input.recipientDeviceId,"device-b");
        assert.equal(input.commit[0],7);assert.equal(input.welcome[0],8);
        canonical.epoch=1;canonical.revision=1;canonical.ref="ref-1";
        canonical.peerDevice="device-b";order.push("commit");requests.push("add-peer");
        if(loseCommitAcknowledgement){
          loseCommitAcknowledgement=false;
          throw Error("HTTP 503: canonical Commit accepted but acknowledgement lost");
        }
        return next(input);
      },
      fetchEndpointMlsBootstrap:async()=>{
        assert.equal(user.participantId,"bob");
        requests.push("bootstrap");
        return welcome();
      }
    }
  };
  runInNewContext(implementation+"\nthis.prepare=prepareFirstPartyEndpointMls;",context);
  return {context,prepare:()=>context.prepare(directCall.callId,scope,"call-hint")};
}
const alice=createEndpoint({tenantId:"tenant",namespaceId:null,participantId:"alice",deviceId:"device-a"});
const bob=createEndpoint({tenantId:"tenant",namespaceId:null,participantId:"bob",deviceId:"device-b"});
assert.equal(await bob.prepare(),false,"recipient must not offer before Group creation");
assert.equal(canonical.offers.length,0);
await assert.rejects(alice.prepare(),/create not committed/);
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).kind,"unpublished");
await assert.rejects(alice.prepare(),/committed create reply lost/);
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).kind,"unpublished");
wrongCanonicalCreatorRef=true;
await assert.rejects(alice.prepare(),/digest differs from local Group/);
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).kind,"unpublished",
  "mismatched canonical descriptor must not promote or overwrite private state");
wrongCanonicalCreatorRef=false;
assert.equal(await alice.prepare(),false,"accepted creator snapshot must promote without new Group");
assert.equal(creatorGenerations,1,"uncertain HTTP create must not generate a second MLS Group");
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).kind,"joined");
await assert.rejects(bob.prepare(),/HTTP 503/,"lost offer response must fail closed");
assert.equal(await bob.prepare(),false,"same sealed recipient KeyPackage must be retried");
assert.equal(recipientGenerations,1,"retry must not generate a second recipient KeyPackage");
await assert.rejects(alice.prepare(),/acknowledgement lost/);
assert.equal(transitions.size,1,"Commit journal must survive uncertain acknowledgement");
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).epoch,0,
  "unconfirmed transition must not overwrite the last committed MLS snapshot");
assert.equal(await alice.prepare(),true,"restart must reconcile exact canonical epoch and promote sealed Commit");
assert.equal(transitions.size,0,"confirmed Commit journal must clear after promotion");
requests.length=0;
assert.equal(await bob.prepare(),true,"recipient must consume durable Welcome before Join");
// Piggyback: the Welcome arrives WITH the admitting descriptor read, and that
// read already states the committed epoch (no bootstrap or re-read requests).
assert.deepEqual(requests,["step","step"],"no separate bootstrap or committed re-read");
assert.deepEqual(order,["create","offer","commit","welcome"]);
assert.equal(decode(snapshots.get("fp-mg-1:device-a")).epoch,1);
assert.equal(decode(snapshots.get("fp-mg-1:device-b")).epoch,1);
canonical.epoch=null;canonical.revision=null;canonical.ref=null;canonical.peerDevice=null;
canonical.offers=[{
  recipientDeviceId:"device-b",recipientSignerKeyId:"key-b",
  recipientKeyPackageBase64Url:"Ag",recipientSignatureBase64Url:"signed-by-b"
}];
snapshots.clear();transitions.clear();order.length=0;creatorGenerations=0;
requests.length=0;
assert.equal(await alice.prepare(),true,
  "creator must commit the already published recipient key in the same prepare");
// Piggyback: every follow-up read rides on the previous response. Before:
// create, describe, offers, add-peer, describe, describe (plus each step's
// own descriptor re-read inside the SDK). Now: two reads, two mutations.
assert.deepEqual(requests,["step","step","create","add-peer"],
  "offers and the committed descriptor arrive with the previous response");
assert.equal(creatorGenerations,1,"same-prepare commit must not mint a second Group");
assert.deepEqual(order,["create","commit"]);
bob.context.active.terminating=true;
await assert.rejects(bob.prepare(),/Call withdrawal/);
bob.context.active.terminating=false;
// Instant connect: ONE canonical Device+Call inspection per prepare. Each MLS
// step is a single server request fenced atomically by session, binding,
// Device and Call-revision compare-and-swap; no client re-inspection around it.
{
  let inspections=0;
  const resume=alice.context.host.resumeAuthenticatedDevice;
  const inspectCall=alice.context.calls.inspect;
  alice.context.host.resumeAuthenticatedDevice=async()=>{inspections++;return resume();};
  alice.context.calls.inspect=async id=>inspectCall(id);
  assert.equal(await alice.prepare(),true);
  assert.equal(inspections,1,"one canonical inspection per prepare, not one per MLS step");
  // A step refused because the Call revision moved retries ONCE at the new revision.
  const describe=alice.context.host.describeAcceptedCallMlsStep;
  let refused=0;
  alice.context.host.describeAcceptedCallMlsStep=async(b,input)=>{
    if(input.expectedRevision===2){refused++;throw Error("first-party canonical authority rejected request: HTTP 403");}
    return describe(b,input);
  };
  let callReads=0;
  alice.context.calls.inspect=async()=>({...directCall,revision:callReads++===0?2:3});
  inspections=0;
  assert.equal(await alice.prepare(),true,"moved revision: re-inspect and retry once");
  assert.equal(refused,1);assert.equal(inspections,2);
  // Same revision refused again: fail closed, no retry loop.
  alice.context.host.describeAcceptedCallMlsStep=async()=>{refused++;throw Error("first-party canonical authority rejected request: HTTP 403");};
  refused=0;
  await assert.rejects(alice.prepare(),/HTTP 403/);
  assert.equal(refused,1,"unchanged revision must not retry");
  // The Call left ACTIVE server-side: classified as cancellation.
  alice.context.calls.inspect=async()=>({...directCall,revision:3,state:"terminated"});
  await assert.rejects(alice.prepare(),/cancelled by canonical Call/);
  alice.context.host.describeAcceptedCallMlsStep=describe;
  alice.context.calls.inspect=inspectCall;
  alice.context.host.resumeAuthenticatedDevice=resume;
}
console.log("PASS: first-party pre-Join MLS coordinator: recover uncertain epoch-zero Group publication -> same sealed KeyPackage retry -> signed Commit -> recipient Welcome -> two-device roster -> revoke fence (MOCK, NOT live media)");
