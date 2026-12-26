#!/usr/bin/env node
// Source-executable contracts for Rust-offered optional unordered v2 ciphertext.
// No second crypto owner: both v1 and v2 go through the SAME adapter.onEnvelope.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
// Exercise the shared sender selector and actual diagnostic expressions.
const selectorStart=html.indexOf("function ucrActiveE2eeMediaChannel(){");
const selectorEnd=html.indexOf("function sendE2eeEnvelope(",selectorStart);
const reliabilityStart=html.indexOf("channelOrdered:activeChannel");
const reliabilityEnd=html.indexOf("},",reliabilityStart);
assert.ok(selectorStart>=0&&selectorEnd>selectorStart);
assert.ok(reliabilityStart>=0&&reliabilityEnd>reliabilityStart);
const selector=html.slice(selectorStart,selectorEnd);
const reliability=html.slice(reliabilityStart,reliabilityEnd);
const v1={readyState:"open",ordered:true,maxPacketLifeTime:null};
const timedV2={readyState:"open",ordered:true,maxPacketLifeTime:1600};
const unorderedV2={readyState:"open",ordered:false,maxPacketLifeTime:null};
for(const [v1Channel,v2Channel,ordered,lifetime] of [
  [v1,timedV2,true,1600],
  [v1,unorderedV2,false,null],
  [v1,{...timedV2,readyState:"closed"},true,null],
  [v1,null,true,null],
  [{...v1,readyState:"closed"},timedV2,null,null],
  [null,null,null,null],
]) {
  const actual=vm.runInNewContext(selector+"\nconst activeChannel=ucrActiveE2eeMediaChannel();({"+reliability+"})",{e2eeChannel:v1Channel,e2eeChannelV2:v2Channel});
  assert.equal(actual.channelOrdered,ordered);
  assert.equal(actual.channelLifetimeMs,lifetime);
}
const absent=vm.runInNewContext(selector+"\nconst activeChannel=ucrActiveE2eeMediaChannel();({"+reliability+"})",{});
assert.equal(absent.channelOrdered,null);
assert.equal(absent.channelLifetimeMs,null);
const start=html.indexOf("function readAscii(bytes,start,length){");
const end=html.indexOf("// Aggregate encrypted transport pressure only:",start);
assert.ok(start>=0&&end>start,"v2 must be in canonical browser transport owner");
const receiver=html.slice(start,end);
const constants={
  E2EE_CHUNK_MAGIC:"UCRCHK01",E2EE_CHUNK_HEADER_BYTES:24,
  E2EE_DATA_MESSAGE_BYTES:16000,E2EE_CHUNK_PAYLOAD_BYTES:15976,
  E2EE_MAX_WIRE_BYTES:2*1024*1024+8192,
  E2EE_V2_CHUNK_MAGIC:"UCRCHK02",E2EE_V2_HEADER_BYTES:25,
  E2EE_V2_PAYLOAD_BYTES:15975,E2EE_V2_PENDING_LIMIT:32,E2EE_V2_COMPLETED_MEMORY:64,
  e2eeV2Pending:new Map(),e2eeV2ForgetThrough:null,e2eeV2Completed:new Set(),e2eePending:null,
  e2eeChannelV2:null,e2eeChannel:null,
  e2eeV2LossCounters:{pendingEvictions:0,keyframeEvictions:0,pressureRejectedDeltas:0,staleFragments:0,duplicateFragments:0,pendingPeak:0,keyframeRequestsSent:0,keyframeRequestsReceived:0},
  Uint8Array,TextEncoder,DataView,BigInt,Map,Set,Math,Number,Date,window:{},
};
const receiveCtx={...constants};
vm.runInNewContext(receiver+"\nthis.receiveV2=receiveE2eeChunkV2;this.receiveV1=receiveE2eeChunk;this.isKeyframeRequest=isE2eeKeyframeRequest;",receiveCtx);
const v2Chunk=(seq,part,index,count,total,keyframe=true)=>{
  const bytes=new Uint8Array(25+part.length);bytes.set(new TextEncoder().encode("UCRCHK02"));
  const view=new DataView(bytes.buffer);
  view.setBigUint64(8,BigInt(seq),false);view.setUint16(16,index,false);
  view.setUint16(18,count,false);view.setUint32(20,total,false);
  view.setUint8(24,keyframe?1:0);bytes.set(part,25);
  return bytes;
};
const payload=Uint8Array.from({length:17000},(_,i)=>i%251);
const chunks=[
  v2Chunk(1,payload.subarray(0,15975),0,2,payload.length),
  v2Chunk(1,payload.subarray(15975),1,2,payload.length),
];
assert.equal(receiveCtx.receiveV2(chunks[1]),null,"last fragment can arrive first");
const out=receiveCtx.receiveV2(chunks[0]);
assert.deepEqual([...out],[...payload],"unordered chunks reconstruct EXACT encrypted envelope");
assert.equal(receiveCtx.receiveV2(chunks[1]),null,"late duplicate cannot replay ciphertext");
assert.equal(receiveCtx.e2eeV2LossCounters.staleFragments,1,
  "a duplicate complete ciphertext message is measured, not replayed");
// Bad version/size cannot be reinterpreted as the older ordered wire protocol.
assert.equal(receiveCtx.isKeyframeRequest(new TextEncoder().encode("UCRKFRQ1")),true,
  "publisher must recognize server loss feedback");
assert.equal(receiveCtx.isKeyframeRequest(Uint8Array.of(1,2,3)),false);
assert.throws(()=>receiveCtx.receiveV2(new TextEncoder().encode("UCRKFRQ1")),/Invalid/,
  "keyframe feedback must not be decoded as an encrypted frame");
assert.match(receiver,/requestPublishedVideoKeyframes/,
  "loss feedback must reuse the existing local encoder keyframe request");
assert.throws(()=>receiveCtx.receiveV2(Uint8Array.of(1,2,3)),/Invalid/);
assert.throws(()=>receiveCtx.receiveV2(
  Uint8Array.from([85,67,82,67,72,75,48,49,...new Array(30).fill(0)])),/protocol/);
// A later one-chunk frame must not abandon an in-progress multi-chunk frame.
const partial=v2Chunk(2,payload.subarray(0,15975),0,2,payload.length,true);
assert.equal(receiveCtx.receiveV2(partial),null);
for(let id=3;id<=12;id++) {
  const b=v2Chunk(id,Uint8Array.of(id),0,1,1,false);
  assert.deepEqual([...receiveCtx.receiveV2(b)],[id]);
}
assert.deepEqual([...receiveCtx.receiveV2(v2Chunk(2,payload.subarray(15975),1,2,payload.length,true))],
  [...payload],"in-flight video survives later audio");
// The bounded window still drops the oldest incomplete message, and that
// message cannot be resurrected by a late fragment.
receiveCtx.e2eeV2Pending.clear();
receiveCtx.e2eeV2ForgetThrough=null;
receiveCtx.e2eeV2Completed.clear();
const head=Uint8Array.from({length:15975},()=>7);
const tail=Uint8Array.of(8);
const splitTotal=15976;
for(let id=1;id<=32;id++) {
  assert.equal(receiveCtx.receiveV2(v2Chunk(100+id,head,0,2,splitTotal,id===1)),null);
}
// With 32 unfinished fragments, a COMPLETE encrypted Opus message must not
// evict the unfinished reference/keyframe. Its MLS and replay checks still
// happen at the one canonical onEnvelope call site.
const beforeEvictions=receiveCtx.e2eeV2LossCounters.pendingEvictions;
assert.deepEqual([...receiveCtx.receiveV2(v2Chunk(199,Uint8Array.of(99),0,1,1,false))],[99],
  "complete single-chunk ciphertext bypasses partial reassembly pressure");
assert.equal(receiveCtx.e2eeV2Pending.size,32);
assert.equal(receiveCtx.e2eeV2LossCounters.pendingEvictions,beforeEvictions,
  "audio may not evict an incomplete video keyframe");
// A late dependent delta cannot evict the only pending decoder reference.
assert.equal(receiveCtx.receiveV2(v2Chunk(200,head,0,2,splitTotal,false)),null);
assert.equal(receiveCtx.e2eeV2Pending.has(101n),true,
  "in-flight reference must survive multi-fragment delta pressure");
assert.equal(receiveCtx.e2eeV2Pending.has(200n),false,
  "new delta was rejected without retaining a partial frame");
assert.equal(receiveCtx.e2eeV2LossCounters.pressureRejectedDeltas,1);
assert.equal(receiveCtx.e2eeV2LossCounters.pendingEvictions,beforeEvictions,
  "protecting a keyframe cannot silently evict a different fragment");
assert.deepEqual([...receiveCtx.receiveV2(v2Chunk(101,tail,1,2,splitTotal,true))],
  [...head,...tail],"protected keyframe must complete in original authenticated path");
assert.ok(receiveCtx.e2eeV2Pending.size<=32);
assert.equal(receiveCtx.e2eeV2LossCounters.keyframeEvictions,0,
  "no reference frame evicted by dependent delta pressure");
assert.equal(receiveCtx.e2eeV2LossCounters.pendingPeak,32,
  "diagnostics expose the peak in-flight reassembly window");
// When the oldest pending frame is NOT a keyframe, bounded eviction still
// advances the anti-replay floor and rejects its late trailing fragment.
receiveCtx.e2eeV2Pending.clear();
receiveCtx.e2eeV2ForgetThrough=null;
receiveCtx.e2eeV2Completed.clear();
for(let id=1;id<=32;id++)
  assert.equal(receiveCtx.receiveV2(v2Chunk(300+id,head,0,2,splitTotal,false)),null);
const priorEvictions=receiveCtx.e2eeV2LossCounters.pendingEvictions;
assert.equal(receiveCtx.receiveV2(v2Chunk(400,head,0,2,splitTotal,false)),null);
assert.equal(receiveCtx.e2eeV2LossCounters.pendingEvictions,priorEvictions+1);
assert.equal(receiveCtx.receiveV2(v2Chunk(301,tail,1,2,splitTotal,false)),null,
  "evicted dependent delta cannot be revived after the replay floor advances");

const sendStart=html.indexOf("const ucrAdmittedBytesByChannel=new WeakMap();");
const sendEnd=html.indexOf("function endpointMediaSources(){",sendStart);
assert.ok(sendStart>=0&&sendEnd>sendStart);
const sentV1=[],sentV2=[];
const sendCtx={
  ...constants,
  e2eeChannel:{readyState:"open",bufferedAmount:0,send:bytes=>sentV1.push(bytes)},
  e2eeChannelV2:{readyState:"open",bufferedAmount:0,send:bytes=>sentV2.push(bytes)},
  e2eeMessageId:1,e2eeV2Selected:false,packetCount:0,
  window:{__ucrAudioCounters:{transportQueued:0}},
  ui:{packets:{textContent:""}},
  WeakMap,
};
vm.runInNewContext(html.slice(sendStart,sendEnd)+
  "\nthis.publish=sendE2eeEnvelope;",sendCtx);
sendCtx.publish(Uint8Array.of(10,20,30),"video",true);
assert.equal(sentV1.length,0,"v2 transport must not duplicate encrypted frame on v1");
assert.equal(sentV2.length,1);
assert.equal(sendCtx.window.ucrEncryptedTransportAdmittedBytes(),sentV2[0].byteLength);
assert.equal(new DataView(sentV2[0].buffer).getUint8(24),1,
  "verified video keyframe metadata must survive as v2 recovery flag");
assert.equal(sendCtx.e2eeV2Selected,true);
// Negotiated audio has its own queue and cannot be blocked by video backlog.
const sentAudio=[];
sendCtx.e2eeAudioSelected=true;
sendCtx.e2eeAudioChannel={readyState:"open",bufferedAmount:0,send:bytes=>sentAudio.push(bytes)};
sendCtx.e2eeChannelV2.bufferedAmount=256*1024;
sendCtx.publish(Uint8Array.of(7,8,9),"audio",false);
assert.deepEqual([...sentAudio[0]],[7,8,9]);
assert.equal(sentV2.length,1,"audio never duplicates on video");
assert.equal(sentV1.length,0);
sendCtx.e2eeAudioChannel.bufferedAmount=16000;
assert.throws(()=>sendCtx.publish(Uint8Array.of(1),"audio"),/Audio stream congested/);
sendCtx.e2eeAudioChannel.readyState="closed";
assert.throws(()=>sendCtx.publish(Uint8Array.of(1),"audio"),/Audio stream closed/);
sendCtx.e2eeAudioSelected=false;
sendCtx.e2eeAudioChannel=null;
sendCtx.e2eeChannelV2.bufferedAmount=0;
sendCtx.window.__ucrAudioCounters.transportQueued=0;
// Plain browser with no Rust v2 offer stays on exact v1 envelope contract.
sendCtx.e2eeChannelV2=null;
assert.equal(sendCtx.window.ucrEncryptedTransportAdmittedBytes(),0);
sendCtx.publish(Uint8Array.of(1,2),"audio",false);
assert.equal(sentV1.length,1);
assert.equal(String.fromCharCode(...sentV1[0].slice(0,8)),"UCRCHK01");
assert.equal(sendCtx.window.__ucrAudioCounters.transportQueued,1);
// The v2 receiver routes only complete ciphertext to the existing adapter,
// never creates a second key bridge.
assert.match(receiver,/adapter\.onEnvelope\(wire\)/);
assert.doesNotMatch(receiver,/seal_wire|open_wire|derive_secret|new .*CryptoBridge/);
assert.ok(html.includes("channel.label===E2EE_UNORDERED_CHANNEL_LABEL"),
  "v2 offered channel must reach the same authenticated media owner");

const bindStart=html.indexOf("function attachE2eeDataChannel(channel){");
const bindEnd=html.indexOf("function scheduleStreamRetry(){",bindStart);
assert.ok(bindStart>=0&&bindEnd>bindStart);
const earlyV2={label:"ucr.e2ee.media.v2",readyState:"open"};
const bindCtx={
  E2EE_CHANNEL_LABEL:"ucr.e2ee.media.v1",
  E2EE_UNORDERED_CHANNEL_LABEL:"ucr.e2ee.media.v2",
  e2eeChannel:null,e2eeChannelV2:earlyV2,
  detachE2eeChannel(){throw new Error("initial v1 must not erase early v2 offer");},
  attachUnorderedE2eeDataChannel(){throw new Error("not a v2 event");},
  ui:{},console,
};
vm.runInNewContext(html.slice(bindStart,bindEnd)+"\nthis.bind=attachE2eeDataChannel;",bindCtx);
const reliable={label:"ucr.e2ee.media.v1",readyState:"connecting"};
bindCtx.bind(reliable);
assert.equal(bindCtx.e2eeChannel,reliable);
assert.equal(bindCtx.e2eeChannelV2,earlyV2,
  "server may announce v2 before v1; order must not discard optional channel");
console.log("PASS: v2 loss/reorder/replay bounds, keyframe metadata, v1 fallback and one E2EE owner");

// Receiver-driven keyframe request (PLI analogue): exact 8 public bytes on
// v2 only, throttled to one per 250 ms, never on a closed/absent channel.
{
  const sent=[];let now=10_000;
  const ctx={...constants,window:{},Date:{now:()=>now},
    e2eeV2LossCounters:{...constants.e2eeV2LossCounters},e2eeChannelV2:null};
  vm.runInNewContext(receiver,ctx);
  const request=ctx.window.ucrRequestRemoteVideoKeyframe;
  assert.equal(typeof request,"function","SDK hook must be installed by the transport owner");
  request();
  assert.equal(sent.length,0,"no channel: no request, no throw");
  ctx.e2eeChannelV2={readyState:"open",send:b=>sent.push(new TextDecoder().decode(b))};
  request();request();
  assert.deepEqual(sent,["UCRKFRQ1"],"burst collapses to one request");
  now+=249;request();assert.equal(sent.length,1,"still throttled");
  now+=1;request();assert.equal(sent.length,2,"next interval may ask again");
  assert.equal(ctx.e2eeV2LossCounters.keyframeRequestsSent,2);
  ctx.e2eeChannelV2.readyState="closing";now+=1000;request();
  assert.equal(sent.length,2,"closing channel is never used");
}
// Native decoder repair has a distinct bounded admission, not a bypass of
// the generic reconnect throttle or of the canonical SFU keyframe owner.
{
  const sent=[];let now=10_000;
  const ctx={...constants,window:{},Date:{now:()=>now},ucrNativeRtpMode:true,
    e2eeV2LossCounters:{...constants.e2eeV2LossCounters},e2eeChannelV2:{readyState:"open",send:b=>sent.push(new TextDecoder().decode(b))}};
  vm.runInNewContext(receiver,ctx);
  const request=ctx.window.ucrRequestRemoteVideoKeyframe;
  assert.equal(request(),true);
  now+=999;assert.equal(request("authenticated-decoder-stall"),false);
  now+=1;assert.equal(request("authenticated-decoder-stall"),true);
  now+=1000;assert.equal(request(),false,"generic hint remains rate limited");
  now+=4000;assert.equal(request(),true);
  assert.deepEqual(sent,["UCRKFRQ1","UCRKFRQ1","UCRKFRQ1"]);
  now+=1000;ctx.e2eeChannelV2.send=()=>{throw Error("channel closed");};
  assert.equal(request("authenticated-decoder-stall"),false);
  assert.equal(ctx.e2eeV2LossCounters.keyframeRequestsSent,3);
  assert.equal(request("authenticated-decoder-stall"),false,"failed attempt still throttles");
}
console.log("ok keyframe feedback");


// A passive listener must recover a lost audio capability acknowledgement
// without publishing any media. Closing a retired channel must stop its timer.
{
  const start=html.indexOf("function attachAudioE2eeDataChannel(channel){");
  const end=html.indexOf("function attachE2eeDataChannel(channel){",start);
  assert.ok(start>=0&&end>start);
  let tick=null, cleared=0;
  const sent=[];
  const ctx={e2eeAudioChannel:null,e2eeAudioSelected:false,e2eeAudioHelloTimer:null,
    Uint8Array,TextEncoder,readAscii:(bytes,start,len)=>String.fromCharCode(...bytes.slice(start,start+len)),
    setInterval(fn,ms){assert.equal(ms,250);tick=fn;return 1;},
    clearInterval(id){assert.equal(id,1);tick=null;cleared++;},
    sessionActive:false,mediaActive:false};
  vm.runInNewContext(html.slice(start,end)+"\nthis.attach=attachAudioE2eeDataChannel;",ctx);
  const channel={readyState:"open",bufferedAmount:0,send:bytes=>sent.push(bytes)};
  ctx.attach(channel);
  assert.equal(sent.length,1);
  tick(); // first acknowledgement lost, no outgoing media
  assert.equal(sent.length,2);
  channel.bufferedAmount=16000;
  tick();
  assert.equal(sent.length,2,"hello respects audio queue limit");
  channel.bufferedAmount=0;
  channel.onmessage({data:new TextEncoder().encode("UCRAUD03").buffer});
  assert.equal(ctx.e2eeAudioSelected,true);
  assert.equal(tick,null);
  assert.equal(cleared,1);
  channel.onclose();
  assert.equal(ctx.e2eeAudioChannel,null);
  ctx.e2eeAudioSelected=false;
  const next={readyState:"open",bufferedAmount:0,send:bytes=>sent.push(bytes)};
  ctx.attach(next);
  assert.equal(typeof tick,"function");
  next.onclose();
  assert.equal(tick,null);
  assert.equal(cleared,2);
}
