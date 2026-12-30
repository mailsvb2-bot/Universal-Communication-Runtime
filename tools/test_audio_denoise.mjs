import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import vm from "node:vm";

const asset = path => readFileSync(new URL("../crates/ucr-realtime-web/static/"+path,import.meta.url));
const bytes=asset("rnnoise.wasm");
const hash=createHash("sha256").update(bytes).digest("base64");
assert.ok(asset("audio_denoise.js").toString().includes("sha256-"+hash));
const module=await WebAssembly.compile(bytes);
let Processor, elapsed=0, clock=0;
const events=[];
vm.runInNewContext(asset("audio_denoise_worklet.js").toString(), {
  registerProcessor(name, ctor) { assert.equal(name,"ucr-rnnoise"); Processor=ctor; },
  AudioWorkletProcessor:class {port={postMessage:event=>events.push(event)};},
  sampleRate:48000, performance:{now:()=>clock+=elapsed},
});
const processor=new Processor({processorOptions:{module}});
const input=new Float32Array(128), output=new Float32Array(128);
const tick=()=>processor.process([[input]],[[output]]);
let peak=0;
elapsed=5;
for(let i=0;i<100;i++){
  for(let j=0;j<input.length;j++) input[j]=0.3*Math.sin((i*128+j)*0.041);
  assert.ok(tick());
  assert.ok(output.every(Number.isFinite));
  if(i<3)assert.ok(output.every(x=>x===0));
  peak=Math.max(peak,...output);
}
assert.ok(peak>0);
assert.deepEqual(events,["ready"]);
elapsed=5.1;
for(let i=0;i<6;i++)tick();
assert.deepEqual(events,["ready","bypass"]);
assert.deepEqual(output,input);
processor.process([[]],[[output]]);
assert.ok(output.every(x=>x===0));
console.log("PASS real RNNoise binary, irregular frame boundaries and 5 ms bypass");

// Exercise Web Audio ownership independently of a hardware microphone.
const {connectDenoise}=await import("../crates/ucr-realtime-web/static/audio_denoise.js");
globalThis.fetch=async()=>new Response(bytes);
globalThis.MediaStream=class {constructor(tracks){this.tracks=tracks;}};
let worklet, closed=0;
globalThis.AudioWorkletNode=class {
  constructor(){worklet=this;queueMicrotask(()=>this.port.onmessage?.({data:"ready"}));}
  connect(){}
  disconnect(){}
  port={postMessage(){},close(){}};
};
globalThis.AudioContext=class {
  state="running";
  audioWorklet={async addModule(){}};
  createMediaStreamSource(){return {connect:node=>node,disconnect(){}};}
  createMediaStreamDestination(){
    const output={stop(){this.ended=true;}};
    return {stream:{getAudioTracks:()=>[output],getTracks:()=>[output]}};
  }
  async close(){closed++;}
};
const inputTrack={enabled:false};
const sender={track:inputTrack,async replaceTrack(track){this.track=track;}};
const controller=new AbortController();
const binding={input:inputTrack, sender, current:()=>true, signal:controller.signal};
await connectDenoise(binding);
assert.equal(binding.status,"rnnoise");
assert.equal(sender.track.enabled,false);
assert.equal(sender.track,binding.output);
worklet.port.onmessage();
await new Promise(resolve=>setImmediate(resolve));
assert.equal(sender.track,inputTrack);
assert.ok(binding.output.ended);
assert.equal(binding.status,"bypass");
controller.abort();
assert.equal(closed,1);
const newer={...binding,signal:new AbortController().signal,status:"loading"};
await connectDenoise(newer);
const replacement=sender.track={enabled:true};
newer.current=()=>false;
worklet.onprocessorerror();
assert.equal(sender.track,replacement);
assert.equal(closed,2);
console.log("PASS worklet mute, bypass, retirement and microphone ownership");


// A suspended context can resume asynchronously. Keep the physical track until
// the resume promise settles, and never attach an obsolete or cancelled binding.
const RunningAudioContext=globalThis.AudioContext;
function suspendedBinding() {
  let completeResume, rejectResume, signalStarted, owned=true;
  const started=new Promise(resolve=>{signalStarted=resolve;});
  globalThis.AudioContext=class extends RunningAudioContext {
    state="suspended";
    resume(){
      return new Promise((resolve,reject)=>{
        completeResume=()=>{this.state="running";resolve();};
        rejectResume=reject;
        signalStarted();
      });
    }
  };
  const input={enabled:true};
  const sender={track:input,async replaceTrack(track){this.track=track;}};
  const controller=new AbortController();
  const binding={input,sender,current:()=>owned,signal:controller.signal,status:"loading"};
  const pending=connectDenoise(binding);
  return {input,sender,controller,binding,pending,started,
    complete:()=>completeResume(),reject:()=>rejectResume(new Error("resume rejected")),
    retire:()=>{owned=false;}};
}
let startClosed=closed;
const resumed=suspendedBinding();
await resumed.started;
await new Promise(resolve=>setImmediate(resolve));
assert.equal(resumed.sender.track,resumed.input,"pending resume must keep the physical microphone");
assert.equal(resumed.binding.status,"loading","pending resume must not bypass a valid binding");
assert.equal(closed,startClosed);
resumed.complete();
await resumed.pending;
assert.equal(resumed.binding.status,"rnnoise");
assert.equal(resumed.sender.track,resumed.binding.output);
worklet.port.onmessage();
await new Promise(resolve=>setImmediate(resolve));
assert.equal(resumed.sender.track,resumed.input);
resumed.controller.abort();
assert.equal(closed,++startClosed);

const denied=suspendedBinding();
await denied.started;
denied.reject();
await denied.pending;
assert.equal(denied.sender.track,denied.input);
assert.equal(denied.binding.status,"bypass");
assert.equal(closed,++startClosed);

const aborted=suspendedBinding();
await aborted.started;
aborted.controller.abort();
aborted.complete();
await aborted.pending;
assert.equal(aborted.sender.track,aborted.input);
assert.equal(aborted.binding.output,undefined);
assert.notEqual(aborted.binding.status,"rnnoise");
assert.equal(closed,++startClosed);

const retired=suspendedBinding();
await retired.started;
retired.retire();
const replacementAfterResume=retired.sender.track={enabled:true};
retired.complete();
await retired.pending;
assert.equal(retired.sender.track,replacementAfterResume);
assert.equal(retired.binding.output,undefined);
assert.notEqual(retired.binding.status,"rnnoise");
assert.equal(closed,++startClosed);
globalThis.AudioContext=RunningAudioContext;
console.log("PASS suspended context resume, rejection, cancellation and ownership");

// A real capture keeps AEC/AGC/device constraints and restores browser noise
// reduction after RNNoise overload, including a disable that completes late.
const {setBrowserNoiseSuppression}=await import("../crates/ucr-realtime-web/static/audio_denoise.js");
function constrainedInput(){
 let noise=true, releaseDisable=null, delayDisable=false;
 const calls=[];
 const input={enabled:true,readyState:"live",getSettings:()=>({noiseSuppression:noise}),
  getConstraints:()=>({echoCancellation:true,autoGainControl:true,deviceId:{exact:"physical"}}),
  async applyConstraints(value){calls.push(value);if(!value.noiseSuppression&&delayDisable)await new Promise(r=>releaseDisable=r);noise=value.noiseSuppression;}};
 return {input,calls,noise:()=>noise,delay:()=>{delayDisable=true;},release:()=>releaseDisable?.()};
}
const c=constrainedInput(), s={track:c.input,async replaceTrack(t){this.track=t;}};
let auto=true;const owned=new AbortController();const cb={input:c.input,sender:s,current:()=>true,signal:owned.signal,noiseRequested:()=>auto};
await connectDenoise(cb);assert.equal(c.noise(),false);assert.equal(cb.status,"rnnoise");
worklet.port.onmessage();await new Promise(r=>setImmediate(r));assert.equal(s.track,c.input);assert.equal(c.noise(),true);
assert.ok(c.calls.every(v=>v.echoCancellation&&v.autoGainControl&&v.deviceId.exact==="physical"));
const d=constrainedInput();d.delay();const ds={track:d.input,async replaceTrack(t){this.track=t;}};
const db={input:d.input,sender:ds,current:()=>true,signal:new AbortController().signal,noiseRequested:()=>auto};
const attach=connectDenoise(db);while(db.status!=="rnnoise")await new Promise(r=>setImmediate(r));
worklet.onprocessorerror();d.release();await attach;await new Promise(r=>setImmediate(r));
assert.equal(ds.track,d.input);assert.equal(d.noise(),true,"late disable must never win over fallback");
const e=constrainedInput();const es={track:e.input,async replaceTrack(t){this.track=t;}};
const eb={input:e.input,sender:es,current:()=>true,signal:new AbortController().signal,noiseRequested:()=>auto};
await connectDenoise(eb);auto=false;await setBrowserNoiseSuppression(e.input,false);worklet.port.onmessage();await new Promise(r=>setImmediate(r));assert.equal(e.noise(),false,"explicit off remains off after fallback");
console.log("PASS native noise recovery, constraint serialization and exact current user choice");

// The WebCodecs graph has the same RNNoise worklet without replacing the
// outgoing audio source or touching the camera. CPU fallback stays on the
// identical output track; only an unusable audio context requires reattach.
const {createDenoiseCapture,refreshDenoiseCapture,syncDenoiseCaptureMute,denoiseCaptureStatus}=await import("../crates/ucr-realtime-web/static/audio_denoise.js");
const listeners=new Map(),edges=new Set();let recoveries=0,stopped=0,workletBuilds=0;
const graphOutput={enabled:true,stop(){stopped++;}};
const graphDestination={stream:{getAudioTracks:()=>[graphOutput]}};
const graphSource={connect(t){edges.add(t);return t;},disconnect(){edges.clear();}};
const graphContext={sampleRate:48000,state:"running",audioWorklet:{async addModule(){workletBuilds++;}},
 createMediaStreamSource(){return graphSource;},createMediaStreamDestination(){return graphDestination;},
 addEventListener(name,fn){listeners.set(name,fn);},removeEventListener(name){listeners.delete(name);}};
let captureAuto=true;const g=constrainedInput();
const graph=createDenoiseCapture(g.input,graphContext,()=>captureAuto,()=>recoveries++);
assert.ok(graph);assert.equal(graph.track,graphOutput);assert.ok(edges.has(graphDestination));
await new Promise(r=>setImmediate(r));assert.equal(denoiseCaptureStatus(g.input),"rnnoise");assert.equal(g.noise(),false);assert.ok(edges.has(worklet));
const neural=worklet;g.input.enabled=false;syncDenoiseCaptureMute(g.input);assert.equal(graphOutput.enabled,false);
g.input.enabled=true;syncDenoiseCaptureMute(g.input);assert.equal(graphOutput.enabled,true);
worklet.port.onmessage();await new Promise(r=>setImmediate(r));assert.equal(denoiseCaptureStatus(g.input),"bypass");assert.equal(g.noise(),true);assert.ok(edges.has(graphDestination));assert.equal(graph.track,graphOutput);assert.equal(recoveries,0);
assert.equal(stopped,0,"ordinary fallback must retain the outgoing track");
captureAuto=false;await refreshDenoiseCapture(g.input);await new Promise(r=>setImmediate(r));assert.equal(g.noise(),false);assert.equal(denoiseCaptureStatus(g.input),"off");assert.ok(edges.has(graphDestination));
captureAuto=true;await refreshDenoiseCapture(g.input);assert.equal(denoiseCaptureStatus(g.input),"rnnoise");assert.notEqual(neural,worklet);assert.equal(workletBuilds,1,"worklet module registered once per context");
graphContext.state="suspended";listeners.get("statechange")();assert.equal(recoveries,1);assert.equal(stopped,1);assert.equal(listeners.size,0);
await new Promise(r=>setImmediate(r));assert.equal(g.noise(),true);graph.stop();assert.equal(stopped,1,"graph cleanup is idempotent");
graphContext.state="running";assert.equal(createDenoiseCapture(g.input,graphContext,()=>true,()=>recoveries++),null,"do not loop on a failed context for the same microphone");
console.log("PASS stable WebCodecs capture, mode/mute changes, shared RNNoise and bounded fallback");

// A warmed processor is not admitted on an absent readiness acknowledgement.
// A transient overload may retry twice, but raw voice keeps the same track.
const fakeTimers=new Map();let timerId=0;
const timers={setTimeout(fn,delay){const id=++timerId;fakeTimers.set(id,{fn,delay});return id;},clearTimeout(id){fakeTimers.delete(id);}};
const retryInput=constrainedInput();const retryGraph=createDenoiseCapture(retryInput.input,graphContext,()=>true,()=>assert.fail("ordinary overload is not a source failure"),timers);
assert.ok(retryGraph);const retryTrack=retryGraph.track;
await new Promise(r=>setImmediate(r));assert.equal(retryGraph.status,"rnnoise");
for(const delay of [10000,30000]){
  worklet.port.onmessage({data:"bypass"});await new Promise(r=>setImmediate(r));
  assert.equal(retryGraph.status,"bypass");assert.equal(retryInput.noise(),true);assert.equal(retryGraph.track,retryTrack);
  assert.equal(fakeTimers.size,1);const [id,item]=[...fakeTimers][0];assert.equal(item.delay,delay);fakeTimers.delete(id);item.fn();
  await new Promise(r=>setImmediate(r));assert.equal(retryGraph.status,"rnnoise");assert.equal(retryInput.noise(),false);assert.equal(retryGraph.track,retryTrack);
}
worklet.port.onmessage({data:"bypass"});await new Promise(r=>setImmediate(r));assert.equal(fakeTimers.size,0,"do not churn forever on a slow device");assert.equal(retryGraph.status,"bypass");assert.equal(retryInput.noise(),true);retryGraph.stop();
const noReadyInput=constrainedInput(),noReadySender={track:noReadyInput.input,async replaceTrack(t){this.track=t;}};
const ReadyNode=globalThis.AudioWorkletNode;
// Test an explicit startup processor error before the ready callback, rather
// than sleeping through a wall-clock deadline or attaching an unready track.
globalThis.AudioWorkletNode=class{constructor(){worklet=this;queueMicrotask(()=>this.onprocessorerror?.());}connect(){}disconnect(){}port={postMessage(){},close(){}};};
const startupBinding={input:noReadyInput.input,sender:noReadySender,current:()=>true,signal:new AbortController().signal};
await connectDenoise(startupBinding);assert.equal(noReadySender.track,noReadyInput.input);assert.equal(startupBinding.status,"bypass");assert.equal(noReadyInput.noise(),true);
globalThis.AudioWorkletNode=ReadyNode;
console.log("PASS warm-up readiness and bounded 10s/30s retry without weakening the 5 ms deadline");
for(const attempt of [0,1,2]){
  const capture=constrainedInput(),sender={track:capture.input,async replaceTrack(t){this.track=t;}};const delays=[];
  const binding={input:capture.input,sender,current:()=>true,signal:new AbortController().signal,retryAttempt:attempt,onBypass:delay=>delays.push(delay)};
  await connectDenoise(binding);worklet.port.onmessage({data:"bypass"});await new Promise(r=>setImmediate(r));
  assert.deepEqual(delays,attempt===0?[10000]:attempt===1?[30000]:[]);assert.equal(sender.track,capture.input);assert.equal(capture.noise(),true);
}
console.log("PASS native retries share the same bounded delay policy as WebCodecs");

// A browser may temporarily exhaust audio contexts. This is a local DSP
// failure, not a reason to interrupt the call or permanently lose NS.
for (const attempt of [0,1,2]) {
  const capture=constrainedInput(), delays=[];
  const raw={track:capture.input,async replaceTrack(){assert.fail("raw voice must remain bound");}};
  const binding={input:capture.input,sender:raw,current:()=>true,signal:new AbortController().signal,
    retryAttempt:attempt,onBypass:delay=>delays.push(delay),noiseRequested:()=>true};
  await setBrowserNoiseSuppression(capture.input,false);
  globalThis.AudioContext=class {constructor(){throw Error("temporary context exhaustion");}};
  await connectDenoise(binding);
  await new Promise(r=>setImmediate(r));
  assert.equal(binding.status,"bypass");
  assert.equal(raw.track,capture.input);
  assert.equal(capture.noise(),true);
  assert.deepEqual(delays,attempt===0?[10000]:attempt===1?[30000]:[]);
}
globalThis.AudioContext=RunningAudioContext;
console.log("PASS context allocation failure uses the existing bounded DSP recovery");

// Exercise the actual classic audio owner, with only the module loader and
// timers controlled. The second attempt runs the real worklet connection.
function audioOwnerHarness(){
  const capture=constrainedInput(), input=capture.input, owner={__ucrNativeRtpTransforms:true}, selector={value:"auto"};
  input.addEventListener=()=>{};
  const outputs=[],timers=new Map();let seq=0,publishes=0;
  const raw={track:input,async replaceTrack(t){this.track=t;outputs.push(t);}};
  const ctx={AbortController,AudioWorkletNode:globalThis.AudioWorkletNode,peer:owner,mediaCaptureGeneration:1,
    ucrLocalTrackFor:()=>input,$:()=>selector,ucrPublishLocalTracks:async()=>{publishes++;},ucrRecordDiagnostic(){},
    setTimeout(fn,delay){const id=++seq;timers.set(id,{fn,delay});return id;},clearTimeout:id=>timers.delete(id)};
  vm.runInNewContext(asset("media_audio.js").toString(),ctx);
  return {ctx,capture,input,owner,raw,selector,timers,outputs,get publishes(){return publishes;}};
}
{
  const h=audioOwnerHarness();let loads=0;
  h.ctx.ucrLoadDenoiseModule=async()=>{if(++loads===1)throw Error("temporary module load failure");return {connectDenoise};};
  h.ctx.ucrBindDenoise(h.owner,h.raw,h.input);
  await new Promise(r=>setImmediate(r));
  assert.equal(h.raw.track,h.input,"optional module failure keeps raw voice");assert.equal(h.ctx.ucrNativeDenoiseStatus(),"bypass");
  assert.equal(h.timers.size,1);const [id,t]=[...h.timers][0];assert.equal(t.delay,10000);h.timers.delete(id);t.fn();
  await new Promise(r=>setImmediate(r));
  assert.equal(loads,2);assert.equal(h.ctx.ucrNativeDenoiseStatus(),"rnnoise");assert.notEqual(h.raw.track,h.input);
  h.input.enabled=false;h.ctx.ucrSyncLocalDenoiseMute(h.input);assert.equal(h.raw.track.enabled,false);
  h.ctx.ucrStopDenoise();assert.equal(h.timers.size,0);
}
{
  const h=audioOwnerHarness();let loads=0;
  h.ctx.ucrLoadDenoiseModule=async()=>{loads++;throw Error("still unavailable");};
  h.ctx.ucrBindDenoise(h.owner,h.raw,h.input);await new Promise(r=>setImmediate(r));
  const [id,t]=[...h.timers][0];h.timers.delete(id);t.fn();await new Promise(r=>setImmediate(r));
  assert.equal(loads,2);assert.equal(h.timers.size,0);assert.equal(h.raw.track,h.input,"bounded failed load never detaches raw voice");
  h.ctx.ucrStopDenoise();
}
{
  const h=audioOwnerHarness();let resolveOld,loads=0;
  const module={setBrowserNoiseSuppression,refreshDenoiseCapture:()=>{},syncDenoiseCaptureMute:()=>{}};
  h.ctx.ucrLoadDenoiseModule=()=>++loads===1?new Promise(r=>resolveOld=r):Promise.resolve(module);
  const old=h.ctx.ucrChangeDenoisePreference();h.selector.value="off";
  await h.ctx.ucrChangeDenoisePreference();resolveOld(module);await old;
  assert.equal(h.capture.noise(),false);assert.equal(h.publishes,1,"stale preference must not republish microphone");
  assert.ok(h.capture.calls.every(v=>v.noiseSuppression===false&&v.echoCancellation&&v.autoGainControl&&v.deviceId.exact==="physical"));
}
console.log("PASS audio owner module-load recovery, raw/mute continuity, and stale preference fencing");

// A transient replaceTrack error after a DSP failure must not strand the
// sender on a suspended graph. Exercise the real native module with
// deterministic bounded timers; never detach or replace another owner.
{
  let activeContext;
  globalThis.AudioContext=class extends RunningAudioContext {constructor(){super();activeContext=this;}};
  const realSet=globalThis.setTimeout,realClear=globalThis.clearTimeout;
  const settle=()=>new Promise(r=>setImmediate(r));
  async function fallbackCase({failures, suspended=true, retire=false, abort=false}){
    const capture=constrainedInput(),ack=[],exhausted=[],timers=new Map();
    const ctrl=new AbortController();let attempts=0,owned=true,seq=0;
    const sender={track:capture.input,async replaceTrack(t){
      if(t===capture.input&&++attempts<=failures)throw Error("transient sender replacement");
      this.track=t;
    }};
    const binding={input:capture.input,sender,current:()=>owned,signal:ctrl.signal,
      onBypass:delay=>ack.push(delay),onFallbackUnavailable:()=>exhausted.push(true)};
    globalThis.setTimeout=realSet;globalThis.clearTimeout=realClear;
    await connectDenoise(binding);
    assert.equal(binding.status,"rnnoise");
    const graph=binding.output, processor=worklet, ctx=activeContext;
    globalThis.setTimeout=(fn,delay)=>{const id=++seq;timers.set(id,{fn,delay});return id;};
    globalThis.clearTimeout=id=>timers.delete(id);
    if(suspended){ctx.state="suspended";ctx.onstatechange();}
    else processor.onprocessorerror();
    await settle();
    assert.equal(capture.noise(),true);
    assert.equal(attempts,1);
    assert.equal(binding.status,"recovering");
    assert.equal(sender.track,graph);
    assert.deepEqual(ack,[]);
    processor.onprocessorerror();
    ctx.onstatechange();
    assert.equal(timers.size,1,"duplicate callbacks do not create retry loops");
    capture.input.enabled=false;
    graph.enabled=false;
    const other={enabled:false};
    if(retire){owned=false;sender.track=other;}
    if(abort)ctrl.abort();
    const delays=[];
    while(timers.size){
      const [id,t]=[...timers][0];timers.delete(id);delays.push(t.delay);t.fn();await settle();
    }
    if(retire||abort){
      assert.equal(attempts,1);
      assert.deepEqual(ack,[]);assert.deepEqual(exhausted,[]);
      if(retire)assert.equal(sender.track,other);
    }else if(failures<4){
      assert.equal(sender.track,capture.input);assert.equal(sender.track.enabled,false);
      assert.equal(binding.status,"bypass");assert.ok(graph.ended);
      assert.deepEqual(ack,[10000]);assert.deepEqual(exhausted,[]);
      assert.deepEqual(delays,[80,200,500].slice(0,failures));
    }else{
      assert.equal(attempts,4);
      assert.equal(sender.track,graph);assert.ok(!graph.ended);
      assert.equal(binding.status,suspended?"unavailable":"bypass");
      assert.deepEqual(ack,[]);assert.deepEqual(exhausted,[true]);
      assert.deepEqual(delays,[80,200,500]);
      ctx.state="suspended";ctx.onstatechange();assert.equal(binding.status,"unavailable");
      ctx.state="running";ctx.onstatechange();assert.equal(binding.status,"bypass");
      assert.deepEqual(exhausted,[true]);assert.equal(timers.size,0);
    }
    ctrl.abort();
    globalThis.setTimeout=realSet;globalThis.clearTimeout=realClear;
  }
  try{
    await fallbackCase({failures:1});
    await fallbackCase({failures:3,suspended:false});
    await fallbackCase({failures:Infinity});
    await fallbackCase({failures:Infinity,suspended:false});
    await fallbackCase({failures:1,retire:true});
    await fallbackCase({failures:1,abort:true});
  }finally{globalThis.AudioContext=RunningAudioContext;globalThis.setTimeout=realSet;globalThis.clearTimeout=realClear;}
}
console.log("PASS native raw attachment retries, bounded exhaustion, mute, duplicate callbacks, abort and superseded ownership");
