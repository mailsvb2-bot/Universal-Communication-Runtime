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
assert.deepEqual(events,[]);
elapsed=5.1;
for(let i=0;i<6;i++)tick();
assert.deepEqual(events,["bypass"]);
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
  constructor(){worklet=this;}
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
