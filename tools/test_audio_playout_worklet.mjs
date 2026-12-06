import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";
const messages=[];
let Processor;
const scope={Float32Array,Math,Number,Map,Infinity,sampleRate:48000,currentTime:0,
  AudioWorkletProcessor:class {constructor(){this.port={postMessage:m=>messages.push(m)};}},
  registerProcessor:(name,p)=>{assert.equal(name,"ucr-pcm-playout");Processor=p;}};
vm.createContext(scope);
vm.runInContext(readFileSync(new URL("../crates/ucr-realtime-web/static/audio-playout-worklet.js",import.meta.url),"utf8"),scope);
const p=new Processor();
const send=(key,ts,value)=>p.port.onmessage({data:{type:"pcm",key,ts,rate:48000,pcm:new Float32Array(480).fill(value)}});
const render=()=>{const out=new Float32Array(128);assert.equal(p.process([],[[out]]),true);scope.currentTime+=128/48000;return out;};
for(let i=0;i<8;i++){send("a",i*10000,.2);send("b",i*10000,.3);}
assert.ok(render().every(v=>Math.abs(v-.5)<1e-6),"mix independent streams on same render clock");
for(let i=8;i<100;i++)send("a",i*10000,.2);
assert.ok(p.streams.get("a").seconds<=.241,"bounded overflow");
assert.ok(p.streams.get("a").queue.length>1,"overflow preserves recent speech");
const before=p.streams.get("a").seconds;
send("a",10000,.9);
assert.equal(p.streams.get("a").seconds,before,"stale timestamps rejected");
for(let i=0;i<150;i++)render();
assert.ok(messages.some(m=>m.type==="stats"&&m.completed>0&&m.nonSilent>0));
assert.ok(messages.some(m=>m.type==="stats"&&m.discarded>0));
assert.ok(messages.some(m=>m.type==="stats"&&m.underruns>0));
p.port.onmessage({data:{type:"reset"}});
assert.equal(p.streams.size,0);
assert.ok(render().every(v=>v===0));
p.port.onmessage({data:{type:"stop"}});
send("late",999999,.8);
assert.equal(p.streams.size,0);
assert.equal(p.process([],[[new Float32Array(128)]]),false);
console.log("PASS actual worklet mixer: overlap, bounded queue, stale rejection, starvation, reset and stop");
