#!/usr/bin/env node
// r7 screenshot 2026-12-10 20:29 MSK: during a working call (audio both
// ways; 10 s energy RMS 0.016-0.088 on the PC capture) both level meters
// looked empty. The meter showed the LAST 200 ms sample of a 256-sample
// (5.3 ms) analyser window: ~3 % of the signal, no hold, so syllable gaps
// read as silence. Measured in Chrome WebAudio on synthetic speech
// (r7 logs/meter): speech ticks with an empty meter 18 % (peak 0.5) and 31 %
// (peak 0.1) -> 0 % with fftSize 2048 + peak hold.
// Executes the ACTUAL meter tick of client.html.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync(process.env.UCR_CLIENT_HTML||"crates/ucr-realtime-web/static/client.html","utf8").replace(/\r\n/g,"\n");
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
function section(b,e){const f=html.indexOf(b),t=html.indexOf(e,f+b.length);return f>=0&&t>f?html.slice(f,t):"";}
const meterCode=section("// UI-only audio evidence","// Transport-independent suspension detector");
assert.ok(meterCode,"meter section");

function meter(){
  const c={input:{value:0},output:{value:0},inLevel:0,outLevel:0,live:true,ticks:[],
    Date,Math,Number,window:{__ucrAudioCounters:null}};
  c.document={getElementById:id=>id==="ucr-input-meter"?c.input:id==="ucr-output-meter"?c.output:null};
  c.setInterval=(f,ms)=>{if(ms===200)c.ticks.push(f);};
  Object.defineProperty(c,"sessionActive",{get:()=>c.live});
  Object.defineProperty(c,"mediaActive",{get:()=>c.live});
  c.ucrLocalInputLevel=()=>c.inLevel;c.ucrRemoteRtpAudioLevel=()=>c.outLevel;
  vm.runInNewContext(meterCode,c);
  assert.equal(c.ticks.length,1,"one 200 ms meter tick");
  c.tick=(i,o)=>{c.inLevel=i;c.outLevel=o;c.ticks[0]();return [c.input.value,c.output.value];};
  return c;
}

await check("a syllable stays visible across the next sampling gaps",async()=>{
  const c=meter();
  const [i0,o0]=c.tick(0.25,0.16);           // speech peak (sqrt -> 0.5 / 0.4)
  assert.ok(i0>=0.49&&o0>=0.39);
  const [i1,o1]=c.tick(0.0,0.0);             // window fell between syllables
  assert.ok(i1>=0.3,"input meter empty one tick after speech: "+i1);
  assert.ok(o1>=0.25,"output meter empty one tick after speech: "+o1);
  const [i2]=c.tick(0.0,0.0);
  assert.ok(i2>=0.2,"still visible 400 ms later: "+i2);
});
await check("silence decays to (near) empty within ~1.5 s",async()=>{
  const c=meter();c.tick(1,1);
  let v=[1,1];for(let k=0;k<8;k++)v=c.tick(0,0);
  assert.ok(v[0]<0.11&&v[1]<0.11,"decayed: "+v);
});
await check("louder sample replaces the hold immediately; leaving the call clears it",async()=>{
  const c=meter();c.tick(0.04,0);
  const [i]=c.tick(0.81,0);assert.ok(Math.abs(i-0.9)<1e-9);
  c.live=false;const [i2,o2]=c.tick(0.81,0.81);assert.equal(i2,0);assert.equal(o2,0);
});
await check("analyser window is at least 2048 samples (>= 42 ms per read)",async()=>{
  const m=html.match(/audioLevelAnalyser\.fftSize=(\d+);/);
  assert.ok(m&&Number(m[1])>=2048,"fftSize "+(m&&m[1]));
});

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("level meters r7: all checks passed");
