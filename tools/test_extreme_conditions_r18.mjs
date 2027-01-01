import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";
import {evaluateExtremeCondition as decide, applyDeviceThermalAndVisibilityGuard as guard,
  selectVoicePacketization, effectivePathBwe, Mode} from "../crates/ucr-realtime-web/static/media_arbiter.js";

const capped = {downlinkCongestion: {capBps: 48000}};
assert.equal(effectivePathBwe(200000,capped),48000);
assert.equal(effectivePathBwe(30000,capped),30000);
assert.equal(effectivePathBwe(0,capped),0,"zero local GCC is not replaced by a remote ceiling");
assert.equal(effectivePathBwe(null,capped),48000);
assert.equal(effectivePathBwe(80000,{downlinkCongestion:{capBps:Infinity}}),80000);
assert.equal(effectivePathBwe(null,null),null);
assert.equal(decide({bwe:effectivePathBwe(200000,capped)}).mode,Mode.RURAL_SLIDE_05FPS);
assert.equal(decide({bwe:effectivePathBwe(0,capped)}),null);
assert.equal(decide({callActive:false,routeAlive:false}).mode,"IDLE");
assert.equal(decide({silenceDurationMs:2499}),null);
for (const patch of [{routeAlive:false},{silenceDurationMs:2500},{silenceDurationMs:20000}]) {
  const state=decide(patch);
  assert.equal(state.mode,Mode.TUNNEL_HOLD);
  assert.equal(state.probeIntervalMs,2500);
  assert.equal(state.comfortNoise,true);
  assert.equal(state.videoCapBps,0);
}
assert.equal(decide({silenceDurationMs:20001}).probeIntervalMs,6000);
for (const patch of [{bwe:27999},{bwe:60000},{smoothedSpeechLoss:0.12},
  {localAudioHealthy:false},{smoothedSpeechLoss:null}])assert.equal(decide({bwe:50000,...patch}),null);
for (const bwe of [28000,59999]) {
  const state=decide({bwe});
  assert.equal(state.mode,Mode.RURAL_SLIDE_05FPS);
  assert.equal(state.videoFps,0.5);
  assert.equal(state.videoCapBps,10000);
  assert.equal(selectVoicePacketization({bwe,arbiterMode:state.mode,overheadBytes:0}).targetPtime,60);
}
const plan={targetTier:4,videoCapBps:1500000};
assert.equal(guard({...plan,avgEncodeTimeMs:26}).thermalStep,0);
assert.equal(guard({...plan,avgEncodeTimeMs:26.01}).tier,3);
assert.equal(guard({...plan,cpuLimited:true,prevThermalStep:2}).videoCapBps,24000);
assert.equal(guard({...plan,avgEncodeTimeMs:14,prevThermalStep:2}).thermalStep,2);
assert.equal(guard({...plan,avgEncodeTimeMs:13.99,prevThermalStep:2}).thermalStep,1);
assert.equal(guard({...plan,documentHidden:true,prevThermalStep:2}).tier,0);
assert.equal(guard({...plan,documentHidden:true,prevThermalStep:2}).thermalStep,2);

const source=readFileSync(new URL("../crates/ucr-realtime-web/static/audio_denoise_worklet.js",import.meta.url),"utf8");
const {CabinAcousticFilter,AdaptiveNoiseBlender}=runInNewContext(
  source+"\n;({CabinAcousticFilter,AdaptiveNoiseBlender})",{AudioWorkletProcessor:class {},registerProcessor(){}});
function gain(hz) {
  const filter=new CabinAcousticFilter();
  const data=Float32Array.from({length:48000},(_,i)=>0.4*Math.sin(2*Math.PI*hz*i/48000));
  filter.processInPlace(data);
  return Math.sqrt(data.slice(24000).reduce((sum,x)=>sum+x*x,0)/12000)/0.4;
}
assert.ok(gain(30)<0.12);
assert.ok(Math.abs(gain(90)-Math.SQRT1_2)<0.005);
assert.ok(gain(1000)>0.99);
const peaks=Float32Array.of(3,-3);
new CabinAcousticFilter().processInPlace(peaks);
assert.ok(peaks.every(x=>Math.abs(x)<=1&&Math.abs(x)>0.85));
const mix=new AdaptiveNoiseBlender(),dry=new Float32Array(480),wet=new Float32Array(480);
for (let i=0;i<100;i++)mix.blendInPlace(dry,wet,0);
assert.ok(Math.abs(mix.wetMix-0.3)<0.001);
const previous=mix.noiseFloorRms;
dry.fill(0.1);
mix.blendInPlace(dry,wet,0.75);
assert.equal(mix.noiseFloorRms,previous);
for (let i=0;i<100;i++)mix.blendInPlace(dry,wet,0.1);
assert.ok(mix.wetMix>0.999);
console.log("PASS tunnel and rural thresholds, thermal guard, 90 Hz filter, limiter and adaptive VAD mix");
