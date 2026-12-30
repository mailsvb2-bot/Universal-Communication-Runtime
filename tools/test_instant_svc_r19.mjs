import assert from "node:assert/strict";
import "../crates/ucr-realtime-web/static/webcodecs_pipeline.js";

const {HardwareVideoPipeline: Pipeline} = globalThis.UcrWebCodecs;
const target = {width: 1920, height: 1080, bitrate: 1500000, framerate: 30,
  codecs: ["vp8"], scalabilityMode: "L1T3"};
const small = Pipeline.instantFirstFrameConfig(target);
assert.deepEqual([small.width, small.height, small.bitrate, small.framerate], [640, 360, 250000, 24]);
assert.equal(Pipeline.instantFirstFrameConfig({width: 320, height: 180, bitrate: 120000}).bitrate, 120000);
assert.equal(Pipeline.instantFirstFrameConfig({width: 320, height: 180}).height, 180);
assert.equal(Pipeline.temporalLayerId({type: "delta"}, {svc: {temporalLayerId: 3}}), 0);
assert.equal(Pipeline.temporalLayerId({type: "delta"}), 0);
globalThis.VideoEncoder = {isConfigSupported: async () => ({supported: true, config: {}})};
assert.equal(await Pipeline.supportsTemporalLayers({codec:"vp8"}), false);

let next, ack, closed = 0, processors = 0, encoders = 0;
const config = [], encoded = [], sealed = [], sent = [], timers = new Map();
globalThis.setTimeout = (fn, delay) => { timers.set(fn, delay); return fn; };
globalThis.clearTimeout = id => timers.delete(id);
globalThis.VideoEncoder = class {
  static async isConfigSupported(config) { return {supported: true, config}; }
  constructor({output}) { encoders++; this.output = output; this.encodeQueueSize = 0; }
  configure(c) { config.push(c); this.state = "configured"; }
  encode({timestamp, tid}, {keyFrame}) {
    encoded.push(keyFrame);
    this.output({type: keyFrame ? "key" : "delta", timestamp, byteLength: 1,
      copyTo(dst) { dst[0] = 123; }}, {svc: {temporalLayerId: tid}});
  }
  close() { this.state = "closed"; }
};
globalThis.VideoDecoder = class { static async isConfigSupported() { return {supported: true}; } };
globalThis.EncodedVideoChunk = class {};
globalThis.MediaStreamTrackProcessor = class {
  constructor() { processors++; }
  readable = {getReader: () => ({
    read: () => new Promise(resolve => { next = resolve; }),
    cancel() { next({done: true}); },
  })};
};
const sender = new Pipeline({
  sealChunk(data, meta) { sealed.push(meta.temporalLayerId); return Uint8Array.of(42); },
  onEncodedPacket(wire, key, extension) {
    sent.push([...wire, ...extension]);
    if (key) return new Promise(resolve => { ack = resolve; });
  },
});
const track = {getSettings: () => ({width:1920, height:1080, frameRate:30})};
const step = async tid => {
  next({done: false, value: {timestamp: closed * 50000, tid, close() { closed++; }}});
  await new Promise(resolve => setImmediate(resolve));
};
assert.equal(await Pipeline.supportsTemporalLayers({codec: "vp8"}), true);
assert.equal(await sender.startSenderWithInstantFirstFrame(track, target), true);
assert.equal(config[0].width, 640);
await step(2);
assert.equal(timers.size, 0, "a queued seal does not start the timer");
ack(false);
await sender.outgoing;
assert.equal(timers.size, 0, "a rejected reference does not start the timer");
sender.requestKeyFrame();
await step(2);
ack(true);
await sender.outgoing;
await step(2);
await step(1);
assert.deepEqual(sealed, [0, 0, 2, 1]);
assert.deepEqual(sent, [[42, 0], [42, 0], [42, 2], [42, 1]]);
assert.deepEqual([...timers.values()], [1500]);
assert.equal(config.length, 1);
const [promote] = timers.keys();
timers.delete(promote);
promote();
await step(2);
ack(true);
await sender.outgoing;
assert.equal(config[1].height, 1080);
assert.equal(config[1].scalabilityMode, "L1T3");
assert.deepEqual(encoded, [true, true, false, false, true]);
assert.deepEqual([closed, processors, encoders], [5, 1, 1]);
await sender.stop();
for (const cancel of ["stop", "pressure"]) {
  assert.equal(await sender.startSenderWithInstantFirstFrame(track, target), true);
  await step(0);
  ack(true);
  await sender.outgoing;
  assert.equal(timers.size, 1);
  const [late] = timers.keys();
  if (cancel === "stop") await sender.stop();
  else await sender.applyTargetBudget(16000, 2);
  assert.equal(timers.size, 0);
  const count = config.length;
  late();
  assert.equal(config.length, count);
  await sender.stop();
}
console.log("PASS instant reference admission, SVC metadata, promotion, cancellation and ownership");

// An encoder may defer a small upward change to avoid a new reference
// frame, but a downward bound is owned by the arbiter, not the codec.
assert.equal(await sender.startSender(track,{...target,bitrate:120000}),true);
await sender.applyTargetBudget(120000,15);
const requested=await sender.applyTargetBudget(100000,15);
assert.equal(requested.bitrate,100000,"small reduction must be applied, never retained above the arbiter cap");
assert.equal(config.at(-1).bitrate,100000);
const configurations=config.length;
assert.equal((await sender.applyTargetBudget(110000,15)).bitrate,100000,"upward hysteresis remains conservative");
assert.equal(config.length,configurations);
await sender.stop();
console.log("PASS encoder obeys downward budget without promoting on small upward noise");
