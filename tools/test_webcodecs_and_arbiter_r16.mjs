import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { Mode, evaluateLocalAudioHealth, selectVoicePacketization, stepVoicePacketization }
  from "../crates/ucr-realtime-web/static/media_arbiter.js";

const hd = {
  bwe: 180785, overheadBytes: 158, currentPtime: 20, opusBps: 24000,
  hasActiveCamera: true, arbiterMode: Mode.HD, smoothedSpeechLoss: 0,
};
const choose = patch => selectVoicePacketization({...hd, ...patch});
assert.deepEqual(choose({}), {targetPtime: 40, reason: "clean-hd-amortization"});
for (const patch of [
  {smoothedSpeechLoss: 0.05}, {smoothedSpeechLoss: 0.03}, {remoteLoss: 0.03},
  {localLossPressure: true}, {queuePressure: true}, {sinceRepairMs: 1500}, {sinceRepairMs: 5000},
]) {
  assert.deepEqual(choose(patch), {targetPtime: 20, reason: "loss-protects-short-packets"});
  assert.equal(stepVoicePacketization(null, {...hd, ...patch, currentPtime: 40, now: 1}).apply, 20);
}
for (const patch of [{smoothedSpeechLoss: 0.01}, {remoteLoss: null}, {arbiterMode: Mode.BASE},
  {hasActiveCamera: false}, {allowSharing: false}, {overheadBytes: null}])
  assert.equal(choose(patch).targetPtime, 20);
assert.equal(choose({sinceRepairMs: 5001}).targetPtime, 40);
assert.equal(choose({bwe: 56000, smoothedSpeechLoss: 0.05}).targetPtime, 60);
assert.equal(choose({bwe: 100000, queuePressure: true}).targetPtime, 40);
let state;
for (let i = 1; i <= 4; i++) {
  const result = stepVoicePacketization(state, {...hd, now: i * 1000});
  assert.equal(result.apply, i === 4 ? 40 : null);
  state = result.state;
}
const playout = {playout: true, queuePressure: false, concealedPct: 15.7, jbMs: 12};
const first = evaluateLocalAudioHealth(playout);
assert.deepEqual(first, {healthy: true, badTicks: 1});
assert.deepEqual(evaluateLocalAudioHealth({...playout, concealedPct: 10, prevBadPlayoutTicks: first.badTicks}),
  {healthy: false, badTicks: 2});
assert.deepEqual(evaluateLocalAudioHealth({...playout, concealedPct: 9.99, prevBadPlayoutTicks: 2}),
  {healthy: true, badTicks: 0});
for (const patch of [{concealedPct: 20}, {concealedPct: NaN}, {jbMs: 300}, {jbMs: null},
  {queuePressure: true}, {playout: false}])
  assert.equal(evaluateLocalAudioHealth({...playout, ...patch}).healthy, false);

const sandbox = {Uint8Array};
runInNewContext(readFileSync(new URL("../crates/ucr-realtime-web/static/webcodecs_pipeline.js",
  import.meta.url), "utf8"), sandbox);
const {HardwareVideoPipeline: Pipeline} = sandbox.UcrWebCodecs;
assert.equal((await Pipeline.detectSupport()).supported, false);
const errors = [];
const onFallback = reason => errors.push(reason);
assert.equal(await new Pipeline({onFallback}).startSender({}), false);
assert.deepEqual(errors, ["unsupported"]);

let read, closed = 0, cancelled = 0;
const tasks = () => new Promise(resolve => setImmediate(resolve));
class Codec {
  constructor(callbacks) { Object.assign(this, callbacks); }
  configure(config) { this.config = config; this.state = "configured"; }
  close() { this.state = "closed"; }
  static async isConfigSupported(config) {
    assert.equal(config.hardwareAcceleration, "prefer-hardware");
    return {supported: config.codec === "vp8"};
  }
}
sandbox.VideoEncoder = class extends Codec {
  encodeQueueSize = 0;
  encode(frame, {keyFrame}) {
    this.output({byteLength: 2, timestamp: frame.timestamp, type: keyFrame ? "key" : "delta",
      copyTo: dest => dest.set([1, 2])});
  }
};
sandbox.MediaStreamTrackProcessor = class {
  readable = {getReader: () => ({
    read: () => new Promise(resolve => { read = resolve; }),
    cancel() { cancelled++; read({done: true}); },
  })};
};
sandbox.VideoDecoder = class extends Codec {
  decodeQueueSize = 0;
  decode(chunk) { this.output({...chunk, close() { closed++; }}); }
};
sandbox.EncodedVideoChunk = class { constructor(init) { Object.assign(this, init); } };
const push = async timestamp => {
  read({value: {timestamp, close() { closed++; }}});
  await tasks();
};
const packets = [], decoded = [];
let seal = async frame => {
  assert.equal(frame.mediaKind, "video");
  assert.equal(frame.videoSourceKind, "camera");
  assert.equal(frame.streamId, "camera-1");
  assert.equal(frame.timestamp, 0n);
  assert.deepEqual([...frame.bytes], [1, 2]);
  return Uint8Array.of(9, 8, 7);
};
const camera = {};
const pipeline = new Pipeline({
  endpoint: {sealForNativeRtp: frame => seal(frame)}, streamId: "camera-1", onFallback,
  onEncodedPacket: (wire, key) => packets.push([[...wire], key]),
  openChunk: async wire => wire[0] === 9 ? {data: Uint8Array.of(1, 2), timestamp: 0, isKey: true} : null,
  onDecodedFrame: frame => decoded.push([frame.timestamp, ...frame.data]),
});
assert.equal(await pipeline.startSender(camera), true);
assert.equal(Pipeline.forCamera(camera), pipeline);
assert.equal(pipeline.codec, "vp8");
await push(0);
assert.deepEqual(packets, [[[9, 8, 7], true]]);
pipeline.encoder.encodeQueueSize = 3;
await push(1);
assert.equal(pipeline.droppedBackpressure, 1);
assert.equal(closed, 2);
pipeline.encoder.encodeQueueSize = 0;
assert.equal(await pipeline.reconfigure({width: 640, height: 360, bitrate: 300000, framerate: 15}), true);
assert.equal(pipeline.encoder.config.bitrate, 300000);
assert.equal(pipeline.startReceiver("vp8"), true);
assert.equal(await pipeline.pushIncomingWire(Uint8Array.of(9, 8, 7)), true);
assert.deepEqual(decoded, [[0, 1, 2]]);
assert.equal(closed, 3);
let finish;
seal = () => new Promise(resolve => { finish = resolve; });
await push(2);
assert.equal(await pipeline.pushIncomingWire(Uint8Array.of(0)), false);
finish(Uint8Array.of(5));
await tasks();
assert.equal(packets.length, 1, "late seal after fallback must not be sent");
assert.equal(pipeline.isActive(), false);
assert.equal(cancelled, 1);
assert.equal(Pipeline.forCamera(camera), undefined);
assert.equal(errors.at(-1), "open-rejected");
for (const reject of [async () => null, async () => { throw Error("retired"); }]) {
  seal = reject;
  assert.equal(await pipeline.startSender(camera), true);
  await push(3);
  assert.equal(pipeline.isActive(), false);
  assert.equal(packets.length, 1);
}
assert.deepEqual(errors, ["unsupported", "open-rejected", "seal-rejected", "seal-error"]);

// The managed path must keep a single reader, preserve the SDK's authorized
// output owner and forget a retired encoder even if a callback arrives late.
const managed = Pipeline.createManagedEncoder(camera, {output: c => decoded.push(c.type), error: onFallback});
managed.configure({codec: "vp8", width: 640, height: 360, framerate: 15, bitrate: 300000});
const owner = Pipeline.forCamera(camera);
managed.encode({timestamp: 1});
managed.encode({timestamp: 2});
owner.requestKeyFrame();
managed.encode({timestamp: 3});
assert.deepEqual(decoded.slice(1), ["key", "delta", "key"]);
const retired = owner.encoder;
managed.close();
retired.output({type: "retired"});
assert.equal(decoded.length, 4);
assert.equal(Pipeline.forCamera(camera), undefined);
console.log("PASS R16 voice, local playout, hardware codecs, E2EE rejection and retirement");
