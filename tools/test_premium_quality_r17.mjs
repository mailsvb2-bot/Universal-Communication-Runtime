import assert from "node:assert/strict";
import {UcrMediaArbiter} from "../crates/ucr-realtime-web/static/media_arbiter.js";
import "../crates/ucr-realtime-web/static/webcodecs_pipeline.js";

const {computeTierHoldMs, selectPremiumVoiceBps, stableTier, observeSpeech} = UcrMediaArbiter;
const {HardwareVideoPipeline, selectVideoProfile} = globalThis.UcrWebCodecs;
const clean = {
  bwe: 2_500_000, requiredWireBps: 1_500_000, hwVideoActive: true, rttMs: 25,
  smoothedSpeechLoss: 0, videoLoss: 0, localAudioHealthy: true,
  targetVideoTier: 4, videoCapBps: 1_500_000, basePlannedBps: 64_000,
};
const hold = patch => computeTierHoldMs({...clean, ...patch});
const voice = patch => selectPremiumVoiceBps({...clean, ...patch});
assert.equal(hold({}), 1500);
assert.equal(hold({hwVideoActive: false}), 2500);
assert.equal(hold({bwe: 2_400_000, rttMs: 80, sinceRepairMs: 8001}), 1500);
for (const patch of [{rttMs: 81}, {rttMs: null}, {rttMs: 0}, {sinceRepairMs: 8000},
  {cpuLimited: true}, {bwe: 2_399_999}, {requiredWireBps: 0}, {requiredWireBps: NaN}])
  assert.equal(hold(patch), 10000);

// Only independent zero reports can clear the residual EWMA. Neither
// a cached sample nor a small positive raw fraction starts the clean window.
const raw = {pairId: "p", audioSender: "a", fresh: true, loss: 0};
let speech = observeSpeech(null, {...raw, loss: 1 / 256});
for (const patch of [{}, {fresh: false}, {echo: true}, {}]) {
  speech = observeSpeech(speech, {...raw, ...patch});
  assert.ok(speech.loss > 0);
}
assert.equal(observeSpeech(speech, raw).loss, 0);
assert.ok(observeSpeech(speech, {...raw, loss: 0.0001}).loss > 0);
let severe = observeSpeech(null, {...raw, loss: 0.1});
for (let i = 0; i < 3; i++) severe = observeSpeech(severe, raw);
assert.ok(severe.loss > 0, "a material EWMA cannot be cleared by three reports");

const ready = [0, 1000, 3000, 3000, 4000];
const accelerated = [undefined, undefined, 4500, 4500, 5500];
assert.equal(stableTier(1, 4, ready, 4499, accelerated), 1);
assert.equal(stableTier(1, 4, ready, 4500, accelerated), 3);
assert.equal(stableTier(1, 4, ready, 5500, accelerated), 4);
assert.equal(stableTier(1, 4, ready, 5500), 1);
assert.equal(stableTier(1, 4, ready, 12999), 1);
assert.equal(stableTier(1, 4, ready, 13000), 3);
assert.equal(stableTier(1, 4, ready, 14000), 4);

assert.equal(voice({}), 96000);
assert.equal(voice({bwe: 1_500_000, targetVideoTier: 3, videoCapBps: 700000}), 96000);
for (const patch of [{smoothedSpeechLoss: 0.01}, {videoLoss: 0.01}, {videoLoss: null},
  {smoothedSpeechLoss: null}, {localAudioHealthy: false}, {bwe: NaN}]) {
  assert.equal(hold(patch), 10000);
  assert.equal(voice(patch), 64000);
}
for (const patch of [{queuePressure: true}, {bwe: 1_499_999}, {targetVideoTier: 2},
  {videoCapBps: 699999}, {videoCapBps: 24000}])
  assert.equal(voice({...patch, basePlannedBps: 56000}), 56000);
assert.equal(voice({basePlannedBps: 96000, smoothedSpeechLoss: 0.001}), 64000);

const full = {width: 1920, height: 1080, framerate: 30, bitrate: 1500000, label: "1080p30"};
const low = {width: 854, height: 480, framerate: 24, bitrate: 400000, label: "480p24"};
assert.deepEqual(selectVideoProfile(1500000, 30, 1920, 1080), full);
assert.deepEqual(selectVideoProfile(400000), low);
for (const [bps, label] of [[1400000, "1080p30"], [1399999, "720p30"], [650000, "720p30"],
  [649999, "480p24"], [280000, "480p24"], [279999, "360p15"], [90000, "360p15"], [89999, "180p10"]])
  assert.equal(selectVideoProfile(bps).label, label);
assert.deepEqual(selectVideoProfile(1500000, 12, 640, 360),
  {...full, width: 640, height: 360, framerate: 12});

// Use the actual SDK adapter to check that the same encoder takes the new
// profile and the next frame is a key frame, even without a new PLI.
const configs = [], keys = [];
globalThis.VideoEncoder = class {
  configure(config) { configs.push(config); this.state = "configured"; }
  encode(_, {keyFrame}) { keys.push(keyFrame); }
  close() { this.state = "closed"; }
};
const track = {};
const encoder = HardwareVideoPipeline.createManagedEncoder(track, {output() {}, error: assert.fail});
const pipeline = HardwareVideoPipeline.forCamera(track);
assert.equal(await pipeline.applyTargetBudget(1500000), null);
encoder.configure({codec: "vp8", width: 640, height: 360, bitrate: 100000, framerate: 15});
encoder.encode({}, {keyFrame: false});
assert.deepEqual(await pipeline.applyTargetBudget(1500000), full);
encoder.encode({}, {keyFrame: false});
assert.deepEqual(await pipeline.applyTargetBudget(1549999), full);
encoder.encode({}, {keyFrame: false});
assert.equal(configs.length, 2);
assert.equal((await pipeline.applyTargetBudget(1550000)).bitrate, 1550000);
encoder.encode({}, {keyFrame: false});
assert.deepEqual(await pipeline.applyTargetBudget(400000), low);
encoder.encode({}, {keyFrame: false});
assert.deepEqual(keys, [true, true, false, true, true]);
assert.equal(configs.length, 4);
assert.equal(configs.at(-1).width, 854);
assert.equal(configs.at(-1).framerate, 24);
assert.equal((await pipeline.applyTargetBudget(16000, 2)).bitrate, 16000);
assert.equal(configs.at(-1).framerate, 2);
const pending = pipeline.applyTargetBudget(700000, 30);
encoder.close();
assert.equal(await pending, null);
assert.equal(pipeline.currentProfile, null);
assert.equal(HardwareVideoPipeline.forCamera(track), undefined);

// Exercise the standalone capture loop too. It owns every input frame,
// including paced, backpressured and late frames never handed to encode().
let reads, encoders = 0, processors = 0, cancellations = 0;
let readFrames = 0, closedFrames = 0;
const inputs = [], encoded = [];
globalThis.VideoEncoder = class {
  static async isConfigSupported() { return {supported: true}; }
  constructor() { encoders++; this.encodeQueueSize = 0; }
  configure(config) { this.config = config; this.state = "configured"; }
  encode(frame, {keyFrame}) {
    assert.equal(frame.closed, 0);
    encoded.push([this.config.width, this.config.height, keyFrame]);
  }
  close() { this.state = "closed"; }
};
globalThis.VideoDecoder = class {
  static async isConfigSupported() { return {supported: true}; }
};
globalThis.EncodedVideoChunk = class {};
globalThis.MediaStreamTrackProcessor = class {
  constructor() { processors++; }
  readable = {getReader: () => ({
    read: async () => {
      const result = await new Promise(resolve => { reads = resolve; });
      if (result.value) readFrames++;
      return result;
    },
    cancel: () => { cancellations++; },
  })};
};
function deliverFrame(timestamp) {
  const frame = {timestamp, closed: 0, close() { this.closed++; closedFrames++; }};
  inputs.push(frame);
  reads({value: frame, done: false});
  return new Promise(resolve => setImmediate(resolve));
}
const capture = new HardwareVideoPipeline({sealChunk() {}, onEncodedPacket() {}});
assert.equal(await capture.startSender(track, {codecs: ["vp8"]}), true);
const original = capture.encoder, reader = capture.reader;
let timestamp = 0, requests = 0;
const requestKeyFrame = capture.requestKeyFrame.bind(capture);
capture.requestKeyFrame = () => { requests++; requestKeyFrame(); };
for (const [bps, width, height] of [[400000, 854, 480], [700000, 1280, 720], [1500000, 1920, 1080]]) {
  const previousRequests = requests;
  await capture.applyTargetBudget(bps, 30);
  assert.equal(requests, previousRequests + 1);
  assert.equal(capture.encoder, original);
  assert.equal(capture.reader, reader);
  assert.equal(original.state, "configured");
  await deliverFrame(timestamp);
  await deliverFrame(timestamp + 1000); // too soon
  await deliverFrame(timestamp + 50000);
  assert.deepEqual(encoded.slice(-2), [[width, height, true], [width, height, false]]);
  assert.equal(closedFrames, readFrames);
  timestamp += 100000;
}
original.encodeQueueSize = 3;
await deliverFrame(timestamp);
assert.equal(capture.droppedBackpressure, 1);
assert.equal(encoded.length, 6);
assert.equal(requests, 3);
assert.equal(encoders, 1);
assert.equal(processors, 1);
await capture.stop();
await deliverFrame(timestamp + 50000); // outstanding read resolves after cancellation
assert.equal(cancellations, 1);
assert.equal(original.state, "closed");
assert.equal(readFrames, 11);
assert.equal(closedFrames, readFrames);
assert.equal(inputs.length, readFrames);
for (const frame of inputs) assert.equal(frame.closed, 1, "frame " + frame.timestamp + " closed exactly once");
console.log("R17 premium quality, promotion windows and live profile changes passed");
