import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import {
  installUcrNativeRtpE2ee,
  selectUcrNativeRtpTransformMode,
  ucrNativeRtpE2eeCounters,
} from "../sdk/typescript/src/native_rtp_e2ee.ts";
import {
  encodeSfuForwardEnvelopeWire,
  decodeSfuForwardEnvelopeWire,
} from "../sdk/typescript/src/sfu_forward_wire.ts";

// --- 1. Mode selection matrix (feature detection + default-off flag) ---
const chromeEnv = {
  RTCRtpScriptTransform: function () {},
  Worker: function () {},
  RTCRtpSender: { prototype: { createEncodedStreams() {} } },
  RTCRtpReceiver: { prototype: { createEncodedStreams() {} } },
};
const safariFirefoxEnv = {
  RTCRtpScriptTransform: function () {},
  Worker: function () {},
  RTCRtpSender: { prototype: {} },
  RTCRtpReceiver: { prototype: {} },
};
const legacyChromeEnv = {
  RTCRtpSender: { prototype: { createEncodedStreams() {} } },
  RTCRtpReceiver: { prototype: { createEncodedStreams() {} } },
};
const unsupportedEnv = {
  RTCRtpSender: { prototype: {} },
  RTCRtpReceiver: { prototype: {} },
};

assert.equal(selectUcrNativeRtpTransformMode(chromeEnv), "encoded-streams", "default preserves Chromium createEncodedStreams");
assert.equal(selectUcrNativeRtpTransformMode(chromeEnv, { preferScriptTransform: false }), "encoded-streams");
assert.equal(selectUcrNativeRtpTransformMode(chromeEnv, { preferScriptTransform: true }), "script-transform", "opt-in flag selects RTCRtpScriptTransform");
assert.equal(selectUcrNativeRtpTransformMode(safariFirefoxEnv), "script-transform", "Safari/Firefox auto-selects RTCRtpScriptTransform");
assert.equal(selectUcrNativeRtpTransformMode(legacyChromeEnv, { preferScriptTransform: true }), "encoded-streams", "opt-in falls back to createEncodedStreams when RTCRtpScriptTransform absent");
assert.equal(selectUcrNativeRtpTransformMode(unsupportedEnv), "unsupported");
assert.equal(selectUcrNativeRtpTransformMode(unsupportedEnv, { preferScriptTransform: true }), "unsupported");

// Fail closed when neither mechanism exists
assert.throws(
  () => installUcrNativeRtpE2ee(
    { getTransceivers: () => [{ mid: "0", sender: {}, receiver: { track: { kind: "audio" } } }] },
    () => null,
    { WorkerCtor: undefined, ScriptTransformCtor: undefined, MessageChannelCtor: undefined },
  ),
  /refusing plaintext RTP/,
);

// --- 2. End-to-end test of actual e2ee-rtp-worker.js + installUcrNativeRtpE2ee ---
const workerSource = readFileSync(
  new URL("../crates/ucr-realtime-web/static/e2ee-rtp-worker.js", import.meta.url),
  "utf8",
);

class MockWorker {
  constructor(url) {
    this.url = url;
    this.terminated = false;
    this.scope = {
      Set, Map, Promise, ArrayBuffer, Uint8Array, TransformStream,
      setTimeout, clearTimeout,
      onmessage: null,
      onrtctransform: null,
    };
    this.scope.self = this.scope;
    vm.createContext(this.scope);
    vm.runInContext(workerSource, this.scope);
  }
  postMessage(data) {
    if (this.terminated) throw new Error("worker terminated");
    queueMicrotask(() => {
      if (!this.terminated && typeof this.scope.onmessage === "function") {
        this.scope.onmessage({ data });
      }
    });
  }
  dispatchTransform(readable, writable, options) {
    assert.equal(typeof this.scope.onrtctransform, "function", "worker must register self.onrtctransform");
    this.scope.onrtctransform({ transformer: { readable, writable, options } });
  }
  terminate() {
    this.terminated = true;
  }
}

class MockScriptTransform {
  constructor(worker, options) {
    this.worker = worker;
    this.options = options;
  }
}

// Mock WASM endpoint preserving canonical UCR envelope + 64-byte Ed25519 signature
function makeMockWasmEndpoint() {
  let seq = 1n;
  const sig64 = new Uint8Array(64).fill(0x5a);
  const nonce24 = new Uint8Array(24).fill(0x3c);
  const senderKey = new Uint8Array(32).fill(0x11);
  return {
    async sealForNativeRtp(frame) {
      // XOR plaintext with 0xA5 to simulate AEAD ciphertext + 16-byte tag
      const ct = new Uint8Array(frame.bytes.length + 16);
      for (let i = 0; i < frame.bytes.length; i++) ct[i] = frame.bytes[i] ^ 0xa5;
      ct.fill(0xee, frame.bytes.length);
      return encodeSfuForwardEnvelopeWire({
        frame: {
          header: {
            tenantId: "t1",
            namespaceId: null,
            callId: "c1",
            groupId: "g1",
            streamId: frame.streamId,
            source: { principalId: "ep1", kind: "person" },
            sourceDeviceId: "dev1",
            negotiationRef: "neg1",
            negotiationGeneration: 1n,
            cryptoEpoch: 1n,
            cryptoStateRef: "mls-state-1",
            cryptoSuite: "ucr.v1",
            headerVersion: 2,
            mediaKind: frame.mediaKind,
            videoSourceKind: frame.videoSourceKind ?? null,
            sequence: seq++,
            mediaTimestamp: frame.timestamp,
            keyframe: frame.keyframe,
          },
          nonce: nonce24,
          ciphertext: ct,
          sourceSignature: {
            keyId: "dev1-key",
            algorithmId: "ed25519",
            algorithmVersion: 1,
            signature: sig64,
          },
        },
      });
    },
    async openFromNativeRtp(wire) {
      const decoded = decodeSfuForwardEnvelopeWire(wire);
      assert.equal(decoded.frame.sourceSignature.signature.byteLength, 64, "64-byte Ed25519 signature must never be trimmed");
      const ct = decoded.frame.ciphertext;
      if (ct.length < 16) return null;
      const plain = new Uint8Array(ct.length - 16);
      for (let i = 0; i < plain.length; i++) plain[i] = ct[i] ^ 0xa5;
      return plain;
    },
  };
}

async function runFrameThroughTransform(transform, frame) {
  const outputs = [];
  const readable = new ReadableStream({
    start(controller) {
      controller.enqueue(frame);
      controller.close();
    },
  });
  // The pipe closes the writable only after every frame has been processed,
  // whether it was forwarded or dropped fail-closed. Wait for that completion
  // event instead of a fixed delay, with a generous deadline so a hung
  // pipeline fails loudly rather than passing on an empty output list.
  let markDone;
  const pipeDone = new Promise((resolve) => {
    markDone = resolve;
  });
  const writable = new WritableStream({
    write(chunk) {
      outputs.push(chunk);
    },
    close() {
      markDone();
    },
    abort() {
      markDone();
    },
  });
  transform.worker.dispatchTransform(readable, writable, transform.options);
  let deadlineTimer;
  const deadline = new Promise((_, reject) => {
    deadlineTimer = setTimeout(
      () => reject(new Error("transform pipe did not complete within 2000 ms")),
      2000,
    );
  });
  try {
    await Promise.race([pipeDone, deadline]);
  } finally {
    clearTimeout(deadlineTimer);
  }
  return outputs;
}

const audioTransceiver = { mid: "0", sender: {}, receiver: { track: { kind: "audio" } } };
const videoTransceiver = { mid: "1", sender: {}, receiver: { track: { kind: "video" } } };
const screenTransceiver = { mid: "2", sender: {}, receiver: { track: { kind: "video" } } };
const peer = { getTransceivers: () => [audioTransceiver, videoTransceiver, screenTransceiver] };

let activeEndpoint = makeMockWasmEndpoint();
const installed = installUcrNativeRtpE2ee(peer, () => activeEndpoint, {
  screenMid: "2",
  preferScriptTransform: true,
  workerUrl: "/e2ee-rtp-worker.js",
  WorkerCtor: MockWorker,
  ScriptTransformCtor: MockScriptTransform,
  MessageChannelCtor: MessageChannel,
});

assert.equal(installed, 3, "audio + camera + screen transforms installed");
assert.equal(ucrNativeRtpE2eeCounters.transformMode, "script-transform");
assert.equal(audioTransceiver.sender.transform.options.direction, "encrypt");
assert.equal(audioTransceiver.sender.transform.options.route, "audio");
assert.equal(videoTransceiver.sender.transform.options.route, "video");
assert.equal(screenTransceiver.sender.transform.options.route, "screen");
assert.equal(audioTransceiver.sender.transform.worker.url, "/e2ee-rtp-worker.js");

// Wait a microtask for bind message
await new Promise((r) => setTimeout(r, 10));

// 2a. Audio round-trip
const audioPlain = new Uint8Array([0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x21]);
const encAudio = await runFrameThroughTransform(audioTransceiver.sender.transform, {
  data: audioPlain.slice().buffer,
  timestamp: 1000,
});
assert.equal(encAudio.length, 1, "audio frame encrypted");
assert.notDeepEqual(new Uint8Array(encAudio[0].data), audioPlain, "wire must not be plaintext");
const decAudio = await runFrameThroughTransform(audioTransceiver.receiver.transform, {
  data: encAudio[0].data,
  timestamp: 1000,
});
assert.equal(decAudio.length, 1, "audio frame decrypted");
assert.deepEqual(new Uint8Array(decAudio[0].data), audioPlain);

// 2b. VP8 keyframe (10-byte clear header) + delta (3-byte clear header) round-trip
const vp8Keyframe = new Uint8Array([0x00, 0x01, 0x02, 0x9d, 0x01, 0x2a, 0x40, 0x01, 0xf0, 0x00, 0x11, 0x22, 0x33, 0x44]);
const encKf = await runFrameThroughTransform(videoTransceiver.sender.transform, {
  data: vp8Keyframe.slice().buffer,
  type: "key",
  timestamp: 2000,
});
assert.equal(encKf.length, 1, "VP8 keyframe encrypted");
const encKfBytes = new Uint8Array(encKf[0].data);
assert.deepEqual(encKfBytes.subarray(0, 10), vp8Keyframe.subarray(0, 10), "10-byte VP8 keyframe clear header preserved");
const decKf = await runFrameThroughTransform(videoTransceiver.receiver.transform, {
  data: encKfBytes.slice().buffer,
  type: "key",
  timestamp: 2000,
});
assert.equal(decKf.length, 1, "VP8 keyframe decrypted");
assert.deepEqual(new Uint8Array(decKf[0].data), vp8Keyframe);

// 2c. Tampered VP8 clear header fails closed (dropped!)
const tamperedKf = encKfBytes.slice();
tamperedKf[0] ^= 0x02;
const decTampered = await runFrameThroughTransform(videoTransceiver.receiver.transform, {
  data: tamperedKf.buffer,
  type: "key",
  timestamp: 2000,
});
assert.equal(decTampered.length, 0, "tampered VP8 clear header must be dropped fail-closed");

// 2d. Screen-share route round-trip
const screenKf = new Uint8Array([0x00, 0x0a, 0x0b, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01, 0xaa, 0xbb]);
const encScreen = await runFrameThroughTransform(screenTransceiver.sender.transform, {
  data: screenKf.slice().buffer,
  type: "key",
  timestamp: 3000,
});
assert.equal(encScreen.length, 1);
const decScreen = await runFrameThroughTransform(screenTransceiver.receiver.transform, {
  data: encScreen[0].data,
  type: "key",
  timestamp: 3000,
});
assert.equal(decScreen.length, 1);
assert.deepEqual(new Uint8Array(decScreen[0].data), screenKf);

// 2e. Fail closed when endpoint is null (never leaks plaintext)
activeEndpoint = null;
const droppedNoEp = await runFrameThroughTransform(audioTransceiver.sender.transform, {
  data: audioPlain.slice().buffer,
  timestamp: 4000,
});
assert.equal(droppedNoEp.length, 0, "null endpoint must drop frame fail-closed");

// 2f. Cleanup terminates worker cleanly
const workerRef = audioTransceiver.sender.transform.worker;
assert.equal(workerRef.terminated, false);
peer.__ucrNativeRtpWorkerCleanup();
assert.equal(workerRef.terminated, true, "peer cleanup must terminate worker");

console.log("PASS test_native_rtp_script_transform: mode selection, Worker RTCRtpScriptTransform round-trip, VP8 clear header auth, 64B Ed25519 sig, fail-closed, cleanup");
