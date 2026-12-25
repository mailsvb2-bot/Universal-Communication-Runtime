import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import {
  ucrSealNativeRtpFrame,
  ucrOpenNativeRtpFrame,
} from "../sdk/typescript/src/native_rtp_e2ee.ts";
import {
  encodeSfuForwardEnvelopeWire,
  decodeSfuForwardEnvelopeWire,
} from "../sdk/typescript/src/sfu_forward_wire.ts";

const clientHtml = readFileSync(
  new URL("../crates/ucr-realtime-web/static/client.html", import.meta.url),
  "utf8",
);

// Extract the flag & scalabilityMode helpers directly from client.html
function extractFunction(src, name) {
  const start = src.indexOf(`function ${name}(`);
  assert.ok(start >= 0, `missing function ${name} in client.html`);
  let depth = 0, i = src.indexOf("{", start);
  for (; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") {
      depth--;
      if (depth === 0) return src.slice(start, i + 1);
    }
  }
  throw new Error(`unterminated function ${name}`);
}

const snippets = [
  extractFunction(clientHtml, "ucrE2eeScriptTransformEnabled"),
  extractFunction(clientHtml, "ucrNativeRtpNeedsEncodedInsertableStreams"),
  extractFunction(clientHtml, "ucrVideoL1T2Enabled"),
  extractFunction(clientHtml, "ucrVideoScalabilityMode"),
].join("\n");

// 1. Both feature flags MUST be OFF by default
const store = new Map();
const scope = {
  window: {},
  localStorage: { getItem: (k) => store.get(k) ?? null },
  ucrNativeRtpMode: true,
  RTCRtpScriptTransform: function () {},
  Worker: function () {},
  RTCRtpSender: { prototype: { createEncodedStreams() {} } },
  RTCRtpReceiver: { prototype: { createEncodedStreams() {} } },
};
vm.createContext(scope);
vm.runInContext(snippets, scope);

assert.equal(scope.ucrE2eeScriptTransformEnabled(), false, "UCR_E2EE_SCRIPT_TRANSFORM must be default OFF");
assert.equal(scope.ucrVideoL1T2Enabled(), false, "UCR_VIDEO_L1T2 must be default OFF");
assert.equal(scope.ucrNativeRtpNeedsEncodedInsertableStreams(), true, "Chromium default keeps encodedInsertableStreams");

// Opt-in via window / localStorage
scope.window.UCR_E2EE_SCRIPT_TRANSFORM = true;
assert.equal(scope.ucrE2eeScriptTransformEnabled(), true);
assert.equal(scope.ucrNativeRtpNeedsEncodedInsertableStreams(), false, "opt-in RTCRtpScriptTransform omits encodedInsertableStreams");
delete scope.window.UCR_E2EE_SCRIPT_TRANSFORM;
store.set("UCR_VIDEO_L1T2", "1");
assert.equal(scope.ucrVideoL1T2Enabled(), true);

// 2. ucrVideoScalabilityMode rules
assert.equal(scope.ucrVideoScalabilityMode("video", false, true, false), undefined, "flag off => no scalabilityMode");
assert.equal(scope.ucrVideoScalabilityMode("video", false, true, true), "L1T2", "active camera video => L1T2");
assert.equal(scope.ucrVideoScalabilityMode("video", true, true, true), undefined, "screen share => no L1T2");
assert.equal(scope.ucrVideoScalabilityMode("video", false, false, true), undefined, "inactive/tier-0 camera => no L1T2");
assert.equal(scope.ucrVideoScalabilityMode("audio", false, true, true), undefined, "audio => no L1T2");

// 3. client.html setParameters fallback strips scalabilityMode cleanly
assert.ok(clientHtml.includes("delete enc.scalabilityMode;"), "setParameters fallback must strip scalabilityMode if browser rejects it");

// 4. VP8 L1T2 temporal sequence through E2EE pipeline (with dropped T1 non-reference frame)
let seq = 1n;
const sig64 = new Uint8Array(64).fill(0x77);
const nonce24 = new Uint8Array(24).fill(0x22);
const senderKey = new Uint8Array(32).fill(0x33);
const seenSeqs = new Set();
const endpoint = {
  async sealForNativeRtp(frame) {
    const ct = new Uint8Array(frame.bytes.length + 16);
    for (let i = 0; i < frame.bytes.length; i++) ct[i] = frame.bytes[i] ^ 0x5c;
    ct.fill(0x99, frame.bytes.length);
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
    assert.equal(decoded.frame.sourceSignature.signature.byteLength, 64, "64-byte Ed25519 signature preserved");
    const s = decoded.frame.header.sequence;
    if (seenSeqs.has(s)) return null; // anti-replay
    seenSeqs.add(s);
    const ct = decoded.frame.ciphertext;
    const plain = new Uint8Array(ct.length - 16);
    for (let i = 0; i < plain.length; i++) plain[i] = ct[i] ^ 0x5c;
    return plain;
  },
};

// T0 keyframe (bit0=0, 10-byte clear header)
const t0Kf = new Uint8Array([0x00, 0x01, 0x02, 0x9d, 0x01, 0x2a, 0x40, 0x01, 0xf0, 0x00, 0xaa, 0xbb]);
// T1 delta (bit0=1, 3-byte clear header) — will be DROPPED on the wire!
const t1DeltaDropped = new Uint8Array([0x01, 0x10, 0x20, 0xcc, 0xdd, 0xee]);
// Next T0 delta (bit0=1, 3-byte clear header) — MUST still decrypt cleanly after T1 drop!
const t0DeltaNext = new Uint8Array([0x01, 0x30, 0x40, 0x11, 0x22, 0x33, 0x44]);
// Next T1 delta
const t1DeltaNext = new Uint8Array([0x01, 0x50, 0x60, 0x55, 0x66, 0x77]);

const s0 = await ucrSealNativeRtpFrame(endpoint, "video", { data: t0Kf.slice().buffer, type: "key", timestamp: 1000 });
const s1 = await ucrSealNativeRtpFrame(endpoint, "video", { data: t1DeltaDropped.slice().buffer, type: "delta", timestamp: 2000 });
const s2 = await ucrSealNativeRtpFrame(endpoint, "video", { data: t0DeltaNext.slice().buffer, type: "delta", timestamp: 3000 });
const s3 = await ucrSealNativeRtpFrame(endpoint, "video", { data: t1DeltaNext.slice().buffer, type: "delta", timestamp: 4000 });
assert.ok(s0 && s1 && s2 && s3);

// Verify VP8 clear headers on sealed outputs
assert.deepEqual(new Uint8Array(s0).subarray(0, 10), t0Kf.subarray(0, 10));
assert.deepEqual(new Uint8Array(s1).subarray(0, 3), t1DeltaDropped.subarray(0, 3));
assert.deepEqual(new Uint8Array(s2).subarray(0, 3), t0DeltaNext.subarray(0, 3));

// Open T0 keyframe -> SKIP s1 (dropped T1 frame!) -> open T0 delta -> open T1 delta
const o0 = await ucrOpenNativeRtpFrame(endpoint, "video", { data: s0, type: "key", timestamp: 1000 });
const o2 = await ucrOpenNativeRtpFrame(endpoint, "video", { data: s2, type: "delta", timestamp: 3000 });
const o3 = await ucrOpenNativeRtpFrame(endpoint, "video", { data: s3, type: "delta", timestamp: 4000 });
assert.deepEqual(new Uint8Array(o0), t0Kf);
assert.deepEqual(new Uint8Array(o2), t0DeltaNext, "T0 delta must decrypt cleanly after dropped T1 frame");
assert.deepEqual(new Uint8Array(o3), t1DeltaNext);

// Replay of s2 must fail closed
const replay = await ucrOpenNativeRtpFrame(endpoint, "video", { data: s2.slice(0), type: "delta", timestamp: 3000 });
assert.equal(replay, null, "replayed L1T2 frame must be rejected");

console.log("PASS test_video_l1t2: default-off flags, scalabilityMode gating, setParameters fallback, VP8 L1T2 E2EE + T1 drop tolerance + anti-replay");
