// PROTOTYPE conformance (UCR_MEDIA_TRANSPORT=rtp): native RTP encoded-frame E2EE
// with the REAL endpoint WASM (MLS exporter epoch secret, Ed25519 device
// signatures) and the canonical endpoint adapter. Needs the built
// `crates/ucr-realtime-web/static/endpoint-wasm` (wasm-pack output).
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

import { UcrPortableEndpointMediaAdapter } from "./src/portable_endpoint_media.ts";
import {
  ucrNativeRtpE2eeCounters as counters,
  ucrOpenNativeRtpFrame,
  ucrSealNativeRtpFrame,
  ucrTimedNativeRtpStep,
} from "./src/native_rtp_e2ee.ts";

const wasmDir = "crates/ucr-realtime-web/static/endpoint-wasm";
if (!existsSync(wasmDir + "/ucr_endpoint_wasm_bg.wasm")) {
  console.log("SKIP native_rtp_e2ee_conformance: endpoint WASM not built");
  process.exit(0);
}
const wasm = await import("../../" + wasmDir + "/ucr_endpoint_wasm.js");
wasm.initSync({ module: readFileSync(wasmDir + "/ucr_endpoint_wasm_bg.wasm") });

const binding = { tenantId: "tenant-rtp", namespaceId: null, callId: "call-rtp",
  groupId: "group-rtp", cryptoEpoch: 7n, negotiationRef: "neg-rtp", negotiationGeneration: 1n };
const epochSecret = new Uint8Array(32).map((_, i) => (i * 37 + 11) & 0xff);
const otherSecret = new Uint8Array(32).fill(0x5a);

function bridge(device: string, seedByte: number, secret = epochSecret) {
  return new wasm.EndpointGroupMediaBridge(binding.tenantId, null, binding.callId,
    binding.groupId, binding.negotiationRef, binding.negotiationGeneration,
    binding.cryptoEpoch, "state-ref-rtp", "principal-" + device, 1, device,
    "sig-" + device, secret, new Uint8Array(32).fill(seedByte));
}

const bridgeA = bridge("device-a", 1);
const bridgeB = bridge("device-b", 2);
const bridgeWrongKey = bridge("device-b", 3, otherSecret);
const keys = new Map<string, Uint8Array>([
  ["device-a", bridgeA.local_verifying_key()],
  ["device-b", bridgeB.local_verifying_key()],
]);

async function endpoint(b: unknown) {
  const adapter = new UcrPortableEndpointMediaAdapter({
    bridge: b as never,
    consumer: { play() {}, stop() {} } as never,
    producer: { start() {}, stop() {}, requestAllVideoKeyframes() {} } as never,
    trustedKeys: { resolve(header: { sourceDeviceId: string }) {
      const key = keys.get(header.sourceDeviceId);
      if (!key) throw new Error("untrusted device");
      return key;
    } } as never,
    binding,
    authorizeFrame: () => true,
    authorizePublish: () => true,
  });
  await adapter.start({ stream: {}, cameraStream: {}, screenStream: null,
    sendEnvelope() {} } as never);
  return adapter;
}

const sender = await endpoint(bridgeA);
const receiver = await endpoint(bridgeB);
const wrongKeyReceiver = await endpoint(bridgeWrongKey);

// Distinctive plaintext: a VP8 keyframe header (P bit 0) followed by a marker
// that must never be visible on the wire the SFU relays.
const marker = new TextEncoder().encode("PLAINTEXT-MARKER-0123456789");
const keyPlain = new Uint8Array(10 + 4 * marker.length);
keyPlain.set([0x50, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01]);
for (let i = 0; i < 4; i++) keyPlain.set(marker, 10 + i * marker.length);
function contains(hay: Uint8Array, needle: Uint8Array): boolean {
  outer: for (let i = 0; i + needle.length <= hay.length; i++) {
    for (let j = 0; j < needle.length; j++) if (hay[i + j] !== needle[j]) continue outer;
    return true;
  }
  return false;
}
const frame = (data: Uint8Array, type: string, ts: number) =>
  ({ data: data.slice().buffer, type, getMetadata: () => ({ rtpTimestamp: ts }) });

const report: Record<string, unknown> = {};

// 1. Seal: output = 10 clear VP8 bytes + UCR sealed frame; no plaintext body on the wire.
const sealedKey = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9000)))!);
assert.deepEqual(sealedKey.subarray(0, 10), keyPlain.subarray(0, 10));
assert.equal(new TextDecoder().decode(sealedKey.subarray(10, 18)), "UCRE2EE1");
assert.equal(contains(sealedKey, marker), false, "plaintext body must not appear on the wire");
report.videoOverheadBytes = sealedKey.length - keyPlain.length;

// 2. Open on the peer: exact plaintext.
const opened = await ucrOpenNativeRtpFrame(receiver, "video", frame(sealedKey, "key", 9000));
assert.ok(opened);
assert.deepEqual(new Uint8Array(opened!), keyPlain);

// 3. Rejected transforms are not authenticated liveness.
assert.ok(counters.lastAuthenticatedOpenAt > 0);
const acceptedAt = counters.lastAuthenticatedOpenAt;
await new Promise(resolve => setTimeout(resolve, 5));
assert.equal(await ucrTimedNativeRtpStep(false, "video",
  () => ucrOpenNativeRtpFrame(receiver, "video", frame(sealedKey, "key", 9000)), new Map()), null,
  "replayed frame must be rejected");
assert.equal(counters.lastAuthenticatedOpenAt, acceptedAt);
assert.ok(counters.lastOpenAt >= acceptedAt);

// 4. Tampering with any ciphertext byte is rejected (fresh frames each time).
let tamperRejected = 0;
const tamperOffsets = [10 + 9, 10 + 60, Math.floor(sealedKey.length / 2), sealedKey.length - 1];
for (const offset of tamperOffsets) {
  const fresh = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9000)))!);
  fresh[offset] ^= 0x01;
  if (await ucrOpenNativeRtpFrame(receiver, "video", frame(fresh, "key", 9000)) === null) tamperRejected++;
}
assert.equal(tamperRejected, tamperOffsets.length, "every tampered frame must be rejected");

// 5. Tampering the CLEAR VP8 prefix (outside the AEAD) is rejected by the
// authenticated-prefix comparison.
const prefixBefore = counters.clearPrefixMismatch;
const freshPrefix = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9000)))!);
freshPrefix[7] ^= 0x04; // width bits
assert.equal(await ucrOpenNativeRtpFrame(receiver, "video", frame(freshPrefix, "key", 9000)), null);
assert.equal(counters.clearPrefixMismatch, prefixBefore + 1);

// 6. A receiver without the MLS epoch secret cannot open.
const freshWrong = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9000)))!);
assert.equal(await ucrOpenNativeRtpFrame(wrongKeyReceiver, "video", frame(freshWrong, "key", 9000)), null);

// 7. Audio: whole Opus frame sealed (no clear bytes), opened, replay rejected.
const opus = new Uint8Array(80).map((_, i) => (i * 13) & 0xff);
const sealedAudio = new Uint8Array((await ucrSealNativeRtpFrame(sender, "audio", frame(opus, "", 960)))!);
assert.equal(new TextDecoder().decode(sealedAudio.subarray(0, 8)), "UCRE2EE1");
assert.equal(contains(sealedAudio, opus.subarray(10, 40)), false);
report.audioOverheadBytes = sealedAudio.length - opus.length;
assert.deepEqual(new Uint8Array((await ucrOpenNativeRtpFrame(receiver, "audio", frame(sealedAudio, "", 960)))!), opus);
assert.equal(await ucrOpenNativeRtpFrame(receiver, "audio", frame(sealedAudio, "", 960)), null);

// 7b. RTP reordering (NACK retransmission completes an earlier frame after a
// later one): the browser frame buffer owns ordering, so authenticated
// out-of-order frames are delivered, while a replay of any of them is still
// rejected by the E2EE anti-replay window.
const delta = keyPlain.slice(); delta[0] = 0x51; // P bit set: delta frame
const d1 = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(delta, "delta", 9100)))!);
const d2 = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(delta, "delta", 9200)))!);
const d3 = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(delta, "delta", 9300)))!);
assert.ok(await ucrOpenNativeRtpFrame(receiver, "video", frame(d1, "delta", 9100)));
assert.ok(await ucrOpenNativeRtpFrame(receiver, "video", frame(d3, "delta", 9300)), "gap after d1");
assert.ok(await ucrOpenNativeRtpFrame(receiver, "video", frame(d2, "delta", 9200)),
  "late (retransmitted) authenticated frame must be delivered on RTP");
assert.equal(await ucrOpenNativeRtpFrame(receiver, "video", frame(d2, "delta", 9200)), null,
  "replay of the late frame must still be rejected");

// 10. Compact wire (header compression): deltas/audio between canonical
// frames omit the stream context; the receiver rebuilds the exact canonical
// envelope, so every auth/anti-replay check is unchanged.
assert.equal(d1[3], 0xa0, "video delta must use the compact wire");
report.videoDeltaOverheadBytes = d1.length - delta.length;
for (let i = 0; i < 12; i++) { // warm-up canonical frames after the context starts
  const w = new Uint8Array((await ucrSealNativeRtpFrame(sender, "audio", frame(opus, "", 1000 + i)))!);
  assert.ok(await ucrOpenNativeRtpFrame(receiver, "audio", frame(w, "", 1000 + i)));
}
const opusCompact = new Uint8Array((await ucrSealNativeRtpFrame(sender, "audio", frame(opus, "", 1920)))!);
assert.equal(opusCompact[0], 0xa0, "audio between refreshes must use the compact wire");
assert.equal(contains(opusCompact, opus.subarray(10, 40)), false);
report.audioCompactOverheadBytes = opusCompact.length - opus.length;
// 10a. A receiver that never authenticated the context cannot open compact frames.
const fresh = await endpoint(bridge("device-b", 2));
const unknownBefore = counters.compactUnknownContext;
assert.equal(await ucrOpenNativeRtpFrame(fresh, "audio", frame(opusCompact, "", 1920)), null);
assert.equal(counters.compactUnknownContext, unknownBefore + 1);
// 10b. A tampered canonical frame never teaches a context.
const forgedCanonical = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9400)))!);
forgedCanonical[forgedCanonical.length - 1] ^= 0x01;
assert.equal(await ucrOpenNativeRtpFrame(fresh, "video", frame(forgedCanonical, "key", 9400)), null);
const dAfterForged = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(delta, "delta", 9500)))!);
assert.equal(await ucrOpenNativeRtpFrame(fresh, "video", frame(dAfterForged, "delta", 9500)), null,
  "context must come only from an authenticated canonical frame");
// 10c. The genuine receiver opens compact audio; replay is still rejected.
assert.deepEqual(new Uint8Array((await ucrOpenNativeRtpFrame(receiver, "audio", frame(opusCompact, "", 1920)))!), opus);
assert.equal(await ucrOpenNativeRtpFrame(receiver, "audio", frame(opusCompact, "", 1920)), null,
  "replayed compact frame must be rejected");
// 10d. Any modified byte of a compact frame (marker/keyframe bit, context id,
// epoch, sequence, timestamp, nonce, ciphertext, signature) is rejected.
async function sealCompactAudio(ts: number): Promise<Uint8Array> {
  for (let i = 0; i < 32; i++) {
    const c = new Uint8Array((await ucrSealNativeRtpFrame(sender, "audio", frame(opus, "", ts)))!);
    if (c[0] === 0xa0) return c;
    assert.equal(c[0], 0x55, "audio is either canonical or compact");
  }
  throw new Error("no compact audio frame");
}
let compactTamperRejected = 0;
const compactOffsets = [0, 1, 9, 10, 11, 13, 20, 40, 60, -30, -1];
for (const offset of compactOffsets) {
  const c = await sealCompactAudio(3000 + offset);
  c[offset < 0 ? c.length + offset : offset] ^= 0x01;
  if (await ucrOpenNativeRtpFrame(receiver, "audio", frame(c, "", 3000 + offset)) === null) compactTamperRejected++;
}
assert.equal(compactTamperRejected, compactOffsets.length, "every tampered compact frame must be rejected");
// 10e. SFU splicing a compact audio frame onto the video context fails closed.
const spliced = await sealCompactAudio(4000);
spliced.set(d1.subarray(4, 12), 1);
assert.equal(await ucrOpenNativeRtpFrame(receiver, "audio", frame(spliced, "", 4000)), null);
// 10f. Audio refreshes a canonical frame at least every 15 frames.
let canonicalSeen = 0;
for (let i = 0; i < 15; i++) {
  const a = new Uint8Array((await ucrSealNativeRtpFrame(sender, "audio", frame(opus, "", 5000 + i * 960)))!);
  if (a[0] === 0x55) canonicalSeen++;
}
assert.ok(canonicalSeen >= 1, "audio must periodically send a canonical frame");

// 11. r11 screen-share route: a separate sender sealed as video source
// "screen_share" with its own stream/anti-replay; cross-route substitution
// (screen <-> camera) is rejected before any replay reservation.
const screenKey = new Uint8Array((await ucrSealNativeRtpFrame(sender, "screen", frame(keyPlain, "key", 7000)))!);
assert.equal(contains(screenKey, marker), false, "screen plaintext must not appear on the wire");
assert.equal(await ucrOpenNativeRtpFrame(receiver, "video", frame(screenKey, "key", 7000)), null,
  "screen frame must not open on the camera route");
const screenBefore = counters.openedScreen;
assert.deepEqual(new Uint8Array((await ucrOpenNativeRtpFrame(receiver, "screen", frame(screenKey, "key", 7000)))!), keyPlain);
assert.equal(counters.openedScreen, screenBefore + 1);
assert.equal(await ucrOpenNativeRtpFrame(receiver, "screen", frame(screenKey, "key", 7000)), null,
  "replayed screen frame must be rejected");
const cameraOnScreen = new Uint8Array((await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9600)))!);
assert.equal(await ucrOpenNativeRtpFrame(receiver, "screen", frame(cameraOnScreen, "key", 9600)), null,
  "camera frame must not open on the screen route");
const screenDelta = new Uint8Array((await ucrSealNativeRtpFrame(sender, "screen", frame(delta, "delta", 7100)))!);
assert.equal(screenDelta[3], 0xa0, "screen deltas use their own compact context");
assert.ok(await ucrOpenNativeRtpFrame(receiver, "screen", frame(screenDelta, "delta", 7100)));
assert.ok(await ucrOpenNativeRtpFrame(receiver, "video", frame(cameraOnScreen, "key", 9600)),
  "camera stream is unaffected by the screen stream");
report.screenRoute = "ok";

// 8. Fail closed: no endpoint => drop, never plaintext.
assert.equal(await ucrSealNativeRtpFrame(null, "video", frame(keyPlain, "key", 1)), null);
assert.equal(await ucrOpenNativeRtpFrame(null, "video", frame(sealedKey, "key", 1)), null);

// 9. Revoked bridge (leave / rekey) can no longer seal.
await sender.stop();
assert.equal(await ucrSealNativeRtpFrame(sender, "video", frame(keyPlain, "key", 9000)), null);

report.counters = { ...counters };
console.log("native_rtp_e2ee_conformance OK " + JSON.stringify(report));
