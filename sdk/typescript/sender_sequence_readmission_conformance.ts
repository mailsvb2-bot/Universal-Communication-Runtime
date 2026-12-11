// r8 regression (field dump 2026-12-10): a re-admitted / reloaded Device
// restores the SAME MLS epoch; its new adapter must not restart its stream
// sequences below what receivers already opened, otherwise every frame is
// rejected as replay-stale and the call is one-way silent. Anti-replay on the
// receiver stays exactly as strict: real replays are still rejected.
// Uses the REAL endpoint WASM (MLS exporter epoch secret, Ed25519 signatures).
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";

const wasmDir = "crates/ucr-realtime-web/static/endpoint-wasm";
if (!existsSync(wasmDir + "/ucr_endpoint_wasm_bg.wasm")) {
  console.log("SKIP sender_sequence_readmission_conformance: endpoint WASM not built");
  process.exit(0);
}
const wasm = await import("../../" + wasmDir + "/ucr_endpoint_wasm.js");
wasm.initSync({ module: readFileSync(wasmDir + "/ucr_endpoint_wasm_bg.wasm") });

const binding = { tenantId: "tenant-r8", namespaceId: null, callId: "call-r8",
  groupId: "group-r8", cryptoEpoch: 3n, negotiationRef: "neg-r8", negotiationGeneration: 1n };
const epochSecret = new Uint8Array(32).map((_, i) => (i * 29 + 7) & 0xff);
const bridge = (device: string, seed: number) => new wasm.EndpointGroupMediaBridge(binding.tenantId, null,
  binding.callId, binding.groupId, binding.negotiationRef, binding.negotiationGeneration,
  binding.cryptoEpoch, "state-ref-r8", "principal-" + device, 1, device, "sig-" + device,
  epochSecret, new Uint8Array(32).fill(seed));
const keys = new Map<string, Uint8Array>([
  ["pc", bridge("pc", 1).local_verifying_key()],
  ["phone", bridge("phone", 2).local_verifying_key()],
]);

// Each "page" is a fresh module instance (re-admission navigates through /start).
let page = 0;
async function endpoint(device: string, seed: number) {
  const tag = "?page=" + (++page);
  const mod = await import("./src/portable_endpoint_media.ts" + tag);
  const rtp = await import("./src/native_rtp_e2ee.ts" + tag);
  const adapter = new mod.UcrPortableEndpointMediaAdapter({
    bridge: bridge(device, seed) as never,
    consumer: { play() {}, stop() {} } as never,
    producer: { start() {}, stop() {}, requestAllVideoKeyframes() {} } as never,
    trustedKeys: { resolve(h: { sourceDeviceId: string }) {
      const k = keys.get(h.sourceDeviceId); if (!k) throw new Error("untrusted"); return k; } } as never,
    binding, authorizeFrame: () => true, authorizePublish: () => true,
    onError: (e: unknown) => { if (process.env.R8_DEBUG) console.log("pipeline error", String(e)); },
  });
  await adapter.start({ stream: {}, cameraStream: {}, screenStream: null, sendEnvelope() {} } as never);
  return { adapter, mod, rtp };
}
// Real-time pacing: one 20 ms voice frame per tick on a controllable clock.
const realNow = Date.now;
let clock = Date.UTC(2026, 11, 10, 22, 18, 0);
Date.now = () => clock;
const frame = (data: Uint8Array, ts: number) =>
  ({ data: data.slice().buffer, type: "key", getMetadata: () => ({ rtpTimestamp: ts }) });
type Ep = Awaited<ReturnType<typeof endpoint>>;
async function talk(sender: Ep, frames: number) {
  const wires: ArrayBuffer[] = [];
  for (let i = 0; i < frames; i++) {
    clock += 20;
    const w = await sender.rtp.ucrSealNativeRtpFrame(sender.adapter, "audio",
      frame(new Uint8Array([0xfc, 1, 2, 3, i & 0xff]), (clock * 48) >>> 0));
    assert.ok(w, "sealed");
    wires.push(w as ArrayBuffer);
  }
  return wires;
}
const opened = async (rx: Ep, wires: ArrayBuffer[]) => {
  let n = 0;
  for (const w of wires) if (await rx.rtp.ucrOpenNativeRtpFrame(rx.adapter, "audio", frame(new Uint8Array(w), 0))) n++;
  return n;
};
const failures: string[] = [];
const check = (name: string, fn: () => void) => {
  try { fn(); console.log("PASS:", name); } catch (e) { failures.push(name); console.log("FAIL:", name, String((e as Error).message).split("\n")[0]); }
};

const phone = await endpoint("phone", 2);
const pc1 = await endpoint("pc", 1);
const call1 = await talk(pc1, 3000);              // 60 s of voice
const call1Opened = await opened(phone, call1);
check("baseline: the receiver opens the first adapter's frames", () => assert.equal(call1Opened, 3000));

// Field case: the PC is re-admitted (new page, same Device, same MLS epoch).
await pc1.adapter.stop();
clock += 2000;
const pc2 = await endpoint("pc", 1);
const call2 = await talk(pc2, 200);
const call2Opened = await opened(phone, call2);
check("re-admitted sender (new page, same epoch): receiver opens its frames", () => assert.equal(call2Opened, 200));

// Anti-replay is unchanged: exact replays of either adapter are rejected.
const replayOld = await opened(phone, call1.slice(-50));
const replayNew = await opened(phone, call2.slice(-50));
check("anti-replay unchanged: replayed old-session frames are rejected", () => assert.equal(replayOld, 0));
check("anti-replay unchanged: replayed current frames are rejected", () => assert.equal(replayNew, 0));

// Same page, new adapter, clock stepped BACK 30 s (NTP correction).
await pc2.adapter.stop();
clock -= 30_000;
const pc3adapter = new pc2.mod.UcrPortableEndpointMediaAdapter({
  bridge: bridge("pc", 1) as never, consumer: { play() {}, stop() {} } as never,
  producer: { start() {}, stop() {}, requestAllVideoKeyframes() {} } as never,
  trustedKeys: { resolve(h: { sourceDeviceId: string }) { return keys.get(h.sourceDeviceId)!; } } as never,
  binding, authorizeFrame: () => true, authorizePublish: () => true,
});
await pc3adapter.start({ stream: {}, cameraStream: {}, screenStream: null, sendEnvelope() {} } as never);
const pc3 = { adapter: pc3adapter, mod: pc2.mod, rtp: pc2.rtp };
const call3Opened = await opened(phone, await talk(pc3, 100));
check("same-page re-join after a backwards clock step: receiver opens its frames", () => assert.equal(call3Opened, 100));

// The adapter itself is kept across ICE restart / peer rebuild: its sequence continues by 1.
const cont = await talk(pc3, 2);
const contOpened = await opened(phone, cont);
check("kept adapter (ICE restart / peer rebuild) frames open", () => assert.equal(contOpened, 2));

// Wire cost bound: the floor fits a 5-byte varint until 2030.
const floor2030 = pc2.mod.ucrSenderSequenceFloor(Date.UTC(2030, 0, 1));
check("sequence floor fits a 5-byte varint until 2030", () => assert.ok(floor2030 < (1n << 35n)));

Date.now = realNow;
await phone.adapter.stop(); await pc3adapter.stop();
if (failures.length) { console.log("FAILED:", failures.join(", ")); process.exit(1); }
console.log("sender sequence readmission r8: all checks passed");
