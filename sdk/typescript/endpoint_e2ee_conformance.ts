import {browserClientSource} from "../../tools/browser_client_source.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync, sign, webcrypto } from "node:crypto";
import { runInNewContext } from "node:vm";

import {
  installUcrEndpointE2eeAdapter,
  resolveUcrEndpointE2eeAdapter,
  UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
  type UcrEndpointE2eeAdapterV1,
} from "./src/endpoint_e2ee.ts";
import { createUcrEndpointWasmPersistence } from "./src/endpoint_wasm_persistence.ts";
import {
  UcrPortableEndpointMediaAdapter,
  ucrOutboundQueueAllows,
  UCR_MEDIA_REPLAY_WINDOW,
} from "./src/portable_endpoint_media.ts";
import {
  UcrBrowserWebCodecsConsumer,
  UcrBrowserWebCodecsProducer,
  ucrCameraLayerStreamId,
  ucrQualifyMediaStreamId,
  ucrNewMediaSessionId,
  ucrHoldPeak,
  ucrVideoEncodingTarget,
  ucrVideoEncodeSize,
  ucrVideoSoftwareFrameRate,
  ucrVideoStageTargetFrameRate,
  ucrVideoStageProfile,
  ucrAdvanceVideoPacing,
  ucrDetectVideoCodec,
  ucrVideoAllowsH264,
  ucrVideoRateStep,
  ucrVideoRateInitial,
  ucrVideoStageForBitrate,
  ucrVideoRequestedKeyframeGapUs,
  UCR_VIDEO_MIN_BPS,
  ucrTransportCongestionDelta,
  ucrVideoTransportMayEncode,
  ucrVideoTransportMaySend,
  UCR_VIDEO_MAX_QUEUE_MS,
  ucrVideoMeasuredBuffer,
  ucrNormalizeOpusAudio,
} from "./src/browser_webcodecs_media.ts";
import {
  ucrOptionalStunUrls,
  ucrRecommendedTurnCascade,
} from "./src/ice_cascade.ts";
import { createUcrCanonicalBrowserMediaFactory } from "./src/canonical_browser_media_factory.ts";
import { createUcrCanonicalDevicePreparation } from "./src/canonical_device_enrollment.ts";
import { encodeSfuForwardEnvelopeWire } from "./src/sfu_forward_wire.ts";
import {
  UcrChameleonReceiveHandover,
  type UcrEncryptedReceivePath,
} from "./src/chameleon_receive_handover.ts";

// Verified encrypted buffer pressure should stop video BEFORE encoding, not
// produce a long tail of signed ciphertext that the DataChannel must reject.
{
  assert.equal(ucrVideoTransportMayEncode(0), true);
  assert.equal(ucrVideoTransportMayEncode(1024), true, "probe noise is not a backlog");
  assert.equal(ucrVideoTransportMayEncode(64 * 1024), false, "64 KiB at the 400 kbit/s fallback is 1.3 s");
  assert.equal(ucrVideoTransportMayEncode(128 * 1024 - 1), false);
  assert.equal(ucrVideoTransportMayEncode(128 * 1024), false);
  assert.equal(ucrVideoTransportMayEncode(1_048_577), false);
  assert.equal(ucrVideoTransportMayEncode(Number.POSITIVE_INFINITY), false);
  assert.equal(ucrVideoTransportMayEncode(Number.NaN), false);
  assert.equal(ucrVideoTransportMayEncode(-1), false);
  assert.equal(ucrVideoMeasuredBuffer(Number.POSITIVE_INFINITY), null);
  assert.equal(ucrVideoMeasuredBuffer(Number.NaN), null);
  assert.equal(ucrVideoMeasuredBuffer(-1), null);
  assert.equal(ucrVideoMeasuredBuffer(0), 0);
  assert.equal(ucrVideoMeasuredBuffer(4096), 4096);
}

// The real capture cadence must be preserved at each adaptive encode target.
// Integer microsecond timestamps must not turn 24 fps into 15 or 12 into 10.
{
  const pacedFrames = (targetFps: number, integerStepUs?: number): number => {
    let nextDueUs = Number.NEGATIVE_INFINITY;
    let published = 0;
    for (let i = 0; i < 300; i++) {
      const timestamp = integerStepUs === undefined ? Math.round(i * 1_000_000 / 30) : i * integerStepUs;
      const frame = ucrAdvanceVideoPacing(timestamp,
        nextDueUs, targetFps);
      if (frame.publish) {
        published++;
        nextDueUs = frame.nextDueUs;
      }
    }
    return published;
  };
  assert.equal(pacedFrames(30), 300, "uncongested camera must retain 30 fps");
  assert.equal(pacedFrames(30, 33_333), 300,
    "integer-truncated 30 fps capture timestamps must not drop every 12th frame");
  assert.equal(pacedFrames(24, 33_333), 240);
  assert.equal(pacedFrames(12, 33_333), 120);
  assert.equal(pacedFrames(24), 240, "stage-2 encoder must actually publish 24 fps");
  assert.equal(pacedFrames(12), 120, "low camera layer must actually publish 12 fps");
  const afterGap = ucrAdvanceVideoPacing(20_000_000, 1_000_000 / 24, 24);
  assert.equal(afterGap.publish, true);
  assert.equal(afterGap.nextDueUs, 20_000_000 + 1_000_000 / 24,
    "large capture gap must not trigger a burst of catch-up encodes");
  assert.throws(() => ucrAdvanceVideoPacing(Number.NaN, 0, 24), /invalid video pacing/);
}

// Real microphone PCM is not guaranteed to match the configured Opus profile.
// Exercise endpoint-only conversion without requiring browser permissions.
{
  const original = globalThis.AudioData;
  const created: Array<Record<string, unknown>> = [];
  class FakeAudioData {
    sampleRate: number; numberOfChannels: number; numberOfFrames: number; timestamp: number;
    planes: Float32Array[];
    constructor(config: {sampleRate: number; numberOfChannels: number;
      numberOfFrames: number; timestamp: number; data: Float32Array}) {
      this.sampleRate=config.sampleRate;this.numberOfChannels=config.numberOfChannels;
      this.numberOfFrames=config.numberOfFrames;this.timestamp=config.timestamp;
      this.planes=[config.data];
      created.push(config);
    }
    copyTo(dest: Float32Array,{planeIndex}: {planeIndex: number}) {
      dest.set(this.planes[planeIndex]);
    }
    close() {}
  }
  try {
    Object.assign(globalThis,{AudioData:FakeAudioData});
    const stereo=Object.create(FakeAudioData.prototype) as FakeAudioData;
    stereo.sampleRate=44100;stereo.numberOfChannels=2;stereo.numberOfFrames=441;
    stereo.timestamp=1234;
    stereo.planes=[new Float32Array(441).fill(.5),new Float32Array(441).fill(-.25)];
    const output=ucrNormalizeOpusAudio(stereo as unknown as AudioData);
    assert.equal(output.sampleRate,48000);
    assert.equal(output.numberOfChannels,1);
    assert.equal(output.numberOfFrames,480);
    assert.equal(output.timestamp,1234);
    assert.ok(Math.abs((created[0].data as Float32Array)[0]-.125)<.0001);
    assert.equal(ucrNormalizeOpusAudio(output),output);
  } finally {
    if(original===undefined) Reflect.deleteProperty(globalThis,"AudioData");
    else Object.assign(globalThis,{AudioData:original});
  }
}

// Real first/repeat-login orchestration over externally authenticated canonical
// Device/Trust and endpoint-owned key vault; never create a second key owner.
const testDeviceKeyPair = generateKeyPairSync("ed25519");
const keyBytes = new Uint8Array(testDeviceKeyPair.publicKey.export({format:"der", type:"spki"}).subarray(-32));
if (!globalThis.crypto) Object.defineProperty(globalThis, "crypto", {value: webcrypto});
const signDeviceChallenge = async (binding: unknown, challenge: Uint8Array) => {
  assert.deepEqual(Object.keys(binding as object).sort(),
    ["deviceId", "namespaceId", "tenantId"],
    "permanent Device signer vault must never receive transient Call/Session/participant IDs");
  return new Uint8Array(sign(null, challenge, testDeviceKeyPair.privateKey));
};
const deviceBinding = {tenantId: "tenant", namespaceId: null, deviceId: "device",
  participantId: "user", callId: "call", sessionId: "session"};
let enrolled = false, revoked = false, localSigner: {keyId: string; publicKey: Uint8Array} | null = null;
let enrollRequests = 0, stagedKeys = 0;
const prepareDevice = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: enrolled, deviceRevoked: revoked,
    activeKey: enrolled ? {keyId: "key-1", publicKey: keyBytes} : null};},
  async approveNewDevice(_binding, signer) {
    assert.equal(signer.keyId, "key-1");
    enrollRequests++; enrolled = true;
  },
}, {
  signChallenge: signDeviceChallenge,
  async load() {return localSigner;},
  async stageNew(scope) {
    assert.deepEqual(Object.keys(scope).sort(), ["deviceId", "namespaceId", "tenantId"]);
    stagedKeys++; localSigner = {keyId: "key-1", publicKey: keyBytes};
    return localSigner;},
});
await prepareDevice(deviceBinding);
assert.equal(enrollRequests, 1);
assert.equal(stagedKeys, 1);
await prepareDevice(deviceBinding);
await prepareDevice({...deviceBinding, callId: "another-call", sessionId: "another-session"});
assert.equal(enrollRequests, 1, "subsequent login must restore same trusted signer");
assert.equal(stagedKeys, 1, "no new key when canonical Device is already trusted");
localSigner = {keyId: "key-1", publicKey: new Uint8Array(32).fill(4)};
await assert.rejects(prepareDevice(deviceBinding), /local signer differs/);
assert.equal(enrollRequests, 1, "mismatched local signer must never re-register trust");
localSigner = {keyId: "key-1", publicKey: keyBytes};
revoked = true;
await assert.rejects(prepareDevice(deviceBinding), /Device revoked/);
revoked = false;
localSigner = null;
await assert.rejects(prepareDevice(deviceBinding), /local device signer is absent/);
assert.equal(enrollRequests, 1, "missing local signer requires explicit recovery");
// A compromised vault cannot swap the mutable trusted key while signing is awaited.
const foreignKey = generateKeyPairSync("ed25519");
const foreignPublic = new Uint8Array(foreignKey.publicKey.export({format:"der", type:"spki"}).subarray(-32));
const mutableTrusted = keyBytes.slice();
let tamperedLocal: {keyId: string; publicKey: Uint8Array} = {keyId: "tampered", publicKey: mutableTrusted};
const rejectKeySwap = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: true, deviceRevoked: false,
    activeKey: {keyId: "tampered", publicKey: mutableTrusted}};},
  async approveNewDevice() {throw new Error("unexpected approval");},
}, {
  async load() {return tamperedLocal;},
  async stageNew() {throw new Error("unexpected staging");},
  async signChallenge(_binding, challenge) {
    mutableTrusted.set(foreignPublic);
    return new Uint8Array(sign(null, challenge, foreignKey.privateKey));
  },
});
await assert.rejects(rejectKeySwap(deviceBinding), /private key does not match trusted signer/);
assert.equal(tamperedLocal.keyId, "tampered");

// The protected vault may sign successfully while the canonical owner revokes
// or rotates its key. A successful signature is NOT sufficient to join.
for (const changed of ["revoked", "rotated"] as const) {
  let inspections = 0, registrations = 0;
  const timeOfCheckAuthority = {
    async inspect() {
      inspections++;
      return inspections === 1
        ? {deviceActive: true, deviceRevoked: false,
           activeKey: {keyId: "key-1", publicKey: keyBytes.slice()}}
        : {deviceActive: changed !== "revoked", deviceRevoked: changed === "revoked",
           activeKey: changed === "rotated"
             ? {keyId: "foreign", publicKey: foreignPublic}
             : {keyId: "key-1", publicKey: keyBytes.slice()}};
    },
    async approveNewDevice() { registrations++; },
  };
  const guard = createUcrCanonicalDevicePreparation(timeOfCheckAuthority, {
    signChallenge: signDeviceChallenge,
    async load() { return {keyId: "key-1", publicKey: keyBytes.slice()}; },
    async stageNew() { throw new Error("unexpected stage"); },
  });
  await assert.rejects(guard(deviceBinding), /canonical Device trust changed during signing/);
  assert.equal(inspections, 2, "canonical trust must be re-read after signing");
  assert.equal(registrations, 0);
}

// The fresh Ed25519 challenge must bind the same Device and the specific
// participant/session without creating call-scoped private signing keys.
const possessionChallenges: Uint8Array[] = [];
const scopedPossession = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: true, deviceRevoked: false,
    activeKey: {keyId: "key-1", publicKey: keyBytes.slice()}};},
  async approveNewDevice() {throw new Error("unexpected registration");},
}, {
  async load() {return {keyId: "key-1", publicKey: keyBytes.slice()};},
  async stageNew() {throw new Error("unexpected key creation");},
  async signChallenge(vaultScope, challenge) {
    assert.deepEqual(Object.keys(vaultScope).sort(), ["deviceId", "namespaceId", "tenantId"]);
    possessionChallenges.push(challenge.slice());
    return new Uint8Array(sign(null, challenge, testDeviceKeyPair.privateKey));
  },
});
await scopedPossession(deviceBinding);
await scopedPossession({...deviceBinding, deviceId: "different-device"});
await scopedPossession({...deviceBinding, callId: "new-call", sessionId: "new-session"});
const decodedChallengeScope = (challenge: Uint8Array): Array<string | null> => {
  const bytes = challenge.subarray(0, challenge.length - 48);
  let offset = 0;
  const values: Array<string | null> = [];
  for (let i = 0; i < 8; i++) {
    assert.ok(offset + 2 <= bytes.length, "missing challenge field length");
    const length = bytes[offset++] * 256 + bytes[offset++];
    if (length === 0xffff) {values.push(null); continue;}
    assert.ok(offset + length <= bytes.length, "truncated challenge scope");
    values.push(new TextDecoder().decode(bytes.subarray(offset, offset + length)));
    offset += length;
  }
  assert.equal(offset, bytes.length, "no extra unsigned scope metadata");
  return values;
};
assert.deepEqual(decodedChallengeScope(possessionChallenges[0]), [
  "ucr.device-signer-possession.v1", "tenant", null, "device", "user",
  "call", "session", "key-1",
]);
assert.equal(decodedChallengeScope(possessionChallenges[1])[3], "different-device");
assert.equal(decodedChallengeScope(possessionChallenges[2])[5], "new-call");
assert.notDeepEqual(possessionChallenges[0], possessionChallenges[1]);
await scopedPossession({tenantId: "tenant", namespaceId: null,
  deviceId: "device", participantId: "user"});
assert.deepEqual(decodedChallengeScope(possessionChallenges[3]).slice(5, 7), [null, null],
  "first-entry device registration must be possible before Call/Session exist");
// Valid 128-byte opaque identifiers, including escaped JSON/control characters,
// must remain encodable without a spurious sixfold JSON expansion.
const controlId = String.fromCharCode(0).repeat(128);
await scopedPossession({
  tenantId: controlId, namespaceId: controlId,
  deviceId: controlId, participantId: controlId,
  callId: controlId, sessionId: controlId,
});
assert.equal(decodedChallengeScope(possessionChallenges[4])[3], controlId);
await assert.rejects(scopedPossession({...deviceBinding, callId: "A".repeat(1500)}),
  /challenge scope exceeds bounds/);
// The caller must not switch a Device or Call while a previous possession
// check is queued (or during the asynchronous signer operation).
const mutableQueuedBinding = {...deviceBinding};
const queuedPossession = scopedPossession(mutableQueuedBinding);
mutableQueuedBinding.deviceId = "attacker-device";
mutableQueuedBinding.callId = "attacker-call";
mutableQueuedBinding.sessionId = "attacker-session";
await queuedPossession;
assert.equal(decodedChallengeScope(possessionChallenges[5])[3], "device");
assert.equal(decodedChallengeScope(possessionChallenges[5])[5], "call");
await assert.rejects(scopedPossession({...deviceBinding, deviceId: 42} as any),
  /independently authenticated canonical Device identity/);

// A hostile vault receives only a COPY. Mutating it and signing that new value
// must not satisfy the original canonical Device-bound verifier challenge.
const rejectChallengeMutation = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: true, deviceRevoked: false,
    activeKey: {keyId: "key-1", publicKey: keyBytes.slice()}};},
  async approveNewDevice() {throw new Error("unexpected approval");},
}, {
  async load() {return {keyId: "key-1", publicKey: keyBytes.slice()};},
  async stageNew() {throw new Error("unexpected key creation");},
  async signChallenge(_scope, challenge) {
    challenge.fill(0);
    return new Uint8Array(sign(null, challenge, testDeviceKeyPair.privateKey));
  },
});
await assert.rejects(rejectChallengeMutation(deviceBinding),
  /private key does not match trusted signer/);

// Interrupted enrollment must reuse the staged signer, never silently create
// a new key after the server response is lost.
let stagedRetryCount = 0, approvalAttempt = 0, retryConfirmed = false;
let stagedRetrySigner: {keyId: string; publicKey: Uint8Array} | null = null;
const retryDevice = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: retryConfirmed, deviceRevoked: false,
    activeKey: retryConfirmed ? {keyId: "retry-key", publicKey: keyBytes} : null};},
  async approveNewDevice(_binding, signer) {
    assert.equal(signer.keyId, "retry-key");
    if (++approvalAttempt === 1) throw new Error("registration response lost");
    retryConfirmed = true;
  },
}, {
  signChallenge: signDeviceChallenge,
  async load() {return stagedRetrySigner;},
  async stageNew() {
    stagedRetryCount++;
    stagedRetrySigner = {keyId: "retry-key", publicKey: keyBytes};
    return stagedRetrySigner;
  },
});
await assert.rejects(retryDevice(deviceBinding), /registration response lost/);
await retryDevice(deviceBinding);
assert.equal(stagedRetryCount, 1, "transport retry must not create a second Device signing identity");
assert.equal(approvalAttempt, 2);

// A real first registration precedes issuance of any Call/Session join grant.
// Canonical Device identity is stable and independent of that future grant.
const identityOnly = {tenantId: "tenant", namespaceId: null, deviceId: "new-device", participantId: "user"};
let firstEntryConfirmed = false, issuedGrants = 0;
const prepareFirstEntry = createUcrCanonicalDevicePreparation({
  async inspect() {return {deviceActive: firstEntryConfirmed, deviceRevoked: false,
    activeKey: firstEntryConfirmed ? {keyId: "key-1", publicKey: keyBytes.slice()} : null};},
  async approveNewDevice(binding, signer) {
    assert.equal(binding.deviceId, "new-device");
    assert.equal(binding.callId, undefined);
    assert.equal(binding.sessionId, undefined);
    assert.equal(signer.keyId, "key-1");
    firstEntryConfirmed = true;
  },
}, {
  signChallenge: signDeviceChallenge,
  async load() {return null;},
  async stageNew() {return {keyId: "key-1", publicKey: keyBytes.slice()};},
});
await prepareFirstEntry(identityOnly);
assert.equal(firstEntryConfirmed, true);
if (firstEntryConfirmed) issuedGrants++;
assert.equal(issuedGrants, 1, "only independently prepared Device can request a canonical grant");
await assert.rejects(prepareFirstEntry({...identityOnly, callId: "call"}),
  /Call and Session must both be supplied or both omitted/);

const v1 = {
  contractVersion: UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
  start() {},
  onEnvelope() {},
  stop() {},
  persistence: {
    restoreSealedState() {
      return true;
    },
    sealState() {
      return new Uint8Array([1, 2, 3]);
    },
  },
} satisfies UcrEndpointE2eeAdapterV1;

const resolved = resolveUcrEndpointE2eeAdapter(v1, { allowLegacy: false });
assert.equal(resolved.adapter, v1);
assert.equal(resolved.legacy, false);

const legacy = {
  start() {},
  onEnvelope() {},
};
assert.equal(resolveUcrEndpointE2eeAdapter(legacy).legacy, true);
assert.throws(
  () => resolveUcrEndpointE2eeAdapter(legacy, { allowLegacy: false }),
  /legacy UCR endpoint E2EE adapter is not allowed/,
);

assert.throws(
  () =>
    resolveUcrEndpointE2eeAdapter({
      contractVersion: "ucr.endpoint-e2ee.v2",
      start() {},
      onEnvelope() {},
      stop() {},
    }),
  /unsupported UCR endpoint E2EE adapter contract version/,
);

assert.throws(
  () =>
    resolveUcrEndpointE2eeAdapter({
      contractVersion: UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
      start() {},
      onEnvelope() {},
    }),
  /requires a stop hook/,
);

assert.throws(
  () =>
    resolveUcrEndpointE2eeAdapter({
      contractVersion: UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
      start() {},
      onEnvelope() {},
      stop() {},
      persistence: {
        sealState() {
          return new Uint8Array([1]);
        },
      },
    }),
  /persistence requires restoreSealedState and sealState hooks/,
);

// Chameleon is an optional codec control, not a replacement for endpoint E2EE.
// Subscriber quality decisions are independent of the publisher encoder.
const qualityTargets: unknown[] = [];
const withQuality = {
  ...v1,
  getReceiveMediaTelemetry() {
    return { estimated_bandwidth_bps: 8_000_000 };
  },
  applyReceiveMediaDecision(target: unknown) { qualityTargets.push(target); },
} satisfies UcrEndpointE2eeAdapterV1;
assert.equal(resolveUcrEndpointE2eeAdapter(withQuality, { allowLegacy: false }).adapter, withQuality);
await withQuality.applyReceiveMediaDecision({
  stage: "video_1080p",
  video: { codec_capability_id: "ucr.video.h264", width: 1920, height: 1080,
    frame_rate: 30, target_bitrate_bps: 4_000_000 },
  opus_target_bitrate_bps: null,
});
assert.equal(qualityTargets.length, 1);
assert.throws(() => resolveUcrEndpointE2eeAdapter({
  ...v1, applyReceiveMediaDecision: "fullscreen",
}), /receive quality control must be a function/);
assert.throws(() => resolveUcrEndpointE2eeAdapter({
  ...v1, getReceiveMediaTelemetry: 123,
}), /receive telemetry must be a function/);

const target: Record<string, unknown> = {};
installUcrEndpointE2eeAdapter(target, v1);
assert.equal(target.ucrE2eeEndpoint, v1);
installUcrEndpointE2eeAdapter(target, v1);

assert.throws(
  () =>
    installUcrEndpointE2eeAdapter(target, {
      contractVersion: UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
      start() {},
      onEnvelope() {},
      stop() {},
    }),
  /already installed/,
);

class FakeMlsState {
  readonly sealed = new Uint8Array([4, 5, 6]);

  seal_snapshot(key: Uint8Array): Uint8Array {
    assert.equal(key.length, 32);
    assert.equal(key[0], 7);
    return this.sealed.slice();
  }
}

const restoredState = new FakeMlsState();
let restoreArgs: unknown[] | null = null;
const fakeStatic = {
  restore(...args: unknown[]) {
    restoreArgs = args;
    return restoredState;
  },
};
const holder = { current: new FakeMlsState() };
let issuedKey: Uint8Array | null = null;
const keyProvider = {
  getWrappingKey() {
    issuedKey = new Uint8Array(32);
    issuedKey.fill(7);
    return issuedKey;
  },
};
const persistence = createUcrEndpointWasmPersistence(
  holder,
  fakeStatic,
  {
    tenantId: "tenant-1",
    namespaceId: "namespace-1",
    groupId: "group-1",
    deviceId: "device-1",
  },
  () => ({ cryptoEpoch: 12n, cryptoStateRef: "state-12" }),
  keyProvider,
);

const sealed = await persistence.sealState();
assert.deepEqual([...sealed], [4, 5, 6]);
assert.ok(issuedKey);
assert.ok(issuedKey.every((value) => value === 0));

const restored = await persistence.restoreSealedState(new Uint8Array([8, 9, 10]));
assert.equal(restored, true);
assert.equal(holder.current, restoredState);
assert.ok(restoreArgs);
assert.equal(restoreArgs[0], "tenant-1");
assert.equal(restoreArgs[1], "namespace-1");
assert.equal(restoreArgs[2], "group-1");
assert.equal(restoreArgs[3], "device-1");
assert.deepEqual([...restoreArgs[5] as Uint8Array], [8, 9, 10]);
assert.equal(restoreArgs[6], 12n);
assert.equal(restoreArgs[7], "state-12");
assert.ok(issuedKey);
assert.ok(issuedKey.every((value) => value === 0));

const rejecting = createUcrEndpointWasmPersistence(
  holder,
  { restore() { throw new Error("invalid snapshot"); } },
  { tenantId: "tenant-1", groupId: "group-1", deviceId: "device-1" },
  () => ({ cryptoEpoch: 13, cryptoStateRef: "state-13" }),
  keyProvider,
);
assert.equal(
  await rejecting.restoreSealedState(new Uint8Array([1])),
  false,
);
assert.ok(issuedKey);
assert.ok(issuedKey.every((value) => value === 0));

const zeroKeyPersistence = createUcrEndpointWasmPersistence(
  holder,
  fakeStatic,
  { tenantId: "tenant-1", groupId: "group-1", deviceId: "device-1" },
  () => ({ cryptoEpoch: 1, cryptoStateRef: "state-1" }),
  { getWrappingKey: () => new Uint8Array(32) },
);
await assert.rejects(() => zeroKeyPersistence.sealState(), /must not be all-zero/);

// Chameleon: no sender/encoder mutation; transport changes are subscriber-only and
// the old ciphertext path stays live until the new authenticated keyframe is decodable.
const handoverEvents: string[] = [];
const binding = {callId: "call1", sessionId: "session1", cryptoEpoch: 4n};
function receivePath(
  id: string,
  readiness: {authenticatedKeyframe: boolean; decoderReady: boolean;
    pathId?: string; cryptoEpoch?: bigint} =
    {authenticatedKeyframe: true, decoderReady: true},
  wait?: Promise<void>,
): UcrEncryptedReceivePath {
  return {
    pathId: id,
    binding,
    async prepare() {
      handoverEvents.push("prepare:" + id);
      if (wait) await wait;
      return {pathId: id, cryptoEpoch: binding.cryptoEpoch, ...readiness};
    },
    async activate(guard) {
      guard();
      handoverEvents.push("activate:" + id);
    },
    async retire() { handoverEvents.push("retire:" + id); },
  };
}
let receiveAllowed = true;
const pathA = receivePath("A");
const chameleon = new UcrChameleonReceiveHandover(
  pathA, (candidate) => receiveAllowed && candidate.pathId !== "unauthorized",
);
assert.equal(chameleon.activePathId, "A");
assert.equal(await chameleon.handover(receivePath("B")), true);
assert.equal(chameleon.activePathId, "B");
assert.deepEqual(handoverEvents, ["prepare:B", "activate:B", "retire:A"]);
await assert.rejects(chameleon.handover(receivePath("bad", {
  authenticatedKeyframe: false, decoderReady: true,
})), /cannot decode an authenticated keyframe/);
assert.equal(chameleon.activePathId, "B");
assert.ok(handoverEvents.includes("retire:bad"));
receiveAllowed = false;
await assert.rejects(chameleon.handover(receivePath("revoked")), /authorization revoked/);
assert.equal(chameleon.activePathId, "B");
assert.ok(!handoverEvents.includes("activate:revoked"));
assert.ok(handoverEvents.includes("retire:revoked"));
receiveAllowed = true;
await assert.rejects(chameleon.handover(receivePath("unauthorized")), /authorization revoked/);
assert.ok(!handoverEvents.includes("activate:unauthorized"));
await assert.rejects(chameleon.handover(receivePath("spoof", {
  pathId: "other-route", authenticatedKeyframe: true, decoderReady: true,
})), /cannot decode an authenticated keyframe/);
assert.ok(!handoverEvents.includes("activate:spoof"));
receiveAllowed = true;
await assert.rejects(chameleon.handover({
  ...receivePath("wrong-epoch"), binding: {...binding, cryptoEpoch: 5n},
}), /retain canonical session and crypto epoch/);
assert.equal(chameleon.activePathId, "B");
let releasePrepare: () => void = () => {};
const delayedPrepare = new Promise<void>((resolve) => { releasePrepare = resolve; });
const pending = chameleon.handover(receivePath("late", undefined, delayedPrepare));
await Promise.resolve();
await chameleon.stop();
releasePrepare();
await assert.rejects(pending, /cancelled or authorization revoked/);
assert.ok(!handoverEvents.includes("activate:late"));
assert.ok(handoverEvents.includes("retire:B"));
assert.ok(handoverEvents.includes("retire:late"));
await assert.rejects(chameleon.handover(receivePath("after-close")), /receive session retired/);

// A simultaneous stop must retire a candidate while activate() is still
// awaiting host work. Merely invalidating its generation leaves ciphertext
// reception alive until that host promise completes (or forever if it stalls).
const receiveRaceEvents: string[] = [];
let activateEntered: () => void = () => {};
const activationEntered = new Promise<void>((resolve) => { activateEntered = resolve; });
let releaseActivation: () => void = () => {};
const activationStalled = new Promise<void>((resolve) => { releaseActivation = resolve; });
const receiveRace = new UcrChameleonReceiveHandover({
  ...receivePath("race-old"),
  async retire() { receiveRaceEvents.push("old-retired"); },
}, () => true);
const racingHandover = receiveRace.handover({
  ...receivePath("race-candidate"),
  async activate(guard) {
    guard();
    activateEntered();
    await activationStalled;
  },
  async retire() { receiveRaceEvents.push("candidate-retired"); },
});
await activationEntered;
await receiveRace.stop();
assert.ok(receiveRaceEvents.includes("old-retired"));
assert.ok(receiveRaceEvents.includes("candidate-retired"),
  "stop must retire the uncommitted in-flight encrypted receiver immediately");
releaseActivation();
await assert.rejects(racingHandover, /cancelled or authorization revoked/);
await assert.rejects(receiveRace.handover(receivePath("after-race")), /receive session retired/);

// Every caller must wait for the same actual cleanup, not an immediate return
// when a first stop has set the closed flag but is still awaiting retire().
let releaseRetire: () => void = () => {};
const retireStalled = new Promise<void>((resolve) => { releaseRetire = resolve; });
let retireCalls = 0;
const delayedStop = new UcrChameleonReceiveHandover({
  ...receivePath("delayed-stop"),
  async retire() { ++retireCalls; await retireStalled; },
}, () => true);
const firstStop = delayedStop.stop();
const secondStop = delayedStop.stop();
let secondStopFinished = false;
void secondStop.then(() => { secondStopFinished = true; });
await Promise.resolve();
await Promise.resolve();
assert.equal(secondStopFinished, false, "concurrent stop cannot report finished early");
releaseRetire();
await Promise.all([firstStop, secondStop]);
assert.equal(retireCalls, 1);
await delayedStop.stop();

const browser = browserClientSource();
// The first successful E2EE activation permanently settles its startup timer.
// A later MLS refresh can temporarily reset readiness without reviving it.
const startupGuardSnippet = browser.slice(
  browser.indexOf("let pendingMediaStartupWatchdog=null;"),
  browser.indexOf("// This signed session grant is retired"),
);
assert.ok(startupGuardSnippet.startsWith("let pendingMediaStartupWatchdog=null;"));
let startupTimerSequence=0,startupRevocations=0;
const startupCallbacks = new Map<number, () => void>();
const startupCtx: Record<string, any> = {
  sessionActive:true,sessionLifecycleGeneration:7,token:"renewed",
  e2eeAdapterReady:false,
  setTimeout(callback: () => void) {
    const id=++startupTimerSequence;
    startupCallbacks.set(id,callback);
    return id;
  },
  clearTimeout(id: number) {startupCallbacks.delete(id);},
  endUnverifiedMedia() {startupRevocations++;},
};
runInNewContext(startupGuardSnippet +
  "\nthis.arm = armMediaStartupWatchdog; this.cancel = cancelMediaStartupWatchdog;",
  startupCtx);
startupCtx.arm(7,"renewed",12000);
const staleStartupCallback=startupCallbacks.get(1);
assert.ok(staleStartupCallback);
startupCtx.e2eeAdapterReady=true;
startupCtx.cancel(7,"renewed");
startupCtx.e2eeAdapterReady=false; // MLS epoch refresh
staleStartupCallback();
assert.equal(startupRevocations,0,
  "settled startup watchdog must not revoke a refreshed encrypted call");
assert.equal(startupCallbacks.size,0);
startupCtx.arm(8,"next",12000);
const pendingStartupCallback=startupCallbacks.get(2);
assert.ok(pendingStartupCallback);
startupCtx.cancel(7,"renewed");
assert.equal(startupCallbacks.size,1,
  "old Join cleanup must not cancel the new signed grant's deadline");
startupCtx.sessionLifecycleGeneration=8;startupCtx.token="next";
startupCallbacks.delete(2); // the fake timer has fired
pendingStartupCallback();
assert.equal(startupRevocations,1,
  "a genuinely stalled encrypted startup must still fail closed");
startupCtx.arm(9,"later",12000);
startupCtx.cancel(); // Leave
assert.equal(startupCallbacks.size,0,"Leave must disarm its startup watchdog");
const activationSnippet=browser.slice(
  browser.indexOf("async function activateE2eeAdapter(){"),
  browser.indexOf("function attachE2eeDataChannel("),
);
assert.match(activationSnippet,
  /e2eeAdapterReady=true;\s*cancelMediaStartupWatchdog\(sessionGeneration,sessionToken\)/);
const leaveSnippet=browser.slice(
  browser.indexOf("async function leave(){"),
  browser.indexOf("function scheduleWaitingRoom(){"),
);
assert.ok(leaveSnippet.includes("cancelMediaStartupWatchdog();"));
console.log("UCR_E2EE_STARTUP_WATCHDOG_SETTLEMENT_OK");

// Run the browser's *actual* MLS bootstrap and retirement against delayed
// canonical network responses. A late Welcome or registration reply after
// leaving the call must not publish a signer or leak an endpoint WASM state.
const mlsSnippet = browser.slice(
  browser.indexOf("function retireEndpointMlsState(){"),
  browser.indexOf("function endpointPersistence(adapter){"),
);
assert.ok(mlsSnippet.startsWith("function retireEndpointMlsState(){"));
let releaseMlsContext: ((value: any) => void) | undefined;
const mlsContextGate = new Promise<any>(resolve => {releaseMlsContext = resolve;});
let releaseMlsRegistration: (() => void) | undefined;
const mlsRegistrationGate = new Promise<void>(resolve => {releaseMlsRegistration = resolve;});
let registeredPackages = 0, freedMlsStates = 0, publishedSnapshots = 0;
let capturedMlsSignal: AbortSignal | undefined;
const mlsClaims = {tenant_id: "tenant", namespace_id: null,
  call_id: "call", device_id: "device"};
const mlsFixture = {
  group_id: "group", endpoint_state_mode: "register",
};
const mlsBootstrap = {
  group_id: "group",
  welcome_base64: "welcome",
  welcome_crypto_state: {crypto_epoch: 1, crypto_state_ref: "state"},
  current_crypto_state: {crypto_epoch: 1, crypto_state_ref: "state"},
  subsequent_commits: [],
};
const mlsContext: Record<string, any> = {
  claims: mlsClaims, sessionActive: true, sessionLifecycleGeneration: 1,
  endpointMlsState: null, endpointMlsGroupId: null,
  endpointMlsInvalidationGeneration: 0, endpointMlsBootstrapPromise: null,
  endpointMlsBootstrapAbort: null, AbortController, window: {},
  fetchEndpointMlsContext: async (signal: AbortSignal) => {
    capturedMlsSignal=signal;return mlsContextGate;
  },
  loadEndpointWasmModule: async () => ({
    EndpointMlsState: class {
      key_package() {return Uint8Array.of(1);}
      join_from_welcome() {}
      crypto_epoch() {return 1n;}
      free() {freedMlsStates++;}
    },
  }),
  endpointPersistenceStorageKey: () => "sealed-device",
  loadEndpointState: async () => null,
  fetchEndpointMlsBootstrap: async () => mlsBootstrap,
  endpointBytesToBase64: () => "package",
  endpointBase64ToBytes: () => Uint8Array.of(1),
  endpointApplyBootstrapCommits() {},
  sealEndpointMlsSnapshot: async () => {publishedSnapshots++;},
  body: () => ({}),
  api: async (_path: string, _body: object, signal: AbortSignal) => {
    capturedMlsSignal=signal;
    registeredPackages++;
    await mlsRegistrationGate;
  },
  ENDPOINT_WASM_CONTRACT_VERSION: "ucr.endpoint-wasm.v1",
};
runInNewContext(mlsSnippet +
  "\nthis.ensureMls = ensureEndpointMlsReady; this.retireMls = retireEndpointMlsState;",
  mlsContext);
const waitingForContext = mlsContext.ensureMls();
mlsContext.retireMls();
assert.equal(capturedMlsSignal?.aborted, true,
  "retirement must abort an in-flight canonical MLS context request");
mlsContext.sessionActive = false;
releaseMlsContext?.(mlsFixture);
await assert.rejects(waitingForContext, /cancelled by admission withdrawal/);
assert.equal(registeredPackages, 0,
  "revoked Welcome must not start a Device key-package registration");
assert.equal(mlsContext.window.ucrEndpointMlsSession, undefined);

mlsContext.sessionActive = true;
mlsContext.sessionLifecycleGeneration++;
mlsContext.fetchEndpointMlsContext = async () => mlsFixture;
const waitingForRegistration = mlsContext.ensureMls();
for(let i=0;i<16&&registeredPackages===0;i++)await Promise.resolve();
assert.equal(registeredPackages, 1, "one canonical Device registration required");
const sameRegistration = mlsContext.ensureMls();
mlsContext.retireMls();
assert.equal(capturedMlsSignal?.aborted, true,
  "retirement must abort pending canonical Device registration");
mlsContext.sessionActive = false;
releaseMlsRegistration?.();
await assert.rejects(waitingForRegistration, /cancelled by admission withdrawal/);
await assert.rejects(sameRegistration, /cancelled by admission withdrawal/);
assert.equal(registeredPackages, 1, "concurrent MLS activation cannot duplicate registration");
assert.equal(freedMlsStates, 1, "revoked bootstrap must free endpoint WASM state");
assert.equal(publishedSnapshots, 0, "revoked bootstrap must not publish MLS snapshots");
assert.equal(mlsContext.endpointMlsState, null);
assert.equal(mlsContext.window.ucrEndpointMlsSession, undefined);

// A fresh accepted session must still be able to initialize normally.
mlsContext.sessionActive = true;
mlsContext.sessionLifecycleGeneration++;
const freshMls = await mlsContext.ensureMls();
assert.ok(freshMls, "new admission must establish a live endpoint MLS state");
assert.equal(registeredPackages, 2);
assert.equal(publishedSnapshots, 1);
assert.equal(mlsContext.endpointMlsState, freshMls);
mlsContext.retireMls();
assert.equal(freedMlsStates, 2, "retirement frees the current local state synchronously");

// The reference WebRTC browser must not report a protected connection when
// a legacy/non-revocable host object is injected instead of the canonical v1
// media bridge. The separate SDK may parse legacy contracts, not this path.
const strictAdapterSnippet = browser.slice(
  browser.indexOf("function requireCompatibleE2eeAdapter(adapter){"),
  browser.indexOf("function closeE2eeTransport(){"),
);
assert.ok(strictAdapterSnippet.startsWith("function requireCompatibleE2eeAdapter(adapter){"));
const strictAdapterCtx: Record<string, any> = {
  E2EE_ENDPOINT_CONTRACT_VERSION: "ucr.endpoint-e2ee.v1",
  endpointPersistence() {},
};
runInNewContext(strictAdapterSnippet +
  "\nthis.verifyAdapter = requireCompatibleE2eeAdapter;", strictAdapterCtx);
assert.equal(strictAdapterCtx.verifyAdapter(null), null);
for(const candidate of [
  {start() {}, onEnvelope() {}, stop() {}},
  {contractVersion: "ucr.endpoint-e2ee.v1", start() {}, onEnvelope() {}},
  {contractVersion: "ucr.endpoint-e2ee.v2", start() {}, onEnvelope() {}, stop() {}},
]){
  assert.throws(() => strictAdapterCtx.verifyAdapter(candidate), /E2EE adapter v1/,
    "unversioned, non-revocable or unknown E2EE contracts must be rejected");
}
assert.doesNotThrow(() => strictAdapterCtx.verifyAdapter({
  contractVersion: "ucr.endpoint-e2ee.v1",
  start() {}, onEnvelope() {}, stop() {},
}));

// Production device preflight: never trigger a camera prompt, signaling, or
// MLS registration when the canonical trusted Device media host is absent.
// Enrollment/recovery is independently host-authorized BEFORE using a join
// URL, and re-validated after joining. The URL itself approves no Device.
const devicePrepareCode = browser.slice(
  browser.indexOf("async function prepareCanonicalDeviceAfterJoin("),
  browser.indexOf("async function join(){"),
);
assert.ok(devicePrepareCode.startsWith("async function prepareCanonicalDeviceAfterJoin("));
assert.match(devicePrepareCode, /ucrCanonicalDeviceAuthority/);
assert.match(devicePrepareCode, /ucrProtectedDeviceKeyVault/);
assert.match(devicePrepareCode, /createUcrCanonicalDevicePreparation/);
let canonicalDevicePreparations = 0;
// Deliberately use the legacy ONE-argument enrollment override. It ignores
// a second requireExistingTrust argument and must NEVER run after Join.
const devicePrepareCtx: Record<string, any> = {
  claims: {tenant_id: "tenant", namespace_id: null, device_id: "device",
    participant_id: "member", call_id: "call", session_id: "session"},
  sessionLifecycleGeneration: 4, sessionActive: true,
  window: {ucrPrepareCanonicalDevice: async (binding: any) => {
    assert.equal(binding.deviceId, "device");
    canonicalDevicePreparations++;
  }},
  requireCanonicalMediaHostReady() {},
};
runInNewContext(devicePrepareCode + "\nthis.prepare = prepareCanonicalDeviceAfterJoin;", devicePrepareCtx);
devicePrepareCtx.sessionActive = false;
await devicePrepareCtx.prepare(4, true);
assert.equal(canonicalDevicePreparations, 1,
  "legacy enrollment override is allowed before signed Join");
devicePrepareCtx.sessionActive = true;
await assert.rejects(devicePrepareCtx.prepare(4), /authenticated canonical Device.Trust authority required after Join/i);
assert.equal(canonicalDevicePreparations, 1,
  "a legacy one-argument enrollment hook cannot be called after Join");
assert.ok(devicePrepareCode.includes('if(authority&&(!beforeJoin||typeof prepare!=="function"))'),
  "the canonical post-Join path must not select a mutable enrollment override");
const joinScript = browser.slice(browser.indexOf("async function join(){"),
  browser.indexOf("function scheduleEntryRetry(){"));
const preJoinIndex = joinScript.indexOf("await prepareCanonicalDeviceAfterJoin(generation,true);");
// The Join request goes through its single bounded transient-retry owner.
const serverJoinIndex = joinScript.indexOf("await ucrJoinRealtime(generation)");
assert.ok(browser.includes('try{return await api("/v1/realtime/join",body());}'),
  "ucrJoinRealtime is the only Join sender");
const postJoinIndex = joinScript.indexOf("await prepareCanonicalDeviceAfterJoin(generation);");
assert.ok(preJoinIndex >= 0 && serverJoinIndex > preJoinIndex && postJoinIndex > serverJoinIndex,
  "canonical Device is prepared before redeeming the join grant and rechecked afterwards");
devicePrepareCtx.claims.device_id = null;
await assert.rejects(devicePrepareCtx.prepare(4), /Canonical Device identifier/);
assert.equal(canonicalDevicePreparations, 1, "unbound grant cannot register a Device");
devicePrepareCtx.claims.device_id = "device";
devicePrepareCtx.sessionLifecycleGeneration = 5;
await assert.rejects(devicePrepareCtx.prepare(4), /session retired/);
assert.equal(canonicalDevicePreparations, 1, "stale enrollment must not invoke host callbacks");

const preflightSnippet = browser.slice(
  browser.indexOf("function requireCanonicalMediaHostReady(){"),
  browser.indexOf("function closeE2eeTransport(){"),
);
assert.ok(preflightSnippet.startsWith("function requireCanonicalMediaHostReady(){"));
const preflightCtx: Record<string, any> = {
  window: {}, e2eeAdapter: () => null,
  requireCompatibleE2eeAdapter: (x: any) => x,
};
runInNewContext(preflightSnippet +
  "\nthis.preflight = requireCanonicalMediaHostReady;", preflightCtx);
assert.throws(() => preflightCtx.preflight(), /Canonical Device signing\/trust integration is unavailable/);
preflightCtx.window.ucrCanonicalAuthorizedMediaFactory = () => ({});
assert.doesNotThrow(() => preflightCtx.preflight(),
  "registered host authority allows capture to proceed to real E2EE validation");
delete preflightCtx.window.ucrCanonicalAuthorizedMediaFactory;
preflightCtx.window.ucrCanonicalMediaAdmissionResolver = async () => ({});
assert.doesNotThrow(() => preflightCtx.preflight(),
  "existing canonical host admission resolver is recognized without manual factory registration");
delete preflightCtx.window.ucrCanonicalMediaAdmissionResolver;
preflightCtx.window.ucrInstallAuthorizedMediaEndpoint = () => ({});
assert.doesNotThrow(() => preflightCtx.preflight(),
  "custom canonical host installer is permitted only under later strict E2EE checks");
delete preflightCtx.window.ucrInstallAuthorizedMediaEndpoint;
let unexpectedCapture = 0, unexpectedSignalling = 0, unexpectedGrantReads = 0;
const earlyBlockedCtx: Record<string, any> = {
  sessionActive: true, mediaActive: true, navigator: {onLine: true},
  claims: {expires: Date.now() + 5000},
  token: "untrusted-join-fragment",
  body: () => {unexpectedGrantReads++;throw new Error("grant inspected before canonical trust");},
  ui: {privacyMode: {value: "secure"}},
  mediaCaptureGeneration: 1,
  installFirstPartyDeviceAuthority: async () => {},
  requireCanonicalMediaHostReady: preflightCtx.preflight,
  ensureLocalMedia: async () => {unexpectedCapture++;},
  api: async () => {unexpectedSignalling++;},
};
const voiceSdpCode=readFileSync(new URL("../../crates/ucr-realtime-web/static/media_audio.js",import.meta.url),"utf8");
assert.ok(voiceSdpCode.includes("function ucrOpusProtection("));
assert.ok(voiceSdpCode.includes("function ucrVoicePtimeSdp("));
const routeOwnerSource=readFileSync(new URL("../../crates/ucr-realtime-web/static/transport_route.js",import.meta.url),"utf8");
const recoveryOwnerSource=readFileSync(new URL("../../crates/ucr-realtime-web/static/media_recovery.js",import.meta.url),"utf8");
const observationOwnerSource=readFileSync(new URL("../../crates/ucr-realtime-web/static/media_rtp_observation.js",import.meta.url),"utf8");
const visualOwnerSource=readFileSync(new URL("../../crates/ucr-realtime-web/static/media_visual.js",import.meta.url),"utf8");
const deviceOwnerState = browser.slice(browser.indexOf("const ucrDeviceSwitch="), browser.indexOf("function ucrLocalTrackFor("));
const preflightStartCode = browser.slice(
  browser.indexOf("async function startWebRtc("),
  browser.indexOf("// One controller per peer."),
);
assert.ok(preflightStartCode.startsWith("async function startWebRtc("));
runInNewContext(routeOwnerSource+recoveryOwnerSource+voiceSdpCode+visualOwnerSource+observationOwnerSource+deviceOwnerState + preflightStartCode + "\nthis.start = startWebRtc;", earlyBlockedCtx);
await assert.rejects(earlyBlockedCtx.start(),
  /Canonical Device signing\/trust integration is unavailable/);
assert.equal(unexpectedGrantReads, 0, "no grant inspection before canonical trust preflight");
assert.equal(unexpectedCapture, 0, "no microphone/camera prompt without trusted signer");
assert.equal(unexpectedSignalling, 0, "no network offer without trusted signer");

// Code prewarming must never mint trust, join sessions or touch camera/audio.
const warmSnippet = browser.slice(
  browser.indexOf("function prewarmAuthorizedMediaRuntime(){"),
  browser.indexOf("async function activateE2eeAdapter(){"),
);
assert.ok(warmSnippet.startsWith("function prewarmAuthorizedMediaRuntime(){"));
let warmWasm = 0, warmInstaller = 0;
const warmCtx: Record<string, any> = {
  window: {}, Promise, e2eeAdapter: () => null,
  requireCompatibleE2eeAdapter: (x: unknown) => x,
  loadEndpointWasmModule: async () => {warmWasm++;},
  requireAuthorizedMediaInstaller: async () => {warmInstaller++;},
};
runInNewContext(warmSnippet + "\nthis.warm = prewarmAuthorizedMediaRuntime;", warmCtx);
warmCtx.warm();
await Promise.resolve();
assert.equal(warmWasm, 0, "no preload without canonical trust integration");
assert.equal(warmInstaller, 0, "no installer without canonical host");
warmCtx.window.ucrCanonicalAuthorizedMediaFactory = () => ({});
warmCtx.warm();
await Promise.resolve();
assert.equal(warmWasm, 1, "public WASM can be loaded before Join");
assert.equal(warmInstaller, 1, "public endpoint code can be loaded before Join");
// A preinstalled, validated adapter needs no new installer, but MLS WASM
// should still be warm before admission.
warmCtx.window.ucrCanonicalAuthorizedMediaFactory = undefined;
warmCtx.e2eeAdapter = () => ({contractVersion: "ucr.endpoint-e2ee.v1"});
warmCtx.warm();
await Promise.resolve();
assert.equal(warmWasm, 2, "installed endpoint still prewarms WASM");
assert.equal(warmInstaller, 1, "installed endpoint skips installer preload");
// Invalid injected adapters fail at the actual Join gate, not during page load.
warmCtx.requireCompatibleE2eeAdapter = () => {throw new Error("incompatible adapter");};
assert.doesNotThrow(() => warmCtx.warm(), "optional warmup must not crash startup");
await Promise.resolve();
assert.equal(warmWasm, 2, "invalid adapter cannot trigger WASM preload");
assert.equal(warmInstaller, 1, "invalid adapter cannot trigger installer preload");

// The same preflight must happen even earlier: before a signed invite can
// create a realtime session or start a heartbeat in the first place.
// VM excerpts intentionally exclude the page's global diagnostics owner.
// Preserve its stage side-effect in isolated conformance fixtures only.
const activationStageFixture = "const e2eeV2LossCounters={pendingEvictions:0,keyframeEvictions:0,staleFragments:0,duplicateFragments:0,pendingPeak:0};\nfunction ucrSetMediaActivationStage(stage){globalThis.ucrMediaActivationStage=stage;}\n" +
  // Native RTP prototype (UCR_MEDIA_TRANSPORT=rtp) stays off: DataChannel fixtures.
  "var ucrNativeRtpMode=false;function ucrOfferUsesNativeRtp(){return false;}\n";
const preflightJoinSnippet = browser.slice(
  browser.indexOf("async function join(){"),
  browser.indexOf("function scheduleEntryRetry(){"),
);
assert.ok(preflightJoinSnippet.startsWith("async function join(){"));
let unauthorizedJoinRequests = 0;
const preflightJoinCtx: Record<string, any> = {
  claims: {not_before: 0}, token: "fixture-signed-join", sessionLifecycleGeneration: 0,
  signedGrantRetired: false,
  ui: {state: {textContent: ""}, status: {textContent: ""},
    join: {disabled: false}},
  requireCanonicalMediaHostReady: preflightCtx.preflight,
  api: async () => {unauthorizedJoinRequests++;throw new Error("unexpected join");},
  scheduleWaitingRoom() {},
};
runInNewContext(activationStageFixture + preflightJoinSnippet + "\nthis.joinCall = join;", preflightJoinCtx);
await preflightJoinCtx.joinCall();
assert.equal(unauthorizedJoinRequests, 0,
  "missing trusted media authority cannot create a realtime session");
assert.equal(preflightJoinCtx.sessionLifecycleGeneration, 0,
  "preflight rejection must not activate a session lifecycle");
assert.equal(preflightJoinCtx.ui.state.textContent, "Secure media unavailable");
assert.equal(preflightJoinCtx.ui.join.disabled, false,
  "user can retry after canonical media authority is installed");

// A server-accepted join followed by MLS/policy activation failure must
// synchronously retire its active session rather than leave a heartbeat alive.
let acceptedJoinCleanup = 0;
let acceptedJoinHeartbeats = 0;
const acceptedJoinCtx: Record<string, any> = {
  claims: {not_before: 0}, token: "fixture-signed-join", sessionLifecycleGeneration: 0,
  signedGrantRetired: false, activeSessionSequence: 0,
  sessionActive: false, mediaActive: false, heartbeatTimer: null,
  ui: {state: {textContent: ""}, status: {textContent: ""},
    join: {disabled: false}, leave: {disabled: true},
    privacyMode: {disabled: false}, expires: {textContent: ""}},
  installFirstPartyDeviceAuthority: async () => {},
  requireCanonicalMediaHostReady() {}, prewarmAuthorizedMediaRuntime() {},
  prepareCanonicalDeviceAfterJoin: async (_generation: number, beforeJoin = false) => {
    // This fixture models an already trusted Device: prepare prior to Join,
    // then revalidate it after server admission before MLS policy activation.
    assert.equal(typeof beforeJoin, "boolean");
  },
  api: async () => ({json: async () => ({ok: true, admission_state: "admitted",
    session_sequence: 1})}),
  body: () => ({}),
  applyMediaPolicy: async () => {throw new Error("MLS activation refused");},
  clearTimeout() {}, cancelMediaStartupWatchdog() {},
  setInterval: () => {acceptedJoinHeartbeats++;return 1;},
  leave: async () => {acceptedJoinCleanup++;acceptedJoinCtx.sessionActive = false;},
  scheduleWaitingRoom() {}, scheduleEntryRetry() {},
};
runInNewContext(activationStageFixture + preflightJoinSnippet + "\nthis.joinCall = join;", acceptedJoinCtx);
await acceptedJoinCtx.joinCall();
assert.equal(acceptedJoinCleanup, 1, "accepted session is retired on activation failure");
assert.equal(acceptedJoinCtx.sessionActive, false, "no orphan active session");
assert.equal(acceptedJoinHeartbeats, 0, "no heartbeat before failed policy activation");
assert.equal(acceptedJoinCtx.ui.state.textContent, "Rejected");
assert.equal(acceptedJoinCtx.signedGrantRetired, false,
  "activation failure must not retire a still-valid grant");
assert.equal(acceptedJoinCtx.ui.join.disabled, false,
  "Join can be retried after failed activation");

// The old grant's expiry must stop a pending/untrusted replacement, but it
// must NOT terminate an independently authorized replacement Join whose
// Device/Trust inspection has completed. Its new grant owns startup expiry.
const oldHandoffWatchdog = browser.split("handoffWatchdog=setTimeout(()=>{")[1]
  ?.split("},handoffDeadlineMs);")[0];
assert.ok(oldHandoffWatchdog?.includes("handoffState.trusted"));
assert.ok(browser.includes("armMediaStartupWatchdog(generation,handoff.token,newGrantDeadlineMs);"));
assert.ok(browser.includes("token===grantToken&&!e2eeAdapterReady"),
  "startup watchdog must not mistake SDP completion for endpoint E2EE readiness");
assert.ok(browser.includes("if(!sessionActive||!mediaActive||e2eeAdapterReady)\n      cancelMediaStartupWatchdog(generation);"),
  "keep startup deadline armed when WebRTC signaling completes before E2EE adapter activation");
for (const scenario of [
  {name: "old pending", generation: 10, token: "old", trusted: false, expected: 1},
  {name: "new untrusted", generation: 11, token: "new", trusted: false, expected: 1},
  {name: "new trusted", generation: 11, token: "new", trusted: true, expected: 0},
  {name: "new unrelated", generation: 12, token: "new", trusted: false, expected: 0},
  {name: "foreign token", generation: 11, token: "foreign", trusted: false, expected: 0},
]) {
  let leaveCalls = 0;
  const handoffState = {trusted: scenario.trusted};
  const ctx: Record<string, any> = {
    handoff: 10, oldToken: "old", next: "new",
    token: scenario.token, sessionLifecycleGeneration: scenario.generation,
    handoffState, pendingRenewalHandoff: handoffState,
    signedGrantRetired: false,
    ui: {state: {textContent: ""}, status: {textContent: ""}},
    leave: () => {leaveCalls++;},
    ucrRecordDiagnostic() {},
  };
  runInNewContext("(()=>{" + oldHandoffWatchdog + "})()", ctx);
  assert.equal(leaveCalls, scenario.expected, scenario.name);
  assert.equal(ctx.signedGrantRetired, scenario.expected === 1, scenario.name);
}
// The executable startupGuardSnippet cases above cover stalled startup,
 // settled E2EE activation, old-generation cleanup and Leave.

// A pending asynchronous authority import must not resurrect a grant after
// Leave or an old-grant watchdog advances the canonical lifecycle generation.
let unblockStalePreflight: (() => void) | undefined;
const blockedPreflight = new Promise<void>(resolve => {
  unblockStalePreflight = resolve;
});
let staleJoinRequests = 0;
const staleJoinCtx: Record<string, any> = {
  claims: {not_before: 0}, token: "old", sessionLifecycleGeneration: 5,
  signedGrantRetired: false,
  ui: {state: {textContent: ""}, status: {textContent: ""},
    join: {disabled: false}},
  installFirstPartyDeviceAuthority: () => blockedPreflight,
  requireCanonicalMediaHostReady() {}, prewarmAuthorizedMediaRuntime() {},
  api: () => {staleJoinRequests++;throw new Error("stale Join resurrected");},
};
runInNewContext(activationStageFixture + preflightJoinSnippet + "\nthis.joinCall = join;", staleJoinCtx);
const staleJoinPending = staleJoinCtx.joinCall();
staleJoinCtx.signedGrantRetired = true;
staleJoinCtx.sessionLifecycleGeneration = 6;
unblockStalePreflight!();
await staleJoinPending;
assert.equal(staleJoinRequests, 0, "late preflight cannot redeem a retired signed grant");
assert.equal(staleJoinCtx.sessionLifecycleGeneration, 6,
  "late preflight cannot allocate a fresh lifecycle generation");

// Chameleon lifecycle: no telemetry may be reported before the endpoint is
// authenticated and running; the first report must start after E2EE activation.
const activateSnippet = browser.slice(
  browser.indexOf("async function activateE2eeAdapter(){"),
  browser.indexOf("function attachE2eeDataChannel("),
);
const closeSnippet = browser.slice(
  browser.indexOf("function closeE2eeTransport(){"),
  browser.indexOf("function readAscii("),
);
assert.ok(activateSnippet.startsWith("async function activateE2eeAdapter()"));
assert.ok(closeSnippet.startsWith("function closeE2eeTransport()"));
let releaseProtectedStartup: (() => void) | undefined;
const protectedStartupGate = new Promise<void>((resolve) => {
  releaseProtectedStartup = resolve;
});
const protectedLifecycleEvents: string[] = [];
const lifecycleChannel = {readyState: "open", close() {}, onopen: null,
  onmessage: null, onclose: null, onerror: null};
const protectedAdapter = {
  start: async () => {
    protectedLifecycleEvents.push("start-begins");
    await protectedStartupGate;
    protectedLifecycleEvents.push("start-completes");
  },
  stop: () => { protectedLifecycleEvents.push("stop"); },
  onEnvelope() {},
};
const lifecycleCtx: Record<string, any> = {
  ucrNativeRtpMode: false,
  window: {}, token: "fixture-e2ee-token",
  sessionLifecycleGeneration: 0,
  e2eeActivationGeneration: 0,
  e2eeChannel: lifecycleChannel,
  e2eeAdapterReady: false,
  e2eeAdapterStarted: false,
  detachE2eeChannel() {
    lifecycleCtx.e2eeActivationGeneration++;
    lifecycleCtx.e2eeChannel = null;
    lifecycleCtx.e2eePending = null;
    lifecycleCtx.e2eeAdapterReady = false;
  },
  ucrMarkConferenceMediaActive() {},
  e2eeManagedAdapter: null,
  e2eePending: null,
  appliedAdaptiveQuality: null,
  sessionActive: true,
  mediaActive: true,
  screenStream: null,
  ui: {
    remoteVideo: {classList: {add() {}, remove() {}}},
    remoteCanvas: {classList: {add() {}, remove() {}},
      width: 640, height: 360, getContext: () => ({clearRect() {}})},
    screenToggle: {disabled: false},
    state: {textContent: "Securing"},
    status: {textContent: ""},
  },
  e2eeAdapter: () => protectedAdapter,
  requireCompatibleE2eeAdapter: () => protectedAdapter,
  restoreEndpointPersistedState: async () => "empty",
  endpointMediaSources: () => ({}),
  sendE2eeEnvelope() {},
  persistEndpointState: async () => true,
  refreshScreenShareControl() {},
  stopAdaptiveMediaMonitoring: () => {protectedLifecycleEvents.push("monitor-stops");},
  startAdaptiveMediaMonitoring: () => {protectedLifecycleEvents.push("monitor-starts");},
  syncEndpointMediaSources: async () => {protectedLifecycleEvents.push("sources-rebound");},
  syncReceiveSubscriptions: async () => {protectedLifecycleEvents.push("roster-synced");},
  resetReceiveRoster: () => {protectedLifecycleEvents.push("roster-reset");},
  cancelMediaStartupWatchdog() {},
  ucrSetMediaActivationStage(stage: string) {
    protectedLifecycleEvents.push(`activation:${stage}`);
  },
  ucrRecordDiagnostic(message: string, category: string) {
    protectedLifecycleEvents.push(`diagnostic:${category}:${message}`);
  },
};
runInNewContext(
  closeSnippet + "\n" + activateSnippet +
  "\nthis.activate = activateE2eeAdapter; this.close = closeE2eeTransport;",
  lifecycleCtx,
);
const activating = lifecycleCtx.activate();
await Promise.resolve();
assert.equal(lifecycleCtx.e2eeAdapterReady, false);
assert.equal(lifecycleCtx.ui.state.textContent, "Securing",
  "ICE connectivity alone must never claim a verified E2EE call");
assert.ok(!protectedLifecycleEvents.includes("monitor-starts"),
  "a missing or unfinished E2EE endpoint must never produce adaptive telemetry");
releaseProtectedStartup?.();
await activating;
assert.equal(lifecycleCtx.e2eeAdapterReady, true);
assert.equal(lifecycleCtx.ui.state.textContent, "Connected",
  "the reference UI becomes connected only after protected endpoint startup");
assert.deepEqual(protectedLifecycleEvents.slice(0, 6),
  ["activation:E2EE_SETUP", "start-begins", "start-completes",
    "activation:E2EE_ACTIVE",
    "diagnostic:lifecycle:Endpoint E2EE transport active", "monitor-starts"],
  "protected startup must emit its safe E2EE milestone before monitoring");
lifecycleCtx.e2eeChannel = lifecycleChannel;
await lifecycleCtx.activate();
assert.equal(protectedLifecycleEvents.filter((event: string) => event === "start-begins").length, 1,
  "DataChannel reconnection must retain epoch signer");
assert.equal(protectedLifecycleEvents.filter(event => event === "sources-rebound").length, 1,
  "retained WebCodecs owner must rebind the current capture");
lifecycleCtx.close();
assert.equal(lifecycleCtx.e2eeAdapterReady, false);
assert.ok(protectedLifecycleEvents.includes("monitor-stops"),
  "on transport retirement quality polling must stop");
assert.ok(protectedLifecycleEvents.includes("stop"),
  "on transport retirement E2EE adapter must be revoked");
assert.doesNotMatch(
  browser.slice(browser.indexOf("async function activateAdmittedMedia(){"),
    browser.indexOf("async function applyAdmissionState(", browser.indexOf("async function activateAdmittedMedia(){") + 1)),
  /startAdaptiveMediaMonitoring\\(\\)/,
  "admission must not begin sampling before the channel and endpoint are active",
);

// Execute the real DataChannel encrypted-frame handler: per-frame media must
// never trigger a sealed-state IndexedDB write, including large live audiences.
const frameHandlerSnippet = browser.slice(
  browser.indexOf("function attachE2eeDataChannel(channel){"),
  browser.indexOf("function scheduleStreamRetry(){"),
);
assert.ok(frameHandlerSnippet.startsWith("function attachE2eeDataChannel("));
let openedFrameCount = 0;
let persistedFrameCount = 0;
let lastChannel: Record<string, any> | null = null;
const frameCtx: Record<string, any> = {
  E2EE_CHANNEL_LABEL: "ucr.e2ee.media.v1",
  closeE2eeTransport() {},
  detachE2eeChannel() {},
  ucrDiagnosticReason: (message: string) => /replayed/.test(String(message||"")) ? "MEDIA_REPLAY_REJECTED" : "OTHER",
  receiveE2eeChunk: (wire: unknown) => wire,
  packetCount: 0,
  ui: {packets: {textContent: ""}, status: {textContent: ""},
    webrtcState: {textContent: ""}},
  e2eePending: null,
  e2eeAdapter() {
    return {onEnvelope: async () => {openedFrameCount++;}};
  },
  requireCompatibleE2eeAdapter: (x: unknown) => x,
  persistEndpointState: async () => {persistedFrameCount++;},
  activateE2eeAdapter: async () => {},
};
runInNewContext(frameHandlerSnippet + "\nthis.attach = attachE2eeDataChannel;", frameCtx);
lastChannel = {
  label: "ucr.e2ee.media.v1",
  readyState: "open",
  close() {},
};
frameCtx.attach(lastChannel);
for (let i = 0; i < 80; i++) {
  lastChannel.onmessage({data: new Uint8Array([1, 2, i])});
}
await Promise.resolve();
await Promise.resolve();
assert.equal(openedFrameCount, 80, "80 protected ciphertext frames must be accepted");
assert.equal(persistedFrameCount, 0,
  "media hot path must not persist MLS state on every decrypted frame");


// A real browser permission dialog can resolve AFTER Leave/host withdrawal.
// Execute the actual browser functions rather than asserting only code strings.
const captureCode = browser.slice(
  browser.indexOf("function ucrSoftNetworkRecoveryEnabled("),
  browser.indexOf("// End of canonical WebRTC session owner."),
) + browser.slice(
  browser.indexOf("// Coarse mobile heuristic for capture caps."),
  // Includes the canonical device-switch owner that ensureLocalTrack uses.
  browser.indexOf("async function refreshDevices("),
);
assert.ok(captureCode.startsWith("function ucrSoftNetworkRecoveryEnabled("));
assert.match(captureCode, /function preferredCameraCapture\(/);
assert.match(captureCode, /function ucrMobileCaptureHost\(/);
const capturedResolvers: Array<(stream: any) => void> = [];
let stoppedCaptureTracks = 0;
const capturedTrack = () => ({
  readyState: "live",
  stop() { stoppedCaptureTracks++; },
});
const fakeCapture = (track: any) => ({
  getTracks: () => [track],
  getAudioTracks: () => [track],
  getVideoTracks: () => [],
});
const mediaCtx: Record<string, any> = {
  localStorage: {getItem: () => JSON.stringify({mic: true, video: false})},
  sessionLifecycleGeneration: 1,
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 0,
  localStream: null,
  navigator: {mediaDevices: {
    getUserMedia: () => new Promise((resolve) => { capturedResolvers.push(resolve); }),
  }},
  ui: {mic: {value: ""}, camera: {value: ""}, localVideo: {srcObject: null}},
  policyAllows: (kind: string) => kind === "audio",
  refreshLocalMediaControls() {},
  refreshDevices: async () => {},
  MediaStream: class {},
  e2eeChannel: null,
};
runInNewContext(captureCode +
  "\nthis.getMedia = ensureLocalMedia; this.getTrack = ensureLocalTrack;", mediaCtx);
const mediaPermissionPending = mediaCtx.getMedia();
assert.equal(capturedResolvers.length, 1);
mediaCtx.mediaCaptureGeneration++;
mediaCtx.mediaActive = false;
capturedResolvers.shift()?.(fakeCapture(capturedTrack()));
await assert.rejects(mediaPermissionPending, /authorization changed/);
assert.equal(stoppedCaptureTracks, 1, "late permission grant must stop the microphone");
assert.equal(mediaCtx.localStream, null, "late capture cannot restore a left session");

mediaCtx.mediaActive = true;
mediaCtx.sessionActive = true;
mediaCtx.localStream = {
  getAudioTracks: () => [], getVideoTracks: () => [],
  addTrack() { throw new Error("revoked track must not be added"); },
};
const trackPermissionPending = mediaCtx.getTrack("audio");
await Promise.resolve(); // let the serialized device owner start capture
assert.equal(capturedResolvers.length, 1);
mediaCtx.sessionActive = false;
mediaCtx.mediaCaptureGeneration++;
mediaCtx.localStream = null;
capturedResolvers.shift()?.(fakeCapture(capturedTrack()));
await assert.rejects(trackPermissionPending, /authorization changed/);
assert.equal(stoppedCaptureTracks, 2, "late individual device grant must stop its track");

// One-click media must not require camera repair/selection before an audio
// conversation is possible. Exercise the real browser capture function.
let cameraRequests = 0, voiceFallbackRequests = 0;
const voiceTrack = capturedTrack();
const voiceStream = fakeCapture(voiceTrack);
const fallbackCtx: Record<string, any> = {
  localStorage: {getItem: () => JSON.stringify({mic: true, video: true})},
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 0,
  localStream: null,
  navigator: {mediaDevices: {
    async getUserMedia({audio, video}: {audio: unknown; video: unknown}) {
      assert.ok(audio, "audio fallback never bypasses media admission");
      if (video) {
        cameraRequests++;
        throw Object.assign(new Error("No camera found"), {name: "NotFoundError"});
      }
      voiceFallbackRequests++;
      return voiceStream;
    },
  }},
  ui: {mic: {value: ""}, camera: {value: ""}, localVideo: {srcObject: null},
    status: {textContent: ""}},
  policyAllows: (kind: string) => kind === "audio" || kind === "camera",
  refreshLocalMediaControls() {},
  refreshDevices: async () => {},
  MediaStream: class {},
  e2eeChannel: null,
};
runInNewContext(captureCode + "\nthis.getMedia = ensureLocalMedia;", fallbackCtx);
assert.equal(await fallbackCtx.getMedia(), voiceStream);
assert.equal(cameraRequests, 1, "first attempt uses permitted video and audio");
assert.equal(voiceFallbackRequests, 1, "unavailable camera must trigger audio-only retry");
assert.match(fallbackCtx.ui.status.textContent, /protected audio call automatically/);
assert.equal(fallbackCtx.ui.localVideo.srcObject, voiceStream);

// A delayed camera failure after Leave/revocation must NOT request the mic.
// This tests the real capture helper across the initial async permission gap.
let rejectPendingCamera: (error: Error) => void = () => {};
let lateCaptureAttempts = 0;
const lateFallbackCtx: Record<string, any> = {
  ...fallbackCtx,
  localStream: null,
  mediaCaptureGeneration: 0,
  sessionActive: true,
  mediaActive: true,
  navigator: {mediaDevices: {
    getUserMedia() {
      lateCaptureAttempts++;
      if (lateCaptureAttempts !== 1)throw new Error("post-Leave microphone capture attempted");
      return new Promise((_resolve, reject) => {rejectPendingCamera = reject;});
    },
  }},
  ui: {mic: {value: ""}, camera: {value: ""}, localVideo: {srcObject: null},
    status: {textContent: ""}},
};
runInNewContext(captureCode + "\nthis.getMedia = ensureLocalMedia;", lateFallbackCtx);
const cameraPermissionPending = lateFallbackCtx.getMedia();
assert.equal(lateCaptureAttempts, 1);
lateFallbackCtx.mediaCaptureGeneration++;
lateFallbackCtx.mediaActive = false;
lateFallbackCtx.sessionActive = false;
rejectPendingCamera(Object.assign(new Error("Camera no longer accessible"), {name: "NotReadableError"}));
await assert.rejects(cameraPermissionPending, /authorization changed/);
assert.equal(lateCaptureAttempts, 1, "revoked admission must not trigger a second OS permission prompt");
assert.equal(lateFallbackCtx.localStream, null);

let blockedPermissionAttempts = 0;
const blockedCtx: Record<string, any> = {
  ...fallbackCtx, localStream: null,
  navigator: {mediaDevices: {
    async getUserMedia() {
      blockedPermissionAttempts++;
      throw Object.assign(new Error("User denied access"), {name: "NotAllowedError"});
    },
  }},
  ui: {mic: {value: ""}, camera: {value: ""}, localVideo: {srcObject: null},
    status: {textContent: ""}},
};
runInNewContext(captureCode + "\nthis.getMedia = ensureLocalMedia;", blockedCtx);
await assert.rejects(blockedCtx.getMedia(), /User denied access/);
assert.equal(blockedPermissionAttempts, 1,
  "explicit operating-system/browser permission denial must never trigger alternate capture");


// A failed preference read must not silently request devices.
for (const getItem of [() => { throw new Error("storage denied"); }, () => "{broken"]) {
  const unknownCtx: Record<string, any> = {
    ...blockedCtx, localStream: null, localStorage: {getItem},
    ui: {localVideo: {srcObject: null}},
  };
  runInNewContext(captureCode + "\nthis.getMedia = ensureLocalMedia;", unknownCtx);
  assert.ok(await unknownCtx.getMedia() instanceof unknownCtx.MediaStream);
  assert.equal(blockedPermissionAttempts, 1, "unknown device choices must not open either device");
}

const startCode = routeOwnerSource+recoveryOwnerSource+voiceSdpCode+visualOwnerSource+observationOwnerSource+deviceOwnerState + browser.slice(
  browser.indexOf("async function startWebRtc("),
  browser.indexOf("// One controller per peer."),
);
assert.ok(startCode.includes("async function startWebRtc("));
let releaseStartCapture: () => void = () => {};
const startCaptureGate = new Promise<void>(resolve => { releaseStartCapture = resolve; });
let enterStartCapture: () => void = () => {};
const startCaptureEntered = new Promise<void>(resolve => { enterStartCapture = resolve; });
let serverOffers = 0, stalePeerCreates = 0, stalePeerCloses = 0;
const startCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  peer: null,
  navigator: {onLine: true}, ui: {privacyMode: {value: "secure"}},
  requireCanonicalMediaHostReady() {}, body: () => ({}),
  rtcNetworkConfiguration: () => ({}),
  ensureLocalMedia: async () => {enterStartCapture(); await startCaptureGate;},
  api: async () => {
    serverOffers++;
    return {json: async () => ({ice_servers: [], offer_id: "A".repeat(43), sdp_type: "offer", sdp: "offer"})};
  },
  closeServerPeer: async () => {stalePeerCloses++;},
  RTCPeerConnection: class {constructor() {stalePeerCreates++;}},
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", startCtx);
const staleStart = startCtx.start();
await startCaptureEntered;
startCtx.mediaCaptureGeneration++;
startCtx.mediaActive = false;
releaseStartCapture();
await assert.rejects(staleStart, /cancelled by conference media teardown/);
assert.equal(serverOffers, 1, "server offer is validated before device capture");
assert.equal(stalePeerCreates, 0, "revoked admission cannot create a stale peer");
assert.equal(stalePeerCloses, 1, "withdrawn admission retires its orphaned server offer");
// A client peer newly owned by another path must never be closed by stale cleanup.
// A replacement peer and grant may become current while the old offer is
// awaiting local media. Retire only the old offer with its captured authority.
const retiredClaims = {session_id: "retired-session"};
const replacementClaims = {session_id: "replacement-session"};
const replacementPeer = {connectionState: "connected"};
const retiredOfferId = "A".repeat(43);
const retiredOffers: Array<{offerId: string; claims: unknown; grant: string}> = [];
const replacementCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  navigator: {onLine: true}, peer: null,
  ui: {privacyMode: {value: "secure"}},
  requireCanonicalMediaHostReady() {}, body: () => retiredClaims,
  rtcNetworkConfiguration: () => ({}),
  api: async () => ({json: async () => ({ice_servers: [], offer_id: retiredOfferId})}),
  ensureLocalMedia: async () => {
    replacementCtx.peer = replacementPeer;
    replacementCtx.token = "replacement-grant";
    replacementCtx.body = () => replacementClaims;
    replacementCtx.mediaCaptureGeneration++;
  },
  closeServerPeer: async (_keepalive: boolean, offerId: string, claims: unknown, grant: string) => {
    retiredOffers.push({offerId, claims, grant});
  },
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", replacementCtx);
await assert.rejects(replacementCtx.start(), /cancelled by conference media teardown/);
assert.equal(retiredOffers.length, 1, "stale offer must be retired exactly once");
assert.equal(retiredOffers[0].offerId, retiredOfferId, "cleanup must target the retired offer");
assert.equal(retiredOffers[0].claims, retiredClaims, "cleanup must retain the original session");
assert.equal(retiredOffers[0].grant, "fixture-signed-join", "cleanup must not borrow a replacement grant");
assert.equal(replacementCtx.peer, replacementPeer, "stale cleanup cannot close newly owned peer");

// A missing TURN relay in private mode must fail before microphone/camera prompts.
let privateCaptures = 0, privateServerCloses = 0;
const privateCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  peer: null,
  navigator: {onLine: true}, ui: {privacyMode: {value: "private"}},
  requireCanonicalMediaHostReady() {}, body: () => ({}),
  ensureLocalMedia: async () => {privateCaptures++;},
  api: async () => ({json: async () => ({ice_servers: [], offer_id: "A".repeat(43), sdp_type: "offer", sdp: "offer"})}),
  closeServerPeer: async () => {privateServerCloses++;},
};
const rtcConfigCode = browser.slice(
  browser.indexOf("function rtcNetworkConfiguration("),
  browser.indexOf("async function startWebRtc("),
);
runInNewContext(activationStageFixture + rtcConfigCode + startCode + "\nthis.start = startWebRtc;", privateCtx);
await assert.rejects(privateCtx.start(), /Higher privacy requires configured TURN relay/);
assert.equal(privateCaptures, 0, "missing TURN cannot prompt for media");
assert.equal(privateServerCloses, 1, "failed privacy negotiation closes the server peer");

let rejectedCaptures = 0;
const rejectedCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  navigator: {onLine: true}, ui: {privacyMode: {value: "secure"}},
  requireCanonicalMediaHostReady() {}, body: () => ({}),
  ensureLocalMedia: async () => {rejectedCaptures++;},
  api: async () => {throw new Error("server rejected offer");},
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", rejectedCtx);
await assert.rejects(rejectedCtx.start(), /server rejected offer/);
assert.equal(rejectedCaptures, 0, "failed signaling cannot prompt for camera or microphone");

// An authorized offer with an unusable local browser peer must not poison
// the next attempt with a lingering server session.
let constructorCloses = 0;
const constructorCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  peer: null, navigator: {onLine: true},
  ui: {privacyMode: {value: "secure"}},
  requireCanonicalMediaHostReady() {}, body: () => ({}),
  rtcNetworkConfiguration: () => ({}),
  api: async () => ({json: async () => ({ice_servers: [], offer_id: "A".repeat(43)})}),
  ensureLocalMedia: async () => {},
  closeServerPeer: async () => {constructorCloses++;},
  RTCPeerConnection: class {constructor() {throw new Error("browser peer unavailable");}},
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", constructorCtx);
await assert.rejects(constructorCtx.start(), /browser peer unavailable/);
assert.equal(constructorCloses, 1, "failed peer construction must retire its server offer");

// Session-scoped close must finish before a later start allocates a new offer.
let releaseOrphanClose: () => void = () => {};
let orphanCloseEntered: () => void = () => {};
const orphanCloseGate = new Promise<void>(resolve => {releaseOrphanClose = resolve;});
const orphanCloseStarted = new Promise<void>(resolve => {orphanCloseEntered = resolve;});
let serializedOffers = 0, serializedCloses = 0;
const serializedCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 1,
  peer: null, navigator: {onLine: true},
  ui: {privacyMode: {value: "secure"}},
  requireCanonicalMediaHostReady() {}, body: () => ({}),
  rtcNetworkConfiguration: () => ({}),
  api: async () => {serializedOffers++; return {json: async () => ({ice_servers: [], offer_id: "A".repeat(43)})};},
  ensureLocalMedia: async () => {},
  closeServerPeer: async () => {
    serializedCloses++;
    if(serializedCloses===1){orphanCloseEntered();await orphanCloseGate;}
  },
  RTCPeerConnection: class {constructor() {throw new Error("peer constructor refused");}},
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", serializedCtx);
const firstOrphanStart = serializedCtx.start();
await orphanCloseStarted;
const secondOrphanStart = serializedCtx.start();
await Promise.resolve();
assert.equal(serializedOffers, 1, "replacement offer must wait for orphan cleanup");
releaseOrphanClose();
await assert.rejects(firstOrphanStart, /peer constructor refused/);
await assert.rejects(secondOrphanStart, /peer constructor refused/);
assert.equal(serializedOffers, 2, "retry can allocate an offer after cleanup");
assert.equal(serializedCloses, 2, "each failed attempt cleans up only its own offer");

// A delayed HTTP close must be fenced by the offer that initiated it; its
// response cannot clear ownership of a newer transport attempt.
const browserCloseCode = browser.slice(
  browser.indexOf("async function closeServerPeer("),
  browser.indexOf("function rtcNetworkConfiguration("),
);
let releaseFencedClose: () => void = () => {};
let enteredFencedClose: () => void = () => {};
const fencedCloseGate = new Promise<void>(resolve => {releaseFencedClose = resolve;});
const fencedCloseEntered = new Promise<void>(resolve => {enteredFencedClose = resolve;});
const observedFencedCloses: string[] = [];
const fencedCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true,
  startWebRtc: Object.assign(() => {}, {
    offerId: "A".repeat(43),
    offerOwner: Object.freeze({
      offerId: "A".repeat(43), claims: Object.freeze({session_id: "session-a"}),
      token: "grant-a",
    }),
  }),
  // No mutable global grant is an acceptable fallback for an offer owner.
  ucrRecordDiagnostic() {},
  api: async (_route: string, payload: any, _signal: unknown,
              _keepalive: boolean, bearerToken: string) => {
    observedFencedCloses.push(JSON.stringify({
      offerId: payload.offer_id, sessionId: payload.session_id, bearerToken,
    }));
    if(observedFencedCloses.length===1){enteredFencedClose();await fencedCloseGate;}
  },
};
runInNewContext(browserCloseCode + "\nthis.closeOffer = closeServerPeer;", fencedCtx);
const oldCloseInFlight = fencedCtx.closeOffer();
await fencedCloseEntered;
fencedCtx.startWebRtc.offerId = "B".repeat(43);
fencedCtx.startWebRtc.offerOwner = Object.freeze({
  offerId: "B".repeat(43), claims: Object.freeze({session_id: "session-b"}),
  token: "grant-b",
});
releaseFencedClose();
await oldCloseInFlight;
assert.equal(fencedCtx.startWebRtc.offerId, "B".repeat(43), "stale response must preserve new offer");
await fencedCtx.closeOffer();
assert.deepEqual(observedFencedCloses, [
  JSON.stringify({offerId: "A".repeat(43), sessionId: "session-a", bearerToken: "grant-a"}),
  JSON.stringify({offerId: "B".repeat(43), sessionId: "session-b", bearerToken: "grant-b"}),
], "each close must retain the original offer's session and bearer");
assert.equal(fencedCtx.startWebRtc.offerId, null, "owner clears only after its own close");
assert.equal(fencedCtx.startWebRtc.offerOwner, null, "completed close retires its owner");
await fencedCtx.closeOffer();
assert.equal(observedFencedCloses.length, 2, "no unfenced session-wide close");
// Missing original authority must fail closed even if a newer global grant exists.
fencedCtx.startWebRtc.offerId = "C".repeat(43);
fencedCtx.startWebRtc.offerOwner = null;
await fencedCtx.closeOffer();
assert.equal(observedFencedCloses.length, 2, "missing owner must never borrow global bearer");
assert.equal(fencedCtx.startWebRtc.offerId, "C".repeat(43), "refused close preserves unowned offer");

// Real browser conference admission withdrawal must turn OFF physical
// camera/microphone capture, not only close the encrypted DataChannel.
const switchOwnerCode = browser.slice(
  browser.indexOf("const ucrDeviceSwitch="),
  browser.indexOf("function ucrLocalTrackFor("),
);
const captureStopCode = browser.slice(
  browser.indexOf("function stopLocalCapture(){"),
  browser.indexOf("// End of canonical media device owner."),
);
const admissionCode = browser.slice(
  browser.indexOf("async function activateAdmittedMedia(){"),
  browser.indexOf("function scheduleWaitingRoom(){"),
);
const ownerGuardCode=browser.slice(browser.indexOf("function requireCanonicalWebRtcOwners(){"),browser.indexOf("async function startWebRtcOnce("));
assert.ok(captureStopCode.startsWith("function stopLocalCapture(){"));
assert.ok(admissionCode.startsWith("async function activateAdmittedMedia(){"));
// The heartbeat now classifies ordinary transport interruption before deciding
// whether to preserve a live peer. Load the real shared classifier, not a stub.
const heartbeatClassifierCode = browser.slice(
  browser.indexOf("function ucrTransientControlFailure("),
  browser.indexOf("async function api("),
);
assert.ok(heartbeatClassifierCode.startsWith("function ucrTransientControlFailure("));
const stoppedPhysical: string[] = [];
const makePhysicalStream = () => ({
  getTracks: () => [
    {stop() {stoppedPhysical.push("microphone");}},
    {stop() {stoppedPhysical.push("camera");}},
  ],
});
let protectedTeardowns = 0;
let policyApplications = 0;
let resurrectionAttempts = 0;
const admissionUi: Record<string, any> = {
  localVideo: {srcObject: {}},
  handToggle: {disabled: false}, reactionSend: {disabled: false},
  chatInput: {disabled: false}, chatSend: {disabled: false},
  state: {textContent: ""}, webrtcState: {textContent: ""},
  status: {textContent: ""}, join: {disabled: false},
  leave: {disabled: false}, privacyMode: {disabled: false},
  expires: {textContent: ""},
};
const admissionCtx: Record<string, any> = {
  AbortController,
  ui: admissionUi, claims: {not_before: 0}, token: "fixture-signed-join", sessionActive: true,
  mediaActive: true, mediaCaptureGeneration: 0, sessionLifecycleGeneration: 0,
  heartbeatRequestGeneration: 0, heartbeatInFlight: false, heartbeatWatchdog: null,
  signedGrantRetired: false, activeSessionSequence: 1,
  HEARTBEAT_AUTH_TIMEOUT_MS: 12000, HEARTBEAT_MEDIA_TIMEOUT_MS: 12000, setTimeout: () => 1,
  requireCanonicalMediaHostReady() {},
  endpointMlsInvalidationGeneration: 0, endpointMlsBootstrapAbort: null,
  endpointMlsState: null, endpointMlsGroupId: null, window: {},
  localStream: makePhysicalStream(), streamAbort: {abort() {}},
  webrtcRetryTimer: 1, streamRetryTimer: 2, reactionTimer: null, chatTimer: null,
  clearTimeout() {}, clearInterval() {}, cancelMediaStartupWatchdog() {},
  stopAdaptiveMediaMonitoring() {}, stopActiveSpeakerMonitoring() {},
  refreshLocalMediaControls() {}, waitCopy: () => "Waiting for host",
  teardownPeer() { protectedTeardowns++; },
  applyMediaPolicy: async () => {policyApplications++;},
  syncReceiveSubscriptions: async () => {},
  e2eeAdapterReady: false, body: () => ({}),
  api: async () => {throw new Error("unexpected network request");},
};
runInNewContext(
  activationStageFixture + mlsSnippet + "\n" + switchOwnerCode + captureStopCode + "\n" + heartbeatClassifierCode + "\n" + routeOwnerSource + voiceSdpCode + recoveryOwnerSource + visualOwnerSource + observationOwnerSource + ownerGuardCode + admissionCode +
  "\nthis.admission = applyAdmissionState;" +
  "\nthis.heartbeat = heartbeat; this.joinConference = join;" +
  "\nthis.activateAdmitted = activateAdmittedMedia;",
  admissionCtx,
);
// This admission harness observes calls to the media policy owner; the real
// policy implementation is exercised separately in the screen lifecycle.
admissionCtx.refreshLocalMediaControls = () => {};
admissionCtx.applyMediaPolicy = async () => {policyApplications++;};
await admissionCtx.admission("waiting_room");
assert.deepEqual(stoppedPhysical, ["microphone", "camera"],
  "waiting room must stop the real microphone/camera tracks");
assert.equal(admissionCtx.localStream, null);
assert.equal(admissionUi.localVideo.srcObject, null);
assert.equal(admissionCtx.mediaActive, false);
assert.equal(admissionCtx.streamAbort, null, "waiting room must abort realtime stream");
assert.equal(admissionCtx.streamRetryTimer, null);
assert.equal(protectedTeardowns, 1);
admissionCtx.mediaActive = true;
admissionCtx.localStream = makePhysicalStream();
await admissionCtx.admission("closed");
assert.deepEqual(stoppedPhysical, ["microphone", "camera", "microphone", "camera"]);
assert.equal(admissionCtx.localStream, null, "closed conference must stop devices");
assert.equal(protectedTeardowns, 2, "closed conference must not double teardown");

// Mirror the realtime web acknowledgement, not just its admission field.
const heartbeatAcknowledgement = (state: "admitted" | "waiting_room") => ({
  json: async () => ({ok: true, code: "alive", admission_state: state, media_policy: null}),
});

// A heartbeat already in the network must not restore admission after Leave.
let releaseHeartbeat: ((response: any) => void) | undefined;
const heartbeatGate = new Promise<any>(resolve => {releaseHeartbeat = resolve;});
admissionCtx.sessionActive = true;
admissionCtx.mediaActive = false;
admissionCtx.api = async () => heartbeatGate;
const lateHeartbeat = admissionCtx.heartbeat();
admissionCtx.sessionLifecycleGeneration++;
admissionCtx.sessionActive = false;
releaseHeartbeat?.(heartbeatAcknowledgement("admitted"));
await lateHeartbeat;
assert.equal(policyApplications, 0, "late heartbeat cannot change policy after Leave");
assert.equal(admissionCtx.mediaActive, false);

// A stale heartbeat rejection cannot call the interval's access-revoked
// catch handler and accidentally leave a newly admitted session.
let rejectLateHeartbeat: ((reason: Error) => void) | undefined;
admissionCtx.sessionActive = true;
admissionCtx.api = async () => new Promise((_resolve, reject) => {
  rejectLateHeartbeat = reject;
});
const staleRejectedHeartbeat = admissionCtx.heartbeat();
admissionCtx.sessionLifecycleGeneration++;
rejectLateHeartbeat?.(new Error("heartbeat_rejected"));
await staleRejectedHeartbeat;
// A retired heartbeat belongs to the previous lifecycle; Leave resets the
// in-flight latch before a fresh session can perform authorization.
admissionCtx.heartbeatInFlight = false;
admissionCtx.api = async () => {throw new Error("heartbeat_rejected");};
await assert.rejects(admissionCtx.heartbeat(), /heartbeat_rejected/,
  "current heartbeat denial must still propagate to revocation handler");

// Single-in-flight: repeated timer ticks cannot overlap an unverified heartbeat.
const pendingHeartbeatResponses: Array<(value: any) => void> = [];
admissionCtx.sessionActive = true;
admissionCtx.api = async () => new Promise(resolve => {
  pendingHeartbeatResponses.push(resolve);
});
const olderHeartbeat = admissionCtx.heartbeat();
const ignoredConcurrentHeartbeat = admissionCtx.heartbeat();
assert.equal(pendingHeartbeatResponses.length, 1,
  "heartbeat must allow at most one in-flight authorization request");
await ignoredConcurrentHeartbeat;
pendingHeartbeatResponses[0](heartbeatAcknowledgement("waiting_room"));
await olderHeartbeat;
assert.equal(policyApplications, 1, "the current runtime acknowledgement is processed exactly once");
assert.equal(admissionCtx.mediaActive, false,
  "completed heartbeat must preserve withdrawn admission");

// An already authorized join response can arrive after navigation/Leave.
// It must not create a new active session or start microphone capture.
let releaseJoin: ((response: any) => void) | undefined;
admissionCtx.api = async () => new Promise(resolve => {releaseJoin = resolve;});
admissionCtx.sessionActive = false;
const lateJoin = admissionCtx.joinConference();
admissionCtx.sessionLifecycleGeneration++;
releaseJoin?.({json: async () => ({ok: true, admission_state: "admitted"})});
await lateJoin;
assert.equal(admissionCtx.sessionActive, false, "stale join response cannot resurrect session");

// MLS bootstrap may also resolve after Leave. An old bootstrap must not start
// a new WebRTC sender when admission was already revoked.
let releaseMls: (() => void) | undefined;
const mlsGate = new Promise<void>(resolve => {releaseMls = resolve;});
admissionCtx.sessionActive = true;
admissionCtx.mediaActive = false;
admissionCtx.ensureEndpointMlsReady = async () => mlsGate;
admissionCtx.startWebRtc = async () => {
  // ICE may start in parallel with MLS while the grant is still live.
  // A Leave that lands before MLS finishes must not leave a live sender.
  if (admissionCtx.sessionActive) resurrectionAttempts++;
};
const pendingAdmission = admissionCtx.activateAdmitted();
admissionCtx.sessionLifecycleGeneration++;
admissionCtx.sessionActive = false;
admissionCtx.mediaActive = false; // synchronous Leave fence
releaseMls?.();
await pendingAdmission;
assert.equal(admissionCtx.mediaActive, false,
  "revoked MLS bootstrap must not leave mediaActive set");
assert.equal(admissionCtx.sessionActive, false);

// A real SDP answer may still be pending after the user leaves. Verify the
// browser aborts the actual negotiation before sending stale server signaling.
let signalRemoteDescriptionEntered: () => void = () => {};
const remoteDescriptionEntered = new Promise<void>(resolve => {
  signalRemoteDescriptionEntered = resolve;
});
let releaseRemoteDescription: () => void = () => {};
const remoteDescriptionGate = new Promise<void>(resolve => {
  releaseRemoteDescription = resolve;
});
let attemptedStaleAnswer = 0;
let staleRemoteDescriptionPosts = 0;
let negotiationPeerCloses = 0;
const negotiationClaims = {session_id: "original-negotiation-session"};
const negotiationOfferCloses: Array<{offerId: string; claims: unknown; grant: string}> = [];
let receivedOfferSdp = "";
class NegotiationPeer {
  connectionState = "connecting";
  localDescription = {type: "answer", sdp: "local-answer"};
  async setRemoteDescription(offer: {sdp: string}) {
    receivedOfferSdp = offer.sdp;
    signalRemoteDescriptionEntered();
    await remoteDescriptionGate;
  }
  async createAnswer() { attemptedStaleAnswer++; return this.localDescription; }
  async setLocalDescription() {}
  close() {this.connectionState = "closed"; negotiationPeerCloses++;}
}
const negotiationCtx: Record<string, any> = {
  token: "fixture-signed-join",
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 2,
  navigator: {onLine: true}, peer: null, remoteStream: null,
  ui: {privacyMode: {value: "secure"}, remoteVideo: {srcObject: null},
    webrtcState: {textContent: ""}, state: {textContent: ""},
    status: {textContent: ""}},
  requireCanonicalMediaHostReady() {},
  ensureLocalMedia: async () => ({}),
  api: async (path: string) => {
    if(path.endsWith("/webrtc/start"))return {json: async () => ({
      ice_servers: [], offer_id: "A".repeat(43), sdp_type: "offer", sdp: "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 109\r\na=rtpmap:109 opus/48000/2\r\n",
    })};
    staleRemoteDescriptionPosts++;
    return {ok: true};
  },
  body: () => negotiationClaims, rtcNetworkConfiguration: () => ({}),
  RTCPeerConnection: NegotiationPeer, MediaStream: class {},
  webrtcRetryTimer: null, e2eeChannel: null, scheduleWebRtcRetry() {},
  teardownPeer() {
    if (negotiationCtx.peer) negotiationCtx.peer.close();
    negotiationCtx.peer = null;
  },
  closeServerPeer: async (_keepalive: boolean, offerId: string, claims: unknown, grant: string) => {
    negotiationOfferCloses.push({offerId, claims, grant});
  },
};
runInNewContext(activationStageFixture + startCode + "\nthis.start = startWebRtc;", negotiationCtx);
const blockedNegotiation = negotiationCtx.start();
await remoteDescriptionEntered;
assert.match(receivedOfferSdp, /a=fmtp:109 useinbandfec=1;usedtx=1\r\n/);
negotiationCtx.mediaCaptureGeneration++;
negotiationCtx.sessionActive = false;
releaseRemoteDescription();
await assert.rejects(blockedNegotiation, /cancelled by conference media teardown/);
assert.equal(attemptedStaleAnswer, 0, "teardown must prevent stale SDP answer");
assert.equal(staleRemoteDescriptionPosts, 0, "teardown must prevent server SDP write");
assert.equal(negotiationPeerCloses, 1, "revoked SDP must close the local WebRTC peer");
assert.equal(negotiationCtx.peer, null, "revoked SDP must clear retired peer ownership");
assert.equal(negotiationOfferCloses.length, 1, "revoked SDP must retire the remote offer exactly once");
assert.equal(negotiationOfferCloses[0].offerId, "A".repeat(43),
  "revoked SDP cleanup must target its original transport attempt");
assert.equal(negotiationOfferCloses[0].claims, negotiationClaims,
  "revoked SDP cleanup must retain the original session binding");
assert.equal(negotiationOfferCloses[0].grant, "fixture-signed-join",
  "revoked SDP cleanup must not borrow a renewed grant");

const postRemoteAnswerCode = browser.slice(
  browser.indexOf("async function ucrPostRemoteAnswer("),
  browser.indexOf("async function startWebRtcOnce("),
);
assert.ok(postRemoteAnswerCode.startsWith("async function ucrPostRemoteAnswer("));
const restartCode = browser.slice(
  browser.indexOf("async function restartIce(outcome=null){"),
  browser.indexOf("async function recoverWebRtc(){"),
);
assert.ok(restartCode.startsWith("async function restartIce(outcome=null){"));
const recoveryState = recoveryOwnerSource.slice(recoveryOwnerSource.indexOf("const ucrTunnelReplacementTried="),recoveryOwnerSource.indexOf("function scheduleWebRtcRetry("));
const restartHarness = recoveryState + voiceSdpCode + postRemoteAnswerCode + restartCode + "\nthis.restart = restartIce;";
let releaseRestartOffer: ((value: any) => void) | undefined;
const pendingRestartOffer = new Promise<any>(resolve => {
  releaseRestartOffer = resolve;
});
let staleRestartConfigWrites = 0;
const restartOfferId = "A".repeat(43);
const restartOwner = Object.freeze({
  offerId: restartOfferId,
  claims: Object.freeze({session_id: "original-ice-session"}),
  token: "original-ice-grant",
});
const restartRequests: Array<{path: string; claims: unknown; grant: string}> = [];
const staleRestartCloses: Array<{offerId: string; claims: unknown; grant: string}> = [];
const iceCtx: Record<string, any> = {
  AbortSignal,
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 3,
  navigator: {onLine: true}, restarting: false,
  startWebRtc: {offerId: restartOfferId, offerOwner: restartOwner},
  peer: {connectionState: "connected", setConfiguration() {
    staleRestartConfigWrites++;
  }},
  webrtcRetryTimer: null,
  ui: {privacyMode: {value: "secure"}, webrtcState: {textContent: ""},
    status: {textContent: ""}},
  api: async (path: string, claims: unknown, _signal: unknown,
              _keepalive: boolean, grant: string) => {
    restartRequests.push({path, claims, grant});
    return pendingRestartOffer;
  },
  body: () => ({}), rtcNetworkConfiguration: () => ({}),
  closeServerPeer: async (_keepalive: boolean, offerId: string, claims: unknown, grant: string) => {
    staleRestartCloses.push({offerId, claims, grant});
  },
  clearTimeout() {},
};
runInNewContext(restartHarness, iceCtx);
const staleIce = iceCtx.restart();
iceCtx.mediaActive = false;
iceCtx.mediaCaptureGeneration++;
releaseRestartOffer?.({json: async () => ({
  ice_servers: [], offer_id: restartOfferId,
  sdp_type: "offer", sdp: "stale-restart",
})});
await assert.rejects(staleIce, /ICE restart cancelled by conference media teardown/);
assert.equal(staleRestartConfigWrites, 0,
  "revoked conference must not install new ICE configuration");
assert.equal(iceCtx.restarting, false, "aborted ICE restart must release restart guard");
assert.equal(restartRequests.length, 1, "revoked ICE restart must not retry signaling");
assert.equal(restartRequests[0].path, "/v1/realtime/webrtc/restart");
assert.deepEqual({...restartRequests[0].claims as Record<string, unknown>},
  {...restartOwner.claims, offer_id: restartOwner.offerId},
  "ICE restart must use both the original session binding and its current offer");
assert.equal(restartRequests[0].grant, restartOwner.token,
  "ICE restart must never borrow a refreshed bearer");
assert.equal(staleRestartCloses.length, 1,
  "late ICE restart response must retire its server-side offer");
assert.equal(staleRestartCloses[0].offerId, restartOfferId);
assert.equal(staleRestartCloses[0].claims, restartOwner.claims);
assert.equal(staleRestartCloses[0].grant, restartOwner.token);

// The server rotates the SDP-hash fence on ICE restart, but never the original
// independently authorized Call/Join owner. Exercise the actual browser code.
let changedFenceConfigurationWrites = 0;
const rotatedFence = "B".repeat(43);
const rotatedRequests: Array<{path: string; payload: any; grant: string}> = [];
const changedFenceCtx: Record<string, any> = {
  AbortSignal,
  sessionActive: true, mediaActive: true, mediaCaptureGeneration: 3,
  navigator: {onLine: true}, restarting: false,
  startWebRtc: {offerId: restartOfferId, offerOwner: restartOwner},
  peer: {
    connectionState: "connected",
    localDescription: {type: "answer", sdp: "local-answer"},
    setConfiguration() {changedFenceConfigurationWrites++;},
    async setRemoteDescription() {},
    async createAnswer() {return {type: "answer", sdp: "local-answer"};},
    async setLocalDescription() {},
  },
  webrtcRetryTimer: null,
  ui: {privacyMode: {value: "secure"}, webrtcState: {textContent: ""},
    status: {textContent: ""}, state: {textContent: ""}},
  e2eeAdapterReady: true,
  document: {hidden: false},
  receiveSubscriptionFingerprint: JSON.stringify([{media_kind: 1}, {media_kind: 2}]),
  window: {__ucrMediaStageMetrics: {audioAuthenticatedFrames: 10, videoAuthenticatedFrames: 10}},
  setTimeout(callback: () => void) {
    // Advance only after the actual recovery function takes its baseline.
    changedFenceCtx.window.__ucrMediaStageMetrics.audioAuthenticatedFrames++;
    changedFenceCtx.window.__ucrMediaStageMetrics.videoAuthenticatedFrames++;
    queueMicrotask(callback);
  },
  api: async (path: string, payload: any, _signal: unknown,
              _keepalive: boolean, grant: string) => {
    rotatedRequests.push({path, payload, grant});
    return path.endsWith("/webrtc/restart") ? {json: async () => ({
      ice_servers: [], offer_id: rotatedFence, sdp_type: "offer", sdp: "rotated-restart",
    })} : {ok: true};
  },
  body: () => ({}), rtcNetworkConfiguration: () => ({}),
  ucrResetIceGather() {}, ucrRecordDiagnostic() {},
  clearTimeout() {},
};
runInNewContext(restartHarness, changedFenceCtx);
assert.equal(await changedFenceCtx.restart(), true);
assert.equal(changedFenceConfigurationWrites, 1,
  "valid rotated ICE fence must reconfigure the original peer");
assert.equal(changedFenceCtx.startWebRtc.offerId, rotatedFence);
assert.equal(changedFenceCtx.startWebRtc.offerOwner.offerId, rotatedFence);
assert.equal(changedFenceCtx.startWebRtc.offerOwner.claims, restartOwner.claims);
assert.equal(changedFenceCtx.startWebRtc.offerOwner.token, restartOwner.token);
assert.equal(rotatedRequests.length, 2);
assert.equal(rotatedRequests[0].payload.offer_id, restartOfferId);
assert.equal(rotatedRequests[1].path, "/v1/realtime/webrtc/remote-description");
assert.equal(rotatedRequests[1].payload.offer_id, rotatedFence);
assert.equal(rotatedRequests[1].grant, restartOwner.token);
assert.equal(changedFenceCtx.restarting, false,
  "completed ICE restart must release restart guard");

// A replaced offer or absent original owner must fail before any ICE RPC.
// A mutable global Join token is never an acceptable fallback.
let missingOwnerRequests = 0;
const missingOwnerCtx: Record<string, any> = {
  ...changedFenceCtx,
  restarting: false,
  startWebRtc: {offerId: restartOfferId, offerOwner: null},
  api: async () => {missingOwnerRequests++; throw new Error("unexpected ICE request");},
};
runInNewContext(restartHarness, missingOwnerCtx);
await assert.rejects(missingOwnerCtx.restart(),
  /ICE restart requires the original WebRTC offer authority/);
assert.equal(missingOwnerRequests, 0,
  "ICE restart without original authority must not contact the server");
assert.equal(changedFenceConfigurationWrites, 1,
  "missing authority must not reconfigure an unrelated peer after the valid restart");

// Execute browser's canonical roster -> per-viewer SFU subscription journey.
// The VM never supplies a parallel admission owner or a forged roster.
const rosterCode = browser.slice(
  browser.indexOf("function resetReceiveRoster(){"),
  browser.indexOf("function stopAdaptiveMediaMonitoring(){"),
);
assert.ok(rosterCode.startsWith("function resetReceiveRoster(){"));
const sourceList = [
  {source_id: "self", source_kind: 1},
  {source_id: "alice", source_kind: 1},
  {source_id: "bob", source_kind: 1},
];
const rosterRequests: Array<{path: string; subscriptions?: any[]}> = [];
const rosterChannel = {readyState: "open"};
const rosterClaims = {participant_id: "self"};
const rosterCtx: Record<string, any> = {
  sessionActive: true, mediaActive: true, e2eeAdapterReady: true,
  e2eeChannel: rosterChannel, claims: rosterClaims,
  receiveRosterGeneration: 0, receiveRosterInFlight: false,
  appliedAdaptiveQuality: null,
  receiveSubscriptionFingerprint: null, receiveSubscriptionInFlight: false,
  receiveSubscriptionDirty: false, receiveRosterSources: [],
  receiveSpeakerId: null, receiveSpeakerCandidate: null, receiveSpeakerSamples: 0,
  ui: {status: {textContent: ""}},
  TextEncoder, body: () => ({}), e2eeAdapter: () => ({}),
  api: async (path: string, payload: any) => {
    rosterRequests.push({path, subscriptions: payload?.subscriptions});
    return path.endsWith("/receive-roster")
      ? {ok: true, json: async () => ({ok: true, call_revision: 8,
          sources: sourceList})}
      : {ok: true, json: async () => ({ok: true})};
  },
};
runInNewContext(rosterCode +
  "\nthis.syncRoster = syncReceiveSubscriptions;" +
  "\nthis.updateSpeaker = updateReceiveActiveSpeaker;" +
  "\nthis.resetRoster = resetReceiveRoster;" +
  "\nthis.planRoster = planReceiveSubscriptions;" +
  "\nthis.applyRoster = applyReceiveSubscriptions;" +
  "\nthis.validRoster = validReceiveRoster;",
  rosterCtx);
await rosterCtx.syncRoster();
assert.equal(rosterRequests.length, 2, "accepted roster fetch must precede SFU selection");
assert.equal(rosterRequests[0]?.path, "/v1/realtime/receive-roster");
assert.equal(rosterRequests[1]?.path, "/v1/realtime/subscriptions");
assert.deepEqual(
  Array.from(rosterRequests[1].subscriptions).map((s: any) => [s.source_id, s.media_kind]),
  [["alice", 1], ["bob", 1], ["alice", 2]],
  "self must be excluded; one video source plus bounded audio are chosen"
);
await rosterCtx.syncRoster();
assert.equal(rosterRequests.length, 3,
  "stable roster must not repeat an identical SFU selection");
const many = Array.from({length: 1000}, (_, i) => ({
  source_id: "participant-" + i, source_kind: 1,
}));
const bounded = rosterCtx.planRoster(many, "participant-990");
assert.equal(bounded.length, 32, "viewer never exceeds canonical 32 subscriptions");
assert.equal(bounded.filter((x: any) => x.media_kind === 2).length, 1,
  "one video canvas must never mix multiple speakers");
assert.equal(bounded[31].source_id, "participant-990",
  "a chosen speaker outside the first audio page is still viewable");
assert.equal(bounded.filter((x: any) => x.media_kind === 1 &&
  x.source_id === "participant-990").length, 1,
  "the selected video speaker must remain audible beyond the 32-item roster cap");
// Exact SFU stream IDs are selected only from authenticated, actually
// observed endpoint frames. HD stays subscribed until low is rendered.
const verifiedLayers = [
  {sourceId: "bob", sourceDeviceId: "device-b", streamId: "camera-b"},
  {sourceId: "bob", sourceDeviceId: "device-b", streamId: "camera-b-low"},
];
let displayedLayer = "camera-b";
const layerAdapter = {
  getVerifiedReceiveVideoStreams: () => verifiedLayers,
  getActiveReceiveVideoStreams: () => [{sourceId: "bob",
    sourceDeviceId: "device-b", streamId: displayedLayer}],
};
rosterCtx.appliedAdaptiveQuality = JSON.stringify({
  stage: "video_720p", video: {width: 1280, height: 720},
});
const selectedVideoIds = (items: any[]) =>
  Array.from(items).filter((item: any) => item.media_kind === 2)
    .map((item: any) => item.stream_id);
const preparing = rosterCtx.planRoster(sourceList.slice(1), "bob", layerAdapter);
assert.equal(preparing.length, 4);
assert.deepEqual(selectedVideoIds(preparing), ["camera-b", "camera-b-low"],
  "keep old ciphertext while waiting for the new authenticated decoded layer");
displayedLayer = "camera-b-low";
const committed = rosterCtx.planRoster(sourceList.slice(1), "bob", layerAdapter);
assert.deepEqual(selectedVideoIds(committed), ["camera-b-low"],
  "unsubscribe old HD only after the low layer has actually rendered");
rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_1080p"});
const upshift = rosterCtx.planRoster(sourceList.slice(1), "bob", layerAdapter);
assert.deepEqual(selectedVideoIds(upshift), ["camera-b-low", "camera-b"],
  "Full HD upshift must preserve old video until decode completes");
const missingLow = rosterCtx.planRoster(sourceList.slice(1), "bob", {
  ...layerAdapter, getVerifiedReceiveVideoStreams: () => verifiedLayers.slice(0, 1),
});
assert.deepEqual(selectedVideoIds(missingLow), [null],
  "missing real layer cannot be invented or prematurely unsubscribe video");
rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "audio"});
const svcLayers = ["cam-m11223344", "cam-m11223344-svc1", "cam-m11223344-svc2"];
const svcStreams = svcLayers.map(streamId => ({sourceId: "bob", sourceDeviceId: "device-b", streamId}));
const svcAdapter = {
  getVerifiedReceiveVideoStreams: () => svcStreams,
  getActiveReceiveVideoStreams: () => svcStreams.slice(0, 1),
  prepareReceiveTemporalUpgrade() {},
};
for (const [stage, count] of [["video_1080p", 3], ["video_720p", 2], ["video_480p", 1],
  ["video_low_fps", 1], ["audio", 0]] as const) {
  rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage});
  const plan = rosterCtx.planRoster([...sourceList.slice(1), ...many], "bob", svcAdapter);
  assert.equal(plan.length, 32);
  assert.deepEqual(selectedVideoIds(plan), svcLayers.slice(0, count));
}
rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_480p"});
assert.deepEqual(selectedVideoIds(rosterCtx.planRoster(sourceList.slice(1), "bob", {
  ...svcAdapter, getVerifiedReceiveVideoStreams: () => svcStreams.map((item, index) =>
    index === 1 ? {...item, sourceDeviceId: "other-device"} : item),
})), [null], "a layer authenticated on a different device cannot qualify this camera");
// The actual browser subscription owner fences restored layers before a
// request goes on the wire and asks for a clean reference only after ACK.
{
  const saved = {...rosterCtx};
  const source = sourceList.slice(1);
  const events: string[] = [];
  let acknowledge: (() => void) | undefined;
  const gate = new Promise<void>(resolve => { acknowledge = resolve; });
  rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_480p"});
  rosterCtx.receiveSubscriptionFingerprint = JSON.stringify(rosterCtx.planRoster(source, "bob", svcAdapter));
  rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_1080p"});
  rosterCtx.e2eeAdapter = () => ({...svcAdapter,
    prepareReceiveTemporalUpgrade(_source: string, stream: string) { events.push("fence:" + stream); }});
  rosterCtx.window = {ucrRequestRemoteVideoKeyframe() { events.push("keyframe"); }};
  rosterCtx.api = async (_path: string, payload: any) => {
    events.push("request");
    assert.deepEqual(selectedVideoIds(payload.subscriptions), svcLayers);
    await gate;
    return {ok: true, json: async () => ({ok: true})};
  };
  const transaction = rosterCtx.applyRoster(source, "bob", 0, rosterClaims, rosterChannel);
  assert.deepEqual(events, ["fence:" + svcLayers[1], "fence:" + svcLayers[2], "request"]);
  acknowledge?.();
  await transaction;
  assert.equal(events.at(-1), "keyframe", "only an acknowledged upgrade requests the reference");
  assert.deepEqual(selectedVideoIds(JSON.parse(rosterCtx.receiveSubscriptionFingerprint)), svcLayers);
  rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_480p"});
  const before = JSON.stringify(rosterCtx.planRoster(source, "bob", svcAdapter));
  rosterCtx.receiveSubscriptionFingerprint = before;
  rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "video_1080p"});
  events.length = 0;
  rosterCtx.api = async () => ({ok: false, status: 403});
  await assert.rejects(rosterCtx.applyRoster(source, "bob", 0, rosterClaims, rosterChannel),
    /canonical receive subscriptions rejected/);
  assert.deepEqual(events, ["fence:" + svcLayers[1], "fence:" + svcLayers[2]],
    "a rejected subscription must not release the fence or request an unauthorized reference");
  assert.equal(rosterCtx.receiveSubscriptionFingerprint, before);
  Object.assign(rosterCtx, saved);
}
rosterCtx.appliedAdaptiveQuality = JSON.stringify({stage: "audio"});
const audioFallback = rosterCtx.planRoster(sourceList.slice(1), "bob", layerAdapter);
assert.equal(audioFallback.some((x: any) => x.media_kind === 2), false,
  "audio-only policy must stop forwarding encrypted video");
rosterCtx.appliedAdaptiveQuality = null;
assert.equal(rosterCtx.validRoster({ok: true, sources: [
  {source_id: "alice", source_kind: 1},
  {source_id: "alice", source_kind: 1},
]}), null, "duplicated canonical identity must be rejected");
rosterCtx.updateSpeaker("bob");
rosterCtx.updateSpeaker("bob");
for(let i=0;i<6;i++)await Promise.resolve();
assert.ok(rosterRequests.some(r=>r.subscriptions?.some(s=>
  s.media_kind===2&&s.source_id==="bob"
)), "a stable authorized active speaker must switch the single video subscription");
rosterCtx.updateSpeaker("outsider");
assert.equal(rosterCtx.receiveSpeakerId, "bob",
  "unlisted speaker must never influence canonical receive subscriptions");

// Stale roster response cannot resurrect a revoked E2EE receiver.
let releaseRoster: (() => void) | undefined;
const revokedRosterGate = new Promise<void>(resolve => { releaseRoster = resolve; });
let staleSubscriptionWrites = 0;
rosterCtx.api = async (path: string) => {
  if(path.endsWith("/receive-roster")) {
    await revokedRosterGate;
    return {ok: true, json: async () => ({ok: true, sources: sourceList})};
  }
  staleSubscriptionWrites++;
  return {ok: true};
};
const revokedRoster = rosterCtx.syncRoster();
await Promise.resolve();
rosterCtx.resetRoster();
rosterCtx.e2eeAdapterReady = false;
releaseRoster?.();
await revokedRoster;
assert.equal(staleSubscriptionWrites, 0,
  "outdated roster must never write SFU subscriptions after E2EE retirement");

assert.match(browser, /ucr\.endpoint-e2ee\.v1/);
assert.match(browser, /Protected endpoint E2EE adapter v1 with revocation is required/);
assert.match(browser, /restoreSealedState/);
assert.match(browser, /sealState/);
assert.match(browser, /validAdaptiveQualityTarget/);
assert.match(browser, /preferredCameraCapture\(ui\.camera\.value\)/);
assert.match(browser, /width:\{ideal:1280,max:1920\},height:\{ideal:720,max:1080\}/);
assert.match(browser, /e2eeAdapterReady=true/);
assert.match(browser, /!e2eeAdapterReady/);
assert.match(browser, /adapter\.applyReceiveMediaDecision\(target\)/);
assert.doesNotMatch(browser.slice(browser.indexOf("async function reportAdaptiveMedia()"), browser.indexOf("function startAdaptiveMediaMonitoring()")), /scheduleWebRtcRetry/);

// Execute the real reference-browser adaptation path, not merely a string check.
// The VM supplies a stubbed authenticated endpoint; no camera, plaintext path, or
// parallel protocol is introduced by these boundary/epoch/reconnect tests.
const qualityCode = browser.slice(
  browser.indexOf("function validAdaptiveQualityTarget("),
  browser.indexOf("function startAdaptiveMediaMonitoring()"),
);
assert.ok(qualityCode.startsWith("function validAdaptiveQualityTarget("));
assert.ok(qualityCode.includes("async function reportAdaptiveMedia()"));
const appliedReceive: unknown[] = [];
let retryAttempted = 0;
const qualityTarget = {
  ok: true, stage: "video_1080p",
  video: {codec_capability_id: "ucr.video.h264", width: 1920, height: 1080,
    frame_rate: 30, target_bitrate_bps: 4_000_000},
  opus_target_bitrate_bps: null,
};
const adapter = {
  getReceiveMediaTelemetry: () => ({
    estimated_bandwidth_bps: 8_000_000,
    packet_loss_basis_points: 0,
    jitter_ms: 2, rtt_ms: 12,
    cpu_utilization_percent: 30, gpu_utilization_percent: null,
    battery_percent: 80, external_power: true, thermal_state: "nominal",
  }),
  applyReceiveMediaDecision: async (target: unknown) => { appliedReceive.push(target); },
};
const sessionClaims = {session: "1"};
const channel = {readyState: "open"};
const ctx: Record<string, any> = {
  sessionActive: true, mediaActive: true, adaptiveMediaReportInFlight: false,
  adaptiveMediaGeneration: 0, receiveRosterSources: [],
  applyReceiveSubscriptions: async () => {},
  e2eeAdapterReady: true, e2eeChannel: channel, appliedAdaptiveQuality: null,
  claims: sessionClaims, e2eeAdapter: () => adapter,
  validAdaptiveMediaTelemetry: (value: unknown) => value,
  api: async () => ({ok: true, json: async () => qualityTarget}),
  body: () => ({}), ui: {status: {textContent: ""}},
  scheduleWebRtcRetry: () => { retryAttempted++; },
};
runInNewContext(qualityCode + "\nthis.report = reportAdaptiveMedia; this.validate = validAdaptiveQualityTarget;", ctx);
assert.equal(typeof ctx.report, "function");
assert.equal(ctx.validate(qualityTarget)?.video.width, 1920);
await ctx.report();
await ctx.report();
assert.equal(appliedReceive.length, 1, "repeated decision must not reconfigure active receiver");
assert.equal(retryAttempted, 0, "quality adjustment must never restart WebRTC");
let unsupportedReports = 0;
ctx.e2eeAdapter = () => ({getReceiveMediaTelemetry: adapter.getReceiveMediaTelemetry});
ctx.api = async () => { unsupportedReports++; return {ok: true, json: async () => qualityTarget}; };
await ctx.report();
assert.equal(unsupportedReports, 0, "must not ask server to degrade video when codec cannot apply it");
ctx.e2eeAdapter = () => adapter;
const beforeInvalid = appliedReceive.length;
ctx.api = async () => ({ok: true, json: async () => ({
  ...qualityTarget, video: {...qualityTarget.video, width: -1},
})});
await ctx.report();
assert.equal(appliedReceive.length, beforeInvalid, "invalid profile may not reach E2EE endpoint");
assert.match(ctx.ui.status.textContent, /adjustment unavailable/);
ctx.api = async () => ({ok: true, json: async () => ({
  ...qualityTarget, stage: "video_720p",
  video: {...qualityTarget.video, width: 1280, height: 720, target_bitrate_bps: 2_000_000},
})});
ctx.e2eeAdapterReady = false;
await ctx.report();
assert.equal(appliedReceive.length, beforeInvalid, "uninitialized endpoint must not adapt");
ctx.e2eeAdapterReady = true;
let releaseServerResponse: (() => void) | undefined;
const serverGate = new Promise<void>((resolve) => { releaseServerResponse = resolve; });
ctx.api = async () => { await serverGate; return {
  ok: true, json: async () => ({
    ...qualityTarget, stage: "video_720p",
    video: {...qualityTarget.video, width: 1280, height: 720, target_bitrate_bps: 2_000_000},
  }),
}; };
const staleReport = ctx.report();
await Promise.resolve();
ctx.e2eeChannel = {readyState: "open"};
releaseServerResponse?.();
await staleReport;
assert.equal(appliedReceive.length, beforeInvalid, "stale encrypted channel must not adapt");
assert.equal(retryAttempted, 0);

// A stale measurement must NOT reach the server after a revoked/reconnected
// encrypted media generation. Old finally must not unlock a newer in-flight report.
let releaseTelemetry: (() => void) | undefined;
const telemetryGate = new Promise<void>((resolve) => {releaseTelemetry = resolve;});
let serverCallsAfterRevoke = 0;
ctx.e2eeAdapter = () => ({
  getReceiveMediaTelemetry: async () => {
    await telemetryGate;
    return adapter.getReceiveMediaTelemetry();
  },
  applyReceiveMediaDecision: adapter.applyReceiveMediaDecision,
});
ctx.api = async () => {
  serverCallsAfterRevoke++;
  return {ok: true, json: async () => qualityTarget};
};
const revokedDuringTelemetry = ctx.report();
await Promise.resolve();
ctx.adaptiveMediaGeneration++;
ctx.e2eeChannel = {readyState: "open"};
ctx.adaptiveMediaReportInFlight = false; // stopAdaptiveMediaMonitoring reset
releaseTelemetry?.();
await revokedDuringTelemetry;
assert.equal(serverCallsAfterRevoke, 0,
  "late telemetry from revoked E2EE channel must not be sent to server");
assert.equal(appliedReceive.length, beforeInvalid,
  "old telemetry must not change decoder after endpoint revocation");

// A previous generation's finally may not clear the busy flag belonging to
// a replacement generation's report (which would allow overlapping submissions).
let releaseOld: (() => void) | undefined;
const oldGate = new Promise<void>((resolve) => {releaseOld = resolve;});
ctx.e2eeAdapter = () => ({
  getReceiveMediaTelemetry: async () => {
    await oldGate;
    return adapter.getReceiveMediaTelemetry();
  },
  applyReceiveMediaDecision: adapter.applyReceiveMediaDecision,
});
const oldInFlight = ctx.report();
await Promise.resolve();
ctx.adaptiveMediaGeneration++;
ctx.adaptiveMediaReportInFlight = false;
ctx.e2eeAdapter = () => adapter;
let releaseNew: (() => void) | undefined;
const newGate = new Promise<void>((resolve) => {releaseNew = resolve;});
ctx.api = async () => {
  await newGate;
  return {ok: true, json: async () => qualityTarget};
};
const nextInFlight = ctx.report();
await Promise.resolve();
assert.equal(ctx.adaptiveMediaReportInFlight, true);
releaseOld?.();
await oldInFlight;
assert.equal(ctx.adaptiveMediaReportInFlight, true,
  "stale request completion cannot clear new request's in-flight lock");
releaseNew?.();
await nextInFlight;
assert.equal(ctx.adaptiveMediaReportInFlight, false);

// Execute the real reference-browser screen permission and publication
// lifecycle. Authorization can disappear inside a native window picker or
// while the asynchronous E2EE encoder source update is still pending.
const screenCode = browser.slice(
  browser.indexOf("function policyAllows(kind){"),
  browser.indexOf("// End of canonical media visual owner."),
);
assert.ok(screenCode.startsWith("function policyAllows(kind){"));
let resolveScreenPicker: ((stream: any) => void) | undefined;
const chosenScreen = new Promise<any>(resolve => {resolveScreenPicker = resolve;});
const stoppedScreenTracks: string[] = [];
const screenTrack = {readyState: "live", stop() {stoppedScreenTracks.push("stop");},
  addEventListener() {}};
const screenCapture = {
  getVideoTracks: () => [screenTrack],
  getTracks: () => [screenTrack],
};
const allowedScreenPolicy = {
  publish_audio_allowed: false, publish_camera_allowed: false,
  screen_share_allowed: true,
};
const screenCtx: Record<string, any> = {
  sessionActive: true, mediaActive: true, localStream: null,
  screenStream: null, screenShareBusy: false,
  sessionLifecycleGeneration: 1, mediaCaptureGeneration: 1,
  e2eeChannel: {readyState: "open"}, mediaPolicy: allowedScreenPolicy,
  // This unrelated conference scenario has no first-party accepted Direct
  // Call. Keep its policy separate from the new audio-only camera fence.
  claims: null, firstPartyAcceptedMediaKind: null,
  navigator: {mediaDevices: {getDisplayMedia: async () => chosenScreen}},
  ui: {
    // The VM evaluates the actual browser control refresh code, including
    // microphone/camera selectors and toggle labels, during policy changes.
    mic: {disabled: false}, camera: {disabled: false},
    micToggle: {disabled: false, textContent: ""},
    cameraToggle: {disabled: false, textContent: ""},
    screenToggle: {disabled: false, textContent: ""},
    screenCard: {classList: {toggle() {}}},
    screenVideo: {srcObject: null}, status: {textContent: ""},
  },
  tr: (key: string) => key,
  e2eeAdapter: () => ({updateSources: async () => {}}),
  endpointMediaSources: () => ({screenStream: screenCtx.screenStream}),
  // This slice deliberately excludes the unrelated microphone/camera label
  // function; execute the real policy controls with a harmless text stub.
  applyToggleLabels() {},
};
runInNewContext(switchOwnerCode + screenCode +
  "\nthis.startScreen = startScreenShare; this.applyPolicy = applyMediaPolicy;",
  screenCtx);
const stalePicker = screenCtx.startScreen();
await screenCtx.applyPolicy({...allowedScreenPolicy, screen_share_allowed: false});
await screenCtx.applyPolicy(allowedScreenPolicy);
resolveScreenPicker?.(screenCapture);
await assert.rejects(stalePicker, /authorization changed/);
assert.equal(screenCtx.screenStream, null);
assert.equal(stoppedScreenTracks.length, 1);
stoppedScreenTracks.length = 0;
screenCtx.navigator.mediaDevices.getDisplayMedia = () => new Promise(resolve => {resolveScreenPicker = resolve;});
const revokedInPicker = screenCtx.startScreen();
await screenCtx.applyPolicy({...allowedScreenPolicy, screen_share_allowed: false});
resolveScreenPicker?.(screenCapture);
await assert.rejects(revokedInPicker, /authorization changed/);
assert.equal(screenCtx.screenStream, null);
assert.equal(stoppedScreenTracks.length, 1, "revoked native picker must close its late screen track");

// A later revocation must stop capture even when startScreenShare holds
// screenShareBusy=true awaiting a slow WebCodecs updateSources().
screenCtx.mediaPolicy = allowedScreenPolicy;
screenCtx.navigator.mediaDevices.getDisplayMedia = async () => screenCapture;
let firstScreenSourceUpdate: () => void = () => {};
const firstScreenUpdateEntered = new Promise<void>(resolve => {
  firstScreenSourceUpdate = resolve;
});
let releaseScreenUpdate: () => void = () => {};
const delayedScreenUpdate = new Promise<void>(resolve => {
  releaseScreenUpdate = resolve;
});
let screenUpdates = 0;
screenCtx.e2eeAdapter = () => ({updateSources: async () => {
  if(++screenUpdates === 1){
    firstScreenSourceUpdate();
    await delayedScreenUpdate;
  }
}});
const publishingScreen = screenCtx.startScreen();
await firstScreenUpdateEntered;
await screenCtx.applyPolicy({...allowedScreenPolicy, screen_share_allowed: false});
assert.equal(screenCtx.screenStream, null, "policy must stop pending screen capture immediately");
assert.ok(stoppedScreenTracks.length >= 2,
  "revocation must stop a screen track even while publication update is pending");
releaseScreenUpdate();
await assert.rejects(publishingScreen, /authorization changed/);
assert.equal(screenCtx.screenStream, null, "stale screen source cannot be restored");
assert.ok(screenUpdates >= 2, "revocation must signal empty E2EE source list");

// Real RT0 portable pipeline integration: an authenticated, active adapter receives
// per-subscriber quality commands, leaves the sender alone, and stops after revocation.
assert.deepEqual(ucrVideoEncodingTarget(1920, 1080), {frameRate: 30, bitrate: 2_488_000});
assert.deepEqual(ucrVideoEncodingTarget(1280, 720), {frameRate: 30, bitrate: 2_488_000});
assert.deepEqual(ucrVideoEncodingTarget(640, 480), {frameRate: 30, bitrate: 829_000});
assert.deepEqual(ucrVideoEncodingTarget(640, 360), {frameRate: 30, bitrate: 622_000});
assert.deepEqual(ucrVideoEncodeSize(1920, 1080, 1), {width: 1280, height: 720});
assert.deepEqual(ucrVideoEncodeSize(1080, 1920, 1), {width: 720, height: 1280});
assert.deepEqual(ucrVideoEncodeSize(1280, 720, 0.5), {width: 640, height: 360});
assert.deepEqual(ucrVideoEncodeSize(640, 480, 1), {width: 640, height: 480});
assert.deepEqual(ucrVideoEncodeSize(1920, 1080, 1, true), {width: 960, height: 540});
assert.deepEqual(ucrVideoEncodeSize(1280, 720, 0.5, true), {width: 480, height: 270});
assert.equal(ucrVideoSoftwareFrameRate(30, true), 24);
assert.equal(ucrVideoSoftwareFrameRate(30, false), 30);
assert.equal(ucrVideoStageTargetFrameRate(30, 0, true), 24,
  "software encoder and capture pacing must both use 24 fps at stage 0");
assert.equal(ucrVideoStageTargetFrameRate(30, 1, true), 24);
assert.equal(ucrVideoStageTargetFrameRate(30, 2, true), 24);
assert.equal(ucrVideoStageTargetFrameRate(30, 0, false), 30);
assert.equal(ucrVideoStageTargetFrameRate(15, 0, true), 15,
  "do not oversample a slower camera");
assert.equal(ucrVideoStageTargetFrameRate(0, 0, true), 1,
  "a reported zero capture FPS must not produce an invalid encoder or pacing interval");
assert.equal(ucrVideoStageProfile(2).frameRate, 24);
assert.equal(ucrDetectVideoCodec(new Uint8Array([0, 0, 0, 1, 0x65, 0x88])), "avc1.42002a");
assert.equal(ucrDetectVideoCodec(new Uint8Array([0, 0, 1, 0x65, 0x88])), "avc1.42002a");
assert.equal(
  ucrRecommendedTurnCascade({turnHost: "turn.example.org", turnsPort: 443}),
  "turn:turn.example.org:3478?transport=udp,turn:turn.example.org:3478?transport=tcp,turns:turn.example.org:443?transport=tcp",
);
assert.equal(ucrOptionalStunUrls({turnHost: "turn.example.org", stunHost: "stun.example.org"}), "stun:stun.example.org:3478");
assert.throws(() => ucrRecommendedTurnCascade({turnHost: "127.0.0.1"}), /DNS hostname/);
assert.throws(() => ucrRecommendedTurnCascade({turnHost: "localhost"}), /localhost/);
assert.equal(ucrDetectVideoCodec(new Uint8Array([0x10, 0x00, 0x00, 0x9d, 0x01])), "vp8");
assert.equal(ucrVideoAllowsH264(undefined),false,
  "a locally hardware-supported H264 encoder does not establish remote Android decode support");
assert.equal(ucrVideoAllowsH264("vp8"),false);
assert.equal(ucrVideoAllowsH264("h264"),true,
  "retain explicit, compatibility-verified H264 opt-in");
assert.equal(ucrVideoAllowsH264({codec:"h264"}),false,
  "reject implicit H264 preferences in an untrusted browser object");
assert.throws(() => ucrVideoEncodingTarget(0, 1080), /invalid measured source video dimensions/);
// Single source-owned rate controller (drain-rate/queue-delay based).
{
  const full = 830_000;
  const sample = (over: Partial<Parameters<typeof ucrVideoRateStep>[1]>) => ({
    bufferedBytes: 0, encodedBytes: 0, elapsedMs: 1000,
    congested: false, lossFeedback: false, devicePressure: false, ...over});
  // Clean link: queue stays empty, quality stays at full.
  let st = ucrVideoRateInitial(full);
  let bytes = 0;
  for (let i = 0; i < 30; i++) {
    bytes += 100_000;
    const r = ucrVideoRateStep(st, sample({encodedBytes: bytes}), full);
    st = r.state;
    assert.equal(r.stage, 0, "a clean link must never lower quality");
    assert.equal(r.bitrate, full);
  }
  // Slow link: ~120 kbit/s drain with a growing queue converges below it.
  st = ucrVideoRateInitial(full);
  let buffered = 0; bytes = 0;
  let last = {stage: 0, bitrate: full};
  const tail: {bitrate: number; buffered: number; stage: number}[] = [];
  for (let i = 0; i < 60; i++) {
    const offeredBytes = Math.round(last.bitrate / 8);
    bytes += offeredBytes;
    buffered = Math.max(0, buffered + offeredBytes - 15_000);
    const r = ucrVideoRateStep(st, sample({bufferedBytes: buffered, encodedBytes: bytes}), full);
    st = r.state; last = r;
    if (i >= 30) tail.push({bitrate: r.bitrate, buffered, stage: r.stage});
  }
  const mean = tail.reduce((a, x) => a + x.bitrate, 0) / tail.length;
  assert.ok(mean <= 125_000, `slow link must converge to its ~120 kbit/s drain rate, got ${mean}`);
  assert.ok(Math.max(...tail.map((x) => x.buffered)) <= 16 * 1024, "queue must stay short (< ~1 s)");
  assert.ok(tail.every((x) => x.bitrate >= UCR_VIDEO_MIN_BPS));
  assert.ok(tail.every((x) => x.stage === tail[0].stage && x.stage >= 3),
    "a ~120 kbit/s link uses one smaller resolution without flapping");
  // Recovery: an empty queue ramps back up multiplicatively to full.
  for (let i = 0; i < 80; i++) {
    bytes += Math.round(last.bitrate / 8);
    const r = ucrVideoRateStep(st, sample({bufferedBytes: 0, encodedBytes: bytes}), full);
    st = r.state; last = r;
  }
  assert.equal(last.bitrate, full, "quality must return to full when the channel recovers");
  assert.equal(last.stage, 0);
  // Five samples per second must not accelerate the recovery clock.
  let rapid = ucrVideoRateInitial(400_000);
  for (let i=0;i<9;i++) {
    const r=ucrVideoRateStep(rapid,sample({elapsedMs:200}),full);
    assert.equal(r.bitrate,400_000);
    rapid=r.state;
  }
  const recovered=ucrVideoRateStep(rapid,sample({elapsedMs:200}),full);
  assert.ok(recovered.bitrate>400_000 && recovered.bitrate<415_000);
  // Rejected sends, device pressure and receiver loss feedback never raise the rate.
  const base = ucrVideoRateInitial(400_000);
  assert.ok(ucrVideoRateStep(base, sample({congested: true}), 830_000).bitrate < 400_000);
  assert.ok(ucrVideoRateStep(base, sample({devicePressure: true}), 830_000).bitrate < 400_000);
  assert.ok(ucrVideoRateStep(base, sample({lossFeedback: true, bufferedBytes: 32 * 1024}), 830_000).bitrate < 400_000);
  assert.equal(ucrVideoRateStep(base, sample({lossFeedback: true, bufferedBytes: 0}), 830_000).bitrate, 400_000,
    "a keyframe request on an empty queue must not cut the publish rate");
  // Repeated authenticated recovery requests cannot ratchet a healthy send queue down.
  let relay = {...base, drainBps: 1_100_000};
  for (let i = 1; i <= 30; i++) {
    const result = ucrVideoRateStep(relay, sample({lossFeedback: true, encodedBytes: i * 50_000}), full);
    assert.equal(result.bitrate, 400_000);
    assert.equal(result.state.healthy, 0);
    relay = result.state;
  }
  assert.ok(ucrVideoRateStep(relay, sample({lossFeedback: true, congested: true,
    encodedBytes: 31 * 50_000}), full).bitrate < 400_000,
    "rejected sends must still lower the rate even with an empty queue and keyframe feedback");
  assert.ok(ucrVideoRateStep(relay, sample({lossFeedback: true, bufferedBytes: 8192,
    encodedBytes: 31 * 50_000}), full).bitrate < 400_000,
    "loss feedback with a real backlog must still lower the rate");
  assert.ok(ucrVideoRateStep(base, sample({bufferedBytes: 192 * 1024}), 830_000).bitrate < 400_000,
    "real video ceiling is 256 KiB; source must adapt before crossing it");
  assert.throws(() => ucrVideoRateStep(base, sample({bufferedBytes: -1}), full), /invalid video congestion sample/);
  assert.throws(() => ucrVideoRateStep(base, sample({elapsedMs: 0}), full), /invalid video congestion sample/);
  // A counter reset is not a measurement.
  const reset = ucrVideoRateStep({...base, lastEncodedBytes: 10_000_000}, sample({encodedBytes: 5}), full);
  assert.equal(reset.state.drainBps, 0);
  assert.equal(ucrVideoStageForBitrate(full, full), 0);
  assert.equal(ucrVideoStageForBitrate(60_000, full), 4);
  // Pre-encode shedding is bounded by LATENCY (~300 ms), not only by bytes.
  assert.equal(UCR_VIDEO_MAX_QUEUE_MS, 300);
  assert.equal(ucrVideoTransportMayEncode(128 * 1024), false);
  assert.equal(ucrVideoTransportMayEncode(40 * 1024, 100_000), false, "40 KiB at 100 kbit/s is 3 s of queue");
  assert.equal(ucrVideoTransportMayEncode(40 * 1024, 2_000_000), true);
  assert.equal(ucrVideoTransportMayEncode(8 * 1024, 50_000), false, "8 KiB at 50 kbit/s is 1.3 s, not a 'small' queue");
  assert.equal(ucrVideoTransportMayEncode(14_000, 400_000), true, "14 000 B at 400 kbit/s is 280 ms, still admitted");
  assert.equal(ucrVideoTransportMayEncode(16_000, 400_000), false, "16 000 B at 400 kbit/s is 320 ms, must shed");
  // Send gate: late deltas are dropped, a keyframe may still go out to resync.
  assert.equal(ucrVideoTransportMaySend(40 * 1024, 100_000, false), false);
  assert.equal(ucrVideoTransportMaySend(40 * 1024, 100_000, true), true, "a keyframe is kept under the 256 KiB cap");
  assert.equal(ucrVideoTransportMaySend(256 * 1024, 2_000_000, true), false, "keyframes still respect the admission cap");
  assert.equal(ucrVideoTransportMaySend(Number.POSITIVE_INFINITY, 0, true), false);
  assert.equal(ucrVideoRequestedKeyframeGapUs(0), 200_000);
  assert.equal(ucrVideoRequestedKeyframeGapUs(3), 200_000, "lossy stages must not defer recovery for a whole second");
  // Audio headroom must not snap a healthy video target to 70 % of drain.
  // 2026-12-06-pcm-r1 dumps: one audioPressure tick at drain 1.74 Mbit/s
  // would cut 2.49 Mbit/s to 1.22 Mbit/s and drop stage 0 to stage 1.
  const fullHd = 2_488_000;
  const audioTick = ucrVideoRateStep(
    {...ucrVideoRateInitial(fullHd), drainBps: 1_744_000, targetBps: fullHd},
    sample({audioPressure: true, elapsedMs: 200}), fullHd);
  assert.equal(audioTick.bitrate, fullHd,
    "audio pressure with an empty video queue must not cut the publish rate");
  assert.equal(audioTick.stage, 0);
  assert.equal(audioTick.state.healthy, 0);
  let flap = {...ucrVideoRateInitial(fullHd), drainBps: 1_744_000, targetBps: fullHd};
  let stageChanges = 0;
  let prevStage = flap.stage;
  for (let i = 0; i < 300; i++) {
    // A 1 s audio hold every 10 s, matching the #402 cooldown, on an empty video queue.
    const r = ucrVideoRateStep(flap, sample({
      audioPressure: (i % 50) < 5, elapsedMs: 200, encodedBytes: (i + 1) * 40_000,
    }), fullHd);
    if (r.stage !== prevStage) stageChanges++;
    prevStage = r.stage;
    flap = r.state;
    assert.equal(r.stage, 0, "periodic audio holds must not change resolution");
    assert.equal(r.bitrate, fullHd);
  }
  assert.equal(stageChanges, 0, "periodic audio holds must not pump resolution");
  const backlog = ucrVideoRateStep(
    {...ucrVideoRateInitial(fullHd), drainBps: 1_744_000, targetBps: fullHd},
    sample({audioPressure: true, bufferedBytes: 64 * 1024, elapsedMs: 200}), fullHd);
  assert.ok(backlog.bitrate <= 1_221_000,
    "a real video backlog still lowers the rate, even during audio pressure");
  assert.ok(backlog.stage >= 1, "a 70 % drain floor below the stage-0 threshold must step down");
}

assert.deepEqual(ucrTransportCongestionDelta(0, 0), {pressure:false, baseline:0});
assert.deepEqual(ucrTransportCongestionDelta(0, 39), {pressure:true, baseline:39},
  "39 observed rejected video sends must lower the canonical video stage even after the buffer drained");
assert.ok(ucrVideoRateStep(ucrVideoRateInitial(830_000), {bufferedBytes: 0, encodedBytes: 0,
  elapsedMs: 1000, congested: ucrTransportCongestionDelta(0, 39).pressure, lossFeedback: false,
  devicePressure: false}, 830_000).bitrate < 830_000);
assert.deepEqual(ucrTransportCongestionDelta(39, 39), {pressure:false, baseline:39},
  "repeated periodic reads of the same count must not degrade indefinitely");
assert.deepEqual(ucrTransportCongestionDelta(39, 0), {pressure:false, baseline:0},
  "new transport generation resets the cumulative counter without false pressure");
assert.deepEqual(ucrTransportCongestionDelta(39, undefined), {pressure:false, baseline:39},
  "missing telemetry must never fabricate a congestion event");
const codecProducerSource = readFileSync(
  "sdk/typescript/src/browser_webcodecs_media.ts", "utf8");
assert.match(codecProducerSource,
  /let lastTransportCongestion = Number\.isSafeInteger\(initialCongestion\)/,
  "reattached camera must start from current transport counter, not zero");
assert.match(codecProducerSource,
  /const transportPressure = readTransportCongestion\(\)/,
  "the actual send rejection counter must feed the source-owned controller");
assert.match(codecProducerSource, /VIDEO_KEYFRAME_INTERVAL_US = 1_000_000/,
  "steady-state lost-reference recovery must not wait the prior two seconds");
assert.equal(ucrOutboundQueueAllows("video", 0, 64), true);
assert.equal(ucrOutboundQueueAllows("video", 47, 64), true);
assert.equal(ucrOutboundQueueAllows("video", 48, 64), false,
  "video must yield final sixteen async send slots to Opus");
assert.equal(ucrOutboundQueueAllows("audio", 48, 64), true);
assert.equal(ucrOutboundQueueAllows("audio", 63, 64), true);
assert.equal(ucrOutboundQueueAllows("audio", 64, 64), false);
assert.equal(ucrOutboundQueueAllows("video", 0, 2), true);
assert.equal(ucrOutboundQueueAllows("video", 1, 2), false);
assert.equal(ucrOutboundQueueAllows("audio", 1, 2), true);
assert.equal(ucrOutboundQueueAllows("video", 0, 1), true);
assert.throws(() => ucrOutboundQueueAllows("audio", -1, 64), /invalid media queue/);
const endpointPipelineSource = readFileSync("sdk/typescript/src/portable_endpoint_media.ts", "utf8");
assert.match(endpointPipelineSource,
  /!ucrOutboundQueueAllows\(frame\.mediaKind, this\.#pendingOutbound, this\.#maxPendingFrames\)/,
  "the real endpoint send path must reserve fresh-audio capacity during video bursts");
assert.match(endpointPipelineSource, /this\.#videoBackpressureNeedsKeyframe\.add\(frame\.streamId\)/,
  "closed and congested channels must both schedule a replacement publisher keyframe");
const conferenceSource = browserClientSource();
assert.match(conferenceSource, /const freshSince=Math\.max\(activatedAt,lastRenderedAt\)/,
  "receiver must continue monitoring real rendered video across the whole call");
assert.match(conferenceSource, /if\(document\.hidden\)return;/,
  "background tab intentionally skipped rendering cannot be mistaken for packet loss");


const endpointQualityCalls: string[] = [];
const crypto = {
  seal_wire() { return new Uint8Array([1, 2]); },
  open_wire() { return new Uint8Array([1, 2]); },
  revoke() { endpointQualityCalls.push("revoke"); },
};
const receive = {
  play() {},
  setReceiveQuality(target: {stage: string}) { endpointQualityCalls.push("recv:" + target.stage); },
  stop() { endpointQualityCalls.push("recv:stop"); },
};
const publish = {
  start() { endpointQualityCalls.push("sender:start"); },
  requestAllVideoKeyframes() { endpointQualityCalls.push("sender:keyframe"); },
  stop() { endpointQualityCalls.push("sender:stop"); },
};
const endpoint = new UcrPortableEndpointMediaAdapter({
  bridge: crypto,
  consumer: receive,
  producer: publish,
  trustedKeys: {resolve() { return new Uint8Array(32).fill(7); }},
  binding: {tenantId: "tenant", namespaceId: null, callId: "call",
    groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
    negotiationGeneration: 1n},
  authorizeFrame: () => true,
  authorizePublish: () => true,
  measureReceiveTelemetry: () => adapter.getReceiveMediaTelemetry(),
});
const src = {stream: {}, cameraStream: {}, screenStream: null};
assert.equal(await endpoint.getReceiveMediaTelemetry(), null);
endpoint.requestPublishedVideoKeyframes();
assert.equal(endpointQualityCalls.length, 0,
  "unstarted endpoint must never trigger video publishing");
await endpoint.start({...src, sendEnvelope() {}});
endpoint.requestPublishedVideoKeyframes();
assert.equal((await endpoint.getReceiveMediaTelemetry() as any).estimated_bandwidth_bps, 8_000_000);
await endpoint.applyReceiveMediaDecision({
  stage: "video_720p",
  video: {codec_capability_id: "ucr.video.h264",
    width: 1280, height: 720, frame_rate: 30, target_bitrate_bps: 2_000_000},
  opus_target_bitrate_bps: null,
});
assert.deepEqual(endpointQualityCalls, ["sender:start", "sender:keyframe", "recv:video_720p"]);
await endpoint.stop();
endpoint.requestPublishedVideoKeyframes();
assert.deepEqual(endpointQualityCalls, [
  "sender:start", "sender:keyframe", "recv:video_720p",
  "revoke", "sender:stop", "recv:stop",
]);
assert.equal(await endpoint.getReceiveMediaTelemetry(), null);
await assert.rejects(endpoint.applyReceiveMediaDecision({
  stage: "audio", video: null, opus_target_bitrate_bps: 48_000,
}), /not active/);
// A failed capture replacement must atomically retire encryption and stop
// BOTH platform endpoints: a media-less UI must never keep a live MLS signer.
const failedSourceEvents: string[] = [];
const failedSourceEndpoint = new UcrPortableEndpointMediaAdapter({
  bridge: {
    seal_wire() { return new Uint8Array(); },
    open_wire() { return new Uint8Array(); },
    revoke() { failedSourceEvents.push("revoke"); },
  },
  consumer: {
    play() {},
    stop() { failedSourceEvents.push("consumer:stop"); },
  },
  producer: {
    start() { failedSourceEvents.push("producer:start"); },
    updateSources() { throw new Error("capture replacement failed"); },
    stop() { failedSourceEvents.push("producer:stop"); },
  },
  trustedKeys: {resolve() { return new Uint8Array(32); }},
  binding: {tenantId: "tenant", namespaceId: null, callId: "call",
    groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
    negotiationGeneration: 1n},
  authorizeFrame: () => true,
  authorizePublish: () => true,
});
await failedSourceEndpoint.start({...src, sendEnvelope() {}});
await assert.rejects(failedSourceEndpoint.updateSources(src), /capture replacement failed/);
assert.deepEqual(failedSourceEvents, [
  "producer:start", "revoke", "producer:stop", "consumer:stop",
]);
await assert.rejects(failedSourceEndpoint.start({...src, sendEnvelope() {}}),
  /retired/);
const decoder = new UcrBrowserWebCodecsConsumer();
decoder.setReceiveQuality({stage: "audio", video: null, opus_target_bitrate_bps: 48_000});
// Video is ignored before needing WebCodecs APIs: no forbidden plaintext fallbacks.
decoder.play({mediaKind: "video", streamId: "source", timestamp: 1n,
  keyframe: true, bytes: new Uint8Array([1])});
decoder.stop();

// Actual WebCodecs consumer rendering contract: a 1080p decrypted frame must
// resize the visible canvas rather than clipping it into the old 640x360 bitmap.
const visualCalls: string[] = [];
const canvas = {
  width: 640, height: 360,
  getContext() {
    return {
      drawImage(_frame: unknown, x: number, y: number, w: number, h: number) {
        visualCalls.push([x, y, w, h].join(":"));
      },
    };
  },
};
const globals = ["MediaStreamTrackProcessor", "AudioEncoder", "VideoEncoder",
  "AudioDecoder", "VideoDecoder", "EncodedAudioChunk", "EncodedVideoChunk"] as const;
const savedGlobals = globals.map((key) => ({
  key, original: Object.getOwnPropertyDescriptor(globalThis, key),
}));
let savedVideoOutput: ((frame: any) => void) | null = null;
let decoderCreations = 0;
let decoderCloses = 0;
let rejectNextVideoDecode = false;
let deferNextVideoOutput = false;
let releaseDeferredVideoOutput: (() => void) | null = null;
for (const key of globals) {
  Object.defineProperty(globalThis, key, {configurable: true, writable: true, value: class {}});
}
Object.defineProperty(globalThis, "VideoDecoder", {
  configurable: true, writable: true,
  value: class {
    readonly #output: (frame: any) => void;
    constructor(options: {output: (frame: any) => void}) {
      this.#output = options.output;
      savedVideoOutput = options.output;
      decoderCreations++;
    }
    configure() {}
    decode() {
      if (rejectNextVideoDecode) {
        rejectNextVideoDecode = false;
        throw new Error("simulated corrupt candidate video keyframe");
      }
      const render = () => this.#output({
        displayWidth: 1920, displayHeight: 1080, close() {},
      });
      if (deferNextVideoOutput) {
        deferNextVideoOutput = false;
        releaseDeferredVideoOutput = render;
      } else {
        render();
      }
    }
    close() {decoderCloses++;}
  },
});
Object.defineProperty(globalThis, "EncodedVideoChunk", {
  configurable: true, writable: true, value: class { constructor(_input: unknown) {} },
});
try {
  const rendering = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  rendering.play({mediaKind: "video", videoSourceKind: "camera",
    streamId: "camera-hd", timestamp: 12n, keyframe: true,
    bytes: new Uint8Array([1, 2])});
  assert.equal(canvas.width, 1920);
  assert.equal(canvas.height, 1080);
  assert.deepEqual(visualCalls, ["0:0:1920:1080"]);
  const oldOutput = savedVideoOutput;
  rendering.setReceiveQuality({stage: "audio", video: null,
    opus_target_bitrate_bps: 48_000});
  oldOutput?.({displayWidth: 1920, displayHeight: 1080, close() {}});
  assert.equal(visualCalls.length, 1, "late callback after downgrade must not render");
  rendering.stop();

  // A decoder that keeps producing frames while canvas drawing fails must
  // report time since the FIRST unrendered decode, not the latest frame.
  // This exercises the real WebCodecs consumer callback and its counters.
  const videoCounters = (globalThis as unknown as {__ucrVideoCounters: {
    firstVisibleUnrenderedDecodeAt: number; lastDecodedAt: number;
  }}).__ucrVideoCounters;
  const actualNow = Date.now;
  let simulatedNow = actualNow() + 1000;
  try {
    Date.now = () => simulatedNow;
    const failingCanvas = {width: 0, height: 0, getContext() {return null;}};
    const renderErrors: unknown[] = [];
    const failingRender = new UcrBrowserWebCodecsConsumer({
      videoCanvas: failingCanvas as unknown as HTMLCanvasElement,
      onError: (error) => { renderErrors.push(error); },
    });
    const failedFrame = {mediaKind: "video" as const,
      videoSourceKind: "camera" as const, streamId: "failure-canvas",
      timestamp: 100n, keyframe: true, bytes: new Uint8Array([1, 2])};
    assert.doesNotThrow(() => failingRender.play(failedFrame),
      "asynchronous WebCodecs output failures must not escape to the browser event loop");
    assert.equal(renderErrors.length, 1);
    assert.ok(renderErrors[0] instanceof Error &&
      renderErrors[0].message === "UCR_MEDIA_VIDEO_RENDER_FAILURE" &&
      renderErrors[0].cause instanceof Error &&
      /video canvas 2D context unavailable/.test(renderErrors[0].cause.message));
    assert.equal(videoCounters.firstVisibleUnrenderedDecodeAt, simulatedNow);
    simulatedNow += 800;
    assert.doesNotThrow(() => failingRender.play({...failedFrame, timestamp: 101n}));
    assert.equal(renderErrors.length, 2,
      "repeated rendering failures must reach safe host diagnostics without uncaught exceptions");
    assert.equal(videoCounters.lastDecodedAt, simulatedNow);
    assert.equal(videoCounters.firstVisibleUnrenderedDecodeAt, simulatedNow - 800,
      "later failed decodes must not erase accumulated render stall duration");
    failingRender.stop();
    assert.equal(videoCounters.firstVisibleUnrenderedDecodeAt, 0,
      "stopping playback must clear stale render failures");
    // Keep this recovery draw independent of the dual-layer test's shared
    // visualCalls array, whose expected counts start before this regression.
    let recoveredDraws = 0;
    const recoveredCanvas = {
      width: 0, height: 0,
      getContext() {return {drawImage() {recoveredDraws++;}};},
    };
    const recoveredRender = new UcrBrowserWebCodecsConsumer({
      videoCanvas: recoveredCanvas as unknown as HTMLCanvasElement,
    });
    recoveredRender.play({...failedFrame, streamId: "recovered-canvas"});
    assert.equal(recoveredDraws, 1, "recovery must draw one decoded frame");
    assert.equal(videoCounters.firstVisibleUnrenderedDecodeAt, 0,
      "successful canvas draw clears the unrendered-decode latch");
    recoveredRender.stop();
  } finally {
    Date.now = actualNow;
  }

  // Actual dual-layer receive journey: the wrong encrypted camera layer may
  // arrive first or arrive late, but it must not flicker into the visible canvas.
  const switching = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  const videoFrame = (streamId: string, keyframe: boolean) => ({
    mediaKind: "video" as const, videoSourceKind: "camera" as const,
    streamId, timestamp: 24n, keyframe, bytes: new Uint8Array([1, 2]),
  });
  switching.play(videoFrame("camera123", true));
  assert.equal(visualCalls.length, 2, "HD initial keyframe should be visible");
  switching.play(videoFrame("camera123-low", true));
  assert.equal(visualCalls.length, 2, "unselected low layer cannot replace HD");
  const lowTarget = {
    stage: "video_720p" as const,
    video: {codec_capability_id: "ucr.video.h264",
      width: 1280, height: 720, frame_rate: 30, target_bitrate_bps: 2_000_000},
    opus_target_bitrate_bps: null,
  };
  switching.setReceiveQuality(lowTarget);
  switching.play(videoFrame("camera123-low", false));
  assert.equal(visualCalls.length, 2, "delta frame cannot start low-layer switch");
  switching.play(videoFrame("camera123", false));
  assert.equal(visualCalls.length, 3, "HD must stay visible until low keyframe");
  const previousHdOutput = savedVideoOutput;
  switching.play(videoFrame("camera123-low", true));
  assert.equal(visualCalls.length, 4, "low keyframe commits local decoder switch");
  previousHdOutput?.({displayWidth: 1920, displayHeight: 1080, close() {}});
  assert.equal(visualCalls.length, 4, "late HD output after handover must be discarded");
  switching.play(videoFrame("camera123", true));
  assert.equal(visualCalls.length, 4, "HD is not selected during low target");
  switching.setReceiveQuality({
    stage: "video_1080p", video: {...lowTarget.video,
      width: 1920, height: 1080, target_bitrate_bps: 4_000_000},
    opus_target_bitrate_bps: null,
  });
  switching.play(videoFrame("camera123", true));
  assert.equal(visualCalls.length, 5, "HD resumes only after authenticated keyframe");
  switching.stop();

  // Old HD remains visible if the replacement decoder rejects its first keyframe.
  const brokenSwitch = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  brokenSwitch.play(videoFrame("failure-camera", true));
  brokenSwitch.setReceiveQuality(lowTarget);
  rejectNextVideoDecode = true;
  assert.throws(() => brokenSwitch.play(videoFrame("failure-camera-low", true)),
    (error: unknown) => error instanceof Error &&
      error.message === "UCR_MEDIA_VIDEO_DECODER_FAILURE" &&
      error.cause instanceof Error && /corrupt candidate video keyframe/.test(error.cause.message));
  const afterFailedSwitch = visualCalls.length;
  brokenSwitch.play(videoFrame("failure-camera", false));
  assert.equal(visualCalls.length, afterFailedSwitch + 1,
    "HD frames must continue after failed replacement keyframe decode");
  brokenSwitch.play(videoFrame("failure-camera-low", true));
  assert.equal(visualCalls.length, afterFailedSwitch + 2,
    "subsequent valid keyframe should complete protected layer handover");
  brokenSwitch.stop();

  // Decoder output is asynchronous in real WebCodecs: receiving an encoded
  // keyframe alone must NOT retire old video before the new output is ready.
  const deferredSwitch = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  deferredSwitch.play(videoFrame("async-camera", true));
  deferredSwitch.setReceiveQuality(lowTarget);
  deferNextVideoOutput = true;
  const beforeDeferred = visualCalls.length;
  deferredSwitch.play(videoFrame("async-camera-low", true));
  assert.equal(visualCalls.length, beforeDeferred,
    "new encoded keyframe alone must not replace visible HD");
  deferredSwitch.play(videoFrame("async-camera", false));
  assert.equal(visualCalls.length, beforeDeferred + 1,
    "old HD continues while the replacement decoder is still preparing");
  const activatePreparedLayer = releaseDeferredVideoOutput;
  assert.ok(activatePreparedLayer);
  activatePreparedLayer();
  assert.equal(visualCalls.length, beforeDeferred + 2,
    "new layer activates only on successfully decoded frame output");
  deferredSwitch.stop();

  // Two authorized publishers can supply identical track IDs. They still need
  // independent decoder state and replay/keyframe pipelines.
  const collisionReceiver = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  const createdBefore = decoderCreations;
  const sourceHeader = (principalId: string) => ({
    source: {principalId, kind: "person"}, sourceDeviceId: "device-1",
  } as any);
  collisionReceiver.play(videoFrame("shared-camera", true), sourceHeader("alice"));
  collisionReceiver.play(videoFrame("shared-camera", true), sourceHeader("bob"));
  assert.equal(decoderCreations - createdBefore, 2,
    "same stream ID from distinct verified participants must use two decoders");
  collisionReceiver.stop();

  // Camera and screen-share frames from one authenticated participant arrive
  // simultaneously under wildcard SFU subscription. Only the selected video
  // source may draw on the single canvas, never alternating by decode timing.
  const sharedCanvas = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  const countBeforeScreens = visualCalls.length;
  sharedCanvas.play(videoFrame("camera-main", true), sourceHeader("alice"));
  sharedCanvas.play({...videoFrame("screen-1", true),
    videoSourceKind: "screen_share"}, sourceHeader("alice"));
  assert.equal(visualCalls.length, countBeforeScreens + 2,
    "screen share must take the canvas on its first decoded keyframe");
  sharedCanvas.play(videoFrame("camera-main", true), sourceHeader("alice"));
  assert.equal(visualCalls.length, countBeforeScreens + 2,
    "camera must not flicker over a still-active screen-share");
  sharedCanvas.play({...videoFrame("screen-1", false),
    videoSourceKind: "screen_share"}, sourceHeader("alice"));
  assert.equal(visualCalls.length, countBeforeScreens + 3,
    "screen-share frames must remain visible while source is active");
  sharedCanvas.stop();

  // Each new speaker must retire the previous decoder, not accumulate
  // one VideoDecoder per roster change until browser hardware exhaustion.
  const rotating = new UcrBrowserWebCodecsConsumer({
    videoCanvas: canvas as unknown as HTMLCanvasElement,
  });
  const createdBeforeRotation = decoderCreations;
  const closedBeforeRotation = decoderCloses;
  for (let i = 0; i < 30; i++) {
    rotating.play(videoFrame("shared-camera", true), sourceHeader("speaker-" + i));
  }
  assert.equal(decoderCreations - createdBeforeRotation, 30);
  assert.ok(decoderCloses - closedBeforeRotation >= 29,
    "all replaced authenticated speaker video decoders must be retired");
  rotating.stop();

  // Exercise the real consumer -> worklet IPC boundary and retirement fence.
  const oldWorklet = Object.getOwnPropertyDescriptor(globalThis,"AudioWorkletNode");
  const messages: any[] = [];
  let disconnected = 0, loads = 0;
  Object.defineProperty(globalThis,"AudioWorkletNode",{configurable:true,value:class {
    port = {onmessage:null as any, postMessage(m:any) {
      messages.push(m);
      if(m.type==="pcm") this.onmessage?.({data:{type:"ack"}});
    },close(){}};
    connect(){}
    disconnect(){disconnected++;}
  }});
  try {
    const audioSink = {state:"running",destination:{},resume:async()=>{},
      audioWorklet:{addModule:async()=>{loads++;}}};
    let timestamp=0;
    Object.defineProperty(globalThis,"AudioDecoder",{configurable:true,value:class {
      readonly output:(data:any)=>void;
      constructor({output}:any){this.output=output;}
      configure(){}
      decode(){this.output({numberOfChannels:1,numberOfFrames:480,sampleRate:48000,
        timestamp:++timestamp*10000,copyTo(p:Float32Array){p.fill(.2);},close(){}});}
      close(){}
    }});
    const consumer=new UcrBrowserWebCodecsConsumer({audioContext:audioSink as any});
    const audioFrame=(id:string)=>({mediaKind:"audio" as const,streamId:id,
      timestamp:1n,keyframe:false,bytes:Uint8Array.of(1,2)});
    consumer.play(audioFrame("mic-a"),sourceHeader("alice"));
    for(let i=0;i<8;i++)await Promise.resolve();
    consumer.play(audioFrame("mic-a"),sourceHeader("alice"));
    consumer.play(audioFrame("mic-b"),sourceHeader("bob"));
    assert.equal(loads,1);
    const pcm=messages.filter(m=>m.type==="pcm");
    assert.equal(pcm.length,2);
    assert.notEqual(pcm[0].key,pcm[1].key);
    assert.equal(pcm[0].pcm.length,480);
    consumer.stop();
    assert.equal(disconnected,1);
    assert.equal(messages.at(-1).type,"stop");
    consumer.play(audioFrame("mic-a"),sourceHeader("alice"));
    assert.equal(messages.filter(m=>m.type==="pcm").length,2);
  } finally {
    if(oldWorklet)Object.defineProperty(globalThis,"AudioWorkletNode",oldWorklet);
    else Reflect.deleteProperty(globalThis,"AudioWorkletNode");
  }
} finally {
  for (const item of savedGlobals) {
    if (item.original) Object.defineProperty(globalThis, item.key, item.original);
    else Reflect.deleteProperty(globalThis, item.key);
  }
}

// Execute the real WebCodecs producer with bounded injected host APIs. One camera
// reader feeds exactly two independent encrypted stream IDs, never per-viewer encoders.
assert.equal(ucrCameraLayerStreamId("track123", "full"), "track123");
assert.equal(ucrCameraLayerStreamId("track123", "low"), "track123-low");
assert.throws(() => ucrCameraLayerStreamId("track-low", "full"), /invalid authenticated/);
assert.throws(() => ucrCameraLayerStreamId("x".repeat(113), "low"), /invalid authenticated/);
const originalGlobals = [
  "MediaStreamTrackProcessor", "AudioEncoder", "VideoEncoder", "AudioDecoder",
  "VideoDecoder", "EncodedAudioChunk", "EncodedVideoChunk", "OffscreenCanvas",
  "VideoFrame",
].map((key) => ({key, descriptor: Object.getOwnPropertyDescriptor(globalThis, key)}));
const producerConfigured: object[] = [];
// This fixture is about layering and pacing, not congestion: install a healthy
// send-queue probe so the 200 ms rate sample does not treat a missing probe
// as a 1 MiB backlog and reconfigure the encoder mid-test.
const previousBufferedProbe = Object.getOwnPropertyDescriptor(globalThis, "ucrEncryptedTransportBufferedAmount");
(globalThis as {ucrEncryptedTransportBufferedAmount?: () => number}).ucrEncryptedTransportBufferedAmount = () => 0;
let lowDraws = 0;
const outputFrames: {streamId: string; timestamp: bigint; keyframe: boolean}[] = [];
let captureCount = 0;
const fakeReader = {
  async read() {
    if (captureCount >= 12) return {done: true};
    const timestamp = captureCount++ * 33_333;
    return {done: false, value: {timestamp, close() {}}};
  },
  async cancel() {},
};
for (const {key} of originalGlobals) {
  Object.defineProperty(globalThis, key, {configurable: true, writable: true, value: class {}});
}
Object.defineProperty(globalThis, "MediaStreamTrackProcessor", {
  configurable: true, value: class {
    readonly readable = {getReader() {return fakeReader;}};
  },
});
Object.defineProperty(globalThis, "OffscreenCanvas", {
  configurable: true, value: class {
    readonly width: number;
    readonly height: number;
    constructor(width: number, height: number) { this.width = width; this.height = height; }
    getContext() {return {drawImage() {lowDraws++;}};}
  },
});
Object.defineProperty(globalThis, "VideoFrame", {
  configurable: true, value: class {
    readonly timestamp: number;
    constructor(_canvas: unknown, opts: {timestamp: number}) {this.timestamp = opts.timestamp;}
    close() {}
  },
});
Object.defineProperty(globalThis, "VideoEncoder", {
  configurable: true, value: class {
    readonly encodeQueueSize = 0;
    readonly #output: (chunk: unknown) => void;
    constructor({output}: {output: (chunk: unknown) => void}) {this.#output = output;}
    configure(config: object) {producerConfigured.push(config);}
    encode(frame: {timestamp: number}, opts: {keyFrame: boolean}) {
      this.#output({
        timestamp: frame.timestamp, byteLength: 2,
        type: opts.keyFrame ? "key" : "delta",
        copyTo(out: Uint8Array) {out.set([1, 2]);},
      });
    }
    async flush() {}
    close() {}
  },
});
try {
  const layerProducer = new UcrBrowserWebCodecsProducer(() => {}, true);
  const videoTrack = {
    id: "camera123",
    getSettings: () => ({width: 1920, height: 1080, frameRate: 30}),
  };
  await layerProducer.start({
    stream: {getAudioTracks: () => []},
    cameraStream: {getVideoTracks: () => [videoTrack]},
    screenStream: null,
  } as unknown as any, (frame) => {
    outputFrames.push({streamId: frame.streamId,
      timestamp: frame.timestamp, keyframe: frame.keyframe});
  });
  for (let spin = 0; spin < 24; spin++) await Promise.resolve();
  await layerProducer.stop();
  assert.equal(producerConfigured.length, 2, "one camera creates at most two encoders");
  assert.deepEqual(producerConfigured.map((c: any) => [c.width, c.height]),
    [[960, 540], [640, 360]]);
  assert.equal((producerConfigured[0] as {framerate: number}).framerate, 24,
    "software encoder configuration must be capped to 24 fps");
  const fullLayer = outputFrames.filter(f => /^camera123-m[a-f0-9]{8}$/.test(f.streamId));
  const lowLayer = outputFrames.filter(f => /^camera123-m[a-f0-9]{8}-low$/.test(f.streamId));
  assert.equal(fullLayer.length, 9,
    "software producer must actually pace 30 fps capture down to 24 fps");
  assert.ok(lowLayer.length >= 3);
  assert.ok(lowLayer.length <= 6);
  assert.equal(lowDraws, lowLayer.length);
  assert.equal(new Set(fullLayer.map(f => f.streamId)).size, 1,
    "one producer start uses one authenticated media-session identity");

  // Exercise the actual WebCodecs reader/encoder loop, not just the pure
  // congestion predicate. During a verified DataChannel backlog the camera
  // must not emit encrypted input; once the queue drains it resumes with an
  // independently decodable reference frame.
  const bufferedProbe = Object.getOwnPropertyDescriptor(globalThis,
    "ucrEncryptedTransportBufferedAmount");
  const resumedFrames: {streamId: string; timestamp: bigint; keyframe: boolean}[] = [];
  captureCount = 0;
  const pressureCounters = (globalThis as unknown as {
    __ucrVideoAdaptation?: {transportPressureSkipped:number};
  }).__ucrVideoAdaptation;
  const pressureBefore = pressureCounters?.transportPressureSkipped ?? 0;
  Object.defineProperty(globalThis, "ucrEncryptedTransportBufferedAmount", {
    configurable: true, value: (kind?: string) => {
      // On the shared fallback channel both probes see the same backlog,
      // even though this producer has no audio track.
      assert.ok(kind === "video" || kind === "audio" || kind === undefined);
      return captureCount <= 8 ? 200_000 : 0;
    },
  });
  try {
    const throttled = new UcrBrowserWebCodecsProducer(() => {}, true);
    await throttled.start({
      stream: {getAudioTracks: () => []},
      cameraStream: {getVideoTracks: () => [videoTrack]},
      screenStream: null,
    } as any, frame => {
      if (frame.mediaKind === "video")
        resumedFrames.push({streamId: frame.streamId,
          timestamp: frame.timestamp, keyframe: frame.keyframe});
    });
    for (let spin = 0; spin < 30; spin++) await Promise.resolve();
    await throttled.stop();
  } finally {
    if (bufferedProbe) Object.defineProperty(globalThis,
      "ucrEncryptedTransportBufferedAmount", bufferedProbe);
    else Reflect.deleteProperty(globalThis, "ucrEncryptedTransportBufferedAmount");
  }
  assert.ok((pressureCounters?.transportPressureSkipped ?? 0) >= pressureBefore + 8,
    "diagnostics must account for real camera frames skipped by transport pressure");
  assert.ok(resumedFrames.length > 0, "transport draining must resume real camera output");
  assert.ok(resumedFrames.every(frame => frame.timestamp >= BigInt(8 * 33_333)),
    "no camera codec output may be produced while encrypted transport is backed up");
  const firstAfterDrain = new Map<string, boolean>();
  for (const frame of resumedFrames) {
    if (!firstAfterDrain.has(frame.streamId))
      firstAfterDrain.set(frame.streamId, frame.keyframe);
  }
  assert.equal(firstAfterDrain.size, 2,
    "both camera layers must resume through the existing source owner");
  assert.ok([...firstAfterDrain.values()].every(Boolean),
    "both video layers must restart with independently decodable keyframes");

  // Keep the existing publisher active for hidden screen sharing without
  // relaxing the camera power policy or closed-transport admission.
  const previousCaptureDocument = Object.getOwnPropertyDescriptor(globalThis, "document");
  const previousCaptureProbe = Object.getOwnPropertyDescriptor(globalThis, "ucrEncryptedTransportBufferedAmount");
  let hiddenAfter = 4;
  let closedUntil = 0;
  Object.defineProperty(globalThis, "document", {
    configurable: true, value: {get hidden() {return captureCount > hiddenAfter;}},
  });
  Object.defineProperty(globalThis, "ucrEncryptedTransportBufferedAmount", {
    configurable: true, value: () => captureCount <= closedUntil ? -1 : 0,
  });
  try {
    const captureVideo = async (source: "camera" | "screen_share") => {
      captureCount = 0;
      const outputs: {source: string | undefined; streamId: string; timestamp: bigint; keyframe: boolean}[] = [];
      const errors: unknown[] = [];
      const track = {id: source === "camera" ? "visibility-camera" : "visibility-screen",
        getSettings: () => ({width: 1280, height: 720, frameRate: 30})};
      const publisher = new UcrBrowserWebCodecsProducer(error => errors.push(error));
      try {
        await publisher.start({
          stream: {getAudioTracks: () => []},
          cameraStream: {getVideoTracks: () => source === "camera" ? [track] : []},
          screenStream: source === "screen_share" ? {getVideoTracks: () => [track]} : null,
        } as any, frame => {
          outputs.push({source: frame.videoSourceKind, streamId: frame.streamId,
            timestamp: frame.timestamp, keyframe: frame.keyframe});
        });
        for (let spin = 0; spin < 30; spin++) await Promise.resolve();
        assert.equal(captureCount, 12, "fixture must drain the actual capture loop");
      } finally { await publisher.stop(); }
      assert.deepEqual(errors, [], "visibility changes must not fail the codec");
      assert.ok(outputs.every(frame => frame.source === source));
      assert.ok(new Set(outputs.map(frame => frame.streamId)).size <= 1,
        "visibility changes must preserve the authenticated source");
      return outputs;
    };
    const cameraVisibilityFrames = await captureVideo("camera");
    assert.ok(cameraVisibilityFrames.length > 0, "camera must encode while visible");
    assert.ok(cameraVisibilityFrames.every(frame => frame.timestamp < 4n * 33_333n),
      "camera must pause when the call tab becomes hidden");
    const sharedVisibilityFrames = await captureVideo("screen_share");
    assert.ok(sharedVisibilityFrames.some(frame => frame.timestamp < 4n * 33_333n),
      "screen must encode while visible");
    assert.ok(sharedVisibilityFrames.some(frame => frame.timestamp >= 4n * 33_333n),
      "screen must continue encoding after the call tab becomes hidden");

    hiddenAfter = 0;
    closedUntil = 12;
    assert.deepEqual(await captureVideo("screen_share"), [],
      "hidden screen sharing must not encode against a closed transport");
    closedUntil = 6;
    const resumedScreenFrames = await captureVideo("screen_share");
    assert.ok(resumedScreenFrames.length > 0, "hidden screen must resume when the transport opens");
    assert.ok(resumedScreenFrames.every(frame => frame.timestamp >= 6n * 33_333n),
      "closed transport frames must not leak into the resumed source");
    assert.equal(resumedScreenFrames[0].keyframe, true,
      "reopened screen transport must first emit an independently decodable reference");
  } finally {
    if (previousCaptureDocument) Object.defineProperty(globalThis, "document", previousCaptureDocument);
    else Reflect.deleteProperty(globalThis, "document");
    if (previousCaptureProbe) Object.defineProperty(globalThis, "ucrEncryptedTransportBufferedAmount", previousCaptureProbe);
    else Reflect.deleteProperty(globalThis, "ucrEncryptedTransportBufferedAmount");
  }

  // Execute the actual producer with one physical microphone, its prepared
  // endpoint-local capture, and the same authenticated stream on fallback.
  {
    const beforeTrackProcessor = Object.getOwnPropertyDescriptor(globalThis,"MediaStreamTrackProcessor")!;
    const beforeAudioEncoder = Object.getOwnPropertyDescriptor(globalThis,"AudioEncoder")!;
    const raw = {id:"physicalMic",enabled:true,readyState:"live"};
    const processed = {id:"filteredMic",enabled:true,readyState:"live"};
    let cleanup = 0, attaches = 0, recover: (()=>void) | undefined;
    const readers: string[] = [], published: string[] = [], audioErrors: unknown[] = [];
    Object.defineProperty(globalThis,"MediaStreamTrackProcessor",{configurable:true,value:class {
      readonly readable;
      constructor({track}:{track:typeof raw}) {
        readers.push(track.id);let n=0;
        this.readable={getReader:()=>({async read(){return n++<3?{done:false,value:{timestamp:n*10_000,sampleRate:48000,numberOfChannels:1,numberOfFrames:480,copyTo(samples:Float32Array){samples.fill(0.1);},close(){}}}:{done:true};},async cancel(){}})};
      }
    }});
    Object.defineProperty(globalThis,"AudioEncoder",{configurable:true,value:class {
      readonly encodeQueueSize=0; readonly out:(chunk:unknown)=>void;
      constructor({output}:{output:(chunk:unknown)=>void}){this.out=output;}
      configure(){}
      encode(frame:{timestamp:number}){this.out({timestamp:frame.timestamp,byteLength:2,type:"key",copyTo(out:Uint8Array){out.set([1,2]);}});}
      close(){} async flush(){}
    }});
    const producer=new UcrBrowserWebCodecsProducer(err=>audioErrors.push(err),false,(track,callback)=>{
      assert.equal(track.id,raw.id);recover=callback;
      return attaches++===0?{track:processed as MediaStreamTrack,stop(){cleanup++;}}:null;
    });
    try {
      await producer.start({stream:{getAudioTracks:()=>[raw]},cameraStream:{getVideoTracks:()=>[]},screenStream:null} as any,
        f=>{assert.equal(f.mediaKind,"audio");published.push(f.streamId);});
      for(let spin=0;spin<40;spin++)await Promise.resolve();
      assert.deepEqual(readers,[processed.id]);assert.ok(published.length>0);
      recover!();
      for(let spin=0;spin<80;spin++)await Promise.resolve();
      assert.deepEqual(readers,[processed.id,raw.id]);assert.equal(cleanup,1);
      assert.equal(new Set(published).size,1,"capture fallback must preserve the physical stream identity");
      assert.ok(published.length>3,"raw audio continued after fallback");
      assert.deepEqual(audioErrors,[]);
    } finally {await producer.stop();Object.defineProperty(globalThis,"MediaStreamTrackProcessor",beforeTrackProcessor);Object.defineProperty(globalThis,"AudioEncoder",beforeAudioEncoder);}
    assert.equal(cleanup,1);
  }

  // A revoked screen source must never re-attach after an earlier async reader
  // cancellation finishes. This exercises the real producer's updateSources.
  captureCount = 12;
  let sourceResetEntered: () => void = () => {};
  const sourceResetStarted = new Promise<void>(resolve => {
    sourceResetEntered = resolve;
  });
  let releaseSourceReset: () => void = () => {};
  const sourceResetGate = new Promise<void>(resolve => {
    releaseSourceReset = resolve;
  });
  fakeReader.cancel = async () => {
    sourceResetEntered();
    await sourceResetGate;
  };
  const serialized = new UcrBrowserWebCodecsProducer();
  const bareSources = {
    stream: {getAudioTracks: () => []},
    cameraStream: {getVideoTracks: () => []},
    screenStream: null,
  };
  await serialized.start({
    ...bareSources, cameraStream: {getVideoTracks: () => [videoTrack]},
  } as any, () => {});
  const encodersBeforeRace = producerConfigured.length;
  const staleAttach = serialized.updateSources({
    ...bareSources, screenStream: {getVideoTracks: () => [
      {id: "screen-1", getSettings: () => ({width: 1280, height: 720})},
    ]},
  } as any);
  await sourceResetStarted;
  const revokeSource = serialized.updateSources(bareSources as any);
  releaseSourceReset();
  await Promise.all([staleAttach, revokeSource]);
  assert.equal(producerConfigured.length, encodersBeforeRace,
    "pending screen publication cannot reattach after source revocation");
  await serialized.stop();
} finally {
  if (previousBufferedProbe) Object.defineProperty(globalThis, "ucrEncryptedTransportBufferedAmount", previousBufferedProbe);
  else delete (globalThis as {ucrEncryptedTransportBufferedAmount?: unknown}).ucrEncryptedTransportBufferedAmount;
  for (const {key, descriptor} of originalGlobals) {
    if (descriptor) Object.defineProperty(globalThis, key, descriptor);
    else Reflect.deleteProperty(globalThis, key);
  }
}

// Audio always retains protected DataChannel headroom under heavy encrypted
// video. This tests the real browser transport function, not a mock priority
// implementation; permission/MLS checks stay in the portable adapter.
{
  const start = browser.indexOf("const ucrAdmittedBytesByChannel=new WeakMap();");
  const end = browser.indexOf("function endpointMediaSources(){", start);
  assert.ok(start >= 0 && end > start, "encrypted sender must accept media class");
  const sentChunks: Uint8Array[] = [];
  const context: Record<string, any> = {
    e2eeChannel: {readyState: "open", bufferedAmount: 300_000,
      send(chunk: Uint8Array) {sentChunks.push(chunk);}},
    e2eeMessageId: 1, E2EE_MAX_WIRE_BYTES: 2 * 1024 * 1024 + 8192,
    E2EE_CHUNK_HEADER_BYTES: 24, E2EE_CHUNK_PAYLOAD_BYTES: 16000 - 24,
    E2EE_CHUNK_MAGIC: "UCRCHK01", window: {__ucrAudioCounters: {transportQueued: 0}},
    packetCount: 0, ui: {packets: {textContent: "0"}},
    BigInt, Uint8Array, TextEncoder, DataView, Math, Error,
  };
  runInNewContext(browser.slice(start,end) +
    "\nthis.publish = sendE2eeEnvelope;",context);
  assert.throws(()=>context.publish(Uint8Array.of(7,8), "video"),/congested/);
  assert.equal(sentChunks.length,0,"congested camera must not starve protected audio");
  assert.equal(context.packetCount,0,"refused frame must not count as encrypted packet");
  context.publish(Uint8Array.of(1,2), "audio");
  assert.equal(sentChunks.length,1,"encrypted Opus must use reserved channel capacity");
  assert.equal(context.window.__ucrAudioCounters.transportQueued,1);
  assert.equal(context.packetCount,1,"successful outbound seal must increment encryptedPackets");
  assert.equal(context.ui.packets.textContent,"1");
  // Bounded latency is more important than accepting ever-growing Opus
  // backlog: above the audio limit even voice frames must be refused.
  context.e2eeChannel.bufferedAmount = 400_000;
  assert.throws(()=>context.publish(Uint8Array.of(3,4), "audio"),/congested/);
  assert.equal(sentChunks.length,1,"overloaded transport must not accumulate stale voice");
}

// The same canonical MLS transport must preserve the authenticated media class
// on the outbound path. Audio metadata is necessary for protecting Opus queue
// space; it must never select a different key or skip the secure bridge.
{
  const sent: Array<{kind: string | undefined; sealed: number; keyframe: boolean | undefined}> = [];
  const outbound = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire(_streamId, mediaKind) { return Uint8Array.of(mediaKind); },
      open_wire() { return Uint8Array.of(1); },
      revoke() {},
    },
    producer: {
      async start(_sources, emit) {
        await emit({mediaKind: "audio", streamId: "microphone", timestamp: 1n,
          keyframe: false, bytes: Uint8Array.of(9)});
        await emit({mediaKind: "video", videoSourceKind: "camera", streamId: "camera",
          timestamp: 2n, keyframe: true, bytes: Uint8Array.of(8)});
      },
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() { return new Uint8Array(32); }},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => true, authorizePublish: () => true,
  });
  await outbound.start({
    stream: {} as MediaStream, cameraStream: {} as MediaStream,
    sendEnvelope(wire, kind, keyframe) {sent.push({kind, sealed: wire[0], keyframe});},
  });
  assert.deepEqual(sent, [
    {kind: "audio", sealed: 1, keyframe: false},
    {kind: "video", sealed: 2, keyframe: true},
  ], "sealing and transport must both preserve real audio/video kind");
  await outbound.stop();
}

// Authorization can be temporarily slow on a real Windows machine. Frames
// must not be encrypted/sent after they become obsolete while awaiting it.
{
  let sealed = 0, delivered = 0;
  const delayed = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire() { sealed++; return Uint8Array.of(1); },
      open_wire() { return Uint8Array.of(1); }, revoke() {},
    },
    producer: {
      async start(_sources, emit) {
        await emit({mediaKind: "audio", streamId: "mic", timestamp: 1n,
          keyframe: false, bytes: Uint8Array.of(9)});
      },
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() { return new Uint8Array(32); }},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => true,
    authorizePublish: async () => {
      await new Promise(resolve => setTimeout(resolve, 180));
      return true;
    },
  });
  await delayed.start({stream: {} as MediaStream, cameraStream: {} as MediaStream,
    sendEnvelope() {delivered++;}});
  assert.equal(sealed, 0, "stale authorized speech must not be encrypted");
  assert.equal(delivered, 0, "stale authorized speech must not reach DataChannel");
  await delayed.stop();
}

// Exercise fail-closed stage attribution for the real portable sender. The
// failure must remain observable without leaking transport payloads or keys.
for (const [name, publish, seal, transport] of [
  ["PUBLISH_AUTHORIZATION", false, false, false],
  ["SEAL_WIRE", true, true, false],
  ["DATACHANNEL_SEND", true, false, true],
] as const) {
  const errors: string[] = [];
  const stageAdapter = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire() { if (seal) throw Error("sensitive crypto detail"); return Uint8Array.of(3); },
      open_wire() { return Uint8Array.of(2); },
      revoke() {},
    },
    producer: {
      async start(_sources, emit) {
        await emit({mediaKind: "audio", streamId: "mic", timestamp: 1n,
          keyframe: true, bytes: Uint8Array.of(4)});
      },
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() { return new Uint8Array(32); }},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => true,
    authorizePublish: () => publish,
    onError(error) { errors.push((error as Error).message); },
  });
  await stageAdapter.start({...src, sendEnvelope() {
    if (transport) throw Error("sensitive websocket detail");
  }});
  assert.deepEqual(errors, ["UCR_MEDIA_OUTBOUND_" + name],
    "outbound failure must identify the exact failing stage without leaking details");
  await stageAdapter.stop();
}

// Outbound DataChannel congestion must be backpressure rather than a failure
// of cryptographic authority, and never request a bigger video keyframe.
{
  const metrics = (globalThis as unknown as {
    __ucrMediaStageMetrics?: {sendQueueCongested: number; videoKeyframeRequests: number};
  }).__ucrMediaStageMetrics;
  const congestedBefore = metrics?.sendQueueCongested ?? 0;
  const keyframesBefore = metrics?.videoKeyframeRequests ?? 0;
  const notices: string[] = [];
  const previousNotice = (globalThis as unknown as {
    ucrEndpointMediaCongestion?: (kind: string) => void;
  }).ucrEndpointMediaCongestion;
  (globalThis as unknown as {ucrEndpointMediaCongestion?: (kind: string) => void})
    .ucrEndpointMediaCongestion = (kind) => {notices.push(kind);};
  const errors: string[] = [];
  const keyframeRequests: string[] = [];
  const congested = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire() { return Uint8Array.of(3); },
      open_wire() { return Uint8Array.of(2); },
      revoke() {},
    },
    producer: {
      async start(_sources, emit) {
        await emit({mediaKind: "video", videoSourceKind: "camera", streamId: "camera",
          timestamp: 1n, keyframe: false, bytes: Uint8Array.of(4)});
      },
      requestVideoKeyframe(streamId) { keyframeRequests.push(streamId); },
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() { return new Uint8Array(32); }},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => true,
    authorizePublish: () => true,
    onError(error) { errors.push((error as Error).message); },
  });
  await congested.start({...src, sendEnvelope() {
    const error = Object.assign(new Error("DataChannel send buffer congested"),
      {code: "UCR_TRANSPORT_QUEUE_CONGESTED"});
    throw error;
  }});
  assert.deepEqual(errors, [],
    "outbound congestion must not fail-close the protected media pipeline");
  assert.deepEqual(keyframeRequests, [],
    "congested video must not request a larger keyframe");
  assert.deepEqual(notices, ["video"],
    "the page may display congestion without ending the call");
  assert.equal(metrics?.sendQueueCongested, congestedBefore + 1);
  assert.equal(metrics?.videoKeyframeRequests, keyframesBefore);
  await congested.stop();
  const noticeHolder = globalThis as unknown as {
    ucrEndpointMediaCongestion?: (kind: string) => void;
  };
  if (previousNotice) noticeHolder.ucrEndpointMediaCongestion = previousNotice;
  else Reflect.deleteProperty(globalThis, "ucrEndpointMediaCongestion");
}

// A dropped video delta on a congested reliable channel must eventually
// recover the encoder reference when capacity truly drains, NOT flood large
// keyframes while bufferedAmount remains high.
{
  const g = globalThis as unknown as {
    ucrEncryptedTransportBufferedAmount?: () => number;
  };
  const oldProbe = g.ucrEncryptedTransportBufferedAmount;
  let buffered = 200_000, blockSend = true;
  let emitVideo: ((frame: {
    mediaKind: "video"; videoSourceKind: "camera"; streamId: string;
    timestamp: bigint; keyframe: boolean; bytes: Uint8Array;
  }) => void | Promise<void>) | undefined;
  const requests: string[] = [];
  const recovery = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire() { return Uint8Array.of(9); },
      open_wire() { return Uint8Array.of(7); },
      revoke() {},
    },
    producer: {
      start(_sources, emit) {emitVideo = emit;},
      requestVideoKeyframe(streamId) {requests.push(streamId);},
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() {return new Uint8Array(32);}},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => true,
    authorizePublish: () => true,
  });
  g.ucrEncryptedTransportBufferedAmount = () => buffered;
  try {
    await recovery.start({...src,sendEnvelope() {
      if (blockSend) throw Object.assign(new Error("congested"),
        {code:"UCR_TRANSPORT_QUEUE_CONGESTED"});
    }});
    assert.ok(emitVideo, "producer must have a video emission callback");
    const frame = (n: bigint) => ({mediaKind:"video" as const,
      videoSourceKind:"camera" as const,streamId:"camera",timestamp:n,
      keyframe:false,bytes:Uint8Array.of(5)});
    await emitVideo!(frame(1n));
    assert.deepEqual(requests, [], "congested frames must not force keyframes");
    blockSend = false;
    await emitVideo!(frame(2n));
    assert.deepEqual(requests, [], "high bufferedAmount must not trigger keyframe");
    buffered = 0;
    await emitVideo!(frame(3n));
    assert.deepEqual(requests, ["camera"],
      "next successful send after the transport drains must request one reference frame");
    await emitVideo!(frame(4n));
    assert.deepEqual(requests, ["camera"], "resync request must be edge-triggered");
  } finally {
    await recovery.stop();
    if (oldProbe) g.ucrEncryptedTransportBufferedAmount = oldProbe;
    else Reflect.deleteProperty(g,"ucrEncryptedTransportBufferedAmount");
  }
}

// An audio frame can prove that the shared encrypted channel has drained,
// even if every recent video delta was refused. Recover once, not per Opus.
{
  const g = globalThis as unknown as {
    ucrEncryptedTransportBufferedAmount?: () => number;
  };
  const oldProbe = g.ucrEncryptedTransportBufferedAmount;
  let buffered = 200_000;
  g.ucrEncryptedTransportBufferedAmount = () => buffered;
  let emit: ((frame: {mediaKind:"video"|"audio";videoSourceKind?:"camera";
    streamId:string;timestamp:bigint;keyframe:boolean;bytes:Uint8Array})
    => void | Promise<void>) | undefined;
  const requests:string[]=[];
  const media=new UcrPortableEndpointMediaAdapter({
    bridge:{seal_wire(){return Uint8Array.of(9);},open_wire(){return Uint8Array.of(9);},revoke(){}},
    producer:{start(_src,callback){emit=callback;},
      requestVideoKeyframe(streamId){requests.push(streamId);},stop(){}},
    consumer:{play(){},stop(){}},
    trustedKeys:{resolve(){return new Uint8Array(32);}},
    binding:{tenantId:"tenant",namespaceId:null,callId:"call",groupId:"group",
      cryptoEpoch:3n,negotiationRef:"current",negotiationGeneration:1n},
    authorizeFrame:()=>true,authorizePublish:()=>true,
  });
  try {
    await media.start({...src,sendEnvelope(_wire,kind){
      if(kind==="video") throw Object.assign(new Error("pressure"),
        {code:"UCR_TRANSPORT_QUEUE_CONGESTED"});
    }});
    assert.ok(emit);
    const video=(n:bigint)=>({mediaKind:"video" as const,videoSourceKind:"camera" as const,
      streamId:"camera",timestamp:n,keyframe:false,bytes:Uint8Array.of(1)});
    const audio=(n:bigint)=>({mediaKind:"audio" as const,
      streamId:"mic",timestamp:n,keyframe:false,bytes:Uint8Array.of(1)});
    await emit!(video(1n));
    await emit!(audio(2n));
    assert.deepEqual(requests,[],"still-congested audio cannot demand a keyframe");
    buffered=0;
    await emit!(audio(3n));
    await emit!(audio(4n));
    assert.deepEqual(requests,["camera"],"one drained audio send recovers lost video reference");
  } finally {
    await media.stop();
    if(oldProbe)g.ucrEncryptedTransportBufferedAmount=oldProbe;
    else Reflect.deleteProperty(g,"ucrEncryptedTransportBufferedAmount");
  }
}

// A full outbound authorization queue must not demand a large reference frame
// while the queue is blocked. Request one reference only after sending recovers.
{
  const g = globalThis as unknown as {
    ucrEncryptedTransportBufferedAmount?: () => number;
  };
  const oldProbe = g.ucrEncryptedTransportBufferedAmount;
  g.ucrEncryptedTransportBufferedAmount = () => 0;
  const requests: string[] = [];
  let emit: ((frame: {mediaKind:"video";videoSourceKind:"camera";streamId:string;
    timestamp:bigint;keyframe:boolean;bytes:Uint8Array}) => void | Promise<void>) | undefined;
  let releaseAuthorization: (() => void) | undefined;
  const blocked = new Promise<void>(resolve => {releaseAuthorization = resolve;});
  const backpressure = new UcrPortableEndpointMediaAdapter({
    bridge: {
      seal_wire() {return Uint8Array.of(7);},
      open_wire() {return Uint8Array.of(8);},
      revoke() {},
    },
    producer: {
      start(_sources, callback) {emit = callback;},
      requestVideoKeyframe(streamId) {requests.push(streamId);},
      stop() {},
    },
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() {return new Uint8Array(32);}},
    binding: {tenantId:"tenant",namespaceId:null,callId:"call",
      groupId:"group",cryptoEpoch:3n,negotiationRef:"current",
      negotiationGeneration:1n},
    authorizeFrame: () => true,
    authorizePublish: async () => {await blocked;return true;},
    maxPendingFrames: 2,
  });
  const frame = (n: bigint) => ({mediaKind:"video" as const,
    videoSourceKind:"camera" as const,streamId:"camera",timestamp:n,
    keyframe:false,bytes:Uint8Array.of(1)});
  try {
    await backpressure.start({...src,sendEnvelope() {}});
    assert.ok(emit);
    const first = emit!(frame(1n));
    await emit!(frame(2n));
    await emit!(frame(3n));
    assert.deepEqual(requests,[],
      "queue exhaustion must not trigger a keyframe storm during stalled authorization");
    releaseAuthorization?.();
    await first;
    await emit!(frame(4n));
    assert.deepEqual(requests,["camera"],
      "protected send after queue recovery must request one keyframe");
    await emit!(frame(5n));
    assert.deepEqual(requests,["camera"],"recovery keyframe request is edge-triggered");
  } finally {
    releaseAuthorization?.();
    await backpressure.stop();
    if (oldProbe) g.ucrEncryptedTransportBufferedAmount=oldProbe;
    else Reflect.deleteProperty(g,"ucrEncryptedTransportBufferedAmount");
  }
}

// Different frames on one DataChannel may finish async trust lookups out of
// order. The E2EE receiver must commit them in arrival order PER source/stream,
// without stalling another participant and without weakening replay rejection.
let releaseFirstKey: (() => void) | undefined;
const firstKeyGate = new Promise<void>(resolve => {releaseFirstKey = resolve;});
const receivedSequences: string[] = [];
const inbound = new UcrPortableEndpointMediaAdapter({
  bridge: {seal_wire() {return Uint8Array.of(1);},
    open_wire() {return Uint8Array.of(9);}, revoke() {}},
  producer: {start() {}, stop() {}},
  consumer: {play(_frame, header) {
    receivedSequences.push(header.source.principalId + ":" + header.sequence);
  }, stop() {}},
  trustedKeys: {async resolve(header) {
    if(header.source.principalId === "alice" && header.sequence === 1n)
      await firstKeyGate;
    return new Uint8Array(32).fill(3);
  }},
  binding: {tenantId: "tenant", namespaceId: null, callId: "call",
    groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
    negotiationGeneration: 1n},
  authorizeFrame: () => true, authorizePublish: () => true,
});
const inboundWire = (sequence: bigint, principalId: string,
  mediaKind: "audio" | "video" = "video", keyframe = true, streamId = "camera", mediaTimestamp = sequence) =>
  encodeSfuForwardEnvelopeWire({frame: {
    header: {
      tenantId: "tenant", namespaceId: null, callId: "call", groupId: "group",
      source: {principalId, kind: "person"}, sourceDeviceId: principalId + "-dev",
      streamId, negotiationRef: "current", negotiationGeneration: 1n,
      cryptoEpoch: 3n, cryptoStateRef: "state", cryptoSuite: "ucr.v1",
      headerVersion: 2, mediaKind, videoSourceKind: mediaKind === "video" ? "camera" : null,
      sequence, mediaTimestamp, keyframe: mediaKind === "video" && keyframe,
    },
    nonce: new Uint8Array(24), ciphertext: Uint8Array.of(1),
    sourceSignature: {keyId: "trusted", algorithmId: "ed25519",
      algorithmVersion: 1, signature: new Uint8Array(64)},
  }});
await inbound.start({...src, sendEnvelope() {}});
const firstEncrypted = inbound.onEnvelope(inboundWire(1n, "alice"));
const secondEncrypted = inbound.onEnvelope(inboundWire(2n, "alice"));
await inbound.onEnvelope(inboundWire(1n, "bob"));
assert.deepEqual(receivedSequences, ["bob:1"],
  "a slow first key lookup must not reorder later frames or block other speakers");
releaseFirstKey?.();
await Promise.all([firstEncrypted, secondEncrypted]);
assert.deepEqual(receivedSequences, ["bob:1", "alice:1", "alice:2"],
  "protected inbound frames of each stream must render in signed sequence order");
await assert.rejects(inbound.onEnvelope(inboundWire(1n, "alice")),
  /replayed endpoint media frame/);
// The same signed stream identifier is legal in different media namespaces;
// replay tracking must never discard audio simply because video seq=1 arrived.
await inbound.onEnvelope(inboundWire(1n, "alice", "audio"));
assert.deepEqual(receivedSequences, ["bob:1", "alice:1", "alice:2", "alice:1"],
  "same source/stream/sequence in audio and video must not collide");
await assert.rejects(inbound.onEnvelope(inboundWire(1n, "alice", "audio")),
  /replayed endpoint media frame/);
await inbound.stop();

// A peer that just finished MLS/E2EE setup must not stay black until our
// periodic startup keyframe: its first AUTHENTICATED frame offers it exactly
// one fresh local reference frame. Replays and unauthorized frames never do.
{
  const offered: string[] = [];
  let allowFrames = true;
  const joiner = new UcrPortableEndpointMediaAdapter({
    bridge: {seal_wire() {return Uint8Array.of(1);},
      open_wire() {return Uint8Array.of(9);}, revoke() {}},
    producer: {start() {}, stop() {},
      requestAllVideoKeyframes() {offered.push("keyframe");}},
    consumer: {play() {}, stop() {}},
    trustedKeys: {resolve() {return new Uint8Array(32).fill(3);}},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => allowFrames, authorizePublish: () => true,
  });
  await joiner.start({...src, sendEnvelope() {}});
  allowFrames = false;
  await assert.rejects(joiner.onEnvelope(inboundWire(1n, "mallory", "audio")),
    /authorization revoked/);
  assert.deepEqual(offered, [], "an unauthorized frame must not trigger our encoder");
  allowFrames = true;
  await joiner.onEnvelope(inboundWire(1n, "alice", "audio"));
  assert.deepEqual(offered, ["keyframe"], "first authenticated peer frame offers one keyframe");
  await joiner.onEnvelope(inboundWire(2n, "alice", "audio"));
  await joiner.onEnvelope(inboundWire(1n, "alice", "video"));
  await assert.rejects(joiner.onEnvelope(inboundWire(1n, "alice", "audio")),
    /replayed endpoint media frame/);
  assert.deepEqual(offered, ["keyframe"], "one offer per peer endpoint, never per frame or replay");
  await joiner.onEnvelope(inboundWire(1n, "bob", "audio"));
  assert.deepEqual(offered, ["keyframe", "keyframe"], "each newly verified peer endpoint gets one");
  await joiner.stop();
}

assert.equal(UCR_MEDIA_REPLAY_WINDOW, 64n);
assert.equal(ucrHoldPeak(0, 0.5), 0.5);
assert.ok(ucrHoldPeak(0.5, 0) > 0.4);
assert.equal(ucrQualifyMediaStreamId("camera123", "abcd1234"), "camera123-mabcd1234");
assert.throws(() => ucrQualifyMediaStreamId("camera123-mab", "abcd1234"));
assert.match(ucrNewMediaSessionId(), /^[a-f0-9]{8}$/);
{
  const m = (globalThis as unknown as {__ucrMediaStageMetrics: {
    replayRejected:number;replayDuplicate:number;replayStale:number;lastRxVideo:number;
    videoLateReorderedDiscarded:number;
  }}).__ucrMediaStageMetrics;
  const played:bigint[]=[];
  const adapter = new UcrPortableEndpointMediaAdapter({
    bridge:{seal_wire(){return Uint8Array.of(1);},open_wire(){return Uint8Array.of(8);},revoke(){}},
    producer:{start(){},stop(){}},consumer:{play(_frame,header){played.push(header.sequence);},stop(){}},
    trustedKeys:{resolve(){return new Uint8Array(32).fill(3);}},
    binding:{tenantId:"tenant",namespaceId:null,callId:"call",groupId:"group",
      cryptoEpoch:3n,negotiationRef:"current",negotiationGeneration:1n},
    authorizeFrame:()=>true,authorizePublish:()=>true
  });
  await adapter.start({...src,sendEnvelope(){}});
  const lateBefore=m.videoLateReorderedDiscarded;
  await adapter.onEnvelope(inboundWire(100n,"alice"));
  await adapter.onEnvelope(inboundWire(99n,"alice"));
  assert.deepEqual(played,[100n],
    "signed reordered VP8 cannot rewind active decoder reference order");
  assert.equal(m.videoLateReorderedDiscarded,lateBefore+1);
  await adapter.onEnvelope(inboundWire(20n,"alice","audio"));
  await adapter.onEnvelope(inboundWire(19n,"alice","audio"));
  assert.deepEqual(played,[100n,20n,19n],
    "audio replay window remains reorder tolerant without video corruption");
  await assert.rejects(adapter.onEnvelope(inboundWire(100n,"alice")), /replayed endpoint media frame/);
  await assert.rejects(adapter.onEnvelope(inboundWire(1n,"alice")), /replayed endpoint media frame/);
  assert.ok(m.replayRejected>=2 && m.replayDuplicate>=1 && m.replayStale>=1);
  assert.equal(m.lastRxVideo,100);
  await adapter.onEnvelope(inboundWire(101n,"alice"));
  await adapter.stop();
}

// Canonical receive path: a signed ciphertext drop must not push dependent
// VP8 deltas through the decoder until an independently authenticated keyframe.
{
  const metrics = (globalThis as unknown as {__ucrMediaStageMetrics: {
    videoSequenceGaps:number;videoDeltaDiscardedAfterGap:number;videoKeyframeResyncs:number;
  }}).__ucrMediaStageMetrics;
  const before={...metrics}, played:bigint[]=[];
  const receiver=new UcrPortableEndpointMediaAdapter({
    bridge:{seal_wire(){return Uint8Array.of(1);},open_wire(){return Uint8Array.of(8);},revoke(){}},
    producer:{start(){},stop(){}},
    consumer:{play(_frame,header){played.push(header.sequence);},stop(){}},
    trustedKeys:{resolve(){return new Uint8Array(32).fill(3);}},
    binding:{tenantId:"tenant",namespaceId:null,callId:"call",groupId:"group",
      cryptoEpoch:3n,negotiationRef:"current",negotiationGeneration:1n},
    authorizeFrame:()=>true,authorizePublish:()=>true
  });
  await receiver.start({...src,sendEnvelope(){}});
  await receiver.onEnvelope(inboundWire(1n,"alice","video",true));
  await receiver.onEnvelope(inboundWire(3n,"alice","video",false));
  await receiver.onEnvelope(inboundWire(4n,"alice","video",false));
  assert.deepEqual(played,[1n],"lost delta must not poison real decoder");
  await receiver.onEnvelope(inboundWire(5n,"alice","video",true));
  await receiver.onEnvelope(inboundWire(6n,"alice","video",false));
  assert.deepEqual(played,[1n,5n,6n],"verified keyframe restores video without replay reset");
  assert.equal(metrics.videoSequenceGaps,before.videoSequenceGaps+1);
  assert.equal(metrics.videoDeltaDiscardedAfterGap,before.videoDeltaDiscardedAfterGap+2);
  assert.equal(metrics.videoKeyframeResyncs,before.videoKeyframeResyncs+1);
  await receiver.onEnvelope(inboundWire(7n,"alice","audio",false));
  let temporalTimestamp = 0n;
  const sendLayer = (tid: number, sequence: bigint, key = false, timestamp = ++temporalTimestamp) =>
    receiver.onEnvelope(inboundWire(sequence, "alice", "video", key, svcLayers[tid], timestamp));
  played.length = 0;
  await sendLayer(0, 1n, true);
  await sendLayer(2, 1n);
  await sendLayer(1, 1n);
  await assert.rejects(sendLayer(1, 1n), /replayed endpoint media frame/);
  await sendLayer(0, 2n);
  assert.deepEqual(played, [1n, 1n, 1n, 2n], "each layer has its own replay cursor");
  // An intentional subscription upgrade fences only the returned suffix.
  receiver.prepareReceiveTemporalUpgrade("alice", svcLayers[1]);
  await sendLayer(0, 3n);
  await sendLayer(1, 3n);
  await sendLayer(2, 2n);
  await sendLayer(0, 4n);
  assert.deepEqual(played.slice(4), [3n, 4n],
    "missing enhancement references never stop independently decodable base video");
  await assert.rejects(sendLayer(1, 3n), /replayed endpoint media frame/,
    "a fenced enhancement still advances the original authenticated replay cursor");
  await sendLayer(0, 5n, true);
  await sendLayer(1, 4n);
  await sendLayer(2, 3n);
  assert.deepEqual(played.slice(6), [5n, 4n, 3n], "verified base key restores enhancement without resetting replay");
  // A real upper layer gap must not block base or an unaffected lower layer,
  // even without any local subscription hint. A base gap still fences all.
  await sendLayer(2, 5n);
  await sendLayer(0, 6n);
  await sendLayer(1, 5n);
  assert.deepEqual(played.slice(9), [6n, 5n]);
  await sendLayer(0, 8n);
  await sendLayer(1, 6n);
  assert.deepEqual(played.slice(9), [6n, 5n], "actual base loss still blocks every dependent layer");
  await sendLayer(0, 9n, true);
  await sendLayer(1, 7n);
  assert.deepEqual(played.slice(11), [9n, 7n]);
  receiver.prepareReceiveTemporalUpgrade("alice", svcLayers[1]);
  await sendLayer(1, 8n);
  await sendLayer(0, 10n, true, temporalTimestamp - 1n);
  await sendLayer(1, 9n);
  assert.deepEqual(played.slice(13), [10n], "a delayed base reference cannot release a newer enhancement fence");
  await sendLayer(0, 11n, true);
  await sendLayer(1, 10n);
  assert.deepEqual(played.slice(14), [11n, 10n]);
  await receiver.stop();
}

// Closed DataChannel is transient backpressure, not a fatal crypto failure.
{
  const errors:string[]=[];
  const closed = new UcrPortableEndpointMediaAdapter({
    bridge:{seal_wire(){return Uint8Array.of(3);},open_wire(){return Uint8Array.of(2);},revoke(){}},
    producer:{
      async start(_sources,emit){
        await emit({mediaKind:"audio",streamId:"mic",timestamp:1n,
          keyframe:false,bytes:Uint8Array.of(4)});
      },stop(){}
    },
    consumer:{play(){},stop(){}},trustedKeys:{resolve(){return new Uint8Array(32);}},
    binding:{tenantId:"tenant",namespaceId:null,callId:"call",groupId:"group",
      cryptoEpoch:3n,negotiationRef:"current",negotiationGeneration:1n},
    authorizeFrame:()=>true,authorizePublish:()=>true,
    onError(error){errors.push((error as Error).message);}
  });
  await closed.start({...src,sendEnvelope(){
    const error=new Error("Encrypted media channel is not open") as Error & {code?:string};
    error.code="UCR_TRANSPORT_CHANNEL_CLOSED";
    throw error;
  }});
  assert.deepEqual(errors,[],"closed DC must not revoke the epoch signer");
  await closed.stop();
}

// Hidden tabs skip GPU decode, and old delta frames do not replay into visible video.
{
  const previousDocument=Object.getOwnPropertyDescriptor(globalThis,"document");
  const fakeDoc={hidden:true};
  Object.defineProperty(globalThis,"document",{configurable:true,value:fakeDoc});
  const counters=(globalThis as unknown as {__ucrVideoCounters:{
    hiddenRenderSkips:number;droppedStale:number;
  }}).__ucrVideoCounters;
  const skips=counters.hiddenRenderSkips;
  const hiddenConsumer=new UcrBrowserWebCodecsConsumer({
    videoCanvas:{width:0,height:0,getContext(){return {drawImage(){throw new Error("hidden draw");}};}} as unknown as HTMLCanvasElement
  });
  hiddenConsumer.play({mediaKind:"video",videoSourceKind:"camera",
    streamId:"hidden-skip",timestamp:1n,keyframe:true,bytes:Uint8Array.of(1,2)});
  assert.equal(counters.hiddenRenderSkips,skips+1,"hidden tab must not decode video");
  hiddenConsumer.stop();
  const codecKeys=["MediaStreamTrackProcessor","AudioEncoder","VideoEncoder",
    "AudioDecoder","VideoDecoder","EncodedAudioChunk","EncodedVideoChunk"] as const;
  const savedCodecs=codecKeys.map(key=>({key,original:Object.getOwnPropertyDescriptor(globalThis,key)}));
  for(const key of codecKeys){
    Object.defineProperty(globalThis,key,{configurable:true,writable:true,value:class{}});
  }
  Object.defineProperty(globalThis,"VideoDecoder",{
    configurable:true,writable:true,
    value:class {
      constructor(options:{output:(frame:{displayWidth:number;displayHeight:number;close():void})=>void}){
        this.output=options.output;
      }
      output:(frame:{displayWidth:number;displayHeight:number;close():void})=>void;
      configure(){}
      decode(){this.output({displayWidth:320,displayHeight:240,close(){}});}
      close(){}
    }
  });
  Object.defineProperty(globalThis,"EncodedVideoChunk",{
    configurable:true,writable:true,value:class{constructor(_input:unknown){}}
  });
  fakeDoc.hidden=false;
  const visibleConsumer=new UcrBrowserWebCodecsConsumer({
    videoCanvas:{width:0,height:0,getContext(){return {drawImage(){}};}} as unknown as HTMLCanvasElement
  });
  const before=counters.droppedStale;
  visibleConsumer.play({mediaKind:"video",videoSourceKind:"camera",
    streamId:"stale-drop",timestamp:1_000_000n,keyframe:true,bytes:Uint8Array.of(1,2)});
  visibleConsumer.play({mediaKind:"video",videoSourceKind:"camera",
    streamId:"stale-drop",timestamp:100n,keyframe:false,bytes:Uint8Array.of(1,2)});
  assert.ok(counters.droppedStale>before,"old delta must be dropped");
  visibleConsumer.stop();
  for(const {key,original} of savedCodecs){
    if(original)Object.defineProperty(globalThis,key,original);
    else delete (globalThis as Record<string,unknown>)[key];
  }
  if(previousDocument)Object.defineProperty(globalThis,"document",previousDocument);
  else delete (globalThis as {document?:unknown}).document;
}

// 180 s of bidirectional sealed media on the real portable adapter.
// Uses media-clock frames, not wall-clock and not physical A↔B evidence.
// The established epoch signer continues sequences; a new authenticated
// stream ID may start at 1 without colliding with an earlier replay cursor.
{
  const alicePlayed: string[] = [], bobPlayed: string[] = [];
  const binding = {tenantId: "tenant", namespaceId: null, callId: "call",
    groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
    negotiationGeneration: 1n};
  const envelope = (sequence: bigint, principalId: string,
    mediaKind: "audio" | "video", streamId: string) =>
    encodeSfuForwardEnvelopeWire({frame: {
      header: {
        tenantId: "tenant", namespaceId: null, callId: "call", groupId: "group",
        source: {principalId, kind: "person"}, sourceDeviceId: principalId + "-dev",
        streamId, negotiationRef: "current", negotiationGeneration: 1n,
        cryptoEpoch: 3n, cryptoStateRef: "state", cryptoSuite: "ucr.v1",
        headerVersion: 2, mediaKind, videoSourceKind: mediaKind === "video" ? "camera" : null,
        sequence, mediaTimestamp: sequence * 20_000n,
        keyframe: mediaKind === "video" && sequence % 15n === 1n,
      },
      nonce: new Uint8Array(24), ciphertext: Uint8Array.of(1),
      sourceSignature: {keyId: "trusted", algorithmId: "ed25519",
        algorithmVersion: 1, signature: new Uint8Array(64)},
    }});
  const peer = (played: string[]) => new UcrPortableEndpointMediaAdapter({
    bridge: {seal_wire() {return Uint8Array.of(1);},
      open_wire() {return Uint8Array.of(8);}, revoke() {}},
    producer: {start() {}, stop() {}},
    consumer: {play(_frame, header) {
      played.push(header.mediaKind + ":" + header.streamId + ":" + header.sequence.toString());
    }, stop() {}},
    trustedKeys: {resolve() {return new Uint8Array(32).fill(3);}},
    binding, authorizeFrame: () => true, authorizePublish: () => true,
  });
  const alice = peer(alicePlayed), bob = peer(bobPlayed);
  await alice.start({...src, sendEnvelope() {}});
  await bob.start({...src, sendEnvelope() {}});
  const audioFrames = 180 * 50, videoFrames = 180 * 5;
  for (let i = 1; i <= audioFrames; i++) {
    const sequence = BigInt(i);
    await bob.onEnvelope(envelope(sequence, "alice", "audio", "mic-a"));
    await alice.onEnvelope(envelope(sequence, "bob", "audio", "mic-b"));
    if (i % 10 === 0) {
      const vs = BigInt(i / 10);
      await bob.onEnvelope(envelope(vs, "alice", "video", "cam-a"));
      await alice.onEnvelope(envelope(vs, "bob", "video", "cam-b"));
    }
    if (i === 90 * 50) {
      await assert.rejects(bob.onEnvelope(envelope(sequence, "alice", "audio", "mic-a")),
        /replayed endpoint media frame/, "duplicate after 90 s must reject");
    }
  }
  assert.equal(alicePlayed.filter(row => row.startsWith("audio:")).length, audioFrames);
  assert.equal(bobPlayed.filter(row => row.startsWith("audio:")).length, audioFrames);
  assert.equal(alicePlayed.filter(row => row.startsWith("video:")).length, videoFrames);
  assert.equal(bobPlayed.filter(row => row.startsWith("video:")).length, videoFrames);
  await bob.onEnvelope(envelope(1n, "alice", "audio", "mic-a-rejoin"));
  assert.ok(bobPlayed.includes("audio:mic-a-rejoin:1"),
    "new authenticated stream must have separate replay cursor");
  await alice.stop();await bob.stop();
}

// Verify the inbound pipeline identifies authorization, key resolution, authenticated
// decryption and decoder/playout failures without exposing private exception strings.
for (const stage of ["RECEIVE_AUTHORIZATION", "SIGNING_KEY_RESOLUTION",
  "VERIFY_AND_DECRYPT", "DECODE_AND_PLAY"] as const) {
  const errors: string[] = [];
  const receiver = new UcrPortableEndpointMediaAdapter({
    bridge: {seal_wire() {return Uint8Array.of(1);},
      open_wire() {
        if (stage === "VERIFY_AND_DECRYPT") throw Error("private key material");
        return Uint8Array.of(8);
      }, revoke() {}},
    producer: {start() {}, stop() {}},
    consumer: {play() {
      if (stage === "DECODE_AND_PLAY") throw Error("private decoder detail");
    }, stop() {}},
    trustedKeys: {resolve() {
      if (stage === "SIGNING_KEY_RESOLUTION") throw Error("private trust detail");
      return new Uint8Array(32).fill(3);
    }},
    binding: {tenantId: "tenant", namespaceId: null, callId: "call",
      groupId: "group", cryptoEpoch: 3n, negotiationRef: "current",
      negotiationGeneration: 1n},
    authorizeFrame: () => stage !== "RECEIVE_AUTHORIZATION",
    authorizePublish: () => true,
    onError(error) {errors.push((error as Error).message);},
  });
  await receiver.start({...src, sendEnvelope() {}});
  await assert.rejects(receiver.onEnvelope(inboundWire(1n, "alice", "audio")));
  assert.deepEqual(errors, ["UCR_MEDIA_INBOUND_" + stage]);
  await receiver.stop();
}

// The only permitted default browser factory needs active canonical identity,
// locally held device signing seed, exact epoch and matching published signer.
// This is actual WASM media_bridge composition, not a second crypto function.
const canonicalBootstrap = {
  state: {
    crypto_epoch() { return 12n; },
    media_bridge(...args: unknown[]) {
      observedMediaBridgeArguments = args;
      return {
        revoke() { revokedMediaBridges++; },
        local_verifying_key: () => new Uint8Array(32).fill(7),
        seal_wire: () => new Uint8Array(1),
        open_wire: () => new Uint8Array(1),
      };
    },
  },
  claims: {tenantId: "tenant", namespaceId: null, callId: "call",
    participantId: "alice", participantKind: "person", deviceId: "device-a",
    sessionId: "session-a"},
  groupId: "group",
  loadWasm: async () => ({}),
} as const;
let observedMediaBridgeArguments: unknown[] = [];
let revokedMediaBridges = 0;
let canonicalMediaCurrent = true;
const canonicalAdmission = {
  sessionId: "session-a", deviceId: "device-a", participantId: "alice",
  principalKindCode: 1,
  binding: {tenantId: "tenant", namespaceId: null, callId: "call", groupId: "group",
    cryptoEpoch: 12n, negotiationRef: "live-negotiation",
    negotiationGeneration: 1n},
  signingKeyId: "canonical-signer", signingSeed: new Uint8Array(32).fill(9),
  trustedLocalVerifyingKey: new Uint8Array(32).fill(7),
  trustedKeys: {resolve: () => new Uint8Array(32).fill(7)},
  audioContext: {} as AudioContext,
  isCurrent() { return canonicalMediaCurrent; },
  authorizeFrame: () => true,
  authorizePublish: () => true,
};
const canonicalFactory = createUcrCanonicalBrowserMediaFactory(
  async () => canonicalAdmission,
);
const canonicalOptions = await canonicalFactory(canonicalBootstrap);
assert.equal(canonicalOptions.binding.cryptoEpoch, 12n);
assert.equal(observedMediaBridgeArguments[0], "call");
assert.equal(observedMediaBridgeArguments[1], "live-negotiation");
assert.equal(observedMediaBridgeArguments[2], 1n);
assert.equal(observedMediaBridgeArguments[3], "alice");
assert.equal(observedMediaBridgeArguments[4], 1);
assert.equal(observedMediaBridgeArguments[5], "canonical-signer");
assert.deepEqual(Array.from(observedMediaBridgeArguments[6] as Uint8Array),
  Array.from(new Uint8Array(32)), "only temporary signing seed is erased");
assert.ok(canonicalAdmission.signingSeed.every(b => b === 9),
  "canonical device key store remains unmodified");
assert.equal(await canonicalOptions.authorizePublish({} as any), true);
canonicalMediaCurrent = false;
assert.equal(await canonicalOptions.authorizePublish({} as any), false);
assert.equal(await canonicalOptions.authorizeFrame({} as any), false);
await assert.rejects(canonicalOptions.trustedKeys.resolve({} as any, "signer"),
  /authorization revoked/);
canonicalMediaCurrent = true;
// Revocation DURING an asynchronous trusted descriptor lookup must also abort
// decryption, not just revoke admission at the start of the lookup.
let finishKeyLookup: ((key: Uint8Array) => void) | undefined;
const delayedKey = new Promise<Uint8Array>(resolve => {finishKeyLookup = resolve;});
const midflightFactory = createUcrCanonicalBrowserMediaFactory(async () => ({
  ...canonicalAdmission,
  trustedKeys: {resolve: async () => delayedKey},
}));
const midflightOptions = await midflightFactory(canonicalBootstrap);
const lateKey = midflightOptions.trustedKeys.resolve({} as any, "source");
canonicalMediaCurrent = false;
finishKeyLookup?.(new Uint8Array(32).fill(7));
await assert.rejects(lateKey, /authorization revoked/,
  "revocation after trusted-key await must prevent crypto/decode");
canonicalMediaCurrent = true;
await assert.rejects(
  createUcrCanonicalBrowserMediaFactory(async () => ({
    ...canonicalAdmission, binding: {...canonicalAdmission.binding, cryptoEpoch: 13n},
  }))(canonicalBootstrap),
  /MLS epoch differs/,
);
const revokedBeforeMismatchedSigner = revokedMediaBridges;
await assert.rejects(
  createUcrCanonicalBrowserMediaFactory(async () => ({
    ...canonicalAdmission, trustedLocalVerifyingKey: new Uint8Array(32).fill(3),
  }))(canonicalBootstrap),
  /endpoint signer differs/,
);
assert.equal(revokedMediaBridges, revokedBeforeMismatchedSigner + 1,
  "misbound signer must retire the Rust bridge");
await assert.rejects(
  createUcrCanonicalBrowserMediaFactory(async () => ({
    ...canonicalAdmission, sessionId: "different-session",
  }))(canonicalBootstrap),
  /canonical device signing, media binding or authorization incomplete/,
);

// Cancelling an installed but unstarted adapter must irreversibly retire the
// signer. A cancelled installer must never leave a usable MLS media epoch.
let prestartRevoked = 0;
const unstarted = new UcrPortableEndpointMediaAdapter({
  bridge: {...crypto, revoke() {prestartRevoked++;}},
  producer: {start() {}, stop() {}},
  consumer: {play() {}, stop() {}},
  trustedKeys: {resolve() {return new Uint8Array(32).fill(7);}},
  binding: {tenantId: "tenant", namespaceId: null, callId: "call",
    groupId: "group", cryptoEpoch: 12n, negotiationRef: "n",
    negotiationGeneration: 1n},
  authorizeFrame: () => true, authorizePublish: () => true,
});
await unstarted.stop();
assert.equal(prestartRevoked, 1, "unstarted adapter signer must be revoked");
await assert.rejects(unstarted.start({...src, sendEnvelope() {}}),
  /endpoint media bridge retired/);

console.log("UCR_ENDPOINT_E2EE_TYPESCRIPT_OK");
