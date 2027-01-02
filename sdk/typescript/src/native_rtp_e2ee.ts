/**
 * PROTOTYPE (server flag `UCR_MEDIA_TRANSPORT=rtp`, default OFF): canonical
 * endpoint E2EE applied to native WebRTC RTP media through encoded transforms.
 *
 * Every encoded audio/video frame is sealed by the SAME endpoint adapter as
 * the DataChannel path (MLS exporter key inside WASM, device signature,
 * per-stream sequence, canonical publish authorization) BEFORE the browser
 * packetizes it, and opened with the same binding, signing-key, signature
 * and anti-replay checks after the browser reassembles it. SRTP remains as
 * hop-by-hop protection; the SFU only ever relays ciphertext.
 *
 * Fail closed: no endpoint adapter / failed seal => the frame is dropped,
 * never sent in plaintext. Failed open/tamper/replay => the frame is dropped.
 *
 * Payload layout (VP8 only): [clear VP8 payload header copy: 10 bytes on a
 * keyframe, 3 on a delta][UCR sealed frame of the WHOLE encoded frame]. The
 * clear copy lets the browser packetizer/depacketizer and keyframe detection
 * work; the receiver accepts the frame only if the authenticated plaintext
 * starts with exactly the same bytes. Opus frames carry no clear bytes.
 *
 * Compact wire (header compression, NOT a new crypto format): the UCR sealed
 * frame is either the canonical `UCRE2EE1` envelope (first byte 0x55) or a
 * compact form that omits the per-stream context the receiver already holds
 * from an earlier AUTHENTICATED canonical frame of the same stream:
 *   [0xA0 | keyframe][ctx id: 8 = SHA-256(stream context)[0..8]]
 *   [cryptoEpoch varint][sequence varint][mediaTimestamp varint]
 *   [nonce 24][ciphertext incl. AEAD tag][Ed25519 signature 64]
 * The receiver rebuilds the exact canonical envelope and runs the unchanged
 * open path (binding, signing key, signature, AEAD, anti-replay), so a wrong
 * or forged context can only fail closed. Contexts are learned only from
 * canonical frames that opened successfully. The sender emits a canonical
 * frame for every keyframe, whenever the context changes (epoch/state/key
 * rotation), for the first UCR_NATIVE_RTP_CANONICAL_AFTER_CHANGE audio frames
 * of a context and then at least every UCR_NATIVE_RTP_AUDIO_FULL_EVERY audio
 * frames; everything else is compact.
 */
export interface UcrNativeRtpE2eeEndpoint {
  sealForNativeRtp(frame: {
    mediaKind: "audio" | "video";
    videoSourceKind?: "camera" | "screen_share";
    streamId: string;
    timestamp: bigint;
    keyframe: boolean;
    bytes: Uint8Array;
  }): Promise<Uint8Array | null>;
  openFromNativeRtp(wire: Uint8Array): Promise<Uint8Array | null>;
}

/**
 * r11: native RTP route of one transceiver. "screen" is a SEPARATE video
 * sender (own SSRC/track/transceiver) for screen share: sealed by the same
 * WASM endpoint with video source kind `screen_share`, its own stream id and
 * anti-replay window, and rejected on the camera route (and vice versa).
 */
export type UcrNativeRtpRoute = "audio" | "video" | "screen";
export function ucrNativeRtpRouteMediaKind(route: UcrNativeRtpRoute): "audio" | "video" {
  return route === "audio" ? "audio" : "video";
}
function routeSource(route: UcrNativeRtpRoute): "camera" | "screen_share" | undefined {
  return route === "audio" ? undefined : route === "screen" ? "screen_share" : "camera";
}
function routeStreamId(route: UcrNativeRtpRoute): string {
  return route === "audio" ? "rtp-microphone" : route === "screen" ? "rtp-screen" : "rtp-camera";
}

import {
  decodeSfuForwardEnvelopeWire,
  encodeSfuForwardEnvelopeWire,
  SFU_FORWARD_WIRE_MAGIC,
  type SfuForwardEnvelopeWire,
} from "./sfu_forward_wire.ts";

interface EncodedFrameLike {
  data: ArrayBuffer;
  type?: string;
  timestamp?: number;
  getMetadata?(): {rtpTimestamp?: number};
}
interface EncodedStreamsLike {
  readable: ReadableStream<EncodedFrameLike>;
  writable: WritableStream<EncodedFrameLike>;
}
interface TransceiverLike {
  mid?: string | null;
  sender: object;
  receiver: {track?: {kind?: string} | null};
}

export const ucrNativeRtpE2eeCounters = {
  sealedAudio: 0, sealedVideo: 0, sealDropped: 0, noEndpointDropped: 0,
  openedAudio: 0, openedVideo: 0, openRejected: 0, clearPrefixMismatch: 0,
  sealedBytes: 0, plainBytes: 0, sealedCompact: 0, sealedCanonical: 0,
  openedCompact: 0, compactUnknownContext: 0,
  // r11 screen-share route (subset of sealedVideo/openedVideo).
  sealedScreen: 0, openedScreen: 0, lastScreenOpenAt: 0,
  // Content-free pipeline health (counts and local clock only): an encoder
  // that stops emitting frames, or a transform that stops completing, is
  // visible in a dump without any network capture.
  sealInFlight: 0, sealInFlightMax: 0, sealMaxMs: 0,
  openInFlight: 0, openInFlightMax: 0, openMaxMs: 0,
  lastSealAt: 0, lastOpenAt: 0, lastAuthenticatedOpenAt: 0,
  sendStalls: 0, maxSendGapMs: 0, recvStalls: 0, maxRecvGapMs: 0,
  // Audio-only E2EE cost and per-window timing. The *Window* fields are
  // maxima since the native RTP health owner last read and reset them (one
  // health window), so a dump shows recurring transform delay, not only the
  // session maximum. Slow = a step longer than one 20 ms voice frame.
  sealedAudioBytes: 0, plainAudioBytes: 0,
  audioSealWindowMaxMs: 0, audioOpenWindowMaxMs: 0, audioRecvGapWindowMaxMs: 0,
  audioSealSlow: 0, audioOpenSlow: 0,
};
/** One voice frame; a transform step longer than this delays playout. */
const UCR_NATIVE_RTP_AUDIO_FRAME_MS = 20;
/** A gap between consecutive frames of one kind longer than this is a stall
 * (audio is continuous at 50 frames/s; video at least ~1 frame/s). */
export const UCR_NATIVE_RTP_STALL_MS = 1_000;
function noteGap(lastFrameAt: Map<string, number>, key: string, now: number, send: boolean): void {
  const last = lastFrameAt.get(key);
  lastFrameAt.set(key, now);
  if (last === undefined) return;
  const gap = now - last;
  const c = ucrNativeRtpE2eeCounters;
  if (!send && key === "r:audio" && gap > c.audioRecvGapWindowMaxMs) c.audioRecvGapWindowMaxMs = Math.round(gap);
  if (send) {
    if (gap > c.maxSendGapMs) c.maxSendGapMs = Math.round(gap);
    if (gap > UCR_NATIVE_RTP_STALL_MS) c.sendStalls++;
  } else {
    if (gap > c.maxRecvGapMs) c.maxRecvGapMs = Math.round(gap);
    if (gap > UCR_NATIVE_RTP_STALL_MS) c.recvStalls++;
  }
}
/** Measures one transform step; never changes its result. */
export async function ucrTimedNativeRtpStep<T>(
  send: boolean, kind: UcrNativeRtpRoute, step: () => Promise<T>, lastFrameAt: Map<string, number>,
): Promise<T> {
  const c = ucrNativeRtpE2eeCounters;
  const started = performance.now();
  noteGap(lastFrameAt, (send ? "s:" : "r:") + kind, started, send);
  if (send) { c.sealInFlight++; c.sealInFlightMax = Math.max(c.sealInFlightMax, c.sealInFlight); }
  else { c.openInFlight++; c.openInFlightMax = Math.max(c.openInFlightMax, c.openInFlight); }
  try {
    return await step();
  } finally {
    const ms = Math.round(performance.now() - started);
    if (send) { c.sealInFlight--; c.sealMaxMs = Math.max(c.sealMaxMs, ms); c.lastSealAt = Date.now(); }
    else { c.openInFlight--; c.openMaxMs = Math.max(c.openMaxMs, ms); c.lastOpenAt = Date.now(); }
    if (kind === "audio") {
      if (send) {
        c.audioSealWindowMaxMs = Math.max(c.audioSealWindowMaxMs, ms);
        if (ms > UCR_NATIVE_RTP_AUDIO_FRAME_MS) c.audioSealSlow++;
      } else {
        c.audioOpenWindowMaxMs = Math.max(c.audioOpenWindowMaxMs, ms);
        if (ms > UCR_NATIVE_RTP_AUDIO_FRAME_MS) c.audioOpenSlow++;
      }
    }
  }
}
(globalThis as unknown as {__ucrNativeRtpE2ee?: typeof ucrNativeRtpE2eeCounters})
  .__ucrNativeRtpE2ee = ucrNativeRtpE2eeCounters;

/** VP8 payload header bytes the browser RTP layer must read (RFC 7741 §4.3). */
export function ucrVp8ClearBytes(keyframe: boolean): number {
  return keyframe ? 10 : 3;
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function rtpTimestamp(frame: EncodedFrameLike): bigint {
  const value = frame.getMetadata?.().rtpTimestamp ?? frame.timestamp ?? 0;
  return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : 0n;
}

/** Audio canonical refresh: at most this many frames (20 ms each) until a
 * receiver that missed the previous canonical frame can open compact audio. */
export const UCR_NATIVE_RTP_AUDIO_FULL_EVERY = 15;
/** Canonical frames sent right after a context change (stream start, epoch
 * or key rotation), so receivers whose transforms start a little later
 * learn the context without waiting for the periodic refresh. */
export const UCR_NATIVE_RTP_CANONICAL_AFTER_CHANGE = 10;
const COMPACT_MARKER = 0xa0;
const CANONICAL_FIRST_BYTE = SFU_FORWARD_WIRE_MAGIC.charCodeAt(0);
const CTX_BYTES = 8;
const NONCE_BYTES = 24;
const SIGNATURE_BYTES = 64;
const MAX_CONTEXTS = 64;

type Header = SfuForwardEnvelopeWire["frame"]["header"];
interface StreamContext { readonly header: Header; readonly keyId: string }
interface SendState { ctxKey: string; ctxId: Uint8Array; sinceFull: number; sent: number }
interface WireState {
  readonly send: Map<UcrNativeRtpRoute, SendState>;
  readonly contexts: Map<string, StreamContext>;
}
const wireStates = new WeakMap<object, WireState>();
function wireState(endpoint: object): WireState {
  let state = wireStates.get(endpoint);
  if (!state) {
    state = {send: new Map(), contexts: new Map()};
    wireStates.set(endpoint, state);
  }
  return state;
}

/** Everything in the canonical envelope that is constant per stream context. */
function contextKey(envelope: SfuForwardEnvelopeWire): string {
  const h = envelope.frame.header;
  return JSON.stringify([h.headerVersion, h.tenantId, h.namespaceId, h.callId, h.groupId,
    h.streamId, h.source.kind, h.source.principalId, h.sourceDeviceId, h.negotiationRef,
    h.negotiationGeneration.toString(), h.cryptoEpoch.toString(), h.cryptoStateRef,
    h.cryptoSuite, h.mediaKind, h.videoSourceKind, envelope.frame.sourceSignature.keyId]);
}

async function contextId(key: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(key));
  return new Uint8Array(digest, 0, CTX_BYTES);
}

function hex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

function putVarint(out: number[], value: bigint): void {
  if (value < 0n) throw new Error("negative varint");
  do {
    let byte = Number(value & 0x7fn);
    value >>= 7n;
    if (value > 0n) byte |= 0x80;
    out.push(byte);
  } while (value > 0n);
}

function getVarint(bytes: Uint8Array, at: {i: number}): bigint {
  let value = 0n;
  for (let shift = 0n; shift < 64n; shift += 7n) {
    if (at.i >= bytes.length) throw new Error("truncated varint");
    const byte = bytes[at.i++];
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      if (value > 0xffff_ffff_ffff_ffffn) throw new Error("varint overflow");
      return value;
    }
  }
  throw new Error("varint too long");
}

/** Canonical sealed wire -> wire to put on RTP (canonical or compact). */
export async function ucrCompactNativeRtpWire(
  endpoint: object, kind: UcrNativeRtpRoute, canonical: Uint8Array,
): Promise<Uint8Array> {
  const envelope = decodeSfuForwardEnvelopeWire(canonical);
  const state = wireState(endpoint);
  const key = contextKey(envelope);
  let send = state.send.get(kind);
  const changed = !send || send.ctxKey !== key;
  if (!send || changed) {
    send = {ctxKey: key, ctxId: await contextId(key), sinceFull: 0, sent: 0};
    state.send.set(kind, send);
  }
  const frame = envelope.frame;
  send.sent++;
  const full = changed || frame.header.keyframe ||
    (kind === "audio" && send.sent <= UCR_NATIVE_RTP_CANONICAL_AFTER_CHANGE) ||
    (kind === "audio" && send.sinceFull >= UCR_NATIVE_RTP_AUDIO_FULL_EVERY - 1);
  if (full) {
    send.sinceFull = 0;
    ucrNativeRtpE2eeCounters.sealedCanonical++;
    return canonical;
  }
  send.sinceFull++;
  const head: number[] = [COMPACT_MARKER | (frame.header.keyframe ? 1 : 0), ...send.ctxId];
  putVarint(head, frame.header.cryptoEpoch);
  putVarint(head, frame.header.sequence);
  putVarint(head, frame.header.mediaTimestamp);
  const signature = frame.sourceSignature.signature;
  const out = new Uint8Array(head.length + NONCE_BYTES + frame.ciphertext.length + SIGNATURE_BYTES);
  out.set(head, 0);
  out.set(frame.nonce, head.length);
  out.set(frame.ciphertext, head.length + NONCE_BYTES);
  out.set(signature, head.length + NONCE_BYTES + frame.ciphertext.length);
  ucrNativeRtpE2eeCounters.sealedCompact++;
  return out;
}

/** RTP wire -> canonical envelope bytes for the unchanged open path, or
 * null when a compact frame references no authenticated context. */
export function ucrExpandNativeRtpWire(endpoint: object, wire: Uint8Array): Uint8Array | null {
  if (wire.length === 0) return null;
  if (wire[0] === CANONICAL_FIRST_BYTE) return wire;
  if ((wire[0] & 0xfe) !== COMPACT_MARKER) return null;
  const min = 1 + CTX_BYTES + 3 + NONCE_BYTES + SIGNATURE_BYTES;
  if (wire.length <= min) return null;
  const context = wireState(endpoint).contexts.get(hex(wire.subarray(1, 1 + CTX_BYTES)));
  if (!context) {
    ucrNativeRtpE2eeCounters.compactUnknownContext++;
    return null;
  }
  const at = {i: 1 + CTX_BYTES};
  const cryptoEpoch = getVarint(wire, at);
  const sequence = getVarint(wire, at);
  const mediaTimestamp = getVarint(wire, at);
  const cipherEnd = wire.length - SIGNATURE_BYTES;
  if (at.i + NONCE_BYTES >= cipherEnd) return null;
  const envelope: SfuForwardEnvelopeWire = {
    frame: {
      header: {...context.header, cryptoEpoch, sequence, mediaTimestamp,
        keyframe: (wire[0] & 1) === 1},
      nonce: wire.slice(at.i, at.i + NONCE_BYTES),
      ciphertext: wire.slice(at.i + NONCE_BYTES, cipherEnd),
      sourceSignature: {keyId: context.keyId, algorithmId: "ed25519", algorithmVersion: 1,
        signature: wire.slice(cipherEnd)},
    },
  };
  return encodeSfuForwardEnvelopeWire(envelope);
}

/** Remember the stream context of a canonical frame that ALREADY opened
 * (authenticated) so later compact frames of that stream can be rebuilt. */
async function learnContext(endpoint: object, canonical: Uint8Array): Promise<void> {
  const envelope = decodeSfuForwardEnvelopeWire(canonical);
  const id = hex(await contextId(contextKey(envelope)));
  const contexts = wireState(endpoint).contexts;
  contexts.delete(id);
  if (contexts.size >= MAX_CONTEXTS) {
    const oldest = contexts.keys().next().value;
    if (oldest !== undefined) contexts.delete(oldest);
  }
  contexts.set(id, {header: envelope.frame.header, keyId: envelope.frame.sourceSignature.keyId});
}

/** Seal one outgoing encoded frame. Returns the new payload or null (drop). */
export async function ucrSealNativeRtpFrame(
  endpoint: UcrNativeRtpE2eeEndpoint | null, route: UcrNativeRtpRoute, frame: EncodedFrameLike,
): Promise<ArrayBuffer | null> {
  if (!endpoint) { ucrNativeRtpE2eeCounters.noEndpointDropped++; return null; }
  const kind = ucrNativeRtpRouteMediaKind(route);
  const data = new Uint8Array(frame.data);
  if (data.length === 0) return null;
  const keyframe = kind === "video" && frame.type === "key";
  const clear = kind === "video" ? ucrVp8ClearBytes(keyframe) : 0;
  if (data.length < clear) { ucrNativeRtpE2eeCounters.sealDropped++; return null; }
  const wire = await endpoint.sealForNativeRtp({
    mediaKind: kind,
    videoSourceKind: routeSource(route),
    streamId: routeStreamId(route),
    timestamp: rtpTimestamp(frame),
    keyframe,
    bytes: data,
  });
  if (!(wire instanceof Uint8Array) || wire.length === 0) {
    ucrNativeRtpE2eeCounters.sealDropped++;
    return null;
  }
  let onRtp: Uint8Array;
  try {
    onRtp = await ucrCompactNativeRtpWire(endpoint, route, wire);
  } catch {
    ucrNativeRtpE2eeCounters.sealDropped++;
    return null;
  }
  const out = new Uint8Array(clear + onRtp.length);
  out.set(data.subarray(0, clear), 0);
  out.set(onRtp, clear);
  if (kind === "audio") {
    ucrNativeRtpE2eeCounters.sealedAudio++;
    ucrNativeRtpE2eeCounters.sealedAudioBytes += out.length;
    ucrNativeRtpE2eeCounters.plainAudioBytes += data.length;
  } else {
    ucrNativeRtpE2eeCounters.sealedVideo++;
    if (route === "screen") ucrNativeRtpE2eeCounters.sealedScreen++;
  }
  ucrNativeRtpE2eeCounters.sealedBytes += out.length;
  ucrNativeRtpE2eeCounters.plainBytes += data.length;
  return out.buffer;
}

/** Open one received frame. Returns the authenticated plaintext or null (drop). */
export async function ucrOpenNativeRtpFrame(
  endpoint: UcrNativeRtpE2eeEndpoint | null, route: UcrNativeRtpRoute, frame: EncodedFrameLike,
): Promise<ArrayBuffer | null> {
  if (!endpoint) { ucrNativeRtpE2eeCounters.noEndpointDropped++; return null; }
  const kind = ucrNativeRtpRouteMediaKind(route);
  const data = new Uint8Array(frame.data);
  const clear = kind === "video" ? ucrVp8ClearBytes(frame.type === "key") : 0;
  if (data.length <= clear) { ucrNativeRtpE2eeCounters.openRejected++; return null; }
  const onRtp = data.slice(clear);
  let canonical: Uint8Array | null;
  try { canonical = ucrExpandNativeRtpWire(endpoint, onRtp); } catch { canonical = null; }
  if (!canonical) { ucrNativeRtpE2eeCounters.openRejected++; return null; }
  // Reject cross-kind AND cross-source (camera <-> screen) substitution
  // before the canonical replay reservation.
  try {
    const header = decodeSfuForwardEnvelopeWire(canonical).frame.header;
    if (header.mediaKind !== kind || (kind === "video" && header.videoSourceKind !== routeSource(route))) return null;
  } catch { return null; }
  const plain = await endpoint.openFromNativeRtp(canonical);
  if (!(plain instanceof Uint8Array)) { ucrNativeRtpE2eeCounters.openRejected++; return null; }
  if (clear && (plain.length < clear || !sameBytes(plain.subarray(0, clear), data.subarray(0, clear)))) {
    ucrNativeRtpE2eeCounters.clearPrefixMismatch++;
    return null;
  }
  if (canonical === onRtp) {
    // Only a fully accepted canonical frame may define a compact context.
    try { await learnContext(endpoint, canonical); } catch { /* compact frames stay unopenable */ }
  } else {
    ucrNativeRtpE2eeCounters.openedCompact++;
  }
  if (kind === "audio") ucrNativeRtpE2eeCounters.openedAudio++;
  else ucrNativeRtpE2eeCounters.openedVideo++;
  ucrNativeRtpE2eeCounters.lastAuthenticatedOpenAt = Date.now();
  if (route === "screen") {
    ucrNativeRtpE2eeCounters.openedScreen++;
    ucrNativeRtpE2eeCounters.lastScreenOpenAt = ucrNativeRtpE2eeCounters.lastAuthenticatedOpenAt;
  }
  return plain.byteOffset === 0 && plain.byteLength === plain.buffer.byteLength
    ? plain.buffer as ArrayBuffer : plain.slice().buffer;
}

// Cryptographic completion above is diagnostic, not proof that the current
// physical PeerConnection accepted a frame. Only its installed pipe records
// the following counters after the exact endpoint check and successful enqueue.
type NativeRtpPeerProgress = {
  openedAudio: number; openedCamera: number; openedScreen: number;
  sealedAudio: number; sealedCamera: number; sealedScreen: number;
  sealedAudioBytes: number; plainAudioBytes: number;
  lastAuthenticatedAudioOpenAt: number; lastAuthenticatedCameraOpenAt: number;
  lastAuthenticatedOpenAt: number;
};
function newPeerProgress(): NativeRtpPeerProgress {
  return {openedAudio:0,openedCamera:0,openedScreen:0,sealedAudio:0,sealedCamera:0,sealedScreen:0,
    sealedAudioBytes:0,plainAudioBytes:0,lastAuthenticatedAudioOpenAt:0,lastAuthenticatedCameraOpenAt:0,
    lastAuthenticatedOpenAt:0};
}
// Per-physical-peer, per-route observation window. Aggregate crypto timing
// is diagnostic only: a retired transform or a previous ICE epoch cannot
// veto the current camera or write into its controller's timing window.
function createPeerAudioTiming(endpoint:()=>UcrNativeRtpE2eeEndpoint|null, observationScope?:()=>unknown) {
  let owner: UcrNativeRtpE2eeEndpoint|null = null, scope: unknown;
  let lastReceiveAt: number|null = null;
  let samples=0, sealMaxMs=0, openMaxMs=0, recvGapMaxMs=0;
  function resetWindow(){samples=sealMaxMs=openMaxMs=recvGapMaxMs=0;}
  function sync(){
    const active=endpoint(), currentScope=observationScope?.();
    if(active!==owner||currentScope!==scope){
      owner=active;scope=currentScope;lastReceiveAt=null;resetWindow();
    }
  }
  return {
    begin(send:boolean, captured:UcrNativeRtpE2eeEndpoint|null, capturedScope:unknown, at:number){
      sync();
      if(!captured||captured!==owner||capturedScope!==scope)return;
      if(!send){
        if(lastReceiveAt!==null)recvGapMaxMs=Math.max(recvGapMaxMs,Math.round(at-lastReceiveAt));
        lastReceiveAt=at;
      }
    },
    complete(send:boolean,captured:UcrNativeRtpE2eeEndpoint|null,capturedScope:unknown,started:number){
      sync();
      if(!captured||captured!==owner||capturedScope!==scope)return;
      const duration=Math.max(0,Math.round(performance.now()-started));
      samples++;
      if(send)sealMaxMs=Math.max(sealMaxMs,duration);
      else openMaxMs=Math.max(openMaxMs,duration);
    },
    take(){
      sync();
      if(!owner||!samples)return null;
      const window=Object.freeze({sealMaxMs,openMaxMs,recvGapMaxMs});
      resetWindow();
      return window;
    },
  };
}
function pipe(
  streams: EncodedStreamsLike, kind: UcrNativeRtpRoute,
  send: boolean, endpoint: () => UcrNativeRtpE2eeEndpoint | null,
  lastFrameAt: Map<string, number>, progress: NativeRtpPeerProgress,
  audioTiming: ReturnType<typeof createPeerAudioTiming>,
  onCamera?: (type: "key" | "delta" | "unknown") => void,
  observationScope?: () => unknown,
): void {
  void streams.readable.pipeThrough(new TransformStream<EncodedFrameLike, EncodedFrameLike>({
    async transform(frame, controller) {
      const owner = endpoint();
      const scope=observationScope?.();
      const started=performance.now();
      if(kind==="audio")audioTiming.begin(send,owner,scope,started);
      const plainBytes = frame.data.byteLength;
      let payload: ArrayBuffer | null = null;
      try {
        payload = await ucrTimedNativeRtpStep(send, kind, () => send
          ? ucrSealNativeRtpFrame(owner, kind, frame)
          : ucrOpenNativeRtpFrame(owner, kind, frame), lastFrameAt);
      } catch { payload = null; }
      if(kind==="audio")audioTiming.complete(send,owner,scope,started);
      // The ownership check must be at the final synchronous enqueue boundary,
      // not inside an earlier awaited step. Old physical legs cannot report
      // current progress even when their cryptographic operation completed.
      if (!payload || !owner || endpoint() !== owner) return;
      frame.data = payload;
      controller.enqueue(frame);
      // A same-peer ICE renegotiation may have advanced while this transform
      // was pending. The authenticated frame is allowed to play, but is not
      // evidence for the fresh route's recovery.
      if(observationScope&&observationScope()!==scope)return;
      if (send) {
        if (kind === "audio") {
          progress.sealedAudio++;
          progress.sealedAudioBytes += payload.byteLength;
          progress.plainAudioBytes += plainBytes;
        } else if (kind === "screen") progress.sealedScreen++;
        else progress.sealedCamera++;
      } else {
        const at = Date.now();
        progress.lastAuthenticatedOpenAt = at;
        if (kind === "audio") {
          progress.openedAudio++;
          progress.lastAuthenticatedAudioOpenAt = at;
        } else if (kind === "screen") progress.openedScreen++;
        else {
          progress.openedCamera++;
          progress.lastAuthenticatedCameraOpenAt = at;
          try { onCamera?.(frame.type === "key" ? "key" : frame.type === "delta" ? "delta" : "unknown"); }
          catch { /* an observation must never drop an accepted frame */ }
        }
      }
    },
  })).pipeTo(streams.writable).catch(() => { /* peer closed */ });
}
/**
 * Install sender AND receiver transforms on every audio/video transceiver of
 * a peer created with `{encodedInsertableStreams: true}` BEFORE any track is
 * attached. Chrome/Edge path (createEncodedStreams); Safari/Firefox need the
 * RTCRtpScriptTransform worker variant (see EVAL_RU.md), not implemented here.
 */
export function installUcrNativeRtpE2ee(
  peer: {getTransceivers(): TransceiverLike[]},
  endpoint: () => UcrNativeRtpE2eeEndpoint | null,
  // r11: the m-line (mid) the server offered for the separate screen-share
  // sender; that transceiver uses the "screen" route, never the camera's.
  options: {screenMid?: string | null; onAuthenticatedCameraFrame?: (type: "key" | "delta" | "unknown") => void; observationScope?: () => unknown} = {},
): number {
  let installed = 0;
  const lastFrameAt = new Map<string, number>();
  const progress = newPeerProgress();
  const audioTiming=createPeerAudioTiming(endpoint,options.observationScope);
  Object.defineProperty(peer,"__ucrTakeNativeRtpTiming",{
    value:()=>audioTiming.take(),configurable:false,writable:false,
  });
  Object.defineProperty(peer,"__ucrReadNativeRtpProgress",{
    value:()=>Object.freeze({...progress}),configurable:false,writable:false,
  });
  for (const transceiver of peer.getTransceivers()) {
    const trackKind = transceiver.receiver.track?.kind;
    if (trackKind !== "audio" && trackKind !== "video") continue;
    const kind: UcrNativeRtpRoute = trackKind === "video" && options.screenMid != null &&
      transceiver.mid === options.screenMid ? "screen" : trackKind;
    const sender = transceiver.sender as {createEncodedStreams?: () => EncodedStreamsLike};
    const receiver = transceiver.receiver as {createEncodedStreams?: () => EncodedStreamsLike};
    if (typeof sender.createEncodedStreams !== "function" ||
        typeof receiver.createEncodedStreams !== "function") {
      throw new Error("native E2EE RTP requires encoded transforms; refusing plaintext RTP");
    }
    pipe(sender.createEncodedStreams(), kind, true, endpoint, lastFrameAt, progress, audioTiming, undefined, options.observationScope);
    pipe(receiver.createEncodedStreams(), kind, false, endpoint, lastFrameAt, progress, audioTiming, options.onAuthenticatedCameraFrame, options.observationScope);
    installed++;
  }
  return installed;
}
