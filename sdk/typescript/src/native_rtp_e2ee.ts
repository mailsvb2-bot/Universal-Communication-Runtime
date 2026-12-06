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
  sender: object;
  receiver: {track?: {kind?: string} | null};
}

export const ucrNativeRtpE2eeCounters = {
  sealedAudio: 0, sealedVideo: 0, sealDropped: 0, noEndpointDropped: 0,
  openedAudio: 0, openedVideo: 0, openRejected: 0, clearPrefixMismatch: 0,
  sealedBytes: 0, plainBytes: 0,
};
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

/** Seal one outgoing encoded frame. Returns the new payload or null (drop). */
export async function ucrSealNativeRtpFrame(
  endpoint: UcrNativeRtpE2eeEndpoint | null, kind: "audio" | "video", frame: EncodedFrameLike,
): Promise<ArrayBuffer | null> {
  if (!endpoint) { ucrNativeRtpE2eeCounters.noEndpointDropped++; return null; }
  const data = new Uint8Array(frame.data);
  if (data.length === 0) return null;
  const keyframe = kind === "video" && frame.type === "key";
  const clear = kind === "video" ? ucrVp8ClearBytes(keyframe) : 0;
  if (data.length < clear) { ucrNativeRtpE2eeCounters.sealDropped++; return null; }
  const wire = await endpoint.sealForNativeRtp({
    mediaKind: kind,
    videoSourceKind: kind === "video" ? "camera" : undefined,
    streamId: kind === "video" ? "rtp-camera" : "rtp-microphone",
    timestamp: rtpTimestamp(frame),
    keyframe,
    bytes: data,
  });
  if (!(wire instanceof Uint8Array) || wire.length === 0) {
    ucrNativeRtpE2eeCounters.sealDropped++;
    return null;
  }
  const out = new Uint8Array(clear + wire.length);
  out.set(data.subarray(0, clear), 0);
  out.set(wire, clear);
  if (kind === "audio") ucrNativeRtpE2eeCounters.sealedAudio++;
  else ucrNativeRtpE2eeCounters.sealedVideo++;
  ucrNativeRtpE2eeCounters.sealedBytes += out.length;
  ucrNativeRtpE2eeCounters.plainBytes += data.length;
  return out.buffer;
}

/** Open one received frame. Returns the authenticated plaintext or null (drop). */
export async function ucrOpenNativeRtpFrame(
  endpoint: UcrNativeRtpE2eeEndpoint | null, kind: "audio" | "video", frame: EncodedFrameLike,
): Promise<ArrayBuffer | null> {
  if (!endpoint) { ucrNativeRtpE2eeCounters.noEndpointDropped++; return null; }
  const data = new Uint8Array(frame.data);
  const clear = kind === "video" ? ucrVp8ClearBytes(frame.type === "key") : 0;
  if (data.length <= clear) { ucrNativeRtpE2eeCounters.openRejected++; return null; }
  const plain = await endpoint.openFromNativeRtp(data.slice(clear));
  if (!(plain instanceof Uint8Array)) { ucrNativeRtpE2eeCounters.openRejected++; return null; }
  if (clear && (plain.length < clear || !sameBytes(plain.subarray(0, clear), data.subarray(0, clear)))) {
    ucrNativeRtpE2eeCounters.clearPrefixMismatch++;
    return null;
  }
  if (kind === "audio") ucrNativeRtpE2eeCounters.openedAudio++;
  else ucrNativeRtpE2eeCounters.openedVideo++;
  return plain.byteOffset === 0 && plain.byteLength === plain.buffer.byteLength
    ? plain.buffer as ArrayBuffer : plain.slice().buffer;
}

function pipe(
  streams: EncodedStreamsLike, kind: "audio" | "video",
  step: (frame: EncodedFrameLike) => Promise<ArrayBuffer | null>,
): void {
  void streams.readable.pipeThrough(new TransformStream<EncodedFrameLike, EncodedFrameLike>({
    async transform(frame, controller) {
      let payload: ArrayBuffer | null = null;
      try { payload = await step(frame); } catch { payload = null; }
      if (!payload) return;
      frame.data = payload;
      controller.enqueue(frame);
    },
  })).pipeTo(streams.writable).catch(() => { /* peer closed */ });
  void kind;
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
): number {
  let installed = 0;
  for (const transceiver of peer.getTransceivers()) {
    const kind = transceiver.receiver.track?.kind;
    if (kind !== "audio" && kind !== "video") continue;
    const sender = transceiver.sender as {createEncodedStreams?: () => EncodedStreamsLike};
    const receiver = transceiver.receiver as {createEncodedStreams?: () => EncodedStreamsLike};
    if (typeof sender.createEncodedStreams !== "function" ||
        typeof receiver.createEncodedStreams !== "function") {
      throw new Error("native E2EE RTP requires encoded transforms; refusing plaintext RTP");
    }
    pipe(sender.createEncodedStreams(), kind, (frame) => ucrSealNativeRtpFrame(endpoint(), kind, frame));
    pipe(receiver.createEncodedStreams(), kind, (frame) => ucrOpenNativeRtpFrame(endpoint(), kind, frame));
    installed++;
  }
  return installed;
}
