import {
  UCR_ENDPOINT_E2EE_CONTRACT_VERSION,
  type UcrEndpointE2eeAdapterV1,
  type UcrEndpointE2eeStartInput,
  type UcrEndpointMediaSources,
  type UcrEndpointAdaptiveQualityV1,
  type UcrVerifiedReceiveVideoStream,
} from "./endpoint_e2ee.ts";
import {
  decodeSfuForwardEnvelopeWire,
  type SfuForwardEnvelopeWire,
  type MediaKind,
  type VideoSourceKind,
} from "./sfu_forward_wire.ts";

// A single VP8 reference chain spans the three authenticated temporal streams.
// Only codec queues share an ID. Sequence, signature and replay checks always
// use the original stream ID, including its layer.
function ucrTemporalEnhancementLayer(streamId: string): 1 | 2 | undefined {
  const match = /-m[0-9a-f]{8}-svc([12])$/.exec(streamId);
  return match?.[1] === "1" ? 1 : match?.[1] === "2" ? 2 : undefined;
}

export function ucrTemporalBaseStream(streamId: string): string {
  return ucrTemporalEnhancementLayer(streamId) !== undefined ? streamId.slice(0, -5) : streamId;
}

/** Encrypted-send-queue latency bound. A video delta older than this in the
 * DataChannel is already late for real-time playout; sending more deltas
 * behind it only extends the freeze. Keyframes may still go out so the
 * receiver can resynchronize. 300 ms is about one relay RTT plus a retransmit
 * and matches the product rule "no queue delay above ~300 ms".
 */
export const UCR_VIDEO_MAX_QUEUE_MS = 300;
/** Absolute pre-encode ceiling, well under the 256 KiB video admission cap. */
export const UCR_VIDEO_ENCODE_BUFFER_CEILING = 128 * 1024;
/** When the drain rate is not yet measured, assume a modest relay rate so a
 * byte count still has a latency meaning (16 KiB ≈ 320 ms). */
export const UCR_VIDEO_FALLBACK_DRAIN_BPS = 400_000;

export function ucrVideoQueueDelayMs(
  bufferedBytes: number, drainBps: number, floorBps = UCR_VIDEO_FALLBACK_DRAIN_BPS,
): number {
  // A measured drain, even if below the fallback, is the real capacity.
  // Only an unknown (0) drain uses the floor.
  const rate = drainBps > 0 ? drainBps : floorBps;
  return bufferedBytes * 8000 / Math.max(rate, 1);
}

/** Pre-encode admission: do not create a new delta into a late queue. */
export function ucrVideoTransportMayEncode(bufferedBytes: number, drainBps = 0): boolean {
  if (!Number.isFinite(bufferedBytes) || bufferedBytes < 0 ||
      bufferedBytes >= UCR_VIDEO_ENCODE_BUFFER_CEILING) return false;
  // Sub-2 KiB probe noise is not a backlog.
  if (bufferedBytes < 2 * 1024) return true;
  return ucrVideoQueueDelayMs(bufferedBytes, drainBps) <= UCR_VIDEO_MAX_QUEUE_MS;
}

/** Send-gate admission: drop late deltas, keep keyframes under the 256 KiB cap. */
export function ucrVideoTransportMaySend(
  bufferedBytes: number, drainBps: number, keyframe: boolean,
): boolean {
  if (!Number.isFinite(bufferedBytes) || bufferedBytes < 0) return false;
  if (keyframe) return bufferedBytes < 256 * 1024;
  return ucrVideoTransportMayEncode(bufferedBytes, drainBps);
}


/**
 * Platform-independent endpoint media pipeline.
 *
 * The Rust/WASM MLS bridge is the sole owner of authenticated group-media cryptography.
 * Encoders/capture/playback are injected by the host (browser, mobile, desktop, native).
 * No server-side plaintext, alternate encryption protocol, or platform-specific key store.
 */
export interface UcrGroupMediaCryptoBridge {
  seal_wire(
    streamId: string,
    mediaKind: number,
    videoSourceKind: number,
    sequence: bigint,
    timestamp: bigint,
    keyframe: boolean,
    plaintext: Uint8Array,
  ): Uint8Array;
  open_wire(wire: Uint8Array, sourceVerifyingKey: Uint8Array): Uint8Array;
  /** Required: retiring a call must permanently revoke this Rust/WASM epoch bridge. */
  revoke(): void;
}

export interface UcrEncodedMediaFrame {
  readonly mediaKind: MediaKind;
  readonly videoSourceKind?: VideoSourceKind;
  readonly streamId: string;
  readonly timestamp: bigint;
  readonly keyframe: boolean;
  readonly bytes: Uint8Array;
}

/** Admission is a local send receipt. An expired or rejected frame has none. */
export type UcrPublishFrame = (frame: UcrEncodedMediaFrame, admitted?: () => void) => void | Promise<void>;

export interface UcrMediaProducer {
  start(
    sources: UcrEndpointMediaSources,
    emit: UcrPublishFrame,
  ): void | Promise<void>;
  updateSources?(sources: UcrEndpointMediaSources): void | Promise<void>;
  /** Request a clean reference frame after a pre-encryption video drop. */
  requestVideoKeyframe?(streamId: string): void;
  requestAllVideoKeyframes?(): void;
  stop(): void | Promise<void>;
}

export interface UcrMediaConsumer {
  play(frame: UcrEncodedMediaFrame, source: SfuForwardEnvelopeWire["frame"]["header"]): void | Promise<void>;
  /** Local authenticated-receiver quality control only; never changes the shared sender. */
  setReceiveQuality?(target: UcrEndpointAdaptiveQualityV1): void | Promise<void>;
  getActiveReceiveVideoStreams?(): readonly UcrVerifiedReceiveVideoStream[];
  stop(): void | Promise<void>;
}

export interface UcrTrustedSourceKeys {
  /** Resolve trusted current device signing key from canonical identity/MLS membership state. */
  resolve(header: SfuForwardEnvelopeWire["frame"]["header"], keyId: string): Uint8Array | Promise<Uint8Array>;
}

export interface UcrEndpointPipelineOptions {
  readonly bridge: UcrGroupMediaCryptoBridge;
  readonly producer: UcrMediaProducer;
  readonly consumer: UcrMediaConsumer;
  readonly trustedKeys: UcrTrustedSourceKeys;
  readonly maxFrameBytes?: number;
  readonly maxPendingFrames?: number;
  readonly maxReplayStreams?: number;
  /** Expected authenticated conference scope, obtained at canonical join. */
  readonly binding?: Readonly<{ tenantId: string; namespaceId: string | null; callId: string; groupId: string; cryptoEpoch: bigint; negotiationRef: string; negotiationGeneration: bigint }>;
  /** Call on leave/revocation/rekey before accepting or sending another frame. */
  readonly authorizeFrame?: (header: SfuForwardEnvelopeWire["frame"]["header"]) => boolean | Promise<boolean>;
  /** Locally cached canonical publish grant; must be updated on revocation/epoch change. */
  readonly authorizePublish?: (frame: UcrEncodedMediaFrame) => boolean | Promise<boolean>;
  readonly onError?: (error: unknown) => void;
  /** Actual subscriber-side measurements supplied by the trusted host; never estimated/faked here. */
  readonly measureReceiveTelemetry?: () => unknown | Promise<unknown>;
}

type InboundHeader = SfuForwardEnvelopeWire["frame"]["header"];

/** Inclusive bitmap window behind the highest successfully opened sequence. */
export const UCR_MEDIA_REPLAY_WINDOW = 64n;
type UcrReplayCursor = {highest: bigint; bits: bigint};
type UcrReplayDecision = "accept-new" | "accept-reorder" | "duplicate" | "stale";
function ucrReplayDecide(cursor: UcrReplayCursor | undefined, sequence: bigint): UcrReplayDecision {
  if (sequence < 1n) return "stale";
  if (!cursor) return "accept-new";
  if (sequence > cursor.highest) return "accept-new";
  const delta = cursor.highest - sequence;
  if (delta >= UCR_MEDIA_REPLAY_WINDOW) return "stale";
  return (cursor.bits & (1n << delta)) !== 0n ? "duplicate" : "accept-reorder";
}
function ucrReplayCommit(cursors: Map<string, UcrReplayCursor>, key: string, sequence: bigint): void {
  const cursor = cursors.get(key);
  if (!cursor || sequence > cursor.highest) {
    const shift = cursor ? sequence - cursor.highest : 0n;
    let bits = 1n;
    if (cursor && shift > 0n && shift < UCR_MEDIA_REPLAY_WINDOW) {
      bits = (cursor.bits << shift) | 1n;
      bits &= (1n << UCR_MEDIA_REPLAY_WINDOW) - 1n;
    }
    cursors.set(key, {highest: sequence, bits});
    return;
  }
  const delta = cursor.highest - sequence;
  if (delta < UCR_MEDIA_REPLAY_WINDOW) cursor.bits |= 1n << delta;
}
/** Sender sequence lifecycle (one owner: #sendFrame below).
 *
 * Every receiver keeps an anti-replay cursor per (call, group, source device,
 * MLS epoch, kind, stream) and rejects a sequence at or below its highest
 * opened sequence minus the window as "stale". A re-admitted, reloaded or
 * re-joined Device restores the SAME canonical MLS epoch, so a new adapter
 * that restarted its sequences at 1 was rejected by every receiver that had
 * already opened the previous adapter's frames - until the new counter passed
 * the old one (field dump 2026-12-10: 2216 stale frames, one-way silence for
 * the whole second call). Receivers stay unchanged: anti-replay is never
 * relaxed. Instead the FIRST sequence of each stream in an adapter starts at a
 * clock-derived floor that advances 250 per second, faster than any stream's
 * frame rate (audio <= 50/s, video <= 60/s), so it is above every sequence the
 * same Device sent earlier on that stream; within one JS realm the last issued
 * sequence is also kept, which covers a clock that steps backwards. Wire cost:
 * the varint grows to 5 bytes (until 2030) instead of 1-3 bytes. */
export const UCR_SENDER_SEQUENCE_ORIGIN_MS = Date.UTC(2026, 0, 1);
export const UCR_SENDER_SEQUENCE_TICK_MS = 4;
const ucrIssuedSenderSequences = new Map<string, bigint>();
export function ucrSenderSequenceFloor(nowMs: number = Date.now()): bigint {
  const ticks = Math.floor((nowMs - UCR_SENDER_SEQUENCE_ORIGIN_MS) / UCR_SENDER_SEQUENCE_TICK_MS);
  return Number.isSafeInteger(ticks) && ticks > 0 ? BigInt(ticks) : 0n;
}
function ucrFirstSenderSequence(realmKey: string): bigint {
  const floor = ucrSenderSequenceFloor();
  const issued = ucrIssuedSenderSequences.get(realmKey) ?? 0n;
  return (issued >= floor ? issued : floor) + 1n;
}
function ucrNoteIssuedSenderSequence(realmKey: string, sequence: bigint, bound: number): void {
  if (!ucrIssuedSenderSequences.has(realmKey) && ucrIssuedSenderSequences.size >= bound) return;
  ucrIssuedSenderSequences.set(realmKey, sequence);
}
function ucrReplayReject(decision: "duplicate" | "stale"): never {
  if (decision === "duplicate") ucrMediaStageMetrics.replayDuplicate++;
  else ucrMediaStageMetrics.replayStale++;
  ucrMediaStageMetrics.replayRejected++;
  throw new Error("replayed endpoint media frame");
}
function ucrRecordLastRx(mediaKind: string, sequence: bigint): void {
  const value = sequence > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(sequence);
  if (mediaKind === "audio") {
    ucrMediaStageMetrics.audioAuthenticatedFrames++;
    if (value > ucrMediaStageMetrics.lastRxAudio) ucrMediaStageMetrics.lastRxAudio = value;
  } else if (mediaKind === "video") {
    ucrMediaStageMetrics.videoAuthenticatedFrames++;
    if (value > ucrMediaStageMetrics.lastRxVideo) ucrMediaStageMetrics.lastRxVideo = value;
  }
}


// Aggregate endpoint stage counters. Never expose plaintext, peer IDs or keys.
const ucrMediaStageMetrics = {
  authorizationMs: 0, authorizationMaxMs: 0, expiredBeforeSeal: 0,
  outboundFrames: 0, sealAndSendMs: 0,
  audioExpired: 0, audioQueueFull: 0, audioAuthorizationRejected: 0,
  audioSealFailure: 0, audioTransportFailure: 0, audioDecodeFailure: 0,
  videoExpired: 0, videoQueueFull: 0, videoKeyframeRequests: 0,
  videoSequenceGaps: 0, videoDeltaDiscardedAfterGap: 0, videoKeyframeResyncs: 0,
  videoLateReorderedDiscarded: 0,
  videoEnhancementSequenceGaps: 0, videoEnhancementDeferred: 0,
  sendChannelClosed: 0, sendQueueCongested: 0, audioSendQueueCongested: 0,
  videoSendQueueCongested: 0, sendInvalidEnvelope: 0,
  sendUnexpectedFailure: 0, sendUnavailable: 0,
  replayRejected: 0, replayDuplicate: 0, replayStale: 0,
  decryptFailure: 0, epochReject: 0,
  transportSendAccepted: 0, audioTransportSendAccepted: 0,
  audioDcMessages: 0, videoDcMessages: 0,
  lastRxAudio: 0, lastRxVideo: 0,
  audioAuthenticatedFrames: 0, videoAuthenticatedFrames: 0,
};
(globalThis as unknown as {__ucrMediaStageMetrics?: typeof ucrMediaStageMetrics})
  .__ucrMediaStageMetrics = ucrMediaStageMetrics;

/** Shared crypto/authorization queue admission. Reserve bounded slots for
 * fresh Opus frames: a video burst must not monopolize the async sealing
 * pipeline before a microphone frame reaches the same ordered transport.
 * Only capacity policy; all frames still use the one canonical E2EE path.
 */
export function ucrOutboundQueueAllows(
  kind: "audio" | "video", pending: number, capacity: number,
): boolean {
  if (!Number.isSafeInteger(pending) || pending < 0 ||
      !Number.isSafeInteger(capacity) || capacity < 1 ||
      (kind !== "audio" && kind !== "video")) {
    throw new Error("invalid media queue admission sample");
  }
  if (pending >= capacity) return false;
  if (kind === "audio") return true;
  // Preserve at least one audio slot in small queues, up to sixteen in
  // production's default 64-frame budget.
  const audioReserve = capacity > 1
    ? Math.min(16, Math.max(1, Math.floor(capacity / 4))) : 0;
  return pending < capacity - audioReserve;
}

/** Receiver-driven keyframe request (the E2EE analogue of RTCP PLI). Asks the
 * transport owner to hint the publisher via the SFU; carries no media bytes,
 * keys or identities. The transport hook owns throttling. Missing hook: no-op,
 * recovery falls back to the publisher's periodic keyframe. */
export function ucrRequestRemoteVideoKeyframe(): void {
  const hook = (globalThis as unknown as {ucrRequestRemoteVideoKeyframe?: () => void})
    .ucrRequestRemoteVideoKeyframe;
  if (typeof hook !== "function") return;
  try { hook(); } catch { /* a feedback hint must never break receive */ }
}

export class UcrPortableEndpointMediaAdapter implements UcrEndpointE2eeAdapterV1 {
  readonly contractVersion = UCR_ENDPOINT_E2EE_CONTRACT_VERSION;
  readonly #bridge: UcrGroupMediaCryptoBridge;
  readonly #producer: UcrMediaProducer;
  readonly #consumer: UcrMediaConsumer;
  readonly #trustedKeys: UcrTrustedSourceKeys;
  readonly #binding: UcrEndpointPipelineOptions["binding"];
  readonly #authorizeFrame: UcrEndpointPipelineOptions["authorizeFrame"];
  readonly #authorizePublish: NonNullable<UcrEndpointPipelineOptions["authorizePublish"]>;
  readonly #onError: (error: unknown) => void;
  readonly #measureReceiveTelemetry: UcrEndpointPipelineOptions["measureReceiveTelemetry"];
  readonly #maxFrameBytes: number;
  readonly #maxPendingFrames: number;
  readonly #maxReplayStreams: number;
  readonly #sequences = new Map<string, bigint>();
  /** Per sender/stream/epoch: highest authenticated sequence and 64-frame bitmap.
   * Only opened, authenticated frames advance the anti-replay cursor. */
  readonly #received = new Map<string, UcrReplayCursor>();
  /** Verified video stream lost a reference frame: never feed undecodable
   * deltas to WebCodecs, but still authenticate and advance replay state. */
  readonly #videoAwaitKeyframe = new Set<string>();
  // Lower temporal IDs never depend on a higher ID. A missing enhancement
  // reference (including an intentional subscription omission) must not
  // revoke the independently decodable base. Only a verified base keyframe
  // can release a fenced enhancement suffix; replay cursors are not reset.
  readonly #enhancementAwaitBase = new Map<string, {layer: 1 | 2; afterTimestamp: bigint | null}>();
  readonly #temporalBaseReference = new Map<string, bigint>();
  /** Peer endpoints (principal/device) already offered one fresh local
   * reference frame after their first authenticated media arrived. */
  readonly #peersOfferedKeyframe = new Set<string>();
  readonly #reserved = new Set<string>();
  // Auth/key lookups are asynchronous. Preserve ciphertext DataChannel arrival
  // order PER verified stream while allowing distinct speakers to progress in
  // parallel. Bounded by #pending/#maxPendingFrames, never a global queue.
  readonly #receiveTails = new Map<string, Promise<void>>();
  /** Endpoint-only, bounded authenticated video layer observations. */
  readonly #verifiedVideoStreams = new Map<string, {
    metadata: UcrVerifiedReceiveVideoStream; decodeQueueKey: string;
  }>();
  // Serialize emission for each stream: concurrent async authorization must never
  // reuse a media sequence/nonce or reorder authenticated frames.
  readonly #sendTails = new Map<string, Promise<void>>();
  // A dropped video delta requires a replacement keyframe, but requesting a
  // large intra frame WHILE the channel is congested makes latency worse.
  // Defer the request until a later successful send with a drained buffer.
  readonly #videoBackpressureNeedsKeyframe = new Set<string>();
  #pending = 0;
  #pendingOutbound = 0;
  #active = false;
  #retired = false;
  #generation = 0;
  #sender: ((wire: Uint8Array, kind?: "audio" | "video", keyframe?: boolean) => void) | null = null;

  constructor(options: UcrEndpointPipelineOptions) {
    if (!options.bridge || typeof options.bridge.revoke !== "function") {
      throw new Error("endpoint media bridge must support permanent revocation");
    }
    this.#bridge = options.bridge;
    this.#producer = options.producer;
    this.#consumer = options.consumer;
    this.#trustedKeys = options.trustedKeys;
    if (!options.binding || !options.authorizeFrame || !options.authorizePublish) {
      throw new Error("canonical call binding and bidirectional live media authorization are required");
    }
    this.#binding = options.binding;
    this.#authorizeFrame = options.authorizeFrame;
    this.#authorizePublish = options.authorizePublish;
    this.#onError = options.onError ?? (() => {});
    this.#measureReceiveTelemetry = options.measureReceiveTelemetry;
    this.#maxFrameBytes = options.maxFrameBytes ?? 1_048_576;
    this.#maxPendingFrames = options.maxPendingFrames ?? 64;
    this.#maxReplayStreams = options.maxReplayStreams ?? 4_096;
    if (!Number.isSafeInteger(this.#maxFrameBytes) || this.#maxFrameBytes < 1 ||
        !Number.isSafeInteger(this.#maxPendingFrames) || this.#maxPendingFrames < 1 ||
        !Number.isSafeInteger(this.#maxReplayStreams) || this.#maxReplayStreams < 1) {
      throw new Error("invalid endpoint media bounds");
    }
  }

  async start(input: UcrEndpointE2eeStartInput): Promise<void> {
    if (this.#retired) throw new Error("endpoint media bridge retired; create a new authorized MLS bridge");
    if (this.#active) throw new Error("endpoint media already started");
    this.#active = true;
    const generation = ++this.#generation;
    this.#sender = input.sendEnvelope;
    try {
      await this.#producer.start(input, (frame, admitted) => this.#sendFrame(frame, generation, undefined, admitted));
    } catch (error) {
      this.#active = false;
      this.#retired = true;
      this.#sender = null;
      this.#generation++;
      try {
        this.#bridge.revoke();
      } catch (revokeError) {
        this.#onError(revokeError);
      }
      const cleanup = await Promise.allSettled([
        Promise.resolve().then(() => this.#producer.stop()),
        Promise.resolve().then(() => this.#consumer.stop()),
      ]);
      for (const result of cleanup) {
        if (result.status === "rejected") this.#onError(result.reason);
      }
      throw error;
    }
  }

  requestPublishedVideoKeyframes(): void {
    if (!this.#active || this.#retired) return;
    // No new encoder, key authority, or publishing path: reuse the current
    // authenticated producer. Actual frames still pass canonical authorize,
    // signing and MLS sealing in #sendFrame.
    this.#producer.requestAllVideoKeyframes?.();
  }

  async updateSources(sources: UcrEndpointMediaSources): Promise<void> {
    if (!this.#active) throw new Error("endpoint media not started");
    if (!this.#producer.updateSources) throw new Error("media source updates unsupported by platform producer");
    try {
      await this.#producer.updateSources(sources);
    } catch (error) {
      // The producer may already have torn down the previous media sources.
      // Never retain a live MLS signer and report an active call after failed
      // source replacement. Retire the whole endpoint and require fresh Join.
      try {
        await this.stop();
      } catch (cleanupError) {
        this.#onError(cleanupError);
      }
      throw error;
    }
  }

  /** No placeholder CPU/battery/thermal metrics: absent measurement means no report. */
  async getReceiveMediaTelemetry(): Promise<unknown> {
    if (!this.#active || this.#retired || !this.#measureReceiveTelemetry) return null;
    const generation = this.#generation;
    const value = await this.#measureReceiveTelemetry();
    return this.#active && !this.#retired && this.#generation === generation ? value : null;
  }

  getVerifiedReceiveVideoStreams(): readonly UcrVerifiedReceiveVideoStream[] {
    return this.#active && !this.#retired ? [...this.#verifiedVideoStreams.values()].map(row => row.metadata) : [];
  }

  getActiveReceiveVideoStreams(): readonly UcrVerifiedReceiveVideoStream[] {
    if (!this.#active || this.#retired) return [];
    return this.#consumer.getActiveReceiveVideoStreams?.() ?? [];
  }

  #fenceEnhancement(decodeQueueKey: string, layer: 1 | 2, timestamp: bigint | null = null): void {
    const prior = this.#enhancementAwaitBase.get(decodeQueueKey);
    const last = prior?.afterTimestamp ?? this.#temporalBaseReference.get(decodeQueueKey) ?? null;
    this.#enhancementAwaitBase.set(decodeQueueKey, {
      layer: prior?.layer === 1 || layer === 1 ? 1 : 2,
      afterTimestamp: last === null || (timestamp !== null && timestamp > last) ? timestamp : last,
    });
  }

  prepareReceiveTemporalUpgrade(sourceId: string, streamId: string): void {
    const layer = ucrTemporalEnhancementLayer(streamId);
    if (!this.#active || this.#retired || layer === undefined) return;
    // Match only previously authenticated streams for this exact source and
    // device-scoped decode queue. A local hint cannot admit a frame.
    for (const {metadata, decodeQueueKey} of this.#verifiedVideoStreams.values()) {
      if (metadata.sourceId === sourceId && metadata.streamId === streamId)
        this.#fenceEnhancement(decodeQueueKey, layer);
    }
  }

  /** Applies only local decoder/receive policy, after canonical authorization and MLS binding.
   * The caller must never interpret this as publisher encoding or permission authority.
   */
  async applyReceiveMediaDecision(target: UcrEndpointAdaptiveQualityV1): Promise<void> {
    if (!this.#active || this.#retired) throw new Error("protected endpoint media is not active");
    if (!this.#consumer.setReceiveQuality) {
      throw new Error("receiver does not support adaptive media quality");
    }
    const generation = this.#generation;
    await this.#consumer.setReceiveQuality(target);
    if (!this.#active || this.#generation !== generation) {
      throw new Error("protected receive quality change cancelled by session retirement");
    }
  }

  async onEnvelope(wire: Uint8Array): Promise<void> {
    return this.#receive(wire);
  }

  /** PROTOTYPE (native E2EE RTP, `UCR_MEDIA_TRANSPORT=rtp`): seal one encoded
   * frame through the SAME canonical publish authorization, per-stream
   * sequence reservation, device signature and MLS sealing as the
   * DataChannel path, and return the wire instead of sending it. `null` means
   * the frame must be dropped (never sent in plaintext). */
  async sealForNativeRtp(frame: UcrEncodedMediaFrame): Promise<Uint8Array | null> {
    if (!this.#active || this.#retired) return null;
    let sealed: Uint8Array | null = null;
    await this.#sendFrame(frame, this.#generation, (wire) => { sealed = wire; });
    return sealed;
  }

  /** PROTOTYPE: authenticate, replay-check and decrypt one frame received over
   * native RTP with the SAME binding, source-key, signature and anti-replay
   * checks as the DataChannel path. `null` means reject/drop. */
  async openFromNativeRtp(wire: Uint8Array): Promise<Uint8Array | null> {
    if (!this.#active || this.#retired) return null;
    let opened: Uint8Array | null = null;
    try {
      await this.#receive(wire, (frame) => { opened = frame.bytes; }, true);
    } catch {
      return null;
    }
    return opened;
  }

  async #receive(
    wire: Uint8Array,
    deliver?: (frame: UcrEncodedMediaFrame, header: InboundHeader) => void,
    // Native RTP: the browser's jitter/frame buffer (NACK, reorder, reference
    // tracking, PLI) owns decodability. Anti-replay, binding and signatures
    // below still apply to every frame; only the DataChannel-specific
    // gap/reorder decoder policy is skipped, so it has exactly one owner.
    browserOrdersFrames = false,
  ): Promise<void> {
    if (!this.#active) return;
    if (!(wire instanceof Uint8Array) || wire.byteLength === 0 ||
        wire.byteLength > this.#maxFrameBytes + 8_192) {
      throw new Error("invalid encrypted endpoint frame size");
    }
    if (this.#pending >= this.#maxPendingFrames) {
      throw new Error("endpoint receive queue capacity exceeded");
    }
    this.#pending++;
    const generation = this.#generation;
    let inboundAudio = false;
    try {
      const envelope = decodeSfuForwardEnvelopeWire(wire);
      const header = envelope.frame.header;
      inboundAudio = header.mediaKind === "audio";
      const binding = this.#binding;
      if (binding && (header.tenantId !== binding.tenantId ||
          header.namespaceId !== binding.namespaceId ||
          header.callId !== binding.callId ||
          header.groupId !== binding.groupId ||
          header.cryptoEpoch !== binding.cryptoEpoch ||
          header.negotiationRef !== binding.negotiationRef ||
          header.negotiationGeneration !== binding.negotiationGeneration)) {
        throw new Error("encrypted media outside authenticated conference binding");
      }
      const replayKey = [header.tenantId, header.callId, header.groupId,
        header.source.principalId, header.sourceDeviceId, header.cryptoEpoch.toString(),
        header.mediaKind, header.videoSourceKind ?? "", header.streamId].join("\u0000");
      const enhancementLayer = header.mediaKind === "video" && header.videoSourceKind === "camera"
        ? ucrTemporalEnhancementLayer(header.streamId) : undefined;
      const decodeQueueKey = enhancementLayer !== undefined ? ucrTemporalBaseStream(replayKey) : replayKey;
      const last = this.#received.get(replayKey);
      const reservation = replayKey + "\u0000" + header.sequence.toString();
      const early = ucrReplayDecide(last, header.sequence);
      if (early === "duplicate" || early === "stale" || this.#reserved.has(reservation)) {
        ucrReplayReject(early === "stale" ? "stale" : "duplicate");
      }
      if (this.#reserved.size >= this.#maxPendingFrames) {
        throw new Error("endpoint verification queue capacity exceeded");
      }
      this.#reserved.add(reservation);
      const previous = this.#receiveTails.get(decodeQueueKey) ?? Promise.resolve();
      let inboundStage = "RECEIVE_AUTHORIZATION";
      const current: Promise<void> = previous.catch(() => {}).then(async () => {
      if (!this.#active || this.#generation !== generation) return;
      if (this.#authorizeFrame && !(await this.#authorizeFrame(header))) {
        throw new Error("media recipient or source authorization revoked");
      }
      inboundStage = "SIGNING_KEY_RESOLUTION";
      const key = await this.#trustedKeys.resolve(header, envelope.frame.sourceSignature.keyId);
      if (!(key instanceof Uint8Array) || key.byteLength !== 32) throw new Error("untrusted endpoint signing key");
      if (!this.#active || this.#generation !== generation) return;
      inboundStage = "VERIFY_AND_DECRYPT";
      const plaintext = this.#bridge.open_wire(wire, key);
      if (!(plaintext instanceof Uint8Array) || plaintext.byteLength > this.#maxFrameBytes) {
        throw new Error("invalid decrypted media payload");
      }
      if (!this.#received.has(replayKey) && this.#received.size >= this.#maxReplayStreams) {
        throw new Error("endpoint replay-stream capacity exceeded");
      }
      if (!this.#active || this.#generation !== generation) return;
      const latest = this.#received.get(replayKey);
      const opened = ucrReplayDecide(latest, header.sequence);
      if (opened === "duplicate" || opened === "stale") ucrReplayReject(opened);
      // Video references are not independently decodable. An authenticated
      // sequence gap is evidence that a signed ciphertext frame was omitted
      // somewhere AFTER the producer committed its sequence. Replay and MLS
      // validation must still run; a missing frame is never fabricated.
      const priorVideo = header.mediaKind === "video" ? latest : undefined;
      if (!browserOrdersFrames && header.mediaKind === "video" && priorVideo &&
          header.sequence > priorVideo.highest + 1n) {
        if (enhancementLayer !== undefined) {
          // A per-enhancement gap may be a deliberate SFU omission. Either
          // way its references are not proven, but lower layers are intact.
          ucrMediaStageMetrics.videoEnhancementSequenceGaps++;
          this.#fenceEnhancement(decodeQueueKey, enhancementLayer, header.mediaTimestamp);
        } else {
          ucrMediaStageMetrics.videoSequenceGaps++;
          this.#videoAwaitKeyframe.add(decodeQueueKey);
        }
        ucrRequestRemoteVideoKeyframe();
      }
      ucrReplayCommit(this.#received, replayKey, header.sequence);
      ucrRecordLastRx(header.mediaKind, header.sequence);
      // The first authenticated, replay-checked frame from a peer endpoint
      // proves its E2EE receive pipeline is live now. Offer it ONE fresh local
      // reference frame instead of leaving it black until the periodic startup
      // keyframe (up to 400 ms). Only flips our own encoder's keyframe bit;
      // nothing from the network is forwarded or trusted beyond this frame.
      const peerEndpoint = header.source.principalId + "\u0000" + header.sourceDeviceId;
      if (!this.#peersOfferedKeyframe.has(peerEndpoint) &&
          this.#peersOfferedKeyframe.size < this.#maxReplayStreams) {
        this.#peersOfferedKeyframe.add(peerEndpoint);
        this.requestPublishedVideoKeyframes();
      }
      // Authenticated late video is still valid for anti-replay bookkeeping,
      // but feeding it to a decoder after newer frames were committed would
      // rewind interframe reference order. Audio remains re-order tolerant.
      if (!browserOrdersFrames && header.mediaKind === "video" && opened === "accept-reorder") {
        ucrMediaStageMetrics.videoLateReorderedDiscarded++;
        return;
      }
      if (header.mediaKind === "video" && this.#videoAwaitKeyframe.has(decodeQueueKey)) {
        if (!header.keyframe || enhancementLayer !== undefined) {
          ucrMediaStageMetrics.videoDeltaDiscardedAfterGap++;
          // The first request (or the keyframe answering it) may be lost too;
          // the transport hook throttles repeats to one per interval.
          ucrRequestRemoteVideoKeyframe();
          return;
        }
        this.#videoAwaitKeyframe.delete(decodeQueueKey);
        ucrMediaStageMetrics.videoKeyframeResyncs++;
      }
      if (!browserOrdersFrames && header.mediaKind === "video") {
        if (enhancementLayer === undefined && header.keyframe &&
            header.videoSourceKind === "camera" && /-m[0-9a-f]{8}$/.test(header.streamId)) {
          const last = this.#temporalBaseReference.get(decodeQueueKey);
          const fenced = this.#enhancementAwaitBase.get(decodeQueueKey);
          if (last === undefined || header.mediaTimestamp > last) {
            this.#temporalBaseReference.set(decodeQueueKey, header.mediaTimestamp);
            if (fenced && (fenced.afterTimestamp === null || header.mediaTimestamp > fenced.afterTimestamp))
              this.#enhancementAwaitBase.delete(decodeQueueKey);
          }
        } else if (enhancementLayer !== undefined) {
          const base = this.#temporalBaseReference.get(decodeQueueKey);
          const fenced = this.#enhancementAwaitBase.get(decodeQueueKey);
          // A delayed pre-reference enhancement cannot be used to recover
          // this shared decoder. Commit replay above, never rewind the codec.
          if (base === undefined || header.mediaTimestamp <= base ||
              (fenced && enhancementLayer >= fenced.layer)) {
            if (base === undefined || (fenced && enhancementLayer >= fenced.layer))
              this.#fenceEnhancement(decodeQueueKey, enhancementLayer, header.mediaTimestamp);
            ucrMediaStageMetrics.videoEnhancementDeferred++;
            ucrRequestRemoteVideoKeyframe();
            return;
          }
        }
      }
      inboundStage = "DECODE_AND_PLAY";
      const decoded: UcrEncodedMediaFrame = {
        mediaKind: header.mediaKind,
        videoSourceKind: header.videoSourceKind ?? undefined,
        streamId: header.streamId,
        timestamp: header.mediaTimestamp,
        keyframe: header.keyframe,
        bytes: plaintext,
      };
      if (deliver) deliver(decoded, header);
      else await this.#consumer.play(decoded, header);
      if (this.#active && this.#generation === generation &&
          header.mediaKind === "video" && header.videoSourceKind === "camera") {
        const metadata: UcrVerifiedReceiveVideoStream = {
          sourceId: header.source.principalId,
          sourceDeviceId: header.sourceDeviceId,
          streamId: header.streamId,
        };
        const id = JSON.stringify([metadata.sourceId, metadata.sourceDeviceId, metadata.streamId]);
        if (this.#verifiedVideoStreams.has(id) || this.#verifiedVideoStreams.size < 128) {
          this.#verifiedVideoStreams.set(id, {metadata, decodeQueueKey});
        }
      }
      });
      this.#receiveTails.set(decodeQueueKey, current);
      try {
        await current;
      } catch (_error) {
        if (inboundAudio && inboundStage === "DECODE_AND_PLAY")
          ucrMediaStageMetrics.audioDecodeFailure++;
        if (inboundStage === "VERIFY_AND_DECRYPT") {
          ucrMediaStageMetrics.decryptFailure++;
          const message = String((_error as {message?: unknown})?.message || "");
          if (/epoch/i.test(message)) ucrMediaStageMetrics.epochReject++;
        }
        const code = "UCR_MEDIA_INBOUND_" + inboundStage;
        this.#onError(new Error(code));
        throw _error;
      } finally {
        this.#reserved.delete(reservation);
        if (this.#receiveTails.get(decodeQueueKey) === current) {
          this.#receiveTails.delete(decodeQueueKey);
        }
      }
    } finally {
      this.#pending--;
    }
  }

  async stop(): Promise<void> {
    // The installer can be cancelled before start() runs. Retire the Rust/WASM
    // media bridge even in that state: a late async installer must not leave a
    // live, never-started epoch signer behind after admission withdrawal.
    if (this.#retired) return;
    this.#active = false;
    this.#retired = true;
    this.#generation++;
    this.#sender = null;
    this.#sequences.clear();
    this.#received.clear();
    this.#videoAwaitKeyframe.clear();
    this.#enhancementAwaitBase.clear();
    this.#temporalBaseReference.clear();
    this.#peersOfferedKeyframe.clear();
    this.#reserved.clear();
    this.#receiveTails.clear();
    this.#verifiedVideoStreams.clear();
    this.#sendTails.clear();
    this.#videoBackpressureNeedsKeyframe.clear();
    // Retire crypto BEFORE asynchronous media cleanup. A revocation failure
    // cannot skip microphone/camera/decoder teardown or keep this adapter active.
    let stopError: unknown;
    try {
      this.#bridge.revoke();
    } catch (error) {
      stopError = error;
    }
    const cleanup = await Promise.allSettled([
        Promise.resolve().then(() => this.#producer.stop()),
        Promise.resolve().then(() => this.#consumer.stop()),
      ]);
    for (const result of cleanup) {
      if (result.status === "rejected" && stopError === undefined) {
        stopError = result.reason;
      }
    }
    if (stopError !== undefined) throw stopError;
  }

  /** Realm-wide sequence memory key: the same Device stream under the same
   * call, MLS group and epoch shares one receiver anti-replay cursor. */
  #senderRealmKey(streamKey: string): string {
    const b = this.#binding;
    return b ? [b.tenantId, b.callId, b.groupId, b.cryptoEpoch.toString(), streamKey].join("\u0000") : streamKey;
  }

  async #sendFrame(
    frame: UcrEncodedMediaFrame, generation: number,
    rtpSink?: (wire: Uint8Array) => void,
    admitted?: () => void,
  ): Promise<void> {
    if (!this.#active || generation !== this.#generation) return;
    if (!(frame.bytes instanceof Uint8Array) || frame.bytes.length === 0 ||
        frame.bytes.length > this.#maxFrameBytes) {
      this.#onError(new Error("outbound encoded media exceeds bound"));
      return;
    }
    if (!frame.streamId || frame.timestamp < 0n ||
        (frame.mediaKind !== "audio" && frame.mediaKind !== "video")) {
      this.#onError(new Error("invalid encoded media metadata"));
      return;
    }
    if (!ucrOutboundQueueAllows(frame.mediaKind, this.#pendingOutbound, this.#maxPendingFrames)) {
      if (frame.mediaKind === "video") {
        ucrMediaStageMetrics.videoQueueFull++;
        // A reference-frame request while authorization is saturated
        // produces even larger frames. Defer until successful delivery.
        this.#videoBackpressureNeedsKeyframe.add(frame.streamId);
      } else ucrMediaStageMetrics.audioQueueFull++;
      this.#onError(new Error("outbound endpoint media queue capacity exceeded"));
      return;
    }
    const videoSourceCode = frame.mediaKind === "audio" ? 0 :
      frame.videoSourceKind === "screen_share" ? 2 : 1;
    const streamKey = [frame.mediaKind, videoSourceCode, frame.streamId].join(":");
    // A codec/producer may recycle its output buffer as soon as emit() returns.
    // Keep an owned, bounded snapshot until the authorization queue drains.
    const ownedFrame = {...frame, bytes: frame.bytes.slice()};
    const queuedAt = performance.now();
    // Only bounded aggregate stage metrics are exposed: no payload, sender ID,
    // keys, or timestamps of individual captured speech leave this process.
    const metrics = (globalThis as unknown as {__ucrMediaStageMetrics?: {
      authorizationMs: number; authorizationMaxMs: number; expiredBeforeSeal: number;
      outboundFrames: number; sealAndSendMs: number;
    }}).__ucrMediaStageMetrics;

    // Fresh voice matters more than an old frame: asynchronous authorization
    // or sealing can otherwise accumulate seconds of *valid but obsolete* media.
    const maxQueueAgeMs = frame.mediaKind === "audio" ? 150 : 250;
    const publishQueueKey = frame.mediaKind === "video" && frame.videoSourceKind === "camera"
      ? ucrTemporalBaseStream(streamKey) : streamKey;
    const previous = this.#sendTails.get(publishQueueKey) ?? Promise.resolve();
    this.#pendingOutbound++;
    let outboundStage = "PUBLISH_AUTHORIZATION";
    const current: Promise<void> = previous.then(async () => {
      if (!this.#active || generation !== this.#generation) return;
      if (performance.now() - queuedAt > maxQueueAgeMs) {
        if (metrics) metrics.expiredBeforeSeal++;
        if (frame.mediaKind === "video") {
          ucrMediaStageMetrics.videoExpired++;
          this.#videoBackpressureNeedsKeyframe.add(frame.streamId);
        } else ucrMediaStageMetrics.audioExpired++;
        return;
      }
      const authStarted = performance.now();
      const authorized = await this.#authorizePublish(ownedFrame);
      if (metrics) {
        const elapsed = performance.now() - authStarted;
        metrics.authorizationMs = Math.round(elapsed);
        metrics.authorizationMaxMs = Math.max(metrics.authorizationMaxMs, Math.round(elapsed));
      }
      if (!authorized) {
        throw new Error("media publish authorization revoked");
      }
      if (!this.#active || generation !== this.#generation) return;
      if (performance.now() - queuedAt > maxQueueAgeMs) {
        if (metrics) metrics.expiredBeforeSeal++;
        if (frame.mediaKind === "video") {
          ucrMediaStageMetrics.videoExpired++;
          this.#videoBackpressureNeedsKeyframe.add(frame.streamId);
        } else ucrMediaStageMetrics.audioExpired++;
        return;
      }
      const previousSequence = this.#sequences.get(streamKey);
      const realmKey = this.#senderRealmKey(streamKey);
      const sequence = previousSequence !== undefined ? previousSequence + 1n :
        ucrFirstSenderSequence(realmKey);
      if (sequence > 18_446_744_073_709_551_615n) {
        throw new Error("media sequence exhausted; rotate session");
      }
      if (!this.#sequences.has(streamKey) && this.#sequences.size >= this.#maxReplayStreams) {
        throw new Error("outbound stream capacity exceeded");
      }
      // Reserve BEFORE encryption: even a crypto or transport error must never
      // allow a previously used sequence/nonce to be retried with new plaintext.
      this.#sequences.set(streamKey, sequence);
      ucrNoteIssuedSenderSequence(realmKey, sequence, this.#maxReplayStreams);
      outboundStage = "SEAL_WIRE";
      const wire = this.#bridge.seal_wire(
        ownedFrame.streamId, ownedFrame.mediaKind === "audio" ? 1 : 2,
        videoSourceCode, sequence, ownedFrame.timestamp, ownedFrame.keyframe, ownedFrame.bytes,
      );
      if (!(wire instanceof Uint8Array) || wire.byteLength > this.#maxFrameBytes + 8_192) {
        throw new Error("encrypted media exceeds transport bounds");
      }
      if (!this.#active || generation !== this.#generation) return;
      outboundStage = "DATACHANNEL_SEND";
      if (rtpSink) {
        // Native RTP: the browser congestion controller, NACK and FEC own the
        // transport; the sealed frame replaces the encoded frame payload.
        rtpSink(wire);
        if (metrics) {
          metrics.outboundFrames++;
          metrics.sealAndSendMs = Math.round(performance.now() - queuedAt);
        }
        return;
      }
      if (!this.#sender) {
        ucrMediaStageMetrics.sendUnavailable++;
        throw new Error("media sender unavailable");
      }
      // Bound the DataChannel queue by LATENCY, not only by the time spent in
      // this JS authorization lane (maxQueueAgeMs above). A delta sealed in
      // 2 ms is still late if the SCTP buffer already holds 300 ms of video.
      if (ownedFrame.mediaKind === "video") {
        const probe = (globalThis as unknown as {
          ucrEncryptedTransportBufferedAmount?: () => number;
        }).ucrEncryptedTransportBufferedAmount;
        let buffered = Number.NaN;
        try { if (typeof probe === "function") buffered = Number(probe()); } catch { /* unknown */ }
        const drain = Number((globalThis as unknown as {
          __ucrVideoAdaptation?: {drainBps?: number};
        }).__ucrVideoAdaptation?.drainBps) || 0;
        if (Number.isFinite(buffered) && buffered >= 0 &&
            !ucrVideoTransportMaySend(buffered, drain, ownedFrame.keyframe === true)) {
          ucrMediaStageMetrics.videoExpired++;
          // Route shedding through the existing congestion handling; sealed
          // nonces remain consumed and unsent bytes are not transport traffic.
          throw Object.assign(new Error("video transport latency budget exceeded"),
            {code: "UCR_TRANSPORT_QUEUE_CONGESTED"});
        }
      }
      this.#sender(wire, ownedFrame.mediaKind, ownedFrame.keyframe === true);
      admitted?.();
      // A video reference may have been lost while the video channel was
      // congested. Opus can drain first; use that successful media send as
      // proof of transport recovery instead of waiting for another successful
      // *video* delta that may never fit the same queue. Never request while
      // the encrypted transport still reports a high or unknown backlog.
      if (this.#videoBackpressureNeedsKeyframe.size > 0) {
        const probe = (globalThis as unknown as {
          ucrEncryptedTransportBufferedAmount?: () => number;
        }).ucrEncryptedTransportBufferedAmount;
        let buffered = Number.POSITIVE_INFINITY;
        try { if (typeof probe === "function") buffered = probe(); } catch { /* no proof */ }
        if (Number.isFinite(buffered) && buffered >= 0 && buffered <= 64 * 1024 &&
            typeof this.#producer.requestVideoKeyframe === "function") {
          for (const streamId of this.#videoBackpressureNeedsKeyframe) {
            this.#videoBackpressureNeedsKeyframe.delete(streamId);
            this.#producer.requestVideoKeyframe(streamId);
            ucrMediaStageMetrics.videoKeyframeRequests++;
          }
        }
      }
      if (metrics) {
        metrics.outboundFrames++;
        metrics.sealAndSendMs = Math.round(performance.now() - queuedAt);
        ucrMediaStageMetrics.transportSendAccepted++;
        if (frame.mediaKind === "audio") ucrMediaStageMetrics.audioTransportSendAccepted++;
      }
    }).catch((_error: unknown) => {
      let transportCode: unknown = null;
      if (outboundStage === "DATACHANNEL_SEND" && this.#sender) {
        // Only codes issued by the first-party transport are trusted.
        // Do not expose arbitrary exception text, URLs, devices or identifiers.
        transportCode = (_error && typeof _error === "object" &&
          "code" in _error) ? (_error as {code?: unknown}).code : null;
        if (transportCode === "UCR_TRANSPORT_CHANNEL_CLOSED") ucrMediaStageMetrics.sendChannelClosed++;
        else if (transportCode === "UCR_TRANSPORT_QUEUE_CONGESTED") {
          ucrMediaStageMetrics.sendQueueCongested++;
          if (frame.mediaKind === "audio") ucrMediaStageMetrics.audioSendQueueCongested++;
          else ucrMediaStageMetrics.videoSendQueueCongested++;
        }
        else if (transportCode === "UCR_TRANSPORT_INVALID_ENVELOPE") ucrMediaStageMetrics.sendInvalidEnvelope++;
        else ucrMediaStageMetrics.sendUnexpectedFailure++;
      }
      // Congestion and transient closed DataChannel are transport backpressure:
      // keep the authenticated epoch signer and its monotonically increasing sequences.
      if (outboundStage === "DATACHANNEL_SEND" &&
          (transportCode === "UCR_TRANSPORT_QUEUE_CONGESTED" ||
           transportCode === "UCR_TRANSPORT_CHANNEL_CLOSED")) {
        if (frame.mediaKind === "video") {
          // A closed channel can lose the reference frame just like congestion.
          // Keep the recovery request pending across the new transport epoch.
          this.#videoBackpressureNeedsKeyframe.add(frame.streamId);
        }
        if (transportCode === "UCR_TRANSPORT_QUEUE_CONGESTED") {
          const notice = (globalThis as unknown as {
            ucrEndpointMediaCongestion?: (kind: string) => void;
          }).ucrEndpointMediaCongestion;
          if (typeof notice === "function") {
            try { notice(frame.mediaKind); } catch { /* diagnostic is best effort */ }
          }
        }
        return;
      }
      if (frame.mediaKind === "audio") {
        if (outboundStage === "PUBLISH_AUTHORIZATION") ucrMediaStageMetrics.audioAuthorizationRejected++;
        else if (outboundStage === "SEAL_WIRE") ucrMediaStageMetrics.audioSealFailure++;
        else ucrMediaStageMetrics.audioTransportFailure++;
      }
      // Stable, non-sensitive stage labels; never expose keys, ciphertext or source identity.
      if (frame.mediaKind === "video") {
        this.#producer.requestVideoKeyframe?.(frame.streamId);
        ucrMediaStageMetrics.videoKeyframeRequests++;
      }
      this.#onError(new Error("UCR_MEDIA_OUTBOUND_" + outboundStage));
    }).finally(() => {
      this.#pendingOutbound--;
      if (this.#sendTails.get(publishQueueKey) === current) {
        this.#sendTails.delete(publishQueueKey);
      }
    });
    this.#sendTails.set(publishQueueKey, current);
    await current;
  }
}

export function createUcrPortableEndpointMediaAdapter(
  options: UcrEndpointPipelineOptions,
): UcrEndpointE2eeAdapterV1 {
  return new UcrPortableEndpointMediaAdapter(options);
}
