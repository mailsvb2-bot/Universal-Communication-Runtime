import type {
  UcrEncodedMediaFrame,
  UcrMediaConsumer,
  UcrMediaProducer,
  UcrPublishFrame,
} from "./portable_endpoint_media.ts";
import {
  ucrRequestRemoteVideoKeyframe,
  ucrTemporalBaseStream,
  ucrVideoQueueDelayMs,
  ucrVideoTransportMayEncode,
} from "./portable_endpoint_media.ts";
export {
  ucrVideoQueueDelayMs,
  ucrVideoTransportMayEncode,
  ucrVideoTransportMaySend,
  UCR_VIDEO_MAX_QUEUE_MS,
  UCR_VIDEO_ENCODE_BUFFER_CEILING,
  UCR_VIDEO_FALLBACK_DRAIN_BPS,
} from "./portable_endpoint_media.ts";
import type { SfuForwardEnvelopeWire } from "./sfu_forward_wire.ts";
import type { UcrEndpointMediaSources, UcrEndpointAdaptiveQualityV1, UcrVerifiedReceiveVideoStream } from "./endpoint_e2ee.ts";

/**
 * WebCodecs platform implementation. Opt-in: browsers without required APIs must
 * use a different producer/consumer; never send raw microphone/video plaintext.
 *
 * MediaStreamTrackProcessor supplies endpoint-only frames. WebCodecs outputs
 * codec payloads; the portable E2EE adapter seals them using canonical Rust/WASM.
 * Designed to be replaceable by native codecs on Android/iOS/desktop.
 */
// Aggregate-only observability: no media samples, participant identities or keys.
const ucrMediaVisibilityRecoveries = new Set<() => void>();
const ucrAudioCounters = {captured: 0, encoded: 0, received: 0, decoded: 0, scheduled: 0, dropped: 0, transportQueued: 0, inputPeak: 0, outputPeak: 0, playoutQueuedMs: 0, playoutJitterMs: 0, playoutRebases: 0, playoutCompleted: 0, playoutCompletedNonSilent: 0, playoutCancelled: 0, playoutSuspendedDrops: 0, lastInputAt: 0, lastPlayoutCompletedAt: 0, transportPressureSkipped: 0, encoderPressureSkipped: 0, pendingPublishSkipped: 0, sendAccepted: 0, sendRejected: 0, sendBufferedPeak: 0};
// Count actual encoded and rendered video separately; a connected DataChannel
// and encrypted packet count are not evidence of remote picture delivery.
const ucrVideoCounters = {captured: 0, encoded: 0, received: 0, decoded: 0, rendered: 0, keyframes: 0, firstEncodedAt: 0, firstReceivedAt: 0, firstDecodedAt: 0, encodedCodec: "unknown", receivedCodec: "unknown", decoderFailures: 0, decoderAsyncFailures: 0, decoderDecodeFailures: 0, decoderConfigFailures: 0, videoRenderFailures: 0, firstRenderedAt: 0, lastRenderedAt: 0, lastDecodedAt: 0, firstVisibleUnrenderedDecodeAt: 0, hiddenRenderSkips: 0, droppedStale: 0, hiddenSince: 0, hiddenTotalMs: 0, visibleSince: Date.now()};
// Background rendering is intentionally suppressed. Track that time separately
// so diagnostics never attribute hidden-tab inactivity to decoder failure.
if (typeof document !== "undefined") {
  if (document.hidden) {
    ucrVideoCounters.hiddenSince = Date.now();
    ucrVideoCounters.visibleSince = 0;
  }
  document.addEventListener("visibilitychange", () => {
    const now = Date.now();
    if (document.hidden) {
      ucrVideoCounters.firstVisibleUnrenderedDecodeAt = 0;
      ucrVideoCounters.hiddenSince = now;
      ucrVideoCounters.visibleSince = 0;
    } else {
      if (ucrVideoCounters.hiddenSince) {
        ucrVideoCounters.hiddenTotalMs += Math.max(0, now - ucrVideoCounters.hiddenSince);
      }
      ucrVideoCounters.hiddenSince = 0;
      ucrVideoCounters.firstVisibleUnrenderedDecodeAt = 0;
      ucrVideoCounters.visibleSince = now;
      for (const recover of ucrMediaVisibilityRecoveries) {
        try { recover(); } catch { /* best effort */ }
      }
    }
  });
}
export function ucrHoldPeak(held: number, sample: number, decay = 0.92): number {
  if (!Number.isFinite(held) || !Number.isFinite(sample) || held < 0 || sample < 0) return 0;
  const peak = Math.max(0, Math.min(1, sample));
  const previous = Math.max(0, Math.min(1, held));
  return Math.round(Math.max(peak, previous * decay) * 1000) / 1000;
}
export function ucrNewMediaSessionId(): string {
  const bytes = new Uint8Array(4);
  const cryptoObj = globalThis.crypto as {getRandomValues?: (v: Uint8Array) => Uint8Array} | undefined;
  if (typeof cryptoObj?.getRandomValues !== "function") throw new Error("media session identity requires CSPRNG");
  cryptoObj.getRandomValues(bytes);
  return Array.from(bytes, byte => byte.toString(16).padStart(2,"0")).join("");
}
export function ucrQualifyMediaStreamId(trackId: string, sessionId: string): string {
  if (typeof sessionId !== "string" || !/^[a-f0-9]{8}$/.test(sessionId)) throw new Error("invalid media session identity");
  if (typeof trackId !== "string" || trackId.length < 1 || trackId.length > 100 ||
      trackId.includes("-m") || !/^[a-zA-Z0-9_-]+$/.test(trackId)) throw new Error("invalid authenticated media track identity");
  return trackId + "-m" + sessionId;
}
(globalThis as unknown as {__ucrVideoCounters?: typeof ucrVideoCounters}).__ucrVideoCounters = ucrVideoCounters;
(globalThis as unknown as {__ucrAudioCounters?: typeof ucrAudioCounters}).__ucrAudioCounters = ucrAudioCounters;
interface ChunkMetadata {svc?: {temporalLayerId?: number}}
interface EncodedChunkLike {
  readonly byteLength: number;
  readonly timestamp: number;
  readonly type?: string;
  copyTo(destination: Uint8Array): void;
}
interface EncoderLike {
  readonly encodeQueueSize: number;
  configure(config: object): void;
  encode(frame: unknown, options?: object): void;
  flush(): Promise<void>;
  close(): void;
}
interface DecoderLike {
  configure(config: object): void;
  decode(chunk: unknown): void;
  close(): void;
}
// Omit the lib.dom WebCodecs declarations: intersecting them with these
// structural shapes made every configure()/encode() argument an impossible
// `VideoEncoderConfig & AudioEncoderConfig` under strict tsc.
type WebCodecsGlobals = Omit<typeof globalThis,
  "MediaStreamTrackProcessor" | "AudioEncoder" | "VideoEncoder" | "AudioDecoder" |
  "VideoDecoder" | "EncodedAudioChunk" | "EncodedVideoChunk"> & {
  UcrWebCodecs?: {HardwareVideoPipeline: {
    instantFirstFrameConfig<T extends object>(config: T): T;
    supportsTemporalLayers(config: object): Promise<boolean>;
    temporalLayerId(chunk: EncodedChunkLike, metadata?: ChunkMetadata): number;
    detectSupport(options: {codecs: string[]; width: number; height: number; framerate: number;
      bitrate: number}): Promise<{supported: boolean}>;
    createManagedEncoder(track: MediaStreamTrack, callbacks: {
      output(chunk: EncodedChunkLike, metadata?: ChunkMetadata): void; error(error: Error): void;
    }): EncoderLike;
    createManagedDecoder(callbacks: {output(frame: VideoFrame): void; error(error: Error): void}): DecoderLike;
  }};
  MediaStreamTrackProcessor?: new (options: {track: MediaStreamTrack}) => {
    readable: ReadableStream<VideoFrame | AudioData>;
  };
  AudioEncoder?: new (options: {output: (chunk: EncodedChunkLike) => void; error: (error: Error) => void}) => EncoderLike;
  VideoEncoder?: new (options: {output: (chunk: EncodedChunkLike, metadata?: ChunkMetadata) => void; error: (error: Error) => void}) => EncoderLike;
  AudioDecoder?: new (options: {output: (data: AudioData) => void; error: (error: Error) => void}) => DecoderLike;
  VideoDecoder?: new (options: {output: (frame: VideoFrame) => void; error: (error: Error) => void}) => DecoderLike;
  EncodedAudioChunk?: new (config: {type: "key"; timestamp: number; data: Uint8Array}) => unknown;
  EncodedVideoChunk?: new (config: {type: "key" | "delta"; timestamp: number; data: Uint8Array}) => unknown;
};
const browser = (): WebCodecsGlobals => globalThis as WebCodecsGlobals;

export function ucrWebCodecsSupported(): boolean {
  const b = browser();
  return !!(b.MediaStreamTrackProcessor && b.AudioEncoder && b.VideoEncoder &&
    b.AudioDecoder && b.VideoDecoder && b.EncodedAudioChunk && b.EncodedVideoChunk);
}

/**
 * Item C4: explains WHY the main-thread WebCodecs path is unavailable and
 * which existing UCR path can still run. Pure feature detection; no UA sniff.
 * - "webcodecs": MediaStreamTrackProcessor on the window plus all codecs.
 * - "native-rtp": no window MSTP (Firefox; Safari exposes MSTP only in
 *   dedicated workers) but RTCRtpScriptTransform exists, so the native
 *   encrypted RTP path (native_rtp_media.ts) can carry media.
 * - "unsupported": neither; the caller must show a clear error.
 */
export type UcrBrowserMediaPath =
  | {readonly path: "webcodecs"}
  | {readonly path: "native-rtp"; readonly reason: string}
  | {readonly path: "unsupported"; readonly reason: string};

export function ucrBrowserMediaPath(globals: object = globalThis): UcrBrowserMediaPath {
  const g = globals as WebCodecsGlobals & {RTCRtpScriptTransform?: unknown; RTCPeerConnection?: unknown};
  const codecs = !!(g.AudioEncoder && g.VideoEncoder && g.AudioDecoder && g.VideoDecoder &&
    g.EncodedAudioChunk && g.EncodedVideoChunk);
  if (codecs && g.MediaStreamTrackProcessor) return {path: "webcodecs"};
  const missing = !g.MediaStreamTrackProcessor ? "MediaStreamTrackProcessor" : "WebCodecs encoders/decoders";
  if (typeof g.RTCPeerConnection === "function" && typeof g.RTCRtpScriptTransform === "function") {
    return {path: "native-rtp", reason: `${missing} unavailable in this browser window; use the native encrypted RTP path (RTCRtpScriptTransform)`};
  }
  return {path: "unsupported", reason: `${missing} and RTCRtpScriptTransform unavailable; this browser cannot run end-to-end encrypted media. Use a current Chrome/Edge/Firefox/Safari`};
}

/**
 * Item C3 (preparatory): picks ONE encoder configuration with temporal
 * scalability (L1T3, then L1T2) so a single encode can feed both full and
 * reduced-frame-rate receivers, preferring hardware. Returns null when the
 * browser supports neither. The camera producer requires confirmed L1T3.
 */
export async function ucrSelectTemporalScalableConfig(
  encoderClass: {isConfigSupported?(config: unknown): Promise<{supported?: boolean}>} | undefined,
  base: Readonly<Record<string, unknown>>,
): Promise<Record<string, unknown> | null> {
  if (!encoderClass?.isConfigSupported) return null;
  for (const scalabilityMode of ["L1T3", "L1T2"]) {
    for (const hardwareAcceleration of ["prefer-hardware", "no-preference"]) {
      const config = {...base, scalabilityMode, hardwareAcceleration};
      try {
        if ((await encoderClass.isConfigSupported(config)).supported === true) return config;
      } catch { /* rejected config: try the next one */ }
    }
  }
  return null;
}

const AUDIO_CODEC = "opus";
const VIDEO_CODEC = "vp8";
/** Baseline 4.2 — explicit opt-in only when peer decode capability is known. */
const VIDEO_CODEC_H264_BASELINE_42 = "avc1.42002a";
/** Baseline 3.1 — broader mobile decoder coverage (≤720p30). */
const VIDEO_CODEC_H264_BASELINE_31 = "avc1.42001f";
let VIDEO_CODEC_H264 = VIDEO_CODEC_H264_BASELINE_42;
/** H.264 Annex B start codes are carried inside authenticated E2EE frames. */
export function ucrDetectVideoCodec(bytes: Uint8Array): string {
  return bytes.length >= 5 && bytes[0] === 0 && bytes[1] === 0 &&
    (bytes[2] === 1 || (bytes[2] === 0 && bytes[3] === 1))
    ? VIDEO_CODEC_H264 : VIDEO_CODEC;
}
const AUDIO_RATE = 48_000;
const AUDIO_CHANNELS = 1;

/** Opus publish contract is 48 kHz mono. Microphones commonly produce
 * 44.1 kHz stereo; passing that AudioData directly to the configured
 * AudioEncoder rejects frames while video continues to work.
 * Convert at the endpoint, before any encryption or transport.
 */
export function ucrNormalizeOpusAudio(input: AudioData): AudioData {
  if (input.sampleRate === AUDIO_RATE && input.numberOfChannels === AUDIO_CHANNELS) return input;
  const sourceRate = input.sampleRate;
  const channels = input.numberOfChannels;
  const length = input.numberOfFrames;
  if (!Number.isFinite(sourceRate) || sourceRate < 8000 || sourceRate > 192000 ||
      !Number.isInteger(channels) || channels < 1 || channels > 8 ||
      !Number.isInteger(length) || length < 1 || length > 192000) {
    throw new Error("Unsupported microphone PCM format");
  }
  const planes: Float32Array[] = [];
  for (let channel = 0; channel < channels; channel++) {
    const plane = new Float32Array(length);
    input.copyTo(plane, {planeIndex: channel, format: "f32-planar"});
    planes.push(plane);
  }
  const outputFrames = Math.max(1, Math.round(length * AUDIO_RATE / sourceRate));
  const mono = new Float32Array(outputFrames);
  for (let i = 0; i < outputFrames; i++) {
    const position = Math.min(length - 1, i * sourceRate / AUDIO_RATE);
    const left = Math.floor(position), right = Math.min(length - 1, left + 1);
    const fraction = position - left;
    let sample = 0;
    for (const plane of planes) sample += plane[left] * (1 - fraction) + plane[right] * fraction;
    mono[i] = Math.max(-1, Math.min(1, sample / channels));
  }
  return new AudioData({
    format: "f32-planar", sampleRate: AUDIO_RATE, numberOfFrames: outputFrames,
    numberOfChannels: AUDIO_CHANNELS, timestamp: input.timestamp, data: mono,
  });
}
const VIDEO_WIDTH = 640;
const VIDEO_HEIGHT = 480;
const VIDEO_FRAMERATE = 30;
const MAX_CAPTURE_FRAME_BYTES = 1_048_576;

/** Source bitrate from actual camera dimensions, never from a weak viewer's downlink. */
export function ucrVideoEncodingTarget(width: number, height: number, fullHd = false): {
  frameRate: number; bitrate: number;
} {
  if (!Number.isSafeInteger(width) || !Number.isSafeInteger(height) ||
      width < 1 || height < 1 || width > 7680 || height > 4320) {
    throw new Error("invalid measured source video dimensions");
  }
  const {width: w, height: h} = ucrVideoEncodeSize(width, height, 1, false, fullHd);
  const bitrate = Math.round(Math.min(2_500_000, Math.max(600_000, w * h * 30 * 0.09)) / 1000) * 1000;
  return {frameRate: 30, bitrate};
}
export function ucrVideoEncodeSize(width: number, height: number, scale: number, software = false, fullHd = false): {
  width: number; height: number;
} {
  const [longCap, shortCap] = software ? [960, 540] : fullHd ? [1920, 1080] : [1280, 720];
  const cap = Math.min(1, longCap / Math.max(width, height), shortCap / Math.min(width, height));
  const f = Math.min(1, cap) * Math.min(1, Math.max(0.25, scale));
  const even = (v: number) => Math.max(2, Math.round(v * f / 2) * 2);
  return {width: even(width), height: even(height)};
}
export const UCR_VIDEO_MAX_STAGE = 4;
/** Resolution/frame-rate ladder of the single source-owned rate controller.
 * `bitrateFactor` is the lowest share of the full source bitrate that a
 * stage is used for; the encoder bitrate itself follows the measured
 * encrypted-transport drain rate (see ucrVideoRateStep). */
export function ucrVideoStageProfile(stage: number): {scale: number; bitrateFactor: number; frameRate: number} {
  if (stage <= 0) return {scale: 1, bitrateFactor: 0.55, frameRate: 30};
  if (stage === 1) return {scale: 0.75, bitrateFactor: 0.3, frameRate: 30};
  if (stage === 2) return {scale: 0.5, bitrateFactor: 0.15, frameRate: 24};
  if (stage === 3) return {scale: 0.375, bitrateFactor: 0.08, frameRate: 15};
  return {scale: 0.25, bitrateFactor: 0, frameRate: 10};
}
let ucrVideoForceSoftware = false;
/** Conservative video frame rate when hardware H.264 encoding is unavailable. */
export function ucrVideoSoftwareFrameRate(frameRate: number, software: boolean): number {
  return software ? Math.min(24, frameRate) : frameRate;
}
/** One source-owned rate for encoder configuration and actual capture pacing. */
export function ucrVideoStageTargetFrameRate(sourceFps: number, stage: number, software: boolean): number {
  return ucrVideoSoftwareFrameRate(Math.min(Math.max(1, sourceFps),
    ucrVideoStageProfile(stage).frameRate), software);
}
let ucrVideoH264Hardware: boolean | null = null;
/** A browser's local H.264 support does not prove that the remote Device can
 * decode that profile. Until the canonical authenticated Call negotiates
 * receiver capabilities, VP8 is the only interoperable default. H.264 stays
 * available behind an explicit opt-in for known compatible endpoints.
 * Never infer remote capabilities from the sender's own GPU probe.
 */
export const ucrVideoAllowsH264 = (preference: unknown): boolean => preference === "h264";
const ucrVideoUsesH264 = (): boolean =>
  !ucrVideoForceSoftware && ucrVideoH264Hardware === true &&
  ucrVideoAllowsH264((globalThis as {ucrVideoCodecPreference?: unknown}).ucrVideoCodecPreference);
const ucrVideoHw = (): "no-preference" | "prefer-software" | "prefer-hardware" =>
  ucrVideoForceSoftware ? "prefer-software" :
  ucrVideoUsesH264() ? "prefer-hardware" : "no-preference";
const ucrVideoCodecConfig = (): {codec: string; avc?: {format: "annexb"}} =>
  ucrVideoUsesH264() ? {codec: VIDEO_CODEC_H264, avc: {format: "annexb"}} : {codec: VIDEO_CODEC};
async function ucrProbeH264Hardware(): Promise<void> {
  if (ucrVideoH264Hardware !== null) return;
  ucrVideoH264Hardware = false;
  const b = browser() as {VideoEncoder?: {isConfigSupported?(c: unknown): Promise<{supported?: boolean}>};
    VideoDecoder?: {isConfigSupported?(c: unknown): Promise<{supported?: boolean}>}};
  const candidates = [VIDEO_CODEC_H264_BASELINE_42, VIDEO_CODEC_H264_BASELINE_31];
  for (const codec of candidates) {
    try {
      const enc = await b.VideoEncoder?.isConfigSupported?.({codec,
        width: 1280, height: 720, framerate: 30, bitrate: 2_500_000,
        bitrateMode: "variable", latencyMode: "realtime", avc: {format: "annexb"},
        hardwareAcceleration: "prefer-hardware"});
      const dec = await b.VideoDecoder?.isConfigSupported?.({codec,
        hardwareAcceleration: "prefer-hardware"});
      if (enc?.supported === true && dec?.supported === true) {
        VIDEO_CODEC_H264 = codec;
        ucrVideoH264Hardware = true;
        return;
      }
    } catch { /* try next profile-level-id */ }
  }
}
/** An actual rejected encrypted DataChannel send is observable congestion,
 * even when the browser drains bufferedAmount before the periodic sampling
 * tick. Counter resets at a new transport generation are not congestion.
 * This never reads media contents, identities or unverified network hints.
 */
export function ucrTransportCongestionDelta(
  previous: number, current: number | undefined,
): {pressure: boolean; baseline: number} {
  if (!Number.isSafeInteger(current) || current! < 0) {
    return {pressure: false, baseline: previous};
  }
  if (current! < previous) return {pressure: false, baseline: current!};
  return {pressure: current! > previous, baseline: current!};
}
/** A finite non-negative `bufferedAmount`, or null when the channel is closed
 * or the probe threw. `Infinity` (channel not open) must not be rewritten into
 * the 1_048_577 conservative ceiling: that ceiling is a real overuse sample
 * and collapsed a reconnecting sender to 178 kbit/s with a fake 20 s queue.
 */
export function ucrVideoMeasuredBuffer(measured: number): number | null {
  if (!Number.isFinite(measured) || measured < 0) return null;
  return measured;
}
/** Do not encode fresh video into an already saturated encrypted DataChannel.
 * The v1/v2 sender still owns authoritative admission and ciphertext; this
 * pre-encode throttle avoids burning codec/MLS work on frames that cannot be
 * queued. Audio is never throttled here. An unknown buffer is not healthy.
 */
/** Source-owned video rate control: the ONE owner of publish quality.
 *
 * Delay-based like GCC (draft-ietf-rmcat-gcc), but measured on the actual
 * encrypted DataChannel: the drain rate is what the transport really
 * delivered (bytes queued by the encoders minus bufferedAmount growth). The
 * encoder bitrate follows that rate so the send queue stays short; resolution
 * and frame rate step down only when the bitrate needs it. Rejected sends
 * and a real backlog lower the rate. A keyframe request while the queue is
 * empty is a missing frame, not congestion, and must not ratchet the target
 * down. Recovery is multiplicative (+8 %/s) only on an empty queue.
 * Never reads media contents and never changes MLS, keys, or admission.
 */
export interface UcrVideoRateState {
  targetBps: number; drainBps: number; healthy: number;
  lastBuffered: number; lastEncodedBytes: number; stage: number;
}
export interface UcrVideoRateSample {
  bufferedBytes: number; encodedBytes: number; elapsedMs: number;
  congested: boolean; lossFeedback: boolean; devicePressure: boolean;
  audioPressure?: boolean;
}
export const UCR_VIDEO_MIN_BPS = 50_000;
export function ucrVideoRateInitial(fullBps: number, bufferedBytes = 0, encodedBytes = 0): UcrVideoRateState {
  return {targetBps: fullBps, drainBps: 0, healthy: 0, stage: 0,
    lastBuffered: Math.max(0, bufferedBytes), lastEncodedBytes: Math.max(0, encodedBytes)};
}
export function ucrVideoStageForBitrate(targetBps: number, fullBps: number): number {
  const ratio = targetBps / Math.max(1, fullBps);
  for (let stage = 0; stage < UCR_VIDEO_MAX_STAGE; stage++) {
    if (ratio >= ucrVideoStageProfile(stage).bitrateFactor) return stage;
  }
  return UCR_VIDEO_MAX_STAGE;
}
export function ucrVideoRateStep(
  state: UcrVideoRateState, sample: UcrVideoRateSample, fullBps: number,
): {state: UcrVideoRateState; stage: number; bitrate: number} {
  if (![sample.bufferedBytes, sample.encodedBytes, sample.elapsedMs, fullBps].every(Number.isFinite) ||
      sample.bufferedBytes < 0 || sample.encodedBytes < 0 || sample.elapsedMs <= 0 || fullBps <= 0) {
    throw new Error("invalid video congestion sample");
  }
  const minBps = Math.min(UCR_VIDEO_MIN_BPS, fullBps);
  // A counter reset (new transport/encoder generation) is not a measurement.
  const queued = sample.encodedBytes >= state.lastEncodedBytes ?
    sample.encodedBytes - state.lastEncodedBytes : 0;
  const offered = state.lastBuffered + queued;
  const drained = Math.max(0, offered - sample.bufferedBytes);
  let drainBps = state.drainBps;
  const measured = drained * 8000 / sample.elapsedMs;
  if (sample.bufferedBytes > 0 && offered > 0) {
    // A backlogged interval measures the capacity.
    drainBps = drainBps > 0 ? drainBps * 0.6 + measured * 0.4 : measured;
  } else if (drainBps > 0) {
    // An emptied queue proves at least the offered rate got through.
    drainBps = Math.max(drainBps, measured);
  }
  const queueMs = ucrVideoQueueDelayMs(sample.bufferedBytes, drainBps, 64_000);
  const growing = sample.bufferedBytes > state.lastBuffered && sample.bufferedBytes >= 4 * 1024;
  // Audio pressure is handled separately: the encode path already defers
  // video for a bounded hold so speech can use the shared SCTP path.
  // Treating that hold as video overuse snaps the target to 70 % of drain,
  // drops a resolution stage (and forces a keyframe), then the controller
  // climbs back until the next hold — 55 and 111 stage changes in a
  // 17-minute relay call on 2026-12-06-pcm-r1.
  const videoOveruse = sample.congested || sample.devicePressure ||
    sample.bufferedBytes >= 192 * 1024 || (sample.bufferedBytes >= 8 * 1024 && queueMs > 250);
  let targetBps = state.targetBps;
  let healthy = state.healthy;
  if (videoOveruse) {
    // Leave headroom for audio and for draining the existing video backlog.
    const bound = drainBps > 0 ? drainBps * 0.7 : targetBps * 0.5;
    // Apply multiplicative decrease per elapsed second, not per 200 ms
    // polling tick. Persistent pressure still reduces rate; a single burst
    // must not repeatedly collapse quality while the same queue drains.
    const seconds = Math.min(sample.elapsedMs, 1000) / 1000;
    targetBps = Math.min(targetBps * Math.pow(0.85, seconds), bound);
    healthy = 0;
  } else if (sample.audioPressure === true) {
    // Hold the current target and do not climb. Do not apply the 70 % drain
    // floor: that floor is for a video backlog, not for a speech hold.
    healthy = 0;
  } else if (sample.lossFeedback && (sample.congested || sample.bufferedBytes >= 8 * 1024)) {
    // Loss plus a backlog is congestion. An empty queue is not: the
    // 2026-12-01 relay call sat at 497 kbit/s with bufferedBytes 0 and
    // drain above 1 Mbit/s because every keyframe request cut 5 %.
    targetBps *= 0.95;
    healthy = 0;
  } else if (sample.lossFeedback) {
    healthy = 0;
  } else if (!growing && sample.bufferedBytes < 16 * 1024 && queueMs < 100) {
    healthy = Math.min(10, healthy + Math.min(sample.elapsedMs, 1000) / 1000);
    if (healthy >= 2 - 1e-9) {
      // Probe fast up to the proven capacity, slowly (+5 %/s) beyond it.
      const proven = drainBps > 0 ? drainBps * 0.9 : Number.POSITIVE_INFINITY;
      const seconds = Math.min(sample.elapsedMs, 1000) / 1000;
      targetBps = Math.max(targetBps * Math.pow(1.05, seconds) + 4_000 * seconds,
        Math.min(proven, targetBps * Math.pow(1.08, seconds) + 16_000 * seconds));
    }
  } else {
    healthy = 0;
  }
  targetBps = Math.round(Math.min(fullBps, Math.max(minBps, targetBps)) / 1000) * 1000;
  // Step down at once; step up only with 25 % margin, so the AIMD sawtooth
  // around the capacity does not flip resolution (each flip costs a keyframe).
  let stage = ucrVideoStageForBitrate(targetBps, fullBps);
  if (stage < state.stage) {
    stage = Math.max(stage, ucrVideoStageForBitrate(targetBps / 1.25, fullBps));
    stage = Math.min(stage, state.stage);
  }
  return {
    state: {targetBps, drainBps, healthy, stage, lastBuffered: sample.bufferedBytes,
      lastEncodedBytes: sample.encodedBytes},
    stage,
    bitrate: targetBps,
  };
}
/** Minimum spacing of keyframes requested by receivers or send failures.
 * On a constrained link every extra keyframe costs several delta frames. */
export const UCR_VIDEO_REQUESTED_KEYFRAME_GAP_US = 200_000;
export function ucrVideoRequestedKeyframeGapUs(_stage: number): number {
  return UCR_VIDEO_REQUESTED_KEYFRAME_GAP_US;
}
/**
 * Item C5: optional loss/RTT signal for the existing stage controller.
 * Thresholds follow the loss-based controller of draft-ietf-rmcat-gcc
 * (decrease above 10% loss, no increase between 2% and 10%); the RTT rule
 * treats a doubling of the smoothed RTT over the lowest observed RTT as
 * queue build-up. These are tunable defaults, not measured results.
 * Enabled only with globalThis.ucrLossRttBwe === true (default off) AND a
 * transport-installed globalThis.ucrEncryptedTransportPathStats() returning
 * measured {lossFraction, rttMs}; missing/invalid stats change nothing.
 */
export const UCR_BWE_LOSS_DECREASE = 0.1;
export const UCR_BWE_LOSS_HOLD = 0.02;
export const UCR_BWE_RTT_FACTOR = 2;
export interface UcrBweState { minRttMs: number; smoothedRttMs: number }
export function ucrLossRttPressure(
  state: UcrBweState, sample: {lossFraction: number; rttMs: number} | null,
): {pressure: boolean; hold: boolean; state: UcrBweState} {
  if (!sample || !Number.isFinite(sample.lossFraction) || !Number.isFinite(sample.rttMs) ||
      sample.lossFraction < 0 || sample.lossFraction > 1 || sample.rttMs <= 0) {
    return {pressure: false, hold: false, state};
  }
  const minRttMs = Math.min(state.minRttMs, sample.rttMs);
  const smoothedRttMs = state.smoothedRttMs > 0 ?
    state.smoothedRttMs * 0.875 + sample.rttMs * 0.125 : sample.rttMs;
  const next = {minRttMs, smoothedRttMs};
  const rttPressure = smoothedRttMs > minRttMs * UCR_BWE_RTT_FACTOR;
  if (sample.lossFraction > UCR_BWE_LOSS_DECREASE || rttPressure) {
    return {pressure: true, hold: false, state: next};
  }
  return {pressure: false, hold: sample.lossFraction >= UCR_BWE_LOSS_HOLD, state: next};
}
// Aggregate quality telemetry exposed to privacy-safe call diagnostics.
const ucrVideoAdaptation = {stage: 0, changes: 0, bufferedBytes: 0, encoderQueued: 0,
  encodeLatencyMs: 0, encodeLatencyMaxMs: 0, encodeReconfigures: 0, encodeSizeReconfigures: 0, encodeReconfigureDeferred: 0, encodePostConfigureLatencyMs: 0, encodePostConfigureMaxMs: 0, transportPressureSkipped: 0,
  targetBps: 0, drainBps: 0, queueDelayMs: 0, lossFeedback: 0, requestedKeyframesDeferred: 0};
/** Bytes produced by all local encoders (audio + video) for the shared
 * encrypted transport; the rate controller derives the drain rate from it. */
function ucrTransportAdmittedBytes(): number {
  const probe = (globalThis as unknown as {ucrEncryptedTransportAdmittedBytes?: () => number}).ucrEncryptedTransportAdmittedBytes;
  try { const n = probe?.(); return Number.isSafeInteger(n) && n! >= 0 ? n! : 0; }
  catch { return 0; }
}
(globalThis as unknown as {__ucrVideoAdaptation?: typeof ucrVideoAdaptation})
  .__ucrVideoAdaptation = ucrVideoAdaptation;
const MAX_VIDEO_ENCODER_QUEUE = 2;
const LOW_CAMERA_WIDTH = 640;
const LOW_CAMERA_HEIGHT = 360;
const LOW_CAMERA_FPS = 12;
const LOW_CAMERA_BITRATE_BPS = 384_000;
/** Fractional-timestamp scheduler: 30 fps capture must yield 24/12 fps, not 15/10.
 * Advance the deadline only after the encoder actually accepts a frame.
 * Large capture gaps re-anchor rather than creating a catch-up burst.
 */
export function ucrAdvanceVideoPacing(
  timestampUs: number, nextDueUs: number, targetFps: number,
): {publish: boolean; nextDueUs: number} {
  if (!Number.isFinite(timestampUs) || !Number.isFinite(targetFps) ||
      targetFps <= 0 || targetFps > 240 ||
      (!Number.isFinite(nextDueUs) && nextDueUs !== Number.NEGATIVE_INFINITY)) {
    throw new Error("invalid video pacing timestamp or frame rate");
  }
  const intervalUs = 1_000_000 / targetFps;
  // Real cameras may report each nominal 30 fps frame as exactly 33_333 us.
  // Allow <=1% timestamp quantization drift without admitting an extra
  // 30 fps frame at the lower 24/12 fps publish targets.
  const toleranceUs = Math.min(1_000, intervalUs / 100);
  if (timestampUs + toleranceUs < nextDueUs) return {publish: false, nextDueUs};
  return {publish: true, nextDueUs:
    !Number.isFinite(nextDueUs) || timestampUs - nextDueUs > intervalUs
      ? timestampUs + intervalUs : nextDueUs + intervalUs};
}
// A subscriber can decode only from a keyframe. Tie that to wall time, not to
// a fixed frame count: a busy or slow camera would otherwise hide the picture
// for many seconds after someone joins.
// No confirmed receiver-to-sender keyframe request for joining/rekeying peers.
// Bound decoder recovery at startup, then reduce steady-state refresh overhead.
const VIDEO_KEYFRAME_INTERVAL_US = 1_000_000;
const VIDEO_STARTUP_KEYFRAME_INTERVAL_US = 400_000;
const VIDEO_STARTUP_WINDOW_US = 5_000_000;

/** Stable, bounded stream identity for one actual encrypted camera quality layer.
 * Each derived stream gets a distinct MLS traffic key context through its stream ID.
 */
export function ucrCameraLayerStreamId(trackId: string, layer: "full" | "low"): string {
  if (typeof trackId !== "string" || trackId.length < 1 ||
      trackId.length > 112 || trackId.endsWith("-low") ||
      !/^[a-zA-Z0-9_-]+$/.test(trackId)) {
    throw new Error("invalid authenticated camera track identity");
  }
  return layer === "full" ? trackId : trackId + "-low";
}
const MAX_AUDIO_ENCODER_QUEUE = 8;

/** Bounded queue catch-up, without changing normal speech speed. */
export function ucrAudioCatchupRate(queuedSeconds: number, cushionSeconds: number): number {
  if (!Number.isFinite(queuedSeconds) || !Number.isFinite(cushionSeconds)) return 1;
  return 1 + Math.min(0.05, Math.max(0, queuedSeconds - cushionSeconds - 0.025) * 0.5);
}

/** Bounded low-latency admission: discard stale source frames, never buffer indefinitely. */
export function ucrCodecCanEnqueue(kind: "audio" | "video", queued: number): boolean {
  if (!Number.isSafeInteger(queued) || queued < 0) return false;
  return queued < (kind === "video" ? MAX_VIDEO_ENCODER_QUEUE : MAX_AUDIO_ENCODER_QUEUE);
}

function wireTimestamp(timestamp: number): bigint {
  if (!Number.isSafeInteger(timestamp) || timestamp < 0) throw new Error("invalid WebCodecs timestamp");
  return BigInt(timestamp);
}

export interface UcrBrowserCodecOptions {
  readonly videoCanvas?: HTMLCanvasElement | OffscreenCanvas;
  readonly audioContext?: AudioContext;
  readonly onError?: (error: unknown) => void;
}

export interface UcrPreparedAudioCapture {
  readonly track: MediaStreamTrack;
  stop(): void;
}
export type UcrPrepareAudioCapture = (track: MediaStreamTrack, recover: () => void) => UcrPreparedAudioCapture | null;

/** WebCodecs capture/encode owner. No crypto or transport access. */
export class UcrBrowserWebCodecsProducer implements UcrMediaProducer {
  readonly #onError: (error: unknown) => void;
  readonly #encoders: EncoderLike[] = [];
  readonly #readers: ReadableStreamDefaultReader<VideoFrame | AudioData>[] = [];
  #generation = 0;
  #emit: UcrPublishFrame | null = null;
  #sourceUpdateTail: Promise<void> = Promise.resolve();
  readonly #layeredCamera: boolean;
  readonly #prepareAudioCapture?: UcrPrepareAudioCapture;
  #audioCapture: UcrPreparedAudioCapture | null = null;
  #currentSources: UcrEndpointMediaSources | null = null;
  #codecRecoveryAttempts = 0;
  #lastCodecFailureAt = 0;
  #codecRecoveryTimer: ReturnType<typeof setTimeout> | null = null;
  readonly #keyframeRequests = new Map<string, () => void>();
  #mediaSessionId = "";
  #visibilityRecovery: (() => void) | null = null;

  constructor(
    onError: (error: unknown) => void = () => {},
    layeredCamera = false,
    prepareAudioCapture?: UcrPrepareAudioCapture,
  ) {
    this.#onError = onError;
    this.#layeredCamera = layeredCamera;
    this.#prepareAudioCapture = prepareAudioCapture;
  }

  async start(
    sources: UcrEndpointMediaSources,
    emit: UcrPublishFrame,
  ): Promise<void> {
    if (!ucrWebCodecsSupported()) throw new Error("WebCodecs media capture/codec unavailable");
    if (this.#emit) throw new Error("WebCodecs producer already started");
    this.#emit = emit;
    this.#currentSources = sources;
    this.#codecRecoveryAttempts = 0;
    this.#mediaSessionId = ucrNewMediaSessionId();
    if (this.#visibilityRecovery) ucrMediaVisibilityRecoveries.delete(this.#visibilityRecovery);
    this.#visibilityRecovery = () => {
      for (const request of this.#keyframeRequests.values()) request();
    };
    ucrMediaVisibilityRecoveries.add(this.#visibilityRecovery);
    try {
      await this.#attach(sources, ++this.#generation);
    } catch (error) {
      await this.stop();
      throw error;
    }
  }

  requestVideoKeyframe(streamId: string): void {
    this.#keyframeRequests.get(ucrTemporalBaseStream(streamId))?.();
  }

  /** A verified new subscriber should see a fresh decoder reference frame,
   * even when this producer began before that subscriber was admitted.
   * This only flips the existing encoder's force-keyframe bit: it cannot
   * publish anything outside the active signed MLS/media pipeline. */
  requestAllVideoKeyframes(): void {
    if (!this.#emit) return;
    for (const request of this.#keyframeRequests.values()) request();
  }

  async updateSources(sources: UcrEndpointMediaSources): Promise<void> {
    if (!this.#emit) throw new Error("WebCodecs producer not running");
    this.#currentSources = sources;
    const generation = ++this.#generation;
    // A screen-share revocation may arrive while an earlier reader.cancel()
    // awaits. Serialize resets and attach ONLY that update's generation:
    // otherwise an older capture can be reattached after the newer revoke.
    const next = this.#sourceUpdateTail.catch(() => {}).then(async () => {
      if (generation !== this.#generation || !this.#emit) return;
      await this.#reset();
      if (generation !== this.#generation || !this.#emit) return;
      try {
        await this.#attach(sources, generation);
      } catch (error) {
        // Partial attachment may already have opened one or more codecs.
        // A failed replacement must never leave orphaned capture loops running
        // while the caller believes the source update succeeded.
        if (generation === this.#generation) {
          ++this.#generation;
          this.#emit = null;
          await this.#reset();
          this.#onError(error);
        }
        throw error;
      }
    });
    this.#sourceUpdateTail = next;
    await next;
  }

  async stop(): Promise<void> {
    ++this.#generation;
    this.#emit = null;
    this.#currentSources = null;
    if (this.#visibilityRecovery) {
      ucrMediaVisibilityRecoveries.delete(this.#visibilityRecovery);
      this.#visibilityRecovery = null;
    }
    if (this.#codecRecoveryTimer !== null) clearTimeout(this.#codecRecoveryTimer);
    this.#codecRecoveryTimer = null;
    // No post-stop update may reattach an encoder after cleanup has finished.
    await this.#sourceUpdateTail.catch(() => {});
    await this.#reset();
  }

  #qualifyStream(trackId: string): string {
    if (!this.#mediaSessionId) this.#mediaSessionId = ucrNewMediaSessionId();
    return ucrQualifyMediaStreamId(trackId, this.#mediaSessionId);
  }

  async #reset(): Promise<void> {
    this.#keyframeRequests.clear();
    for (const reader of this.#readers.splice(0)) {
      try { await reader.cancel(); } catch (_) { /* already closed */ }
    }
    for (const encoder of this.#encoders.splice(0)) {
      try { encoder.close(); } catch (_) { /* already closed */ }
    }
    this.#audioCapture?.stop();
    this.#audioCapture = null;
  }

  async #attach(sources: UcrEndpointMediaSources, generation: number): Promise<void> {
    const audio = sources.stream.getAudioTracks()[0];
    const video = sources.cameraStream.getVideoTracks()[0];
    const screen = sources.screenStream?.getVideoTracks()[0];
    if (audio) {
      // Keep the existing authenticated source/stream owner. The optional
      // endpoint-local graph does not re-encode or publish any frames itself.
      try {
        this.#audioCapture = this.#prepareAudioCapture?.(audio, () => {
          if (generation === this.#generation && this.#emit && this.#currentSources)
            void this.updateSources(this.#currentSources).catch(this.#onError);
        }) ?? null;
      } catch { this.#audioCapture = null; }
      this.#capture(this.#audioCapture?.track ?? audio, "audio", undefined, generation, false, false, audio);
    }
    if (video || screen) await ucrProbeH264Hardware();
    if (generation !== this.#generation) return;
    if (video) {
      // Some browsers accept configure(prefer-hardware) but fail on the
      // very first frame. Probe only the peer-compatible codec and size.
      const pipeline = browser().UcrWebCodecs?.HardwareVideoPipeline;
      let accelerated = false, temporal = false;
      if (pipeline && !ucrVideoForceSoftware) {
        const {width = VIDEO_WIDTH, height = VIDEO_HEIGHT, frameRate = VIDEO_FRAMERATE} = video.getSettings();
        const size = ucrVideoEncodeSize(width, height, 1, false, true);
        const support = await pipeline.detectSupport({
          codecs: [ucrVideoCodecConfig().codec], width: size.width, height: size.height,
          framerate: ucrVideoStageTargetFrameRate(frameRate, 0, false),
          bitrate: ucrVideoEncodingTarget(width, height, true).bitrate,
        }).catch(() => null);
        if (generation !== this.#generation) return;
        accelerated = support?.supported === true;
        if (!this.#layeredCamera && pipeline.supportsTemporalLayers) {
          const dims = ucrVideoEncodeSize(width, height, 1, false, accelerated);
          temporal = await pipeline.supportsTemporalLayers({
            ...ucrVideoCodecConfig(), ...dims, latencyMode: "realtime", bitrateMode: "variable",
            framerate: ucrVideoStageTargetFrameRate(frameRate, 0, false),
            bitrate: ucrVideoEncodingTarget(width, height, accelerated).bitrate,
            hardwareAcceleration: accelerated ? "prefer-hardware" : ucrVideoHw(),
          });
          if (generation !== this.#generation) return;
        }
      }
      this.#capture(video, "video", "camera", generation, accelerated, temporal);
    }
    if (screen) this.#capture(screen, "video", "screen_share", generation);
  }

  #capture(
    track: MediaStreamTrack,
    kind: "audio" | "video",
    source: "camera" | "screen_share" | undefined,
    generation: number,
    accelerated = false,
    temporal = false,
    physicalAudio?: MediaStreamTrack,
  ): void {
    const b = browser();
    const processor = new b.MediaStreamTrackProcessor!({track});
    const streamId = this.#qualifyStream(physicalAudio?.id ?? track.id);
    if (!streamId) throw new Error("media track must have stream identity");
    const instant = source === "camera" && !this.#layeredCamera
      ? b.UcrWebCodecs?.HardwareVideoPipeline?.instantFirstFrameConfig : undefined;
    let instantPending = !!instant;
    let firstKeySentAt: number | null = null;
    const coding = {...ucrVideoCodecConfig(), ...(temporal ? {scalabilityMode: "L1T3"} : {})};
    let forceKeyframe = !!instant;
    let forceLowKeyframe = false;
    const encodeStartTimes = new Map<number, number>();
    let pendingVideoConfig: {
      config: Record<string, unknown>;
      hwConfig: Record<string, unknown>;
      sizeChanged: boolean;
    } | null = null;
    let lastEncodeSize: {width: number; height: number; fps: number} | null = null;
    let ignorePostConfigureLatency = false;
    // Bound asynchronous seal/send work as well as the codec queue. A slow
    // publisher must not retain an unbounded chain of obsolete speech.
    let pendingAudioPublishes = 0;
    const confirmReference = () => {
      if (generation === this.#generation && firstKeySentAt === null) firstKeySentAt = performance.now();
    };
    const emitChunkFor = (encodedStreamId: string) => (chunk: EncodedChunkLike, metadata?: ChunkMetadata) => {
      if (generation !== this.#generation || !this.#emit) return;
      if (physicalAudio && (physicalAudio.readyState === "ended" || physicalAudio.enabled === false && track !== physicalAudio)) return;
      if (chunk.byteLength < 1 || chunk.byteLength > MAX_CAPTURE_FRAME_BYTES) {
        this.#onError(new Error("WebCodecs frame exceeds bounded E2EE payload"));
        return;
      }
      if (kind === "audio" && pendingAudioPublishes >= 4) {
        ucrAudioCounters.pendingPublishSkipped++;
        return;
      }
      const bytes = new Uint8Array(chunk.byteLength);
      chunk.copyTo(bytes);
      try {
        if (kind === "audio") ucrAudioCounters.encoded++;
        else {
          ucrVideoCounters.encoded++;
          if (!ucrVideoCounters.firstEncodedAt) ucrVideoCounters.firstEncodedAt = Date.now();
          ucrVideoCounters.encodedCodec = ucrDetectVideoCodec(bytes);
          if (chunk.type === "key") ucrVideoCounters.keyframes++;
          const started = encodeStartTimes.get(chunk.timestamp);
          if (started !== undefined) {
            encodeStartTimes.delete(chunk.timestamp);
            const elapsed = performance.now() - started;
            const rounded = Math.round(elapsed);
            ucrVideoAdaptation.encodeLatencyMs = rounded;
            ucrVideoAdaptation.encodeLatencyMaxMs = Math.max(ucrVideoAdaptation.encodeLatencyMaxMs, rounded);
            if (ignorePostConfigureLatency) {
              ignorePostConfigureLatency = false;
              ucrVideoAdaptation.encodePostConfigureLatencyMs = rounded;
              ucrVideoAdaptation.encodePostConfigureMaxMs = Math.max(
                ucrVideoAdaptation.encodePostConfigureMaxMs, rounded);
            }
          }
        }
        if (kind === "audio") pendingAudioPublishes++;
        const tid = temporal ? b.UcrWebCodecs!.HardwareVideoPipeline.temporalLayerId(chunk, metadata) : 0;
        let published: Promise<unknown>;
        try { published = Promise.resolve(this.#emit({
          mediaKind: kind,
          videoSourceKind: source,
          // The DataChannel SFU already authorizes exact signed stream IDs.
          // Keep the base ID usable on a hardware-to-software fallback.
          streamId: tid ? encodedStreamId + "-svc" + tid : encodedStreamId,
          timestamp: wireTimestamp(chunk.timestamp),
          keyframe: kind === "video" && chunk.type === "key",
          bytes,
        }, instantPending && chunk.type === "key" ? confirmReference : undefined)); } catch (error) {
          if (kind === "audio") pendingAudioPublishes--;
          throw error;
        }
        void published.catch((error) => {
          if (kind === "video") {
            if (encodedStreamId.endsWith("-low") && this.#layeredCamera) {
              forceLowKeyframe = true;
            } else {
              forceKeyframe = true;
            }
          }
          this.#onError(error);
        }).finally(() => { if (kind === "audio") pendingAudioPublishes--; });
      } catch (error) { this.#onError(error); }
    };
    const encodedStreamId = kind === "video" && source === "camera" &&
      this.#layeredCamera ? ucrCameraLayerStreamId(streamId, "full") : streamId;
    // Receiver/transport keyframe demand is honoured at a stage-dependent
    // spacing and also counts as loss feedback for the rate controller.
    let keyframeWanted = false;
    let keyframeDemand = 0;
    if (kind === "video") this.#keyframeRequests.set(encodedStreamId, () => {
      keyframeWanted = true;
      keyframeDemand++;
    });
    const onError = (error: Error) => {
      if (generation !== this.#generation || !this.#emit) return;
      if (kind === "video") ucrVideoForceSoftware = true;
      this.#onError(error);
      const now = Date.now();
      if (now - this.#lastCodecFailureAt > 60_000) this.#codecRecoveryAttempts = 0;
      this.#lastCodecFailureAt = now;
      if (!this.#currentSources || this.#codecRecoveryTimer !== null) return;
      const delay = Math.min(10_000, 250 * 2 ** Math.min(this.#codecRecoveryAttempts++, 6));
      this.#codecRecoveryTimer = setTimeout(() => {
        this.#codecRecoveryTimer = null;
        if (!this.#emit || !this.#currentSources) return;
        void this.updateSources(this.#currentSources).catch(this.#onError);
      }, delay);
    };
    // A managed camera uses the existing capture, pacing and authorized
    // publish callback. Never attach a second producer to the track.
    const callbacks = {output: emitChunkFor(encodedStreamId), error: onError};
    const pipeline = accelerated && !ucrVideoForceSoftware
      ? b.UcrWebCodecs?.HardwareVideoPipeline : undefined;
    const encoder = kind === "audio" ? new b.AudioEncoder!(callbacks)
      : pipeline ? pipeline.createManagedEncoder(track, callbacks) : new b.VideoEncoder!(callbacks);
    const captureFrameRate = (stage: number): number =>
      ucrVideoStageTargetFrameRate(track.getSettings().frameRate ?? VIDEO_FRAMERATE,
        stage, !accelerated && !temporal && !ucrVideoUsesH264());
    if (kind === "audio") {
      encoder.configure({codec: AUDIO_CODEC, sampleRate: AUDIO_RATE,
        numberOfChannels: AUDIO_CHANNELS, bitrate: 48_000,
        opus: {complexity: 8, useinbandfec: true, frameDuration: 20_000}} as never);
    } else {
      const settings = track.getSettings();
      const width = settings.width ?? VIDEO_WIDTH;
      const height = settings.height ?? VIDEO_HEIGHT;
      const quality = ucrVideoEncodingTarget(width, height, accelerated);
      const software = !accelerated && !temporal && !ucrVideoUsesH264();
      const size = ucrVideoEncodeSize(width, height, 1, software, accelerated);
      const target = {...coding, width: size.width, height: size.height,
        framerate: captureFrameRate(0),
        bitrate: quality.bitrate, bitrateMode: "variable", latencyMode: "realtime"};
      const config = instant ? instant(target) : target;
      lastEncodeSize = {width: config.width, height: config.height, fps: config.framerate};
      // On some Windows GPU stacks configure(prefer-hardware) succeeds but
      // the asynchronous first encode fails, leaving a live camera and zero
      // encoded video frames. The error callback restarts with software
      // on that device, keeping the same endpoint and authorization.
      try {
        encoder.configure({...config, hardwareAcceleration: ucrVideoHw()});
      } catch {
        encoder.configure(config);
      }
    }
    this.#encoders.push(encoder);
    // A second *real* encrypted source layer is opt-in, not a viewer-count mode.
    // Limit it to a source with enough pixels and browsers with OffscreenCanvas.
    let lowEncoder: EncoderLike | null = null;
    let lowCanvas: OffscreenCanvas | null = null;
    if (kind === "video" && source === "camera" && this.#layeredCamera) {
      const settings = track.getSettings();
      if ((settings.width ?? VIDEO_WIDTH) >= 1280 &&
          (settings.height ?? VIDEO_HEIGHT) >= 720) {
        if (typeof OffscreenCanvas !== "function" || typeof VideoFrame !== "function") {
          throw new Error("layered WebCodecs requires endpoint OffscreenCanvas and VideoFrame");
        }
        lowCanvas = new OffscreenCanvas(LOW_CAMERA_WIDTH, LOW_CAMERA_HEIGHT);
        const lowStreamId = ucrCameraLayerStreamId(streamId, "low");
        lowEncoder = new b.VideoEncoder!({
          output: emitChunkFor(lowStreamId), error: onError,
        });
        lowEncoder.configure({
          codec: VIDEO_CODEC, width: LOW_CAMERA_WIDTH, height: LOW_CAMERA_HEIGHT,
          framerate: LOW_CAMERA_FPS, bitrate: LOW_CAMERA_BITRATE_BPS,
          latencyMode: "realtime", hardwareAcceleration: ucrVideoHw(),
        });
        this.#encoders.push(lowEncoder);
        this.#keyframeRequests.set(lowStreamId, () => { forceLowKeyframe = true; });
      }
    }
    // A transport-pressure probe is installed by the first-party encrypted
    // DataChannel owner; absence is treated as no observed network congestion.
    let qualityStage = 0, lastQualitySample = 0, lastQualityWall = performance.now();
    // Matches the initial encoder configuration above (full source target).
    let appliedBitrate = kind === "video" ? ucrVideoEncodingTarget(
      track.getSettings().width ?? VIDEO_WIDTH, track.getSettings().height ?? VIDEO_HEIGHT, accelerated).bitrate : 0;
    let rateState: UcrVideoRateState | null = null;
    // Transport publishes aggregate congestion counters from the SAME
    // authenticated ordered E2EE DataChannel. A short send() pressure spike
    // can clear before the periodic bufferedAmount sample; without
    // this feedback video stays at full bitrate while audio waits behind it.
    const initialCongestion = (globalThis as unknown as {
      __ucrMediaStageMetrics?: {videoSendQueueCongested?: number};
    }).__ucrMediaStageMetrics?.videoSendQueueCongested;
    // The counter is module-lifetime telemetry. Reattaching a track must
    // never interpret earlier capture sessions' rejections as fresh pressure.
    let lastTransportCongestion = Number.isSafeInteger(initialCongestion) &&
      initialCongestion! >= 0 ? initialCongestion! : 0;
    const readTransportCongestion = () => {
      const metrics = (globalThis as unknown as {
        __ucrMediaStageMetrics?: {videoSendQueueCongested?: number};
      }).__ucrMediaStageMetrics;
      const current = metrics?.videoSendQueueCongested;
      const sample = ucrTransportCongestionDelta(lastTransportCongestion, current);
      lastTransportCongestion = sample.baseline;
      return sample.pressure;
    };
    let lastVideoEncodeTimestamp = Number.NEGATIVE_INFINITY;
    let nextVideoEncodeTimestamp = Number.NEGATIVE_INFINITY;
    let videoEncodeCostMs = 0;
    let videoPressureSamples = 0;
    let lastAudioPressure = ucrAudioCounters.transportPressureSkipped +
      ucrAudioCounters.encoderPressureSkipped;
    let audioPressureUntil = 0;
    const audioNeedsHeadroom = (now: number): boolean => {
      // A video-only source has no local speech to protect. In particular,
      // the shared fallback channel's video backlog is not audio pressure.
      const audioTrack = this.#currentSources?.stream.getAudioTracks()[0];
      if (!audioTrack || audioTrack.enabled === false || audioTrack.readyState === "ended") {
        audioPressureUntil = 0;
        lastAudioPressure = ucrAudioCounters.transportPressureSkipped +
          ucrAudioCounters.encoderPressureSkipped;
        return false;
      }
      const current = ucrAudioCounters.transportPressureSkipped +
        ucrAudioCounters.encoderPressureSkipped;
      if (current > lastAudioPressure) audioPressureUntil = now + 1000;
      lastAudioPressure = current;
      const probe = (globalThis as unknown as {
        ucrEncryptedTransportBufferedAmount?: (kind?: "audio" | "video") => number;
      }).ucrEncryptedTransportBufferedAmount;
      let buffered = 0;
      try { buffered = probe?.("audio") ?? 0; } catch { /* no measurement */ }
      // Backlog alone must not extend a hold after the queue has drained.
      // Only a new observed audio admission failure gets a bounded cooldown.
      return (Number.isFinite(buffered) && buffered >= 6000) || now < audioPressureUntil;
    };
    let lastWallSample = performance.now();
    let lastMediaSample = -1;

    const readBuffered = () => {
      const probe = (globalThis as unknown as {
        ucrEncryptedTransportBufferedAmount?: (kind?: "audio" | "video") => number;
      }).ucrEncryptedTransportBufferedAmount;
      // Missing or invalid transport telemetry is NOT proof of a healthy link.
      // Fail toward the most conservative publish stage until real measurements return.
      if (typeof probe !== "function") return 1_048_577;
      try {
        const measured = ucrVideoMeasuredBuffer(Number(probe(kind)));
        // -1: channel closed or probe failed. Not a backlog measurement.
        return measured === null ? -1 : measured;
      } catch { return -1; }
    };
    let bweState: UcrBweState = {minRttMs: Number.POSITIVE_INFINITY, smoothedRttMs: 0};
    const readLossRtt = (): {pressure: boolean; hold: boolean} => {
      const g = globalThis as unknown as {ucrLossRttBwe?: unknown;
        ucrEncryptedTransportPathStats?: () => {lossFraction: number; rttMs: number} | null};
      if (g.ucrLossRttBwe !== true || typeof g.ucrEncryptedTransportPathStats !== "function") {
        return {pressure: false, hold: false};
      }
      let sample: {lossFraction: number; rttMs: number} | null = null;
      try { sample = g.ucrEncryptedTransportPathStats(); } catch { sample = null; }
      const result = ucrLossRttPressure(bweState, sample);
      bweState = result.state;
      return result;
    };
    const reader = processor.readable.getReader();
    this.#readers.push(reader);
    const pump = async () => {
      let lastKeyframeTimestamp = Number.NEGATIVE_INFINITY;
      let framesSinceKeyframe = Number.POSITIVE_INFINITY;
      let lastLowKeyframeTimestamp = Number.NEGATIVE_INFINITY;
      let lowFramesSinceKeyframe = Number.POSITIVE_INFINITY;
      let nextLowEncodeTimestamp = Number.NEGATIVE_INFINITY;
      let lastLowEncodeTimestamp = Number.NEGATIVE_INFINITY;
      let streamStartTimestamp = Number.NaN;
      const due = (timestamp: number, last: number, since: number) => {
        const clock = Number.isFinite(timestamp) ? timestamp : 0;
        if (Number.isNaN(streamStartTimestamp)) streamStartTimestamp = clock;
        const interval = clock - streamStartTimestamp < VIDEO_STARTUP_WINDOW_US
          ? VIDEO_STARTUP_KEYFRAME_INTERVAL_US : VIDEO_KEYFRAME_INTERVAL_US;
        return since >= 300 || clock - last >= interval;
      };
      while (generation === this.#generation) {
        const result = await reader.read();
        if (result.done) break;
        const frame = result.value;
        try {
          // A hidden call tab must not suspend an explicitly shared screen.
          const suppressHiddenCamera = kind === "video" && source !== "screen_share" && globalThis.document?.hidden;
          if (readBuffered() < 0 || suppressHiddenCamera) {
            if (kind === "video") {
              forceKeyframe = true;
              forceLowKeyframe = true;
              nextVideoEncodeTimestamp = Number.NEGATIVE_INFINITY;
              nextLowEncodeTimestamp = Number.NEGATIVE_INFINITY;
            }
            // Neither audio nor video may encode against a closed transport.
            continue;
          }
          if (generation !== this.#generation) break;
          if (kind === "audio") {
            // Shed fresh speech before encoding/sealing when the actual
            // audio channel is approaching its hard admission ceiling.
            // Preserve a small bounded queue; never retry old PCM.
            const probe = (globalThis as unknown as {
              ucrEncryptedTransportBufferedAmount?: (kind?: "audio" | "video") => number;
            }).ucrEncryptedTransportBufferedAmount;
            if (typeof probe === "function" && readBuffered() >= 12_000) {
              ucrAudioCounters.transportPressureSkipped++;
              continue;
            }
            if (!ucrCodecCanEnqueue(kind, encoder.encodeQueueSize)) {
              ucrAudioCounters.encoderPressureSkipped++;
              continue;
            }
          }
          if (kind === "video") ucrVideoCounters.captured++;
          if (kind === "video" && Number.isFinite(frame.timestamp)) {
            // Detect a stalled local capture/encode loop: compare media capture
            // time progression against monotonic wall time, ignoring timestamp
            // resets or large capture gaps caused by background tabs.
            const wall = performance.now();
            if (lastMediaSample >= 0 && frame.timestamp >= lastMediaSample) {
              const wallElapsed = wall - lastWallSample;
              const mediaElapsed = (frame.timestamp - lastMediaSample) / 1000;
              if (wallElapsed > 150 && mediaElapsed < wallElapsed * 0.6)
                videoPressureSamples++;
            }
            lastWallSample = wall;
            lastMediaSample = frame.timestamp;
          }
          if (kind === "video" && frame.timestamp - lastQualitySample >= 200_000) {
            // Delayed encoder work and elevated queue pressure indicate local
            // CPU/GPU contention even when the network DataChannel is empty.
            // Recover only after sustained healthy samples.
            const devicePressure = videoPressureSamples >= 3;
            const transportPressure = readTransportCongestion();
            const bwe = readLossRtt();
            const settings = track.getSettings();
            const width = settings.width ?? VIDEO_WIDTH;
            const height = settings.height ?? VIDEO_HEIGHT;
            const full = ucrVideoEncodingTarget(width, height, accelerated);
            const buffered = readBuffered();
            const wall = performance.now();
            // A closed channel is not congestion. Leave the last real target
            // in place and do not consume the sample slot, so the first live
            // measurement after reconnect applies immediately.
            if (buffered >= 0) {
              lastQualitySample = frame.timestamp;
              const admittedBytes = ucrTransportAdmittedBytes();
              if (!rateState) rateState = ucrVideoRateInitial(full.bitrate, buffered, admittedBytes);
              const lossFeedback = keyframeDemand > 0 || bwe.hold;
              if (keyframeDemand > 0) ucrVideoAdaptation.lossFeedback++;
              keyframeDemand = 0;
              const next = ucrVideoRateStep(rateState, {
                bufferedBytes: buffered, encodedBytes: admittedBytes,
                elapsedMs: Math.max(1, wall - lastQualityWall),
                congested: transportPressure || bwe.pressure,
                // Actual audio admission failures are pressure even when
                // the video channel itself has already drained.
                audioPressure: audioNeedsHeadroom(wall),
                lossFeedback, devicePressure: devicePressure || encoder.encodeQueueSize >= 2,
              }, full.bitrate);
              lastQualityWall = wall;
              rateState = next.state;
              videoPressureSamples = 0;
              ucrVideoAdaptation.bufferedBytes = buffered;
              ucrVideoAdaptation.encoderQueued = encoder.encodeQueueSize;
              ucrVideoAdaptation.targetBps = next.bitrate;
              ucrVideoAdaptation.drainBps = Math.round(next.state.drainBps);
              ucrVideoAdaptation.queueDelayMs = Math.round(
                ucrVideoQueueDelayMs(buffered, next.state.drainBps));
              const stageChanged = next.stage !== qualityStage;
              // Reconfigure on a stage change or a >15 % bitrate move; a
              // bitrate-only change keeps the size, so no keyframe is forced.
              const promote = instantPending && firstKeySentAt !== null && wall - firstKeySentAt >= 1500;
              if (promote || stageChanged || appliedBitrate === 0 ||
                  Math.abs(next.bitrate - appliedBitrate) > appliedBitrate * 0.15) {
                if (stageChanged) {
                  ucrVideoAdaptation.changes++;
                  ucrVideoAdaptation.stage = next.stage;
                  qualityStage = next.stage;
                  nextVideoEncodeTimestamp = lastVideoEncodeTimestamp +
                    1_000_000 / captureFrameRate(qualityStage);
                }
                if (promote) instantPending = false;
                appliedBitrate = next.bitrate;
                const profile = ucrVideoStageProfile(qualityStage);
                const software = !accelerated && !temporal && !ucrVideoUsesH264();
                const size = ucrVideoEncodeSize(width, height, profile.scale, software, accelerated);
                const fps = captureFrameRate(qualityStage);
                const target = {...coding, width: size.width, height: size.height,
                  framerate: fps, bitrate: next.bitrate, bitrateMode: "variable",
                  latencyMode: "realtime"};
                const config = instantPending && instant ? instant(target) : target;
                const sizeChanged = !lastEncodeSize || lastEncodeSize.width !== config.width ||
                  lastEncodeSize.height !== config.height || lastEncodeSize.fps !== config.framerate;
                // Never call encoder.configure while earlier frames are still
                // in the hardware queue: on Windows that stalls the next
                // keyframe for more than a second.
                pendingVideoConfig = {
                  config, hwConfig: {...config, hardwareAcceleration: ucrVideoHw()},
                  sizeChanged: sizeChanged || stageChanged,
                };
                if (stageChanged) forceKeyframe = true;
              }
            }
          }
          // After source-owned quality adaptation, shed video BEFORE encode
          // when the actual encrypted transport backlog approaches the hard
          // 256 KiB video admission ceiling. On recovery the next encoded
          // reference must be a keyframe, never a delta dependent on frames
          // that were deliberately skipped. No second publishing path.
          if (kind === "video" && typeof (globalThis as unknown as {
            ucrEncryptedTransportBufferedAmount?: () => number;
          }).ucrEncryptedTransportBufferedAmount === "function") {
            const bufferedNow = readBuffered();
            const channelClosed = bufferedNow < 0;
            if (channelClosed || !ucrVideoTransportMayEncode(bufferedNow, rateState?.drainBps ?? 0)) {
              if (!channelClosed) ucrVideoAdaptation.transportPressureSkipped++;
              // A frame that was never encoded is not a reference, so a skip
              // forced only by queue DELAY keeps the delta chain (no costly
              // keyframe on a slow link). Near the hard byte ceiling, or when
              // the channel is closed, already encoded frames may be lost:
              // then recover with a keyframe. A closed channel does not lower
              // the publish rate.
              if (channelClosed || bufferedNow >= 128 * 1024) {
                forceKeyframe = true;
                forceLowKeyframe = true;
              }
              nextVideoEncodeTimestamp = Number.NEGATIVE_INFINITY;
              nextLowEncodeTimestamp = Number.NEGATIVE_INFINITY;
              continue;
            }
          }
          // Give speech first use of shared SCTP/device resources. During
          // measured audio pressure, defer fresh video before either encoder.
          // No encoded reference is dropped and no extra keyframe is forced.
          if (kind === "video" && audioNeedsHeadroom(performance.now())) {
            ucrVideoAdaptation.transportPressureSkipped++;
            continue;
          }
          if (kind === "video" && frame.timestamp < lastVideoEncodeTimestamp)
            nextVideoEncodeTimestamp = Number.NEGATIVE_INFINITY;
          if (kind === "video" && frame.timestamp < lastLowEncodeTimestamp)
            nextLowEncodeTimestamp = Number.NEGATIVE_INFINITY;
          if (kind === "video" && pendingVideoConfig) {
            if (pendingVideoConfig.sizeChanged && encoder.encodeQueueSize > 0) {
              ucrVideoAdaptation.encodeReconfigureDeferred++;
              continue;
            }
            if (encoder.encodeQueueSize === 0) {
              const pending = pendingVideoConfig;
              pendingVideoConfig = null;
              try {
                encoder.configure(pending.hwConfig);
              } catch {
                encoder.configure(pending.config);
              }
              lastEncodeSize = {
                width: Number(pending.config.width),
                height: Number(pending.config.height),
                fps: Number(pending.config.framerate),
              };
              ucrVideoAdaptation.encodeReconfigures++;
              if (pending.sizeChanged) {
                ucrVideoAdaptation.encodeSizeReconfigures++;
                ignorePostConfigureLatency = true;
                forceKeyframe = true;
              }
            }
          }
          const videoPacing = kind === "video" ?
            ucrAdvanceVideoPacing(frame.timestamp, nextVideoEncodeTimestamp,
              lastEncodeSize?.fps ?? captureFrameRate(qualityStage)) : null;
          const videoPacingOk = videoPacing?.publish ?? true;
          if (videoPacingOk && ucrCodecCanEnqueue(kind, encoder.encodeQueueSize)) {
            const requestedKeyframe = kind === "video" && keyframeWanted;
            const requestDue = requestedKeyframe && (!Number.isFinite(frame.timestamp) ||
              frame.timestamp - lastKeyframeTimestamp >= ucrVideoRequestedKeyframeGapUs(qualityStage));
            if (requestedKeyframe && !requestDue) ucrVideoAdaptation.requestedKeyframesDeferred++;
            const keyframe = kind === "video" &&
              (forceKeyframe || requestDue || due(frame.timestamp, lastKeyframeTimestamp, framesSinceKeyframe));
            if (kind === "audio") {
              ucrAudioCounters.captured++;
              const pcm = ucrNormalizeOpusAudio(frame as AudioData);
              try {
                if ((ucrAudioCounters.captured & 15) === 0) {
                  const samples = new Float32Array(pcm.numberOfFrames);
                  pcm.copyTo(samples, {planeIndex: 0, format: "f32-planar"});
                  let peak = 0;
                  for (let i = 0; i < samples.length; i++) peak = Math.max(peak, Math.abs(samples[i]));
                  ucrAudioCounters.inputPeak = ucrHoldPeak(ucrAudioCounters.inputPeak, peak);
                  ucrAudioCounters.lastInputAt = Date.now();
                }
                encoder.encode(pcm);
              }
              finally { if (pcm !== frame) pcm.close(); }
            } else {
              const encodeStarted = performance.now();
              encodeStartTimes.set(frame.timestamp, encodeStarted);
              if (encodeStartTimes.size > 32) encodeStartTimes.delete(encodeStartTimes.keys().next().value!);
              encoder.encode(frame, {keyFrame: keyframe});
              const encodeCost = performance.now() - encodeStarted;
              videoEncodeCostMs = videoEncodeCostMs * 0.8 + encodeCost * 0.2;
              if (ucrVideoAdaptation.encodeLatencyMs > 120 || videoEncodeCostMs > 12 || encoder.encodeQueueSize >= 2)
                videoPressureSamples++;
              lastVideoEncodeTimestamp = frame.timestamp;
              nextVideoEncodeTimestamp = videoPacing!.nextDueUs;
              forceKeyframe = false;
              if (keyframe) keyframeWanted = false;
            }
            if (kind === "video") {
              if (keyframe) {
                framesSinceKeyframe = 0;
                if (Number.isFinite(frame.timestamp)) lastKeyframeTimestamp = frame.timestamp;
              } else framesSinceKeyframe++;
            }
          }
          const lowPacing = lowEncoder ?
            ucrAdvanceVideoPacing(frame.timestamp, nextLowEncodeTimestamp, LOW_CAMERA_FPS) : null;
          if (lowEncoder && lowCanvas && generation === this.#generation &&
              ucrCodecCanEnqueue("video", lowEncoder.encodeQueueSize) &&
              lowPacing?.publish) {
            const context = lowCanvas.getContext("2d");
            if (!context) throw new Error("layered capture canvas unavailable");
            context.drawImage(frame as VideoFrame, 0, 0, LOW_CAMERA_WIDTH, LOW_CAMERA_HEIGHT);
            const downscaled = new VideoFrame(lowCanvas, {timestamp: frame.timestamp});
            try {
              const keyframe = forceLowKeyframe ||
                due(frame.timestamp, lastLowKeyframeTimestamp, lowFramesSinceKeyframe);
              lowEncoder.encode(downscaled, {keyFrame: keyframe});
              if (keyframe) {
                lowFramesSinceKeyframe = 0;
                if (Number.isFinite(frame.timestamp)) lastLowKeyframeTimestamp = frame.timestamp;
              } else lowFramesSinceKeyframe++;
              lastLowEncodeTimestamp = frame.timestamp;
              nextLowEncodeTimestamp = lowPacing.nextDueUs;
              forceLowKeyframe = false;
            } finally {
              downscaled.close();
            }
          }
        } finally {
          frame.close();
        }
      }
    };
    void pump().catch((error) => {
      if (generation === this.#generation) this.#onError(error);
    });
  }
}

/** Decode/render owner; incoming frames are already verified and opened by Rust/WASM. */
export class UcrBrowserWebCodecsConsumer implements UcrMediaConsumer {
  readonly #onError: (error: unknown) => void;
  readonly #videoCanvas?: HTMLCanvasElement | OffscreenCanvas;
  readonly #audioContext?: AudioContext;
  readonly #decoders = new Map<string, DecoderLike>();
  #hardwareDecoderFailed = false;
  readonly #decoderCodecs = new Map<string, string>();
  #audioNode: AudioWorkletNode | null = null;
  #audioLoading: Promise<void> | null = null;
  #audioStopped = false;
  #audioInFlight = 0;
  #audioResetPending = false;
  #videoEnabled = true;
  #renderGeneration = 0;
  #lowVideoPreferred = false;
  readonly #activeVideoStreams = new Map<string, string>();
  readonly #pendingVideoStreams = new Map<string, {streamId: string; decoderKey: string}>();
  readonly #awaitVideoKeyframe = new Set<string>();
  // A single reference canvas may show exactly ONE authenticated video source,
  // even while a keyframe for its replacement is decoding. Retire all old
  // decoders only after the replacement has actually rendered successfully.
  #visibleVideoDecoderKey: string | null = null;
  #pendingVisibleVideoDecoderKey: string | null = null;
  #visibleVideoKind: "camera" | "screen_share" | null = null;
  #lastScreenVideoAt = 0;
  readonly #lastVideoTimestampUs = new Map<string, number>();
  #visibilityRecovery: (() => void) | null = null;

  constructor(options: UcrBrowserCodecOptions = {}) {
    this.#videoCanvas = options.videoCanvas;
    this.#audioContext = options.audioContext;
    this.#onError = options.onError ?? (() => {});
    this.#visibilityRecovery = () => this.#recoverVisiblePlayback();
    ucrMediaVisibilityRecoveries.add(this.#visibilityRecovery);
  }

  #recoverVisiblePlayback(): void {
    const context = this.#audioContext;
    if (context && context.state === "suspended") {
      try { void context.resume(); } catch { /* gesture may still be required */ }
    }
    for (const key of [...this.#decoders.keys()]) {
      if (!key.startsWith("video:")) continue;
      const decoder = this.#decoders.get(key);
      if (decoder) {
        try { decoder.close(); } catch { /* already closed */ }
        this.#decoders.delete(key);
      }
      this.#awaitVideoKeyframe.add(key);
    }
    this.#lastVideoTimestampUs.clear();
  }

  /** Receiver-only downgrade: video decoding stops at the local endpoint.
   * Verified temporal layers share a decoder. The SFU subscription chooses their ceiling.
   */
  setReceiveQuality(target: UcrEndpointAdaptiveQualityV1): void {
    const video = target.stage.startsWith("video_");
    if ((video && !target.video) || (!video && target.video !== null)) {
      throw new Error("invalid receive quality decision");
    }
    // Never cancel a working decoder merely because a preferred layer has changed.
    // Discard any prepared candidate from the old preference.
    const lowPreferred = video && target.stage !== "video_1080p";
    if (this.#lowVideoPreferred !== lowPreferred) this.#discardPendingVideo();
    this.#lowVideoPreferred = lowPreferred;
    if (this.#videoEnabled === video) return;
    this.#videoEnabled = video;
    ++this.#renderGeneration;
    if (!video) {
      ucrVideoCounters.firstVisibleUnrenderedDecodeAt = 0;
      this.#activeVideoStreams.clear();
      this.#discardPendingVideo();
      this.#visibleVideoDecoderKey = null;
      this.#pendingVisibleVideoDecoderKey = null;
      this.#visibleVideoKind = null;
      this.#lastScreenVideoAt = 0;
      for (const [key, decoder] of this.#decoders) {
        if (key.startsWith("video:")) {
          decoder.close();
          this.#decoders.delete(key);
        }
      }
    }
  }

  #discardPendingVideo(): void {
    for (const pending of this.#pendingVideoStreams.values()) {
      const decoder = this.#decoders.get(pending.decoderKey);
      if (decoder) {
        decoder.close();
        this.#decoders.delete(pending.decoderKey);
      }
    }
    this.#pendingVideoStreams.clear();
    this.#pendingVisibleVideoDecoderKey = null;
  }

  /** These stream IDs have reached the local video canvas, not just a decoder queue. */
  getActiveReceiveVideoStreams(): readonly UcrVerifiedReceiveVideoStream[] {
    return [...this.#activeVideoStreams.entries()].map(([key, streamId]) => {
      const [sourceId, sourceDeviceId] = JSON.parse(key) as [string, string, string, string];
      return {sourceId, sourceDeviceId, streamId};
    });
  }

  /** Decoder identity includes canonical signed source identity, not only a media
   * track ID that may collide across different speakers or devices.
   */
  #decoderKey(
    mediaKind: "audio" | "video",
    videoSourceKind: string | undefined,
    streamId: string,
    header?: SfuForwardEnvelopeWire["frame"]["header"],
  ): string {
    return mediaKind + ":" + JSON.stringify([
      header?.source?.principalId ?? "",
      header?.sourceDeviceId ?? "",
      videoSourceKind ?? "",
      streamId,
    ]);
  }

  /** Idempotent decoder retirement shared by asynchronous WebCodecs failures,
   * synchronous decode rejection and failed rendering. A new authenticated
   * keyframe is required; never feed deltas to a broken codec instance. */
  #retireFailedVideoDecoder(key: string, sourceKey: string | null, streamId: string): void {
    this.#awaitVideoKeyframe.add(key);
    const failed = this.#decoders.get(key);
    this.#decoders.delete(key);
    this.#decoderCodecs.delete(key);
    if (failed) {
      try { failed.close(); } catch { /* already closed */ }
    }
    if (this.#visibleVideoDecoderKey === key) this.#visibleVideoDecoderKey = null;
    if (this.#pendingVisibleVideoDecoderKey === key) this.#pendingVisibleVideoDecoderKey = null;
    if (sourceKey !== null) {
      const pending = this.#pendingVideoStreams.get(sourceKey);
      if (pending?.streamId === streamId && pending.decoderKey === key)
        this.#pendingVideoStreams.delete(sourceKey);
    }
  }

  play(
    frame: UcrEncodedMediaFrame,
    source?: SfuForwardEnvelopeWire["frame"]["header"],
  ): void {
    if (this.#audioStopped) return;
    if (frame.mediaKind === "video" && !this.#videoEnabled) return;
    if (frame.mediaKind === "video" && frame.videoSourceKind === "camera") {
      const base = ucrTemporalBaseStream(frame.streamId);
      if (base !== frame.streamId) frame = {...frame, streamId: base};
    }
    const key = this.#decoderKey(frame.mediaKind, frame.videoSourceKind, frame.streamId, source);
    const doc = (globalThis as {document?: {hidden?: boolean}}).document;
    const timestampUs = Number(frame.timestamp);
    if (frame.mediaKind === "video") {
      if (doc?.hidden) {
        const existing = this.#decoders.get(key);
        if (existing) {
          try { existing.close(); } catch { /* already closed */ }
          this.#decoders.delete(key);
        }
        this.#awaitVideoKeyframe.add(key);
        ucrVideoCounters.hiddenRenderSkips++;
        return;
      }
      const lastTs = this.#lastVideoTimestampUs.get(key);
      if (lastTs !== undefined && Number.isFinite(timestampUs) &&
          lastTs - timestampUs > 250_000 && !frame.keyframe) {
        this.#awaitVideoKeyframe.add(key);
        ucrVideoCounters.droppedStale++;
        return;
      }
    }
    let videoSourceKey: string | null = null;
    if (frame.mediaKind === "video") {
      const videoKind = frame.videoSourceKind === "screen_share" ? "screen_share" : "camera";
      // While an authenticated screen-share is playing, do not let concurrent
      // camera frames overwrite its canvas. Resume camera from a real keyframe
      // when the screen-share stops transmitting (bounded 1.5s freshness).
      if (videoKind === "camera" && this.#visibleVideoKind === "screen_share" &&
          Date.now() - this.#lastScreenVideoAt < 1_500) return;
      if (videoKind === "screen_share") this.#lastScreenVideoAt = Date.now();
      const isLow = videoKind === "camera" && frame.streamId.endsWith("-low");
      const baseTrack = isLow ? frame.streamId.slice(0, -4) : frame.streamId;
      // The source/device identity is already verified by the MLS endpoint.
      videoSourceKey = JSON.stringify([
        source?.source?.principalId ?? "",
        source?.sourceDeviceId ?? "",
        videoKind,
        baseTrack,
      ]);
      const active = this.#activeVideoStreams.get(videoSourceKey);
      if (active !== frame.streamId) {
        const preferred = videoKind === "camera" && this.#lowVideoPreferred ?
          baseTrack + "-low" : baseTrack;
        if (active && frame.streamId !== preferred) return;
        const pending = this.#pendingVideoStreams.get(videoSourceKey);
        if (pending?.streamId !== frame.streamId) {
          if (!frame.keyframe) return;
          if (pending) {
            const discarded = this.#decoders.get(pending.decoderKey);
            if (discarded) {
              discarded.close();
              this.#decoders.delete(pending.decoderKey);
            }
          }
          // Preparation only: the currently visible layer stays alive until
          // the new authenticated keyframe has ACTUALLY decoded and rendered.
          this.#pendingVideoStreams.set(videoSourceKey, {
            streamId: frame.streamId, decoderKey: key,
          });
        }
      }
    }
    const b = browser();
    if (!ucrWebCodecsSupported()) throw new Error("WebCodecs playback unavailable");
    let decoder = this.#decoders.get(key);
    // A newly selected encrypted video layer must start from its keyframe.
    // No decodable reference yet: ask the publisher now instead of waiting
    // for its periodic keyframe (throttled by the transport hook).
    if (frame.mediaKind === "video" && this.#awaitVideoKeyframe.has(key) && !frame.keyframe) {
      ucrRequestRemoteVideoKeyframe();
      return;
    }
    if (frame.mediaKind === "video" && !decoder && !frame.keyframe) {
      ucrRequestRemoteVideoKeyframe();
      return;
    }
    if (frame.mediaKind === "video" && frame.keyframe) this.#awaitVideoKeyframe.delete(key);
    if (frame.mediaKind === "video" && key !== this.#visibleVideoDecoderKey &&
        this.#pendingVisibleVideoDecoderKey !== key) {
      // Only the currently displayed decoder and one candidate may be alive.
      const pendingKey = this.#pendingVisibleVideoDecoderKey;
      if (pendingKey && pendingKey !== this.#visibleVideoDecoderKey) {
        this.#decoders.get(pendingKey)?.close();
        this.#decoders.delete(pendingKey);
      }
      this.#pendingVisibleVideoDecoderKey = key;
    }
    if (!decoder) {
      if (frame.mediaKind === "audio") {
        if (!this.#audioContext) throw new Error("audio playback context not provided");
        decoder = new b.AudioDecoder!({
          output: (data) => this.#playAudio(data, key),
          error: (error) => this.#onError(new Error(
            "UCR_MEDIA_AUDIO_DECODER_FAILURE", {cause: error})),
        });
        decoder.configure({codec: AUDIO_CODEC, sampleRate: AUDIO_RATE, numberOfChannels: AUDIO_CHANNELS});
      } else {
        if (!this.#videoCanvas) throw new Error("video rendering canvas not provided");
        const renderGeneration = this.#renderGeneration;
        const selectedSourceKey = videoSourceKey;
        const selectedStreamId = frame.streamId;
        const pipeline = !this.#hardwareDecoderFailed && frame.videoSourceKind === "camera"
          ? b.UcrWebCodecs?.HardwareVideoPipeline : undefined;
        const callbacks = {
          output: (video: VideoFrame) => {
            try {
              if (!this.#videoEnabled || this.#renderGeneration !== renderGeneration) return;
              // Late decoded output from retired sources may never replace the
              // one selected canvas, including after an active-speaker switch.
              if (this.#visibleVideoDecoderKey !== key &&
                  this.#pendingVisibleVideoDecoderKey !== key) return;
              const oldVisible = selectedSourceKey === null ? undefined
                : this.#activeVideoStreams.get(selectedSourceKey);
              const pending = selectedSourceKey === null ? undefined
                : this.#pendingVideoStreams.get(selectedSourceKey);
              if (selectedSourceKey !== null && oldVisible !== selectedStreamId &&
                  (pending?.streamId !== selectedStreamId || pending.decoderKey !== key)) return;
              const canvas = this.#videoCanvas!;
              const doc = (globalThis as {document?: {hidden?: boolean}}).document;
              ucrVideoCounters.decoded++;
              ucrVideoCounters.lastDecodedAt = Date.now();
              if (!ucrVideoCounters.firstDecodedAt) {
                ucrVideoCounters.firstDecodedAt = ucrVideoCounters.lastDecodedAt;
              }
              // Latch the FIRST decoded frame awaiting a visible render.
              // Advancing lastDecodedAt must not conceal a persistent draw failure.
              if (!doc?.hidden && !ucrVideoCounters.firstVisibleUnrenderedDecodeAt) {
                ucrVideoCounters.firstVisibleUnrenderedDecodeAt = ucrVideoCounters.lastDecodedAt;
              }
              const width = video.displayWidth, height = video.displayHeight;
              if (width < 1 || height < 1 || width > 7680 || height > 4320) {
                throw new Error("decoded frame exceeds secure display bounds");
              }
              const context = canvas.getContext("2d");
              if (!context) throw new Error("video canvas 2D context unavailable");
              // Render the new frame before retiring the old decoder. An invalid
              // keyframe, failed decode or rendering error must retain live video.
              if (canvas.width !== width) canvas.width = width;
              if (canvas.height !== height) canvas.height = height;
              // Preserve decode reference frames, but avoid unnecessary canvas
              // copies while this page is hidden or minimized.
              if (!doc?.hidden) {
                (context as CanvasRenderingContext2D).drawImage(video, 0, 0, width, height);
                ucrVideoCounters.rendered++;
                ucrVideoCounters.lastRenderedAt = Date.now();
                if (!ucrVideoCounters.firstRenderedAt) {
                  ucrVideoCounters.firstRenderedAt = ucrVideoCounters.lastRenderedAt;
                  const callback = (globalThis as {
                    ucrFirstAuthenticatedVideoRendered?: () => void;
                  }).ucrFirstAuthenticatedVideoRendered;
                  if (typeof callback === "function") {
                    try { callback(); } catch { /* diagnostics never block video */ }
                  }
                }
                ucrVideoCounters.firstVisibleUnrenderedDecodeAt = 0;
              } else {
                ucrVideoCounters.hiddenRenderSkips++;
              }
              if (selectedSourceKey !== null && oldVisible !== selectedStreamId) {
                this.#activeVideoStreams.set(selectedSourceKey, selectedStreamId);
                this.#pendingVideoStreams.delete(selectedSourceKey);
              }
              if (this.#visibleVideoDecoderKey !== key) {
                // Successful rendering commits the source/quality handover.
                // Active-speaker and camera/screen transitions must free every
                // previous VideoDecoder, not only a layer of this same source.
                this.#visibleVideoDecoderKey = key;
                this.#pendingVisibleVideoDecoderKey = null;
                this.#visibleVideoKind = frame.videoSourceKind === "screen_share" ?
                  "screen_share" : "camera";
                for (const [oldKey, oldDecoder] of this.#decoders) {
                  if (oldKey.startsWith("video:") && oldKey !== key) {
                    oldDecoder.close();
                    this.#decoders.delete(oldKey);
                  }
                }
                for (const oldSourceKey of this.#activeVideoStreams.keys()) {
                  if (oldSourceKey !== selectedSourceKey) this.#activeVideoStreams.delete(oldSourceKey);
                }
                this.#pendingVideoStreams.clear();
              }
            } catch (error) {
              // Browser WebCodecs calls output asynchronously. Throwing out of
              // it becomes an uncaught browser exception; report and recover.
              ucrVideoCounters.decoderFailures++;
              ucrVideoCounters.videoRenderFailures++;
              this.#retireFailedVideoDecoder(key, selectedSourceKey, selectedStreamId);
              this.#onError(new Error("UCR_MEDIA_VIDEO_RENDER_FAILURE", {cause: error}));
            } finally { video.close(); }
          },
          error: (error: Error) => {
            if (pipeline) this.#hardwareDecoderFailed = true;
            ucrVideoCounters.decoderFailures++;
            ucrVideoCounters.decoderAsyncFailures++;
            this.#retireFailedVideoDecoder(key, selectedSourceKey, selectedStreamId);
            this.#onError(new Error("UCR_MEDIA_VIDEO_DECODER_FAILURE", {cause: error}));
          },
        };
        decoder = pipeline ? pipeline.createManagedDecoder(callbacks) : new b.VideoDecoder!(callbacks);
        const codec = ucrDetectVideoCodec(frame.bytes);
        ucrVideoCounters.receivedCodec = codec;
        try {
          decoder.configure({codec});
        } catch (error) {
          ucrVideoCounters.decoderFailures++;
          ucrVideoCounters.decoderConfigFailures++;
          try { decoder.close(); } catch { /* unusable decoder */ }
          this.#retireFailedVideoDecoder(key, selectedSourceKey, selectedStreamId);
          throw new Error("UCR_MEDIA_VIDEO_DECODER_CONFIG_FAILURE", {cause: error});
        }
        this.#decoderCodecs.set(key, codec);
      }
      this.#decoders.set(key, decoder);
    } else if (frame.mediaKind === "video" && frame.keyframe) {
      const codec = ucrDetectVideoCodec(frame.bytes);
      ucrVideoCounters.receivedCodec = codec;
      if (this.#decoderCodecs.get(key) !== codec) {
        try {
          (decoder as {configure(c: unknown): void}).configure({codec});
        } catch (error) {
          ucrVideoCounters.decoderFailures++;
          ucrVideoCounters.decoderConfigFailures++;
          this.#retireFailedVideoDecoder(key, videoSourceKey, frame.streamId);
          throw new Error("UCR_MEDIA_VIDEO_DECODER_CONFIG_FAILURE", {cause: error});
        }
        this.#decoderCodecs.set(key, codec);
      }
    }
    const data = frame.bytes;
    const timestamp = Number(frame.timestamp);
    if (!Number.isSafeInteger(timestamp)) throw new Error("media timestamp exceeds browser bounds");
    if (frame.mediaKind === "audio") {
      ucrAudioCounters.received++;
      decoder.decode(new b.EncodedAudioChunk!({type: "key", timestamp, data}));
    } else {
      ucrVideoCounters.received++;
      if (!ucrVideoCounters.firstReceivedAt) ucrVideoCounters.firstReceivedAt = Date.now();
      try {
        decoder.decode(new b.EncodedVideoChunk!({
          type: frame.keyframe ? "key" : "delta", timestamp, data,
        }));
        if (Number.isFinite(timestampUs)) this.#lastVideoTimestampUs.set(key, timestampUs);
      } catch (error) {
        ucrVideoCounters.decoderFailures++;
        ucrVideoCounters.decoderDecodeFailures++;
        this.#retireFailedVideoDecoder(key, videoSourceKey, frame.streamId);
        throw new Error("UCR_MEDIA_VIDEO_DECODER_FAILURE", {cause: error});
      }
    }
  }

  #ensureAudioNode(): void {
    if (this.#audioNode || this.#audioLoading || this.#audioStopped) return;
    const context = this.#audioContext!;
    this.#audioLoading = (async () => {
      await context.audioWorklet.addModule("/audio-playout-worklet.js");
      if (this.#audioStopped) return;
      const node = new AudioWorkletNode(context, "ucr-pcm-playout", {
        numberOfInputs: 0, numberOfOutputs: 1, outputChannelCount: [1],
      });
      node.port.onmessage = ({data: m}) => {
        if (this.#audioNode !== node || this.#audioStopped) return;
        if (m.type === "ack") this.#audioInFlight = Math.max(0, this.#audioInFlight - 1);
        if (m.type !== "stats") return;
        ucrAudioCounters.playoutCompleted += m.completed;
        ucrAudioCounters.playoutCompletedNonSilent += m.nonSilent;
        ucrAudioCounters.playoutCancelled += m.discarded;
        ucrAudioCounters.dropped += m.discarded;
        ucrAudioCounters.playoutQueuedMs = Math.round(m.queued * 1000);
        ucrAudioCounters.playoutJitterMs = Math.round(m.jitter * 1000);
        ucrAudioCounters.outputPeak = ucrHoldPeak(ucrAudioCounters.outputPeak, m.peak);
        if (m.completed) ucrAudioCounters.lastPlayoutCompletedAt = Date.now();
      };
      node.onprocessorerror = () => {
        if (this.#audioNode === node && !this.#audioStopped)
          this.#onError(new Error("UCR_MEDIA_AUDIO_PLAYBACK_FAILURE"));
      };
      node.connect(context.destination);
      this.#audioNode = node;
    })().catch(error => {
      if (!this.#audioStopped)
        this.#onError(new Error("UCR_MEDIA_AUDIO_PLAYBACK_FAILURE", {cause: error}));
    }).finally(() => { this.#audioLoading = null; });
  }

  #playAudio(data: AudioData, streamKey: string): void {
    try {
      if (this.#audioStopped) return;
      ucrAudioCounters.decoded++;
      const context = this.#audioContext!;
      if (context.state !== "running") {
        this.#audioResetPending = true;
        if (context.state === "suspended") void context.resume().catch(() => {});
        ucrAudioCounters.playoutSuspendedDrops++;
        return;
      }
      this.#ensureAudioNode();
      const node = this.#audioNode;
      if (!node || this.#audioInFlight >= 16) {
        ucrAudioCounters.dropped++;
        return;
      }
      if (this.#audioResetPending) {
        node.port.postMessage({type:"reset"});
        this.#audioResetPending = false;
      }
      const pcm = new Float32Array(data.numberOfFrames);
      for (let ch = 0; ch < data.numberOfChannels; ch++) {
        const plane = new Float32Array(data.numberOfFrames);
        data.copyTo(plane, {planeIndex: ch, format: "f32-planar"});
        for (let i=0;i<pcm.length;i++) pcm[i] += plane[i]/data.numberOfChannels;
      }
      this.#audioInFlight++;
      try {
        node.port.postMessage({type:"pcm", key:streamKey, pcm,
          rate:data.sampleRate, ts:data.timestamp}, [pcm.buffer]);
      } catch (error) {
        this.#audioInFlight--;
        throw error;
      }
      ucrAudioCounters.scheduled++;
    } catch (error) {
      this.#onError(new Error("UCR_MEDIA_AUDIO_PLAYBACK_FAILURE", {cause: error}));
    } finally { data.close(); }
  }

  stop(): void {
    this.#audioStopped = true;
    const node = this.#audioNode;
    this.#audioNode = null;
    if (node) {
      node.port.onmessage = null;
      node.onprocessorerror = null;
      node.disconnect();
      node.port.postMessage({type:"stop"});
      node.port.close();
    }
    if (this.#visibilityRecovery) {
      ucrMediaVisibilityRecoveries.delete(this.#visibilityRecovery);
      this.#visibilityRecovery = null;
    }
    this.#lastVideoTimestampUs.clear();
    ucrVideoCounters.firstVisibleUnrenderedDecodeAt = 0;
    ucrVideoCounters.firstRenderedAt = 0;
    ucrVideoCounters.firstReceivedAt = 0;
    ucrVideoCounters.firstDecodedAt = 0;
    ++this.#renderGeneration;
    for (const decoder of this.#decoders.values()) decoder.close();
    this.#decoders.clear();
    this.#pendingVideoStreams.clear();
    this.#awaitVideoKeyframe.clear();
    this.#activeVideoStreams.clear();
    this.#visibleVideoDecoderKey = null;
    this.#pendingVisibleVideoDecoderKey = null;
    this.#visibleVideoKind = null;
    this.#lastScreenVideoAt = 0;
    this.#videoEnabled = true;
    this.#lowVideoPreferred = false;
  }
}
