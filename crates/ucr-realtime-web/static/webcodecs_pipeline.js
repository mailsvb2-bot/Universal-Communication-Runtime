// WebCodecs is an endpoint codec, never an alternative to MLS authorization.
// The SDK already owns capture, pacing and sealing on its DataChannel route.
// Standalone hosts must supply an authenticated envelope sink and opener.
(function (global) {
  "use strict";
  const preferred = ["avc1.42001f", "avc1.4d0028", "vp8"];
  const cameras = new WeakMap();
  const supportedDecoders = new Set();
  const maxBytes = 1_048_576;
  const bytes = (data, bound = maxBytes) =>
    data instanceof Uint8Array && data.length > 0 && data.length <= bound;
  const envelope = data => bytes(data, maxBytes + 8192);
  const encoderConfig = (codec, settings) => ({
    width: 1280, height: 720, bitrate: 800000, framerate: 24,
    ...settings, codec, hardwareAcceleration: "prefer-hardware", latencyMode: "realtime",
    // Carry SPS/PPS inside the protected key frame, never out of band.
    ...(codec.startsWith("avc1.") ? {avc: {format: "annexb"}} : {}),
  });
  const decoderConfig = codec => ({codec, hardwareAcceleration: "prefer-hardware", optimizeForLatency: true});

  const QUALITY_PROFILES = Object.freeze([
    {minBps: 1400000, width: 1920, height: 1080, fps: 30, label: "1080p30"},
    {minBps: 650000, width: 1280, height: 720, fps: 30, label: "720p30"},
    {minBps: 280000, width: 854, height: 480, fps: 24, label: "480p24"},
    {minBps: 90000, width: 640, height: 360, fps: 15, label: "360p15"},
    {minBps: 0, width: 320, height: 180, fps: 10, label: "180p10"},
  ].map(Object.freeze));

  function selectVideoProfile(bitrateBps, maxFps = 30, nativeWidth = 1920, nativeHeight = 1080) {
    const chosen = QUALITY_PROFILES.find(p => bitrateBps >= p.minBps) ?? QUALITY_PROFILES.at(-1);
    return {
      width: Math.min(chosen.width, nativeWidth || chosen.width),
      height: Math.min(chosen.height, nativeHeight || chosen.height),
      framerate: Math.min(chosen.fps, maxFps || chosen.fps),
      bitrate: Math.max(24000, bitrateBps),
      label: chosen.label,
    };
  }

  // Keep the first reference small without upscaling or distorting the source.
  function instantFirstFrameConfig(config) {
    const w = config.width || 1280, h = config.height || 720;
    const scale = Math.min(1, 640 / w, 360 / h);
    const even = x => Math.max(2, 2 * Math.floor(x * scale / 2));
    return {...config, width: even(w), height: even(h),
      bitrate: Math.min(config.bitrate || 250000, 250000), framerate: Math.min(config.framerate || 24, 24)};
  }

  // Never synthesize temporal IDs by counting frames. Only the encoder
  // knows which reference dependencies may safely be discarded.
  function temporalLayerId(chunk, metadata) {
    const tid = metadata?.svc?.temporalLayerId;
    return chunk.type !== "key" && (tid === 1 || tid === 2) ? tid : 0;
  }

  class HardwareVideoPipeline {
    constructor({endpoint, streamId, sealChunk, openChunk, onEncodedPacket, onDecodedFrame, onFallback} = {}) {
      // The endpoint reserves the sequence and authorizes, signs and seals the
      // complete frame. A rejected promise or null never produces a packet.
      if (endpoint && streamId) {
        sealChunk = (data, meta) => endpoint.sealForNativeRtp({
          mediaKind: "video", videoSourceKind: "camera", streamId,
          timestamp: BigInt(meta.timestamp), keyframe: meta.isKey, bytes: data,
        });
      }
      Object.assign(this, {sealChunk, openChunk, onEncodedPacket, onDecodedFrame, onFallback});
      this.generation = 0;
      this.instantTarget = this.instantTimer = null;
      this.scalabilityMode = null;
      this.encoder = this.decoder = this.reader = this.track = null;
      this.codec = null;
      this.currentProfile = null;
      this.active = false;
      this.encodedCount = this.droppedBackpressure = 0;
      this.pending = 0;
      this.forceKeyFrame = this.needKey = true;
      this.outgoing = this.incoming = Promise.resolve();
    }

    static async detectSupport({codecs = preferred, ...settings} = {}) {
      if (global.VideoEncoder && global.VideoDecoder && global.MediaStreamTrackProcessor &&
          global.EncodedVideoChunk) {
        for (const codec of codecs) {
          try {
            const enc = await global.VideoEncoder.isConfigSupported(encoderConfig(codec, settings));
            if (enc?.supported && (await global.VideoDecoder.isConfigSupported(decoderConfig(codec)))?.supported) {
              supportedDecoders.add(codec);
              return {supported: true, codec};
            }
          } catch { /* try the next permitted profile */ }
        }
      }
      return {supported: false, codec: null};
    }

    static instantFirstFrameConfig(config) { return instantFirstFrameConfig(config); }
    static async supportsTemporalLayers(config) {
      try {
        const result = await global.VideoEncoder?.isConfigSupported?.({...config, scalabilityMode: "L1T3"});
        // An older WebIDL implementation can silently drop an unknown field.
        return result?.supported === true && result.config?.scalabilityMode === "L1T3";
      } catch { return false; }
    }

    static temporalLayerId(chunk, metadata) { return temporalLayerId(chunk, metadata); }

    static forCamera(track) { return cameras.get(track); }

    // Reuse the SDK's single reader and canonical emit -> WASM -> send queue.
    // No second track, replay window or keyframe scheduler is created.
    static createManagedEncoder(track, {output, error}) {
      const pipeline = new HardwareVideoPipeline({onFallback: (_, err) => error(err)});
      pipeline._encoder(track, output);
      return {
        get encodeQueueSize() { return pipeline.encoder?.encodeQueueSize ?? Infinity; },
        configure(config) {
          try {
            pipeline.encoder.configure(encoderConfig(config.codec, config));
          } catch {
            // A synchronous hardware rejection leaves the SDK configuration
            // available. Asynchronous failures use the SDK software restart.
            try { pipeline.encoder.configure({...config, hardwareAcceleration: "no-preference"}); }
            catch (err) {
              void pipeline.stop();
              throw err;
            }
          }
          pipeline.currentProfile = null;
          pipeline.codec = config.codec;
          pipeline.scalabilityMode = config.scalabilityMode ?? null;
          pipeline.active = true;
        },
        encode(frame, options) {
          pipeline.encoder.encode(frame, {keyFrame: pipeline.forceKeyFrame || options?.keyFrame});
          pipeline.forceKeyFrame = false;
        },
        flush() { return pipeline.encoder.flush(); },
        close() { void pipeline.stop(); },
      };
    }

    static createManagedDecoder({output, error}) {
      const decoder = new global.VideoDecoder({output, error});
      return {
        configure(config) {
          if (supportedDecoders.has(config.codec)) {
            try { decoder.configure(decoderConfig(config.codec)); return; }
            catch { supportedDecoders.delete(config.codec); }
          }
          decoder.configure(config);
        },
        decode(chunk) { decoder.decode(chunk); },
        close() { decoder.close(); },
      };
    }

    _encoder(track, output) {
      const id = this.generation;
      this.encoder = new global.VideoEncoder({
        output: (chunk, metadata) => {
          if (id === this.generation && this.active) output(chunk, metadata);
        },
        error: err => this._fail(id, "encoder-error", err),
      });
      this.track = track;
      cameras.set(track, this);
    }

    isActive() { return this.active && this.encoder?.state === "configured"; }
    requestKeyFrame() { this.forceKeyFrame = true; }

    async applyTargetBudget(bitrateBps, maxFps = 30, nativeDims = {}) {
      if (!this.isActive() || !Number.isFinite(bitrateBps) || bitrateBps <= 0) return null;
      const next = selectVideoProfile(bitrateBps, maxFps, nativeDims.width, nativeDims.height);
      // The arbiter can explicitly budget slides below the moving-picture floor.
      next.bitrate = Math.min(next.bitrate, bitrateBps);
      const old = this.currentProfile;
      // The codec may retain a conservative lower allocation to avoid
      // needless keyframes on small upward noise. A decrease is a hard
      // ceiling from the arbiter and must never be swallowed by hysteresis.
      if (old && old.width === next.width && old.height === next.height &&
          old.framerate === next.framerate && old.label === next.label &&
          (old.bitrate === next.bitrate || (old.bitrate >= 24000 &&
           old.bitrate < next.bitrate && next.bitrate - old.bitrate < 50000))) return old;
      const id = this.generation;
      if (!await this.reconfigure(next) || id !== this.generation) return null;
      this.currentProfile = next;
      return next;
    }

    async reconfigure(settings) {
      if (!this.isActive()) return false;
      try {
        this._cancelInstant();
        const config = encoderConfig(this.codec, settings);
        if (this.scalabilityMode) config.scalabilityMode = this.scalabilityMode;
        this.encoder.configure(config);
        this.currentProfile = null;
        this.intervalUs = 1e6 / config.framerate;
        this.requestKeyFrame();
        return true;
      } catch (err) {
        return this._fail(this.generation, "reconfigure-error", err);
      }
    }

    _cancelInstant() {
      if (this.instantTimer !== null) global.clearTimeout(this.instantTimer);
      this.instantTarget = this.instantTimer = null;
    }

    async startSenderWithInstantFirstFrame(track, targetConfig = {}) {
      if (this.encoder || this.starting || cameras.has(track)) return false;
      const native = track.getSettings?.() ?? {};
      const target = {...targetConfig, width: Math.min(native.width || 1920, targetConfig.width || 1920),
        height: Math.min(native.height || 1080, targetConfig.height || 1080),
        framerate: Math.min(native.frameRate || 30, targetConfig.framerate || 30)};
      const config = instantFirstFrameConfig(target);
      this.instantTarget = target;
      const id = this.generation;
      if (!await this.startSender(track, config) || id !== this.generation) return false;
      this.currentProfile = {...config, label: "instant-360p"};
      return true;
    }

    _firstReferenceSent(id) {
      const target = this.instantTarget;
      if (id !== this.generation || !target || this.instantTimer !== null || !(target.bitrate > 250000)) return;
      this.instantTimer = global.setTimeout(() => {
        if (id !== this.generation || !this.isActive() || this.instantTarget !== target) return;
        this.instantTimer = this.instantTarget = null;
        void this.applyTargetBudget(target.bitrate, target.framerate, target);
      }, 1500);
    }

    async startSender(track, settings = {}) {
      if (this.encoder || this.starting || cameras.has(track)) return false;
      const id = this.generation;
      this.starting = true;
      try {
        const probe = await HardwareVideoPipeline.detectSupport(settings);
        if (id !== this.generation) return false;
        if (!probe.supported) return this._fail(id, "unsupported");
        if (cameras.has(track)) return this._fail(id, "camera-in-use");
        if (!this.sealChunk || !this.onEncodedPacket) return this._fail(id, "missing-e2ee");
        const {codecs, ...config} = settings;
        this.codec = probe.codec;
        this._encoder(track, (chunk, metadata) => this._seal(id, chunk, metadata));
        this.scalabilityMode = config.scalabilityMode ?? null;
        const initial = encoderConfig(this.codec, config);
        this.encoder.configure(initial);
        this.intervalUs = 1e6 / initial.framerate;
        this.reader = new global.MediaStreamTrackProcessor({track}).readable.getReader();
        this.active = this.forceKeyFrame = true;
        this.encodedCount = this.droppedBackpressure = 0;
        void this._capture(id, this.reader);
        return true;
      } catch (err) {
        return this._fail(id, "start-error", err);
      } finally {
        if (id === this.generation) this.starting = false;
      }
    }

    async _capture(id, reader) {
      let lastTimestamp = -Infinity;
      try {
        while (id === this.generation) {
          const {value: frame, done} = await reader.read();
          try {
            if (id !== this.generation) return;
            if (done || !frame) return this._fail(id, "capture-ended");
            // The framerate option controls the encoder rate model, not
            // capture cadence. Skip before encoding so references stay intact.
            if (this.encoder.encodeQueueSize > 2 || this.pending >= 3) {
              this.droppedBackpressure++;
              continue;
            }
            if (!this.forceKeyFrame && frame.timestamp >= lastTimestamp &&
                frame.timestamp - lastTimestamp < this.intervalUs - 1) continue;
            lastTimestamp = frame.timestamp;
            this.encoder.encode(frame, {keyFrame: this.forceKeyFrame || this.encodedCount % 60 === 0});
            this.encodedCount++;
            this.forceKeyFrame = false;
          } finally { frame?.close(); }
        }
      } catch (err) { this._fail(id, "capture-error", err); }
    }

    _seal(id, chunk, metadata) {
      if (!chunk.byteLength || chunk.byteLength > maxBytes || this.pending >= 3)
        return this._fail(id, "encoder-overflow");
      this.pending++;
      this.outgoing = this.outgoing.then(async () => {
        if (id !== this.generation) return;
        const plain = new Uint8Array(chunk.byteLength);
        chunk.copyTo(plain);
        const key = chunk.type === "key";
        const tid = temporalLayerId(chunk, metadata);
        const wire = await this.sealChunk(plain, {codec: this.codec, isKey: key, temporalLayerId: tid,
          timestamp: chunk.timestamp, decoderConfig: metadata?.decoderConfig ?? null});
        if (id !== this.generation) return;
        if (!envelope(wire) || wire.buffer === plain.buffer ||
            (wire.length === plain.length && wire.every((value, i) => value === plain[i])))
          return this._fail(id, "seal-rejected");
        // The native packetizer receives only the negotiated one-byte
        // extension alongside the sealed envelope, never the clear frame.
        const sent = await this.onEncodedPacket(wire, key, Uint8Array.of(tid));
        if (sent !== false && key) this._firstReferenceSent(id);
      }).catch(err => this._fail(id, "seal-error", err))
        .finally(() => { if (id === this.generation) this.pending--; });
    }

    startReceiver(codec = this.codec ?? preferred[0]) {
      const id = this.generation;
      if (this.decoder) return false;
      if (!global.VideoDecoder || !global.EncodedVideoChunk) return this._fail(id, "unsupported");
      if (!this.openChunk || !this.onDecodedFrame) return this._fail(id, "missing-e2ee");
      try {
        this.decoder = new global.VideoDecoder({
          output: frame => {
            try { if (id === this.generation) this.onDecodedFrame(frame); }
            catch (err) { this._fail(id, "render-error", err); }
            finally { frame.close(); }
          },
          error: err => this._fail(id, "decoder-error", err),
        });
        this.decoder.configure(decoderConfig(codec));
        this.needKey = true;
        this.opening = 0;
        return true;
      } catch (err) { return this._fail(id, "receiver-error", err); }
    }

    pushIncomingWire(wire) {
      const id = this.generation;
      if (this.decoder?.state !== "configured" || !envelope(wire)) return false;
      if (this.opening >= 5) return this._fail(id, "decoder-overflow");
      this.opening++;
      this.incoming = this.incoming.then(async () => {
        if (id !== this.generation) return false;
        const frame = await this.openChunk(wire);
        if (id !== this.generation) return false;
        if (!bytes(frame?.data) || !Number.isSafeInteger(frame.timestamp) || frame.timestamp < 0 ||
            typeof frame.isKey !== "boolean") return this._fail(id, "open-rejected");
        if (this.decoder.decodeQueueSize > 4) {
          this.needKey = true;
          return false;
        }
        if (this.needKey && !frame.isKey) return false;
        this.decoder.decode(new global.EncodedVideoChunk({
          type: frame.isKey ? "key" : "delta", timestamp: frame.timestamp, data: frame.data,
        }));
        this.needKey = false;
        return true;
      }).catch(err => this._fail(id, "decode-error", err))
        .finally(() => { if (id === this.generation) this.opening--; });
      return this.incoming;
    }

    _fail(id, reason, error) {
      if (id === this.generation) {
        void this.stop();
        // Fallback notification cannot resurrect this generation.
        try { Promise.resolve(this.onFallback?.(reason, error)).catch(() => {}); }
        catch { /* the encrypted path is already retired */ }
      }
      return false;
    }

    async stop() {
      this.generation++;
      this._cancelInstant();
      this.scalabilityMode = null;
      this.active = this.starting = false;
      this.currentProfile = null;
      const reader = this.reader;
      if (cameras.get(this.track) === this) cameras.delete(this.track);
      for (const codec of [this.encoder, this.decoder]) {
        try { if (codec && codec.state !== "closed") codec.close(); } catch { /* retired */ }
      }
      this.reader = this.encoder = this.decoder = this.track = null;
      this.pending = 0;
      this.outgoing = this.incoming = Promise.resolve();
      try { await reader?.cancel(); } catch { /* already stopped */ }
    }
  }

  global.UcrWebCodecs = Object.freeze({HardwareVideoPipeline, QUALITY_PROFILES, selectVideoProfile, temporalLayerId});
})(typeof window !== "undefined" ? window : globalThis);
