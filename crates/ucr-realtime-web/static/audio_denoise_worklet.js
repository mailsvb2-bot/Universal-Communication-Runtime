// Work in normalized samples before scaling to RNNoise's signed PCM units.
class CabinAcousticFilter {
  constructor(rate = 48000, cutoffHz = 90) {
    const w = 2 * Math.PI * cutoffHz / rate, c = Math.cos(w);
    const alpha = Math.sin(w) / Math.SQRT2;
    this.b0 = (1 + c) / (2 * (1 + alpha));
    this.a1 = -2 * c / (1 + alpha);
    this.a2 = (1 - alpha) / (1 + alpha);
    this.reset();
  }

  reset() { this.x1 = this.x2 = this.y1 = this.y2 = 0; }

  processInPlace(samples) {
    for (let i = 0; i < samples.length; i++) {
      const x = samples[i];
      const y = this.b0 * (x - 2 * this.x1 + this.x2) - this.a1 * this.y1 - this.a2 * this.y2;
      this.x2 = this.x1; this.x1 = x;
      this.y2 = this.y1; this.y1 = y;
      const peak = Math.abs(y);
      samples[i] = peak <= 0.85 ? y : Math.sign(y) * (0.85 + 0.15 * Math.tanh((peak - 0.85) / 0.15));
    }
  }
}

class AdaptiveNoiseBlender {
  constructor() {
    this.noiseFloorRms = 0.001;
    this.wetMix = 0.35;
    this.fullWetRms = 10 ** (-42 / 20);
  }

  blendInPlace(dry, wet, vadProbability) {
    if (vadProbability < 0.25) {
      let energy = 0;
      for (let i = 0; i < dry.length; i++) energy += dry[i] * dry[i];
      this.noiseFloorRms = 0.95 * this.noiseFloorRms + 0.05 * Math.sqrt(energy / dry.length);
    }
    const ratio = Math.max(0, Math.min(1, (this.noiseFloorRms - 0.003) / (this.fullWetRms - 0.003)));
    const target = 0.3 + 0.7 * ratio;
    const start = this.wetMix;
    this.wetMix += 0.1 * (target - start);
    for (let i = 0; i < wet.length; i++) {
      const mix = start + (this.wetMix - start) * (i + 1) / wet.length;
      wet[i] = dry[i] + mix * (wet[i] - dry[i]);
    }
  }
}

// RNNoise takes 10 ms of mono PCM at 48 kHz, in signed 16-bit units.
// The output cursor always trails the input by one complete RNNoise frame.
class DenoiseProcessor extends AudioWorkletProcessor {
  constructor({processorOptions: {module}}) {
    super();
    const env = {
      emscripten_memcpy_big: (dest, src, count) => {
        this.bytes.copyWithin(dest, src, src + count);
        return dest;
      },
      emscripten_resize_heap: () => 0,
      __assert_fail: () => { throw new Error("RNNoise assertion"); },
    };
    const api = this.api = new WebAssembly.Instance(module, {env}).exports;
    this.bytes = new Uint8Array(api.memory.buffer);
    api.__wasm_call_ctors();
    this.ptr = api.malloc(480 * 4);
    if (!this.ptr || sampleRate !== 48000 || api.rnnoise_get_frame_size() !== 480)
      throw new Error("Invalid RNNoise audio format");
    this.frame = new Float32Array(api.memory.buffer, this.ptr, 480);
    // Prime the exact neural code on two dummy frames before admitting live
    // capture. Throw away the warm-up state: no synthetic history enters the
    // microphone filter. The owning graph keeps sending the unprocessed track
    // until the ready message. The live 5 ms deadline is unchanged.
    const warm = api.rnnoise_create(0);
    if (!warm) throw new Error("RNNoise warmup unavailable");
    try {
      for(let n=0;n<2;n++) {
        for(let i=0;i<480;i++) this.frame[i]=Math.sin(i*0.17)*1024 + Math.sin(i*0.073)*512;
        api.rnnoise_process_frame(warm,this.ptr,this.ptr);
      }
    } finally { api.rnnoise_destroy(warm); }
    this.state = api.rnnoise_create(0);
    if (!this.state) throw new Error("RNNoise capture state unavailable");
    this.filter = new CabinAcousticFilter(sampleRate);
    this.blender = new AdaptiveNoiseBlender();
    // The overlap-add output belongs to the previous 10 ms input block.
    this.dry = new Float32Array(480);
    this.nextDry = new Float32Array(480);
    this.frame.fill(0);
    this.index = 0;
    this.bypass = false;
    this.now = globalThis.performance?.now.bind(globalThis.performance) ?? Date.now;
    this.port.onmessage = () => { this.bypass = true; };
    this.port.postMessage("ready");
  }

  process(inputs, outputs) {
    const input = inputs[0][0], out = outputs[0][0];
    if (!input) {
      this.index = 0;
      this.frame.fill(0);
      this.dry.fill(0);
      this.filter.reset();
      out.fill(0);
      return true;
    }
    for (let i = 0; i < out.length; i++) {
      if (this.bypass) {
        out[i] = input[i];
        continue;
      }
      out[i] = this.frame[this.index];
      this.frame[this.index++] = input[i];
      if (this.index === 480) {
        this.index = 0;
        try {
          const start = this.now();
          this.filter.processInPlace(this.frame);
          this.nextDry.set(this.frame);
          for (let j = 0; j < 480; j++) this.frame[j] *= 32768;
          const vad = this.api.rnnoise_process_frame(this.state, this.ptr, this.ptr);
          for (let j = 0; j < 480; j++) this.frame[j] /= 32768;
          this.blender.blendInPlace(this.dry, this.frame, vad);
          const last = this.dry;
          this.dry = this.nextDry;
          this.nextDry = last;
          if (this.now() - start <= 5) continue;
        } catch { /* Restore the raw microphone below. */ }
        this.bypass = true;
        this.port.postMessage("bypass");
      }
    }
    return true;
  }
}
registerProcessor("ucr-rnnoise", DenoiseProcessor);
