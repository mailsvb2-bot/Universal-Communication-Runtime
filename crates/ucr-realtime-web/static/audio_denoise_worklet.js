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
    this.state = api.rnnoise_create(0);
    this.ptr = api.malloc(480 * 4);
    if (!this.state || !this.ptr || sampleRate !== 48000 || api.rnnoise_get_frame_size() !== 480)
      throw new Error("Invalid RNNoise audio format");
    this.frame = new Float32Array(api.memory.buffer, this.ptr, 480);
    this.frame.fill(0);
    this.index = 0;
    this.bypass = false;
    this.now = globalThis.performance?.now.bind(globalThis.performance) ?? Date.now;
    this.port.onmessage = () => { this.bypass = true; };
  }

  process(inputs, outputs) {
    const input = inputs[0][0], out = outputs[0][0];
    if (!input) {
      this.index = 0;
      this.frame.fill(0);
      out.fill(0);
      return true;
    }
    for (let i = 0; i < out.length; i++) {
      if (this.bypass) {
        out[i] = input[i];
        continue;
      }
      out[i] = this.frame[this.index] / 32768;
      this.frame[this.index++] = input[i] * 32768;
      if (this.index === 480) {
        this.index = 0;
        try {
          const start = this.now();
          this.api.rnnoise_process_frame(this.state, this.ptr, this.ptr);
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
