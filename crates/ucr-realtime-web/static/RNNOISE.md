# RNNoise for the microphone worklet

The scalar WASM file is the unmodified package/dist/rnnoise.wasm from
[@shiguredo/rnnoise-wasm 2022.2.0](https://www.npmjs.com/package/@shiguredo/rnnoise-wasm/v/2022.2.0).
The distributed model and code are covered by the accompanying
[RNNoise license](RNNOISE-LICENSE) from [Shiguredo](https://github.com/shiguredo/rnnoise/blob/master/COPYING).
No JavaScript loader from the package is bundled.

* npm tarball SHA-256 is `4dbab58d0c5d1df256f1a72e58d57e5e51c869317314b86505d9d581b3360980`.
* WASM SHA-256 is `8b60a2ab88fdae2d1a9f940249d0eb072f28ba8e796f7304347b4e07839c8853`.

To reproduce, run `npm pack --ignore-scripts @shiguredo/rnnoise-wasm@2022.2.0`
and extract that file with tar. Verify both digests before changing the pinned
integrity in audio_denoise.js. Run `node tools/test_audio_denoise.mjs`.

Auto processes mono audio at 48 kHz on the native RTP sender. Capture remains
available during startup, after a processor error and on a slow device.
Processing is local. The worklet processes 480 samples per call and adds one
10 ms buffer plus model and Web Audio latency. The switch is under the call's
additional device controls. Disabling processing also requests that the browser
turn off its own noise suppression without changing echo cancellation.
