// The physical track stays in localStream for mute, device selection and rollback.
// Never delay ICE/SDP or replace a microphone until the worklet is ready.
const integrity = "sha256-i2Ciq4j9ri0an5QCSdDrBy8ouo55b3MENHtOB4OciFM=";
let compiled;
function loadModel() {
  return compiled ??= fetch("/rnnoise.wasm", {integrity, credentials:"same-origin"})
    .then(response => {
      if (!response.ok) throw new Error("Missing RNNoise model");
      return response.arrayBuffer();
    }).then(bytes => WebAssembly.compile(bytes)).catch(error => {
      compiled = undefined;
      throw error;
    });
}

export async function connectDenoise(binding) {
  const {input, sender, current, signal} = binding;
  if (!current() || signal.aborted || sender.track !== input) return;
  const context = new AudioContext({sampleRate:48000, latencyHint:"interactive"});
  let source, node, destination, closed = false;
  function close() {
    if (closed) return;
    closed = true;
    context.onstatechange = null;
    source?.disconnect();
    node?.disconnect();
    node?.port.close();
    destination?.stream.getTracks().forEach(track => track.stop());
    context.close().catch(() => {});
    signal.removeEventListener("abort", close);
  }
  signal.addEventListener("abort", close, {once:true});
  async function bypass() {
    if (closed || binding.status === "bypass") return;
    binding.status = "bypass";
    node?.port.postMessage("bypass");
    if (current() && binding.output && sender.track === binding.output) {
      // If replacement fails, keep the pass-through graph connected.
      try { await sender.replaceTrack(input); } catch { return; }
    }
    close();
  }
  try {
    const [module] = await Promise.all([loadModel(),
      context.audioWorklet.addModule("/audio_denoise_worklet.js")]);
    if (closed || !current() || signal.aborted || sender.track !== input)
      return bypass();
    // resume() settles asynchronously; the physical microphone stays active until then.
    if (context.state === "suspended") await context.resume();
    if (closed || !current() || signal.aborted || context.state !== "running" || sender.track !== input)
      return bypass();
    source = context.createMediaStreamSource(new MediaStream([input]));
    destination = context.createMediaStreamDestination();
    destination.channelCount = 1;
    node = new AudioWorkletNode(context, "ucr-rnnoise", {
      channelCount:1, channelCountMode:"explicit", outputChannelCount:[1],
      processorOptions:{module},
    });
    const output = binding.output = destination.stream.getAudioTracks()[0];
    output.enabled = input.enabled;
    source.connect(node).connect(destination);
    // Register before replaceTrack so that a slow frame during attachment
    // also requests a return to the physical microphone.
    let pending = true, failed = false;
    const fallback = () => { if (pending) failed = true; else void bypass(); };
    node.onprocessorerror = fallback;
    node.port.onmessage = fallback;
    context.onstatechange = () => { if (context.state !== "running") fallback(); };
    await sender.replaceTrack(output);
    pending = false;
    if (failed || !current() || closed) return bypass();
    binding.status = "rnnoise";
    // Avoid cascading two suppressors. Preserve the selected physical
    // device, echo cancellation, gain control and all other constraints.
    if (input.getSettings?.().noiseSuppression) {
      try {
        await input.applyConstraints({...input.getConstraints(),noiseSuppression:false});
      } catch { /* Some microphones have fixed hardware processing. */ }
    }
  } catch {
    await bypass();
  }
}

/* rnnoise.wasm
Copyright (c) 2021, Shiguredo Inc.
Copyright (c) 2017, Mozilla
Copyright (c) 2007-2017, Jean-Marc Valin
Copyright (c) 2005-2017, Xiph.Org Foundation
Copyright (c) 2003-2004, Mark Borgerding

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions
are met:

- Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.

- Redistributions in binary form must reproduce the above copyright
notice, this list of conditions and the following disclaimer in the
documentation and/or other materials provided with the distribution.

- Neither the name of the Xiph.Org Foundation nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION
OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
