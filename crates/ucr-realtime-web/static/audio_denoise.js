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

// A physical track has exactly one ordered constraint transition. A delayed
// disable from an old worklet cannot win over a later fallback or user choice.
const noiseTransitions = new WeakMap();
export function setBrowserNoiseSuppression(input, enabled) {
  if (!input || typeof input.applyConstraints !== "function") return Promise.resolve(false);
  const previous = noiseTransitions.get(input) ?? Promise.resolve();
  const pending = previous.catch(() => {}).then(async () => {
    if (input.readyState === "ended") return false;
    if (input.getSettings?.().noiseSuppression === enabled) return true;
    try {
      await input.applyConstraints({...input.getConstraints?.(),noiseSuppression:enabled});
      return input.getSettings?.().noiseSuppression === enabled;
    } catch { return false; }
  });
  noiseTransitions.set(input,pending);
  return pending;
}

// The native sender and stable graph both wait for actual processor readiness,
// including the bounded warm-up. Never replace or silence live speech while
// the worklet is loading. Keep a hard readiness deadline independent of DSP.
function waitForProcessorReady(node, signal) {
  return new Promise(resolve=>{
    let settled=false,timer;
    const finish=ok=>{
      if(settled)return;settled=true;clearTimeout(timer);
      signal?.removeEventListener("abort",aborted);node.onprocessorerror=null;node.port.onmessage=null;resolve(ok);
    };
    const aborted=()=>finish(false);
    node.onprocessorerror=()=>finish(false);
    node.port.onmessage=event=>finish(event?.data==="ready");
    timer=setTimeout(()=>finish(false),1500);
    if(signal?.aborted)finish(false);else signal?.addEventListener("abort",aborted,{once:true});
  });
}
const denoiseRetryDelay=attempt=>[10000,30000][attempt]??null;

export async function connectDenoise(binding) {
  const {input, sender, current, signal} = binding;
  if (!current() || signal.aborted || sender.track !== input) return;
  // Context allocation can fail before any graph exists (browser/device
  // limits). Let the same local bypass owner restore browser NS and schedule
  // its bounded retry; raw RTP stays attached throughout.
  let context, source, node, destination, closed = false;
  let fallbackRequested = false, fallbackExhausted = false, fallbackTimer = null, fallbackAttempts = 0;
  // The user's choice is read at the time of return, not captured when the
  // worklet was created. Keep AEC/AGC and the selected device unchanged.
  function restore() {
    if (binding.shouldRestore?.() === false) return Promise.resolve(false);
    return setBrowserNoiseSuppression(input,binding.noiseRequested?.() !== false);
  }
  function close() {
    if (closed) return;
    closed = true;
    clearTimeout(fallbackTimer);
    fallbackTimer = null;
    void restore();
    if(context) context.onstatechange = null;
    source?.disconnect();
    node?.disconnect();
    node?.port.close();
    destination?.stream.getTracks().forEach(track => track.stop());
    context?.close().catch(() => {});
    signal.removeEventListener("abort", close);
  }
  signal.addEventListener("abort", close, {once:true});
  // Raw attachment and neural reactivation have separate retry budgets.
  // A suspended graph cannot preserve speech merely by entering pass-through.
  // Do not announce successful fallback or schedule another neural graph
  // until the original physical track is actually attached.
  function finishFallback() {
    binding.status = "bypass";
    close();
    const delay=denoiseRetryDelay(binding.retryAttempt??0);
    if(delay!==null&&current()&&!signal.aborted&&sender.track===input&&binding.noiseRequested?.()!==false)binding.onBypass?.(delay);
  }
  async function attachRaw() {
    fallbackTimer = null;
    if (closed || signal.aborted || !current()) { close(); return; }
    if (sender.track === input) { finishFallback(); return; }
    if (!binding.output || sender.track !== binding.output || input.readyState === "ended") { close(); return; }
    const delay = [80,200,500][fallbackAttempts++];
    try { await sender.replaceTrack(input); } catch {}
    if (closed || signal.aborted || !current()) { close(); return; }
    if (sender.track === input) { finishFallback(); return; }
    if (sender.track !== binding.output) { close(); return; }
    if (delay !== undefined) {
      fallbackTimer = setTimeout(() => { void attachRaw(); }, delay);
      return;
    }
    // Never detach a surviving pass-through graph merely because the sender
    // rejected replacement. Surface exhaustion instead of reporting success.
    fallbackExhausted = true;
    binding.status = context?.state === "running" ? "bypass" : "unavailable";
    binding.onFallbackUnavailable?.();
  }
  async function bypass() {
    if (closed || fallbackRequested) return;
    fallbackRequested = true;
    binding.status = "recovering";
    // Browser NS is restored independently; the existing physical input
    // retains its mute state and AEC/AGC constraints.
    void restore();
    node?.port.postMessage("bypass");
    await attachRaw();
  }
  try {
    context = new AudioContext({sampleRate:48000, latencyHint:"interactive"});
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
    const ready=waitForProcessorReady(node,signal);
    source.connect(node).connect(destination);
    if(!await ready||closed||!current()||signal.aborted||context.state!=="running")return bypass();
    // Register before replaceTrack so that a slow frame during attachment
    // also requests a return to the physical microphone.
    let pending = true, failed = false;
    const fallback = () => { if (pending) failed = true; else void bypass(); };
    node.onprocessorerror = fallback;
    node.port.onmessage = fallback;
    context.onstatechange = () => {
      if (fallbackExhausted && current() && !signal.aborted && sender.track===output) {
        binding.status=context.state==="running"?"bypass":"unavailable";
      } else if (context.state !== "running") fallback();
    };
    await sender.replaceTrack(output);
    pending = false;
    if (failed || !current() || closed) return bypass();
    binding.status = "rnnoise";
    // Avoid cascading two suppressors. Preserve the selected physical
    // device, echo cancellation, gain control and all other constraints.
    if (current() && !closed && binding.status === "rnnoise") {
      await setBrowserNoiseSuppression(input,false);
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

// The WebCodecs producer has no RTCRtpSender. Give it a stable audio track
// with a direct path immediately and switch the graph internally once the
// same RNNoise worklet is ready. Camera/encoder ownership is unchanged.
const captureGraphs = new WeakMap();
const unusableCaptureTracks = new WeakSet();
const workletModules = new WeakMap();
function loadWorklet(context) {
  let pending = workletModules.get(context);
  if (!pending) {
    pending = context.audioWorklet.addModule("/audio_denoise_worklet.js").catch(error=>{
      workletModules.delete(context);throw error;
    });
    workletModules.set(context,pending);
  }
  return pending;
}
export function syncDenoiseCaptureMute(input) {
  const graph=captureGraphs.get(input);
  if(graph)graph.track.enabled=input.enabled;
}
export function refreshDenoiseCapture(input) {
  return captureGraphs.get(input)?.refresh();
}
export function denoiseCaptureStatus(input) {
  return captureGraphs.get(input)?.status??"off";
}
export function createDenoiseCapture(input, context, noiseRequested, onUnavailable, timers={setTimeout,clearTimeout}) {
  if (!input || input.readyState==="ended" || typeof AudioWorkletNode==="undefined" || unusableCaptureTracks.has(input)) return null;
  if(captureGraphs.has(input))return null;
  let ownContext=false;
  // Playback may run at 44.1 kHz. A dedicated 48 kHz capture graph is
  // permitted only if already running; never await a gesture to send speech.
  if(!context||context.state!=="running"||context.sampleRate!==48000){
    try{context=new AudioContext({sampleRate:48000,latencyHint:"interactive"});ownContext=true;}
    catch{return null;}
    if(context.state!=="running"||context.sampleRate!==48000){void context.close().catch(()=>{});return null;}
  }
  let source,destination,node,closed=false,generation=0,retries=0,retryTimer=null,pendingReady=null;
  try {
    source=context.createMediaStreamSource(new MediaStream([input]));
    destination=context.createMediaStreamDestination();destination.channelCount=1;
    source.connect(destination);
  } catch { source?.disconnect();if(ownContext)void context.close().catch(()=>{});return null; }
  const track=destination.stream.getAudioTracks()[0];
  track.enabled=input.enabled;
  let direct=true;
  const restore=()=>setBrowserNoiseSuppression(input,noiseRequested()!==false);
  const cancelRetry=()=>{if(retryTimer!==null){timers.clearTimeout(retryTimer);retryTimer=null;}};
  const raw=()=>{
    pendingReady?.abort();pendingReady=null;
    if(!direct){source.disconnect();source.connect(destination);direct=true;}
    if(node){node.onprocessorerror=null;node.port.onmessage=null;node.disconnect();node.port.close();node=null;}
  };
  const stop=()=>{
    if(closed)return;closed=true;generation++;cancelRetry();pendingReady?.abort();pendingReady=null;
    context.removeEventListener?.("statechange",stateChanged);
    input.removeEventListener?.("ended",stop);
    if(captureGraphs.get(input)===graph)captureGraphs.delete(input);
    source.disconnect();if(node){node.onprocessorerror=null;node.port.onmessage=null;node.disconnect();node.port.close();}
    track.stop();if(ownContext)void context.close().catch(()=>{});void restore();
  };
  const stateChanged=()=>{
    if(closed||context.state==="running")return;
    // A suspended/closed graph itself cannot carry speech. Reuse the existing
    // producer recovery just once; the next attach uses the physical track.
    unusableCaptureTracks.add(input);graph.status="bypass";void restore();stop();onUnavailable();
  };
  const scheduleRetry=()=>{
    cancelRetry();const delay=denoiseRetryDelay(retries),epoch=generation;
    if(delay===null||closed||noiseRequested()===false)return;
    retries++;retryTimer=timers.setTimeout(()=>{
      retryTimer=null;if(!closed&&generation===epoch&&context.state==="running"&&noiseRequested()!==false)void refresh(true);
    },delay);
  };
  const refresh=async(retry=false)=>{
    const epoch=++generation;
    if(closed)return;
    cancelRetry();if(!retry)retries=0;
    raw();graph.status=noiseRequested()!==false?"loading":"off";
    void restore();
    if(noiseRequested()===false)return;
    try {
      const [module]=await Promise.all([loadModel(),loadWorklet(context)]);
      if(closed||generation!==epoch||context.state!=="running"||noiseRequested()===false)return;
      const worklet=new AudioWorkletNode(context,"ucr-rnnoise",{channelCount:1,channelCountMode:"explicit",outputChannelCount:[1],processorOptions:{module}});
      node=worklet;
      pendingReady=new AbortController();
      const ready=await waitForProcessorReady(node,pendingReady.signal);
      if(closed||generation!==epoch||node!==worklet)return;
      pendingReady=null;
      if(!ready){raw();graph.status="bypass";void restore();scheduleRetry();return;}
      const fallback=()=>{
        if(closed||generation!==epoch||node!==worklet)return;
        ++generation;raw();graph.status="bypass";void restore();scheduleRetry();
      };
      node.onprocessorerror=fallback;node.port.onmessage=fallback;
      // No duplicate contribution and no new capture/transceiver. The output
      // track and its timestamp owner remain stable for the whole graph life.
      source.disconnect();direct=false;source.connect(node).connect(destination);
      graph.status="rnnoise";
      await setBrowserNoiseSuppression(input,false);
    } catch { if(!closed&&generation===epoch){raw();graph.status="bypass";void restore();scheduleRetry();} }
  };
  const graph={track,stop,refresh,status:"loading"};
  captureGraphs.set(input,graph);
  context.addEventListener?.("statechange",stateChanged);
  input.addEventListener?.("ended",stop,{once:true});
  void refresh();
  return graph;
}
