// Dedicated Web Worker for W3C RTCRtpScriptTransform native RTP E2EE.
//
// Runs the encoded RTP TransformStream pipeline off the main thread while
// delegating every frame's WASM seal/open to the single canonical endpoint
// owner via zero-copy ArrayBuffer transfer over a bound MessagePort.
//
// Security invariants:
// - Fail closed: unbound port, mismatched generation, unknown direction/route,
//   timeout, or null/empty WASM output ALWAYS drops the frame (never enqueues
//   plaintext).
// - Crypto stays in WASM (XChaCha20-Poly1305 + 64-byte Ed25519 signature +
//   MLS exporter key + anti-replay + publish authorization).
// - One canonical owner of MLS epoch, per-stream sequence, and anti-replay.
"use strict";

const UCR_WORKER_RPC_TIMEOUT_MS = 2000;
const UCR_VALID_DIRECTIONS = new Set(["encrypt", "decrypt"]);
const UCR_VALID_ROUTES = new Set(["audio", "video", "screen"]);

let activePort = null;
let activeGeneration = null;
let nextRequestId = 1;
const pending = new Map();

function rejectAllPending() {
  for (const entry of pending.values()) {
    if (entry.timer !== null) clearTimeout(entry.timer);
    entry.resolve(null);
  }
  pending.clear();
}

function unbindPort() {
  if (activePort) {
    try { activePort.onmessage = null; } catch (_) {}
    try { activePort.close?.(); } catch (_) {}
    activePort = null;
  }
  activeGeneration = null;
  rejectAllPending();
}

function bindPort(port, generation) {
  unbindPort();
  if (!port || typeof port.postMessage !== "function") return;
  activePort = port;
  activeGeneration = generation;
  port.onmessage = (event) => {
    const msg = event && event.data;
    if (!msg || typeof msg.id !== "number") return;
    const entry = pending.get(msg.id);
    if (!entry) return;
    pending.delete(msg.id);
    if (entry.timer !== null) clearTimeout(entry.timer);
    if (msg.ok && msg.data instanceof ArrayBuffer && msg.data.byteLength > 0) {
      entry.resolve(msg.data);
    } else {
      entry.resolve(null);
    }
  };
  if (typeof port.start === "function") port.start();
}

self.onmessage = (event) => {
  const msg = event && event.data;
  if (!msg || typeof msg !== "object") return;
  if (msg.type === "bind") {
    bindPort(msg.port, msg.generation);
  } else if (msg.type === "unbind") {
    if (msg.generation === undefined || msg.generation === activeGeneration) {
      unbindPort();
    }
  }
};

function requestTransform(direction, route, generation, frame) {
  if (!activePort || activeGeneration !== generation) return Promise.resolve(null);
  if (!frame || !(frame.data instanceof ArrayBuffer)) return Promise.resolve(null);
  const id = nextRequestId++;
  const port = activePort;
  let rtpTimestamp;
  try {
    rtpTimestamp = typeof frame.getMetadata === "function" ? frame.getMetadata()?.rtpTimestamp : undefined;
  } catch (_) {
    rtpTimestamp = undefined;
  }
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      if (pending.delete(id)) resolve(null);
    }, UCR_WORKER_RPC_TIMEOUT_MS);
    pending.set(id, { resolve, timer });
    try {
      const buf = frame.data;
      port.postMessage(
        {
          id,
          direction,
          route,
          generation,
          type: frame.type,
          timestamp: frame.timestamp,
          rtpTimestamp,
          data: buf,
        },
        [buf],
      );
    } catch (_) {
      if (pending.delete(id)) {
        clearTimeout(timer);
        resolve(null);
      }
    }
  });
}

self.onrtctransform = (event) => {
  const transformer = event && event.transformer;
  if (!transformer || !transformer.readable || !transformer.writable) return;
  const options = transformer.options || {};
  const direction = options.direction;
  const route = options.route;
  const generation = options.generation;
  const valid = UCR_VALID_DIRECTIONS.has(direction) && UCR_VALID_ROUTES.has(route);
  const stream = new TransformStream({
    async transform(frame, controller) {
      if (!valid) return;
      const payload = await requestTransform(direction, route, generation, frame);
      if (!payload) return;
      frame.data = payload;
      controller.enqueue(frame);
    },
  });
  void transformer.readable.pipeThrough(stream).pipeTo(transformer.writable).catch(() => {
    // Peer or transceiver closed.
  });
};
