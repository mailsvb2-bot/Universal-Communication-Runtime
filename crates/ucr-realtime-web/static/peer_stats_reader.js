// One outstanding browser stats request per physical PeerConnection.
// A timed-out read is unknown, never a zero-valued or reusable sample.
// Keep its slot until the browser operation actually settles: racing a
// deadline must not create an unbounded queue of orphaned getStats calls.
(() => {
  "use strict";
  const pending = new WeakMap();
  async function read(pc, timeoutMs = 2500) {
    if (!pc || pc.connectionState === "closed" || typeof pc.getStats !== "function" ||
        pending.has(pc) || !Number.isFinite(timeoutMs) || timeoutMs <= 0) return null;
    const slot = {};
    pending.set(pc, slot);
    let timer;
    try {
      let raw;
      try { raw = pc.getStats(); }
      catch (_) { pending.delete(pc); return null; }
      const operation = Promise.resolve(raw).then(
        report => pc.connectionState === "closed" ? null : report,
        () => null,
      ).finally(() => {
        if (pending.get(pc) === slot) pending.delete(pc);
      });
      return await Promise.race([
        operation,
        new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs); }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
  globalThis.UcrPeerStats = Object.freeze({ read });
})();
