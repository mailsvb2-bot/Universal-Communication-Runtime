// One outstanding browser stats request per physical PeerConnection.
// A timed-out read is unknown, never a zero-valued or reusable sample.
// Keep its slot until the browser operation actually settles. An essential
// sampler may reserve the next fresh read, so a phase-aligned fast timer
// cannot starve the canonical one-second measurements indefinitely.
(() => {
  "use strict";
  const owners = new WeakMap();
  async function read(pc, timeoutMs = 2500, essential = false) {
    if (!pc || pc.connectionState === "closed" || typeof pc.getStats !== "function" ||
        !Number.isFinite(timeoutMs) || timeoutMs <= 0) return null;
    let state = owners.get(pc);
    if (!state) { state = { operation: null, waiter: null }; owners.set(pc, state); }
    // Only one next-read reservation, no accumulating queue and no report
    // captured before this caller's own observation boundary is returned.
    if (state.waiter || state.operation && !essential) return null;
    let timer, ticket;
    const deadline = new Promise(resolve => { timer = setTimeout(() => resolve(null), timeoutMs); });
    try {
      if (state.operation) {
        ticket = {};
        state.waiter = ticket;
        const available = await Promise.race([state.operation.then(() => true), deadline]);
        if (!available || state.operation || pc.connectionState === "closed") return null;
        state.waiter = null;
      }
      let raw;
      try { raw = pc.getStats(); }
      catch (_) { return null; }
      const operation = Promise.resolve(raw).then(
        report => pc.connectionState === "closed" ? null : report,
        () => null,
      ).finally(() => {
        if (state.operation === operation) state.operation = null;
      });
      state.operation = operation;
      return await Promise.race([operation, deadline]);
    } finally {
      clearTimeout(timer);
      if (ticket && state.waiter === ticket) state.waiter = null;
    }
  }
  globalThis.UcrPeerStats = Object.freeze({ read });
})();
