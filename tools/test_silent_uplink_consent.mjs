import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const source = fs.readFileSync(new URL("../crates/ucr-realtime-web/static/webrtc_session.js", import.meta.url), "utf8");
const start = source.indexOf("      // A VPN can black-hole just the uplink.");
const end = source.indexOf("      const receiptStalled=", start);
assert.ok(start >= 0 && end > start, "uplink consent detector not found");
const detector = vm.runInNewContext("(function(c){\nconst {pathTicks,cur,prev,health,restarting,lastConsentAt,now,elapsed,receipt}=c;\n" +
  source.slice(start, end) + "\nreturn consentStalled;\n})");

function run(options = {}) {
  const pathTicks = [];
  let result = false;
  const windows = options.windows ?? [{}, {}, {}];
  for (const window of windows) {
    const o = { ...options, ...window };
    const elapsed = o.elapsed ?? 1000;
    pathTicks.push({});
    result = detector({
      pathTicks,
      prev: { resp: 5, aOut: 100, sealedAudioBytes: 1000, checks: 10 },
      cur: {
        pair: o.pair ?? "succeeded", dtls: "connected", ice: "connected",
        resp: o.resp ?? 5, aOut: 150, sealedAudioBytes: 2000,
        checks: 10 + (o.checks ?? 1), bwe: o.bwe ?? 100000,
      },
      health: { pairChanged: o.pairChanged ?? false, audio: { freshPlayout: o.freshPlayout ?? true } },
      restarting: o.restarting ?? null,
      lastConsentAt: 1000, now: 1000 + (o.consentAge ?? 3000), elapsed,
      receipt: o.receipt === undefined ? null : o.receipt,
    });
  }
  return Boolean(result);
}

const flowing = { delta: 12, flowing: 2, windows: 0 };
const quiet = { delta: 0, flowing: 0, windows: 1, quietMs: 1700 };

assert.equal(run({ receipt: flowing }), false, "succeeded pair with flowing SFU receipts must not restart");
assert.equal(run({ receipt: null }), true, "succeeded pair, unanswered checks and missing receipts must restart");
assert.equal(run({ receipt: quiet }), true, "succeeded pair, unanswered checks and stalled SFU receipts must restart");
assert.equal(run({ windows: [{}, { receipt: flowing }, {}] }), false, "a window of flowing receipts prevents the new branch");
assert.equal(run({ receipt: null, resp: 6 }), false, "received consent response proves the uplink");
assert.equal(run({ checks: 0 }), false, "succeeded pair needs actual unanswered consent checks");
assert.equal(run({ windows: [{ checks: 1 }, { checks: 0 }, { checks: 0 }] }), false, "one unanswered check is insufficient");
assert.equal(run({ consentAge: 2499 }), false, "recent consent must prevent a restart");
assert.equal(run({ windows: [{}, {}] }), false, "three windows are required");
assert.equal(run({ pairChanged: true }), false);
assert.equal(run({ restarting: {} }), false);
assert.equal(run({ pair: "new" }), false);
assert.equal(run({ windows: [
  { pair: "in-progress" }, { pair: "succeeded" }, { pair: "succeeded" },
] }), true, "mixed in-progress and succeeded windows without receipts");
assert.equal(run({ windows: [
  { pair: "in-progress" }, { pair: "succeeded", receipt: flowing }, { pair: "succeeded" },
] }), false);
assert.equal(run({ pair: "in-progress" }), true, "existing in-progress detection remains active");
assert.equal(run({ pair: "in-progress", checks: 0, windows: [{ bwe: 100000 }, {}, { bwe: 70000 }] }), true,
  "existing in-progress bandwidth-drop detection remains active");
console.log("silent uplink consent: all checks passed");
