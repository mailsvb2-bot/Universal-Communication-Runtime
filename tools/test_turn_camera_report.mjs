import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

const fixture = readFileSync(new URL("./rtp_turn_handover.js", import.meta.url), "utf8");
const start = fixture.indexOf("  function localCameraReport(");
const end = fixture.indexOf("  window.handover=", start);
assert.ok(start >= 0 && end > start);
const select = vm.runInNewContext(fixture.slice(start, end) + "\nlocalCameraReport");
const stats = (...reports) => new Map(reports.map(r => [r.id, r]));
const track = { id: "local-camera", kind: "video" };
const source = { type: "media-source", kind: "video", id: "source", trackIdentifier: track.id, frames: 31 };
const outbound = (id, mediaSourceId, active) => ({ id, mediaSourceId, type: "outbound-rtp", kind: "video", active });
const camera = outbound("rtp-camera", source.id, true);
const unbound = outbound("unbound-placeholder", undefined, true);
const retired = outbound("retired-camera", source.id, false);

test("ignores an earlier empty slot and a retired encoding", () => {
  const otherTrack = { ...source, id: "screen-source", trackIdentifier: "screen" };
  const existingScreen = outbound("rtp-screen", otherTrack.id, true);
  const known = select(stats(unbound, existingScreen, retired, camera, source, otherTrack), track);
  assert.equal(known.rtp, camera);
  assert.equal(known.source, source);
});

test("capture remains measurable while RTP is inactive or unreported", () => {
  assert.equal(select(stats(source, retired), track).rtp, retired);
  const known = select(stats(source, unbound), track);
  assert.equal(known.rtp, null);
  assert.equal(known.source.frames, 31);
});

test("does not treat an unknown or ambiguous sender as a measured freeze", () => {
  assert.equal(select(stats(camera, unbound), track).rtp, null);
  assert.equal(select(stats(source, camera, { ...camera, id: "other-layer" }), track).rtp, null);
  assert.equal(select(stats(source, camera), null).source, null);
});
