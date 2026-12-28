import assert from "node:assert/strict";
import {observeSendQueue} from "../crates/ucr-realtime-web/static/media_arbiter.js";

// Replay cumulative W3C stats. The first observation cannot charge the
// current route for packets sent before this sampler took ownership.
function fixture() {
  const track = {};
  let state, now = 100000, packets = 2000, seconds = 800, responses = 10;
  return function tick({delay = 4, rttMs = 50, consent = true, tier = 4, step = 1000,
      pairId = "wifi", camera = track, count = 20, rtp = {}, ...override} = {}) {
    now += step;
    packets += count;
    seconds += count * delay / 1000;
    if (consent) responses++;
    state = observeSendQueue(state, {now, pairId, track: camera, responses, rttMs, tier,
      rtp: {id: "camera", ssrc: 3, timestamp: now, packetsSent: packets, totalPacketSendDelay: seconds, ...rtp},
      ...override});
    return state;
  };
}
function warmed() {
  const tick = fixture();
  assert.equal(tick().delayMs, null);
  for (let i = 0; i < 5; i++) assert.equal(tick().delayMs, 4);
  return tick;
}

const high = {rttMs: 180, delay: 82};
{
  const tick = warmed();
  assert.equal(tick(high).state, "normal", "one burst cannot cost a tier");
  assert.equal(tick().state, "normal");
  assert.equal(tick(high).state, "normal");
  const hit = tick(high);
  assert.equal(hit.state, "congested");
  assert.equal(hit.ceiling, 3);
  for (let n = 0; n < 8; n++) assert.equal(tick({...high, tier: 3}).ceiling, 3);
  assert.equal(tick().ceiling, 3);
  assert.equal(tick().ceiling, 3);
  assert.equal(tick().state, "normal");
}
{
  const tick = fixture();
  for (let n = 0; n < 90; n++) {
    const state = tick({rttMs: n === 12 ? 2 : 270});
    assert.equal(state.state, "normal", "stable long RTT and one low outlier");
    assert.ok(state.history.length <= 32);
  }
}
{
  const tick = warmed();
  tick(high);
  tick({...high, rttMs: null});
  assert.equal(tick(high).ceiling, null, "an unmeasured reply broke the RTT streak");
  assert.equal(tick({...high, consent: false}).ceiling, null);
  assert.equal(tick(high).ceiling, 3, "independent replies can be several ticks apart");
}
{
  const tick = warmed();
  tick(high);
  for (let n = 0; n < 8; n++) {
    const state = tick({...high, consent: false});
    assert.equal(state.state, "warning", "cached consent cannot corroborate the queue");
    assert.equal(state.ceiling, null);
  }
  assert.equal(tick(high).ceiling, null, "old rise expired");
  assert.equal(tick(high).ceiling, 3);
}
{
  const tick = warmed();
  tick({rttMs: 100, delay: 59});
  assert.equal(tick({rttMs: 100, delay: 59}).state, "normal");
  tick({rttMs: 101});
  assert.equal(tick({rttMs: 101}).state, "warning", "RTT alone cannot lower the regular tier");
  tick({rttMs: 101, delay: 60});
  assert.equal(tick({rttMs: 101, delay: 60, tier: 1}).ceiling, 1, "preserve the base picture");
}
for (const patch of [
  {pairId: "lte"}, {camera: {}}, {rtp: {id: "new"}}, {rtp: {ssrc: 4}},
  {step: 2500}, {step: -100}, {step: 100}, {count: 0}, {count: 4}, {responses: 1},
  {rtp: {timestamp: 107000}}, {rtp: {packetsSent: 7}}, {rtp: {totalPacketSendDelay: 1}},
]) {
  const tick = warmed();
  tick(high);
  const reset = tick({...high, ...patch});
  assert.equal(reset?.delayMs ?? null, null);
  assert.equal(reset?.baselineMs ?? null, null);
  assert.equal(tick(high)?.ceiling ?? null, null);
}
for (const patch of [{pairId: null}, {rtp: {active: false}}, {rtp: {id: ""}},
  {rtp: {ssrc: undefined}}, {rtp: {timestamp: NaN}}, {rtp: {packetsSent: 0.3}},
  {rtp: {totalPacketSendDelay: undefined}}, {rtp: {totalPacketSendDelay: -1}},
  {rtp: {totalPacketSendDelay: Infinity}}, {tier: 0}, {tier: null}, {responses: null}]) {
  assert.equal(warmed()(patch), null);
}
console.log("PASS outbound queue deltas, fresh consent, hysteresis, isolated spikes and route ownership");
