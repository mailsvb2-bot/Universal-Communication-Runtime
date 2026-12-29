import assert from "node:assert/strict";
import { Mode, normalizeMetrics, observeSpeech, stepArbiter, baseCadence, cleanPlayoutForLatency } from
  "../crates/ucr-realtime-web/static/media_arbiter.js";

const raw = Object.freeze({
  now: 10000, pairId: "p", pair: "succeeded", dtls: "connected", ice: "completed",
  audioSender: "a", previousAudioSender: "a", videoSender: "v", previousVideoSender: "v",
  playout: true, concealed: 0, jbMs: 15, fresh: true, loss: 0,
  publisherMotion: { sent: 50, received: 49, since: 9300, at: 9550 },
  bwe: 2e6, share: 0.8, voiceWireBps: 60000,
});
const clean = normalizeMetrics(raw);
assert.equal(clean.availableVideoBudgetBps, 1540000);
const first = observeSpeech(null, {...raw, loss: 0.1});
assert.equal(observeSpeech(first, raw).loss, 0.065);
for (const stale of [{echo:true}, {fresh:false}, {loss:NaN}])
  assert.equal(observeSpeech(first, {...raw,...stale}).loss, 0.1);
for (const owner of [{pairId:"q"}, {pairChanged:true}, {audioSender:"b"}])
  assert.equal(observeSpeech(first, {...raw,...owner,fresh:false}).loss, null);
const handover = {...raw, pair:"in-progress", repair:{pairId:"p",kind:"handover",at:9200}};
assert.equal(normalizeMetrics(handover).routeAlive, true);
for (const change of [{now:10001}, {now:9500}, {repair:null}, {pairId:"q"},
  {publisherMotion:{...raw.publisherMotion,since:9199}}])
  assert.equal(normalizeMetrics({...handover,...change}).routeAlive, false);
for (const change of [{ice:"failed"}, {dtls:"closed"}, {audioSender:"other"},
  {videoSender:"other"}, {playout:false}, {concealed:20}, {concealed:10,prevBadPlayoutTicks:1}, {jbMs:300}, {queuePressure:true}])
  assert.equal(stepArbiter(null,normalizeMetrics({...raw,...change})).mode, Mode.LOCKED);
const step = (state, patch) => stepArbiter(state, {...clean,...patch});
const held = step(null, {smoothedSpeechLoss:0.08,uplinkDeliveryRatio:0.89});
assert.equal(held.mode, Mode.HOLD);
assert.equal(held.cap, 0);
for (const patch of [{smoothedSpeechLoss:0.06}, {uplinkDeliveryRatio:0.91},
    {uplinkDeliveryRatio:null}, {smoothedSpeechLoss:null}])
  assert.equal(step(held,patch).mode, Mode.HOLD);
assert.equal(step(step(held,{routeAlive:false,smoothedSpeechLoss:0.1}),
  {smoothedSpeechLoss:0.059,uplinkDeliveryRatio:0.92}).mode, Mode.BASE);
for (const patch of [{bwe:60000},{bwe:110000},{smoothedSpeechLoss:0.09,uplinkDeliveryRatio:0.9}]) {
  const slide=step(null,patch);
  assert.deepEqual([slide.mode,slide.cap,slide.fps],[Mode.SLIDE,16000,2]);
}
const base=step(null,{});
assert.equal(base.mode,Mode.BASE);
assert.equal(step(base,{now:19999}).mode,Mode.BASE);
assert.equal(step(base,{now:20000}).mode,Mode.HD);
assert.equal(step(base,{now:20000,inProgress:true}).mode,Mode.BASE);
for (const appliedFps of [5,8,10])
  assert.equal(baseCadence({bwe:500000, voiceReserve:80000, overheadPerFrame:4000,
    videoLoss:0.03, moderateReceive:true, appliedFps}),Math.min(8,appliedFps));

// Already earned cadence may survive repair without promotion or a larger payload.
const repairedCadence = {bwe:500000, voiceReserve:80000, overheadPerFrame:4000,
  repairing:true, videoLoss:.04, speechLoss:.02, appliedFps:15};
assert.equal(baseCadence(repairedCadence),10);
assert.equal(baseCadence({...repairedCadence,preserveProvenHigh:true}),15);
assert.equal(baseCadence({...repairedCadence,preserveProvenHigh:true,appliedFps:8}),8);
assert.equal(baseCadence({...repairedCadence,preserveProvenHigh:true,bwe:200000}),10);
assert.equal(baseCadence({...repairedCadence,preserveProvenHigh:true,repairing:false,moderateReceive:true}),8);
const recoveredPlayout={discarded:0,concealedTotalPct:0,jitterMs:8,jbMinimumMs:15};
assert.equal(cleanPlayoutForLatency(recoveredPlayout,{}),true);
for(const patch of [{discarded:1},{concealedTotalPct:1},{jitterMs:11},{jbMinimumMs:null},{jbMinimumMs:21}])
  assert.equal(cleanPlayoutForLatency({...recoveredPlayout,...patch},{}),false);
assert.equal(cleanPlayoutForLatency(recoveredPlayout,{lossPressure:true}),false);
assert.equal(cleanPlayoutForLatency(recoveredPlayout,{queuePressure:true}),false);

// udp-5-180-1, endpoint 0, 1400 ms after handover.
const recovering = {...handover, repair:{...handover.repair, at:8600},
  publisherMotion:{sent:37,received:34,since:9000,at:9800},
  loss:0.0109375,bwe:237120,voiceWireBps:102548};
const observed = normalizeMetrics(recovering);
assert.equal(observed.inProgress,true);
assert.equal(observed.routeAlive,true);
assert.equal(observed.uplinkDeliveryRatio,34/37);
assert.equal(stepArbiter(base,observed).mode,Mode.BASE);
for (const received of [89,90]) {
  const snapshot = normalizeMetrics({...recovering,
    publisherMotion:{...recovering.publisherMotion,sent:100,received}});
  assert.equal(snapshot.inProgress,true);
  assert.equal(snapshot.routeAlive,received===90);
}
for (const patch of [{repair:null},{pairChanged:true},{pairId:"other"},
    {audioSender:"new"},{videoSender:"new"},{ice:"failed"},{dtls:"closed"},{now:10451}]) {
  const snapshot=normalizeMetrics({...recovering,...patch});
  assert.equal(snapshot.inProgress,true);
  assert.equal(snapshot.routeAlive,false);
}
console.log("PASS media arbiter normalization, five modes, hysteresis and cadence");
