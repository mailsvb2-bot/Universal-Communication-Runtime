import assert from "node:assert/strict";
import { Mode, normalizeMetrics, observeSpeech, stepArbiter, cleanPlayoutForLatency, evaluateBaseCameraWire, evaluateMediaWireBudget,
  createCameraWireBudget, planVisualCadence } from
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
// Exercise the actual final plan owner, not a second exported cadence path.
const provedBaseCadence = ({bwe,voiceReserve,overheadPerFrame,...evidence}) => planVisualCadence({
  budget:createCameraWireBudget({bwe,voiceReserveBps:voiceReserve,overheadPerFrameBps:overheadPerFrame}),
  target:1,payloadBps:24000,baseAdmitted:true,boundedPicture:true,appliedFps:evidence.appliedFps,
  baseEvidence:evidence}).lowFps;
for (const appliedFps of [5,8,10])
  assert.equal(provedBaseCadence({bwe:500000, voiceReserve:80000, overheadPerFrame:4000,
    videoLoss:0.03, moderateReceive:true, appliedFps}),Math.min(8,appliedFps));

// Already earned cadence may survive repair without promotion or a larger payload.
const repairedCadence = {bwe:500000, voiceReserve:80000, overheadPerFrame:4000,
  repairing:true, videoLoss:.04, speechLoss:.02, appliedFps:15};
assert.equal(provedBaseCadence(repairedCadence),10);
assert.equal(provedBaseCadence({...repairedCadence,preserveProvenHigh:true}),15);
assert.equal(provedBaseCadence({...repairedCadence,preserveProvenHigh:true,appliedFps:8}),8);
assert.equal(provedBaseCadence({...repairedCadence,preserveProvenHigh:true,bwe:200000}),10);
assert.equal(provedBaseCadence({...repairedCadence,preserveProvenHigh:true,repairing:false,moderateReceive:true}),8);
// A single budget accounts for planned/measured speech, media payload,
// per-frame envelope and the existing fixed reserve. Admission and cadence
// must agree on their cost arithmetic, while preserving their policy shares.
const rawBudget = {bwe:239039,share:.75,voiceReserveBps:115200,
  videoPayloadBps:24000,framingBps:8*2560,repairReserveBps:4000};
const wire = evaluateMediaWireBudget(rawBudget);
assert.equal(wire.requiredWireBps,163680);
assert.equal(wire.availableWireBps,179279.25);
assert.equal(wire.ok,true);
assert.equal(wire.headroomBps,15599.25);
for (const patch of [{bwe:null},{bwe:NaN},{voiceReserveBps:null},{videoPayloadBps:-1},
  {framingBps:Infinity},{repairReserveBps:-1},{share:0},{share:1.1}])
  assert.equal(evaluateMediaWireBudget({...rawBudget,...patch}).ok,false);
const baseAdmission = evaluateBaseCameraWire({bwe:239039,voiceReserveBps:115200,active:true,speechHealthy:true});
assert.equal(baseAdmission.requiredWireBps, evaluateMediaWireBudget({bwe:239039,share:.88,
  voiceReserveBps:115200,videoPayloadBps:24000,framingBps:4000,repairReserveBps:0}).requiredWireBps);
const measuredBudget=createCameraWireBudget({bwe:239039,voiceReserveBps:115200,overheadPerFrameBps:2560});
const planInput={budget:measuredBudget,target:1,payloadBps:24000,baseAdmitted:true,boundedPicture:true,
  appliedFps:12,startupMotionFps:12,startupCameraFps:8,earnedCadence:15,motionCeiling:15,primedLimit:5,rttMs:180};
const firstAdjustment=planVisualCadence({...planInput,startupAdjustment:true});
assert.equal(firstAdjustment.lowFps,8);assert.equal(firstAdjustment.payloadBps,24000);
assert.equal(firstAdjustment.mode,"startup-adjustment");assert.equal(firstAdjustment.wire.fits,true);
assert.equal(firstAdjustment.wire.voiceBps,115200);assert.equal(firstAdjustment.wire.framingBps,20480);
assert.equal(firstAdjustment.wire.repairReserveBps,4000);assert.equal(firstAdjustment.recovery.framePlusRttEstimateMs,305);
// An adverse hold is an upper bound even when a separate clean/planned
// reward path requests 15. In particular no wide-payload increase can bypass it.
const reward={...planInput,cadenceAdmission:true,motionCadence:true,baseEvidence:{videoLoss:0,speechLoss:0},
  primedLimit:10,startupAdjustment:true,appliedFps:6};
for(const hold of ["mixedBase","sparseVideoRetained","receiveHold"]){
  const chosen=planVisualCadence({...reward,[hold]:true});
  assert.ok(chosen.lowFps<=6,hold);assert.equal(chosen.startupAdjustmentFps,5,hold);
  assert.equal(chosen.payloadBps,24000);assert.equal(chosen.wire.fits,true);
}
const wideBudget=createCameraWireBudget({bwe:320000,voiceReserveBps:100000,overheadPerFrameBps:2560});
const wide={...reward,budget:wideBudget,baseAdmitted:false,boundedPicture:false,payloadBps:100000,wideAdmitted:true,wideFallbackCap:100000};
const expanded=planVisualCadence(wide);
assert.equal(expanded.wideFps,15);assert.equal(expanded.mode,"wide-earned");
assert.ok(expanded.payloadBps>=24000&&expanded.payloadBps<=100000);assert.equal(expanded.wire.fits,true);
assert.equal(expanded.wire.requiredBps,expanded.wire.voiceBps+expanded.wire.payloadBps+expanded.wire.framingBps+expanded.wire.repairReserveBps);
const wideHold=planVisualCadence({...wide,receiveHold:true});
assert.equal(wideHold.wideFps,null);assert.equal(wideHold.payloadBps,24000);assert.ok(wideHold.lowFps<=6);
const paused=planVisualCadence({...wide,target:0,baseAdmitted:true,wideAdmitted:true});
assert.equal(paused.wideFps,null);assert.equal(paused.lowFps,5);assert.equal(paused.wire,null);assert.equal(paused.recovery,null);
const unknown=planVisualCadence({...planInput,budget:createCameraWireBudget({bwe:NaN,voiceReserveBps:115200,overheadPerFrameBps:2560}),startupAdjustment:true});
assert.equal(unknown.lowFps,5);assert.equal(unknown.wire.fits,false);assert.equal(unknown.wire.headroomBps,null);
const tight=planVisualCadence({...planInput,budget:createCameraWireBudget({bwe:150000,voiceReserveBps:115200,overheadPerFrameBps:2560}),startupAdjustment:true});
assert.equal(tight.lowFps,5);assert.equal(tight.wire.fits,false);assert.ok(tight.wire.headroomBps<0);
// A stopped TCP camera may only use the exact paid 80% admission ledger.
// A cold camera without that evidence still has no new admission, and an
// interruption/hold-only ceiling cannot be overridden by the return proof.
const tcpBudget=createCameraWireBudget({bwe:184000,voiceReserveBps:106400,overheadPerFrameBps:2560});
const tcpReturn={...planInput,budget:tcpBudget,verifiedTcpReturn:true};
const paidReturn=planVisualCadence(tcpReturn);
assert.equal(paidReturn.lowFps,5);assert.equal(paidReturn.mode,"verified-tcp-return");
assert.equal(paidReturn.wire.fits,true);assert.equal(paidReturn.wire.headroomBps,0);
const unprovedReturn=planVisualCadence({...tcpReturn,verifiedTcpReturn:false});
assert.equal(unprovedReturn.wire.fits,false);
for(const hold of ["mixedBase","sparseVideoRetained","receiveHold"]){
  const heldReturn=planVisualCadence({...tcpReturn,[hold]:true});
  assert.notEqual(heldReturn.mode,"verified-tcp-return",hold);
  assert.equal(heldReturn.payloadBps,24000);
}
const blockedReturn=planVisualCadence({...tcpReturn,target:0,baseAdmitted:false});
assert.equal(blockedReturn.wire,null);assert.notEqual(blockedReturn.mode,"verified-tcp-return");
const unpaidReturn=planVisualCadence({...tcpReturn,budget:createCameraWireBudget({bwe:183999,voiceReserveBps:106400,overheadPerFrameBps:2560})});
assert.equal(unpaidReturn.wire.fits,false);assert.notEqual(unpaidReturn.mode,"verified-tcp-return");

// Sweep estimates and overhead; 5 fps is the existing admitted baseline
// fallback, not an assertion that the stricter motion budget fits.
for (const overhead of [2560,3200,4096]) for (const voice of [80000,115200,160000]) {
  let last=5;
  for(let bwe=100000;bwe<=500000;bwe+=1000){
    const budget=createCameraWireBudget({bwe,voiceReserveBps:voice,overheadPerFrameBps:overhead});
    const p=planVisualCadence({...planInput,budget,startupAdjustment:true});
    assert.ok(p.lowFps>=last&&p.lowFps<=8);last=p.lowFps;
    if(p.lowFps>5) assert.equal(p.wire.fits,true,JSON.stringify(p));
    assert.equal(p.wire.voiceBps,voice);
  }
}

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
