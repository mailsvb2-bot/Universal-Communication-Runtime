import assert from "node:assert/strict";
import { Mode, normalizeMetrics, activeCameraConsentProof, observeSpeech, stepArbiter, cleanPlayoutForLatency, evaluateBaseCameraWire, evaluateMediaWireBudget,
  createCameraWireBudget, planVisualCadence, planConstrainedCamera, shouldRetainRepairCadence, readVisualCadenceObservation, readPublisherDelivery, readPublisherReport,
  publisherIntervalCovers, advancePublisherFloor, stepSpeechBoundary, evaluateCameraObservationContext, applyDeviceThermalAndVisibilityGuard } from
  "../crates/ucr-realtime-web/static/media_arbiter.js";

const raw = Object.freeze({
  now: 10000, pairId: "p", pair: "succeeded", dtls: "connected", ice: "completed",
  audioSender: "a", previousAudioSender: "a", videoSender: "v", previousVideoSender: "v",
  playout: true, concealed: 0, jbMs: 15, fresh: true, loss: 0,
  publisherMotion: { sent: 50, received: 49, since: 9300, at: 9550 },
  bwe: 2e6, share: 0.8, voiceWireBps: 60000,
});
const activeConsent = {...raw,pair:"in-progress",cameraConsent:{
  activeBase:true, previousAt:9000, responses:11, previousResponses:10, lastConsentAt:0,
  freshPlayout:true, queuePressure:false, lossUncertain:false, authenticatedAudioProgress:true,
  encryptedAudioProgress:true, encodedVideoProgress:true, remoteFresh:true, remoteEcho:false,
  remoteLoss:15/256, concealedPct:3.29, jbMs:63,
  receive:{exact:true,received:49,lost:2,elapsed:1000},
}};
const measuredConsent = {measured:true,primaryRatio:36/38,source:"publisher",sample:{sent:38,received:36,at:9857}};
assert.equal(activeCameraConsentProof(activeConsent,measuredConsent,true),true);
assert.equal(normalizeMetrics(activeConsent,observeSpeech(undefined,activeConsent),measuredConsent).routeAlive,true);
for (const patch of [{activeBase:false},{remoteFresh:false},{remoteEcho:true},{remoteLoss:0.08},
  {queuePressure:true},{lossUncertain:true},{concealedPct:10},{jbMs:300},{authenticatedAudioProgress:false},
  {encodedVideoProgress:false},{encryptedAudioProgress:false},{responses:9},
  {responses:10,lastConsentAt:3999},{receive:{exact:true,received:44,lost:4,elapsed:1000}}]) {
  assert.equal(activeCameraConsentProof({...activeConsent,cameraConsent:{...activeConsent.cameraConsent,...patch}},measuredConsent,true),false);
}
for (const patch of [{pairChanged:true},{repair:{pairId:"old"}},{dtls:"closed"},{ice:"disconnected"},
  {videoSender:"different"},{audioSender:"different"}]) {
  assert.equal(activeCameraConsentProof({...activeConsent,...patch},measuredConsent,true),false);
}
for (const patch of [{primaryRatio:0.91},{source:"fallback"},{measured:false},
  {sample:{sent:38,received:36,at:9000}},{sample:{sent:38,received:36,at:9500}},
  {sample:{sent:38,received:39,at:9857}},{sample:{sent:38,received:36,at:10001}}]) {
  assert.equal(activeCameraConsentProof(activeConsent,{...measuredConsent,...patch},true),false);
}
assert.equal(activeCameraConsentProof(activeConsent,measuredConsent,false),false);
assert.equal(activeCameraConsentProof({...activeConsent,cameraConsent:{...activeConsent.cameraConsent,responses:10,lastConsentAt:4000}},measuredConsent,true),true);
// Exact wire budget from the variable-network field fixture. A smaller
// already-owned picture can fit five frames without changing speech cost;
// the 24k admission/hold budget and 500 ms quality gate remain unchanged.
const narrowBudget=createCameraWireBudget({bwe:153826,voiceReserveBps:103200,overheadPerFrameBps:2560});
const narrow=planConstrainedCamera(narrowBudget);
assert.equal(narrow.payloadBps,8000);assert.equal(narrow.fps,5);
assert.equal(narrow.wire.fits,true);assert.equal(narrow.wire.requiredBps,128000);
assert.equal(narrowBudget.ledger(0.85,16000,5).fits,false);
assert.equal(planConstrainedCamera(narrowBudget,7000),null);
const constrainedTight=createCameraWireBudget({bwe:120000,voiceReserveBps:103200,overheadPerFrameBps:2560});
assert.equal(planConstrainedCamera(constrainedTight),null);
const repriced=planVisualCadence({budget:constrainedTight,payloadBps:8000,target:1,baseAdmitted:false,constrainedHold:true});
assert.equal(repriced.payloadBps,0);assert.equal(repriced.mode,"constrained-unfit");
const finalNarrow=planVisualCadence({budget:narrowBudget,payloadBps:8000,target:1,baseAdmitted:false,constrainedHold:true,rttMs:181});
assert.equal(finalNarrow.payloadBps,8000);assert.equal(finalNarrow.wire.fits,true);
assert.equal(finalNarrow.recovery.framePlusRttEstimateMs,381);
// Two real budget windows in udp-variable-b after the actual Opus wire
// rate fell to ~53k: 8k/5fps fits at .80, but cold 24k motion does not.
for (const [bwe,voiceReserveBps] of [[100449,55176],[103009,54267]]) {
  const budget=createCameraWireBudget({bwe,voiceReserveBps,overheadPerFrameBps:2560});
  const plan=planConstrainedCamera(budget,24000,true);
  assert.equal(plan.payloadBps,8000);assert.equal(plan.wire.share,0.8);
  assert.equal(plan.wire.fits,true);assert.equal(budget.ledger(0.8,24000,5).fits,false);
  const final=planVisualCadence({budget,payloadBps:plan.payloadBps,target:1,baseAdmitted:false,constrainedHold:true,constrainedReturn:true,rttMs:101});
  assert.equal(final.mode,"constrained-return");assert.equal(final.wire.share,.8);assert.equal(final.wire.fits,true);
}
assert.equal(planConstrainedCamera(createCameraWireBudget({bwe:59000,voiceReserveBps:53496,overheadPerFrameBps:2560}),24000,true),null);
// Pure interval model from the other failing synthetic trace; no claim that
// the actual browser's decoder/render latency satisfies the hard gate.
assert.equal(shouldRetainRepairCadence(10,181,24/256),true);
assert.equal(shouldRetainRepairCadence(8,181,25/256),true);
for (const args of [[5,181,24/256],[15,181,24/256],[10,40,24/256],[10,400,24/256],[10,181,.20],[10,181,.04],[10,null,.09]])
  assert.equal(shouldRetainRepairCadence(...args),false);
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
// Field Windows/Android: a paused camera may release only after independently
// verified speech recovery; a perfect publisher ratio alone cannot override
// an adverse speech report. Null is absence, never zero-loss evidence.
const fieldHold=step(null,{smoothedSpeechLoss:.12,uplinkDeliveryRatio:.85,
  admission:{tier:1,paused:false,sustained:true,rawLoss:.12}});
assert.equal(fieldHold.mode,Mode.HOLD);
const fieldRecovered=step(fieldHold,{smoothedSpeechLoss:.0058,uplinkDeliveryRatio:1,
  admission:{tier:1,paused:true,sustained:false,rawLoss:0}});
assert.equal(fieldRecovered.mode,Mode.BASE);assert.equal(fieldRecovered.held,false);
for(const ratio of [.88,1,null]){
  const adverse=step(fieldHold,{smoothedSpeechLoss:.09,uplinkDeliveryRatio:ratio,
    admission:{tier:1,paused:true,sustained:true,rawLoss:.09}});
  assert.equal(adverse.tier,0);assert.equal(adverse.mode,Mode.HOLD);
}
assert.equal(step(null,{smoothedSpeechLoss:.09,uplinkDeliveryRatio:1,
  admission:{tier:1,paused:true,sustained:true,rawLoss:.09}}).tier,0);
let decay=observeSpeech(null,{...raw,loss:.114});
for(let i=1;i<=15;i++)decay=observeSpeech(decay,{...raw,now:raw.now+i*1000,loss:0});
assert.equal(decay.loss,0);
const visiblePlan={targetTier:3,videoCapBps:700000,cpuLimited:false,avgEncodeTimeMs:10,prevThermalStep:0};
const hiddenPlan=applyDeviceThermalAndVisibilityGuard({...visiblePlan,documentHidden:true});
assert.equal(hiddenPlan.tier,0);assert.equal(hiddenPlan.videoCapBps,0);
assert.equal(hiddenPlan.reason,"pocket-hidden-audio-only");
assert.equal(applyDeviceThermalAndVisibilityGuard({...visiblePlan,documentHidden:false}).tier,3);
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
// Local actual source counters never turn an adverse video RR into clean
// delivery, and historical clean feedback never supplies a local frame.
const sourceInput={now:3572,previousAt:2568,lastProducedAt:3572,lastCleanReportAt:0,
  sameEncoder:true,encodedDelta:13,sealedDelta:13,videoLoss:28/256,videoReportFresh:true};
const source=readVisualCadenceObservation(sourceInput);
assert.equal(source.production,"current");assert.equal(source.currentFps,12);
assert.equal(source.encodedAdvanced,true);assert.equal(source.sealedAdvanced,true);
assert.equal(source.deliveryQuality,"loss");assert.equal(source.cleanProgress,false);
assert.equal(readVisualCadenceObservation({...sourceInput,lastCleanReportAt:3500}).deliveryQuality,"loss");
assert.equal(readVisualCadenceObservation({...sourceInput,videoLoss:null,videoReportFresh:false}).deliveryQuality,"unobserved");
assert.equal(readVisualCadenceObservation({...sourceInput,encodedDelta:0}).production,"encoder-stalled");
assert.equal(readVisualCadenceObservation({...sourceInput,sealedDelta:0}).production,"seal-stalled");
assert.equal(readVisualCadenceObservation({...sourceInput,encodedDelta:0,sealedDelta:0}).production,"stalled");
for(const patch of [{sameEncoder:false},{encodedDelta:-1},{sealedDelta:NaN},{previousAt:3000},{previousAt:1000}]){
  const unknown=readVisualCadenceObservation({...sourceInput,...patch});
  assert.equal(unknown.currentFps,null);assert.equal(unknown.encodedAdvanced,null);
  assert.equal(unknown.production,"recent");assert.equal(unknown.deliveryQuality,"loss");
}
const impossibleClock=readVisualCadenceObservation({...sourceInput,now:1000,lastProducedAt:3572,lastCleanReportAt:3500});
assert.equal(impossibleClock.cleanProgress,false);assert.equal(impossibleClock.production,"unobserved");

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
// Observed clean direct route had an applied 64k residual picture at 5fps
// because the cadence owner accepted exactly24k or >=80k, despite full
// wire headroom for 15fps. The residual interval must not be a dead zone.
const residualBudget=createCameraWireBudget({bwe:281316,voiceReserveBps:114240,overheadPerFrameBps:2560});
const residual=planVisualCadence({...wide,budget:residualBudget,payloadBps:64000,boundedPicture:true});
assert.equal(residual.wideFps,15);assert.equal(residual.payloadBps,64000);assert.equal(residual.wire.fits,true);
assert.equal(residual.wire.requiredBps,220640);
// A measured clean residual can buy only the cadence it actually fits.
// This includes a paid 5–8fps fallback, with no silent 24k assumptions.
const lowerResidual=planVisualCadence({...wide,payloadBps:64000,boundedPicture:true,budget:createCameraWireBudget({bwe:180000,voiceReserveBps:100000,overheadPerFrameBps:2560})});
assert.ok(lowerResidual.wideFps>=5&&lowerResidual.wideFps<=8);
assert.ok(lowerResidual.payloadBps>=24000&&lowerResidual.payloadBps<64000);assert.equal(lowerResidual.wire.fits,true);
const noResidualProof=planVisualCadence({...wide,budget:residualBudget,payloadBps:64000,boundedPicture:true,wideAdmitted:false});
assert.equal(noResidualProof.wideFps,null);assert.equal(noResidualProof.lowFps,5);
const residualHold=planVisualCadence({...wide,budget:residualBudget,payloadBps:64000,boundedPicture:true,receiveHold:true});
assert.equal(residualHold.wideFps,null);assert.equal(residualHold.payloadBps,24000);assert.ok(residualHold.lowFps<=6);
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

{
// Evidence lifecycle is a pure tested contract: by source and clock first,
// by route-scoped continuity next, and only then by the existing one-shot
// decision permit. The publisher sample never asserts subscriber playout.
const route={pair:"succeeded",dtls:"connected",ice:"completed",pairChanged:false,repairMatches:true,
  consentProved:false,direct:true,screen:false,estimateValid:true,hidden:false,intent:true,
  cpuLimited:false,qualityProbing:false,smallPicture:false,audioSenderMatches:true,decisionGap:false};
const routeClean=evaluateCameraObservationContext(route);
assert.equal(routeClean.transportOk,true);assert.equal(routeClean.veto,null);
const gap=evaluateCameraObservationContext({...route,decisionGap:true});
assert.equal(gap.physicalConnected,true);assert.equal(gap.verifiedRoute,true);
assert.equal(gap.transportOk,false);assert.equal(gap.decisionGapOnly,true);assert.equal(gap.veto,"decision-context");
for(const patch of [{pairChanged:true},{repairMatches:false},{dtls:"closed"},{ice:"disconnected"},
    {pair:"failed"},{pair:"in-progress"}]){
  const broken=evaluateCameraObservationContext({...route,...patch,decisionGap:true});
  assert.equal(broken.veto,"route-owner");assert.equal(broken.decisionGapOnly,false);
}
for(const patch of [{hidden:true},{intent:false},{cpuLimited:true},{audioSenderMatches:false},{screen:true}]){
  const closed=evaluateCameraObservationContext({...route,...patch,decisionGap:true});
  assert.equal(closed.verifiedRoute,false);assert.equal(closed.decisionGapOnly,false);
}
assert.equal(evaluateCameraObservationContext({...route,estimateValid:false}).veto,"estimate");
assert.equal(evaluateCameraObservationContext({...route,pair:"in-progress",consentProved:true}).transportOk,true);
assert.equal(evaluateCameraObservationContext({...route,pair:"in-progress",consentProved:true}).verifiedRoute,false);
const now=10000, routeSince=8000, pm={sent:38,received:36,since:9050,at:9810};
const invalidSamples=[
  {...pm,at:now+1},{...pm,at:now-451},{...pm,since:routeSince-1},
  {...pm,since:pm.at+1},{...pm,sent:7},{...pm,received:-1},
  {...pm,received:40},{...pm,sent:38.2},{...pm,received:36.1},
];
for(const invalid of invalidSamples){
  const read=readPublisherDelivery({now,routeSince,publisherMotion:invalid});
  assert.equal(read.source,"missing");assert.equal(read.ratio,null);
  assert.equal(read.publisherCurrent,false);
  const fallback=readPublisherDelivery({now,routeSince,publisherMotion:invalid,motionIngress:pm});
  assert.equal(fallback.source,"motion");assert.equal(fallback.ratio,36/38);
}
const measurement=readPublisherDelivery({now,routeSince,publisherMotion:pm,motionIngress:{...pm,received:38}});
assert.equal(measurement.source,"publisher");assert.equal(measurement.ratio,36/38);
assert.equal(measurement.losslessPublisher,false);assert.equal(measurement.publisherCurrent,true);
const fallbackOnly=readPublisherDelivery({now,routeSince,fallback:pm});
assert.equal(fallbackOnly.source,"fallback");assert.equal(fallbackOnly.primaryRatio,null);
assert.equal(readPublisherDelivery({now,routeSince,routeMatches:false,publisherMotion:pm}).measured,false);
// Verified repair can bisect an otherwise healthy aggregate. It remains
// unmeasured on the new route, even with one clean post-repair subinterval.
const splitRoute=9372, crossing={since:9058,at:9800,sent:38,received:36}, partial={since:9614,at:9814,sent:12,received:12};
const transition=readPublisherDelivery({now,routeSince:splitRoute,publisherMotion:crossing,partial});
assert.equal(transition.source,"missing");assert.equal(transition.measured,false);
assert.equal(transition.publisherCurrent,false);assert.equal(transition.ratio,null);assert.equal(transition.transitionGap,true);
for(const patch of [
  {partial:null},{partial:{...partial,since:splitRoute-1}},{partial:{...partial,received:10}},
  {partial:{...partial,received:13}},{partial:{...partial,at:now+1}},{partial:{...partial,at:now-451}},
  {partial:{...partial,at:partial.since+1}},{publisherMotion:{...crossing,received:34}},
  {publisherMotion:{...crossing,received:39}},{publisherMotion:{...crossing,at:now-451}},
  {motionIngress:{...partial,since:partial.since-10,received:8}},
  {routeMatches:false},{routeSince:null},
])assert.equal(readPublisherDelivery({now,routeSince:splitRoute,publisherMotion:crossing,partial,...patch}).transitionGap,false,JSON.stringify(patch));
const measuredBad=readPublisherDelivery({now,routeSince,publisherMotion:{...pm,received:34},
  motionIngress:{...pm,received:38}});
assert.equal(measuredBad.source,"publisher");assert.equal(measuredBad.ratio,34/38);
assert.equal(measuredBad.publisherCurrent,false,"do not replace measured deficit with older good fallback");
assert.equal(publisherIntervalCovers(pm,600,20,50),true);
assert.equal(publisherIntervalCovers({...pm,sent:19},600,40,25),true);
assert.equal(publisherIntervalCovers({...pm,sent:19},600,40,50),false);

const generation=7n,epoch=3n;
const scope={track:{},sender:{},pair:"p",repair:{},audioSender:"a",videoSender:"v",parameterEpoch:8,generation,epoch};
const first={version:8,publisherGeneration:generation,publisherEpoch:epoch,publisherMotion:pm,
  mixed:{raw:8,merged:8,expected:32,received:31,heldSerial:0,reportSerial:15,
    publisherGeneration:generation,publisherEpoch:epoch,observedAt:9071}};
const cleanFacts={scope,rtt:.181,packetMs:20,packetsPerSecond:50,cameraActive:true,
  speechHealthy:false,wireOk:true,concealmentOk:true,routeConnected:true,decisionGapOnly:true,
  receive:{exact:true,elapsed:1001,ratio:3/50},localOk:true,remoteOk:true,freshPlayout:true,
  queuePressure:false,lossUncertain:false,concealedPct:4.8,discarded:0,remoteFresh:true,remoteEcho:false,
  remoteLoss:8/256,videoFresh:true,videoLoss:0,severeLossTicks:0,veto:"decision-context"};
const firstReport=readPublisherReport({receipt:first,now,routeSince,remoteLoss:8/256,fresh:true,echo:false});
assert.equal(firstReport.mixedAnchor,true);assert.equal(firstReport.directWrite,false);
const firstArgs={...cleanFacts,now,receipt:first,report:firstReport,delivery:measurement};
const anchored=advancePublisherFloor(firstArgs);
assert.ok(anchored.next);assert.ok(Object.isFrozen(anchored.next.scope));assert.ok(Object.isFrozen(anchored.next.window));
assert.equal(anchored.pooledDelivery,false);
for(const patch of [{cameraActive:false},{decisionGapOnly:false},{routeConnected:false},{localOk:false},
    {remoteOk:false},{wireOk:false},{freshPlayout:false},{queuePressure:true},{lossUncertain:true},{discarded:1},
    {receive:{exact:false,elapsed:1001,ratio:3/50}},{receive:{exact:true,elapsed:1001,ratio:.09}},
    {videoLoss:.01}]){
  assert.equal(advancePublisherFloor({...firstArgs,...patch}).next,null,JSON.stringify(patch));
}
for(const patch of [{received:30},{publisherEpoch:4n},{observedAt:now-1501},{reportSerial:1.5},
    {heldSerial:1},{expected:29}]){
  const bad={...first,mixed:{...first.mixed,...patch}};
  assert.equal(readPublisherReport({receipt:bad,now,routeSince,remoteLoss:8/256,fresh:true,echo:false}).mixedAnchor,false);
}
const later=now+1000, low={sent:38,received:34,since:10050,at:10815};
const second={version:8,publisherGeneration:generation,publisherEpoch:epoch,publisherMotion:low,
  merge:{raw:15,merged:15,heldSerial:0,reportSerial:16,publisherGeneration:generation,publisherEpoch:epoch,observedAt:10072}};
const secondReport=readPublisherReport({receipt:second,now:later,routeSince,remoteLoss:15/256,fresh:true,echo:false});
assert.equal(secondReport.directWrite,true);
const secondArgs={...cleanFacts,previous:anchored.next,previousAt:now,now:later,receipt:second,report:secondReport,
  delivery:readPublisherDelivery({now:later,routeSince,publisherMotion:low}),decisionGapOnly:false,
  remoteLoss:15/256,videoLoss:9/256,concealedPct:6.26,severeLossTicks:1,veto:"motion-sample"};
const continuity=advancePublisherFloor(secondArgs);
assert.equal(continuity.pooledDelivery,true);assert.equal(continuity.next,null,"borrowed evidence does not seed a new anchor");
const permit=stepSpeechBoundary(null,{freshClean:false,eligible:continuity.pooledDelivery});
assert.equal(permit.hold,true);assert.equal(stepSpeechBoundary(permit,{freshClean:false,eligible:true}).hold,false);
for(const key of ["track","sender","pair","repair","audioSender","videoSender","parameterEpoch","generation","epoch"]){
  const replacement=key==="generation"||key==="epoch"?9n:key==="parameterEpoch"?9:{};
  assert.equal(advancePublisherFloor({...secondArgs,scope:{...scope,[key]:replacement}}).pooledDelivery,false,key);
}
for(const patch of [{cameraActive:false},{previousAt:now-1},{now:now-1},{now:now+1501},{rtt:.3},
    {videoLoss:.05},{localOk:false},{remoteOk:false},{severeLossTicks:2},{veto:"local-speech"}]){
  assert.equal(advancePublisherFloor({...secondArgs,...patch}).pooledDelivery,false,JSON.stringify(patch));
}
for(const patch of [{publisherEpoch:4n},{reportSerial:15},{reportSerial:14},{reportSerial:16.5},
    {heldSerial:8},{raw:-1},{observedAt:now-929}]){
  const receipt={...second,merge:{...second.merge,...patch}};
  const report=readPublisherReport({receipt,now:later,routeSince,remoteLoss:15/256,fresh:true,echo:false});
  assert.equal(advancePublisherFloor({...secondArgs,receipt,report}).pooledDelivery,false,Object.keys(patch)+":"+Object.values(patch));
}
assert.equal(readPublisherReport({receipt:second,now:later,routeSince,remoteLoss:15/256,fresh:true,echo:false,routeMatches:false}).currentWrite,false);
console.log("PASS route-scoped publisher evidence lifecycle, immutable observations, provenance and one-shot continuity");
}
