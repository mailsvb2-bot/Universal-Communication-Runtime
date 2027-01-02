import assert from "node:assert/strict";
import { Mode, normalizeMetrics, activeCameraConsentProof, observeSpeech, stepArbiter, cleanPlayoutForLatency, evaluateBaseCameraWire, evaluateMediaWireBudget,
  createCameraWireBudget, planVisualCadence, planConstrainedCamera, shouldRetainRepairCadence, readPublisherDelivery, readPublisherReport,
  publisherIntervalCovers, advancePublisherFloor, stepSpeechBoundary, evaluateCameraObservationContext, applyDeviceThermalAndVisibilityGuard, selectVoicePacketization, computeTransportOverheadBytes, computeVoiceWireBps, UNKNOWN_TRANSPORT_HEADER_BYTES, evaluateLocalAudioHealth, shouldStartAudioOnlyRecoveryProbe, hasCongestionClearedSinceProbeFailure } from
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
// High-RTT 24k base camera must not fall into a 5 fps cadence where a single
// lost video packet mathematically exceeds the 500 ms continuity envelope
// (2 * 200 + 180 = 580 ms > 500 ms), whenever the full 75% wire ledger pays
// for 8 fps and video loss is not severe (< 20%).
{
  const hiRttBudget = createCameraWireBudget({ bwe: 250000, voiceReserveBps: 105000, overheadPerFrameBps: 2560 });
  const hiRttBase = {
    budget: hiRttBudget, target: 1, payloadBps: 24000, baseAdmitted: true, boundedPicture: true,
    appliedFps: 5, primedLimit: 5, rttMs: 180,
    baseEvidence: { repairing: true, appliedFps: 5, videoLoss: 0.05, speechLoss: 0.04, moderateReceive: false },
  };
  const rescued = planVisualCadence(hiRttBase);
  assert.equal(rescued.lowFps, 8, "180 ms RTT + paid 8 fps wire budget selects 8 fps rtt-repair-floor");
  assert.equal(rescued.mode, "rtt-repair-floor");
  assert.equal(rescued.wire.fits, true);

  // 100 ms RTT at 5 fps (2 * 200 + 100 = 500 ms) has zero jitter margin and
  // also triggers rtt-repair-floor when the 8 fps wire ledger fits.
  const midRtt = planVisualCadence({ ...hiRttBase, rttMs: 100 });
  assert.equal(midRtt.lowFps, 8, "100 ms RTT + paid 8 fps wire budget selects 8 fps rtt-repair-floor");
  assert.equal(midRtt.mode, "rtt-repair-floor");

  // Low RTT (40 ms) stays at 5 fps because 2 * 200 + 40 = 440 ms < 480 ms.
  const lowRtt = planVisualCadence({ ...hiRttBase, rttMs: 40 });
  assert.equal(lowRtt.lowFps, 5, "40 ms RTT does not trigger rtt-repair-floor");

  // rttRepairAllowed=false (speech unhealthy / severe receive) must NOT retain 8 fps.
  const speechBlocked = planVisualCadence({ ...hiRttBase, rttRepairAllowed: false });
  assert.equal(speechBlocked.lowFps, 5, "rttRepairAllowed=false does not trigger rtt-repair-floor");

  // Startup on a lossy high-RTT link before the first clean (<1%) video RR
  // arrives (baseEvidence=null, no-encoded-progress) must still engage
  // rtt-repair-floor via rttLoss when the 8 fps ledger fits and speech is healthy.
  const startupNoCleanRr = planVisualCadence({
    ...hiRttBase,
    baseEvidence: null,
    rttMs: 181,
    rttLoss: { videoLoss: 51 / 256, speechLoss: 13 / 256 },
  });
  assert.equal(startupNoCleanRr.lowFps, 8, "startup with baseEvidence=null + rttLoss engages 8 fps rtt-repair-floor");
  assert.equal(startupNoCleanRr.mode, "rtt-repair-floor");

  // The actual receiver can lose a frame before an RTCP RR advertises it.
  // Current V9 publisher delivery evidence is an independent loss signal;
  // never wait for the lagging report when a fully priced cadence can help.
  const publisherEvidence={...hiRttBase,baseEvidence:null,rttLoss:{videoLoss:null,speechLoss:0,publisherLoss:1/38}};
  assert.equal(planVisualCadence(publisherEvidence).lowFps,8);
  assert.equal(planVisualCadence({...publisherEvidence,rttLoss:{videoLoss:null,speechLoss:0,publisherLoss:null}}).lowFps,5);
  assert.equal(planVisualCadence({...publisherEvidence,rttLoss:{videoLoss:.22,speechLoss:0,publisherLoss:1/38}}).lowFps,5);
  assert.equal(planVisualCadence({...publisherEvidence,rttLoss:{videoLoss:null,speechLoss:0,publisherLoss:.09}}).lowFps,5);
  assert.equal(planVisualCadence({...publisherEvidence,rttRepairAllowed:false}).lowFps,5);
  const partial=planVisualCadence({...publisherEvidence,budget:createCameraWireBudget({bwe:203000,voiceReserveBps:105000,overheadPerFrameBps:2560})});
  assert.equal(partial.lowFps,7,"pay the sufficient repair cadence when eight does not fit");
  assert.equal(partial.wire.fits,true);
  assert.equal(partial.payloadBps,24000);
  assert.equal(planVisualCadence({...hiRttBase,rttMs:300}).lowFps,8,"preserve a fully paid repair ceiling even when latency itself exceeds the estimate");

  // Severe video loss (>= 20%) must NOT retain 8 fps.
  const severeVid = planVisualCadence({
    ...hiRttBase,
    baseEvidence: { repairing: true, appliedFps: 5, videoLoss: 0.22, speechLoss: 0.04, moderateReceive: false },
  });
  assert.equal(severeVid.lowFps, 5, "severe video loss >= 20% does not trigger rtt-repair-floor");

  // Tight wire budget that cannot pay for 8 fps stays at 5 fps.
  const tightHiRtt = planVisualCadence({
    ...hiRttBase,
    budget: createCameraWireBudget({ bwe: 170000, voiceReserveBps: 105000, overheadPerFrameBps: 2560 }),
  });
  assert.equal(tightHiRtt.lowFps, 5, "unpaid 8 fps wire budget stays at 5 fps");

  // Hold-only ceilings (receiveHold) are never bypassed by rtt-repair-floor.
  const heldHiRtt = planVisualCadence({ ...hiRttBase, receiveHold: true });
  assert.equal(heldHiRtt.lowFps, 5, "receiveHold is not bypassed by rtt-repair-floor");
}

// Independent single-window publisher pooling: a single disjoint prior anchor
// (38/36) without a new merged RR pools with a 34/38 window (70/76 >= 0.92)
// under healthy remote speech (< 8%) and fresh video, while still rejecting
// insufficient pooled ratio (< 92%) or severe remote loss (>= 8%).
{
  const singlePrev = {
    scope: Object.freeze({ ...scope }),
    at: now,
    serial: 15,
    observedAt: now - 300,
    directWrite: false,
    window: Object.freeze({ since: now - 900, at: now - 150, sent: 38, received: 36 }),
    mixedAnchor: false,
    heldSerial: 0,
    raw: 14,
    merged: 14,
    sent: 38,
    received: 36,
  };
  const noMergeReceipt = {
    version: 8,
    publisherGeneration: 1n,
    publisherEpoch: 2n,
    publisherMotion: { since: now + 100, at: later - 100, sent: 38, received: 34 },
  };
  const noMergeReport = readPublisherReport({ receipt: noMergeReceipt, now: later, routeSince, remoteLoss: 14 / 256, fresh: true, echo: false });
  const noMergeDelivery = readPublisherDelivery({ now: later, routeSince, publisherMotion: noMergeReceipt.publisherMotion });
  const indArgs = {
    ...secondArgs,
    previous: singlePrev,
    receipt: noMergeReceipt,
    report: noMergeReport,
    delivery: noMergeDelivery,
    remoteLoss: 14 / 256,
    videoLoss: 0,
    veto: "motion-sample",
  };
  assert.equal(advancePublisherFloor(indArgs).pooledDelivery, true, "single disjoint prior anchor (36/38) pools with 34/38 -> 70/76 >= 0.92");
  assert.equal(advancePublisherFloor({ ...indArgs, remoteLoss: 21 / 256 }).pooledDelivery, false, "remoteLoss >= 8% blocks independentWindow pooling");
  const badRatioReceipt = { ...noMergeReceipt, publisherMotion: { since: now + 100, at: later - 100, sent: 38, received: 33 } };
  const badRatioDelivery = readPublisherDelivery({ now: later, routeSince, publisherMotion: badRatioReceipt.publisherMotion });
  assert.equal(advancePublisherFloor({ ...indArgs, receipt: badRatioReceipt, delivery: badRatioDelivery }).pooledDelivery, false, "pooled ratio < 92% blocks independentWindow pooling");
}

// Physically flowing startup camera (active=true) uses WIRE_HEALTHY_HOLD_SHARE (0.88)
// while a paused camera (active=false) still requires WIRE_ADMIT_SHARE (0.80).
{
  const flowingAt166k = evaluateBaseCameraWire({ bwe: 165824, voiceReserveBps: 111600, cameraBps: 24000, active: true, speechHealthy: true });
  const pausedAt166k = evaluateBaseCameraWire({ bwe: 165824, voiceReserveBps: 111600, cameraBps: 24000, active: false, speechHealthy: true });
  const lowAt150k = evaluateBaseCameraWire({ bwe: 150000, voiceReserveBps: 111600, cameraBps: 24000, active: true, speechHealthy: true });
  assert.equal(flowingAt166k.ok, true, "flowing startup camera fits 88% share at 166 kbps");
  assert.equal(pausedAt166k.ok, false, "paused camera still requires 80% admission share at 166 kbps");
  assert.equal(lowAt150k.ok, false, "genuinely narrow 150 kbps link still fails 88% share");
}

console.log("PASS route-scoped publisher evidence lifecycle, immutable observations, provenance and one-shot continuity");
}

// Proven remote downlink collapse adapts unimpaired sender to 60 ms ptime
// without oscillating on moderate loss and recovers after 3 clean reports.
{
  const base = {pairId: "p", audioSender: "a", fresh: true, echo: false, now: 1000};
  let s = observeSpeech(null, {...base, loss: 0.40});
  assert.equal(s.remoteCollapse, false, "single severe spike does not trigger remoteCollapse");
  s = observeSpeech(s, {...base, now: 2000, loss: 0.05});
  assert.equal(s.remoteCollapse, false, "5% random loss does not trigger remoteCollapse");
  s = observeSpeech(s, {...base, now: 3000, loss: 0.35});
  s = observeSpeech(s, {...base, now: 4000, loss: 0.45});
  assert.equal(s.remoteCollapse, false, "two reports (brief handover outage) do not trigger remoteCollapse");
  s = observeSpeech(s, {...base, now: 4500, loss: 0.45});
  assert.equal(s.remoteCollapse, true, "three >15% fresh reports trigger remoteCollapse");
  assert.deepEqual(
    selectVoicePacketization({bwe: 235000, overheadBytes: 121, opusBps: 28000, remoteLoss: 0.45, remoteDownlinkCollapsed: true}),
    {targetPtime: 60, reason: "remote-downlink-collapse"}
  );
  // Moderate loss after stepping down must NOT clear remoteCollapse (prevents oscillation).
  s = observeSpeech(s, {...base, now: 5000, loss: 0.08});
  assert.equal(s.remoteCollapse, true, "moderate burst loss holds remoteCollapse");
  // Three independent zero-loss reports prove recovery.
  s = observeSpeech(s, {...base, now: 6000, loss: 0});
  s = observeSpeech(s, {...base, now: 7000, loss: 0});
  assert.equal(s.remoteCollapse, true, "two zero reports not yet enough");
  s = observeSpeech(s, {...base, now: 8000, loss: 0});
  assert.equal(s.remoteCollapse, false, "three independent zero reports clear remoteCollapse");
  // Pair change resets remoteCollapse.
  s = observeSpeech(s, {...base, now: 9000, loss: 0.4});
  s = observeSpeech(s, {...base, now: 9500, loss: 0.4});
  s = observeSpeech(s, {...base, now: 10000, loss: 0.4});
  assert.equal(s.remoteCollapse, true);
  s = observeSpeech(s, {...base, now: 11000, pairId: "q", fresh: false, loss: null});
  assert.equal(s.remoteCollapse, false, "pair change resets remoteCollapse");
}

// Unimpaired sender on lossless uplink: advancing directionalSerial proves
// distinct remote downlink reports even when raw fraction repeats (echo=true).
{
  const base = {pairId: "p", audioSender: "a", now: 1000};
  let s = observeSpeech(null, {...base, fresh: true, echo: false, loss: 51/256, directionalSerial: 10, directionalLoss: 51/256});
  assert.equal(s.remoteCollapse, false, "single advancing directionalSerial must not trigger collapse");
  assert.equal(s.directionalCollapse, false);
  // Same directionalSerial repeated (held echo) must NOT trigger collapse.
  s = observeSpeech(s, {...base, now: 2000, fresh: false, echo: true, loss: 51/256, directionalSerial: 10, directionalLoss: 51/256});
  assert.equal(s.remoteCollapse, false, "repeated held directionalSerial must not trigger collapse");
  // Two advancing directionalSerials with >15% loss trigger remoteCollapse + directionalCollapse on unimpaired sender.
  s = observeSpeech(s, {...base, now: 3000, fresh: false, echo: true, loss: 51/256, directionalSerial: 11, directionalLoss: 51/256});
  assert.equal(s.remoteCollapse, true, "two advancing directionalSerials trigger remoteCollapse on unimpaired sender");
  assert.equal(s.directionalCollapse, true);
}

// Real-physics transport overhead accounting by selected ICE candidate pair.
{
  assert.equal(computeTransportOverheadBytes(null), UNKNOWN_TRANSPORT_HEADER_BYTES);
  assert.equal(computeTransportOverheadBytes({}), UNKNOWN_TRANSPORT_HEADER_BYTES);
  assert.equal(computeTransportOverheadBytes({localType: "host", protocol: "udp", family: "ipv4"}), 68);
  assert.equal(computeTransportOverheadBytes({localType: "host", protocol: "udp", family: "ipv6"}), 88);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "udp", relayProtocol: "udp", family: "ipv4"}), 72);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "udp", relayProtocol: "udp", family: "ipv6"}), 92);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "tcp", relayProtocol: "tcp", family: "ipv4"}), 98);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "tcp", relayProtocol: "tcp", family: "ipv6"}), 118);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "tcp", relayProtocol: "tls", family: "ipv4"}), 120);
  assert.equal(computeTransportOverheadBytes({localType: "relay", protocol: "tcp", relayProtocol: "tls", family: "ipv6"}), 140);
  assert.equal(computeTransportOverheadBytes({localType: "relay", relayProtocol: null, family: null}), 140);
  const udpWire = computeVoiceWireBps(24000, 121, 20, 72);
  const tlsWire = computeVoiceWireBps(24000, 121, 20, 120);
  assert.equal(tlsWire - udpWire, (120 - 72) * 8000 / 20);
}

// Post-bufferbloat monotonic NetEq drain and 64k..80k audio-only recovery probe.
{
  assert.equal(evaluateLocalAudioHealth({ playout: true, queuePressure: false, concealedPct: 0, jbMs: 650, drainingJitterBuffer: false }).healthy, false);
  assert.equal(evaluateLocalAudioHealth({ playout: true, queuePressure: false, concealedPct: 0, jbMs: 650, drainingJitterBuffer: true }).healthy, true);
  assert.equal(evaluateLocalAudioHealth({ playout: true, queuePressure: true, concealedPct: 0, jbMs: 650, drainingJitterBuffer: true }).healthy, false);
  const base = {
    quality: 0, target: 0, pathReady: true, localAudioHealthy: true, held: false,
    cpuLimited: false, hidden: false, screenOn: false,
    validBwe: true, bwe: 72000, probeFits: false, now: 10000, nextAt: 35000,
    probeFailures: 0, lastAudioOnlyAt: 5000, hadVideoOnPair: true,
  };
  assert.equal(shouldStartAudioOnlyRecoveryProbe(base), true, "64k..80k speech-only stall starts bounded recovery probe");
  assert.equal(shouldStartAudioOnlyRecoveryProbe({ ...base, bwe: 80000 }), false, "80k non-fitting path does not bypass wire check");
  assert.equal(shouldStartAudioOnlyRecoveryProbe({ ...base, probeFailures: 1, now: 36000, nextAt: 35000 }), true, "retries after backoff expires even while still below probeFits");
}

// Admitted BASE_24K camera with real wire budget >=24k must not be downgraded to SLIDE_1FPS at <=110k BWE,
// and congestion-cleared probe backoff must release only on physical RTT drop or BWE rise under clean speech.
{
  const admitted108 = step(null, { bwe: 108000, availableVideoBudgetBps: 35000, admission: { tier: 1, canSlide: true } });
  assert.equal(admitted108.mode, Mode.BASE, "admitted 24k camera fitting 108k wire budget stays in BASE_24K");
  const starved108 = step(null, { bwe: 108000, availableVideoBudgetBps: 18000, admission: { tier: 1, canSlide: true } });
  assert.equal(starved108.mode, Mode.SLIDE, "admitted camera without 24k wire headroom still falls back to SLIDE_1FPS");
  assert.equal(hasCongestionClearedSinceProbeFailure({ failBwe: 60000, failRttMs: 240, bwe: 62000, rttMs: 41, localAudioHealthy: true, cleanReports: 3, outboundLossLevel: 0 }), true, "RTT drop from 240ms to 41ms clears stale congestion backoff");
  assert.equal(hasCongestionClearedSinceProbeFailure({ failBwe: 50000, failRttMs: 45, bwe: 70000, rttMs: 42, localAudioHealthy: true, cleanReports: 3, outboundLossLevel: 0 }), true, "BWE rise from 50k to 70k clears stale congestion backoff");
  assert.equal(hasCongestionClearedSinceProbeFailure({ failBwe: 60000, failRttMs: 45, bwe: 62000, rttMs: 42, localAudioHealthy: true, cleanReports: 3, outboundLossLevel: 0 }), false, "unchanged constrained link respects probe backoff");
  assert.equal(hasCongestionClearedSinceProbeFailure({ failBwe: 60000, failRttMs: 240, bwe: 90000, rttMs: 41, localAudioHealthy: false, cleanReports: 3, outboundLossLevel: 0 }), false, "unhealthy speech never clears probe backoff");
}

// Steady soak oscillation around the 24k base camera (24000/8fps <-> 24000/9fps <-> 56000/5fps).
{
  const { stabilizeMediaBudget } = await import("../crates/ucr-realtime-web/static/media_arbiter.js");
  const budget = (maxBitrate, maxFramerate, scaleResolutionDownBy, active = true) => Object.freeze({
    audio: Object.freeze({ tier: 0, maxBitrate: 24000 }),
    camera: Object.freeze({ tier: active ? 1 : 0, active, baseMaxBitrate: maxBitrate, maxBitrate, maxFramerate, scaleResolutionDownBy }),
    screen: Object.freeze({ tier: 1, active: false, maxBitrate: 0 }),
    upApplied: false,
    reasons: Object.freeze(["bounded-camera"]),
  });
  const shape = b => [b.camera.maxBitrate, b.camera.maxFramerate, b.camera.scaleResolutionDownBy];
  const fps8 = budget(24000, 8, 5);
  const fps9 = budget(24000, 9, 5);
  const fallback = budget(56000, 5, 4);
  const stabilityState = { pendingKey: null, pendingTicks: 0 };
  let applied = fps9;
  let lastChangeAt = 10000;
  let changes = 0;
  const cycle = [fps8, fps9, fallback, fps9];
  for (let i = 0; i < 40; i++) {
    const now = 11000 + i * 1000;
    const candidate = cycle[i % cycle.length];
    const next = stabilizeMediaBudget(applied, candidate, { now, lastChangeAt, adverse: false, stabilityState });
    if (JSON.stringify(shape(next)) !== JSON.stringify(shape(applied))) {
      changes++;
      lastChangeAt = now;
    }
    applied = next;
  }
  // 12 setParameters/min is the steady limit; 40 seconds allows at most 8 changes.
  assert.ok(changes <= 8, "steady oscillation around the 24k base camera must respect the 12/min limit, got " + changes);

  const state = { pendingKey: null, pendingTicks: 0 };
  const drop = stabilizeMediaBudget(fps9, fps8, { now: 11000, lastChangeAt: 10000, adverse: false, stabilityState: state });
  assert.deepEqual(shape(drop), shape(fps8), "cadence reduction at the 24k base applies immediately");
  const rise1 = stabilizeMediaBudget(fps8, fps9, { now: 12000, lastChangeAt: 11000, adverse: false, stabilityState: state });
  assert.deepEqual(shape(rise1), shape(fps8), "first non-adverse cadence increase at 24k is held");
  const rise2 = stabilizeMediaBudget(fps8, fps9, { now: 13000, lastChangeAt: 11000, adverse: false, stabilityState: state });
  assert.deepEqual(shape(rise2), shape(fps8), "cadence increase at 24k waits for the 10s mode dwell");
  const rise3 = stabilizeMediaBudget(fps8, fps9, { now: 21000, lastChangeAt: 11000, adverse: false, stabilityState: state });
  assert.deepEqual(shape(rise3), shape(fps9), "persistent cadence increase applies after confirmation and dwell");

  const wider = budget(32000, 9, 5);
  assert.deepEqual(shape(stabilizeMediaBudget(fps9, wider, { now: 11000, lastChangeAt: 10000, adverse: false })), shape(wider),
    "bitrate-only promotion out of 24k stays immediate");
  assert.deepEqual(shape(stabilizeMediaBudget(wider, fps9, { now: 11000, lastChangeAt: 10000, adverse: false })), shape(fps9),
    "bitrate-only return to 24k stays immediate");
  assert.deepEqual(shape(stabilizeMediaBudget(fps8, fps9, { now: 11000, lastChangeAt: 10000, adverse: true })), shape(fps9),
    "adverse state bypasses hysteresis");
  const off = budget(12000, 3, 4, false);
  assert.equal(stabilizeMediaBudget(fps9, off, { now: 11000, lastChangeAt: 10000, adverse: false }).camera.active, false,
    "turning the camera off on collapse stays immediate");
}

// Canonical tierProbe scheduler: single owner for nextAt / backoffMs / failures / hadVideoPairId.
{
  const { createTierProbeState, stepTierProbeSchedule, TIER_PROBE_BASE_BACKOFF_MS } =
    await import("../crates/ucr-realtime-web/static/media_arbiter.js");

  // 1. Video proven + enter audio-only + probe failure doubles backoff and stores snapshot.
  let s = createTierProbeState();
  s = stepTierProbeSchedule(s, { reason: "video-proven", pairId: "pair-A" });
  assert.equal(s.hadVideoPairId, "pair-A");
  s = stepTierProbeSchedule(s, { reason: "enter-audio-only", now: 10000 });
  assert.equal(s.lastAudioOnlyAt, 10000);
  assert.equal(s.nextAt, 10000 + TIER_PROBE_BASE_BACKOFF_MS);
  s = stepTierProbeSchedule(s, { reason: "probe-started", now: 20000, durationMs: 8000, recovery: true, rttMs: 180 });
  assert.equal(s.until, 28000);
  assert.equal(s.maxRttMs, 180);
  s = stepTierProbeSchedule(s, { reason: "probe-failed", now: 24000, bwe: 42000, peakRttMs: 240 });
  assert.equal(s.failures, 1);
  assert.equal(s.backoffMs, 60000);
  assert.equal(s.nextAt, 84000);
  assert.equal(s.failBwe, 42000);
  assert.equal(s.failRttMs, 240);

  // 2. Congestion-cleared resets nextAt, backoffMs, and failures so a later non-failure stop cannot rearm 60 s lockout.
  s = stepTierProbeSchedule(s, { reason: "congestion-cleared", now: 26000 });
  assert.equal(s.nextAt, 26000);
  assert.equal(s.backoffMs, 30000);
  assert.equal(s.failures, 0);
  assert.equal(s.failBwe, null);
  assert.equal(s.failRttMs, null);
  s = stepTierProbeSchedule(s, { reason: "enter-audio-only", now: 27000, nonFailureStop: true });
  assert.equal(s.nextAt, 27000, "non-failure stop after cleared congestion must not rearm a 30/60 s lockout");

  // 3. Pair change after proven video carries hadVideoPairId, clears stale failures, and allows immediate probe.
  let p = createTierProbeState();
  p = stepTierProbeSchedule(p, { reason: "video-proven", pairId: "pair-1" });
  p = stepTierProbeSchedule(p, { reason: "probe-failed", now: 15000, bwe: 45000, peakRttMs: 300 });
  assert.equal(p.failures, 1);
  p = stepTierProbeSchedule(p, { reason: "pair-changed", now: 25000, oldPairId: "pair-1", newPairId: "pair-2", quality: 0 });
  assert.equal(p.hadVideoPairId, "pair-2");
  assert.equal(p.failures, 0, "stale probe failures from old pair must not leak onto new pair");
  assert.equal(p.backoffMs, 30000);
  assert.equal(p.nextAt, 25000, "no 30 s lockout on pair change when video was proven");

  // 4. Pair change without prior proven video still enforces canonical 30 s initial wait when quality===0.
  let p2 = createTierProbeState();
  p2 = stepTierProbeSchedule(p2, { reason: "pair-changed", now: 25000, oldPairId: "pair-1", newPairId: "pair-2", quality: 0 });
  assert.equal(p2.hadVideoPairId, null);
  assert.equal(p2.nextAt, 55000);

  // 5. Probe succeeded resets failures and backoff.
  let ok = createTierProbeState();
  ok = stepTierProbeSchedule(ok, { reason: "probe-failed", now: 10000, bwe: 50000, peakRttMs: 200 });
  assert.equal(ok.failures, 1);
  ok = stepTierProbeSchedule(ok, { reason: "probe-succeeded", now: 75000 });
  assert.equal(ok.failures, 0);
  assert.equal(ok.backoffMs, 30000);
  assert.equal(ok.nextAt, 105000);

  // 6. Small probe failure increments failures and doubles backoff; visibility resume clears lockout.
  let sm = createTierProbeState();
  sm = stepTierProbeSchedule(sm, { reason: "small-probe-failed", now: 10000, retrySmall: true });
  assert.equal(sm.failures, 1);
  assert.equal(sm.backoffMs, 60000);
  assert.equal(sm.retrySmall, true);
  sm = stepTierProbeSchedule(sm, { reason: "visibility-resume", now: 12000 });
  assert.equal(sm.nextAt, 0);
  assert.equal(sm.lastAudioOnlyAt, 0);

  // 7. Succeeded recovery probe that lifted BWE into probeFits without yet crossing
  // regular tier-1 admission (graduated: false) must not arm a 30s lockout.
  let rec = createTierProbeState();
  rec = stepTierProbeSchedule(rec, { reason: "probe-started", now: 21000, durationMs: 8000, recovery: true });
  rec = stepTierProbeSchedule(rec, { reason: "probe-succeeded", now: 30000, graduated: false });
  assert.equal(rec.nextAt, 30000, "non-graduated succeeded recovery probe must not arm 30s lockout");
  assert.equal(rec.failures, 0);
  assert.equal(rec.backoffMs, 30000);
  assert.equal(rec.recovery, false);
  const recGrad = stepTierProbeSchedule(rec, { reason: "probe-succeeded", now: 30000, graduated: true });
  assert.equal(recGrad.nextAt, 60000);
}
