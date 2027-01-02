import {test} from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {readFileSync} from "node:fs";
import {retainBaseAfterCurrentPlayoutRecovery,canArmOwnedSpeechRecovery,canObserveOwnedSpeechRecovery,canRememberStandbyPrimeOwner,canRetainStandbyPrimeBaseline,standbyPrimeRouteReady,planOwnedSpeechRecovery,evaluateOwnedSpeechRecovery,computeMediaBudget,stepArbiter} from "../crates/ucr-realtime-web/static/media_arbiter.js";
const c=vm.createContext({});
vm.runInContext(readFileSync(new URL("../crates/ucr-realtime-web/static/audio_playout_observer.js",import.meta.url),"utf8"),c);
function fixture(){
 const observer=c.UcrAudioPlayoutObserver.create();
 const state={at:1000,opened:10,pairId:"pair-a",epoch:2,valid:true};
 const report={id:"in",ssrc:10,type:"inbound-rtp",kind:"audio",timestamp:1000,packetsReceived:10,packetsLost:0,
   totalSamplesReceived:9600,concealedSamples:0,jitterBufferEmittedCount:9600,packetsDiscarded:0,jitterBufferDelay:192};
 const stats=()=>new Map([[state.pairId,{id:state.pairId,type:"candidate-pair",state:"succeeded"}],
   ["transport",{type:"transport",dtlsState:"connected",selectedCandidatePairId:state.pairId}],["audio",{...report}]]);
 const observe=()=>observer.observe(stats(),state);
 const next=(patch={},at=100)=>{state.at+=at;state.opened+=5;report.timestamp+=at;report.packetsReceived+=5;
   report.totalSamplesReceived+=4800;report.jitterBufferEmittedCount+=4800;report.jitterBufferDelay+=96;
   Object.assign(report,patch);observe();};
 const current=(afterAt=null)=>observer.current({pairId:state.pairId,epoch:state.epoch,at:state.at,receiver:report.id+":"+report.ssrc,reportAt:report.timestamp,afterAt});
 observe();return {observer,state,report,observe,next,current,stats};
}
test("two distinct short clean authenticated output windows prove current rather than historical receive health",()=>{
 const f=fixture();f.next();assert.equal(f.current(),null);f.next();
 assert.equal(f.current().windows,2);assert.equal(f.current().spanMs,200);
 f.state.at+=130;assert.equal(f.current(),null);
});
test("concealment, lost/discarded packets, cached stats, missing crypto or route identity never manufacture clean proof",()=>{
 for(const patch of [{concealedSamples:1},{packetsLost:1},{packetsDiscarded:1},{ssrc:11},{jitterBufferDelay:2000}]){
  const f=fixture();f.next();f.next(patch);assert.equal(f.current(),null);
 }
 const f=fixture();f.next();f.next();f.observe();assert.equal(f.current().windows,2);
 f.state.at+=150;f.observe();assert.equal(f.current(),null);
 const g=fixture();g.next();g.next();g.state.epoch++;g.observe();assert.equal(g.current(),null);
 const h=fixture();h.next();h.next();h.state.pairId="pair-b";h.observe();assert.equal(h.current(),null);
 const j=fixture();j.next();j.next();j.state.valid=false;j.observe();assert.equal(j.current(),null);
 const k=fixture();k.next();k.state.opened-=5;k.next();assert.equal(k.current(),null);
});
test("historical impairment is a narrowly retained existing base, never a new admission, queue or pressure override",()=>{
 const args={proof:{windows:2,spanMs:200,ageMs:0},ownedBase:true,localVeto:true,routeOk:true,
  currentPlayout:true,receiveExact:true,receiveLoss:0,remoteLoss:0,remoteFresh:true,remoteEcho:false,
  deliveryMeasured:true,deliveryRatio:1,strictWireOk:true,queueOrLossPressure:false,videoHealthy:true,uplinkProgress:true};
 assert.equal(retainBaseAfterCurrentPlayoutRecovery(args),true);
 assert.equal(canArmOwnedSpeechRecovery({...args,receiveLoss:2/56}),true,"moderate local loss can arm a later measurement, never hold");
 assert.equal(canArmOwnedSpeechRecovery({...args,receiveLoss:1/39,receiveLossHold:true}),true,"measured receive-only loss can arm observation, not return");
 assert.equal(retainBaseAfterCurrentPlayoutRecovery({...args,receiveLossHold:true}),false,"old receive hold grants no retention");
 assert.equal(canArmOwnedSpeechRecovery({...args,receiveLossHold:true,queueOrLossPressure:true}),false,"real queue or uncertain loss never arms");
 assert.equal(canArmOwnedSpeechRecovery({...args,receiveLoss:0.08}),false);
 assert.equal(retainBaseAfterCurrentPlayoutRecovery({...args,receiveLoss:2/56}),false);
 for(const patch of [{ownedBase:false},{localVeto:false},{routeOk:false},{currentPlayout:false},{receiveExact:false},
  {receiveLoss:0.01},{remoteLoss:0.01},{remoteFresh:false},{remoteEcho:true},{deliveryMeasured:false},
  {deliveryRatio:0.97},{strictWireOk:false},{queueOrLossPressure:true},{videoHealthy:false},{uplinkProgress:false},
  {proof:null},{proof:{windows:1,spanMs:200,ageMs:0}},{proof:{windows:2,spanMs:100,ageMs:0}},{proof:{windows:2,spanMs:200,ageMs:126}}])
   assert.equal(retainBaseAfterCurrentPlayoutRecovery({...args,...patch}),false,JSON.stringify(patch));
 const signals={now:1000,bwe:300000,routeAlive:true,localAudioHealthy:false,uplinkDeliveryRatio:1,
   smoothedSpeechLoss:0,availableVideoBudgetBps:100000};
 assert.equal(stepArbiter(null,{...signals,admission:{tier:1,protectedInterval:true}}).tier,1);
 assert.equal(stepArbiter(null,{...signals,admission:{tier:1,protectedInterval:false}}).tier,0);
 assert.equal(stepArbiter(null,{...signals,admission:{tier:0,protectedInterval:true}}).tier,0);
 assert.equal(stepArbiter(null,{...signals,admission:{tier:1,protectedInterval:true,voiceStarved:true}}).tier,0);
});

test("a real speech veto may observe recovery without authorizing any media",()=>{
 const gate={ownedBase:true,localVeto:true,routeOk:true,receiveExact:true,receiveLoss:3/55,
   queueOrLossPressure:true,currentPlayout:true,remoteLoss:0,deliveryRatio:1,proof:null};
 assert.equal(canObserveOwnedSpeechRecovery(gate),true);
 assert.equal(canArmOwnedSpeechRecovery(gate),false);
 assert.equal(retainBaseAfterCurrentPlayoutRecovery(gate),false);
 for(const key of ["ownedBase","localVeto","routeOk"])
   assert.equal(canObserveOwnedSpeechRecovery({...gate,[key]:false}),false);
});
test("a paused camera must earn two clean windows wholly after the local speech veto",()=>{
 const f=fixture();f.next();f.next();
 assert.equal(f.current(1101),null);
 f.next();assert.equal(f.current(1101),null);
 f.next();assert.equal(f.current(1101).windows,2);
 assert.equal(f.current(1301),null);
});
test("fast speech recovery only reopens the prior owned camera at paid 24k and preserves audio",()=>{
 const pausedBudget=computeMediaBudget({target:0,audioTier:2,audioCap:48000,ptime:20});
 const args={armed:true,scopeCurrent:true,attempted:false,pausedAt:1000,now:1300,
   proof:{windows:2,spanMs:200,ageMs:0},publisher:{sent:25,received:25,since:780,at:1280},
   remoteCurrent:true,uplinkProgress:true,queueOrLossPressure:false,videoHealthy:true,
   bwe:337306,voiceReserveBps:140000,overheadPerFrameBps:2560,pausedBudget};
 const plan=planOwnedSpeechRecovery(args);
 assert.equal(evaluateOwnedSpeechRecovery(args).reason,"ready");
 assert.equal(evaluateOwnedSpeechRecovery({...args,publisher:{...args.publisher,at:1100}}).reason,"publisher-time");
 assert.equal(evaluateOwnedSpeechRecovery({...args,proof:null}).reason,"playout");
 assert.equal(evaluateOwnedSpeechRecovery({...args,bwe:120000}).reason,"wire");
 assert.equal(plan.budget.camera.active,true);assert.equal(plan.budget.camera.maxBitrate,24000);
 assert.equal(plan.budget.camera.maxFramerate,5);assert.equal(plan.budget.audio,pausedBudget.audio);
 assert.equal(plan.budget.screen,pausedBudget.screen);assert.equal(plan.wire.share,0.8);
 for(const patch of [{armed:false},{scopeCurrent:false},{attempted:true},{now:2600},
  {proof:null},{proof:{windows:1,spanMs:200,ageMs:0}},{publisher:null},
  {publisher:{sent:25,received:24,since:780,at:1280}},
  {publisher:{sent:25,received:25,since:550,at:1050}},
  {publisher:{sent:25,received:25,since:600,at:1000}},
  {remoteCurrent:false},{uplinkProgress:false},{queueOrLossPressure:true},{videoHealthy:false},
  {bwe:120000},{voiceReserveBps:null},{pausedBudget:computeMediaBudget({target:1})}])
   assert.equal(planOwnedSpeechRecovery({...args,...patch}),null,JSON.stringify(patch));
});


test("standby prime baseline cannot borrow retired measurements or create a camera",()=>{
 const args={firstBaseline:true,ownedPrime:true,routeOk:true,elapsed:1000,authenticated:true,audioCounters:true,
  receiveLoss:0.04,concealedRatio:0.035,remoteFresh:true,remoteLoss:0.04,blocked:false,
  bwe:260000,voiceReserveBps:110000,overheadPerFrameBps:2560,cap:24000,fps:12};
 assert.equal(canRetainStandbyPrimeBaseline(args),true);
 for(const patch of [{firstBaseline:false},{ownedPrime:false},{routeOk:false},{elapsed:1501},{elapsed:119},
  {authenticated:false},{audioCounters:false},{receiveLoss:null},{receiveLoss:.08},{concealedRatio:.10},
  {remoteFresh:false},{remoteLoss:.08},{blocked:true},{bwe:120000},{voiceReserveBps:null},{voiceReserveBps:0},
  {cap:88000},{fps:13},{cap:0},{fps:0}])assert.equal(canRetainStandbyPrimeBaseline({...args,...patch}),false,JSON.stringify(patch));
});

test("a pressure-vetoed committed standby prime retains identity but no admission credit",()=>{
 const value={firstBaseline:true,ownedPrime:true,routeOk:true,elapsed:980,authenticated:true,audioCounters:true,
   receiveLoss:0,concealedRatio:.0627,remoteFresh:true,remoteLoss:.0625,blocked:true,bwe:1800000,
   voiceReserveBps:124000,overheadPerFrameBps:2560,cap:24000,fps:12};
 assert.equal(canRetainStandbyPrimeBaseline(value),false);
 assert.equal(canRememberStandbyPrimeOwner(value),true);
 for(const patch of [{firstBaseline:false},{ownedPrime:false},{routeOk:false},{authenticated:false},
  {audioCounters:false},{cap:88000},{fps:13},{elapsed:1501}])
   assert.equal(canRememberStandbyPrimeOwner({...value,...patch}),false,JSON.stringify(patch));
});
test("first standby baseline accepts only current nominated consent response",()=>{
 const value={physicalConnected:true,pair:"in-progress",pairId:"current",pairNominated:true,consentResponses:12,tunnelHold:false};
 assert.equal(standbyPrimeRouteReady(value),true);
 assert.equal(standbyPrimeRouteReady({...value,pair:"succeeded"}),true);
 for(const patch of [{physicalConnected:false},{pair:"failed"},{pair:"waiting"},{pairId:null},
  {pairNominated:false},{consentResponses:0},{consentResponses:null},{tunnelHold:true}])
  assert.equal(standbyPrimeRouteReady({...value,...patch}),false,JSON.stringify(patch));
});
