import {test} from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {readFileSync} from "node:fs";
import {retainBaseAfterCurrentPlayoutRecovery,stepArbiter} from "../crates/ucr-realtime-web/static/media_arbiter.js";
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
 const current=()=>observer.current({pairId:state.pairId,epoch:state.epoch,at:state.at,receiver:report.id+":"+report.ssrc,reportAt:report.timestamp});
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
