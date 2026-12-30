import assert from "node:assert/strict";
import {createCameraWireBudget,planConstrainedCamera,priceFinalCameraPlan,WIRE_ADMIT_SHARE,WIRE_HOLD_SHARE} from "../crates/ucr-realtime-web/static/media_arbiter.js";

// Exact isolated udp-variable-a trace, same synthetic source hash:
// measured planned/reserved wire values are observations, not hypothetical
// savings from changing the current Opus configuration.
const BWE=173355, overheadPerFrameBps=2560;
const budget=voiceReserveBps=>createCameraWireBudget({bwe:BWE,voiceReserveBps,overheadPerFrameBps});
const price=(voice,payloadBps,fps,share=WIRE_ADMIT_SHARE,extra={})=>
  priceFinalCameraPlan({budget:budget(voice),payloadBps,fps,share,active:true,rttMs:101,...extra});
for(const [voice,required] of [[137610,178410],[140548,181348]]){
  const r=price(voice,24000,5);
  assert.equal(r.wire.requiredBps,required);
  assert.equal(r.wire.availableBps,138684);
  assert.equal(r.wire.fits,false);
  assert.equal(r.classification,"continuity-candidate-unfit");
  assert.equal(planConstrainedCamera(budget(voice),24000,true),null);
  assert.equal(planConstrainedCamera(budget(voice),24000,false),null);
}
const slide=price(135328,16000,2,WIRE_HOLD_SHARE);
assert.equal(slide.wire.requiredBps,160448);
assert.equal(slide.wire.availableBps,147351.75);
assert.equal(slide.wire.fits,false);
assert.equal(slide.classification,"degraded-unfit");
assert.equal(slide.recovery,null,"2fps is not a continuity claim");
assert.equal(planConstrainedCamera(budget(135328),24000,false),null);
const recovered=price(102000,24000,5);
assert.equal(recovered.wire.requiredBps,142800);
assert.equal(recovered.classification,"continuity-candidate-unfit");
const currentReturn=planConstrainedCamera(budget(102000),24000,true);
assert.equal(currentReturn.payloadBps,16000);
assert.equal(currentReturn.fps,5);
assert.equal(price(102000,16000,5).classification,"continuity-candidate-budgeted");
assert.equal(price(102000,24000,5,WIRE_HOLD_SHARE).classification,"continuity-candidate-budgeted");
assert.equal(price(102000,16000,2,WIRE_HOLD_SHARE).classification,"degraded-budgeted");
assert.equal(price(102000,16000,2,WIRE_HOLD_SHARE).recovery,null);
assert.equal(price(102000,24000,5,WIRE_ADMIT_SHARE,{active:false}).classification,"inactive");
assert.equal(price(102000,24000,5,WIRE_ADMIT_SHARE,{compositionKnown:false}).classification,"composition-unobserved");
assert.equal(price(102000,24000,5,WIRE_ADMIT_SHARE,{budget:createCameraWireBudget({bwe:NaN,voiceReserveBps:102000,overheadPerFrameBps})}).classification,"unknown-budget");
// Different requested final geometry, same accounting owner; none of
// these estimates certifies actual delivery or a 500ms gap.
for(const [cap,fps] of [[8000,2],[10000,.5],[24000,12],[72000,15],[100000,8],[300000,15],[700000,24],[1500000,30]]){
  const r=price(102000,cap,fps,WIRE_HOLD_SHARE);
  assert.equal(r.wire.requiredBps,102000+cap+fps*overheadPerFrameBps+4000);
  assert.equal(r.classification.startsWith(fps<5?"degraded-":"continuity-candidate-"),true);
}
console.log("PASS exact variable-a wire matrix and all final mode geometries");
