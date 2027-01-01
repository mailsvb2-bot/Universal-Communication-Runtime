import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const dir=new URL('../crates/ucr-realtime-web/static/',import.meta.url);
const source=readFileSync(new URL('transport_leg_owner.js',dir),'utf8');
const env=vm.createContext({});
vm.runInContext(source,env);
const owner=env.UcrTransportLegOwner;
const a='a'.repeat(43),b='b'.repeat(43);
const claims={tenant_id:'t',namespace_id:'n',call_id:'c',participant_kind:'person',participant_id:'p',device_id:'d',session_id:'s'};
test('active transport rotates only from the exact previous lease and keeps grant identity',()=>{
  const state={};
  const old=owner.install(state,a,claims,'original');
  assert.equal(state.offerId,a);
  assert.equal(state.offerOwner,old);
  assert.notEqual(old.claims,claims);
  assert.equal(Object.isFrozen(old.claims),true);
  const next=owner.rotate(state,old,b);
  assert.equal(next.claims,old.claims);
  assert.equal(next.token,'original');
  assert.throws(()=>owner.rotate(state,old,a),/offer changed/);
  assert.throws(()=>owner.renew(state,old,'original','renewed'),/offer changed/);
  assert.equal(state.offerOwner,next);
});
test('late authorization denial cannot erase the renewed same-offer transport',()=>{
  const state={},old=owner.install(state,a,claims,'original');
  const next=owner.renew(state,old,'original','renewed');
  assert.equal(owner.retire(state,old,{offerId:a,claims:old.claims,token:'original',confirmed:false}),false);
  assert.equal(state.offerOwner,next);
  assert.equal(state.offerId,a);
  assert.equal(owner.retire(state,old,{offerId:a,claims:old.claims,token:'original',confirmed:true}),true);
  assert.equal(state.offerOwner,null);
  assert.equal(state.offerId,null);
});
test('same offer text cannot retire a different canonical session',()=>{
  const state={},old=owner.install(state,a,claims,'original');
  const next=owner.install(state,a,{...claims,session_id:'other'},'other-token');
  assert.equal(owner.retire(state,old,{offerId:a,claims:old.claims,token:'original',confirmed:true}),false);
  assert.equal(state.offerOwner,next);
});
test('new offer fencing survives the old close even when claims are unchanged',()=>{
  const state={},old=owner.install(state,a,claims,'original');
  const next=owner.rotate(state,old,b);
  assert.equal(owner.retire(state,old,{offerId:a,claims:old.claims,token:old.token,confirmed:true}),false);
  assert.equal(state.offerOwner,next);
  assert.equal(state.offerId,b);
});
test('browser writers delegate all actual offer transitions to this one module',()=>{
  for(const name of ['webrtc_session.js','client.js']){
    const s=readFileSync(new URL(name,dir),'utf8');
    assert.doesNotMatch(s,/startWebRtc\.(offerId|offerOwner)\s*=(?!=)/);
    assert.ok(s.includes('UcrTransportLegOwner.'));
  }
});
