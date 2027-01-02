#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
// r7 field dump 2026-12-10 20:31 MSK (phone, Android Chrome): an ICE restart
// at 17:31:40Z had remote audio back at 17:31:41 but the PC sender was on
// bandwidth tier 0 (sealedVideo 340 -> 340 over 11 s, no video), the
// verification waited for new VIDEO frames, "timed out" at 17:31:45.4 and
// rebuilt the whole peer. With bundlePolicy max-bundle audio and video share
// one ICE/DTLS transport: new authenticated audio proves the restarted path.
// Executes the ACTUAL verification loop of restartIce() from client.html.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
const begin="    // Snapshot AFTER negotiation: old frames cannot satisfy recovery.";
const end="    ensureCurrent();\n    ucrRecordDiagnostic(\"ICE restart media verification timed out\",\"webrtc\");";
const from=html.indexOf(begin),to=html.indexOf(end,from);
assert.ok(from>0&&to>from,"verification loop not found");
const loop=html.slice(from,to);
assert.match(html,/bundlePolicy:"max-bundle"/,"premise: one bundled transport");

async function verify({audioSteps=0,videoSteps=0,subscribe=[1,2],connected=true,hidden=false,priorPackets=0,proof,previousPairId,stallAt,previousPlayoutKnown=false,retiredOnly=false}){
  let clock=1_000_000,polls=0;
  const m={audioAuthenticatedFrames:100,videoAuthenticatedFrames:50};
  const c={
    window:{__ucrNativeRtpHealth:{audio:{inPackets:priorPackets}},get __ucrMediaStageMetrics(){polls++;
      if(polls>2&&audioSteps>0){m.audioAuthenticatedFrames++;audioSteps--;}
      if(polls>2&&videoSteps>0){m.videoAuthenticatedFrames++;videoSteps--;}
      return {...m};}},
    Date:{now:()=>clock},setTimeout:(f,ms)=>{clock+=ms;f();},Promise,JSON,Number,
    document:{hidden},pc:{connectionState:connected?"connected":"connecting",iceConnectionState:"connected",
      __ucrNativeRtpTransforms:!!proof,__ucrPathStallAt:stallAt},previousPairId,previousPlayoutKnown,e2eeAdapterReady:true,
    async ucrCaptureIceStats(pc){pc.__ucrIceProof=proof?.(clock,polls);},
    receiveSubscriptionFingerprint:JSON.stringify(subscribe.map(k=>({media_kind:k}))),
    ui:{state:{},webrtcState:{},status:{}},ucrConnectedLabel:()=>"Connected",events:[],
    ensureCurrent(){},ucrRecordDiagnostic(msg){c.events.push(msg);}};
  c.pc.__ucrReadNativeRtpProgress=()=>{
    const sample=c.window.__ucrMediaStageMetrics;
    return retiredOnly?{openedAudio:100,openedCamera:50}:{openedAudio:sample.audioAuthenticatedFrames,openedCamera:sample.videoAuthenticatedFrames};
  };
  installPeerStatsReader(c);
  vm.runInNewContext("this.run=async()=>{\n"+loop+"\nreturn false;};",c);
  const ok=await c.run();
  if(ok)assert.match(c.ui.status.textContent,/Encrypted media transport connected/);
  return {ok,elapsed:clock-1_000_000,repaired:c.pc.__ucrRecoveredPath};
}

await check("field case: audio resumes, remote sender paused video -> restart verified (no rebuild)",async()=>{
  const r=await verify({audioSteps:50,videoSteps:0});
  assert.equal(r.ok,true,"timed out waiting for video the sender was not sending -> needless peer rebuild");
  assert.ok(r.elapsed<2000,"verified as soon as audio flows, took "+r.elapsed+" ms");
});
await check("one delayed audio burst cannot verify a recovered connection",async()=>{
  assert.equal((await verify({audioSteps:1,videoSteps:50})).ok,false);
  assert.equal((await verify({audioSteps:2,videoSteps:0})).ok,true);
  assert.equal((await verify({subscribe:[],priorPackets:300,videoSteps:50})).ok,false);
});
await check("nothing flows -> not verified (recovery escalates as before)",async()=>{
  const r=await verify({audioSteps:0,videoSteps:0});
  assert.equal(r.ok,false);assert.ok(r.elapsed>=5000);
});
await check("video alone does not prove the path while audio is expected",async()=>{
  assert.equal((await verify({audioSteps:0,videoSteps:50})).ok,false);
});
await check("no audio expected: video is the proof",async()=>{
  assert.equal((await verify({subscribe:[2],videoSteps:50})).ok,true);
  assert.equal((await verify({subscribe:[2],videoSteps:0})).ok,false);
});
await check("not connected / E2EE not ready -> never verified",async()=>{
  assert.equal((await verify({audioSteps:50,videoSteps:50,connected:false})).ok,false);
});
await check("audio + video both flowing -> verified",async()=>{
  assert.equal((await verify({audioSteps:50,videoSteps:50})).ok,true);
});

await check("native restart requires a current pair, new authenticated audio and advancing playout",async()=>{
  const live=(at,step)=>({at,pairId:"selected",emitted:step*960});
  assert.equal((await verify({audioSteps:50,proof:live,retiredOnly:true})).ok,false,
    "the old peer's global crypto progress cannot certify the current peer");

  for(const proof of [
    ()=>null,
    (_,step)=>live(999_999,step),
    (at)=>live(at,1),
    (at,step)=>({...live(at,step),pairId:String(step)})
  ])assert.equal((await verify({audioSteps:50,proof})).ok,false);
  const late=(at,step)=>step>=6?live(at,step):null;
  assert.equal((await verify({audioSteps:5,proof:late})).ok,false,"queued old audio is not current path evidence");
  assert.equal((await verify({audioSteps:50,proof:late})).ok,true);
  assert.equal((await verify({audioSteps:50,proof:at=>({at,pairId:"selected",emitted:null})})).ok,true,
    "engines without NetEq counters still require consecutive authenticated audio");
});

await check("ambiguous current direct receiver is not an unsupported playout capability",async()=>{
  const proof=at=>({at,pairId:"selected",emitted:null,emittedUncertain:true});
  assert.equal((await verify({audioSteps:50,proof})).ok,false,"native auth alone cannot cover ambiguous receiver evidence");
});

await check("same selected ICE pair rebaselines a replaced or rolled-back playout counter without reusing old audio",async()=>{
  const restarted=(at,step)=>({at,pairId:"selected",emittedKey:step<=3?"old":"new",emitted:step<=3?900000:(step-4)*960});
  const rolled=(at,step)=>({...restarted(at,step),emittedKey:"same"});
  for(const proof of [restarted,rolled]){
    const result=await verify({audioSteps:50,proof,previousPairId:"old"});
    assert.equal(result.ok,true,"a live current receiver can reset cumulative counters during the existing ICE generation");
    assert.ok(result.elapsed<5000,"must verify within the existing deadline, not rebuild or wait for old totals");
    assert.equal((await verify({audioSteps:2,proof})).ok,false,"old authenticated advances cannot carry across a receiver boundary");
  }
  const larger=(at,step)=>({...restarted(at,step),emitted:step<=3?900000:1900000+step*960});
  assert.equal((await verify({audioSteps:2,proof:larger})).ok,false,"larger counter of a different owner cannot combine with old authenticated media");
  const missing=(at,step)=>({...restarted(at,step),emitted:step<=5?900000:null});
  assert.equal((await verify({audioSteps:50,proof:missing})).ok,false,"once available playout disappears, do not downgrade to auth-only verification");
  assert.equal((await verify({audioSteps:50,proof:at=>({at,pairId:"selected",emitted:null}),previousPlayoutKnown:true})).ok,false,"previously supported counters cannot be downgraded after the restart");
  const frozen=(at,step)=>({...restarted(at,step),emitted:step<=3?900000:0});
  assert.equal((await verify({audioSteps:50,proof:frozen})).ok,false,"new counters alone are not new playout");
});

await check("verified native pair switch without a stall alarm records the exact recovered path",async()=>{
  const proof=(at,step)=>({at,pairId:"selected",emitted:step*960});
  const switched=await verify({audioSteps:50,proof,previousPairId:"old"});
  assert.equal(switched.ok,true);
  assert.equal(switched.repaired?.pairId,"selected");
  assert.equal(switched.repaired?.kind,"handover");
  for(const previousPairId of [undefined,"selected"]){
    const result=await verify({audioSteps:50,proof,previousPairId});
    assert.equal(result.ok,true);assert.equal(result.repaired,undefined);
  }
  const partial=await verify({audioSteps:1,proof,previousPairId:"old"});
  assert.equal(partial.ok,false);assert.equal(partial.repaired,undefined);
  const stalled=await verify({audioSteps:50,proof,previousPairId:"selected",stallAt:999500});
  assert.equal(stalled.repaired?.kind,"stall");
});

// Deterministic independent clock: event wake must run sooner than the former
// 200ms timer without permitting an event or old receiver to certify media.
async function eventVerify({progress=true,notify=true,cancel=false,auth=true,hang=false}={}){
  let clock=1000000,sequence=0;
  const timers=new Map(),probeTimes=[],listeners=new Map(),transportListeners=new Set();
  const schedule=(fn,ms)=>{const id=++sequence;timers.set(id,{fn,at:clock+ms});return id;};
  const media={audioAuthenticatedFrames:100,videoAuthenticatedFrames:0};
  const ice={addEventListener(type,fn){assert.equal(type,"selectedcandidatepairchange");transportListeners.add(fn);},
    removeEventListener(type,fn){transportListeners.delete(fn);}};
  const pc={connectionState:"connected",iceConnectionState:"connected",__ucrNativeRtpTransforms:true,
    addEventListener(type,fn){listeners.set(type,fn);},removeEventListener(type,fn){assert.equal(listeners.get(type),fn);listeners.delete(type);},
    getSenders:()=>[{transport:{iceTransport:ice}}],getReceivers:()=>[{transport:{iceTransport:ice}}]};
  let retired=false,complete=false,result,error;
  const c={window:{__ucrMediaStageMetrics:media,__ucrNativeRtpHealth:{}},
    Date:{now:()=>clock},setTimeout:schedule,clearTimeout:id=>timers.delete(id),
    document:{hidden:false},pc,e2eeAdapterReady:true,previousPairId:"old",previousPlayoutKnown:true,
    async ucrCaptureIceStats(peer,verifyOnly){if(verifyOnly)probeTimes.push(clock);if(hang)return new Promise(()=>{});},
    receiveSubscriptionFingerprint:JSON.stringify([{media_kind:1}]),ui:{state:{},webrtcState:{},status:{}},
    ensureCurrent(){if(retired)throw new Error("cancel");},ucrRecordDiagnostic(){}};
  // Native audio uses getStats for its initial silent-path sample; do not make
  // a fake timeout drive the actual verification clock before negotiation.
  pc.getStats=async()=>new Map();
  pc.__ucrReadNativeRtpProgress=()=>({openedAudio:media.audioAuthenticatedFrames,openedCamera:media.videoAuthenticatedFrames});
  installPeerStatsReader(c);
  vm.runInNewContext("this.run=async()=>{\n"+loop+"\nreturn false;};",c);
  if(progress)for(const [ms,emitted,frames] of [[10,0,0],[30,960,1],[55,1920,2]])schedule(()=>{
    pc.__ucrIceProof={at:clock,pairId:"new",emittedKey:"new",emitted};
    media.audioAuthenticatedFrames=100+(auth?frames:0);
    if(notify){if(ms===10)for(const fn of transportListeners)fn();else pc.__ucrIceVerifyWake?.();}
  },ms);
  // Burst of real route events cannot multiply in-flight or periodic stats.
  for(let ms=60;ms<190;ms+=10)schedule(()=>listeners.get("iceconnectionstatechange")?.(),ms);
  if(cancel)schedule(()=>{retired=true;pc.__ucrIceVerifyWake?.();},70);
  c.run().then(v=>{result=v;complete=true;},e=>{error=e;complete=true;});
  for(let i=0;i<2000&&!complete;i++){
    for(let n=0;n<16;n++)await Promise.resolve();
    if(complete)break;
    const next=[...timers].sort((a,b)=>a[1].at-b[1].at||a[0]-b[0])[0];
    assert.ok(next,"verification stalled without fallback timer");
    timers.delete(next[0]);clock=next[1].at;next[1].fn();
  }
  assert.ok(complete);assert.equal(pc.__ucrIceVerifyWake,undefined);
  assert.equal(listeners.size,0);assert.equal(transportListeners.size,0);
  assert.ok(probeTimes.every((at,i)=>!i||at-probeTimes[i-1]>=200),"no accelerated stats loop");
  return {result,error,elapsed:clock-1000000,probeTimes};
}
await check("event-owned wake verifies current authenticated progress before 200ms, with rate-limited stats",async()=>{
  const fast=await eventVerify();assert.equal(fast.result,true);assert.equal(fast.elapsed,55);
  assert.equal(fast.probeTimes.length,1);
  const onlyRoute=await eventVerify({auth:false});assert.equal(onlyRoute.result,false);
  assert.ok(onlyRoute.elapsed>=5000);
});
await check("verification wakes on teardown and retires listeners; hung stats still honor the deadline",async()=>{
  const cancelled=await eventVerify({progress:false,cancel:true});
  assert.match(cancelled.error?.message,/cancel/);assert.equal(cancelled.elapsed,70);
  const hung=await eventVerify({progress:false,hang:true});
  assert.equal(hung.result,false);assert.equal(hung.elapsed,5000);assert.equal(hung.probeTimes.length,1);
});

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("ICE restart verification r7: all checks passed");
