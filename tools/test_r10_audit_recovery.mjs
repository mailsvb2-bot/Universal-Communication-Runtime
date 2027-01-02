#!/usr/bin/env node
// r10 audit (main a08cbd72): executes the ACTUAL client.html code.
//  1. ICE restart while the remote sender is silent (peer offline): our leg
//     is verified and sending -> keep the transport, no peer rebuild. Packets
//     that arrive but never authenticate still fail verification (rebuild).
//  2. Network evidence while suspended re-probes through the one heartbeat
//     owner: the hung probe is superseded, backoff restarts at attempt 0.
//  3. Leave persists a terminal media state for the /start session report.
//  4. Screen sharing is not offered on native E2EE RTP (no screen sender);
//     a network suspension resets the screen-share UI it stopped.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";
const html=browserClientSource();
const failures=[];
async function check(name,fn){try{await fn();console.log("ok   "+name);}catch(e){failures.push(name);console.log("FAIL "+name+": "+String(e.message||e).split("\n")[0]);}}
function slice(begin,end){const a=html.indexOf(begin),b=html.indexOf(end,a);assert.ok(a>0&&b>a,"not found: "+begin.slice(0,50));return html.slice(a,b);}

const silent=slice("    const proofNow=pc.__ucrIceProof;","    ucrRecordDiagnostic(\"ICE restart media verification timed out\",\"webrtc\");");
async function afterTimeout({inGrows,outGrows,connected=true,native=true,proofFresh=true,rebuild=false,iceConnected=true,changePair=false,rebuildDuringStats=false,changeReceiver=false,changeSender=false}){
  const now=2_000_000,c={events:[],Date:{now:()=>now},Promise,setTimeout:(f)=>f(),
    pc:{connectionState:connected?"connected":"connecting",iceConnectionState:iceConnected?"connected":"disconnected",__ucrIceProof:{at:proofFresh?now-200:now-5000,pairId:"selected"}},
    e2eeAdapterReady:true,native,after:now-5200,webrtcNeedsPeerRebuild:rebuild,
    rtp0:{aIn:500,aOut:900,inboundKey:"rx",outboundKey:"tx"},rtpAudio:async()=>{if(changePair)c.pc.__ucrIceProof={at:now,pairId:"different"};if(rebuildDuringStats)c.webrtcNeedsPeerRebuild=true;return {aIn:500+(inGrows?250:0),aOut:900+(outGrows?250:0),inboundKey:changeReceiver?"new-rx":"rx",outboundKey:changeSender?"new-tx":"tx"};},
    ui:{state:{},webrtcState:{},status:{}},ucrConnectedLabel:()=>"Connected",ucrCountRecovery(){},
    ensureCurrent(){},ucrRecordDiagnostic(m){c.events.push(m);}};
  vm.runInNewContext("this.run=async()=>{\n"+silent+"\nreturn false;};",c);
  return {ok:await c.run(),events:c.events};
}
await check("remote sender silent, own verified leg sending: transport kept",async()=>{
  const r=await afterTimeout({inGrows:false,outGrows:true});
  assert.equal(r.ok,true);assert.ok(r.events.some(e=>/remote sender silent - transport kept/.test(e)));
});
await check("packets arrive but never authenticate: unverified (rebuild path)",async()=>{
  assert.equal((await afterTimeout({inGrows:true,outGrows:true})).ok,false);
});
await check("own leg not sending: unverified",async()=>{
  assert.equal((await afterTimeout({inGrows:false,outGrows:false})).ok,false);
});
await check("transport not connected: unverified",async()=>{
  assert.equal((await afterTimeout({inGrows:false,outGrows:true,connected:false})).ok,false);
});
await check("native RTP without a fresh selected-pair proof: unverified",async()=>{
  assert.equal((await afterTimeout({inGrows:false,outGrows:true,proofFresh:false})).ok,false);
});
await check("pending peer rebuild is never overridden",async()=>{
  assert.equal((await afterTimeout({inGrows:false,outGrows:true,rebuild:true})).ok,false);
});

await check("silent remote cannot certify a disconnected, replaced, or non-native route",async()=>{
  for(const options of [{iceConnected:false},{changePair:true},{rebuildDuringStats:true},{native:false},{changeReceiver:true},{changeSender:true}]){
    assert.equal((await afterTimeout({inGrows:false,outGrows:true,...options})).ok,false);
  }
});

await check("network event while suspended supersedes the hung probe and restarts backoff",async()=>{
  const fn=slice("function ucrReprobeSuspendedNow(reason){","\n}\n");
  let aborted=0,ticks=0,sched=null;
  const c={sessionActive:true,sessionLifecycleGeneration:7,suspendDirectNetworkMedia:{generation:7},navigator:{onLine:true},
    heartbeatInFlight:true,heartbeatRequestGeneration:3,heartbeatWatchdog:42,clearTimeout(){},
    mediaActive:false,ucrActiveHeartbeatProbe:null,Date,ucrHeartbeatBackoff:{generation:-1,until:0},
    ucrHeartbeatController:{abort(){aborted++;}},ucrCountRecovery(){},ucrRecordDiagnostic(){},
    ucrHeartbeatTick(){ticks++;},ucrScheduleSuspendedResume(g,n){sched=[g,n];}};
  vm.runInNewContext(fn+"\n}\nthis.f=ucrReprobeSuspendedNow;",c);
  assert.equal(c.f("browser online"),true);
  assert.equal(aborted,1);assert.equal(c.heartbeatInFlight,false);assert.equal(c.heartbeatRequestGeneration,4);
  assert.equal(ticks,1);assert.deepEqual(sched,[7,0]);
  c.heartbeatInFlight=true;c.ucrHeartbeatController=null;
  assert.equal(c.f("browser online"),true,"post-response restoration owns the session");
  assert.equal(ticks,1);assert.equal(c.heartbeatInFlight,true);assert.equal(c.heartbeatRequestGeneration,4);
  c.heartbeatInFlight=false;
  c.navigator.onLine=false;
  assert.equal(c.f("browser online"),false,"offline: no request");
  c.navigator.onLine=true;c.suspendDirectNetworkMedia.generation=0;
  assert.equal(c.f("browser online"),false,"not suspended: the normal heartbeat path is used");
});
await check("online / interface change route through the single owner",async()=>{
  assert.ok(html.includes('if(!ucrReprobeSuspendedNow("browser online"))heartbeat().catch(e=>ucrHandleHeartbeatFailure(generation,e));'));
  assert.ok(html.includes('ucrReprobeSuspendedNow("network interface changed");'));
  assert.ok(html.includes("const controller=new AbortController();ucrHeartbeatController=controller;"));
});

await check("Leave persists a terminal media state",async()=>{
  const fn=slice("function ucrPersistMediaDiagnostics(ended=false){","\nfunction ucrDiagnosticReason");
  const store={};
  const c={ui:{joinedPrivacyMode:"standard"},JSON,sessionStorage:{setItem(k,v){store[k]=v;}},
    ucrDiagnosticReport:()=>({capturedAt:"t1",webrtc:"Reconnecting",grantPresent:true,ice:null})};
  vm.runInNewContext(fn+"\nthis.f=ucrPersistMediaDiagnostics;",c);
  c.f(true);let v=JSON.parse(store.ucrSessionMediaDiagnostics);
  assert.equal(v.webrtc,"ended");assert.equal(v.lastLiveWebrtc,"Reconnecting");assert.equal(v.endedAt,"t1");
  c.f();v=JSON.parse(store.ucrSessionMediaDiagnostics);assert.equal(v.webrtc,"Reconnecting");assert.equal(v.endedAt,null);
  c.ui.joinedPrivacyMode="private";delete store.ucrSessionMediaDiagnostics;c.f(true);
  assert.equal(store.ucrSessionMediaDiagnostics,undefined,"private calls write nothing");
  assert.ok(html.includes("if(sessionActive&&arguments[0]?.retireGrant!==false)ucrPersistMediaDiagnostics(true);"));
});

// r11: native E2EE RTP has its own screen sender (separate m-line); offered only when it exists.
await check("native E2EE RTP offers screen sharing only with its separate screen sender",async()=>{
  let screen=null;
  const fn=slice("function screenShareSupported(){","\n}\n");
  const c={navigator:{mediaDevices:{getDisplayMedia(){}}},e2eeAdapter:()=>({updateSources(){}}),ucrScreenTransceiver:()=>screen};
  vm.runInNewContext("let ucrNativeRtpMode=false;"+fn+"\n}\nthis.f=screenShareSupported;this.set=v=>{ucrNativeRtpMode=v;};",c);
  assert.equal(c.f(),true);c.set(true);assert.equal(c.f(),false);
  screen={mid:"2"};assert.equal(c.f(),true);
});
await check("network suspension resets the screen-share UI it stopped",async()=>{
  assert.ok(html.includes("if(screenStream){screenStream.getTracks().forEach(track=>track.stop());screenStream=null;setScreenUi(false);}\n  teardownPeer({keepAdapter:true});"));
});
assert.deepEqual(failures,[],"failed: "+failures.join(", "));
console.log("r10 audit recovery: all checks passed");
