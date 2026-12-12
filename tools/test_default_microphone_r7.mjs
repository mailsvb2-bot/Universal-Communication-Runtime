#!/usr/bin/env node
// r7 default-microphone regression (field dump 2026-12-10 20:28 MSK, Windows
// Chrome, clientBuild 2026-12-10-netswitch-r1): with no microphone chosen in
// the app (selected "default") the call captured deviceHash f8151b6c again,
// and 23 s later the user switched by hand to 933b5bde (= ucrShortHash
// ("default")). r6 asked for {ideal:"default"}; since Chrome M123 the device
// picked in Chrome's permission prompt / site settings overrides any
// non-exact deviceId (crbug 370332086). The r6 test modelled only fitness
// distance and missed it. This test models that override.
// Executes the ACTUAL client.html microphone owner against mocked devices.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync(process.env.UCR_CLIENT_HTML||"crates/ucr-realtime-web/static/client.html","utf8").replace(/\r\n/g,"\n");
const failures=[];
async function check(name,fn){
  try{await fn();console.log("ok   "+name);}
  catch(e){failures.push(name);console.log("FAIL "+name+": "+(e.message||e).split("\n")[0]);}
}
function section(begin,end){
  const from=html.indexOf(begin),to=html.indexOf(end,from+begin.length);
  return from>=0&&to>from?html.slice(from,to):"";
}
const micOwner=section("function ucrShortHash(","const ucrInputLevelState=")+"\n"+
  section("// ONE microphone constraint owner","// One click should establish")+"\n"+
  section("// Preferences only; no bearer, key or admission authority is persisted.","async function capturePermittedMedia(")+"\n"+
  section("async function refreshDevices(){","function applyToggleLabels(){");
const captureOwner=section("const ucrDeviceSwitch=","function ucrLocalTrackFor(")+"\n"+section("async function capturePermittedMedia(","async function ensureLocalTrack(kind){");

// Chrome >= M123: exact -> that device or OverconstrainedError; otherwise the
// browser's PREFERRED device (permission prompt / site setting) wins; only
// without a preference does the ideal deviceId decide.
function chromePick(devices,c,preferred){
  const ids=devices.filter(d=>d.kind==="audioinput");
  if(c.deviceId?.exact!==undefined){
    const hit=ids.find(d=>d.deviceId===c.deviceId.exact);
    if(!hit){const e=new Error("Overconstrained");e.name="OverconstrainedError";e.constraint="deviceId";throw e;}
    return hit;
  }
  const pref=preferred&&ids.find(d=>d.deviceId===preferred);
  if(pref)return pref;
  if(c.deviceId?.ideal!==undefined){const hit=ids.find(d=>d.deviceId===c.deviceId.ideal);if(hit)return hit;}
  return ids[0];
}
const DEF={kind:"audioinput",deviceId:"default",groupId:"g-array",label:"По умолчанию - Микрофон (встроенная система микрофонов)"};
const ARRAY={kind:"audioinput",deviceId:"array-id",groupId:"g-array",label:"Микрофон (встроенная система микрофонов)"};
const OTHER={kind:"audioinput",deviceId:"f8151b6c-like",groupId:"g-other",label:"Другой микрофон"};
const DEVICES=[DEF,ARRAY,OTHER];
const NOPERM=[{kind:"audioinput",deviceId:"",groupId:"",label:""}];

function env({devices=DEVICES,preferred="f8151b6c-like"}={}){
  const sel=()=>{const s={options:[],value:"",appendChild(o){s.options.push(o);}};
    Object.defineProperty(s,"textContent",{set(){s.options=[];s.value="";},get(){return "";}});return s;};
  const c={ui:{mic:sel(),camera:sel(),localVideo:{},status:{}},events:[],replaced:[],gum:[],devices,preferred,
    document:{createElement:()=>({value:"",textContent:""})},
    navigator:{mediaDevices:{
      enumerateDevices:async()=>c.devices,
      getUserMedia:async k=>{c.gum.push(JSON.parse(JSON.stringify(k)));
        const d=k.audio?chromePick(c.devices,k.audio,c.preferred):null;
        const t=d?{kind:"audio",readyState:"live",enabled:true,stop(){},getSettings:()=>({deviceId:d.deviceId,groupId:d.groupId})}:null;
        return {getTracks:()=>t?[t]:[],getAudioTracks:()=>t?[t]:[],getVideoTracks:()=>[]};}}},
    sessionStorage:{getItem:()=>null,setItem(){}},
    tr:k=>k,claims:null,sessionLifecycleGeneration:1,localStream:null,sessionActive:true,mediaActive:true,mediaCaptureGeneration:1,
    policyAllows:()=>true,plConsumerPrefs:()=>({mic:true,video:false}),preferredCameraCapture:()=>false,
    replaceLocalTrack:async k=>{c.replaced.push(k);},refreshLocalMediaControls(){},
    ucrRecordDiagnostic:m=>c.events.push(m),JSON,Math,String,Number,Array,Object,Promise,Error};
  vm.runInNewContext(micOwner+"\n"+captureOwner+"\nthis.api={preferredMicCapture,refreshDevices,captureLocalMedia,"+
    "note:typeof ucrNoteSystemDefaultMic==='function'?ucrNoteSystemDefaultMic:null,"+
    "gum:typeof ucrGetUserMedia==='function'?ucrGetUserMedia:null,"+
    "ensure:typeof ucrEnsureSystemDefaultMic==='function'?ucrEnsureSystemDefaultMic:null,"+
    "get explicit(){return ucrMicExplicitId;},set explicit(v){ucrMicExplicitId=v;},"+
    "get known(){return typeof ucrSystemDefaultMic==='undefined'?undefined:ucrSystemDefaultMic;},"+
    "set known(v){ucrSystemDefaultMic=v;}};",c);
  return c;
}
const tick=()=>new Promise(r=>setTimeout(r,0));

await check("field case: Chrome preference f8151b6c, no app choice -> call captures the system default",async()=>{
  const c=env();await tick();               // page-load enumeration (permission persisted)
  const stream=await c.api.captureLocalMedia(false);
  const got=stream.getAudioTracks()[0].getSettings().deviceId;
  assert.equal(got,"default","Chrome M123+ preference beat {ideal:'default'}: captured "+got);
  assert.deepEqual(c.gum[0].audio.deviceId,{exact:"default"});
  assert.equal(c.gum[0].audio.echoCancellation,true);
});

await check("first enumeration is awaited (fenced) when the page has not enumerated yet",async()=>{
  const c=env();
  c.api.known=null;
  await c.api.captureLocalMedia(false);
  assert.deepEqual(c.gum[0].audio.deviceId,{exact:"default"});
  const c2=env();c2.api.known=null;
  c2.navigator.mediaDevices.enumerateDevices=async()=>{c2.sessionActive=false;return DEVICES;};
  await assert.rejects(c2.api.captureLocalMedia(false),/authorization changed/);
  assert.equal(c2.gum.length,0,"no device access after Leave during enumeration");
});

await check("browsers without a 'default' id and pages without permission keep a non-exact request",async()=>{
  const c=env({devices:[ARRAY,OTHER]});await tick();
  assert.equal(c.api.known,false);
  assert.equal(c.api.preferredMicCapture("").deviceId.exact,undefined);
  const c2=env({devices:NOPERM});await tick();
  assert.equal(c2.api.known,null,"no ids = unknown");
  assert.deepEqual(JSON.parse(JSON.stringify(c2.api.preferredMicCapture("").deviceId)),{ideal:"default"});
});

await check("explicit choice stays exact and wins",async()=>{
  const c=env();await tick();
  assert.deepEqual(JSON.parse(JSON.stringify(c.api.preferredMicCapture("f8151b6c-like").deviceId)),{exact:"f8151b6c-like"});
  assert.deepEqual(JSON.parse(JSON.stringify(c.api.preferredMicCapture("array-id").deviceId)),{exact:"array-id"});
});

await check("'default' vanished before capture: one retry lets the browser choose, with a diagnostic",async()=>{
  const c=env();await tick();
  assert.ok(c.api.gum,"ucrGetUserMedia must exist");
  c.devices=[ARRAY,OTHER];
  const s=await c.api.gum({audio:c.api.preferredMicCapture(""),video:false});
  assert.equal(s.getAudioTracks().length,1);
  assert.equal(c.gum.length,2);
  assert.deepEqual(c.gum[1].audio.deviceId,{ideal:"default"});
  assert.equal(c.api.known,false);
  assert.ok(c.events.some(e=>/System default microphone id unavailable/.test(e)));
  const c2=env({devices:[ARRAY]});
  await assert.rejects(c2.api.gum({audio:{deviceId:{exact:"gone"}}}),/Overconstrained/,"explicit device: no silent fallback");
});

await check("first capture before permission landed on the preferred device -> one switch to the default",async()=>{
  const c=env();
  assert.ok(c.api.ensure,"ucrEnsureSystemDefaultMic must exist");
  const t={readyState:"live",getSettings:()=>({deviceId:"f8151b6c-like",groupId:"g-other"})};
  c.localStream={getAudioTracks:()=>[t]};
  assert.equal(await c.api.ensure(DEVICES),true);
  assert.deepEqual(c.replaced,["audio"]);
  assert.ok(c.events.some(e=>/is not the system default/.test(e)));
  assert.equal(await c.api.ensure(DEVICES),false,"once per track");
  assert.deepEqual(c.replaced,["audio"]);
});

await check("no switch: explicit choice, same physical device, already default, inactive media",async()=>{
  const mk=(id,g)=>({readyState:"live",getSettings:()=>({deviceId:id,groupId:g})});
  let c=env();c.api.explicit="f8151b6c-like";c.localStream={getAudioTracks:()=>[mk("f8151b6c-like","g-other")]};
  assert.equal(await c.api.ensure(DEVICES),false);
  c=env();c.localStream={getAudioTracks:()=>[mk("array-id","g-array")]};
  assert.equal(await c.api.ensure(DEVICES),false,"same groupId as default");
  c=env();c.localStream={getAudioTracks:()=>[mk("default","g-array")]};
  assert.equal(await c.api.ensure(DEVICES),false);
  c=env();c.mediaActive=false;c.localStream={getAudioTracks:()=>[mk("f8151b6c-like","g-other")]};
  assert.equal(await c.api.ensure(DEVICES),false);
  assert.deepEqual(c.replaced,[]);
});

await check("every getUserMedia site uses the exact-default owner",async()=>{
  assert.equal((html.match(/navigator\.mediaDevices\.getUserMedia\(/g)||[]).length,2,"only inside ucrGetUserMedia");
  assert.match(html,/void refreshDevices\(\)\.then\(devices=>devices&&localStream===captured&&ucrEnsureSystemDefaultMic\(devices\)\)/);
  assert.match(html,/\nucrPrimeSystemDefaultMic\(\);/,"page-load enumeration");
});

await check("exact-default fallback cannot reopen capture after owner withdrawal",async()=>{
  const c=env();await tick();
  let active=true,reject;
  c.navigator.mediaDevices.getUserMedia=()=>{c.gum.push(1);return new Promise((_,r)=>{reject=r;});};
  const pending=c.api.gum({audio:c.api.preferredMicCapture(""),video:false},()=>active);
  active=false;
  const error=new Error("Overconstrained");error.name="OverconstrainedError";
  reject(error);
  await assert.rejects(pending,/Overconstrained/);
  assert.equal(c.gum.length,1);
  await assert.rejects(c.api.gum({audio:true},()=>false),/authorization changed/);
  assert.equal(c.gum.length,1);
});
await check("every canonical capture path fences fallback with its owner",async()=>{
  assert.match(html,/ucrGetUserMedia\(kind==="audio"\?\{audio:constraint,video:false\}:\{audio:false,video:constraint\},current\)/);
  assert.match(html,/const request=\(\)=>ucrGetUserMedia\([^;]+,\(\)=>seq===slot.seq&&current\(\)\);/);
  assert.match(html,/ucrGetUserMedia\(\{audio:microphone,video:preferred\},\(\)=>epoch===roomGestureEpoch\)/);
});
if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("default microphone r7: all checks passed");
