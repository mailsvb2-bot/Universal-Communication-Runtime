#!/usr/bin/env node
// r6 default-microphone regression (field dump 2026-12-10, Windows Chrome):
// with "default microphone" selected in the app, the call captured a concrete
// NON-default device (deviceHash f8151b6c) and stayed silent until the user
// picked "Default - built-in microphone array" by hand (then 933b5bde =
// "default"). Causes: ideal channelCount/sampleRate let Chrome's fitness
// scoring pick another device, and the captured device was then persisted
// and shown as if the user had chosen it.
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
  section("// Request voice-friendly mono 48 kHz capture","// One click should establish")+
  section("// ONE microphone constraint owner","// One click should establish")+"\n"+
  section("// Preferences only; no bearer, key or admission authority is persisted.","async function capturePermittedMedia(")+"\n"+
  section("async function refreshDevices(){","function applyToggleLabels(){");

// Chrome's device selection (W3C mediacapture "SelectSettings"): every device
// gets a fitness distance to the ideal constraints, the minimum wins, ties
// go to the first (= system default) device. Simplified to the constraints
// this client uses.
function chromePick(devices,c){
  const dist=d=>{
    let x=0;
    if(c.deviceId){if(c.deviceId.exact!==undefined)return d.deviceId===c.deviceId.exact?0:Infinity;
      if(c.deviceId.ideal!==undefined)x+=d.deviceId===c.deviceId.ideal?0:1;}
    if(c.channelCount?.ideal!==undefined)x+=Math.abs(d.channels-c.channelCount.ideal)/Math.max(d.channels,c.channelCount.ideal);
    if(c.sampleRate?.ideal!==undefined)x+=Math.abs(d.rate-c.sampleRate.ideal)/Math.max(d.rate,c.sampleRate.ideal);
    return x;};
  let best=null,bd=Infinity;for(const d of devices){const v=dist(d);if(v<bd){bd=v;best=d;}}
  return best;
}
const ARRAY={kind:"audioinput",deviceId:"default",groupId:"g-array",label:"По умолчанию - Микрофон (встроенная система микрофонов)",channels:4,rate:48000};
const ARRAY2={kind:"audioinput",deviceId:"array-id",groupId:"g-array",label:"Микрофон (встроенная система микрофонов)",channels:4,rate:48000};
const COMM={kind:"audioinput",deviceId:"communications",groupId:"g-array",label:"Связь - Микрофон (встроенная система микрофонов)",channels:4,rate:48000};
const VCABLE={kind:"audioinput",deviceId:"vpn-or-virtual-id",groupId:"g-virt",label:"Virtual Audio (mono)",channels:1,rate:48000};
const DEVICES=[ARRAY,COMM,ARRAY2,VCABLE];

function env({devices=DEVICES,sessionStore={},claims=null}={}){
  const opt=v=>({value:v});
  const sel=()=>{const s={options:[],value:"",textContent:"",appendChild(o){s.options.push(o);}};
    Object.defineProperty(s,"textContent",{set(){s.options=[];s.value="";},get(){return "";}});return s;};
  const c={ui:{mic:sel(),camera:sel()},events:[],replaced:[],devices,
    document:{createElement:()=>({value:"",textContent:""})},
    navigator:{mediaDevices:{enumerateDevices:async()=>c.devices}},
    sessionStorage:{getItem:k=>sessionStore[k]??null,setItem:(k,v)=>{sessionStore[k]=v;}},
    tr:k=>k,claims,sessionLifecycleGeneration:1,localStream:null,sessionActive:true,mediaActive:true,policyAllows:()=>true,
    replaceLocalTrack:async k=>{c.replaced.push(k);},refreshLocalMediaControls(){},
    ucrRecordDiagnostic:m=>c.events.push(m),JSON,Math,String,Number,Array,Object};
  vm.runInNewContext(micOwner+"\nthis.api={preferredMicCapture,refreshDevices,handleMediaDeviceChange,ucrRememberRecoveryDevices,"+
    "get explicit(){return typeof ucrMicExplicitId==='string'?ucrMicExplicitId:undefined;},set explicit(v){ucrMicExplicitId=v;},"+
    "resolve:typeof ucrResolveMicId==='function'?ucrResolveMicId:null,follow:typeof ucrMicNeedsFollow==='function'?ucrMicNeedsFollow:null};",c);
  return c;
}
const track=(deviceId,groupId)=>({kind:"audio",readyState:"live",enabled:true,getSettings:()=>({deviceId,groupId})});
const stream=t=>({getAudioTracks:()=>[t],getVideoTracks:()=>[]});

await check("no explicit choice: the system default wins Chrome's device selection",async()=>{
  const c=env();
  const k=c.api.preferredMicCapture("");
  assert.equal(chromePick(DEVICES,k).deviceId,"default","field dump: a mono/48 kHz device beat the 4-channel built-in array, got "+chromePick(DEVICES,k).deviceId);
  assert.equal(k.channelCount,undefined);assert.equal(k.sampleRate,undefined);
  assert.equal(k.echoCancellation,true);assert.equal(k.noiseSuppression,true);assert.equal(k.autoGainControl,true);
  // Browsers without a "default" id: every device ties, the browser default (first) wins.
  assert.equal(chromePick([VCABLE,ARRAY2],k).deviceId,"vpn-or-virtual-id","tie -> browser's own default (first)");
  assert.equal(chromePick([ARRAY2,VCABLE],k).deviceId,"array-id");
});

await check("an explicit choice is exact",async()=>{
  const c=env();
  assert.deepEqual(JSON.parse(JSON.stringify(c.api.preferredMicCapture("vpn-or-virtual-id").deviceId)),{exact:"vpn-or-virtual-id"});
  assert.equal(chromePick(DEVICES,c.api.preferredMicCapture("vpn-or-virtual-id")).deviceId,"vpn-or-virtual-id");
});

await check("captured device is NOT shown/kept as a choice",async()=>{
  const c=env();
  c.localStream=stream(track("vpn-or-virtual-id","g-virt"));
  await c.api.refreshDevices();
  assert.equal(c.ui.mic.value,"","select must stay on 'default microphone', got "+c.ui.mic.value);
  assert.equal(c.api.explicit,"");
});

await check("recovery storage keeps '' (default) for an implicit device",async()=>{
  const store={};
  const c=env({sessionStore:store,claims:{call_id:"fp-m-1",device_id:"d",tenant_id:"t",participant_id:"p"}});
  store.ucrFirstPartyDirectCall="call-1";
  c.localStream=stream(track("vpn-or-virtual-id","g-virt"));
  c.api.ucrRememberRecoveryDevices();
  const key=Object.keys(store).find(k=>k.startsWith("ucr.recovery.devices.v1:"));
  assert.ok(key,"stored");
  assert.equal(JSON.parse(store[key]).audioId,"","a reload must not pin the device the browser happened to pick");
  c.api.explicit="array-id";c.api.ucrRememberRecoveryDevices();
  assert.equal(JSON.parse(store[key]).audioId,"array-id","an explicit choice survives a reload");
});

await check("devicechange cannot migrate to a new call",async()=>{
  const c=env();
  c.localStream=stream(track("default","g-old"));
  const pending=c.api.handleMediaDeviceChange();
  c.sessionLifecycleGeneration++;
  c.localStream=stream(track("default","g-other"));
  c.api.explicit="chosen-in-new-call";
  await pending;
  assert.equal(c.api.explicit,"chosen-in-new-call");
  assert.deepEqual(c.replaced,[]);
});

await check("explicit device removed: falls back to the system default, loudly",async()=>{
  const c=env();
  c.api.explicit="vpn-or-virtual-id";
  c.localStream=stream(track("vpn-or-virtual-id","g-virt"));
  c.devices=[ARRAY,COMM,ARRAY2];
  await c.api.handleMediaDeviceChange();
  assert.equal(c.api.explicit,"");
  assert.equal(c.ui.mic.value,"");
  assert.deepEqual(c.replaced,["audio"],"re-captured on the default");
  assert.ok(c.events.some(e=>/is gone; using the system default/.test(e)));
});

await check("system default changed (headset plugged in): implicit mode follows it",async()=>{
  const c=env();
  c.localStream=stream(track("default","g-array"));
  await c.api.handleMediaDeviceChange();
  assert.deepEqual(c.replaced,[],"unchanged default: nothing to do");
  c.devices=[{...ARRAY,groupId:"g-headset"},COMM,ARRAY2,VCABLE];
  await c.api.handleMediaDeviceChange();
  assert.deepEqual(c.replaced,["audio"]);
  assert.ok(c.events.some(e=>/System default microphone changed/.test(e)));
});

await check("browser default alias remains system-following across a headset change",async()=>{
  const c=env();
  c.api.explicit="default"; // Older call preferences could save the browser alias.
  c.localStream=stream(track("default","g-array"));
  await c.api.refreshDevices();
  assert.equal(c.api.explicit,"","the alias is an automatic choice, not a physical device");
  assert.equal(c.ui.mic.value,"");
  assert.equal(c.ui.mic.options.filter(option=>option.value===""||option.value==="default").length,1);
  assert.ok(c.ui.mic.options.some(option=>option.value==="array-id"));
  assert.deepEqual(c.replaced,[],"rendering the device list must not open the microphone");
  c.devices=[{...ARRAY,groupId:"g-headset"},COMM,ARRAY2,VCABLE];
  await c.api.handleMediaDeviceChange();
  assert.deepEqual(c.replaced,["audio"],"the existing owner must replace only the microphone");
  c.localStream=stream(track("default","g-headset"));
  await c.api.handleMediaDeviceChange();
  assert.deepEqual(c.replaced,["audio"],"unchanged headset must not replace the microphone again");
});

await check("explicit device present: never switched away",async()=>{
  const c=env();
  c.api.explicit="vpn-or-virtual-id";
  c.localStream=stream(track("vpn-or-virtual-id","g-virt"));
  c.devices=[{...ARRAY,groupId:"g-headset"},COMM,ARRAY2,VCABLE];
  await c.api.handleMediaDeviceChange();
  assert.deepEqual(c.replaced,[]);
  assert.equal(c.ui.mic.value,"vpn-or-virtual-id");
});

await check("id cannot be disproved without permission (empty ids): kept",async()=>{
  const c=env();
  assert.ok(c.api.resolve,"ucrResolveMicId must exist");
  assert.equal(c.api.resolve("x",[{kind:"audioinput",deviceId:""}]),"x");
  assert.equal(c.api.resolve("x",[ARRAY]),"");
  assert.equal(c.api.resolve("",[ARRAY]),"");
});

await check("every capture path uses the one owner",async()=>{
  assert.equal((html.match(/channelCount:\{ideal:1\}/g)||[]).length,0,"no ideal channelCount anywhere");
  assert.match(html,/if\(kind==="audio"\)return preferredMicCapture\(ucrMicExplicitId\);/);
  assert.match(html,/const microphone=preference\.mic\?preferredMicCapture\(ucrMicExplicitId\):false;/,"room lobby capture");
  assert.match(html,/const audio=requestAudio\?preferredMicCapture\(ucrMicExplicitId\):false;/,"call capture");
  assert.match(html,/ui\.mic\.addEventListener\("change",\(\)=>\{ucrMicExplicitId=ui\.mic\.value\|\|"";/,"only the user's selection makes a choice");
  assert.doesNotMatch(html,/ui\.mic\.value\?\{\.\.\.preferredMicCapture\(\)/);
});

// Deferred device enumeration must not adopt a newer media owner or start
// a permission prompt after Leave, revocation or peer replacement.
for(const transition of ["leave","new generation","policy withdrawal","revoked then restored","microphone changed","unchanged"]){
  await check("capture ownership across microphone validation: "+transition,async()=>{
    let resolveValidation,captures=0;
    const captured={getTracks:()=>[]};
    const c={
      sessionActive:true,mediaActive:true,mediaCaptureGeneration:1,
      localStream:null,ucrMicExplicitId:"array-id",
      ui:{mic:{value:"array-id"},camera:{value:""},localVideo:{},status:{}},
      policyAllows:()=>true,plConsumerPrefs:()=>({mic:true,video:true}),
      ucrValidatedMicId:()=>new Promise(resolve=>{resolveValidation=resolve;}),
      preferredMicCapture:id=>({deviceId:{exact:id}}),preferredCameraCapture:()=>true,
      navigator:{mediaDevices:{getUserMedia:async()=>{captures++;return captured;}}},
      refreshLocalMediaControls(){},refreshDevices:async()=>{}
    };
    vm.runInNewContext(section("async function ucrGetUserMedia(","// After the FIRST capture")+"\n"+
      section("const ucrDeviceSwitch=","function ucrLocalTrackFor(")+"\n"+section("async function capturePermittedMedia(","async function ensureLocalTrack(kind){")+"\nthis.capture=captureLocalMedia;",c);
    const pending=c.capture(false);
    assert.equal(typeof resolveValidation,"function");
    if(transition==="leave"){c.sessionActive=false;c.mediaActive=false;c.mediaCaptureGeneration++;}
    if(transition==="new generation"){c.mediaCaptureGeneration++;}
    if(transition==="revoked then restored")vm.runInNewContext('retireDeviceSwitch("audio")',c);
    if(transition==="policy withdrawal"){c.policyAllows=()=>false;}
    if(transition==="microphone changed"){c.ucrMicExplicitId="new-id";}
    resolveValidation("array-id");
    if(transition==="unchanged"){assert.equal(await pending,captured);assert.equal(captures,1);}
    else{
      await assert.rejects(pending,/authorization changed/);
      assert.equal(captures,0,"stale invocation must not request device access");
      assert.equal(c.localStream,null);
      if(transition==="microphone changed")assert.equal(c.ucrMicExplicitId,"new-id");
    }
  });
}

if(failures.length){console.log("FAILED: "+failures.join(", "));process.exit(1);}
console.log("default microphone r6: all checks passed");
