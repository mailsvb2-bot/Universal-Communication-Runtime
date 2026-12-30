#!/usr/bin/env node
// Executes the ACTUAL client.html device-switch owner (ucrSwitchLocalDevice /
// ucrPublishLocalTracks) against mocked media objects. Regression for the
// field dump 2026-12-07 (PC sealed 678 audio frames, then nothing): a
// microphone switch replaced the track in localStream but never on the live
// native-RTP sender, which kept sending from the stopped track.
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import {runInNewContext} from "node:vm";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";

const source=browserClientSource();
function section(begin,end){
  const from=source.indexOf(begin),to=source.indexOf(end,from+begin.length);
  assert.ok(from>=0&&to>from,`Missing actual browser function: ${begin}`);
  return source.slice(from,to);
}
const code=[
  section("function ucrShortHash(","const ucrInputLevelState="),
  section("async function ensureLocalTrack(kind){","const ucrDeviceSwitch="),
  section("function stopLocalCapture(){","// End of canonical media device owner."),
  section("async function applyMediaPolicy(","function setScreenUi("),
  section("const ucrDeviceSwitch=","async function refreshDevices(")
].join("\n")+"\n;globalThis.__api={replaceLocalTrack,ucrPublishLocalTracks,ucrDeviceSwitch};";

// Static contracts that need a real browser to execute.
const install=section("if(ucrNativeRtpMode){\n      // Sender AND receiver E2EE transforms first","ucrRecordDiagnostic(\"Native E2EE RTP transforms installed\"");
assert.match(install,/const track=ucrLocalTrackFor\(kind\);/,"RTP install must use the canonical local track owner");
assert.match(install,/transceiver\.direction=track\|\|policyAllows\(/,"a permitted kind stays sendrecv without a track (later start = replaceTrack, no renegotiation)");
const meter=section("// UI-only audio evidence","// Transport-independent suspension detector");
assert.match(meter,/ucrLocalInputLevel\(\)/,"input meter must read the actual local track level on every transport");
assert.match(meter,/ucrRemoteRtpAudioLevel\(\)/,"output meter must read the decoded RTP level in native RTP mode");
const ensureBody=section("async function ensureLocalTrack(","function ucrLocalTrackFor(");
assert.match(ensureBody,/await ucrPublishLocalTracks\(kind\);/,"starting a missing track must publish it on every transport");
assert.match(source,/audioPath:typeof ucrAudioDiagnostics==="function"\?ucrAudioDiagnostics\(\):null/,"dump must carry audioPath diagnostics");
const health=section("function ucrStartNativeRtpHealth(","function ucrShortHash(");
assert.match(health,/RTP audio send stalled senderTrack=/);
assert.match(health,/Microphone delivers digital silence/);

let nextId=0;
function track(kind,label){
  const t={kind,label,id:`${kind}-${++nextId}`,readyState:"live",enabled:true,muted:false,stopped:0,
    stop(){t.readyState="ended";t.stopped++;events.push(`stop:${t.label}`);},
    getSettings(){return {deviceId:`dev-${t.label}`,groupId:"g"};}};
  return t;
}
let events=[];
function stream(tracks){
  const list=[...tracks];
  return {getAudioTracks:()=>list.filter(t=>t.kind==="audio"),getVideoTracks:()=>list.filter(t=>t.kind==="video"),
    getTracks:()=>[...list],addTrack(t){list.push(t);},removeTrack(t){const i=list.indexOf(t);if(i>=0)list.splice(i,1);}};
}
function transceiver(kind,initial){
  const sender={track:initial,replaceTrackError:null,
    async replaceTrack(t){await null;if(sender.replaceTrackError)throw sender.replaceTrackError;sender.track=t;events.push(`replace:${kind}:${t?t.label:"null"}`);}};
  return {receiver:{track:{kind}},sender,direction:"sendrecv",currentDirection:"sendrecv",stopped:false};
}
function setup({rtp=true,gum}={}){
  events=[];
  const mic=track("audio","old-mic"),cam=track("video","old-cam");
  const local=stream([mic,cam]);
  const audioT=transceiver("audio",mic),videoT=transceiver("video",cam);
  const diagnostics=[];let syncs=0;
  const ctx={
    console,performance:{now:()=>0},Date,Promise,Error,Math,
    sessionActive:true,mediaActive:true,mediaCaptureGeneration:3,sessionLifecycleGeneration:1,ucrNativeRtpMode:rtp,localStream:local,
    peer:rtp?{__ucrNativeRtpTransforms:true,getTransceivers:()=>[audioT,videoT]}:null,
    ui:{localVideo:{},mic:{value:"m2"},camera:{value:"c2"}},ucrMicExplicitId:"m2",
    policyAllows:()=>true,preferredMicCapture:()=>({echoCancellation:true}),preferredCameraCapture:id=>({deviceId:id}),
    navigator:{mediaDevices:{getUserMedia:gum}},ucrGetUserMedia:c=>gum(c),
    e2eeChannel:{readyState:"open"},e2eeAdapter:()=>({updateSources(){}}),
    syncEndpointMediaSources:async()=>{syncs++;events.push("dc-sync");},
    ucrRecordDiagnostic:(text)=>diagnostics.push(text),
    refreshDevices:async()=>{},refreshLocalMediaControls:()=>{},startActiveSpeakerMonitoring:async()=>{events.push("meter-rebind");},
    screenStream:null,mediaPolicy:null,
  };
  runInNewContext(code,ctx);
  return {ctx,api:ctx.__api,mic,cam,local,audioT,videoT,diagnostics,syncs:()=>syncs};
}
const gumReturning=(make)=>async(constraints)=>{events.push("gum");return stream([make(constraints)]);};

// 1. RTP microphone switch: make-before-break, transform-owning sender keeps
//    publishing, mute state preserved, meter rebound.
{
  const s=setup({gum:gumReturning(c=>track(c.audio?"audio":"video","new-mic"))});
  s.mic.enabled=false; // user had muted
  await s.api.replaceLocalTrack("audio");
  const fresh=s.local.getAudioTracks()[0];
  assert.equal(fresh.label,"new-mic");
  assert.equal(s.audioT.sender.track,fresh,"live RTP sender must publish the new track");
  assert.equal(fresh.enabled,false,"mute state survives a device switch");
  assert.equal(s.mic.readyState,"ended");
  assert.ok(events.indexOf("replace:audio:new-mic")<events.indexOf("stop:old-mic"),"old device stops only after the new one is attached");
  assert.ok(events.includes("dc-sync"),"DataChannel sources follow the same owner");
  assert.ok(events.includes("meter-rebind"));
  assert.equal(s.videoT.sender.track,s.cam,"camera sender untouched");
  assert.equal(s.api.ucrDeviceSwitch.audio.lastResult,"ok");
  assert.match(s.diagnostics.join("\n"),/Microphone switched device=[0-9a-f]{8} rtpSenders=1/);
}
// 2. Rapid switching: a capture overtaken by a newer request is stopped and
//    never published; the newest request wins.
{
  const pending=[];
  const s=setup({gum:()=>{events.push("gum");return new Promise(r=>pending.push(r));}});
  const run1=s.api.replaceLocalTrack("audio");
  for(let i=0;i<50&&pending.length===0;i++)await null;
  assert.equal(pending.length,1);
  const run2=s.api.replaceLocalTrack("audio");
  for(let i=0;i<50;i++)await null;
  assert.equal(pending.length,1,"switches are serialized: one capture in flight");
  const overtaken=track("audio","overtaken");pending.shift()(stream([overtaken]));
  await run1;
  assert.equal(overtaken.readyState,"ended","overtaken capture must be stopped");
  assert.equal(s.audioT.sender.track,s.mic,"overtaken capture is never published");
  for(let i=0;i<50&&pending.length===0;i++)await null;
  const newest=track("audio","newest");pending.shift()(stream([newest]));
  await run2;
  assert.equal(s.audioT.sender.track,newest);
  assert.equal(s.mic.readyState,"ended");
  assert.equal(s.api.ucrDeviceSwitch.audio.superseded,1);
}
{
  let n=0;
  const s=setup({gum:gumReturning(()=>track("audio","m"+(++n)))});
  await Promise.all([s.api.replaceLocalTrack("audio"),s.api.replaceLocalTrack("audio"),s.api.replaceLocalTrack("audio")]);
  assert.equal(n,1,"only the LAST of three rapid requests captures");
  assert.equal(s.audioT.sender.track.label,"m1");
  assert.equal(s.api.ucrDeviceSwitch.audio.superseded,2);
  assert.equal(s.local.getAudioTracks().length,1);
}
// 3. Capture failure keeps the working device.
{
  const s=setup({gum:async()=>{const e=new Error("denied");e.name="NotAllowedError";throw e;}});
  await assert.rejects(s.api.replaceLocalTrack("audio"),/denied/);
  assert.equal(s.mic.readyState,"live");
  assert.equal(s.audioT.sender.track,s.mic);
  assert.equal(s.local.getAudioTracks()[0],s.mic);
  assert.equal(s.api.ucrDeviceSwitch.audio.failures,1);
}
// 4. Driver cannot open two streams: break-before-make fallback, still published.
{
  let calls=0;
  const s=setup({gum:async()=>{calls++;if(calls===1){const e=new Error("busy");e.name="NotReadableError";throw e;}return stream([track("audio","exclusive")]);}});
  await s.api.replaceLocalTrack("audio");
  assert.equal(s.mic.readyState,"ended");
  assert.equal(s.audioT.sender.track.label,"exclusive");
  assert.equal(s.api.ucrDeviceSwitch.audio.breakBeforeMake,1);
}
// 5. Attach failure rolls back to the previous live device.
{
  const s=setup({gum:gumReturning(()=>track("audio","bad"))});
  let first=true;
  const original=s.audioT.sender.replaceTrack.bind(s.audioT.sender);
  s.audioT.sender.replaceTrack=async t=>{if(first){first=false;throw new Error("replace failed");}return original(t);};
  await assert.rejects(s.api.replaceLocalTrack("audio"),/replace failed/);
  assert.equal(s.local.getAudioTracks()[0],s.mic);
  assert.equal(s.mic.readyState,"live");
  assert.equal(s.audioT.sender.track,s.mic);
  assert.equal(s.api.ucrDeviceSwitch.audio.lastResult,"attach-failed");
}
// 6. Camera switch goes through the same owner (video sender).
{
  const s=setup({gum:gumReturning(()=>track("video","new-cam"))});
  await s.api.replaceLocalTrack("camera");
  assert.equal(s.videoT.sender.track.label,"new-cam");
  assert.equal(s.cam.readyState,"ended");
  assert.equal(s.audioT.sender.track,s.mic);
}
// 7. DataChannel transport: no RTP senders, sources resynchronized.
{
  const s=setup({rtp:false,gum:gumReturning(()=>track("audio","dc-mic"))});
  await s.api.replaceLocalTrack("audio");
  assert.equal(s.local.getAudioTracks()[0].label,"dc-mic");
  assert.ok(s.syncs()>=1);
  assert.equal(s.mic.readyState,"ended");
}
// 8. Session ended while capturing: the capture is discarded.
{
  let release;
  const s=setup({gum:()=>new Promise(r=>{release=r;})});
  const run=s.api.replaceLocalTrack("audio");
  for(let i=0;i<20&&!release;i++)await null;
  s.ctx.sessionLifecycleGeneration++;
  const late=track("audio","late");release(stream([late]));
  await run;
  assert.equal(late.readyState,"ended");
  assert.equal(s.audioT.sender.track,s.mic);
}
// Mute while getUserMedia is pending must apply to the replacement.
for(const kind of ["audio","camera"]){
  let release;
  const s=setup({gum:()=>new Promise(r=>{release=r;})});
  const run=s.api.replaceLocalTrack(kind);
  for(let i=0;i<20&&!release;i++)await null;
  const old=kind==="audio"?s.mic:s.cam;
  old.enabled=false;
  const fresh=track(kind==="audio"?"audio":"video","muted-replacement");
  release(stream([fresh]));
  await run;
  assert.equal(fresh.enabled,false);
}
// Transport-only teardown during publication must retain local capture.
{
  const s=setup({gum:gumReturning(()=>track("audio","retained"))});
  const original=s.audioT.sender.replaceTrack.bind(s.audioT.sender);
  s.audioT.sender.replaceTrack=async t=>{
    await original(t);
    s.ctx.mediaCaptureGeneration++;
    s.ctx.peer=null;
  };
  await s.api.replaceLocalTrack("audio");
  assert.equal(s.local.getAudioTracks()[0].label,"retained");
  assert.equal(s.local.getAudioTracks()[0].readyState,"live");
}
// Exercise the actual teardown and policy owners while sender publication stalls.
const checks=[];
async function regression(name,fn){
  try{await fn();}catch(e){checks.push(name+": "+e.message);}
}
for(const kind of ["audio","camera"]){
  for(const action of ["leave","revoke"])await regression(kind+" "+action,async()=>{
    const gate=Promise.withResolvers(),entered=Promise.withResolvers();
    const next=track(kind==="audio"?"audio":"video","candidate");
    const s=setup({gum:gumReturning(()=>next)});
    const sender=(kind==="audio"?s.audioT:s.videoT).sender;
    sender.replaceTrack=async value=>{if(value===next){entered.resolve();await gate.promise;}};
    const run=s.api.replaceLocalTrack(kind);
    await entered.promise;
    if(action==="leave")s.ctx.stopLocalCapture();
    else{
      s.ctx.policyAllows=k=>k!==kind;
      await s.ctx.applyMediaPolicy({});
    }
    const previous=kind==="audio"?s.mic:s.cam;
    assert.equal(previous.readyState,"ended","detached device still capturing");
    assert.equal(next.readyState,"ended");
    gate.resolve();await run;
    assert.equal(previous.stopped,1);
    assert.equal(next.stopped,1);
  });
  await regression(kind+" double enable",async()=>{
    let opens=0;
    const s=setup({gum:gumReturning(()=>track(kind==="audio"?"audio":"video","new"+(++opens)))});
    s.local.removeTrack(kind==="audio"?s.mic:s.cam);
    const [a,b]=await Promise.all([s.ctx.ensureLocalTrack(kind),s.ctx.ensureLocalTrack(kind)]);
    assert.equal(opens,1,"duplicate physical captures");
    assert.equal(a,b);
  });
}
await regression("queued switch crosses session",async()=>{
  let opens=0;
  const s=setup({gum:gumReturning(()=>track("audio","new"+(++opens)))});
  const run=s.api.replaceLocalTrack("audio");
  s.ctx.sessionLifecycleGeneration++;
  await run;
  assert.equal(opens,0,"old request opened device in replacement call");
});
assert.deepEqual(checks,[]);

// Execute the complete pinned physical-owner asset (not a synthetic copy) on
// the shared session state. The browser media/peer objects are mocked here.
{
  const asset=new URL("../crates/ucr-realtime-web/static/media_devices.js",import.meta.url);
  const owner=readFileSync(asset,"utf8"), page=readFileSync(new URL("client.html",asset),"utf8");
  const pin=createHash("sha256").update(owner).digest("base64");
  assert.ok(page.includes(`src="./media_devices.js" defer integrity="sha256-${pin}"`));
  assert.ok(page.indexOf('src="./webrtc_session.js"')<page.indexOf('src="./media_devices.js"'));
  assert.ok(page.indexOf('src="./media_devices.js"')<page.indexOf('src="./client.js"'));
  const session=readFileSync(new URL("webrtc_session.js",asset),"utf8");
  assert.doesNotMatch(session,/function (?:captureLocalMedia|ucrSwitchLocalDevice|stopLocalCapture)\(/);
  const issued=[];let calls=0;
  const audioT=transceiver("audio",null),videoT=transceiver("video",null);
  const context={window:{},sessionActive:true,mediaActive:false,mediaCaptureGeneration:0,sessionLifecycleGeneration:1,
    localStream:null,localMediaPromise:null,earlyLocalCapture:false,Date,Promise,performance:{now:()=>0},
    navigator:{mediaDevices:{async getUserMedia(c){calls++;const ts=[];if(c.audio)ts.push(track("audio",`mic-${calls}`));if(c.video)ts.push(track("video",`cam-${calls}`));issued.push(...ts);return stream(ts);}}},
    localStorage:{getItem:()=>JSON.stringify({mic:true,video:true})},policyAllows:()=>true,
    ui:{localVideo:{},mic:{value:""},camera:{value:""},status:{}},
    ucrNativeRtpMode:true,peer:{__ucrNativeRtpTransforms:true,getTransceivers:()=>[audioT,videoT]},
    e2eeChannel:{readyState:"open"},e2eeAdapter:()=>({updateSources(){}}),syncEndpointMediaSources:async()=>{},
    refreshLocalMediaControls(){},startActiveSpeakerMonitoring:async()=>{},ucrRecordDiagnostic(){},ucrShortHash:()=>"fixture"};
  runInNewContext(owner,context);
  await assert.rejects(context.ensureLocalMedia(false),/not admitted/);
  assert.equal(calls,0,"not admitted means no physical capture");
  context.mediaActive=true;
  const captured=await context.ensureLocalMedia(false);
  assert.equal(calls,1);assert.equal(context.localStream,captured);
  audioT.sender.track=captured.getAudioTracks()[0];videoT.sender.track=captured.getVideoTracks()[0];
  runInNewContext('ucrMicExplicitId="selected-input"',context);
  await context.replaceLocalTrack("audio");
  assert.equal(calls,2);assert.equal(audioT.sender.track,captured.getAudioTracks()[0]);
  assert.equal(issued[0].readyState,"ended");assert.equal(videoT.sender.track,issued[1]);
  context.sessionActive=false;context.stopLocalCapture();
  assert.equal(context.localStream,null);assert.equal(context.ui.localVideo.srcObject,null);
  assert.ok(issued.every(t=>t.readyState==="ended"));
}

console.log("PASS media device switch: RTP+DC publication, make-before-break, last-wins, rollback, diagnostics");
