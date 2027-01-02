import {test} from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import {readFileSync} from "node:fs";
const source=readFileSync(new URL("../crates/ucr-realtime-web/static/webrtc_session.js",import.meta.url),"utf8");
const native=source.slice(source.indexOf("let microphoneBinding=null;"),source.indexOf("let token="));
const attach=source.slice(source.indexOf("async function ucrAttachActiveNativeTracks("),source.indexOf("async function startWebRtcOnce("));
const track=()=>({kind:"audio",readyState:"live",enabled:true});
const sender=(input)=>({track:input,changes:[],async replaceTrack(t){this.changes.push(t);this.track=t;}});
const settle=async()=>{for(let i=0;i<8;i++)await Promise.resolve();};
test("native microphone graph is owned by physical capture and survives exact peer promotion",async()=>{
 const input=track(),first={},second={},a=sender(input),b=sender(null);
 second.getTransceivers=()=>[{receiver:{track:{kind:"audio"}},sender:b}];
 const calls={created:0,stopped:0,unavailable:null};
 const ctx={peer:first,sessionActive:true,mediaActive:true,sessionLifecycleGeneration:1,AudioWorkletNode:function(){},
   ucrLocalTrackFor:()=>input,window:{ucrLocalRoomAudioContext:{}},$:()=>({value:"auto"}),
   ucrPublishLocalTracks:async()=>{},policyAllows:()=>true,console};
 vm.runInNewContext(native+attach,ctx);
 ctx.ucrLoadNativeDenoise=async()=>({createDenoiseCapture(i,context,noisy,unavailable){
  calls.created++;calls.unavailable=unavailable;const output=track();return {track:output,status:"rnnoise",stop(){calls.stopped++;output.readyState="ended";}};
 }});
 ctx.ucrBindDenoise(first,a,input);await settle();
 const out=a.track;assert.notEqual(out,input);assert.equal(calls.created,1);
 ctx.ucrDetachDenoiseSender();assert.equal(calls.stopped,0);assert.equal(first.__ucrMicBinding,null);
 ctx.peer=second;await ctx.ucrAttachActiveNativeTracks(second,()=>assert.equal(ctx.peer,second));await settle();
 assert.equal(b.track,out);assert.equal(calls.created,1);assert.equal(b.changes.length,1);
 input.enabled=false;assert.equal(ctx.ucrNativeMicrophoneTrack(input).enabled,false);
 ctx.ucrStopDenoise();assert.equal(calls.stopped,1);assert.equal(ctx.ucrNativeMicrophoneTrack(input),input);
});
test("late graph setup publishes only to current physical sender, never a retired peer",async()=>{
 const input=track(),first={},second={},a=sender(input),b=sender(input);let resolve;
 const module=new Promise(r=>resolve=r);
 const ctx={peer:first,sessionActive:true,mediaActive:true,sessionLifecycleGeneration:1,AudioWorkletNode:function(){},
   ucrLocalTrackFor:()=>input,window:{},$:()=>({value:"auto"}),ucrPublishLocalTracks:async()=>{}};
 vm.runInNewContext(native+attach,ctx);ctx.ucrLoadNativeDenoise=()=>module;
 ctx.ucrBindDenoise(first,a,input);ctx.ucrDetachDenoiseSender();ctx.peer=second;ctx.ucrBindDenoise(second,b,input);
 const output=track();resolve({createDenoiseCapture:()=>({track:output,status:"rnnoise",stop(){}})});await settle();
 assert.equal(a.track,input);assert.equal(a.changes.length,0);assert.equal(b.track,output);
});

test("retired capture cannot construct or publish a late DSP graph",async()=>{
 const input=track(),pc={},a=sender(input);let resolve,created=0;
 const ctx={peer:pc,sessionActive:true,mediaActive:true,sessionLifecycleGeneration:1,AudioWorkletNode:function(){},
  ucrLocalTrackFor:()=>input,window:{},$:()=>({value:"auto"}),ucrPublishLocalTracks:async()=>{throw Error("unexpected publication");}};
 vm.runInNewContext(native+attach,ctx);
 ctx.ucrLoadNativeDenoise=()=>new Promise(r=>resolve=r);
 ctx.ucrBindDenoise(pc,a,input);ctx.ucrStopDenoise();ctx.sessionLifecycleGeneration++;
 resolve({createDenoiseCapture(){created++;return {track:track(),stop(){}}}});await settle();
 assert.equal(created,0);assert.equal(a.changes.length,0);
});
