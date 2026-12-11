import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const start=html.indexOf("async function startScreenShare(){");
const end=html.indexOf("let referenceMediaInstallerPromise",start);
assert.ok(start>=0&&end>start);
for(const change of ["session","capture","cancel","none"]){
  const picker=Promise.withResolvers();
  let stopped=0,published=0;
  const track={stop(){stopped++;},addEventListener(){}};
  const stream={getVideoTracks:()=>[track],getTracks:()=>[track]};
  const c={sessionActive:true,mediaActive:true,sessionLifecycleGeneration:1,mediaCaptureGeneration:1,
    screenShareBusy:false,screenStream:null,e2eeChannel:{readyState:"open"},
    navigator:{mediaDevices:{getDisplayMedia:()=>picker.promise}},
    screenShareSupported:()=>true,policyAllows:()=>true,refreshScreenShareControl(){},
    setScreenUi(){},async syncEndpointMediaSources(){published++;}};
  const pending=vm.runInNewContext(html.slice(start,end)+"\nstartScreenShare()",c);
  if(change==="session")c.sessionLifecycleGeneration++;
  if(change==="capture")c.mediaCaptureGeneration++;
  if(change==="cancel")picker.reject(new Error("cancelled"));
  else picker.resolve(stream);
  if(change==="none")await pending;
  else await assert.rejects(pending,/authorization changed|cancelled/);
  assert.equal(published,change==="none"?1:0,change);
  assert.equal(stopped,["session","capture"].includes(change)?1:0,change);
  assert.equal(c.screenStream,change==="none"?stream:null);
  assert.equal(c.screenShareBusy,false);
}
console.log("PASS: screen picker is scoped to the original session and capture");
