import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";

const html=browserClientSource();
const start=html.indexOf("let screenPolicyEpoch=");
const end=html.indexOf("// End of canonical media visual owner.",start);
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

// The actual independent asset owns source intent, screen publication and
// visible render observation; it is loaded before any call entry can run.
{
  const {readFileSync}=await import("node:fs");
  const {createHash}=await import("node:crypto");
  const path=new URL("../crates/ucr-realtime-web/static/media_visual.js",import.meta.url);
  const owner=readFileSync(path,"utf8");
  const page=readFileSync(new URL("client.html",path),"utf8");
  const session=readFileSync(new URL("webrtc_session.js",path),"utf8");
  const pin=createHash("sha256").update(owner).digest("base64");
  assert.ok(page.includes(`src="./media_visual.js" defer integrity="sha256-${pin}"`));
  assert.ok(page.indexOf('src="./webrtc_session.js"')<page.indexOf('src="./media_visual.js"'));
  assert.ok(page.indexOf('src="./media_visual.js"')<page.indexOf('src="./client.js"'));
  assert.doesNotMatch(session,/function (?:ucrNativeCameraIntent|ucrWatchNativeRtpVideo|startScreenShare|stopScreenShare)\(/);
  let picks=0,stopped=0,screenTuning=0;
  const camera={readyState:"live",enabled:true};
  const display={readyState:"live",stop(){stopped++;this.readyState="ended";},addEventListener(){}};
  const displayStream={getVideoTracks:()=>[display],getTracks:()=>[display]};
  const cameraSender={track:camera};
  const screenSender={track:null,async replaceTrack(t){this.track=t;}};
  const ui={screenToggle:{},screenVideo:{},screenCard:{classList:{toggle(){}}},
    mic:{},camera:{},micToggle:{},cameraToggle:{},status:{}};
  const c={window:{async __ucrApplyNativeScreenParams(){screenTuning++;}},claims:{call_id:"fp-m-fixture"},
    firstPartyAcceptedMediaKind:"video",mediaPolicy:null,sessionActive:true,mediaActive:true,
    sessionLifecycleGeneration:1,mediaCaptureGeneration:1,screenShareBusy:false,screenStream:null,
    ucrNativeRtpMode:true,peer:{__ucrScreenMid:"2",__ucrNativeRtpTransforms:true,
      getTransceivers:()=>[{mid:"1",sender:cameraSender},{mid:"2",sender:screenSender}]},
    e2eeChannel:{readyState:"open"},localStream:{getVideoTracks:()=>[camera],getAudioTracks:()=>[]},
    navigator:{mediaDevices:{async getDisplayMedia(){picks++;return displayStream;}}},ui,
    applyToggleLabels(){},retireDeviceSwitch(){throw Error("unrelated device retired");},
    ucrPublishLocalTracks(){throw Error("unrelated source republished");}};
  vm.runInNewContext(owner,c);
  assert.equal(c.ucrNativeCameraIntent(),true);
  await c.startScreenShare();
  assert.equal(picks,1);
  assert.equal(screenSender.track,display);
  assert.equal(cameraSender.track,camera,"screen must never replace camera");
  assert.equal(screenTuning,1);
  assert.equal(ui.screenVideo.srcObject,displayStream);
  await c.applyMediaPolicy({publish_audio_allowed:true,publish_camera_allowed:true,screen_share_allowed:false});
  assert.equal(stopped,1);
  assert.equal(screenSender.track,null);
  assert.equal(cameraSender.track,camera);
  assert.equal(c.screenStream,null);
  assert.equal(ui.screenVideo.srcObject,null);
  assert.equal(ui.screenToggle.disabled,true);
  await assert.rejects(c.startScreenShare(),/not allowed/);
  assert.equal(picks,1,"revoked policy must never reopen screen picker");
  camera.enabled=false;
  assert.equal(c.ucrNativeCameraIntent(),false);
}
console.log("PASS: pinned visual owner publishes a distinct screen and retires it immediately on policy withdrawal");
