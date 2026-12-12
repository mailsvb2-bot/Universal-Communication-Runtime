import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import vm from "node:vm";

const html=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const part=(start,end)=>{
  const i=html.indexOf(start),j=html.indexOf(end,i+1);
  assert.ok(i>=0&&j>i);
  return html.slice(i,j);
};
const storage=new Map(),events=[];
const c={document:{hidden:false},window:{},Date,
  localStorage:{getItem:k=>storage.get(k),setItem:(k,v)=>storage.set(k,v)},
  ucrDiagnosticReport:()=>({capturedAt:new Date().toISOString()}),
  ucrIceGather:{errors:[],servers:[]},ucrRecordDiagnostic:e=>events.push(e),
  ucrResolvedIceServerKinds:()=>"both",ucrOfferedIceKinds:"both",ucrPrivacyRouteSnapshot:()=>({}),
  ucrPersistMediaDiagnostics(){}};
vm.runInNewContext(part("const UCR_HISTORY_PREFIX=","function ucrFreezePreLeaveSnapshot()")+
  part("function ucrSanitizeIceUrl(","function ucrTurnCredentialMeta(")+
  part("function ucrNoteIceCandidateError(","function ucrAttachIceGatherDiagnostics(")+
  part("const UCR_CANDIDATE_TYPES=","function ucrPersistMediaDiagnostics(")+
  'this.bind=id=>{ucrHistoryIdentity="test";ucrHistoryAttempt=id;}',c);
c.bind("first");
for(let i=0;i<1204;i++){
  c.ucrRecordRtpSample(i,{samples:i%600,last:{bweKbps:127,rttMs:83},quality:{target:0},
    voice:{ptime:60},audio:{freshPlayout:false},video:{decodedFps:0},recovery:{videoState:"remote-video-paused"}});
}
c.ucrArchiveDiagnostics("rebuild",true);
c.bind("second");c.ucrArchiveDiagnostics("admission",true);
const [a,b]=JSON.parse(storage.get("test")).attempts;
assert.equal(a.timeline.rows.length,1200);
assert.equal(a.timeline.dropped,4);
assert.equal(a.timeline.rows[0][0],4);
assert.equal(a.timeline.rows.at(-1)[1],3);
assert.equal(a.timeline.rows[0].length,a.timeline.columns.length);
assert.equal(b.timeline,undefined,"a new attempt must not inherit another's timeline");

for(let i=0;i<30;i++)c.ucrNoteIceCandidateError({url:"turn:secret@relay.invalid?transport=tcp&token=secret",errorCode:701,errorText:"private"});
assert.equal(c.ucrIceGather.errors[0].count,30);
assert.equal(events.length,1);
assert.doesNotMatch(JSON.stringify(c.ucrIceGather.errors),/secret|private/);
const stats=new Map([
  ["t",{type:"transport",dtlsState:"connected",selectedCandidatePairId:"live"}],
  ["live",{type:"candidate-pair",state:"succeeded",localCandidateId:"relay"}],
  ["old",{type:"candidate-pair",nominated:true,localCandidateId:"host"}],
  ["relay",{type:"local-candidate",candidateType:"relay",id:"relay"}],
  ["host",{type:"local-candidate",candidateType:"host",id:"host"}]
]);
await c.ucrCaptureIceStats({getStats:async()=>stats});
assert.equal(c.window.__ucrIceSnapshot.localCandidateType,"relay");
console.log("PASS: bounded RTP timeline across peer replacement, redacted 701 counts and selected ICE route");
