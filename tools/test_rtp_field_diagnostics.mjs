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
  ucrOfferedIceKinds:"both",ucrPrivacyRouteSnapshot:()=>({}),
  ucrPersistMediaDiagnostics(){}};
vm.runInNewContext(part("const UCR_HISTORY_PREFIX=","function ucrFreezePreLeaveSnapshot()")+
  part("function ucrSanitizeIceUrl(","function ucrTurnCredentialMeta(")+
  part("function ucrNoteIceCandidateError(","function ucrAttachIceGatherDiagnostics(")+
  part("function ucrIceServerKinds(servers){",'// "pending" means')+
  part("function ucrResolvedIceServerKinds(pc){","function ucrJoinFailureMessage(")+
  part("function ucrSelectedIceTransport(stats){","function ucrShortHash(")+
  part("const UCR_CANDIDATE_TYPES=","function ucrPersistMediaDiagnostics(")+
  'this.bind=id=>{ucrHistoryIdentity="test";ucrHistoryAttempt=id;}',c);
c.bind("first");
for(let i=0;i<1204;i++){
  c.restarting=i===4?{}:i===5?{ice:true}:false;
  c.ucrRecordRtpSample(i,{samples:i%600,last:{bweKbps:127,rttMs:83,cameraIntent:true,
    cameraSourceMuted:false,videoEncodingActive:false,sourceVideoDelta:28,encodedVideoDelta:0,
    sealedVideoDelta:0,openedVideoDelta:3,pair:"succeeded",consentAgeMs:32},quality:{target:0,videoCapBps:1500000,appliedCameraCapBps:750000,appliedScreenCapBps:0},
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
const phase=a.timeline.columns.indexOf("transportRecoveryPhase"),ice=a.timeline.columns.indexOf("iceRestarting");
assert.equal(a.timeline.rows[0][phase],"peer-rebuild");
assert.equal(a.timeline.rows[0][ice],false,"full peer rebuild is not an ICE restart");
assert.equal(a.timeline.rows[1][phase],"ice-restart");
assert.equal(a.timeline.rows[1][ice],true);
for(const [field,value] of Object.entries({cameraIntent:true,cameraSourceMuted:false,videoEncodingActive:false,
  sourceVideoDelta:28,encodedVideoDelta:0,sealedVideoDelta:0,openedVideoDelta:3,pairState:"succeeded",
  consentAgeMs:32,measuredAudioWireKbps:null,videoCapBps:1500000,appliedCameraCapBps:750000,appliedScreenCapBps:0})){
  assert.equal(a.timeline.rows[0][a.timeline.columns.indexOf(field)],value,field);
}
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
assert.equal(c.window.__ucrIceSnapshot.iceServerKinds,"both");
assert.equal(c.ucrResolvedIceServerKinds(null),"both");
assert.equal(c.ucrResolvedIceServerKinds({getConfiguration:()=>({iceServers:[{urls:"stun:example.invalid"}]})}),"stun");
console.log("PASS: bounded RTP timeline across peer replacement, redacted 701 counts and selected ICE route");

// A relay-only Join may be exported by hand but must not import or modify
// earlier normal diagnostics, even if the same Call is being resumed.
const previous=storage.get("test");
let reads=0,writes=0;
c.ui={joinedPrivacyMode:"private"};
c.localStorage={getItem:()=>{reads++;return previous;},setItem:()=>{writes++;}};
c.sessionStorage={setItem:()=>{writes++;}};
vm.runInNewContext(part("function ucrDiagnosticJson()","setInterval(()=>{if(sessionActive)ucrArchiveDiagnostics")+
  part("function ucrPersistMediaDiagnostics(","function ucrDiagnosticReason(")+
  part("function ucrPrivacyRouteSnapshot()","let ucrLastFailure=")+
  part("function ucrShortHash(","const ucrInputLevelState=")+
  part("function ucrRecordDiagnostic(","// Rendering is the real user-visible success boundary")+
  "let ucrPreLeaveSnapshot=null;const ucrDiagnosticsHead=[],ucrDiagnosticsEvents=[];",c);
let monotonic=200;
c.performance={now:()=>monotonic};
c.ucrRecordDiagnostic("Join requested");
monotonic=480;
c.ucrRecordDiagnostic("Safe recovery marker","lifecycle");
assert.equal(vm.runInNewContext("ucrDiagnosticsEvents.at(-1).elapsedMs",c),280);
c.ucrIceGather.privacyMode="private";
c.ucrIceGather.servers=[{url:"turn:relay.invalid",errorCodes:[701]}];
c.ucrRecordDiagnostic("Join requested");
c.bind("private");c.ucrPersistMediaDiagnostics();
assert.doesNotMatch(JSON.stringify(c.ucrPrivacyRouteSnapshot()),/relay\.invalid/);
c.ucrArchiveDiagnostics("start",true);
c.ucrArchiveDiagnostics("network-suspension",true);
for(let i=0;i<18;i++)c.ucrArchiveDiagnostics("periodic",true);
for(let i=0;i<15;i++)c.ucrDiagnosticJson();
const {attempts}=JSON.parse(c.ucrDiagnosticJson()).callHistory;
assert.equal(attempts.length,1);assert.equal(attempts[0].id,"private");
assert.equal(attempts[0].snapshots.length,12);
assert.equal(attempts[0].snapshots.filter(s=>s.reason==="manual-export").length,1);
assert.ok(attempts[0].snapshots.some(s=>s.reason==="network-suspension"));
assert.equal(reads,0);assert.equal(writes,0);
assert.equal(c.ucrShortHash("mic-1"),c.ucrShortHash("mic-1"));
const oldAlias=c.ucrShortHash("mic-2");
c.ucrRecordDiagnostic("Join requested");
assert.notEqual(c.ucrShortHash("mic-2"),oldAlias);
assert.equal(JSON.parse(c.ucrDiagnosticJson()).callHistory,undefined);
console.log("PASS: private call history in memory, route redaction and per-Join diagnostic aliases");

// No retired transport, stale promise or nominated alternative may substitute
// for the selected pair. A protocol alone is not certified relay evidence.
const badge={hidden:true,textContent:""};
c.document.getElementById=id=>id==="ucr-turn-route"?badge:null;
let stopped=0,policy="relay",configReads=0;
const pc=c.peer={getStats:async()=>stats,connectionState:"connected",getConfiguration:()=>{
  configReads++;
  return {iceTransportPolicy:policy,iceServers:[{urls:["turns:secret.invalid"]}]};
}};
c.sessionActive=c.mediaActive=true;c.sessionLifecycleGeneration=4;
c.endUnverifiedMedia=async generation=>{assert.equal(generation,4);stopped++;};
stats.set("closed",{type:"transport",dtlsState:"closed",selectedCandidatePairId:"old"});
stats.get("old").state="succeeded";
Object.assign(stats.get("relay"),{relayProtocol:"tls",address:"192.0.2.1",url:"turn:secret.invalid"});
await c.ucrCaptureIceStats(pc);
const snap=()=>c.window.__ucrIceSnapshot;
assert.equal(snap().relayEvidence,"relay");assert.equal(snap().observedPolicy,"relay");
assert.equal(snap().iceServerKinds,"turn");assert.equal(configReads,1);
assert.equal(badge.hidden,false);assert.match(badge.textContent,/TURN.*TLS/);
assert.doesNotMatch(JSON.stringify(snap()),/192\.0\.2|secret|relay\.invalid/);
stats.get("t").selectedCandidatePairId=null;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().localCandidateType,null);assert.equal(snap().relayEvidence,"unverified");
assert.equal(stopped,0);
stats.get("t").selectedCandidatePairId="live";
Object.assign(stats.get("relay"),{candidateType:"prflx",relayProtocol:"udp"});
await c.ucrCaptureIceStats(pc);
assert.equal(snap().localCandidateType,"prflx");
assert.equal(snap().relayEvidence,"turn-reported");assert.match(badge.textContent,/prflx/);
assert.equal(c.window.__ucrRecoveryTotals.unverifiedRelaySamples,2,"missing pair and ambiguous pair");
const recoveryTotals=c.window.__ucrRecoveryTotals;
assert.equal(recoveryTotals.confirmedRelaySamples,1);
assert.equal(recoveryTotals.unknownRelaySamples,1);
assert.equal(recoveryTotals.turnReportedSamples,1);
const livePair=stats.get("live");
Object.assign(livePair,{bytesSent:1024,bytesReceived:2048});
await c.ucrCaptureIceStats(pc);
assert.equal(snap().routeTrafficAdvancing,null,"a new data baseline isn't progress");
livePair.bytesReceived+=480;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().routeTrafficAdvancing,true);
assert.equal(recoveryTotals.unverifiedRelayTrafficSamples,1);
assert.equal(snap().relayEvidence,"turn-reported","traffic does not certify relay privacy");
await c.ucrCaptureIceStats(pc);
assert.equal(snap().routeTrafficAdvancing,false,"repeated sample cannot count twice");
assert.equal(recoveryTotals.unverifiedRelayTrafficSamples,1);
livePair.bytesSent=1;livePair.bytesReceived=2;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().routeTrafficAdvancing,null,"counter reset isn't a live interval");
c.ucrIceGather={...c.ucrIceGather};
livePair.bytesReceived=500;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().routeTrafficAdvancing,null,"ICE generation change resets the comparison, not the call totals");
assert.equal(recoveryTotals.unverifiedRelayTrafficSamples,1);
stats.get("relay").relayProtocol="untrusted-value";
await c.ucrCaptureIceStats(pc);
assert.equal(snap().relayEvidence,"unverified");assert.equal(snap().relayProtocol,null);
assert.equal(stopped,0);
pc.localDescription={sdp:"v=0\r\na=ice-ufrag:current-generation\r\n"};
Object.assign(stats.get("relay"),{candidateType:"relay",relayProtocol:"tcp",usernameFragment:"retired-generation"});
await c.ucrCaptureIceStats(pc);
assert.equal(snap().relayEvidence,"unverified");
assert.equal(pc.__ucrIceProof,null,"the previous allocation can still report succeeded");
stats.get("relay").usernameFragment="current-generation";
stats.get("t").iceLocalUsernameFragment="retired-generation";
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof,null,"candidate and transport credentials must agree");
stats.get("t").iceLocalUsernameFragment="current-generation";
pc.remoteDescription={sdp:"v=0\r\na=ice-ufrag:new-remote\r\n"};
const far={type:"remote-candidate",candidateType:"relay"};
stats.set("far",far);stats.get("live").remoteCandidateId="far";
far.usernameFragment="old-remote";
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof,null,"discard previous server allocation");
far.usernameFragment="new-remote";
stats.get("live").state="in-progress";
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof,null);
stats.get("live").state="succeeded";
stats.set("playout",{type:"inbound-rtp",kind:"audio",jitterBufferEmittedCount:960});
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof.emitted,960);
assert.equal(snap().relayEvidence,"relay");
assert.doesNotMatch(JSON.stringify(snap()),/current-generation|retired-generation|new-remote|old-remote|ice-ufrag/);
const direct=structuredClone(stats);
direct.get("t").selectedCandidatePairId="old";
for(const invalidation of ["sample","restart","replacement"]){
  let resolve;
  pc.getStats=()=>new Promise(r=>resolve=r);
  const old=c.ucrCaptureIceStats(pc);
  Object.assign(stats.get("relay"),{candidateType:"relay",relayProtocol:"tls"});
  if(invalidation==="sample")c.ucrUpdateIceSnapshot(pc,stats,stats.get("t"),Date.now());
  if(invalidation==="restart")c.ucrIceGather={...c.ucrIceGather};
  if(invalidation==="replacement")c.peer={};
  const latest=snap();
  resolve(direct);await old;
  assert.equal(snap(),latest,invalidation);assert.equal(stopped,0);
  c.peer=pc;
}
pc.getStats=async()=>direct;
direct.get("old").state="in-progress";
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,0);
direct.get("old").state="succeeded";
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,1);assert.equal(snap().relayEvidence,"blocked");
assert.equal(recoveryTotals.blockedRelaySamples,1);
direct.get("host").candidateType="srflx";
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,2);
pc.getStats=async()=>stats;policy="all";
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,3);
assert.equal(reads,0);assert.equal(writes,0);
c.ui.joinedPrivacyMode=c.ucrIceGather.privacyMode="secure";
pc.getStats=async()=>direct;
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,3);assert.equal(badge.hidden,true);
console.log("PASS: live relay evidence, stale route fencing and private policy enforcement");
