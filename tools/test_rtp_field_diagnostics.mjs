import {readFileSync} from "node:fs";
import {TextEncoder, TextDecoder} from "node:util";
import {browserClientSource} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";

const diagnosticsModuleSource=readFileSync(
  new URL("../crates/ucr-realtime-web/static/media_diagnostics.js",import.meta.url),"utf8");
const html=browserClientSource();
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
  part("function ucrShowRelayRoute(","// The /start session report")+
  readFileSync(new URL("../crates/ucr-realtime-web/static/transport_route.js",import.meta.url),"utf8")+
  'this.bind=id=>{ucrHistoryIdentity="test";ucrHistoryAttempt=id;}',c);
c.bind("first");
for(let i=0;i<1204;i++){
  c.restarting=i===4?{}:i===5?{ice:true}:false;
  c.ucrRecordRtpSample(i,{samples:i%600,last:{bweKbps:127,rttMs:83,cameraIntent:true,
    cameraSourceMuted:false,videoEncodingActive:false,sourceVideoDelta:28,encodedVideoDelta:0,
    sealedVideoDelta:0,openedVideoDelta:3,pair:"succeeded",consentAgeMs:32},quality:{target:0,videoCapBps:1500000,appliedCameraCapBps:750000,appliedScreenCapBps:0,
      videoSendDelayMs:75,routeBaselineRttMs:42,sendQueueState:"warning",videoFps:15,cadenceProof:{retainedRepairHigh:true}},
    voice:{ptime:60},audio:{freshPlayout:false,sampledNetEq:i===4,playoutFloorMs:60,playoutFloorReleaseReason:"verified-clean-path"},
    neteq:{last:{jbTargetMs:63,jbMinimumMs:37,fec:1,fecDiscarded:2}},video:{decodedFps:0},recovery:{videoState:"remote-video-paused"}});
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
  consentAgeMs:32,measuredAudioWireKbps:null,videoCapBps:1500000,appliedCameraCapBps:750000,appliedScreenCapBps:0,
  videoSendDelayMs:75,routeBaselineRttMs:42,sendQueueState:"warning",bufferTargetMs:63,bufferMinimumMs:37,
  playoutFloorMs:60,fecPackets:1,fecPacketsDiscarded:2,cameraTargetFps:15,retainedRepairHighCadence:true,playoutFloorReleaseReason:"verified-clean-path"})){
  assert.equal(a.timeline.rows[0][a.timeline.columns.indexOf(field)],value,field);
}
for(const field of ["bufferTargetMs","bufferMinimumMs","fecPackets","fecPacketsDiscarded"])
  assert.equal(a.timeline.rows[1][a.timeline.columns.indexOf(field)],null,"do not replay a stale NetEq sample");
assert.equal(b.timeline,undefined,"a new attempt must not inherit another's timeline");

// Prove that the actual HTTP owner records headers, a local timeout and a
// server refusal independently of media; never serialize request/error text.
let now=10,status=200,fetchError=null,fetchPending=null;
const controls={performance:{now:()=>now},Date,token:"test-bearer",sessionActive:false,
  AbortSignal, ucrDiagnosticAllowedPaths:new Set(),ucrRecordDiagnostic(){},
  fetch:async()=>{
    if(fetchPending)await fetchPending;
    now+=25;
    if(fetchError)throw fetchError;
    return {ok:status<300,status,clone:()=>({json:async()=>({message:"private-denial"})})};
  }};
vm.runInNewContext(part("const UCR_HISTORY_PREFIX=","function ucrRecordRtpSample(")+
  part("async function api(","function endpointStateKey(")+
  'this.bind=id=>{ucrHistoryAttempt=id;};this.trace=ucrControlTraceSnapshot;this.request=api;',controls);
controls.bind("first");
await controls.request("/v1/realtime/heartbeat",{payload:"private-payload"});
const before=controls.trace();
fetchError=Object.assign(new Error("https://private.example/path"),{name:"TimeoutError"});
await assert.rejects(controls.request("/v1/realtime/webrtc/restart",{}),/private.example/);
fetchError=null;status=403;
await assert.rejects(controls.request("/v1/realtime/webrtc/start",{}),/private-denial/);
status=200;await controls.request("/not-recorded/secret?token=313", {});
assert.deepEqual(Array.from(controls.trace().rows.map(r=>r.result)),["headers-ok","timeout","http-denied"]);
assert.equal(before.rows.length,1,"saved reports must not mutate on later requests");
assert.equal(controls.trace().rows[0].durationMs,25);
assert.equal(controls.trace().rows[2].httpStatus,403);
assert.doesNotMatch(JSON.stringify(controls.trace()),/private|bearer|secret|https/);
let release;fetchPending=new Promise(resolve=>release=resolve);
const pending=controls.request("/v1/realtime/webrtc/close",{});
assert.equal(controls.trace().rows.at(-1).result,"pending");
controls.bind("second");fetchPending=null;
await controls.request("/v1/realtime/subscriptions",{});
release();await pending;
assert.deepEqual(Array.from(controls.trace().rows.map(r=>r.operation)),["subscriptions"],"retired request cannot write into new attempt");
for(let i=0;i<100;i++)await controls.request("/v1/realtime/heartbeat",{});
assert.equal(controls.trace().rows.length,96);
assert.equal(controls.trace().dropped,5);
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

// Session alias rotation has its own fixture, independent of the private export.
const aliasCtx={window:{},ui:{privacyMode:{value:"private"}},TextEncoder,TextDecoder,URL};
vm.runInNewContext(diagnosticsModuleSource,aliasCtx,{filename:"media_diagnostics.js"});
vm.runInNewContext(part("function ucrShortHash(","const ucrInputLevelState="),aliasCtx);
assert.equal(aliasCtx.ucrShortHash("mic-1"),aliasCtx.ucrShortHash("mic-1"));
const oldAlias=aliasCtx.ucrShortHash("mic-2");
aliasCtx.ucrRecordDiagnostic("Join requested");
assert.notEqual(aliasCtx.ucrShortHash("mic-2"),oldAlias);

// A relay-only Join may be exported by hand but must not import or modify
// earlier normal diagnostics, even if the same Call is being resumed.
const previous=storage.get("test");
let reads=0,writes=0,monotonic=200;
const diagCtx={
  Date, TextEncoder, TextDecoder, URL, performance:{now:()=>monotonic},
  document:{hidden:false}, ui:{joinedPrivacyMode:"private",privacyMode:{value:"private"}},
  localStorage:{getItem:()=>{reads++;return previous;},setItem:()=>{writes++;}},
  sessionStorage:{setItem:()=>{writes++;}},
};
diagCtx.window=diagCtx;
vm.runInNewContext(diagnosticsModuleSource+
  '\nthis.bind=id=>{ucrHistoryIdentity="test";ucrHistoryAttempt=id;};',
  diagCtx,{filename:"media_diagnostics.js"});
// Stub report assembly after loading the module, so it cannot overwrite the stub.
diagCtx.ucrDiagnosticReport=()=>({capturedAt:new Date().toISOString()});
assert.match(part("async function join(){","// Every fresh Join owns its local loss window"),/ucrResetIceGather\(null,ui\.privacyMode\.value\)/);
const routeOwner=vm.runInNewContext("ucrIceGather",diagCtx);
diagCtx.ucrRecordDiagnostic("Join requested");
assert.equal(vm.runInNewContext("ucrIceGather",diagCtx),routeOwner,"logging an event must not reset actual ICE owner");
monotonic=480;
diagCtx.ucrRecordDiagnostic("Safe recovery marker","lifecycle");
assert.equal(vm.runInNewContext("ucrDiagnosticsEvents.at(-1).elapsedMs",diagCtx),280);
diagCtx.ucrRecordDiagnostic("Join requested");
// Explicit transport initialization belongs to Join, not logging.
diagCtx.ucrResetIceGather(null,"private");
// Seed the live state after the real owner reset.
vm.runInNewContext('ucrIceGather.servers=[{url:"turn:relay.invalid",errorCodes:[701]}]',diagCtx);
const route=diagCtx.ucrPrivacyRouteSnapshot();
assert.equal(route.privacyMode,"private");
assert.equal(route.iceServers.length,1);
assert.equal(route.iceServers[0].url,null);
diagCtx.bind("private");diagCtx.ucrPersistMediaDiagnostics();
assert.doesNotMatch(JSON.stringify(diagCtx.ucrPrivacyRouteSnapshot()),/relay\.invalid/);
diagCtx.ucrArchiveDiagnostics("start",true);
diagCtx.ucrArchiveDiagnostics("network-suspension",true);
for(let i=0;i<18;i++)diagCtx.ucrArchiveDiagnostics("periodic",true);
for(let i=0;i<15;i++)diagCtx.ucrDiagnosticJson();
const {attempts}=JSON.parse(diagCtx.ucrDiagnosticJson()).callHistory;
assert.equal(attempts.length,1);assert.equal(attempts[0].id,"private");
assert.equal(attempts[0].snapshots.length,12);
assert.equal(attempts[0].snapshots.filter(s=>s.reason==="manual-export").length,1);
assert.ok(attempts[0].snapshots.some(s=>s.reason==="network-suspension"));
assert.equal(reads,0);assert.equal(writes,0);
diagCtx.ucrRecordDiagnostic("Join requested");
assert.equal(JSON.parse(diagCtx.ucrDiagnosticJson()).callHistory,undefined);
console.log("PASS: private call history in memory, route redaction and per-Join diagnostic aliases");

c.window.__ucrRecoveryTotals={};
c.ui={joinedPrivacyMode:"private"};
c.localStorage=diagCtx.localStorage;
c.sessionStorage=diagCtx.sessionStorage;
c.ucrIceGather.privacyMode="private";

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
Object.assign(stats.get("playout"),{id:"private-receiver-old",ssrc:17});
await c.ucrCaptureIceStats(pc);
const firstPlayoutKey=pc.__ucrIceProof.emittedKey;
assert.equal(typeof firstPlayoutKey,"string");
Object.assign(stats.get("playout"),{id:"private-receiver-new",ssrc:18,jitterBufferEmittedCount:0});
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof.emitted,0);
assert.notEqual(pc.__ucrIceProof.emittedKey,firstPlayoutKey,"one selected pair can expose a new playout receiver generation");
assert.doesNotMatch(JSON.stringify(snap()),/private-receiver|emittedKey/,"receiver identity is private verification state only");
stats.set("incomplete-audio",{type:"inbound-rtp",kind:"audio",id:"other",ssrc:19});
await c.ucrCaptureIceStats(pc);
assert.equal(pc.__ucrIceProof.emitted,null,"partial aggregate cannot certify playout");
stats.delete("incomplete-audio");
assert.equal(snap().relayEvidence,"relay");
assert.doesNotMatch(JSON.stringify(snap()),/current-generation|retired-generation|new-remote|old-remote|ice-ufrag/);
const direct=structuredClone(stats);
direct.get("t").selectedCandidatePairId="old";
for(const invalidation of ["sample","restart","replacement"]){
  let resolve;
  pc.getStats=()=>new Promise(r=>resolve=r);
  const old=c.ucrCaptureIceStats(pc);
  Object.assign(stats.get("relay"),{candidateType:"relay",relayProtocol:"tls"});
  if(invalidation==="sample")c.ucrObserveSelectedIceRoute(pc,stats,stats.get("t"),Date.now());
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
// Live advancing traffic on a prflx pair with NO TURN relayProtocol must
// fail closed in elevated privacy mode, unlike a single non-advancing sample.
pc.getStats=async()=>stats;policy="relay";
Object.assign(stats.get("relay"),{candidateType:"prflx",relayProtocol:null,usernameFragment:"current-generation"});
stats.get("t").iceLocalUsernameFragment="current-generation";
stats.get("live").state="succeeded";
livePair.bytesSent=10;livePair.bytesReceived=600;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().relayEvidence,"unverified","first baseline sample is not advancing traffic");
assert.equal(stopped,2);
livePair.bytesReceived+=320;
await c.ucrCaptureIceStats(pc);
assert.equal(snap().relayEvidence,"blocked","advancing non-TURN prflx traffic fails closed");
assert.equal(stopped,3);
assert.equal(recoveryTotals.blockedRelaySamples,3);
Object.assign(stats.get("relay"),{candidateType:"relay",relayProtocol:"tcp"});
pc.getStats=async()=>stats;policy="all";
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,4);
assert.equal(reads,0);assert.equal(writes,0);
c.ui.joinedPrivacyMode=c.ucrIceGather.privacyMode="secure";
pc.getStats=async()=>direct;
await c.ucrCaptureIceStats(pc);
assert.equal(stopped,4);assert.equal(badge.hidden,true);
console.log("PASS: live relay evidence, stale route fencing and private policy enforcement");

// Diagnostics are a projection, never the authority that can cancel a
// selected-route observation or suppress mandatory private-mode retirement.
{
  c.ui.joinedPrivacyMode=c.ucrIceGather.privacyMode="private";
  policy="relay";
  const before=stopped;
  let resolve;
  pc.getStats=()=>new Promise(r=>resolve=r);
  const pending=c.ucrCaptureIceStats(pc);
  c.window.__ucrIceSnapshot=null; // export/UI projection reset only
  resolve(direct);await pending;
  assert.equal(stopped,before+1,"resetting diagnostics must not cancel an authoritative private-route observation");
  assert.equal(pc.__ucrIceProof,null);

  const projection=c.ucrPrivacyRouteSnapshot;
  c.ucrPrivacyRouteSnapshot=()=>{throw Error("diagnostic render unavailable");};
  pc.getStats=async()=>direct;
  await c.ucrCaptureIceStats(pc);
  assert.equal(stopped,before+2,"a failed projection must not suppress mandatory privacy retirement");
  assert.equal(pc.__ucrIceProof,null);
  assert.equal(snap(),null,"projection failure must not retain an old relay verdict");
  c.ucrPrivacyRouteSnapshot=projection;
  const recorder=c.ucrRecordDiagnostic;
  c.ucrRecordDiagnostic=()=>{throw Error("diagnostic recorder unavailable");};
  await c.ucrCaptureIceStats(pc);
  assert.equal(stopped,before+3,"event logging failure cannot bypass private-mode retirement");
  c.ucrRecordDiagnostic=recorder;
}
