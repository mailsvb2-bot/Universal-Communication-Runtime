import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

let now = 1000;
let tick;
const context = {
  TextEncoder, TextDecoder, URL, Date:class extends Date { static now() { return now; } },
  setInterval:cb => (tick = cb), clearInterval:id => { if (tick === id) tick = null; },
};
context.window = context;
for (const name of ["media_diagnostics", "transport_route", "media_audio", "media_rtp_observation", "webrtc_session", "media_visual", "media_devices", "media_peer", "media_recovery"]) {
  const script = readFileSync(new URL("../crates/ucr-realtime-web/static/" + name + ".js", import.meta.url), "utf8");
  runInNewContext(script, context, {filename:name});
}
const diagnostics = new context.UcrMediaDiagnostics.MediaDiagnosticsCollector();
const report = (n, id = "sensitive") => new Map([
  ["pc", {type:"transport", dtlsState:"connected", selectedCandidatePairId:"private"}],
  ["private", {type:"candidate-pair",id:"private",state:"in-progress",currentRoundTripTime:0.12,
    availableOutgoingBitrate:500000,localCandidateId:"192.168.10.22"}],
  ["old", {type:"candidate-pair",nominated:true,state:"succeeded"}],
  ["a", Object.freeze({type:"inbound-rtp",kind:"audio",id,packetsReceived:n*47,packetsLost:n*3,
    totalSamplesReceived:n*48000,concealedSamples:n*1200,jitterBufferDelay:n*2,jitterBufferEmittedCount:n*50})],
  ["v", {type:"outbound-rtp",kind:"video",bytesSent:n*500,framesEncoded:n*25}],
]);
assert.equal(diagnostics.collect(report(1)).localReceiveInterval, null);
now += 1000;
const s = diagnostics.collect(report(2), {arbiterMode:"ADAPTIVE_HD",hwVideoActive:true});
assert.equal(s.rttMs,120);
assert.equal(s.pairState,"in-progress");
assert.deepEqual({...s.localReceiveInterval},{exact:true, elapsed:1000, received:47, lost:3});
assert.equal(s.concealedPct,2.5);
assert.equal(s.jitterBufferMs,40);
assert.equal(s.videoFramesEncoded,50);
assert.equal(s.hwVideoActive,true);
now += 1000;
assert.equal(diagnostics.collect(report(3, "new")).localReceiveInterval,null);
now += 4000;
assert.equal(diagnostics.collect(report(4, "new")).localReceiveInterval,null);
for (let n=1;n<=301;n++) {
  now += 1000;
  diagnostics.collect(report(n),{arbiterMode:"sensitive"});
}
const json = diagnostics.exportFieldDump({capabilities:{webCodecs:true,key:"sensitive",audioWorklet:"private"}});
assert.doesNotMatch(json,/sensitive|192\.168|private/);
const dump = JSON.parse(json);
assert.deepEqual(dump.capabilities,{webCodecs:true});
assert.equal(dump.sampleCount,300);
assert.equal(dump.samples[0].videoFramesEncoded,50);
assert.equal(dump.samples.at(-1).videoFramesEncoded,301*25);
diagnostics.reset();
assert.equal(diagnostics.samples.length,0);
let resolve, closed = 0, calls = 0;
const pc = {getStats:() => { calls++; return new Promise(r=>resolve=r); }, close:()=>closed++};
const owner = new context.UcrWebRtcSession.WebRtcSessionController({pc,diagnostics});
const sdp = "m=audio 9 UDP/TLS/RTP/SAVPF 112\r\na=rtpmap:112 opus/48000/2\r\n";
assert.match(owner.prepareRemoteSdp(sdp), /fmtp:112 useinbandfec=1;usedtx=1/);
owner.startTelemetryLoop();
const pending = tick();
await tick();
assert.equal(calls,1);
owner.close();
owner.close();
resolve(report(1));
await pending;
assert.equal(closed,1);
assert.equal(tick,null);
assert.equal(diagnostics.samples.length,0);
console.log("PASS field telemetry, safe export, ring rollover, SDP and pending peer teardown");

const timed=new context.UcrMediaDiagnostics.MediaDiagnosticsCollector();
const timing=(framesEncoded,totalEncodeTime,ssrc=3)=>timed.collect(new Map([
  ["v",{id:"v",type:"outbound-rtp",kind:"video",ssrc,framesEncoded,totalEncodeTime}],
])).avgEncodeTimeMs;
assert.equal(timing(100,5),0);
assert.equal(timing(110,5.301),30.1);
assert.equal(timing(110,5.301),0);
assert.equal(timing(120,1),0);
assert.equal(timing(130,3,7),0);
timed.resetInterval();
assert.equal(timing(140,5,7),0);
