#!/usr/bin/env node
import {browserClientSource} from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";
// Stage 1 canonical camera arbiter invariant tests (PR #450):
// 1. Return invariant: paused camera returns to 24k on clean link with outboundLevel===0
//    without losing accumulated readiness across the outboundLevel>0 -> 0 transition or
//    past the 10s/15s handover window (tls-default).
// 2. Hold invariant (remote-speech): active 24k holds over a single 8..12% speech RR
//    with >=95% proved SFU uplink and intact local playout, and drops on sustained/severe/unproved loss (udp-default).
// 3. Hold invariant (route-owner): active 24k holds and voiceFirstReports survives a single
//    ICE consent-check pair="in-progress" tick, and drops on two consecutive complete in-progress ticks without a verified handover (udp-1-40-1).
// 4. Hold invariant (video-feedback / 0->1 continuity): 24k recovered under videoLossCap===1
//    stays at tier=1 on mild 3.5% video loss with proved uplink instead of wiping vf to 0 (udp-3-100-1).
// 5. Local audio harm drops the floor unless direction-specific evidence
//    proves an isolated receive edge or a bounded two-way interruption.
//    or broken transport (DTLS/ICE).
import assert from "node:assert/strict";
import vm from "node:vm";

const html = browserClientSource();
const failures = [];
async function check(name, fn) {
  try { await fn(); console.log("ok   " + name); }
  catch (e) { failures.push(name); console.log("FAIL " + name + ": " + (e.message || e).split("\n")[0]); }
}
function section(begin, end) {
  const from = html.indexOf(begin), to = html.indexOf(end, from + begin.length);
  return from >= 0 && to > from ? html.slice(from, to) : "";
}
const helpers = section("// Voice packetization (audio-quality)", "// End of canonical media audio owner.")+section("// Native RTP path quality","function ucrStartNativeRtpHealth(pc){");
const healthSrc = section("function ucrCreateRtpObservation(","// End of canonical RTP observation owner.")+section("function ucrStartNativeRtpHealth(pc){", "function ucrShortHash(");
const OFFER = [
  "v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0 1",
  "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0", "a=mid:0",
  "a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=10;useinbandfec=1",
  "m=video 9 UDP/TLS/RTP/SAVPF 96", "c=IN IP4 0.0.0.0", "a=mid:1",
  "a=rtpmap:96 VP8/90000", ""
].join("\r\n");

function makeHarness(bwe = 260000, startupEvidence = false) {
  const st = {
    now: 100000, tick: null, events: [], bwe,
    remoteLoss: 0, remoteLost: 0, videoLoss: 0, videoLost: 0,
    pair: "succeeded", dtls: "connected", ice: "connected", rtt: 0.05,
    aIn: 0, aOut: 0, inBytes: 0, outBytes: 0,
    vFrames: 0, vOutBytes: 0, vSealed: 0,
    concealed: 0, samples: 0, jbDelay: 0, jbEmitted: 0, discarded: 0,
    energy: 0, sealed: 0, sealedBytes: 0, plainBytes: 0,
    changes: [], remote: { type: "offer", sdp: OFFER }, signaling: "stable",
    gap: 40, remotePtime: 20, cameraActive: true,
    local: { candidateType: "relay", protocol: "udp", address: "198.51.100.1" },
    remoteCand: { candidateType: "relay" },
  };
  const track = kind => ({ kind, enabled: true, readyState: "live" });
  st.micTrack = track("audio");
  st.camera = track("video");
  const sender = t => ({
    track: t,
    getParameters: () => ({ encodings: [{ active: t.kind === "audio" || st.cameraActive }] }),
    setParameters: async p => {
      if (t.kind === "video") st.cameraActive = p.encodings[0]?.active !== false;
      st.changes.push({ at: st.now, kind: t.kind, ...p.encodings[0] });
    },
  });
  const senders = [sender(st.micTrack), sender(st.camera)];
  const pc = {
    connectionState: "connected",
    get iceConnectionState() { return st.ice; },
    iceGatheringState: "complete",
    get signalingState() { return st.signaling; },
    get remoteDescription() { return st.remote; },
    localDescription: { type: "answer", sdp: "x" },
    async setRemoteDescription(d) { st.remote = d; st.signaling = "have-remote-offer"; },
    async createAnswer() { return { type: "answer", sdp: "a" }; },
    async setLocalDescription() { st.signaling = "stable"; },
    getSenders: () => senders,
    getTransceivers: () => [{ receiver: { track: { kind: "audio" } }, sender: senders[0] }],
    getStats: async () => new Map([
      ["oa", { id: "speech", type: "outbound-rtp", kind: "audio", ssrc: 17, bytesSent: st.outBytes, packetsSent: st.aOut, targetBitrate: 24000 }],
      ["ra", { type: "remote-inbound-rtp", kind: "audio", ssrc: 17, fractionLost: st.remoteLoss, packetsLost: st.remoteLost, timestamp: st.reportTimestamp ?? st.now }],
      ["ov", { id: "camera", type: "outbound-rtp", kind: "video", ssrc: 18, bytesSent: st.vOutBytes, framesEncoded: st.vFrames, pliCount: 0, qualityLimitationReason: "none" }],
      ["rv", { type: "remote-inbound-rtp", kind: "video", ssrc: 18, fractionLost: st.videoLoss, packetsLost: st.videoLost, timestamp: st.videoReportTimestamp ?? st.now }],
      ["ms", { type: "media-source", kind: "audio", totalAudioEnergy: st.energy, audioLevel: 0 }],
      ["ia", { id: st.receiverId ?? "incoming", type: "inbound-rtp", kind: "audio", ssrc: 19, bytesReceived: st.inBytes, packetsReceived: st.aIn, packetsLost: st.localLost || 0, packetsDiscarded: st.discarded,
        totalSamplesReceived: st.samples, concealedSamples: st.concealed, silentConcealedSamples: 0, concealmentEvents: 0,
        removedSamplesForAcceleration: 0, insertedSamplesForDeceleration: 0,
        jitterBufferDelay: st.jbDelay, jitterBufferEmittedCount: st.jbEmitted, timestamp: st.receiveReportTimestamp ?? st.now }],
      ["t", { id: "transport", type: "transport", selectedCandidatePairId: st.pairId ?? "p", dtlsState: st.dtls }],
      [st.pairId ?? "p", { state: st.pair, responsesReceived: st.responses, availableOutgoingBitrate: st.bwe, currentRoundTripTime: st.rtt, localCandidateId: "lc", remoteCandidateId: "rc" }],
      ["lc", { type: "local-candidate", ...st.local }],
      ["rc", { type: "remote-candidate", ...st.remoteCand }],
    ]),
  };
  const e2ee = {
    get sealedAudio() { return st.sealed; },
    get sealedAudioBytes() { return st.sealedBytes; },
    get plainAudioBytes() { return st.plainBytes; },
    get sealedVideo() { return st.vSealed; },
    audioSealWindowMaxMs: 1, audioOpenWindowMaxMs: 1, audioRecvGapWindowMaxMs: 0,
    lastAuthenticatedOpenAt: 0, openedAudio: 0, openedVideo: 0,
  };
  const c = {
    peer: pc, mediaCaptureGeneration: 1, sessionActive: true, mediaActive: true,
    restarting: false, webrtcNeedsPeerRebuild: false,
    navigator: { onLine: true },
    document: { hidden: false, getElementById: () => null, addEventListener:(name,fn)=>{if(name==="visibilitychange")st.visibility=fn;}, removeEventListener(){} },
    claims: { call_id: "fp-m-arbiter-test" },
    receiveSubscriptionFingerprint: null, ucrRemoteAbsentSince: 0, localStream: null,
    setTimeout, clearTimeout, ucrIceGather: { turnHasUrls: true },
    ucrRecordDiagnostic: m => st.events.push(m), ucrArchiveDiagnostics() {},
    scheduleWebRtcRetry: () => {},
    ucrLocalTrackFor: () => st.micTrack,
    ucrNativeCameraIntent: () => true,
    syncReceiveSubscriptions: async () => {},
    ucrRtpReceipt: () => ({
      version: 7, flowing: 12, delta: 8, at: st.now,
      publisherGeneration: 1n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: st.now - 750, at: st.now - 10 },
      motionIngress: { windows: 3, sent: 38, received: 38, since: st.now - 750, at: st.now - 10 },
      publisherMotion: { sent: 38, received: 38, since: st.now - 750, at: st.now - 10 },
    }),
    window: {
      __ucrLoopPauses: { count: 0, lastMs: 0 },
      __ucrNativeRtpE2ee: e2ee,
      __ucrVideoCounters: { lastRenderedAt: 0 },
      ucrRequestRemoteVideoKeyframe() {},
    },
    Date: { now: () => st.now },
    setInterval: (fn, delay) => { st.tick = fn; st.timerDelay = delay; return 1; },
    clearInterval() {},
  };
  c.mediaArbiter=mediaArbiter;
  if(startupEvidence){c.e2eeActivationGeneration=1;c.e2eeAdapterReady=true;}
  vm.runInNewContext(helpers + healthSrc + "\nthis.start=ucrStartNativeRtpHealth;", c);
  st.c = c; st.e2ee = e2ee; st.pc = pc;
  c.start(pc);
  st.step = async (n, mutate) => {
    for (let i = 0; i < n; i++) {
      st.now += 1000;
      mutate?.(st, i);
      const pk = 1000 / st.remotePtime;
      st.aIn += pk; st.inBytes += pk * 200; st.samples += 48000;
      st.jbEmitted += 48000; st.jbDelay += (st.jbMsPerTick ?? 25) * 48;
      const packets = st.sendPackets??50, plainPacket=st.plainPacket??60;
      st.aOut += packets; st.outBytes += packets * (st.outPacket??200);
      st.sealed += packets; st.sealedBytes += packets * (158 + plainPacket); st.plainBytes += packets * plainPacket;
      if (st.cameraActive) { const frames=st.encodedFps??5; st.vFrames += frames; st.vOutBytes += 3000; st.vSealed += frames; }
      e2ee.audioRecvGapWindowMaxMs = st.gap;
      e2ee.lastAuthenticatedOpenAt = st.now; e2ee.openedAudio += 50;
      await st.tick();
      for (let k = 0; k < 8; k++) await Promise.resolve();
    }
  };
  return st;
}
const H = st => st.c.window.__ucrNativeRtpHealth;

// The local camera was already sending when a one-way TCP loss left
// consent checks in flight. The restarted transport has a new pair.
async function pausedTcpCamera(interleaveIntent=false) {
  const s = makeHarness(300000);
  s.local.relayProtocol = "tcp";
  s.route = "old";
  const stats = s.pc.getStats;
  s.pc.getStats = async () => {
    const rows = await stats();
    rows.get("t").selectedCandidatePairId = s.route;
    rows.set(s.route, rows.get("p"));
    rows.delete("p");
    if (s.videoId) rows.get("ov").id = s.videoId;
    if (s.audioId) rows.get("oa").id = s.audioId;
    if (s.cpu) rows.get("ov").qualityLimitationReason = "cpu";
    return rows;
  };
  s.c.ucrRtpReceipt = () => {
    if (s.noReceipt) return null;
    const r = {publisherGeneration: 1n, publisherEpoch: 1n, flowing: 3, at: s.now, delta: 50,
      publisherMotion: {sent: 38, received: 38, since: s.now - 800, at: s.now - 50}};
    r.merge = {raw: 0, merged: 0, heldSerial: 0, reportSerial: s.now / 1000,
      publisherGeneration: 1n, publisherEpoch: 1n, observedAt: s.now - 100};
    s.editReceipt?.(r);
    return r;
  };
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(6);
  assert.ok(s.cameraActive && H(s).quality.target >= 1);
  // Interleave a rapid user OFF/ON with the real async sender pause.
  if(interleaveIntent){
    const sender=s.pc.getSenders()[1],set=sender.setParameters;
    sender.setParameters=async p=>{
      if(p.encodings[0].active===false&&!s.interleavedIntent){
        s.interleavedIntent=true;
        s.camera.enabled=false;
        await s.c.window.__ucrApplyNativeCameraIntent();
        s.camera.enabled=true;
        await s.c.window.__ucrApplyNativeCameraIntent();
      }
      await set(p);
    };
  }
  s.noReceipt = true;
  s.pair = "in-progress";
  await s.step(2);
  for(let k=0;k<30;k++)await Promise.resolve();
  assert.equal(s.cameraActive, false, "lost uplink stops the camera");
  s.c.restarting = {ice: true, phase: "offer"};
  await s.step(1);
  s.c.restarting = false;
  s.route = "new";
  s.pair = "succeeded";
  s.pc.__ucrRecoveredPath = {at: s.now + 900, pairId: s.route, previousPairId: null, kind: "stall"};
  await s.step(1);
  assert.equal(s.cameraActive, false, "verification alone cannot admit video");
  assert.equal(H(s).last.cameraRecovery.wait, "readiness");
  s.noReceipt = false;
  return s;
}

await check("A verified TCP stall returns only the previous 24k picture after a full clean interval",async()=>{
  const s=await pausedTcpCamera(),h=H(s);
  const voice=h.quality.audioCapBps;
  await s.step(1);
  assert.equal(s.cameraActive,true,"fresh SFU delivery and playout should release the floor");
  assert.equal(h.quality.target,1);
  assert.equal(h.quality.videoCapBps,24000);
  assert.equal(h.quality.audioCapBps,voice);
  assert.equal(h.recovery.requests,0);
  assert.equal(h.quality.probes,0);
  assert.equal(h.last.cameraRecovery.tcpFloorReturn,true);
  assert.equal(s.changes.filter(x=>x.kind==="video").at(-1).maxBitrate,24000);
  await s.step(3);
  assert.equal(h.quality.videoCapBps,24000,"no instant promotion");
  await s.step(1);
  assert.equal(h.quality.videoCapBps,100000,"earned the next step from live media");
});

await check("An asynchronous camera pause cannot resurrect proof retired by newer camera intent",async()=>{
  const s=await pausedTcpCamera(true),h=H(s);
  assert.equal(s.interleavedIntent,true,"real sender write was interleaved");
  await s.step(1);
  assert.equal(h.last.cameraRecovery.tcpFloorReturn,false);
  assert.equal(s.cameraActive,false,"new intent requires ordinary readiness");
  await s.step(2);
  assert.equal(s.cameraActive,true,"ordinary readiness still returns the re-enabled camera");
});

await check("A source change and change back between stats windows retires an old TCP pause",async()=>{
  const s=await pausedTcpCamera(),h=H(s),sender=s.pc.getSenders()[1];
  sender.track={...s.camera};
  await s.c.window.__ucrApplyNativeCameraIntent();
  sender.track=s.camera;
  await s.c.window.__ucrApplyNativeCameraIntent();
  await s.step(1);
  assert.equal(h.last.cameraRecovery.tcpFloorReturn,false);
  assert.equal(s.cameraActive,false,"old proof cannot cross user source selection");
  await s.step(2);
  assert.equal(s.cameraActive,true,"ordinary readiness remains available");
});

await check("A hidden and visible camera between stats windows must not reuse a retired TCP pause",async()=>{
  const s=await pausedTcpCamera(),h=H(s);
  s.c.document.hidden=true;
  await s.c.window.__ucrApplyNativeCameraIntent();
  s.c.document.hidden=false;
  await s.c.window.__ucrApplyNativeCameraIntent();
  await s.step(1);
  assert.equal(h.last.cameraRecovery.tcpFloorReturn,false);
  assert.equal(s.cameraActive,false);
  await s.step(2);
  assert.equal(s.cameraActive,true,"ordinary readiness remains available");
});

async function tcpCapacityFixture(){
  const s=await pausedTcpCamera();
  s.bwe=106108;s.sendPackets=25;s.plainPacket=112;s.remotePtime=40;s.gap=80;
  s.remote={type:"offer",sdp:s.c.ucrVoicePtimeSdp(OFFER,40)};
  return s;
}
await check("TCP recovery at the measured 40ms audio-only estimate uses one paid capacity probe, not continuity",async()=>{
  const s=await tcpCapacityFixture(),h=H(s),voice=h.quality.audioCapBps;
  await s.step(15);
  assert.equal(h.voice.budgetPtime,40);
  assert.equal(h.voice.measuredWireBps,63600);
  assert.equal(h.quality.target,1);
  assert.equal(h.quality.videoCapBps,8000);
  assert.equal(h.quality.videoFps,2);
  assert.equal(h.quality.videoProbe,true);
  assert.equal(h.quality.cameraArbiter.action,"probe");
  assert.equal(h.quality.cameraArbiter.reason,"tcp-capacity-probe");
  assert.equal(h.quality.audioCapBps,voice);
  assert.equal(h.quality.probes,1);
  const proof=h.quality.cadenceProof;
  assert.equal(proof.visualPlanMode,"tcp-capacity-probe");
  assert.equal(proof.wirePlan.fits,true);
  assert.equal(proof.wirePlan.requiredBps,proof.wirePlan.voiceBps+proof.wirePlan.payloadBps+proof.wirePlan.framingBps+proof.wirePlan.repairReserveBps);
  assert.ok(proof.wirePlan.requiredBps<=Math.floor(s.bwe*.8));
  assert.equal(proof.recoveryEstimate,null,"two fps does not prove continuity");
  assert.equal(h.last.cameraRecovery.tcpFloorReturn,false);
  await s.step(30);
  assert.equal(h.quality.target,0,"no normal picture without budget");
  assert.equal(h.quality.probes,1,"bounded attempt and backoff");
});
await check("TCP capacity probe cannot borrow stale evidence, a new owner or unhealthy speech",async()=>{
  for(const mode of ["wire","loss","stale","queue","new-source","wrong-route","publisher","cpu"]){
    const s=await tcpCapacityFixture(),h=H(s);
    if(mode==="wire")s.bwe=100000;
    if(mode==="loss")s.remoteLoss=.01;
    if(mode==="stale")s.reportTimestamp=s.now;
    if(mode==="queue")s.jbMsPerTick=350;
    if(mode==="new-source")s.pc.getSenders()[1].track={...s.camera};
    if(mode==="wrong-route")s.route="foreign";
    if(mode==="publisher")s.editReceipt=r=>r.publisherMotion.at-=1000;
    if(mode==="cpu")s.cpu=true;
    await s.step(15);
    assert.equal(h.quality.probes,0,mode);
    assert.equal(h.quality.videoCapBps,0,mode);
  }
});
await check("TCP bounded probe stops immediately for loss, queue or changed owner",async()=>{
  for(const mode of ["loss","queue","source","route","budget","rtt"]){
    const s=await tcpCapacityFixture(),h=H(s);
    await s.step(15);
    assert.equal(h.quality.videoProbe,true,mode);
    if(mode==="loss")s.remoteLoss=.05;
    if(mode==="queue")s.jbMsPerTick=350;
    if(mode==="source")s.pc.getSenders()[1].track={...s.camera};
    if(mode==="route")s.route="foreign";
    if(mode==="budget")s.bwe=100000;
    if(mode==="rtt")s.rtt=.25;
    await s.step(1);
    assert.equal(h.quality.videoCapBps,0,mode);
    assert.equal(h.quality.videoProbe,false,mode);
    await s.step(5);
    assert.equal(h.quality.probes,1,mode);
  }
});
await check("TCP restart must pay the actual frame and repair ledger, not the former fixed 32k estimate",async()=>{
  // 106.4k speech + 24k picture + 12.8k frame envelopes + 4k
  // repair reserve = 147.2k at the existing 80% admission share.
  for(const [bwe,expected] of [[180000,false],[183999,false],[184000,true],[190000,true],[235000,true],[275000,true],[315000,true]]){
    const s=await pausedTcpCamera(),h=H(s),voice=h.quality.audioCapBps;
    s.bwe=bwe;
    await s.step(1);
    assert.equal(h.last.cameraRecovery.tcpFloorReturn,expected,String(bwe));
    assert.equal(s.cameraActive,expected,String(bwe));
    assert.equal(h.quality.audioCapBps,voice,String(bwe));
    if(!expected){
      assert.equal(h.last.cameraRecovery.tcpWait,"wire-budget",String(bwe));
      continue;
    }
    const proof=h.quality.cadenceProof,wire=proof.wirePlan;
    const applied=s.changes.filter(x=>x.kind==="video").at(-1);
    assert.equal(applied.maxBitrate,24000);
    assert.equal(applied.maxFramerate,proof.boundedChosen);
    assert.equal(wire.payloadBps,24000);
    assert.equal(wire.fits,true,String(bwe));
    assert.equal(wire.requiredBps,wire.voiceBps+wire.payloadBps+wire.framingBps+wire.repairReserveBps);
    assert.ok(wire.headroomBps>=0,String(bwe));
    if(bwe===184000){assert.equal(proof.visualPlanMode,"verified-tcp-return");assert.equal(wire.headroomBps,0);}
  }
});

await check("TCP camera return requires current independent publisher, route and speech evidence",async()=>{
  const blocked = {
    handover: s => s.pc.__ucrRecoveredPath.kind = "handover",
    unverified: s => s.pc.__ucrRecoveredPath = null,
    "same pair": s => {s.route = "old";s.pc.__ucrRecoveredPath.pairId = "old";},
    "wrong pair": s => s.pc.__ucrRecoveredPath.pairId = "other",
    "wrong origin": s => s.pc.__ucrRecoveredPath.previousPairId = "foreign",
    "changed repair": s => s.pc.__ucrRecoveredPath = {...s.pc.__ucrRecoveredPath},
    "expired repair": s => s.pc.__ucrRecoveredPath.at -= 5000,
    "new ICE generation": s => s.c.ucrIceGather = {...s.c.ucrIceGather},
    "rechecking": s => s.pair = "in-progress",
    dtls: s => s.dtls = "connecting",
    udp: s => s.local.relayProtocol = "udp",
    hidden: s => s.c.document.hidden = true,
    disabled: s => s.c.ucrNativeCameraIntent = () => false,
    "new track": s => s.pc.getSenders()[1].track = {...s.camera},
    "new camera sender": s => s.videoId = "replacement",
    "new audio sender": s => s.audioId = "replacement",
    CPU: s => s.cpu = true,
    bandwidth: s => s.bwe = 115000,
    delay: s => s.jbMsPerTick = 350,
    discarded: s => s.discarded++,
    concealed: s => s.concealed += 5000,
    "incoming loss": s => s.localLost = 1,
    "outgoing loss": s => s.remoteLoss = 0.1,
    "video loss": s => s.videoLoss = 0.02,
    "cached RR": s => s.reportTimestamp = s.now,
    "no receipts": s => s.noReceipt = true,
    "stale RR": s => s.editReceipt = r => r.merge.observedAt = s.now - 1000,
    "held RR": s => s.editReceipt = r => r.merge.heldSerial = 4,
    "missing RR": s => s.editReceipt = r => delete r.merge,
    "mismatched epoch": s => s.editReceipt = r => r.merge.publisherEpoch = 2n,
    "subscriber loss": s => s.editReceipt = r => r.directional = {fraction: 8},
    "missing publisher": s => s.editReceipt = r => delete r.publisherMotion,
    "stale publisher": s => s.editReceipt = r => r.publisherMotion.at = s.now - 500,
    "old window": s => s.editReceipt = r => r.publisherMotion.since = s.now - 1200,
    "short window": s => s.editReceipt = r => r.publisherMotion.since = s.now - 400,
    "publisher loss": s => s.editReceipt = r => r.publisherMotion.received--,
  };
  for (const [mode, change] of Object.entries(blocked)) {
    const s = await pausedTcpCamera();
    change(s);
    await s.step(1);
    assert.equal(H(s).last.cameraRecovery.tcpFloorReturn, false, mode);
    assert.equal(s.cameraActive, false, mode);
  }
});

await check("A second ICE generation cannot reuse the first verification on the next clean tick",async()=>{
  for (const change of ["gather", "repair"]) {
    const s = await pausedTcpCamera();
    if (change === "gather") s.c.ucrIceGather = {...s.c.ucrIceGather};
    else s.pc.__ucrRecoveredPath = {...s.pc.__ucrRecoveredPath};
    for (let i=0; i<2; i++) {
      await s.step(1);
      assert.equal(H(s).last.cameraRecovery.tcpFloorReturn, false, change);
      assert.equal(s.cameraActive, false, change);
    }
    await s.step(2);
    assert.ok(s.cameraActive, "ordinary readiness still works after " + change);
  }
});

await check("A missing receipt keeps normal readiness, a new loss still stops the returned floor",async()=>{
  const missing = await pausedTcpCamera();
  missing.noReceipt = true;
  await missing.step(2);
  assert.equal(missing.cameraActive, false);
  await missing.step(1);
  assert.equal(missing.cameraActive, true);
  assert.equal(H(missing).last.cameraRecovery.tcpFloorReturn, false);

  const s = await pausedTcpCamera();
  s.reportTimestamp = s.now;
  await s.step(1);
  assert.equal(s.cameraActive, false);
  s.reportTimestamp = null;
  await s.step(1);
  assert.equal(H(s).last.cameraRecovery.tcpFloorReturn, true);
  assert.equal(H(s).quality.videoCapBps, 24000);
  s.noReceipt = true;
  await s.step(2, st => {st.remoteLoss = 0.25;st.remoteLost += 12;});
  assert.equal(s.cameraActive, false);
  assert.equal(H(s).audio.outboundLossLevel, 4);
});

function cameraWithSendDelay() {
  const s = makeHarness(3000000), stats = s.pc.getStats;
  let total = 0, responses = 12;
  s.pc.getStats = async () => {
    const report = await stats(), camera = report.get("ov");
    total += (s.sendDelayMs ?? 5) * 20 / 1000;
    Object.assign(camera, {packetsSent: s.vFrames * 4, timestamp: s.now, totalPacketSendDelay: total});
    report.get("p").responsesReceived = s.holdConsent ? responses : ++responses;
    if (s.ambiguous) report.set("ov2", {type: "outbound-rtp", kind: "video", id: "another-video", ssrc: 44});
    return report;
  };
  return s;
}

await check("Sender queue and rising consent RTT shed optional video before loss, once per episode", async () => {
  const s = cameraWithSendDelay(), h = H(s);
  await s.step(20);
  assert.equal(h.quality.target, 4);
  assert.equal(h.quality.extraDetail, true);
  assert.equal(h.quality.videoCapBps, 2200000);
  assert.equal(h.quality.audioCapBps, 96000);
  assert.equal(h.quality.routeBaselineRttMs, 50);
  s.rtt = .22; s.sendDelayMs = 85;
  await s.step(1);
  assert.equal(h.quality.extraDetail, true, "one burst");
  await s.step(1);
  assert.equal(h.quality.sendQueueState, "congested");
  assert.equal(h.quality.promotionBlock, "send-queue");
  assert.equal(h.quality.videoSendDelayMs, 85);
  assert.equal(h.quality.extraDetail, false);
  assert.equal(h.quality.target, 3);
  assert.equal(s.changes.filter(x => x.kind === "video").at(-1).maxBitrate, 700000);
  assert.equal(h.quality.audioCapBps, 64000);
  assert.equal(h.audio.outboundLossLevel, 0);
  assert.equal(h.audio.queuePressure, false);
  assert.equal(h.recovery.requests, 0);
  assert.doesNotMatch(JSON.stringify(h), /"pairId"|"ssrc"|"track"|"history"/);
  await s.step(7);
  assert.equal(h.quality.target, 3, "no repeated step-down");
  s.rtt = .05; s.sendDelayMs = 3;
  await s.step(3);
  assert.equal(h.quality.sendQueueState, "normal");
  assert.equal(h.quality.target, 3, "earn promotion again");
  await s.step(4);
  assert.equal(h.quality.target, 4);
  assert.equal(h.quality.videoCapBps, 1500000);
  await s.step(11);
  assert.equal(h.quality.videoCapBps, 2200000);
  assert.equal(h.recovery.requests, 0);
});

await check("An outgoing queue cannot veto stronger speech protection or spend a screen budget", async () => {
  const s = cameraWithSendDelay(), h = H(s);
  await s.step(12);
  s.rtt = .22; s.sendDelayMs = 85;
  await s.step(2);
  assert.equal(h.quality.sendQueueState, "congested");
  s.jbMsPerTick = 330;
  await s.step(2);
  assert.equal(h.audio.queuePressure, true);
  assert.equal(s.cameraActive, false);

  const shared = cameraWithSendDelay();
  await shared.step(12);
  shared.pc.getSenders().push({__ucrScreen:true, track:{kind:"video",readyState:"live",enabled:true},
    getParameters: () => ({encodings:[{}]}), setParameters: async () => {}});
  shared.rtt = .22; shared.sendDelayMs = 85;
  await shared.step(4);
  assert.equal(H(shared).quality.sendQueueState, null);
  assert.equal(H(shared).quality.routeBaselineRttMs, null);
});

await check("An unconfirmed queue ends detail only and retires on an ambiguous or changed path", async () => {
  const s = cameraWithSendDelay(), h = H(s);
  await s.step(20);
  s.rtt = .22; s.holdConsent = true; s.sendDelayMs = 85;
  await s.step(3);
  assert.equal(h.quality.sendQueueState, "warning");
  assert.equal(h.quality.target, 4);
  assert.equal(h.quality.extraDetail, false);
  assert.equal(h.quality.videoCapBps, 1500000);
  s.ambiguous = true;
  await s.step(1);
  assert.equal(h.quality.videoSendDelayMs, null);
  assert.equal(h.quality.sendQueueState, null);
  s.ambiguous = false;
  await s.step(3);
  assert.equal(h.quality.sendQueueState, "warning");
  s.c.ucrIceGather = {turnHasUrls: true};
  await s.step(1);
  assert.equal(h.pairChanged, true);
  assert.equal(h.quality.sendQueueState, null);
  assert.equal(h.quality.routeBaselineRttMs, null);
  await s.step(1);
  assert.equal(h.quality.sendQueueState, null, "same pair ID, new baseline");
});

await check("Independent reports smooth speech loss once per sender and route", async () => {
  const s = makeHarness(280000);
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  s.c.ucrRtpReceipt = () => ({
    version: 7, at: s.now, flowing: 12, publisherEpoch: 1n, publisherGeneration: 1n,
    publisherMotion: { sent: 25, received: 23, since: s.now - 750, at: s.now - 10 },
  });
  await s.step(2);
  const h = H(s);
  assert.equal(h.audio.ewmaRemoteSpeechLoss, 0);
  await s.step(1, st => { st.remoteLoss = 0.1; st.remoteLost += 5; });
  assert.ok(Math.abs(h.audio.ewmaRemoteSpeechLoss - 0.035) < 1e-10);
  assert.equal(h.quality.videoCapBps, 24000);
  assert.ok(h.quality.audioCapBps >= 28000);
  const prior = h.audio.ewmaRemoteSpeechLoss;
  s.reportTimestamp = s.now;
  await s.step(1);
  assert.equal(h.audio.ewmaRemoteSpeechLoss, prior, "cached RR");
  const stats = s.pc.getStats;
  s.pc.getStats = async () => {
    const rows = await stats();
    rows.get("oa").id = "replacement";
    return rows;
  };
  await s.step(1);
  assert.equal(h.audio.ewmaRemoteSpeechLoss, null);
  s.reportTimestamp = undefined;
  await s.step(1, st => { st.remoteLoss = 0.04; st.remoteLost += 2; });
  assert.equal(h.audio.ewmaRemoteSpeechLoss, 0.04);
});

await check("Sustained 10% speech loss moves from proved motion to slides", async () => {
  const s = await flowingCamera();
  const report = st => { st.remoteLoss = 0.1; st.remoteLost += 5; };
  await s.step(1, report);
  assert.equal(H(s).quality.videoCapBps, 24000);
  await s.step(4, report);
  assert.ok(H(s).audio.ewmaRemoteSpeechLoss >= 0.08);
  assert.equal(H(s).quality.videoCapBps, 16000);
  assert.equal(H(s).quality.videoFps, 2);
});

await check("Slide mode applies the full video sender profile and exits on audio harm", async () => {
  const s = await flowingCamera();
  await s.step(1, st => { st.bwe = 92000; });
  const video = s.changes.filter(change => change.kind === "video").at(-1);
  assert.equal(video.active, true);
  assert.equal(video.maxBitrate, 16000);
  assert.equal(video.maxFramerate, 2);
  assert.equal(video.scaleResolutionDownBy, 4);
  await s.step(1, st => { st.concealed += 6000; });
  assert.equal(s.cameraActive, true);
  await s.step(1, st => { st.concealed += 6000; });
  assert.equal(s.cameraActive, false);
});

await check("Stage 1 Return invariant: stationary peer does not reset videoReadySince at 2400ms across outboundLevel>0 -> 0 and returns past 15s handover window (tls-default)", async () => {
  // Case A: stationary peer with overlapping readiness from outboundLevel>0 -> 0
  const s = makeHarness(245589);
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(3, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.equal(H(s).quality.target, 1, "initial tier 1");
  await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; });
  assert.equal(H(s).quality.target, 0, "paused on severe loss");
  let zeroTicks = 0, returnedAtZeroTick = null;
  for (let i = 1; i <= 10; i++) {
    await s.step(1, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    if (H(s).audio.outboundLossLevel === 0) {
      zeroTicks++;
      if (H(s).quality.target >= 1 && returnedAtZeroTick === null) returnedAtZeroTick = zeroTicks;
    }
  }
  assert.ok(returnedAtZeroTick !== null && returnedAtZeroTick <= 4,
    "stationary must return within bounded 3s readiness, got zeroTick=" + returnedAtZeroTick);
  assert.equal(H(s).quality.target, 1, "stationary recovered to tier 1");

  // Case B: handover peer past 15s handover window with outboundLevel===0 must still return
  const s2 = makeHarness(245589);
  await s2.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s2.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  s2.pc.__ucrRecoveredPath = { at: s2.now - 16000, pairId: "p", kind: "handover" };
  await s2.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; });
  assert.equal(H(s2).quality.target, 0, "handover paused on severe loss");
  let z2 = 0, ret2 = null;
  for (let i = 1; i <= 10; i++) {
    await s2.step(1, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    if (H(s2).audio.outboundLossLevel === 0) {
      z2++;
      if (H(s2).quality.target >= 1 && ret2 === null) ret2 = z2;
    }
  }
  assert.ok(ret2 !== null && ret2 <= 4, "post-15s handover must return within 3s of outboundLevel===0, got " + ret2);
  assert.equal(H(s2).quality.target, 1, "post-15s handover recovered to tier 1");
});

await check("Stage 1 Hold invariant (remote-speech): active 24k holds over single 8.6% RR with 38/38 proved uplink, retains a second proved report below the EWMA threshold (udp-default)", async () => {
  for (const mode of ["single-8.6pct-proved", "double-8.6pct", "single-14pct", "single-8.6pct-unproved","pre-repair-window","future-window"]) {
    const s = makeHarness(242128);
    let phase = 0;
    const invalid=mode==="pre-repair-window"||mode==="future-window";
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 12, delta: 8, at: s.now,
      publisherGeneration: 2n, publisherEpoch: 1n,
      fast: invalid&&phase ? null : { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      motionIngress: invalid&&phase ? null : { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      publisherMotion: mode === "single-8.6pct-unproved" && phase === 1
        ? { sent: 38, received: 33, since: s.now - 750, at: s.now - 10 }
        : { sent: 38, received: 38, since: invalid&&phase?(mode==="pre-repair-window"?s.pc.__ucrRecoveredPath.at-1:s.now+1):s.now - 750, at: s.now - 10 },
    });
    // Establish flowing 24k base picture (tier=1, cap=24000)
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " at 24k");
    phase = 1;
    if(mode==="pre-repair-window")s.pc.__ucrRecoveredPath={at:s.now-3000,pairId:"p",kind:"handover"};
    await s.step(1, st => {
      st.remoteLoss = mode === "single-14pct" ? 0.14 : 22 / 256;
      st.remoteLost += 4; st.videoLoss = 0;
    });
    if (mode === "double-8.6pct") {
      await s.step(1, st => { st.remoteLoss = 22 / 256; st.remoteLost += 4; st.videoLoss = 0; });
    }
    const h = H(s);
    if(invalid){
      assert.notEqual(h.quality.videoCapBps,24000,mode+" invalid publisher must not retain base; conservative slides remain independent");
      assert.notEqual(h.quality.cameraArbiter?.reason,"hold-single-remote-speech",mode);
    }else assert.equal(h.quality.target, ["single-8.6pct-proved","double-8.6pct"].includes(mode) ? 1 : 0, mode);
    if (mode === "single-8.6pct-proved") {
      assert.equal(h.quality.cameraArbiter?.reason, "hold-single-remote-speech", "diagnostic reason");
    }
  }
});

await check("Stage 1 Hold invariant (route-owner): active 24k holds over single ICE consent-check in-progress tick and drops on two consecutive ticks (udp-1-40-1)", async () => {
  for (const mode of ["single-in-progress", "two-in-progress"]) {
    const s = makeHarness(242128);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 16, delta: 8, at: s.now,
      publisherGeneration: 3n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 19, received: 18, since: s.now - 750, at: s.now - 10 },
      motionIngress: { windows: 3, sent: 19, received: 18, since: s.now - 750, at: s.now - 10 },
      publisherMotion: { sent: 19, received: 18, since: s.now - 750, at: s.now - 10 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " at 24k");
    await s.step(1, st => { st.pair = "in-progress"; st.remoteLoss = 9 / 256; st.remoteLost += 2; st.videoLoss = 0; });
    if (mode === "two-in-progress") {
      await s.step(1, st => { st.pair = "in-progress"; st.remoteLoss = 9 / 256; st.remoteLost += 2; st.videoLoss = 0; });
    }
    assert.equal(H(s).quality.target, mode === "single-in-progress" ? 1 : 0, mode);
  }
});

await check("variable UDP route: fresh consent and independently delivered speech retain an existing 24k camera, never authorize new video", async () => {
  for (const mode of ["fresh", "no-consent", "stale-delivery", "loss", "receive", "queue", "dtls", "ice", "stopped"]) {
    const s = makeHarness(295000);
    s.responses = 1;
    let phase = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 8, flowing: 16, delta: 8, at: s.now,
      publisherGeneration: 3n, publisherEpoch: 1n,
      publisherMotion: { sent: 38, received: 36, since: s.now - 750,
        at: s.now - (phase === 2 && mode === "stale-delivery" ? 500 : 143) },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2);
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " precondition");
    phase = 1;
    await s.step(1, st => {
      st.pair = "in-progress"; st.remoteLoss = 9/256; st.remoteLost += 2;
    });
    assert.equal(H(s).quality.target, 1, mode + " first check");
    phase = 2;
    await s.step(1, st => {
      st.remoteLoss = mode === "loss" ? 0.10 : 15/256; st.remoteLost += 3;
      st.localLost = mode === "receive" ? 8 : 2;
      st.concealed += 1580;
      if (mode !== "no-consent") st.responses++;
      if (mode === "queue") st.jbMsPerTick = 350;
      if (mode === "dtls") st.dtls = "closed";
      if (mode === "ice") st.ice = "disconnected";
      if (mode === "stopped") { st.cameraActive = false; st.camera.enabled = false; }
    });
    const h = H(s);
    if (mode === "fresh") {
      assert.equal(h.quality.target, 1, mode + " must keep same healthy flowing camera");
      assert.equal(h.quality.videoCapBps, 24000, mode + " cannot promote");
    } else {
      assert.notEqual(h.quality.videoCapBps, 24000, mode + " cannot earn consent hold");
    }
  }
});

await check("udp-3-100-1: repeated ICE checks retain only a proved post-handover 24k camera", async () => {
  for (const mode of ["live", "completed", "stall", "wrong-pair", "old-window", "stale", "loss", "dtls", "ice", "queue"]) {
    const s = makeHarness(242128);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2);
    const repairAt = s.now;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 16, delta: 8, at: s.now, publisherGeneration: 3n, publisherEpoch: 1n,
      publisherMotion: { sent: 37, received: 36, since: mode === "old-window" ? repairAt - 1 : s.now - 750,
        at: s.now - (mode === "stale" ? 500 : 10) },
    });
    s.pc.__ucrRecoveredPath = { at: repairAt, pairId: mode === "wrong-pair" ? "old" : "p",
      kind: mode === "stall" ? "stall" : "handover" };
    await s.step(1, st => { st.pair = "in-progress"; });
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " precondition");
    await s.step(1, st => {
      st.aIn--;
      st.localLost = 1;
      st.concealed += 860;
      st.remoteLoss = mode === "loss" ? 0.08 : 10 / 256;
      st.remoteLost += 2;
      if (mode === "completed") st.ice = "completed";
      if (mode === "dtls") st.dtls = "closed";
      if (mode === "ice") st.ice = "disconnected";
      if (mode === "queue") st.jbMsPerTick = 350;
    });
    const q = H(s).quality;
    const keep = mode === "live" || mode === "completed";

    assert.equal(q.target, keep ? 1 : 0, mode + " " + q.cameraArbiter?.baseVeto);
    if (keep) {
      assert.equal(q.videoCapBps, 24000, mode);
      assert.equal(q.cameraArbiter.baseVeto, null, mode);
      assert.notEqual(H(s).last.cameraRecovery.motionFloorDecision.block, "route-owner", mode);
    }
  }
});

await check("Stage 1b Hold invariant (video-feedback): active 24k holds across bare video loss (3.5%, 5.08%, 12%, 16.4%) while audio is healthy and drops on audio harm (udp-3-100-1, udp-5-180-1/2)", async () => {
  for (const mode of ["video-3.5pct", "video-5.08pct", "video-12pct", "video-16.4pct", "video-16.4pct-audio-harm", "video-16.4pct-unproved"]) {
    const s = makeHarness(mode.includes("16.4") ? 232019 : 321461);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 17, delta: 8, at: s.now,
      publisherGeneration: 4n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 19, received: 19, since: s.now - 750, at: s.now - 10 },
      motionIngress: { windows: 3, sent: 19, received: 19, since: s.now - 750, at: s.now - 10 },
      publisherMotion: mode === "video-16.4pct-unproved"
        ? null
        : { sent: 38, received: 36, since: s.now - 750, at: s.now - 10 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    // Pause camera and cap videoLossCap at 1 via severe burst + high video loss
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0.15; st.videoLost += 3; });
    assert.equal(H(s).quality.target, 0, mode + " paused");
    assert.equal(H(s).video.lossCap, 1, mode + " videoLossCap=1");
    // Recover to tier=1 (24k) via 5 sub-severe audio reports
    await s.step(5, st => { st.remoteLoss = 0.035; st.remoteLost += 2; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " recovered to tier=1");
    // Next tick: bare video-feedback loss at 3.5%, 5.08%, 12%, or 16.4%
    const vLoss = mode === "video-3.5pct" ? 0.035 : mode === "video-5.08pct" ? 13 / 256 : mode === "video-12pct" ? 0.12 : 42 / 256;
    await s.step(1, st => {
      st.remoteLoss = 10 / 256; st.remoteLost += 2;
      st.videoLoss = vLoss;
      st.videoLost += 3;
      if (mode === "video-16.4pct-audio-harm") st.concealed += 9600; // 20% hard veto
    });
    // Stage 1h: publisherMotion absent, but the fresh motionIngress 19/19 still
    // proves outgoing delivery, so bare video loss does not stop the base picture.
    const shouldHold = !mode.endsWith("audio-harm");
    assert.equal(H(s).quality.target, shouldHold ? 1 : 0, mode);
    if (shouldHold) {
      assert.equal(H(s).quality.videoCapBps, 24000, mode + " stays at 24k");
      if (mode !== "video-16.4pct-unproved")
        assert.equal(H(s).quality.cameraArbiter?.reason, "hold-video-feedback", mode + " arbiter reason");
    }
  }
});

await check("Stage 1b Hold invariant (post-handover >1000ms): active 24k holds after handover hold expiry on raw-0 merge or lossless proved uplink, drops on harm/unproved (tcp-silent-downlink-140)", async () => {
  for (const mode of ["handover-lossless-uplink", "raw-0-merge", "handover-unproved", "handover-audio-harm"]) {
    const s = makeHarness(377363);
    let mergeRaw = null;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 5n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      motionIngress: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      publisherMotion: mode === "handover-unproved"
        ? { sent: 38, received: 34, since: s.now - 750, at: s.now - 10 }
        : { sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      merge: mergeRaw !== null ? {
        raw: mergeRaw, merged: 38, heldSerial: 9, reportSerial: 12,
        observedAt: s.now - 50, publisherGeneration: 5n, publisherEpoch: 1n,
      } : null,
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " at 24k");
    // Simulate verified handover at s.now (after pre-handover RR), first severe RR (129/256) held by 1000ms handover hold, then 1000ms+ later second RR (38/256)
    const repairAt = s.now;
    s.c.peer.__ucrRecoveredPath = { at: repairAt, pairId: "p", kind: "handover" };
    await s.step(1, st => { st.remoteLoss = 129 / 256; st.remoteLost += 20; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " held on first handover RR");
    if (mode === "raw-0-merge") mergeRaw = 0;
    await s.step(1, st => {
      st.remoteLoss = 38 / 256; st.remoteLost += 6; st.videoLoss = 0;
      if (mode === "handover-audio-harm") st.concealed += 6000;
    });
    const shouldHold = mode === "handover-lossless-uplink" || mode === "raw-0-merge";
    assert.equal(H(s).quality.target, shouldHold ? 1 : 0, mode);
    if (shouldHold) {
      assert.equal(H(s).quality.cameraArbiter?.reason, "hold-handover-proved-uplink", mode + " reason");
    }
  }
});

await check("Stage 1b Bounded return invariant (echo resilience): tier=0 returns to 24k in bounded time at outboundLevel>0 and outboundLevel===0 despite echo reports (udp-1-40-1)", async () => {
  // Part A: outboundLevel > 0 — 3 independent sub-severe reports + echo at +3s returns to 24k
  {
    const s = makeHarness(340553);
    let repairAt = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 6n, publisherEpoch: 1n,
      publisherMotion: { sent: 20, received: 19, since: Math.max(repairAt, s.now - 750), at: s.now - 10 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    // Severe drop to tier=0
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 0, "outbound>0 paused");
    repairAt = s.now;
    s.c.peer.__ucrRecoveredPath = { at: repairAt, pairId: "p", kind: "handover" };
    // 3 independent sub-severe reports (t=0, +1s, +2s) -> vfR=3
    await s.step(1, st => { st.remoteLoss = 9 / 256; st.remoteLost += 2; st.videoLoss = 0; });
    await s.step(1, st => { st.remoteLoss = 0; st.remoteLost += 0; st.videoLoss = 0; });
    await s.step(1, st => { st.remoteLoss = 2 / 256; st.remoteLost += 1; st.videoLoss = 0; });
    assert.ok(H(s).audio.outboundLossLevel > 0, "still outboundLevel>0");
    // +3s tick is an ECHO report (same remoteLoss=2/256, remoteLost unchanged)
    await s.step(1, st => { st.remoteLoss = 2 / 256; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, "outboundLevel>0 must return to 24k on proved echo at +3s");
    assert.equal(H(s).quality.videoCapBps, 24000, "returned at 24k");
  }
  // Part B: outboundLevel === 0 — consecutive proved echo reports return to 24k in bounded time (ep1 in udp-1-40-1)
  {
    const s = makeHarness(302339);
    let echoPhase = false;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 7n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      publisherMotion: { sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    // Severe drop to tier=0 (stationary peer, like ep1 in udp-1-40-1)
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 0, "ep1 paused");
    // 2 clean independent reports accumulate readiness while outboundLevel>0, then 1 drops outboundLevel to 0
    for (let i = 0; i < 6 && H(s).audio.outboundLossLevel > 0; i++) {
      await s.step(1, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    }
    assert.equal(H(s).audio.outboundLossLevel, 0, "ep1 reached outboundLevel===0");
    // Send consecutive echo reports (1/256, remoteLost unchanged): must return to 24k within <=3s
    let returnedTick = null;
    for (let t = 1; t <= 4; t++) {
      if (H(s).quality.target >= 1) { returnedTick = t - 1; break; }
      await s.step(1, st => { st.remoteLoss = 1 / 256; st.videoLoss = 0; });
      if (H(s).quality.target >= 1) { returnedTick = t; break; }
    }
    assert.ok(returnedTick !== null && returnedTick <= 3, "ep1 outboundLevel===0 must return within <=3 echo ticks, got " + returnedTick);
    assert.equal(H(s).quality.target, 1, "ep1 returned to tier=1");
  }
});

await check("Stage 1b Hard veto: active 24k drops immediately on local audio harm (concealment >=20%, jbMs >=300, queuePressure) or DTLS/ICE disconnect", async () => {
  for (const mode of ["high-concealment", "high-jb", "queue-pressure", "dtls-failed"]) {
    const s = makeHarness(242128);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 8n, publisherEpoch: 1n,
      publisherMotion: { sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    await s.step(mode === "queue-pressure" ? 2 : 1, st => {
      st.remoteLoss = 22 / 256; st.remoteLost += 4; st.videoLoss = 0;
      if (mode === "high-concealment") st.concealed += 9600; // 20%
      if (mode === "high-jb") st.jbMsPerTick = 350;
      if (mode === "queue-pressure") st.jbMsPerTick = 310; // 2 consecutive >=300ms windows -> queuePressure
      if (mode === "dtls-failed") st.dtls = "failed";
    });
    assert.equal(H(s).quality.target, 0, mode + " must drop to tier 0");
  }
});

await check("Stage 1c RR merge freshness: active 24k holds across full 1000ms RTCP RR period (ageMs=940) and drops when stale (>1500ms) (tcp-default)", async () => {
  for (const mode of ["within-rr-940ms", "stale-rr-1600ms", "stale-motion-600ms"]) {
    const s = makeHarness(296086);
    let phase = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 9n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 180 },
      publisherMotion: { sent: 38, received: 38, since: s.now - 750, at: s.now - (phase >= 2 && mode === "stale-motion-600ms" ? 600 : 200) },
      merge: phase >= 1 ? {
        raw: 0, merged: phase === 1 || mode !== "within-rr-940ms" ? 32 : 1, heldSerial: 5, reportSerial: 6,
        publisherGeneration: 9n, publisherEpoch: 1n,
        observedAt: s.now - (phase >= 2 && mode === "stale-rr-1600ms" ? 1600 : phase >= 2 ? 940 : 100),
      } : null,
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    // Tick 1: enter voiceFirstPicture=true via fresh raw=0 merge (as in tcp-default after handover)
    phase = 1;
    await s.step(1, st => { st.remoteLoss = 32 / 256; st.remoteLost += 4; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " entered voiceFirstPicture");
    // Tick 2: echo with 940ms RR age (must hold) vs 1600ms stale RR / 600ms stale motion (must drop)
    phase = 2;
    await s.step(1, st => { st.remoteLoss = mode === "within-rr-940ms" ? 1 / 256 : 32 / 256; st.videoLoss = 0; });
    if (mode === "within-rr-940ms") {
      assert.equal(H(s).quality.target, 1, "must hold at 940ms RR age");
      assert.equal(H(s).quality.cameraArbiter?.reason, "hold-handover-proved-uplink");
    } else {
      assert.equal(H(s).quality.target, 0, mode + " must drop");
    }
  }
});

await check("Stage 1c Single canonical audio veto & handover outage RR: moderate inbound loss (<=8%) does not veto outbound 24k hold, and single 62.9% handover outage RR holds on 100% new-path fastIngress (udp-1-40-1, udp-5-180-2)", async () => {
  for (const mode of ["moderate-inbound-raw0", "handover-outage-63pct", "second-outage-drops", "excess-inbound-drops"]) {
    const s = makeHarness(280000);
    let phase = 0, repairAt = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 10n, publisherEpoch: 1n,
      fast: { windows: 2, sent: 23, received: 23, since: repairAt ? Math.max(repairAt, s.now - 500) : s.now - 500, at: s.now - 180 },
      publisherMotion: { sent: 38, received: 36, since: s.now - 750, at: s.now - 190 },
      merge: mode === "moderate-inbound-raw0" && phase >= 1 ? {
        raw: 0, merged: 17, heldSerial: 7, reportSerial: 8,
        publisherGeneration: 10n, publisherEpoch: 1n, observedAt: s.now - 20,
      } : null,
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    phase = 1;
    if (mode !== "moderate-inbound-raw0") {
      repairAt = s.now - 100;
      s.c.peer.__ucrRecoveredPath = { at: repairAt, pairId: "p", kind: "handover" };
    }
    const inLost = mode === "excess-inbound-drops" ? 8 : 2; // 2/50=4% <=8%, 8/50=16% >8%
    await s.step(1, st => {
      st.localLost = (st.localLost || 0) + inLost;
      st.concealed += 2700; // 5.6% < 10%
      st.remoteLoss = mode === "moderate-inbound-raw0" ? 17 / 256 : 161 / 256; // 6.6% or 62.9%
      st.remoteLost += mode === "moderate-inbound-raw0" ? 3 : 20;
      st.videoLoss = mode === "moderate-inbound-raw0" ? 0 : 4 / 256; // 1.56%
    });
    if (mode === "second-outage-drops") {
      assert.equal(H(s).quality.target, 1, "first handover outage RR holds");
      await s.step(1, st => {
        st.localLost = (st.localLost || 0) + 2;
        st.concealed += 2700;
        st.remoteLoss = 161 / 256; st.remoteLost += 20; st.videoLoss = 4 / 256;
      });
      assert.equal(H(s).quality.target, 0, "second severe outage RR must drop");
    } else if (mode === "excess-inbound-drops") {
      assert.equal(H(s).quality.target, 0, ">8% inbound loss must drop");
    } else {
      assert.equal(H(s).quality.target, 1, mode + " must hold 24k");
      assert.equal(H(s).quality.cameraArbiter?.reason, "hold-handover-proved-uplink");
    }
  }
});

await check("Stage 1c Primed startup continuity: flowing startup camera holds 24k on first 5.08%/16.4% lossy-UDP RR and drops on severe video or second severe RR (udp-5-180-1)", async () => {
  for (const mode of ["first-lossy-rr", "second-severe-drops", "severe-video-50pct-drops"]) {
    const s = makeHarness(238975);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 2, delta: 8, at: s.now,
      motionIngress: { windows: 2, sent: 26, received: 24, since: s.now - 514, at: s.now - 166 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    // First tick with no feedback yet (primed camera flowing)
    await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(1, st => {
      st.bwe = 238975;
      st.remoteLoss = 13 / 256; st.remoteLost += 3; // 5.08%
      st.videoLoss = mode === "severe-video-50pct-drops" ? 128 / 256 : 42 / 256; // 50% or 16.4%
      st.concealed += 917; // 1.91%
    });
    if (mode === "severe-video-50pct-drops") {
      // Stage 1h: video RR loss caps tiers above 24k and cadence; it does not
      // decide whether the base picture survives while speech and delivery hold.
      assert.equal(H(s).quality.target, 1, "50% video loss caps quality but keeps the base picture while speech is healthy");
      assert.equal(H(s).quality.videoCapBps, 24000);
    } else if (mode === "first-lossy-rr") {
      assert.equal(H(s).quality.target, 1, "first lossy UDP RR must hold primed 24k");
      assert.equal(H(s).quality.videoCapBps, 24000);
    } else {
      assert.equal(H(s).quality.target, 1, "first RR holds");
      await s.step(1, st => { st.remoteLoss = 22 / 256; st.remoteLost += 5; st.videoLoss = 42 / 256; });
      assert.equal(H(s).quality.target, 0, "second severe RR must drop");
    }
  }
});

await check("Stage 1c No permanent tier=0 lock-out: recovering link returns across outboundLevel>0->0 with stale localLossPressure and across held sub-severe merge RR (udp-3-100-1)", async () => {
  // Part A (dir[1]): 3 vfReports accumulated under outboundLevel>0 + moderate inbound loss, then outboundLevel drops to 0 while localLossPressure is still held
  {
    const s = makeHarness(302280);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 11n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 37, received: 37, since: s.now - 750, at: s.now - 10 },
      publisherMotion: { sent: 38, received: 38, since: s.now - 750, at: s.now - 15 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.localLost = (st.localLost || 0) + 2; });
    assert.equal(H(s).quality.target, 0, "dir1 paused");
    // Step with moderate inbound loss (1/50 = 2%) and sub-severe / 0% outbound until return
    let returned = false;
    for (let i = 0; i < 8; i++) {
      await s.step(1, st => {
        st.remoteLoss = i < 2 ? 7 / 256 : 0;
        if (i < 2) st.remoteLost += 1;
        if (i < 3) st.localLost = (st.localLost || 0) + 1;
        st.videoLoss = 0;
      });
      if (H(s).quality.target >= 1) { returned = true; break; }
    }
    assert.ok(returned, "dir1 must return from tier=0 without permanent lock-out");
  }
  // Part B (dir[0]): held-merge RR (raw=10/256=3.9%, merged=13/256=5.08%) with 100% publisherMotion returns from tier=0
  {
    const s = makeHarness(318235);
    let heldPhase = false;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 16, delta: 8, at: s.now,
      publisherGeneration: 12n, publisherEpoch: 1n,
      fast: { windows: 2, sent: 14, received: 14, since: s.now - 500, at: s.now - 170 },
      publisherMotion: { sent: 19, received: 19, since: s.now - 600, at: s.now - 180 },
      merge: heldPhase ? {
        raw: 10, merged: 13, heldSerial: 4, reportSerial: 9,
        publisherGeneration: 12n, publisherEpoch: 1n, observedAt: s.now - 960,
      } : null,
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; });
    assert.equal(H(s).quality.target, 0, "dir0 paused");
    heldPhase = true;
    let returned = false;
    for (let i = 0; i < 6; i++) {
      await s.step(1, st => { st.remoteLoss = 13 / 256; st.remoteLost += 2; st.videoLoss = 0; });
      if (H(s).quality.target >= 1) { returned = true; break; }
    }
    assert.equal(returned, true, "camera recovers below 8% with confirmed delivery");
    assert.ok(H(s).audio.ewmaRemoteSpeechLoss >= 0.05 && H(s).audio.ewmaRemoteSpeechLoss < 0.08);
  }
});

await check("Stage 1c Voice step-down + 24k hold: sudden BWE drop below uplifted Opus wire steps audio to base tier while holding 24k (tcp-silent-downlink-140-2)", async () => {
  for (const mode of ["drop-to-120k-holds", "drop-to-80k-drops"]) {
    const s = makeHarness(315112);
    let dropped = false;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 18, delta: 8, at: s.now,
      publisherGeneration: 13n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 180 },
      publisherMotion: { sent: 38, received: 38, since: s.now - 750, at: s.now - 200 },
      merge: dropped ? {
        raw: 0, merged: 32, heldSerial: 6, reportSerial: 9,
        publisherGeneration: 13n, publisherEpoch: 1n, observedAt: s.now - 950,
      } : null,
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " 24k precondition");
    assert.ok(H(s).quality.audioCapBps > 24000, mode + " uplifted audio precondition");
    dropped = true;
    await s.step(2, st => {
      st.bwe = mode === "drop-to-120k-holds" ? 120759 : 80000;
      st.remoteLoss = 32 / 256; st.remoteLost += 4; st.videoLoss = 0;
    });
    if (mode === "drop-to-120k-holds") {
      assert.equal(H(s).quality.target, 1, "120k BWE must hold 24k while stepping audio down");
      assert.equal(H(s).quality.audioCapBps, 28000, "audio must step down to 28k FEC budget");
    } else {
      assert.equal(H(s).quality.videoCapBps, 16000, "80k BWE keeps slides");
    }
  }
});
await check("Stage 1d Fresh return ramp-up: tier=0 -> tier=1 is protected for one full RTCP RR interval (~1500ms) against drop/video-progress, and voiceFirstReports survives a non-severe drop right after return (udp-3-100-1)", async () => {
  const setup = async () => {
    const s = makeHarness(333705);
    s.bad = false;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 16, delta: 8, at: s.now,
      publisherGeneration: 12n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 19, received: 18, since: s.now - 700, at: s.now - 212 },
      motionIngress: { windows: 3, sent: 19, received: s.bad ? 12 : 19, since: s.now - 750, at: s.now - 201 },
      publisherMotion: { sent: 20, received: s.bad ? 12 : 19, since: s.now - 700, at: s.now - 219 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    s.pc.__ucrRecoveredPath = { at: s.now, pairId: "p", kind: "handover" };
    // Pause with a non-clean video report so the clean-video clock is stale by the return.
    await s.step(3, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 5 / 256; st.videoLost += 1; });
    assert.equal(H(s).quality.target, 0, "paused");
    for (let i = 0; i < 9 && H(s).quality.target < 1; i++) {
      await s.step(1, st => { st.remoteLoss = 10 / 256; st.remoteLost += 1; st.videoLoss = 5 / 256; });
    }
    assert.equal(H(s).quality.target, 1, "returned to tier 1");
    assert.equal(H(s).quality.videoCapBps, 24000, "returned at 24k");
    assert.ok(H(s).last.cameraRecovery.voiceFirstReports >= 3, "return proof accumulated");
    return s;
  };
  // 1 s after the return (< one 1500 ms RR interval): 7.4% speech, 1.95% video, no clean video RR yet.
  {
    const s = await setup();
    await s.step(1, st => { st.remoteLoss = 19 / 256; st.remoteLost += 3; st.videoLoss = 5 / 256; st.videoLost += 1; });
    assert.equal(H(s).quality.target, 1, "fresh return must survive its first RR interval without a clean video RR");
    assert.notEqual(H(s).quality.cameraArbiter?.reason, "video-progress");
    // Past that interval the ordinary clean video-progress rule decides again.
    await s.step(1, st => { st.remoteLoss = 19 / 256; st.remoteLost += 1; st.videoLoss = 5 / 256; });
    // Stage 1h: a missing clean video RR is video feedback, not speech harm.
    assert.equal(H(s).quality.target, 1, "after the RR interval a picture without a clean video RR stays while speech and delivery are healthy");
  }
  // Non-severe drop (outgoing motion lost) 1 s after return keeps the earned return proof.
  {
    const s = await setup();
    const proof = H(s).last.cameraRecovery.voiceFirstReports;
    s.bad = true;
    await s.step(1, st => { st.remoteLoss = 19 / 256; st.remoteLost += 3; st.videoLoss = 5 / 256; st.videoLost += 1; });
    assert.equal(H(s).quality.target, 0, "lost outgoing motion drops the fresh picture");
    assert.equal(H(s).last.cameraRecovery.voiceFirstReports, proof, "non-severe drop right after return preserves voiceFirstReports");
    s.bad=false;
    await s.step(1,st=>{st.remoteLoss=10/256;st.remoteLost+=1;st.videoLoss=5/256;st.videoLost+=1;});
    assert.equal(H(s).quality.target,1,"same intact route retains its earned return");
  }
  // The exact same loss sequence may not restore a saved return streak
  // after an owner change. It must earn new-route speech evidence.
  for(const mode of ["pair-change","gather-change","audio-sender-change","activation-change","publisher-epoch-change","camera-off-on"]){
    const s=await setup();
    const previousReceipt=s.c.ucrRtpReceipt;
    s.c.ucrRtpReceipt=(pc,now,reset)=>{
      if(reset)return null;
      const r=previousReceipt(pc,now,reset);
      if(mode==="publisher-epoch-change")r.publisherEpoch=2n;
      return r;
    };
    s.bad=true;
    if(mode==="pair-change"){
      s.pairId="new-pair";
      s.pc.__ucrRecoveredPath={at:s.now+1000,pairId:"new-pair",previousPairId:"p",kind:"handover"};
    }else if(mode==="gather-change"){
      s.c.ucrIceGather={turnHasUrls:true};
      s.pc.__ucrRecoveredPath={at:s.now+1000,pairId:"p",kind:"handover"};
    }else if(mode==="audio-sender-change"){
      const getStats=s.pc.getStats;
      s.pc.getStats=async()=>{const r=await getStats();r.get("oa").id="new-speech";return r;};
    }else if(mode==="activation-change")s.c.e2eeActivationGeneration=2;
    else if(mode==="camera-off-on"){
      let intent=false;s.c.ucrNativeCameraIntent=()=>intent;
      await s.c.window.__ucrApplyNativeCameraIntent();
      intent=true;await s.c.window.__ucrApplyNativeCameraIntent();
    }
    await s.step(1,st=>{st.remoteLoss=19/256;st.remoteLost+=3;st.videoLoss=5/256;st.videoLost+=1;});
    assert.equal(H(s).quality.target,0,mode+" must stop the picture on lost delivery");
    assert.equal(H(s).last.cameraRecovery.voiceFirstReports,0,mode+" must retire old speech proof");
    s.bad=false;
    await s.step(1,st=>{st.remoteLoss=10/256;st.remoteLost+=1;st.videoLoss=5/256;st.videoLost+=1;});
    assert.equal(H(s).last.cameraRecovery.voiceFirstReports,1,mode+" only one current independent fresh report");
    assert.equal(H(s).quality.target,0,mode+" cannot admit from one new report");
    await s.step(3,st=>{st.remoteLoss=10/256;st.remoteLost+=1;st.videoLoss=5/256;st.videoLost+=1;});
    assert.equal(H(s).quality.target,1,mode+" normal independently earned readiness still returns");
  }
  // Severe speech right after return still clears the proof.
  {
    const s = await setup();
    s.bad = true;
    await s.step(1, st => { st.remoteLoss = 30 / 256; st.remoteLost += 6; st.videoLoss = 5 / 256; st.videoLost += 1; });
    assert.equal(H(s).quality.videoCapBps, 16000, "renewed pressure reduces the recovered camera to slides");
    assert.equal(H(s).last.cameraRecovery.voiceFirstReports, 0, "severe speech clears voiceFirstReports");
  }
});

await check("Stage 1d Flowing 24k video-feedback: vRemoteLoss 12.1% with healthy speech (<5%) and delivered outgoing motion (>=92%) holds; motion <92%, speech >=5% or queue pressure still drops (udp-5-180-2)", async () => {
  for (const mode of ["delivered-holds", "motion-below-92-drops", "speech-severe-drops", "speech-6pct-drops", "queue-pressure-drops"]) {
    const s = makeHarness(232842);
    let bad = false;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 12, delta: 8, at: s.now,
      fast: { windows: 3, sent: 37, received: 35, since: s.now - 750, at: s.now - 175 },
      motionIngress: { windows: 3, sent: 37, received: bad && mode === "motion-below-92-drops" ? 30 : 35, since: s.now - 750, at: s.now - 175 },
      publisherMotion: { sent: 38, received: bad && mode === "motion-below-92-drops" ? 30 : 36, since: s.now - 750, at: s.now - 190 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(3, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(1, st => { st.remoteLoss = 13 / 256; st.remoteLost += 2; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition tier 1");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " precondition 24k");
    bad = true;
    await s.step(1, st => {
      st.remoteLoss = mode === "speech-severe-drops" ? 30 / 256 : mode === "speech-6pct-drops" ? 16 / 256 : 10 / 256; // 3.9%
      st.remoteLost += 2;
      st.videoLoss = 31 / 256; st.videoLost += 2; // 12.1%
      st.discarded += 2; // CI sample had two discarded playout packets
      st.concealed += 2200;
      if (mode === "queue-pressure-drops") st.jbMsPerTick = 400;
    });
    if (mode === "delivered-holds") {
      assert.equal(H(s).quality.target, 1, "flowing 24k holds across bare 12.1% video RR while speech and delivery are healthy");
      assert.equal(H(s).quality.videoCapBps, 24000, "stays at 24k");
    } else if (mode === "speech-6pct-drops") {
      // Stage 1h: 6.25% is below the 8% remote-speech bound of speechCarriesBase.
      assert.equal(H(s).quality.target, 1, "6.25% speech with healthy playout and delivery keeps the base picture");
    } else {
      assert.equal(H(s).quality.target, 0, mode);
    }
  }
});

await check("Stage 1e boundForVerification preserves camera ownership (no arb=drop:camera-owner) while capping at 24k until pathReady", async () => {
  const s = makeHarness(350000);
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(4, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.ok(H(s).quality.target >= 1, "camera active before restart");
  // Enter ICE restart verification and bound camera to 24k via boundForVerification=true.
  const attempt = { ice: true, phase: "verify" };
  s.c.restarting = attempt;
  const bounded = await s.c.window.__ucrApplyNativeCameraIntent(attempt, false, true);
  assert.equal(bounded, true, "boundForVerification applied 24k bound");
  assert.equal(H(s).quality.videoCapBps, 24000, "bounded to 24k during verification");
  // Leave verification with historic outbound pressure still active (pathReady=false):
  // camera ownership must be preserved so it holds 24k instead of arb=drop:camera-owner,
  // and must not jump above 24k before pathReady.
  s.c.restarting = false;
  await s.step(1, st => { st.remoteLoss = 0.02; st.remoteLost += 1; st.videoLoss = 0; });
  assert.equal(H(s).quality.target, 1, "camera ownership preserved across boundForVerification");
  assert.equal(H(s).quality.videoCapBps, 24000, "stays capped at 24k before pathReady");
  assert.notEqual(H(s).quality.cameraArbiter?.reason, "camera-owner", "must not drop with camera-owner");
  // Once pathReady is satisfied (clean reports + outboundLevel === 0), normal operation continues.
  await s.step(5, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.ok(H(s).quality.target >= 1, "healthy link keeps camera after pathReady");
});

await check("Stage 1e verified path switch resets retired-path 6s outboundLevel hold timers while fresh severe loss on new route still drops", async () => {
  const s = makeHarness(350000);
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(3, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.equal(H(s).quality.target, 1, "precondition tier 1");
  // Arm the 6-second severe outbound loss hold on the retired route.
  await s.step(1, st => { st.remoteLoss = 0.15; st.remoteLost += 8; st.videoLoss = 0; });
  assert.equal(H(s).audio.outboundLossLevel, 4, "retired route armed 6s severe hold");
  assert.equal(H(s).audio.outboundLossPressure, true, "retired route pressure active");
  // Verified path switch to a different candidate pair clears retired-path hold timers.
  s.pc.__ucrRecoveredPath = { at: s.now, pairId: "p", previousPairId: "retired-pair", kind: "handover" };
  await s.step(1, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.equal(H(s).audio.outboundLossLevel, 0, "retired-path 6s hold cleared on verified path switch");
  assert.equal(H(s).audio.outboundLossPressure, false, "no stale outbound pressure on healthy new route");
  assert.ok(H(s).quality.target >= 1, "healthy new route keeps the camera");
  // Fresh severe loss on the NEW route must still arm protection and drop the camera.
  await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; });
  assert.equal(H(s).audio.outboundLossLevel, 4, "fresh severe loss on new route arms hold");
  assert.equal(H(s).audio.outboundLossPressure, true, "fresh pressure active on new route");
  assert.equal(H(s).quality.target, 0, "fresh severe loss on new route drops camera");
});

await check("Stage 1g Primed startup base picture: vRemoteLoss 19.9% + aRemoteLoss 5.08% with 2 NetEq discards but 1.59% concealment stays tier=1 24k; severe speech, concealment >=10% or no BWE reserve still drops (udp-5-180-1)", async () => {
  for (const mode of ["ci-sample-holds", "severe-speech-drops", "concealment-drops", "low-bwe-drops", "discards-with-concealment-drops","measured-publisher-deficit"]) {
    const s = makeHarness(238975);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 2, delta: 8, at: s.now,
      publisherMotion: mode==="measured-publisher-deficit"?{sent:25,received:20,since:s.now-500,at:s.now-180}:null,
      fast: { windows: 2, sent: 25, received: 24, since: s.now - 500, at: s.now - 180 },
      motionIngress: { windows: 2, sent: 25, received: 24, since: s.now - 500, at: s.now - 180 },
      motionSample: { sent: 12, received: 11, since: s.now - 500, at: s.now - 180 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(1, st => {
      st.bwe = mode === "low-bwe-drops" ? 60000 : 238780;
      st.remoteLoss = mode === "severe-speech-drops" ? 30 / 256 : 13 / 256; st.remoteLost += 3;
      st.videoLoss = 51 / 256; st.videoLost += 1;
      st.concealed += mode === "concealment-drops" ? 5800 : mode === "discards-with-concealment-drops" ? 2400 : 763;
      st.discarded += 2;
    });
    if (mode === "ci-sample-holds") {
      assert.equal(H(s).quality.target, 1, "primed startup keeps 24k on sparse 19.9% video RR and 5.08% speech RR");
      assert.equal(H(s).quality.videoCapBps, 24000, "stays at 24k");
    } else if (mode === "discards-with-concealment-drops") {
      // Stage 1h: NetEq discards are not speech harm while concealment is below 10%.
      assert.equal(H(s).quality.target, 1, "discards with 5% concealment keep the base picture");
    } else if (mode === "severe-speech-drops") {
      // Stage 1h: one 11.7% report with 24/25 (>=95%) delivery is the single
      // proved 8-12% spike; speech >=12% or an unproved spike still drops.
      assert.equal(H(s).quality.target, 1, "single 11.7% spike with >=95% delivery keeps the base picture");
    } else if (mode === "concealment-drops") {
      // First NetEq window after playout becomes fresh may hold the already
      // encoding startup camera. A second window that still has concealment
      // >=10% confirms the harm and drops with local-speech.
      assert.equal(H(s).quality.target, 1, "first startup concealment window holds the encoding camera");
      await s.step(1, st => {
        st.bwe = 238780;
        st.remoteLoss = 13 / 256; st.remoteLost += 3;
        st.videoLoss = 51 / 256; st.videoLost += 1;
        st.concealed += 5800;
        st.discarded += 2;
      });
      assert.equal(H(s).quality.target, 0, "second startup concealment window drops");
      assert.equal(H(s).quality.cameraArbiter?.reason, "local-speech");
    } else {
      assert.equal(H(s).quality.target, 0, mode);
    }
  }
});

await check("Stage 1g tier=0 re-admission on steady 5% loss: oscillating 3.9-6.25% speech with healthy playout and >=92% SFU delivery returns to 24k and stays; >=8% speech, lost delivery, queue or concealment keep tier=0 (udp-5-180-2)", async () => {
  const osc = [10 / 256, 15 / 256, 11 / 256, 16 / 256, 11 / 256, 10 / 256, 15 / 256, 11 / 256, 16 / 256, 11 / 256, 10 / 256, 15 / 256];
  for (const mode of ["steady-5pct-returns", "consent-check-returns", "severe-8pct-stays", "delivery-below-92-stays", "queue-stays", "concealment-stays"]) {
    const s = makeHarness(320000);
    let repairAt = 0;
    const bad = mode === "delivery-below-92-stays";
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 12, delta: 8, at: s.now, publisherGeneration: 3n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 37, received: bad ? 30 : 36, since: Math.max(repairAt, s.now - 750), at: s.now - 168 },
      publisherMotion: { sent: 38, received: bad ? 30 : 36, since: Math.max(repairAt, s.now - 750), at: s.now - 184 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(3, st => { st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 2400; });
    repairAt = s.now + 500;
    s.pc.__ucrRecoveredPath = { at: repairAt, pairId: "p", kind: "handover" };
    await s.step(1, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; st.concealed += 2900; st.localLost = (st.localLost || 0) + 4; });
    assert.equal(H(s).quality.target, 0, mode + " paused by severe loss");
    const seq = mode === "severe-8pct-stays" ? Array(12).fill(22 / 256) : osc;
    const seen = [];
    for (let i = 0; i < seq.length; i++) {
      await s.step(1, st => {
        st.remoteLoss = seq[i]; st.remoteLost += 3; st.videoLoss = 0;
        st.concealed += mode === "concealment-stays" ? 6000 : 2900;
        st.localLost = (st.localLost || 0) + 3;
        st.pair = mode === "consent-check-returns" && i % 3 === 2 ? "in-progress" : "succeeded";
        if (mode === "queue-stays") st.jbMsPerTick = 400;
      });
      seen.push(H(s).quality.target);
    }
    if (mode === "steady-5pct-returns" || mode === "consent-check-returns") {
      const first = seen.indexOf(1);
      assert.ok(first >= 0 && first <= 11, mode + " must re-admit 24k within bounded time, got " + seen.join(","));
      assert.ok(seen.slice(first).every(t => t === 1), mode + " must stay at 24k after re-admission, got " + seen.join(","));
      assert.equal(H(s).quality.videoCapBps, 24000, mode + " re-admitted at 24k");
    } else {
      assert.ok(seen.every(t => t === 0), mode + " must stay audio-only, got " + seen.join(","));
    }
  }
});

await check("Stage 1h udp-5-180-1: disc=4, concealment 5.98%, video 24.6%, speech 5.08%, SFU 24/25, BWE 241k holds tier=1 24k on the first RR and survives the echoed 5.08% report; real speech harm still drops with an honest reason", async () => {
  async function sample(mode) {
    const s = makeHarness(238975);
    const del = mode === "delivery-below-92" ? 20 : mode === "speech-9pct-unproved" ? 23 : 24;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 1, delta: 8, at: s.now,
      fast: mode === "no-delivery" ? null : { windows: 2, sent: 25, received: del, since: s.now - 500, at: s.now - 180 },
      motionIngress: mode === "no-delivery" ? null : { windows: 2, sent: 25, received: del, since: s.now - 500, at: s.now - 180 },
      ...(mode === "no-delivery" ? {} : { publisherMotion: { sent: 25, received: del, since: s.now - 500, at: s.now - 180 } }),
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
    if (mode === "wrong-pair") s.pc.__ucrRecoveredPath = { at: s.now, pairId: "old", kind: "handover" };
    await s.step(1, st => {
      st.bwe = mode === "low-bwe" ? 60000 : 241099;
      st.remoteLoss = mode === "speech-9pct-unproved" ? 23 / 256 : mode === "speech-13pct" ? 34 / 256 : 13 / 256;
      st.remoteLost += 3;
      st.videoLoss = 63 / 256; st.videoLost += 1;
      st.concealed += mode === "concealment-10" ? 5200 : 2870;
      st.discarded += 4;
      if (mode === "queue") st.jbMsPerTick = 400;
      if (mode === "stale-playout" || mode === "silent-downlink") { st.samples -= 48000; st.jbEmitted -= 48000; }
    });
    const first = H(s);
    const tick1 = { target: first.quality.target, cap: first.quality.videoCapBps, arb: first.quality.cameraArbiter, conc: first.neteq?.last?.concealedPct, disc: first.neteq?.last?.discarded, play: first.audio.freshPlayout };
    await s.step(1, st => {
      st.bwe = mode === "low-bwe" ? 60000 : 241099;
      if (mode === "second-severe") { st.remoteLoss = 23 / 256; st.remoteLost += 3; }
      if (mode === "silent-downlink") { st.samples -= 48000; st.jbEmitted -= 48000; }
      if (mode === "concealment-10") st.concealed += 5200;
    });
    const second = H(s);
    return { tick1, tick2: { target: second.quality.target, cap: second.quality.videoCapBps, arb: second.quality.cameraArbiter, fb: second.last?.cameraRecovery?.feedback } };
  }
  const ci = await sample("ci");
  assert.equal(ci.tick1.disc, 4, "CI sample has 4 NetEq discards");
  assert.ok(Math.abs(ci.tick1.conc - 5.98) < 0.05, "CI concealment is 5.98%, got " + ci.tick1.conc);
  assert.equal(ci.tick1.play, true, "CI playout is fresh");
  assert.equal(ci.tick1.target, 1, "udp-5-180-1 holds tier=1 on the first RR");
  assert.equal(ci.tick1.cap, 24000, "udp-5-180-1 stays at 24k");
  assert.equal(ci.tick1.arb?.speechCarriesBase, true);
  assert.equal(ci.tick1.arb?.existingCamera, true);
  assert.notEqual(ci.tick1.arb?.reason, "camera-owner");
  assert.equal(ci.tick2.fb, "echo", "tick 2 is the echoed 5.08% report");
  assert.equal(ci.tick2.target, 1, "echoed 5.08% report does not drop the held base camera");
  assert.equal(ci.tick2.cap, 24000);

  const harm = {
    "concealment-10": "local-speech",
    "speech-9pct-unproved": "remote-speech",
    "speech-13pct": "remote-speech",
    "queue": "local-speech",
    "stale-playout": "local-speech",
    "delivery-below-92": "motion-sample",
    "no-delivery": "motion-sample",
    "low-bwe": "wire-reserve",
  };
  for (const [mode, reason] of Object.entries(harm)) {
    const r = await sample(mode);
    if (mode === "concealment-10") {
      assert.equal(r.tick1.target, 1, "first startup concealment window holds the encoding camera");
      assert.equal(r.tick2.target, 0, "second concealment window drops the base camera");
      assert.equal(r.tick2.arb?.reason, "local-speech", "second window records local-speech, got " + r.tick2.arb?.reason);
      assert.notEqual(r.tick2.arb?.reason, "camera-owner", "second window must not be masked as camera-owner");
      continue;
    }
    assert.equal(r.tick1.target, 0, mode + " drops the base camera");
    assert.equal(r.tick1.arb?.reason, reason, mode + " records the real veto, got " + r.tick1.arb?.reason);
    assert.notEqual(r.tick1.arb?.reason, "camera-owner", mode + " must not be masked as camera-owner");
    assert.equal(r.tick2.target, 0, mode + " stays audio-only on the next tick");
    assert.notEqual(r.tick2.arb?.reason, "camera-owner", mode + " next tick must not be masked as camera-owner");
  }
  const second = await sample("second-severe");
  assert.equal(second.tick1.target, 1, "single proved 9% spike may hold");
  assert.equal(second.tick2.target, 1, "fresh SFU delivery supports a second spike while EWMA stays below 8%");
  assert.notEqual(second.tick2.arb?.action, "drop");
  const silent = await sample("silent-downlink");
  assert.equal(silent.tick1.target, 0, "silent downlink drops the base camera");
  assert.notEqual(silent.tick1.arb?.reason, "camera-owner");
  assert.equal(silent.tick2.target, 0, "continued silence keeps the camera off");
  const wrong = await sample("wrong-pair");
  assert.equal(wrong.tick1.target, 0, "wrong-pair repair keeps the camera off");
  assert.notEqual(wrong.tick1.arb?.reason, "camera-owner", "wrong-pair reason " + wrong.tick1.arb?.reason);
});


await check("Fix A udp-5-180-1: GCC BWE dip (329k->92k) keeps a moving camera in slide mode; starting/returning or severe collapse drops immediately", async () => {
  // 1. Existing motion switches to slides on a narrow link. The base
  // wire veto requires three healthy-speech shortage windows, not two.
  const s = makeHarness(329350);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: s.now,
    publisherMotion: { windows: 3, sent: 41, received: 39, since: s.now - 700, at: s.now - 180 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await s.step(1, st => { st.bwe = 329350; st.remoteLoss = 14 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2800; });
  assert.equal(H(s).quality.target, 1, "active 24k established");
  assert.equal(H(s).quality.videoCapBps, 24000);
  // Single-tick GCC dip to 92.2k with healthy speech -> keep tier=1 at 2 fps
  await s.step(1, st => { st.bwe = 92228; st.remoteLoss = 15 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2900; });
  assert.equal(H(s).quality.target, 1, "single-tick GCC BWE dip keeps camera active");
  assert.equal(H(s).quality.videoCapBps, 16000);
  assert.equal(H(s).quality.videoFps, 2, "BWE dip switches to slides");
  await s.step(1, st => { st.bwe = 92228; st.remoteLoss = 15 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2900; });
  assert.equal(H(s).quality.target, 1, "healthy audio keeps the slide active");
  assert.equal(H(s).quality.cameraArbiter?.wireRawOk,false);
  assert.equal(H(s).quality.cameraArbiter?.wireLowTicks,2);
  assert.equal(H(s).quality.cameraArbiter?.baseVeto,null,"second window retains the proved floor");
  await s.step(1, st => { st.bwe = 92228; st.remoteLoss = 15 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2900; });
  assert.equal(H(s).quality.cameraArbiter?.wireLowTicks,3);
  assert.equal(H(s).quality.cameraArbiter?.baseVeto, "wire-reserve", "honest sustained wire-reserve veto");
  assert.equal(H(s).quality.videoCapBps,16000,"only existing slides remain");

  // 2. Starting from null/tier=0 with low BWE (92k) vetoes immediately
  const sStart = makeHarness(92228);
  sStart.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: sStart.now,
    publisherMotion: { windows: 3, sent: 41, received: 39, since: sStart.now - 700, at: sStart.now - 180 },
  });
  await sStart.c.window.__ucrApplyNativeCameraIntent(null, true);
  await sStart.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await sStart.step(1, st => { st.bwe = 92228; st.remoteLoss = 15 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2900; });
  assert.equal(H(sStart).quality.target, 0, "low BWE at startup must veto immediately");
  assert.equal(H(sStart).quality.cameraArbiter?.baseVeto, "wire-reserve");

  // 3. Severe link collapse (30k) drops active 24k immediately on tick 1
  const sCollapse = makeHarness(329350);
  sCollapse.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: sCollapse.now,
    publisherMotion: { windows: 3, sent: 41, received: 39, since: sCollapse.now - 700, at: sCollapse.now - 180 },
  });
  await sCollapse.c.window.__ucrApplyNativeCameraIntent(null, true);
  await sCollapse.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await sCollapse.step(1, st => { st.bwe = 329350; st.remoteLoss = 14 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2800; });
  assert.equal(H(sCollapse).quality.target, 1);
  await sCollapse.step(1, st => { st.bwe = 30000; st.remoteLoss = 15 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2900; });
  assert.equal(H(sCollapse).quality.target, 0, "severe BWE collapse drops immediately");
  assert.equal(H(sCollapse).quality.cameraArbiter?.baseVeto, "wire-reserve");
});

await check("Fix B2 udp-5-180-2: bounded 8-10 fps cadence at tier=1/24k under 5% speech loss when speechCarriesBase + BWE headroom hold, and clean fallback to 5 fps when BWE is tight", async () => {
  const s = makeHarness(270000);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: s.now,
    publisherMotion: { windows: 3, sent: 39, received: 38, since: s.now - 700, at: s.now - 180 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await s.step(1, st => { st.bwe = 270000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2600; });
  assert.equal(H(s).quality.target, 1);
  assert.equal(H(s).quality.videoCapBps, 24000);
  assert.ok(H(s).quality.videoFps >= 8 && H(s).quality.videoFps <= 10, "expected 8-10 fps at 270k BWE, got " + H(s).quality.videoFps);
  // Tight BWE (~160k: fits voice+24k reserve but zero extra framing headroom) -> clean fallback to 5 fps
  await s.step(1, st => { st.bwe = 160000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 2600; });
  assert.equal(H(s).quality.target, 1);
  assert.equal(H(s).quality.videoFps, 5, "tight BWE falls back to 5 fps, got " + H(s).quality.videoFps);
});

await check("Startup local-speech: first NetEq window after playout holds 15.99% concealment; second window drops; steady-state also requires two moderate windows", async () => {
  const start = async () => {
    const s = makeHarness(250000);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 2, delta: 8, at: s.now,
      publisherMotion: { windows: 3, sent: 39, received: 38, since: s.now - 700, at: s.now - 180 },
      motionIngress: { windows: 2, sent: 25, received: 24, since: s.now - 500, at: s.now - 180 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
    return s;
  };
  const lossy = st => { st.bwe = 250000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; };
  const s = await start();
  await s.step(1, st => { lossy(st); st.concealed += Math.round(0.1599 * 48000); });
  assert.equal(s.cameraActive, true, "first startup window keeps the encoding camera");
  assert.equal(H(s).quality.target, 1, "first startup concealment window holds tier=1");
  assert.equal(H(s).quality.videoCapBps, 24000);
  assert.ok(Math.abs(H(s).neteq.last.concealedPct - 15.99) < 0.05, "conc " + H(s).neteq.last.concealedPct);
  await s.step(1, st => { lossy(st); st.concealed += Math.round(0.1599 * 48000); });
  assert.equal(H(s).quality.target, 0, "second window confirming concealment >=10% drops");
  assert.equal(H(s).quality.cameraArbiter?.reason, "local-speech");

  const steady = await start();
  await steady.step(2, st => { lossy(st); st.concealed += 200; });
  assert.equal(H(steady).quality.target, 1, "healthy startup reaches tier=1");
  await steady.step(1, st => { lossy(st); st.concealed += 6000; });
  assert.equal(H(steady).quality.cameraArbiter.signals.localAudioHealthy,true);
  assert.equal(H(steady).quality.target, 1, "one steady-state buffer adjustment preserves the base");
  await steady.step(1, st => { lossy(st); st.concealed += 6000; });
  assert.equal(H(steady).quality.cameraArbiter.signals.localAudioHealthy,false);
  assert.equal(H(steady).quality.target, 0, "second consecutive moderate window drops");
  assert.equal(H(steady).quality.cameraArbiter?.baseVeto, "local-speech");
});

await check("Fix B2 outboundLevel===0 and decision-context: active tier=1/24k keeps bounded 8-10 fps when speech is healthy and BWE has framing headroom, and falls back to 5 fps when BWE is tight", async () => {
  const s = makeHarness(220000);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: s.now,
    publisherMotion: { windows: 3, sent: 39, received: 38, since: s.now - 700, at: s.now - 180 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await s.step(2, st => { st.bwe = 220000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 300; });
  assert.equal(H(s).quality.target, 1);
  assert.equal(H(s).quality.videoCapBps, 24000);
  assert.ok(H(s).quality.videoFps >= 8 && H(s).quality.videoFps <= 10, "bounded cadence at 24k, got " + H(s).quality.videoFps);
  await s.step(1, st => { st.bwe = 175000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 200; });
  assert.equal(H(s).quality.videoCapBps, 24000);
  assert.equal(H(s).quality.videoFps, 5, "tight BWE falls back to 5 fps, got " + H(s).quality.videoFps);
});

await check("R18 a hidden page pauses the running camera while retaining diagnostic vetoes", async () => {
  const start = async () => {
    const s = makeHarness(250000);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 2, delta: 8, at: s.now,
      publisherMotion: { windows: 3, sent: 39, received: 38, since: s.now - 700, at: s.now - 180 },
      motionIngress: { windows: 2, sent: 25, received: 24, since: s.now - 500, at: s.now - 180 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
    await s.step(2, st => { st.bwe = 250000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 200; });
    assert.equal(H(s).quality.target, 1, "precondition tier=1");
    // Outbound speech loss raises outboundLevel, then reports go clean again
    // while the 6 s outbound hold keeps outboundLevel >= 1.
    await s.step(1, st => { st.bwe = 250000; st.remoteLoss = 13 / 256; st.remoteLost += 3; st.videoLoss = 0; st.concealed += 200; });
    return s;
  };
  const s = await start();
  s.c.document.hidden = true;
  await s.step(1, st => { st.bwe = 250000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 200; });
  const h = H(s);
  assert.ok(h.audio.outboundLossLevel >= 1, "outboundLevel>=1, got " + h.audio.outboundLossLevel);
  assert.equal(h.quality.cameraArbiter?.baseVeto, "decision-context");
  assert.ok(h.quality.cameraArbiter.decisionContextReason.includes("documentHidden"), "sub-reason logged");
  assert.equal(h.quality.target, 0, "visibility takes priority over a retention allowance");
  assert.equal(h.quality.videoCapBps, 0);
  assert.equal(h.quality.deviceGuard, "pocket-hidden-audio-only");
  s.c.document.hidden = false;

  const vis = await start();
  await vis.step(1, st => { st.bwe = 250000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 6000; });
  const local = await start();
  local.c.document.hidden = true;
  await local.step(1, st => { st.bwe = 250000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 9600; });
  assert.equal(H(local).quality.target, 0, "local-speech still drops under decision-context");

  const remote = await start();
  remote.c.document.hidden = true;
  await remote.step(1, st => { st.bwe = 250000; st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0; st.concealed += 200; });
  assert.equal(H(remote).quality.target, 0, "remote-speech still drops under decision-context");

  const route = await start();
  route.c.document.hidden = true;
  await route.step(1, st => { st.bwe = 250000; st.dtls = "connecting"; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 200; });
  assert.equal(H(route).quality.target, 0, "route-owner still drops under decision-context");
  assert.equal(H(route).quality.cameraArbiter?.baseVeto, "route-owner");

  const wire = await start();
  wire.c.document.hidden = true;
  await wire.step(2, st => { st.bwe = 30000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 200; });
  assert.equal(H(wire).quality.target, 0, "wire-reserve still drops under decision-context");

  const paused = await start();
  await paused.step(2, st => { st.bwe = 250000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 6000; });
  assert.equal(H(paused).quality.target, 0, "precondition paused by local-speech");
  paused.c.document.hidden = true;
  await paused.step(1, st => { st.bwe = 250000; st.remoteLoss = 0; st.videoLoss = 0; st.concealed += 200; });
  assert.equal(H(paused).quality.target, 0, "decision-context never unpauses a paused camera");
  assert.equal(H(paused).quality.cameraArbiter?.decisionContextHold, false);
});

async function flowingCamera() {
  const s = makeHarness(329350);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: s.now,
    publisherMotion: { windows: 3, sent: 41, received: 41, since: s.now - 700, at: s.now - 180 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; });
  await s.step(4, st => { st.bwe = 329350; });
  assert.equal(H(s).quality.target, 1);
  assert.equal(s.cameraActive, true);
  return s;
}

await check("clean feedback cannot disable the single-window base hold", async () => {
  for (const bwe of [97525, 105000, 120000]) {
    for (const lost of [3, 0]) {
      const s = await flowingCamera();
      await s.step(1, st => {
        st.bwe = bwe;
        st.remoteLoss = lost ? 15 / 256 : 0;
        st.remoteLost += lost;
      });
      assert.equal(s.cameraActive, true, 'disabled at BWE=' + bwe + ', lost=' + lost);
      assert.equal(H(s).quality.videoCapBps, bwe<=110000?16000:24000);
      assert.equal(H(s).quality.cameraArbiter.speechCarriesBase, true);
      if (!lost) assert.equal(H(s).quality.cameraArbiter.action, "hold");
    }
  }
});

await check("a transient BWE dip followed by 160k never enters the 30/60 second probe cycle", async () => {
  const s = await flowingCamera();
  await s.step(1, st => { st.bwe = 97525; });
  for (let second = 1; second <= 110; second++) {
    await s.step(1, st => { st.bwe = 160000; });
    assert.equal(s.cameraActive, true, 'camera off at second ' + second);
    assert.equal(H(s).quality.videoCapBps, 24000);
    assert.equal(H(s).quality.videoProbe, false);
  }
});

await check("sustained shortage stops video; only fresh same-path proof restores the 24k floor", async () => {
  for (const mode of ["healthy", "stale", "queue", "missing", "foreign", "too-low", "loss"]) {
    const s = await flowingCamera();
    await s.step(3, st => { st.bwe = 49000; });
    assert.equal(s.cameraActive, false, "sustained shortage must stop camera");
    if (mode === "missing") s.c.ucrRtpReceipt = () => null;
    if (mode === "foreign") s.pc.getSenders()[1].track = { ...s.camera };
    if (mode === "stale") s.reportTimestamp = s.now;
    await s.step(3, st => {
      st.bwe = mode === "too-low" ? 140000 : 160000;
      if (mode === "queue") st.jbMsPerTick = 400;
      if (mode === "loss") { st.remoteLoss = .2; st.remoteLost += 10; }
    });
    assert.equal(s.cameraActive, false, mode + ": premature admission");
    await s.step(2);
    assert.equal(s.cameraActive, mode === "healthy", mode);
    if (mode === "healthy") {
      assert.equal(H(s).quality.videoCapBps, 24000);
      assert.equal(H(s).quality.videoProbe, false);
    }
  }
});

await check("primed camera survives one receipt boundary while the aggregate rebuilds", async () => {
  for (const mode of ["boundary", "missing", "stale", "surplus", "deficit", "slow",
    "low", "harm", "video", "speech", "cached", "contradicted", "repaired"]) {
    const s = makeHarness(286910);
    let sample;
    s.c.ucrRtpReceipt = () => ({
      version: 6, flowing: 1, delta: 13, at: s.now, motionSample: sample,
      ...(mode === "contradicted" ? { motionIngress: { windows: 2, sent: 25, received: 18, since: s.now - 650, at: s.now - 100 } } : {}),
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; });
    await s.step(1, st => {
      if (mode === "repaired") s.pc.__ucrRecoveredPath = { pairId: "p", at: s.now - 750 };
      st.bwe = mode === "low" ? 85000 : 286910;
      st.remoteLoss = mode === "speech" ? .13 : 7 / 256;
      st.remoteLost += 1;
      st.videoLoss = mode === "video" ? .3 : 10 / 256;
      st.videoLost += 1;
      if (mode === "harm") st.concealed += 3500;
      if (mode === "cached") st.reportTimestamp = s.now - 1000;
      if (mode !== "missing") {
        const at = s.now - (mode === "stale" ? 451 : 221);
        sample = { at, since: at - (mode === "slow" ? 500 : 250), sent: 12,
          received: mode === "surplus" ? 14 : mode === "deficit" ? 11 : 13 };
      }
    });
    const q = H(s).quality;
    const held = q.cameraArbiter?.reason === "hold-primed-boundary";
    assert.equal(held, mode === "boundary", mode + ": " + JSON.stringify(q.cameraArbiter));
    if (held) {
      assert.equal(s.cameraActive, true);
      assert.equal(q.videoCapBps, 24000);
      assert.equal(q.cameraArbiter.speechCarriesBase, false);
      await s.step(1, st => { st.remoteLost++; sample.at += 1000; sample.since += 1000; });
      assert.notEqual(H(s).quality.cameraArbiter.reason, "hold-primed-boundary");
    }
  }
});
await check("primed V6 startup uses timely directional evidence for one incomplete window", async () => {
  for (const mode of ["live", "missing", "old", "short", "deficit", "severe", "queue", "concealed", "discard", "downlink", "video"]) {
    const s = makeHarness(249155);
    s.c.ucrRtpReceipt = () => ({
      version: 6, flowing: 1, at: s.now,
      directional: mode === "missing" ? null : { serial: 5, fraction: mode === "downlink" ? 25 : 10,
        observedAt: s.now - (mode === "old" ? 800 : 249), receivedAt: s.now - 153 },
      motionSample: { sent: mode === "short" ? 9 : 14, received: mode === "short" ? 8 : mode === "deficit" ? 11 : 12,
        since: s.now - 423, at: s.now - 153 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; });
    const sample = st => {
      st.bwe = 249155;
      st.remoteLoss = mode === "severe" ? 21 / 256 : 14 / 256;
      st.remoteLost += 3;
      st.videoLoss = mode === "video" ? .1 : 0;
      st.concealed += mode === "concealed" ? 5100 : 3552;
      st.discarded = mode === "discard" ? 8 : 4;
      if (mode === "queue") st.jbMsPerTick = 400;
    };
    await s.step(1, sample);
    const q = H(s).quality;
    assert.equal(q.cameraArbiter.reason === "hold-primed-direction", mode === "live", mode + JSON.stringify(q.cameraArbiter));
    if (mode === "live") {
      assert.equal(q.videoCapBps, 24000);
      assert.equal(q.cameraArbiter.speechCarriesBase, false);
      await s.step(1, sample);
      assert.notEqual(q.cameraArbiter.reason, "hold-primed-direction");
    }
  }
});
await check("a fresh matched SFU report bridges one missing short window, never adverse delivery", async () => {
  for (const mode of ["live", "replay", "old", "epoch", "flat", "mismatch", "deficit", "queue", "loss"]) {
    const s = makeHarness(303086);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    const q = H(s).quality;
    assert.equal(q.videoCapBps, 24000);
    const at = s.now + 1000;
    s.c.ucrRtpReceipt = () => ({
      publisherGeneration: 7n, publisherEpoch: 2n, flowing: mode === "flat" ? 0 : 1,
      delta: 45, sent: 48, at: s.now - 200,
      motionSample: mode === "deficit" ? {sent: 14, received: 7, at: s.now, since: s.now-290} : null,
      merge: {raw: 5, merged: mode === "mismatch" ? 12 : 11, heldSerial: 8, reportSerial: 9,
        publisherGeneration: 7n, publisherEpoch: mode === "epoch" ? 1n : 2n,
        observedAt: (mode === "replay" ? s.now : at) - (mode === "old" ? 1600 : 932)},
    });
    const apply = st => {
      st.remoteLoss = 11 / 256; st.remoteLost += 2; st.videoLoss = 14 / 256; st.videoLost += 1;
      st.localLost += 3; st.concealed += mode === "loss" ? 5200 : 2450;
      if (mode === "queue") st.jbMsPerTick = 500;
    };
    await s.step(1, apply);
    const keep = mode === "live" || mode === "replay";
    assert.equal(q.cameraArbiter.reason === "hold-report-gap", keep, mode + JSON.stringify(q.cameraArbiter));
    if (keep) {
      assert.equal(q.videoCapBps, 24000);
      assert.equal(q.cameraArbiter.speechCarriesBase, false);
      await s.step(1, apply);
      assert.notEqual(q.cameraArbiter.reason, "hold-report-gap");
    }
  }
});
await check("moderate video loss keeps the bounded frame cadence with fresh speech evidence", async () => {
  const s = makeHarness(295764);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 3, at: s.now,
    publisherMotion: {sent: 38, received: 36, since: s.now - 850, at: s.now - 187},
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; });
  await s.step(4, (st,i) => {
    st.bwe = 295764;
    st.remoteLoss = [12,15,12,11][i] / 256;
    st.remoteLost += 2;
    st.videoLoss = [0,9,14,19][i] / 256;
    st.videoLost += i ? 1 : 0;
    st.localLost += 3;
    st.concealed += 2550;
  });
  const q = H(s).quality;
  assert.equal(q.cameraArbiter.speechCarriesBase, true);
  assert.equal(q.videoCapBps, 24000);
  assert.equal(q.videoFps, 10);
  await s.step(1, st => { st.videoLoss = .15; st.videoLost += 2; });
  assert.ok(q.videoFps <= 5, "high loss ends the cadence allowance");
});
await check("R16: sparse startup RR retains bounded motion only with complete publisher delivery",async()=>{
  for(const mode of ["live","moderate","short","deficit","stale","two-loss","speech","concealment","boundary","narrow","queue"]){
    const s=makeHarness(236532);
    s.c.ucrRtpReceipt=()=>({
      version:7,flowing:1,at:s.now,
      fast:{windows:2,sent:25,received:mode==="two-loss"?23:24,since:s.now-675,at:s.now-174},
      publisherMotion:{sent:mode==="short"?15:37,received:mode==="short"?15:mode==="deficit"?36:37,
        since:s.now-960,at:s.now-(mode==="stale"?600:210)},
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{st.bwe=NaN;});
    await s.step(1,st=>{
      st.bwe=mode==="narrow"?180000:236532;
      st.remoteLoss=mode==="speech"?21/256:13/256;st.remoteLost+=3;
      st.videoLoss=85/256;st.videoLost+=1;
      st.aIn+=2;st.localLost=-1;
      st.discarded=mode==="moderate"?3:2;
      st.concealed+=mode==="concealment"?5400:mode==="boundary"?3840:mode==="moderate"?2621:754;
      if(mode==="queue")st.jbMsPerTick=320;
    });
    const h=H(s);
    if(mode==="live"||mode==="moderate"){
      assert.equal(h.voice.ptime,20);
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.quality.videoFps,8,JSON.stringify(h.quality.cameraArbiter));
    }else assert.ok(!h.quality.videoFps||h.quality.videoFps<=5,mode);
  }
});
await check("first NetEq startup adjustment keeps the already-admitted 24k picture moving on a proved path", async () => {
  for (const mode of ["live", "stale", "stale-fast", "missing-publisher", "wrong-window", "deficit", "short", "speech", "video", "queue", "concealment", "discards", "positive-receive-loss", "narrow", "second", "foreign"]) {
    const s = makeHarness(239039);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 1, at: s.now,
      fast: {windows: 2, sent: 25, received: 24, since: s.now - 675, at: s.now - (mode === "stale-fast" ? 600 : 178)},
      motionIngress: {windows: 2, sent: 25, received: 24, since: s.now - 675, at: s.now - (mode === "stale-fast" ? 600 : 178)},
      publisherMotion: mode === "missing-publisher" ? null : {sent: mode === "short" ? 15 : 38, received: mode === "short" ? 15 : mode === "deficit" ? 34 : 37,
        since: s.now - (mode === "wrong-window" ? 500 : 960), at: s.now - (mode === "stale" ? 600 : 178)},
      downlink: {fraction: 4, at: s.now - 255}
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; });
    const bad = st => {
      st.bwe = mode === "narrow" ? 165000 : 239039;
      st.remoteLoss = mode === "speech" ? 21/256 : 13/256; st.remoteLost += 3;
      st.videoLoss = mode === "video" ? 0.15 : 0;
      st.aIn -= 1; st.localLost = mode === "positive-receive-loss" ? 2 : -1;
      st.discarded += mode === "discards" ? 5 : 2;
      st.concealed += Math.round((mode === "concealment" ? 0.21 : 0.1456) * 48000);
      if (mode === "queue") st.jbMsPerTick = 350;
      if (mode === "foreign") s.pc.getSenders()[1].track = {kind: "video", enabled: true, readyState: "live"};
    };
    await s.step(1, bad);
    const h = H(s), q = h.quality;
    if (mode === "live" || mode === "second") {
      assert.equal(q.videoCapBps, 24000, JSON.stringify(q.cameraArbiter));
      assert.equal(q.cameraArbiter.speechCarriesBase, true);
      assert.equal(q.videoFps, 8, JSON.stringify({cadence:q.cadenceProof, arbiter:q.cameraArbiter, voice:h.voice, neteq:h.neteq.last}));
      assert.equal(q.cadenceProof.startupAdjustment, true);
      assert.equal(q.cadenceProof.visualPlanMode, "startup-adjustment");
      const wire = q.cadenceProof.wirePlan;
      assert.equal(wire.fits, true); assert.equal(wire.payloadBps, 24000);
      assert.ok(wire.voiceBps >= q.cameraArbiter.baseVoiceReserve && wire.voiceBps >= h.voice.measuredWireBps);
      assert.equal(wire.requiredBps, wire.voiceBps + wire.payloadBps + wire.framingBps + wire.repairReserveBps);
      assert.equal(q.cadenceProof.recoveryEstimate.frameIntervalMs, 125);
      assert.equal(h.voice.ptime, 20, "the cadence does not borrow voice packetization budget");
      const applied = s.changes.filter(x => x.kind === "video").at(-1);
      assert.equal(applied.maxFramerate, 8); assert.equal(applied.maxBitrate, 24000);
      if (mode === "second") {
        await s.step(1, bad);
        assert.equal(q.target, 0, "second adverse playout window cannot inherit the startup hold");
      }
    } else {
      assert.ok(!q.videoFps || q.videoFps <= 5, mode + JSON.stringify(q.cadenceProof));
      assert.notEqual(q.cadenceProof?.startupAdjustment, true, mode);
    }
  }
});
await check("first sparse video RR cannot halve primed cadence with clean ingress and framing room", async () => {
  for (const mode of ["live", "narrow", "queue", "slow", "discard", "stale"]) {
    const s = makeHarness(230126);
    s.c.ucrRtpReceipt = () => ({
      version: 6, flowing: 1, at: s.now,
      fast: {windows: 2, sent: 25, received: 25, since: s.now - 675, at: s.now - (mode === "stale" ? 600 : 175)},
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(1, st => { st.bwe = NaN; });
    await s.step(1, st => {
      st.bwe = mode === "narrow" ? 165000 : 230126;
      st.remoteLoss = 12 / 256; st.remoteLost += 2;
      st.videoLoss = 51 / 256; st.videoLost += 1;
      st.discarded = mode === "discard" ? 10 : 4;
      st.concealed += mode === "slow" ? 5500 : 3200;
      if (mode === "queue") st.jbMsPerTick = 500;
    });
    const q = H(s).quality;
    if (mode === "live") {
      assert.equal(q.videoCapBps, 24000);
      assert.ok(q.videoFps >= 8 && q.videoFps <= 10, String(q.videoFps));
    } else assert.ok(!q.videoFps || q.videoFps <= 5, mode);
  }
});
await check("held subscriber loss is not a new outgoing loss at a receive packet boundary", async () => {
  for (const mode of ["echo", "stale", "local", "raw", "independent", "harm", "deficit"]) {
    const s = makeHarness(258465);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    const first = s.now + 1000;
    s.c.ucrRtpReceipt = () => ({
      publisherGeneration: 7n, publisherEpoch: 2n, flowing: 8, delta: 48, at: s.now,
      publisherMotion: {sent: 38, received: mode === "deficit" ? 37 : 38, since: s.now-750, at: s.now-27},
      merge: {raw: mode === "raw" ? 4 : 0, merged: 14, heldSerial: mode === "independent" && s.now > first ? 10 : 8, reportSerial: 9 + (s.now-first)/1000,
        publisherGeneration: 7n, publisherEpoch: 2n, observedAt: s.now - (mode === "stale" ? 800 : 22)},
    });
    await s.step(1, st => {st.remoteLoss = 14/256; st.remoteLost += 3;});
    const q = H(s).quality;
    const edge = st => {
      st.aIn -= 4; st.localLost = (st.localLost || 0) + (mode === "local" ? 6 : 5);
      st.concealed += mode === "harm" ? 5200 : 4180;
      if (mode === "independent") st.remoteLost += 3;
    };
    await s.step(1, edge);
    assert.equal(q.cameraArbiter.reason === "hold-loss-boundary", mode === "echo", mode + JSON.stringify(q.cameraArbiter));
    if (mode === "echo") {
      assert.equal(q.videoCapBps, 24000);
      await s.step(1, edge);
      assert.equal(q.target, 0);
    }
  }
});
await check("4250: a short cross-clock deficit spends one proven camera interval, never a new admission", async () => {
  // #4250 had a 9/14 short sample, 37/38 in the prior publisher window
  // and a 10/256 direct report. The longer totals were not logged, so
  // exercise both sides of their existing 92% threshold.
  for (const mode of ["live", "repeat", "long-deficit", "no-prior", "generation", "epoch", "repair", "replay",
    "echo", "contradicted", "silent", "stale", "bad-rr", "queue", "speech", "wire", "camera"]) {
    const s = makeHarness(360293);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2);
    s.pc.__ucrRecoveredPath = {at:s.now-2000, pairId:"p", kind:"handover"};
    let phase=0, serial=70;
    s.c.ucrRtpReceipt = () => {
      const generation=phase && mode==="generation" ? 9n : 8n;
      const epoch=phase && mode==="epoch" ? 4n : 3n;
      const raw=phase && mode==="bad-rr" ? 9 : 10;
      return {
        version:7, publisherGeneration:generation, publisherEpoch:epoch,
        at:s.now-195, flowing:phase && mode==="silent" ? 0 : 8, sent:50, delta:mode==="long-deficit" ? 45 : 46,
        publisherMotion:phase ? (mode==="contradicted" ? {sent:38,received:30,since:s.now-900,at:s.now-195} : null) :
          {sent:38,received:37,since:s.now-950,at:s.now-228},
        motionSample:phase ? {sent:14,received:9,since:s.now-475,at:s.now-195} : null,
        merge:!phase && mode==="no-prior" ? null : {raw,merged:raw,heldSerial:0,reportSerial:serial,
          publisherGeneration:generation,publisherEpoch:epoch,observedAt:s.now-(phase && mode==="stale" ? 1600 : 972)}
      };
    };
    const tick = st => {
      if (!phase || mode!=="replay") serial++;
      st.remoteLoss=10/256;
      if (!phase || mode!=="echo") st.remoteLost+=2;
      st.videoLoss=phase ? 6/256 : 0;
      st.videoLost+=phase ? 1 : 0;
      st.localLost=(st.localLost||0)+1;
      st.concealed+=phase ? (mode==="speech" ? 5100 : 2450) : 580;
      if (phase && mode==="queue") st.jbMsPerTick=450;
      if (phase && mode==="wire") st.bwe=100000;
    };
    await s.step(3,tick);
    const q=H(s).quality;
    assert.equal(q.videoCapBps,24000,mode+" precondition");
    phase=1;
    if (mode==="camera") s.pc.getSenders()[1].track={...s.camera};
    if (mode==="repair") s.pc.__ucrRecoveredPath={...s.pc.__ucrRecoveredPath};
    await s.step(1,tick);
    const keep=mode==="live"||mode==="repeat";
    assert.equal(q.cameraArbiter.reason==="hold-report-gap",keep,mode+JSON.stringify(q.cameraArbiter));
    if (keep) {
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.shortDownshift,true);
      assert.equal(q.videoFps,8);
      assert.equal(s.cameraActive,true);
      if (mode==="repeat") {
        await s.step(1,tick);
        assert.equal(q.target,0,"second deficit must stop camera");
      } else {
        phase=0;await s.step(1,tick);
        assert.equal(q.cameraArbiter.speechCarriesBase,true);
      }
    }
  }
});
await check("4251: exact independent subscriber interval attributes a merged loss to downlink", async () => {
  for (const mode of ["fresh","serial","old","epoch","raw","missing","unmatched","deficit","pressure","severe"]) {
    const s = makeHarness(307656);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2);
    const q=H(s).quality;
    const generation=7n, epoch=2n;
    s.c.ucrRtpReceipt=()=>({
      publisherGeneration:generation,publisherEpoch:epoch,flowing:22,delta:38,sent:38,at:s.now-265,
      publisherMotion:{sent:38,received:mode==="deficit"?37:38,since:s.now-779,at:s.now-29},
      merge:{raw:mode==="raw"?3:0,merged:12,heldSerial:8,reportSerial:19,
        publisherGeneration:generation,publisherEpoch:mode==="epoch"?1n:epoch,observedAt:s.now-16},
      directional:{serial:8,fraction:12,observedAt:s.now-(mode==="old"?1800:585),receivedAt:s.now-20},
      audioInterval:mode==="missing"?null:{serial:mode==="serial"?7:8,expected:143,lost:mode==="unmatched"?12:7,
        observedAt:s.now-(mode==="old"?1800:585)}
    });
    const tick=st=>{
      st.aIn-=4;st.localLost=(st.localLost||0)+(mode==="severe"?6:5);
      st.remoteLoss=12/256;st.remoteLost+=2;
      st.concealed+=mode==="pressure"?5300:3520;
    };
    await s.step(1,tick);
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",mode==="fresh",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="fresh"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"actual repeated receive loss retains priority");
    }
  }
});
await check("4252: disjoint SFU intervals retain the existing floor across one packet rounding boundary", async () => {
  for(const mode of ["live","overlap","sustained","prior-loss","stale","echo","repair","epoch","pressure"]){
    const s=makeHarness(351888);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-5000,pairId:"p",kind:"handover"};
    let phase=0,serial=1;
    s.c.ucrRtpReceipt=()=>{
      const epoch=phase&&mode==="epoch"?4n:3n;
      return {publisherGeneration:7n,publisherEpoch:epoch,flowing:8,sent:37,delta:phase?34:35,at:s.now-661,
        publisherMotion:{sent:37,received:phase?(mode==="sustained"?32:34):(mode==="prior-loss"?34:35),
          since:s.now-(phase&&mode==="overlap"?1200:917),at:s.now-(mode==="stale"&&phase?460:197)},
        merge:{raw:phase?15:10,merged:phase?15:12,heldSerial:phase?0:4,reportSerial:serial,
          publisherGeneration:7n,publisherEpoch:epoch,observedAt:s.now-929}};
    };
    const tick=st=>{
      if(!phase||mode!=="echo")serial++;
      st.remoteLoss=(phase?15:12)/256;st.remoteLost+=phase?3:2;
      st.localLost=(st.localLost||0)+(phase?4:2);st.aIn-=3;
      st.concealed+=mode==="pressure"&&phase?5100:2500;
    };
    await s.step(3,tick);
    phase=1;
    if(mode==="repair")s.pc.__ucrRecoveredPath={...s.pc.__ucrRecoveredPath};
    await s.step(1,tick);
    const q=H(s).quality;
    const keep=mode==="live";
    assert.equal(q.cameraArbiter.pooledDelivery,keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"second low interval cannot borrow again");
    }
  }
});
await check("R21 mixed publisher suffix may anchor one later direct rounding window without changing speech evidence", async () => {
  for(const mode of ["live","overlap","stale","epoch","replay","bad-suffix","held","deficit","severe","queue","wire","prior-low","no-return"]){
    const s=makeHarness(249631);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-5000,pairId:"p",kind:"handover"};
    let phase=0,serial=1;
    s.c.ucrRtpReceipt=()=>{
      const generation=7n,epoch=phase&&mode==="epoch"?4n:3n;
      const base={version:8,publisherGeneration:generation,publisherEpoch:epoch,flowing:3,sent:37,
        delta:phase?33:35,at:s.now-183,
        publisherMotion:{sent:38,received:phase?(mode==="deficit"?33:34):(mode==="prior-low"?34:36),
          since:s.now-(phase&&mode==="overlap"?1200:950),at:s.now-(phase&&mode==="stale"?500:198)}};
      if(!phase)return {...base,
        mixed:{raw:5,merged:5,expected:46,received:mode==="bad-suffix"?44:45,heldSerial:0,
          reportSerial:serial,publisherGeneration:generation,publisherEpoch:epoch,observedAt:s.now-933}};
      return {...base,merge:{raw:mode==="severe"?23:15,merged:mode==="severe"?23:15,
        heldSerial:mode==="held"?8:0,reportSerial:mode==="replay"?serial:serial+1,
        publisherGeneration:generation,publisherEpoch:epoch,observedAt:s.now-933}};
    };
    s.rtt=.18;
    const tick=st=>{
      if(!phase)serial++;
      st.remoteLoss=(phase?(mode==="severe"?23:15):5)/256;st.remoteLost+=phase?3:1;
      st.localLost=(st.localLost||0)+(phase?2:3);st.aIn-=2;st.concealed+=2011;
      if(phase&&mode==="queue")st.jbMsPerTick=350;
      if(phase&&mode==="wire")st.bwe=70000;
    };
    await s.step(3,tick);
    if(mode==="no-return")await s.step(1,st=>{st.remoteLoss=.3;st.remoteLost+=15;});
    phase=1;
    await s.step(1,tick);
    const q=H(s).quality,keep=mode==="live";
    assert.equal(q.cameraArbiter.pooledDelivery,keep,mode+JSON.stringify(q.cameraArbiter));
    if(mode==="bad-suffix")assert.equal(q.cameraArbiter.reason,"motion-sample","healthy local playout is not a local speech veto");
    if(keep){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"a second unproved low interval must not borrow again");
    }
  }
});
await check("R21 disjoint publisher windows and an unchanged held non-adverse report preserve only an active floor",async()=>{
  for(const mode of ["live","overlap","changed-held","changed-raw","replay","epoch","deficit","pressure","video","continued"]){
    const s=makeHarness(272926);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-6000,pairId:"p",kind:"handover"};
    let phase=0,serial=1;
    s.c.ucrRtpReceipt=()=>{
      const epoch=phase&&mode==="epoch"?4n:3n;
      return {version:8,publisherGeneration:7n,publisherEpoch:epoch,flowing:10,sent:38,delta:phase?33:37,at:s.now-182,
        publisherMotion:{sent:38,received:phase?(mode==="deficit"?33:34):37,
          since:s.now-(phase&&mode==="overlap"?1200:950),at:s.now-206},
        merge:{raw:phase&&mode==="changed-raw"?11:10,merged:13,heldSerial:phase&&mode==="changed-held"?5:4,reportSerial:serial,
          publisherGeneration:7n,publisherEpoch:epoch,observedAt:s.now-934}};
    };
    const tick=st=>{
      if(!phase||mode!=="replay")serial++;
      st.remoteLoss=13/256;st.remoteLost+=3;
      st.localLost=(st.localLost||0)+3;st.aIn-=2;
      st.concealed+=mode==="pressure"&&phase?5100:1900;
      st.videoLoss=phase&&mode==="video"?.15:phase?4/256:0;
      if(phase)st.videoLost+=1;
    };
    await s.step(3,tick);
    phase=1;
    await s.step(1,tick);
    const q=H(s).quality,keep=mode==="live"||mode==="continued";
    assert.equal(q.cameraArbiter.pooledDelivery,keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000,mode);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"a continuing deficit takes priority");
    }
  }
});
await check("R16: a live base cannot trigger packet sharing, even on the first wire dip", async () => {
  for (const mode of ["clean","loss","no-repair","stale","route","queue","collapse"]) {
    const s=makeHarness(315112);
    s.c.ucrRtpReceipt=()=>({version:7,flowing:8,delta:37,at:s.now,
      publisherMotion:{sent:38,received:38,since:s.now-900,at:s.now-(mode==="stale"?490:192)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    const h=H(s);
    assert.equal(h.quality.videoCapBps,24000);
    if(mode!=="no-repair")s.pc.__ucrRecoveredPath={at:s.now-3171,pairId:mode==="route"?"old":"p",kind:"stall"};
    await s.step(1,st=>{
      st.bwe=mode==="collapse"?70000:135575;
      if(mode==="queue")st.jbMsPerTick=380;
      if(mode==="loss"){st.remoteLoss=10/256;st.remoteLost+=2;}
      st.sealedBytes+=4000;st.plainBytes+=4000;
    });
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(h.voice.ptime,20,mode);
    assert.equal(h.voice.switches,0,mode);
    if(mode==="clean"){
      assert.equal(h.quality.videoCapBps,24000);
      assert.equal(h.voice.budgetPtime,20,"no speculative savings");
      await s.step(1,st=>{st.bwe=142468;st.sealedBytes+=4000;st.plainBytes+=4000;});
      assert.equal(h.quality.cameraArbiter.wireRawOk,false);
      assert.equal(h.quality.cameraArbiter.wireLowTicks,2);
      assert.equal(h.quality.videoCapBps,24000,"second healthy shortage window retains the existing floor");
      assert.equal(h.quality.cadenceProof.wirePlan.payloadBps,24000);
      assert.equal(h.quality.cadenceProof.wirePlan.fits,false);
      assert.equal(h.voice.budgetPtime,20);
      await s.step(1,st=>{st.bwe=142468;st.sealedBytes+=4000;st.plainBytes+=4000;});
      assert.equal(h.quality.cameraArbiter.wireLowTicks,3);
      assert.equal(h.quality.cameraArbiter.baseVeto,"wire-reserve");
      assert.equal(h.quality.videoCapBps,16000,"sustained shortage above 110k falls back to existing slides");
      assert.equal(h.quality.cadenceProof.wirePlan.payloadBps,16000);
      assert.equal(h.quality.videoFps,2);
      assert.match(h.quality.cadenceProof.wireClassification,/^degraded-/);
      assert.equal(h.quality.cadenceProof.recoveryEstimate,null);
      assert.equal(h.quality.cadenceProof.wirePlanState,"accepted-parameters");
      assert.equal(h.voice.budgetPtime,20);
      assert.equal(h.voice.ptime,20);
      assert.equal(h.voice.switches,0);
    }
  }
});
await check("4253: one mixed loss report at verification needs both newer directions", async () => {
  for (const mode of ["fresh","old","epoch","subscriber","missing","stale","mismatch","loss","harm","wire","unimproved","pressure"]) {
    const s=makeHarness(188749);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    const q=H(s).quality;
    const at=s.now-120;
    s.pc.__ucrRecoveredPath={at,pairId:"p",kind:"stall"};
    s.c.ucrRtpReceipt=()=>({
      version:7,publisherGeneration:1n,publisherEpoch:2n,flowing:2,delta:35,at:s.now,
      publisherMotion:{sent:38,received:mode==="unimproved"?34:36,since:s.now-946,at:s.now-206},
      mixed:{raw:26,merged:26,heldSerial:0,reportSerial:9,publisherGeneration:1n,
        publisherEpoch:mode==="epoch"?3n:2n,expected:38,received:mode==="mismatch"?33:34,
        observedAt:mode==="old"?at-10:at+185},
      directional:{fraction:0,serial:8,observedAt:s.now-(mode==="stale"?510:206),receivedAt:s.now-24},
      audioInterval:mode==="missing"?null:{serial:8,lost:mode==="subscriber"?1:0,expected:13,
        observedAt:s.now-(mode==="stale"?510:206)}
    });
    const tick=st=>{
      st.bwe=mode==="wire"?80000:170000;
      st.aIn-=3;st.localLost=(st.localLost||0)+(mode==="pressure"?6:3);
      st.remoteLoss=mode==="loss"?32/256:26/256;st.remoteLost+=4;
      st.concealed+=mode==="harm"?9600:2736;
    };
    await s.step(1,tick);
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",mode==="fresh",mode+JSON.stringify(q.cameraArbiter));
    assert.equal(q.videoCapBps,mode==="fresh"?24000:mode==="harm"?0:16000,mode);
    if(mode==="fresh"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(H(s).audio.outboundLossLevel,4);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.videoCapBps,16000);
    }
  }
});
await check("4254: only a complete startup interval can cover a one-step RR edge", async () => {
  for(const mode of ["live","short","old","deficit","high","downlink","video","harm","discard","publisher","weak","absent"]){
    const s=makeHarness(212905);
    s.c.ucrRtpReceipt=()=>({
      version:["publisher","weak"].includes(mode)?7:6,flowing:1,at:s.now,
      publisherMotion:["publisher","weak"].includes(mode)?{sent:38,received:mode==="weak"?34:36,since:s.now-856,at:s.now-164}:null,
      motionIngress:["publisher","weak","absent"].includes(mode)?null:{windows:mode==="short"?1:2,sent:26,received:mode==="deficit"?23:24,since:s.now-686,at:s.now-183},
      directional:{serial:4,fraction:mode==="downlink"?20:11,observedAt:s.now-(mode==="old"?501:259),receivedAt:s.now-183}
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{st.bwe=NaN;});
    const edge=st=>{
      st.bwe=212905;st.remoteLoss=(mode==="high"?22:["publisher","weak","absent"].includes(mode)?23:21)/256;st.remoteLost+=4;
      st.videoLoss=mode==="video"?0.1:0;st.concealed+=mode==="harm"?5300:["publisher","weak","absent"].includes(mode)?1900:4560;
      st.discarded+=mode==="discard"?6:3;
    };
    await s.step(1,edge);
    const q=H(s).quality;
    assert.equal(q.cameraArbiter.reason==="hold-primed-edge",mode==="live"||mode==="publisher",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,edge);
      assert.equal(q.videoCapBps,24000);
    }
  }
});
await check("4254: verified route requires both directions on the first full consent sample",async()=>{
  for(const mode of ["live","old","missing","loss","pair","prior","subscriber","dtls","queue"]){
    const s=makeHarness(242128);
    s.c.ucrRtpReceipt=()=>({
      version:7,flowing:3,at:s.now,publisherGeneration:1n,publisherEpoch:2n,
      publisherMotion:{sent:38,received:mode==="loss"?34:37,since:s.now-950,at:s.now-227},
      directional:{serial:9,fraction:0,observedAt:s.now-(mode==="old"?800:247),receivedAt:s.now-150},
      audioInterval:mode==="missing"?null:{serial:9,expected:17,lost:mode==="subscriber"?1:0,observedAt:s.now-247}
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    if(mode!=="prior")s.c.ucrIceGather={turnHasUrls:true};
    await s.step(1,st=>{st.pair="in-progress";});
    s.pc.__ucrRecoveredPath={at:s.now-218,pairId:mode==="pair"?"old":"p",kind:"handover"};
    const tick=st=>{
      st.bwe=289717;st.remoteLoss=11/256;st.remoteLost+=2;
      if(mode==="queue")st.jbMsPerTick=340;
      if(mode==="dtls")st.dtls="failed";
    };
    await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(!!q.cameraArbiter.postRepairCheck,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      await s.step(1,tick);
      assert.equal(q.videoCapBps,24000,"fresh post-handover delivery continues");
      assert.equal(q.cameraArbiter.postRepairCheck,false,"one-shot exception is spent");
      const stale=s.c.ucrRtpReceipt();
      s.c.ucrRtpReceipt=()=>stale;
      await s.step(1,tick);
      assert.equal(q.target,0);
    }
  }
});
await check("4254: an isolated receive edge with repeated subscriber loss cannot renew or admit",async()=>{
  for(const mode of ["live","loss","discard","high","raw","prior","receiver","old","echo"]){
    const s=makeHarness(264299);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    const first=s.now+1000;
    s.c.ucrRtpReceipt=()=>({
      version:7,flowing:8,delta:38,at:s.now,publisherGeneration:7n,publisherEpoch:2n,
      publisherMotion:{sent:38,received:mode==="loss"?37:38,since:s.now-750,at:s.now-31},
      merge:{raw:mode==="raw"?3:0,merged:13,heldSerial:mode==="echo"&&s.now>first?10:8,
        reportSerial:9+(s.now-first)/1000,publisherGeneration:7n,publisherEpoch:2n,observedAt:s.now-(mode==="old"?800:4)}
    });
    await s.step(1,st=>{st.remoteLoss=13/256;st.remoteLost+=3;st.concealed+=mode==="prior"?3000:1070;});
    const edge=st=>{
      st.aIn-=2;st.localLost=(st.localLost||0)+(mode==="receiver"?6:3);
      st.concealed+=mode==="high"?6000:5011;
      if(mode==="discard")st.discarded++;
      if(mode==="echo")st.remoteLost+=3;
    };
    await s.step(1,edge);
    const q=H(s).quality;
    assert.equal(!!q.cameraArbiter.receiveEdge,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,edge);
      assert.equal(q.target,0);
    }
  }
});
await check("4255: complete delivery can support a floor only with matching current counts",async()=>{
  for(const mode of ["live","subscriber","old","short","gap","downlink","epoch","loss","motion","harm","video"]){
    const s=makeHarness(188749);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-4000,pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({
      version:7,publisherGeneration:1n,publisherEpoch:2n,flowing:1,at:s.now-147,
      since:s.now-(mode==="short"?750:897),sent:38,delta:mode==="loss"?34:36,
      motionSample:{since:s.now-397,at:s.now-(mode==="gap"?149:147),sent:13,received:7},
      publisherMotion:mode==="motion"?{sent:38,received:32,since:s.now-900,at:s.now-147}:null,
      merge:{reportSerial:7,raw:5,merged:10,heldSerial:6,publisherGeneration:1n,
        publisherEpoch:mode==="epoch"?1n:2n,observedAt:s.now-936},
      directional:{serial:6,fraction:10,observedAt:s.now-(mode==="old"?1600:1272),receivedAt:s.now-147},
      audioInterval:{serial:mode==="subscriber"?7:6,expected:226,lost:mode==="downlink"?21:9,
        observedAt:s.now-(mode==="old"?1600:1272)}
    });
    const tick=st=>{
      st.bwe=186381;st.remoteLoss=10/256;st.remoteLost+=2;
      st.videoLoss=mode==="video"?0.22:28/256;st.videoLost+=2;
      st.concealed+=mode==="harm"?5400:2304;
    };
    await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(!!q.cameraArbiter.completeInterval,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0);
    }
  }
});
await check("4257: incoming handover keeps the working outgoing camera with fresh SFU evidence",async()=>{
  for(const mode of ["cached","clean","long","continued","no-break","track","receiver","epoch","pair","stale","missing",
      "raw-loss","publisher-loss","remote-loss","video-loss","queue","wire","intent","cpu","no-return"]){
    const s=makeHarness(318811),h=H(s);
    if(mode==="long")s.remote.sdp=s.c.ucrVoicePtimeSdp(s.remote.sdp,40);
    let step=0;
    const original=s.pc.getStats;
    s.pc.getStats=async()=>{
      const rows=await original();
      if(step===3&&mode==="receiver")rows.get("ia").id="different";
      if(step===3&&mode==="cpu")rows.get("ov").qualityLimitationReason="cpu";
      return rows;
    };
    s.c.ucrRtpReceipt=()=>{
      const epoch=step>=3&&mode==="epoch"?2n:1n;
      const loss=step<3||mode==="continued"||mode==="cached"&&step===3?4:mode==="remote-loss"?40:0;
      const count=mode==="long"?19:38;
      const pm={sent:count,received:step>=3&&mode==="publisher-loss"?35:count,
        since:s.now-775,at:s.now-(step>=3&&mode==="stale"?500:31)};
      return {at:s.now,version:7,flowing:10,sent:count,delta:count,
        publisherEpoch:epoch,publisherGeneration:1n,
        publisherMotion:step>=3&&mode==="missing"?null:pm,
        merge:mode==="cached"&&step===3?null:{publisherEpoch:epoch,publisherGeneration:1n,
          reportSerial:step+1,heldSerial:loss?2:0,raw:step>=3&&mode==="raw-loss"?1:0,merged:loss,observedAt:s.now-27}};
    };
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    const tick=st=>{
      if(mode==="long"){st.aOut-=25;st.sealed-=25;st.sealedBytes-=25*158;}
      st.bwe=step?318811:NaN;
      st.remoteLoss=step<3||mode==="continued"||mode==="cached"&&step===3?4/256:mode==="remote-loss"?40/256:0;
      if(step===1)st.remoteLost++;
      if(step===3&&mode==="cached")st.reportTimestamp=st.now-1000;
      else st.reportTimestamp=st.now;
      const interrupted=step===3||step===4||step===5&&mode==="continued";
      if(!interrupted||mode==="no-break")s.e2ee.openedVideo+=10;
      if(step<3)st.concealed+=2000;
      if(interrupted){
        if(mode!=="no-break"){st.aIn-=20;s.e2ee.openedAudio-=20;}
        st.concealed+=step===3?18317:12264;
        if(mode==="track")s.pc.getSenders()[1].track={...s.camera};
        if(mode==="queue")st.jbMsPerTick=350;
        if(mode==="wire")st.bwe=70000;
        if(mode==="pair")st.pair="failed";
        if(mode==="intent")st.camera.enabled=false;
        if(mode==="video-loss")st.videoLoss=0.25;
      }
    };
    for(;step<3;step++)await s.step(1,tick);
    assert.equal(h.quality.videoCapBps,24000,mode+" precondition");
    if(mode==="no-return"){
      await s.step(1,st=>{st.reportTimestamp=st.now;st.remoteLoss=.3;st.remoteLost+=15;});
      assert.equal(h.quality.target,0);
    }
    await s.step(1,tick);
    const q=h.quality;
    const holds=["cached","clean","long","continued"].includes(mode);
    assert.equal(q.cameraArbiter.reason==="hold-receive-interruption",holds,mode+JSON.stringify(q.cameraArbiter));
    if(!holds)continue;
    for(;step<=4;step++){
      if(step===4)await s.step(1,tick);
      assert.equal(q.videoCapBps,24000,mode+" floor");
      assert.ok(q.videoFps<=8);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      assert.equal(s.cameraActive,true);
    }
    await s.step(1,tick);
    assert.equal(q.target,mode==="continued"?0:1,mode);
    assert.ok(!s.changes.some(c=>mode!=="continued"&&c.kind==="video"&&c.active===false));
  }
});
await check("4257: count all packets in at most three disjoint publisher intervals",async()=>{
  for(const mode of ["live","overlap","stale","epoch","replay","deficit","first-low","queue","wire"]){
    const s=makeHarness(311646);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-6000,pairId:"p",kind:"handover"};
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const epoch=mode==="epoch"&&phase===0?2n:1n;
      return {version:7,flowing:10,at:s.now-430,publisherGeneration:1n,publisherEpoch:epoch,
        publisherMotion:{sent:phase>=2?39:38,received:phase===0&&mode!=="first-low"?36:phase>=2&&mode==="deficit"?34:35,
          since:s.now-(mode==="overlap"&&phase===1?1250:925),at:s.now-(mode==="stale"&&phase===2?500:195)},
        merge:{raw:phase===1?10:15,merged:phase===1?13:15,heldSerial:phase===1?4:0,
          publisherGeneration:1n,publisherEpoch:epoch,reportSerial:mode==="replay"&&phase===2?11:10+phase,observedAt:s.now-930}};
    };
    const tick=st=>{
      st.remoteLoss=(phase===1?13:15)/256;st.remoteLost+=3;
      st.aIn-=2;st.localLost=(st.localLost||0)+2;st.concealed+=2304;
      st.videoLoss=phase===1?28/256:0;
      if(mode==="wire"&&phase===2)st.bwe=70000;
      if(mode==="queue"&&phase===2)st.jbMsPerTick=350;
    };
    for(;phase<3;phase++)await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(q.cameraArbiter.pooledDelivery,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0);
    }
  }
});
await check("4258: measure publisher delivery over time when Opus reduces the packet rate",async()=>{
  for(const mode of ["live","direct","short","overlap","stale","echo","epoch","duplicate","unconfirmed","deficit","video","queue","wire","early"]){
    const s=makeHarness(283490);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-3000,pairId:"p",kind:"handover"};
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const last=phase>=2;
      const epoch=last&&mode==="epoch"?2n:1n;
      const pm={sent:!phase?23:last?20:19,received:!phase?22:last&&mode==="deficit"?17:18,
        at:s.now-(last&&mode==="stale"?500:217),
        since:s.now-(last&&mode==="short"?705:last&&mode==="overlap"?1100:950)};
      return {version:7,flowing:10,at:s.now-217,publisherGeneration:1n,publisherEpoch:epoch,
        publisherMotion:pm,merge:(last&&mode!=="direct"&&mode!=="duplicate"||!phase&&mode==="early")?null:
          {raw:phase===1?9:15,merged:15,heldSerial:phase===1?5:0,
          publisherGeneration:1n,publisherEpoch:epoch,reportSerial:last&&mode==="duplicate"?11:10+phase,observedAt:s.now-930}};
    };
    s.remote.sdp=s.c.ucrVoicePtimeSdp(s.remote.sdp,40);
    // Browser declines a protective shortening. Only measured cadence counts.
    s.pc.setRemoteDescription=async()=>{throw Error("unsupported");};
    const tick=st=>{
      st.rtt=0.18;
      if(mode!=="unconfirmed"){st.aOut-=25;st.sealed-=25;st.sealedBytes-=25*158;}
      st.remoteLoss=15/256;
      if(phase<2||mode!=="echo")st.remoteLost+=2;
      st.aIn-=3;st.localLost=(st.localLost||0)+3;st.concealed+=2443;
      st.videoLoss=!phase?17/256:phase===2&&mode==="video"?30/256:0;
      if(mode==="wire"&&phase===2)st.bwe=70000;
      if(mode==="queue"&&phase===2)st.jbMsPerTick=350;
    };
    for(;phase<3;phase++)await s.step(1,tick);
    assert.equal(H(s).voice.budgetPtime,mode==="unconfirmed"?20:40,mode);
    const q=H(s).quality;
    const keep=mode==="live"||mode==="direct";
    assert.equal(q.cameraArbiter.pooledDelivery,keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"a continuing deficit takes priority");
    }
  }
});
await check("An ongoing authenticated media gap is visible before a new frame completes the gap",async()=>{
  for(const mode of ["clean","sender","duplex","merged","short","future","unknown","old","prior-rr","stale-rr","loss","severe","queue"]){
    const s=makeHarness(308490);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    const raw=mode==="clean"?0:mode==="severe"?35:mode==="duplex"?15:mode==="merged"?9:10;
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const fraction=phase<3?4:raw;
      const count=phase<3||mode==="clean"||mode==="duplex"?38:37;
      return {at:s.now,version:7,flowing:10,sent:count,delta:count,
        publisherEpoch:1n,publisherGeneration:1n,
        publisherMotion:{sent:count,received:phase<3||mode==="clean"?38:mode==="loss"?33:36,
          since:s.now-775,at:s.now-31},
        merge:phase===3&&(mode==="stale-rr"||mode==="clean")?null:
          {publisherEpoch:1n,publisherGeneration:1n,reportSerial:phase+1,
           heldSerial:phase<3?2:mode==="merged"?4:0,raw:phase<3?0:mode==="merged"?5:raw,merged:fraction,observedAt:s.now-(mode==='prior-rr'?1100:27)}};
    };
    const stats=s.pc.getStats;
    s.pc.getStats=async()=>{
      if(phase===3){
        const age={duplex:150,short:100,future:-100,old:2000,unknown:NaN}[mode]??260;
        s.e2ee.lastAuthenticatedOpenAt=s.now-age;
      }
      return stats();
    };
    const tick=st=>{
      st.bwe=phase?308490:NaN;
      st.remoteLoss=phase<3||mode==="clean"?4/256:raw/256;
      if(phase===1||phase===3&&mode!=="clean")st.remoteLost++;
      if(phase===3&&mode==="clean")st.reportTimestamp=st.now-1000;
      if(phase===3&&mode==="queue")st.jbMsPerTick=350;
      // The regular 40ms maximum does not yet include the ongoing outage.
      s.e2ee.openedVideo+=10;
      if(phase===3){st.aIn-=13;s.e2ee.openedAudio-=13;}
      st.concealed+=phase===3?11434:2688;
    };
    for(;phase<=3;phase++)await s.step(1,tick);
    const q=H(s).quality;
    const keep=mode==="clean"||mode==="sender"||mode==="duplex"||mode==="merged";
    assert.equal(q.cameraArbiter.reason==="hold-receive-interruption",keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep)assert.equal(q.videoCapBps,24000);
  }
});
await check("A proved smoothed spike keeps the base without borrowing a one-shot delivery exception",async()=>{
  for(const mode of ["live","overlap","concurrent","repeat","epoch","old","worse","held","local","video","severe"]){
    const s=makeHarness(303424);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-8000,pairId:"p",kind:"handover"};
    let phase=0;
    const fraction=()=>!phase?5:mode==="severe"?32:25;
    s.c.ucrRtpReceipt=()=>{
      const epoch=phase&&mode==="epoch"?2n:1n;
      return {version:7,flowing:13,at:s.now-179,publisherGeneration:1n,publisherEpoch:epoch,
        publisherMotion:{sent:38,received:phase&&mode!=="worse"?36:35,
          since:s.now-(phase&&mode==="overlap"?1100:919),at:s.now-(phase&&mode==="old"?500:179)},
        merge:{raw:phase&&mode==="held"?10:fraction(),merged:fraction(),heldSerial:phase&&mode==="held"?5:0,
          publisherGeneration:1n,publisherEpoch:epoch,reportSerial:mode==="repeat"?10:10+phase,
          observedAt:s.now-(phase&&mode==="concurrent"?400:925)}};
    };
    const tick=st=>{
      st.rtt=0.18;st.remoteLoss=fraction()/256;st.remoteLost+=phase?5:1;
      st.aIn-=3;st.localLost=(st.localLost||0)+(phase&&mode==="local"?6:3);
      st.concealed+=phase?2966:1877;
      st.videoLoss=!phase?0:mode==="video"?30/256:6/256;
    };
    for(;phase<2;phase++)await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(!!q.cameraArbiter.newerDelivery,false,mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,true);
      await s.step(1,tick);
      assert.equal(q.target,1);
    }
  }
});
await check("ICE consent preserves an earned repair cadence without raising bitrate or promoting fps",async()=>{
  for(const mode of ["live","repeat","missing","wire","low","video","uncertain","queue","stale"]){
    const s=makeHarness(280792);
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const count=38,delivered=phase===2&&mode==="uncertain"?33:37;
      return {at:s.now,version:7,flowing:10,sent:count,delta:delivered,publisherEpoch:1n,publisherGeneration:1n,
        publisherMotion:phase===2&&mode==="missing"?null:{sent:count,received:delivered,
          since:s.now-975,at:s.now-(phase===2&&mode==="stale"?500:235)}};
    };
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    const tick=st=>{
      st.pair=phase>=2?"in-progress":"succeeded";
      st.remoteLoss=phase>=2?10/256:0;
      if(phase>=2)st.remoteLost+=2;
      st.concealed+=700;
      st.bwe=phase===1&&mode==="low"||phase===2&&mode==="wire"?190000:280792;
      if(phase===2&&mode==="video")st.videoLoss=25/256;
      if(phase===2&&mode==="queue")st.jbMsPerTick=350;
    };
    for(;phase<2;phase++)await s.step(1,tick);
    const q=H(s).quality,before=q.videoFps;
    await s.step(1,tick);
    if(["live","repeat","low"].includes(mode)){
      assert.equal(before,mode==="low"?6:10,mode);
      assert.equal(q.videoCapBps,24000,mode);
      assert.equal(q.videoFps,before,mode);
      if(mode==="repeat"){
        phase++;
        await s.step(1,tick);
        assert.equal(q.target,0,mode);
      }
    }else assert.ok(q.videoFps<=5,mode);
  }
});
await check("After a long ICE verification, a stale subscriber loss cannot undo current full duplex progress",async()=>{
  for(const mode of ["live","repeat","current","raw","queue","wire","deficit","no-held","stale","short","missing","loss","cpu","no-video"]){
    const s=makeHarness(348489);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(4);
    s.c.restarting={ice:true,phase:"verify"};
    const stalled=st=>{
      st.reportTimestamp=104000;
      st.aIn-=50;s.e2ee.openedAudio-=50;
    };
    await s.step(mode==="short"?1:6,stalled);
    s.c.restarting=false;
    const stats=s.pc.getStats;
    s.pc.getStats=async()=>{
      const rows=await stats();
      if(mode==="cpu")rows.get("ov").qualityLimitationReason="cpu";
      return rows;
    };
    s.c.ucrRtpReceipt=()=>({
      version:7,flowing:1,at:s.now-21,publisherEpoch:1n,publisherGeneration:1n,
      directional:mode==="missing"?null:{fraction:85,serial:8,observedAt:s.now-(mode==="current"?200:1181),receivedAt:s.now-21},
      fast:{windows:2,sent:25,received:25,since:s.now-520,at:s.now-21},
      publisherMotion:{sent:38,received:mode==="deficit"?37:38,since:s.now-775,at:s.now-(mode==="stale"?500:35)},
      merge:{publisherEpoch:1n,publisherGeneration:1n,reportSerial:15,
        heldSerial:mode==="no-held"?0:7,raw:mode==="raw"?5:0,merged:51,observedAt:s.now-22}});
    const tick=st=>{
      st.reportTimestamp=st.now;st.remoteLoss=51/256;st.remoteLost+=10;
      if(mode!=="no-video")s.e2ee.openedVideo+=10;
      if(mode==="wire")st.bwe=90000;
      if(mode==="queue")st.jbMsPerTick=350;
      if(mode==="loss")st.localLost=3;
    };
    await s.step(1,tick);
    const q=H(s).quality;
    const keep=mode==="live"||mode==="repeat";
    assert.equal(q.cameraArbiter.reason==="hold-verified-gap",keep,mode);
    if(keep){
      assert.equal(q.videoCapBps,24000,mode);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      assert.equal(H(s).audio.outboundLossLevel,4);
      if(mode==="repeat"){
        // The next RR now also reports actual publisher loss.
        const first=s.c.ucrRtpReceipt;
        s.c.ucrRtpReceipt=()=>{
          const receipt=first();
          Object.assign(receipt.merge,{reportSerial:16,raw:51,heldSerial:0});
          receipt.publisherMotion.received=31;
          return receipt;
        };
        await s.step(1,tick);
        assert.equal(q.target,0);
      }
    }
  }
});
await check("After handover a single short publisher deficit needs two disjoint windows and fresh corroboration",async()=>{
  for(const mode of ["live","epoch","prior","late","loss","fast","gap","wire","queue","concealed","echo"]){
    const s=makeHarness(247757);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-538,pairId:"p",kind:"handover"};
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const publisherEpoch=mode==="epoch"&&phase===0?1n:2n;
      return {version:7,flowing:10,at:s.now-183,publisherGeneration:1n,publisherEpoch,
        fast:{windows:2,sent:24,received:phase?(mode==="fast"?21:23):24,since:s.now-683,at:s.now-183},
        publisherMotion:{sent:38,received:phase?(mode==="loss"?33:34):(mode==="prior"?37:38),
          since:s.now-(phase&&mode==="gap"?1300:952),at:s.now-(phase&&mode==="late"?490:202)},
        merge:phase?{raw:mode==="echo"?0:5,merged:5,heldSerial:mode==="echo"?3:0,
          publisherGeneration:1n,publisherEpoch,reportSerial:4,observedAt:s.now-933}:null};
    };
    const tick=st=>{
      st.pair=phase?"succeeded":"in-progress";
      st.remoteLoss=(phase?5:20)/256;st.remoteLost+=phase?1:4;
      st.aIn-=2;st.localLost=(st.localLost||0)+2;
      st.concealed+=mode==="concealed"&&phase?6000:1800;
      if(mode==="queue")st.jbMsPerTick=350;
      if(mode==="wire"&&phase)st.bwe=80000;
    };
    await s.step(1,tick);phase++;
    await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(q.cameraArbiter.repairDelivery,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"a second deficit cannot borrow the same interval");
    }
  }
});
await check("A stationary queue pause recovers only after three fully delivered playout windows",async()=>{
  for(const mode of ["live","stale","queue","receipt","conceal","report","wire","early-loss"]){
    const s=makeHarness(316843);
    s.c.ucrRtpReceipt=()=>({version:7,flowing:10,delta:8,at:s.now,
      fast:{windows:3,sent:38,received:mode==="receipt"?37:38,since:s.now-750,at:s.now-(mode==="stale"?600:20)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(3);
    await s.step(3,st=>{st.jbMsPerTick=420;});
    const q=H(s).quality;
    assert.equal(q.target,0,"queue pressure still stops the camera");
    await s.step(2,(st,i)=>{
      st.jbMsPerTick=45;
      if(mode==="early-loss"&&i===0)st.localLost=1;
    });
    assert.equal(q.target,0);
    await s.step(1,st=>{
      if(mode==="queue")st.jbMsPerTick=320;
      if(mode==="report")st.reportTimestamp=st.now-1000;
      if(mode==="conceal")st.concealed+=4000;
      if(mode==="wire")st.bwe=80000;
    });
    assert.equal(q.target,mode==="live"?1:0,mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live")assert.equal(q.videoCapBps,24000);
  }
});
await check("A single ICE consent poll can use a second complete delivery interval after repair",async()=>{
  for(const mode of ["live","epoch","old","overlap","short","low","second-low","loss","queue","harm","wire"]){
    const s=makeHarness(239073);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-579,pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:2,publisherGeneration:1n,publisherEpoch:2n,
      at:s.now-(mode==="old"?780:679),since:s.now-(mode==="overlap"?1700:1429),
      sent:mode==="short"?18:37,delta:mode==="second-low"?32:mode==="short"?18:35,
      publisherMotion:{sent:38,received:mode==="low"?33:34,since:s.now-940,at:s.now-192},
      merge:{raw:10,merged:10,heldSerial:0,publisherGeneration:1n,publisherEpoch:mode==="epoch"?1n:2n,
        reportSerial:5,observedAt:s.now-929}});
    const tick=st=>{
      st.pair="in-progress";st.remoteLoss=(mode==="loss"?22:10)/256;st.remoteLost+=2;
      st.aIn-=3;st.localLost=(st.localLost||0)+3;st.concealed+=mode==="harm"?6800:2875;
      if(mode==="queue")st.jbMsPerTick=350;
      if(mode==="wire")st.bwe=80000;
    };
    await s.step(1,tick);
    const q=H(s).quality;
    assert.equal(q.cameraArbiter.consentDelivery,mode==="live",mode+JSON.stringify(q.cameraArbiter));
    if(mode==="live"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0);
    }
  }
});
await check("Clean speech reports during TCP drain can release only a previously active base camera",async()=>{
  for(const mode of ["live","async-rr","cached-exit","late","epoch","repeat","reverse","still-high","loss","missing","deficit","concealed","wire"]){
    const s=makeHarness(302655);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(3);
    await s.step(2,st=>{st.jbMsPerTick=410;});
    const q=H(s).quality;
    assert.equal(q.target,0);
    let serial=0;
    s.c.ucrRtpReceipt=()=>{
      const publisherEpoch=mode==="epoch"&&serial===1?1n:2n;
      return {version:7,flowing:18,publisherGeneration:1n,publisherEpoch,delta:12,at:s.now,
        fast:{windows:3,sent:37,received:mode==="deficit"?36:38,since:s.now-750,at:s.now-21},
        publisherMotion:{sent:38,received:38,since:s.now-789,at:s.now-(mode==="late"?500:39)},
        merge:mode==="missing"||mode==="async-rr"&&serial===2?null:{raw:0,merged:0,heldSerial:0,reportSerial:mode==="repeat"?7:mode==="reverse"?10-serial:serial,
          publisherGeneration:1n,publisherEpoch,observedAt:s.now-20}};
    };
    await s.step(2,st=>{
      serial++;
      if(mode==="async-rr"&&serial===2)st.reportTimestamp=st.now-1000;
      if(mode==="loss")st.localLost=(st.localLost||0)+1;
      if(mode==="concealed")st.concealed+=480;
    });
    assert.equal(q.target,0);
    await s.step(1,st=>{
      serial++;
      st.reportTimestamp=mode==="cached-exit"?st.now-1000:st.now;
      st.jbMsPerTick=mode==="still-high"?320:150;
      if(mode==="wire")st.bwe=80000;
    });
    const release=mode==="live"||mode==="async-rr";
    assert.equal(q.target,release?1:0,mode+JSON.stringify(q.cameraArbiter));
    if(release)assert.equal(q.videoCapBps,24000);
  }
});
await check("Video feedback cannot halve proven 24k motion while waiting for the next NACK",async()=>{
  for(const mode of ["live","video","speech","discard","queue","wire","low","old","repeat"]){
    const s=makeHarness(239072);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    s.pc.__ucrRecoveredPath={at:s.now-(mode==="old"?3000:450),pairId:"p",kind:"handover"};
    s.c.ucrRtpReceipt=()=>({version:7,flowing:2,at:s.now-180,publisherGeneration:1n,publisherEpoch:2n,
      publisherMotion:{sent:38,received:35,since:s.now-942,at:s.now-192}});
    const q=H(s).quality;
    const before=q.videoFps;
    assert.ok(before>=8);
    await s.step(1,st=>{
      st.remoteLoss=(mode==="speech"?14:10)/256;st.remoteLost+=2;
      st.videoLoss=(mode==="video"?54:42)/256;st.videoLost+=2;
      st.localLost=4;st.aIn-=3;st.concealed+=3880;
      if(mode==="discard")st.discarded+=2;
      if(mode==="queue")st.jbMsPerTick=340;
      if(mode==="wire")st.bwe=164000;
    });
    if(mode==="live"||mode==="low"||mode==="repeat"){
      assert.equal(q.videoCapBps,24000);
      assert.ok(q.videoFps>=8&&q.videoFps<=Math.min(before,10),JSON.stringify(q.cameraArbiter));
      if(mode!=="live"){
        await s.step(1,st=>{if(mode==="low")st.bwe=164000;st.remoteLost+=2;st.videoLost+=2;});
        assert.ok(!q.videoFps||q.videoFps<=5);
      }
    }else assert.ok(!q.videoFps||q.videoFps<=5,mode);
  }
});
await check("Healthy active camera retains real measured wire cost in the 85–88% hysteresis band",async()=>{
  const s=await flowingCamera();
  await s.step(2,st=>{st.remoteLoss=13/256;st.remoteLost+=2;});
  const required=H(s).quality.cameraArbiter.baseWireCost;
  const bwe=Math.ceil(required/0.86);
  for(let i=0;i<3;i++){
    await s.step(1,st=>{st.bwe=bwe;st.remoteLoss=13/256;st.remoteLost+=2;});
    const q=H(s).quality.cameraArbiter;
    assert.ok(0.85*bwe<q.baseWireCost&&0.88*bwe>=q.baseWireCost);
    assert.equal(q.wireRawOk,true,"healthy hold uses real measured reserve, not a dip loan");
    assert.equal(q.wireLowTicks,0);
    assert.equal(q.speechCarriesBase,true);
    assert.equal(H(s).quality.videoCapBps,24000);
    assert.equal(s.cameraActive,true);
    assert.equal(H(s).quality.videoProbe,false);
  }
});

await check("Base camera wire hysteresis and packetization agree across the complete BWE sweep", () => {
  const {evaluateBaseCameraWire: evaluate, selectVoicePacketization: packetize,
    computeVoiceWireBps: voiceWire, WIRE_ADMIT_SHARE, WIRE_HOLD_SHARE,
    WIRE_HEALTHY_HOLD_SHARE, BASE_CAMERA_FRAMING_BPS} = mediaArbiter;
  assert.equal(WIRE_ADMIT_SHARE, 0.80);
  assert.equal(WIRE_HOLD_SHARE, 0.85);
  assert.equal(WIRE_HEALTHY_HOLD_SHARE, 0.88);
  assert.equal(BASE_CAMERA_FRAMING_BPS, 4000);
  const regression = {bwe:163085, voiceReserveBps:103600, cameraBps:24000};
  assert.equal(evaluate(regression).ok, false, "cold start must not borrow active headroom");
  assert.equal(evaluate({...regression,active:true}).ok, true);
  assert.equal(evaluate({...regression,active:true,speechHealthy:true}).ok, true);
  const healthyOnly = {bwe:150000, voiceReserveBps:103600, cameraBps:24000, active:true};
  assert.equal(evaluate(healthyOnly).ok, false);
  assert.equal(evaluate({...healthyOnly,speechHealthy:true}).ok, true);
  assert.equal(evaluate({...healthyOnly,active:false,speechHealthy:true}).ok, false);
  for (const patch of [{bwe:NaN},{bwe:0},{bwe:-1},{voiceReserveBps:NaN},
    {voiceReserveBps:-1},{cameraBps:-1},{framingBps:-1},{framingBps:Infinity}])
    assert.equal(evaluate({...regression,active:true,speechHealthy:true,...patch}).ok,false);
  for (const overheadBytes of [0,48,100,151,200,256]) {
    const voiceReserveBps = voiceWire(24000,overheadBytes,20);
    for (const loss of [0,0.02,0.03,0.05,0.08]) {
      let prevAdmit=false,prevHold=false,prevHealthy=false;
      for (let bwe=50000;bwe<=300000;bwe+=500) {
        const input={bwe,voiceReserveBps,cameraBps:24000};
        const admit=evaluate(input);
        const hold=evaluate({...input,active:true});
        const healthy=evaluate({...input,active:true,speechHealthy:true});
        const pkt=packetize({bwe,overheadBytes,currentPtime:20,smoothedSpeechLoss:loss,
          localLossPressure:loss>=0.03,hasActiveCamera:true});
        const at=`bwe=${bwe}, loss=${loss}, overhead=${overheadBytes}`;
        if(admit.ok) assert.ok(hold.ok,at+" admission exceeds retention");
        if(hold.ok) assert.ok(healthy.ok,at+" retention exceeds healthy retention");
        if(prevAdmit) assert.ok(admit.ok,at+" non-monotonic admission");
        if(prevHold) assert.ok(hold.ok,at+" non-monotonic retention");
        if(prevHealthy) assert.ok(healthy.ok,at+" non-monotonic healthy retention");
        if(pkt.reason==="loss-protects-short-packets"&&pkt.targetPtime===20)
          assert.ok(hold.ok,at+" packetizer omitted full active camera wire cost");
        prevAdmit=admit.ok;prevHold=hold.ok;prevHealthy=healthy.ok;
      }
    }
  }
  const metrics={now:1000,bwe:120000,routeAlive:true,localAudioHealthy:true,
    uplinkDeliveryRatio:0.99,smoothedSpeechLoss:0.05,availableVideoBudgetBps:20000};
  assert.equal(mediaArbiter.stepArbiter(null,{...metrics,admission:{tier:0,canSlide:false}}).tier,0);
  assert.equal(mediaArbiter.stepArbiter(null,{...metrics,admission:{tier:0,canSlide:true,baseWireShortage:true}}).mode,
    mediaArbiter.Mode.SLIDE);
  assert.equal(mediaArbiter.stepArbiter(null,{...metrics,admission:{tier:1,canSlide:true,baseWireShortage:false}}).mode,
    mediaArbiter.Mode.BASE);
  assert.equal(mediaArbiter.stepArbiter(null,{...metrics,admission:{tier:0,canSlide:true,baseWireShortage:false}}).tier,0);
  assert.equal(mediaArbiter.stepArbiter(null,{...metrics,routeAlive:false,
    admission:{tier:0,canSlide:true,baseWireShortage:true,partial:true}}).tier,0,
    "an incomplete route cannot earn the extended slide fallback");
});

await check("R18 exact main UDP 5/180: one-packet bidirectional receive boundary", async () => {
  for (const mode of ["live", "live-37", "stale", "low-delivery", "severe-rr", "extra-packet", "conceal", "queue", "repeat"]) {
    const s = makeHarness(289085);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2);
    assert.equal(H(s).quality.videoCapBps, 24000, "precondition");
    let phase=0;
    s.c.ucrRtpReceipt = () => ({
      version:7, flowing:12, at:s.now, publisherGeneration:1n, publisherEpoch:2n,
      publisherMotion:{sent:38,received:phase===0?37:mode==="low-delivery"?34:mode==="live-37"?37:36,
        since:s.now-750,at:s.now-(phase&&mode==="stale"?600:20)},
      merge:{raw:phase===0?12:mode==="severe-rr"?21:15,merged:phase===0?12:mode==="severe-rr"?21:15,
        heldSerial:0,reportSerial:6+(phase===0?0:phase),publisherGeneration:1n,publisherEpoch:2n,observedAt:s.now-933}
    });
    await s.step(1,st=>{st.remoteLoss=12/256;st.remoteLost+=2;st.localLost=1;st.concealed+=2400;});
    phase=1;
    const edge=st=>{
      st.remoteLoss=(mode==="severe-rr"?21:15)/256;st.remoteLost+=3;st.aIn-=6;
      st.localLost=(st.localLost||0)+(mode==="extra-packet"?5:4);
      st.concealed+=mode==="conceal"?6000:3288;
      if(mode==="queue")st.jbMsPerTick=350;
    };
    await s.step(1,edge);
    const q=H(s).quality;
    const keep=["live","live-37","repeat"].includes(mode);
    assert.equal(q.target,keep?1:0,mode);
    if(keep){
      assert.equal(q.videoCapBps,24000,mode);
      assert.equal(q.cameraArbiter.reason,"hold-loss-boundary",mode);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      if(mode==="repeat"){phase=2;await s.step(1,edge);assert.equal(q.target,0,"repeat must not renew one-shot");}
    }
  }
});

await check("R21 UDP 5/180: one local packet boundary is not compounded by moderate video feedback", async () => {
  for (const mode of ["live", "video-severe", "publisher-deficit", "stale", "extra-packet", "conceal", "queue", "repeat"]) {
    const s = makeHarness(311348);
    s.rtt=.181;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    assert.equal(H(s).quality.videoCapBps,24000,mode+" precondition");
    let phase=0;
    s.c.ucrRtpReceipt=()=>({
      version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:2n,
      publisherMotion:{sent:38,received:phase===0?37:mode==="publisher-deficit"?37:38,
        since:s.now-950,at:s.now-(phase&&mode==="stale"?600:202)},
      merge:{raw:phase===0?15:10,merged:phase===0?15:10,heldSerial:0,reportSerial:6+phase,
        publisherGeneration:1n,publisherEpoch:2n,observedAt:s.now-928},
    });
    await s.step(1,st=>{st.remoteLoss=15/256;st.remoteLost+=3;st.localLost=1;st.concealed+=1013;st.videoLoss=11/256;st.videoLost+=1;});
    phase=1;
    const edge=st=>{
      st.remoteLoss=10/256;st.remoteLost+=2;st.aIn-=5;
      st.localLost=(st.localLost||0)+(mode==="extra-packet"?5:4);
      st.concealed+=mode==="conceal"?6000:3590;
      st.videoLoss=mode==="video-severe"?22/256:14/256;st.videoLost+=1;
      if(mode==="queue")st.jbMsPerTick=350;
    };
    await s.step(1,edge);
    const q=H(s).quality;
    const keep=mode==="live"||mode==="repeat";
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      if(mode==="repeat"){phase=2;await s.step(1,edge);assert.notEqual(q.cameraArbiter.reason,"hold-loss-boundary");}
    }
  }
});

await check("R21 verified restart with narrow measured wire: pay for a smaller existing picture", async () => {
  for(const mode of ["live", "queue", "too-narrow", "remote-harm", "changed-sender", "expired-proof", "negative-delivery"]){
    const s=makeHarness(289000);s.rtt=.181;s.responses=1;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    assert.equal(H(s).quality.videoCapBps,24000,mode+" precondition");
    s.c.restarting={ice:true,phase:"verify"};
    await s.step(4,st=>{st.reportTimestamp=102000;s.e2ee.openedVideo+=7;});
    s.c.restarting=false;
    s.pc.__ucrRecoveredPath={at:s.now-400,pairId:"p",kind:"handover"};
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const base={version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:1n};
      if(phase===0&&mode!=="negative-delivery")return base;
      return {...base,publisherMotion:{sent:38,received:mode==="negative-delivery"?30:36,
        since:s.now-800,at:s.now-143}};
    };
    const stats=s.pc.getStats;
    s.pc.getStats=async()=>{const r=await stats();if(phase&&mode==="changed-sender")r.get("ov").id="different";return r;};
    const edge=st=>{
      st.pair="in-progress";st.bwe=mode==="too-narrow"?120000:174000;st.remoteLoss=mode==="remote-harm"?25/256:17/256;
      st.remoteLost+=3;st.reportTimestamp=st.now;st.localLost=(st.localLost||0)+3;st.aIn-=3;
      st.concealed+=2400;s.e2ee.openedVideo+=8;st.videoLoss=0;
      if(mode==="queue")st.jbMsPerTick=350;
      if(mode==="expired-proof")s.pc.__ucrRecoveredPath={at:st.now-2000,pairId:"p",kind:"handover"};
      if(phase)st.responses++;
    };
    await s.step(1,edge);
    const q=H(s).quality;
    if(mode==="live"||mode==="changed-sender"){
      assert.equal(q.target,1,mode+JSON.stringify(q.cameraArbiter));
      assert.ok(q.videoCapBps>0&&q.videoCapBps<24000,mode+" narrow "+q.videoCapBps);
      assert.equal(q.cadenceProof.visualPlanMode,"constrained-continuity");
      assert.equal(q.cadenceProof.wirePlan.fits,true);
      assert.equal(q.videoFps,5);
      const cap=q.videoCapBps;
      phase=1;await s.step(1,edge);
      if(mode==="live"){
        assert.equal(q.target,1,mode+JSON.stringify(q.cameraArbiter));
        assert.ok(q.videoCapBps>0&&q.videoCapBps<=cap,"no promotion on pending consent");
        assert.equal(q.cadenceProof.wirePlan.fits,true);
      }else assert.notEqual(q.cadenceProof?.visualPlanMode,"constrained-continuity","new sender cannot inherit lease");
    }else{
      assert.notEqual(q.cadenceProof?.visualPlanMode,"constrained-continuity",mode);
    }
  }
});

await check("R21 a previously live wire-paused camera can regain a fully priced narrow picture", async () => {
  for(const mode of ["live","stale","deficit","queue","new-sender","publisher-change","off-on","cold","no-wire","one-window"]){
    const s=makeHarness(329350);s.rtt=.101;s.responses=1;
    let stale=false,deficit=false,generation=1n;
    s.c.ucrRtpReceipt=()=>({version:8,flowing:12,at:s.now,publisherGeneration:generation,publisherEpoch:1n,
      publisherMotion:{sent:38,received:deficit?28:37,since:s.now-800,at:s.now-(stale?700:100)}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{st.bwe=NaN;s.e2ee.openedVideo+=9;st.responses++;});
    await s.step(1,st=>{st.bwe=mode==="cold"?40000:270000;st.remoteLoss=14/256;st.remoteLost+=3;st.concealed+=2400;s.e2ee.openedVideo+=9;st.responses++;});
    assert.equal(H(s).quality.target,mode==="cold"?0:1,mode+" initial tier");
    if(mode!=="cold")assert.equal(H(s).quality.videoCapBps,24000,mode+" initial cap");
    const lossy=st=>{st.remoteLoss=9/256;st.remoteLost+=1;st.videoLoss=0;st.localLost=(st.localLost||0)+1;st.aIn-=1;st.concealed+=1200;s.e2ee.openedVideo+=9;st.responses++;};
    await s.step(1,st=>{lossy(st);st.bwe=40000;});
    assert.equal(H(s).quality.target,0,mode+" 40k cannot pay for camera");
    await s.step(3,st=>{lossy(st);st.bwe=59000;st.sendPackets=17;st.plainPacket=180;st.remote={type:"offer",sdp:OFFER.replace("a=fmtp:111", "a=ptime:60\r\na=fmtp:111")};});
    assert.equal(H(s).quality.target,0,mode+" 59k cannot pay for complete camera ledger");
    await s.step(1,st=>{lossy(st);st.bwe=101000;});
    assert.equal(H(s).quality.target,0,mode+" one current budget window is not a new admission");
    if(mode==="new-sender"){
      const stats=s.pc.getStats;s.pc.getStats=async()=>{const r=await stats();r.get("ov").id="different";return r;};
    }
    if(mode==="off-on"){
      let intent=false;s.c.ucrNativeCameraIntent=()=>intent;
      await s.c.window.__ucrApplyNativeCameraIntent();intent=true;await s.c.window.__ucrApplyNativeCameraIntent();
    }
    stale=mode==="stale";deficit=mode==="deficit";if(mode==="publisher-change")generation=2n;
    await s.step(1,st=>{lossy(st);st.bwe=mode==="no-wire"||mode==="one-window"?59000:106000;if(mode==="queue")st.jbMsPerTick=350;});
    const q=H(s).quality;
    if(mode==="live"){
      assert.equal(q.target,1,"two verified budget windows restore owned camera: "+JSON.stringify(q.cameraArbiter));
      assert.ok(q.videoCapBps>0&&q.videoCapBps<24000);
      assert.equal(q.cadenceProof?.wirePlan?.fits,true);
      assert.equal(q.cadenceProof?.wirePlan?.share,0.8,"return uses cold-admit share, not hold share");
      assert.equal(q.cadenceProof.visualPlanMode,"constrained-return");
      assert.equal(q.videoFps,5);
      const cap=q.videoCapBps;
      await s.step(1,st=>{lossy(st);st.bwe=106000;});
      assert.equal(q.target,1,"newly admitted narrower floor stays live");
      assert.ok(q.videoCapBps>0&&q.videoCapBps<=cap,"no premature 24k promotion on an incomplete framing ledger "+JSON.stringify({cap:q.videoCapBps,prior:cap,arb:q.cameraArbiter,proof:q.cadenceProof}));
      assert.equal(q.cadenceProof.wirePlan.fits,true);
    }else{
      assert.notEqual(q.cadenceProof?.visualPlanMode,"constrained-return",mode+JSON.stringify(q.cameraArbiter));
      assert.equal(q.target,0,mode+" cannot use the narrow return");
    }
  }
});

await check("R21 a current lossy video RR must not double an earned repair interval on a healthy 180ms path", async () => {
  for(const mode of ["retain","severe-video","publisher-deficit","queue","new-sender","low-rtt"]){
    const s=makeHarness(370587);s.rtt=.181;s.responses=1;
    let bad=false;
    s.c.ucrRtpReceipt=()=>({version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:1n,
      publisherMotion:{sent:38,received:bad?28:37,since:s.now-800,at:s.now-120}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(1,st=>{st.bwe=NaN;s.responses++;s.e2ee.openedVideo+=9;});
    const healthy=st=>{st.bwe=370587;st.remoteLoss=13/256;st.remoteLost+=2;st.localLost=(st.localLost||0)+2;st.aIn-=2;st.concealed+=2000;s.responses++;s.e2ee.openedVideo+=9;};
    await s.step(3,healthy);
    const q=H(s).quality,applied=q.videoFps;
    assert.equal(q.videoCapBps,24000,mode+" initial cap");
    assert.ok(applied>=8&&applied<=10,mode+" initial cadence "+applied);
    bad=mode==="publisher-deficit";
    if(mode==="new-sender"){
      const stats=s.pc.getStats;s.pc.getStats=async()=>{const r=await stats();r.get("ov").id="different";return r;};
    }
    await s.step(1,st=>{healthy(st);st.videoLoss=mode==="severe-video"?52/256:24/256;st.videoLost+=2;if(mode==="queue")st.jbMsPerTick=350;if(mode==="low-rtt")st.rtt=.04;});
    if(mode==="retain"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.videoFps,applied,mode+" measured motion must not drop to five "+JSON.stringify(q.cadenceProof));
      assert.equal(q.cadenceProof.wirePlan.fits,true);
      await s.step(1,st=>{healthy(st);st.videoLoss=25/256;st.videoLost+=2;});
      assert.equal(q.videoFps,applied,"second current video report should preserve only earned cadence");
    }else{
      assert.ok(q.videoFps<=5||q.target===0,mode+" must not retain repair cadence "+q.videoFps);
    }
  }
});

await check("R21 an admitted clean residual picture must not fall through the 24k–80k cadence gap",async()=>{
  const s=makeHarness(240000);s.rtt=.001;s.responses=1;
  s.c.ucrRtpReceipt=()=>({version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:1n,
    fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-40},
    publisherMotion:{sent:38,received:38,since:s.now-800,at:s.now-40}});
  await s.c.window.__ucrApplyNativeCameraIntent(null,true);
  await s.step(8,st=>{st.responses++;s.e2ee.openedVideo+=9;});
  await s.step(3,st=>{st.bwe=210000;st.responses++;s.e2ee.openedVideo+=9;});
  const q=H(s).quality;
  assert.equal(q.target,1);assert.ok(q.videoCapBps>=24000&&q.videoCapBps<80000,"expected residual cap "+q.videoCapBps);
  assert.ok(q.videoFps>=10,"clean residual camera fell to "+q.videoFps+"fps: "+JSON.stringify(q.cadenceProof));
  assert.equal(q.cadenceProof.wirePlan.fits,true);
});

await check("R21 first verified route can retain a paid old picture through a missing publisher interval, not a deficit",async()=>{
  for(const mode of ["missing","deficit","partial-deficit","malformed","no-consent","wrong-route","old-proof","local-harm","changed-sender","off","recovered-next","repeated","mixed","mixed-repeat","mixed-real-wire","mixed-no-partial","mixed-deficit","mixed-stale","mixed-partial-deficit","mixed-partial-crossing"]){
    const s=makeHarness(270000);s.rtt=.181;s.responses=1;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{s.e2ee.openedVideo+=9;});
    assert.equal(H(s).quality.videoCapBps,24000,mode+" initial camera");
    s.c.restarting={ice:true,phase:"verify"};
    await s.step(2,st=>{st.reportTimestamp=102000;s.e2ee.openedVideo+=7;});
    s.c.restarting=false;
    s.pc.__ucrRecoveredPath={at:s.now-400,pairId:mode==="wrong-route"?"old":"p",kind:"handover"};
    if(mode==="old-proof")s.pc.__ucrRecoveredPath.at=s.now-2000;
    if(mode.startsWith("mixed"))s.pc.__ucrRecoveredPath.at=s.now+372;
    s.c.ucrRtpReceipt=()=>({version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:1n,
      ...(mode==="deficit"||mode==="malformed"?{publisherMotion:{sent:38,received:mode==="deficit"?30:40,since:s.now-500,at:s.now-100}}:{}),
      ...(mode==="partial-deficit"?{motionSample:{sent:13,received:11,since:s.now-400,at:s.now-100}}:{}),
      ...(mode.startsWith("mixed")?{publisherMotion:{sent:38,received:mode==="mixed-deficit"?30:36,since:s.now-942,at:s.now-(mode==="mixed-stale"?451:200)},
        ...(mode==="mixed-no-partial"?{}:{motionSample:{sent:12,received:mode==="mixed-partial-deficit"?10:12,since:s.now-(mode==="mixed-partial-crossing"?700:386),at:s.now-186}})}:{})});
    if(mode==="mixed-real-wire"){
      // Real V6→V7→V8 bytes cross the actual receipt parser and its
      // normalized projection before reaching the actual sender arbiter.
      // No synthetic version property is injected into the received proof.
      const channel={readyState:"open",bufferedAmount:0,send(){}};
      Object.assign(s.c,{TextEncoder,e2eeChannelV2:channel,e2eeAdapterReady:true,ucrNativeRtpMode:true});
      vm.runInNewContext(section("function readAscii(","function receiveE2eeChunk("),s.c);
      const project=vm.runInNewContext("("+section("function ucrRtpReceipt(","function ucrStartNativeRtpHealth(").trim()+")",s.c);
      let injected=false;
      s.c.ucrRtpReceipt=(pc,now,reset)=>{
        if(!injected&&!reset){
          injected=true;
          const savedNow=s.now,savedSealed=s.sealed;
          try{
            const inject=(version,seq,count,at,sealed)=>{
              s.now=at;s.sealed=sealed;
              project(pc,at,false); // actual bounded version negotiation owner
              const wire=new Uint8Array(version===6?89:version===7?98:109);
              wire.set(new TextEncoder().encode("UCRRTP0"+version));
              const d=new DataView(wire.buffer);
              d.setUint32(8,seq);d.setUint32(12,count);d.setUint16(16,60);d.setBigUint64(18,1n);d.setBigUint64(26,1n);
              if(version>=7){d.setUint8(89,1);d.setUint16(90,38);d.setUint16(92,37);d.setUint16(94,742);d.setUint16(96,10);}
              assert.equal(s.c.ucrReceiveRtpReceipt(channel,wire.buffer),true);
            };
            inject(6,1,100,savedNow-690,savedSealed-26);
            inject(7,2,113,savedNow-440,savedSealed-13);
            inject(8,3,125,savedNow-190,savedSealed);
          }finally{s.now=savedNow;s.sealed=savedSealed;}
          const actual=project(pc,now,false);
          assert.equal(actual?.version,8,"accepted V8 must survive real receipt projection");
          assert.equal(actual.publisherMotion.received,37);
          assert.equal(actual.motionSample.received,12);
          assert.equal(actual.motionSample.sent,13);
          return actual;
        }
        return project(pc,now,reset);
      };
    }
    if(mode==="changed-sender"){
      const stats=s.pc.getStats;s.pc.getStats=async()=>{const r=await stats();r.get("ov").id="different";return r;};
    }
    if(mode==="off"){
      s.c.ucrNativeCameraIntent=()=>false;
      await s.c.window.__ucrApplyNativeCameraIntent();
    }
    const current=st=>{st.bwe=242000;st.pair="succeeded";st.remoteLoss=10/256;st.reportTimestamp=st.now;
      st.remoteLost+=2;st.videoLoss=12/256;st.videoLost+=1;st.localLost=(st.localLost||0)+3;st.aIn-=3;
      st.concealed+=2400;s.e2ee.openedVideo+=8;if(mode!=="no-consent")st.responses++;
      if(mode==="local-harm")st.jbMsPerTick=350;};
    await s.step(1,current);
    const q=H(s).quality;
    if(mode==="missing"||mode==="repeated"||mode==="recovered-next"||mode==="mixed"||mode==="mixed-repeat"||mode==="mixed-real-wire"){
      assert.equal(q.target,1,mode+" "+JSON.stringify(q.cameraArbiter));
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cadenceProof.wirePlan.fits,true);
      if(mode==="recovered-next")s.c.ucrRtpReceipt=()=>({version:8,flowing:12,at:s.now,publisherGeneration:1n,publisherEpoch:1n,
        publisherMotion:{sent:38,received:37,since:s.now-800,at:s.now-100}});
      if(mode==="mixed-repeat"){const held=s.c.ucrRtpReceipt();s.c.ucrRtpReceipt=()=>held;}
      await s.step(1,current);
      assert.notEqual(q.cameraArbiter.reason,"hold-verified-receipt-gap","one old-camera window cannot rearm");
      assert.equal(q.target,mode==="recovered-next"||mode==="mixed"?1:0,mode+" return must follow independently recovered receipt, not prior grace");
    }else{
      assert.notEqual(q.cameraArbiter?.reason,"hold-verified-receipt-gap",mode);
      assert.equal(q.target,0,mode+" must not preserve the camera");
    }
  }
});

await check("R20 directional quorum never treats reverse playout as proof of remote speech", async () => {
  const clean = {
    transportOk:true,localHealthy:true,receiveLossRatio:0,receivePressure:false,
    receiveUncertain:false,concealmentOk:true,startupConcealmentHold:false,
    remoteLoss:0,remoteEcho:false,severeLossTicks:0,deliveryMeasured:true,
    deliveryRatio:1,deliveryOk:true,quality:1,provedSpeechSpike:false,
  };
  assert.equal(mediaArbiter.evaluateSpeechQuorum(clean).healthy,true);
  for (const edit of [
    // tcp-default R21 turn 3: local ingress and reverse speech were perfect,
    // but no newer proof from the actual receiving leg accompanied the RR.
    // A genuinely current report must still protect the far-end speech.
    {remoteLoss:40/256,severeLossTicks:1},
    {remoteLoss:46/256,severeLossTicks:1},
    {remoteLoss:61/256,severeLossTicks:1},
    {remoteLoss:1,severeLossTicks:1},
    {remoteLoss:40/256,severeLossTicks:2},
    {remoteLoss:46/256,severeLossTicks:2},
    {remoteLoss:null}, {remoteLoss:NaN}, {deliveryOk:false}, {transportOk:false},
    {receivePressure:true,receiveLossRatio:0.11}, {concealmentOk:false},
  ]) assert.equal(mediaArbiter.evaluateSpeechQuorum({...clean,...edit}).healthy,false);
});

await check("R20 severe historical report permits one hold only with full newer scoped duplex proof", async () => {
  const base = {
    veto:"remote-speech",firstAdverse:true,severeLossTicks:1,fresh:true,echo:false,
    remoteLoss:46/256,receiveRatio:0,videoLoss:0,now:1940,repairAt:1000,repairCurrent:true,
    generation:1n,epoch:2n,
    mixed:{reportSerial:9,heldSerial:0,raw:46,merged:46,expected:50,received:41,
      observedAt:1100,publisherGeneration:1n,publisherEpoch:2n},
    publisher:{sent:38,received:38,since:1200,at:1900},publisherCurrent:true,
    deliveryRatio:1,direction:{fraction:0,serial:8,observedAt:1900},
    interval:{serial:8,lost:0,expected:35,observedAt:1900},
  };
  assert.equal(mediaArbiter.evaluateSpeechRecovery(base),true);
  for (const edit of [
    {mixed:null}, {interval:null}, {direction:{...base.direction,fraction:46}},
    {epoch:3n},{repairCurrent:false},{severeLossTicks:2},{firstAdverse:false},{echo:true},
    {publisher:{...base.publisher,since:900}},
    {publisher:{...base.publisher,received:37}},
    {interval:{...base.interval,expected:13}},
    {interval:{...base.interval,lost:1}},
    {interval:{...base.interval,serial:7}},
    {direction:{...base.direction,observedAt:1200}},
    {receiveRatio:1/50},{remoteLoss:0.25},{videoLoss:0.01},{fresh:false},
  ]) assert.equal(mediaArbiter.evaluateSpeechRecovery({...base,...edit}),false,
    JSON.stringify(edit,(_,v)=>typeof v==="bigint"?String(v):v));
});

await check("R20 actual camera path grants the new severe recovery hold only with both newer lossless intervals", async () => {
  for (const mode of ["proved","missing","adverse","old","foreign","partial","local-harm"]) {
    const s=makeHarness(280000);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2);
    const q=H(s).quality;
    const at=s.now-120;
    s.pc.__ucrRecoveredPath={at,pairId:"p",kind:"stall"};
    s.c.ucrRtpReceipt=()=>({
      version:7,publisherGeneration:1n,publisherEpoch:2n,flowing:2,delta:38,at:s.now,
      publisherMotion:{sent:38,received:mode==="partial"?37:38,since:s.now-700,at:s.now-20},
      mixed:mode==="missing"?null:{raw:46,merged:46,heldSerial:0,reportSerial:9,publisherGeneration:1n,
        publisherEpoch:mode==="foreign"?3n:2n,expected:50,received:41,observedAt:at+185},
      directional:{fraction:mode==="adverse"?46:0,serial:8,observedAt:s.now-(mode==="old"?960:20),receivedAt:s.now-10},
      audioInterval:mode==="missing"?null:{serial:8,lost:mode==="adverse"?9:0,expected:38,
        observedAt:s.now-(mode==="old"?960:20)}
    });
    const tick=st=>{
      st.remoteLoss=46/256;st.remoteLost+=9;
      if(mode==="local-harm")st.concealed+=9600;
    };
    await s.step(1,tick);
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",mode==="proved",mode+JSON.stringify(q.cameraArbiter));
    assert.equal(q.cameraArbiter.speechCarriesBase,false,mode);
    if(mode==="proved"){
      assert.equal(q.videoCapBps,24000);
      assert.equal(H(s).audio.outboundLossLevel,4,"recovery cannot clear speech severity");
      await s.step(1,tick);
      assert.equal(q.videoCapBps,0,"one report cannot renew retention");
    }else{
      assert.ok(q.videoCapBps<=24000,mode+" cannot promote via missing recovery proof");
    }
  }
});

await check("R20 boundary decision never rearms on time, stale receipt or a route change", async () => {
  let decision=mediaArbiter.stepSpeechBoundary(null,{freshClean:false,eligible:true});
  assert.deepEqual(decision,{hold:true,used:true});
  for(const now of [100,1500,10000]){
    decision=mediaArbiter.stepSpeechBoundary(decision,{now,freshClean:false,eligible:true});
    assert.deepEqual(decision,{hold:false,used:true});
  }
  decision=mediaArbiter.stepSpeechBoundary(decision,{freshClean:false,eligible:false,routeChanged:true});
  assert.deepEqual(decision,{hold:false,used:true});
  decision=mediaArbiter.stepSpeechBoundary(decision,{freshClean:true,eligible:false});
  assert.deepEqual(decision,{hold:false,used:false});
  assert.deepEqual(mediaArbiter.stepSpeechBoundary(decision,{freshClean:false,eligible:true}),{hold:true,used:true});
});

await check("R22 bounded recovery credit is next-window local-only, never a generic rearm",async()=>{
  const spent=mediaArbiter.stepSpeechBoundary(null,{freshClean:false,eligible:true});
  const arm=()=>mediaArbiter.stepSpeechBoundary(spent,{freshClean:false,eligible:false,recoveredCredit:true});
  assert.deepEqual(arm(),{hold:false,used:true,localCredit:true});
  assert.deepEqual(mediaArbiter.stepSpeechBoundary(arm(),{freshClean:false,eligible:true,creditSameOwner:true}),
    {hold:false,used:true},"moderate recovery cannot rearm a historical remote or publisher exception");
  assert.deepEqual(mediaArbiter.stepSpeechBoundary(arm(),{freshClean:false,eligible:true,localEligible:true,creditSameOwner:false}),
    {hold:false,used:true},"foreign or repeated evidence cannot borrow credit");
  assert.deepEqual(mediaArbiter.stepSpeechBoundary(arm(),{freshClean:false,eligible:false}),{hold:false,used:true},"missing evidence expires credit");
  const once=mediaArbiter.stepSpeechBoundary(arm(),{freshClean:false,eligible:true,localEligible:true,creditSameOwner:true});
  assert.deepEqual(once,{hold:true,used:true});
  assert.deepEqual(mediaArbiter.stepSpeechBoundary(once,{freshClean:false,eligible:true,localEligible:true,creditSameOwner:true}),{hold:false,used:true});
});

await check("R22 complete playout and pause-return evidence is exact, current and owner-bound",async()=>{
  const receive={exact:true,received:50,lost:2,elapsed:1000};
  const local={now:2000,receive,freshPlayout:true,sampledNetEq:true,queuePressure:false,
    lossUncertain:false,concealedPct:3.45,discarded:0,jbMs:80,authenticatedDelta:48};
  const window=mediaArbiter.observeBaseRecoveryPlayout(local);
  assert.deepEqual(window,{from:1000,at:2000});
  for(const edit of [
    {receive:{...receive,exact:false}},{receive:{...receive,elapsed:699}},{receive:{...receive,elapsed:1501}},
    {receive:{...receive,received:44,lost:4}},{receive:{...receive,lost:-1}},{receive:{...receive,received:10000}},
    {freshPlayout:false},{sampledNetEq:false},{queuePressure:true},{lossUncertain:true},{concealedPct:8},
    {concealedPct:null},{discarded:1},{jbMs:300},{jbMs:null},{authenticatedDelta:1},{authenticatedDelta:44},
  ])assert.equal(mediaArbiter.observeBaseRecoveryPlayout({...local,...edit}),null,JSON.stringify(edit));
  const scope={track:{},sender:{},audio:"a",video:"v",receiver:"r",pair:"p",repair:null,
    parameterEpoch:1,gather:{},activation:1,generation:1n,publisherEpoch:1n};
  const pause={...scope,at:1000};
  assert.equal(mediaArbiter.speechPauseScopeStatus(pause,scope,2000),"current");
  const unavailable={...scope,generation:undefined,publisherEpoch:null};
  assert.equal(mediaArbiter.speechPauseScopeStatus(pause,unavailable,2000),"unobserved");
  assert.equal(mediaArbiter.sameSpeechPauseScope(pause,unavailable,2000),false);
  assert.equal(mediaArbiter.speechPauseScopeStatus(pause,{...unavailable,publisherEpoch:2n},2000),"changed");
  assert.equal(mediaArbiter.speechPauseScopeStatus(pause,{...unavailable,track:{}},2000),"changed");
  assert.equal(mediaArbiter.speechPauseScopeStatus(pause,scope,17000),"expired");
  const publisher={sent:38,received:36,since:1050,at:1800};
  const direction={serial:3,fraction:10,observedAt:1700,receivedAt:1900};
  const interval={serial:3,expected:50,lost:2,observedAt:1700};
  const proof={pause,scope,now:2000,localWindow:window,publisher,publisherCurrent:true,packetMs:20,
    packetsPerSecond:50,direction,interval,remoteFresh:true,remoteEcho:false,remoteLoss:10/256,
    videoFresh:true,videoLoss:0,speechHealthy:true,routeReady:true};
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn(proof).ok,true);
  // A 470ms-old independent observation can still end within both full
  // post-pause windows, if the receipt actually arrived freshly. A late
  // receipt or report before either current window cannot qualify.
  const coherent={...proof,direction:{...direction,observedAt:1530},interval:{...interval,observedAt:1530}};
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn(coherent).ok,true);
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...coherent,direction:{...coherent.direction,receivedAt:1540}}).ok,false);
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...coherent,direction:{...coherent.direction,observedAt:1049},
    interval:{...coherent.interval,observedAt:1049}}).ok,false);
  for(const edit of [
    {pause:null},{scope:{...scope,track:{}}},{scope:{...scope,receiver:"foreign"}},
    {scope:{...scope,pair:"foreign"}},{scope:{...scope,repair:{}}},{scope:{...scope,gather:{}}},
    {scope:{...scope,generation:2n}},{scope:{...scope,publisherEpoch:2n}},{scope:{...scope,activation:2}},
    {scope:{...scope,parameterEpoch:2}},{now:17000},{localWindow:{...window,from:999}},
    {localWindow:{...window,from:1301}},{localWindow:{...window,from:NaN}},{publisherCurrent:false},
    {publisher:{...publisher,received:34}},{publisher:{...publisher,since:999}},{publisher:{...publisher,at:2010}},
    {publisher:{...publisher,at:1500}},{direction:null},{direction:{...direction,receivedAt:undefined}},{direction:{...direction,receivedAt:2010}},{direction:{...direction,receivedAt:1699}},{interval:null},{interval:{...interval,serial:4}},
    {direction:{...direction,observedAt:1000}},{interval:{...interval,observedAt:1699}},
    {interval:{...interval,lost:5}},{interval:{...interval,expected:20}},{interval:{...interval,expected:513}},
    {direction:{...direction,fraction:11+4}},{remoteFresh:false},{remoteEcho:true},{remoteLoss:0.08},
    {videoFresh:false},{videoLoss:0.05},{routeReady:false},{speechHealthy:false},
  ])assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...proof,...edit}).ok,false,
    JSON.stringify(edit,(_,v)=>typeof v==="bigint"?String(v):v));
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...proof,interval:null}).reason,"subscriber-window");
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...proof,publisher:{...publisher,received:34}}).reason,"publisher-window");
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...proof,localWindow:null}).reason,"local-window");
  assert.equal(mediaArbiter.evaluateSpeechPauseReturn({...proof,scope:{...scope,receiver:"foreign"}}).reason,"pause-owner");
});

// Replay the measured 5–8% receiver windows, not a forged clean report.
// Current publisher receipts are distinct and independently timestamped.
function recoveryReceipt(s, config = {}) {
  const serial = Math.floor(s.now / 1000), raw = Math.round(s.remoteLoss * 256);
  const at=s.now-100;
  const direction = {serial, fraction:10, observedAt:at, receivedAt:s.now-10};
  const interval={serial, expected:50, lost:2, observedAt:at};
  return {version:8,flowing:12,at:s.now-20,publisherGeneration:config.generation??1n,publisherEpoch:1n,
    publisherMotion:{sent:38,received:config.publisher??37,since:s.now-850,at:s.now-100},
    merge:{publisherGeneration:config.generation??1n,publisherEpoch:1n,reportSerial:config.serial??serial,
      raw,merged:raw,heldSerial:0,observedAt:s.now-110},
    ...(config.direction===false?{}:{directional:direction,audioInterval:interval})};
}
function recoverySpeech(s, lost, received, concealed, remote=5/256, videoLoss=0) {
  s.remoteLoss=remote;s.remoteLost+=Math.max(0,Math.round(remote*50));
  s.videoLoss=videoLoss;s.videoLost+=Math.max(0,Math.round(videoLoss*50));
  s.localLost=(s.localLost||0)+lost;s.aIn+=received-50;s.concealed+=Math.round(concealed*480);
  s.responses=(s.responses||0)+1;s.e2ee.openedVideo+=9;
}

await check("R23 speech return spends only proved cadence under the same payload-first wire contract",async()=>{
  const rich=mediaArbiter.createCameraWireBudget({bwe:300000,voiceReserveBps:120000,overheadPerFrameBps:2560});
  assert.equal(mediaArbiter.planConstrainedCamera(rich,24000,true).fps,5);
  assert.equal(mediaArbiter.planConstrainedCamera(rich,24000,false,10).fps,5);
  const retained=mediaArbiter.planConstrainedCamera(rich,24000,true,10);
  assert.equal(retained.fps,10);assert.equal(retained.payloadBps,24000);
  assert.equal(retained.wire.share,.8);assert.ok(retained.wire.fits);
  const less=mediaArbiter.createCameraWireBudget({bwe:205000,voiceReserveBps:120000,overheadPerFrameBps:2560});
  const priced=mediaArbiter.planConstrainedCamera(less,24000,true,10);
  assert.equal(priced.payloadBps,24000,"do not trade the admitted payload for speculative motion");
  assert.equal(priced.fps,6);assert.ok(priced.wire.fits);
  const reprice=mediaArbiter.planVisualCadence({budget:less,payloadBps:24000,target:1,baseAdmitted:true,
    appliedFps:0,constrainedHold:true,constrainedReturn:true,returnCadenceCeiling:10,rttMs:180});
  assert.equal(reprice.lowFps,6);assert.equal(reprice.recovery.frameIntervalMs,1000/6);
  assert.equal(mediaArbiter.planConstrainedCamera(rich,24000,true,NaN).fps,5);
});

await check("R22 previously short or overlapping publisher evidence cannot rearm against a new packetization rate",async()=>{
  const scope={track:{},sender:{},pair:"p",repair:null,audioSender:"a",videoSender:"v",parameterEpoch:1,generation:1n,epoch:1n};
  function floor(now, sent, previous=null, packetMs=20, packetsPerSecond=50){
    const pm={sent,received:sent,since:now-850,at:now-100};
    const receipt={version:8,publisherMotion:pm,publisherGeneration:1n,publisherEpoch:1n,
      merge:{reportSerial:now/1000,heldSerial:0,raw:5,merged:5,publisherGeneration:1n,publisherEpoch:1n,observedAt:now-110}};
    return mediaArbiter.advancePublisherFloor({previous,previousAt:now-1000,now,scope,receipt,
      report:mediaArbiter.readPublisherReport({receipt,now,routeSince:0,remoteLoss:5/256,fresh:true,echo:false}),
      delivery:mediaArbiter.readPublisherDelivery({now,routeSince:0,publisherMotion:pm}),rtt:.1,packetMs,packetsPerSecond,
      cameraActive:true,speechHealthy:true,wireOk:true,concealmentOk:true,routeConnected:true,
      receive:{exact:true,elapsed:1000,ratio:.04},localOk:true,remoteOk:true,freshPlayout:true,
      queuePressure:false,lossUncertain:false,concealedPct:4,discarded:0,remoteFresh:true,remoteEcho:false,
      remoteLoss:5/256,videoFresh:true,videoLoss:0,severeLossTicks:0,veto:null});
  }
  const short=floor(1000,17),full=floor(1000,38);
  assert.equal(short.next.fullMotionWindow,false);assert.equal(full.next.fullMotionWindow,true);
  const local=(at)=>({receiver:"r",recovery:{from:at-1000,at}});
  const inputs=(prior,next)=>({previous:prior.next,current:next.next,priorPlayout:local(1000),playout:local(2000),
    directWrite:true,advancingWrite:next.advancingWrite,videoFresh:true,videoLoss:0});
  assert.equal(mediaArbiter.rearmMeasuredSpeechBoundary(inputs(short,floor(2000,17,short.next,60,17))),false);
  assert.equal(mediaArbiter.rearmMeasuredSpeechBoundary(inputs(full,floor(2000,17,full.next,60,17))),true);
  const overlap=inputs(full,floor(2000,17,full.next,60,17));overlap.current={...overlap.current,window:{...overlap.current.window,since:800}};
  assert.equal(mediaArbiter.rearmMeasuredSpeechBoundary(overlap),false);
});

await check("R22 existing camera can rearm its one-shot local boundary only after independent current speech windows",async()=>{
  for(const mode of ["two-windows","one-window","cached-report","receiver-change","publisher-epoch","real-adverse","queue"]){
    const s=makeHarness(285000);s.rtt=.101;s.responses=1;
    let config={direction:false};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.responses++;s.e2ee.openedVideo+=9;});
    s.c.ucrRtpReceipt=()=>recoveryReceipt(s,config);
    await s.step(2,st=>recoverySpeech(st,1,49,3));
    const q=H(s).quality;
    assert.equal(q.videoCapBps,24000,mode+" initial cap "+JSON.stringify({cap:q.videoCapBps,arb:q.cameraArbiter}));
    const boundary=st=>recoverySpeech(st,4,44,7.4);
    await s.step(1,boundary);
    assert.equal(q.cameraArbiter.reason,"hold-loss-boundary",mode+" first one-shot "+JSON.stringify(q.cameraArbiter));
    assert.equal(q.videoCapBps,24000);
    await s.step(1,st=>recoverySpeech(st,3,48,3.8));
    assert.equal(q.videoCapBps,24000);
    if(mode!=="one-window"){
      if(mode==="cached-report")config.serial=Math.floor(s.now/1000);
      if(mode==="receiver-change")s.receiverId="new-speech-receiver";
      if(mode==="publisher-epoch")config.generation=2n;
      await s.step(1,st=>{recoverySpeech(st,3,45,6.1);if(mode==="queue")st.jbMsPerTick=350;});
      // Restore fixture switches only for the subsequent boundary verdict.
      if(mode==="cached-report")delete config.serial;
      if(mode==="queue")s.jbMsPerTick=25;
    }
    await s.step(1,mode==="real-adverse"?st=>recoverySpeech(st,6,44,11.9):boundary);
    if(mode==="two-windows"){
      assert.equal(q.cameraArbiter.reason,"hold-loss-boundary",mode+" independently rearmed "+JSON.stringify(q.cameraArbiter));
      assert.equal(q.videoCapBps,24000);
      assert.ok(H(s).audio.lossPressure,"measured tolerance must not clear speech pressure");
      await s.step(1,boundary);assert.equal(q.target,0,"same loss episode cannot keep renewing its credit");
    }else{
      assert.notEqual(q.cameraArbiter.reason,"hold-loss-boundary",mode+" cannot rearm");
      if(mode==="real-adverse")assert.equal(q.target,0,"actual speech harm remains hard stop");
    }
  }
});

await check("R22 a proven previously admitted speech-paused camera can return on a new full duplex observation",async()=>{
  for(const mode of ["verified","observed-high","missing-subscriber","stale-subscriber","wrong-subscriber","publisher-deficit","publisher-epoch","receiver-change","off-on","queue","true-adverse","no-wire"]){
    const s=makeHarness(285000);s.rtt=.181;s.responses=1;
    let config={direction:false};
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.responses++;s.e2ee.openedVideo+=9;});
    s.c.ucrRtpReceipt=()=>{
      const r=recoveryReceipt(s,config);
      if(mode==="stale-subscriber"&&r.directional){r.directional.observedAt=s.now-1300;r.audioInterval.observedAt=s.now-1300;}
      if(mode==="wrong-subscriber"&&r.audioInterval){r.audioInterval.serial++;}
      return r;
    };
    await s.step(2,st=>recoverySpeech(st,1,49,3));
    const q=H(s).quality;assert.equal(q.videoCapBps,24000,mode+" initial cap "+JSON.stringify({cap:q.videoCapBps,arb:q.cameraArbiter}));
    // Real local loss/NetEq damage is not a rounding allowance. A camera
    // must pause even on a generously budgeted healthy publisher.
    if(mode==="observed-high")config.publisher=35;
    await s.step(1,st=>mode==="observed-high"?recoverySpeech(st,4,44,8.43,8/256,14/256):recoverySpeech(st,6,44,11.87,8/256,.055));
    assert.equal(q.target,0,mode+" must protect speech before any recovery");
    if(mode==="observed-high")config.publisher=36;
    config.direction=mode!=="missing-subscriber";
    if(mode==="publisher-deficit")config.publisher=32;
    if(mode==="publisher-epoch")config.generation=2n;
    if(mode==="receiver-change")s.receiverId="new-speech-receiver";
    if(mode==="off-on"){let intent=false;s.c.ucrNativeCameraIntent=()=>intent;await s.c.window.__ucrApplyNativeCameraIntent();intent=true;await s.c.window.__ucrApplyNativeCameraIntent();}
    await s.step(1,st=>{
      recoverySpeech(st,mode==="true-adverse"?6:2,mode==="true-adverse"?44:50,mode==="true-adverse"?11.87:3.45,mode==="observed-high"?15/256:5/256);
      if(mode==="queue")st.jbMsPerTick=350;
      if(mode==="no-wire")st.bwe=35000;
    });
    if(mode==="verified"||mode==="observed-high"){
      assert.equal(q.target,1,"verified full post-pause local and publisher window + new receiver report must restore the owned picture "+JSON.stringify(q.cameraArbiter));
      assert.ok(q.videoCapBps>0&&q.videoCapBps<=24000);
      assert.equal(q.cadenceProof?.wirePlan?.share,0.8);
      assert.equal(q.cadenceProof?.wirePlan?.fits,true);
      assert.ok(H(s).audio.lossPressure,"return must not clear the original speech hold");
      assert.equal(q.cameraArbiter.speechPauseReturn,true);
      await s.step(1,st=>recoverySpeech(st,6,44,11.87));
      assert.equal(q.target,0,"a real subsequent harmful window must still stop the camera");
      assert.equal(q.cameraArbiter.speechPauseReturn,false,"the spent proof is not an admission latch");
    }else assert.equal(q.target,0,mode+" cannot accelerate return "+JSON.stringify(q.cameraArbiter));
  }
});

for(const mode of ["consent-at-stop","missing-at-stop","missing-after-stop","consent-after-stop","route-owner-stop",
                   "pair-changed","receiver-changed","generation-changed","off-on","dtls-broken","no-current-proof",
                   "proved-cadence","ambiguous-encoder-cadence","coherent-470ms","stale-receipt","pre-window-report","expired-anchor"])await check("R23 pause owner "+mode,async()=>{
    const s=makeHarness(285000);s.rtt=.181;s.responses=1;
    let config={direction:false}, noReceipt=false;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(2,st=>{st.responses++;s.e2ee.openedVideo+=9;});
    s.c.ucrRtpReceipt=()=>{
      if(noReceipt)return null;
      const r=recoveryReceipt(s,config);
      if(r.directional&&["coherent-470ms","stale-receipt","pre-window-report"].includes(mode)){
        const observed=s.now-(mode==="pre-window-report"?860:470);
        r.directional.observedAt=observed;r.audioInterval.observedAt=observed;
        if(mode==="stale-receipt")r.directional.receivedAt=s.now-460;
      }
      return r;
    };
    if(mode==="proved-cadence"||mode==="ambiguous-encoder-cadence")s.encodedFps=10;
    if(mode==="ambiguous-encoder-cadence"){
      const stats=s.pc.getStats;
      s.pc.getStats=async()=>{const rows=await stats();return new Map([["second-video",{type:"outbound-rtp",kind:"video",id:"other-encoder",ssrc:99,framesEncoded:s.vFrames}],...rows]);};
    }
    await s.step(2,st=>recoverySpeech(st,1,49,3));
    const q=H(s).quality;
    assert.equal(q.videoCapBps,24000,mode+" initial");
    if(mode==="route-owner-stop"){
      await s.step(2,st=>{st.pair="in-progress";recoverySpeech(st,2,50,3.8);st.responses=undefined;});
    }else{
      if(mode==="consent-at-stop")s.pair="in-progress";
      if(mode==="missing-at-stop")noReceipt=true;
      await s.step(1,st=>recoverySpeech(st,6,44,11.87,8/256,.055));
    }
    assert.equal(q.target,0,mode+" actual speech/route safety must stop the camera "+JSON.stringify(q.cameraArbiter));
    noReceipt=false;s.pair="succeeded";
    config.direction=true;
    if(["missing-after-stop","consent-after-stop","pair-changed","receiver-changed","generation-changed","dtls-broken"].includes(mode)){
      if(mode==="missing-after-stop")noReceipt=true;
      if(mode==="consent-after-stop")s.pair="in-progress";
      if(mode==="pair-changed")s.pairId="different-pair";
      if(mode==="receiver-changed")s.receiverId="different-receiver";
      if(mode==="generation-changed")config.generation=2n;
      if(mode==="dtls-broken")s.dtls="failed";
      await s.step(1,st=>recoverySpeech(st,2,50,3.45));
      assert.equal(q.target,0,mode+" unproved path cannot restore");
      noReceipt=false;s.pair="succeeded";s.pairId="p";s.receiverId="incoming";config.generation=1n;s.dtls="connected";
    }
    if(mode==="off-on"){let intent=false;s.c.ucrNativeCameraIntent=()=>intent;await s.c.window.__ucrApplyNativeCameraIntent();intent=true;await s.c.window.__ucrApplyNativeCameraIntent();}
    if(mode==="no-current-proof")config.direction=false;
    if(mode==="expired-anchor"){noReceipt=true;await s.step(16,st=>recoverySpeech(st,2,50,3.45));noReceipt=false;}
    await s.step(1,st=>recoverySpeech(st,2,50,3.45));
    if(["consent-at-stop","missing-at-stop","missing-after-stop","consent-after-stop","route-owner-stop","proved-cadence","ambiguous-encoder-cadence","coherent-470ms"].includes(mode)){
      assert.equal(q.target,1,mode+" must return only on complete new duplex evidence "+JSON.stringify(q.cameraArbiter));
      assert.equal(q.cameraArbiter.speechPauseReturn,true,mode+" exact paused owner");
      assert.ok(q.videoCapBps>0&&q.videoCapBps<=24000);
      assert.equal(q.cadenceProof?.wirePlan?.share,0.8);
      assert.equal(q.cadenceProof?.wirePlan?.fits,true);
      assert.equal(q.videoFps,mode==="proved-cadence"?10:5,mode+" may retain observed cadence, not its higher target");
    }else{
      assert.equal(q.target,0,mode+" cannot reanimate an old owner "+JSON.stringify(q.cameraArbiter));
    }
});

await check("R20 V8 newer downstream transport recovery authorizes one camera hold without treating speech as clean",async()=>{
  for(const mode of ["live","missing","wrong-serial","foreign-epoch","stale","partial","local-harm","real-uplink-loss","repeat"]){
    const s=makeHarness(348489);
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(4);
    s.c.restarting={ice:true,phase:"verify"};
    await s.step(1,st=>{st.reportTimestamp=104000;st.aIn-=50;s.e2ee.openedAudio-=50;});
    s.c.restarting=false;
    s.c.ucrRtpReceipt=()=>({
      version:8,flowing:1,at:s.now-21,publisherEpoch:1n,publisherGeneration:1n,
      directional:{fraction:35,serial:9,observedAt:s.now-800,receivedAt:s.now-21},
      publisherMotion:{sent:38,received:mode==="partial"?37:38,since:s.now-775,at:s.now-35},
      merge:{publisherEpoch:mode==="foreign-epoch"?2n:1n,publisherGeneration:1n,reportSerial:15,
        heldSerial:9,raw:mode==="real-uplink-loss"?5:0,merged:35,observedAt:s.now-350},
      downlinkRecovery:mode==="missing"?null:{heldSerial:mode==="wrong-serial"?8:9,expected:30,
        duration:580,observedAt:s.now-(mode==="stale"?300:50),reportSerial:15},
    });
    const tick=st=>{
      st.reportTimestamp=st.now;st.remoteLoss=35/256;st.remoteLost+=7;
      s.e2ee.openedVideo+=10;if(mode==="local-harm")st.concealed+=9600;
    };
    await s.step(1,tick);
    const q=H(s).quality;
    const valid=["live","repeat"].includes(mode);
    assert.equal(q.cameraArbiter.reason==="hold-loss-boundary",valid,mode+JSON.stringify(q.cameraArbiter));
    assert.equal(q.cameraArbiter.speechCarriesBase,false);
    if(valid){
      assert.equal(q.videoCapBps,24000);
      assert.equal(H(s).audio.outboundLossLevel,4);
      if(mode==="repeat"){await s.step(1,tick);assert.notEqual(q.cameraArbiter.reason,"hold-loss-boundary");}
    }
  }
});

await check("R21 recovered decision gap retains exact mixed publisher anchor for one later rounding window", async()=>{
  for(const mode of ["live","overlap","stale","epoch","replay","bad-suffix","held","deficit","severe","queue","wire","prior-low","no-return","video-harm","local-harm","changed-camera","intent-off-on","repair","prior-stale","prior-short"]){
    const s=makeHarness(270876);
    s.rtt=.181;
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    await s.step(4);
    s.c.restarting={ice:true,phase:"verify"};
    await s.step(4,st=>{st.reportTimestamp=104000;});
    s.c.restarting=false;
    s.pc.__ucrRecoveredPath={at:s.now-1500,pairId:"p",kind:"handover"};
    let phase=0;
    s.c.ucrRtpReceipt=()=>{
      const generation=7n,epoch=phase&&mode==="epoch"?4n:3n;
      const base={version:8,publisherGeneration:generation,publisherEpoch:epoch,flowing:3,sent:38,
        delta:phase?33:35,at:s.now-178,
        publisherMotion:{sent:38,received:phase?(mode==="deficit"?33:34):(mode==="prior-low"?34:36),
          since:s.now-(phase&&mode==="overlap"?1200:!phase&&mode==="prior-short"?600:950),at:s.now-(phase&&mode==="stale"||!phase&&mode==="prior-stale"?500:190)}};
      if(!phase)return {...base,
        mixed:{raw:8,merged:8,expected:32,received:mode==="bad-suffix"?30:31,heldSerial:0,
          reportSerial:15,publisherGeneration:generation,publisherEpoch:epoch,observedAt:s.now-929}};
      return {...base,merge:{raw:mode==="severe"?23:15,merged:mode==="severe"?23:15,
        heldSerial:mode==="held"?8:0,reportSerial:mode==="replay"?15:16,
        publisherGeneration:generation,publisherEpoch:epoch,observedAt:s.now-928}};
    };
    const tick=st=>{
      st.reportTimestamp=st.now;
      st.remoteLoss=(phase?(mode==="severe"?23:15):8)/256;st.remoteLost+=phase?3:1;
      st.localLost=(st.localLost||0)+3;st.aIn-=3;st.concealed+=phase?3005:2304;
      st.videoLoss=phase?(mode==="video-harm"?15/256:9/256):0;
      if(phase&&mode==="local-harm")st.concealed+=3000;
      if(phase)st.videoLost+=1;
      if(phase&&mode==="queue")st.jbMsPerTick=350;
      if(phase&&mode==="wire")st.bwe=70000;
    };
    await s.step(1,tick);
    const q=H(s).quality;
    if(mode==="live")assert.equal(q.cameraArbiter.decisionContextHold,true,mode+" previous healthy camera: "+JSON.stringify(q.cameraArbiter));
    assert.equal(q.cameraArbiter.speechCarriesBase,false);
    if(mode==="no-return")await s.step(1,st=>{st.remoteLoss=.3;st.remoteLost+=15;});
    phase=1;
    if(mode==="changed-camera")s.pc.getSenders()[1].track={...s.camera};
    if(mode==="intent-off-on"){
      s.camera.enabled=false;await s.c.window.__ucrApplyNativeCameraIntent();
      s.camera.enabled=true;await s.c.window.__ucrApplyNativeCameraIntent();
    }
    if(mode==="repair")s.pc.__ucrRecoveredPath={...s.pc.__ucrRecoveredPath};
    await s.step(1,tick);
    const keep=mode==="live";
    assert.equal(q.cameraArbiter.pooledDelivery,keep,mode+JSON.stringify(q.cameraArbiter));
    if(keep){
      assert.equal(q.videoCapBps,24000);
      assert.equal(q.cameraArbiter.speechCarriesBase,false);
      await s.step(1,tick);
      assert.equal(q.target,0,"a second unproved low interval must not borrow again");
    }
  }
});


await check("early authenticated receive baselines do not run the control loop or dilute actual local loss",async()=>{
  for(const mode of ["clean","loss","pair","receiver","activation","gather","cached","rollback","absent-output","missing-counter","ambiguous","adapter-not-ready","visibility"]){
    const st=makeHarness(260000,true);
    await st.c.window.__ucrApplyNativeCameraIntent(null,true);
    assert.equal(st.timerDelay,250,"startup uses the bounded early observation cadence");
    for(let i=1;i<=4;i++){
      st.now+=250;st.aIn+=12;st.samples+=11520;st.jbEmitted+=11520;
      st.jbDelay+=25*11.52;st.e2ee.openedAudio+=12;st.e2ee.lastAuthenticatedOpenAt=st.now;
      st.aOut+=12;st.sealed+=12;st.sealedBytes+=12*218;st.plainBytes+=12*60;
      st.outBytes+=12*200;st.vFrames+=3;st.vSealed+=3;st.vOutBytes+=1000;
      if(i===4){
        if(mode==="loss"){st.localLost=6;st.concealed=5000;}
        if(mode==="pair")st.pairId="new-pair";
        if(mode==="receiver")st.receiverId="new-receiver";
        if(mode==="activation")st.c.e2eeActivationGeneration++;
        if(mode==="gather")st.c.ucrIceGather={...st.c.ucrIceGather};
        if(mode==="adapter-not-ready")st.c.e2eeAdapterReady=false;
        if(mode==="missing-counter"||mode==="ambiguous"){
          const read=st.pc.getStats;
          st.pc.getStats=async()=>{const stats=await read();
            if(mode==="missing-counter")delete stats.get("ia").concealmentEvents;
            else stats.set("second-audio",{...stats.get("ia"),id:"other-audio",ssrc:99});
            return stats;};
        }
        if(mode==="cached")st.receiveReportTimestamp=100250;
        if(mode==="rollback")st.jbEmitted=0;
        if(mode==="absent-output")st.jbEmitted=11520;
      }
      await st.tick();for(let n=0;n<8;n++)await Promise.resolve();
      if(mode==="visibility"&&i===3){
        st.c.document.hidden=true;st.visibility();
        st.c.document.hidden=false;st.visibility();
      }
      if(i<4)assert.equal(H(st).samples,0,mode+" early reads cannot count as control epochs");
    }
    assert.equal(H(st).samples,1,mode);
    if(mode==="clean"||mode==="loss"){
      assert.equal(H(st).audio.freshPlayout,true,mode);
      assert.equal(H(st).audio.lossInterval?.exact,true,mode);
      assert.equal(H(st).audio.lossInterval?.elapsed,750,mode);
      assert.equal(H(st).audio.lossInterval?.received,36,mode);
      assert.equal(H(st).audio.lossInterval?.lost,mode==="loss"?6:0,mode);
      assert.equal(H(st).audio.lossPressure,mode==="loss",mode);
      if(mode==="loss"){
        await st.step(1,s=>{s.localLost+=6;s.aIn-=6;s.concealed+=7000;});
        assert.equal(H(st).quality.cameraArbiter.signals.localAudioHealthy,false,"real adverse evidence must not become healthy");
        assert.ok(H(st).quality.videoCapBps<=24000,"no startup promotion on actual loss");
        await st.step(1,s=>{s.localLost+=6;s.aIn-=6;s.concealed+=7000;});
        assert.equal(H(st).quality.target,0,"sustained receive loss still sheds the managed camera");
      }
      assert.equal(st.timerDelay,1000,"the extra startup reads retire after real playout");
    }else{
      assert.equal(H(st).audio.freshPlayout,false,mode+" cannot establish fresh proof");
      assert.equal(H(st).audio.lossInterval,null,mode+" cannot borrow startup history");
    }
  }
});


await check("a receiver appearing after the first control tick has an exact early baseline for the next one",async()=>{
  const st=makeHarness(260000,true);
  const read=st.pc.getStats;
  st.pc.getStats=async()=>{const stats=await read();if(st.now<101250)stats.delete("ia");return stats;};
  for(let i=1;i<=8;i++){
    st.now+=250;
    if(i>=5){st.aIn+=12;st.samples+=11520;st.jbEmitted+=11520;st.jbDelay+=25*11.52;
      st.e2ee.openedAudio+=12;st.e2ee.lastAuthenticatedOpenAt=st.now;}
    await st.tick();for(let n=0;n<8;n++)await Promise.resolve();
    if(i===4){assert.equal(H(st).samples,1);assert.equal(H(st).audio.freshPlayout,false);assert.equal(H(st).audio.lossInterval,null);}
  }
  assert.equal(H(st).samples,2);
  assert.equal(H(st).audio.freshPlayout,true,"actual receiver now has a distinct raw baseline");
  assert.equal(H(st).audio.lossInterval?.elapsed,750);
  assert.equal(H(st).audio.lossInterval?.exact,true);
  assert.equal(H(st).neteq.windows,1,"early observations did not become independent playout windows");
  assert.equal(st.timerDelay,1000);
  await st.step(1);
  assert.equal(H(st).neteq.windows,2);
  assert.equal(H(st).audio.lossInterval.elapsed,1000);
});

await check("one active baseline observation expires without starving ordinary stats or reviving late evidence",async()=>{
  const st=makeHarness(260000,true);
  const read=st.pc.getStats;
  let reads=0,settle,deadline;
  st.c.setTimeout=(fn,_ms)=>{deadline=fn;return 1;};
  st.c.clearTimeout=()=>{};
  st.pc.getStats=()=>{reads++;return new Promise(resolve=>{settle=resolve;});};
  st.now+=250;
  const pending=st.tick();await Promise.resolve();await Promise.resolve();
  st.now+=250;await st.tick();assert.equal(reads,1);
  deadline();await pending;
  assert.equal(st.timerDelay,1000,"deadline retires startup sampling");
  st.pc.getStats=async()=>{reads++;return read();};
  st.now+=1000;await st.tick();assert.equal(reads,2,"ordinary stats keeps the original retry cadence after deadline");
  settle(await read());for(let n=0;n<8;n++)await Promise.resolve();
  assert.equal(H(st).samples,1);
  assert.equal(H(st).audio.freshPlayout,false,"late startup result does not populate proof");
  assert.equal(H(st).audio.lossInterval,null);
});


// Actual isolated udp-3-100-1 trace: the third control sample was the first
// video RR (28/256). It had 13 encoded AND sealed frames in 1004ms, but
// the diagnostic called it no-encoded-progress and halved primed cadence
// to 5 fps. This is existing motion, NOT a clean receiver report.
async function tracePrimedCadence(mode){
  const s=makeHarness(294459,mode==="activation");
  const sender=s.pc.getSenders()[1],set=sender.setParameters;
  let applied={active:true,...(mode==="cap-8"?{maxFramerate:8}:mode==="cap-6"?{maxFramerate:6}:{})};
  sender.getParameters=()=>({encodings:[mode==="no-readback"&&s.now>102000?{active:true}:{...applied}]});
  sender.setParameters=async p=>{await set(p);applied={...p.encodings[0]};};
  const scoped=mode.startsWith("scoped-");
  let cameraMid="camera-mid";
  if(scoped){const originalTransceivers=s.pc.getTransceivers;s.pc.getTransceivers=()=>[...originalTransceivers(),{sender,mid:cameraMid,receiver:{track:{kind:"video"}}}];}
  const read=s.pc.getStats;
  s.pc.getStats=async()=>{
    const rows=await read();
    if(s.now<=102000){if(mode!=="prior-paused"||s.now<102000)rows.delete("ra");
      if(mode!=="prior-loss"&&(mode!=="prior-paused"||s.now<102000))rows.delete("rv");}
    rows.get("ov").active=applied.active;
    if(scoped){
      rows.get("ov").mid="camera-mid";
      if(rows.has("rv"))rows.get("rv").localId="camera";
      rows.set("negotiated-screen",{...rows.get("ov"),id:"negotiated-screen",ssrc:99,mid:mode==="scoped-unknown-mid"?undefined:mode==="scoped-ambiguous"?"camera-mid":"screen-mid",framesEncoded:s.vFrames+1000,active:true});
      if(s.now>102000){
        rows.set("screen-rr",{...rows.get("rv"),id:"screen-rr",localId:"negotiated-screen",fractionLost:.30});
        if(mode==="scoped-foreign-rr")rows.delete("rv");
        if(mode==="scoped-retired")cameraMid="changed-mid";
      }
    }
    if(s.now>102000){
      if(mode==="new-encoder")rows.get("ov").id="replacement-encoder";
      if(mode==="ambiguous")rows.set("other-video",{...rows.get("ov"),id:"other-video",ssrc:99});
      if(mode==="missing-encoded")delete rows.get("ov").framesEncoded;
      if(mode==="cpu")rows.get("ov").qualityLimitationReason="cpu";
      if(mode==="multi-rr")rows.set("other-video-rr",{...rows.get("rv"),id:"other-rr",ssrc:99});
      if(mode==="rollback")rows.get("ov").framesEncoded=1;
      if(mode==="stalled-encoded")rows.get("ov").framesEncoded=s.vFrames-13;
    }
    return rows;
  };
  s.c.ucrRtpReceipt=()=>({version:8,flowing:1,at:s.now,publisherGeneration:1n,publisherEpoch:1n,
    fast:{windows:2,sent:25,received:24,since:s.now-675,at:s.now-175},
    publisherMotion:mode==="missing-publisher"?null:{sent:38,received:mode==="deficit"?34:37,since:s.now-988,at:s.now-(mode==="stale-publisher"?600:238)},
    motionSample:mode==="missing-partial"?null:{sent:13,received:mode==="partial-loss"?12:13,since:s.now-482,
      at:s.now-(mode==="stale-partial"?600:mode==="early-partial"?300:232)}});
  await s.c.window.__ucrApplyNativeCameraIntent(null,true);
  const prior=applied.maxFramerate;
  assert.equal(prior,mode==="cap-8"?8:mode==="cap-6"?6:12);
  await s.step(1,st=>{st.bwe=NaN;st.encodedFps=10;if(mode==="prior-loss")st.videoLoss=28/256;});
  await s.step(1,st=>{st.bwe=294459;st.encodedFps=11;st.concealed+=1709;
    if(mode==="prior-loss"){st.videoLoss=28/256;st.videoLost+=1;}
    if(mode==="prior-paused"){st.remoteLoss=.3;st.remoteLost+=15;st.videoLoss=.3;st.videoLost+=5;}});
  if(mode==="prior-paused")assert.equal(H(s).quality.target,0,"prior speech failure stopped camera");
  if(mode==="off-on"){
    s.camera.enabled=false;await s.c.window.__ucrApplyNativeCameraIntent();
    s.camera.enabled=true;await s.c.window.__ucrApplyNativeCameraIntent();
  }
  if(mode==="foreign-track")sender.track={kind:"video",enabled:true,readyState:"live"};
  if(mode==="activation")s.c.e2eeActivationGeneration++;
  await s.step(1,st=>{
    st.rtt=mode==="short-rtt"?.04:.101;
    st.encodedFps=mode==="observed-8"?8:mode==="observed-6"?6:13;
    st.remoteLoss=mode==="speech-loss"?13/256:5/256;st.remoteLost+=1;
    st.videoLoss=mode==="severe-video"?52/256:28/256;st.videoLost+=1;st.aIn+=2;
    st.concealed+=mode==="speech-concealed"?5000:840;
    if(mode==="queue")st.jbMsPerTick=350;
    if(mode==="local-loss")st.localLost=3;
    if(mode==="discards")st.discarded=3;
    if(mode==="wire")st.bwe=150000;
    if(mode==="route")st.pairId="other-pair";
    if(mode==="stalled-sealed")st.vSealed-=13;
  });
  return {s,q:H(s).quality,applied,prior};
}
await check("primed camera uses current encoder evidence without treating actual RR loss as clean",async()=>{
  for(const mode of ["exact","cap-8","observed-8","scoped-other-mid"]){
    const {q,applied,prior}=await tracePrimedCadence(mode);
    assert.equal(q.videoCapBps,24000,JSON.stringify(q.cameraArbiter));
    assert.equal(q.cadenceProof.sourceProduction,"current",JSON.stringify(q.cadenceProof));
    assert.equal(q.cadenceProof.deliveryQuality,"loss");
    assert.equal(q.cadenceProof.primedRepairRetained,true,mode+JSON.stringify(q.cadenceProof));
    assert.equal(q.videoFps,["exact","scoped-other-mid"].includes(mode)?10:8,JSON.stringify(q.cadenceProof));
    assert.ok(q.videoFps<=prior&&q.videoFps<=q.cadenceProof.sourceObservedFps);
    assert.equal(q.cadenceProof.primedPriorAppliedFps,prior);
    assert.equal(applied.maxFramerate,q.videoFps);
    assert.equal(q.cadenceProof.wirePlan.fits,true);
    const w=q.cadenceProof.wirePlan;
    assert.equal(w.requiredBps,w.voiceBps+w.payloadBps+w.framingBps+w.repairReserveBps);
    assert.equal(w.payloadBps,24000);assert.equal(w.share,.75);
  }
});
await check("primed repair retention expires on absent, contradictory or stale source, route, speech, receipt and budget",async()=>{
  for(const mode of ["cap-6","observed-6","no-readback","new-encoder","ambiguous","missing-encoded","rollback","stalled-encoded",
    "stalled-sealed","prior-paused","off-on","foreign-track","activation","missing-publisher","deficit","stale-publisher","missing-partial",
    "partial-loss","stale-partial","early-partial","prior-loss","multi-rr","severe-video","speech-loss","speech-concealed","queue",
    "local-loss","discards","wire","route","short-rtt","cpu","scoped-unknown-mid","scoped-ambiguous","scoped-foreign-rr","scoped-retired"]){
    const {q}=await tracePrimedCadence(mode);
    assert.notEqual(q.cadenceProof?.primedRepairRetained,true,mode+JSON.stringify(q.cadenceProof));
    assert.equal(q.cadenceProof?.primedRetentionCeiling??null,null,mode);
    if(mode==="missing-partial"){
      assert.equal(q.cadenceProof.sourceProduction,"current");
      assert.equal(q.cadenceProof.deliveryQuality,"loss");
      assert.equal(q.cadenceProof.block,"video-report","adverse RR is not missing production");
    }
  }
});

await check("R24 only a settled paid wider picture can renew the existing base-floor provenance",async()=>{
  const proof={visualPlanMode:"wide-earned",wirePlanState:"accepted-parameters",boundedChosen:15,
    wirePlan:{fits:true,payloadBps:56000},recoveryEstimate:{frameIntervalMs:1000/15}};
  const input={tier:1,payloadBps:56000,appliedPayloadBps:56000,appliedFps:15,proof};
  assert.equal(mediaArbiter.hasAppliedCameraFloor(input),true);
  assert.equal(mediaArbiter.hasAppliedCameraFloor({...input,proof:{...proof,wirePlanState:"retained-parameters"}}),true);
  for(const edit of [{tier:0},{payloadBps:16000},{appliedPayloadBps:24000},{appliedFps:8},
    {proof:null},{proof:{...proof,visualPlanMode:"constrained-return"}},{proof:{...proof,wirePlanState:"deferred"}},
    {proof:{...proof,wirePlanState:"unapplied"}},{proof:{...proof,wirePlanState:"retired"}},
    {proof:{...proof,wirePlan:{...proof.wirePlan,fits:false}}},{proof:{...proof,wirePlan:{...proof.wirePlan,payloadBps:64000}}},
    {proof:{...proof,boundedChosen:10}},{proof:{...proof,recoveryEstimate:{frameIntervalMs:100}}}])
    assert.equal(mediaArbiter.hasAppliedCameraFloor({...input,...edit}),false,JSON.stringify(edit));
  assert.equal(mediaArbiter.hasAppliedCameraFloor({tier:1,payloadBps:24000,appliedPayloadBps:24000}),true);
});

await check("R24 wide paid camera retains its already admitted recovery floor across a downgrade",async()=>{
  for(const mode of ["verified","missing-subscriber","changed-receiver","changed-publisher","off-on","harmful-speech"]){
    const s=makeHarness(283153);s.rtt=.001;s.responses=1;s.encodedFps=12;
    let direction=false,generation=1n;
    s.c.ucrRtpReceipt=()=>({...recoveryReceipt(s,{publisher:38,direction,generation}),fast:{windows:3,sent:38,received:38,since:s.now-750,at:s.now-40}});
    await s.c.window.__ucrApplyNativeCameraIntent(null,true);
    const clean=st=>recoverySpeech(st,0,50,0,0);
    await s.step(2,clean);const q=H(s).quality;
    // Stay wider more than the active-floor expiration, while actual frames
    // and exact same-route speech receipts continue. The wide frame plan is
    // paid, not an intention or an unpaid enhancement.
    await s.step(5,clean);
    assert.ok(q.videoCapBps>24000&&q.videoCapBps<=100000,mode+" real paid wider picture");
    assert.equal(q.cadenceProof.visualPlanMode,"wide-earned");
    assert.equal(q.cadenceProof.wirePlan.fits,true);
    await s.step(1,st=>recoverySpeech(st,1,43,10.99,0));
    assert.equal(q.videoCapBps,24000,mode+" real initial speech harm forces the base");
    await s.step(1,st=>recoverySpeech(st,6,44,11.87,8/256,.055));
    assert.equal(q.target,0,mode+" real interruption must still stop video");
    direction=mode!=="missing-subscriber";
    if(mode==="changed-receiver")s.receiverId="new-incoming";
    if(mode==="changed-publisher")generation=2n;
    if(mode==="off-on"){let intent=false;s.c.ucrNativeCameraIntent=()=>intent;await s.c.window.__ucrApplyNativeCameraIntent();intent=true;await s.c.window.__ucrApplyNativeCameraIntent();}
    await s.step(1,st=>mode==="harmful-speech"?recoverySpeech(st,6,44,11.87,8/256,.055):recoverySpeech(st,2,50,3.45,5/256));
    if(mode==="verified"){
      assert.equal(q.cameraArbiter.speechPauseReturn,true,"the current full post-pause duplex proof should restore the pre-existing floor");
      assert.ok(q.videoCapBps>0&&q.videoCapBps<=24000);
      assert.equal(q.cadenceProof.wirePlan.fits,true);assert.equal(q.cadenceProof.wirePlan.share,0.8);
      assert.ok(H(s).audio.lossPressure,"the separate speech-loss hold remains active");
    }else{
      assert.equal(q.cameraArbiter.speechPauseReturn,false,mode+" cannot authorize return");
      assert.equal(q.target,0,mode+" remains stopped");
    }
  }
});

await check("camera encoder trace never changes actual sender parameters or normal health", async () => {
  function fixture(withMid,withTrace) {
    const s=makeHarness(260000,true),senders=s.pc.getSenders(),screen={__ucrScreen:true,track:null};
    s.pc.__ucrScreenMid="private-screen-mid";
    s.pc.getTransceivers=()=>[
      {receiver:{track:{kind:"audio"}},sender:senders[0],mid:"private-audio-mid"},
      {receiver:{track:{kind:"video"}},sender:senders[1],mid:"private-camera-mid"},
      {receiver:{track:{kind:"video"}},sender:screen,mid:"private-screen-mid"}
    ];
    const getStats=s.pc.getStats;
    s.pc.getStats=async()=>{
      const rows=await getStats();
      const camera=rows.get("ov");camera.active=s.cameraActive;camera.timestamp=s.now;
      if(withMid)camera.mid="private-camera-mid";
      rows.get("rv").localId=camera.id;
      rows.set("screen",{id:"private-screen",ssrc:99,type:"outbound-rtp",kind:"video",mid:"private-screen-mid",
        active:true,framesEncoded:0,bytesSent:0,pliCount:0});
      return rows;
    };
    if(withTrace){
      const marker=html.indexOf('// Generated test-only build.');
      assert.ok(marker>=0);
      const sidecar=html.slice(html.lastIndexOf(';(()=>{',marker),html.indexOf('\n})();',marker)+6);
      s.c.performance={now:()=>s.now};
      const timer=s.c.setInterval;s.c.setInterval=()=>2;
      vm.runInNewContext(sidecar,s.c);s.c.__ucrFieldTrace.start();s.c.setInterval=timer;
    }
    return s;
  }
  const exact=fixture(true,false),ambiguous=fixture(false,false);
  await exact.step(8);await ambiguous.step(8);
  // Scope is a real production observation correction. Only enabling the
  // sidecar must be inert; ambiguous versus exact source evidence is not.
  assert.equal(H(exact).quality.cadenceProof.sourceObservedFps,5);
  assert.equal(H(ambiguous).quality.cadenceProof.sourceObservedFps,null);
  assert.equal(Object.hasOwn(H(exact).quality,'cameraEncoderReadback'),false);
  if(html.includes('// Generated test-only build.')){
    const traced=fixture(true,true),unclear=fixture(false,true);
    await traced.step(8);await unclear.step(8);
    assert.deepEqual(traced.changes,exact.changes);assert.deepEqual(unclear.changes,ambiguous.changes);
    for(const key of ["target","videoCapBps","videoFps","audioCapBps","audioTier"])
      assert.equal(H(traced).quality[key],H(exact).quality[key],key);
    assert.equal(Object.hasOwn(H(traced).quality,'cameraEncoderReadback'),false);
    assert.equal(H(traced).quality.cadenceProof.sourceObservedFps,5);
    assert.equal(H(unclear).quality.cadenceProof.sourceObservedFps,null);
    const rows=s=>s.c.__ucrFieldTrace.exportTrace().rows.filter(r=>r.event==='cameraEncoderInterval');
    assert.ok(rows(traced).some(r=>r.cameraEncoderComparable===true&&r.cameraEncoderFps===5));
    assert.ok(rows(unclear).some(r=>r.cameraEncoderStatus==='ambiguous'&&r.cameraEncoderComparable===false));
    assert.doesNotMatch(JSON.stringify(rows(traced)),/private-/);
  }
});

assert.equal(failures.length, 0, failures.join("\n"));
