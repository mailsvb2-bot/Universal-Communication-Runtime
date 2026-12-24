#!/usr/bin/env node
// Stage 1 canonical camera arbiter invariant tests (PR #450):
// 1. Return invariant: paused camera returns to 24k on clean link with outboundLevel===0
//    without losing accumulated readiness across the outboundLevel>0 -> 0 transition or
//    past the 10s/15s handover window (tls-default).
// 2. Hold invariant (remote-speech): active 24k holds over a single 8..12% speech RR
//    with >=95% proved SFU uplink and intact local playout, and drops on sustained/severe/unproved loss (udp-default).
// 3. Hold invariant (route-owner): active 24k holds and voiceFirstReports survives a single
//    ICE consent-check pair="in-progress" tick, and drops on two consecutive in-progress ticks (udp-1-40-1).
// 4. Hold invariant (video-feedback / 0->1 continuity): 24k recovered under videoLossCap===1
//    stays at tier=1 on mild 3.5% video loss with proved uplink instead of wiping vf to 0 (udp-3-100-1).
// 5. Hard veto: active 24k drops immediately on local audio harm (concealment >=10%, jbMs >=300)
//    or broken transport (DTLS/ICE).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const html = readFileSync(process.env.UCR_CLIENT_HTML || "crates/ucr-realtime-web/static/client.html", "utf8").replace(/\r\n/g, "\n");
const failures = [];
async function check(name, fn) {
  try { await fn(); console.log("ok   " + name); }
  catch (e) { failures.push(name); console.log("FAIL " + name + ": " + (e.message || e).split("\n")[0]); }
}
function section(begin, end) {
  const from = html.indexOf(begin), to = html.indexOf(end, from + begin.length);
  return from >= 0 && to > from ? html.slice(from, to) : "";
}
const helpers = section("// Voice packetization (audio-quality)", "function ucrStartNativeRtpHealth(pc){");
const healthSrc = section("function ucrStartNativeRtpHealth(pc){", "function ucrShortHash(");
const OFFER = [
  "v=0", "o=- 1 2 IN IP4 127.0.0.1", "s=-", "t=0 0", "a=group:BUNDLE 0 1",
  "m=audio 9 UDP/TLS/RTP/SAVPF 111", "c=IN IP4 0.0.0.0", "a=mid:0",
  "a=rtpmap:111 opus/48000/2", "a=fmtp:111 minptime=10;useinbandfec=1",
  "m=video 9 UDP/TLS/RTP/SAVPF 96", "c=IN IP4 0.0.0.0", "a=mid:1",
  "a=rtpmap:96 VP8/90000", ""
].join("\r\n");

function makeHarness(bwe = 260000) {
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
      ["ia", { id: "incoming", type: "inbound-rtp", kind: "audio", ssrc: 19, bytesReceived: st.inBytes, packetsReceived: st.aIn, packetsLost: 0, packetsDiscarded: st.discarded,
        totalSamplesReceived: st.samples, concealedSamples: st.concealed, silentConcealedSamples: 0,
        removedSamplesForAcceleration: 0, insertedSamplesForDeceleration: 0,
        jitterBufferDelay: st.jbDelay, jitterBufferEmittedCount: st.jbEmitted, timestamp: st.now }],
      ["t", { type: "transport", selectedCandidatePairId: "p", dtlsState: st.dtls }],
      ["p", { state: st.pair, availableOutgoingBitrate: st.bwe, currentRoundTripTime: st.rtt, localCandidateId: "lc", remoteCandidateId: "rc" }],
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
    document: { hidden: false, getElementById: () => null },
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
    setInterval: fn => { st.tick = fn; return 1; },
    clearInterval() {},
  };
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
      const packets = 50;
      st.aOut += packets; st.outBytes += packets * 200;
      st.sealed += packets; st.sealedBytes += packets * (158 + 60); st.plainBytes += packets * 60;
      if (st.cameraActive) { st.vFrames += 5; st.vOutBytes += 3000; st.vSealed += 5; }
      e2ee.audioRecvGapWindowMaxMs = st.gap;
      e2ee.lastAuthenticatedOpenAt = st.now; e2ee.openedAudio += 50;
      await st.tick();
      for (let k = 0; k < 8; k++) await Promise.resolve();
    }
  };
  return st;
}
const H = st => st.c.window.__ucrNativeRtpHealth;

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

await check("Stage 1 Hold invariant (remote-speech): active 24k holds over single 8.6% RR with 38/38 proved uplink, drops on 2nd severe or >=12% or unproved (udp-default)", async () => {
  for (const mode of ["single-8.6pct-proved", "double-8.6pct", "single-14pct", "single-8.6pct-unproved"]) {
    const s = makeHarness(242128);
    let phase = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 12, delta: 8, at: s.now,
      publisherGeneration: 2n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      motionIngress: { windows: 3, sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
      publisherMotion: mode === "single-8.6pct-unproved" && phase === 1
        ? { sent: 38, received: 33, since: s.now - 750, at: s.now - 10 }
        : { sent: 38, received: 38, since: s.now - 750, at: s.now - 10 },
    });
    // Establish flowing 24k base picture (tier=1, cap=24000)
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    assert.equal(H(s).quality.videoCapBps, 24000, mode + " at 24k");
    phase = 1;
    await s.step(1, st => {
      st.remoteLoss = mode === "single-14pct" ? 0.14 : 22 / 256;
      st.remoteLost += 4; st.videoLoss = 0;
    });
    if (mode === "double-8.6pct") {
      await s.step(1, st => { st.remoteLoss = 22 / 256; st.remoteLost += 4; st.videoLoss = 0; });
    }
    const h = H(s);
    assert.equal(h.quality.target, mode === "single-8.6pct-proved" ? 1 : 0, mode);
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

await check("Stage 1 Hold invariant (video-feedback): 24k recovered under videoLossCap===1 holds over mild 3.5% video loss instead of wiping vf to 0 (udp-3-100-1)", async () => {
  for (const mode of ["mild-3.5pct-video", "severe-12pct-video"]) {
    const s = makeHarness(321461);
    s.c.ucrRtpReceipt = () => ({
      version: 7, flowing: 17, delta: 8, at: s.now,
      publisherGeneration: 4n, publisherEpoch: 1n,
      fast: { windows: 3, sent: 20, received: 19, since: s.now - 750, at: s.now - 10 },
      motionIngress: { windows: 3, sent: 20, received: 19, since: s.now - 750, at: s.now - 10 },
      publisherMotion: { sent: 20, received: 19, since: s.now - 750, at: s.now - 10 },
    });
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    // Pause camera and cap videoLossCap at 1 via severe burst + high video loss
    await s.step(2, st => { st.remoteLoss = 0.25; st.remoteLost += 12; st.videoLoss = 0.15; st.videoLost += 3; });
    assert.equal(H(s).quality.target, 0, mode + " paused");
    assert.equal(H(s).video.lossCap, 1, mode + " videoLossCap=1");
    // Recover to tier=1 (24k) via 4 sub-severe audio reports
    await s.step(4, st => { st.remoteLoss = 0.035; st.remoteLost += 2; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " recovered to tier=1");
    // Next tick: mild 3.5% video loss (or severe 12% video loss)
    await s.step(1, st => {
      st.remoteLoss = 0.035; st.remoteLost += 2;
      st.videoLoss = mode === "mild-3.5pct-video" ? 0.035 : 0.12;
      st.videoLost += mode === "mild-3.5pct-video" ? 1 : 3;
    });
    assert.equal(H(s).quality.target, mode === "mild-3.5pct-video" ? 1 : 0, mode);
    if (mode === "mild-3.5pct-video") {
      assert.ok(H(s).last.cameraRecovery.voiceFirstReports >= 3, "vf streak preserved");
    }
  }
});

await check("Stage 1 Hard veto: active 24k drops immediately on local audio harm (concealment >=10%, jbMs >=300) or DTLS/ICE disconnect", async () => {
  for (const mode of ["high-concealment", "high-jb", "dtls-failed"]) {
    const s = makeHarness(242128);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(H(s).quality.target, 1, mode + " precondition");
    await s.step(1, st => {
      st.remoteLoss = 22 / 256; st.remoteLost += 4; st.videoLoss = 0;
      if (mode === "high-concealment") st.concealed += 6000; // 12.5%
      if (mode === "high-jb") st.jbMsPerTick = 350;
      if (mode === "dtls-failed") st.dtls = "failed";
    });
    assert.equal(H(s).quality.target, 0, mode + " must drop to tier 0");
  }
});

if (failures.length) { console.log("FAILED: " + failures.join(", ")); process.exit(1); }
console.log("stage 1 camera arbiter: all 5 invariant checks passed");
