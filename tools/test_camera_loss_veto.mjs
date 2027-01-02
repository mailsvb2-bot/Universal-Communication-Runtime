#!/usr/bin/env node
import {installPeerStatsReader} from "./browser_client_source.mjs";
import assert from "node:assert/strict";
import vm from "node:vm";
import { browserClientSource, mockNativeRtpProgress } from "./browser_client_source.mjs";
import * as mediaArbiter from "../crates/ucr-realtime-web/static/media_arbiter.js";

const { randomLossUpperBound, evaluateAudioLossCameraVeto } = mediaArbiter;

const failures = [];
async function check(name, fn) {
  try {
    await fn();
    console.log("ok   " + name);
  } catch (e) {
    failures.push(name);
    console.log("FAIL " + name + ": " + (e.message || e).split("\n")[0]);
  }
}

// --- Part 1: Pure unit tests for randomLossUpperBound & evaluateAudioLossCameraVeto ---

await check("randomLossUpperBound matches 2-sigma binomial bound around 5% random loss", () => {
  const b37 = randomLossUpperBound(37);
  const b38 = randomLossUpperBound(38);
  const b50 = randomLossUpperBound(50);
  const b100 = randomLossUpperBound(100);
  assert.ok(b37 > 0.12 && b37 < 0.123, "n=37 bound ~12.17%, got " + b37);
  assert.ok(b38 > 0.12 && b38 < 0.122, "n=38 bound ~12.07%, got " + b38);
  assert.ok(b50 > 0.111 && b50 < 0.112, "n=50 bound ~11.16%, got " + b50);
  assert.ok(b100 > 0.093 && b100 < 0.094, "n=100 bound ~9.36%, got " + b100);
  assert.equal(randomLossUpperBound(5), 0.05, "tiny sample falls back to baseline");
});

await check("evaluateAudioLossCameraVeto retains non-congestive single-axis spikes and vetoes congestion/significant loss", () => {
  const clean = {
    activeFlowing: true, transportOk: true, localHealthy: true, concealmentOk: true,
    wireOk: true, sendQueuePressure: false, queuePressure: false,
    receiveLossRatio: 3 / 50, receiveSampleCount: 50, receivePressure: true, receiveUncertain: false, highReceiveLossTicks: 0,
    remoteLoss: 15 / 256, remoteSampleCount: 50, elevatedRemoteReports: 0, videoLoss: 0,
    deliveryMeasured: true, deliveryRatio: 34 / 38, deliverySampleCount: 38, lowDeliveryTicks: 1,
    handoverWindow: false, handoverDeliveryRatio: null, handoverDeliveryCount: 0,
  };
  assert.equal(evaluateAudioLossCameraVeto(clean).retainBase, true, "udp-5-180-1 style 34/38 + 3/50 retains base");
  assert.equal(evaluateAudioLossCameraVeto({ ...clean, deliveryRatio: 34 / 37, deliverySampleCount: 37 }).retainBase, true, "base-1 style 34/37 retains base");
  assert.equal(evaluateAudioLossCameraVeto({ ...clean, remoteLoss: 21 / 256, elevatedRemoteReports: 1, deliveryRatio: 36 / 38, receivePressure: false, receiveLossRatio: 0 }).retainBase, true, "udp-5-180-2 style 21/256 + 36/38 retains base");
  assert.equal(evaluateAudioLossCameraVeto({
    ...clean, remoteLoss: 28 / 256, elevatedRemoteReports: 1, receivePressure: false, receiveLossRatio: 2 / 50,
    deliveryMeasured: false, deliveryRatio: null, deliverySampleCount: 0,
    handoverWindow: true, handoverDeliveryRatio: 37 / 38, handoverDeliveryCount: 38,
  }).retainBase, true, "base-3 style 28/256 + handoverWindow 37/38 retains base");

  // Real congestion / significant loss MUST veto immediately
  for (const [label, patch] of [
    ["wire shortage", { wireOk: false }],
    ["send queue pressure", { sendQueuePressure: true }],
    ["local queue pressure", { queuePressure: true }],
    ["local audio unhealthy", { localHealthy: false }],
    ["concealment >= 10%", { concealmentOk: false }],
    ["broken transport", { transportOk: false }],
    ["paused camera never returns via hold", { activeFlowing: false }],
    ["statistically significant 14% remote RR", { remoteLoss: 0.14, elevatedRemoteReports: 1 }],
    ["sustained 2x 10% remote RR", { remoteLoss: 0.10, elevatedRemoteReports: 2 }],
    ["statistically significant 33/38 delivery", { deliveryRatio: 33 / 38, deliverySampleCount: 38 }],
    ["consecutive 2x 34/38 delivery", { deliveryRatio: 34 / 38, deliverySampleCount: 38, lowDeliveryTicks: 2 }],
    ["consecutive 2x 4/48 receive loss", { receiveLossRatio: 4 / 48, receiveSampleCount: 48, highReceiveLossTicks: 2 }],
    ["multi-axis receive >8% + delivery <92%", { receiveLossRatio: 4 / 44, receiveSampleCount: 44, deliveryRatio: 34 / 38 }],
    ["multi-axis remote >=8% + delivery <92%", { remoteLoss: 21 / 256, elevatedRemoteReports: 1, deliveryRatio: 34 / 38 }],
    ["multi-axis remote >=8% + video >=15%", { remoteLoss: 21 / 256, elevatedRemoteReports: 1, videoLoss: 0.20, deliveryRatio: 36 / 38 }],
    ["stale pre-repair delivery outside handoverWindow", { deliveryMeasured: false, handoverWindow: false, handoverDeliveryRatio: 37 / 38, handoverDeliveryCount: 38 }],
  ]) {
    assert.equal(evaluateAudioLossCameraVeto({ ...clean, ...patch }).shouldVeto, true, "must veto: " + label);
  }
});

// --- Part 2: Full VM harness reproducing all 5 logged udp-5-180 failures + real congestion ---

const html = browserClientSource();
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

function makeHarness(bwe = 240000) {
  const st = {
    now: 100000, tick: null, events: [], bwe,
    remoteLoss: 0, remoteLost: 0, videoLoss: 0, videoLost: 0,
    pair: "succeeded", dtls: "connected", ice: "connected", rtt: 0.18,
    aIn: 0, aOut: 0, inBytes: 0, outBytes: 0, localLost: 0,
    vFrames: 0, vOutBytes: 0, vSealed: 0, vPacketsSent: 0, vSendDelay: 0,
    concealed: 0, samples: 0, jbDelay: 0, jbEmitted: 0, discarded: 0,
    sealed: 0, sealedBytes: 0, plainBytes: 0, resp: 10, checks: 10,
    changes: [], remote: { type: "offer", sdp: OFFER }, signaling: "stable",
    gap: 40, remotePtime: 20, cameraActive: true,
    local: { candidateType: "relay", protocol: "udp", address: "198.51.100.1" },
    remoteCand: { candidateType: "relay" },
  };
  const track = kind => ({ kind, enabled: true, readyState: "live", muted: false });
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
    __ucrEverConnected: true,
    get iceConnectionState() { return st.ice; },
    iceGatheringState: "complete",
    get signalingState() { return st.signaling; },
    get remoteDescription() { return st.remote; },
    localDescription: { type: "answer", sdp: "a" },
    async setRemoteDescription(d) { st.remote = d; st.signaling = "have-remote-offer"; },
    async createAnswer() { return { type: "answer", sdp: "a" }; },
    async setLocalDescription() { st.signaling = "stable"; },
    getSenders: () => senders,
    getTransceivers: () => [{ receiver: { track: { kind: "audio" } }, sender: senders[0] }],
    getStats: async () => new Map([
      ["oa", { id: "speech", type: "outbound-rtp", kind: "audio", ssrc: 17, bytesSent: st.outBytes, packetsSent: st.aOut, targetBitrate: 28000 }],
      ["ra", { type: "remote-inbound-rtp", kind: "audio", ssrc: 17, fractionLost: st.remoteLoss, packetsLost: st.remoteLost, timestamp: st.now }],
      ["ov", { id: "camera", type: "outbound-rtp", kind: "video", ssrc: 18, bytesSent: st.vOutBytes, packetsSent: st.vPacketsSent, framesEncoded: st.vFrames, totalPacketSendDelay: st.vSendDelay, qualityLimitationReason: "none" }],
      ["rv", { type: "remote-inbound-rtp", kind: "video", ssrc: 18, fractionLost: st.videoLoss, packetsLost: st.videoLost, timestamp: st.now }],
      ["ia", { id: "in-a", type: "inbound-rtp", kind: "audio", ssrc: 19, bytesReceived: st.inBytes, packetsReceived: st.aIn, packetsLost: st.localLost, packetsDiscarded: st.discarded, totalSamplesReceived: st.samples, concealedSamples: st.concealed, silentConcealedSamples: 0, removedSamplesForAcceleration: 0, insertedSamplesForDeceleration: 0, jitterBufferDelay: st.jbDelay, jitterBufferEmittedCount: st.jbEmitted, jitter: 0.005, timestamp: st.now }],
      ["iv", { id: "in-v", type: "inbound-rtp", kind: "video", ssrc: 20, bytesReceived: st.inBytes, framesDecoded: st.vFrames }],
      ["t", { type: "transport", dtlsState: st.dtls, selectedCandidatePairId: "p" }],
      ["p", { id: "p", type: "candidate-pair", state: st.pair, availableOutgoingBitrate: st.bwe, currentRoundTripTime: st.rtt, requestsSent: st.checks, responsesReceived: st.resp, bytesReceived: st.inBytes, localCandidateId: "lc", remoteCandidateId: "rc" }],
      ["lc", { id: "lc", type: "local-candidate", ...st.local }],
      ["rc", { id: "rc", type: "remote-candidate", ...st.remoteCand }],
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
  mockNativeRtpProgress(pc,e2ee);
  const c = {
    peer: pc, mediaCaptureGeneration: 1, sessionActive: true, mediaActive: true,
    restarting: false, webrtcNeedsPeerRebuild: false,
    navigator: { onLine: true },
    document: { hidden: false, getElementById: () => null },
    claims: { call_id: "fp-m-loss-veto-test" },
    receiveSubscriptionFingerprint: null, ucrRemoteAbsentSince: 0, localStream: null,
    setTimeout, clearTimeout, ucrIceGather: { turnHasUrls: true },
    ucrRecordDiagnostic: m => st.events.push(m), ucrArchiveDiagnostics() {},
    scheduleWebRtcRetry: () => {},
    ucrLocalTrackFor: () => st.micTrack,
    ucrNativeCameraIntent: () => true,
    syncReceiveSubscriptions: async () => {},
    ucrRtpReceipt: () => null,
    window: {
      __ucrLoopPauses: { count: 0, lastMs: 0 },
      __ucrNativeRtpE2ee: e2ee,
      __ucrVideoCounters: { lastRenderedAt: 0 },
      ucrRequestRemoteVideoKeyframe() {},
    },
    Date: { now: () => st.now },
    setInterval: fn => { st.tick = fn; return 1; },
    clearInterval() {},
    mediaArbiter,
  };
  installPeerStatsReader(c);
  vm.runInNewContext(helpers + "\n" + healthSrc + "\nthis.start=ucrStartNativeRtpHealth;", c);
  c.start(pc);

  async function step(n, mutate = () => {}, dtMs = 1000) {
    for (let i = 0; i < n; i++) {
      st.now += dtMs;
      mutate(st, i);
      const pk = 1000 / st.remotePtime;
      st.aIn += pk; st.inBytes += pk * 200; st.samples += 48000;
      st.jbEmitted += 48000; st.jbDelay += (st.jbMsPerTick ?? 25) * 48;
      st.aOut += 50; st.outBytes += 50 * 200;
      st.sealed += 50; st.sealedBytes += 50 * 218; st.plainBytes += 50 * 60;
      if (st.cameraActive) { st.vFrames += 10; st.vOutBytes += 3000; st.vPacketsSent += 10; st.vSealed += 10; }
      st.resp += 1; st.checks += 1;
      e2ee.audioRecvGapWindowMaxMs = st.gap;
      e2ee.lastAuthenticatedOpenAt = st.now; e2ee.openedAudio += 50; e2ee.openedVideo += 10;
      await st.tick();
      for (let k = 0; k < 8; k++) await Promise.resolve();
    }
  }
  return { st, pc, c, step, H: () => c.window.__ucrNativeRtpHealth };
}

// Repro 1: /tmp/gb69-compare2/base-1.log (613.1 ms gap on plain abc94829)
await check("Repro base-1.log: 34/37 uplink + 3/50 local receive loss at 241k BWE keeps 24k camera ON", async () => {
  const s = makeHarness(241367);
  let phase = 0;
  s.c.ucrRtpReceipt = () => ({
    version: 8, flowing: 2, delta: 8, at: s.st.now,
    publisherGeneration: 1n, publisherEpoch: 2n,
    publisherMotion: phase === 0
      ? { sent: 38, received: 36, since: s.st.now - 750, at: s.st.now - 190 }
      : { sent: 37, received: 34, since: s.st.now - 750, at: s.st.now - 197 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  s.pc.__ucrRecoveredPath = { at: s.st.now - 1914, pairId: "p", kind: "handover" };
  await s.step(1, st => { st.remoteLoss = 18 / 256; st.remoteLost += 4; st.localLost += 3; st.aIn -= 3; st.concealed += 2900; });
  phase = 1;
  await s.step(1, st => {
    st.bwe = 241367; st.remoteLoss = 10 / 256; st.remoteLost += 2;
    st.videoLoss = 12 / 256; st.localLost += 3; st.aIn -= 3; st.concealed += 2880; st.jbMsPerTick = 51;
  });
  assert.equal(s.H().quality.target, 1, "camera must stay at tier 1");
  assert.equal(s.H().quality.videoCapBps, 24000, "camera must keep 24k cap");
  assert.equal(s.st.cameraActive, true, "video sender must remain active");
});

// Repro 2: /tmp/gb69-compare2/base-3.log (550.1 ms gap on plain abc94829 via SLIDE_1FPS 2fps)
await check("Repro base-3.log: single 28/256 (10.9%) RR at 514ms post-handover & 240k BWE keeps 24k (no 2fps SLIDE_1FPS)", async () => {
  const s = makeHarness(239509);
  let repairAt = 0;
  s.c.ucrRtpReceipt = () => ({
    version: 8, flowing: 1, delta: 8, at: s.st.now,
    publisherGeneration: 1n, publisherEpoch: 2n,
    // Pre-repair since (750ms window > 514ms repairAgeMs) just like base-3.log
    publisherMotion: { sent: 38, received: 37, since: s.st.now - 750, at: s.st.now - 197 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  repairAt = s.st.now + 486; // 514ms before next tick
  s.pc.__ucrRecoveredPath = { at: repairAt, pairId: "p", kind: "handover" };
  await s.step(1, st => {
    st.bwe = 239509; st.remoteLoss = 28 / 256; st.remoteLost += 5;
    st.videoLoss = 0; st.localLost += 2; st.aIn -= 2; st.concealed += 1290; st.jbMsPerTick = 25;
  });
  assert.equal(s.H().quality.target, 1, "camera must stay at tier 1");
  assert.equal(s.H().quality.videoCapBps, 24000, "must stay at 24k, not 16k SLIDE_1FPS");
  assert.equal(s.H().quality.slideMode, false, "must not drop to 2fps SLIDE_1FPS on single 10.9% spike at 240k BWE");
});

// Repro 3: /tmp/gb69-handover-12/udp-5-180-1.log (594.1 ms gap)
await check("Repro udp-5-180-1.log: 34/38 uplink + 3/49 local receive loss at 258k BWE keeps 24k camera ON", async () => {
  const s = makeHarness(257852);
  let phase = 0;
  s.c.ucrRtpReceipt = () => ({
    version: 8, flowing: 6, delta: 8, at: s.st.now,
    publisherGeneration: 1n, publisherEpoch: 2n,
    fast: { windows: 2, sent: 24, received: 23, since: s.st.now - 500, at: s.st.now - 183 },
    publisherMotion: phase === 0
      ? { sent: 38, received: 35, since: s.st.now - 750, at: s.st.now - 191 }
      : { sent: 38, received: 34, since: s.st.now - 750, at: s.st.now - 191 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  s.pc.__ucrRecoveredPath = { at: s.st.now - 4607, pairId: "p", kind: "handover" };
  await s.step(1, st => { st.remoteLoss = 15 / 256; st.remoteLost += 3; st.localLost += 1; st.aIn -= 1; st.concealed += 1150; });
  phase = 1;
  await s.step(1, st => {
    st.bwe = 257852; st.remoteLoss = 15 / 256; st.remoteLost += 3;
    st.videoLoss = 0; st.localLost += 3; st.aIn -= 4; st.concealed += 2914; st.jbMsPerTick = 11;
  });
  assert.equal(s.H().quality.target, 1, "camera must stay at tier 1");
  assert.equal(s.H().quality.videoCapBps, 24000, "camera must keep 24k cap");
});

// Repro 4: /tmp/gb69-handover-12/udp-5-180-2.log (888.7 ms gap at initial connect, quality===null)
await check("Repro udp-5-180-2.log: initial connect 21/256 (8.2%) RR + 36/38 uplink at 216k BWE keeps 24k camera ON", async () => {
  const s = makeHarness(215595);
  s.c.ucrRtpReceipt = () => ({
    version: 7, flowing: 1, delta: 8, at: s.st.now,
    fast: { windows: 2, sent: 25, received: 24, since: s.st.now - 500, at: s.st.now - 182 },
    motionIngress: { windows: 2, sent: 25, received: 24, since: s.st.now - 500, at: s.st.now - 182 },
    publisherMotion: { sent: 38, received: 36, since: s.st.now - 750, at: s.st.now - 184 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(1, st => { st.bwe = NaN; st.remoteLoss = 0; st.videoLoss = 0; });
  await s.step(1, st => {
    st.bwe = 215595; st.remoteLoss = 21 / 256; st.remoteLost += 4;
    st.videoLoss = 0; st.localLost += 0; st.aIn -= 1; st.concealed += 2450; st.jbMsPerTick = 16;
  });
  assert.equal(s.H().quality.target, 1, "startup camera must stay at tier 1");
  assert.equal(s.H().quality.videoCapBps, 24000, "startup camera must keep 24k cap");
});

// Repro 5: /tmp/gb69-compare2-stale/fixed-3.log (853.6 ms gap on decisionGap + 28/256)
await check("Repro fixed-3.log: decisionGap (>3s) + single 28/256 (10.9%) RR at 253k BWE keeps 24k camera ON", async () => {
  const s = makeHarness(253163);
  s.c.ucrRtpReceipt = () => ({
    version: 8, flowing: 1, delta: 8, at: s.st.now,
    publisherGeneration: 1n, publisherEpoch: 2n,
    publisherMotion: { sent: 38, received: 35, since: s.st.now - 750, at: s.st.now - 198 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  // Simulate >3s decision gap across handover (stats tick every 1s with NaN BWE, then verified handover with repairAgeMs=716)
  await s.step(3, st => { st.bwe = NaN; });
  s.pc.__ucrRecoveredPath = { at: s.st.now + 1000 - 716, pairId: "p", kind: "handover" };
  await s.step(1, st => {
    st.bwe = 253163; st.remoteLoss = 28 / 256; st.remoteLost += 5;
    st.videoLoss = 0; st.localLost += 3; st.aIn -= 3; st.concealed += 2573; st.jbMsPerTick = 29;
  });
  assert.equal(s.H().quality.target, 1, "decisionGap + single 10.9% RR must keep tier 1");
  assert.equal(s.H().quality.videoCapBps, 24000, "must keep 24k cap");
});

// Real congestion tests: voice-first MUST still cut camera immediately!
await check("Real congestion: tight BWE / wire shortage cuts camera immediately even on 8.2% loss", async () => {
  const s = makeHarness(240000);
  s.c.ucrRtpReceipt = () => ({
    version: 8, flowing: 5, delta: 8, at: s.st.now,
    publisherMotion: { sent: 38, received: 36, since: s.st.now - 750, at: s.st.now - 150 },
  });
  await s.c.window.__ucrApplyNativeCameraIntent(null, true);
  await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
  assert.equal(s.H().quality.target, 1);
  // Drop BWE below voice reserve + 24k camera (120k BWE vs ~116k voice wire): non-congestive hold MUST NOT fire
  await s.step(1, st => { st.bwe = 120000; st.remoteLoss = 28 / 256; st.remoteLost += 5; });
  assert.notEqual(s.H().quality.cameraArbiter?.reason, "hold-non-congestive-loss", "tight BWE must not trigger non-congestive hold");
  assert.notEqual(s.H().quality.videoCapBps, 24000, "tight BWE + 10.9% loss must not retain 24k base");
  // Drop BWE below slide floor (55k BWE -> immediate audio-only cut)
  await s.step(1, st => { st.bwe = 55000; st.remoteLoss = 28 / 256; st.remoteLost += 5; });
  assert.equal(s.H().quality.target, 0, "severe BWE shortage must cut camera to 0");
});

await check("Real congestion: local queuePressure / high JB / high concealment cuts camera immediately", async () => {
  for (const mode of ["queue", "high-jb", "high-conceal"]) {
    const s = makeHarness(250000);
    s.c.ucrRtpReceipt = () => ({
      version: 8, flowing: 5, delta: 8, at: s.st.now,
      publisherMotion: { sent: 38, received: 36, since: s.st.now - 750, at: s.st.now - 150 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    assert.equal(s.H().quality.target, 1, mode + " precondition");
    await s.step(mode === "queue" ? 2 : 1, st => {
      st.remoteLoss = 21 / 256; st.remoteLost += 4;
      if (mode === "queue") st.jbMsPerTick = 320;
      if (mode === "high-jb") st.jbMsPerTick = 350;
      if (mode === "high-conceal") st.concealed += 9600;
    });
    assert.equal(s.H().quality.target, 0, mode + " must cut camera immediately");
  }
});

await check("Real congestion: statistically significant loss (14% RR, 33/38 delivery, or 2x consecutive 34/38) cuts camera", async () => {
  for (const mode of ["rr-14pct", "delivery-33-38", "consecutive-34-38"]) {
    const s = makeHarness(250000);
    let phase = 0;
    s.c.ucrRtpReceipt = () => ({
      version: 8, flowing: 5, delta: 8, at: s.st.now,
      publisherMotion: phase === 0
        ? { sent: 38, received: 38, since: s.st.now - 750, at: s.st.now - 150 }
        : { sent: 38, received: mode === "delivery-33-38" ? 33 : mode === "consecutive-34-38" ? 34 : 36, since: s.st.now - 750, at: s.st.now - 150 },
    });
    await s.c.window.__ucrApplyNativeCameraIntent(null, true);
    await s.step(2, st => { st.remoteLoss = 0; st.videoLoss = 0; });
    phase = 1;
    await s.step(mode === "consecutive-34-38" ? 2 : 1, st => {
      st.remoteLoss = mode === "rr-14pct" ? 0.14 : 15 / 256;
      st.remoteLost += mode === "rr-14pct" ? 7 : 3;
    });
    assert.equal(s.H().quality.target, 0, mode + " must cut camera");
  }
});

if (failures.length) {
  console.error("FAILED:", failures.join(", "));
  process.exit(1);
}
console.log("ALL CAMERA LOSS VETO TESTS PASSED");
