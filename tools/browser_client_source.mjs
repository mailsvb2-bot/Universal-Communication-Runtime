// Source for VM contract tests. Follow the actual deferred scripts in document
// order. Keep the optional single-file fixture used by regression bisects.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

export function browserClientSource(file = process.env.UCR_CLIENT_HTML ||
  fileURLToPath(new URL("../crates/ucr-realtime-web/static/client.html", import.meta.url))) {
  const html = readFileSync(file, "utf8");
  const sources = [html];
  for (const [, name] of html.matchAll(/<script src="\.\/([\w-]+\.js)" defer/g)) {
    sources.push(readFileSync(join(dirname(file), name), "utf8"));
  }
  return sources.join("\n").replace(/\r\n/g, "\n");
}

// VM fixtures exercise extracted real client functions. Load the same pinned
// pure transport transition module before running those functions.
export function runWithTransportOwner(source, context) {
  const owner = readFileSync(new URL("../crates/ucr-realtime-web/static/transport_leg_owner.js", import.meta.url), "utf8");
  const stats = readFileSync(new URL("../crates/ucr-realtime-web/static/peer_stats_reader.js", import.meta.url), "utf8");
  return runInNewContext(owner + "\n" + stats + "\n" + source, context);
}

// Fixture adapter only: runtime progress is supplied by the actual installed
// physical transform. Historical synthetic stats use aggregate video counters.
export function mockNativeRtpProgress(peer, counters) {
  peer.__ucrTakeNativeRtpTiming=()=>{
    if(!("audioOpenWindowMaxMs" in counters))return null;
    const w={sealMaxMs:counters.audioSealWindowMaxMs,openMaxMs:counters.audioOpenWindowMaxMs,
      recvGapMaxMs:counters.audioRecvGapWindowMaxMs};
    counters.audioSealWindowMaxMs=counters.audioOpenWindowMaxMs=counters.audioRecvGapWindowMaxMs=0;
    return w;
  };
  peer.__ucrReadNativeRtpProgress=()=>({
    ...counters,openedCamera:Math.max(0,(counters.openedVideo||0)-(counters.openedScreen||0)),
    sealedCamera:Math.max(0,(counters.sealedVideo||0)-(counters.sealedScreen||0)),
    lastAuthenticatedAudioOpenAt:counters.lastAuthenticatedAudioOpenAt??counters.lastAuthenticatedOpenAt,
  });
}

export function installPeerStatsReader(context) {
  const stats = readFileSync(new URL("../crates/ucr-realtime-web/static/peer_stats_reader.js", import.meta.url), "utf8");
  runInNewContext(stats, context);
}
