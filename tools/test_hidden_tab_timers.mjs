#!/usr/bin/env node
// Item C8: UI-only polling must pause in a hidden tab, while call-critical
// timers (heartbeat, presence, membership refresh, adaptive media) must not.
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const source=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const helper=source.slice(source.indexOf("function ucrBackgroundIdle("),source.indexOf("\n",source.indexOf("function ucrBackgroundIdle(")));
for(const hidden of [true,false]){
  const ctx={document:{hidden}};
  runInNewContext(helper,ctx);
  assert.equal(runInNewContext("ucrBackgroundIdle()",ctx),hidden);
}
assert.equal(runInNewContext(helper+";ucrBackgroundIdle()",{}),false,"no document = never idle");

for(const poller of ["pollReactions()","pollChat()","pollActiveSpeaker()","refreshRoomRoster()"]){
  const re=new RegExp(`setInterval\\(\\(\\)=>\\{if\\(ucrBackgroundIdle\\(\\)\\)return;${poller.replace(/[()]/g,"\\$&")}`);
  assert.match(source,re,`${poller} interval must skip hidden tabs`);
}
for(const critical of ["holdRoomPresence","reportAdaptiveMedia","reportLocalAudioLevel"]){
  const at=source.indexOf(critical+"",source.indexOf("setInterval("));
  assert.ok(at>0,critical);
}
assert.doesNotMatch(source,/setInterval\(holdRoomPresence[^)]*ucrBackgroundIdle/,"presence must keep running");
assert.doesNotMatch(source,/heartbeatTimer=setInterval\(\(\)=>\{if\(ucrBackgroundIdle/,"heartbeat must keep running");
assert.doesNotMatch(source,/function ucrHeartbeatTick\(\)\{\s*if\(ucrBackgroundIdle/,"heartbeat tick must keep running");
// Slice the WHOLE visibilitychange handler (up to the next top-level
// listener) instead of a fixed 600-character window: the handler now starts
// with the suspended-call resume block, and a character budget made this
// test fail although every catch-up poll is present.
const visFrom=source.indexOf('addEventListener("visibilitychange"');
const visTo=source.indexOf('window.addEventListener("pageshow"',visFrom);
assert.ok(visFrom>0&&visTo>visFrom,"visibilitychange handler");
const vis=source.slice(visFrom,visTo);
for(const f of ["pollChat()","pollReactions()","pollActiveSpeaker()","refreshRoomRoster()"])assert.ok(vis.includes(f),`catch-up ${f}`);
assert.match(vis,/ucrResumeVisibleNativeAudio\(\)/,"foreground resumes only the active native audio sink");
const shown=source.slice(visTo,source.indexOf('window.addEventListener("pagehide"',visTo));
assert.match(shown,/ucrResumeVisibleNativeAudio\(\)/,"pageshow uses the same native audio owner");
console.log("hidden-tab timer policy: ok");
