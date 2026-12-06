#!/usr/bin/env node
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {runInNewContext} from "node:vm";

const src=readFileSync("crates/ucr-realtime-web/static/client.html","utf8");
const first=src.indexOf("function ucrSanitizeIceUrl(url){");
const last=src.indexOf("function ucrRememberFailure(", first);
assert.ok(first>=0 && last>first, "ICE gather helpers missing");
const context={Date,Math,performance:{now:()=>1000},navigator:{
  userAgent:"Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0",
  maxTouchPoints:0
}};
runInNewContext(src.slice(first,last)+"\nthis.sanitize=ucrSanitizeIceUrl;this.meta=ucrTurnCredentialMeta;this.device=ucrDeviceClass;", context);

assert.equal(context.sanitize("turn:turn.example.org:3478?transport=udp"),
  "turn:turn.example.org:3478?transport=udp");
assert.equal(context.sanitize("turns:user:secret@turn.example.org:443?transport=tcp"),
  "turns:turn.example.org:443?transport=tcp");
assert.equal(context.sanitize("stun:stun.example.org:3478"), "stun:stun.example.org:3478");

const meta=context.meta([
  {urls:["stun:stun.example.org:3478"]},
  {urls:["turn:turn.example.org:3478?transport=udp"], username:"2000:session-secret", credential:"deadbeef"}
]);
assert.equal(meta.turnHasUrls, true);
assert.equal(meta.turnHasCredentials, true);
assert.equal(meta.expiresAtUnix, 2000);
assert.ok(!JSON.stringify(meta).includes("session-secret"));
assert.ok(!JSON.stringify(meta).includes("deadbeef"));

const missing=context.meta([{urls:["turn:turn.example.org:3478"]}]);
assert.equal(missing.turnHasUrls, true);
assert.equal(missing.turnHasCredentials, false);

const device=context.device();
assert.equal(device.platform, "Windows");
assert.equal(device.mobile, false);
assert.equal(device.family, "Chrome");
console.log("PASS: ICE URL sanitizer, TURN credential meta, device class");
