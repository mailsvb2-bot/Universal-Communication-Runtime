import assert from "node:assert/strict";
import { ucrRecommendedTurnCascade, ucrOptionalStunUrls } from "./src/ice_cascade.ts";

assert.equal(ucrRecommendedTurnCascade({turnHost: "relay.example.org"}),
  "turn:relay.example.org:3478?transport=udp,turn:relay.example.org:3478?transport=tcp,turns:relay.example.org:443?transport=tcp");
for (const host of ["bad-.example.org", "-bad.example.org", "bad..example.org", "a".repeat(64)+".example.org", "localhost", "127.0.0.1", "evil.example:443", "127.1", "2130706433", "relay", "relay.123"]) {
  assert.throws(() => ucrRecommendedTurnCascade({turnHost: host}), /DNS hostname|localhost/);
  assert.throws(() => ucrOptionalStunUrls({turnHost: "relay.example.org", stunHost: host}), /DNS hostname|localhost/);
}
assert.throws(() => ucrRecommendedTurnCascade({turnHost:"relay.example.org", turnPort:0}), /port/);
assert.equal(ucrOptionalStunUrls({turnHost:"relay.example.org"}), "");
