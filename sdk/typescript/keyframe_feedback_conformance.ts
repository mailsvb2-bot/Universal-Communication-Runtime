// Receiver-driven keyframe request hook: the SDK only signals; the transport
// owner (client.html) decides whether/when to send. A missing or throwing
// hook must never break the authenticated receive path.
import assert from "node:assert/strict";
import { ucrRequestRemoteVideoKeyframe } from "./src/portable_endpoint_media.ts";

const g = globalThis as unknown as { ucrRequestRemoteVideoKeyframe?: () => void };
delete g.ucrRequestRemoteVideoKeyframe;
ucrRequestRemoteVideoKeyframe(); // no hook: no-op
let calls = 0;
g.ucrRequestRemoteVideoKeyframe = () => { calls++; };
ucrRequestRemoteVideoKeyframe();
ucrRequestRemoteVideoKeyframe();
assert.equal(calls, 2, "SDK forwards every loss signal; throttling is the transport's job");
g.ucrRequestRemoteVideoKeyframe = () => { throw new Error("transport closed"); };
assert.doesNotThrow(() => ucrRequestRemoteVideoKeyframe(), "a hint must not break receive");
delete g.ucrRequestRemoteVideoKeyframe;
console.log("PASS: keyframe feedback hook is optional, forwarding and fail-safe");
