import assert from "node:assert/strict";
import { normalizeConferenceFramePermissions } from "./src/conference_embed.ts";
assert.equal(normalizeConferenceFramePermissions("camera; microphone"), "camera; microphone");
assert.equal(normalizeConferenceFramePermissions(""), "");
for (const value of ["geolocation", "camera *", "camera; camera", "microphone https://evil.example.org"]) {
  assert.throws(() => normalizeConferenceFramePermissions(value));
}
