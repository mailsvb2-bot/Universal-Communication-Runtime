import assert from "node:assert/strict";
import { mountConference, normalizeConferenceJoinUrl } from "./src/conference_embed.ts";
const trusted = "https://conference.example.org";
const join = trusted + "/join#ucr_join=grant";
assert.equal(normalizeConferenceJoinUrl(join, trusted), join);
for (const origin of ["https://evil.example.org", trusted + "/path", trusted + "?x=1", "https://user@conference.example.org"]) {
  assert.throws(() => normalizeConferenceJoinUrl(join, origin));
}
assert.throws(() => mountConference({joinUrl: join, expectedOrigin: "https://evil.example.org", mode: "headless"}));
assert.equal(mountConference({joinUrl: join, expectedOrigin: trusted, mode: "headless"}).joinUrl, join);
