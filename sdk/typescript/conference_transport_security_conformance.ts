import assert from "node:assert/strict";
import { UniversalConferenceClient } from "./src/conference.ts";

for (const baseUrl of ["ftp://localhost", "http://public.example", "https://user:pass@ucr.example", "https://ucr.example?x=1", "https://ucr.example/#fragment"]) {
  assert.throws(() => new UniversalConferenceClient({baseUrl, accessToken: "token"}));
}
const calls: RequestInit[] = [];
const client = new UniversalConferenceClient({baseUrl: "https://ucr.example", accessToken: "token",
  fetchImpl: (async (_url, init) => {
    calls.push(init ?? {});
    return new Response(JSON.stringify({capabilities: {}}), {status: 200});
  }) as typeof fetch});
async function main() {
  await client.getCapabilities({tenant_id: "tenant"}, "integration");
  assert.equal(calls.length, 1);
  assert.equal(calls[0]?.redirect, "error");
}
void main().catch(error => { console.error(error); process.exitCode = 1; });
