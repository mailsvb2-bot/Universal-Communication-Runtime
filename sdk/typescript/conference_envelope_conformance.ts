import assert from "node:assert/strict";
import {parseConferenceJson, readConferenceJson} from "./src/conference_json.ts";
async function main() {
  for (const bad of ['{"error":false}', '{"error":[]}', '{"error":"failure"}']) {
    assert.throws(() => parseConferenceJson(bad));
  }
  assert.deepEqual(parseConferenceJson('{"error":null}'), {error:null});
  assert.throws(() => parseConferenceJson('{"id":9007199254740993}'));
  assert.throws(() => parseConferenceJson('{"id":1e20}'));
  assert.deepEqual(parseConferenceJson('{"id":9007199254740991}'), {id:9007199254740991});
  await assert.rejects(readConferenceJson(new Response('{}', {headers:{"content-length":"99999999"}})));
  await assert.rejects(readConferenceJson(new Response('{}', {headers:{"content-length":"bad"}})));
}
void main().catch(error => {console.error(error); process.exitCode = 1;});
