import assert from "node:assert/strict";
import {parseConferenceJson, readConferenceJson, encodeConferenceJson, MAX_CONFERENCE_RESPONSE_BYTES} from "./src/conference_json.ts";
async function main() {
  assert.deepEqual(parseConferenceJson('{"a":[1,true,null,{"b":"x"}]}'), {a:[1,true,null,{b:"x"}]});
  for (const bad of ['{"x":1,"x":2}', '{"x":1,"\\u0078":2}', '{"x":1e999}', '[]', '{"x":NaN}', '{"x":1,}', '{"x":'+ '['.repeat(65)+'0'+']'.repeat(65)+'}']) {
    assert.throws(() => parseConferenceJson(bad));
  }
  assert.throws(() => encodeConferenceJson({x: Infinity}));
  await assert.rejects(readConferenceJson(new Response('x'.repeat(MAX_CONFERENCE_RESPONSE_BYTES+1))));
  await assert.rejects(readConferenceJson(new Response(new Uint8Array([0xff]))));
  assert.deepEqual(await readConferenceJson(new Response('{"x":1}')), {x:1});
}
void main().catch(error => {console.error(error); process.exitCode = 1;});
