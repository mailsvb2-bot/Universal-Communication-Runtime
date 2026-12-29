import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
const root=resolve(import.meta.dirname,'..');
const staticDir=join(root,'crates/ucr-realtime-web/static');
const generator=join(root,'tools/field_trace/generate.mjs');
const files=['client.html','client.js','webrtc_session.js','media_diagnostics.js','media_arbiter.js'];
const original=Object.fromEntries(files.map(f=>[f,readFileSync(join(staticDir,f),'utf8')]));
function generate(t){const d=mkdtempSync(join(tmpdir(),'ucr-trace-contract-'));t.after(()=>rmSync(d,{recursive:true,force:true}));execFileSync(process.execPath,[generator,staticDir,d]);return d;}
test('debug-only generated assets preserve original line numbering and match SRI',t=>{
  const d=generate(t);const html=readFileSync(join(d,'client.html'),'utf8');
  for(const name of files.slice(1)){
    const source=readFileSync(join(d,name),'utf8');
    const hash=createHash('sha256').update(source).digest('base64');
    assert.ok(html.includes(`src="./${name}" defer integrity="sha256-${hash}"`));
    execFileSync(process.execPath,['--check',join(d,name)]);
    if(name!=='media_diagnostics.js')assert.equal(source.split('\n').length,original[name].split('\n').length);
    assert.equal(readFileSync(join(staticDir,name),'utf8'),original[name]);
    assert.doesNotMatch(original[name],/__ucrFieldTrace/, 'normal source has no hooks');
  }
  assert.equal(readFileSync(join(staticDir,'client.html'),'utf8'),original['client.html']);
  assert.throws(()=>execFileSync(process.execPath,[generator,staticDir,staticDir],{stdio:'pipe'}));
  const rust=readFileSync(join(root,'crates/ucr-realtime-web/src/main.rs'),'utf8');
  assert.match(rust,/#\[cfg\(not\(feature = "field-trace"\)\)\]\s*const CLIENT_JS/);
  assert.match(rust,/#\[cfg\(feature = "field-trace"\)\]\s*const CLIENT_JS/);
  assert.match(rust,/UCR_ENABLE_FIELD_TRACE_TEST/);
});
test('manual start, exact original source point, allowlisted typed values, no trace when disabled',t=>{
  const d=generate(t),generated=readFileSync(join(d,'media_diagnostics.js'),'utf8');
  const marker=generated.indexOf('// Generated test-only build.');assert.ok(marker>=0);
  const sidecar=generated.slice(generated.lastIndexOf(';(()=>{',marker));
  let now=1000,timer=null,sets=0,clears=0;
  const c={performance:{now:()=>now},document:{hidden:false,getElementById:()=>null},window:{},setInterval:fn=>{timer=fn;sets++;return 1;},clearInterval:()=>{clears++;timer=null;}};
  vm.runInNewContext(sidecar,c);const trace=c.__ucrFieldTrace;
  trace.point('cameraDecision',{loss:0});assert.equal(trace.exportTrace().rows.length,0);assert.equal(sets,0);
  trace.start();now+=1.234;trace.point('cameraDecision',{loss:0.0058,tier:0,reason:'motion-sample',token:'SUPERSECRET',ip:'185.100.10.1',network:'bad secret string',bwe:472});
  trace.diagnostic('Network suspension; secret: SUPERSECRET','lifecycle');
  now+=101;timer();trace.stop();trace.point('cameraDecision',{loss:0});
  const out=trace.exportTrace(),event=out.rows.find(r=>r.event==='cameraDecision');
  assert.equal(event.source.file,'webrtc_session.js');assert.equal(event.source.line,original['webrtc_session.js'].slice(0,original['webrtc_session.js'].indexOf('decisionContextHold:!!decisionContextHold};')).split('\n').length);
  assert.equal(event.reason,'motion-sample');assert.equal(event.loss,.006);assert.ok(Math.abs(event.ms-1.234)<1e-6);assert.equal(event.bwe,472);
  assert.equal(out.originalSources['webrtc_session.js'].sha256,createHash('sha256').update(original['webrtc_session.js']).digest('hex'));
  const json=JSON.stringify(out);for(const privateTerm of ['SUPERSECRET','185.100.10.1','bad secret string'])assert.ok(!json.includes(privateTerm));
  assert.equal(sets,1);assert.equal(clears,1);assert.equal(out.active,false);assert.equal(out.rows.filter(r=>r.event==='cameraDecision').length,1);
  assert.ok(out.rows.some(r=>r.event==='cached-counters'&&r.delta===102.234));
});
