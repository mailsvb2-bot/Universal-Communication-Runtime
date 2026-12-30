import assert from 'node:assert/strict';
import {cpSync,readFileSync,writeFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join,resolve,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
const root=dirname(dirname(dirname(fileURLToPath(import.meta.url)))), staticDir=join(root,'crates/ucr-realtime-web/static');
const artifact=resolve(process.argv[2]??'');
if(!process.argv[2])throw Error('pass verified native SDK diagnostic output');
const temp=mkdtempSync(join(tmpdir(),'ucr-native-bundle-contract-'));
const generator=join(root,'tools/field_trace/generate.mjs');
const sourceHash=createHash('sha256').update(readFileSync(join(root,'sdk/typescript/src/native_rtp_e2ee.ts'))).digest('hex');
const originalHtml=readFileSync(join(staticDir,'client.html'));
const originalDiagnostics=readFileSync(join(staticDir,'media_diagnostics.js'));
function generate(name,sdk){const out=join(temp,name);execFileSync(process.execPath,[generator,staticDir,out,...(sdk?[sdk]:[])]);return out;}
function trace(out){const src=readFileSync(join(out,'media_diagnostics.js'),'utf8'), ctx={performance:{now:()=>1000},document:{getElementById:()=>null},window:{},setInterval:()=>1,clearInterval(){}};
  vm.runInNewContext(src.slice(src.lastIndexOf(';(()=>{',src.indexOf('// Generated test-only build.'))),ctx);
  ctx.__ucrFieldTrace.start();return ctx.__ucrFieldTrace;}
try{
  const out=generate('diagnostic',artifact), t=trace(out);
  assert.deepEqual(readFileSync(join(out,'endpoint-media/reference_browser_media_installer.js')),readFileSync(join(artifact,'reference_browser_media_installer.js')));
  t.point('nativeCameraSealed',{frameType:'key'});
  t.point('nativeCameraOpened',{frameType:'delta',signedKeyframe:false});
  t.point('nativeCameraEnqueued',{frameType:'key',frameDirection:'send'});
  t.point('nativeCameraEnqueued',{frameType:'delta',frameDirection:'receive'});
  t.point('nativeCameraOpened',{frameType:'SECRET',signedKeyframe:false});
  t.point('nativeCameraOpened',{frameType:'key',signedKeyframe:'SECRET'});
  t.point('nativeCameraSealed',{frameType:'key',captureLevel:1});
  t.point('nativeCameraEnqueued',{frameType:'key',frameDirection:'send',ssrc:'SECRET'});
  t.point('cameraDecision',{frameType:'key',signedKeyframe:true});
  const data=t.exportTrace(), rows=data.rows.filter(row=>row.event.startsWith('nativeCamera'));
  assert.equal(rows.length,4);
  assert.equal(data.originalSources['sdk/typescript/src/native_rtp_e2ee.ts'].sha256,sourceHash);
  assert.deepEqual(JSON.parse(JSON.stringify(rows.map(r=>[r.event,r.source.file,r.frameType,r.signedKeyframe??null,r.frameDirection??null]))),[
      ['nativeCameraSealed','sdk/typescript/src/native_rtp_e2ee.ts','key',null,null],
      ['nativeCameraOpened','sdk/typescript/src/native_rtp_e2ee.ts','delta',false,null],
      ['nativeCameraEnqueued','sdk/typescript/src/native_rtp_e2ee.ts','key',null,'send'],
      ['nativeCameraEnqueued','sdk/typescript/src/native_rtp_e2ee.ts','delta',null,'receive']]);
  assert.doesNotMatch(JSON.stringify(data),/SECRET|ssrc/);
  const old=trace(generate('no-sdk'));old.point('nativeCameraSealed',{frameType:'key'});
  assert.equal(old.exportTrace().rows.some(r=>r.event==='nativeCameraSealed'),false);
  assert.deepEqual(readFileSync(join(staticDir,'client.html')),originalHtml);
  assert.deepEqual(readFileSync(join(staticDir,'media_diagnostics.js')),originalDiagnostics);
  assert.equal(createHash('sha256').update(readFileSync(join(root,'sdk/typescript/src/native_rtp_e2ee.ts'))).digest('hex'),sourceHash);
  const wrongBundle=join(temp,'wrong-bundle');cpSync(artifact,wrongBundle,{recursive:true});
  writeFileSync(join(wrongBundle,'reference_browser_media_installer.js'),'not same bytes');
  assert.throws(()=>generate('reject-bundle',wrongBundle),/diagnostic SDK identity mismatch/);
  const wrongAnchor=join(temp,'wrong-anchor');cpSync(artifact,wrongAnchor,{recursive:true});
  const m=JSON.parse(readFileSync(join(wrongAnchor,'manifest.json'),'utf8'));m.sites.nativeCameraOpened.line++;
  writeFileSync(join(wrongAnchor,'manifest.json'),JSON.stringify(m));
  assert.throws(()=>generate('reject-anchor',wrongAnchor),/diagnostic SDK source anchors mismatch/);
  console.log('PASS native SDK bundle integration: exact typed events, provenance and digest fail closed, ordinary source unchanged.');
}finally{rmSync(temp,{recursive:true,force:true});}
