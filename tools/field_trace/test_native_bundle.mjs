// Synthetic owner-path check, no real device, cryptographic or network acceptance.
import assert from 'node:assert/strict';
import {cpSync,readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {tmpdir} from 'node:os';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import vm from 'node:vm';
const root=resolve(fileURLToPath(new URL('../../',import.meta.url)));
const staticDir=join(root,'crates/ucr-realtime-web/static'),sdk=join(root,'sdk/typescript/src');
const temp=mkdtempSync(join(tmpdir(),'ucr-native-trace-test-'));
const generator=join(root,'tools/field_trace/generate.mjs'),instrument=join(root,'tools/field_trace/instrument_native_frame.mjs');
const sourceHash=createHash('sha256').update(readFileSync(join(sdk,'native_rtp_e2ee.ts'))).digest('hex');
const originalBlob=execFileSync('git',['-C',root,'rev-parse','HEAD:sdk/typescript/src/native_rtp_e2ee.ts'],{encoding:'utf8'}).trim();
const originalHtml=readFileSync(join(staticDir,'client.html'));
const sha=x=>createHash('sha256').update(x).digest('hex');
if(!process.env.UCR_FIELD_TRACE_NATIVE_ESBUILD)throw Error('explicit pinned esbuild required');
function build(name){
 const out=join(temp,name);
 execFileSync(process.execPath,[generator,staticDir,out],{stdio:'pipe'});
 return out;
}
try{
 const out=build('bundle-one'),second=build('bundle-two');
 const manifest=JSON.parse(readFileSync(join(out,'manifest.json'),'utf8'));
 assert.equal(Object.keys(manifest.sites).length,67);
 assert.equal(sha(readFileSync(join(out,'reference_browser_media_installer.js'))),manifest.nativeBundleSha256);
 assert.deepEqual(readFileSync(join(out,'reference_browser_media_installer.js')),readFileSync(join(second,'reference_browser_media_installer.js')));
 assert.equal(manifest.files['sdk/typescript/src/native_rtp_e2ee.ts'].sha256,sourceHash);
 const instrumented=join(temp,'sdk');
 cpSync(sdk,instrumented,{recursive:true});rmSync(join(instrumented,'native_rtp_e2ee.ts'));
 execFileSync(process.execPath,[instrument,join(sdk,'native_rtp_e2ee.ts'),join(instrumented,'native_rtp_e2ee.ts'),originalBlob]);
 const nativeManifest=JSON.parse(readFileSync(join(instrumented,'native_rtp_e2ee.ts.manifest.json'),'utf8'));
 for(const [name,site] of Object.entries(nativeManifest.sites))assert.deepEqual(site,manifest.sites[name]);
 const ctx=vm.createContext({document:{hidden:false,getElementById:()=>null},performance:{now:()=>1},setInterval:()=>1,clearInterval(){}});
 const sidecar=readFileSync(join(root,'tools/field_trace/sidecar.js'),'utf8')
  .replace('__UCR_TRACE_MANIFEST__',JSON.stringify(manifest))
  .replace('__UCR_TRACE_SCHEMA__',readFileSync(join(root,'tools/field_trace/schema.json'),'utf8'));
 vm.runInContext(sidecar,ctx);
 const trace=ctx.__ucrFieldTrace;globalThis.__ucrFieldTrace=trace;
 const original=await import(pathToFileURL(join(sdk,'native_rtp_e2ee.ts')).href);
 const traced=await import(pathToFileURL(join(instrumented,'native_rtp_e2ee.ts')).href);
 const {encodeSfuForwardEnvelopeWire}=await import(pathToFileURL(join(sdk,'sfu_forward_wire.ts')).href);
 // Synthetic transport fixture, only checks owner-path observer placement and
 // byte-for-byte result equivalence; not an endorsement of mock crypto.
 function mock(){
  let plain;
  return {async sealForNativeRtp(frame){
   plain=frame.bytes.slice();
   return encodeSfuForwardEnvelopeWire({frame:{header:{
    tenantId:'fixture-tenant',namespaceId:'fixture-namespace',callId:'fixture-call',groupId:'fixture-group',
    streamId:frame.streamId,source:{principalId:'fixture-principal',kind:'person'},
    sourceDeviceId:'fixture-device',negotiationRef:'fixture-negotiation',negotiationGeneration:1n,cryptoEpoch:1n,
    cryptoStateRef:'fixture-state',cryptoSuite:'ucr.v1',headerVersion:frame.videoSourceKind==='screen_share'?2:1,
    mediaKind:frame.mediaKind,videoSourceKind:frame.videoSourceKind??null,sequence:1n,mediaTimestamp:1n,keyframe:frame.keyframe},
    nonce:new Uint8Array(24).fill(3),ciphertext:Uint8Array.of(7,8,9),
    sourceSignature:{keyId:'fixture-key',algorithmId:'ed25519',algorithmVersion:1,signature:new Uint8Array(64).fill(5)}}});
  },async openFromNativeRtp(){return plain;}};
 }
 trace.start();
 for(const route of ['audio','video','screen']){
  const input={data:new Uint8Array(16).fill(42).buffer,type:route==='audio'?undefined:'key',timestamp:1};
  const a=mock(),b=mock();
  const first=await original.ucrSealNativeRtpFrame(a,route,input),second=await traced.ucrSealNativeRtpFrame(b,route,input);
  assert.ok(first&&second);assert.deepEqual(new Uint8Array(second),new Uint8Array(first));
  const result1=await original.ucrOpenNativeRtpFrame(a,route,{...input,data:first});
  const result2=await traced.ucrOpenNativeRtpFrame(b,route,{...input,data:second});
  assert.ok(result1&&result2);assert.deepEqual(new Uint8Array(result2),new Uint8Array(result1));
 }
 // Exercise the actual encoded-transform pipe with a synthetic one-frame
 // sender, rather than calling the trace API in lieu of an owner.
 let delivered;
 const ready=new Promise(resolve=>{delivered=resolve;});
 const frame={data:new Uint8Array(16).fill(42).buffer,type:'key',timestamp:2};
 const sender={createEncodedStreams:()=>({readable:new ReadableStream({start(c){c.enqueue(frame);c.close();}}),writable:new WritableStream({write(){delivered();}})})};
 const receiver={track:{kind:'video'},createEncodedStreams:()=>({readable:new ReadableStream({start(c){c.close();}}),writable:new WritableStream()})};
 const endpoint=mock();
 assert.equal(traced.installUcrNativeRtpE2ee({getTransceivers:()=>[{sender,receiver}]},()=>endpoint),1);
 await Promise.race([ready,new Promise((_,reject)=>setTimeout(()=>reject(Error('synthetic frame not queued')),2000))]);
 trace.stop();
 const data=trace.exportTrace(), rows=data.rows.filter(row=>row.event.startsWith('nativeFrame'));
 assert.equal(rows.filter(row=>row.event==='nativeFrameSealed').length,4);
 for(const row of rows.filter(row=>row.event==='nativeFrameSealed')){assert.ok(Number.isSafeInteger(row.values.e2eeOverheadBytes)&&row.values.e2eeOverheadBytes>=0);assert.ok(!('data' in row.values));}
 assert.equal(rows.filter(row=>row.event==='nativeFrameOpened').length,3);
 assert.equal(rows.filter(row=>row.event==='nativeFrameEnqueued').length,1);
 assert.equal(data.rejected,0);assert.equal(data.hookErrors,0);assert.equal(data.nativeBundleSha256,manifest.nativeBundleSha256);
 assert.ok(!JSON.stringify(data).includes('fixture-principal'));assert.ok(!JSON.stringify(data).includes('fixture-key'));
 assert.deepEqual(readFileSync(join(staticDir,'client.html')),originalHtml);
 assert.equal(sha(readFileSync(join(sdk,'native_rtp_e2ee.ts'))),sourceHash);
 const normal=join(temp,'plain');const env={...process.env};delete env.UCR_FIELD_TRACE_NATIVE_ESBUILD;
 execFileSync(process.execPath,[generator,staticDir,normal],{env});
 assert.equal(readFileSync(join(normal,'native-sdk.sha256'),'utf8'),'none');
 console.log('NATIVE_OVERLAY_OK',manifest.nativeBundleSha256,'source hooks',Object.keys(nativeManifest.sites).length,'actual synthetic observations',rows.length);
}finally{delete globalThis.__ucrFieldTrace;rmSync(temp,{recursive:true,force:true});}
