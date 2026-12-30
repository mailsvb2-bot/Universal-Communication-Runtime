import assert from 'node:assert/strict';
import {pathToFileURL} from 'node:url';
import {join,dirname} from 'node:path';
import {mkdtempSync,cpSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFileSync} from 'node:child_process';
const checkout=dirname(dirname(fileURLToPath(import.meta.url))), source=join(checkout,'sdk/typescript/src');
const root=mkdtempSync(join(tmpdir(),'ucr-sdk-frame-contract-'));
process.on('exit',()=>rmSync(root,{recursive:true,force:true}));
cpSync(source,join(root,'original'),{recursive:true});cpSync(source,join(root,'diagnostic'),{recursive:true});
const target=join(root,'diagnostic','native_rtp_e2ee.ts');rmSync(target);
const blob=execFileSync('git',['-C',checkout,'rev-parse','HEAD:sdk/typescript/src/native_rtp_e2ee.ts'],{encoding:'utf8'}).trim();
execFileSync(process.execPath,[join(checkout,'tools/field_trace/instrument_native_frame.mjs'),join(source,'native_rtp_e2ee.ts'),target,blob]);
const run=async folder=>{
 const m=await import(pathToFileURL(join(root,folder,'native_rtp_e2ee.ts')));
 const {encodeSfuForwardEnvelopeWire,decodeSfuForwardEnvelopeWire}=await import(pathToFileURL(join(root,folder,'sfu_forward_wire.ts')));
 const events=[];globalThis.__ucrFieldTrace={point(name,values){events.push({name,values});}};
 // Synthetic fake canonical envelope; no cryptographic verification claimed.
 let seq=0n;const plaintext=new Map();let rejectOpen=false;
 const endpoint={async sealForNativeRtp(v){const sequence=++seq;plaintext.set(sequence,v.bytes.slice());return encodeSfuForwardEnvelopeWire({frame:{header:{tenantId:'fixture',namespaceId:null,callId:'fixture',groupId:'fixture',streamId:v.streamId,source:{principalId:'fixture',kind:'device'},sourceDeviceId:'fixture',negotiationRef:'fixture',negotiationGeneration:1n,cryptoEpoch:1n,cryptoStateRef:'fixture',cryptoSuite:'ucr.v1',headerVersion:2,mediaKind:v.mediaKind,videoSourceKind:v.videoSourceKind??null,sequence,mediaTimestamp:v.timestamp,keyframe:v.keyframe},nonce:new Uint8Array(24),ciphertext:new Uint8Array(32),sourceSignature:{keyId:'fixture',algorithmId:'ed25519',algorithmVersion:1,signature:new Uint8Array(64)}}});},async openFromNativeRtp(w){if(rejectOpen)return null;return plaintext.get(decodeSfuForwardEnvelopeWire(w).frame.header.sequence)??null;}};
 function frame(type,t){return {type,timestamp:t,data:Uint8Array.from({length:16},(_,i)=>i+t).buffer};}
 const originals=[frame('key',1),frame('delta',2)];const payloads=originals.map(x=>new Uint8Array(x.data));
 const sendOut=[],recvOut=[];let receiveController;
 const sender={createEncodedStreams(){return {readable:new ReadableStream({start(c){for(const x of originals)c.enqueue(x);c.close();}}),writable:new WritableStream({write(x){sendOut.push(x);}})};}};
 const receiver={track:{kind:'video'},createEncodedStreams(){return {readable:new ReadableStream({start(c){receiveController=c;}}),writable:new WritableStream({write(x){recvOut.push(x);}})};}};
 assert.equal(m.installUcrNativeRtpE2ee({getTransceivers:()=>[{sender,receiver}]},()=>endpoint),1);
 for(let i=0;i<100&&sendOut.length<2;i++)await new Promise(r=>setTimeout(r,2));assert.equal(sendOut.length,2);
 const sealedBytes=sendOut.map(x=>Array.from(new Uint8Array(x.data)));for(const x of sendOut)receiveController.enqueue(x);receiveController.close();
 for(let i=0;i<100&&recvOut.length<2;i++)await new Promise(r=>setTimeout(r,2));assert.equal(recvOut.length,2);assert.deepEqual(recvOut.map(x=>Array.from(new Uint8Array(x.data))),payloads.map(x=>Array.from(x)));
 // Rejected canonical opening must not emit the authenticated-open event.
 rejectOpen=true;assert.equal(await m.ucrOpenNativeRtpFrame(endpoint,'video',{type:'key',data:Uint8Array.from(sealedBytes[0]).buffer}),null);
 // Synthetic screen route never contributes to camera trace.
 await m.ucrSealNativeRtpFrame(endpoint,'screen',frame('key',3));
 // Actual owner fence: physical frame can finish sealing after endpoint retired,
 // but must not be enqueued. A separate fake owner with delayed seal.
 let release;let current={...endpoint,async sealForNativeRtp(v){await new Promise(r=>release=r);return endpoint.sealForNativeRtp(v);}};const oldOut=[];
 const oldS={createEncodedStreams(){return {readable:new ReadableStream({start(c){c.enqueue(frame('key',4));c.close();}}),writable:new WritableStream({write(x){oldOut.push(x);}})};}};
 const oldR={track:{kind:'video'},createEncodedStreams(){return {readable:new ReadableStream({start(c){c.close();}}),writable:new WritableStream()};}};
 m.installUcrNativeRtpE2ee({getTransceivers:()=>[{sender:oldS,receiver:oldR}]},()=>current);
 for(let i=0;i<100&&!release;i++)await new Promise(r=>setTimeout(r,2));assert.ok(release);current=null;release();await new Promise(r=>setTimeout(r,30));assert.equal(oldOut.length,0);
 return {sealedBytes,events,recvOut:recvOut.map(x=>Array.from(new Uint8Array(x.data)))};
};
const normal=await run('original'),diag=await run('diagnostic');assert.deepEqual(diag.sealedBytes,normal.sealedBytes);assert.deepEqual(diag.recvOut,normal.recvOut);assert.deepEqual(normal.events,[]);
assert.deepEqual(diag.events.filter(x=>x.name==='nativeCameraSealed').map(x=>x.values),[{frameType:'key'},{frameType:'delta'},{frameType:'key'}]);
assert.deepEqual(diag.events.filter(x=>x.name==='nativeCameraOpened').map(x=>x.values),[{frameType:'key',signedKeyframe:true},{frameType:'delta',signedKeyframe:false}]);
assert.deepEqual(diag.events.filter(x=>x.name==='nativeCameraEnqueued').map(x=>x.values),[{frameType:'key',frameDirection:'send'},{frameType:'delta',frameDirection:'send'},{frameType:'key',frameDirection:'receive'},{frameType:'delta',frameDirection:'receive'}]);
for(const x of diag.events)assert.ok(Object.keys(x.values).every(k=>['frameType','signedKeyframe','frameDirection'].includes(k)));
console.log('PASS exact SDK diagnostic overlay: key/delta sealed/opened/enqueued; normal bytes unchanged; retired owner sealed but never enqueued; rejected open and screen not camera; no ID/payload exposed. Crypto mocked, no real media acceptance.');
