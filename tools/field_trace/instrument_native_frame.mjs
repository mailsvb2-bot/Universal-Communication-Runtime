// Isolated diagnostic SDK source overlay only. Never write canonical source.
import {readFileSync,writeFileSync,mkdirSync,realpathSync} from 'node:fs';
import {resolve,dirname,basename} from 'node:path';
import {createHash} from 'node:crypto';
const file=realpathSync(process.argv[2]??'');const output=resolve(process.argv[3]??'');
if(!process.argv[2]||!process.argv[3]||file===output||dirname(file)===dirname(output)||basename(file)!=='native_rtp_e2ee.ts'||basename(output)!==basename(file))throw Error('separate exact SDK overlay path required');
mkdirSync(dirname(output),{recursive:true});if(realpathSync(dirname(output))===dirname(file))throw Error('refuse canonical SDK source');
const source=readFileSync(file,'utf8'),sha=createHash('sha256').update(source).digest('hex');
const gitBlob=createHash('sha1').update(`blob ${Buffer.byteLength(source)}\0`).update(source).digest('hex');
const expected=process.argv[4];
if(!/^[a-f0-9]{40}$/.test(expected??'')||gitBlob!==expected)throw Error('exact source identity mismatch; explicitly rebase anchors');
const edits=[],sites={};const src='sdk/typescript/src/native_rtp_e2ee.ts';
function replace(anchor,replacement,name,fn){const i=source.indexOf(anchor);if(i<0||source.indexOf(anchor,i+anchor.length)>=0)throw Error('ambiguous/missing '+anchor);if(name)sites[name]={file:src,line:source.slice(0,i).split('\n').length,column:i-source.lastIndexOf('\n',i-1),function:fn,anchorSha256:createHash("sha256").update(anchor).digest("hex")};edits.push({i,anchor,replacement});}
const point=(name,values)=>`;try{const trace=(globalThis as unknown as {__ucrFieldTrace?:{active():boolean;point(name:string,values:Record<string,unknown>):void;fault(name:string):void}}).__ucrFieldTrace;if(trace?.active())trace.point(${JSON.stringify(name)},${values});}catch(_){try{(globalThis as unknown as {__ucrFieldTrace?:{fault(name:string):void}}).__ucrFieldTrace?.fault(${JSON.stringify(name)});}catch(_){}}`;
const frameType='frame.type === "key" ? "key" : frame.type === "delta" ? "delta" : "unknown"';
replace('ucrNativeRtpE2eeCounters.sealedBytes += out.length;','ucrNativeRtpE2eeCounters.sealedBytes += out.length;'+point('nativeFrameSealed',`{route,frameType:${frameType},e2eeOverheadBytes:out.length>=data.length?out.length-data.length:null}`),'nativeFrameSealed','ucrSealNativeRtpFrame');
replace('ucrNativeRtpE2eeCounters.lastAuthenticatedOpenAt = Date.now();','ucrNativeRtpE2eeCounters.lastAuthenticatedOpenAt = Date.now();'+point('nativeFrameOpened',`{route,frameType:${frameType}}`),'nativeFrameOpened','ucrOpenNativeRtpFrame');
replace('step: (frame: EncodedFrameLike) => Promise<ArrayBuffer | null>,','step: (frame: EncodedFrameLike) => Promise<ArrayBuffer | null>, traceDirection: "send" | "receive",');
replace('controller.enqueue(frame);','controller.enqueue(frame);'+point('nativeFrameEnqueued',`{route:kind,frameType:${frameType},frameDirection:traceDirection}`),'nativeFrameEnqueued','pipe');
replace('return owner && endpoint() === owner ? result : null;\n    });\n    pipe(receiver.createEncodedStreams()', 'return owner && endpoint() === owner ? result : null;\n    }, "send");\n    pipe(receiver.createEncodedStreams()');
replace('return owner && endpoint() === owner ? result : null;\n    });\n    installed++;','return owner && endpoint() === owner ? result : null;\n    }, "receive");\n    installed++;');
let result=source;for(const e of edits.sort((a,b)=>b.i-a.i)){result=result.slice(0,e.i)+e.replacement+result.slice(e.i+e.anchor.length);}
if(result.split('\n').length!==source.split('\n').length)throw Error('line count changed');
writeFileSync(output,result,{flag:'wx'});
writeFileSync(output+'.manifest.json',JSON.stringify({files:{[src]:{sha256:sha,lines:source.split('\n').length}},sites},null,2)+'\n',{flag:'wx'});
console.log(JSON.stringify({gitBlob,sha,sites}));
