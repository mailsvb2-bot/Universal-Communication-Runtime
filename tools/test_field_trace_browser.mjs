import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readFileSync,rmSync,writeFileSync,cpSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {resolve,join} from 'node:path';
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {fileURLToPath,pathToFileURL} from 'node:url';
import vm from 'node:vm';
const root=resolve(fileURLToPath(new URL('../',import.meta.url)));
const input=join(root,'crates/ucr-realtime-web/static');
const generator=join(root,'tools/field_trace/generate.mjs');
const temp=mkdtempSync(join(tmpdir(),'ucr-browser-trace-test-')),output=join(temp,'overlay');
after(()=>rmSync(temp,{recursive:true,force:true}));
execFileSync(process.execPath,[generator,input,output]);
const manifest=JSON.parse(readFileSync(join(output,'manifest.json'),'utf8'));
const schema=JSON.parse(readFileSync(join(root,'tools/field_trace/schema.json'),'utf8'));
const sidecar=readFileSync(join(root,'tools/field_trace/sidecar.js'),'utf8')
  .replace('__UCR_TRACE_MANIFEST__',JSON.stringify(manifest)).replace('__UCR_TRACE_SCHEMA__',JSON.stringify(schema));
const sha=x=>createHash('sha256').update(x).digest('hex');
function setup(){
  let now=0,tick;
  const c=vm.createContext({document:{hidden:false,getElementById:()=>null},performance:{now:()=>now},
    setInterval:(fn,delay)=>{assert.equal(delay,100);tick=fn;return 12;},
    clearInterval:id=>{assert.equal(id,12);tick=null;}});
  vm.runInContext(sidecar,c);
  return {c,api:c.__ucrFieldTrace,next:(ms)=>{now+=ms;tick?.();},time:(ms)=>{now+=ms;}};
}
test('all anchors use exact canonical source SHA and overlay-only SRI',()=>{
  assert.equal(manifest.sourceSha,execFileSync('git',['-C',root,'rev-parse','HEAD'],{encoding:'utf8'}).trim());
  // Keep the entire canonical decision/recovery trace contract, including all ten new restart phase owners.
  const expectedSites=[
    "controlBegin","controlResult","rtpSample","suspendRequest","suspendCommit",
    "restoreAttempt","heartbeatBegin","heartbeatAdmitted","heartbeatFailure","networkHint",
    "foregroundChange","voiceReanswer","activeTrackBindingBegin","activeTrackBindingCommit","audioBinding","audioLoaderBypass","rtpOwner",
    "playoutWindow","playoutProof","standbyPrimeMeasurement","currentPlayoutRetention","fastSpeechRecoveryDecision","deviceCaptureRequest","deviceCaptureCommit","deviceSwitchBegin",
    "deviceSwitchCommit","deviceStop","peerNegotiationBegin","peerOfferOwned","restartRequest",
    "restartOfferReceived","restartConfigurationReady","restartVoiceIdle","restartRemoteDescription","restartLocalDescription",
    "restartAnswerAcknowledged","restartVerified","restartRemoteSilent","recoveryNegotiated","restartProofTick",
    "recoveryTimeout","routeDecision","videoWireObservation","framePresented","visibleVideoResume",
    "speechQuorum","cameraBudget","cameraHold","effectivePathBwe","publisherDeliveryGate",
    "parameterApplied","frameRequest","recoveryFallback","effectiveMediaBudget","routeContext",
    "cameraDecision","peerAnswerAcknowledged","endpointCryptoRebound","endpointCryptoStarted","parameterFallbackApplied",
    "parameterFallbackFailed","standbyPrepare","standbyNegotiated","standbyPromotionRequest","standbyPromotionAcknowledged",
    "standbyActivePeerCommitted","nativeAudioSinkBound","standbyMediaVerified","standbyRetired","standbyFirstPictureHint",
  ];
  assert.deepEqual(Object.keys(manifest.sites).sort(),expectedSites.sort());
  const html=readFileSync(join(output,'client.html'),'utf8');
  for(const [name,info] of Object.entries(manifest.files)){
    assert.equal(info.sha256,sha(readFileSync(join(input,name))));
    if(name.endsWith('.js')){
      const integrity=createHash('sha256').update(readFileSync(join(output,name))).digest('base64');
      assert.ok(html.includes('src="./'+name+'" defer integrity="sha256-'+integrity+'"'));
      assert.ok(!readFileSync(join(input,name),'utf8').includes('__ucrFieldTrace'));
    }
  }
  for(const [name,site] of Object.entries(manifest.sites)){
    assert.ok(site.line>0&&site.line<=manifest.files[site.file].lines,name);
    assert.ok(site.column>0&&/^[0-9a-f]{64}$/.test(site.anchorSha256));
    assert.ok(readFileSync(join(output,site.file),'utf8').split('\n').some(line=>line.includes('.point("'+name+'"')));
  }
});
test('camera repair trace projects the canonical decision evidence, not a second admission policy',()=>{
  const canonical=readFileSync(join(input,'webrtc_session.js'),'utf8');
  const overlay=readFileSync(join(output,'webrtc_session.js'),'utf8');
  assert.ok(canonical.includes('const repairMeasurementPause=repairAdmissionEvidence.every(Boolean)'));
  const hook=overlay.split('\n').find(line=>line.includes('.point("cameraDecision"'));
  assert.ok(hook?.includes('cameraRepairIdentityMask:repairAdmissionEvidence.reduce('));
  assert.ok(hook?.includes('cameraRepairTransportReady:!!(canonicalTransportOk&&cur.pair==="succeeded")'));
});
test('rejects dirty source and mismatched source SHA without mutating canonical static assets',()=>{
  const fixture=join(temp,'dirty');cpSync(input,fixture,{recursive:true});
  execFileSync('git',['init','-q',fixture]);execFileSync('git',['-C',fixture,'add','.']);
  execFileSync('git',['-C',fixture,'-c','user.name=Synthetic','-c','user.email=test@example.invalid','commit','-qm','fixture']);
  writeFileSync(join(fixture,'client.js'),'\n// changed',{flag:'a'});
  assert.throws(()=>execFileSync(process.execPath,[generator,fixture,join(temp,'dirty-output')],{stdio:'pipe'}));
  assert.throws(()=>execFileSync(process.execPath,[generator,input,join(temp,'wrong-sha')],{env:{...process.env,UCR_FIELD_TRACE_SOURCE_SHA:'0'.repeat(40)},stdio:'pipe'}));
});
test('sidecar off by default, typed observations only, fractional time, no invented background ticks',()=>{
  const {c,api,next,time}=setup();
  assert.equal(api.active(),false);assert.equal(api.point('controlBegin',{op:'heartbeat'}),false);
  api.start();time(.123);
  assert.equal(api.point('controlBegin',{op:'heartbeat',identity:'private',token:'secret',status:200,reason:'arbitrary text',cap:NaN}),true);
  assert.equal(api.point('unknown-site',{op:'start'}),false);
  assert.equal(api.mark('wifi-to-mobile','before'),true);assert.equal(api.mark('custom-private-text','before'),false);
  c.__ucrVideoCounters={rendered:42,deviceId:'private-id'};next(750);
  api.stop();const trace=api.exportTrace();const encoded=JSON.stringify(trace);
  assert.equal(trace.rows.length,4);assert.equal(trace.rows[1].elapsedMs,.123);
  assert.equal(trace.rows[3].values.delta,750.123);assert.equal(trace.rows[3].values.rendered,42);
  for(const x of ['private','secret','arbitrary text','deviceId','identity','token'])assert.ok(!encoded.includes('"'+x+'"'),x);
  assert.equal(trace.rejected,4);
  assert.deepEqual(JSON.parse(JSON.stringify(trace.rejectionCounts)),[
    {event:'controlBegin',field:'*',reason:'unknown-field',count:2},
    {event:'controlBegin',field:'reason',reason:'invalid-enum',count:1},
    {event:'controlBegin',field:'cap',reason:'invalid-number',count:1}
  ]);
  trace.rejectionCounts[0].count=99;assert.equal(api.exportTrace().rejectionCounts[0].count,2);
  trace.rows[1].values.op='mutated';trace.sites.controlBegin.file='private';
  assert.equal(api.exportTrace().rows[1].values.op,'heartbeat');assert.equal(api.exportTrace().sites.controlBegin.file,'media_diagnostics.js');
  const valid=join(temp,'valid.json');writeFileSync(valid,JSON.stringify(api.exportTrace()));
  const analyzer=join(root,'tools/field_trace/analyze.py');
  const result=JSON.parse(execFileSync('python3',[analyzer,valid,join(output,'manifest.json')],{encoding:'utf8'}));
  assert.equal(result.qoeProven,false);assert.equal(result.observations,4);
  assert.equal(result.rejectionCounts.length,3);
  for(const change of [t=>t.rejectionCounts[0].count++,t=>t.rejectionCounts[0].field='private-key',t=>t.rejectionCounts.push(t.rejectionCounts[0])]){
    const invalid=api.exportTrace();change(invalid);writeFileSync(valid,JSON.stringify(invalid));
    assert.throws(()=>execFileSync('python3',[analyzer,valid,join(output,'manifest.json')],{stdio:'pipe'}));
  }
  const tampered=api.exportTrace();tampered.rows[1].values.rawMedia='untrusted';writeFileSync(valid,JSON.stringify(tampered));
  assert.throws(()=>execFileSync('python3',[analyzer,valid,join(output,'manifest.json')],{stdio:'pipe'}));
});
test('actual fast recovery hook preserves unknown wire as absent, never a rejected boolean',()=>{
 const {api,c}=setup();
 const generated=readFileSync(join(output,'webrtc_session.js'),'utf8');
 const hook=generated.match(/;try\{if\(globalThis\.__ucrFieldTrace\?\.active\(\)\)globalThis\.__ucrFieldTrace\.point\("fastSpeechRecoveryDecision",[^\n]*?catch\(_\)\{\}\}/);
 assert.ok(hook);
 Object.assign(c,{plan:null,decision:{plan:null,reason:"playout",wire:null},proof:null,routeCurrent:true,
   publisher:null,receipt:null,pause:{},health:{audio:{}},remoteProof:false,pressure:false,uplinkProgress:false,bwe:300000});
 api.start();vm.runInContext(hook[0],c);
 c.decision={plan:null,reason:"wire",wire:{fits:false}};vm.runInContext(hook[0],c);
 api.stop();const trace=api.exportTrace();const rows=trace.rows.filter(row=>row.event==="fastSpeechRecoveryDecision");
 assert.equal(rows.length,2);assert.equal(trace.rejected,0);assert.equal(trace.hookErrors,0);
 assert.equal(Object.hasOwn(rows[0].values,"wireFits"),false);
 assert.equal(rows[1].values.wireFits,false);
});
test('fixture markers are distinct, typed and not operator verification',()=>{
 const {api}=setup();api.start();
 assert.equal(api.mark('wifi-to-mobile','verified'),false);
 assert.equal(api.fixtureMark('variable-network','before',1,3,100,true),true);
 assert.equal(api.fixtureMark('variable-network','after',1,3,100,true),true);
 assert.equal(api.fixtureMark('variable-network','verified',1,3,100,true),true);
 assert.equal(api.fixtureMark('variable-network','verified',4,3,100,true),false);
 assert.equal(api.fixtureMark('variable-network','verified',1,2,100,true),false);
 assert.equal(api.fixtureMark('variable-network','verified',1,3,99,true),false);
 assert.equal(api.fixtureMark('wifi-to-mobile','verified',1,3,100,true),false);
 api.stop();
 const trace=api.exportTrace();assert.equal(trace.rows.filter(row=>row.event==='fixture-mark').length,3);
 const valid=join(temp,'fixture-marker.json');writeFileSync(valid,JSON.stringify(trace));
 const result=JSON.parse(execFileSync('python3',[join(root,'tools/field_trace/analyze.py'),valid,join(output,'manifest.json')],{encoding:'utf8'}));
 assert.equal(result.eventCounts['fixture-mark'],3);assert.equal(result.qoeProven,false);
});
test('bound stops without eviction or timer continuation',()=>{
 const {api,next}=setup();api.start();
 for(let i=1;i<100001;i++)api.point('controlBegin',{op:'heartbeat'});
 assert.equal(api.active(),false);next(1000);
 const t=api.exportTrace();assert.equal(t.full,true);assert.equal(t.rows.length,100000);
 assert.equal(t.rows.at(-1).sequence,100000);assert.equal(t.rows[0].event,'trace-start');
});
test('instrumented actual arbiter, applier, video and recovery owners preserve ordinary results',async()=>{
 const {api}=setup();globalThis.__ucrFieldTrace=api;
 const module=async (dir,name)=>import(pathToFileURL(join(dir,name)).href);
 try{
   api.start();
   const a=await module(input,'media_arbiter.js'),b=await module(output,'media_arbiter.js');
   for(const args of [[0,{downlinkCongestion:{capBps:100000}}],[180000,{downlinkCongestion:{capBps:100000}}],[null,null]])assert.equal(b.effectivePathBwe(...args),a.effectivePathBwe(...args));
   const q={transportOk:true,localHealthy:true,receiveLossRatio:0,receivePressure:false,receiveUncertain:false,concealmentOk:true,remoteLoss:0,deliveryMeasured:true,deliveryRatio:1,deliveryOk:true,quality:1};
   assert.deepEqual(b.evaluateSpeechQuorum(q),a.evaluateSpeechQuorum(q));
   const wire={bwe:120000,voiceReserveBps:60000,active:true,speechHealthy:true};assert.deepEqual(b.evaluateBaseCameraWire(wire),a.evaluateBaseCameraWire(wire));
   const receipt={now:1000,routeSince:0,publisherMotion:{sent:20,received:20,at:990,since:800}};
   assert.equal(b.readPublisherDelivery(receipt).ratio,a.readPublisherDelivery(receipt).ratio);
   const v1=await module(input,'video_controller.js'),v2=await module(output,'video_controller.js');
   assert.deepEqual(v2.requestFrameRecovery({state:{},now:10}),v1.requestFrameRecovery({state:{},now:10}));
   const apply1=await module(input,'media_applier.js'),apply2=await module(output,'media_applier.js');
   const sender=()=>({getParameters:()=>({encodings:[{maxBitrate:24000,active:true}]}),setParameters:async()=>{}});
   const spec={maxBitrate:32000,active:true};
   assert.deepEqual(await apply2.applySenderEncoding(sender(),spec),await apply1.applySenderEncoding(sender(),spec));
   const recovery1=await module(input,'recovery_controller.js'),recovery2=await module(output,'recovery_controller.js');
   assert.deepEqual(new recovery2.RecoveryController().planNextStep({now:123}),new recovery1.RecoveryController().planNextStep({now:123}));
   const s=new Set(api.exportTrace().rows.map(r=>r.event));
   for(const name of ['effectivePathBwe','speechQuorum','cameraBudget','publisherDeliveryGate','frameRequest'])assert.ok(s.has(name),name);
   api.stop();
 }finally{delete globalThis.__ucrFieldTrace;}
});

test('unique video wire owner uses existing stats without exporting its identity',()=>{
 const {api}=setup();
 const source=readFileSync(join(output,'webrtc_session.js'),'utf8');
 const anchor='cur.routeTransition=health.pairChanged||!!restarting;';
 const start=source.indexOf(anchor)+anchor.length;
 const finish=source.indexOf('\n',start);
 assert.ok(start>anchor.length&&finish>start);
 const hook=source.slice(start,finish);
 assert.ok(hook.includes('videoWireObservation'));
 assert.ok(!hook.includes('getStats('));
 const run=new Function('cur','prev','stats','startedAt','pairId','pair','pc',hook);
 globalThis.__ucrFieldTrace=api;api.start();
 try{
   const track={kind:'video',readyState:'live',id:'SECRET-TRACK'},sender={track},screen={__ucrScreen:true,track:{kind:'video',readyState:'live',id:'SECRET-SCREEN'}},pc={getSenders:()=>[sender,screen],getTransceivers:()=>[{sender,mid:'SECRET-MID'},{sender:screen,mid:'SCREEN-MID'}]};const base=[{id:'src',type:'media-source',kind:'video',trackIdentifier:'SECRET-TRACK'},{id:'screen-src',type:'media-source',kind:'video',trackIdentifier:'SECRET-SCREEN'},{id:'codec',type:'codec',mimeType:'video/VP8'},{id:'rtx-codec',type:'codec',mimeType:'video/rtx'},{id:'transport',type:'transport',selectedCandidatePairId:'SECRET-PAIR'}];
   function report(id,ssrc,packets,headers,frames,rtx,t,extra={}){return {id,ssrc,type:'outbound-rtp',kind:'video',active:true,mediaSourceId:'src',mid:'SECRET-MID',codecId:'codec',transportId:'transport',timestamp:t,packetsSent:packets,headerBytesSent:headers,framesEncoded:frames,retransmittedPacketsSent:rtx,...extra};}
   function layers(t,A,B,options={}){return [report('PRIVATE-A',1,...A,t,{rtxSsrc:101,...options.a}),report('PRIVATE-B',2,...B,t,{rtxSsrc:102,...options.b}),report('PRIVATE-INACTIVE',3,0,0,0,0,t,{active:false}),report('PRIVATE-SCREEN',4,5000+t,150000+t,400+t,10,t,{mediaSourceId:'screen-src',mid:'SCREEN-MID'})];}
   let prev=null,n=0;
   function emit(reports,{pair='SECRET-PAIR',pairState='succeeded',route=false,customPc=pc,skipPrev=false}={}){let cur={at:10000+1000*n++,routeTransition:route,primeVideoSender:null};const rows=[...base,...reports],stats=new Map(rows.map(x=>[x.id,x]));run(cur,prev,stats,9000,pair,{state:pairState},customPc);const v=api.exportTrace().rows.at(-1).values;if(!skipPrev)prev=cur;return JSON.parse(JSON.stringify(v));}
   const a0=[10,200,4,0],b0=[20,400,5,0],a1=[15,320,6,1],b1=[27,596,8,2],a2=[17,368,6,3];
   let expected=[];
   for(const [rows,state] of [[layers(1,a0,b0),'baseline'],[layers(2,a1,b1),'progress'],[layers(3,a1,b1),'static-fresh'],[layers(3,a1,b1),'static-cached'],[layers(4,a2,b1),'packets-only'],[layers(5,[17,368,7,3],b1),'frames-only'],[layers(6,[1,24,1,0],[100,2500,40,4]),'counter-reset'],[layers(7,[3,72,2,0],[103,2572,42,4]),'progress']]){let v=emit(rows);assert.equal(v.videoWireState,state);expected.push(state);}
   let v=emit(layers(8,[3,72,2,0],[103,2572,42,4],{a:{mediaSourceId:undefined,mid:undefined}}));assert.equal(v.videoWireState,'unbound-encoding');
   v=emit(layers(9,a0,b0,{a:{mediaSourceId:'screen-src'}}));assert.equal(v.videoWireState,'conflicting-source');
   v=emit([...layers(10,a0,b0),report('PRIVATE-RTX',101,5,100,0,0,10,{codecId:'rtx-codec'})]);assert.equal(v.videoWireState,'auxiliary-encoding');
   v=emit(layers(11,a0,b0),{pair:'UNKNOWN-PAIR'});assert.equal(v.videoWireState,'route-unproved');
   v=emit(layers(12,a0,b0),{customPc:{getSenders:()=>[screen]}});assert.equal(v.videoWireState,'no-camera');
   v=emit(layers(13,a0,b0));assert.equal(v.videoWireState,'baseline');
   v=emit(layers(14,a0,b0).filter(r=>r.id!=='PRIVATE-B'));assert.equal(v.videoWireState,'encoding-set-change');
   v=emit(layers(15,a0,b0));assert.equal(v.videoWireState,'encoding-set-change');
   v=emit(layers(16,a0,b0),{route:true});assert.equal(v.videoWireState,'route-change');
   v=emit(layers(17,a0,b0));assert.equal(v.videoWireState,'route-change');
   v=emit(layers(18,a0,b0),{skipPrev:true});assert.equal(v.videoWireState,'static-fresh');
   v=emit(layers(19,a0,b0));assert.equal(v.videoWireState,'observation-gap');
   v=emit(layers(20,a0,b0,{a:{mediaSourceId:undefined}}));assert.equal(v.videoWireState,'source-unproved');
   api.stop();const t=JSON.parse(JSON.stringify(api.exportTrace())),encoded=JSON.stringify(t);assert.equal(t.rejected,0);assert.equal(t.hookErrors,0);for(const id of ['SECRET-TRACK','SECRET-SCREEN','SECRET-MID','SECRET-PAIR','SCREEN-MID','PRIVATE-A','PRIVATE-B','PRIVATE-INACTIVE','PRIVATE-SCREEN','PRIVATE-RTX','UNKNOWN-PAIR'])assert.ok(!encoded.includes(id),id);assert.equal(t.rows[2].values.sentVideoPackets,42);assert.equal(t.rows[2].values.sentVideoHeaderBytes,916);assert.equal(t.rows[2].values.encodedVideoFrames,14);assert.equal(t.rows[2].values.retransmittedVideoPackets,3);assert.equal(t.rows[2].values.videoCameraReports,3);assert.equal(t.rows[2].values.videoOtherReports,1);

   const path=join(temp,'actual-wire-v3.json');writeFileSync(path,JSON.stringify(t));
   const summary=JSON.parse(execFileSync('python3',[join(root,'tools/field_trace/analyze.py'),path,join(output,'manifest.json')],{encoding:'utf8'}));
   assert.deepEqual(summary.uniqueOutboundVideoHeaderWindows,{comparableWindows:2,headerBytes:436,encodedFrames:8,rtpPackets:17});
   assert.equal(summary.videoWireDeltaTotals['packets-only'].retransmittedPackets,2);
   assert.equal(summary.videoWireStates['counter-reset'],1);
   assert.equal(summary.videoWireStates['static-cached'],1);
 }finally{delete globalThis.__ucrFieldTrace;}
});

test('dual warm test selector ignores old route and measures fresh standby only',async()=>{
  let now=0;
  const callbacks=[],handles=[];
  const context=vm.createContext({performance:{now:()=>now}});
  const factory=vm.runInContext(readFileSync(join(root,'tools/field_trace/dual_warm_relay_probe.js'),'utf8'),context);
  const probe=async(_servers,observe)=>{
    callbacks.push(observe);
    const handle={sample:async()=>[],stop:()=>{}};
    handles.push(handle);context.ucrWarmProbe=handle;
    return {};
  };
  const dual=factory(probe);
  await dual.setup([{},{}]);
  callbacks[0](0,100);callbacks[0](1,100);
  callbacks[1](0,105);callbacks[1](1,105);
  now=110;dual.beginCut();
  callbacks[0](0,120);callbacks[1](0,125);
  now=130;dual.selectStandby();
  callbacks[0](0,140);callbacks[1](0,150);callbacks[1](1,160);
  now=170;
  const result=JSON.parse(JSON.stringify(dual.finish()));
  assert.deepEqual(result,{cutToSelectionMs:20,selectionToFirstMs:[20,30],logicalGapMs:[50,60],selectedCount:[1,1]});
  dual.stop();
});
