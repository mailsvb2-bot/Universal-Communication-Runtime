// Actual Chromium, synthetic owner inputs; does not make a call or access devices.
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {execFileSync} from 'node:child_process';
import {inspectSyntheticAudio} from './audio_output_probe.mjs';
const root=resolve(fileURLToPath(new URL('../../',import.meta.url)));
const original=join(root,'crates/ucr-realtime-web/static');
const audioSource=readFileSync(join(original,'client.js'),'utf8');
const audioHelpers=audioSource.slice(audioSource.indexOf('function ucrPrepareNativeAudioSinkHandoff('),audioSource.indexOf('// Keep browser playback attempts tied'));
assert.ok(audioHelpers.includes('ucrBindNativeAudioOutputTrack'));
const temporary=mkdtempSync(join(tmpdir(),'ucr-trace-real-browser-')),overlay=join(temporary,'overlay');
const modulePath=process.env.UCR_TRACE_PLAYWRIGHT_MODULE;
if(!modulePath||!process.env.UCR_TRACE_CHROMIUM)throw Error('explicit local Playwright and Chromium paths required');
const {chromium}=await import(pathToFileURL(modulePath).href);
execFileSync(process.execPath,[join(root,'tools/field_trace/generate.mjs'),original,overlay]);
const names=new Set(['media_arbiter.js','media_applier.js','video_controller.js','recovery_controller.js','media_diagnostics.js']);
const server=createServer((req,res)=>{
 const match=/^\/(overlay|original)\/([a-z_-]+\.js)$/.exec(req.url);
 if(match&&names.has(match[2])){
   res.writeHead(200,{'Content-Type':'text/javascript'});
   res.end(readFileSync(join(match[1]==='overlay'?overlay:original,match[2])));
 }else if(req.url==='/'){
   res.writeHead(200,{'Content-Type':'text/html'});res.end('<!doctype html><meta charset="utf-8"><details open id="ucr-diagnostics"></details><script src="/overlay/media_diagnostics.js"></script>');
 }else{res.writeHead(404);res.end();}
});
let browser;
try{
 await new Promise((ok,fail)=>{server.once('error',fail);server.listen(0,'127.0.0.1',ok);});
 const url='http://127.0.0.1:'+server.address().port;
 browser=await chromium.launch({executablePath:process.env.UCR_TRACE_CHROMIUM,headless:true,args:['--no-sandbox','--autoplay-policy=no-user-gesture-required']});
 for(const width of [390,1440]){
   const page=await browser.newPage({viewport:{width,height:900},acceptDownloads:true});
   const errors=[];page.on('pageerror',err=>errors.push(err.message));
   await page.route('**/*',route=>route.request().url().startsWith(url+'/')?route.continue():route.abort());
   await page.goto(url);await page.getByText('ТЕСТОВАЯ СБОРКА: трасса выключена.').waitFor();
   const sink=await page.evaluate(async code=>{
     const ac=new AudioContext(),prior=ac.createMediaStreamDestination().stream,next=ac.createMediaStreamDestination().stream;
     const oldTrack=prior.getAudioTracks()[0],newTrack=next.getAudioTracks()[0],audio=document.createElement('audio');
     audio.srcObject=prior;document.body.appendChild(audio);
     const old={__ucrNativeAudioSink:{audio,stream:prior,track:oldTrack}},pc={};
     const owner=new Function('ucrNativeRtpAudio','peer','ucrNativeAudioPlayAttempt',code+';return {prepare:ucrPrepareNativeAudioSinkHandoff,bind:ucrBindNativeAudioOutputTrack,setPeer:value=>{peer=value;}};')(audio,old,{pending:true});
     try{
       const proof=owner.prepare(old,[{track:newTrack,transceiver:{receiver:{track:newTrack}}}]);
       if(!proof||oldTrack.readyState!=='live')return false;
       pc.__ucrNativeAudioSinkHandoff=proof;if(owner.bind(pc,newTrack))return false;
       owner.setPeer(pc);return owner.bind(pc,newTrack)&&audio.srcObject===prior&&prior.getAudioTracks().length===1&&prior.getAudioTracks()[0]===newTrack&&oldTrack.readyState==='ended'&&newTrack.readyState==='live';
     }finally{audio.srcObject=null;audio.remove();oldTrack.stop();newTrack.stop();await ac.close();}
   },audioHelpers);
   assert.equal(sink,true,'same exact promoted owner retains real DOM playback stream with only the new track');
   // Compare observed element output across TWO consecutive track changes,
   // using the actual owner. This is DOM evidence, not a network call.
   const output=await page.evaluate(async ({code,probe})=>{
     const inspect=new Function("return ("+probe+")")();
     const ctx=new AudioContext(),audio=document.createElement("audio"),devices=[];
     audio.autoplay=true;document.body.appendChild(audio);
     const make=freq=>{
       const dest=ctx.createMediaStreamDestination(),osc=ctx.createOscillator();
       osc.frequency.value=freq;osc.connect(dest);osc.start();
       const track=dest.stream.getAudioTracks()[0];devices.push({osc,track});
       return {pc:{},track,event:{track,transceiver:{receiver:{track}}}};
     };
     const results={};
     try{
       await ctx.resume();
       for(const mode of ["retained","fresh"]){
         let old=make(330);
         const owner=new Function("ucrNativeRtpAudio","peer","ucrNativeAudioPlayAttempt",
           code+";return {prepare:ucrPrepareNativeAudioSinkHandoff,bind:ucrBindNativeAudioOutputTrack,setPeer:value=>{peer=value;}};")(audio,old.pc,null);
         owner.bind(old.pc,old.track);await audio.play();
         const observed=[await inspect(audio)];
         for(const hz of [440,550]){
           const next=make(hz);
           if(mode==="retained")next.pc.__ucrNativeAudioSinkHandoff=owner.prepare(old.pc,[next.event]);
           old.track.stop();owner.setPeer(next.pc);
           if(!owner.bind(next.pc,next.track))throw Error("binding failed");
           await audio.play();observed.push(await inspect(audio));old=next;
         }
         results[mode]=observed;
       }
       return results;
     }finally{
       audio.srcObject=null;audio.remove();for(const d of devices){d.osc.stop();d.track.stop();}
       await ctx.close();
     }
   },{code:audioHelpers,probe:inspectSyntheticAudio.toString()});
   assert.deepEqual(output,{retained:[true,true,true],fresh:[true,true,true]});

   assert.equal(await page.evaluate(()=>globalThis.__ucrFieldTrace.active()),false);
   await page.getByRole('button',{name:'Начать подробную трассу'}).click();
   await page.getByRole('combobox',{name:'Тестовое событие'}).selectOption('wifi-to-mobile');
   await page.getByRole('button',{name:'Метка: перед действием'}).click();
   const same=await page.evaluate(async()=>{
     const [a,b]=await Promise.all([import('/original/media_arbiter.js'),import('/overlay/media_arbiter.js')]);
     const estimate=[180000,{downlinkCongestion:{capBps:100000}}];
     const q={transportOk:true,localHealthy:true,receiveLossRatio:0,receivePressure:false,receiveUncertain:false,concealmentOk:true,remoteLoss:0,deliveryMeasured:true,deliveryRatio:1,deliveryOk:true,quality:1};
     return a.effectivePathBwe(...estimate)===b.effectivePathBwe(...estimate)&&JSON.stringify(a.evaluateSpeechQuorum(q))===JSON.stringify(b.evaluateSpeechQuorum(q));
   });
   assert.equal(same,true);
   await page.getByRole('button',{name:'Метка: после действия'}).click();
   await page.waitForFunction(()=>globalThis.__ucrFieldTrace.exportTrace().rows.some(row=>row.event==='cached-counters'));
   await page.getByRole('button',{name:'Остановить трассу'}).click();
   const trace=await page.evaluate(()=>globalThis.__ucrFieldTrace.exportTrace());
   assert.equal(trace.active,false);assert.equal(trace.hookErrors,0);assert.equal(trace.rejected,0);
   assert.ok(trace.rows.some(row=>row.event==='speechQuorum'&&row.values.localHealthy===true));
   assert.ok(trace.rows.some(row=>row.event==='effectivePathBwe'&&row.values.remoteCap===100000));
   const downloadPromise=page.waitForEvent('download');await page.getByRole('button',{name:'Сохранить подробную трассу'}).click();
   const download=await downloadPromise,downloadPath=join(temporary,'trace-'+width+'.json');await download.saveAs(downloadPath);
   const report=JSON.parse(execFileSync('python3',[join(root,'tools/field_trace/analyze.py'),downloadPath,join(overlay,'manifest.json')],{encoding:'utf8'}));
   assert.equal(report.qoeProven,false);assert.equal(report.hookErrors,0);assert.equal(report.eventCounts['operator-mark'],2);
   assert.deepEqual(errors,[]);console.log('FIELD_TRACE_BROWSER_OK',width,report.observations);await page.close();
 }
}finally{await browser?.close();await new Promise(ok=>server.close(ok));rmSync(temporary,{recursive:true,force:true});}
