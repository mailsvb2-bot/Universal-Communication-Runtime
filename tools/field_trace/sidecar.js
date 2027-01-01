;(()=>{
  "use strict";
  // Only present in the generated field-trace feature build; local memory only.
  const manifest=__UCR_TRACE_MANIFEST__, schema=__UCR_TRACE_SCHEMA__;
  const LIMIT=100000, rows=[], rejectionCounts=new Map();
  const numbers=new Set(schema.numbers),booleans=new Set(schema.booleans);
  const enums=Object.fromEntries(Object.entries(schema.enums).map(([k,v])=>[k,new Set(v)]));
  let enabled=false,full=false,origin=0,lastTick=0,timer=null,rejected=0,hookErrors=0;
  let uiStatus=null;
  function clock(){return performance.now();}
  // Diagnostic identity is confined to this WeakMap; no sender/pair identity
  // is recorded, and the canonical media state is never modified.
  let videoOwners=new WeakMap(),videoObservationSerial=0;
  const counter=value=>Number.isSafeInteger(value)&&value>=0&&value<=1e12?value:null;
  // Keep owner, source, transport, SSRC and report clocks private to the
  // overlay. Every counter comes from the already available RTCStatsReport.
  const textId=value=>typeof value==="string"&&value.length>0;
  const ssrcId=value=>Number.isInteger(value)&&value>=0&&value<=0xffffffff;
  const wireFields=["packetsSent","headerBytesSent","framesEncoded","retransmittedPacketsSent"];
  const auxiliaryCodecs=new Set(["video/rtx","video/ulpfec","video/flexfec","video/flexfec-03"]);
  const knownClock=value=>Number.isFinite(value)&&value>=0;
  function videoWireValues(cur,prev,stats,startedAt,pairId,pairState,pc){
    const serial=++videoObservationSerial;
    const sample={uniqueVideoSender:false,sameVideoOwner:false,pairChanged:!!cur.routeTransition,
      videoSampleMs:counter(cur.at-startedAt),previousVideoSampleMs:counter(prev?.at-startedAt),
      sentVideoPackets:null,sentVideoHeaderBytes:null,encodedVideoFrames:null,retransmittedVideoPackets:null,
      videoWireState:"baseline",videoRtpReports:0,videoActiveReports:0,videoInactiveReports:0,videoUnknownActiveReports:0,
      videoCameraReports:0,videoOtherReports:0,videoUnboundReports:0,videoConflictingReports:0,
      videoAuxiliaryReports:0,videoIncompleteReports:0,videoMissingCodecReports:0,videoTransportUnboundReports:0,videoSourceUnprovedReports:0};
    const end=state=>{sample.videoWireState=state;return sample;};
    const reports=[];
    stats.forEach(r=>{
      if(r.type!=="outbound-rtp"||r.kind!=="video")return;
      reports.push(r);sample.videoRtpReports++;
      if(r.active===true)sample.videoActiveReports++;
      else if(r.active===false)sample.videoInactiveReports++;
      else sample.videoUnknownActiveReports++;
    });
    const senders=pc.getSenders().filter(s=>!s.__ucrScreen&&s.track?.kind==="video"&&s.track.readyState==="live");
    if(senders.length!==1){sample.videoUnboundReports=reports.length;return end(senders.length?"ambiguous-camera":"no-camera");}
    if(!reports.length)return end("no-video-rtp");
    const sender=senders[0],track=sender.track;
    const transceivers=pc.getTransceivers().filter(t=>t.sender===sender);
    const mid=transceivers.length===1&&textId(transceivers[0].mid)?transceivers[0].mid:null;
    const owned=new Map(),ssrcs=new Set(),rtxSsrcs=new Set();
    let identityBad=false;
    for(const r of reports){
      const source=textId(r.mediaSourceId)?stats.get(r.mediaSourceId):null;
      const fromTrack=source?.type==="media-source"&&source.kind==="video"&&textId(source.trackIdentifier)&&textId(track.id)?source.trackIdentifier===track.id:null;
      const fromMid=mid!==null&&textId(r.mid)?r.mid===mid:null;
      if(fromTrack!==null&&fromMid!==null&&fromTrack!==fromMid){sample.videoConflictingReports++;continue;}
      const binding=fromTrack??fromMid;
      if(binding===null){sample.videoUnboundReports++;continue;}
      if(!binding){sample.videoOtherReports++;continue;}
      sample.videoCameraReports++;
      const codec=textId(r.codecId)?stats.get(r.codecId):null;
      const mime=codec?.type==="codec"&&textId(codec.mimeType)?codec.mimeType.toLowerCase():null;
      if(auxiliaryCodecs.has(mime)){sample.videoAuxiliaryReports++;continue;}
      const values=wireFields.map(k=>counter(r[k]));
      if(fromTrack!==true&&!values.slice(0,3).every(v=>v===0))sample.videoSourceUnprovedReports++;
      // A completely dormant, zero-counter encoding may not have a codec
      // selected yet. It remains in the exact set so appearance or movement
      // on that layer cannot be silently merged into an old observation.
      if(mime===null&&!values.slice(0,3).every(v=>v===0)||mime!==null&&!mime.startsWith("video/"))sample.videoMissingCodecReports++;
      const transport=textId(r.transportId)?stats.get(r.transportId):null;
      if(transport?.type!=="transport"||transport.selectedCandidatePairId!==pairId)sample.videoTransportUnboundReports++;
      if(!textId(r.id)||!ssrcId(r.ssrc)||owned.has(r.id)||ssrcs.has(r.ssrc))identityBad=true;
      if(values.slice(0,3).some(v=>v===null)||!knownClock(r.timestamp)||
          values[3]!==null&&values[0]!==null&&values[3]>values[0])sample.videoIncompleteReports++;
      else if(textId(r.id)&&ssrcId(r.ssrc)){
        owned.set(r.id,{ssrc:r.ssrc,codecId:r.codecId??null,rtxSsrc:r.rtxSsrc??null,sourceId:r.mediaSourceId??null,mid:r.mid??null,transportId:r.transportId??null,at:r.timestamp,values});
        ssrcs.add(r.ssrc);
        if(ssrcId(r.rtxSsrc))rtxSsrcs.add(r.rtxSsrc);
      }
    }
    // A nonstandard separate RTX SSRC must never be double-counted against
    // the primary report even when its codec name is absent.
    if([...ssrcs].some(ssrc=>rtxSsrcs.has(ssrc)))return end("split-rtx");
    if(sample.videoConflictingReports)return end("conflicting-source");
    if(sample.videoUnboundReports)return end("unbound-encoding");
    if(sample.videoAuxiliaryReports)return end("auxiliary-encoding");
    if(!sample.videoCameraReports)return end("no-camera-encoding");
    if(identityBad)return end("identity-unavailable");
    if(sample.videoSourceUnprovedReports)return end("source-unproved");
    if(sample.videoMissingCodecReports)return end("codec-unavailable");
    if(sample.videoIncompleteReports||owned.size!==sample.videoCameraReports)return end("counter-unavailable");
    if(!textId(pairId)||pairState!=="succeeded"||sample.videoTransportUnboundReports||sample.videoSampleMs===null)return end("route-unproved");
    const totals=wireFields.map((_,i)=>[...owned.values()].some(r=>r.values[i]===null)?null:counter([...owned.values()].reduce((sum,r)=>sum+r.values[i],0)));
    if(totals.slice(0,3).some(v=>v===null))return end("counter-unavailable");
    sample.uniqueVideoSender=true;
    [sample.sentVideoPackets,sample.sentVideoHeaderBytes,sample.encodedVideoFrames,sample.retransmittedVideoPackets]=totals;
    const before=prev?videoOwners.get(prev):null;
    videoOwners.set(cur,{sender,track,pairId,owned,serial});
    if(!before)return end("baseline");
    if(before.serial!==serial-1)return end("observation-gap");
    if(sample.pairChanged||prev.routeTransition||before.pairId!==pairId)return end("route-change");
    if(before.sender!==sender||before.track!==track)return end("camera-change");
    if(owned.size!==before.owned.size||[...owned].some(([id,r])=>{
      const prior=before.owned.get(id);
      return !prior||prior.ssrc!==r.ssrc||prior.codecId!==r.codecId||prior.rtxSsrc!==r.rtxSsrc||prior.sourceId!==r.sourceId||prior.mid!==r.mid||prior.transportId!==r.transportId;
    }))return end("encoding-set-change");
    if(sample.previousVideoSampleMs===null||sample.videoSampleMs<=sample.previousVideoSampleMs)return end("clock-regressed");
    const sum=[0,0,0,0];let fresh=false;
    for(const [id,r] of owned){
      const prior=before.owned.get(id);
      if(r.at<prior.at)return end("stats-clock-regressed");
      const deltas=r.values.map((n,i)=>n===null||prior.values[i]===null?null:n-prior.values[i]);
      if(deltas.some(n=>n!==null&&n<0))return end("counter-reset");
      if(r.at===prior.at&&deltas.some(n=>n!==null&&n!==0))return end("stats-clock-conflict");
      if(deltas[3]!==null&&deltas[3]>deltas[0]||deltas[0]>0&&deltas[1]<12*deltas[0])return end("counter-inconsistent");
      fresh||=r.at>prior.at;
      deltas.forEach((value,i)=>{sum[i]=sum[i]===null||value===null?null:sum[i]+value;});
    }
    sample.sameVideoOwner=true;
    if(sum[0]>0&&sum[2]>0)return end("progress");
    if(sum[0]>0)return end("packets-only");
    if(sum[2]>0)return end("frames-only");
    if(sum[1]>0)return end("header-only");
    return end(fresh?"static-fresh":"static-cached");
  }

  function rejectField(event,key){
    const reason=numbers.has(key)?"invalid-number":booleans.has(key)?"invalid-boolean":
      Object.hasOwn(enums,key)?"invalid-enum":"unknown-field";
    const field=reason==="unknown-field"?"*":key;
    const id=JSON.stringify([event,field,reason]);
    const count=(rejectionCounts.get(id)?.count??0)+1;
    rejectionCounts.set(id,{event,field,reason,count});
    rejected++;
  }
  function clean(event,values){
    const out=Object.create(null);
    for(const [key,value] of Object.entries(values??{})){
      if(numbers.has(key)&& (value===null||typeof value==="number"&&Number.isFinite(value)&&Math.abs(value)<=1e12))out[key]=value;
      else if(booleans.has(key)&&typeof value==="boolean")out[key]=value;
      else if(Object.hasOwn(enums,key)&&(value===null||typeof value==="string"&&enums[key].has(value)))out[key]=value;
      else if(value!==undefined)rejectField(event,key);
    }
    return out;
  }
  function stop(){
    enabled=false;
    if(timer!==null){clearInterval(timer);timer=null;}
    if(uiStatus)uiStatus.textContent=full?"Лимит трассы достигнут.":"Трасса остановлена.";
  }
  function record(event,site,values){
    if(!enabled)return false;
    if(rows.length>=LIMIT){full=true;stop();return false;}
    rows.push({sequence:rows.length+1,elapsedMs:Math.round(Math.max(0,clock()-origin)*1000)/1000,event,site,values:clean(event,values)});
    if(rows.length===LIMIT){full=true;stop();}
    return true;
  }
  function point(name,values){
    if(!Object.hasOwn(manifest.sites,name))return false;
    return record(name,name,values);
  }
  function cached(){
    // No getStats: an honest timestamped snapshot of existing cached counters.
    const now=clock(),delta=now-lastTick;lastTick=now;
    const m=globalThis.__ucrNativeRtpE2ee??{},v=globalThis.__ucrVideoCounters??{};
    record("cached-counters",null,{delta,openedAudio:m.openedAudio,openedVideo:m.openedVideo,sealedAudio:m.sealedAudio,sealedVideo:m.sealedVideo,rendered:v.rendered,hidden:!!document.hidden});
  }
  function start(){
    if(enabled)return;
    rows.length=0;full=false;rejected=0;hookErrors=0;videoOwners=new WeakMap();videoObservationSerial=0;rejectionCounts.clear();origin=lastTick=clock();enabled=true;
    record("trace-start",null,{});
    timer=setInterval(cached,100);
    if(uiStatus)uiStatus.textContent="ТЕСТОВАЯ СБОРКА: трасса включена только для этого теста.";
  }
  function mark(scenario,stage){
    if(!enums.scenario.has(scenario)||!["before","after"].includes(stage))return false;
    return record("operator-mark",null,{scenario,stage});
  }
  const fixtureScenarios=new Set(["fixture-baseline","relay-retire","silent-uplink","silent-downlink","lost-sdp-reply","https-isolation","variable-network","https-down","https-up","quiet-source","relay-sequence-udp","relay-sequence-tcp","relay-sequence-tls","failure-observation"]);
  function fixtureMark(scenario,stage,turn,configuredLossPct,configuredRttMs,affected){
    if(!fixtureScenarios.has(scenario)||!enums.stage.has(stage)||!Number.isInteger(turn)||turn<0||turn>3||
      ![0,1,3,5].includes(configuredLossPct)||![0,40,100,140,180].includes(configuredRttMs)||typeof affected!=="boolean")return false;
    return record("fixture-mark",null,{scenario,stage,turn,configuredLossPct,configuredRttMs,affected});
  }
  function exportTrace(){
    // Copy nested values: callers cannot mutate the retained bounded evidence.
    return {schema:"ucr-test-browser-sidecar-v3",clock:"monotonic-ms",sourceSha:manifest.sourceSha,nativeBundleSha256:manifest.nativeBundleSha256??null,originalSources:JSON.parse(JSON.stringify(manifest.files)),sites:JSON.parse(JSON.stringify(manifest.sites)),limit:LIMIT,full,active:enabled,rejected,hookErrors,rejectionCounts:[...rejectionCounts.values()].map(row=>({...row})),rows:rows.map(row=>({...row,values:{...row.values}}))};
  }
  function save(){
    const link=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(exportTrace())],{type:"application/json"}));
    link.href=url;link.download="ucr-field-trace.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  globalThis.__ucrFieldTrace=Object.freeze({active:()=>enabled,point,videoWireValues,fault:name=>{if(enabled&&Object.hasOwn(manifest.sites,name))hookErrors++;},mark,fixtureMark,start,stop,exportTrace});
  const panel=document.getElementById("ucr-diagnostics");
  if(panel){
    const button=(title,fn)=>{const el=document.createElement("button");el.type="button";el.textContent=title;el.addEventListener("click",fn);panel.append(el);};
    uiStatus=document.createElement("p");uiStatus.textContent="ТЕСТОВАЯ СБОРКА: трасса выключена.";panel.append(uiStatus);
    button("Начать подробную трассу",start);button("Остановить трассу",stop);button("Сохранить подробную трассу",save);
    const select=document.createElement("select");select.setAttribute("aria-label","Тестовое событие");
    for(const scenario of enums.scenario){const option=document.createElement("option");option.value=scenario;option.textContent=scenario;select.append(option);}
    panel.append(select);
    button("Метка: перед действием",()=>mark(select.value,"before"));
    button("Метка: после действия",()=>mark(select.value,"after"));
  }
})();
