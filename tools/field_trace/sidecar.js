;(()=>{
  "use strict";
  // Only present in the generated field-trace feature build; local memory only.
  const manifest=__UCR_TRACE_MANIFEST__, schema=__UCR_TRACE_SCHEMA__;
  const LIMIT=100000, rows=[];
  const numbers=new Set(schema.numbers),booleans=new Set(schema.booleans);
  const enums=Object.fromEntries(Object.entries(schema.enums).map(([k,v])=>[k,new Set(v)]));
  let enabled=false,full=false,origin=0,lastTick=0,timer=null,rejected=0,hookErrors=0;
  let uiStatus=null;
  function clock(){return performance.now();}
  function clean(values){
    const out=Object.create(null);
    for(const [key,value] of Object.entries(values??{})){
      if(numbers.has(key)&& (value===null||typeof value==="number"&&Number.isFinite(value)&&Math.abs(value)<=1e12))out[key]=value;
      else if(booleans.has(key)&&typeof value==="boolean")out[key]=value;
      else if(Object.hasOwn(enums,key)&&(value===null||typeof value==="string"&&enums[key].has(value)))out[key]=value;
      else if(value!==undefined)rejected++;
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
    rows.push({sequence:rows.length+1,elapsedMs:Math.round(Math.max(0,clock()-origin)*1000)/1000,event,site,values:clean(values)});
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
    rows.length=0;full=false;rejected=0;hookErrors=0;origin=lastTick=clock();enabled=true;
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
    return {schema:"ucr-test-browser-sidecar-v1",clock:"monotonic-ms",sourceSha:manifest.sourceSha,nativeBundleSha256:manifest.nativeBundleSha256??null,originalSources:JSON.parse(JSON.stringify(manifest.files)),sites:JSON.parse(JSON.stringify(manifest.sites)),limit:LIMIT,full,active:enabled,rejected,hookErrors,rows:rows.map(row=>({...row,values:{...row.values}}))};
  }
  function save(){
    const link=document.createElement("a"),url=URL.createObjectURL(new Blob([JSON.stringify(exportTrace())],{type:"application/json"}));
    link.href=url;link.download="ucr-field-trace.json";link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  globalThis.__ucrFieldTrace=Object.freeze({active:()=>enabled,point,fault:name=>{if(enabled&&Object.hasOwn(manifest.sites,name))hookErrors++;},mark,fixtureMark,start,stop,exportTrace});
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
