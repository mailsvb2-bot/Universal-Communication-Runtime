// Isolated capability fixture: two independent stock-browser peer pairs, each
// confined to its own loopback TURN. No UCR media, keys, or device acceptance.
(probe)=>{
  let selected=0, phase="baseline", cutAt=null, selectedAt=null;
  const last=[null,null], maxima=[0,0], first=[null,null], selectedCount=[0,0];
  const observe=(route,side,now)=>{
    if(route!==selected)return;
    if(last[side]!==null&&cutAt!==null)maxima[side]=Math.max(maxima[side],now-last[side]);
    last[side]=now;selectedCount[side]++;
    if(phase==="standby"&&first[side]===null)first[side]=now;
  };
  const handles=[];
  return {
    async setup(servers){
      const baselines=[];
      for(let route=0;route<2;route++){
        const baseline=await probe([servers[route]],(side,now)=>observe(route,side,now));
        handles.push(globalThis.ucrWarmProbe);
        baselines.push(baseline);
      }
      return {primary:baselines[0],standby:baselines[1]};
    },
    async sample(){return await Promise.all(handles.map(h=>h.sample()));},
    beginCut(){if(phase!=="baseline"||last.some(t=>t===null))throw Error("primary progress required");cutAt=performance.now();selectedCount.fill(0);selected=-1;phase="cut";},
    selectStandby(){if(phase!=="cut")throw Error("cut required");selectedAt=performance.now();selected=1;phase="standby";},
    finish(){
      if(phase!=="standby")throw Error("selection required");
      const now=performance.now();
      return {cutToSelectionMs:Math.round(selectedAt-cutAt),
        selectionToFirstMs:first.map(t=>t===null?null:Math.round(t-selectedAt)),
        logicalGapMs:maxima.map((m,i)=>Math.round(Math.max(m,now-last[i]))),
        selectedCount:[...selectedCount]};
    },
    stop(){handles.forEach(h=>h.stop());}
  };
}
