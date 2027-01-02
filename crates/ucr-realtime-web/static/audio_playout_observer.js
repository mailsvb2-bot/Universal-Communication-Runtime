"use strict";
// One receive observation owner, with no camera or audio parameter authority.
// A coarse NetEq interval describes what already happened; these strictly
// adjacent short intervals distinguish recovered output from current distress.
(function(root){
  const count=v=>Number.isSafeInteger(v)&&v>=0;
  const finite=v=>Number.isFinite(v)&&v>=0;
  const keys=["packetsReceived","packetsLost","totalSamplesReceived","concealedSamples",
    "jitterBufferEmittedCount","packetsDiscarded","jitterBufferDelay"];
  function create(){
    let last=null,cleanWindows=[];
    function reset(){last=null;cleanWindows=[];}
    function observe(stats,{pairId,epoch,at,opened,valid}){
      if(!valid||!pairId||!Number.isSafeInteger(epoch)||!finite(at)||!count(opened)){reset();return;}
      const rows=[...stats.values()].filter(r=>r.type==="inbound-rtp"&&r.kind==="audio");
      const transport=[...stats.values()].find(r=>r.type==="transport"&&r.dtlsState==="connected"&&r.selectedCandidatePairId===pairId);
      const pair=stats.get(pairId);
      const r=rows[0];
      if(rows.length!==1||!transport||pair?.state!=="succeeded"||typeof r.id!=="string"||
          !count(r.ssrc)||!finite(r.timestamp)||!keys.every(k=>k==="jitterBufferDelay"?finite(r[k]):count(r[k]))){reset();return;}
      const row={...Object.fromEntries(keys.map(k=>[k,r[k]])),pairId,epoch,at,opened,reportAt:r.timestamp,receiver:r.id+":"+r.ssrc};
      const prev=last;
      if(!prev||prev.pairId!==pairId||prev.epoch!==epoch||prev.receiver!==row.receiver){reset();last=row;return;}
      if(row.reportAt===prev.reportAt){
        // A cached report is not an interval and cannot extend evidence.
        if(keys.some(k=>row[k]!==prev[k])||opened<prev.opened)reset();
        return;
      }
      last=row;
      const elapsed=row.at-prev.at,reported=row.reportAt-prev.reportAt;
      if(elapsed<40||elapsed>230||reported<40||reported>230||
          opened<=prev.opened||keys.some(k=>row[k]<prev[k])||
          row.packetsReceived<=prev.packetsReceived||row.packetsLost!==prev.packetsLost||
          row.totalSamplesReceived-prev.totalSamplesReceived<960||row.concealedSamples!==prev.concealedSamples||
          row.packetsDiscarded!==prev.packetsDiscarded||row.jitterBufferEmittedCount<=prev.jitterBufferEmittedCount||
          1000*(row.jitterBufferDelay-prev.jitterBufferDelay)/(row.jitterBufferEmittedCount-prev.jitterBufferEmittedCount)>=100){
        cleanWindows=[];return;
      }
      cleanWindows.push({since:prev.at,at:row.at});
      if(cleanWindows.length>3)cleanWindows.shift();
    }
    function current({pairId,epoch,at,receiver,reportAt,afterAt=null}){
      if(!last||last.pairId!==pairId||last.epoch!==epoch||last.receiver!==receiver||
          last.reportAt!==reportAt||!finite(at)||at<last.at||at-last.at>125)return null;
      const windows=cleanWindows.filter(w=>afterAt===null||finite(afterAt)&&w.since>=afterAt);
      if(windows.length<2||last.at-windows[0].since<120)return null;
      // Only typed timing/count evidence leaves this owner, not identifiers.
      return Object.freeze({windows:windows.length,spanMs:last.at-windows[0].since,ageMs:at-last.at});
    }
    return Object.freeze({observe,current,reset});
  }
  root.UcrAudioPlayoutObserver=Object.freeze({create});
})(globalThis);
