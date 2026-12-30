// Test fixture only. One clock and at most one getStats producer per peer.
// A reader never starts an extra collection or moves a sampling deadline.
// The 80 ms observation target leaves headroom for the measured 144 ms
// local scheduler lateness without changing the separate 230 ms proof
// bound. Actual sample times, including longer gaps, are always preserved.
export function createHandoverSampler({collect, now=()=>performance.now(),
  setTimer=setTimeout, clearTimer=clearTimeout, cadenceMs=80, deadlineMs=2500}) {
  let latest=null, scheduled=null, started=false, stopped=false, failure=null;
  const readers=new Set();
  const rejectAll=error=>{
    failure=error;
    for(const reader of readers)reader.reject(error);
    readers.clear();
  };
  const schedule=at=>{
    if(stopped||failure)return;
    scheduled=setTimer(()=>{scheduled=null;void run(at);},Math.max(0,at-now()));
  };
  async function run(scheduledAt){
    if(stopped||failure)return;
    const startedAt=now();
    let deadline=null;
    try{
      const limit=new Promise((_,reject)=>{deadline=setTimer(()=>reject(Error("handover stats deadline")),deadlineMs);});
      const row=await Promise.race([collect({startedAt,scheduledAt}),limit]);
      if(stopped)return;
      if(row!==null){
        if(!Number.isSafeInteger(row.cursor)||row.cursor<1||latest&&row.cursor!==latest.cursor+1)
          throw Error("handover producer cursor discontinuity");
        latest=row;
        for(const reader of readers){
          if(reader.accept(latest)){readers.delete(reader);reader.resolve(latest);}
        }
      }
    }catch(error){if(!stopped)rejectAll(error);}
    finally{if(deadline!==null)clearTimer(deadline);}
    // Do not catch up by concurrent calls or drop the slow sample. The
    // exact observed gap remains in the history and in the strict gate.
    schedule(Math.max(startedAt+cadenceMs,now()));
  }
  return {
    start(){if(!started&&!stopped){started=true;schedule(now());}},
    read(accept){
      if(failure)return Promise.reject(failure);
      if(stopped)return Promise.reject(Error("handover sampler stopped"));
      if(latest&&accept(latest))return Promise.resolve(latest);
      return new Promise((resolve,reject)=>readers.add({accept,resolve,reject}));
    },
    stop(){stopped=true;if(scheduled!==null)clearTimer(scheduled);scheduled=null;rejectAll(Error("handover sampler stopped"));}
  };
}
