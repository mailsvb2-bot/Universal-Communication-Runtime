// Diagnostic-only synthetic tone inspection, never a successful-call gate.
// No samples, frequencies, identifiers or audio content leave this helper.
export async function inspectSyntheticAudio(audio){
  if(!audio||typeof audio.captureStream!=="function")return null;
  let context,node;
  try{
    const captured=audio.captureStream();
    for(let i=0;i<10&&!captured.getAudioTracks().length;i++)
      await new Promise(resolve=>setTimeout(resolve,30));
    if(captured.getAudioTracks().length!==1)return null;
    context=new AudioContext();
    if(context.state!=="running")return null;
    node=context.createMediaStreamSource(captured);
    const analyser=context.createAnalyser();
    analyser.fftSize=1024;node.connect(analyser);
    const buffer=new Float32Array(analyser.fftSize);
    let observed=false;
    for(let i=0;i<5;i++){
      await new Promise(resolve=>setTimeout(resolve,80));
      analyser.getFloatTimeDomainData(buffer);
      observed ||= buffer.some(value=>Math.abs(value)>0.01);
    }
    return observed;
  }catch{return null;}
  finally{node?.disconnect();if(context)await context.close().catch(()=>{});}
}

async function currentAudioSample(owner,track){
  const receivers=owner.getReceivers().filter(receiver=>receiver.track===track);
  if(receivers.length!==1)return {receiverMatched:false,energy:null,emitted:null};
  const rows=[...(await receivers[0].getStats()).values()].filter(row=>row.type==="inbound-rtp"&&row.kind==="audio");
  const row=rows.length===1?rows[0]:null;
  const number=value=>Number.isFinite(value)&&value>=0?value:null;
  return {receiverMatched:true,energy:number(row?.totalAudioEnergy),emitted:number(row?.jitterBufferEmittedCount)};
}
export async function probeSyntheticAudioBinding({owner,track,audio,current,rebind}){
  if(!current())return {status:"scope_retired"};
  async function observe(){
    if(!current())return null;
    const before=await currentAudioSample(owner,track);
    // Observe normal receiver stats BEFORE attaching a diagnostic tap.
    await new Promise(resolve=>setTimeout(resolve,500));
    if(!current())return null;
    const after=await currentAudioSample(owner,track);
    const delta=key=>before[key]===null||after[key]===null||after[key]<before[key]?null:after[key]-before[key];
    return {receiverMatched:before.receiverMatched&&after.receiverMatched,
      energyDelta:delta("energy"),emittedDelta:delta("emitted"),
      capturedTone:await inspectSyntheticAudio(audio)};
  }
  const retained=await observe();
  if(!current()||!retained)return {status:"scope_retired",retained,fresh:null};
  // This executes only AFTER the strict test verdict already failed.
  // Rebind the identical current receiver track; do not change transport.
  if(!rebind()||!current())return {status:"rebind_unavailable",retained,fresh:null};
  return {status:"observed",retained,fresh:await observe()};
}
