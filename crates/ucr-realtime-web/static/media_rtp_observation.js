// Per-peer RTP observation owner. One private RTCP watermark cache, no
// timer or policy. The session owns observation cadence, route retirement,
// prior snapshot and all media decisions. Browser stats identities stay local.
function ucrCreateRtpObservation({readE2ee,readIce,isDirect,hasLiveScreen}){
  const remoteReports=new Map();
  function newInboundAudio(now){
    return {at:now,aIn:0,aInEnergy:0,aInDuration:0,aInLevel:null,aConcealed:0,aLost:0,
      oA:Number(readE2ee()?.openedAudio)||0,
      neteq:{samples:0,silentConcealed:0,events:0,inserted:0,removed:0,jbDelay:0,jbTarget:null,jbMinimum:null,
        jbEmitted:0,outputAvailable:false,discarded:0,fec:null,fecDiscarded:null,jitterMs:0}};
  }
  function collectInboundAudio(cur,r){
    // A single, known receive stream and its own distinct getStats
    // observation anchor any early release of incoming speech pressure.
    cur.audioReceiver=cur.audioReceiver===undefined&&r.id&&Number.isInteger(r.ssrc)&&
      Number.isFinite(r.packetsReceived)&&Number.isFinite(r.packetsLost)&&Number.isFinite(r.timestamp)?r.id+":"+r.ssrc:null;
    cur.audioReceiveReportAt=r.timestamp;
    cur.startupAudioCountersKnown=!!cur.audioReceiver&&[
      r.packetsReceived,r.packetsLost,r.concealedSamples,r.silentConcealedSamples,
      r.totalSamplesReceived,r.jitterBufferEmittedCount,r.packetsDiscarded,r.concealmentEvents,
      r.insertedSamplesForDeceleration,r.removedSamplesForAcceleration
    ].every(v=>Number.isSafeInteger(v)&&v>=0)&&Number.isFinite(r.jitterBufferDelay)&&r.jitterBufferDelay>=0;
    cur.aIn+=r.packetsReceived||0;cur.aInEnergy+=r.totalAudioEnergy||0;cur.aInDuration+=r.totalSamplesDuration||0;
    cur.aInLevel=Math.max(cur.aInLevel??0,r.audioLevel??0);cur.aConcealed+=r.concealedSamples||0;cur.aLost+=r.packetsLost||0;
    const q=cur.neteq;q.samples+=r.totalSamplesReceived||0;q.silentConcealed+=r.silentConcealedSamples||0;q.events+=r.concealmentEvents||0;
    q.inserted+=r.insertedSamplesForDeceleration||0;q.removed+=r.removedSamplesForAcceleration||0;q.jbDelay+=r.jitterBufferDelay||0;
    q.jbEmitted+=r.jitterBufferEmittedCount||0;q.discarded+=r.packetsDiscarded||0;
    q.floorCounters=!!cur.audioReceiver&&[r.jitter,r.jitterBufferDelay,r.jitterBufferEmittedCount,
      r.packetsDiscarded,r.concealedSamples].every(v=>Number.isFinite(v)&&v>=0);
    q.jbTarget=cur.audioReceiver?r.jitterBufferTargetDelay??null:null;
    q.jbMinimum=cur.audioReceiver?r.jitterBufferMinimumDelay??null:null;
    if(Number.isFinite(r.jitterBufferEmittedCount))q.outputAvailable=true;
    q.fec=cur.audioReceiver&&Number.isSafeInteger(r.fecPacketsReceived)?r.fecPacketsReceived:null;
    q.fecDiscarded=cur.audioReceiver&&Number.isSafeInteger(r.fecPacketsDiscarded)?r.fecPacketsDiscarded:null;
    q.jitterMs=Math.max(q.jitterMs,Math.round((r.jitter||0)*1000));
  }
  function collect(stats,now,prev,quality){
    const cur={...newInboundAudio(now),outBytes:0,framesEncoded:0,inBytes:0,framesDecoded:0,pair:null,rtt:null,bwe:null,ice:readIce(),dtls:null,
      aOut:0,aSrcEnergy:null,aSrcLevel:null,vIn:0,vPayload:0,
      oV:Number(readE2ee()?.openedVideo)||0,
      oScreen:Number(readE2ee()?.openedScreen)||0,
      sealedAudio:Number(readE2ee()?.sealedAudio)||0,
      sealedAudioBytes:Number(readE2ee()?.sealedAudioBytes)||0,
      sealedVideo:Number(readE2ee()?.sealedVideo)||0,
      video:null,videoBytes:new Map(),aTarget:null,aRemoteLoss:null,aRemoteFresh:false,aRemoteEcho:false};
    cur.vRemoteLoss=null;cur.vRemoteFresh=false;cur.vFreshReports=0;cur.vSinglePacketLoss=false;cur.pli=null;cur.videoSender=null;
    const seenReports=new Set();
    let bestDelta=-1,hasRelayCandidate=false,videoRtp;
    stats.forEach(r=>{
      if(r.type==="local-candidate"&&r.candidateType==="relay")hasRelayCandidate=true;
      if(r.type==="remote-inbound-rtp"&&(r.kind==="audio"||r.kind==="video")&&
         Number.isFinite(r.fractionLost)&&Number.isFinite(r.timestamp)){
        const id=r.kind+":"+(r.id??r.localId??r.ssrc??"default"),prior=remoteReports.get(id);
        seenReports.add(id);
        if(!prior||r.timestamp>prior.timestamp){
          const raw=Math.max(0,Math.min(1,r.fractionLost)),lost=Number.isFinite(r.packetsLost)?r.packetsLost:null;
          // A paused direct camera can retain a receiver stats object with a
          // newer timestamp but exactly the same nonzero fraction and loss
          // count. This is not a new loss interval: advance only the watermark,
          // not the evidence age. Real changed loss still restarts the hold;
          // active camera and screen feedback retain their existing rules.
          const pausedVideoEcho=r.kind==="video"&&quality===0&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost&&
            isDirect()&&
            !hasLiveScreen();
          if(pausedVideoEcho){remoteReports.set(id,{...prior,timestamp:r.timestamp,observed:now});return;}
          // A repeated audio fraction with unchanged cumulative loss may
          // be the SFU's held downlink report. It is neither independent
          // adverse evidence nor a clean report. Video has no such hold.
          const echo=r.kind==="audio"&&!!prior&&raw>0&&raw===prior.raw&&lost!==null&&lost===prior.lost;
          remoteReports.set(id,{kind:r.kind,timestamp:r.timestamp,observed:now,at:now,reportedAt:now,loss:raw,raw,lost});
          if(r.kind==="audio"){
            if(echo)cur.aRemoteEcho=true;
            else{
              cur.aRemotePriorAt=cur.aRemoteFresh?null:prior?.reportedAt??null;
              cur.aRemoteFresh=true;
            }
          }else{
            cur.vRemotePriorAt=cur.vRemoteFresh?null:prior?.reportedAt??null;
            cur.vRemoteFresh=true;cur.vFreshReports++;
            cur.vSinglePacketLoss=cur.vFreshReports===1&&raw>=0.08&&raw<=0.25&&
              Number.isInteger(lost)&&Number.isInteger(prior?.lost)&&lost===prior.lost+1;
          }
        }
      }
      if(r.kind==="audio"){
        if(r.type==="outbound-rtp"){
          // A second sender makes the aggregate cadence ambiguous.
          cur.audioSender=cur.audioSender===undefined&&r.id&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;
          cur.aOut+=r.packetsSent||0;
          if(Number.isFinite(r.targetBitrate))cur.aTarget=r.targetBitrate;
        }
        else if(r.type==="media-source"){cur.aSrcEnergy=r.totalAudioEnergy??null;cur.aSrcLevel=r.audioLevel??null;}
        else if(r.type==="inbound-rtp"){
          collectInboundAudio(cur,r);}
      }
      if(r.type==="media-source"&&r.kind==="video"&&Number.isFinite(r.frames))
        cur.sourceFrames=(cur.sourceFrames??0)+r.frames;
      if(r.type==="outbound-rtp"&&r.kind==="video"){
        if(r.active!==false)videoRtp=videoRtp===undefined?r:null;
        if(typeof r.active==="boolean")cur.encodingActive=cur.encodingActive||r.active;
        if(Number.isFinite(r.framesEncoded)){
          cur.hasEncodedCounter=true;
          // Distinguish an actual current encoder from lifetime totals or
          // summed stats for multiple video SSRCs in delayed startup.
          const id=typeof r.id==="string"&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;
          cur.primeVideoSender=cur.primeVideoSender===undefined?id:null;
        }
        if(Number.isFinite(r.totalEncodeTime))cur.hasEncodeTiming=true;
        if(r.qualityLimitationReason==="cpu")cur.videoCpuLimited=true;
        if(Number.isFinite(r.pliCount)){cur.pli=r.pliCount;cur.videoSender=r.id??r.ssrc;}
      }
      if(r.type==="inbound-rtp"&&r.kind==="video"){
        cur.vIn+=r.packetsReceived||0;cur.vPayload+=r.bytesReceived||0;
        // A retired SSRC can have much higher lifetime counters than its
        // replacement. Prefer the stream delivering data this interval.
        const id=r.id??r.ssrc,bytes=r.bytesReceived??0;
        const prior=prev?.videoBytes.get(id);
        cur.videoBytes.set(id,bytes);
        const delta=prior===undefined?0:Math.max(0,bytes-prior);
        const preferred=prev?.video?id===(prev.video.id??prev.video.ssrc):bytes>(cur.video?.bytesReceived??0);
        if(delta>bestDelta||(delta===bestDelta&&preferred)){
          cur.video=r;bestDelta=delta;
        }
      }
      if(r.type==="outbound-rtp"){cur.outBytes+=r.bytesSent||0;cur.framesEncoded+=r.framesEncoded||0;}
      else if(r.type==="inbound-rtp"){cur.inBytes+=r.bytesReceived||0;cur.framesDecoded+=r.framesDecoded||0;}
    });
    return {cur,seenReports,videoRtp,hasRelayCandidate,bestDelta};
  }
  function expireAbsent(seenReports,now){
    for(const [id,report] of remoteReports){
      // A single missing stats object must not let cached feedback replay.
      // Expire absent identities after a minute, without retaining their loss.
      if(!seenReports.has(id)){
        report.at=-Infinity;
        if(now-report.observed>60000)remoteReports.delete(id);
      }else report.observed=now;
    }
  }
  function invalidateBefore(now){
    for(const report of remoteReports.values())if(report.at!==now)report.at=-Infinity;
  }
  function applyReports(cur,now){
    for(const report of remoteReports.values()){
      // A fresh report for one SSRC must not refresh another SSRC's loss.
      // Keep old timestamps as watermarks even after their values retire.
      const audio=report.kind==="audio";
      if((audio?cur.aRemoteFresh:cur.vRemoteFresh)&&report.at!==now)report.at=-Infinity;
      const key=audio?"aRemoteLoss":"vRemoteLoss";
      if(now-report.at<6000){
        cur[key]=Math.max(cur[key]??0,report.loss);
        if(audio)cur.aRemoteAgeMs=Math.max(cur.aRemoteAgeMs??0,now-report.at);
        else cur.vRemoteAgeMs=Math.max(cur.vRemoteAgeMs??0,now-report.at);
      }
    }
  }
  return {newInboundAudio,collectInboundAudio,collect,expireAbsent,invalidateBefore,applyReports};
}
// End of canonical RTP observation owner.
