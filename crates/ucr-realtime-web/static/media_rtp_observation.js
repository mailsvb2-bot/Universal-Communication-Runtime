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
  function collect(stats,now,prev,quality,cameraScope=null){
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
    const cameraSelection=ucrCameraStatsSelection(stats,cameraScope);
    cur.cameraStatsScoped=cameraSelection.scoped;
    const cameraRow=r=>!cameraSelection.scoped||cameraSelection.rows.has(r);
    let bestDelta=-1,hasRelayCandidate=false,videoRtp;
    stats.forEach(r=>{
      if(r.type==="local-candidate"&&r.candidateType==="relay")hasRelayCandidate=true;
      if(r.type==="remote-inbound-rtp"&&(r.kind==="audio"||r.kind==="video")&&
         Number.isFinite(r.fractionLost)&&Number.isFinite(r.timestamp)){
        // The receiver report is attributable only to its exact local
        // outbound reference. Never use another negotiated media MID's RR
        // to change the physical camera's loss, cadence or readiness.
        const cameraReportEligible=r.kind!=="video"||!cameraSelection.scoped||cameraSelection.ids.has(r.localId);
        const id=r.kind+":"+(r.kind==="video"&&cameraSelection.scoped?cameraSelection.mid+":":"")+(r.id??r.localId??r.ssrc??"default"),prior=remoteReports.get(id);
        if(!cameraReportEligible)return;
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
        const cameraCandidate=cameraRow(r);
        if(Number.isFinite(r.framesEncoded)){
          // Distinguish an actual current encoder from lifetime totals or
          // summed stats for multiple video SSRCs in delayed startup.
          const id=typeof r.id==="string"&&Number.isInteger(r.ssrc)?r.id+":"+r.ssrc:null;
          if(cameraCandidate){
            cur.hasEncodedCounter=true;
            cur.primeVideoSender=cur.primeVideoSender===undefined&&id?
              (cameraSelection.scoped?cameraSelection.mid+":"+id:id):null;
          }
        }
        if(cameraCandidate){
          if(r.active!==false)videoRtp=videoRtp===undefined?r:null;
          if(typeof r.active==="boolean")cur.encodingActive=cur.encodingActive||r.active;
          if(Number.isFinite(r.totalEncodeTime))cur.hasEncodeTiming=true;
          if(r.qualityLimitationReason==="cpu")cur.videoCpuLimited=true;
          if(Number.isFinite(r.pliCount)&&(!cameraSelection.scoped||cameraSelection.rows.size===1)){
            cur.pli=r.pliCount;
            cur.videoSender=cameraSelection.scoped?(typeof r.id==="string"?cameraSelection.mid+":"+r.id:null):r.id??r.ssrc;
          }
        }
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
      if(r.type==="outbound-rtp"){
        cur.outBytes+=r.bytesSent||0;
        if(r.kind==="video"&&cameraRow(r))cur.framesEncoded+=r.framesEncoded||0;
      }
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
// Browser stats may include an active negotiated screen sender even when
// only the physical camera is sending. Bind the observation to the exact
// live non-screen transceiver before getStats, then recheck after it settles.
// A MID is private local scope, never exported or used as remote identity.
function ucrReadCameraStatsScope(pc){
  const senders=pc.getSenders();
  if(senders.some(s=>s.__ucrScreen&&s.track?.readyState==="live"))return null;
  const cameras=senders.filter(s=>!s.__ucrScreen&&s.track?.kind==="video"&&s.track.enabled&&!s.track.muted&&s.track.readyState==="live");
  if(cameras.length!==1)return null;
  const sender=cameras[0],track=sender.track;
  const transceivers=(pc.getTransceivers?.()??[]).filter(t=>t.sender===sender);
  const mid=transceivers.length===1&&typeof transceivers[0].mid==="string"&&transceivers[0].mid!==""?transceivers[0].mid:null;
  return {sender,track,mid};
}
function ucrSameCameraStatsScope(a,b){
  return !!a&&!!b&&a.sender===b.sender&&a.track===b.track&&a.mid===b.mid;
}
// Select the one physical media sender, not an aggregate of unrelated
// transceivers. When MID telemetry is entirely absent, one unambiguous
// candidate retains legacy browser behavior; multiple/unknown candidates
// never manufacture an exact camera counter or receiver report.
function ucrCameraStatsSelection(stats,scope){
  if(scope?.retired)return {scoped:true,rows:new Set(),ids:new Set(),mid:null};
  if(typeof scope?.mid!=="string"||scope.mid==="")return {scoped:false,rows:null,ids:null,mid:null};
  const outbound=[];stats.forEach(r=>{if(r.type==="outbound-rtp"&&r.kind==="video")outbound.push(r);});
  const known=r=>typeof r.mid==="string"&&r.mid!=="";
  const missing=outbound.filter(r=>!known(r));
  // One legacy candidate without MID, on this exact live camera, is still
  // unambiguous. Its report must link back to its own outbound stats row.
  const selected=outbound.length===1&&missing.length===1?outbound:
    missing.length?[]:outbound.filter(r=>r.mid===scope.mid);
  return {scoped:true,rows:new Set(selected),ids:new Set(selected.filter(r=>typeof r.id==="string").map(r=>r.id)),mid:scope.mid};
}
// Preserve the legacy unscoped progress behavior, but never compare a
// scoped camera counter against an aggregate, a retired sample or a new
// encoder. Consent/stream lifecycle remains the caller's independent gate.
function ucrComparableCameraCounters(previous,current){
  if(!previous||!current)return false;
  if(!previous.cameraStatsScoped&&!current.cameraStatsScoped)return true;
  return previous.cameraStatsScoped&&current.cameraStatsScoped&&
    previous.hasEncodedCounter&&current.hasEncodedCounter&&!!current.primeVideoSender&&
    current.primeVideoSender===previous.primeVideoSender&&
    current.visualEpoch===previous.visualEpoch&&current.visualActivation===previous.visualActivation;
}
// End of canonical RTP observation owner.
