// Canonical audio observation identity. A browser may keep a retired SSRC in
// getStats after replaceTrack or renegotiation. Match current negotiated MID
// and actual capture/receiver track first; a unique legacy row is admissible
// only if no supplied identity conflicts. Ambiguity is unknown, never a sum.
export function audioStatsScope(pc, stats) {
  const transceivers=(pc?.getTransceivers?.()??[]).filter(t=>
    t.receiver?.track?.kind==="audio"&&!t.stopped&&t.direction!=="stopped");
  if(transceivers.length>1)return Object.freeze({inbound:null,outbound:null,remote:null,source:null,inboundUncertain:true});
  const transport=transceivers[0],mid=transport?.mid;
  const rows=[...stats.values()].filter(r=>r?.kind==="audio");
  function choose(type,track,filter=()=>true) {
    const candidates=rows.filter(r=>r.type===type&&filter(r));
    const exact=[],legacy=[];
    for(const row of candidates){
      const linked=typeof row.mediaSourceId==="string"?stats.get(row.mediaSourceId):null;
      const rowTrack=row.trackIdentifier??linked?.trackIdentifier;
      const trackId=track?.id;
      if(row.mid!=null&&mid!=null&&row.mid!==mid)continue;
      if(rowTrack!=null&&trackId!=null&&rowTrack!==trackId)continue;
      if((mid!=null&&row.mid===mid)||(trackId!=null&&rowTrack===trackId))exact.push(row);
      else legacy.push(row);
    }
    // Multiple reports can share MID during SSRC replacement. Do not select
    // by higher cumulative count: an old stream may have been alive longer.
    if(exact.length===1)return exact[0];
    if(exact.length===0&&legacy.length===1)return legacy[0];
    return null;
  }
  const inbound=choose("inbound-rtp",transport?.receiver?.track);
  const outbound=choose("outbound-rtp",transport?.sender?.track,r=>r.active!==false);
  const source=choose("media-source",transport?.sender?.track);
  const reports=rows.filter(r=>r.type==="remote-inbound-rtp");
  const linked=outbound?reports.filter(r=>typeof r.localId==="string"?r.localId===outbound.id:
    Number.isInteger(r.ssrc)&&Number.isInteger(outbound.ssrc)&&r.ssrc===outbound.ssrc):[];
  // Older engines omit localId and SSRC. One unlinked report may describe the
  // unique audio sender, but it never becomes the fast exact recovery proof.
  const unlinked=reports.length===1&&reports[0].localId==null&&!Number.isInteger(reports[0].ssrc);
  const remote=linked.length===1?linked[0]:linked.length===0&&outbound&&unlinked?reports[0]:null;
  return Object.freeze({inbound,outbound,remote,source,
    inboundUncertain:!inbound&&rows.some(r=>r.type==="inbound-rtp")});
}

// The transport verifier and media sampler share the same direct audio
// owner selection. A retired SSRC, absent row or ambiguous report is not
// playout; only a known current row with an unsupported NetEq field may use
// the existing auth-only compatibility fallback.
export function audioRecoveryEvidence(pc,stats) {
  const {inbound,outbound,inboundUncertain}=audioStatsScope(pc,stats);
  const key=row=>typeof row?.id==="string"&&Number.isInteger(row.ssrc)?JSON.stringify([[row.id,row.ssrc]]):null;
  const count=value=>Number.isSafeInteger(value)&&value>=0?value:null;
  const inboundKey=key(inbound),outboundKey=key(outbound);
  const reported=inbound?.jitterBufferEmittedCount;
  const emitted=inboundKey?count(reported):null;
  const emittedUncertain=inboundUncertain||!inbound||reported!=null&&emitted===null;
  return Object.freeze({emitted,emittedKey:emitted===null?null:inboundKey,emittedUncertain,
    inboundKey,outboundKey,aIn:inboundKey?count(inbound.packetsReceived):null,
    aOut:outboundKey?count(outbound.packetsSent):null});
}
