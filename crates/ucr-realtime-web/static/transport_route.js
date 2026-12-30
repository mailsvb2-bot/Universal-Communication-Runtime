"use strict";
// Selected ICE route proof and mandatory privacy enforcement. This is a
// normal runtime owner, not the optional test trace and not a media arbiter.
const UCR_CANDIDATE_TYPES=new Set(["host","srflx","prflx","relay"]);
function ucrSanitizeCandidateType(value){
  return UCR_CANDIDATE_TYPES.has(value)?value:null;
}
function ucrObserveSelectedIceRoute(pc,stats,transport,at){
  const pair=transport?.selectedCandidatePairId?stats.get(transport.selectedCandidatePairId):null;
  const local=pair&&stats.get(pair.localCandidateId),remote=pair&&stats.get(pair.remoteCandidateId);
  const localType=ucrSanitizeCandidateType(local?.candidateType);
  const relayProtocol=["udp","tcp","tls"].includes(local?.relayProtocol)?local.relayProtocol:null;
  const gathered={host:0,srflx:0,prflx:0,relay:0};
  let emitted=null,emittedKeyKnown=true,emittedComplete=true;
  const emittedOwners=[];
  stats.forEach(c=>{
    if(c.type==="local-candidate"&&UCR_CANDIDATE_TYPES.has(c.candidateType))gathered[c.candidateType]++;
    if(c.type==="inbound-rtp"&&c.kind==="audio"){
      // An aggregate counter needs the same set of underlying receivers.
      // Keep these opaque stats identities only on this peer, never in the
      // public diagnostics or ICE signaling.
      if(Number.isFinite(c.jitterBufferEmittedCount)&&c.jitterBufferEmittedCount>=0){
        emitted=(emitted??0)+c.jitterBufferEmittedCount;
        if(typeof c.id==="string"&&Number.isInteger(c.ssrc))emittedOwners.push([c.id,c.ssrc]);
        else emittedKeyKnown=false;
      }else{emittedKeyKnown=false;emittedComplete=false;}
    }
  });
  if(!emittedComplete)emitted=null;
  const emittedKey=emittedKeyKnown&&emittedOwners.length?JSON.stringify(emittedOwners.sort((a,b)=>a[0].localeCompare(b[0])||a[1]-b[1])):null;
  const elevated=ucrIceGather.privacyMode==="private"||(typeof ui!=="undefined"&&ui.joinedPrivacyMode==="private");
  const live=pc.connectionState==="connected"&&transport?.dtlsState==="connected"&&pair?.state==="succeeded";
  // During an ICE restart getStats can still select the previous allocation.
  // Retain only the verdict in diagnostics, never the username or pair ID.
  const matches=(description,fragment)=>!fragment||
    (description?.sdp||"").split(/\r?\n/).includes("a=ice-ufrag:"+fragment);
  const current=matches(pc.localDescription,local?.usernameFragment)&&
    matches(pc.localDescription,transport?.iceLocalUsernameFragment)&&
    matches(pc.remoteDescription,remote?.usernameFragment);
  let policy=null,kinds="pending";
  try{
    const config=pc.getConfiguration?.();
    const configured=config?.iceTransportPolicy;
    if(configured==="relay"||configured==="all")policy=configured;
    kinds=ucrConfiguredIceKinds(config);
  }catch(_){}
  // Byte progression only proves traffic on the browser-selected pair:
  // it is not E2EE playout or verified TURN. Never export the pair identifier.
  const sent=pair?.bytesSent,received=pair?.bytesReceived;
  const countable=live&&current&&[sent,received].every(n=>Number.isSafeInteger(n)&&n>=0);
  const previous=pc.__ucrIceTraffic;
  const same=previous?.gather===ucrIceGather&&previous.pairId===transport?.selectedCandidatePairId;
  const comparable=countable&&same&&sent>=previous.sent&&received>=previous.received;
  const traffic=comparable?(sent>previous.sent||received>previous.received):null;
  pc.__ucrIceTraffic=countable?{gather:ucrIceGather,pairId:transport.selectedCandidatePairId,sent,received}:null;
  // Some browser reports carry prflx and a TURN protocol together. Preserve
  // both fields. Neither a relay elsewhere in the list nor a policy setting
  // alone proves this pair used TURN. Do not infer direct traffic from prflx,
  // but fail closed if live traffic advances on a prflx pair with no TURN
  // relayProtocol in elevated privacy mode.
  const directPrflxTraffic=live&&current&&localType==="prflx"&&!relayProtocol&&traffic===true;
  const blocked=elevated&&(policy==="all"||(live&&(localType==="host"||localType==="srflx"))||directPrflxTraffic);
  const route=blocked?"blocked":!live||!current||policy!=="relay"?"unverified":
    localType==="relay"?"relay":localType==="prflx"&&relayProtocol?"turn-reported":"unverified";
  // Canonical route observation is peer-scoped and private. The public
  // diagnostic projection is not a freshness fence or recovery authority.
  pc.__ucrIceObservation={at,gather:ucrIceGather};
  pc.__ucrIceProof=live&&current&&(!elevated||route==="relay"||route==="turn-reported")
    ?{at,pairId:transport.selectedCandidatePairId,emitted,emittedKey}:null;
  // Projection is optional, never a transport authorization dependency.
  try{
    ucrProjectIceObservation({
      connectionState:pc.connectionState||null,iceConnectionState:pc.iceConnectionState||null,
      iceGatheringState:pc.iceGatheringState||null,sdpComplete:!!(pc.localDescription&&pc.remoteDescription),
      iceServerKinds:kinds,offeredIceServerKinds:ucrOfferedIceKinds||"pending",
      localCandidateType:localType,remoteCandidateType:ucrSanitizeCandidateType(remote?.candidateType),
      gatheredLocalTypes:gathered,relayProtocol,observedPolicy:policy,selectedAt:at,
      relayEvidence:elevated?route:null,routeTrafficAdvancing:traffic
    },elevated,route,blocked,traffic,relayProtocol);
  }catch(_){
    window.__ucrIceSnapshot=null;
  }
  if(blocked&&typeof peer!=="undefined"&&peer===pc&&sessionActive&&mediaActive){
    try{ucrRecordDiagnostic("Private route violation: retiring media","webrtc");}catch(_){}
    void endUnverifiedMedia(sessionLifecycleGeneration,"TURN relay required.").catch(()=>{});
    return false;
  }
  return true;
}
async function ucrCaptureIceStats(pc,verifyOnly=false){
  if(!pc||typeof pc.getStats!=="function")return;
  const gather=ucrIceGather,prior=pc.__ucrIceObservation,at=Date.now();
  try{
    const stats=await pc.getStats();
    if((typeof peer!=="undefined"&&peer!==pc)||gather!==ucrIceGather||prior!==pc.__ucrIceObservation)return;
    if(!ucrObserveSelectedIceRoute(pc,stats,ucrSelectedIceTransport(stats),at)||verifyOnly)return;
    ucrPersistMediaDiagnostics();
    ucrArchiveDiagnostics("ice-snapshot");
  }catch(_){}
}
