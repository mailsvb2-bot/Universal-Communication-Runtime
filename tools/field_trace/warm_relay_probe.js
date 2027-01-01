// Isolated browser capability probe. This is not a UCR call, device test or
// production transport. The only configured paths are two owned loopback TURNs.
async (servers,observe=null)=>{
 const peers=[0,1].map(()=>new RTCPeerConnection({iceServers:servers,iceTransportPolicy:'relay',bundlePolicy:'max-bundle'}));
 const counts=[0,0], receivedAt=[null,null], maxima=[0,0], bound=[null,null], channels=[null,null];
 const candidates=[0,0], errors=[0,0]; let timer=null;
 function bind(channel,side){channels[side]=channel;channel.onmessage=()=>{const now=performance.now();if(bound[side]!==null&&receivedAt[side]!==null)maxima[side]=Math.max(maxima[side],now-receivedAt[side]);receivedAt[side]=now;counts[side]++;observe?.(side,now)}}
 peers.forEach((p,i)=>{p.onicecandidate=e=>{if(e.candidate?.type==='relay')candidates[i]++};p.onicecandidateerror=()=>errors[i]++});
 bind(peers[0].createDataChannel('loopback-probe',{ordered:false,maxRetransmits:0}),0);peers[1].ondatachannel=e=>bind(e.channel,1);
 const wait=async(test,ms)=>{const end=performance.now()+ms;while(performance.now()<end){if(test())return true;await new Promise(r=>setTimeout(r,25))}return test()};
 const normalize=url=>typeof url==='string'?url.toLowerCase().replace(/\?transport=udp$/,''):null;
 const owner=c=>c?.candidateType==='relay'&&c.url?servers.findIndex(s=>normalize(s.urls)===normalize(c.url)):-1;
 async function sample(){return await Promise.all(peers.map(async(p,i)=>{
  const s=await p.getStats(), rows=[...s.values()];
  const t=rows.find(x=>x.type==='transport'&&x.selectedCandidatePairId), selected=s.get(t?.selectedCandidatePairId);
  const selectedLocal=s.get(selected?.localCandidateId),selectedRemote=s.get(selected?.remoteCandidateId),active=owner(selectedLocal);
  const relayOwners=new Set(rows.filter(r=>r.type==='local-candidate').map(owner).filter(n=>n>=0));
  const other=rows.filter(r=>r.type==='candidate-pair'&&r.id!==selected?.id&&active>=0&&owner(s.get(r.localCandidateId))>=0&&owner(s.get(r.localCandidateId))!==active&&s.get(r.remoteCandidateId)?.candidateType==='relay');
  const relayVerified=p.getConfiguration().iceTransportPolicy==='relay'&&selected?.state==='succeeded'&&selectedLocal?.candidateType==='relay'&&selectedRemote?.candidateType==='relay';
  return {relayCandidates:candidates[i],relayErrors:errors[i],knownLocalRelayServers:relayOwners.size,
    activeRelayOwner:active>=0?active:null,relaySelected:!!relayVerified,alternatePairs:other.length,
    alternateSucceededWithResponse:other.filter(r=>r.state==='succeeded'&&Number(r.responsesReceived)>0).length,
    alternateNominated:other.filter(r=>r.nominated===true).length,received:counts[i]};
 }))}
 const stop=()=>{if(timer!==null)clearInterval(timer);peers.forEach(p=>p.close())};
 globalThis.ucrWarmProbe={sample,stop,beginCut(){for(let i=0;i<2;i++){if(receivedAt[i]===null)throw Error('missing baseline progress');bound[i]=performance.now();maxima[i]=0}},finishCut(){const now=performance.now();return maxima.map((value,i)=>Math.round(Math.max(value,now-receivedAt[i])))}};
 try{
  await peers[0].setLocalDescription(await peers[0].createOffer());
  if(!await wait(()=>peers[0].iceGatheringState==='complete',10000))return {state:'gather-timeout',endpoints:await sample()};
  await peers[1].setRemoteDescription(peers[0].localDescription);await peers[1].setLocalDescription(await peers[1].createAnswer());
  if(!await wait(()=>peers[1].iceGatheringState==='complete',10000))return {state:'gather-timeout',endpoints:await sample()};
  await peers[0].setRemoteDescription(peers[1].localDescription);
  if(!await wait(()=>channels.every(dc=>dc?.readyState==='open'),10000))return {state:'connect-timeout',endpoints:await sample()};
  timer=setInterval(()=>channels.forEach(dc=>{if(dc?.readyState==='open'&&dc.bufferedAmount===0)dc.send('probe')}),25);
  if(!await wait(()=>counts.every(n=>n>=10),3000))return {state:'no-baseline-progress',endpoints:await sample()};
  await new Promise(r=>setTimeout(r,500));
  return {state:'baseline-connected',endpoints:await sample()};
 }catch(_){return {state:'setup-failed',endpoints:await sample()}}
}
