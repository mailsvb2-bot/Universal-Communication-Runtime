import {test} from "node:test";
import assert from "node:assert/strict";
import {audioStatsScope} from "../crates/ucr-realtime-web/static/rtp_stats_scope.js";

const map=(...rows)=>new Map(rows.map(r=>[r.id,r]));
const row=(id,type,extra={})=>({id,type,kind:"audio",...extra});
const peer={getTransceivers:()=>[{mid:"0",receiver:{track:{kind:"audio",id:"current-rx"}},
  sender:{track:{kind:"audio",id:"current-tx"}}}]};
test("old high lifetime counters and RTCP loss cannot replace current audio owner",()=>{
  const retired=row("retired-out","outbound-rtp",{mid:"0",mediaSourceId:"retired-source",ssrc:10,packetsSent:900000});
  const out=row("current-out","outbound-rtp",{mid:"0",mediaSourceId:"current-source",ssrc:20,packetsSent:20});
  const retiredSource=row("retired-source","media-source",{trackIdentifier:"retired-tx"});
  const source=row("current-source","media-source",{trackIdentifier:"current-tx"});
  const retiredIn=row("retired-in","inbound-rtp",{mid:"0",trackIdentifier:"retired-rx",packetsReceived:900000});
  const inbound=row("current-in","inbound-rtp",{mid:"0",trackIdentifier:"current-rx",packetsReceived:20});
  const retiredRemote=row("retired-rr","remote-inbound-rtp",{localId:"retired-out",fractionLost:.5});
  const remote=row("current-rr","remote-inbound-rtp",{localId:"current-out",fractionLost:.02});
  const stats=map(retired,out,retiredSource,source,retiredIn,inbound,retiredRemote,remote);
  const scope=audioStatsScope(peer,stats);
  assert.equal(scope.inbound,inbound);
  assert.equal(scope.outbound,out);
  assert.equal(scope.remote,remote);
  assert.equal(scope.source,source);
  assert.ok(Object.isFrozen(scope));
});
test("conflicting MID, duplicate unidentifiable SSRCs and stale RR stay unknown",()=>{
  const a=row("a","outbound-rtp",{mid:"0",ssrc:1});
  const b=row("b","outbound-rtp",{mid:"0",ssrc:2});
  const wrong=row("wrong","inbound-rtp",{mid:"1",trackIdentifier:"current-rx"});
  const feedback=row("r","remote-inbound-rtp",{localId:"old"});
  const ambiguous=audioStatsScope(peer,map(a,b,wrong,feedback));
  assert.equal(ambiguous.outbound,null);
  assert.equal(ambiguous.inbound,null);assert.equal(ambiguous.inboundUncertain,true);
  assert.equal(ambiguous.remote,null);
  assert.equal(audioStatsScope(peer,map(a,feedback)).remote,null);
});
test("legacy unique rows are available but ambiguous rows do not become proof",()=>{
  const a=row("a","inbound-rtp"),b=row("b","outbound-rtp"),f=row("f","remote-inbound-rtp");
  const legacy=audioStatsScope({},map(a,b,f));
  assert.equal(legacy.inbound,a);assert.equal(legacy.outbound,b);assert.equal(legacy.remote,f);
  const ambiguous=audioStatsScope({},map(a,b,f,row("extra","inbound-rtp")));
  assert.equal(ambiguous.inbound,null);assert.equal(ambiguous.inboundUncertain,true);
});
