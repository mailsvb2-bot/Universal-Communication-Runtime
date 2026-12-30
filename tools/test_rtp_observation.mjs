import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";
import {runInNewContext} from "node:vm";

const url=new URL("../crates/ucr-realtime-web/static/media_rtp_observation.js",import.meta.url);
const source=readFileSync(url,"utf8"),page=readFileSync(new URL("client.html",url),"utf8");
const pin=createHash("sha256").update(source).digest("base64");
assert.ok(page.includes(`src="./media_rtp_observation.js" defer integrity="sha256-${pin}"`));
assert.ok(page.indexOf('src="./media_rtp_observation.js"')<page.indexOf('src="./webrtc_session.js"'));
assert.doesNotMatch(readFileSync(new URL("webrtc_session.js",url),"utf8"),/const remoteReports=new Map/);
const c={};runInNewContext(source,c);
let direct=true,screen=false,screenReads=0;
const opts={readE2ee:()=>({openedAudio:12,openedVideo:4,sealedVideo:7}),readIce:()=>"connected",
  isDirect:()=>direct,hasLiveScreen:()=>{screenReads++;return screen;}};
const create=()=>c.ucrCreateRtpObservation(opts);
const rr=(kind,id,timestamp,fractionLost,packetsLost)=>({type:"remote-inbound-rtp",kind,id,timestamp,fractionLost,packetsLost});
const audio=(id,ssrc,packetsReceived,timestamp=1000)=>({type:"inbound-rtp",kind:"audio",id,ssrc,packetsReceived,timestamp,packetsLost:0,
  concealedSamples:0,silentConcealedSamples:0,totalSamplesReceived:48000,jitterBufferEmittedCount:48000,
  packetsDiscarded:0,concealmentEvents:0,insertedSamplesForDeceleration:0,removedSamplesForAcceleration:0,jitterBufferDelay:1,jitter:0.01});
const out=(id,ssrc,active,framesEncoded)=>({type:"outbound-rtp",kind:"video",id,ssrc,active,framesEncoded,bytesSent:10,pliCount:0});
const input=(id,bytesReceived)=>({type:"inbound-rtp",kind:"video",id,bytesReceived,packetsReceived:1});
let observer=create();
const sample=(rows,now,prev=null,quality=1,retire=false)=>{
  const collected=observer.collect(rows,now,prev,quality);
  observer.expireAbsent(collected.seenReports,now);
  if(retire)observer.invalidateBefore(now);
  observer.applyReports(collected.cur,now);
  return collected;
};
const a=sample([audio("speech",1,100),out("camera",2,true,10),input("older",1000),input("newer",0)],1000);
assert.equal(a.cur.oA,12);assert.equal(a.cur.primeVideoSender,"camera:2");
assert.equal(a.cur.audioReceiver,"speech:1");assert.equal(a.cur.startupAudioCountersKnown,true);
assert.equal(a.videoRtp.id,"camera");assert.equal(a.cur.video.id,"older");
const b=sample([audio("speech",1,150,2000),out("camera",2,true,20),out("retired",3,false,100),input("older",1000),input("newer",200)],2000,a.cur);
assert.equal(b.cur.audioReceiver,a.cur.audioReceiver);assert.equal(b.cur.aIn-a.cur.aIn,50);
assert.equal(b.videoRtp.id,"camera");assert.equal(b.cur.primeVideoSender,null,"inactive counter still makes aggregate ambiguous");
assert.equal(b.cur.framesEncoded,120);assert.equal(b.cur.video.id,"newer");assert.equal(b.bestDelta,200);
const ambiguous=sample([audio(undefined,1,100),audio("second",2,30),out(undefined,2,true,5),out("second",3,true,7)],3000,b.cur);
assert.equal(ambiguous.cur.audioReceiver,null);assert.equal(ambiguous.cur.startupAudioCountersKnown,false);
assert.equal(ambiguous.videoRtp,null);assert.equal(ambiguous.cur.primeVideoSender,null);
assert.equal(ambiguous.cur.aIn,130);
const startup=observer.newInboundAudio(4000);observer.collectInboundAudio(startup,audio("speech",1,200,4000));
assert.equal(startup.audioReceiver,"speech:1");assert.equal(startup.oA,12);

// Real hosted trace: two active outbound video stats rows, only one is
// attached to the physical camera MID; the other is negotiated screen.
const camTrack={kind:"video",enabled:true,readyState:"live"},camSender={track:camTrack};
const transceiver={sender:camSender,mid:"camera-mid"};
const pc={getSenders:()=>[camSender],getTransceivers:()=>[transceiver]};
const scope=c.ucrReadCameraStatsScope(pc);
assert.equal(scope.mid,"camera-mid");assert.equal(c.ucrSameCameraStatsScope(scope,c.ucrReadCameraStatsScope(pc)),true);
transceiver.mid="new-mid";assert.equal(c.ucrSameCameraStatsScope(scope,c.ucrReadCameraStatsScope(pc)),false);transceiver.mid="camera-mid";
const scopedObserver=create();
const vout=(id,mid,frames,active=true)=>({...out(id,2,active,frames),mid});
const vrr=(id,localId,time,loss)=>({...rr("video",id,time,loss,1),localId});
const cameraRows=(time,frames,extra=[])=>[
  vout("reserved","screen-mid",900+frames),vout("cam","camera-mid",frames),
  vrr("reserved-rr","reserved",time,.50),vrr("cam-rr","cam",time,0),...extra];
const scoped=(rows,now,prev=null,owner=scope)=>{
  const x=scopedObserver.collect(rows,now,prev,1,owner);scopedObserver.expireAbsent(x.seenReports,now);scopedObserver.applyReports(x.cur,now);return x;
};
const ca=scoped(cameraRows(1000,10),1000);
assert.equal(ca.cur.framesEncoded,10);assert.equal(ca.cur.primeVideoSender,"camera-mid:cam:2");
assert.equal(ca.cur.videoSender,"camera-mid:cam");assert.equal(ca.videoRtp.id,"cam");
assert.equal(ca.cur.vRemoteLoss,0);assert.equal(ca.cur.vFreshReports,1);
const cb=scoped(cameraRows(2000,23),2000,ca.cur);
assert.equal(cb.cur.framesEncoded-ca.cur.framesEncoded,13);assert.equal(cb.cur.primeVideoSender,ca.cur.primeVideoSender);
assert.equal(c.ucrComparableCameraCounters(ca.cur,cb.cur),true);
assert.equal(c.ucrComparableCameraCounters(ca.cur,{...cb.cur,cameraStatsScoped:false}),false);
assert.equal(c.ucrComparableCameraCounters(ca.cur,{...cb.cur,primeVideoSender:"another-camera"}),false);
assert.equal(c.ucrComparableCameraCounters({...ca.cur,visualEpoch:1},{...cb.cur,visualEpoch:2}),false);
assert.equal(c.ucrComparableCameraCounters({...ca.cur,visualActivation:1},{...cb.cur,visualActivation:2}),false);
const foreign=scoped([vout("reserved","screen-mid",200),vrr("reserved-rr","reserved",3000,0)],3000,cb.cur);
assert.equal(foreign.cur.vRemoteLoss,null,"foreign zero cannot establish camera recovery");assert.equal(foreign.cur.framesEncoded,0);
const absentMid=scoped(cameraRows(4000,45,[vout("unknown",undefined,33)]),4000,cb.cur);
assert.equal(absentMid.cur.primeVideoSender,undefined);assert.equal(absentMid.cur.vRemoteLoss,null);
const sameMid=scoped(cameraRows(5000,50,[vout("second-layer","camera-mid",80)]),5000,cb.cur);
assert.equal(sameMid.cur.primeVideoSender,null,"two camera encoders remain ambiguous");assert.equal(sameMid.videoRtp,null);
const retiredScope=scoped(cameraRows(6000,60),6000,cb.cur,{retired:true});
assert.equal(retiredScope.cur.framesEncoded,0);assert.equal(retiredScope.cur.vRemoteLoss,null);assert.equal(retiredScope.cur.videoSender,null);
const legacyOne=scoped([vout("cam",undefined,70),vrr("cam-rr","cam",7000,0)],7000,cb.cur);
assert.equal(legacyOne.cur.framesEncoded,70);assert.equal(legacyOne.cur.vRemoteLoss,0);
const missingLink=scoped([vout("cam","camera-mid",80),vrr("cam-rr",undefined,8000,0)],8000,cb.cur);
assert.equal(missingLink.cur.vRemoteLoss,null,"unknown report linkage cannot authorize scoped camera");

observer=create();
const first=sample([rr("audio","a",1,.10,3)],1000);
assert.equal(first.cur.aRemoteFresh,true);assert.equal(first.cur.aRemoteLoss,.10);
const cache=sample([rr("audio","a",1,.99,99)],2000);
assert.equal(cache.cur.aRemoteFresh,false);assert.equal(cache.cur.aRemoteLoss,.10);assert.equal(cache.cur.aRemoteAgeMs,1000);
const echo=sample([rr("audio","a",2,.10,3)],3000);
assert.equal(echo.cur.aRemoteEcho,true);assert.equal(echo.cur.aRemoteFresh,false);
const retired=sample([rr("audio","a",2,.10,3)],4000,null,1,true);
assert.equal(retired.cur.aRemoteLoss,null);
assert.equal(sample([rr("audio","a",2,.10,3)],5000).cur.aRemoteLoss,null,"old timestamp cannot replay after route change");
assert.equal(sample([rr("audio","a",3,.02,4)],6000,null,1,true).cur.aRemoteLoss,.02,"fresh report survives retirement at the same observation time");
assert.equal(sample([],7000).cur.aRemoteLoss,null);
assert.equal(sample([rr("audio","a",3,.02,4)],8000).cur.aRemoteLoss,null,"missing identity cannot replay cached loss");
const another=sample([rr("audio","a",4,.3,5),rr("audio","b",1,0,0)],9000);
assert.equal(another.cur.aRemoteLoss,.3);
assert.equal(sample([rr("audio","a",4,.3,5),rr("audio","b",2,0,0)],10000).cur.aRemoteLoss,0,"fresh independent report retires unchanged old report");
const separated=create();
const otherPeer=separated.collect([rr("audio","a",1,.4,4)],10000,null,1);
separated.expireAbsent(otherPeer.seenReports,10000);separated.applyReports(otherPeer.cur,10000);
assert.equal(otherPeer.cur.aRemoteLoss,.4,"distinct peers must never share watermarks");

observer=create();
sample([rr("video","v",1,.125,2)],1000,null,0);
const paused=sample([rr("video","v",2,.125,2)],2000,null,0);
assert.equal(paused.cur.vRemoteFresh,false);assert.equal(paused.cur.vRemoteAgeMs,1000);
assert.equal(screenReads,1,"screen probe is lazy, only during eligible paused echo");
screen=true;
const withScreen=sample([rr("video","v",3,.125,2)],3000,null,0);
assert.equal(withScreen.cur.vRemoteFresh,true);assert.equal(withScreen.cur.vRemoteAgeMs,0);
const fresh=sample([rr("video","v",4,.125,3)],4000,null,0);
assert.equal(fresh.cur.vSinglePacketLoss,true);
assert.equal(fresh.cur.vRemoteFresh,true);
console.log("PASS RTP observation: exact peer counters, inactive/missing identities, watermark/echo, retired route, current report and isolated peer");
