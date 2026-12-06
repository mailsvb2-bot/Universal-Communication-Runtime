// Endpoint-local PCM only. No network, crypto keys or identity authority.
// One render-clock mixer, bounded per authenticated stream.
class UcrPcmPlayout extends AudioWorkletProcessor {
  constructor() {
    super();
    this.streams = new Map();
    this.dead = false;
    this.ticks = 0;
    this.completed = 0;
    this.nonSilent = 0;
    this.discarded = 0;
    this.underruns = 0;
    this.port.onmessage = ({data: m}) => {
      if (m.type === "stop") { this.dead = true; this.streams.clear(); return; }
      if (this.dead) return;
      if (m.type === "reset") { this.streams.clear(); return; }
      if (m.type !== "pcm") return;
      // Acknowledge even rejected frames: the sender bounds outstanding IPC.
      this.port.postMessage({type:"ack"});
      if (!(m.pcm instanceof Float32Array) || !m.pcm.length ||
          m.pcm.length > 5760 || !Number.isFinite(m.rate) ||
          m.rate < 8000 || m.rate > 192000 || m.pcm.length/m.rate > .12 ||
          !Number.isFinite(m.ts)) { this.discarded++; return; }
      let s = this.streams.get(m.key);
      if (!s) {
        if (this.streams.size >= 32) return;
        s = {queue:[], seconds:0, pos:0, playing:false, lastTs:-Infinity,
          arrival:currentTime, duration:0, jitter:0, touched:currentTime};
        this.streams.set(m.key,s);
      }
      if (m.ts <= s.lastTs) { this.discarded++; return; }
      if (s.lastTs !== -Infinity) {
        const variation = Math.min(.25, Math.abs(currentTime-s.arrival-s.duration));
        s.jitter += (variation-s.jitter)/16;
      }
      s.lastTs=m.ts; s.arrival=currentTime; s.duration=m.pcm.length/m.rate;
      s.touched=currentTime;
      s.queue.push({pcm:m.pcm,rate:m.rate,peak:0});
      s.seconds+=s.duration;
      // Trim oldest frames, not the entire queue. Keep newest speech.
      while (s.seconds > .24 && s.queue.length > 1) {
        const old=s.queue.shift();
        s.seconds-= (old.pcm.length-s.pos)/old.rate;
        s.pos=0; this.discarded++;
      }
    };
  }
  process(_inputs, outputs) {
    if (this.dead) return false;
    const out=outputs[0]?.[0];
    if (!out) return true;
    out.fill(0);
    let queued=0,jitter=0,peak=0;
    for (const [key,s] of this.streams) {
      if (currentTime-s.touched>2) {this.streams.delete(key);continue;}
      const target=Math.min(.12,Math.max(.05,.05+2*s.jitter));
      if (!s.playing && s.seconds>=target) s.playing=true;
      if (s.playing) {
        const speed=1+Math.min(.04,Math.max(0,s.seconds-target-.025)*.5);
        for(let i=0;i<out.length;i++) {
          const f=s.queue[0];
          if (!f) {s.playing=false;this.underruns++;break;}
          const a=Math.floor(s.pos), frac=s.pos-a;
          const v=f.pcm[a]*(1-frac)+(f.pcm[Math.min(a+1,f.pcm.length-1)]*frac);
          const sample=Number.isFinite(v)?v:0;
          out[i]+=sample;f.peak=Math.max(f.peak,Math.abs(sample));
          const advance=Math.min(f.pcm.length-s.pos,f.rate/sampleRate*speed);
          s.pos+=advance;s.seconds=Math.max(0,s.seconds-advance/f.rate);
          if(s.pos>=f.pcm.length-1e-8){
            s.queue.shift();s.pos=0;this.completed++;
            if(f.peak>=.01)this.nonSilent++;
          }
        }
      }
      queued=Math.max(queued,s.seconds);jitter=Math.max(jitter,s.jitter);
    }
    for(let i=0;i<out.length;i++){out[i]=Math.max(-1,Math.min(1,out[i]));peak=Math.max(peak,Math.abs(out[i]));}
    if(++this.ticks>=Math.max(1,Math.round(sampleRate/out.length/5))){
      this.ticks=0;
      this.port.postMessage({type:"stats",completed:this.completed,nonSilent:this.nonSilent,
        discarded:this.discarded,underruns:this.underruns,queued,jitter,peak});
      this.completed=this.nonSilent=this.discarded=this.underruns=0;
    }
    return true;
  }
}
registerProcessor("ucr-pcm-playout",UcrPcmPlayout);
