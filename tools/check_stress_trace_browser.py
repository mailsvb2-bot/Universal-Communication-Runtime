"""Actual Chromium integration guard for the test-only churn observer.

Uses two isolated local peer connections and a synthetic oscillator; no
device, external relay, real call, or production state is involved.
"""
from pathlib import Path
import shutil

from playwright.sync_api import sync_playwright


def main():
    source = (Path(__file__).parent / "rtp_stress_harness.js").read_text(encoding="utf-8")
    start = source.index("  const churnTraceLimit")
    end = source.index("  const wasm =", start)
    hook = source[start:end]
    executable = shutil.which("google-chrome") or shutil.which("chromium")
    if not executable:
        raise RuntimeError("actual Chromium executable is required")
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            executable_path=executable, headless=True,
            args=["--no-sandbox", "--disable-dev-shm-usage"],
        )
        try:
            page = browser.new_page()
            result = page.evaluate("""
                async (hook) => {
                    const a = new RTCPeerConnection({iceServers: []});
                    const b = new RTCPeerConnection({iceServers: []});
                    const ctx = new AudioContext();
                    const source = ctx.createOscillator(), dest = ctx.createMediaStreamDestination();
                    source.connect(dest); source.start();
                    try {
                        a.onicecandidate = e => { if (e.candidate) b.addIceCandidate(e.candidate).catch(()=>{}); };
                        b.onicecandidate = e => { if (e.candidate) a.addIceCandidate(e.candidate).catch(()=>{}); };
                        const sender = a.addTrack(dest.stream.getAudioTracks()[0], dest.stream);
                        await a.setLocalDescription(await a.createOffer());
                        await b.setRemoteDescription(a.localDescription);
                        await b.setLocalDescription(await b.createAnswer());
                        await a.setRemoteDescription(b.localDescription);
                        const get = RTCRtpSender.prototype.getParameters;
                        const set = RTCRtpSender.prototype.setParameters;
                        let reads = 0, writes = 0;
                        RTCRtpSender.prototype.getParameters = function(...args) {
                            reads++; return get.apply(this, args);
                        };
                        RTCRtpSender.prototype.setParameters = function(...args) {
                            writes++; return set.apply(this, args);
                        };
                        const trace = new Function(hook + "\\nreturn () => ({churnTrace,churnTraceDropped});")();
                        const params = sender.getParameters();
                        params.encodings[0].maxBitrate = 16000;
                        await sender.setParameters(params);
                        const counts = {reads, writes};
                        const current = sender.getParameters().encodings[0].maxBitrate;
                        return {counts, current, trace: trace()};
                    } finally {
                        a.close(); b.close(); source.stop(); await ctx.close();
                    }
                }
            """, hook)
        finally:
            browser.close()
    assert result["counts"] == {"reads": 1, "writes": 1}, result
    assert result["current"] == 16000, result
    assert result["trace"]["churnTraceDropped"] == 0, result
    assert len(result["trace"]["churnTrace"]) == 1, result
    assert result["trace"]["churnTrace"][0]["after"][0]["maxBitrate"] == 16000, result
    print("Actual Chromium transaction preserved: one read, one write, 16000 bps read-back")


if __name__ == "__main__":
    main()
