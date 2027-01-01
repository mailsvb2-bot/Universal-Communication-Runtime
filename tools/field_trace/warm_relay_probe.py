"""Bounded stock-browser relay capability probe; not UCR media acceptance."""
import argparse
import contextlib
import http.server
import json
from pathlib import Path
import shutil
import threading

HERE = Path(__file__).resolve().parent
STATIC = HERE.parents[1] / "crates/ucr-realtime-web/static"
LOCAL_ASSETS = {
    "/endpoint-wasm/ucr_endpoint_wasm.js": "text/javascript",
    "/endpoint-wasm/ucr_endpoint_wasm_bg.wasm": "application/wasm",
    "/endpoint-media/reference_browser_media_installer.js": "text/javascript",
}
STATES = {"gather-timeout", "connect-timeout", "no-baseline-progress", "baseline-connected", "setup-failed"}
ENDPOINT_FIELDS = {"relayCandidates", "relayErrors", "knownLocalRelayServers", "activeRelayOwner", "relaySelected",
                   "alternatePairs", "alternateSucceededWithResponse", "alternateNominated", "received"}


def validate(rows):
    if not isinstance(rows, list) or len(rows) != 2:
        raise ValueError("probe requires two typed endpoints")
    for row in rows:
        if set(row) != ENDPOINT_FIELDS or type(row["relaySelected"]) is not bool:
            raise ValueError("unrecognized endpoint observation")
        owner = row["activeRelayOwner"]
        if owner is not None and (type(owner) is not int or owner not in (0, 1)):
            raise ValueError("unrecognized relay owner")
        if any(type(row[key]) is not int or not 0 <= row[key] <= 100000 for key in ENDPOINT_FIELDS - {"relaySelected", "activeRelayOwner"}):
            raise ValueError("invalid endpoint counter")
        if (row["knownLocalRelayServers"] > 2 or
                row["alternateSucceededWithResponse"] > row["alternatePairs"] or
                row["alternateNominated"] > row["alternatePairs"]):
            raise ValueError("inconsistent endpoint counters")
    return rows


def classify_warm(baseline):
    if set(baseline) != {"state", "endpoints"} or baseline["state"] not in STATES:
        raise ValueError("unknown baseline result")
    endpoints = validate(baseline["endpoints"])
    if baseline["state"] != "baseline-connected":
        return "baseline-unavailable"
    if not all(row["relaySelected"] and row["activeRelayOwner"] is not None and row["received"] >= 10 for row in endpoints):
        return "relay-owner-unproved"
    if not all(row["knownLocalRelayServers"] == 2 and row["alternateSucceededWithResponse"] > 0 for row in endpoints):
        return "alternate-unproved"
    return "alternate-valid-pair-observed"


class QuietPage(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        # Only the three already verified exact CI build assets are served.
        if self.path == "/":
            data = b"<!doctype html><title>Loopback capability probe</title>"
            content_type = "text/html"
        elif self.path in LOCAL_ASSETS:
            data = (STATIC / self.path[1:]).read_bytes()
            content_type = LOCAL_ASSETS[self.path]
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def attempt(browser, origin):
    from tools.rtp_turn_handover import relay, browser_turn_url
    with contextlib.ExitStack() as stack:
        allocations = [stack.enter_context(contextlib.ExitStack()) for _ in range(2)]
        servers = []
        for i, alloc in enumerate(allocations):
            port, secret = alloc.enter_context(relay(20+i))
            servers.append({"urls": browser_turn_url(port, "udp"), "username": "test", "credential": secret})
        page = browser.new_page()
        stack.callback(page.close)
        page.route("**/*", lambda route: route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
        page.goto(origin+"/")
        script = HERE.joinpath("warm_relay_probe.js").read_text(encoding="utf-8")
        baseline = page.evaluate(script, servers)
        capability = classify_warm(baseline)
        output = {"baseline": baseline, "capability": capability, "cut": None}
        if capability == "alternate-valid-pair-observed":
            # This proves only local relay-process separation, not independent
            # Wi-Fi/mobile interfaces or an authenticated UCR media journey.
            cut = baseline["endpoints"][0]["activeRelayOwner"]
            page.evaluate("()=>ucrWarmProbe.beginCut()")
            allocations[cut].close()
            closed = validate(page.evaluate("()=>ucrWarmProbe.sample()"))
            page.wait_for_timeout(3000)
            final = validate(page.evaluate("()=>ucrWarmProbe.sample()"))
            gaps = page.evaluate("()=>ucrWarmProbe.finishCut()")
            if not isinstance(gaps, list) or len(gaps) != 2 or any(type(x) is not int or not 0 <= x <= 60000 for x in gaps):
                raise ValueError("invalid sampled probe duration")
            progress = all(a["received"] > b["received"] for a,b in zip(final,closed,strict=True))
            switched = all(row["relaySelected"] and row["activeRelayOwner"] == 1-cut for row in final)
            output["cut"] = {"retiredRelayOwner": cut, "endpoints": final, "observedDataGapMs": gaps, "receivedAtRelayRetirement": [r["received"] for r in closed],
                             "alternateSelectedWithProgress": switched and progress}
        page.evaluate("()=>ucrWarmProbe.stop()")
        return output


def classify_dual(baselines):
    if set(baselines) != {"primary", "standby"}:
        raise ValueError("two independent baselines required")
    live = []
    for baseline in baselines.values():
        if set(baseline) != {"state", "endpoints"} or baseline["state"] not in STATES:
            raise ValueError("unknown dual baseline")
        rows = validate(baseline["endpoints"])
        live.append(baseline["state"] == "baseline-connected" and all(
            row["relaySelected"] and row["activeRelayOwner"] == 0
            and row["knownLocalRelayServers"] == 1 and row["received"] >= 10 for row in rows))
    return all(live)


def validate_cut_summary(summary):
    if set(summary) != {"cutToSelectionMs", "selectionToFirstMs", "logicalGapMs", "selectedCount"}:
        raise ValueError("invalid dual cut summary")
    scalar = summary["cutToSelectionMs"]
    first, gaps, count = (summary[k] for k in ("selectionToFirstMs", "logicalGapMs", "selectedCount"))
    if (type(scalar) is not int or not 0 <= scalar <= 60000 or
            any(not isinstance(v, list) or len(v) != 2 for v in (first, gaps, count)) or
            any(v is not None and (type(v) is not int or not 0 <= v <= 60000) for v in first) or
            any(type(v) is not int or not 0 <= v <= 60000 for v in gaps) or
            any(type(v) is not int or not 0 <= v <= 100000 for v in count)):
        raise ValueError("invalid dual cut measurements")
    if any(g < scalar + f - 2 for g, f in zip(gaps, first, strict=True) if f is not None):
        raise ValueError("logical gap contradicts explicit cut/selection times")
    return first, gaps, count


def dual_cut_report(samples, summary):
    if len(samples) != 5 or any(not isinstance(sample, list) or len(sample) != 2 for sample in samples):
        raise ValueError("five two-route observations required")
    initial, before, closed, drained, after = [[validate(rows) for rows in sample] for sample in samples]
    first, gaps, count = validate_cut_summary(summary)
    def progressed(current, previous):
        return all(a["received"] > b["received"] for a,b in zip(current,previous,strict=True))
    def live(rows):
        return all(r["relaySelected"] and r["activeRelayOwner"] == 0 and
                   r["knownLocalRelayServers"] == 1 for r in rows)
    both_preflight = all(live(before[i]) and progressed(before[i],initial[i]) for i in range(2))
    primary_stopped = all(a["received"] == b["received"] for a,b in zip(after[0],drained[0],strict=True))
    secondary_live = live(before[1]) and live(after[1]) and progressed(after[1],closed[1])
    observed = both_preflight and primary_stopped and secondary_live and all(v is not None for v in first) and all(v > 0 for v in count)
    return {**summary,"simultaneousPreflight":both_preflight,"primaryStoppedAfterDrain":primary_stopped,"standbyProgress":secondary_live,
            "explicitSelectorObserved":observed,"under500MsObserved":observed and max(gaps)<500}


def dual_attempt(browser, origin):
    from tools.rtp_turn_handover import relay, browser_turn_url
    with contextlib.ExitStack() as stack:
        allocations = [stack.enter_context(contextlib.ExitStack()) for _ in range(2)]
        servers = []
        for i, alloc in enumerate(allocations):
            port, secret = alloc.enter_context(relay(24+i))
            servers.append({"urls":browser_turn_url(port,"udp"),"username":"test","credential":secret})
        page = browser.new_page()
        stack.callback(page.close)
        page.route("**/*",lambda route:route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
        page.goto(origin+"/")
        probe=HERE.joinpath("warm_relay_probe.js").read_text(encoding="utf-8")
        factory=HERE.joinpath("dual_warm_relay_probe.js").read_text(encoding="utf-8")
        page.evaluate("()=>{globalThis.ucrDualProbe=("+factory+")("+probe+")}")
        baselines=page.evaluate("servers=>ucrDualProbe.setup(servers)",servers)
        both_live=classify_dual(baselines)
        output={"baseline":baselines,"bothLive":both_live,"cut":None}
        if both_live:
            initial=page.evaluate("()=>ucrDualProbe.sample()")
            page.wait_for_timeout(300)
            before=page.evaluate("()=>ucrDualProbe.sample()")
            page.evaluate("()=>ucrDualProbe.beginCut()")
            allocations[0].close()
            page.evaluate("()=>ucrDualProbe.selectStandby()")
            closed=page.evaluate("()=>ucrDualProbe.sample()")
            page.wait_for_timeout(500)
            drained=page.evaluate("()=>ucrDualProbe.sample()")
            page.wait_for_timeout(1500)
            after=page.evaluate("()=>ucrDualProbe.sample()")
            summary=page.evaluate("()=>ucrDualProbe.finish()")
            output["cut"]=dual_cut_report([initial,before,closed,drained,after],summary)
        page.evaluate("()=>ucrDualProbe.stop()")
        return output


MEDIA_COUNTS = {"audioSamples","audioPackets","videoPackets","decoded","painted","sealed","opened"}
MEDIA_FLAGS = {"audioEnergy","audioPlaying","decodedAudioSignal","outputMuted","opus","vp8","relaySelected"}


def validate_media(sample):
    if not isinstance(sample, dict) or set(sample) != MEDIA_COUNTS | MEDIA_FLAGS:
        raise ValueError("unrecognized RTP probe fields")
    if any(type(sample[n]) is not int or not 0 <= sample[n] <= 100000000 for n in MEDIA_COUNTS):
        raise ValueError("invalid RTP probe counter")
    if any(type(sample[n]) is not bool for n in MEDIA_FLAGS):
        raise ValueError("invalid RTP probe flag")
    return sample


def media_live(sample):
    return all(sample[n] for n in MEDIA_FLAGS - {"audioEnergy","outputMuted"}) and all(sample[n] > 0 for n in MEDIA_COUNTS)


def media_progress(current, previous):
    return all(current[n] > previous[n] for n in MEDIA_COUNTS)


def classify_media(baselines):
    if set(baselines) != {"primary","standby"}:
        raise ValueError("two media baselines required")
    live = []
    for name,row in baselines.items():
        if set(row) != {"state","sample"} or row["state"] not in STATES:
            raise ValueError("unknown RTP baseline state")
        sample = validate_media(row["sample"])
        live.append(row["state"] == "baseline-connected" and media_live(sample) and
                    sample["outputMuted"] == (name == "standby") and
                    (sample["audioEnergy"] if name == "primary" else True))
    return all(live)


def media_cut_report(samples, summary):
    if len(samples) != 5 or any(not isinstance(s,list) or len(s)!=2 for s in samples):
        raise ValueError("five two-RTP-route observations required")
    initial,before,closed,drained,after=[[validate_media(row) for row in sample] for sample in samples]
    first,gaps,count=validate_cut_summary(summary)
    simultaneous=(all(media_live(before[i]) and media_progress(before[i],initial[i]) for i in range(2))
                  and before[0]["audioEnergy"] and not before[0]["outputMuted"] and before[1]["outputMuted"])
    retired_stopped=all(after[0][n]==drained[0][n] for n in ("audioPackets","videoPackets"))
    standby_progress=(media_live(after[1]) and media_progress(after[1],closed[1]) and
                      after[1]["audioEnergy"] and not after[1]["outputMuted"] and after[0]["outputMuted"])
    selected_observed=simultaneous and retired_stopped and standby_progress and all(x is not None for x in first) and all(x>0 for x in count)
    return {**summary,"channels":["sampled_authenticated_audio_progress","rendered_video_callback"],
            "simultaneousPreflight":simultaneous,"primaryPacketsStoppedAfterDrain":retired_stopped,
            "standbyAuthenticatedAvProgress":standby_progress,"explicitSelectorObserved":selected_observed,
            "under500MsObserved":selected_observed and max(gaps)<500}


def media_attempt(browser, origin):
    from tools.rtp_turn_handover import relay, browser_turn_url
    with contextlib.ExitStack() as stack:
        allocations=[stack.enter_context(contextlib.ExitStack()) for _ in range(2)]
        servers=[]
        for i,alloc in enumerate(allocations):
            port,secret=alloc.enter_context(relay(30+i))
            servers.append({"urls":browser_turn_url(port,"udp"),"username":"test","credential":secret})
        page=browser.new_page()
        stack.callback(page.close)
        page.route("**/*",lambda route:route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
        page.goto(origin+"/")
        factory=HERE.joinpath("dual_warm_relay_probe.js").read_text(encoding="utf-8")
        pair=HERE.joinpath("warm_media_pair.js").read_text(encoding="utf-8")
        page.evaluate("async()=>{globalThis.ucrWarmMedia=await ("+pair+")("+factory+")}")
        try:
            baselines=page.evaluate("servers=>ucrWarmMedia.setup(servers)",servers)
            both_live=classify_media(baselines)
            output={"baseline":baselines,"bothLive":both_live,"cut":None}
            if both_live:
                initial=page.evaluate("()=>ucrWarmMedia.sample()")
                page.wait_for_timeout(500)
                before=page.evaluate("()=>ucrWarmMedia.sample()")
                page.evaluate("()=>ucrWarmMedia.beginCut()")
                allocations[0].close()
                page.evaluate("()=>ucrWarmMedia.selectStandby()")
                closed=page.evaluate("()=>ucrWarmMedia.sample()")
                page.wait_for_timeout(750)
                drained=page.evaluate("()=>ucrWarmMedia.sample()")
                page.wait_for_timeout(1500)
                after=page.evaluate("()=>ucrWarmMedia.sample()")
                output["cut"]=media_cut_report([initial,before,closed,drained,after],page.evaluate("()=>ucrWarmMedia.finish()"))
            return output
        finally:
            page.evaluate("()=>ucrWarmMedia.stop()")


def main():
    from playwright.sync_api import sync_playwright
    from tools.rtp_turn_handover import LOCAL

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    with contextlib.ExitStack() as stack:
        server = stack.enter_context(http.server.ThreadingHTTPServer((LOCAL,0), QuietPage))
        threading.Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
        pw = stack.enter_context(sync_playwright())
        executable = shutil.which("chromium") or shutil.which("google-chrome")
        if not executable:
            raise RuntimeError("actual browser required")
        browser = pw.chromium.launch(executable_path=executable,headless=True,args=["--disable-background-timer-throttling","--disable-renderer-backgrounding","--autoplay-policy=no-user-gesture-required"])
        stack.callback(browser.close)
        origin = f"http://{LOCAL}:{server.server_port}"
        results = [attempt(browser,origin) for _ in range(3)]
        dual_results = [dual_attempt(browser,origin) for _ in range(3)]
        media_results = [media_attempt(browser,origin) for _ in range(3)]
    evidence = {"schema":"ucr-stock-browser-warm-relay-capability-v3","scope":"synthetic_local_capability_only",
                "physical_acceptance":False,"ucr_media_acceptance":False,"attempts":results,"dualAttempts":dual_results,"dualScope":"explicit_selector_two_loopback_peer_pairs_no_fault_detection",
                "mediaAttempts":media_results,"mediaScope":"synthetic_real_opus_vp8_shipped_transforms_ephemeral_OpenMLS_bridge_no_call_grant_or_fault_detector"}
    args.output.write_text(json.dumps(evidence,sort_keys=True),encoding="utf-8")
    print(json.dumps({"capabilities":[r["capability"] for r in results],"dualUnder500":[r["cut"]["under500MsObserved"] if r["cut"] else None for r in dual_results],"mediaUnder500":[r["cut"]["under500MsObserved"] if r["cut"] else None for r in media_results],"physical_acceptance":False}))


if __name__ == "__main__":
    main()
