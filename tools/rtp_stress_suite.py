"""Manual stress-test suite runner for UCR (PetrelLink) encrypted native RTP calls.

Reuses the local coturn relay, TLS fixture, static file server, and continuity
gates from tools/rtp_turn_handover.py without weakening any existing threshold:
  - audio_gap_ms <= 350
  - camera_gap_ms <= 500
  - audio_playout_ratio >= 0.8
  - OpenMLS E2EE authenticated frames > 0, clearPrefixMismatch == 0

All emitted JSON summaries are strictly content-free (numeric metrics only).
"""

import argparse
import contextlib
import functools
import http.server
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import time

try:
    from tools.rtp_stress_impairment import (
        BurstyLossAndBandwidthImpairment,
        IPV4_UDP_HEADER_BYTES,
        LOCAL,
        QueueBottleneckImpairment,
        VpnLikeImpairment,
        analyze_memory_trend,
        evaluate_control_churn,
        tcp_stress_link,
        udp_stress_link,
    )
except ImportError:
    from rtp_stress_impairment import (
        BurstyLossAndBandwidthImpairment,
        IPV4_UDP_HEADER_BYTES,
        LOCAL,
        QueueBottleneckImpairment,
        VpnLikeImpairment,
        analyze_memory_trend,
        evaluate_control_churn,
        tcp_stress_link,
        udp_stress_link,
    )


def _handover_mod():
    try:
        from tools import rtp_turn_handover as mod
    except ImportError:
        import rtp_turn_handover as mod
    return mod

HERE = Path(__file__).resolve().parent

SCENARIOS = (
    "soak",
    "metro-blackout",
    "route-flapping",
    "bursty-loss",
    "queue-bottleneck",
    "vpn-like",
    "conference",
    "weak-device",
)

# Existing non-negotiable continuity gates (never relaxed).
AUDIO_GAP_MAX_MS = 350.0
CAMERA_GAP_MAX_MS = 500.0
PLAYOUT_RATIO_MIN = 0.8
RECOVERY_DEADLINE_S = 12.0

# Deterministic 3-10s route-flapping switch intervals (>= 20 switches).
FLAP_INTERVALS_S = (3, 5, 4, 7, 3, 6, 8, 4, 5, 10, 3, 4, 6, 5, 3, 8, 4, 7, 5, 6)

# Metro blackout durations in seconds.
METRO_BLACKOUT_DURATIONS_S = (5, 15, 30)


class StressSampleHistory:
    def __init__(self):
        self.cursor = None
        self.rows = []

    def poll(self, page):
        row = page.evaluate("(cursor) => window.stress.stats(cursor)", self.cursor)
        self.cursor = row["cursor"]
        self.rows.extend(row.get("samples", ()))
        if len(self.rows) > 1500:
            self.rows = self.rows[-1000:]
        return row



def _pump_pages(pages, duration_s, slice_ms=150):
    """Wait duration_s while dispatching Playwright sync callbacks.

    A bare time.sleep() does not run the sync Playwright event loop, so a
    page.expose_function callback such as signalLocal stays queued until the
    next Playwright call. While that callback is pending, browser restart
    signaling cannot complete and adaptNativeSender stays frozen behind
    restarting. Pumping with page.wait_for_timeout keeps the same wall-clock
    duration and lets those callbacks run.
    """
    deadline = time.monotonic() + float(duration_s)
    page = pages[0]
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        page.wait_for_timeout(max(1, min(int(slice_ms), int(remaining * 1000) or 1)))


def _wait_ready(pages, histories, deadline_s=20.0):
    end = time.monotonic() + deadline_s
    last = None
    while time.monotonic() < end:
        last = [h.poll(p) for p, h in zip(pages, histories)]
        if all(r["ready"] for r in last):
            return last
        _pump_pages(pages, 0.1)
    recs = [p.evaluate("() => window.stress.recoverySummary()") for p in pages]
    raise AssertionError(f"peers did not become ready within {deadline_s}s: {last} recovery={recs}")


def _wait_flowing(pages, histories, baseline, deadline_s=15.0):
    end = time.monotonic() + deadline_s
    last = baseline
    mod = _handover_mod()
    while time.monotonic() < end:
        last = [h.poll(p) for p, h in zip(pages, histories)]
        if all(mod.flowing(b, a) for b, a in zip(baseline, last)):
            return last
        _pump_pages(pages, 0.15)
    diag = []
    for idx, (p, b, a) in enumerate(zip(pages, baseline, last)):
        checks = {
            "sealedAudio_gt": (a.get("sealedAudio") or 0) > (b.get("sealedAudio") or 0),
            "openedAudio_gt": (a.get("openedAudio") or 0) > (b.get("openedAudio") or 0),
            "sealedVideo_gt": (a.get("sealedVideo") or 0) > (b.get("sealedVideo") or 0),
            "openedVideo_gt": (a.get("openedVideo") or 0) > (b.get("openedVideo") or 0),
            "audioSamples_gt": (a.get("audioSamples") or 0) > (b.get("audioSamples") or 0),
            "framesDecoded_gt": (a.get("framesDecoded") or 0) > (b.get("framesDecoded") or 0),
            "flowing": bool(mod.flowing(b, a)),
        }
        try:
            arb = p.evaluate("""() => {
              const h = window.__ucrNativeRtpHealth;
              return {
                path: h?.path ?? null,
                quality: h?.quality ? {target: h.quality.target, bwe: h.quality.bwe, audioCapBps: h.quality.audioCapBps, videoCapBps: h.quality.videoCapBps, arbiter: h.quality.cameraArbiter?.reason ?? null} : null,
                voice: h?.voice ? {ptime: h.voice.ptime, targetPtime: h.voice.targetPtime, targetReason: h.voice.targetReason, remoteLoss: h.voice.remoteLoss} : null,
              };
            }""")
        except Exception as exc:
            arb = {"error": str(exc)}
        diag.append({
            "peer": idx,
            "failed_checks": [k for k, v in checks.items() if not v],
            "baseline": {k: b.get(k) for k in ("ice", "dtls", "sealedAudio", "openedAudio", "sealedVideo", "openedVideo", "audioSamples", "framesDecoded")},
            "last": {k: a.get(k) for k in ("ice", "dtls", "sealedAudio", "openedAudio", "sealedVideo", "openedVideo", "audioSamples", "framesDecoded")},
            "arbiter": arb,
        })
    raise AssertionError(f"encrypted media did not flow within {deadline_s}s: diag={json.dumps(diag)}")


def _measure_window(pages, histories, attempt, duration_s, *, require_camera=True):
    """Collect a clean continuity window and evaluate existing hard gates."""
    for p in pages:
        p.evaluate("(a) => window.stress.beginMeasurement(a)", attempt)
    for h in histories:
        h.rows.clear()
        h.cursor = None
    start = time.monotonic()
    while time.monotonic() - start < duration_s:
        for p, h in zip(pages, histories):
            h.poll(p)
        _pump_pages(pages, 0.12)
    results = []
    for idx, h in enumerate(histories):
        path = h.rows[-1]["path"] if h.rows else 0
        c = _handover_mod().continuity(h.rows, attempt, path, window_ms=min(int(duration_s * 800), 3000))
        if c is None:
            results.append({
                "peer": idx,
                "passed": False,
                "audio_ok": False,
                "camera_ok": False,
                "error": "no-valid-continuity-window",
            })
        else:
            audio_ok = c["audio_gap_ms"] <= AUDIO_GAP_MAX_MS and c["audio_playout_ratio"] >= PLAYOUT_RATIO_MIN
            camera_ok = c["camera_gap_ms"] <= CAMERA_GAP_MAX_MS
            passed = bool(c["passed"]) if require_camera else bool(audio_ok)
            results.append({"peer": idx, **c, "audio_ok": audio_ok, "camera_ok": camera_ok, "passed": passed})
    return results


def _sample_cdp_resources(cdp_session, page):
    """Sample JS heap and CPU metrics via CDP (content-free numeric values)."""
    heap_bytes = None
    cpu_task_s = None
    cpu_script_s = None
    try:
        heap = cdp_session.send("Runtime.getHeapUsage")
        heap_bytes = int(heap.get("usedSize", 0))
    except Exception:
        snap = page.evaluate("() => window.stress.heapSnapshot()")
        heap_bytes = snap.get("usedJSHeapSize")
    try:
        metrics = cdp_session.send("Performance.getMetrics").get("metrics", [])
        by_name = {m["name"]: m["value"] for m in metrics}
        cpu_task_s = by_name.get("TaskDuration")
        cpu_script_s = by_name.get("ScriptDuration")
    except Exception:
        pass
    return {
        "heap_bytes": heap_bytes,
        "cpu_task_s": round(cpu_task_s, 4) if cpu_task_s is not None else None,
        "cpu_script_s": round(cpu_script_s, 4) if cpu_script_s is not None else None,
    }


def _evaluate_all_churn(pages, duration_s, *, steady_state):
    reports = []
    all_ok = True
    for idx, page in enumerate(pages):
        counters = page.evaluate("() => window.stress.churnCounters()")
        res = evaluate_control_churn(counters, duration_s, steady_state=steady_state)
        res["peer"] = idx
        reports.append(res)
        if not res["passed"]:
            all_ok = False
    return all_ok, reports


def _collect_recovery_summaries(pages):
    return [page.evaluate("() => window.stress.recoverySummary()") for page in pages]


def _setup_pair(pages, idx_a, idx_b, packages):
    welcome = pages[idx_a].evaluate(
        "([pack, remote]) => window.stress.invite(pack, remote)",
        [packages[idx_b], idx_b],
    )
    key_a = pages[idx_a].evaluate("([w, j]) => window.stress.bind(w, j)", [welcome, False])
    key_b = pages[idx_b].evaluate("([w, j]) => window.stress.bind(w, j)", [welcome, True])
    pages[idx_a].evaluate("(k) => window.stress.connect(k)", key_b)
    pages[idx_b].evaluate("(k) => window.stress.connect(k)", key_a)


def _emit_stress_summary(summary, output_path):
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"stress_summary": summary}), file=sys.stderr, flush=True)


@contextlib.contextmanager
def _preserve_failure_evidence(pages, summary, started_wall, output_path):
    """Emit bounded diagnostics on a failed sampler before browser teardown.

    Do not swallow the original error or mark missing evidence as green.
    """
    try:
        yield
    except Exception as exc:
        summary["passed"] = False
        kind = "peer-retired-during-sampling" if "stress peer retired during sampling" in str(exc) else "scenario-exception"
        summary["violations"].append(kind)
        summary["duration_s"] = round(time.monotonic() - started_wall, 2)
        evidence = []
        for idx, page in enumerate(pages):
            try:
                obj = page.evaluate("""() => ({
                    recovery: window.stress.recoverySummary(),
                    controls: window.stress.churnCounters(),
                    trace: window.stress.churnTrace(),
                })""")
                evidence.append({"peer": idx, **obj})
            except Exception:
                evidence.append({"peer": idx, "available": False})
        summary["early_failure_evidence"] = evidence
        _emit_stress_summary(summary, output_path)
        raise


def run_scenario(scenario, *, soak_minutes=30.0, flap_count=20, conference_peers=4, output_path=None):
    if scenario not in SCENARIOS:
        raise ValueError(f"unknown scenario: {scenario}")
    if scenario == "conference":
        if conference_peers not in (4, 6, 8):
            raise ValueError("conference_peers must be 4, 6, or 8")
        peer_count = conference_peers
    else:
        peer_count = 2

    from playwright.sync_api import sync_playwright
    _ho = _handover_mod()
    QuietFiles = _ho.QuietFiles
    WEB = _ho.WEB
    browser_turn_url = _ho.browser_turn_url
    create_test_tls = _ho.create_test_tls
    relay = _ho.relay

    started_wall = time.monotonic()
    summary = {
        "scenario": scenario,
        "sha": os.getenv("GITHUB_SHA", "local"),
        "peer_count": peer_count,
        "passed": False,
        "gates": {
            "audio_gap_max_ms": AUDIO_GAP_MAX_MS,
            "camera_gap_max_ms": CAMERA_GAP_MAX_MS,
            "playout_ratio_min": PLAYOUT_RATIO_MIN,
            "recovery_deadline_s": RECOVERY_DEADLINE_S,
        },
        "details": {},
        "violations": [],
    }

    with contextlib.ExitStack() as stack:
        server_port, credential = stack.enter_context(relay(0))

        def signal(side, op, payload):
            request = dict(side=side, op=op, payload=payload, port=server_port, credential=credential)
            print(json.dumps(request), flush=True)
            return json.loads(sys.stdin.readline())

        pw = stack.enter_context(sync_playwright())
        executable = shutil.which("chromium") or shutil.which("google-chrome")
        if not executable:
            raise RuntimeError("neither chromium nor google-chrome found in PATH")

        browser_env = dict(os.environ)
        tls = None
        if scenario == "vpn-like":
            home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            tls = create_test_tls(home)
            browser_env |= {
                "HOME": str(home),
                "XDG_DATA_HOME": str(home / ".local/share"),
                "XDG_CONFIG_HOME": str(home / ".config"),
            }

        files = functools.partial(QuietFiles, directory=str(WEB))
        server = stack.enter_context(http.server.ThreadingHTTPServer((LOCAL, 0), files))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)

        chrome_args = [
            "--autoplay-policy=no-user-gesture-required",
            "--disable-background-timer-throttling",
            "--disable-renderer-backgrounding",
            "--enable-precise-memory-info",
        ]
        browser = pw.chromium.launch(
            executable_path=executable,
            headless=True,
            env=browser_env,
            args=chrome_args,
        )
        stack.callback(browser.close)

        origin = f"http://{LOCAL}:{server.server_port}"
        script = (HERE / "rtp_stress_harness.js").read_text(encoding="utf-8")

        pages = [browser.new_page() for _ in range(peer_count)]
        stack.enter_context(_preserve_failure_evidence(pages, summary, started_wall, output_path))
        cdp_sessions = []
        for p in pages:
            cdp = p.context.new_cdp_session(p)
            try:
                cdp.send("Performance.enable")
            except Exception:
                pass
            cdp_sessions.append(cdp)

        # Configure per-scenario relays & impairment proxies.
        blackout = threading.Event()
        bursty_imp = None
        queue_imp = None
        vpn_imp = None
        relay_allocs = [[] for _ in range(peer_count)]
        packages = []

        for side, page in enumerate(pages):
            peer_side = side + 1 if side % 2 == 0 else side - 1
            pair_id = side // 2
            urls = []
            protocols = []

            if scenario == "route-flapping":
                # 2 alternating UDP relays cycled across >=20 switches.
                n_relays = (flap_count + 1) if side == 0 else 1
                protocols = ["udp"] * n_relays
                for n in range(n_relays):
                    alloc = stack.enter_context(contextlib.ExitStack())
                    port, pwd = alloc.enter_context(relay((1 + n) if side == 0 else (2 + flap_count)))
                    relay_allocs[side].append(alloc)
                    urls.append(dict(urls=browser_turn_url(port, "udp"), username="test", credential=pwd))
            elif scenario == "metro-blackout":
                protocols = ["tcp"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side))
                if side == 0:
                    port = tcp_stress_link(alloc, port, blackout=blackout)
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "tcp"), username="test", credential=pwd))
            elif scenario == "bursty-loss":
                protocols = ["udp"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side))
                if side == 0:
                    bursty_imp = BurstyLossAndBandwidthImpairment(
                        burst_rate_per_s=0.85,
                        min_burst_ms=100.0,
                        max_burst_ms=250.0,
                        rtt_ms=60,
                        collapse_bps=30_000,
                        collapse_duration_s=20.0,
                    )
                    port = alloc.enter_context(udp_stress_link(port, impairment=bursty_imp))
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "udp"), username="test", credential=pwd))
            elif scenario == "queue-bottleneck":
                protocols = ["udp"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side))
                if side == 0:
                    queue_imp = QueueBottleneckImpairment(
                        rate_bps=None,
                        max_queue_ms=600.0,
                        base_rtt_ms=40.0,
                        transport_overhead_bytes=IPV4_UDP_HEADER_BYTES,
                    )
                    port = alloc.enter_context(udp_stress_link(port, impairment=queue_imp))
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "udp"), username="test", credential=pwd))
            elif scenario == "vpn-like":
                protocols = ["tls"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side, tls=tls))
                if side == 0:
                    vpn_imp = VpnLikeImpairment(max_mtu_bytes=1200, base_rtt_ms=80, jitter_ms=20)
                    port = tcp_stress_link(alloc, port, impairment=vpn_imp)
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "tls"), username="test", credential=pwd))
            elif scenario == "conference":
                protocols = ["udp"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side))
                if side == 0:
                    bursty_imp = BurstyLossAndBandwidthImpairment(
                        burst_rate_per_s=1.0,
                        min_burst_ms=100.0,
                        max_burst_ms=250.0,
                        rtt_ms=180,
                        collapse_bps=30_000,
                        collapse_duration_s=15.0,
                    )
                    port = alloc.enter_context(udp_stress_link(port, impairment=bursty_imp))
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "udp"), username="test", credential=pwd))
            else:
                # soak, weak-device
                protocols = ["udp"]
                alloc = stack.enter_context(contextlib.ExitStack())
                port, pwd = alloc.enter_context(relay(1 + side))
                relay_allocs[side].append(alloc)
                urls.append(dict(urls=browser_turn_url(port, "udp"), username="test", credential=pwd))

            page.route(
                "**/*",
                lambda route: route.continue_() if route.request.url.startswith(origin + "/") else route.abort(),
            )
            page.on("pageerror", lambda e: print(f"[page {side} pageerror] {e}", file=sys.stderr, flush=True))
            page.on("console", lambda m: print(f"[page {side} console.{m.type}] {m.text}", file=sys.stderr, flush=True) if m.type in ("error", "warning") else None)
            page.goto(origin + "/client.html")
            page.expose_function("signalLocal", signal)
            pkg = page.evaluate(
                script,
                dict(
                    side=side,
                    peerSide=peer_side,
                    relays=urls,
                    expectedRelays=protocols,
                    groupId=f"fp-mg-stress-{pair_id}",
                    callId=f"fp-m-stress-{pair_id}",
                ),
            )
            packages.append(pkg)

        for pair_idx in range(0, peer_count, 2):
            _setup_pair(pages, pair_idx, pair_idx + 1, packages)

        histories = [StressSampleHistory() for _ in pages]
        baseline = _wait_ready(pages, histories, deadline_s=25.0)
        _wait_flowing(pages, histories, baseline, deadline_s=15.0)

        # Reset churn counters after initial call setup so steady-state / scenario
        # churn is measured cleanly over the stress phase itself.
        for p in pages:
            p.evaluate("() => window.stress.resetChurnCounters()")
        scenario_start = time.monotonic()

        # ------------------------------------------------------------------
        # Scenario execution
        # ------------------------------------------------------------------
        if scenario == "soak":
            total_s = max(float(soak_minutes) * 60.0, 20.0)
            heap_samples = [[] for _ in pages]
            periodic = []
            attempt = 1
            while time.monotonic() - scenario_start < total_s:
                t_rel = round(time.monotonic() - scenario_start, 2)
                window_res = _measure_window(pages, histories, attempt, 10.0, require_camera=True)
                attempt += 1
                res_snap = []
                for idx, (p, cdp) in enumerate(zip(pages, cdp_sessions)):
                    r = _sample_cdp_resources(cdp, p)
                    heap_samples[idx].append({"t_s": t_rel, "heap_bytes": r["heap_bytes"]})
                    churn = p.evaluate("() => window.stress.churnCounters()")
                    last_row = histories[idx].rows[-1] if histories[idx].rows else {}
                    res_snap.append({
                        "peer": idx,
                        **r,
                        "key_encoded": last_row.get("keyEncoded"),
                        "set_parameters_calls": churn.get("setParametersCalls") if churn else None,
                    })
                periodic.append({"t_s": t_rel, "continuity": window_res, "resources": res_snap})
                for w in window_res:
                    if not w["passed"]:
                        summary["violations"].append(
                            f"soak t={t_rel}s peer={w['peer']} continuity failed: "
                            f"audio_gap={w.get('audio_gap_ms')} camera_gap={w.get('camera_gap_ms')} "
                            f"ratio={w.get('audio_playout_ratio')}"
                        )

            mem_analyses = [analyze_memory_trend(s) for s in heap_samples]
            for idx, m in enumerate(mem_analyses):
                if not m["passed"]:
                    summary["violations"].append(f"soak peer={idx} memory: {m['violations']}")
            summary["details"] = {
                "soak_minutes": soak_minutes,
                "windows_measured": len(periodic),
                "memory_analysis": mem_analyses,
                "samples_tail": periodic[-6:],
            }

        elif scenario == "metro-blackout":
            phase_results = []
            attempt = 1
            for dur_s in METRO_BLACKOUT_DURATIONS_S:
                blackout.set()
                _pump_pages(pages, dur_s)
                blackout.clear()
                restore_t = time.monotonic()
                # Trigger network-change hint and wait for audio recovery within deadline.
                pages[0].evaluate("() => window.stress.notify()")
                pre_rows = [h.poll(p) for p, h in zip(pages, histories)]
                recovered_at = None
                while time.monotonic() - restore_t < RECOVERY_DEADLINE_S:
                    cur = [h.poll(p) for p, h in zip(pages, histories)]
                    if all(a["openedAudio"] > b["openedAudio"] and a["played"] > b["played"]
                           for b, a in zip(pre_rows, cur)):
                        recovered_at = round(time.monotonic() - restore_t, 3)
                        break
                    _pump_pages(pages, 0.15)
                if recovered_at is None:
                    summary["violations"].append(
                        f"metro-blackout {dur_s}s: audio did not resume within {RECOVERY_DEADLINE_S}s"
                    )
                win = _measure_window(pages, histories, attempt, 5.0, require_camera=False)
                attempt += 1
                for w in win:
                    if not w["passed"]:
                        summary["violations"].append(
                            f"metro-blackout {dur_s}s peer={w['peer']} post-restore audio gate failed: {w}"
                        )
                phase_results.append({
                    "blackout_s": dur_s,
                    "audio_resume_s": recovered_at,
                    "post_restore_continuity": win,
                })
            summary["details"] = {"phases": phase_results}

        elif scenario == "route-flapping":
            switches = []
            attempt = 1
            intervals = [FLAP_INTERVALS_S[i % len(FLAP_INTERVALS_S)] for i in range(flap_count)]
            for idx_sw, hold_s in enumerate(intervals):
                pages[0].evaluate("() => window.stress.switchRelay()")
                # Retire previous relay allocation to force real ICE path switch.
                relay_allocs[0][idx_sw].close()
                pages[0].evaluate("() => window.stress.notify()")
                _pump_pages(pages, hold_s)
                row0 = histories[0].poll(pages[0])
                row1 = histories[1].poll(pages[1])
                switches.append({
                    "switch": idx_sw + 1,
                    "hold_s": hold_s,
                    "peer0_ice": row0["ice"],
                    "peer0_rebuilds": row0["peerRebuilds"],
                    "peer1_rebuilds": row1["peerRebuilds"],
                })
            win = _measure_window(pages, histories, attempt, 5.0, require_camera=False)
            for w in win:
                if not w["passed"]:
                    summary["violations"].append(f"route-flapping peer={w['peer']} audio gate failed: {w}")
            summary["details"] = {"flap_count": flap_count, "switches": switches, "final_continuity": win}

        elif scenario == "bursty-loss":
            # Phase 1: Bursty loss active, trigger 20s 30 kbps bandwidth collapse.
            bursty_imp.start_collapse()
            collapse_win = _measure_window(pages, histories, 1, 20.0, require_camera=False)
            bursty_imp.stop_collapse(stop_bursts=True)
            # Use canonical RECOVERY_DEADLINE_S (12.0s) before verifying full A/V recovery (500ms camera gate).
            _pump_pages(pages, RECOVERY_DEADLINE_S)
            recovery_win = _measure_window(pages, histories, 2, 6.0, require_camera=True)
            for w in collapse_win:
                if not w["audio_ok"]:
                    summary["violations"].append(f"bursty-loss collapse peer={w['peer']} audio failed: {w}")
            for w in recovery_win:
                if not w["passed"]:
                    summary["violations"].append(f"bursty-loss recovery peer={w['peer']} A/V failed: {w}")
            summary["details"] = {
                "impairment": bursty_imp.evidence(),
                "collapse_window": collapse_win,
                "recovery_window": recovery_win,
            }

        elif scenario == "queue-bottleneck":
            # Phase 1: 64 kbps all-packet bottleneck with 1000 ms drop-tail buffer (bufferbloat).
            # Full IPv4+UDP (+28 B) wire metering across RTP, RTCP, and STUN.
            p1_start = time.monotonic()
            queue_imp.set_rate_bps(64_000, max_queue_ms=1000.0, now=p1_start)
            phase1_win = _measure_window(pages, histories, 1, 20.0, require_camera=False)
            p1_end = time.monotonic()
            p1_queue = queue_imp.phase_queue_stats(p1_start, p1_end)

            # Phase 2: Uncap and verify full A/V recovery within RECOVERY_DEADLINE_S.
            queue_imp.set_rate_bps(None)
            _pump_pages(pages, RECOVERY_DEADLINE_S)
            recovery_win = _measure_window(pages, histories, 2, 6.0, require_camera=True)

            for w in phase1_win:
                if not w.get("audio_ok"):
                    summary["violations"].append(f"queue-bottleneck 64k peer={w['peer']} audio failed: {w}")
            for w in recovery_win:
                if not w["passed"]:
                    summary["violations"].append(f"queue-bottleneck recovery peer={w['peer']} A/V failed: {w}")
            # Verify the canonical controller drains the 1000 ms queue rather than staying pegged.
            for d, qs in enumerate(p1_queue):
                if qs["samples"] >= 10 and qs["tail_mean_ms"] > 600.0:
                    summary["violations"].append(
                        f"queue-bottleneck 64k dir={d} queue did not drain: tail_mean_ms={qs['tail_mean_ms']}"
                    )
            summary["details"] = {
                "impairment": queue_imp.evidence(),
                "phase1_64k_queue": p1_queue,
                "phase1_64k_window": phase1_win,
                "recovery_window": recovery_win,
            }

        elif scenario == "vpn-like":
            win = _measure_window(pages, histories, 1, 15.0, require_camera=True)
            for w in win:
                if not w["passed"]:
                    summary["violations"].append(f"vpn-like peer={w['peer']} continuity failed: {w}")
            summary["details"] = {
                "impairment": vpn_imp.evidence(),
                "continuity": win,
            }

        elif scenario == "conference":
            bursty_imp.start_collapse()
            win = _measure_window(pages, histories, 1, 15.0, require_camera=True)
            bursty_imp.stop_collapse()
            # Healthy participants are indices 2..peer_count-1 (not paired with impaired peer 0).
            healthy_results = [w for w in win if w["peer"] >= 2]
            for w in healthy_results:
                if not w["passed"]:
                    summary["violations"].append(
                        f"conference healthy peer={w['peer']} degraded by impaired peer 0: {w}"
                    )
            summary["details"] = {
                "impaired_peer": 0,
                "impairment": bursty_imp.evidence(),
                "all_peers_continuity": win,
                "healthy_peers_continuity": healthy_results,
            }

        elif scenario == "weak-device":
            cdp_sessions[0].send("Emulation.setCPUThrottlingRate", {"rate": 4})
            hidden_state = pages[0].evaluate("() => window.stress.setDocumentHidden(true)")
            hidden_win = _measure_window(pages, histories, 1, 15.0, require_camera=False)
            visible_state = pages[0].evaluate("() => window.stress.setDocumentHidden(false)")
            cdp_sessions[0].send("Emulation.setCPUThrottlingRate", {"rate": 1})
            _pump_pages(pages, 2.0)
            recovery_win = _measure_window(pages, histories, 2, 6.0, require_camera=True)
            for w in recovery_win:
                if not w["passed"]:
                    summary["violations"].append(f"weak-device recovery peer={w['peer']} A/V failed: {w}")
            summary["details"] = {
                "cpu_throttling_rate": 4,
                "hidden_state": hidden_state,
                "visible_state": visible_state,
                "hidden_window": hidden_win,
                "recovery_window": recovery_win,
            }

        # ------------------------------------------------------------------
        # Universal assertions across ALL scenarios:
        # 1. Zero unexpected RTCPeerConnection rebuilds.
        # 2. Control-churn guard (Scenario 8).
        # ------------------------------------------------------------------
        scenario_duration_s = max(time.monotonic() - scenario_start, 1.0)
        rec_summaries = _collect_recovery_summaries(pages)
        for idx, rec in enumerate(rec_summaries):
            if rec["peerRebuilds"] > 0 or rec["peerRebuildHistoryCount"] > 0:
                summary["violations"].append(
                    f"peer={idx} unexpected PeerConnection rebuild: {rec}"
                )

        churn_ok, churn_reports = _evaluate_all_churn(
            pages, scenario_duration_s, steady_state=(scenario == "soak")
        )
        if not churn_ok:
            for r in churn_reports:
                if not r["passed"]:
                    summary["violations"].append(f"control-churn peer={r['peer']}: {r['violations']}")

        summary["duration_s"] = round(time.monotonic() - started_wall, 2)
        summary["recovery_summaries"] = rec_summaries
        summary["control_churn"] = churn_reports
        # The test-only timeline is attached to failed cases, never to the
        # production client. The official churn limits remain unchanged.
        if not churn_ok or (scenario in ("queue-bottleneck", "route-flapping") and summary["violations"]):
            summary["control_churn_trace"] = [
                {"peer": idx, **page.evaluate("() => window.stress.churnTrace()")}
                for idx, page in enumerate(pages)
            ]
        summary["passed"] = len(summary["violations"]) == 0

        for p in pages:
            try:
                p.evaluate("() => window.stress.close()")
            except Exception:
                pass

    _emit_stress_summary(summary, output_path)
    if not summary["passed"]:
        raise SystemExit(1)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run a UCR manual stress-test scenario.")
    parser.add_argument("--scenario", default=os.getenv("UCR_STRESS_SCENARIO", "soak"), choices=SCENARIOS)
    parser.add_argument("--soak-minutes", type=float, default=float(os.getenv("UCR_STRESS_SOAK_MINUTES", "30")))
    parser.add_argument("--flap-count", type=int, default=int(os.getenv("UCR_STRESS_FLAP_COUNT", "20")))
    parser.add_argument("--conference-peers", type=int, default=int(os.getenv("UCR_STRESS_CONFERENCE_PEERS", "4")))
    parser.add_argument("--output", default=os.getenv("UCR_STRESS_OUTPUT", ""))
    args = parser.parse_args(argv)
    run_scenario(
        args.scenario,
        soak_minutes=args.soak_minutes,
        flap_count=args.flap_count,
        conference_peers=args.conference_peers,
        output_path=args.output or None,
    )


if __name__ == "__main__":
    main()
