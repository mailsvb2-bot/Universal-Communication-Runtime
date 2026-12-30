"""Run the complete, isolated diagnostic matrix; never retry a failed call."""
import argparse
from functools import partial
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from tools.rtp_qoe_evidence import fixture_trial
from tools.summarize_handover_slo import expected_profiles

BASE = {
    "tcp-default": {},
    "tcp-silent-uplink": {"SILENT_UPLINK": "1", "REPEAT_LOSS": "1"},
    "tcp-silent-downlink-140-1": {"RTT_MS": "140", "SILENT_DOWNLINK": "1"},
    "tcp-silent-downlink-140-2": {"RTT_MS": "140", "SILENT_DOWNLINK": "1"},
    "tcp-passive-long": {"PASSIVE_HANDOVER": "1", "LONG_HANDOVER": "1"},
    "udp-default": {"BROWSER_RELAY": "udp"},
    "tls-default": {"BROWSER_RELAY": "tls"},
    "udp-lost-sdp-reply": {"BROWSER_RELAY": "udp", "LOST_SDP_REPLY": "1"},
    "udp-https-isolation": {"BROWSER_RELAY": "udp", "HTTPS_ISOLATION": "1"},
}
VARIABLE = ("udp-variable-a", "udp-variable-b", "udp-variable-both")
RELAY_VARIABLE = ("relay-variable-a", "relay-variable-b", "relay-variable-both")
SHARDS = ("tcp", "relay", "udp-low", "udp-high", "variable")
COMMAND = ("cargo", "test", "--locked", "-p", "ucr-webrtc", "--features",
           "experimental-native-rtp,field-trace", "--test", "rtp_turn_handover", "--", "--ignored", "--nocapture")


def profiles():
    result = {}
    for label in expected_profiles(full=True):
        if label in BASE:
            values = BASE[label]
        else:
            match = re.fullmatch(r"udp-(1|3|5)-(40|100|180)-[12]", label)
            if not match:
                raise ValueError(f"unmapped canonical profile: {label}")
            values = {"BROWSER_RELAY": "udp", "RTP_LOSS_PCT": match[1], "RTT_MS": match[2]}
        result[label] = {"UCR_TEST_" + key: value for key, value in values.items()}
    for label in VARIABLE:
        result[label] = {"UCR_TEST_BROWSER_RELAY": "udp", "UCR_TEST_TRACE_NETWORK_SEQUENCE": label.removeprefix("udp-variable-")}
    for label in RELAY_VARIABLE:
        result[label] = {"UCR_TEST_BROWSER_RELAY": "udp", "UCR_TEST_TRACE_RELAY_SEQUENCE": label.removeprefix("relay-variable-")}
    return result


def group(label):
    if label in VARIABLE or label in RELAY_VARIABLE:
        return "variable"
    if label.startswith("tcp-"):
        return "tcp"
    if label in BASE:
        return "relay"
    return "udp-high" if label.startswith("udp-5-") else "udp-low"


def environment(parent, directory, values, sdk_dir=None, repair_audio=False):
    if type(repair_audio) is not bool:
        raise ValueError("explicit boolean speech repair variant required")
    env = {key: value for key, value in parent.items()
           if key not in ("UCR_FIXTURE_NATIVE_SDK_DIR", "UCR_NATIVE_TWCC_AUDIO_REPAIR") and not key.startswith(("UCR_TEST_", "UCR_FIXTURE_FIELD_TRACE_", "UCR_FIELD_TRACE_", "UCR_ENABLE_FIELD_TRACE_"))}
    env.update(values, UCR_ENABLE_FIELD_TRACE_TEST="1", UCR_NATIVE_TWCC_DIAGNOSTICS="1",
               UCR_NATIVE_TWCC_CURRENT_PROOF="1", UCR_FIXTURE_FIELD_TRACE_DIR=str(directory),
               UCR_FIELD_TRACE_FILE=str(directory / "sfu.tsv"),
               UCR_NATIVE_TWCC_AUDIO_REPAIR="1" if repair_audio else "0")
    if sdk_dir is not None:
        env["UCR_FIXTURE_NATIVE_SDK_DIR"] = str(sdk_dir)
    return env


def expected_switches(label):
    if label in ("udp-variable-a", "relay-variable-a"):
        return [[], [0], [0], [0]]
    if label in ("udp-variable-b", "relay-variable-b"):
        return [[], [1], [1], [1]]
    if label in ("udp-variable-both", "relay-variable-both"):
        return [[], [0, 1], [0, 1], [0, 1]]
    if label == "tcp-default":
        return [[], [0], [1], [0, 1]]
    if label in ("tcp-silent-uplink", "tls-default"):
        return [[], [0], [0]]
    if label == "tcp-passive-long":
        return [[], [0, 1]]
    return [[], [0]]


def marker_plan(label, turn):
    if label in RELAY_VARIABLE:
        return "relay-sequence-" + ("udp", "tcp", "tls", "udp")[turn], 0, 0
    if label in VARIABLE:
        sequence = ((0, 0), (1, 40), (3, 100), (0, 0)) if label.endswith("both") else ((0, 0), (3, 100), (5, 180), (0, 0))
        return "variable-network", *sequence[turn]
    env = profiles()[label]
    scenario = ("fixture-baseline" if turn == 0 else
                "silent-downlink" if "UCR_TEST_SILENT_DOWNLINK" in env else
                "silent-uplink" if "UCR_TEST_SILENT_UPLINK" in env else
                "lost-sdp-reply" if "UCR_TEST_LOST_SDP_REPLY" in env else
                "https-isolation" if "UCR_TEST_HTTPS_ISOLATION" in env else "relay-retire")
    return scenario, int(env.get("UCR_TEST_RTP_LOSS_PCT", "0")), int(env.get("UCR_TEST_RTT_MS", "0"))


def markers_complete(report, label):
    switches = expected_switches(label)
    extras = ("https-down", "https-up", "quiet-source")
    for side, key in enumerate(("browser_A", "browser_B")):
        fixture = [r for r in report[key]["scenario_markers"] if r.get("markerOrigin") == "fixture"]
        rows = [r for r in fixture if r.get("scenario") not in extras]
        expected = []
        for turn, changed in enumerate(switches):
            affected = side in changed
            scenario, loss, rtt = marker_plan(label, turn)
            stages = ("before", "after", "verified") if affected else ("before", "verified")
            expected.extend((turn, stage, affected, scenario, loss, rtt) for stage in stages)
        actual = [(r.get("turn"), r.get("stage"), r.get("affected"), r.get("scenario"),
                   r.get("configuredLossPct"), r.get("configuredRttMs")) for r in rows]
        if actual != expected:
            return False
        expected_extras = (
            [("https-down", "before"), ("https-down", "after"), ("https-up", "before"), ("https-up", "after")]
            if label == "udp-https-isolation" else [("quiet-source", "before"), ("quiet-source", "after")]
            if label == "udp-default" and side == 0 else [])
        if [(r.get("scenario"), r.get("stage")) for r in fixture if r.get("scenario") in extras] != expected_extras:
            return False
    return True


# Preserve bounded, anonymous causal observations alongside measured gaps.
# These are observations only, not inferred network causes or media success.
CAMERA_DECISIONS = {"allow", "drop", "hold", "return"}
CAMERA_VETOES = {"route-owner", "camera-owner", "decision-context", "local-speech",
                 "remote-speech", "motion-sample", "wire-reserve", "return-window"}
CAMERA_REASONS = CAMERA_VETOES | {"base-picture", "tier", "base-veto", "speech-recovery",
                                "speech-starved", "hold-loss-boundary", "hold-receive-interruption",
                                "hold-constrained-continuity", "hold-verified-gap", "hold-verified-receipt-gap",
                                "hold-wire-dip", "resume-floor", "return-constrained-floor"}


def bounded_number(value, upper=3600000):
    return value if type(value) in (int, float) and 0 <= value <= upper and math.isfinite(value) else None


def bounded_counts(value, received, sent):
    if not isinstance(value, dict):
        return None
    r, n = value.get(received), value.get(sent)
    if type(r) is int and type(n) is int and 0 <= r <= n <= 100000:
        return {"received": r, "sent": n}
    return None


def camera_failure_observations(item):
    # The fixture already bounds history; enforce independent export limits.
    admissions, packets = [], []
    raw_admission, raw_camera = item.get("admission"), item.get("camera")
    for row in raw_admission[-40:] if isinstance(raw_admission, list) else ():
        if not isinstance(row, dict):
            continue
        age = bounded_number(row.get("end_ms_ago"), 30000)
        cap = bounded_number(row.get("cap"), 100000000)
        recovery = row.get("recovery")
        if age is None:
            continue
        recovery = recovery if isinstance(recovery, dict) else {}
        arbiter = recovery.get("arbiter")
        arbiter = arbiter if isinstance(arbiter, dict) else {}
        action, reason, veto = (arbiter.get(k) for k in ("action", "reason", "baseVeto"))
        safe = {"end_ms_ago": age}
        if cap is not None:
            safe["cap_bps"] = cap
        for key, value, allowed in (("action", action, CAMERA_DECISIONS),
                                    ("reason", reason, CAMERA_REASONS),
                                    ("veto", veto, CAMERA_VETOES)):
            if isinstance(value, str) and value in allowed:
                safe[key] = value
        for key, name, upper in (("audioLoss", "remote_audio_loss", 1),
                                 ("videoLoss", "remote_video_loss", 1),
                                 ("concealed", "concealed_pct", 100),
                                 ("bwe", "bwe_bps", 100000000)):
            value = bounded_number(row.get(key), upper)
            if value is not None:
                safe[name] = value
        for key in ("queue", "playout"):
            if type(row.get(key)) is bool:
                safe[key] = row[key]
        for key, name in (("publisherMotion", "publisher"), ("motionSample", "short_publisher")):
            sample = bounded_counts(recovery.get(key), "received", "sent")
            if sample and sample["sent"] > 0:
                sample_age = bounded_number(recovery[key].get("ageMs"), 30000)
                if sample_age is not None:
                    sample["age_ms"] = sample_age
                safe[name] = sample
        admissions.append(safe)
    for row in raw_camera[-40:] if isinstance(raw_camera, list) else ():
        if not isinstance(row, dict):
            continue
        age = bounded_number(row.get("end_ms_ago"), 30000)
        if age is None:
            continue
        safe = {"end_ms_ago": age}
        for key in ("cap", "captured", "encoded", "sent", "received", "decoded", "retransmitted"):
            value = bounded_number(row.get(key), 100000000 if key == "cap" else 100000)
            if value is not None:
                safe[key] = value
        sampling = row.get("sampling")
        if isinstance(sampling, dict):
            for key, name in (("statsMs", "stats_ms"), ("collectMs", "collect_ms"),
                              ("schedulerLateMs", "scheduler_late_ms")):
                value = bounded_number(sampling.get(key), 30000)
                if value is not None:
                    safe[name] = value
        frames = row.get("frame_clock")
        if isinstance(frames, list):
            safe["presented_ms_ago"] = [value for frame in frames[-20:] if isinstance(frame, dict)
                                        and (value := bounded_number(frame.get("presented_ms_ago"), 30000)) is not None]
        if len(safe) > 1:
            packets.append(safe)
    return {"admission": admissions, "camera": packets} if admissions or packets else None


def numeric_failure(log):
    """Retain the exact failing measured gaps; never retain raw peer/log data."""
    prefixes = ("udp_camera_failure=", "media_continuity_failure=", "media_recovery_timeout=")
    for line in reversed(log.splitlines()):
        for prefix in prefixes:
            if prefix not in line:
                continue
            try:
                row, _ = json.JSONDecoder().raw_decode(line.split(prefix, 1)[1])
                turn = row.get("turn")
                if type(turn) is not int or not 0 <= turn <= 1000:
                    continue
                directions = []
                raw_directions = row.get("directions")
                if not isinstance(raw_directions, list) or len(raw_directions) > 2:
                    continue
                seen = set()
                for item in raw_directions:
                    if not isinstance(item, dict):
                        continue
                    endpoint, proof = item.get("endpoint"), item.get("continuity")
                    if type(endpoint) is not int or endpoint not in (0, 1) or endpoint in seen:
                        continue
                    seen.add(endpoint)
                    safe = {"endpoint": endpoint}
                    if not isinstance(proof, dict):
                        safe["continuity_present"] = False
                        proof = {}
                    for key in ("audio_gap_ms", "camera_gap_ms", "audio_playout_ratio"):
                        value = proof.get(key)
                        if bounded_number(value, 1 if key == "audio_playout_ratio" else 3600000) is not None:
                            safe[key] = value
                    observations = camera_failure_observations(item)
                    if observations:
                        safe["observations"] = observations
                    if len(safe) > 1:
                        directions.append(safe)
                return {"turn": turn, "kind": prefix.removesuffix("="), "directions": directions}
            except (ValueError, TypeError, AttributeError):
                continue
    return None


def fixture_failure_detail(log, qoe):
    """Bounded diagnostic class and repository line only, never raw errors."""
    classes = ("AssertionError", "TimeoutError", "RuntimeError", "OSError",
               "ConnectionRefusedError", "BrokenPipeError", "ValueError",
               "CalledProcessError", "TargetClosedError", "TimeoutExpired",
               "FileNotFoundError", "Error")
    allowed = "|".join(classes)
    exception = None
    source = None
    rust_source = None
    relay_startup = None
    for line in log.splitlines():
        if line.startswith("relay_startup_failure="):
            try:
                candidate = json.loads(line.removeprefix("relay_startup_failure="))
                index = candidate.get("relay_index")
                stage = candidate.get("stage")
                code = candidate.get("process_exit")
                errno = candidate.get("probe_errno")
                symptom = candidate.get("symptom")
                if (type(index) is int and 0 <= index <= 100 and
                        stage in ("process-exited", "readiness-timeout") and
                        (type(code) is int and -255 <= code <= 255 if stage == "process-exited" else code is None) and
                        (errno is None or type(errno) is int and 0 <= errno <= 4096) and
                        symptom in ("unknown", "address-in-use", "bind-failed", "permission-denied")):
                    relay_startup = {"relay_index": index, "stage": stage, "process_exit": code,
                                     "probe_errno": errno, "symptom": symptom}
            except (ValueError, TypeError, AttributeError):
                pass
        # Python traceback exception names may carry a module prefix.
        match = re.search(r"^\s*(?:[a-zA-Z_][a-zA-Z0-9_]*\.)*(" + allowed + r"):", line)
        if match:
            exception = match[1]
        match = re.search(r'File "[^"]*/tools/(rtp_turn_handover\.py)", line (\d+), in ', line)
        if match and 1 <= int(match[2]) <= 100000:
            source = {"file": "tools/" + match[1], "line": int(match[2])}
        match = re.search(r"panicked at (crates/ucr-webrtc/tests/rtp_turn_handover\.rs):(\d+):(\d+):", line)
        if match and 1 <= int(match[2]) <= 100000 and 1 <= int(match[3]) <= 100000:
            rust_source = {"file": match[1], "line": int(match[2]), "column": int(match[3])}
    detail = {"phase": "before-first-completed-turn" if not qoe.get("completed_turns") else "after-media-start",
              "exception_class": exception, "python_source": source, "rust_source": rust_source}
    if relay_startup is not None:
        detail["relay_startup"] = relay_startup
    return detail


# Capture only the canonical final counter record, not RTP identities,
# credentials, exception text or the full unredacted call log.
REPAIR_COUNTERS = ("twcc_audio_received", "twcc_audio_lost", "twcc_audio_repair_selected", "twcc_audio_repair_written")


def audio_repair_observation(log, enabled):
    records = [line for line in log.splitlines() if line.startswith("RtpForwardCounters {")]
    result = {"enabled": enabled, "counters": None}
    if len(records) != 1:
        return result
    counters = {}
    for key in REPAIR_COUNTERS:
        matches = re.findall(r"\b" + key + r": (\d+)", records[0])
        if len(matches) != 1 or len(matches[0]) > 15:
            return result
        counters[key] = int(matches[0])
    if counters["twcc_audio_repair_written"] > counters["twcc_audio_repair_selected"]:
        return result
    result["counters"] = counters
    return result


def run_case(label, directory, values, sha, sdk_dir=None, repair_audio=False):
    directory.mkdir(mode=0o700)
    env = environment(os.environ, directory, values, sdk_dir, repair_audio)
    print(f"trace_trial={label} started", flush=True)
    # Temporary unredacted fixture log is never part of the uploaded artifact.
    with tempfile.TemporaryFile(mode="w+b") as log:
        rc = subprocess.run(COMMAND, env=env, stdout=log, stderr=subprocess.STDOUT, check=False).returncode
        log.seek(0)
        captured = log.read().decode("utf-8", errors="replace")
        qoe = fixture_trial(label, captured, rc, sha)
        qoe["audio_repair_observation"] = audio_repair_observation(captured, repair_audio)
        if rc != 0:
            qoe["numeric_failure"] = numeric_failure(captured)
            qoe["fixture_failure_detail"] = fixture_failure_detail(captured, qoe)
    (directory / "qoe.json").write_text(json.dumps(qoe, indent=2, allow_nan=False) + "\n")
    analysis = subprocess.run(
        [sys.executable, "-m", "tools.field_trace.analyze", "--directory", str(directory), "--same-host", "--require-complete"],
        check=False).returncode
    numeric = [turn["switched"] for turn in qoe["completed_turns"]] == expected_switches(label)
    marker_proof = False
    if analysis == 0:
        report = json.loads((directory / "review.json").read_text())
        marker_proof = report.get("source_sha") == sha and markers_complete(report, label)
    result = {"profile": label, "fixture_exit": rc, "qoe_outcome": qoe["outcome"], "trace_exit": analysis,
              "exact_switch_sequence": numeric, "scenario_markers_complete": marker_proof, "reason_code": qoe["reason_code"],
              "passed": rc == 0 and qoe["outcome"] == "passed" and analysis == 0 and numeric and marker_proof}
    print(json.dumps(result), flush=True)
    return result


def run_shard(directory, shard, sha, run=run_case):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink() or directory.parent.resolve() != directory.parent:
        raise ValueError("use a new absolute trace directory under an existing non-symlink parent")
    directory.mkdir(mode=0o700)
    cases = [(label, values) for label, values in profiles().items() if group(label) == shard]
    results = []
    for label, values in cases:
        # Keep collecting independently even when one profile fails.
        try:
            result = run(label, directory / label, values, sha)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
            result = {"profile": label, "passed": False, "reason": type(error).__name__}
        results.append(result)
    summary = {"schema": "ucr-field-matrix-v1", "source_sha": sha, "shard": shard, "physical_acceptance": False,
               "expected": [label for label, _ in cases], "results": results,
               "passed": bool(cases) and all(row["passed"] for row in results)}
    (directory / "matrix.json").write_text(json.dumps(summary, indent=2) + "\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--shard", choices=SHARDS, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--native-sdk-dir", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("exact checkout SHA required")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != args.sha:
        parser.error("checkout SHA mismatch")
    sdk_dir = args.native_sdk_dir
    if sdk_dir is not None and (not sdk_dir.is_absolute() or sdk_dir.resolve(strict=True) != sdk_dir or not sdk_dir.is_dir()):
        parser.error("native SDK artifact directory must be absolute and non-symlink")
    return 0 if run_shard(args.directory, args.shard, args.sha, run=partial(run_case, sdk_dir=sdk_dir))["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
