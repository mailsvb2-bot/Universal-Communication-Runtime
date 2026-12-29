"""Run the complete, isolated diagnostic matrix; never retry a failed call."""
import argparse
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


def environment(parent, directory, values):
    env = {key: value for key, value in parent.items()
           if not key.startswith(("UCR_TEST_", "UCR_FIXTURE_FIELD_TRACE_", "UCR_FIELD_TRACE_", "UCR_ENABLE_FIELD_TRACE_"))}
    env.update(values, UCR_ENABLE_FIELD_TRACE_TEST="1", UCR_NATIVE_TWCC_DIAGNOSTICS="1",
               UCR_NATIVE_TWCC_CURRENT_PROOF="1", UCR_FIXTURE_FIELD_TRACE_DIR=str(directory),
               UCR_FIELD_TRACE_FILE=str(directory / "sfu.tsv"))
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
                for item in row.get("directions", []):
                    endpoint, proof = item.get("endpoint"), item.get("continuity")
                    if type(endpoint) is not int or endpoint not in (0, 1) or not isinstance(proof, dict):
                        continue
                    safe = {"endpoint": endpoint}
                    for key in ("audio_gap_ms", "camera_gap_ms", "audio_playout_ratio"):
                        value = proof.get(key)
                        if type(value) in (int, float) and math.isfinite(value) and 0 <= value <= 3600000:
                            safe[key] = value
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
    for line in log.splitlines():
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
    return {"phase": "before-first-completed-turn" if not qoe.get("completed_turns") else "after-media-start",
            "exception_class": exception, "python_source": source, "rust_source": rust_source}


def run_case(label, directory, values, sha):
    directory.mkdir(mode=0o700)
    env = environment(os.environ, directory, values)
    print(f"trace_trial={label} started", flush=True)
    # Temporary unredacted fixture log is never part of the uploaded artifact.
    with tempfile.TemporaryFile(mode="w+b") as log:
        rc = subprocess.run(COMMAND, env=env, stdout=log, stderr=subprocess.STDOUT, check=False).returncode
        log.seek(0)
        captured = log.read().decode("utf-8", errors="replace")
        qoe = fixture_trial(label, captured, rc, sha)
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
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("exact checkout SHA required")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != args.sha:
        parser.error("checkout SHA mismatch")
    return 0 if run_shard(args.directory, args.shard, args.sha)["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
