"""Exact opt-in warm-standby UCR browser trial, not full matrix or field acceptance."""
from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from tools.field_trace import matrix

STANDBY_PROFILES = ("udp-default", "udp-3-100-1", "udp-5-180-1")


def standby_values(profile):
    if profile not in STANDBY_PROFILES:
        raise ValueError("unsupported standby profile")
    return {**matrix.profiles()[profile], "UCR_TEST_STANDBY_HANDOVER": "1"}


def standby_links_complete(rows, profile):
    values = standby_values(profile)
    expected = [] if profile == "udp-default" else [
        (turn, 0, int(values["UCR_TEST_RTP_LOSS_PCT"]), int(values["UCR_TEST_RTT_MS"]))
        for turn in (0, 1)]
    if not isinstance(rows, list) or not all(matrix.valid_link_evidence(row, allowed_turns=(0, 1)) for row in rows):
        return False
    actual = [(r["turn"], r["endpoint"], r["configured_loss_pct"], r["added_rtt_ms"]) for r in rows]
    return actual == expected


def parse_standby_links(log, profile):
    try:
        rows = [json.loads(line.split("=", 1)[1]) for line in log.splitlines()
                if line.startswith("standby_link_evidence=")]
        return rows if standby_links_complete(rows, profile) else None
    except (ValueError, KeyError, TypeError):
        return None


# Explicit enum allowlist; never retain arbitrary browser exception text.
ADMISSION_BLOCKERS = frozenset({"disabled", "transport", "session", "lease", "screen",
    "media-owner", "playout", "selected-pair", "consent", "authenticated-audio",
    "receipt-version", "receipt-lane", "receipt-age"})


def parse_admission_failure(log):
    lines = [line.partition("=")[2] for line in log.splitlines()
             if line.startswith("standby_admission_failure=")]
    if len(lines) != 1:
        return None
    try:
        value = json.loads(lines[0])
        if not isinstance(value, dict) or set(value) != {"blocker", "phase"}:
            return None
        if value["blocker"] is not None and value["blocker"] not in ADMISSION_BLOCKERS:
            return None
        if value["phase"] is not None and value["phase"] not in {"preparing", "ready", "promoting", "promoted", "retiring", "retired"}:
            return None
        return value
    except (ValueError, TypeError):
        return None


STAGES = ("standbyPrepare", "standbyNegotiated", "standbyPromotionAcknowledged",
          "standbyActivePeerCommitted", "standbyMediaVerified")


def ordered_stages(rows):
    names = [row["event"] for row in rows if row["event"] in STAGES]
    return names == list(STAGES)


def parse_gaps(log):
    lines = [line.removeprefix("standby_transition=") for line in log.splitlines()
             if line.startswith("standby_transition=")]
    if len(lines) != 1:
        return None
    try:
        rows = json.loads(lines[0])
        if not isinstance(rows, list) or len(rows) != 2 or not all(
                isinstance(row, dict) and set(row) == {"observed_audio_gap_ms", "observed_camera_gap_ms"} and
                all(type(v) in (float, int) and 0 <= v <= 60000 for v in row.values()) for row in rows):
            return None
        return rows
    except (ValueError, TypeError):
        return None


def accepted(result, profile, phases, independent_links):
    """No reduced test can claim physical or complete-matrix acceptance."""
    if (not isinstance(result, dict) or result.get("profile") != profile
            or type(result.get("fixture_exit")) is not int or result["fixture_exit"] != 0
            or result.get("qoe_outcome") != "passed" or result.get("physical_acceptance") is not False
            or result.get("reason_code") is not None or phases is not True
            or not standby_links_complete(independent_links, profile)
            or not all(result.get(field) is True for field in (
                "passed", "trace_complete", "exact_switch_sequence", "v9_receipt_proved",
                "relay_sequence_proved", "impairment_proved"))):
        return False
    gaps = result.get("supplemental")
    return isinstance(gaps, list) and len(gaps) == 2 and all(
        isinstance(row, dict) and set(row) == {"observed_audio_gap_ms", "observed_camera_gap_ms"}
        and all(type(v) in (float, int) and 0 <= v < 500 for v in row.values()) for row in gaps)


def create_private_directory(directory):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink() or directory.parent.resolve() != directory.parent:
        raise ValueError("new private absolute diagnostic directory required")
    directory.mkdir(mode=0o700)


def run_one(directory, profile, sha, esbuild, manifest, assets, identity):
    create_private_directory(directory)
    summary = {"schema": "ucr-standby-diagnostic-v1", "source_sha": sha,
               "profile": "warm-standby-udp", "network_profile": profile, "physical_acceptance": False,
               "passed": False}
    try:
        case = directory / "case"
        independent_links = admission_failure = None

        def observe(log):
            nonlocal independent_links, admission_failure
            admission_failure = parse_admission_failure(log)
            independent_links = parse_standby_links(log, profile)
            return parse_gaps(log)

        result = matrix.run_case(
            profile, case, standby_values(profile), sha, esbuild, manifest, assets, identity,
            supplemental_observer=observe)
        summary["independent_link_evidence"] = independent_links
        summary["admission_failure"] = admission_failure
        summary["fixture"] = result
        summary["transition_observed"] = result.get("supplemental")
        trace = matrix.load_browser(case / "browser-0.json")
        matrix.analyze(trace, manifest)
        phases = ordered_stages(trace["rows"])
        summary["exact_standby_stages"] = phases
        summary["passed"] = accepted(result, profile, phases, independent_links)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        summary["reason"] = type(error).__name__
    matrix.write_json(directory / "standby.json", summary)
    print(json.dumps(summary, allow_nan=False))
    return summary


def run_suite(directory, sha, run):
    create_private_directory(directory)
    results = []
    # No retries or profile substitution. A failed trial must not prevent
    # collecting the independent evidence from the other network levels.
    for profile in STANDBY_PROFILES:
        try:
            row = run(directory / profile, profile)
            if (not isinstance(row, dict) or row.get("source_sha") != sha
                    or row.get("network_profile") != profile or row.get("physical_acceptance") is not False):
                raise ValueError("standby summary identity mismatch")
            passed = (row.get("passed") is True and accepted(
                row.get("fixture"), profile, row.get("exact_standby_stages"), row.get("independent_link_evidence")))
            result = {"network_profile": profile, "source_sha": sha, "passed": passed,
                      "transition_observed": row["fixture"]["supplemental"] if passed else None}
        except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
            result = {"network_profile": profile, "source_sha": sha, "passed": False, "reason": type(error).__name__}
        results.append(result)
    summary = {"schema": "ucr-standby-suite-v1", "source_sha": sha, "physical_acceptance": False,
               "full_matrix_acceptance": False, "results": results,
               "passed": all(row["passed"] is True for row in results)}
    matrix.write_json(directory / "standby-suite.json", summary)
    print(json.dumps(summary, allow_nan=False))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--esbuild", type=Path, required=True)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--profile", choices=STANDBY_PROFILES, default="udp-default")
    selection.add_argument("--suite", action="store_true")
    args = parser.parse_args()
    # Preflight the exact source-bound assets once, then use a new isolated
    # call and independent trace directories for every selected profile.
    try:
        manifest, assets, identity = matrix.preflight(args.sha, args.esbuild)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        create_private_directory(args.directory)
        summary = {"source_sha": args.sha, "physical_acceptance": False, "passed": False,
                   "reason": type(error).__name__, "phase": "preflight"}
        if args.suite:
            summary.update(schema="ucr-standby-suite-v1", full_matrix_acceptance=False, results=[])
        else:
            summary.update(schema="ucr-standby-diagnostic-v1", profile="warm-standby-udp", network_profile=args.profile)
        matrix.write_json(args.directory / ("standby-suite.json" if args.suite else "standby.json"), summary)
        print(json.dumps(summary, allow_nan=False))
        return 1

    def run(directory, profile):
        return run_one(directory, profile, args.sha, args.esbuild, manifest, assets, identity)
    summary = run_suite(args.directory, args.sha, run) if args.suite else run(args.directory, args.profile)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
