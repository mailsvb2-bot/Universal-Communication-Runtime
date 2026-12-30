"""Bounded paired local/synthetic experiment; never activates production repair.

This records causal evidence, not a release verdict. The normal matrix remains
repair-off, and the explicit experiment keeps every failed or censored trial.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess

from tools.field_trace.matrix import profiles, run_case, expected_switches, bounded_number, REPAIR_COUNTERS

PROFILE = "udp-variable-both"
PROFILES = (PROFILE, "udp-5-180-2")
# Fixed alternating order (ABBA) limits runner warm-up bias. The loss shaper is
# deterministic by packet ordinal; a repair may change later packet ordinals,
# so these are paired impairment settings, not identical packet losses.
VARIANTS = (False, True, True, False)


def summarize_case(label, variant, directory, result, sha):
    qoe_path = directory / "qoe.json"
    review_path = directory / "review.json"
    row = {"profile": label, "repair_enabled": variant, "fixture_result": result,
           "complete_numeric": False, "actual_media": False, "counters": None,
           "max_complete_video_gap_ms": None, "max_complete_audio_gap_ms": None,
           "repair_write_events": None, "failed_window": None}
    if not qoe_path.is_file():
        return row
    qoe = json.loads(qoe_path.read_text())
    observation = qoe.get("audio_repair_observation", {})
    if observation.get("enabled") is not variant or qoe.get("profile") != label or qoe.get("sha") != sha:
        return row
    counters = observation.get("counters")
    if (isinstance(counters, dict) and set(counters) == set(REPAIR_COUNTERS)
            and all(type(value) is int and 0 <= value <= 10**15 for value in counters.values())
            and counters["twcc_audio_repair_written"] <= counters["twcc_audio_repair_selected"]):
        row["counters"] = counters
    turns = qoe.get("completed_turns", [])
    row["completed_turns"] = len(turns)
    row["complete_numeric"] = ([turn.get("switched") for turn in turns] == expected_switches(label)
                               and result.get("exact_switch_sequence") is True
                               and result.get("scenario_markers_complete") is True)
    gaps = [item for turn in turns for item in turn.get("directions", [])]
    for key, name in (("camera_gap_ms", "max_complete_video_gap_ms"),
                      ("audio_gap_ms", "max_complete_audio_gap_ms")):
        values = [bounded_number(item.get(key)) for item in gaps]
        row[name] = max((value for value in values if value is not None), default=None)
    failure = qoe.get("numeric_failure")
    if isinstance(failure, dict):
        # The matrix has already sanitized these measurements. Keep the
        # exact failed observation apart from complete continuity windows.
        row["failed_window"] = {
            "turn": failure.get("turn"),
            "directions": [
                {"endpoint": item.get("endpoint"),
                 "video_gap_ms": bounded_number(item.get("camera_gap_ms")),
                 "audio_gap_ms": bounded_number(item.get("audio_gap_ms")),
                 "audio_playout_ratio": bounded_number(item.get("audio_playout_ratio"), 2)}
                for item in failure.get("directions", [])
            ],
        }
    if review_path.is_file():
        review = json.loads(review_path.read_text())
        sfu = review.get("sfu_events", {})
        row["actual_media"] = (
            review.get("source_sha") == sha and review.get("complete_recording") is True
            and review.get("isolated_fixture_trace_complete") is True
            and len(turns) > 0
            and type(sfu.get("Ingress")) is int and sfu["Ingress"] > 0
            and type(sfu.get("Egress")) is int and sfu["Egress"] > 0
        )
        events = sfu.get("AudioRepairWrite", 0)
        row["repair_write_events"] = events if type(events) is int and 0 <= events <= 250000 else None
    return row


def experiment(directory, sha, sdk_dir, run=run_case, profile=PROFILE):
    if profile not in PROFILES:
        raise ValueError("unapproved paired impairment profile")
    if (not directory.is_absolute() or directory.exists() or directory.is_symlink()
            or directory.parent.resolve() != directory.parent):
        raise ValueError("experiment requires a new absolute directory under a non-symlink parent")
    directory.mkdir(mode=0o700)
    rows = []
    for order, variant in enumerate(VARIANTS, 1):
        target = directory / f"{order:02d}-{'repair-on' if variant else 'repair-off'}"
        try:
            result = run(profile, target, profiles()[profile], sha, sdk_dir=sdk_dir, repair_audio=variant)
            row = summarize_case(profile, variant, target, result, sha)
        except (OSError, ValueError, RuntimeError, KeyError, TypeError) as error:
            row = {"profile": profile, "repair_enabled": variant, "error_class": type(error).__name__,
                   "actual_media": False, "complete_numeric": False, "counters": None}
        rows.append(row)
    treated = [row for row in rows if row["repair_enabled"]]
    untreated = [row for row in rows if not row["repair_enabled"]]
    # An unexercised switch or an unavailable route is not evidence that
    # repair worked. A failed trial stays failed; no winner or release flag.
    actual = all(row["actual_media"] and row.get("counters") is not None for row in rows)
    treatment_observed = actual and all(
        row["counters"]["twcc_audio_repair_written"] > 0 and (row.get("repair_write_events") or 0) > 0
        for row in treated
    )
    baseline_clean = actual and all(row["counters"]["twcc_audio_repair_written"] == 0 for row in untreated)
    all_numeric = all(row["complete_numeric"] for row in rows)
    all_qoe_passed = all(row.get("fixture_result", {}).get("passed") is True for row in rows)
    result = {"schema": "ucr-speech-repair-paired-experiment-v1", "source_sha": sha,
              "profile": profile, "physical_acceptance": False, "trials": rows,
              "actual_media_complete": actual, "treatment_observed": treatment_observed,
              "baseline_repair_off_confirmed": baseline_clean, "complete_numeric": all_numeric,
              "all_qoe_passed": all_qoe_passed,
              "comparison_ready": actual and treatment_observed and baseline_clean and all_numeric,
              "reason_code": ("media-not-proven" if not actual else "baseline-not-off" if not baseline_clean
                              else "repair-not-observed" if not treatment_observed else "incomplete-numeric"
                              if not all_numeric else "qoe-failed" if not all_qoe_passed else None),
              "passed": actual and treatment_observed and baseline_clean and all_numeric and all_qoe_passed}
    (directory / "experiment.json").write_text(json.dumps(result, indent=2, allow_nan=False) + "\n")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--native-sdk-dir", type=Path, required=True)
    parser.add_argument("--profile", choices=PROFILES, required=True)
    args = parser.parse_args()
    if (not re.fullmatch(r"[a-f0-9]{40}", args.sha)
            or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != args.sha):
        parser.error("exact checkout SHA required")
    if (not args.native_sdk_dir.is_absolute()
            or args.native_sdk_dir.resolve(strict=True) != args.native_sdk_dir
            or not args.native_sdk_dir.is_dir()):
        parser.error("exact isolated SDK artifact directory required")
    summary = experiment(args.directory, args.sha, args.native_sdk_dir, profile=args.profile)
    print(json.dumps({key: value for key, value in summary.items() if key != "trials"}))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
