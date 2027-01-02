"""Exact opt-in warm-standby UCR browser trial, not full matrix or field acceptance."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from tools.field_trace import matrix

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--esbuild", type=Path, required=True)
    args = parser.parse_args()
    directory = args.directory
    if not directory.is_absolute() or directory.exists() or directory.is_symlink() or directory.parent.resolve() != directory.parent:
        raise ValueError("new private absolute diagnostic directory required")
    directory.mkdir(mode=0o700)
    summary = {"schema": "ucr-standby-diagnostic-v1", "source_sha": args.sha,
               "profile": "warm-standby-udp", "physical_acceptance": False,
               "passed": False}
    try:
        # Reuse the exact existing fixture, release identity, source overlays,
        # bounded subprocess and trace validation. The separate opt-in mode
        # verifies one actual physical swap and rejects >=500ms gaps.
        manifest, assets, identity = matrix.preflight(args.sha, args.esbuild)
        case = directory / "case"
        result = matrix.run_case(
            "udp-default", case,
            {"UCR_TEST_BROWSER_RELAY": "udp", "UCR_TEST_STANDBY_HANDOVER": "1"},
            args.sha, args.esbuild, manifest, assets, identity, supplemental_observer=parse_gaps)
        summary["fixture"] = result
        gaps = result.get("supplemental")
        summary["transition_observed"] = gaps
        trace = matrix.load_browser(case / "browser-0.json")
        matrix.analyze(trace, manifest)
        phases = ordered_stages(trace["rows"])
        summary["exact_standby_stages"] = phases
        summary["passed"] = bool(result["passed"] and phases and isinstance(gaps, list) and len(gaps) == 2 and
            all(isinstance(row, dict) and set(row) == {"observed_audio_gap_ms", "observed_camera_gap_ms"} and
                all(type(v) in (float, int) and 0 <= v < 500 for v in row.values()) for row in gaps))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        summary["reason"] = type(error).__name__
    matrix.write_json(directory / "standby.json", summary)
    print(json.dumps(summary, allow_nan=False))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
