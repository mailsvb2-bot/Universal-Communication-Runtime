"""Validate complete CI-owned shard summaries without exporting private traces.

Each shard validates its own actual traces and QoE locally. This aggregator
checks the exact run inventory and typed gate results, not raw media evidence.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re

from tools.field_trace.matrix import SHARDS, group, profiles

MAX_SUMMARY_BYTES = 64 * 1024
SUMMARY_KEYS = {"schema", "source_sha", "shard", "physical_acceptance", "expected", "results", "passed"}
ROW_KEYS = {"profile", "fixture_exit", "qoe_outcome", "trace_complete", "exact_switch_sequence",
            "v9_receipt_proved", "relay_sequence_proved", "impairment_proved", "reason_code",
            "physical_acceptance", "passed"}
GATES = ("trace_complete", "exact_switch_sequence", "v9_receipt_proved", "relay_sequence_proved",
         "impairment_proved", "passed")


def collect(directory: Path, sha: str) -> dict:
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or not directory.is_absolute() or directory.resolve()!=directory:
        raise ValueError("exact source SHA and absolute non-symlink summary directory required")
    expected_dirs={f"ucr-field-summary-{sha}-{shard}" for shard in SHARDS}
    if {entry.name for entry in directory.iterdir()}!=expected_dirs:
        raise ValueError("missing or unexpected shard artifact")
    results=[]
    for shard in SHARDS:
        folder=directory/f"ucr-field-summary-{sha}-{shard}"
        path=folder/"matrix.json"
        if folder.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_SUMMARY_BYTES:
            raise ValueError("invalid bounded shard summary")
        if {entry.name for entry in folder.iterdir()}!={"matrix.json"}:
            raise ValueError("unexpected shard artifact file")
        data=json.loads(path.read_text(encoding="utf-8"))
        expected=[label for label in profiles() if group(label)==shard]
        if (not isinstance(data,dict) or set(data)!=SUMMARY_KEYS or data["schema"]!="ucr-field-matrix-v2"
                or data["source_sha"]!=sha or data["shard"]!=shard or data["physical_acceptance"] is not False
                or data["expected"]!=expected or data["passed"] is not True
                or not isinstance(data["results"],list) or len(data["results"])!=len(expected)):
            raise ValueError("incomplete or failing exact shard")
        for label,row in zip(expected,data["results"],strict=True):
            if (not isinstance(row,dict) or set(row)!=ROW_KEYS or row["profile"]!=label
                    or type(row["fixture_exit"]) is not int or row["fixture_exit"]!=0
                    or row["qoe_outcome"]!="passed" or row["reason_code"] is not None
                    or row["physical_acceptance"] is not False or any(row[g] is not True for g in GATES)):
                raise ValueError("missing or failing measured diagnostic gate")
            results.append({"profile":label,"passed":True})
    if len(results)!=25 or len({row["profile"] for row in results})!=25:
        raise ValueError("incomplete or duplicate diagnostic profile inventory")
    return {"schema":"ucr-field-matrix-ci-aggregate-v1","source_sha":sha,"physical_acceptance":False,
            "scope":"ci_validated_shard_summaries_only","results":results,"passed":True}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,required=True)
    parser.add_argument("--sha",required=True)
    args=parser.parse_args()
    try:
        print(json.dumps(collect(args.directory,args.sha),allow_nan=False))
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        parser.exit(1,"diagnostic CI aggregate failed: incomplete or invalid exact shard summaries\n")


if __name__=="__main__":
    main()
