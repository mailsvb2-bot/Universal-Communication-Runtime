#!/usr/bin/env python3
"""Summarize source-bound, validated fixture evidence; never infer a pass."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

from tools.rtp_qoe_evidence import FRAME_GOALS_MS, fixture_profile

BASE = ("tcp-default", "tcp-silent-uplink", "tcp-silent-downlink-140-1",
        "tcp-silent-downlink-140-2", "tcp-passive-long", "udp-default", "tls-default",
        "udp-lost-sdp-reply", "udp-https-isolation")


def expected_profiles(full=False):
    impaired = [(loss, rtt) for loss in (1, 3, 5) for rtt in (40, 100, 180)] if full else [(1, 40), (3, 100), (5, 180)]
    return (*BASE, *(f"udp-{loss}-{rtt}-1" for loss,rtt in impaired), "udp-5-180-2")


def number(value):
    return value if type(value) in (int,float) and math.isfinite(value) and value>=0 else None


def metric(values):
    checked=[number(value) for value in values]
    return "—" if not checked or any(v is None for v in checked) else f"{max(checked):.1f}"


def record(directory,label,sha):
    try:
        row=json.loads((directory/f"{label}.json").read_text())
        if (row.get("schema")!="r15-fixture-trial-v1" or row.get("sha")!=sha or row.get("profile")!=label
                or row.get("source")!="synthetic_loopback_chromium" or row.get("physical_acceptance") is not False
                or row.get("outcome") not in {"passed","failed","incomplete"}):
            return "INVALID",None
        turns=row.get("completed_turns")
        if not isinstance(turns,list):
            return "INVALID",None
        if row["outcome"]=="passed":
            expected=4 if label=="tcp-default" else 3 if label in {"tcp-silent-uplink","tls-default"} else 2
            if len(turns)!=expected:
                return "INVALID",None
            for turn in turns:
                directions=turn.get("directions")
                if not isinstance(directions,list) or len(directions)!=2:
                    return "INVALID",None
                for direction in directions:
                    audio=number(direction.get("audio_gap_ms"))
                    camera=number(direction.get("camera_gap_ms"))
                    if audio is None or camera is None or audio>350 or camera>500:
                        return "INVALID",None
        return row["outcome"].upper(),row
    except FileNotFoundError:
        return "MISSING",None
    except (ValueError,TypeError,AttributeError,OSError):
        return "INVALID",None


def render(directory,sha,full=False):
    lines=["### PetrelLink media QoE — synthetic loopback",
           "",
           "Worst *per-direction, per-window* P95; not pooled fleet or physical device P95. Audio is sampled authenticated playout progress, not acoustic latency. Route timing starts at verified route, not physical network availability.",
           "",
           "| Trial | Profile | Video window P95 / max (ms) | Diagnostic goal / stretch (ms) | Audio poll P95 (ms) | Verified route → sampled A/V (ms) | Hard gate / goal |",
           "|---|---|---:|---:|---:|---:|---|"]
    for label in expected_profiles(full):
        state,row=record(directory,label,sha)
        profile=fixture_profile(label)
        goal=FRAME_GOALS_MS.get(label)
        stretch=250 if profile=="severe_5_180" else None
        goal_display="—" if goal is None else str(goal)+(f" / {stretch}" if stretch is not None else "")
        if row is None:
            lines.append(f"| `{label}` | {profile} | — | {goal_display} | — | — | **{state}** |")
            continue
        turns=row["completed_turns"]
        try:
            render_rows=[d for t in turns for d in t.get("render_intervals",[None,None])]
            audio_rows=[d for t in turns for d in t.get("audio_progress_intervals",[None,None])]
            changed=[t for t in turns if t.get("switched")]
            routes=[t.get("verified_route_recovery") for t in changed]
            vs=metric([d.get("p95_ms") if isinstance(d,dict) else None for d in render_rows])
            vm=metric([d.get("complete_window_max_ms") if isinstance(d,dict) else None for d in render_rows])
            a=metric([d.get("p95_ms") if isinstance(d,dict) else None for d in audio_rows])
            recovery=[]
            for key in ("audio_observed_ms","video_observed_ms"):
                vals=[v for route in routes for v in (route.get(key,[None,None]) if isinstance(route,dict) else [None,None])]
                recovery.append(metric(vals))
            status=state
            if state=="PASSED" and goal is not None:
                p95_values=[number(d.get("p95_ms")) if isinstance(d,dict) else None for d in render_rows]
                if not p95_values or len(p95_values)!=2*len(turns) or any(v is None for v in p95_values):
                    status+=" / goal unknown"
                elif stretch is not None and max(p95_values)<=stretch:
                    status+=" / stretch met"
                elif max(p95_values)<=goal:
                    status+=" / goal met"
                else:
                    status+=" / goal not met"
            lines.append(f"| `{label}` | {profile} | {vs} / {vm} | {goal_display} | {a} | {' / '.join(recovery)} | **{status}** |")
        except (TypeError,ValueError,AttributeError):
            lines.append(f"| `{label}` | {profile} | — | {goal_display} | — | — | **INVALID** |")
    lines.extend(["","The existing 500 ms camera / 350 ms audio hard limits remain unchanged.",""])
    return "\n".join(lines)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,required=True)
    parser.add_argument("--sha",required=True)
    parser.add_argument("--full",action="store_true")
    parser.add_argument("--output",type=Path)
    args=parser.parse_args()
    summary=render(args.directory,args.sha,args.full)
    if args.output:
        with args.output.open("a",encoding="utf-8") as file:
            file.write(summary)
    else:
        print(summary)
    return 0


if __name__=="__main__":
    raise SystemExit(main())
