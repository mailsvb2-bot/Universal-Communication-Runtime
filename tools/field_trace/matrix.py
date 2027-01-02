"""Isolated test-only 25-profile network matrix. No retry; no physical acceptance."""
from __future__ import annotations

import argparse
import ast
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading

from tools.field_trace.analyze import analyze, load as load_browser
from tools.field_trace.camera_budget_review import review_camera_failure
from tools.field_trace.recovery_gate_review import review_recovery_failure
from tools.field_trace.analyze_sfu import checkout_identity, validate as validate_sfu, MAX_BYTES as MAX_SFU_BYTES
from tools.rtp_qoe_evidence import fixture_trial
from tools.summarize_handover_slo import expected_profiles
from tools.verify_release_artifacts import hashes, release_revision, STATIC

ROOT = Path(__file__).resolve().parents[2]
BASE = {
    "tcp-default": {},
    "tcp-silent-uplink": {"SILENT_UPLINK":"1","REPEAT_LOSS":"1"},
    "tcp-silent-downlink-140-1": {"RTT_MS":"140","SILENT_DOWNLINK":"1"},
    "tcp-silent-downlink-140-2": {"RTT_MS":"140","SILENT_DOWNLINK":"1"},
    "tcp-passive-long": {"PASSIVE_HANDOVER":"1","LONG_HANDOVER":"1"},
    "udp-default": {"BROWSER_RELAY":"udp"},
    "tls-default": {"BROWSER_RELAY":"tls"},
    "udp-lost-sdp-reply": {"BROWSER_RELAY":"udp","LOST_SDP_REPLY":"1"},
    "udp-https-isolation": {"BROWSER_RELAY":"udp","HTTPS_ISOLATION":"1"},
}
VARIABLE = ("udp-variable-a","udp-variable-b","udp-variable-both")
RELAY_VARIABLE = ("relay-variable-a","relay-variable-b","relay-variable-both")
SHARDS = ("tcp","relay","udp-low","udp-high","variable")
COMMAND = ("cargo","test","--locked","-p","ucr-webrtc","--features",
           "experimental-native-rtp,field-trace","--test","rtp_turn_handover","--","--ignored","--nocapture")
MAX_LOG_BYTES = 32 * 1024 * 1024
PROCESS_TIMEOUT_SECONDS = 300  # harness cleanup bound, not a QoE threshold or retry


def profiles():
    result = {}
    for label in expected_profiles(full=True):
        if label in BASE:
            values = BASE[label]
        else:
            match = re.fullmatch(r"udp-(1|3|5)-(40|100|180)-[12]",label)
            if not match:
                raise ValueError("unmapped canonical profile")
            values = {"BROWSER_RELAY":"udp","RTP_LOSS_PCT":match[1],"RTT_MS":match[2]}
        result[label] = {"UCR_TEST_"+k:v for k,v in values.items()}
    for label in VARIABLE:
        result[label] = {"UCR_TEST_BROWSER_RELAY":"udp","UCR_TEST_TRACE_NETWORK_SEQUENCE":label.removeprefix("udp-variable-")}
    for label in RELAY_VARIABLE:
        result[label] = {"UCR_TEST_BROWSER_RELAY":"udp","UCR_TEST_TRACE_RELAY_SEQUENCE":label.removeprefix("relay-variable-")}
    return result


def group(label):
    if label in VARIABLE or label in RELAY_VARIABLE:
        return "variable"
    if label.startswith("tcp-"):
        return "tcp"
    if label in BASE:
        return "relay"
    return "udp-high" if label.startswith("udp-5-") else "udp-low"


def environment(parent, directory, values, sha, esbuild):
    # Reproduce normal current V9 fixture settings. No old repair toggle or
    # adaptive media override is inherited from the invoking environment.
    env = {k:v for k,v in parent.items() if not k.startswith(
        ("UCR_TEST_","UCR_FIXTURE_","UCR_FIELD_TRACE_","UCR_ENABLE_FIELD_TRACE_","UCR_NATIVE_TWCC_"))}
    env.update(values,UCR_ENABLE_FIELD_TRACE_TEST="1",UCR_MEDIA_TRANSPORT="rtp",
               UCR_NATIVE_TWCC_DIAGNOSTICS="1",UCR_NATIVE_TWCC_CURRENT_PROOF="1",
               UCR_FIXTURE_FIELD_TRACE_DIR=str(directory),UCR_FIELD_TRACE_FILE=str(directory/"sfu.tsv"),
               UCR_FIELD_TRACE_SOURCE_SHA=sha,UCR_FIELD_TRACE_NATIVE_ESBUILD=str(esbuild))
    return env


def expected_switches(label):
    if label in VARIABLE or label in RELAY_VARIABLE:
        side = label.split("-")[-1]
        changed = {"a":[0],"b":[1],"both":[0,1]}[side]
        return [[],changed,changed,changed]
    if label == "tcp-default":
        return [[],[0],[1],[0,1]]
    if label in ("tcp-silent-uplink","tls-default"):
        return [[],[0],[0]]
    if label == "tcp-passive-long":
        return [[],[0,1]]
    return [[],[0]]


def marker_plan(label, turn):
    if label in RELAY_VARIABLE:
        return "relay-sequence-"+("udp","tcp","tls","udp")[turn],0,0
    if label in VARIABLE:
        values = ((0,0),(1,40),(3,100),(0,0)) if label.endswith("both") else ((0,0),(3,100),(5,180),(0,0))
        return "variable-network",*values[turn]
    env = profiles()[label]
    scenario = ("fixture-baseline" if turn==0 else
        "silent-downlink" if "UCR_TEST_SILENT_DOWNLINK" in env else
        "silent-uplink" if "UCR_TEST_SILENT_UPLINK" in env else
        "lost-sdp-reply" if "UCR_TEST_LOST_SDP_REPLY" in env else
        "https-isolation" if "UCR_TEST_HTTPS_ISOLATION" in env else "relay-retire")
    return scenario,int(env.get("UCR_TEST_RTP_LOSS_PCT","0")),int(env.get("UCR_TEST_RTT_MS","0"))


def markers_complete(trace, label, side):
    switches = expected_switches(label)
    rows = [r["values"] for r in trace["rows"] if r["event"]=="fixture-mark"]
    if any(r["event"]=="operator-mark" for r in trace["rows"]):
        return False
    expected = []
    for turn, changed in enumerate(switches):
        affected = side in changed
        scenario, loss, rtt = marker_plan(label,turn)
        stages = ("before","after","verified") if affected else ("before","verified")
        expected.extend((turn,stage,affected,scenario,loss,rtt) for stage in stages)
        if label=="udp-https-isolation" and turn==0:
            expected.extend((0,stage,True,scenario,0,0) for scenario in ("https-down","https-up") for stage in ("before","after"))
        if label=="udp-default" and turn==1 and side==0:
            expected.extend((1,stage,True,"quiet-source",0,0) for stage in ("before","after"))
    actual = [(r["turn"],r["stage"],r["affected"],r["scenario"],r["configuredLossPct"],r["configuredRttMs"]) for r in rows]
    return actual==expected


def native_media_observed(trace):
    observed = {(row["event"],row["values"].get("route"),row["values"].get("frameDirection")) for row in trace["rows"]}
    for route in ("audio","video"):
        if not {("nativeFrameSealed",route,None),("nativeFrameOpened",route,None),
                ("nativeFrameEnqueued",route,"send"),("nativeFrameEnqueued",route,"receive")} <= observed:
            return False
    return any(row["event"]=="rtpSample" for row in trace["rows"]) and any(row["event"]=="framePresented" for row in trace["rows"])


def sfu_complete(summary):
    if summary["dropped"]!=0 or summary["full"] or not summary["observations"]:
        return False
    sides = {0:set(),1:set()}
    for side, ordinal in summary["fixtureLinks"]:
        sides[side].add(ordinal)
    if not sides[0] or not sides[1] or sides[0]&sides[1]:
        return False
    for side in (0,1):
        if not any(row["count"]>0 and row["from"] in sides[side] and row["to"] in sides[1-side] for row in summary["successfulEgress"]):
            return False
        if not any(row["count"]>0 and row["endpoint"] in sides[side] for row in summary["v9AcceptedReceipts"]):
            return False
    return True


def _parse_receipts(log):
    lines = [line.removeprefix("receipt_dispatch_proof=") for line in log.splitlines() if line.startswith("receipt_dispatch_proof=")]
    if len(lines)!=1:
        return None
    try:
        rows=json.loads(lines[0])
        if not isinstance(rows,list) or len(rows)!=2:
            return None
        # Keep only numeric version, lane category and age; never copy raw
        # negotiation fields or other arbitrary data from browser logs.
        safe=[]
        for row in rows:
            if (not isinstance(row,dict) or not {"version","lane","age_ms"}<=row.keys() or
                    not (row["version"] is None or type(row["version"]) is int and 0<=row["version"]<=9) or
                    row["lane"] not in (None,"audio","control","legacy") or
                    not (row["age_ms"] is None or type(row["age_ms"]) in (int,float) and
                         math.isfinite(row["age_ms"]) and 0<=row["age_ms"]<=1e9)):
                return None
            safe.append({k:row[k] for k in ("version","lane","age_ms")})
        return safe
    except (ValueError,TypeError):
        return None


def _receipt_v9(rows):
    return isinstance(rows,list) and len(rows)==2 and all(
        isinstance(row,dict) and set(row)=={"version","lane","age_ms"} and row.get("version")==9 and row.get("lane")=="audio"
        and type(row.get("age_ms")) in (int,float) and math.isfinite(row["age_ms"]) and 0<=row["age_ms"]<=1500 for row in rows)


def numeric_receipt_v9(log):
    return _receipt_v9(_parse_receipts(log))


def _parse_relays(log):
    rows=[]
    for line in log.splitlines():
        if line.startswith("switched="):
            match=re.search(r"selected_relay=(\[[^]]*\])",line)
            if not match:
                return None
            try:
                pair=ast.literal_eval(match[1])
            except (ValueError,SyntaxError):
                return None
            if not isinstance(pair,list) or len(pair)!=2 or not all(p in ("udp","tcp","tls") for p in pair):
                return None
            rows.append(pair)
    return rows


def _relays_complete(rows,label):
    if label in RELAY_VARIABLE:
        changed=expected_switches(label)[1]
        expected=[[protocol if side in changed else "udp" for side in (0,1)] for protocol in ("udp","tcp","tls","udp")]
    elif label=="tls-default":
        expected=[["tls","tls"],["udp","tls"],["tls","tls"]]
    else:
        protocol=profiles()[label].get("UCR_TEST_BROWSER_RELAY","tcp")
        expected=[[protocol,protocol] for _ in expected_switches(label)]
    return rows==expected


def selected_relays_complete(log,label):
    return _relays_complete(_parse_relays(log),label)


def _parse_links(log,label):
    rows=[]
    for line in log.splitlines():
        if line.startswith("variable_udp_link_evidence=") or line.startswith("udp_link_evidence=") and label not in VARIABLE:
            try:
                row=json.loads(line.split("=",1)[1])
                safe={k:row[k] for k in ("rtp_seen","rtp_dropped","configured_loss_pct","added_rtt_ms")}
                safe["turn"]=row.get("turn",1)
                safe["endpoint"]=row.get("endpoint",0)
                if not valid_link_evidence(safe):
                    return None
                rows.append(safe)
            except (ValueError,KeyError,TypeError):
                return None
    return rows


def valid_link_evidence(row, *, allowed_turns=(1, 2, 3)):
    if not isinstance(row,dict) or set(row)!={"rtp_seen","rtp_dropped","configured_loss_pct","added_rtt_ms","turn","endpoint"}:
        return False
    seen,dropped=row["rtp_seen"],row["rtp_dropped"]
    return (isinstance(seen,list) and isinstance(dropped,list) and len(seen)==len(dropped)==2
            and all(type(n) is int and type(d) is int and 0<d<=n<=100_000_000 for n,d in zip(seen,dropped,strict=True))
            and type(row["turn"]) is int and row["turn"] in allowed_turns and type(row["endpoint"]) is int and row["endpoint"] in (0,1)
            and type(row["configured_loss_pct"]) is int and row["configured_loss_pct"] in (1,3,5)
            and type(row["added_rtt_ms"]) is int and row["added_rtt_ms"] in (40,100,180))


def _links_complete(rows,label):
    expected=[]
    if label in VARIABLE:
        for turn,changed in enumerate(expected_switches(label)):
            _,loss,rtt=marker_plan(label,turn)
            if loss:
                expected.extend((turn,side,loss,rtt) for side in changed)
    else:
        env=profiles()[label]
        if "UCR_TEST_RTP_LOSS_PCT" in env:
            expected=[(1,0,int(env["UCR_TEST_RTP_LOSS_PCT"]),int(env["UCR_TEST_RTT_MS"]))]
    if not isinstance(rows,list) or not all(valid_link_evidence(row) for row in rows):
        return False
    actual=[(row["turn"],row["endpoint"],row["configured_loss_pct"],row["added_rtt_ms"]) for row in rows]
    return actual==expected


def link_evidence_complete(log,label):
    return _links_complete(_parse_links(log,label),label)


def qoe_complete(row,label,sha):
    if (not isinstance(row,dict) or row.get("schema")!="r15-fixture-trial-v1" or row.get("sha")!=sha or row.get("profile")!=label
            or row.get("source")!="synthetic_loopback_chromium" or row.get("physical_acceptance") is not False
            or row.get("outcome")!="passed" or row.get("unfinished_turn") is not None):
        return False
    turns=row.get("completed_turns")
    if not isinstance(turns,list) or not all(isinstance(turn,dict) for turn in turns) or [turn.get("switched") for turn in turns]!=expected_switches(label):
        return False
    for turn in turns:
        if type(turn.get("observed_ms")) is not int or turn["observed_ms"] < (6000 if turn["switched"] else 1600):
            return False
        directions=turn.get("directions")
        if not isinstance(directions,list) or len(directions)!=2 or not all(isinstance(direction,dict) for direction in directions):
            return False
        for direction in directions:
            for field,limit in (("audio_gap_ms",350),("camera_gap_ms",500)):
                value=direction.get(field)
                if type(value) not in (int,float) or not math.isfinite(value) or not 0<=value<=limit:
                    return False
    return True


def _artifact(directory,name):
    if directory.resolve(strict=True)!=directory:
        raise ValueError("matrix artifact directory is not exact")
    path=directory/name
    if path.is_symlink() or not path.is_file():
        raise ValueError("invalid matrix artifact")
    return path


def read_trace_evidence(directory, label, expected_manifest, expected_assets, identity):
    # Separate evidence checks: a valid trace is not a media QoE success.
    manifest=load_browser(_artifact(directory,"manifest.json"))
    if manifest!=expected_manifest or load_browser(_artifact(directory,"test-assets.json"))!=expected_assets:
        raise ValueError("source or fixture asset manifest mismatch")
    browsers=[]
    for side in (0,1):
        try:
            trace=load_browser(_artifact(directory,f"browser-{side}.json"))
            result=analyze(trace,manifest)
            result["markersComplete"]=markers_complete(trace,label,side)
            result["nativeMediaObserved"]=native_media_observed(trace)
            result["complete"]=(result["markersComplete"] and result["nativeMediaObserved"] and
                                not result["full"] and result["rejectedFields"]==0 and result["hookErrors"]==0)
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            # Independently validated partial summaries remain useful after a
            # failed trial. They can never substitute for the missing peer.
            result={"complete":False,"reason":"invalid_or_missing_browser_trace"}
        browsers.append(result)
    try:
        path=_artifact(directory,"sfu.tsv")
        if path.stat().st_size>MAX_SFU_BYTES:
            raise ValueError("SFU trace exceeds bound")
        with path.open(encoding="utf-8") as file:
            sfu=validate_sfu(iter(file),*identity)
        sfu["complete"]=sfu_complete(sfu)
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        sfu={"complete":False,"reason":"invalid_or_missing_sfu_trace"}
    return {"browser":browsers,"sfu":sfu,"complete":all(b["complete"] for b in browsers) and sfu["complete"]}


def run_fixture(env):
    # Raw output may contain transient synthetic signalling details. Drain the
    # child into bounded private memory and persist only typed numeric evidence.
    proc=subprocess.Popen(COMMAND,cwd=ROOT,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,start_new_session=True)
    captured=bytearray()
    overflow=read_failed=False
    def read_output():
        nonlocal overflow,read_failed
        try:
            while chunk:=proc.stdout.read(65536):
                room=MAX_LOG_BYTES-len(captured)
                if len(chunk)>room:
                    overflow=True
                if room>0:
                    captured.extend(chunk[:room])
        except OSError:
            read_failed=True
    reader=threading.Thread(target=read_output,daemon=True)
    reader.start()
    try:
        try:
            rc=proc.wait(timeout=PROCESS_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid,signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid,signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            rc=124
        reader.join(timeout=5)
        if reader.is_alive():
            # Only the test process group we just created may be retired.
            try:
                os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:
                pass
            reader.join(timeout=5)
            return 125,""
        return (125,"") if overflow or read_failed else (rc,captured.decode("utf-8",errors="replace"))
    finally:
        if not reader.is_alive():
            proc.stdout.close()


def write_json(path,value):
    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,"O_NOFOLLOW",0),0o600)
    with os.fdopen(fd,"w",encoding="utf-8") as file:
        json.dump(value,file,indent=2,allow_nan=False)
        file.write("\n")


def run_case(label,directory,values,sha,esbuild,expected_manifest,expected_assets,identity, *, supplemental_observer=None):
    directory.mkdir(mode=0o700)
    env=environment(os.environ,directory,values,sha,esbuild)
    print(f"trace_trial={label} started",flush=True)
    rc,log=run_fixture(env)
    qoe=fixture_trial(label,log,rc,sha)
    numeric=[turn["switched"] for turn in qoe["completed_turns"]]==expected_switches(label)
    receipts,relay_rows,link_rows=_parse_receipts(log),_parse_relays(log),_parse_links(log,label)
    receipt=_receipt_v9(receipts)
    relays=_relays_complete(relay_rows,label)
    links=_links_complete(link_rows,label)
    # Retain only validated numeric QoE and diagnostic gate summaries.
    write_json(directory/"qoe.json",qoe)
    camera_review = review_camera_failure(log) if rc != 0 else None
    recovery_review = review_recovery_failure(log) if rc != 0 else None
    write_json(directory/"observations.json",{"fixtureExit":rc,"receipts":receipts,"selectedRelays":relay_rows,"links":link_rows,
                                               "cameraBudgetReview":camera_review,"recoveryGateReview":recovery_review})
    if recovery_review and recovery_review["available"]:
        print("recovery_gate_review="+json.dumps(recovery_review,allow_nan=False),flush=True)
    if camera_review and camera_review["available"]:
        print("camera_budget_review="+json.dumps(camera_review,allow_nan=False),flush=True)
    try:
        trace=read_trace_evidence(directory,label,expected_manifest,expected_assets,identity)
    except (OSError,ValueError,KeyError,TypeError,AttributeError):
        trace={"complete":False,"reason":"invalid_or_missing_trace"}
    write_json(directory/"review.json",trace)
    result={"profile":label,"fixture_exit":rc,"qoe_outcome":qoe["outcome"],"trace_complete":trace["complete"],
            "exact_switch_sequence":numeric,"v9_receipt_proved":receipt,"relay_sequence_proved":relays,"impairment_proved":links,
            "reason_code":qoe["reason_code"],"physical_acceptance":False,
            "passed":rc==0 and qoe_complete(qoe,label,sha) and numeric and receipt and relays and links and trace["complete"]}
    if supplemental_observer is not None:
        result["supplemental"] = supplemental_observer(log)
    print(json.dumps(result),flush=True)
    return result


def run_shard(directory,shard,sha,run):
    if not directory.is_absolute() or directory.exists() or directory.is_symlink() or directory.parent.resolve()!=directory.parent:
        raise ValueError("new absolute private trace directory required")
    directory.mkdir(mode=0o700)
    cases=[(label,values) for label,values in profiles().items() if group(label)==shard]
    results=[]
    for label,values in cases:
        if shutil.disk_usage(directory).free < 256*1024*1024:
            result={"profile":label,"passed":False,"reason":"insufficient_test_storage"}
        else:
            try:
                result=run(label,directory/label,values,sha)
                if result.get("profile")!=label or type(result.get("passed")) is not bool:
                    raise ValueError("invalid trial result")
            except (OSError,ValueError,RuntimeError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as error:
                result={"profile":label,"passed":False,"reason":type(error).__name__}
        results.append(result)
    summary={"schema":"ucr-field-matrix-v2","source_sha":sha,"shard":shard,"physical_acceptance":False,
             "expected":[label for label,_ in cases],"results":results,"passed":bool(cases) and all(row["passed"] for row in results)}
    write_json(directory/"matrix.json",summary)
    return summary


TARGETED_PROFILE = "udp-5-180-2"


def run_target(directory,sha,run):
    """One expressly named diagnostic profile, never a full-matrix pass."""
    if not directory.is_absolute() or directory.exists() or directory.is_symlink() or directory.parent.resolve()!=directory.parent:
        raise ValueError("new absolute private targeted trace directory required")
    directory.mkdir(mode=0o700)
    label=TARGETED_PROFILE
    if shutil.disk_usage(directory).free < 256*1024*1024:
        result={"profile":label,"passed":False,"reason":"insufficient_test_storage"}
    else:
        try:
            result=run(label,directory/"case",profiles()[label],sha)
            if result.get("profile")!=label or type(result.get("passed")) is not bool:
                raise ValueError("invalid targeted trial result")
            gates=("trace_complete","exact_switch_sequence","v9_receipt_proved","relay_sequence_proved","impairment_proved")
            if result["passed"] and (type(result.get("fixture_exit")) is not int or result["fixture_exit"]!=0
                    or result.get("qoe_outcome")!="passed" or result.get("physical_acceptance") is not False
                    or result.get("reason_code") is not None or any(result.get(gate) is not True for gate in gates)):
                raise ValueError("missing targeted profile acceptance evidence")
        except (OSError,ValueError,RuntimeError,KeyError,TypeError,AttributeError,subprocess.SubprocessError) as error:
            result={"profile":label,"passed":False,"reason":type(error).__name__}
    summary={"schema":"ucr-targeted-field-trace-v1","source_sha":sha,"profile":label,
             "full_matrix_acceptance":False,"physical_acceptance":False,"result":result,"passed":result["passed"]}
    write_json(directory/"target.json",summary)
    return summary


def aggregate(directory,sha,expected_manifest,expected_assets,identity):
    """Independently review all five shards, actual trace files and numeric evidence."""
    if not directory.is_absolute() or directory.resolve(strict=True)!=directory:
        raise ValueError("matrix parent must be an absolute non-symlink path")
    results=[]
    for shard in SHARDS:
        expected=[label for label in profiles() if group(label)==shard]
        shard_dir=directory/shard
        try:
            if shard_dir.resolve(strict=True)!=shard_dir:
                raise ValueError("invalid shard directory")
            summary=load_browser(_artifact(shard_dir,"matrix.json"))
            if (summary.get("schema")!="ucr-field-matrix-v2" or summary.get("source_sha")!=sha
                    or summary.get("shard")!=shard or summary.get("expected")!=expected
                    or summary.get("physical_acceptance") is not False
                    or [r.get("profile") for r in summary.get("results",[])]!=expected):
                raise ValueError("invalid shard inventory")
        except (OSError,ValueError,KeyError,TypeError,AttributeError):
            results.extend({"profile":label,"passed":False,"reason":"missing_or_invalid_shard"} for label in expected)
            continue
        for label, recorded in zip(expected,summary["results"],strict=True):
            case=shard_dir/label
            passed=False
            try:
                qoe=load_browser(_artifact(case,"qoe.json"))
                obs=load_browser(_artifact(case,"observations.json"))
                trace=read_trace_evidence(case,label,expected_manifest,expected_assets,identity)
                passed=(recorded.get("passed") is True and type(obs.get("fixtureExit")) is int and obs["fixtureExit"]==0
                        and qoe_complete(qoe,label,sha) and _receipt_v9(obs.get("receipts"))
                        and _relays_complete(obs.get("selectedRelays"),label) and _links_complete(obs.get("links"),label)
                        and trace["complete"])
            except (OSError,ValueError,KeyError,TypeError,AttributeError):
                passed=False
            results.append({"profile":label,"passed":passed})
    return {"schema":"ucr-field-matrix-aggregate-v1","source_sha":sha,"physical_acceptance":False,
            "results":results,"passed":len(results)==25 and all(row["passed"] for row in results)}


def preflight(sha,esbuild):
    if not re.fullmatch(r"[a-f0-9]{40}",sha):
        raise ValueError("exact commit SHA required")
    git=lambda *args: subprocess.check_output(["git","-C",str(ROOT),*args],text=True).strip()
    if git("rev-parse","HEAD")!=sha or git("status","--porcelain","--untracked-files=no"):
        raise ValueError("exact clean tracked source checkout required")
    if not esbuild.is_absolute() or not esbuild.is_file():
        raise ValueError("explicit pinned local esbuild binary required")
    observed=hashes(ROOT/STATIC)
    release={"schema":1,"source_sha":sha,"files":observed,"revision":release_revision(observed)}
    if load_browser(ROOT/STATIC/"ucr-browser-release-manifest.json")!=release:
        raise ValueError("exact normal synthetic test asset manifest required")
    with tempfile.TemporaryDirectory() as temporary:
        env=environment(os.environ,Path(temporary),{},sha,esbuild)
        out=Path(temporary)/"overlay"
        subprocess.run(["node",str(ROOT/"tools/field_trace/generate.mjs"),str(ROOT/STATIC),str(out)],
                       env=env,cwd=ROOT,check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        manifest=load_browser(out/"manifest.json")
    if manifest["sourceSha"]!=sha or not manifest["nativeBundleSha256"]:
        raise ValueError("source-bound diagnostic native bundle required")
    return manifest,{"normalRelease":release,"diagnosticNativeSha256":manifest["nativeBundleSha256"]},checkout_identity(ROOT)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory",type=Path,required=True)
    selection=parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--shard",choices=SHARDS)
    selection.add_argument("--profile",choices=(TARGETED_PROFILE,))
    selection.add_argument("--collect",action="store_true")
    parser.add_argument("--sha",required=True)
    parser.add_argument("--esbuild",type=Path,required=True)
    args=parser.parse_args()
    try:
        manifest,assets,identity=preflight(args.sha,args.esbuild)
        if args.collect:
            review=aggregate(args.directory,args.sha,manifest,assets,identity)
            write_json(args.directory/"aggregate.json",review)
            return 0 if review["passed"] else 1
        def run(label,directory,values,sha):
            return run_case(label,directory,values,sha,args.esbuild,manifest,assets,identity)
        if args.profile:
            return 0 if run_target(args.directory,args.sha,run)["passed"] else 1
        return 0 if run_shard(args.directory,args.shard,args.sha,run)["passed"] else 1
    except (ValueError,OSError,KeyError,TypeError,AttributeError,subprocess.SubprocessError):
        parser.exit(1,"diagnostic matrix prerequisite failed\n")


if __name__=="__main__":
    raise SystemExit(main())
