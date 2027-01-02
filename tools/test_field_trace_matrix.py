"""Non-network diagnostic matrix contract tests — these are not media trials."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.field_trace.matrix import (BASE, VARIABLE, RELAY_VARIABLE, SHARDS, profiles, group,
    environment, expected_switches, marker_plan, markers_complete, native_media_observed,
    sfu_complete, numeric_receipt_v9, selected_relays_complete, link_evidence_complete,
    run_shard, run_case, qoe_complete, aggregate)
from tools.summarize_handover_slo import expected_profiles
from tools.rtp_turn_handover import trace_network_sequence_plan, fixture_trace_overlay


def marker_rows(label,side):
    rows=[]
    def add(turn,stage,affected,scenario,loss,rtt):
        rows.append({"event":"fixture-mark","values":{"turn":turn,"stage":stage,"affected":affected,
                     "scenario":scenario,"configuredLossPct":loss,"configuredRttMs":rtt}})
    for turn,changed in enumerate(expected_switches(label)):
        scenario,loss,rtt=marker_plan(label,turn)
        for stage in ("before","after","verified") if side in changed else ("before","verified"):
            add(turn,stage,side in changed,scenario,loss,rtt)
        if label=="udp-https-isolation" and turn==0:
            for event in ("https-down","https-up"):
                for stage in ("before","after"):
                    add(turn,stage,True,event,0,0)
        if label=="udp-default" and turn==1 and side==0:
            for stage in ("before","after"):
                add(turn,stage,True,"quiet-source",0,0)
    return rows


class MatrixContract(unittest.TestCase):
    def test_exact_25_profile_inventory_preserves_ordinary_13(self):
        p=profiles()
        self.assertEqual(len(p),25)
        self.assertTrue(set(expected_profiles())<=set(p))
        self.assertEqual(len(expected_profiles()),13)
        self.assertEqual(set(p),set(expected_profiles(full=True))|set(VARIABLE)|set(RELAY_VARIABLE))
        self.assertEqual({group(name) for name in p},set(SHARDS))
        self.assertEqual(p["udp-5-180-1"],p["udp-5-180-2"])
        self.assertEqual(p["tcp-silent-uplink"],{"UCR_TEST_SILENT_UPLINK":"1","UCR_TEST_REPEAT_LOSS":"1"})
        self.assertEqual(p["tcp-passive-long"],{"UCR_TEST_PASSIVE_HANDOVER":"1","UCR_TEST_LONG_HANDOVER":"1"})

    def test_variable_network_actual_fixture_plan(self):
        for scope,side in (("a",(0,)),("b",(1,)),("both",(0,1))):
            changes,sequence=trace_network_sequence_plan(scope)
            self.assertEqual(changes,[side]*3)
            self.assertEqual(sequence,(None,(1,40),(3,100),None) if scope=="both" else (None,(3,100),(5,180),None))
        with self.assertRaises(ValueError):
            trace_network_sequence_plan("unknown")

    def test_environment_no_inherited_media_variants(self):
        env=environment({"PATH":"/bin","UCR_TEST_TRACE_NETWORK_SEQUENCE":"both","UCR_NATIVE_TWCC_AUDIO_REPAIR":"1",
                         "UCR_FIELD_TRACE_FILE":"old","UCR_FIXTURE_NATIVE_SDK_DIR":"old"},
                        Path("/tmp/fixture"),profiles()["udp-default"],"a"*40,Path("/bin/esbuild"))
        self.assertEqual(env["UCR_NATIVE_TWCC_CURRENT_PROOF"],"1")
        self.assertEqual(env["UCR_ENABLE_FIELD_TRACE_TEST"],"1")
        self.assertEqual(env["UCR_FIELD_TRACE_SOURCE_SHA"],"a"*40)
        self.assertEqual(env["UCR_MEDIA_TRANSPORT"],"rtp")
        self.assertNotIn("UCR_NATIVE_TWCC_AUDIO_REPAIR",env)
        self.assertNotIn("UCR_TEST_TRACE_NETWORK_SEQUENCE",env)
        self.assertNotIn("UCR_FIXTURE_NATIVE_SDK_DIR",env)

    def test_fixture_markers_all_profiles_and_no_false_verified(self):
        for label in profiles():
            for side in (0,1):
                rows=marker_rows(label,side)
                self.assertTrue(markers_complete({"rows":rows},label,side),label)
                self.assertFalse(markers_complete({"rows":rows[:-1]},label,side))
                self.assertFalse(markers_complete({"rows":rows+[rows[-1]]},label,side))
                wrong=rows.copy();wrong[0]={"event":"operator-mark","values":rows[0]["values"]}
                self.assertFalse(markers_complete({"rows":wrong},label,side))
        rows=marker_rows("udp-https-isolation",0)
        rows[1],rows[2]=rows[2],rows[1]
        self.assertFalse(markers_complete({"rows":rows},"udp-https-isolation",0))

    def test_missing_native_or_sfu_evidence_cannot_pass(self):
        rows=[]
        for route in ("audio","video"):
            for event,direction in (("nativeFrameSealed",None),("nativeFrameOpened",None),
                                    ("nativeFrameEnqueued","send"),("nativeFrameEnqueued","receive")):
                rows.append({"event":event,"values":{"route":route,"frameDirection":direction}})
        rows.extend({"event":event,"values":{}} for event in ("rtpSample","framePresented"))
        self.assertTrue(native_media_observed({"rows":rows}))
        self.assertFalse(native_media_observed({"rows":rows[:-1]}))
        summary={"dropped":0,"full":False,"observations":5,"fixtureLinks":[[0,1],[1,2]],
                 "successfulEgress":[{"from":1,"to":2,"count":3},{"from":2,"to":1,"count":1}],
                 "v9AcceptedReceipts":[{"endpoint":1,"count":1},{"endpoint":2,"count":1}]}
        self.assertTrue(sfu_complete(summary))
        for bad in ({"dropped":1},{"full":True},{"fixtureLinks":[[0,1],[1,1]]},
                    {"successfulEgress":summary["successfulEgress"][:1]},
                    {"v9AcceptedReceipts":summary["v9AcceptedReceipts"][:1]}):
            self.assertFalse(sfu_complete({**summary,**bad}))

    def test_real_log_gate_parsers_have_strict_v9_and_impairment_shape(self):
        proof="receipt_dispatch_proof="+json.dumps([{"version":9,"lane":"audio","age_ms":100}]*2)
        self.assertTrue(numeric_receipt_v9(proof))
        from tools.field_trace.matrix import _parse_receipts
        failed=[{"version":0,"lane":"legacy","age_ms":None},{"version":9,"lane":"audio","age_ms":120}]
        diagnostic="receipt_dispatch_proof="+json.dumps(failed)
        self.assertEqual(_parse_receipts(diagnostic),failed)
        self.assertFalse(numeric_receipt_v9(diagnostic))
        for bad in (proof+"\n"+proof,proof.replace('"version": 9','"version": 8'),proof.replace('"age_ms": 100','"age_ms": 1501'),""):
            self.assertFalse(numeric_receipt_v9(bad))
        lines="\n".join(f"switched={turn} selected_relay={pair}" for turn,pair in zip(expected_switches("relay-variable-a"),[["udp","udp"],["tcp","udp"],["tls","udp"],["udp","udp"]],strict=True))
        self.assertTrue(selected_relays_complete(lines,"relay-variable-a"))
        self.assertFalse(selected_relays_complete(lines.replace("'tls'","'tcp'"),"relay-variable-a"))
        loss="udp_link_evidence="+json.dumps({"rtp_seen":[100,100],"rtp_dropped":[5,5],"configured_loss_pct":5,"added_rtt_ms":180})
        self.assertTrue(link_evidence_complete(loss,"udp-5-180-1"))
        self.assertFalse(link_evidence_complete(loss.replace("[5, 5]","[0, 5]"),"udp-5-180-1"))
        self.assertFalse(link_evidence_complete("","udp-5-180-1"))
        self.assertTrue(link_evidence_complete("","tcp-default"))

    def test_shard_never_retries_or_drops_failed_case(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"matrix"
            calls=[]
            def run(label,directory,values,sha):
                calls.append(label)
                if label=="tcp-default":
                    raise RuntimeError("synthetic case failure")
                return {"profile":label,"passed":True}
            result=run_shard(path,"tcp","a"*40,run)
            self.assertFalse(result["passed"])
            self.assertEqual(calls,result["expected"])
            self.assertEqual(len(calls),len(set(calls)))
            self.assertEqual(len(result["results"]),5)
            self.assertFalse(result["physical_acceptance"])
            with self.assertRaises(ValueError):
                run_shard(path,"tcp","a"*40,run)

    def test_successful_fixture_without_trace_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as temp, patch("tools.field_trace.matrix.run_fixture",return_value=(0,"")), \
                patch("tools.field_trace.matrix.fixture_trial",return_value={"outcome":"passed","completed_turns":[{"switched":[]},{"switched":[0]}],"reason_code":None}):
            result=run_case("udp-default",Path(temp)/"case",profiles()["udp-default"],"a"*40,Path("/bin/esbuild"),{}, {}, None)
            self.assertFalse(result["passed"])
            self.assertFalse(result["trace_complete"])
            self.assertFalse(result["physical_acceptance"])

    def test_aggregate_requires_every_shard_and_actual_trace_files(self):
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)
            result=aggregate(path,"a"*40,{}, {}, None)
            self.assertEqual(len(result["results"]),25)
            self.assertFalse(result["passed"])
            self.assertTrue(all(not row["passed"] for row in result["results"]))
            # A fabricated shard summary with no actual trace/numeric files
            # cannot promote any profile at collection.
            shard=path/"tcp";shard.mkdir()
            labels=[label for label in profiles() if group(label)=="tcp"]
            (shard/"matrix.json").write_text(json.dumps({"schema":"ucr-field-matrix-v2",
                "source_sha":"a"*40,"shard":"tcp","physical_acceptance":False,"expected":labels,
                "results":[{"profile":label,"passed":True} for label in labels],"passed":True}))
            result=aggregate(path,"a"*40,{}, {}, None)
            self.assertFalse(result["passed"])
            self.assertTrue(all(not row["passed"] for row in result["results"]))

    def test_numeric_qoe_hard_bounds_and_exact_turns(self):
        row={"schema":"r15-fixture-trial-v1","sha":"a"*40,"profile":"udp-default",
             "source":"synthetic_loopback_chromium","physical_acceptance":False,"outcome":"passed",
             "unfinished_turn":None,"completed_turns":[
                {"switched":turn,"observed_ms":6000 if turn else 1600,
                 "directions":[{"audio_gap_ms":350,"camera_gap_ms":500} for _ in (0,1)]}
                 for turn in expected_switches("udp-default")]}
        self.assertTrue(qoe_complete(row,"udp-default","a"*40))
        row["completed_turns"][1]["directions"][0]["audio_gap_ms"]=350.1
        self.assertFalse(qoe_complete(row,"udp-default","a"*40))
        row["completed_turns"][1]["directions"][0]["audio_gap_ms"]=350
        row["completed_turns"][0]["directions"][1]["camera_gap_ms"]=500.1
        self.assertFalse(qoe_complete(row,"udp-default","a"*40))

    def test_normal_fixture_no_overlay_and_opt_in_required(self):
        import contextlib
        with contextlib.ExitStack() as stack, patch.dict("os.environ",{},clear=True):
            original=Path("/nonexistent-normal-static")
            self.assertEqual(fixture_trace_overlay(stack,original),(original,None))
        with contextlib.ExitStack() as stack, patch.dict("os.environ",{"UCR_FIXTURE_FIELD_TRACE_DIR":"/tmp"},clear=True):
            with self.assertRaises(RuntimeError):
                fixture_trace_overlay(stack)


if __name__=="__main__":
    unittest.main()
