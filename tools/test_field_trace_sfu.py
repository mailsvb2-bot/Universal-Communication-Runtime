import io
import unittest
from tools.field_trace.analyze_sfu import validate, FILES, MOD, FEEDBACK, HISTORY

HEAD = "1" * 40
BLOBS = {f: format(i+1, "040x") for i, f in enumerate(FILES)}
SRC = {f: [] for f in FILES}
SRC[MOD] = ["crate::field_trace::Event::Ingress,", "    (file!(), line!(), column!()),"]
SRC[FEEDBACK] = ["crate::field_trace::Event::CongestionEstimate,", "    (file!(), line!(), column!()),"]
COL = SRC[MOD][1].index("column!()") + 1
HEADER = f"# ucr-sfu-test-v4 unix_start_us=1 limit=250000 git_head={HEAD} source_git_blobs=" + "".join(f"{f}={BLOBS[f]};" for f in FILES)+"\n"
ROW1 = f"1\t10\tIngress\tcrates/ucr-webrtc/{MOD}:2:{COL}\t0\t128\t1\t1\t0\n"
ROW3 = f"3\t8\tCongestionEstimate\tcrates/ucr-webrtc/{FEEDBACK}:2:{COL}\t120000\t50\t4\t1\t0\n"
FOOTER = "# end attempted=3 dropped=1 limit=250000\n"


class SfuTraceTest(unittest.TestCase):
    def parse(self, s):
        return validate(iter(io.StringIO(s)), HEAD, BLOBS, SRC)

    def test_concurrent_rows_and_explicit_drop_not_qoe_proof(self):
        result = self.parse(HEADER + ROW1 + ROW3 + FOOTER)
        self.assertEqual(result["observations"], 2)
        self.assertEqual(result["dropped"], 1)
        self.assertEqual(result["reorderedRows"], 1)
        self.assertEqual(result["eventCounts"]["CongestionEstimate"], 1)
        self.assertFalse(result["qoeProven"])

    def test_camera_packet_cadence_is_directional_sorted_and_excludes_padding(self):
        source = dict(SRC)
        mod_events = ["Ingress", "Egress", "EgressPadding", "PliOutcome", "Pacing", "FixtureLink", "FixturePhase"]
        source[MOD] = [line for event in mod_events for line in ("Event::"+event, "    (file!(), line!(), column!()),")]
        source[HISTORY] = ["Event::RepairWrite", "    (file!(), line!(), column!()),"]
        rows = []
        def add(t, event, a, b, c, ra, rb):
            file,line = (HISTORY,2) if event == "RepairWrite" else (MOD,2*(mod_events.index(event)+1))
            rows.append(f"{len(rows)+1}\t{t}\t{event}\tcrates/ucr-webrtc/{file}:{line}:{COL}\t{a}\t{b}\t{c}\t{ra}\t{rb}\n")
        add(0,"FixtureLink",0,0,0,7,0); add(1,"FixtureLink",1,0,0,9,0)
        add(50,"FixturePhase",1,0,0,0,0); add(90,"FixturePhase",1,1,0,0,0)
        add(100,"Ingress",1,200,1,7,0); add(400,"Ingress",1,200,1,7,0)
        add(200,"Ingress",1,200,1,7,0); add(250,"Ingress",1,0,1,7,0); add(300,"Ingress",1,200,0,7,0)
        add(110,"Egress",1,1,0,7,9); add(420,"Egress",1,1,0,7,9)
        add(250,"EgressPadding",1,1,0,7,9); add(260,"Egress",1,0,1,7,9)
        add(150,"RepairWrite",1,1,0,7,9); add(220,"RepairWrite",1,1,0,7,9)
        add(230,"RepairWrite",1,0,0,7,9); add(190,"Egress",1,1,0,9,7)
        add(15,"Ingress",0,90,1,7,0); add(130,"Ingress",0,90,1,7,0)
        add(150,"Ingress",0,90,0,7,0); add(160,"Ingress",0,0,1,7,0)
        add(180,"Egress",0,1,0,7,9); add(200,"Egress",0,0,1,7,9)
        add(250,"EgressPadding",0,1,0,7,9); add(245,"RepairWrite",0,1,0,7,9)
        add(310,"Egress",0,1,0,7,9); add(310,"PliOutcome",1,2,0,7,0)
        add(330,"PliOutcome",1,3,0,7,0); add(350,"Pacing",1,40000,0,7,0)
        add(300,"FixturePhase",1,2,0,0,0)
        trace = HEADER+"".join(rows)+f"# end attempted={len(rows)} dropped=0 limit=250000\n"
        result=validate(iter(io.StringIO(trace)),HEAD,BLOBS,source)
        audio,=result["audioPacketCadence"]["transitionWindows"]
        self.assertEqual(audio["switchUs"],50)
        self.assertEqual(audio["publishers"][0]["currentIngress"]["maxGapUs"],115)
        self.assertEqual(audio["legs"][0]["ordinaryEgress"]["maxGapUs"],130)
        self.assertEqual(audio["legs"][0]["repairEgress"]["count"],1)
        self.assertFalse(audio["sampleProvenance"])
        summary=result["cameraPacketCadence"]
        self.assertFalse(summary["frameProvenance"])
        p=summary["publishers"][0]
        self.assertEqual(p["fixtureSide"],0)
        self.assertEqual(p["currentIngress"],{"count":3,"firstUs":100,"lastUs":400,"maxGapUs":200,"maxGapBoundsUs":[200,400]})
        self.assertEqual(p["pacing"],{"count":1,"maxWaitUs":40000})
        self.assertEqual(p["pliOutcomes"],[{"outcome":2,"count":1},{"outcome":3,"count":1}])
        leg,reverse=summary["legs"]
        self.assertEqual((leg["publisherSide"],leg["receiverSide"]),(0,1))
        self.assertEqual(leg["ordinaryEgress"]["maxGapUs"],310)
        self.assertEqual(leg["repairEgress"]["maxGapUs"],70)
        self.assertEqual(leg["ordinaryFailed"],1)
        self.assertEqual(leg["repairFailed"],1)
        self.assertEqual(reverse["ordinaryEgress"]["count"],1)
        self.assertIsNone(reverse["ordinaryEgress"]["maxGapUs"])
        (switch,)=summary["transitionWindows"]
        self.assertEqual((switch["turn"],switch["startUs"],switch["endUs"]),(1,50,420))
        self.assertEqual(switch["publishers"][0]["pli"]["events"],[{"offsetUs":260,"outcome":2},{"offsetUs":280,"outcome":3}])
        self.assertFalse(switch["frameProvenance"])
        window=summary["failureWindow"]
        self.assertEqual(window["phase"],"stable-observation")
        self.assertEqual(window["markerUs"],300)
        self.assertEqual(window["publishers"][0]["currentIngress"]["count"],2)
        self.assertEqual(window["legs"][0]["ordinaryEgress"]["count"],1)
        self.assertEqual(window["legs"][0]["repairEgress"]["count"],2)
        bad=trace.replace("\t300\tFixturePhase", "\t40\tFixturePhase")
        with self.assertRaises(ValueError):
            validate(iter(io.StringIO(bad)),HEAD,BLOBS,source)


    def test_provenance_and_payload_fail_closed(self):
        for changed in (
            HEADER.replace(HEAD, "2"*40)+ROW1+ROW3+FOOTER,
            HEADER+ROW1.replace("Ingress","unknown")+ROW3+FOOTER,
            HEADER+ROW1.replace("Ingress","ReceiverReport")+ROW3+FOOTER,
            HEADER+ROW1.replace(f":2:{COL}",":2:1")+ROW3+FOOTER,
            HEADER+ROW1.replace("\t128\t","\tprivate\t")+ROW3+FOOTER,
            HEADER+ROW1+ROW3,
            HEADER+ROW1+ROW3+ROW3+FOOTER,
            HEADER+ROW1+ROW3+FOOTER.replace("dropped=1","dropped=0"),
        ):
            with self.subTest(changed=changed[:100]):
                with self.assertRaises(ValueError):
                    self.parse(changed)


if __name__ == "__main__":
    unittest.main()
