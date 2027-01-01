import json
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tools.field_trace.camera_budget_review import review_camera_failure
from tools.field_trace.matrix import run_case, profiles


def sample():
    # Numeric facts replayed from the observed 6fps restricted publisher;
    # deliberately no user/session identifiers, addresses or payload data.
    return {"end_ms_ago":0,"tier":1,"cap":24000,"cameraAppliedCap":24000,"cameraTargetFps":6,
            "cameraActualFps":6,"bwe":184089,"recovery":{"cadenceProof":{"boundedChosen":6,
            "wirePlan":{"share":.85,"fits":True,"voiceBps":112033,"payloadBps":24000,
                        "framingBps":15360,"repairReserveBps":4000,"availableBps":156475.65,
                        "requiredBps":155393,"headroomBps":1082.65},
            "recoveryEstimate":{"frameIntervalMs":1000/6,"localRouteRttMs":181,
                                 "framePlusRttEstimateMs":1000/6+181}}}}


def failure():
    return {"turn":1,"directions":[{"endpoint":0,"continuity":{"camera_gap_ms":150},"admission":[sample()]},
                                    {"endpoint":1,"continuity":{"camera_gap_ms":504.1},"admission":[]}],
            "secret":"never copy this arbitrary string"}


def log(value):
    return "prefix udp_camera_failure="+json.dumps(value)


class CameraBudgetReviewTests(unittest.TestCase):
    def test_correct_incoming_direction_and_price_not_causal_claim(self):
        review=review_camera_failure(log(failure()))
        self.assertTrue(review["available"])
        self.assertFalse(review["causal_qoe_proven"])
        direction=review["directions"][0]
        self.assertEqual((direction["publisher"],direction["receiver"]),(0,1))
        self.assertEqual(direction["observed_camera_gap_ms"],504.1)
        s=direction["publisher_ledger"]
        self.assertAlmostEqual(s["two_frame_plus_local_rtt_ms"],514.3333333333)
        self.assertEqual(s["heuristic_required_fps"],7)
        self.assertAlmostEqual(s["heuristic_shortfall_bps"],1477.35)
        self.assertAlmostEqual(s["eight_fps_shortfall_bps"],4037.35)
        self.assertFalse(s["causal_qoe_proven"])
        self.assertNotIn("arbitrary string",json.dumps(review))

    def test_bad_ledger_or_unobserved_cadence_remains_unknown(self):
        for mutate in (lambda r:r.update(cameraActualFps=4),lambda r:r.update(end_ms_ago=1100),
                       lambda r:r.update(tier=True),lambda r:r.update(bwe=float('nan')),
                       lambda r:r["recovery"]["cadenceProof"]["wirePlan"].update(voiceBps=1),
                       lambda r:r["recovery"]["cadenceProof"]["wirePlan"].update(share=True),
                       lambda r:r["recovery"]["cadenceProof"]["wirePlan"].update(fits=False),
                       lambda r:r["recovery"]["cadenceProof"]["recoveryEstimate"].update(frameIntervalMs=1)):
            data=failure();mutate(data["directions"][0]["admission"][0]);review=review_camera_failure(log(data))
            self.assertTrue(review["available"])
            self.assertIsNone(review["directions"][0]["publisher_ledger"])
            self.assertFalse(review["causal_qoe_proven"])

    def test_receiver_outgoing_plan_not_used_and_no_duplicate_or_pass(self):
        data=failure();data["directions"][1]["admission"]=[sample()];data["directions"][0]["admission"]=[]
        self.assertIsNone(review_camera_failure(log(data))["directions"][0]["publisher_ledger"])
        self.assertFalse(review_camera_failure(log(data)+"\n"+log(data))["available"])
        data["directions"][1]["continuity"]["camera_gap_ms"]=500
        self.assertFalse(review_camera_failure(log(data))["available"])
        self.assertFalse(review_camera_failure("udp_camera_failure=invalid")["available"])

    def test_matrix_records_diagnostics_without_weakening_gate(self):
        with tempfile.TemporaryDirectory() as temp, patch("tools.field_trace.matrix.run_fixture",return_value=(1,log(failure()))), \
                patch("tools.field_trace.matrix.fixture_trial",return_value={"outcome":"failed","completed_turns":[],"reason_code":"continuity_failure"}):
            path=Path(temp)/"case"
            result=run_case("udp-5-180-2",path,profiles()["udp-5-180-2"],"a"*40,Path("/bin/esbuild"),{}, {}, None)
            self.assertFalse(result["passed"])
            self.assertFalse(result["physical_acceptance"])
            observation=json.loads((path/"observations.json").read_text())
            self.assertEqual(observation["cameraBudgetReview"]["directions"][0]["publisher_ledger"]["heuristic_required_fps"],7)
            self.assertNotIn("arbitrary string",json.dumps(observation))
