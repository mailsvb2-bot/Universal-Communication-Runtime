import unittest
from tools.field_trace.warm_relay_probe import classify_warm, validate, classify_dual, dual_cut_report, classify_media, media_cut_report


def endpoint(**overrides):
    row = {"relayCandidates": 2, "relayErrors": 0, "knownLocalRelayServers": 2,
           "activeRelayOwner": 0, "relaySelected": True, "alternatePairs": 1,
           "alternateSucceededWithResponse": 1, "alternateNominated": 0, "received": 20}
    return dict(row, **overrides)


class WarmRelayProbeTests(unittest.TestCase):
    def baseline(self, rows):
        return {"state": "baseline-connected", "endpoints": rows}

    def test_gathered_relay_is_not_a_valid_alternate_pair(self):
        self.assertEqual(classify_warm(self.baseline([endpoint(),endpoint(alternateSucceededWithResponse=0)])), "alternate-unproved")
        self.assertEqual(classify_warm(self.baseline([endpoint(),endpoint(knownLocalRelayServers=1)])), "alternate-unproved")

    def test_requires_exact_selected_relay_owner_and_bidirectional_progress(self):
        self.assertEqual(classify_warm(self.baseline([endpoint(),endpoint(activeRelayOwner=None)])), "relay-owner-unproved")
        self.assertEqual(classify_warm(self.baseline([endpoint(),endpoint(received=0)])), "relay-owner-unproved")
        self.assertEqual(classify_warm(self.baseline([endpoint(),endpoint()])), "alternate-valid-pair-observed")

    def test_missing_setup_and_unrecognized_data_fail_closed(self):
        self.assertEqual(classify_warm(dict(self.baseline([endpoint(),endpoint()]),state="gather-timeout")), "baseline-unavailable")
        with self.assertRaises(ValueError):
            validate([endpoint(url="private"),endpoint()])
        with self.assertRaises(ValueError):
            validate([endpoint(alternateSucceededWithResponse=2),endpoint()])
        with self.assertRaises(ValueError):
            validate([endpoint(activeRelayOwner=True),endpoint()])

    def test_dual_requires_both_relay_pairs_and_concurrent_progress(self):
        def rows(n): return [endpoint(knownLocalRelayServers=1,received=n) for _ in range(2)]
        base={"primary":self.baseline(rows(20)),"standby":self.baseline(rows(20))}
        self.assertTrue(classify_dual(base))
        base["standby"]["endpoints"][0]["received"]=0
        self.assertFalse(classify_dual(base))
        observations=[[rows(20),rows(20)],[rows(30),rows(30)],[rows(32),rows(35)],
                      [rows(32),rows(40)],[rows(32),rows(70)]]
        report={"cutToSelectionMs":40,"selectionToFirstMs":[20,25],"logicalGapMs":[80,90],"selectedCount":[25,25]}
        self.assertTrue(dual_cut_report(observations,report)["under500MsObserved"])
        observations[1][0]=rows(20)
        self.assertFalse(dual_cut_report(observations,report)["explicitSelectorObserved"])

    def test_dual_rejects_bad_claims_and_retired_path_progress(self):
        def rows(n): return [endpoint(knownLocalRelayServers=1,received=n) for _ in range(2)]
        observations=[[rows(20),rows(20)],[rows(30),rows(30)],[rows(32),rows(35)],
                      [rows(32),rows(40)],[rows(33),rows(70)]]
        report={"cutToSelectionMs":40,"selectionToFirstMs":[20,25],"logicalGapMs":[80,90],"selectedCount":[25,25]}
        self.assertFalse(dual_cut_report(observations,report)["under500MsObserved"])
        with self.assertRaises(ValueError):
            dual_cut_report(observations,dict(report,logicalGapMs=[0,0]))
        with self.assertRaises(ValueError):
            dual_cut_report(observations,dict(report,raw="private"))

    def test_real_media_evidence_requires_both_relay_paths_audio_and_video_progress(self):
        def row(n, **overrides):
            return dict({"audioSamples":n*480,"audioPackets":n,"videoPackets":n,"decoded":n,
                         "painted":n,"sealed":n*2,"opened":n*2,"audioEnergy":True,
                         "audioPlaying":True,"decodedAudioSignal":True,"outputMuted":False,"opus":True,"vp8":True,"relaySelected":True},**overrides)
        baseline={"primary":{"state":"baseline-connected","sample":row(20)},
                  "standby":{"state":"baseline-connected","sample":row(20,audioEnergy=False,outputMuted=True)}}
        self.assertTrue(classify_media(baseline))
        baseline["standby"]["sample"]=row(20,vp8=False,audioEnergy=False,outputMuted=True)
        self.assertFalse(classify_media(baseline))
        states=[[row(20),row(20,audioEnergy=False,outputMuted=True)],
                [row(30),row(30,audioEnergy=False,outputMuted=True)],
                [row(32,outputMuted=True),row(35)],
                [row(32,outputMuted=True),row(40)],[row(32,outputMuted=True),row(70)]]
        report={"cutToSelectionMs":5,"selectionToFirstMs":[20,30],"logicalGapMs":[80,90],"selectedCount":[25,15]}
        proof=media_cut_report(states,report)
        self.assertTrue(proof["under500MsObserved"])
        self.assertEqual(proof["channels"],["sampled_authenticated_audio_progress","rendered_video_callback"])
        states[1][1]=row(30,audioEnergy=False,outputMuted=True,decodedAudioSignal=False)
        self.assertFalse(media_cut_report(states,report)["under500MsObserved"])
        states[1][1]=row(30,audioEnergy=False,outputMuted=True)
        states[4][1]=row(70,outputMuted=True)
        self.assertFalse(media_cut_report(states,report)["under500MsObserved"])
        # Absent new rendering must not be treated as recovered video.
        states[4][1]=row(70,painted=35)
        self.assertFalse(media_cut_report(states,report)["under500MsObserved"])
        states[4][1]=row(70,opened=0)
        self.assertFalse(media_cut_report(states,report)["under500MsObserved"])
        states[4][1]=row(70,raw="private")
        with self.assertRaises(ValueError):
            media_cut_report(states,report)
