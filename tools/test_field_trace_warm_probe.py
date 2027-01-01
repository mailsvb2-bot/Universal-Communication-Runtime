import unittest
from tools.field_trace.warm_relay_probe import classify_warm, validate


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
