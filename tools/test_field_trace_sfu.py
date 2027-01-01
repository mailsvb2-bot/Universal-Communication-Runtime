import io
import unittest
from tools.field_trace.analyze_sfu import validate, FILES, MOD, FEEDBACK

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
