
import sys
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import analyzer


class TestForensicAnalyzer(unittest.TestCase):

    def setUp(self):
        self.baseline = analyzer.load_baseline()

    def test_sha256(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.txt"
            path.write_bytes(b"abc")

            expected = (
                "BA7816BF8F01CFEA414140DE5DAE2223"
                "B00361A396177A9CB410FF61F20015AD"
            )

            self.assertEqual(
                analyzer.calculate_hash(path),
                expected
            )

    def test_evidence_count(self):
        self.assertEqual(len(self.baseline), 3)

    def test_original_integrity(self):
        results = analyzer.verify_evidence(
            self.baseline, analyzer.EVIDENCE
        )
        self.assertEqual(len(results), 3)
        self.assertTrue(all(
            r["status"] == "VERIFIED" for r in results
        ))

    def test_working_copy_integrity(self):
        results = analyzer.verify_evidence(
            self.baseline, analyzer.WORKING
        )
        self.assertEqual(len(results), 3)
        self.assertTrue(all(
            r["status"] == "VERIFIED" for r in results
        ))

    def test_timeline_count(self):
        self.assertEqual(len(analyzer.build_timeline()), 7)

    def test_timeline_order(self):
        timeline = analyzer.build_timeline()
        timestamps = [e["timestamp"] for e in timeline]

        self.assertEqual(timestamps, sorted(timestamps))

    def test_event_counts(self):
        report = analyzer.analyze_case()

        self.assertEqual(report["event_counts"], {
            "LOGIN_SUCCESS": 2,
            "LOGIN_FAILED": 2,
            "FILE_ACCESSED": 1,
            "FILE_MODIFIED": 1,
            "LOGOUT": 1
        })

    def test_tampering_detection(self):
        report = analyzer.analyze_case()
        self.assertEqual(report["tampering_test"], "DETECTED")

    def test_missing_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            results = analyzer.verify_evidence(
                self.baseline, Path(folder)
            )

            self.assertTrue(all(
                r["status"] == "MISSING" for r in results
            ))

    def test_modified_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "document.txt"
            path.write_text("Modified test content")

            results = analyzer.verify_evidence(
                {"document.txt": self.baseline["document.txt"]},
                Path(folder)
            )

            self.assertEqual(
                results[0]["status"], "MODIFIED"
            )

            with patch.object(analyzer, "WORKING", Path(folder)):
                with self.assertRaises(ValueError):
                    analyzer.analyze_case()


if __name__ == "__main__":
    unittest.main(verbosity=2)
