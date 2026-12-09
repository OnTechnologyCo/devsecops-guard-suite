import json
import tempfile
import unittest
from pathlib import Path

from bin.devsecops_suite import main, scan_paths, to_sarif


PRODUCTS = Path(__file__).resolve().parent.parent


class TestDevSecOpsSuite(unittest.TestCase):
    def test_hardened_multi_domain_scan_passes(self) -> None:
        files = [
            PRODUCTS / "iam-policy-guard" / "samples" / "hardened_iam_policy.json",
            PRODUCTS / "asyncapi3-guard" / "samples" / "hardened_asyncapi3.json",
            PRODUCTS / "ansible-playbook-guard" / "samples" / "hardened_playbook.yml",
            PRODUCTS / "mongod-cis-guard" / "samples" / "hardened_mongod.conf",
        ]
        report = scan_paths(files)
        self.assertEqual(report["filesScanned"], 4)
        self.assertEqual(report["averageScore"], 100.0)
        self.assertEqual(report["totalFindings"], 0)
        self.assertEqual(main([str(f) for f in files]), 0)

    def test_vulnerable_multi_domain_scan_and_sarif_export(self) -> None:
        files = [
            PRODUCTS / "iam-policy-guard" / "samples" / "vulnerable_iam_policy.json",
            PRODUCTS / "asyncapi3-guard" / "samples" / "vulnerable_asyncapi3.json",
            PRODUCTS / "ansible-playbook-guard" / "samples" / "vulnerable_playbook.yml",
            PRODUCTS / "mongod-cis-guard" / "samples" / "vulnerable_mongod.conf",
        ]
        report = scan_paths(files)
        self.assertEqual(report["filesScanned"], 4)
        self.assertEqual(report["totalFindings"], 32)
        self.assertEqual(report["minScoreSeen"], 0)

        sarif = to_sarif(report)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"][0]["results"]), 32)
        self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 32)

        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = Path(tmp) / "out.sarif"
            rc = main([str(f) for f in files] + ["--sarif", str(sarif_path)])
            self.assertEqual(rc, 1)
            loaded = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded["version"], "2.1.0")
            self.assertEqual(len(loaded["runs"][0]["results"]), 32)


if __name__ == "__main__":
    unittest.main()
