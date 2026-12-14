"""Negative controls for an apparently clean report. Run after lab.py."""
from copy import deepcopy
import json
import unittest

from lab import OUT, check_report


class InventoryCheck(unittest.TestCase):
    def setUp(self):
        self.report = json.loads((OUT / "after.json").read_text())
        self.image = json.loads((OUT / "after.build.json").read_text())["containerimage.config.digest"]

    def test_inventory_present(self):
        self.assertEqual(check_report(self.report, self.image, "3.22"), [])

    def test_missing_inventory_rejected(self):
        empty = deepcopy(self.report)
        empty["Results"] = []
        with self.assertRaisesRegex(RuntimeError, "Missing or unexpected"):
            check_report(empty, self.image, "3.22")

    def test_wrong_version_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "Missing or unexpected"):
            check_report(self.report, self.image, "3.7")

    def test_wrong_image_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "another image"):
            check_report(self.report, "sha256:" + "0" * 64, "3.22")


if __name__ == "__main__":
    unittest.main(verbosity=2)
