from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.normalizers import normalize_domain, normalize_indicator, normalize_ip


class NormalizeTests(unittest.TestCase):
    def test_normalize_public_ip(self) -> None:
        self.assertEqual(normalize_ip("8.8.8.8"), ["8.8.8.8"])

    def test_filter_private_ip(self) -> None:
        self.assertEqual(normalize_ip("10.0.0.1"), [])

    def test_normalize_domain_from_url(self) -> None:
        self.assertEqual(normalize_domain("https://www.example.com/login"), "example.com")

    def test_reject_invalid_domain(self) -> None:
        self.assertIsNone(normalize_domain("not a domain"))

    def test_detect_indicator_type(self) -> None:
        self.assertEqual(normalize_indicator("1.1.1.1"), [("1.1.1.1", "ip")])
        
    def test_normalize_cidr(self) -> None:
        self.assertEqual(normalize_ip("8.8.8.0/30"), ["8.8.8.1", "8.8.8.2"])

    def test_strip_port_from_ip(self) -> None:
        self.assertEqual(normalize_ip("8.8.4.4:8080"), ["8.8.4.4"])


if __name__ == "__main__":
    unittest.main()
