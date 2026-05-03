from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.models import AppConfig, IOCRecord, QRadarConfig, SourceConfig
from qradar_cti_sync.web import collect_preview


class FakeSourceClient:
    def fetch(self, source_config: SourceConfig) -> list[IOCRecord]:
        records = {
            "source-a": [
                IOCRecord("8.8.8.8", "ip", "source-a", 80, "8.8.8.8"),
                IOCRecord("example.com", "domain", "source-a", 80, "example.com"),
            ],
            "source-b": [
                IOCRecord("8.8.8.8", "ip", "source-b", 80, "8.8.8.8"),
                IOCRecord("other.example", "domain", "source-b", 80, "other.example"),
            ],
        }
        return records[source_config.name]


class WebPreviewTests(unittest.TestCase):
    def test_collect_preview_separates_unique_and_publishable_iocs(self) -> None:
        config = AppConfig(
            qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
            sources=[SourceConfig(name="source-a"), SourceConfig(name="source-b")],
            min_confidence=60,
            ip_min_source_matches=2,
            domain_min_source_matches=2,
        )
        preview = collect_preview(config, FakeSourceClient())

        self.assertEqual(len(preview.unique["ip"]), 1)
        self.assertEqual(len(preview.publishable["ip"]), 1)
        self.assertEqual(len(preview.unique["domain"]), 2)
        self.assertEqual(len(preview.publishable["domain"]), 0)


if __name__ == "__main__":
    unittest.main()
