from __future__ import annotations

import sys
import unittest
from pathlib import Path
import shutil

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.models import AppConfig, IOCRecord, PublishRule, QRadarConfig, SourceConfig
from qradar_cti_sync.web import collect_preview, load_reference_set_content, remove_file_reference_value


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
            publish_rules=[
                PublishRule(
                    name="ip-two-sources",
                    indicator_type="ip",
                    reference_set="IP_TWO_SOURCES",
                    min_confidence=60,
                    min_source_matches=2,
                ),
                PublishRule(
                    name="domain-two-sources",
                    indicator_type="domain",
                    reference_set="DOMAIN_TWO_SOURCES",
                    min_confidence=60,
                    min_source_matches=2,
                ),
            ],
        )
        preview = collect_preview(config, FakeSourceClient())

        self.assertEqual(len(preview.unique["ip"]), 1)
        self.assertEqual(len(preview.rule_matches["ip-two-sources"]), 1)
        self.assertEqual(len(preview.unique["domain"]), 2)
        self.assertEqual(len(preview.rule_matches["domain-two-sources"]), 0)

    def test_file_reference_set_content_can_be_loaded_and_deleted(self) -> None:
        temp_dir = Path(__file__).resolve().parents[1] / "tests" / ".tmp_state"
        shutil.rmtree(temp_dir, ignore_errors=True)
        temp_dir.mkdir(parents=True, exist_ok=True)
        try:
            output_path = temp_dir / "reference_sets.txt"
            output_path.write_text(
                "[High IP -> primary/CTI_IP_HIGH]\n"
                "8.8.8.8\n"
                "1.1.1.1\n"
                "\n"
                "[Medium Domain -> primary/CTI_DOMAIN_MEDIUM]\n"
                "example.com\n",
                encoding="utf-8",
            )
            config = AppConfig(
                qradar=QRadarConfig(base_url="https://qradar.local", api_token="secret"),
                sources=[],
                publish_mode="file",
                file_output_path=str(output_path),
                publish_rules=[
                    PublishRule(
                        name="High IP",
                        indicator_type="ip",
                        reference_set="CTI_IP_HIGH",
                    )
                ],
            )

            content = load_reference_set_content(config, config.publish_rules[0])
            self.assertIsNotNone(content)
            assert content is not None
            self.assertEqual([row.value for row in content.rows], ["8.8.8.8", "1.1.1.1"])

            self.assertTrue(remove_file_reference_value(str(output_path), "CTI_IP_HIGH", "8.8.8.8"))
            content = load_reference_set_content(config, config.publish_rules[0])
            self.assertIsNotNone(content)
            assert content is not None
            self.assertEqual([row.value for row in content.rows], ["1.1.1.1"])
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
