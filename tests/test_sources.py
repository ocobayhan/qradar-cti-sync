from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.models import CustomSourceConfig, SourceConfig
from qradar_cti_sync.sources import (
    BUILTIN_SOURCES,
    SourceClient,
    parse_alienvault_reputation,
    parse_custom_csv,
    parse_custom_json,
    parse_custom_plain,
    parse_dshield_block_list,
    parse_phishstats_json,
    parse_threatfox_csv,
    parse_turris_greylist,
    parse_usom_api,
)


class NewCatalogParserTests(unittest.TestCase):
    def test_parse_dshield_block_list_expands_netblock_from_start_and_prefix(self) -> None:
        content = (
            "#\n"
            "#   DShield.org Recommended Block List\n"
            "#\n"
            "151.243.11.0\t151.243.11.255\t24\t356\tRASANA\tIR\tabuse@rasana.net\n"
            "45.198.224.0\t45.198.224.255\t24\t347\tOWS\tUS\tCSOC@ontario.ca\n"
        )
        definition = BUILTIN_SOURCES["dshield_block_list"]
        records = parse_dshield_block_list(content, definition)
        values = {record.value for record in records}
        self.assertIn("151.243.11.1", values)
        self.assertIn("45.198.224.1", values)
        self.assertTrue(all(record.indicator_type == "ip" for record in records))

    def test_parse_alienvault_reputation_extracts_leading_ip_field(self) -> None:
        content = (
            "49.143.32.6#4#2#Malicious Host#KR##37.5111999512,126.974098206#3\n"
            "222.77.181.28#4#2#Malicious Host#CN##24.4797992706,118.08190155#3\n"
        )
        definition = BUILTIN_SOURCES["alienvault_reputation"]
        records = parse_alienvault_reputation(content, definition)
        values = {record.value for record in records}
        self.assertEqual(values, {"49.143.32.6", "222.77.181.28"})

    def test_parse_threatfox_csv_keeps_domain_and_ip_port_drops_hashes(self) -> None:
        content = (
            "################################################################\n"
            "# ThreatFox IOCs: recent additions - CSV format\n"
            "################################################################\n"
            '"first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","malware","alias",'
            '"printable","last_seen_utc","confidence_level","compromised","reference","tags","anon","reporter"\n'
            '"2026-07-21 02:29:58","1854677","xhtn.nextbahis.one","domain","payload_delivery",'
            '"js.clearfake","None","ClearFake","","100","False","None","tags","1","anonymous"\n'
            '"2026-07-21 02:05:05","1854672","8.137.149.67:22","ip:port","botnet_cc",'
            '"win.cobalt_strike","alias","Cobalt Strike","","80","True","None","tags","1","anonymous"\n'
            '"2026-07-21 01:00:00","1854600","aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","md5_hash","payload",'
            '"mal","alias","printable","","90","False","None","tags","1","anonymous"\n'
        )
        definition = BUILTIN_SOURCES["abuse_ch_threatfox"]
        records = parse_threatfox_csv(content, definition)
        values = {(record.value, record.indicator_type, record.confidence) for record in records}
        self.assertIn(("xhtn.nextbahis.one", "domain", 100), values)
        self.assertIn(("8.137.149.67", "ip", 80), values)
        self.assertEqual(len(records), 2)

    def test_parse_usom_api_raises_on_non_json_response(self) -> None:
        definition = BUILTIN_SOURCES["usom_tr_api"]
        with self.assertRaises(RuntimeError):
            parse_usom_api("<!DOCTYPE html><html>not json</html>", definition)

    def test_parse_turris_greylist_skips_header_and_comment_lines(self) -> None:
        content = (
            "# For the terms of use see https://view.sentinel.turris.cz/greylist-data/LICENSE.txt\n"
            "Address,Tags\n"
            "62.210.142.164,http\n"
            '100.31.87.143,"ftp,http"\n'
        )
        definition = BUILTIN_SOURCES["turris_sentinel_greylist"]
        records = parse_turris_greylist(content, definition)
        self.assertEqual({r.value for r in records}, {"62.210.142.164", "100.31.87.143"})
        self.assertTrue(all(r.indicator_type == "ip" for r in records))

    def test_parse_phishstats_json_extracts_host_field(self) -> None:
        content = '[{"id": 1, "host": "evil.example.com", "ip": "1.2.3.4"}, {"id": 2, "host": null}]'
        definition = BUILTIN_SOURCES["phishstats"]
        records = parse_phishstats_json(content, definition)
        self.assertEqual([r.value for r in records], ["evil.example.com"])
        self.assertEqual(records[0].indicator_type, "domain")

    def test_parse_phishstats_json_raises_on_non_json_response(self) -> None:
        definition = BUILTIN_SOURCES["phishstats"]
        with self.assertRaises(RuntimeError):
            parse_phishstats_json("<html>not json</html>", definition)


class SourceClientTests(unittest.TestCase):
    def test_fetch_raises_a_clear_error_for_a_removed_builtin_source(self) -> None:
        client = SourceClient()
        with self.assertRaisesRegex(RuntimeError, "no longer a built-in source"):
            client.fetch(SourceConfig(name="a_source_that_was_removed"))


class CustomFeedParserTests(unittest.TestCase):
    def test_parse_custom_plain_reads_one_indicator_per_line(self) -> None:
        custom = CustomSourceConfig(name="my-feed", url="https://example.test/feed.txt", format="plain", indicator_hint="ip", weight=55)
        content = "# comment\n8.8.8.8\n1.1.1.1\n\n"
        records = parse_custom_plain(content, custom)
        self.assertEqual({r.value for r in records}, {"8.8.8.8", "1.1.1.1"})
        self.assertTrue(all(r.source == "my-feed" and r.confidence == 55 for r in records))

    def test_parse_custom_csv_scans_columns_for_a_plausible_value(self) -> None:
        custom = CustomSourceConfig(name="my-csv", url="https://example.test/feed.csv", format="csv", indicator_hint="domain", weight=55)
        content = "# header\nrow-id,evil.example.com,notes\nrow-id2,another.example.net,notes2\n"
        records = parse_custom_csv(content, custom)
        self.assertEqual({r.value for r in records}, {"evil.example.com", "another.example.net"})

    def test_parse_custom_json_walks_list_and_value_paths(self) -> None:
        custom = CustomSourceConfig(
            name="my-json",
            url="https://example.test/feed.json",
            format="json",
            indicator_hint="domain",
            weight=55,
            json_list_path="data.items",
            json_value_path="indicator",
        )
        content = '{"data": {"items": [{"indicator": "bad.example.com"}, {"indicator": "worse.example.org"}]}}'
        records = parse_custom_json(content, custom)
        self.assertEqual({r.value for r in records}, {"bad.example.com", "worse.example.org"})

    def test_parse_custom_json_top_level_array_of_strings(self) -> None:
        custom = CustomSourceConfig(name="my-json2", url="https://example.test/feed2.json", format="json", indicator_hint="ip", weight=55)
        content = '["8.8.8.8", "1.1.1.1"]'
        records = parse_custom_json(content, custom)
        self.assertEqual({r.value for r in records}, {"8.8.8.8", "1.1.1.1"})


if __name__ == "__main__":
    unittest.main()
