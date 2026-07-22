from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.qradar_analytics_client import QRadarAnalyticsClient

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "cre_compare"


def _load_fixture(name: str):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _fake_response(status: int, body: str):
    response = MagicMock()
    response.status = status
    response.read.return_value = body.encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


class QRadarAnalyticsClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = QRadarAnalyticsClient(
            base_url="https://qradar-lab.local", api_token="secret", verify_tls=False
        )

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_list_rules_returns_all_items_on_a_single_page(self, mock_urlopen) -> None:
        rules = _load_fixture("rules_list.json")
        mock_urlopen.return_value = _fake_response(200, json.dumps(rules))

        result = self.client.list_rules(page_size=100)

        self.assertEqual(len(result), 3)
        self.assertEqual(result[0]["name"], "Excessive Firewall Denies From Single Source")

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_list_rules_paginates_across_multiple_pages(self, mock_urlopen) -> None:
        page1 = [{"id": i, "name": f"Rule {i}"} for i in range(2)]
        page2 = [{"id": 2, "name": "Rule 2"}]
        mock_urlopen.side_effect = [
            _fake_response(200, json.dumps(page1)),
            _fake_response(200, json.dumps(page2)),
        ]

        result = self.client.list_rules(page_size=2)

        self.assertEqual(len(result), 3)
        self.assertEqual(mock_urlopen.call_count, 2)

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_get_rule_returns_detail(self, mock_urlopen) -> None:
        detail = _load_fixture("rule_detail.json")
        mock_urlopen.return_value = _fake_response(200, json.dumps(detail))

        result = self.client.get_rule("100001")

        self.assertEqual(result["id"], 100001)

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_get_rule_missing_returns_missing_marker_not_a_crash(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=404, msg="Not Found", hdrs=None, fp=io.BytesIO(b"not found"))
        mock_urlopen.side_effect = error

        result = self.client.get_rule("nonexistent")

        self.assertTrue(result["missing"])

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_list_building_blocks(self, mock_urlopen) -> None:
        blocks = _load_fixture("building_blocks_list.json")
        mock_urlopen.return_value = _fake_response(200, json.dumps(blocks))

        result = self.client.list_building_blocks()

        self.assertEqual(len(result), 2)

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_list_reference_sets_requests_definitional_fields_by_default(self, mock_urlopen) -> None:
        sets = _load_fixture("reference_sets_list.json")
        mock_urlopen.return_value = _fake_response(200, json.dumps(sets))

        result = self.client.list_reference_sets()

        self.assertEqual(len(result), 2)
        requested_url = mock_urlopen.call_args[0][0].full_url
        self.assertIn("number_of_elements", requested_url)
        self.assertNotIn("data(", requested_url)

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_http_error_status_raises_runtime_error(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=401, msg="Unauthorized", hdrs=None, fp=io.BytesIO(b"invalid token"))
        mock_urlopen.side_effect = error

        with self.assertRaises(RuntimeError):
            self.client.list_rules()

    @patch("qradar_cti_sync.cre_compare.qradar_analytics_client.urlopen")
    def test_non_list_response_raises_runtime_error(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, json.dumps({"unexpected": "object"}))

        with self.assertRaises(RuntimeError):
            self.client.list_rules()


if __name__ == "__main__":
    unittest.main()
