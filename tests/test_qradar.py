from __future__ import annotations

import io
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.qradar import QRadarClient


def _fake_response(status: int, body: str):
    response = MagicMock()
    response.status = status
    response.read.return_value = body.encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


class QRadarClientTests(unittest.TestCase):
    """qradar.py had zero dedicated test coverage before this -- Part 2/4
    of the QRadar-instance-registry unification lean on this class more
    heavily than before (the core publish path, and now direct
    cross-instance reference-set management), so it's worth proving
    correct rather than only exercised indirectly."""

    def setUp(self) -> None:
        self.client = QRadarClient(base_url="https://qradar-lab.local", api_token="secret", verify_tls=False)

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_ensure_reference_set_skips_creation_when_set_already_exists(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        self.client.ensure_reference_set("SET_A", element_type="IP")
        self.assertEqual(mock_urlopen.call_count, 1)  # only the existence GET, no POST

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_ensure_reference_set_creates_when_missing(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=404, msg="Not Found", hdrs=None, fp=io.BytesIO(b"not found"))
        mock_urlopen.side_effect = [error, _fake_response(201, "{}")]
        self.client.ensure_reference_set("SET_A", element_type="IP", time_to_live="7 days", timeout_type="LAST_SEEN")
        self.assertEqual(mock_urlopen.call_count, 2)  # GET (404) then POST (create)

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_ensure_reference_set_raises_on_unexpected_status(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(500, "server error")
        with self.assertRaises(RuntimeError):
            self.client.ensure_reference_set("SET_A", element_type="IP")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_add_values_posts_each_value_and_returns_count(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        added = self.client.add_values("SET_A", ["1.1.1.1", "2.2.2.2"], source="test")
        self.assertEqual(added, 2)
        self.assertEqual(mock_urlopen.call_count, 2)

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_add_values_raises_on_failure_partway(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=400, msg="Bad Request", hdrs=None, fp=io.BytesIO(b"bad value"))
        mock_urlopen.side_effect = [_fake_response(200, "{}"), error]
        with self.assertRaises(RuntimeError):
            self.client.add_values("SET_A", ["1.1.1.1", "not-valid"], source="test")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_get_reference_set_returns_missing_marker_on_404_not_a_crash(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=404, msg="Not Found", hdrs=None, fp=io.BytesIO(b"not found"))
        mock_urlopen.side_effect = error
        result = self.client.get_reference_set("SET_A")
        self.assertTrue(result["missing"])
        self.assertEqual(result["data"], [])

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_get_reference_set_parses_real_payload(self, mock_urlopen) -> None:
        payload = {
            "name": "SET_A",
            "element_type": "IP",
            "number_of_elements": 2,
            "time_to_live": "7 days",
            "timeout_type": "LAST_SEEN",
            "data": [{"value": "1.1.1.1", "source": "test", "first_seen": "x", "last_seen": "y"}],
        }
        mock_urlopen.return_value = _fake_response(200, json.dumps(payload))
        result = self.client.get_reference_set("SET_A")
        self.assertEqual(result["number_of_elements"], 2)
        self.assertEqual(result["data"][0]["value"], "1.1.1.1")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_value_succeeds_silently(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        self.client.delete_value("SET_A", "1.1.1.1")  # no exception = success

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_value_raises_on_failure(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(500, "server error")
        with self.assertRaises(RuntimeError):
            self.client.delete_value("SET_A", "1.1.1.1")

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_reference_set_succeeds_silently(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")
        self.client.delete_reference_set("SET_A")  # no exception = success

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_reference_set_treats_already_gone_as_success(self, mock_urlopen) -> None:
        error = HTTPError(url="x", code=404, msg="Not Found", hdrs=None, fp=io.BytesIO(b"not found"))
        mock_urlopen.side_effect = error
        self.client.delete_reference_set("SET_A")  # 404 (already deleted) is not an error here

    @patch("qradar_cti_sync.qradar.urlopen")
    def test_delete_reference_set_raises_on_real_failure(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(500, "server error")
        with self.assertRaises(RuntimeError):
            self.client.delete_reference_set("SET_A")


if __name__ == "__main__":
    unittest.main()
