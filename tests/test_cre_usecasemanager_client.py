from __future__ import annotations

import io
import json
import socket
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError, URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from qradar_cti_sync.cre_compare.usecasemanager_client import UseCaseManagerClient


def _fake_response(status: int, body: str):
    response = MagicMock()
    response.status = status
    response.read.return_value = body.encode("utf-8")
    response.__enter__.return_value = response
    response.__exit__.return_value = False
    return response


class UseCaseManagerClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = UseCaseManagerClient(
            base_url="https://qradar-lab.local", api_token="secret", verify_tls=False
        )

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_returns_mapping_dict_on_success(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, json.dumps({"tactics": ["TA0001"]}))

        result = self.client.get_rule_mapping("100001")

        self.assertEqual(result, {"tactics": ["TA0001"]})
        # POST, not GET -- and rule_id travels as a query param, matching
        # the one confirmed example, not as a request body.
        request = mock_urlopen.call_args[0][0]
        self.assertEqual(request.get_method(), "POST")
        self.assertIn("rule_id=100001", request.full_url)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_app_not_installed_404_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.side_effect = HTTPError(
            url="x", code=404, msg="Not Found", hdrs=None, fp=io.BytesIO(b"not found")
        )

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_connection_error_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.side_effect = URLError("connection refused")

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_malformed_json_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{not valid json")

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_timeout_raised_after_connect_returns_none_not_raises(self, mock_urlopen) -> None:
        # The specific case the adversarial review flagged: a bare
        # TimeoutError/socket.timeout (they're the same type on Python
        # 3.10+) from response.read()/getresponse() sits OUTSIDE _request's
        # except HTTPError/except URLError clauses. If get_rule_mapping's
        # own top-level catch were narrowed to mirror only those two
        # exception types, this would propagate and violate the "never
        # raises" contract.
        mock_urlopen.side_effect = socket.timeout("timed out")

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_http_error_status_in_2xx_body_but_over_400_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.side_effect = HTTPError(
            url="x", code=500, msg="Internal Server Error", hdrs=None, fp=io.BytesIO(b"boom")
        )

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_empty_dict_body_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, "{}")

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_non_dict_json_body_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.return_value = _fake_response(200, json.dumps(["unexpected", "list"]))

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)

    @patch("qradar_cti_sync.cre_compare.usecasemanager_client.urlopen")
    def test_generic_exception_during_request_returns_none(self, mock_urlopen) -> None:
        mock_urlopen.side_effect = ValueError("something unexpected")

        result = self.client.get_rule_mapping("100001")

        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
