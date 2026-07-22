from __future__ import annotations

import json
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

# MITRE ATT&CK tagging is NOT part of the core /api/analytics/rules endpoint
# (confirmed against IBM's official docs -- see qradar_analytics_client.py's
# module note). It comes from a separately-installed QRadar App, "Use Case
# Manager", reachable via the app-proxy REST path below. The POST method and
# the SEC-header auth pattern are confirmed from one example only; the exact
# response body shape is NOT publicly documented -- IBM's own docs point
# only to an interactive Swagger UI visible from inside a real QRadar
# Console (Admin > Apps > QRadar Use Case Manager > API Docs), and the app
# may not even be installed on a given Console.
#
# This client is written defensively around that gap: it never parses
# specific tactic/technique field names (that would be guessing at an
# unconfirmed shape), and get_rule_mapping() never raises for ANY failure --
# missing app (404), connection error, timeout, or a response that doesn't
# parse as a JSON object all collapse to None. Callers (the lazy MITRE
# toggle fragment endpoint in web.py) treat None uniformly as "no data
# available," and a truthy dict as a generic presence signal only.
_MAPPING_PATH = "/console/plugins/app_proxy:UseCaseManager_Service/api/mappings/by_name"


class UseCaseManagerClient:
    def __init__(
        self,
        base_url: str,
        api_token: str,
        api_version: str = "16.0",
        verify_tls: bool = True,
        timeout: int = 15,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {"SEC": api_token, "Version": api_version, "Accept": "application/json"}
        self.verify_tls = verify_tls
        self.timeout = timeout

    def _build_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    def _request(self, method: str, path: str, params: dict[str, str] | None = None) -> tuple[int, str]:
        query = f"?{urlencode(params)}" if params else ""
        url = f"{self.base_url}{path}{query}"
        request = Request(url, method=method, headers=dict(self.headers))
        try:
            with urlopen(request, timeout=self.timeout, context=self._build_context()) as response:
                return response.status, response.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")
        except URLError as exc:
            raise RuntimeError(f"Use Case Manager request failed: {exc}") from exc

    def get_rule_mapping(self, rule_id: str) -> dict[str, Any] | None:
        """Best-effort MITRE mapping lookup for one rule. Never raises.

        Deliberately does NOT rely on _request's own except HTTPError/except
        URLError clauses to be exhaustive: a timeout while waiting for or
        reading a response (h.getresponse()/response.read(), both outside
        urllib's own do_open try/except OSError block) raises a bare
        TimeoutError/socket.timeout that neither of those clauses catches,
        so it would otherwise propagate straight out of _request. This
        top-level except Exception is what actually makes "never raises"
        true, not the reused _request plumbing."""
        try:
            status, body = self._request("POST", _MAPPING_PATH, params={"rule_id": str(rule_id)})
            if status >= 400:
                return None
            parsed = json.loads(body or "null")
            if not isinstance(parsed, dict) or not parsed:
                return None
            return parsed
        except Exception:
            return None
