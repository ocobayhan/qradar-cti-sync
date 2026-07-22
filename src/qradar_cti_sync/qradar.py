from __future__ import annotations

import json
import ssl
from typing import Iterable
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
from urllib.request import Request, urlopen


class QRadarClient:
    def __init__(
        self,
        base_url: str,
        api_token: str,
        api_version: str = "16.0",
        verify_tls: bool = True,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "SEC": api_token,
            "Version": api_version,
            "Accept": "application/json",
        }
        self.verify_tls = verify_tls

    def _build_context(self) -> ssl.SSLContext:
        context = ssl.create_default_context()
        if not self.verify_tls:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        return context

    def _request(
        self,
        method: str,
        path: str,
        params: dict[str, str] | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, str]:
        query = f"?{urlencode(params)}" if params else ""
        url = f"{self.base_url}{path}{query}"
        headers = dict(self.headers)
        if extra_headers:
            headers.update(extra_headers)
        request = Request(url, method=method, headers=headers)
        try:
            with urlopen(request, timeout=30, context=self._build_context()) as response:
                return response.status, response.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")
        except URLError as exc:
            raise RuntimeError(f"QRadar request failed: {exc}") from exc

    def ensure_reference_set(
        self,
        name: str,
        element_type: str,
        time_to_live: str | None = None,
        timeout_type: str | None = None,
    ) -> None:
        status_code, _ = self._request("GET", f"/api/reference_data/sets/{quote(name, safe='')}")
        if status_code == 200:
            return
        if status_code != 404:
            raise RuntimeError(f"Unexpected QRadar status while checking reference set {name}: {status_code}")

        params = {"name": name, "element_type": element_type}
        if time_to_live:
            params["time_to_live"] = time_to_live
        if timeout_type:
            params["timeout_type"] = timeout_type
        status_code, body = self._request("POST", "/api/reference_data/sets", params=params)
        if status_code >= 400:
            raise RuntimeError(f"Failed to create reference set {name}: HTTP {status_code} {body}")

    def add_values(self, reference_set_name: str, values: Iterable[str], source: str) -> int:
        added = 0
        for value in values:
            status_code, body = self._request(
                "POST",
                f"/api/reference_data/sets/{quote(reference_set_name, safe='')}",
                params={"value": value, "source": source},
            )
            if status_code >= 400:
                raise RuntimeError(
                    f"Failed to add value to reference set {reference_set_name}: HTTP {status_code} {body}"
                )
            added += 1
        return added

    def get_reference_set(self, name: str, limit: int = 200) -> dict:
        status_code, body = self._request(
            "GET",
            f"/api/reference_data/sets/{quote(name, safe='')}",
            params={
                "fields": "name,element_type,number_of_elements,time_to_live,timeout_type,data(value,source,first_seen,last_seen)",
            },
            extra_headers={"Range": f"items=0-{max(0, limit - 1)}"},
        )
        if status_code == 404:
            return {
                "name": name,
                "element_type": "",
                "number_of_elements": 0,
                "time_to_live": "",
                "timeout_type": "",
                "data": [],
                "missing": True,
            }
        if status_code >= 400:
            raise RuntimeError(f"Failed to read reference set {name}: HTTP {status_code} {body}")
        return json.loads(body or "{}")

    def delete_value(self, reference_set_name: str, value: str) -> None:
        status_code, body = self._request(
            "DELETE",
            f"/api/reference_data/sets/{quote(reference_set_name, safe='')}/{quote(value, safe='')}",
        )
        if status_code >= 400:
            raise RuntimeError(
                f"Failed to delete value from reference set {reference_set_name}: HTTP {status_code} {body}"
            )

    def delete_reference_set(self, reference_set_name: str) -> None:
        # Whole-set deletion -- distinct from delete_value above (one
        # value). Irreversible on the QRadar side (the set definition and
        # every value in it are gone, not just unmanaged by this app), so
        # callers must gate this behind an explicit confirmation.
        status_code, body = self._request(
            "DELETE", f"/api/reference_data/sets/{quote(reference_set_name, safe='')}"
        )
        if status_code >= 400 and status_code != 404:
            raise RuntimeError(f"Failed to delete reference set {reference_set_name}: HTTP {status_code} {body}")
