from __future__ import annotations

import json
import ssl
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

# NOTE: field names/response shapes for /api/analytics/rules and
# /api/analytics/building_blocks are CONFIRMED (checked against IBM's
# official QRadar REST API docs, v17.0: https://ibmsecuritydocs.github.io/
# qradar_api_17.0/) for GET (list), GET (detail), and POST (update).
#
# Both endpoints return only administrative metadata -- id, name,
# type/building_block_type, enabled, owner, origin, base_capacity,
# base_host_id, average_capacity, capacity_timestamp, identifier,
# linked_rule_identifier, creation_date, modification_date. Critically,
# NEITHER endpoint exposes the rule's actual test/condition/logic
# definitions in any form -- not on the list response, not on the
# single-rule detail response, and POST only accepts enabled/owner as
# writable fields. This was checked explicitly on all three operations,
# not assumed from one. There is no other QRadar REST endpoint that
# exposes CRE rule logic either -- it isn't a gap in this client, it's a
# real boundary of the public API surface. Practical effect: cross-instance
# comparison (Phase 2+) can detect metadata drift (renamed, toggled,
# reassigned, SYSTEM rule overridden, definition timestamp diverged) but
# cannot diff *what a rule actually tests for* -- see hashing.py for how
# the content hash is scoped to what's genuinely comparable.
#
# Still genuinely unverified (this client is written defensively around
# it): whether these list endpoints paginate via Range/Content-Range the
# same way /api/reference_data/sets does elsewhere in this codebase, and
# real auth-failure/rate-limit response shapes. Pagination termination
# here doesn't depend on any particular response header being present, and
# callers (collector.py) always persist the full raw response regardless
# of which fields hashing.py selects -- so a wrong assumption on these
# remaining points is still correctable later without re-hitting QRadar.


class QRadarAnalyticsClient:
    """Talks to QRadar's Analytics API (rules, building blocks) plus a
    reference-set *list* endpoint that doesn't exist anywhere else in this
    codebase yet -- qradar.py's QRadarClient.get_reference_set only ever
    fetches one *known* set by name, there's no collection-level list.

    Deliberately NOT an extension of qradar.py's QRadarClient (see the
    Phase 1 plan): that module has zero dedicated test coverage today, and
    this client's retry/error semantics will likely diverge once later
    phases add write-back. Duplicates ~20 lines of HTTP boilerplate on
    purpose rather than coupling the two subsystems' request plumbing
    before either needs it.
    """

    def __init__(
        self,
        base_url: str,
        api_token: str,
        api_version: str = "16.0",
        verify_tls: bool = True,
        timeout: int = 30,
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
            with urlopen(request, timeout=self.timeout, context=self._build_context()) as response:
                return response.status, response.read().decode("utf-8", errors="replace")
        except HTTPError as exc:
            return exc.code, exc.read().decode("utf-8", errors="replace")
        except URLError as exc:
            raise RuntimeError(f"QRadar Analytics request failed: {exc}") from exc

    def _paginated_get(self, path: str, fields: str | None, page_size: int) -> list[dict[str, Any]]:
        # Range: items=START-END mirrors the convention already proven in
        # qradar.py's get_reference_set. Terminates when a page returns
        # fewer items than requested, deliberately not relying on any
        # particular Content-Range-style response header.
        params = {"fields": fields} if fields else None
        results: list[dict[str, Any]] = []
        start = 0
        while True:
            end = start + page_size - 1
            status_code, body = self._request(
                "GET", path, params=params, extra_headers={"Range": f"items={start}-{end}"}
            )
            if status_code >= 400:
                raise RuntimeError(f"Failed to fetch {path}: HTTP {status_code} {body}")
            page = json.loads(body or "[]")
            if not isinstance(page, list):
                raise RuntimeError(
                    f"Unexpected response shape from {path}: expected a list, got {type(page).__name__}"
                )
            results.extend(page)
            if len(page) < page_size:
                break
            start += page_size
        return results

    def list_rules(self, fields: str | None = None, page_size: int = 100) -> list[dict[str, Any]]:
        return self._paginated_get("/api/analytics/rules", fields, page_size)

    def get_rule(self, rule_id: str, fields: str | None = None) -> dict[str, Any]:
        params = {"fields": fields} if fields else None
        status_code, body = self._request(
            "GET", f"/api/analytics/rules/{quote(str(rule_id), safe='')}", params=params
        )
        if status_code == 404:
            return {"id": rule_id, "missing": True}
        if status_code >= 400:
            raise RuntimeError(f"Failed to fetch rule {rule_id}: HTTP {status_code} {body}")
        return json.loads(body or "{}")

    def list_building_blocks(self, fields: str | None = None, page_size: int = 100) -> list[dict[str, Any]]:
        return self._paginated_get("/api/analytics/building_blocks", fields, page_size)

    def list_reference_sets(self, fields: str | None = None, page_size: int = 100) -> list[dict[str, Any]]:
        # Definitional fields only by default -- pulling per-value contents
        # (data(...)) for potentially hundreds of sets in one list call is
        # wasteful and out of Phase 1 scope.
        default_fields = "name,element_type,number_of_elements,time_to_live,timeout_type"
        return self._paginated_get("/api/reference_data/sets", fields or default_fields, page_size)
