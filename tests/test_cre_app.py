from __future__ import annotations

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from fastapi import HTTPException
from fastapi.testclient import TestClient

from qradar_cti_sync.auth import SESSION_COOKIE_NAME, clear_session, create_session
from qradar_cti_sync.cre_compare.app import create_app, require_session


class CreAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.client = TestClient(create_app())

    def test_health_endpoint_returns_ok(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})

    def test_health_endpoint_requires_no_session_cookie(self) -> None:
        # /health is deliberately not behind require_session -- confirms a
        # request with zero cookies still succeeds.
        response = self.client.get("/health", cookies={})
        self.assertEqual(response.status_code, 200)


class RequireSessionTests(unittest.TestCase):
    """Unit-level: require_session only ever touches request.cookies, so a
    duck-typed stand-in is enough -- no real Starlette Request needed. Once
    Part 4 adds a real protected route, that route gets its own
    TestClient-based integration test; this covers the dependency itself."""

    def test_missing_cookie_raises_401(self) -> None:
        fake_request = SimpleNamespace(cookies={})
        with self.assertRaises(HTTPException) as ctx:
            require_session(fake_request)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_invalid_token_raises_401(self) -> None:
        fake_request = SimpleNamespace(cookies={SESSION_COOKIE_NAME: "not-a-real-token"})
        with self.assertRaises(HTTPException) as ctx:
            require_session(fake_request)
        self.assertEqual(ctx.exception.status_code, 401)

    def test_valid_session_token_is_accepted_and_returned(self) -> None:
        token = create_session("tester")
        try:
            fake_request = SimpleNamespace(cookies={SESSION_COOKIE_NAME: token})
            self.assertEqual(require_session(fake_request), token)
        finally:
            clear_session(token)


if __name__ == "__main__":
    unittest.main()
