from __future__ import annotations

import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import uvicorn

from qradar_cti_sync.config import save_config
from qradar_cti_sync.cre_compare.app import create_app
from qradar_cti_sync.web import WebHandler, default_config


class CreProxyTests(unittest.TestCase):
    """Requires the [cre] extras (fastapi/uvicorn) -- spins up a real
    FastAPI/uvicorn backend and a real stdlib WebHandler server on distinct
    ephemeral ports, and confirms a request through the stdlib server's
    /cre/* branch (WebHandler._proxy_to_cre) actually reaches the FastAPI
    backend and streams its response back, not just that both servers can
    independently answer requests (already covered manually in Pass 9)."""

    @classmethod
    def setUpClass(cls) -> None:
        os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)
        cls.temp_dir = Path(tempfile.mkdtemp(prefix="qcs_cre_proxy_test_"))
        # auth_required() also checks for a DB-stored admin credential when
        # the env var is absent (see StoredAdminCredentialTests) -- isolate
        # this class's DB path so it can never accidentally pick up a
        # credential set against the default state/qradar_cti_sync.db path
        # (e.g. a real one an operator set from the Gelişmiş tab), which
        # would make every proxied request here land on the login page
        # instead of actually reaching the backend.
        cls._original_db_path = os.environ.get("QRADAR_CTI_SYNC_DB_PATH")
        os.environ["QRADAR_CTI_SYNC_DB_PATH"] = str(cls.temp_dir / "app.db")
        cls.config_path = cls.temp_dir / "config.json"
        save_config(default_config(), cls.config_path)

        cls.cre_server = uvicorn.Server(
            uvicorn.Config(create_app(), host="127.0.0.1", port=0, log_config=None)
        )
        cls.cre_thread = threading.Thread(target=cls.cre_server.run, daemon=True)
        cls.cre_thread.start()
        deadline = time.time() + 5
        while not getattr(cls.cre_server, "started", False) and time.time() < deadline:
            time.sleep(0.05)
        if not cls.cre_server.started:
            raise RuntimeError("uvicorn test server did not start within 5s")
        cls.cre_port = cls.cre_server.servers[0].sockets[0].getsockname()[1]
        os.environ["QRADAR_CTI_SYNC_CRE_PORT"] = str(cls.cre_port)

        class Handler(WebHandler):
            app_config_path = cls.config_path

        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.cre_server.should_exit = True
        cls.cre_thread.join(timeout=5)
        os.environ.pop("QRADAR_CTI_SYNC_CRE_PORT", None)
        if cls._original_db_path is None:
            os.environ.pop("QRADAR_CTI_SYNC_DB_PATH", None)
        else:
            os.environ["QRADAR_CTI_SYNC_DB_PATH"] = cls._original_db_path
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def _connection(self) -> http.client.HTTPConnection:
        return http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)

    def test_proxy_reaches_the_cre_backend_and_streams_its_response(self) -> None:
        conn = self._connection()
        try:
            conn.request("GET", "/cre/health")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(body), {"status": "ok"})
            # Content-Length must be recomputed from the actual relayed
            # body, not blindly forwarded -- this is the property that
            # matters, not the header's mere presence.
            self.assertEqual(resp.getheader("Content-Length"), str(len(body)))
        finally:
            conn.close()

    def test_proxy_strips_the_cre_prefix_before_forwarding(self) -> None:
        # /cre/health/ (trailing slash the real route doesn't define) must
        # still reach the FastAPI backend and get a real routing decision
        # from it (307 redirect, per Starlette's default trailing-slash
        # handling) -- not a stdlib 404, which is what a broken/absent
        # prefix-strip would produce instead.
        conn = self._connection()
        try:
            conn.request("GET", "/cre/health/")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 307)
        finally:
            conn.close()

    def test_unauthenticated_request_gets_the_login_page_not_the_backend(self) -> None:
        os.environ["QRADAR_CTI_SYNC_UI_PASSWORD"] = "test-secret"
        try:
            conn = self._connection()
            try:
                conn.request("GET", "/cre/health")
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 200)  # the login page itself, not a proxied response
                self.assertNotEqual(json.loads(body) if body.startswith(b"{") else None, {"status": "ok"})
                self.assertIn("Giriş", body.decode("utf-8"))
            finally:
                conn.close()
        finally:
            os.environ.pop("QRADAR_CTI_SYNC_UI_PASSWORD", None)

    def test_backend_unreachable_returns_a_friendly_503_not_a_crash(self) -> None:
        # Point the proxy at a port nothing is listening on.
        os.environ["QRADAR_CTI_SYNC_CRE_PORT"] = "1"
        try:
            conn = self._connection()
            try:
                conn.request("GET", "/cre/health")
                resp = conn.getresponse()
                body = resp.read()
                self.assertEqual(resp.status, 503)
                self.assertIn("etkin değil", body.decode("utf-8"))
            finally:
                conn.close()
        finally:
            os.environ["QRADAR_CTI_SYNC_CRE_PORT"] = str(self.cre_port)


if __name__ == "__main__":
    unittest.main()
