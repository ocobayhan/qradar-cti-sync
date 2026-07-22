from __future__ import annotations

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Request

from qradar_cti_sync.auth import SESSION_COOKIE_NAME, session_is_valid
from qradar_cti_sync.cre_compare.config import cre_port


def require_session(request: Request) -> str:
    """FastAPI dependency, applied to every route below except /health.

    web.py's stdlib server already gates access to /cre/* on the same
    session cookie before this process ever sees the request (see
    WebHandler._proxy_to_cre) -- this is the defense-in-depth half: the
    FastAPI port is still reachable directly inside the same Docker
    network, so this process must not trust a request just because it
    arrived. Reads the *same* qcs_session cookie and validates it against
    the *same* in-memory session store (qradar_cti_sync.auth) the stdlib
    server uses -- one login covers both halves of the app because it's
    genuinely one session, not two synchronized ones."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_is_valid(token):
        raise HTTPException(status_code=401, detail="Oturum geçersiz veya süresi dolmuş")
    return token  # not currently used by callers, but available if a route wants it


def create_app() -> FastAPI:
    """Phase 1 scope: read-only collector + storage, no UI, no diffing yet
    -- so this is deliberately just a health check for now. Later phases
    add real read endpoints (instances, snapshots, diffs) against this same
    app factory, each behind Depends(require_session)."""
    app = FastAPI(title="QRadar CRE Comparator", version="0.1.0")

    @app.get("/health")
    def health() -> dict:
        # Deliberately not behind require_session -- a liveness check reveals
        # nothing sensitive and standard practice leaves health endpoints
        # open (container orchestrators, uptime checks, etc. hit this
        # unauthenticated).
        return {"status": "ok"}

    return app


def run_cre_server(host: str = "0.0.0.0", port: int | None = None) -> None:
    """Blocking -- runs the FastAPI app via uvicorn. Meant to be called
    from inside a dedicated background thread (see web.py's
    run_web_server): uvicorn.Server.run() calls asyncio.run() internally,
    which creates a fresh event loop for whatever thread calls it, so this
    is safe to run alongside the existing stdlib ThreadingHTTPServer in the
    same process. log_config=None so uvicorn doesn't take over the
    process's logging format -- this codebase's background threads use
    bare print() for errors (see auto_sync_loop/config_backup_loop in
    web.py)."""
    resolved_port = port if port is not None else cre_port()
    app = create_app()
    config = uvicorn.Config(app, host=host, port=resolved_port, log_config=None)
    server = uvicorn.Server(config)
    server.run()
