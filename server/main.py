"""FastAPI application factory and entrypoint for OGK Coordination Server."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.staticfiles import StaticFiles

from common.logging_cfg import get_logger, log_flow
from server.config import Settings, load_settings
from server.db import Base, create_db_engine, create_session_factory
from server.routes_auth import router as auth_router
from server.routes_devices import router as devices_router
from server.routes_policy import router as policy_router
from server.routes_realtime import router as realtime_router
from server.security import IpRateLimiter

_logger = get_logger("ogk.server.main")
_DEFAULT_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; "
    "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
    "base-uri 'self'; form-action 'self'"
)


def create_app(
    settings: Settings | None = None,
    dashboard_dir: Path | None = None,
) -> FastAPI:
    """Create and configure the OGK FastAPI application."""
    cfg = settings or load_settings()
    engine = create_db_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = create_session_factory(engine)

    app = FastAPI(title="OGK Coordination Server", version="1.0.0")
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.auth_limiter = IpRateLimiter(max_requests=20, window_sec=60)
    app.state.enroll_limiter = IpRateLimiter(max_requests=15, window_sec=60)
    app.state.refresh_limiter = IpRateLimiter(max_requests=30, window_sec=60)
    app.state.request_limiter = IpRateLimiter(max_requests=20, window_sec=60)

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next) -> Response:
        """Attach defense-in-depth browser & API security headers to every HTTP response."""
        response: Response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Content-Security-Policy", _DEFAULT_CSP)
        # Prevent caching of sensitive API JSON and dashboard UI assets so updates load immediately.
        content_type = response.headers.get("content-type", "")
        if (
            "application/json" in content_type
            or any(t in content_type for t in ("text/html", "javascript", "text/css"))
            or request.url.path.startswith(
                ("/auth", "/children", "/devices", "/child-view", "/policy", "/ping")
            )
        ):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    app.include_router(auth_router)
    app.include_router(devices_router)
    app.include_router(policy_router)
    app.include_router(realtime_router)

    static_dir = dashboard_dir or (Path(__file__).resolve().parent.parent / "dashboard")
    if static_dir.is_dir() and (static_dir / "index.html").is_file():
        app.mount("/", StaticFiles(directory=str(static_dir), html=True), name="dashboard")

    log_flow(_logger, 0, "server", f"OGK Server initialized (env={cfg.env})")
    return app


app = create_app()
