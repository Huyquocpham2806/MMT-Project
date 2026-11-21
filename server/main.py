"""FastAPI application factory and entrypoint for OGK Coordination Server."""

from __future__ import annotations

from fastapi import FastAPI

from common.logging_cfg import get_logger, log_flow
from server.config import Settings, load_settings
from server.db import Base, create_db_engine, create_session_factory
from server.routes_auth import router as auth_router
from server.routes_devices import router as devices_router
from server.routes_policy import router as policy_router
from server.routes_realtime import router as realtime_router

_logger = get_logger("ogk.server.main")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the OGK FastAPI application."""
    cfg = settings or load_settings()
    engine = create_db_engine(cfg.database_url)
    Base.metadata.create_all(bind=engine)
    session_factory = create_session_factory(engine)

    app = FastAPI(title="OGK Coordination Server", version="1.0.0")
    app.state.settings = cfg
    app.state.engine = engine
    app.state.session_factory = session_factory

    app.include_router(auth_router)
    app.include_router(devices_router)
    app.include_router(policy_router)
    app.include_router(realtime_router)

    log_flow(_logger, 0, "server", f"OGK Server initialized (env={cfg.env})")
    return app


app = create_app()
