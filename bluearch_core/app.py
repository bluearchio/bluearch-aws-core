"""FastAPI application factory for BlueArch Core."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI

from . import __version__
from .database import initialize_database
from .routers import (
    accounts,
    assume_role,
    context,
    core,
    event_tracking,
    governance,
    infrastructure,
    jobs,
    notifications,
    resources,
    scans,
    setup,
    storage,
    templates,
)
from .security import ensure_service_token


def create_app() -> FastAPI:
    @asynccontextmanager
    async def lifespan(_: FastAPI):
        initialize_database()
        ensure_service_token()
        yield

    app = FastAPI(
        title="BlueArch Core API",
        version=__version__,
        description="Local shared runtime API for BlueArch products.",
        lifespan=lifespan,
    )

    app.include_router(core.router)
    app.include_router(setup.router)
    app.include_router(templates.router)
    app.include_router(accounts.router)
    app.include_router(assume_role.router)
    app.include_router(context.system_router)
    app.include_router(context.legacy_router)
    app.include_router(event_tracking.router)
    app.include_router(infrastructure.router)
    app.include_router(jobs.router)
    app.include_router(governance.router)
    app.include_router(resources.router)
    app.include_router(scans.router)
    app.include_router(notifications.router)
    app.include_router(storage.router)
    return app


app = create_app()
