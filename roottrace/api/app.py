from __future__ import annotations

import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from roottrace.api.routes import applications, capabilities, diagnosis, health, investigations
from roottrace.persistence.database import make_engine, make_session_factory
from roottrace.services.execution_service import DurableWorker, ExecutionService, migrate_database


class RequestSizeLimitMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, max_bytes: int = 64 * 1024):
        super().__init__(app)
        self.max_bytes = max_bytes

    async def dispatch(self, request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > self.max_bytes:
            return JSONResponse(status_code=413, content={"error": {"code": "request_too_large", "message": "Request body exceeds the 64 KiB limit."}})
        return await call_next(request)


def create_app(*, database_url: str | None = None, database_path: str | Path | None = None, provider_factory=None, start_worker: bool = True) -> FastAPI:
    resolved_url = database_url or os.environ.get("ROOTTRACE_DATABASE_URL")
    resolved_path = database_path or os.environ.get("ROOTTRACE_DATABASE_PATH")
    engine = make_engine(resolved_url, resolved_path)
    sessions = make_session_factory(engine)
    service = ExecutionService(sessions, provider_factory)
    worker = DurableWorker(service)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        migrate_database(engine)
        service.recover_interrupted()
        if start_worker:
            worker.start()
        try:
            yield
        finally:
            worker.stop()
            engine.dispose()

    app = FastAPI(
        title="RootTrace Investigation API",
        version="0.3.0",
        description="Persistent telemetry investigations with evidence-based diagnosis.",
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        redoc_url="/api/v1/redoc",
        lifespan=lifespan,
    )
    app.state.engine = engine
    app.state.session_factory = sessions
    app.state.execution_service = service
    app.state.worker = worker
    app.add_middleware(RequestSizeLimitMiddleware)
    app.include_router(health.router, prefix="/api/v1")
    app.include_router(investigations.router, prefix="/api/v1")
    app.include_router(diagnosis.router, prefix="/api/v1")
    app.include_router(applications.router, prefix="/api/v1")
    app.include_router(capabilities.router, prefix="/api/v1")

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError):
        fields = [{"field": ".".join(str(part) for part in item.get("loc", ())), "message": item.get("msg", "invalid value")} for item in exc.errors()]
        return JSONResponse(status_code=422, content={"error": {"code": "validation_error", "message": "Request validation failed.", "fields": fields}})

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        detail = exc.detail if isinstance(exc.detail, dict) else {"message": str(exc.detail)}
        return JSONResponse(status_code=exc.status_code, content={"error": {"code": detail.get("code", "http_error"), "message": detail.get("message", "The request could not be completed."), **({"fields": detail["fields"]} if "fields" in detail else {})}})

    @app.exception_handler(Exception)
    async def internal_error(_request: Request, _exc: Exception):
        return JSONResponse(status_code=500, content={"error": {"code": "internal_error", "message": "The request could not be completed."}})

    return app


app = create_app()
