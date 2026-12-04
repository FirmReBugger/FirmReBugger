import logging
from contextlib import asynccontextmanager

import anyio
import structlog
import uvicorn
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from firmrebugger.api.live import cpu_sampler
from firmrebugger.api.routes import bugs, jobs, reports, system, tasks
from firmrebugger.core.config import get_settings
from firmrebugger.core.db import migrate, session_scope
from firmrebugger.core.jobs import JobError
from firmrebugger.core.logging import setup_logging
from firmrebugger.storage.importer import import_legacy

log = structlog.get_logger(__name__)

QUIET_PATHS = ("/coverage-summary", "/api/jobs/list", "/api/system/cpu")


class QuietAccessLog(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        return not any(path in message for path in QUIET_PATHS)


def startup() -> None:
    migrate()
    with session_scope() as session:
        import_legacy(session)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await anyio.to_thread.run_sync(startup)
    cpu_sampler.start()
    yield


def create_app() -> FastAPI:
    app = FastAPI(title="FirmReBugger", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.exception_handler(JobError)
    async def job_error(_request: Request, exc: JobError):
        return JSONResponse(
            {"error": str(exc), "success": False}, status_code=exc.status_code
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, exc: RequestValidationError):
        messages = [
            f"{'.'.join(map(str, e['loc'][1:]))}: {e['msg']}" for e in exc.errors()
        ]
        return JSONResponse(
            {"error": "; ".join(messages), "success": False}, status_code=400
        )

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        log.exception("request_failed", path=request.url.path)
        return JSONResponse({"error": str(exc), "success": False}, status_code=500)

    for module in (jobs, tasks, reports, bugs, system):
        app.include_router(module.router)

    dist = (get_settings().base_dir / "src" / "firmrebugger-web" / "dist").resolve()

    @app.get("/{path:path}", include_in_schema=False)
    def spa(path: str):
        target = (dist / path).resolve()
        if path and target.is_file() and target.is_relative_to(dist):
            return FileResponse(target)
        return FileResponse(dist / "index.html")

    return app


def run_web(port: int, host: str = "127.0.0.1") -> None:
    setup_logging("web")
    logging.getLogger("uvicorn.access").addFilter(QuietAccessLog())
    uvicorn.run(create_app(), host=host, port=port, log_config=None)
