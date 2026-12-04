from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse

from firmrebugger.api.deps import SessionDep
from firmrebugger.api.live import cpu_sampler
from firmrebugger.core.jobs import (
    display_run_number,
    find_run,
    get_view,
    log_path,
    serialize_run,
    visible_views,
)
from firmrebugger.storage.fs import MAX_LOG_CHUNK_BYTES, read_log_chunk

router = APIRouter(prefix="/api/tasks")


@router.get("/list")
def list_tasks(session: SessionDep, job_id: str | None = None):
    views = [get_view(session, job_id)] if job_id else visible_views(session)
    cpu = cpu_sampler.values
    tasks = [serialize_run(view, run, cpu) for view in views for run in view.latest]
    return {"tasks": tasks, "count": len(tasks), "job_id": job_id}


@router.get("/logs")
def task_logs(
    session: SessionDep,
    task_id: str,
    chunk_bytes: int | None = Query(None, ge=1, le=MAX_LOG_CHUNK_BYTES),
    before_offset: int | None = Query(None, ge=0),
):
    view, run = find_run(session, task_id)
    path = log_path(view, run)
    if not path.exists():
        return JSONResponse(
            {"error": f"Log file not found: {path}", "content": "", "exists": False},
            status_code=404,
        )
    return {
        **read_log_chunk(path, before_offset, chunk_bytes),
        "path": str(path),
        "exists": True,
        "task_id": task_id,
        "run_number": display_run_number(view.job, run),
    }
