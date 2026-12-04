import asyncio
import json

import anyio
from fastapi import APIRouter, Query
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sse_starlette import EventSourceResponse

from firmrebugger.api.deps import SessionDep
from firmrebugger.api.live import jobs_snapshot
from firmrebugger.common import fuzzer_has_coverage
from firmrebugger.core import jobs as job_service
from firmrebugger.core.config import get_settings
from firmrebugger.core.jobs import JobError, JobSpec, get_view
from firmrebugger.storage import coverage
from firmrebugger.storage.fs import MAX_LOG_CHUNK_BYTES, read_log_chunk

router = APIRouter(prefix="/api")


class AddJobsBody(BaseModel):
    jobs: list[JobSpec] = []


class JobIdBody(BaseModel):
    job_id: str


class AutoTriageBody(BaseModel):
    job_id: str
    enabled: bool


class MoveBody(BaseModel):
    job_ids: list[str] = []
    run_name: str = ""
    dry_run: bool = False


def changed() -> None:
    jobs_snapshot.invalidate()


@router.post("/jobs/add", status_code=201)
def add_jobs(body: AddJobsBody, session: SessionDep):
    job_ids = job_service.add_jobs(session, body.jobs)
    session.commit()
    changed()
    return {
        "success": True,
        "jobs_added": len(job_ids),
        "job_ids": job_ids,
        "message": f"Added {len(job_ids)} job(s)",
    }


@router.get("/jobs/list")
def list_jobs():
    return jobs_snapshot.get()


@router.post("/jobs/stop")
def stop_job(body: JobIdBody, session: SessionDep):
    job_service.stop_job(session, body.job_id)
    session.commit()
    changed()
    return {
        "success": True,
        "message": f"Job {body.job_id} stop requested",
        "job_id": body.job_id,
    }


@router.post("/jobs/retry")
def retry_failed(body: JobIdBody, session: SessionDep):
    count = job_service.retry_failed(session, body.job_id)
    session.commit()
    changed()
    return {"success": True, "job_id": body.job_id, "retried": count}


@router.post("/jobs/auto-triage")
def set_auto_triage(body: AutoTriageBody, session: SessionDep):
    job_service.set_auto_triage(session, body.job_id, body.enabled)
    session.commit()
    changed()
    return {"success": True, "job_id": body.job_id, "autoQueueTriaging": body.enabled}


@router.post("/jobs/reorder")
def reorder(body: JobIdBody, session: SessionDep):
    job_service.reorder_up(session, body.job_id)
    session.commit()
    changed()
    return {
        "success": True,
        "message": f"Job {body.job_id} moved up one position",
        "job_id": body.job_id,
    }


@router.post("/jobs/reorder-top")
def reorder_top(body: JobIdBody, session: SessionDep):
    job_service.reorder_top(session, body.job_id)
    session.commit()
    changed()
    return {
        "success": True,
        "message": f"Job {body.job_id} moved to top of queue",
        "job_id": body.job_id,
    }


@router.post("/jobs/delete")
def delete_job(body: JobIdBody, session: SessionDep):
    job_service.delete_job(session, body.job_id)
    session.commit()
    changed()
    return {
        "success": True,
        "message": f"Job {body.job_id} deleted",
        "job_id": body.job_id,
    }


@router.post("/jobs/move")
def move_jobs(body: MoveBody, session: SessionDep):
    moved = job_service.move_jobs(session, body.job_ids, body.run_name, body.dry_run)
    if not body.dry_run:
        session.commit()
        changed()
    return {
        "success": True,
        "dry_run": body.dry_run,
        "run_name": body.run_name.strip(),
        "moved": moved,
    }


@router.get("/campaigns/list")
def list_campaigns(session: SessionDep):
    return {"campaigns": job_service.list_campaigns(session)}


@router.get("/jobs/triage-log")
def triage_log(
    benchmark: str,
    binary: str,
    fuzzer: str,
    run_name: str,
    chunk_bytes: int | None = Query(None, ge=1, le=MAX_LOG_CHUNK_BYTES),
    before_offset: int | None = Query(None, ge=0),
):
    path = (
        get_settings().job_dir(run_name, benchmark, binary, fuzzer)
        / "fuzzing_logs"
        / "triage.log"
    )
    if not path.exists():
        return JSONResponse(
            {
                "error": f"Triage log file not found: {path}",
                "content": "",
                "exists": False,
            },
            status_code=404,
        )
    chunk = read_log_chunk(path, before_offset, chunk_bytes)
    return {
        **chunk,
        "path": str(path),
        "exists": True,
        "benchmark": benchmark,
        "binary": binary,
        "fuzzer": fuzzer,
        "run_name": run_name,
    }


def multifuzz_view(session, job_id):
    try:
        view = get_view(session, job_id)
    except JobError:
        return None
    return view if fuzzer_has_coverage(str(get_settings().base_dir), view.job.fuzzer) else None


@router.get("/jobs/{job_id}/coverage-summary")
def coverage_summary(job_id: str, session: SessionDep):
    view = multifuzz_view(session, job_id)
    if view is None:
        return {"avg_blocks": None, "total_blocks": None, "runs": []}
    total = coverage.total_valid_blocks(view.job.benchmark, view.job.binary)
    return coverage.summary(view.folder, view.job.runs, total)


@router.get("/jobs/{job_id}/coverage-timeseries")
def coverage_timeseries(job_id: str, session: SessionDep, runs: str | None = None):
    view = multifuzz_view(session, job_id)
    if view is None:
        return {"buckets": [], "total_blocks": None, "runs_included": []}
    if runs:
        try:
            selected = sorted({int(r) for r in runs.split(",") if r.strip()})
        except ValueError:
            return JSONResponse({"error": "invalid runs parameter"}, status_code=400)
    else:
        selected = list(range(1, view.job.runs + 1))
    selected = [n for n in selected if 1 <= n <= view.job.runs]
    total = coverage.total_valid_blocks(view.job.benchmark, view.job.binary)
    return coverage.timeseries(view.folder, selected, total)


@router.get("/jobs/stream")
async def stream_jobs():
    async def events():
        last_version = -1
        while True:
            snapshot = await anyio.to_thread.run_sync(jobs_snapshot.get)
            if snapshot["version"] != last_version:
                last_version = snapshot["version"]
                yield {"event": "jobs", "data": json.dumps(snapshot)}
            else:
                yield {"event": "ping", "data": "{}"}
            await asyncio.sleep(1)

    return EventSourceResponse(events(), headers={"X-Accel-Buffering": "no"})
