import time

import structlog

from firmrebugger.core.jobs import JobView, display_run_number, timing
from firmrebugger.core.states import LEGACY_TASK_STATUS
from firmrebugger.storage.legacy_export import write_json_atomic

log = structlog.get_logger(__name__)


def export_job(view: JobView) -> None:
    job = view.job
    if not view.folder.is_dir():
        return
    now = time.time()
    status = view.status
    _, progress = timing(view, status, now)
    triage = job.mode == "Triaging"
    tasks = []
    for run in view.latest:
        task = {
            "task_id": run.id,
            "run_number": display_run_number(job, run),
            "status": LEGACY_TASK_STATUS[run.state],
            "created_at": run.created_at,
            "started_at": run.started_at,
            "completed_at": run.ended_at,
            "core_idx": run.cores if triage else (run.cores[0] if run.cores else None),
            "container_name": run.container_name,
            "duration": job.duration,
            "stop_reason": run.stop_reason,
            "fail_reason": run.fail_reason,
            "exit_code": run.exit_code,
            "attempt": run.attempt,
        }
        if run.started_at and run.ended_at:
            task["elapsed_time"] = round(run.ended_at - run.started_at, 2)
        tasks.append(task)
    data = {
        "job_id": job.id,
        "fuzzer": job.fuzzer,
        "binary": job.binary,
        "benchmark": job.benchmark,
        "mode": job.mode,
        "duration": job.duration,
        "runs": job.runs,
        "run_name": job.run_name,
        "auto_queue_triaging": job.auto_triage,
        "status": status,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "ended_at": job.ended_at or now,
        "progress": progress,
        "completed_runs": sum(r.state == "succeeded" for r in view.latest),
        "manually_stopped": job.manually_stopped,
        "memory_limit": job.memory_limit,
        "tasks": tasks,
    }
    path = view.folder / ("triage_info.json" if triage else "frb_info.json")
    try:
        write_json_atomic(path, data)
    except OSError as error:
        log.warning("export_failed", job_id=job.id, error=str(error))
        return
    if job.source == "legacy":
        job.source_path = str(path)
        job.source_mtime = path.stat().st_mtime
