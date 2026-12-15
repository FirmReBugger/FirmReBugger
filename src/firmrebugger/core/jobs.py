import os
import re
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from pydantic import BaseModel
from sqlmodel import Session, col, delete, func, select

from firmrebugger.common import fuzzer_has_coverage
from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Event, Job, Run
from firmrebugger.core.states import (
    ACTIVE,
    LEGACY_TASK_STATUS,
    job_status,
    latest_attempts,
    lifecycle,
)
from firmrebugger.engine.preflight import job_problems
from firmrebugger.storage.archive import in_progress
from firmrebugger.storage.fs import remove_tree
from firmrebugger.storage.legacy_export import patch_info

CAMPAIGN_NAME_RE = re.compile(r"[A-Za-z0-9._-]+")
MOVABLE_STATUSES = {"completed", "stopped", "error"}


class JobError(Exception):
    def __init__(self, message: str, status_code: int = 400):
        super().__init__(message)
        self.status_code = status_code


class JobSpec(BaseModel):
    job_id: str
    fuzzer: str
    benchmark: str
    binary: str
    duration: int
    runs: int
    cores: int | None = None
    mode: Literal["Fuzzing", "Triaging"]
    run_name: str = ""
    autoQueueTriaging: bool = True
    memoryLimit: int | None = None


@dataclass
class JobView:
    job: Job
    runs: list[Run]

    @property
    def latest(self) -> list[Run]:
        return latest_attempts(self.runs)

    @property
    def status(self) -> str:
        return job_status(self.runs)

    @property
    def folder_key(self) -> tuple[str, str, str, str]:
        return folder_key(self.job)

    @property
    def folder(self) -> Path:
        return job_dir(self.job)


def folder_key(job: Job) -> tuple[str, str, str, str]:
    return (job.run_name, job.benchmark, job.binary, job.fuzzer)


def job_dir(job: Job) -> Path:
    return get_settings().job_dir(*folder_key(job))


def load_views(session: Session, job_ids: list[str] | None = None) -> list[JobView]:
    job_query = select(Job)
    run_query = select(Run)
    if job_ids is not None:
        job_query = job_query.where(col(Job.id).in_(job_ids))
        run_query = run_query.where(col(Run.job_id).in_(job_ids))
    runs_by_job: dict[str, list[Run]] = defaultdict(list)
    for run in session.exec(run_query):
        runs_by_job[run.job_id].append(run)
    return [JobView(job, runs_by_job[job.id]) for job in session.exec(job_query)]


def get_view(session: Session, job_id: str) -> JobView:
    views = load_views(session, [job_id])
    if not views:
        raise JobError(f"Job {job_id} not found", 404)
    return views[0]


def queue_order(view: JobView) -> tuple:
    return (view.job.queue_pos is None, view.job.queue_pos or 0, view.job.created_at)


def visible_views(session: Session) -> list[JobView]:
    views = load_views(session)
    statuses = {view.job.id: view.status for view in views}
    triaged = {
        view.folder_key
        for view in views
        if view.job.mode == "Triaging" and statuses[view.job.id] == "completed"
    }
    visible = []
    for view in views:
        status = statuses[view.job.id]
        if view.job.mode == "Triaging" and not view.job.manually_stopped:
            if status == "completed":
                continue
            if status == "error" and view.folder_key in triaged:
                continue
        visible.append(view)
    running = [v for v in visible if statuses[v.job.id] == "running"]
    queued = sorted(
        (v for v in visible if statuses[v.job.id] == "queued"), key=queue_order
    )
    others = sorted(
        (v for v in visible if statuses[v.job.id] not in ("running", "queued")),
        key=lambda v: v.job.created_at,
    )
    return running + queued + others


def percent_of(elapsed: float, duration: int) -> float:
    return min(100, round(elapsed / duration * 100, 2)) if duration > 0 else 0


def timing(view: JobView, status: str, now: float) -> tuple[float, float]:
    job = view.job
    if job.started_at is None:
        return 0, 0
    if status == "completed":
        return job.duration, 100
    if status in ("running", "stopping"):
        elapsed = round(now - job.started_at)
        if job.mode == "Triaging":
            return elapsed, job.progress or 0
        return elapsed, percent_of(elapsed, job.duration)
    if status in ("stopped", "error"):
        ends = [r.ended_at for r in view.latest if r.ended_at]
        end = max(ends) if ends else job.ended_at or now
        elapsed = round(end - job.started_at)
        return elapsed, percent_of(elapsed, job.duration)
    return 0, 0


def serialize_job(view: JobView, now: float) -> dict:
    job = view.job
    status = view.status
    elapsed, progress = timing(view, status, now)
    latest = view.latest
    return {
        "id": job.id,
        "mode": job.mode,
        "benchmark": job.benchmark,
        "fuzzer": job.fuzzer,
        "coverage": fuzzer_has_coverage(str(get_settings().base_dir), job.fuzzer),
        "binary": job.binary,
        "runs": job.runs,
        "cores": job.cores,
        "completedRuns": sum(r.state == "succeeded" for r in latest),
        "time": job.duration,
        "status": status,
        "progress": progress,
        "createdAt": job.created_at,
        "startedAt": job.started_at,
        "elapsedTime": elapsed,
        "run_name": job.run_name,
        "run_path": str(view.folder),
        "autoQueueTriaging": job.auto_triage,
        "triaged": (view.folder / "frb_report.json").exists(),
        "memoryLimit": job.memory_limit,
        "source": job.source,
        "failReasons": dict(
            Counter(r.fail_reason for r in latest if r.state == "failed")
        ),
    }


def display_run_number(job: Job, run: Run) -> str | int:
    return run.run_number if job.mode == "Triaging" else f"{run.run_number:02d}"


def serialize_run(view: JobView, run: Run, cpu: list[float]) -> dict:
    job = view.job
    triage = job.mode == "Triaging"
    status = LEGACY_TASK_STATUS[run.state]
    core_idx = run.cores if triage else (run.cores[0] if run.cores else None)
    cpu_usage = None
    if status == "running" and run.cores and cpu:
        values = [cpu[c] if 0 <= c < len(cpu) else 0.0 for c in run.cores]
        cpu_usage = values if triage else values[0]
    return {
        "task_id": run.id,
        "job_id": job.id,
        "fuzzer": job.fuzzer,
        "duration": job.duration,
        "binary": job.binary,
        "run_number": display_run_number(job, run),
        "mode": job.mode,
        "benchmark": job.benchmark,
        "status": status,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "completed_at": run.ended_at,
        "run_name": job.run_name,
        "runs": job.runs,
        "core_idx": core_idx,
        "container_name": run.container_name,
        "cpu_usage": cpu_usage,
        "attempt": run.attempt,
        "fail_reason": run.fail_reason,
        "exit_code": run.exit_code,
        "oom_killed": run.oom_killed,
        "stop_reason": run.stop_reason,
    }


def log_path(view: JobView, run: Run) -> Path:
    name = (
        "triage.log" if view.job.mode == "Triaging" else f"log-{run.run_number:02d}.log"
    )
    return view.folder / "fuzzing_logs" / name


def find_run(session: Session, run_id: str) -> tuple[JobView, Run]:
    run = session.get(Run, run_id)
    if run is None:
        raise JobError(f"Task {run_id} not found", 404)
    return get_view(session, run.job_id), run


def next_queue_pos(session: Session) -> int:
    return (session.exec(select(func.max(Job.queue_pos))).one() or 0) + 1


def new_runs(job: Job) -> list[Run]:
    if job.mode == "Triaging":
        return [Run(id=f"{job.id}-triage", job_id=job.id, run_number=job.runs)]
    return [
        Run(id=f"{job.id}-run{n}", job_id=job.id, run_number=n)
        for n in range(1, job.runs + 1)
    ]


def add_jobs(session: Session, specs: list[JobSpec]) -> list[str]:
    if not specs:
        raise JobError("At least one job is required")
    position = next_queue_pos(session)
    job_ids = []
    for spec in specs:
        if spec.runs < 1:
            raise JobError(f"Invalid runs value for job {spec.job_id}: must be >= 1")
        if spec.cores is not None and spec.cores < 1:
            raise JobError(f"Invalid cores value for job {spec.job_id}: must be >= 1")
        if spec.duration < 0:
            raise JobError(
                f"Invalid duration value for job {spec.job_id}: must be >= 0"
            )
        if spec.memoryLimit is not None and spec.memoryLimit <= 0:
            raise JobError(f"Invalid memory limit for job {spec.job_id}")
        if session.get(Job, spec.job_id) is not None:
            raise JobError(f"Job {spec.job_id} already exists", 409)
        job = Job(
            id=spec.job_id,
            mode=spec.mode,
            benchmark=spec.benchmark,
            binary=spec.binary,
            fuzzer=spec.fuzzer,
            run_name=spec.run_name,
            duration=spec.duration,
            runs=spec.runs,
            cores=spec.cores if spec.mode == "Triaging" else None,
            queue_pos=position,
            auto_triage=spec.autoQueueTriaging and spec.mode == "Fuzzing",
            memory_limit=spec.memoryLimit,
        )
        problems = job_problems(job)
        if problems:
            raise JobError(f"Cannot queue {spec.job_id}: " + "; ".join(problems))
        position += 1
        session.add(job)
        session.flush()
        session.add_all(new_runs(job))
        session.add(
            Event(kind="job_added", job_id=job.id, message=f"{job.mode} job queued")
        )
        job_ids.append(job.id)
    return job_ids


def stop_job(session: Session, job_id: str) -> None:
    view = get_view(session, job_id)
    job = view.job
    job.manually_stopped = True
    job.stop_requested = True
    for run in view.latest:
        machine = lifecycle(run)
        if run.state == "queued":
            machine.halt()
            run.stop_reason = "user_stop"
            run.ended_at = time.time()
        elif run.state in ("preparing", "running"):
            machine.request_stop()
            run.stop_reason = "user_stop"
        session.add(run)
    if job.mode == "Triaging":
        for other in session.exec(
            select(Job).where(
                Job.mode == "Fuzzing",
                Job.run_name == job.run_name,
                Job.benchmark == job.benchmark,
                Job.binary == job.binary,
                Job.fuzzer == job.fuzzer,
                col(Job.auto_triage).is_(True),
            )
        ):
            other.auto_triage = False
            patch_info(other, auto_queue_triaging=False)
            session.add(other)
    session.add(job)
    session.add(Event(kind="stop_requested", job_id=job_id, message="Stop requested"))


def retry_failed(session: Session, job_id: str) -> int:
    view = get_view(session, job_id)
    job = view.job
    failed = [r for r in view.latest if r.state == "failed"]
    if not failed:
        raise JobError(f"Job {job_id} has no failed runs to retry")
    for run in failed:
        attempt = run.attempt + 1
        base = (
            f"{job.id}-triage"
            if job.mode == "Triaging"
            else f"{job.id}-run{run.run_number}"
        )
        session.add(
            Run(
                id=f"{base}-a{attempt}",
                job_id=job.id,
                run_number=run.run_number,
                attempt=attempt,
            )
        )
    job.manually_stopped = False
    job.stop_requested = False
    job.ended_at = None
    job.queue_pos = next_queue_pos(session)
    job.source = "native"
    session.add(job)
    session.add(
        Event(
            kind="retry_queued",
            job_id=job_id,
            message=f"{len(failed)} run(s) re-queued",
        )
    )
    return len(failed)


def set_auto_triage(session: Session, job_id: str, enabled: bool) -> None:
    job = get_view(session, job_id).job
    if job.mode != "Fuzzing":
        raise JobError("Auto-triage setting can only be changed for Fuzzing jobs")
    job.auto_triage = enabled
    patch_info(job, auto_queue_triaging=enabled)
    session.add(job)


def queued_views(session: Session) -> list[JobView]:
    return sorted(
        (v for v in load_views(session) if v.status == "queued"), key=queue_order
    )


def reorder_up(session: Session, job_id: str) -> None:
    queue = queued_views(session)
    ids = [v.job.id for v in queue]
    if job_id not in ids or ids.index(job_id) == 0:
        return
    index = ids.index(job_id)
    queue[index - 1], queue[index] = queue[index], queue[index - 1]
    for position, view in enumerate(queue, start=1):
        view.job.queue_pos = position
        session.add(view.job)


def reorder_top(session: Session, job_id: str) -> None:
    queue = queued_views(session)
    if job_id not in {v.job.id for v in queue}:
        return
    lowest = min(v.job.queue_pos or 0 for v in queue)
    job = session.get(Job, job_id)
    job.queue_pos = lowest - 1
    session.add(job)


def ensure_not_archiving(folder: Path) -> None:
    if in_progress(folder):
        raise JobError(
            f"{folder.name} is being archived right now; try again shortly", 409
        )


def delete_job(session: Session, job_id: str) -> None:
    view = get_view(session, job_id)
    siblings = [v for v in load_views(session) if v.folder_key == view.folder_key]
    if any(r.state in ACTIVE for v in siblings for r in v.latest):
        raise JobError(f"Job {job_id} still has active runs; stop it first", 409)
    ensure_not_archiving(view.folder)
    remove_tree(view.folder)
    sibling_ids = [v.job.id for v in siblings]
    session.exec(delete(Run).where(col(Run.job_id).in_(sibling_ids)))
    session.exec(delete(Job).where(col(Job.id).in_(sibling_ids)))
    session.add(Event(kind="job_deleted", job_id=job_id, message=str(view.folder)))


def plan_move(session: Session, job_ids: list[str], new_run_name: str) -> list[dict]:
    new_run_name = (new_run_name or "").strip()
    if not new_run_name:
        raise JobError("Campaign name is required", 409)
    if not CAMPAIGN_NAME_RE.fullmatch(new_run_name) or new_run_name in (".", ".."):
        raise JobError(
            "Campaign name may only contain letters, digits, '.', '_' and '-'", 409
        )
    if not job_ids:
        raise JobError("No jobs selected", 409)

    views = load_views(session)
    by_id = {v.job.id: v for v in views}
    keys = []
    for job_id in job_ids:
        if job_id not in by_id:
            raise JobError(f"Job {job_id} not found", 409)
        if by_id[job_id].folder_key not in keys:
            keys.append(by_id[job_id].folder_key)

    settings = get_settings()
    plan = []
    destinations = set()
    for key in keys:
        run_name, benchmark, binary, fuzzer = key
        label = f"{benchmark}-{binary}-{fuzzer}"
        if run_name == new_run_name:
            raise JobError(f"{label} is already in {new_run_name}", 409)
        group = [v for v in views if v.folder_key == key]
        busy = [v for v in group if v.status not in MOVABLE_STATUSES]
        if busy:
            raise JobError(
                f"{label} in {run_name} has a {busy[0].job.mode.lower()} job that is "
                f"{busy[0].status}; wait for it to finish first",
                409,
            )
        src = settings.job_dir(*key)
        ensure_not_archiving(src)
        dst = settings.job_dir(new_run_name, benchmark, binary, fuzzer)
        if dst.exists():
            raise JobError(f"{new_run_name}/{label} already exists", 409)
        if dst in destinations:
            raise JobError(
                f"Two selected jobs would both move to {new_run_name}/{label}", 409
            )
        destinations.add(dst)
        plan.append(
            {"label": label, "src": src, "dst": dst, "jobs": [v.job for v in group]}
        )
    return plan


def move_jobs(
    session: Session, job_ids: list[str], new_run_name: str, dry_run: bool
) -> list[str]:
    plan = plan_move(session, job_ids, new_run_name)
    if dry_run:
        return [item["label"] for item in plan]
    new_run_name = new_run_name.strip()
    (get_settings().outputs_dir / new_run_name).mkdir(parents=True, exist_ok=True)

    done = []
    try:
        for item in plan:
            if item["src"].is_dir():
                os.rename(item["src"], item["dst"])
                done.append(item)
    except OSError as error:
        for item in reversed(done):
            os.rename(item["dst"], item["src"])
        raise JobError(f"Move failed, nothing was changed: {error}", 409)

    old_run_names = set()
    for item in plan:
        for job in item["jobs"]:
            old_run_names.add(job.run_name)
            if job.source_path:
                job.source_path = str(item["dst"] / Path(job.source_path).name)
            job.run_name = new_run_name
            patch_info(job, run_name=new_run_name)
            session.add(job)
    for old_run_name in old_run_names:
        old_dir = get_settings().outputs_dir / old_run_name
        try:
            if old_dir.is_dir() and not any(old_dir.iterdir()):
                old_dir.rmdir()
        except OSError:
            pass
    session.add(
        Event(kind="jobs_moved", message=f"{len(plan)} folder(s) to {new_run_name}")
    )
    return [item["label"] for item in plan]


def list_campaigns(session: Session) -> list[str]:
    outputs_dir = get_settings().outputs_dir
    names = set()
    if outputs_dir.is_dir():
        names.update(entry.name for entry in outputs_dir.iterdir() if entry.is_dir())
    names.update(n for n in session.exec(select(Job.run_name).distinct()) if n)
    return sorted(names)
