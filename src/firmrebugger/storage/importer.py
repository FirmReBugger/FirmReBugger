import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import structlog
from sqlmodel import Session, delete

from firmrebugger.core.classify import (
    failure_reason,
    legacy_elapsed,
    legacy_exit_code,
    read_tail,
)
from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Event, Job, Run
from firmrebugger.core.states import FROM_LEGACY_TASK_STATUS

log = structlog.get_logger(__name__)

FUZZING_INFO = "frb_info.json"
TRIAGE_INFO = "triage_info.json"
LEGACY_JOB_KEYS = (
    "status",
    "progress",
    "completed_runs",
    "synthetic_metadata",
    "metadata_note",
)


@dataclass
class ImportStats:
    imported: int = 0
    updated: int = 0
    unchanged: int = 0
    skipped_native: int = 0
    invalid: list[str] = field(default_factory=list)


@dataclass
class LegacyRecord:
    path: Path
    data: dict[str, Any]
    mtime: float
    preferred: bool


def discover(outputs_dir: Path, stats: ImportStats) -> dict[str, LegacyRecord]:
    found: dict[str, LegacyRecord] = {}
    paths = sorted(outputs_dir.glob(f"*/*/{FUZZING_INFO}")) + sorted(
        outputs_dir.glob(f"*/*/{TRIAGE_INFO}")
    )
    for path in paths:
        try:
            data = json.loads(path.read_text())
            mtime = path.stat().st_mtime
        except (OSError, ValueError) as error:
            stats.invalid.append(f"{path}: {error}")
            continue
        job_id = data.get("job_id")
        if not job_id:
            stats.invalid.append(f"{path}: missing job_id")
            continue
        preferred = (path.name == TRIAGE_INFO) == (data.get("mode") == "Triaging")
        current = found.get(job_id)
        if current is None or (preferred and not current.preferred):
            found[job_id] = LegacyRecord(path, data, mtime, preferred)
    return found


def to_int(value: Any, fallback: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def build_job(record: LegacyRecord) -> Job:
    data = record.data
    folder = record.path.parent
    missing = [key for key in ("fuzzer", "binary", "benchmark") if not data.get(key)]
    if missing:
        raise ValueError(f"missing {', '.join(missing)}")
    default_mode = "Triaging" if record.path.name == TRIAGE_INFO else "Fuzzing"
    return Job(
        id=data["job_id"],
        mode=data.get("mode") or default_mode,
        benchmark=data["benchmark"],
        binary=data["binary"],
        fuzzer=data["fuzzer"],
        run_name=folder.parent.name,
        duration=to_int(data.get("duration"), 0),
        runs=to_int(data.get("runs"), len(data.get("tasks") or [])),
        auto_triage=bool(data.get("auto_queue_triaging", True)),
        manually_stopped=bool(data.get("manually_stopped", False)),
        created_at=data.get("created_at") or record.mtime,
        started_at=data.get("started_at"),
        ended_at=data.get("ended_at"),
        progress=data.get("progress"),
        source="legacy",
        source_path=str(record.path),
        source_mtime=record.mtime,
        legacy={key: data[key] for key in LEGACY_JOB_KEYS if key in data},
    )


def annotate_failure(run: Run, job: Job, folder: Path) -> None:
    log_name = (
        "triage.log" if job.mode == "Triaging" else f"log-{run.run_number:02d}.log"
    )
    tail = read_tail(folder / "fuzzing_logs" / log_name)
    run.exit_code = legacy_exit_code(tail)
    elapsed = legacy_elapsed(tail)
    if elapsed is None and run.started_at and run.ended_at:
        elapsed = run.ended_at - run.started_at
    if run.ended_at is None and run.started_at and elapsed is not None:
        run.ended_at = run.started_at + elapsed
    run.fail_reason = failure_reason(
        exit_code=run.exit_code,
        log_tail=tail,
        elapsed=elapsed,
        duration=job.duration if job.mode == "Fuzzing" else None,
    )


def build_runs(
    job: Job, folder: Path, tasks: list[dict], seen_ids: set[str]
) -> list[Run]:
    runs: list[Run] = []
    attempts: dict[int, int] = {}
    for index, task in enumerate(tasks, start=1):
        number = to_int(task.get("run_number"), index)
        attempt = attempts.get(number, 0) + 1
        attempts[number] = attempt
        run_id = task.get("task_id") or f"{job.id}-run{number}"
        if run_id in seen_ids:
            run_id = f"{job.id}-run{number}-a{attempt}"
        seen_ids.add(run_id)
        core = task.get("core_idx")
        run = Run(
            id=run_id,
            job_id=job.id,
            run_number=number,
            attempt=attempt,
            state=FROM_LEGACY_TASK_STATUS.get(task.get("status"), "failed"),
            cores=core if isinstance(core, list) else [] if core is None else [core],
            container_name=task.get("container_name"),
            created_at=task.get("created_at") or job.created_at,
            started_at=task.get("started_at"),
            ended_at=task.get("completed_at"),
            stop_reason=task.get("stop_reason"),
        )
        if run.state == "failed":
            annotate_failure(run, job, folder)
        runs.append(run)
    return runs


def import_legacy(
    session: Session, outputs_dir: Path | None = None, force: bool = False
) -> ImportStats:
    stats = ImportStats()
    outputs_dir = outputs_dir or get_settings().outputs_dir
    seen_ids: set[str] = set()
    for job_id, record in discover(outputs_dir, stats).items():
        existing = session.get(Job, job_id)
        if existing is not None and existing.source != "legacy":
            stats.skipped_native += 1
            continue
        if (
            existing is not None
            and not force
            and existing.source_path == str(record.path)
            and existing.source_mtime == record.mtime
        ):
            stats.unchanged += 1
            continue
        try:
            job = build_job(record)
            runs = build_runs(
                job, record.path.parent, record.data.get("tasks") or [], seen_ids
            )
        except (ValueError, TypeError) as error:
            stats.invalid.append(f"{record.path}: {error}")
            continue
        if existing is None:
            session.add(job)
            stats.imported += 1
        else:
            session.exec(delete(Run).where(Run.job_id == job_id))
            session.merge(job)
            stats.updated += 1
        session.flush()
        session.add_all(runs)
        session.flush()
    for problem in stats.invalid:
        log.warning("legacy_import_invalid", problem=problem)
    session.add(
        Event(
            kind="legacy_import",
            message=f"{stats.imported} imported, {stats.updated} updated",
            data=asdict(stats),
        )
    )
    log.info(
        "legacy_import_done",
        **{k: v for k, v in asdict(stats).items() if k != "invalid"},
    )
    return stats
