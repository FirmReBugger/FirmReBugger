import json
import os
from pathlib import Path

import structlog

from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Job

log = structlog.get_logger(__name__)


def info_path(job: Job) -> Path:
    if job.source_path:
        return Path(job.source_path)
    name = "triage_info.json" if job.mode == "Triaging" else "frb_info.json"
    return (
        get_settings().job_dir(job.run_name, job.benchmark, job.binary, job.fuzzer)
        / name
    )


def write_json_atomic(path: Path, data: dict) -> None:
    tmp_path = path.with_name(f"{path.name}.tmp")
    tmp_path.write_text(json.dumps(data, indent=2))
    os.replace(tmp_path, path)


def patch_info(job: Job, **fields) -> None:
    path = info_path(job)
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        return
    if data.get("job_id") != job.id:
        return
    data.update(fields)
    try:
        write_json_atomic(path, data)
    except OSError as error:
        log.warning(
            "patch_info_failed", job_id=job.id, path=str(path), error=str(error)
        )
        return
    if job.source == "legacy":
        job.source_path = str(path)
        job.source_mtime = path.stat().st_mtime
