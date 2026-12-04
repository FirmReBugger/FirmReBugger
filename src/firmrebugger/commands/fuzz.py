import time
import uuid

import click
from sqlmodel import Session

from firmrebugger.app_utils import check_run_name_available
from firmrebugger.commands.doctor import report_checks
from firmrebugger.core.config import get_settings
from firmrebugger.core.db import get_engine, migrate, session_scope
from firmrebugger.core.jobs import JobError, JobSpec, add_jobs, get_view, stop_job
from firmrebugger.engine.lock import engine_running, spawn_engine, stop_spawned

FINISHED = {"completed", "error", "stopped"}


def job_status(job_id: str) -> tuple[str, float, int]:
    with Session(get_engine()) as session:
        view = get_view(session, job_id)
        done = sum(r.state == "succeeded" for r in view.latest)
        elapsed = time.time() - view.job.started_at if view.job.started_at else 0
        return view.status, elapsed, done


def wait_for(job_id: str, runs: int, duration: int) -> str:
    last = None
    while True:
        status, elapsed, done = job_status(job_id)
        line = f"{status}: {done}/{runs} runs done, {int(elapsed)}s of {duration}s"
        if line != last:
            click.echo(f"[fuzz] {line}")
            last = line
        if status in FINISHED:
            return status
        time.sleep(10)


def fuzz(
    fuzzing_time,
    num_trials,
    fuzzing_output_name,
    benchmark="FirmBench",
    fuzzer=None,
    binary=None,
):
    if not fuzzer or not binary:
        raise click.ClickException("Both fuzzer and binary must be specified for fuzz")
    migrate()
    if not report_checks():
        raise click.ClickException(
            "Host checks failed; fix them before fuzzing (see above)"
        )
    if not check_run_name_available(benchmark, binary, [fuzzer], fuzzing_output_name):
        folder = get_settings().job_dir(fuzzing_output_name, benchmark, binary, fuzzer)
        raise click.ClickException(f"Output path already exists: {folder}")

    job_id = f"cli-{benchmark}-{binary}-{fuzzer}-{uuid.uuid4().hex[:8]}"
    spec = JobSpec(
        job_id=job_id,
        fuzzer=fuzzer,
        benchmark=benchmark,
        binary=binary,
        duration=int(fuzzing_time),
        runs=int(num_trials),
        mode="Fuzzing",
        run_name=fuzzing_output_name,
        autoQueueTriaging=False,
    )
    try:
        with session_scope() as session:
            add_jobs(session, [spec])
    except JobError as error:
        raise click.ClickException(str(error))
    click.echo(f"[fuzz] Queued {job_id} ({num_trials} run(s), {fuzzing_time}s each)")

    spawned = None if engine_running() else spawn_engine()
    try:
        return wait_for(job_id, int(num_trials), int(fuzzing_time))
    except KeyboardInterrupt:
        click.echo("[fuzz] Stopping the job...")
        with session_scope() as session:
            stop_job(session, job_id)
        return wait_for(job_id, int(num_trials), int(fuzzing_time))
    finally:
        stop_spawned(spawned)
