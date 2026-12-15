import re
import signal
import threading
import time
import uuid
from collections import defaultdict
from concurrent.futures import Future, ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool

import requests
import structlog
from docker.models.containers import Container
from filelock import Timeout
from sqlmodel import Session, delete

import docker
from firmrebugger.core.classify import failure_reason, read_tail
from firmrebugger.core.config import get_settings
from firmrebugger.core.db import migrate, session_scope
from firmrebugger.core.jobs import (
    JobView,
    load_views,
    log_path,
    new_runs,
    next_queue_pos,
    queue_order,
)
from firmrebugger.core.logging import setup_logging
from firmrebugger.core.models import Event, HostSample, Job, Run
from firmrebugger.core.states import ACTIVE, TERMINAL, lifecycle
from firmrebugger.engine.containers import (
    ContainerRunner,
    bind_whole_folder,
    collect_output,
)
from firmrebugger.engine.export import export_job
from firmrebugger.engine.lock import engine_lock, lock_path
from firmrebugger.engine.preflight import failed, host_checks, job_problems
from firmrebugger.engine.prepare import (
    PrepareError,
    prepare_fuzzing_folder,
    prepare_triage_folder,
)
from firmrebugger.engine.resources import core_pool, cpu_percents, host_sample
from firmrebugger.engine.scheduler import Placement, plan
from firmrebugger.storage.archive import (
    ArchiveError,
    archive_folder,
    archives,
    extract_folder,
    in_progress,
    kept_unpacked,
    needs_archiving,
    run_dirs,
)
from firmrebugger.storage.importer import import_legacy

log = structlog.get_logger("engine")

LIVE_STATUSES = {"created", "running", "restarting", "paused"}
TRIAGE_RUN = re.compile(r"run-?(\d+)")
TRIAGE_STEP = re.compile(
    r"\[Progress (Reached|Crash)\] (?:Completed|ABORTED): (\d+)/(\d+) \|[^|]*\|[^|]*\| run-(\d+)"
)


def triage_progress(log_tail: str, total_runs: int) -> float | None:
    if not total_runs:
        return None
    steps = TRIAGE_STEP.findall(log_tail)
    if steps:
        phase, done, count, run = steps[-1]
        within = int(done) / int(count) if int(count) else 1.0
        offset = 0.5 if phase == "Crash" else 0.0
        fraction = (int(run) - 1 + offset + within / 2) / total_runs
        return min(100.0, round(max(0.0, fraction) * 100, 2))
    runs = TRIAGE_RUN.findall(log_tail)
    if runs:
        current = max(0, max(int(m) for m in runs) - 1)
        return min(100.0, round(current / total_runs * 100, 2))
    return None


NORMAL_EXIT_CODES = {0, 124, None}
TRANSIENT_DOCKER_ERRORS = (
    requests.exceptions.Timeout,
    requests.exceptions.ConnectionError,
)


def is_transient(error: Exception) -> bool:
    if isinstance(error, TRANSIENT_DOCKER_ERRORS):
        return True
    return isinstance(error, docker.errors.APIError) and error.status_code == 409


TRIAGE_BLOCKING = {
    "queued",
    "running",
    "stopping",
    "partial",
    "error",
    "stopped",
    "completed",
}


def append_log(view: JobView, run: Run, message: str) -> None:
    path = log_path(view, run)
    try:
        with path.open("a") as f:
            f.write(f"\n\n{message}\n")
    except OSError:
        pass


class Engine:
    def __init__(self):
        self.settings = get_settings()
        self.containers = ContainerRunner()
        self.wake = threading.Event()
        self.running = True
        self.stop_sent: dict[str, float] = {}
        self.blocked_by: tuple[str, ...] = ()
        self.checks_at = 0.0
        self.host_failures: list = []
        self.archiving: dict[tuple, Future] = {}
        self.extracting: dict[tuple, Future] = {}
        self.extract_failed: set[tuple] = set()
        self.archive_pool = ProcessPoolExecutor(
            max_workers=self.settings.archive_workers
        )
        self.last_archive_scan = 0.0
        self.last_sample = 0.0
        self.orphan_cores: set[int] = set()
        self.transient_failures: dict[str, int] = {}

    def request_shutdown(self, *_args) -> None:
        self.running = False
        self.wake.set()

    def run_forever(self) -> None:
        signal.signal(signal.SIGINT, self.request_shutdown)
        signal.signal(signal.SIGTERM, self.request_shutdown)
        log.info("engine_started", cores=len(core_pool()))
        while self.running:
            started = time.monotonic()
            try:
                self.tick()
            except Exception:
                log.exception("tick_failed")
            self.wake.wait(
                max(0.0, self.settings.tick_interval - (time.monotonic() - started))
            )
        self.archive_pool.shutdown(wait=False, cancel_futures=True)
        log.info(
            "engine_stopped",
            note="containers keep running and are re-adopted on next start",
        )

    def tick(self) -> None:
        containers = self.containers.by_run()
        with session_scope() as session:
            self.reconcile(session, containers)
        with session_scope() as session:
            self.queue_auto_triage(session)
            self.update_triage_progress(session)
        with session_scope() as session:
            self.schedule(session)
        self.archive_housekeeping()
        if time.time() - self.last_sample >= self.settings.host_sample_interval:
            with session_scope() as session:
                self.sample_host(session)

    def event(
        self,
        session: Session,
        kind: str,
        message: str,
        job_id=None,
        run_id=None,
        **data,
    ) -> None:
        session.add(
            Event(kind=kind, job_id=job_id, run_id=run_id, message=message, data=data)
        )
        log.info(kind, job_id=job_id, run_id=run_id, message=message, **data)

    def reconcile(self, session: Session, containers: dict[str, Container]) -> None:
        now = time.time()
        changed: dict[str, JobView] = {}
        known: set[str] = set()
        for view in load_views(session):
            for run in view.runs:
                known.add(run.id)
                container = containers.get(run.id)
                if self.reconcile_run(session, view, run, container, now):
                    changed[view.job.id] = view
        self.orphan_cores = set()
        for run_id, container in containers.items():
            if run_id in known:
                continue
            if container.status in LIVE_STATUSES:
                self.orphan_cores.update(self.containers.cores_of(container))
                log.warning("orphan_container", name=container.name, run_id=run_id)
            else:
                container.remove(force=True)
        for view in changed.values():
            if view.latest and all(r.state in TERMINAL for r in view.latest):
                view.job.ended_at = max((r.ended_at or now) for r in view.latest)
                session.add(view.job)
            export_job(view)
        for run_id in list(self.stop_sent):
            if (
                run_id not in containers
                or containers[run_id].status not in LIVE_STATUSES
            ):
                self.stop_sent.pop(run_id, None)

    def reconcile_run(
        self, session, view: JobView, run: Run, container: Container | None, now: float
    ) -> bool:
        machine = lifecycle(run)
        if run.state in TERMINAL:
            if container is not None and (
                container.status not in LIVE_STATUSES or container.status == "created"
            ):
                container.remove(force=True)
            return False
        if run.state == "queued":
            if container is None:
                return False
            if container.status == "created":
                container.remove(force=True)
                return False
            machine.provision()
            run.cores = self.containers.cores_of(container)
        if container is None:
            self.collect(view, run)
            if run.state == "stopping":
                machine.halt()
            else:
                machine.fail()
                run.fail_reason = "lost"
            run.ended_at = now
            session.add(run)
            self.event(
                session, "run_lost", "Container disappeared", view.job.id, run.id
            )
            return True
        if container.status in LIVE_STATUSES:
            if run.state == "preparing":
                machine.launch()
                run.container_id = container.id
                run.container_name = container.name
                run.started_at = self.containers.exit_info(container).started_at or now
                session.add(run)
                self.event(
                    session,
                    "run_adopted",
                    "Re-attached to running container",
                    view.job.id,
                    run.id,
                )
                return True
            if run.state == "running" and self.past_deadline(view.job, run, now):
                run.stop_reason = "grace_timeout"
                machine.request_stop()
                session.add(run)
            if run.state == "stopping":
                self.send_stop(run, container, now)
            return False
        self.harvest(session, view, run, container, now)
        return True

    def past_deadline(self, job: Job, run: Run, now: float) -> bool:
        if job.mode != "Fuzzing" or run.started_at is None:
            return False
        return now - run.started_at > job.duration + self.settings.grace_period

    def send_stop(self, run: Run, container: Container, now: float) -> None:
        sent = self.stop_sent.get(run.id)
        try:
            if sent is None:
                container.kill(signal="SIGTERM")
                self.stop_sent[run.id] = now
            elif now - sent > self.settings.stop_timeout:
                container.kill()
        except docker.errors.APIError as error:
            log.warning("stop_failed", run_id=run.id, error=str(error))

    def harvest(
        self, session, view: JobView, run: Run, container: Container, now: float
    ) -> None:
        machine = lifecycle(run)
        info = self.containers.exit_info(container)
        if run.state == "preparing":
            machine.launch()
        machine.exited()
        self.collect(view, run)
        run.exit_code = info.exit_code
        run.oom_killed = info.oom_killed
        run.started_at = run.started_at or info.started_at or now
        run.ended_at = info.finished_at or now
        elapsed = run.ended_at - run.started_at
        job = view.job
        if run.stop_reason == "user_stop":
            machine.halt()
        elif job.mode == "Fuzzing":
            expected = max(0, job.duration - 5)
            if run.exit_code not in NORMAL_EXIT_CODES:
                append_log(
                    view,
                    run,
                    f"WARNING: Fuzzer process exited with non-zero status {run.exit_code}",
                )
            if run.stop_reason == "grace_timeout" or elapsed >= expected:
                machine.succeed()
            else:
                append_log(
                    view,
                    run,
                    f"ERROR: Task ended prematurely after {elapsed:.1f}s "
                    f"(expected at least {expected}s; return code: {run.exit_code})",
                )
                self.mark_failed(run, machine, view, elapsed)
        elif run.exit_code == 0:
            machine.succeed()
        else:
            append_log(
                view,
                run,
                f"ERROR: Triaging process exited with non-zero status {run.exit_code}",
            )
            self.mark_failed(run, machine, view, elapsed)
        session.add(run)
        container.remove(force=True)
        self.event(
            session,
            f"run_{run.state}",
            f"Run {run.run_number} {run.state}",
            job.id,
            run.id,
            exit_code=run.exit_code,
            fail_reason=run.fail_reason,
        )

    def collect(self, view: JobView, run: Run) -> None:
        if view.job.mode != "Fuzzing" or bind_whole_folder(view.job.fuzzer):
            return
        try:
            collect_output(view.folder, run.run_number)
        except OSError as error:
            log.warning("collect_output_failed", run_id=run.id, error=str(error))

    def mark_failed(self, run: Run, machine, view: JobView, elapsed: float) -> None:
        run.fail_reason = failure_reason(
            exit_code=run.exit_code,
            oom_killed=run.oom_killed,
            log_tail=read_tail(log_path(view, run)),
            elapsed=elapsed,
            duration=view.job.duration if view.job.mode == "Fuzzing" else None,
        )
        machine.fail()

    def queue_auto_triage(self, session: Session) -> None:
        views = load_views(session)
        triage_by_folder: dict[tuple, list[JobView]] = defaultdict(list)
        for view in views:
            if view.job.mode == "Triaging":
                triage_by_folder[view.folder_key].append(view)
        for view in views:
            job = view.job
            if (
                job.mode != "Fuzzing"
                or not job.auto_triage
                or view.status != "completed"
            ):
                continue
            if (view.folder / "frb_report.json").exists():
                continue
            related = triage_by_folder[view.folder_key]
            if any(
                t.job.manually_stopped or t.status in TRIAGE_BLOCKING for t in related
            ):
                continue
            triage = Job(
                id=f"AUTO-TRIAGE-{job.id}-{uuid.uuid4().hex[:8]}",
                mode="Triaging",
                benchmark=job.benchmark,
                binary=job.binary,
                fuzzer=job.fuzzer,
                run_name=job.run_name,
                duration=job.duration,
                runs=job.runs,
                queue_pos=next_queue_pos(session),
                auto_triage=False,
                memory_limit=job.memory_limit,
            )
            session.add(triage)
            session.flush()
            session.add_all(new_runs(triage))
            triage_by_folder[view.folder_key].append(JobView(triage, []))
            self.event(session, "triage_queued", f"Auto-triage for {job.id}", triage.id)

    def update_triage_progress(self, session: Session) -> None:
        for view in load_views(session):
            if view.job.mode != "Triaging" or view.status != "running":
                continue
            total = len(run_dirs(view.folder))
            progress = triage_progress(
                read_tail(view.folder / "fuzzing_logs" / "triage.log", 262144), total
            )
            if progress is not None:
                view.job.progress = progress
                session.add(view.job)

    def schedule(self, session: Session) -> None:
        if not self.host_ready(session):
            return
        views = load_views(session)
        used = set(self.orphan_cores)
        for view in views:
            for run in view.latest:
                if run.state in ACTIVE:
                    used.update(run.cores)
        pool = core_pool()
        free = [core for core in pool if core not in used]
        waiting = [
            view
            for view in sorted(views, key=queue_order)
            if any(r.state == "queued" for r in view.latest)
            and view.folder_key not in self.archiving
        ]
        self.prefetch_extraction(session, waiting)
        queue = [
            (view.job, [r for r in view.latest if r.state == "queued"])
            for view in waiting
            if self.triage_ready(view)
        ]
        if not queue or not free:
            return
        by_id = {view.job.id: view for view in views}
        for placement in plan(
            queue,
            free,
            cpu_percents(),
            len(pool),
            self.settings.triage_min_cores,
            self.settings.triage_max_cores,
        ):
            self.launch(session, by_id[placement.job.id], placement)

    def triage_ready(self, view: JobView) -> bool:
        if view.job.mode != "Triaging":
            return True
        if view.folder_key in self.extracting:
            return False
        if view.folder_key in self.extract_failed:
            return True
        return not archives(view.folder) and not in_progress(view.folder)

    def prefetch_extraction(self, session: Session, waiting: list[JobView]) -> None:
        for key, future in list(self.extracting.items()):
            if not future.done():
                continue
            del self.extracting[key]
            try:
                extracted = future.result()
            except Exception as error:
                self.extract_failed.add(key)
                self.event(session, "extract_failed", str(error), folder="/".join(key))
                continue
            if extracted:
                self.event(
                    session,
                    "extracted",
                    f"Unpacked {len(extracted)} run archive(s)",
                    folder="/".join(key),
                )
        ahead = len(self.extracting)
        for view in waiting:
            if view.job.mode != "Triaging":
                continue
            key = view.folder_key
            if key in self.extracting or key in self.extract_failed:
                continue
            if ahead >= self.settings.extract_ahead:
                break
            if not view.folder.is_dir() or in_progress(view.folder):
                continue
            ahead += 1
            if not archives(view.folder):
                continue
            if len(self.extracting) >= self.settings.archive_workers:
                break
            self.extracting[key] = self.archive_pool.submit(extract_folder, view.folder)
            log.info("extract_started", folder=str(view.folder))

    def host_ready(self, session: Session) -> bool:
        now = time.time()
        if now - self.checks_at < self.settings.preflight_interval:
            return not self.host_failures
        self.checks_at = now
        self.host_failures = failed(host_checks())
        names = tuple(sorted(check.name for check in self.host_failures))
        if names != self.blocked_by:
            for check in self.host_failures:
                log.error(
                    "preflight_failed",
                    check=check.name,
                    problem=check.message,
                    fix=check.fix,
                )
                session.add(
                    Event(
                        kind="preflight_failed",
                        message=check.message,
                        data={"check": check.name, "fix": check.fix},
                    )
                )
            if not names:
                self.event(
                    session, "preflight_ok", "All host checks pass, scheduling resumed"
                )
            self.blocked_by = names
        return not self.host_failures

    def archive_housekeeping(self) -> None:
        for key, future in list(self.archiving.items()):
            if not future.done():
                continue
            del self.archiving[key]
            with session_scope() as session:
                try:
                    result = future.result()
                except (ArchiveError, OSError, BrokenProcessPool) as error:
                    self.event(
                        session, "archive_failed", str(error), folder="/".join(key)
                    )
                    continue
                if result.archived:
                    self.event(
                        session,
                        "archived",
                        f"Packed {len(result.archived)} run folder(s), {result.entries} files",
                        folder=str(result.folder),
                        bytes_in=result.bytes_in,
                        bytes_out=result.bytes_out,
                    )
        now = time.time()
        if not self.settings.auto_archive or now - self.last_archive_scan < 60:
            return
        self.last_archive_scan = now
        with session_scope() as session:
            views = load_views(session)
        groups: dict[tuple, list[JobView]] = defaultdict(list)
        for view in views:
            groups[view.folder_key].append(view)
        for key, group in groups.items():
            if (
                key in self.archiving
                or key in self.extracting
                or len(self.archiving) >= self.settings.archive_workers
            ):
                continue
            if not any(v.job.source == "native" for v in group):
                continue
            if any(
                r.state in ACTIVE or r.state == "queued"
                for v in group
                for r in v.latest
            ):
                continue
            folder = group[0].folder
            if (
                not (folder / "frb_report.json").exists()
                or kept_unpacked(folder)
                or not needs_archiving(folder)
            ):
                continue
            self.archiving[key] = self.archive_pool.submit(archive_folder, folder)
            log.info("archive_started", folder=str(folder))

    def launch(self, session: Session, view: JobView, placement: Placement) -> None:
        job = view.job
        now = time.time()
        triage = job.mode == "Triaging"
        self.extract_failed.discard(view.folder_key)
        try:
            problems = job_problems(job)
            if problems:
                raise PrepareError("; ".join(problems))
            if triage:
                prepare_triage_folder(job, view.folder)
            elif job.started_at is None:
                prepare_fuzzing_folder(job, view.folder)
        except Exception as error:
            log.error("run_setup_failed", job_id=job.id, problem=str(error))
            try:
                (view.folder / "fuzzing_logs").mkdir(parents=True, exist_ok=True)
            except OSError:
                pass
            for run in placement.runs:
                append_log(view, run, f"ERROR: run could not be started: {error}")
                lifecycle(run).fail()
                run.fail_reason = "setup_failed"
                run.ended_at = now
                session.add(run)
                self.event(
                    session,
                    "run_failed",
                    str(error),
                    job.id,
                    run.id,
                    fail_reason="setup_failed",
                )
            job.ended_at = now
            session.add(job)
            session.commit()
            export_job(view)
            return

        if job.started_at is None:
            job.started_at = now
            job.ended_at = None
            session.add(job)
        for run, cores in zip(placement.runs, placement.cores):
            lifecycle(run).provision()
            run.cores = cores
            session.add(run)
            session.commit()
            try:
                start = (
                    self.containers.start_triage
                    if triage
                    else self.containers.start_fuzzing
                )
                container = start(job, run, cores, view.folder)
            except (docker.errors.DockerException, OSError) as error:
                tries = self.transient_failures.get(run.id, 0) + 1
                if (
                    is_transient(error)
                    and tries <= self.settings.docker_transient_retries
                ):
                    self.transient_failures[run.id] = tries
                    run.state = "queued"
                    run.cores = []
                    session.add(run)
                    self.event(
                        session,
                        "run_requeued",
                        f"Transient Docker error ({error}); retry {tries}",
                        job.id,
                        run.id,
                    )
                    session.commit()
                    continue
                self.fail_launch(session, job, run, error)
                continue
            self.transient_failures.pop(run.id, None)
            lifecycle(run).launch()
            run.container_id = container.id
            run.container_name = container.name
            run.started_at = time.time()
            session.add(run)
            self.event(
                session,
                "run_started",
                f"Run {run.run_number} on cores {cores}",
                job.id,
                run.id,
            )
            session.commit()
        if view.latest and all(r.state in TERMINAL for r in view.latest):
            job.ended_at = time.time()
            session.add(job)
            session.commit()
        export_job(view)

    def fail_launch(self, session: Session, job: Job, run: Run, error) -> None:
        self.transient_failures.pop(run.id, None)
        lifecycle(run).fail()
        run.fail_reason = "setup_failed"
        run.ended_at = time.time()
        session.add(run)
        self.event(
            session,
            "run_failed",
            str(error),
            job.id,
            run.id,
            fail_reason="setup_failed",
        )
        session.commit()

    def sample_host(self, session: Session) -> None:
        self.last_sample = time.time()
        session.add(host_sample())
        cutoff = self.last_sample - self.settings.host_sample_retention_days * 86400
        session.exec(delete(HostSample).where(HostSample.ts < cutoff))


def run_engine() -> None:
    setup_logging("engine")
    lock = engine_lock()
    try:
        lock.acquire()
    except Timeout:
        raise SystemExit(
            f"Another FirmReBugger engine is already running (lock: {lock_path()})"
        )
    with lock:
        migrate()
        with session_scope() as session:
            import_legacy(session)
        Engine().run_forever()
