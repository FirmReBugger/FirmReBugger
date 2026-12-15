import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from docker.models.containers import Container
from docker.types import Mount, Ulimit

import docker
from firmrebugger.common import get_fuzzer_meta
from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Job, Run
from firmrebugger.storage.archive import remove_run_output
from firmrebugger.storage.fs import remove_tree

LABEL_RUN = "frb.run_id"
LABEL_JOB = "frb.job_id"
LABEL_KIND = "frb.kind"
CONTAINER_HOME = "/home/user"
COPY_TARGET = f"{CONTAINER_HOME}/target"
TRIAGE_ROOT = f"{CONTAINER_HOME}/firmrebugger"
TRIAGE_TARGET = f"{TRIAGE_ROOT}/target"
LOG_WRAPPER = 'exec "$@" > "$0" 2>&1'
EXCLUDED_INPUTS = {
    "fuzzing_logs",
    "frb_info.json",
    "triage_info.json",
    "frb_report.json",
}
FUZZWARE_WORKER = (
    "/usr/bin/python3 -m fuzzware_harness.persistent_worker",
    "FUZZWARE_REPLAY_WORKERS",
)
REPLAY_WORKERS = {
    "Fuzzware": FUZZWARE_WORKER,
    "Fuzzware-Icicle": FUZZWARE_WORKER,
    "SplITS": FUZZWARE_WORKER,
    "GDMA": FUZZWARE_WORKER,
    "MultiFuzz": (
        "/home/user/multifuzz/MultiFuzz/target/release/hail-fuzz",
        "MULTIFUZZ_REPLAY_WORKERS",
    ),
    "Hoedur": ("/home/user/.cargo/bin/hoedur-dict-arm", None),
}
DOCKER_TIME = re.compile(r"^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$")


@dataclass
class ExitInfo:
    exit_code: int | None
    oom_killed: bool
    started_at: float | None
    finished_at: float | None


def fuzzing_image(fuzzer: str) -> str:
    return f"frb_original:{fuzzer}"


def triage_image(fuzzer: str) -> str:
    return f"frb:{fuzzer}"


def runtime_env() -> dict[str, str]:
    cache_root = "/tmp/frb-cache"
    return {
        "HOME": CONTAINER_HOME,
        "XDG_CACHE_HOME": cache_root,
        "XDG_DATA_HOME": cache_root,
        "PYTHON_EGG_CACHE": f"{cache_root}/Python-Eggs",
        "UV_CACHE_DIR": f"{cache_root}/uv",
        "UV_PYTHON_INSTALL_DIR": f"{cache_root}/uv/python",
        "UV_PROJECT_ENVIRONMENT": "/tmp/frb-venv",
    }


def ulimits() -> list[Ulimit]:
    settings = get_settings()
    nofile_hard = settings.ulimit_nofile_hard or settings.ulimit_nofile_soft
    core_hard = (
        settings.ulimit_core_hard
        if settings.ulimit_core_hard is not None
        else settings.ulimit_core_soft
    )
    return [
        Ulimit(name="nofile", soft=settings.ulimit_nofile_soft, hard=nofile_hard),
        Ulimit(name="core", soft=settings.ulimit_core_soft, hard=core_hard),
    ]


def parse_docker_time(value: str | None) -> float | None:
    match = DOCKER_TIME.match(value or "")
    if not match or match.group(1).startswith("0001"):
        return None
    fraction = (match.group(2) or ".0")[:7]
    return datetime.fromisoformat(f"{match.group(1)}{fraction}+00:00").timestamp()


def parse_cpuset(value: str | None) -> list[int]:
    cores = []
    for part in (value or "").split(","):
        if "-" in part:
            start, end = part.split("-")
            cores.extend(range(int(start), int(end) + 1))
        elif part.strip():
            cores.append(int(part))
    return cores


def configured_replay_worker(fuzzer: str) -> tuple[str, str | None] | None:
    worker = get_fuzzer_meta(str(get_settings().base_dir), fuzzer).get("replay_worker")
    if not worker or not worker.get("command"):
        return None
    return worker["command"], worker.get("workers_env")


def bind_whole_folder(fuzzer: str) -> bool:
    meta = get_fuzzer_meta(str(get_settings().base_dir), fuzzer)
    return bool(meta.get("bind_mount"))


def stage_dir(work_dir: Path, run_number: int) -> Path:
    return work_dir / f".run-{run_number:02d}"


def is_input(entry: Path) -> bool:
    name = entry.name
    return not (name.startswith(("output-", ".run-")) or name in EXCLUDED_INPUTS)


def stage_inputs(work_dir: Path, run_number: int) -> Path:
    stage = stage_dir(work_dir, run_number)
    remove_tree(stage)
    stage.mkdir()
    for entry in work_dir.iterdir():
        if not is_input(entry):
            continue
        if entry.is_dir():
            shutil.copytree(entry, stage / entry.name, symlinks=True)
        else:
            shutil.copy2(entry, stage / entry.name)
    (stage / "fuzzing_logs").mkdir()
    return stage


def collect_output(work_dir: Path, run_number: int) -> None:
    stage = stage_dir(work_dir, run_number)
    if not stage.is_dir():
        return
    produced = stage / f"output-{run_number:02d}"
    if produced.is_dir():
        remove_run_output(work_dir, run_number)
        os.rename(produced, work_dir / produced.name)
    remove_tree(stage)


def clear_previous_output(work_dir: Path, run_number: int) -> None:
    remove_run_output(work_dir, run_number)


def memory_options(job: Job) -> dict:
    if not job.memory_limit:
        return {}
    return {"mem_limit": job.memory_limit, "memswap_limit": job.memory_limit}


class ContainerRunner:
    def __init__(self):
        self.client = docker.from_env(timeout=get_settings().docker_timeout)

    def by_run(self) -> dict[str, Container]:
        containers = self.client.containers.list(all=True, filters={"label": LABEL_RUN})
        return {c.labels[LABEL_RUN]: c for c in containers}

    def image_exists(self, name: str) -> bool:
        try:
            self.client.images.get(name)
            return True
        except docker.errors.ImageNotFound:
            return False

    def container_name(self, run: Run) -> str:
        return f"frb-{run.id}"

    def remove_stale(self, name: str) -> None:
        try:
            self.client.containers.get(name).remove(force=True)
        except docker.errors.NotFound:
            pass

    def labels(self, job: Job, run: Run, kind: str) -> dict[str, str]:
        return {LABEL_RUN: run.id, LABEL_JOB: job.id, LABEL_KIND: kind}

    def start_fuzzing(
        self, job: Job, run: Run, cores: list[int], work_dir: Path
    ) -> Container:
        number = f"{run.run_number:02d}"
        host_logs = work_dir / "fuzzing_logs"
        host_logs.mkdir(exist_ok=True)
        if run.attempt > 1:
            clear_previous_output(work_dir, run.run_number)
        if bind_whole_folder(job.fuzzer):
            target = str(work_dir)
            mounts = [Mount(target, str(work_dir), type="bind")]
        else:
            target = COPY_TARGET
            stage = stage_inputs(work_dir, run.run_number)
            mounts = [
                Mount(target, str(stage), type="bind"),
                Mount(f"{target}/fuzzing_logs", str(host_logs), type="bind"),
            ]
        name = self.container_name(run)
        self.remove_stale(name)
        container = self.client.containers.create(
            fuzzing_image(job.fuzzer),
            entrypoint=[
                "/bin/sh",
                "-c",
                LOG_WRAPPER,
                f"{target}/fuzzing_logs/log-{number}.log",
            ],
            command=["./runner.sh", str(job.duration), f"{target}/output-{number}"],
            name=name,
            labels=self.labels(job, run, "fuzzing"),
            working_dir=target,
            environment=runtime_env(),
            ulimits=ulimits(),
            cpuset_cpus=",".join(map(str, cores)),
            nano_cpus=int(1e9 * len(cores)),
            mounts=mounts,
            init=True,
            **memory_options(job),
        )
        try:
            container.start()
        except Exception:
            container.remove(force=True)
            raise
        return container

    def start_triage(
        self, job: Job, run: Run, cores: list[int], work_dir: Path
    ) -> Container:
        base_dir = get_settings().base_dir
        image = self.client.images.get(triage_image(job.fuzzer))
        config = image.attrs["Config"]
        command = (config.get("Entrypoint") or []) + (config.get("Cmd") or [])
        environment = runtime_env()
        worker = REPLAY_WORKERS.get(job.fuzzer) or configured_replay_worker(job.fuzzer)
        if worker:
            worker_command, worker_count_env = worker
            if worker_count_env:
                environment[worker_count_env] = str(max(1, len(cores)))
            environment["FRB_REPLAY_WORKER_COMMAND"] = worker_command
        name = self.container_name(run)
        self.remove_stale(name)
        container = self.client.containers.create(
            image,
            entrypoint=[
                "/bin/sh",
                "-c",
                LOG_WRAPPER,
                f"{TRIAGE_TARGET}/fuzzing_logs/triage.log",
            ],
            command=command,
            name=name,
            labels=self.labels(job, run, "triage"),
            environment=environment,
            ulimits=ulimits(),
            cpuset_cpus=",".join(map(str, cores)),
            mounts=[
                Mount(TRIAGE_TARGET, str(work_dir), type="bind"),
                Mount(f"{TRIAGE_ROOT}/src", str(base_dir / "src"), type="bind"),
                Mount(f"{TRIAGE_ROOT}/Fuzzers", str(base_dir / "Fuzzers"), type="bind"),
                Mount("/tmp/frb-cache", str(base_dir / ".frb-cache"), type="bind"),
            ],
            init=True,
            **memory_options(job),
        )
        try:
            container.start()
        except Exception:
            container.remove(force=True)
            raise
        return container

    @staticmethod
    def exit_info(container: Container) -> ExitInfo:
        container.reload()
        state = container.attrs["State"]
        return ExitInfo(
            exit_code=state.get("ExitCode"),
            oom_killed=bool(state.get("OOMKilled")),
            started_at=parse_docker_time(state.get("StartedAt")),
            finished_at=parse_docker_time(state.get("FinishedAt")),
        )

    @staticmethod
    def cores_of(container: Container) -> list[int]:
        return parse_cpuset(container.attrs.get("HostConfig", {}).get("CpusetCpus"))
