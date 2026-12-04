import shutil
from dataclasses import asdict, dataclass
from pathlib import Path

import docker
from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Job
from firmrebugger.engine.resources import disk_status

CORE_PATTERN = Path("/proc/sys/kernel/core_pattern")
INOTIFY_WATCHES = Path("/proc/sys/fs/inotify/max_user_watches")
INOTIFY_INSTANCES = Path("/proc/sys/fs/inotify/max_user_instances")
MIN_INOTIFY_WATCHES = 524288
MIN_INOTIFY_INSTANCES = 8192
SYSCTL_FIX = (
    "sudo sh -c 'echo 524288 > /proc/sys/fs/inotify/max_user_watches "
    "&& echo 8192 > /proc/sys/fs/inotify/max_user_instances'"
)


@dataclass
class Check:
    name: str
    ok: bool
    message: str
    fix: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def read_proc(path: Path) -> str | None:
    try:
        return path.read_text().strip()
    except OSError:
        return None


def check_core_pattern() -> Check:
    value = read_proc(CORE_PATTERN)
    if value == "core":
        return Check("core_pattern", True, "kernel.core_pattern is 'core'")
    return Check(
        "core_pattern",
        False,
        f"kernel.core_pattern is '{value}', AFL-based fuzzers refuse to start unless it is 'core'",
        "echo core | sudo tee /proc/sys/kernel/core_pattern",
    )


def check_inotify() -> Check:
    try:
        watches = int(read_proc(INOTIFY_WATCHES) or 0)
        instances = int(read_proc(INOTIFY_INSTANCES) or 0)
    except ValueError:
        watches = instances = 0
    if watches >= MIN_INOTIFY_WATCHES and instances >= MIN_INOTIFY_INSTANCES:
        return Check(
            "inotify", True, f"inotify limits {watches} watches / {instances} instances"
        )
    return Check(
        "inotify",
        False,
        f"inotify limits too low ({watches} watches, {instances} instances; need "
        f"{MIN_INOTIFY_WATCHES} / {MIN_INOTIFY_INSTANCES}), Fuzzware pipelines run out of watchers",
        SYSCTL_FIX,
    )


def check_docker() -> Check:
    try:
        docker.from_env().ping()
        return Check("docker", True, "Docker daemon reachable")
    except docker.errors.DockerException as error:
        return Check(
            "docker",
            False,
            f"Cannot talk to Docker: {error}",
            "sudo systemctl start docker && sudo usermod -aG docker $USER (then log out and back in)",
        )


def check_objcopy() -> Check:
    if shutil.which("arm-none-eabi-objcopy"):
        return Check("objcopy", True, "arm-none-eabi-objcopy found")
    return Check(
        "objcopy",
        False,
        "arm-none-eabi-objcopy not found in PATH, needed to prepare firmware for fuzzing",
        "sudo apt install gcc-arm-none-eabi",
    )


def check_disk() -> Check:
    disk = disk_status()
    reason = disk.low_reason()
    summary = (
        f"{disk.free_percent:.1f}% disk and {disk.free_inodes_percent:.1f}% inodes free"
    )
    if reason is None:
        return Check("disk", True, summary)
    settings = get_settings()
    return Check(
        "disk",
        False,
        f"{summary} under {settings.outputs_dir} (need {settings.min_free_disk_percent}% / "
        f"{settings.min_free_inodes_percent}%)",
        "uv run frb archive -j 24 to pack finished results",
    )


def host_checks() -> list[Check]:
    return [
        check_docker(),
        check_core_pattern(),
        check_inotify(),
        check_objcopy(),
        check_disk(),
    ]


def failed(checks: list[Check]) -> list[Check]:
    return [check for check in checks if not check.ok]


def image_present(client, name: str) -> bool:
    try:
        client.images.get(name)
        return True
    except docker.errors.ImageNotFound:
        return False


def job_problems(job: Job) -> list[str]:
    settings = get_settings()
    binary_dir = settings.base_dir / job.benchmark / job.binary
    problems = []
    if not binary_dir.is_dir():
        return [f"Binary folder not found: {binary_dir}"]
    if job.mode == "Fuzzing":
        if not (binary_dir / job.fuzzer).is_dir():
            problems.append(
                f"{job.fuzzer} has no config for {job.binary}: {binary_dir / job.fuzzer} missing"
            )
        if not any(binary_dir.glob("*.elf")):
            problems.append(f"No .elf firmware in {binary_dir}")
        image = f"frb_original:{job.fuzzer}"
    else:
        folder = settings.job_dir(job.run_name, job.benchmark, job.binary, job.fuzzer)
        if not folder.is_dir():
            problems.append(f"No fuzzing results to triage at {folder}")
        if not (binary_dir / "bug_descriptor.c").exists():
            problems.append(f"bug_descriptor.c missing in {binary_dir}")
        image = f"frb:{job.fuzzer}"
    try:
        if not image_present(docker.from_env(), image):
            problems.append(
                f"Docker image {image} not found; run 'uv run frb build --use-prebuilt' "
                f"(or 'uv run frb build')"
            )
    except docker.errors.DockerException as error:
        problems.append(f"Cannot talk to Docker: {error}")
    return problems
