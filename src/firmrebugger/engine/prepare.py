import shutil
import subprocess
from pathlib import Path

from firmrebugger.core.config import get_settings
from firmrebugger.core.models import Job
from firmrebugger.storage.archive import extract_folder


class PrepareError(Exception):
    pass


def binary_dir(job: Job) -> Path:
    return get_settings().base_dir / job.benchmark / job.binary


def prepare_fuzzing_folder(job: Job, work_dir: Path) -> None:
    settings = get_settings()
    fuzzer_dir = binary_dir(job) / job.fuzzer
    if not fuzzer_dir.is_dir():
        raise PrepareError(f"Fuzzer config folder not found: {fuzzer_dir}")
    elfs = sorted(binary_dir(job).glob("*.elf"))
    if not elfs:
        raise PrepareError(f"No .elf found in {binary_dir(job)}")
    objcopy = shutil.which("arm-none-eabi-objcopy")
    if objcopy is None:
        raise PrepareError("arm-none-eabi-objcopy not found in PATH")

    work_dir.mkdir(parents=True, exist_ok=True)
    (work_dir / "fuzzing_logs").mkdir(exist_ok=True)
    shutil.copytree(fuzzer_dir, work_dir, dirs_exist_ok=True)
    shutil.copy(elfs[0], work_dir)
    subprocess.run(
        [objcopy, "-O", "binary", str(elfs[0]), str(work_dir / f"{elfs[0].stem}.bin")],
        check=True,
        capture_output=True,
    )
    runner = fuzzer_dir / "runner.sh"
    if not runner.exists():
        runner = settings.base_dir / "Fuzzers" / job.fuzzer / "runner.sh"
    shutil.copy(runner, work_dir)


def prepare_triage_folder(job: Job, work_dir: Path) -> None:
    if not work_dir.is_dir():
        raise PrepareError(f"Fuzzing output folder not found: {work_dir}")
    descriptor = binary_dir(job) / "bug_descriptor.c"
    if not descriptor.exists():
        raise PrepareError(f"bug_descriptor.c not found: {descriptor}")
    (work_dir / "fuzzing_logs").mkdir(exist_ok=True)
    extract_folder(work_dir)
    shutil.copy(descriptor, work_dir)
    (get_settings().base_dir / ".frb-cache").mkdir(exist_ok=True)
