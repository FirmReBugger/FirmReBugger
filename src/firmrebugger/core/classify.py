import re
from pathlib import Path

DISK_FULL = re.compile(r"No space left on device|Errno 28|Disk quota exceeded")
OUT_OF_MEMORY = re.compile(r"Cannot allocate memory|MemoryError|Out of memory|oom-kill")
WORKER_DIED = re.compile(r"worker spawned by WorkerPool is not running anymore")
LEGACY_RETURN_CODE = re.compile(r"return code: (-?\d+)\)")
LEGACY_ELAPSED = re.compile(r"ended prematurely after ([\d.]+)s")

RETRYABLE = {"disk_full", "lost", "killed", "oom"}


def read_tail(path: Path, size: int = 65536) -> str:
    try:
        with path.open("rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - size))
            return f.read().decode(errors="replace")
    except OSError:
        return ""


def legacy_exit_code(log_tail: str) -> int | None:
    matches = LEGACY_RETURN_CODE.findall(log_tail)
    return int(matches[-1]) if matches else None


def legacy_elapsed(log_tail: str) -> float | None:
    matches = LEGACY_ELAPSED.findall(log_tail)
    return float(matches[-1]) if matches else None


def failure_reason(
    exit_code: int | None = None,
    oom_killed: bool = False,
    log_tail: str = "",
    elapsed: float | None = None,
    duration: float | None = None,
) -> str:
    if oom_killed:
        return "oom"
    if DISK_FULL.search(log_tail):
        return "disk_full"
    if OUT_OF_MEMORY.search(log_tail):
        return "oom"
    if WORKER_DIED.search(log_tail):
        return "worker_died"
    if exit_code in (137, -9):
        return "killed"
    if elapsed is not None and duration and elapsed < duration:
        return "early_exit"
    return "fuzzer_error"
