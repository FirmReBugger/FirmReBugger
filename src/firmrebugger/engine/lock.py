import signal
import subprocess
import sys
from pathlib import Path

from filelock import FileLock, Timeout

from firmrebugger.core.config import get_settings

ENGINE_COMMAND = "from firmrebugger.engine.main import run_engine; run_engine()"


def lock_path() -> Path:
    path = get_settings().db_path.parent / "engine.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def engine_lock() -> FileLock:
    return FileLock(lock_path(), timeout=0)


def engine_running() -> bool:
    lock = engine_lock()
    try:
        lock.acquire()
    except Timeout:
        return True
    lock.release()
    return False


def spawn_engine() -> subprocess.Popen:
    return subprocess.Popen(
        [sys.executable, "-c", ENGINE_COMMAND], start_new_session=True
    )


def stop_spawned(process: subprocess.Popen | None, timeout: float = 30) -> None:
    if process is None or process.poll() is not None:
        return
    process.send_signal(signal.SIGINT)
    try:
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.terminate()
