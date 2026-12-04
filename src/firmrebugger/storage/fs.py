import os
import shutil
from pathlib import Path

import structlog

import docker

log = structlog.get_logger(__name__)

DEFAULT_LOG_CHUNK_BYTES = 256 * 1024
MAX_LOG_CHUNK_BYTES = 2 * 1024 * 1024
PERMISSION_FIX_IMAGE = "alpine:3.20"


def _force_writable(func, path, _exc_info):
    try:
        os.chmod(path, 0o777)
        func(path)
    except OSError:
        pass


def relax_permissions(path: Path) -> None:
    try:
        docker.from_env().containers.run(
            PERMISSION_FIX_IMAGE,
            ["sh", "-c", "chmod -R a+rwX /target || true"],
            volumes={str(path): {"bind": "/target", "mode": "rw"}},
            user="0:0",
            remove=True,
        )
    except docker.errors.DockerException as error:
        log.warning("relax_permissions_failed", path=str(path), error=str(error))


def remove_tree(path: Path) -> None:
    if not path.exists():
        return
    try:
        shutil.rmtree(path, onerror=_force_writable)
    except PermissionError:
        relax_permissions(path)
        shutil.rmtree(path, onerror=_force_writable)
    if path.exists():
        relax_permissions(path)
        shutil.rmtree(path, onerror=_force_writable)


def read_log_chunk(
    path: Path, before_offset: int | None = None, chunk_bytes: int | None = None
) -> dict:
    file_size = path.stat().st_size
    chunk_bytes = max(
        1, min(chunk_bytes or DEFAULT_LOG_CHUNK_BYTES, MAX_LOG_CHUNK_BYTES)
    )
    end_offset = (
        file_size if before_offset is None else max(0, min(before_offset, file_size))
    )
    start_offset = max(0, end_offset - chunk_bytes)
    with path.open("rb") as f:
        f.seek(start_offset)
        raw = f.read(end_offset - start_offset)
    return {
        "content": raw.decode("utf-8", errors="replace"),
        "file_size": file_size,
        "start_offset": start_offset,
        "end_offset": end_offset,
        "has_more_before": start_offset > 0,
    }
