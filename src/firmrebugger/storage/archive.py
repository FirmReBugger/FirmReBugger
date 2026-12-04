import os
import stat
import tarfile
from dataclasses import dataclass, field
from pathlib import Path

import zstandard
from filelock import FileLock, Timeout

from firmrebugger.storage.fs import remove_tree

SUFFIX = ".tar.zst"
KEEP_UNPACKED = ("stats.csv",)
UNPACKED_MARKER = ".frb-unpacked"
LOCK_NAME = ".frb-archive.lock"
COMPRESSION_LEVEL = 3


class ArchiveError(Exception):
    pass


@dataclass
class Tally:
    entries: int = 0
    file_bytes: int = 0


@dataclass
class FolderResult:
    folder: Path
    archived: list[str] = field(default_factory=list)
    entries: int = 0
    bytes_in: int = 0
    bytes_out: int = 0


def folder_lock(folder: Path) -> FileLock:
    return FileLock(folder / LOCK_NAME, timeout=0)


def in_progress(folder: Path) -> bool:
    if not folder.is_dir():
        return False
    lock = folder_lock(folder)
    try:
        lock.acquire()
    except Timeout:
        return True
    lock.release()
    return False


def locked(folder: Path) -> FileLock:
    lock = folder_lock(folder)
    try:
        lock.acquire()
    except Timeout:
        raise ArchiveError(f"{folder} is being packed or unpacked by another process")
    return lock


def archive_path(run_dir: Path) -> Path:
    return run_dir.with_name(run_dir.name + SUFFIX)


def run_dirs(folder: Path) -> list[Path]:
    return sorted(
        p for p in folder.glob("output-*") if p.is_dir() and not p.is_symlink()
    )


def archives(folder: Path) -> list[Path]:
    return sorted(folder.glob(f"output-*{SUFFIX}"))


def is_packed(run_dir: Path) -> bool:
    if not archive_path(run_dir).is_file():
        return False
    return all(child.name in KEEP_UNPACKED for child in run_dir.iterdir())


def needs_archiving(folder: Path) -> bool:
    return any(not is_packed(run_dir) for run_dir in run_dirs(folder))


def scan(run_dir: Path) -> Tally:
    tally = Tally(entries=1)
    seen: set[tuple[int, int]] = set()
    for root, dirs, files in os.walk(run_dir):
        tally.entries += len(dirs) + len(files)
        for name in files:
            info = os.lstat(os.path.join(root, name))
            if not stat.S_ISREG(info.st_mode):
                continue
            if info.st_nlink > 1:
                if (info.st_dev, info.st_ino) in seen:
                    continue
                seen.add((info.st_dev, info.st_ino))
            tally.file_bytes += info.st_size
    return tally


def verify(archive: Path) -> Tally:
    tally = Tally()
    with (
        archive.open("rb") as raw,
        zstandard.ZstdDecompressor().stream_reader(raw) as reader,
        tarfile.open(fileobj=reader, mode="r|") as tar,
    ):
        for member in tar:
            tally.entries += 1
            if member.isfile():
                tally.file_bytes += member.size
    return tally


def write_archive(run_dir: Path, destination: Path, threads: int) -> None:
    compressor = zstandard.ZstdCompressor(level=COMPRESSION_LEVEL, threads=threads)
    with (
        destination.open("wb") as raw,
        compressor.stream_writer(raw, closefd=False) as writer,
        tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as tar,
    ):
        tar.add(run_dir, arcname=run_dir.name)


def strip_packed(run_dir: Path) -> None:
    for child in run_dir.iterdir():
        if child.name in KEEP_UNPACKED and child.is_file():
            continue
        if child.is_dir() and not child.is_symlink():
            remove_tree(child)
        else:
            child.unlink()


def archive_run(run_dir: Path, threads: int = 0) -> tuple[Tally, int]:
    final = archive_path(run_dir)
    if final.is_file():
        strip_packed(run_dir)
        return Tally(), 0
    expected = scan(run_dir)
    partial = final.with_name(final.name + ".partial")
    try:
        write_archive(run_dir, partial, threads)
        actual = verify(partial)
    except (OSError, tarfile.TarError, zstandard.ZstdError) as error:
        partial.unlink(missing_ok=True)
        raise ArchiveError(f"{run_dir}: {error}") from error
    except BaseException:
        partial.unlink(missing_ok=True)
        raise
    if actual.entries != expected.entries or actual.file_bytes != expected.file_bytes:
        partial.unlink(missing_ok=True)
        raise ArchiveError(
            f"{run_dir}: verification failed "
            f"({actual.entries}/{expected.entries} entries, "
            f"{actual.file_bytes}/{expected.file_bytes} bytes)"
        )
    os.replace(partial, final)
    strip_packed(run_dir)
    return expected, final.stat().st_size


def archive_folder(folder: Path, threads: int = 0) -> FolderResult:
    result = FolderResult(folder)
    with locked(folder):
        for run_dir in run_dirs(folder):
            if is_packed(run_dir):
                continue
            tally, size = archive_run(run_dir, threads)
            result.archived.append(run_dir.name)
            result.entries += tally.entries
            result.bytes_in += tally.file_bytes
            result.bytes_out += size
        (folder / UNPACKED_MARKER).unlink(missing_ok=True)
    return result


def kept_unpacked(folder: Path) -> bool:
    return (folder / UNPACKED_MARKER).exists()


def extract_folder(folder: Path, keep_unpacked: bool = False) -> list[str]:
    extracted = []
    with locked(folder):
        for archive in archives(folder):
            with (
                archive.open("rb") as raw,
                zstandard.ZstdDecompressor().stream_reader(raw) as reader,
                tarfile.open(fileobj=reader, mode="r|") as tar,
            ):
                tar.extractall(folder, filter="tar")
            archive.unlink()
            extracted.append(archive.name)
        if keep_unpacked:
            (folder / UNPACKED_MARKER).touch()
    return extracted


def remove_run_output(folder: Path, run_number: int) -> None:
    run_dir = folder / f"output-{run_number:02d}"
    remove_tree(run_dir)
    archive_path(run_dir).unlink(missing_ok=True)
