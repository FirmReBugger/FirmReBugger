import tarfile
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import click
import zstandard
from sqlmodel import Session

from firmrebugger.core.config import get_settings
from firmrebugger.core.db import get_engine, migrate
from firmrebugger.core.jobs import load_views
from firmrebugger.core.states import ACTIVE
from firmrebugger.storage.archive import (
    ArchiveError,
    archive_folder,
    archives,
    extract_folder,
    in_progress,
    is_packed,
    needs_archiving,
    run_dirs,
)


def resolve_targets(targets: tuple[str, ...]) -> list[Path]:
    outputs = get_settings().outputs_dir.resolve()
    if not targets:
        return sorted(p for p in outputs.glob("*/*") if p.is_dir())
    folders: list[Path] = []
    for target in targets:
        path = outputs / target
        if not path.is_dir():
            path = Path(target)
        path = path.resolve()
        if not path.is_dir() or not path.is_relative_to(outputs) or path == outputs:
            raise click.ClickException(
                f"{target} is not a campaign or job folder under {outputs}"
            )
        if path.parent == outputs:
            folders.extend(sorted(p for p in path.iterdir() if p.is_dir()))
        else:
            folders.append(path)
    return folders


def busy_folders() -> set[Path]:
    with Session(get_engine()) as session:
        return {
            view.folder.resolve()
            for view in load_views(session)
            if any(r.state in ACTIVE or r.state == "queued" for r in view.latest)
        }


def select(
    folders: list[Path], include_untriaged: bool
) -> tuple[list[Path], dict[str, int]]:
    busy = busy_folders()
    skipped = {"active": 0, "untriaged": 0, "already packed": 0, "archiving": 0}
    selected = []
    for folder in folders:
        if folder.resolve() in busy:
            skipped["active"] += 1
        elif in_progress(folder):
            skipped["archiving"] += 1
        elif not include_untriaged and not (folder / "frb_report.json").exists():
            skipped["untriaged"] += 1
        elif not needs_archiving(folder):
            skipped["already packed"] += 1
        else:
            selected.append(folder)
    return selected, skipped


def human_bytes(value: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024:
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} PB"


def run_archive(
    targets: tuple[str, ...], include_untriaged: bool, workers: int
) -> None:
    migrate()
    folders, skipped = select(resolve_targets(targets), include_untriaged)
    outputs = get_settings().outputs_dir.resolve()
    pending_runs = sum(sum(not is_packed(d) for d in run_dirs(f)) for f in folders)
    click.echo(
        f"{len(folders)} job folder(s) to pack, {pending_runs} run folder(s) in total."
    )
    for reason, count in skipped.items():
        if count:
            click.echo(f"  skipped {count} ({reason})")
    if not include_untriaged and skipped["untriaged"]:
        click.echo(
            "  add --include-untriaged to also pack folders without frb_report.json"
        )
    if not folders:
        return

    entries = bytes_in = bytes_out = 0
    failures = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(archive_folder, folder): folder for folder in folders}
        with click.progressbar(length=len(futures), label="Packing") as bar:
            for future in as_completed(futures):
                folder = futures[future]
                try:
                    result = future.result()
                    entries += result.entries
                    bytes_in += result.bytes_in
                    bytes_out += result.bytes_out
                except (ArchiveError, OSError) as error:
                    failures.append(f"{folder.relative_to(outputs)}: {error}")
                bar.update(1)
    click.echo(
        f"Packed {entries:,} files/dirs ({human_bytes(bytes_in)} -> {human_bytes(bytes_out)}), "
        f"freeing about {entries:,} inodes."
    )
    for failure in failures:
        click.echo(f"  FAILED {failure}", err=True)
    if failures:
        raise SystemExit(1)


def unpack_one(folder: Path) -> int:
    return len(extract_folder(folder, keep_unpacked=True))


def run_unpack(targets: tuple[str, ...], workers: int) -> None:
    if not targets:
        raise click.ClickException(
            "Name a campaign or job folder to unpack, "
            "e.g. paper_results/FirmBenchX-betaflight-MultiFuzz"
        )
    migrate()
    outputs = get_settings().outputs_dir.resolve()
    busy = busy_folders()
    folders = [f for f in resolve_targets(targets) if archives(f)]
    active = [f for f in folders if f.resolve() in busy]
    folders = [f for f in folders if f.resolve() not in busy]
    total = sum(len(archives(f)) for f in folders)
    click.echo(
        f"{len(folders)} job folder(s) to unpack, {total} run archive(s) in total."
    )
    if active:
        click.echo(f"  skipped {len(active)} (active)")
    if not folders:
        return
    unpacked = 0
    failures = []
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(unpack_one, folder): folder for folder in folders}
        with click.progressbar(length=len(futures), label="Unpacking") as bar:
            for future in as_completed(futures):
                folder = futures[future]
                try:
                    unpacked += future.result()
                except (
                    ArchiveError,
                    OSError,
                    tarfile.TarError,
                    zstandard.ZstdError,
                ) as error:
                    failures.append(f"{folder.relative_to(outputs)}: {error}")
                bar.update(1)
    click.echo(
        f"Unpacked {unpacked} run archive(s). These folders stay unpacked until you "
        f"run 'uv run frb archive' on them."
    )
    for failure in failures:
        click.echo(f"  FAILED {failure}", err=True)
    if failures:
        raise SystemExit(1)
