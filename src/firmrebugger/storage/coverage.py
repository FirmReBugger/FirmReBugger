from pathlib import Path

from firmrebugger.core.config import get_settings

MAX_BUCKETS = 200


def latest_blocks(output_dir: Path) -> int | None:
    try:
        with (output_dir / "stats.csv").open("rb") as f:
            f.seek(0, 2)
            size = f.tell()
            if size == 0:
                return None
            f.seek(size - min(size, 8192))
            tail = f.read()
    except OSError:
        return None
    for line in reversed(tail.split(b"\n")):
        fields = line.decode(errors="ignore").split(",")
        if len(fields) < 8:
            continue
        try:
            return int(fields[7])
        except ValueError:
            continue
    return None


def full_series(output_dir: Path) -> list[tuple[int, int]]:
    series = []
    try:
        with (output_dir / "stats.csv").open() as f:
            for line in f:
                fields = line.strip().split(",")
                if len(fields) < 8:
                    continue
                try:
                    series.append((int(fields[0]), int(fields[7])))
                except ValueError:
                    continue
    except OSError:
        return []
    return series


def total_valid_blocks(benchmark: str, binary: str) -> int | None:
    path = get_settings().base_dir / benchmark / binary / "valid_basic_blocks.txt"
    try:
        with path.open() as f:
            return sum(1 for line in f if line.strip())
    except OSError:
        return None


def percent(value: float | None, total: int | None) -> float | None:
    return round(100 * value / total, 2) if value is not None and total else None


def summary(job_dir: Path, runs: int, total_blocks: int | None) -> dict:
    per_run = []
    for number in range(1, runs + 1):
        blocks = latest_blocks(job_dir / f"output-{number:02d}")
        per_run.append(
            {
                "run_number": f"{number:02d}",
                "blocks": blocks,
                "coverage_pct": percent(blocks, total_blocks),
            }
        )
    values = [r["blocks"] for r in per_run if r["blocks"] is not None]
    avg_blocks = sum(values) / len(values) if values else None
    return {
        "avg_blocks": avg_blocks,
        "total_blocks": total_blocks,
        "avg_coverage_pct": percent(avg_blocks, total_blocks),
        "runs": per_run,
    }


def timeseries(job_dir: Path, selected: list[int], total_blocks: int | None) -> dict:
    series_by_run = {}
    max_elapsed_ms = 0
    for number in selected:
        series = full_series(job_dir / f"output-{number:02d}")
        if series:
            series_by_run[number] = series
            max_elapsed_ms = max(max_elapsed_ms, series[-1][0])
    runs_included = sorted(series_by_run)
    if not runs_included or max_elapsed_ms <= 0:
        return {
            "buckets": [],
            "total_blocks": total_blocks,
            "runs_included": runs_included,
        }

    num_buckets = int(min(MAX_BUCKETS, max(1, max_elapsed_ms // 1000)))
    bucket_ms = max_elapsed_ms / num_buckets
    bucketed = {}
    for number, series in series_by_run.items():
        values: list[int | None] = [None] * (num_buckets + 1)
        for elapsed_ms, blocks in series:
            index = min(num_buckets, int(elapsed_ms // bucket_ms))
            if values[index] is None or blocks > values[index]:
                values[index] = blocks
        last = None
        for index, value in enumerate(values):
            if value is None:
                values[index] = last
            else:
                last = value
        bucketed[number] = values

    buckets = []
    for index in range(num_buckets + 1):
        values = [
            bucketed[n][index] for n in runs_included if bucketed[n][index] is not None
        ]
        if not values:
            continue
        mean_blocks = sum(values) / len(values)
        buckets.append(
            {
                "elapsed_seconds": round(index * bucket_ms / 1000, 1),
                "mean_blocks": mean_blocks,
                "min_blocks": min(values),
                "max_blocks": max(values),
                "mean_pct": percent(mean_blocks, total_blocks),
                "min_pct": percent(min(values), total_blocks),
                "max_pct": percent(max(values), total_blocks),
                "num_runs": len(values),
            }
        )
    return {
        "buckets": buckets,
        "total_blocks": total_blocks,
        "runs_included": runs_included,
    }
