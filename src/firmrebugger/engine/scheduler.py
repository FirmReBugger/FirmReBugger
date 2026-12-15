from dataclasses import dataclass

from firmrebugger.core.models import Job, Run


@dataclass
class Placement:
    job: Job
    runs: list[Run]
    cores: list[list[int]]


def triage_cores_needed(
    job: Job,
    available: int,
    waiting_auto: int,
    pool_size: int,
    min_cores: int,
    max_cores: int | None,
) -> int:
    if job.cores:
        return min(pool_size, job.cores)
    ceiling = min(pool_size, max_cores or pool_size)
    floor = min(ceiling, max(1, min_cores))
    share = available // max(1, waiting_auto)
    return max(floor, min(ceiling, share))


def plan(
    queue: list[tuple[Job, list[Run]]],
    free_cores: list[int],
    cpu: list[float],
    pool_size: int,
    min_cores: int,
    max_cores: int | None = None,
) -> list[Placement]:
    load = {core: cpu[core] if core < len(cpu) else 0.0 for core in free_cores}
    available = sorted(free_cores, key=lambda core: (load[core], core))
    waiting_auto = sum(
        1 for job, _ in queue if job.mode == "Triaging" and not job.cores
    )
    placements = []
    for job, runs in queue:
        if not available:
            break
        if job.mode == "Triaging":
            auto = not job.cores
            needed = triage_cores_needed(
                job, len(available), waiting_auto, pool_size, min_cores, max_cores
            )
            if auto:
                waiting_auto -= 1
            if needed > len(available):
                continue
            cores, available = sorted(available[:needed]), available[needed:]
            placements.append(Placement(job, runs[:1], [cores]))
            continue
        count = min(len(runs), len(available))
        placements.append(
            Placement(job, runs[:count], [[core] for core in available[:count]])
        )
        available = available[count:]
    return placements
