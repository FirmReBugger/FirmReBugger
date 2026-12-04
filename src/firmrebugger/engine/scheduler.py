from dataclasses import dataclass

from firmrebugger.core.models import Job, Run


@dataclass
class Placement:
    job: Job
    runs: list[Run]
    cores: list[list[int]]


def triage_cores_needed(job: Job, pool_size: int, cores_per_run: int) -> int:
    return min(pool_size, max(1, job.runs * cores_per_run))


def plan(
    queue: list[tuple[Job, list[Run]]],
    free_cores: list[int],
    cpu: list[float],
    pool_size: int,
    triage_cores_per_run: int,
) -> list[Placement]:
    load = {core: cpu[core] if core < len(cpu) else 0.0 for core in free_cores}
    available = sorted(free_cores, key=lambda core: (load[core], core))
    placements = []
    for job, runs in queue:
        if not available:
            break
        if job.mode == "Triaging":
            needed = triage_cores_needed(job, pool_size, triage_cores_per_run)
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
