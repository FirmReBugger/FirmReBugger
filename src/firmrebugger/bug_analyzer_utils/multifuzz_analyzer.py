import os
import shutil
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

from firmrebugger.bug_analyzer_utils.common import (
    get_available_cpu_count,
    periodic_printer,
    update_bug_data,
)
from firmrebugger.bug_analyzer_utils.replay_worker import (
    REPLAY_TIMEOUT_RETRY_FACTOR,
    PersistentReplayPool,
)


def get_multifuzz_env():
    if "MULTIFUZZ_BASE_DIR" not in os.environ:
        raise EnvironmentError(
            "The environment variable 'MULTIFUZZ_BASE_DIR' is not set."
        )
        sys.exit(1)

    multifuzzer_env = os.environ["MULTIFUZZ_BASE_DIR"]
    return multifuzzer_env


def get_time_input(seed_path):
    output_path = os.path.normpath(os.path.join(seed_path, "..", ".."))
    try:
        crash_creation_time = os.path.getmtime(seed_path)

        cmplog_path = os.path.join(output_path, "cmplog")
        cmplog_creation_time = os.path.getmtime(cmplog_path)

        time_difference = crash_creation_time - cmplog_creation_time

        # Return the result with zero decimal points
        return int(time_difference)
    except Exception as e:
        print(f"Error: {e}")
        return None


def replay_env(config_path, workdir, extra_env=None):
    env = os.environ.copy()
    env.update(
        {
            "ICICLE_DISABLE_JIT": "1",
            "TARGET_CONFIG": config_path,
            "WORKDIR": workdir,
        }
    )
    env.update(extra_env or {})
    return env


def check_replay_result(result, context, fuzzer_name):
    combined_output = f"{result.stdout or ''}\n{result.stderr or ''}"
    if result.returncode == 0 or "panicked at" in combined_output:
        return

    output_tail = "\n".join(combined_output.splitlines()[-30:])
    raise RuntimeError(
        f"{fuzzer_name} triaging failed during replay "
        f"({context}, exit code: {result.returncode}).\n"
        f"output (tail):\n{output_tail}"
    )


def parse_seed_output(
    seed_path,
    stdout_lines,
    stderr_lines,
    time_val,
    elapsed,
    crash_mode,
    reached_ids=(),
    triggered_ids=(),
):
    stdout_lines = list(stdout_lines)
    stdout_lines.extend(f"REACHED: {bug_id}" for bug_id in reached_ids)
    stdout_lines.extend(f"TRIGGERED: {bug_id}" for bug_id in triggered_ids)
    bugs_triggered = []
    bugs_reached = []
    errors = []

    for line in stdout_lines:
        if "REACHED:" in line:
            bug_id = line.split(":", 1)[1].strip()
            if bug_id not in bugs_reached:
                bugs_reached.append(bug_id)
        if "TRIGGERED:" in line:
            bug_id = line.split(":", 1)[1].strip()
            if bug_id not in bugs_triggered:
                bugs_triggered.append(bug_id)

    if crash_mode:
        terminal_lines = stdout_lines + stderr_lines
        if any(
            "exited with:" in line and ("ReadWatch" in line or "Halt" in line)
            for line in terminal_lines
        ):
            errors.append("NON_REPRODUCING")
        if any("SYSCTL_AIRCR" in line for line in stdout_lines):
            errors.append(seed_path)
        if any("input file not read until end" in line for line in stderr_lines):
            errors.append(seed_path)

    return seed_path, bugs_triggered, bugs_reached, time_val, elapsed, errors


def replay_seed(
    replay_pool,
    hail_fuzz,
    config_path,
    seed_path,
    time_val,
    crash_mode,
    fuzzer_name,
    extra_env=None,
):
    workdir = tempfile.mkdtemp(prefix="hail-fuzz-replay-")
    env = replay_env(config_path, workdir, extra_env)
    env["REPLAY"] = seed_path

    try:
        for limit in (10, 10 * REPLAY_TIMEOUT_RETRY_FACTOR):
            result = replay_pool.replay(
                [hail_fuzz],
                seed_path,
                limit,
                env=env,
                mode="crash" if crash_mode else "queue",
                timing=time_val,
            )
            if not result.timed_out:
                break
            print(
                f"[replay_worker] Timeout ({limit}s) exceeded for seed: {seed_path}",
                file=sys.__stderr__,
                flush=True,
            )
        if result.timed_out:
            elapsed = result.elapsed
            errors = ["NON_REPRODUCING"] if crash_mode else []
            return seed_path, [], [], time_val, elapsed, errors
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    elapsed = result.elapsed

    check_replay_result(result, f"seed: {seed_path}", fuzzer_name)
    return parse_seed_output(
        seed_path,
        result.stdout.splitlines(),
        result.stderr.splitlines(),
        time_val,
        elapsed,
        crash_mode,
        result.reached_ids,
        result.triggered_ids,
    )


def replay_setup(fuzzer_name, descriptor_path):
    os.environ["FIRMREBUGGER_CONFIG"] = descriptor_path
    GHIDRA_SRC = os.environ.get("GHIDRA_SRC", None)
    if not GHIDRA_SRC:
        raise EnvironmentError(
            f"The environment variable 'GHIDRA_SRC' is not set for {fuzzer_name}."
        )
    os.environ["GHIDRA_SRC"] = GHIDRA_SRC
    return os.path.join(get_multifuzz_env(), "target", "release", "hail-fuzz")


def resolve_time(seed_path, time_val):
    return time_val if time_val is not None else get_time_input(seed_path)


def record_result(run_data, replay_result, Crash, progress, execution_times):
    seed_path, bugs_triggered, bugs_reached, time_val, elapsed, errors = replay_result
    execution_times.append(elapsed)
    progress["completed"] += 1
    if "NON_REPRODUCING" in errors:
        return run_data
    run_data = update_bug_data(
        run_data,
        time_val,
        seed_path,
        bugs_triggered=bugs_triggered,
        bugs_reached=bugs_reached,
        Crash=Crash,
    )
    progress["ungrouped_crashes"] = len(run_data[0]["ungrouped_crashes"])
    return run_data


def run_with_printer(run_data, progress, Crash, fuzzer_name, body):
    stop_event = threading.Event()
    printer_thread = threading.Thread(
        target=periodic_printer, args=(run_data, stop_event, progress, Crash)
    )
    printer_thread.start()
    failure_exc = None
    failure_tb = None
    try:
        result = body()
    except Exception as exc:
        progress["failed"] = True
        progress["failure_message"] = str(exc)
        failure_exc = exc
        failure_tb = exc.__traceback__
    finally:
        stop_event.set()
        printer_thread.join()

    if failure_exc is not None:
        print(
            f"\n[ERROR {fuzzer_name} Triaging] Triaging aborted due to replay error.\n"
            f"{progress['failure_message']}\n",
            file=sys.stderr,
            flush=True,
        )
        raise failure_exc.with_traceback(failure_tb)
    return result


def new_progress(bench_info, run_name, total):
    return {
        "completed": 0,
        "total": total,
        "run_name": run_name,
        "ungrouped_crashes": 0,
        "Fuzzer": bench_info["fuzzer"],
        "Target": bench_info["target"],
        "failed": False,
        "failure_message": None,
    }


def multifuzzer_analyzer(
    bench_info,
    output_path,
    run_data=None,
    Crash=False,
    run_name=None,
    descriptor_path=None,
    extra_env=None,
    fuzzer_name="MultiFuzz",
    seed_times=None,
):
    hail_fuzz = replay_setup(fuzzer_name, descriptor_path)
    execution_times = []

    if seed_times is None:
        working_folder = os.path.join(output_path, "crashes" if Crash else "queue")
        if not os.path.isdir(working_folder):
            raise FileNotFoundError(
                f"The '{'Crashes' if Crash else 'Queue'}' folder does not exist at: {working_folder}"
            )
        seed_times = {
            os.path.join(working_folder, seed): None
            for seed in sorted(os.listdir(working_folder))
            if "README" not in seed
        }
    seeds = list(seed_times)

    configured_workers = int(
        os.environ.get("MULTIFUZZ_REPLAY_WORKERS", str(get_available_cpu_count()))
    )
    num_workers = max(1, min(len(seeds), configured_workers, get_available_cpu_count()))
    config_path = f"{output_path}/../config.yml"
    progress = new_progress(bench_info, run_name, len(seeds))

    def body():
        nonlocal run_data
        with PersistentReplayPool(
            num_workers, descriptor_path=descriptor_path
        ) as replay_pool:
            with ThreadPoolExecutor(max_workers=num_workers) as executor:
                futures = [
                    executor.submit(
                        replay_seed,
                        replay_pool,
                        hail_fuzz,
                        config_path,
                        seed_path,
                        resolve_time(seed_path, seed_times[seed_path]),
                        Crash,
                        fuzzer_name,
                        extra_env,
                    )
                    for seed_path in seeds
                ]
                for future in as_completed(futures):
                    try:
                        replay_result = future.result()
                    except Exception:
                        for pending in futures:
                            pending.cancel()
                        raise
                    run_data = record_result(
                        run_data, replay_result, Crash, progress, execution_times
                    )

    run_with_printer(run_data, progress, Crash, fuzzer_name, body)
    return run_data, execution_times


def replay_batches(
    bench_info,
    output_path,
    batches,
    run_data=None,
    Crash=False,
    run_name=None,
    descriptor_path=None,
    fuzzer_name="MultiFuzz",
):
    hail_fuzz = replay_setup(fuzzer_name, descriptor_path)
    config_path = f"{output_path}/../config.yml"
    execution_times = []
    total = sum(len(seeds) for _, seeds in batches)
    configured_workers = int(
        os.environ.get("MULTIFUZZ_REPLAY_WORKERS", str(get_available_cpu_count()))
    )
    num_workers = max(
        1, min(len(batches), configured_workers, get_available_cpu_count())
    )
    progress = new_progress(bench_info, run_name, total)

    def run_batch(extra_env, seeds):
        results = []
        with PersistentReplayPool(1, descriptor_path=descriptor_path) as replay_pool:
            for seed_path, time_val in seeds.items():
                results.append(
                    replay_seed(
                        replay_pool,
                        hail_fuzz,
                        config_path,
                        seed_path,
                        resolve_time(seed_path, time_val),
                        Crash,
                        fuzzer_name,
                        extra_env,
                    )
                )
        return results

    def body():
        nonlocal run_data
        with ThreadPoolExecutor(max_workers=num_workers) as executor:
            futures = [
                executor.submit(run_batch, extra_env, seeds)
                for extra_env, seeds in batches
            ]
            for future in as_completed(futures):
                try:
                    batch_results = future.result()
                except Exception:
                    for pending in futures:
                        pending.cancel()
                    raise
                for replay_result in batch_results:
                    run_data = record_result(
                        run_data, replay_result, Crash, progress, execution_times
                    )

    if total:
        run_with_printer(run_data, progress, Crash, fuzzer_name, body)
    return run_data, execution_times
