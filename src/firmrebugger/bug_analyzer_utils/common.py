import io
import json
import os
import re
import signal
import subprocess
import sys
import time

import yaml


def get_available_cpu_count():
    try:
        return len(os.sched_getaffinity(0))
    except AttributeError:
        return os.cpu_count() or 1


def extract_bug_ids(file_path):
    pattern = re.compile(r'report_detected_triggered\("([^"]+)"\);')
    bug_ids = set()
    try:
        with open(file_path, "r") as file:
            content = file.read()
            content = re.sub(r"/\*.*?\*/", "", content, flags=re.DOTALL)
            content = re.sub(r"//.*", "", content)
            for line in content.splitlines():
                matches = pattern.findall(line)
                for bug_id in matches:
                    bug_ids.add(bug_id)
    except FileNotFoundError:
        print(f"Error: The file {file_path} was not found.")
    except IOError:
        print(f"Error: An IOError occurred while reading the file {file_path}.")

    return bug_ids


# Initialize the run data structure
def init_run(campaign_data, run_name):
    if run_name not in campaign_data:
        campaign_data[run_name] = []
        campaign_data[run_name].append({"ungrouped_crashes": []})
        campaign_data[run_name].append({"multi_raven_crashes": []})
        campaign_data[run_name].append({"non_reproducible_crashes": []})
    return campaign_data


# Initialize bug information in the run data
def init_bug_info(run_data, bug_id):
    run_data.append(
        {
            "bug_id": bug_id,
            "reached": None,
            "triggered": None,
            "detected": None,
            "detected_single": None,
            "raw_crash_data": [],
        }
    )
    return run_data


# Print bug information
def print_bug_info(run_data):
    for bug in run_data:
        if "bug_id" in bug:
            print(
                f"Bug ID: {bug['bug_id']}, Reached: {bug['reached']}, Triggered: {bug['triggered']}, Detected: {bug['detected']}"
            )
            if bug["reached"] is None and bug["triggered"] is not None:
                print(
                    f"Bug ID: {bug['bug_id']} has no reached time but has triggered time: {bug['triggered']} check Raven",
                    file=sys.__stderr__,
                    flush=True,
                )
                os._exit(1)


# Update execution time for a seed during bug analysis
def add_execution_time(all_times, data):
    if all_times:
        overall_avg = sum(all_times) / len(all_times)
    else:
        overall_avg = 0
    data["execution_time"] = {
        "input average": round(overall_avg, 2),
        "count": len(all_times),
    }


def append_to_non_reproducible_crashes(run_data, crash_path):
    print(f"Appending non-reproducible crash: {crash_path}")
    for entry in run_data:
        if "non_reproducible_crashes" in entry:
            entry["non_reproducible_crashes"].append(crash_path)
            return run_data
    run_data.append({"non_reproducible_crashes": [crash_path]})
    return run_data


# Update bugs that are ungrouped
def append_to_ungrouped_crashes(run_data, crash_path):
    print(f"Appending ungrouped crash: {crash_path}")
    # _os.exit(1)
    for entry in run_data:
        if "ungrouped_crashes" in entry:
            entry["ungrouped_crashes"].append(crash_path)
            return run_data
    return run_data


def count_lines_of_bug_info(run_data):
    buf = io.StringIO()
    sys_stdout = sys.stdout
    sys.stdout = buf
    print_bug_info(run_data)
    sys.stdout = sys_stdout
    bug_info_output = buf.getvalue()
    return bug_info_output.count("\n")


# Print progress of bug analsis
def periodic_printer(run_data, stop_event, progress, crash):
    import sys

    crash_str = "Crash" if crash else "Reached"
    prev_lines_printed = 0
    final_print_done = False

    while (
        not stop_event.is_set()
        and not progress.get("failed", False)
        and progress["completed"] < progress["total"]
    ):
        lines_to_print = 1 + count_lines_of_bug_info(run_data)

        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[2K")
            sys.stdout.write("\x1b[1B")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        sys.stdout.flush()

        print(
            f"[Progress {crash_str}] Completed: {progress['completed']}/{progress['total']} | "
            f"{progress['Fuzzer']} | "
            f"{progress['Target']} | "
            f"{progress['run_name']} | "
            f"Total Ungrouped crashes: {progress['ungrouped_crashes']} |"
        )
        print_bug_info(run_data)
        sys.stdout.flush()
        prev_lines_printed = lines_to_print
        stop_event.wait(5)

        if progress["completed"] == progress["total"]:
            final_print_done = True

    if progress.get("failed", False):
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[2K")
            sys.stdout.write("\x1b[1B")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        sys.stdout.flush()

        print(
            f"[Progress {crash_str}] ABORTED: {progress['completed']}/{progress['total']} | "
            f"{progress['Fuzzer']} | "
            f"{progress['Target']} | "
            f"{progress['run_name']} | "
            f"Total Ungrouped crashes: {progress['ungrouped_crashes']} |"
        )
        print_bug_info(run_data)
        if progress.get("failure_message"):
            print(
                f"[Progress Error] {progress.get('Fuzzer', 'Replay')} replay error details:"
            )
            print(progress["failure_message"])
        sys.stdout.flush()
    elif not final_print_done and progress["completed"] >= progress["total"]:
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[2K")
            sys.stdout.write("\x1b[1B")
        for _ in range(prev_lines_printed):
            sys.stdout.write("\x1b[1A")
        sys.stdout.flush()

        print(
            f"[Progress {crash_str}] Completed: {progress['total']}/{progress['total']} | "
            f"{progress['Fuzzer']} | "
            f"{progress['Target']} | "
            f"{progress['run_name']} | "
            f"Total Ungrouped crashes: {progress['ungrouped_crashes']} |"
        )
        print_bug_info(run_data)
        sys.stdout.flush()


def append_to_multi_raven_crashes(run_data, seed_path, ravens):
    record = {"crash": seed_path, "ravens": list(ravens)}
    for entry in run_data:
        if "multi_raven_crashes" in entry:
            if all(r["crash"] != seed_path for r in entry["multi_raven_crashes"]):
                entry["multi_raven_crashes"].append(record)
            return run_data
    run_data.insert(1, {"multi_raven_crashes": [record]})
    return run_data


# Update bug triggered time
def update_triggered_time(run_data, bug_id, time):
    for bug in run_data:
        if bug.get("bug_id") == bug_id:
            if bug["triggered"] is None or (
                time is not None and time < bug["triggered"]
            ):
                bug["triggered"] = time
                return run_data
    return run_data


# Update bug reached time
def update_reached_time(run_data, bug_id, time):
    for bug in run_data:
        if bug.get("bug_id") == bug_id:
            if bug["reached"] is None or (time is not None and time < bug["reached"]):
                bug["reached"] = time
                return run_data
    return run_data


# Update bug detected time
def update_detected_time(run_data, bug_id, time):
    for bug in run_data:
        if bug.get("bug_id") == bug_id:
            if bug["detected"] is None or (time is not None and time < bug["detected"]):
                bug["detected"] = time
                return run_data
    return run_data


def update_detected_single_time(run_data, bug_id, time):
    for bug in run_data:
        if bug.get("bug_id") == bug_id:
            current = bug.get("detected_single")
            if current is None or (time is not None and time < current):
                bug["detected_single"] = time
            return run_data
    return run_data


# Update raw crash data for a bug
def append_raw_crash_data(run_data, bug_id, seed_path):
    for bug in run_data:
        if bug.get("bug_id") == bug_id:
            if seed_path not in bug["raw_crash_data"]:
                bug["raw_crash_data"].append(seed_path)
            return run_data
    return run_data


# Update bug data function
def update_bug_data(
    run_data,
    time_val,
    seed_path,
    bugs_reached=None,
    bugs_triggered=None,
    Crash=False,
    reproduced=True,
):
    time_val = int(time_val)
    if bugs_triggered is None:
        bugs_triggered = []
    if bugs_reached is None:
        bugs_reached = []
    for bug in bugs_reached:
        run_data = update_reached_time(run_data, bug, time_val)
    bugs_triggered = list(dict.fromkeys(bugs_triggered))
    for bug in bugs_triggered:
        run_data = update_triggered_time(run_data, bug, time_val)
    if len(bugs_triggered) > 0:
        if Crash:
            run_data = append_raw_crash_data(run_data, bugs_triggered[0], seed_path)
            run_data = update_detected_time(run_data, bugs_triggered[0], time_val)
    if len(bugs_triggered) == 1 and Crash:
        run_data = update_detected_single_time(run_data, bugs_triggered[0], time_val)
    if len(bugs_triggered) > 1 and Crash:
        run_data = append_to_multi_raven_crashes(run_data, seed_path, bugs_triggered)
    if len(bugs_triggered) == 0 and Crash:
        if reproduced:
            run_data = append_to_ungrouped_crashes(run_data, seed_path)
        else:
            run_data = append_to_non_reproducible_crashes(run_data, seed_path)
    return run_data


# Get benchmark information from the result directory
def get_bench_info(result_dir):
    frb_info_json = os.path.join(result_dir, "frb_info.json")

    # Try frb_info.json first (new format)
    if os.path.exists(frb_info_json):
        with open(frb_info_json, "r") as f:
            bench_info = json.load(f)

        result = {
            "fuzzer": bench_info.get("fuzzer"),
            "target": bench_info.get("binary"),
            "num_trials": bench_info.get("runs"),
            "total_time": bench_info.get("duration"),
        }
        return result

    # Fall back to old frb_bench_info.yml format
    frb_bench_info = os.path.join(result_dir, "frb_bench_info.yml")
    if os.path.exists(frb_bench_info):
        with open(frb_bench_info, "r") as f:
            bench_info = yaml.safe_load(f)
        result = {}
        mapping = {
            "Fuzzer": "fuzzer",
            "Target": "target",
            "Num_Trials": "num_trials",
            "Total_Time": "total_time",
        }
        for k, v in mapping.items():
            # Find matching key ignoring case and underscores
            for key in bench_info:
                if key.lower().replace("_", "") == k.lower().replace("_", ""):
                    val = bench_info[key]
                    # Convert to int if appropriate
                    if v in ["num_trials", "total_time"]:
                        try:
                            val = int(val)
                        except Exception:
                            pass
                    result[v] = val
        return result

    raise FileNotFoundError(
        f"Neither frb_info.json nor frb_bench_info.yml found in {result_dir}"
    )


# Run seed to get time and reached/triggered info
def run_command(
    command,
    seed_path,
    time_val,
    Crash,
    timeout=None,
    not_reproduced=None,
    nonrepro_marker=None,
    retry_marker=None,
    retries=5,
):
    for _ in range(retries):
        start = time.time()
        proc = subprocess.Popen(
            command,
            shell=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
            returncode = proc.returncode
        except subprocess.TimeoutExpired:
            # Kill the entire process group so the child
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            elapsed = time.time() - start
            print(
                f"[run_command] Timeout ({timeout}s) exceeded for seed: {seed_path} — skipping."
            )
            return seed_path, [], [], time_val, elapsed, []
        if callable(retry_marker):
            if not retry_marker(stdout or "", stderr or ""):
                break
        elif not retry_marker or retry_marker not in f"{stdout}{stderr}":
            break
    elapsed = time.time() - start

    if (
        Crash
        and not_reproduced is not None
        and nonrepro_marker
        and (nonrepro_marker in (stdout or "") or nonrepro_marker in (stderr or ""))
    ):
        not_reproduced.add(seed_path)

    return parse_replay_output(
        seed_path, stdout, stderr, time_val, elapsed, Crash, returncode
    )


def parse_replay_output(
    seed_path,
    stdout,
    stderr,
    time_val,
    elapsed,
    Crash,
    returncode=0,
    reached_ids=None,
    triggered_ids=None,
):
    stdout = stdout or ""
    stderr = stderr or ""
    bugs_triggered = []
    bugs_reached = []
    errors = []
    triggered_found = False

    structured_output = list(stdout.splitlines())
    structured_output.extend(f"REACHED: {bug_id}" for bug_id in reached_ids or [])
    structured_output.extend(f"TRIGGERED: {bug_id}" for bug_id in triggered_ids or [])

    reached_any = set()
    for line in structured_output:
        if "REACHED:" in line:
            bug_id = line.split(":", 1)[1].strip()
            reached_any.add(bug_id)
            if not triggered_found and bug_id not in bugs_reached:
                bugs_reached.append(bug_id)
        if "TRIGGERED:" in line:
            triggered_found = True
            bug_id = line.split(":", 1)[1].strip()
            if bug_id not in bugs_triggered:
                bugs_triggered.append(bug_id)
            if bug_id in reached_any and bug_id not in bugs_reached:
                bugs_reached.append(bug_id)
        if Crash and "SYSCTL_AIRCR" in line:
            errors.append(seed_path)
    if Crash and "input file not read until end" in stderr:
        errors.append(seed_path)

    combined_output = f"{stdout}\n{stderr}"
    combined_lower = combined_output.lower()
    has_frb_config_init = "firmrebugger config" in combined_lower
    has_c_parse_error = (
        re.search(r":\d+:\s*error:", combined_output, re.IGNORECASE) is not None
    )
    has_descriptor_string_error = (
        re.search(r"<string>:\d+:\s*error:", combined_output, re.IGNORECASE) is not None
    )
    has_bug_descriptor_hint = (
        "bug_descriptor" in combined_lower or "firmrebugger" in combined_lower
    )
    has_missing_config_error = "please set firmrebugger_config path" in combined_lower
    descriptor_error = (
        (has_frb_config_init and has_c_parse_error)
        or (has_descriptor_string_error and has_bug_descriptor_hint)
        or has_descriptor_string_error
        or has_missing_config_error
    )

    if descriptor_error:
        output_tail = "\n".join(combined_output.splitlines()[-30:])
        raise RuntimeError(
            "Triaging replay failed "
            f"(seed: {seed_path}, exit code: {returncode}).\n"
            f"output (tail):\n{output_tail}"
        )

    return seed_path, bugs_triggered, bugs_reached, time_val, elapsed, errors
