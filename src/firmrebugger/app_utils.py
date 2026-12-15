import glob
import json
import os
import re
from collections import defaultdict

import numpy as np
import psutil
from lifelines import KaplanMeierFitter
from lifelines.utils import restricted_mean_survival_time as rmst

from firmrebugger.common import get_frb_base_dir, get_run_output_dir
from firmrebugger.report_loader import (
    load_report,
    multi_raven_crashes,
    single_raven_detected,
)


_BUG_ID_LITERAL_RE = re.compile(
    r'report_(?:detected_triggered|reached)\(\s*"((?:FP_)?[A-Z]+\d+)"\s*\)'
)


def get_benchmark_binaries(benchmark):
    """Return every binary directory in a benchmark, independent of outputs."""
    if not benchmark or benchmark != os.path.basename(benchmark):
        return []

    benchmark_dir = os.path.join(get_frb_base_dir(), benchmark)
    return sorted(
        os.path.basename(path.rstrip("/"))
        for path in glob.glob(f"{benchmark_dir}/*/")
        if os.path.isdir(path)
    )


def get_binary_bug_ids(benchmark, binary):
    """Read the Raven and return the bug IDs expected for a benchmark binary."""
    if (
        not binary
        or binary != os.path.basename(binary)
        or binary not in get_benchmark_binaries(benchmark)
    ):
        return []

    descriptor_path = os.path.join(
        get_frb_base_dir(), benchmark, binary, "bug_descriptor.c"
    )
    try:
        with open(descriptor_path, "r", errors="replace") as descriptor:
            bug_ids = set(_BUG_ID_LITERAL_RE.findall(descriptor.read()))
    except OSError:
        return []

    def bug_id_sort_key(bug_id):
        match = re.match(r"^(FP_)?([A-Z]+)(\d+)$", bug_id)
        if not match:
            return (bug_id, 0, "")
        return (match.group(2), int(match.group(3)), match.group(1) or "")

    return sorted(bug_ids, key=bug_id_sort_key)


def convert_numpy_types(obj):
    if isinstance(obj, np.integer):
        return int(obj)
    elif isinstance(obj, np.floating):
        return float(obj)
    elif isinstance(obj, np.ndarray):
        return obj.tolist()
    elif isinstance(obj, dict):
        return {key: convert_numpy_types(value) for key, value in obj.items()}
    elif isinstance(obj, list):
        return [convert_numpy_types(item) for item in obj]
    return obj


def check_fuzzers(benchmark):
    """For a given benchmark, return a list of valid fuzzers to select"""
    base_dir = get_frb_base_dir()
    benchmark_dir = os.path.join(base_dir, benchmark)
    valid_fuzzers = set()
    binary_dirs = glob.glob(f"{benchmark_dir}/*/")

    for binary_dir in binary_dirs:
        if os.path.isdir(binary_dir):
            for item in os.listdir(binary_dir):
                item_path = os.path.join(binary_dir, item)
                if os.path.isdir(item_path):
                    valid_fuzzers.add(item)

    valid_fuzzers = sorted(list(valid_fuzzers))
    print(f"Valid fuzzers found: {valid_fuzzers}")

    return valid_fuzzers


def check_binaries(benchmark, fuzzers_selected):
    base_dir = get_frb_base_dir()
    benchmark_dir = os.path.join(base_dir, benchmark)
    valid_binaries = []

    binary_dirs = glob.glob(f"{benchmark_dir}/*/")

    for binary_dir in binary_dirs:
        binary_name = os.path.basename(binary_dir.rstrip("/"))

        has_all_fuzzers = True
        for selected_fuzzer in fuzzers_selected:
            fuzzer_path = os.path.join(binary_dir, selected_fuzzer)
            if not (os.path.exists(fuzzer_path) and os.path.isdir(fuzzer_path)):
                has_all_fuzzers = False
                break

        if has_all_fuzzers:
            valid_binaries.append(binary_name)

    print(f"Valid binaries found: {valid_binaries}")
    return valid_binaries


def check_binaries_with_support(benchmark, fuzzers_selected):
    base_dir = get_frb_base_dir()
    benchmark_dir = os.path.join(base_dir, benchmark)

    binary_dirs = glob.glob(f"{benchmark_dir}/*/")
    support_details = []

    for binary_dir in binary_dirs:
        binary_name = os.path.basename(binary_dir.rstrip("/"))

        missing_fuzzers = []
        for selected_fuzzer in fuzzers_selected:
            fuzzer_path = os.path.join(binary_dir, selected_fuzzer)
            if not (os.path.exists(fuzzer_path) and os.path.isdir(fuzzer_path)):
                missing_fuzzers.append(selected_fuzzer)

        support_details.append(
            {
                "binary": binary_name,
                "is_supported": len(missing_fuzzers) == 0,
                "missing_fuzzers": missing_fuzzers,
            }
        )

    support_details.sort(key=lambda item: (not item["is_supported"], item["binary"]))
    return support_details


def get_reports(benchmark, fuzzers_selected):
    base_dir = get_frb_base_dir()
    binary_names = get_benchmark_binaries(benchmark)
    fuzzers_to_check = fuzzers_selected or check_fuzzers(benchmark)

    valid_reports = []

    for binary_name in binary_names:
        combo_reports = []
        all_fuzzers_have_reports = True

        for fuzzer in fuzzers_to_check:
            pattern = os.path.join(
                base_dir,
                "outputs",
                "*",
                f"{benchmark}-{binary_name}-{fuzzer}",
                "frb_report.json",
            )
            matches = glob.glob(pattern)
            if matches:
                for match in matches:
                    run_name = os.path.basename(os.path.dirname(os.path.dirname(match)))
                    try:
                        mtime = os.path.getmtime(match)
                    except OSError:
                        mtime = 0
                    combo_reports.append(
                        {
                            "reportPath": match,
                            "benchmark": benchmark,
                            "binary": binary_name,
                            "fuzzer": fuzzer,
                            "run_name": run_name,
                            "mtime": mtime,
                        }
                    )
            elif fuzzers_selected:
                all_fuzzers_have_reports = False
                break

        if not fuzzers_selected or all_fuzzers_have_reports:
            valid_reports.extend(combo_reports)

    print(f"Valid reports found: {len(valid_reports)}")
    return valid_reports


def check_run_name_available(benchmark, binary_name, fuzzers_selected, run_name):
    """Check whether the given run name is free for this benchmark+binary+fuzzer combo."""
    base_dir = get_frb_base_dir()
    for fuzzer in fuzzers_selected:
        output_path = get_run_output_dir(
            base_dir, run_name, benchmark, binary_name, fuzzer
        )
        print("Checking path:", output_path)
        if os.path.exists(output_path) and os.path.isdir(output_path):
            return False
    return True


def cpu_usage(cpu_num):
    try:
        cpu_percent = psutil.cpu_percent(interval=0.1, percpu=True)

        if isinstance(cpu_num, list):
            total_usage = 0.0
            for num in cpu_num:
                if 0 <= num < len(cpu_percent):
                    total_usage += cpu_percent[num]
                else:
                    print(
                        f"Invalid CPU number: {num}. Valid range: 0-{len(cpu_percent) - 1}"
                    )
            return round(total_usage, 2)

        if 0 <= cpu_num < len(cpu_percent):
            return round(cpu_percent[cpu_num], 2)
        else:
            print(
                f"Invalid CPU number: {cpu_num}. Valid range: 0-{len(cpu_percent) - 1}"
            )
            return 0.0
    except Exception as e:
        print(f"Error getting CPU usage: {e}")
        return 0.0


def all_cpu_usage():
    try:
        cpu_percent = psutil.cpu_percent(interval=0.1, percpu=True)
        return [round(percent, 2) for percent in cpu_percent]
    except Exception as e:
        print(f"Error getting CPU usage: {e}")
        return []


def get_all_frb_reports(benchmark):
    """Get all FirmReBugger reports for a given benchmark."""
    base_dir = get_frb_base_dir()
    report_files = glob.glob(
        os.path.join(base_dir, "outputs", "*", f"{benchmark}-*-*", "frb_report.json")
    )

    valid_reports = []
    for report_file in report_files:
        if os.path.isfile(report_file):
            valid_reports.append(report_file)

    valid_reports.sort()
    return valid_reports


def prep_upset_data(frb_reports, bug_status):
    raw_data = []
    annotations = {
        "columns": {
            "id": "id",
            "Name": "label",
            "MeanSurvivalTime": "number",
            "MeanCount": "number",
            "FP/TP": "category",
        }
    }

    fuzzer_set = set()
    aggregated_data = defaultdict(
        lambda: {
            "bug_id": "",
            "successful_events": [],
            "event_observed": [],
            "total_trials": 0,
            "successful_runs": 0,
            "bug_type": "",
            "trial_time": 0,
            "fuzzers": defaultdict(lambda: {"successful_runs": 0}),
        }
    )

    for report_path in frb_reports:
        try:
            with open(report_path, "r") as f:
                report_data = json.load(f)

            fuzzer_name = report_data.get("Fuzzer", "Unknown-Fuzzer")
            fuzzer_set.add(fuzzer_name)

            num_trials = report_data.get("Number-Trials", 0)
            trial_time = report_data.get("Trial-Time", 0)

            for run, run_data in report_data["Campaign"].items():
                for bug in run_data:
                    if "bug_id" not in bug:
                        continue

                    bug_id = bug.get("bug_id")
                    reached = bug.get("reached", None)
                    triggered = bug.get("triggered", None)
                    detected = bug.get("detected", None)

                    status_value = {
                        "reached": reached,
                        "triggered": triggered,
                        "detected": detected,
                    }[bug_status]

                    success = status_value is not None

                    aggregated_data[bug_id]["bug_id"] = bug_id
                    aggregated_data[bug_id]["total_trials"] = num_trials
                    aggregated_data[bug_id]["trial_time"] = trial_time
                    aggregated_data[bug_id]["bug_type"] = (
                        "False Positive"
                        if bug_id.startswith("FP_")
                        else "True Positive"
                    )

                    aggregated_data[bug_id]["successful_events"].append(
                        status_value if success else trial_time
                    )
                    aggregated_data[bug_id]["event_observed"].append(
                        1 if success else 0
                    )

                    if success:
                        aggregated_data[bug_id]["successful_runs"] += 1

                    aggregated_data[bug_id]["fuzzers"][fuzzer_name][
                        "successful_runs"
                    ] += 1 if success else 0
        except Exception as e:
            print(f"Error processing {report_path}: {e}")
            continue

    item_id = 0
    for bug_id, data in aggregated_data.items():
        kmf = KaplanMeierFitter()
        survival_mean_time = 0

        if len(data["successful_events"]) > 0:
            kmf.fit(data["successful_events"], event_observed=data["event_observed"])

            survival_mean_time = rmst(kmf, t=data["trial_time"])

        total_trials = data["total_trials"]
        avg_status_count = (
            data["successful_runs"] / total_trials if total_trials > 0 else 0
        )

        bug_entry = {
            "id": item_id,
            "Name": bug_id,
            "MeanSurvivalTime": survival_mean_time,
            "MeanCount": avg_status_count,
            "FP/TP": data["bug_type"],
        }

        for fuzzer in fuzzer_set:
            bug_entry[fuzzer] = (
                aggregated_data[bug_id]["fuzzers"][fuzzer]["successful_runs"] > 0
            )

        raw_data.append(bug_entry)
        item_id += 1

    for fuzzer in fuzzer_set:
        annotations["columns"][fuzzer] = "boolean"

    print("--- Prepared UpSet Data ---")
    print("Raw Data:", raw_data)
    print("Annotations:", annotations)

    raw_data = convert_numpy_types(raw_data)

    return {"raw_data": raw_data, "annotations": annotations}


class BugTableEntry:
    def __init__(self, frb_report, ignore_multi_raven=False):
        self.binary = ""
        self.fuzzer = ""
        self.stats = defaultdict(list)  # bug_id -> list of BugDetails
        self.multi_raven = defaultdict(list)
        self.multi_affected = set()
        self.num_trials = None
        self.trial_time = None

        try:
            report_data = load_report(frb_report, ignore_multi_raven)

            self.binary = report_data.get("Target", "Unknown")
            self.fuzzer = report_data.get("Fuzzer", "Unknown")
            self.num_trials = report_data.get("Number-Trials")
            self.trial_time = report_data.get("Trial-Time")

            if "Campaign" not in report_data:
                raise KeyError("Missing 'Campaign' key")

            for run, run_data in report_data["Campaign"].items():
                multi = set() if ignore_multi_raven else multi_raven_crashes(run_data)
                records = (
                    []
                    if ignore_multi_raven
                    else [r for b in run_data for r in b.get("multi_raven_crashes") or []]
                )
                for record in records:
                    ravens = list(record.get("ravens") or [])
                    crash = os.path.basename(str(record.get("crash", "")))
                    for raven in dict.fromkeys(ravens):
                        self.multi_raven[raven].append(
                            {"run": run, "crash": crash, "ravens": ravens}
                        )
                for bug in run_data:
                    bug_id = bug.get("bug_id")
                    if not bug_id:
                        continue
                    if multi and single_raven_detected(bug, multi) != bug.get(
                        "detected"
                    ):
                        self.multi_affected.add(bug_id)

                    bug_detail = BugDetails(
                        self.fuzzer,
                        run,
                        bug.get("reached"),
                        bug.get("triggered"),
                        bug.get("detected"),
                    )
                    self.stats[bug_id].append(bug_detail)

        except Exception as e:
            print(f"Error processing {frb_report}: {e}")

    def _compute_median_with_censoring(self, values):
        if self.trial_time is None or not values:
            return None

        import numpy as np

        uncensored = [v for v in values if v is not None]
        censored_count = sum(1 for v in values if v is None)

        adjusted_values = uncensored + [float("inf")] * censored_count

        if len(adjusted_values) == 0:
            return None

        median_seconds = np.median(adjusted_values)

        if np.isinf(median_seconds):
            return None

        return float(median_seconds)

    def to_dict(self):
        return {
            "binary": self.binary,
            "fuzzer": self.fuzzer,
            "num_trials": self.num_trials,
            "trial_time": self.trial_time,
            "bugs": {
                bug_id: {
                    "runs": [detail.to_dict() for detail in details],
                    "meanReached": self._compute_median_with_censoring(
                        [d.bug_reached for d in details]
                    ),
                    "meanTriggered": self._compute_median_with_censoring(
                        [d.bug_triggered for d in details]
                    ),
                    "meanDetected": self._compute_median_with_censoring(
                        [d.bug_detected for d in details]
                    ),
                    "multiRavenCrashes": self.multi_raven.get(bug_id, []),
                    "multiRavenAffectsDetected": bug_id in self.multi_affected,
                }
                for bug_id, details in self.stats.items()
            },
        }


class BugDetails:
    def __init__(self, fuzzer, run, reached, triggered, detected):
        self.bug_reached = reached
        self.bug_triggered = triggered
        self.bug_detected = detected
        self.fuzzer = fuzzer
        self.run = run

    def print(self):
        print(
            f"Fuzzer: {self.fuzzer}, Run: {self.run}, Reached: {self.bug_reached}, Triggered: {self.bug_triggered}, Detected: {self.bug_detected}"
        )

    def to_dict(self):
        return {
            "fuzzer": self.fuzzer,
            "run": self.run,
            "reached": self.bug_reached,
            "triggered": self.bug_triggered,
            "detected": self.bug_detected,
        }


def get_table_json(
    frb_reports, benchmark=None, selected_binaries=None, ignore_multi_raven=False
):
    """
    Transform list of FRB reports into the structure expected by the frontend.

    Expected frontend structure:
    [
        {
            "binary": "binary_name",
            "bugs": [
                {
                    "bugId": "bug_1",
                    "fuzzerStats": {
                        "FuzzerA": {
                            "meanReached": xx,
                            "meanTriggered": xx,
                            "meanDetected": xx,
                            "runs": [...]
                        },
                        "FuzzerB": { ... }
                    }
                }
            ]
        }
    ]
    """
    table_entries = []
    for report_path in frb_reports:
        table_entry = BugTableEntry(report_path, ignore_multi_raven)
        table_entries.append(table_entry)

    binary_data = defaultdict(lambda: defaultdict(dict))

    for entry in table_entries:
        binary = entry.binary
        fuzzer = entry.fuzzer

        for bug_id, bug_stats in entry.to_dict()["bugs"].items():
            binary_data[binary][bug_id][fuzzer] = {
                "meanReached": bug_stats["meanReached"],
                "meanTriggered": bug_stats["meanTriggered"],
                "meanDetected": bug_stats["meanDetected"],
                "runs": bug_stats["runs"],
                "multiRavenCrashes": bug_stats["multiRavenCrashes"],
                "multiRavenAffectsDetected": bug_stats["multiRavenAffectsDetected"],
            }

    selected_binaries = list(dict.fromkeys(selected_binaries or []))
    if benchmark:
        valid_binaries = set(get_benchmark_binaries(benchmark))
        selected_binaries = [
            binary for binary in selected_binaries if binary in valid_binaries
        ]
        for binary in selected_binaries:
            # Create placeholder rows for binaries with no report, and for
            # known bugs omitted from an incomplete report.
            for bug_id in get_binary_bug_ids(benchmark, binary):
                binary_data[binary][bug_id]

    result = []
    binary_order = selected_binaries + sorted(
        binary for binary in binary_data if binary not in selected_binaries
    )
    for binary in binary_order:
        bugs_dict = binary_data[binary]
        bugs_list = []
        for bug_id, fuzzer_stats in sorted(bugs_dict.items()):
            bugs_list.append({"bugId": bug_id, "fuzzerStats": fuzzer_stats})

        result.append({"binary": binary, "bugs": bugs_list})

    return result
