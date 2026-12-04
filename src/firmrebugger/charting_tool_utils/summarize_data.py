import json
import pandas as pd
import numpy as np
import argparse

from firmrebugger.report_loader import load_report


def compute_median_survival(group, duration_col, event_col):
    uncensored_times = group.loc[group[event_col] == 1, duration_col].values
    censored_times = group.loc[group[event_col] == 0, duration_col].values

    uncensored_times = list(uncensored_times) + [float("inf")] * len(censored_times)

    if len(uncensored_times) == 0:
        return float("inf")

    return np.median(uncensored_times)


def summarize_data(json_file, ignore_multi_raven=False):
    json_data = load_report(json_file, ignore_multi_raven)

    data = []
    total_ungrouped_crashes = []
    MAX_TRIAL_TIME = json_data.get("Trial-Time")
    num_runs = json_data.get("Number-Trials", len(json_data["Campaign"]))

    trigger_runs = {}
    reached_runs = {}
    detected_runs = {}

    if "Campaign" not in json_data:
        raise KeyError("'Campaign' key not found in the JSON data.")

    for run, trials in json_data["Campaign"].items():
        for trial in trials:
            if (
                "ungrouped_crashes" in trial
                or "multi_bugs_triggered" in trial
                or "multi_raven_crashes" in trial
            ):
                ungrouped_get = trial.get("ungrouped_crashes")
                if ungrouped_get is not None:
                    for crash in ungrouped_get:
                        total_ungrouped_crashes.append(crash)
                continue

            bug_id = trial.get("bug_id")
            if bug_id is None:
                continue

            if trial.get("triggered") is not None:
                triggered_event_observed = 1
                triggered_duration = trial["triggered"]
                if bug_id not in trigger_runs:
                    trigger_runs[bug_id] = set()
                trigger_runs[bug_id].add(run)
            else:
                triggered_event_observed = 0
                triggered_duration = MAX_TRIAL_TIME

            if trial.get("reached") is not None:
                reached_duration = trial["reached"]
                reached_event_observed = 1
                if bug_id not in reached_runs:
                    reached_runs[bug_id] = set()
                reached_runs[bug_id].add(run)
            else:
                reached_duration = MAX_TRIAL_TIME
                reached_event_observed = 0

            if trial.get("detected") is not None:
                detected_duration = trial["detected"]
                detected_event_observed = 1
                if bug_id not in detected_runs:
                    detected_runs[bug_id] = set()
                detected_runs[bug_id].add(run)
            else:
                detected_duration = MAX_TRIAL_TIME
                detected_event_observed = 0

            data.append(
                {
                    "Binary": json_data["Target"],
                    "Fuzzer": json_data["Fuzzer"],
                    "BugID": bug_id,
                    "NumRuns": num_runs,
                    "triggered_duration": triggered_duration,
                    "triggered_event_observed": triggered_event_observed,
                    "reached_duration": reached_duration,
                    "reached_event_observed": reached_event_observed,
                    "detected_duration": detected_duration,
                    "detected_event_observed": detected_event_observed,
                }
            )

    df = pd.DataFrame(data)

    if df.empty:
        return pd.DataFrame(
            columns=[
                "Binary",
                "Fuzzer",
                "BugID",
                "NumRuns",
                "MedianDetectedTime",
                "ReachedCount",
                "DetectedCount",
                "MedianReachedTime",
                "MedianTriggeredTime",
                "TriggeredCount",
            ]
        )

    triggered_medians = df.groupby(["Binary", "Fuzzer", "BugID"]).apply(
        lambda x, **kwargs: compute_median_survival(
            x, "triggered_duration", "triggered_event_observed"
        ),
        include_groups=False,
    )

    reached_medians = df.groupby(["Binary", "Fuzzer", "BugID"]).apply(
        lambda x, **kwargs: compute_median_survival(
            x, "reached_duration", "reached_event_observed"
        ),
        include_groups=False,
    )

    detected_medians = df.groupby(["Binary", "Fuzzer", "BugID"]).apply(
        lambda x, **kwargs: compute_median_survival(
            x, "detected_duration", "detected_event_observed"
        ),
        include_groups=False,
    )

    medians_df = pd.DataFrame(
        {
            "Binary": triggered_medians.index.get_level_values("Binary"),
            "Fuzzer": triggered_medians.index.get_level_values("Fuzzer"),
            "BugID": triggered_medians.index.get_level_values("BugID"),
            "NumRuns": [
                df.loc[df["BugID"] == bug_id, "NumRuns"].iloc[0]
                for bug_id in triggered_medians.index.get_level_values("BugID")
            ],
            "MedianReachedTime": reached_medians.values,
            "MedianDetectedTime": detected_medians.values,
            "MedianTriggeredTime": triggered_medians.values,
            "ReachedCount": [
                len(reached_runs.get(bug_id, set()))
                for bug_id in reached_medians.index.get_level_values("BugID")
            ],
            "TriggeredCount": [
                len(trigger_runs.get(bug_id, set()))
                for bug_id in triggered_medians.index.get_level_values("BugID")
            ],
            "DetectedCount": [
                len(detected_runs.get(bug_id, set()))
                for bug_id in detected_medians.index.get_level_values("BugID")
            ],
        }
    )

    medians_df["MedianReachedTime"] = np.ceil(medians_df["MedianReachedTime"] / 60)
    medians_df["MedianDetectedTime"] = np.ceil(medians_df["MedianDetectedTime"] / 60)
    medians_df["MedianTriggeredTime"] = np.ceil(medians_df["MedianTriggeredTime"] / 60)

    binary = medians_df["Binary"].unique()
    fuzzer = medians_df["Fuzzer"].unique()
    if len(total_ungrouped_crashes) > 0:
        print(
            f"===WARNING: UNGROUPED CRASHES IN {fuzzer} FOR {binary} CHECK THE FRB REPORT==="
        )
    return medians_df


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Calculate bug statistics from JSON data."
    )
    parser.add_argument(
        "json_file", type=str, help="Path to the JSON file containing bug data."
    )

    args = parser.parse_args()

    summarized_df = summarize_data(args.json_file)
    print(summarized_df[["BugID", "MedianDetectedTime", "DetectedCount"]])
