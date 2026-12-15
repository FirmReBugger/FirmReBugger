import json
import os


def multi_raven_crashes(trials):
    crashes = set()
    for trial in trials:
        records = trial.get("multi_raven_crashes") or trial.get("multi_bugs_triggered") or []
        for record in records:
            path = record.get("crash") if isinstance(record, dict) else record
            if path:
                crashes.add(os.path.basename(str(path)))
    return crashes


def single_raven_detected(trial, multi):
    if "detected_single" in trial:
        return trial["detected_single"]
    crashes = [os.path.basename(str(c)) for c in trial.get("raw_crash_data") or []]
    if crashes and all(c in multi for c in crashes):
        return None
    return trial.get("detected")


def drop_multi_raven_detections(report):
    for trials in report.get("Campaign", {}).values():
        multi = multi_raven_crashes(trials)
        for trial in trials:
            if trial.get("bug_id"):
                trial["detected"] = single_raven_detected(trial, multi)
    return report


def load_report(path, ignore_multi_raven=False):
    with open(path, "r") as f:
        report = json.load(f)
    if ignore_multi_raven:
        drop_multi_raven_detections(report)
    return report
