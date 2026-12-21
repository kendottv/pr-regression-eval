"""Binary metrics with tied scores grouped at each precision/recall step."""

import math
import subprocess
import threading
from itertools import groupby
from operator import itemgetter


def percentile(values, p):
    position = (len(values) - 1) * p
    lo, hi = math.floor(position), math.ceil(position)
    return values[lo] + (values[hi] - values[lo]) * (position - lo)


def metrics(predictions, labels, threshold, invalid, sampler):
    positives = sum(labels[r["pr_number"]].label == "positive" for r in predictions)
    ranked = sorted(
        (
            (r["risk_score"], labels[r["pr_number"]].label == "positive")
            for r in predictions
            if r["event_id"] not in invalid
        ),
        reverse=True,
    )
    tp = sum(y for score, y in ranked if score >= threshold)
    flagged = sum(score >= threshold for score, _ in ranked)
    precision = tp / flagged if flagged else 0.0
    recall = tp / positives if positives else 0.0
    f1 = 2 * tp / (flagged + positives) if flagged + positives else 0.0
    total = correct = 0
    ap = 0.0
    for _, group in groupby(ranked, key=itemgetter(0)):
        results = [y for _, y in group]
        total += len(results)
        hits = sum(results)
        correct += hits
        if positives:
            ap += hits / positives * correct / total
    times = sorted(r["latency_ms"] for r in predictions)
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "pr_auc": ap,
        "threshold": threshold,
        "n_positive": positives,
        "n_negative": len(predictions) - positives,
        "n_invalid": len(invalid),
        "latency_ms_p50": percentile(times, 0.5),
        "latency_ms_p95": percentile(times, 0.95),
        "peak_vram_mb": sampler.peak,
        "vram_source": sampler.source,
    }


class Vram:
    def __init__(self, enabled=True):
        self.peak = None
        self.source = "unavailable" if enabled else "disabled"
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self.sample) if enabled else None

    def sample(self):
        while True:
            try:
                output = subprocess.check_output(
                    ["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader,nounits"],
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    text=True,
                )
                self.peak = max(self.peak or 0, max(map(int, output.split())))
                self.source = "nvidia-smi"
            except (OSError, subprocess.SubprocessError, ValueError):
                self.peak, self.source = None, "unavailable"
                return
            if self.stop.wait(0.5):
                return

    def __enter__(self):
        if self.worker:
            self.worker.start()
        return self

    def __exit__(self, *args):
        self.stop.set()
        if self.worker:
            self.worker.join()
