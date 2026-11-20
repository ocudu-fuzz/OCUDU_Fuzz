"""Summarize paired OAI endpoint coverage and right-censored time to first delivery."""
import argparse
import csv
import json
import math
import statistics
from pathlib import Path


def numeric(row, key):
    return int(row[key])


def summary(path, timed=False):
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    pairs = {}
    seed_only = {}
    for row in rows:
        arm = row["arm"]
        if arm not in {"fa", "baseline"}:
            raise ValueError("unexpected arm")
        if row["phase"] == "seed-only":
            if arm in seed_only:
                raise ValueError("duplicate seed-only reference")
            seed_only[arm] = numeric(row, "branches_hit")
            continue
        if row["phase"] != "campaign":
            raise ValueError("unexpected phase")
        seed = numeric(row, "seed")
        trials = numeric(row, "trials")
        shapes = [numeric(row, s) for s in ("rejected", "full", "first", "last")]
        if (trials < 1 or (not timed and trials != 20_000) or sum(shapes) != trials
                or numeric(row, "mismatches")):
            raise ValueError(f"budget, counters or payload mismatch in seed {seed}")
        if numeric(row, "delivered") != shapes[1] + shapes[3]:
            raise ValueError(f"unexpected SDU count in seed {seed}")
        first = numeric(row, "first_reassembly")
        if not (0 <= first <= trials and bool(first) == bool(shapes[3])):
            raise ValueError(f"inconsistent first reassembly in seed {seed}")
        if arm in pairs.setdefault(seed, {}):
            raise ValueError(f"duplicate arm for seed {seed}")
        pairs[seed][arm] = row
    if set(pairs) != set(range(101, 111)) or any(set(p) != {"fa", "baseline"} for p in pairs.values()):
        raise ValueError("expected ten complete pairs")
    if set(seed_only) != {"baseline", "fa"} or len(set(seed_only.values())) != 1:
        raise ValueError("seed-only references differ")
    results = {}
    for arm in seed_only:
        samples = [pair[arm] for pair in pairs.values()]
        branches = [numeric(s, "branches_hit") for s in samples]
        first = sorted(numeric(s, "first_reassembly") for s in samples if numeric(s, "first_reassembly") > 0)
        def mean_fraction(key):
            return statistics.mean(numeric(s, key) / numeric(s, "trials") for s in samples)
        results[arm] = {
            "branch_median": statistics.median(branches), "branch_range": [min(branches), max(branches)],
            "median_wall_seconds": statistics.median(float(s["wall_seconds"]) for s in samples),
            "median_executions": statistics.median(numeric(s, "trials") for s in samples),
            "branch_mean": statistics.mean(branches), "branch_sample_variance": statistics.variance(branches),
            "mean_admission_fraction": 1 - mean_fraction("rejected"),
            "mean_delivery_fraction": mean_fraction("delivered"),
            "pairs_reaching_reassembly": len(first),
            "first_reassembly_trials_among_reached": first,
            "median_first_reassembly_in_reached_runs": statistics.median(first) if first else None,
        }
    deltas = [numeric(pair["fa"], "branches_hit") - numeric(pair["baseline"], "branches_hit")
              for _, pair in sorted(pairs.items())]
    wins = sum(d > 0 for d in deltas)
    losses = sum(d < 0 for d in deltas)
    n = wins + losses
    p = min(1, 2 * sum(math.comb(n, i) for i in range(min(wins, losses) + 1)) / 2**n) if n else None
    return {"seed_only_branches": seed_only, "per_arm": results,
            "paired_branch_deltas_fa_minus_baseline_by_seed": deltas,
            "median_paired_branch_delta": statistics.median(deltas),
            "fa_wins_ties_losses": [wins, len(deltas)-n, losses],
            "two_sided_exact_paired_sign_test_p_excluding_ties": p}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", type=Path)
    parser.add_argument("--timed", action="store_true", help="use variable execution counts in the time-budget cohort")
    args = parser.parse_args()
    print(json.dumps(summary(args.csv, args.timed), indent=2))
