#!/usr/bin/env python3
"""Repeated comparison experiments for R4's baseline design (owner: R1).

Axis 1 of eval/baseline-design.md compares mutation strategies on the SAME coverage-guided libFuzzer engine:
  baseline     = libFuzzer's default byte-level mutation (the plain harness binary, no custom mutator)
  field-aware  = the same harness with the common mutation API linked in (P5; separate *_fuzzer binary)
Both arms start from the same seed corpus, get the same budget (cases or seconds) and are repeated N times.

An experiment is a JSON file (examples in runner/experiments/):
  {
    "name": "m4-prelim",
    "reps": 3,
    "budget": {"cases": 10000},                 # or {"seconds": 600}
    "seed_dir": null,                           # null = corpus/<layer>/<target>/
    "base_seed": 1000,
    "arms": {
      "baseline":    {"mac_ul_sch": "mac_ul_sch_pdu_fuzzer"},
      "field-aware": {"mac_ul_sch": "mac_ul_sch_pdu_fa_fuzzer"}
    }
  }
Logical target names ("mac_ul_sch") pair the arms; the values are harness names from manifest.tsv.

Usage
  python3 runner/experiment.py runner/experiments/m4-prelim.json
  python3 runner/experiment.py runner/experiments/m4-prelim.json --coverage      # + llvm-cov per rep
  python3 runner/experiment.py <exp.json> --arms baseline --seed-dir /tmp/seeds --out /tmp/exp

Output: <out>/<name>-<stamp>/{experiment.json, <arm>/rep<k>/ (runner output), metrics.*}
Arms run one after another (never concurrently) so exec/s is not polluted (R4 "동일 머신 단독 실행").
"""

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("config")
    ap.add_argument("--build-dir", default=str(ROOT.parent / "build" / "fuzz"))
    ap.add_argument("--cov-build-dir", default=str(ROOT.parent / "build" / "coverage"))
    ap.add_argument("--out", default=str(ROOT.parent / "out" / "experiments"))
    ap.add_argument("--arms", nargs="+", default=None, help="run only these arms")
    ap.add_argument("--reps", type=int, default=None, help="override reps")
    ap.add_argument("--seed-dir", default=None, help="override seed_dir")
    ap.add_argument("--parallel", type=int, default=0, help="targets at once within an arm (default: runner)")
    ap.add_argument("--coverage", action="store_true", help="replay each rep's corpus on the coverage build")
    args = ap.parse_args()

    cfg = json.loads(Path(args.config).read_text())
    reps = args.reps or cfg.get("reps", 3)
    budget = cfg.get("budget", {})
    if not budget.get("cases") and not budget.get("seconds"):
        sys.exit("ERROR: budget needs 'cases' or 'seconds'")
    seed_dir = args.seed_dir or cfg.get("seed_dir")
    arms = {a: m for a, m in cfg["arms"].items() if not args.arms or a in args.arms}
    if not arms:
        sys.exit("ERROR: no arm selected")

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    exp_dir = Path(args.out).resolve() / ("%s-%s" % (cfg["name"], stamp))
    exp_dir.mkdir(parents=True)
    index = {"name": cfg["name"], "config": cfg, "config_path": str(args.config), "reps": reps,
             "started_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "build_dir": args.build_dir, "seed_dir": seed_dir, "status": "running", "runs": []}

    def fail(message):
        index["status"] = "failed"
        index["error"] = message
        index["failed_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
        print("ERROR: " + message, file=sys.stderr)
        raise SystemExit(2)

    for k in range(reps):
        seed = cfg.get("base_seed", 1000) + 1000 * k  # same libFuzzer seed for every arm within a rep
        for arm, mapping in arms.items():
            run_dir = exp_dir / arm
            run_id = "rep%d" % k
            cmd = [sys.executable, str(ROOT / "run.py"), "--build-dir", args.build_dir, "--out", str(run_dir),
                   "--run-id", run_id, "--mode", arm, "--seed", str(seed), "--targets"] + list(mapping.values())
            if budget.get("cases"):
                cmd += ["--runs", str(budget["cases"])]
            if budget.get("seconds"):
                cmd += ["--time", str(budget["seconds"])]
            if seed_dir:
                cmd += ["--seed-dir", seed_dir]
            if args.parallel:
                cmd += ["--parallel", str(args.parallel)]
            print("== rep %d/%d  arm %s" % (k + 1, reps, arm), flush=True)
            rc = subprocess.run(cmd).returncode
            entry = {"rep": k, "arm": arm, "seed": seed, "run_dir": str(run_dir / run_id), "runner_exit": rc,
                     "targets": mapping}
            index["runs"].append(entry)
            (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
            outputs = [run_dir / run_id / name for name in ("results.jsonl", "summary.json")]
            if rc not in (0, 1) or not all(path.is_file() for path in outputs):
                fail("runner infrastructure error in %s rep%d (see %s)" % (arm, k, run_dir / run_id))
            if args.coverage:
                cov = subprocess.run([sys.executable, str(ROOT / "coverage.py"), "--cov-build-dir",
                                      args.cov_build_dir, "--run-dir", str(run_dir / run_id), "--targets"] +
                                     list(mapping.values()))
                entry["coverage_exit"] = cov.returncode
            (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
            if entry.get("coverage_exit", 0) != 0:
                fail("coverage failed in %s rep%d" % (arm, k))

    print("experiment: %s" % (exp_dir / "experiment.json"))
    metrics = ROOT / "metrics.py"
    if metrics.exists():
        rc = subprocess.run([sys.executable, str(metrics), str(exp_dir)]).returncode
        if rc != 0:
            fail("metrics generation failed (exit %d)" % rc)
    else:
        fail("metrics.py is missing")
    index["status"] = "completed"
    index["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
