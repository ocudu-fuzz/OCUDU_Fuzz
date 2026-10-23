#!/usr/bin/env python3
"""Noise baseline measurement (owner: R1).

"Noise" = sanitizer reports, crashes and nondeterminism that show up WITHOUT the fuzzer finding anything
new. They must be known before a campaign, otherwise every finding has to be re-checked by hand.

Steps per target
  1. seed replay   run every seed once (libFuzzer -runs=0), N times:
                   - any report on a seed  -> noise that exists before fuzzing
                   - cov/ft differing between replays -> nondeterministic harness (unstable coverage)
  2. short fuzz    runner/run.py for --fuzz-time seconds: which findings appear, how often, are they known

Usage
  python3 oracle/noise_baseline.py --seed-dir /tmp/seeds --fuzz-time 600
Writes <out>/noise_baseline.json and prints a markdown table (pasted into oracle/noise-baseline.md).
"""

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "oracle"))
import triage  # noqa: E402

INITED_RE = re.compile(r"INITED cov: (\d+) ft: (\d+) corp: (\d+)")


def replay(binary, seeds, env):
    with tempfile.TemporaryDirectory() as tmp:
        corpus = Path(tmp) / "corpus"
        if seeds:
            shutil.copytree(seeds, corpus)
        else:
            corpus.mkdir()
        cmd = [binary, str(corpus), "-runs=0", "-timeout=10", "-rss_limit_mb=2048",
               "-error_exitcode=%d" % triage.EXIT_LIBFUZZER, "-timeout_exitcode=%d" % triage.EXIT_TIMEOUT,
               "-artifact_prefix=%s/" % tmp]
        p = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=300)
        log = p.stdout.decode(errors="replace")
    t = triage.triage(p.returncode, log)
    m = INITED_RE.search(log)
    return {"class": t["class"], "kind": t["kind"], "known": t["known"], "frames": t["frames"],
            "cov": int(m.group(1)) if m else None, "ft": int(m.group(2)) if m else None}


def table_row(name, seed, summary, known, minutes, new_count):
    """Markdown row for one target. summary["exec_per_sec"] is None when the run was killed after a cut-off report
    (record timing_valid=false, contract §3.1), so it is printed as '-' (and marked) instead of %d-formatted."""
    eps = "-" if summary["exec_per_sec"] is None else "%d" % summary["exec_per_sec"]
    if summary.get("timing_valid") is False:
        eps += " (시간 무효)"
    return "| `%s` | %d | %s | %s | %d | %s | %s | %d (%.1f/분) | %d |" % (
        name, seed["seeds"], "있음" if seed["seed_reports"] else "0",
        "O" if seed["deterministic"] else "**X**", summary["execs"], eps, summary["cov"],
        known, known / minutes, new_count)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", default=str(ROOT / "build" / "fuzz"))
    ap.add_argument("--seed-dir", default=None, help="seeds for X under <dir>/X/ (else corpus/<layer>/...)")
    ap.add_argument("--targets", nargs="+", default=["all"])
    ap.add_argument("--replays", type=int, default=3)
    ap.add_argument("--fuzz-time", type=int, default=600)
    ap.add_argument("--parallel", type=int, default=0)
    ap.add_argument("--out", default=str(ROOT / "out" / "noise"))
    args = ap.parse_args()

    sys.path.insert(0, str(ROOT / "runner"))
    import run as runner  # noqa: E402

    build_dir = Path(args.build_dir).resolve()
    manifest = runner.load_manifest(build_dir)
    names = [n for n in manifest if n.endswith("_fuzzer")] if args.targets == ["all"] else args.targets
    env = dict(os.environ, **triage.load_sanitizer_env())
    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out).resolve() / stamp
    out.mkdir(parents=True)

    # 1. seed replay
    seed_info = {}
    for n in names:
        seeds = runner.seed_dirs(manifest[n], args)
        reps = [replay(manifest[n]["path"], seeds, env) for _ in range(args.replays)]
        nseeds = len([p for p in seeds.iterdir() if p.is_file()]) if seeds else 0
        seed_info[n] = {"seed_dir": str(seeds) if seeds else None, "seeds": nseeds, "replays": reps,
                        "deterministic": len({(r["cov"], r["ft"]) for r in reps}) == 1,
                        "seed_reports": [r for r in reps if r["class"] != "ok"]}
        print("replay %-28s seeds=%-3d cov/ft=%s %s" % (n, nseeds, sorted({(r["cov"], r["ft"]) for r in reps}),
                                                       "" if not seed_info[n]["seed_reports"] else "REPORT"))

    # 2. short fuzz with the regular runner
    run_id = "noise-" + stamp
    cmd = [sys.executable, str(ROOT / "runner" / "run.py"), "--build-dir", str(build_dir), "--time",
           str(args.fuzz_time), "--out", str(out), "--run-id", run_id, "--targets"] + names
    if args.seed_dir:
        cmd += ["--seed-dir", args.seed_dir]
    if args.parallel:
        cmd += ["--parallel", str(args.parallel)]
    rc = subprocess.run(cmd).returncode
    summary = json.loads((out / run_id / "summary.json").read_text())

    rows, result = [], {"stamp": stamp, "fuzz_time_s": args.fuzz_time, "replays": args.replays,
                        "build_info": runner.load_build_info(build_dir), "runner_exit": rc, "targets": {}}
    for s in summary:
        n = s["target"]
        minutes = max(s["duration_s"], 1) / 60
        known = sum(f["count"] for f in s["findings"] if f["known"])
        new = [f for f in s["findings"] if not f["known"]]
        result["targets"][n] = {"seed": seed_info[n], "fuzz": s}
        rows.append(table_row(n, seed_info[n], s, known, minutes, len(new)))
    (out / "noise_baseline.json").write_text(json.dumps(result, indent=2, ensure_ascii=False))

    print("\n| 타깃 | 시드 수 | 시드 리포트 | 재실행 결정성 | execs | exec/s | cov | known 크래시 | 신규 후보(고유) |")
    print("|---|---|---|---|---|---|---|---|---|")
    print("\n".join(rows))
    print("\nraw: %s" % (out / "noise_baseline.json"))


if __name__ == "__main__":
    main()
