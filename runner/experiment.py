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
Preflight also checks the arm/binary pairing: every "baseline" binary must NOT define LLVMFuzzerCustomMutator
and every "field-aware" binary must (nm --defined-only); otherwise the experiment is refused.
Arms run one after another (never concurrently) so exec/s is not polluted (R4 "동일 머신 단독 실행").
A run with a finding classified from a report cut off by a kill (warning report_despite_kill, contract §3.1, seen on
WSL2) fails the experiment: the process stalled at the crash and was killed at deadline+grace, so that target's
campaign is truncated (cases, coverage, valid ratio, unique crashes too, not only time metrics).
--allow-salvaged keeps going, records it in experiment.json and marks those targets in metrics; such runs must not
be used in comparison statistics.
"""

import argparse
import datetime as dt
import json
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import run as runner

ROOT = Path(__file__).resolve().parent
# Arm name -> must the binary define LLVMFuzzerCustomMutator? Other arm names are not checked.
ARM_CUSTOM_MUTATOR = {"baseline": False, "field-aware": True}


def custom_mutator_state(path):
    """How LLVMFuzzerCustomMutator is defined in an ELF binary (nm --defined-only), or None for non-ELF files
    (test mocks). 'global' = T/W (what libFuzzer's weak reference can resolve to), 'local' = t/w/V/v and other
    non-exported forms, 'absent' = not defined. A stripped binary (no defined symbols at all) is an error."""
    with open(path, "rb") as f:
        if f.read(4) != b"\x7fELF":
            return None
    try:
        p = subprocess.run(["nm", "--defined-only", str(path)], capture_output=True, text=True)
    except OSError as exc:
        raise ValueError("nm is required to check custom mutators: %s" % exc)
    if p.returncode != 0:
        raise ValueError("nm failed for %s: %s" % (path, p.stderr.strip()))
    rows = [line.split() for line in p.stdout.splitlines()]
    if not any(len(parts) == 3 for parts in rows):
        raise ValueError("%s has no symbols (stripped?): cannot verify the custom mutator" % path)
    kinds = [parts[1] for parts in rows if len(parts) == 3 and parts[2] == "LLVMFuzzerCustomMutator"]
    if any(kind in "TW" for kind in kinds):
        return "global"
    return "local" if kinds else "absent"


def check_custom_mutators(arms, manifest):
    """Refuse a baseline binary with a custom mutator or a field-aware binary without one."""
    checks = {}
    for arm, mapping in arms.items():
        want = ARM_CUSTOM_MUTATOR.get(arm)
        if want is None:
            continue
        for binary in mapping.values():
            state = custom_mutator_state(manifest[binary]["path"])
            if state is None:
                checks[binary] = "skipped: not an ELF file"
                continue
            if want and state != "global":
                raise ValueError("%s arm binary %s %s a global LLVMFuzzerCustomMutator (T/W)" %
                                 (arm, binary, "has only a local/non-exported" if state == "local" else "does not define"))
            if not want and state != "absent":
                raise ValueError("%s arm binary %s defines LLVMFuzzerCustomMutator" % (arm, binary))
            checks[binary] = "ok: custom mutator %s" % ("present" if want else "absent")
    return checks


def prepare_inputs(cfg, arms, build_dir, seed_dir, exp_dir, cov_build_dir=None):
    """Resolve one corpus per logical target and freeze it for every arm and repetition."""
    manifest = runner.load_manifest(Path(build_dir).resolve())
    logicals = set(next(iter(arms.values())))
    if not logicals or any(set(mapping) != logicals for mapping in arms.values()):
        raise ValueError("all selected arms must have the same nonempty logical target set")
    for arm, mapping in arms.items():
        if len(set(mapping.values())) != len(mapping):
            raise ValueError("%s maps multiple logical targets to the same binary" % arm)
        missing = set(mapping.values()) - manifest.keys()
        if missing:
            raise ValueError("%s has unknown binaries: %s" % (arm, sorted(missing)))
    mutator_checks = check_custom_mutators(arms, manifest)

    cov_maps = {}
    if cov_build_dir is not None:
        import coverage as coverage_tool

        cov_manifest, _ = coverage_tool.load_manifest(Path(cov_build_dir).resolve())
        for arm, mapping in arms.items():
            cov_maps[arm] = {binary: cfg.get("coverage_targets", {}).get(logical, binary)
                             for logical, binary in mapping.items()}
            for binary, cov_binary in cov_maps[arm].items():
                if cov_binary not in cov_manifest:
                    raise ValueError("coverage binary missing for %s: %s" % (binary, cov_binary))
                fuzz_layer = coverage_tool.layer_of(binary, manifest[binary]["layer"])
                cov_layer = coverage_tool.layer_of(cov_binary, cov_manifest[cov_binary]["layer"])
                if fuzz_layer is None or fuzz_layer != cov_layer:
                    raise ValueError("coverage layer mismatch for %s: %s" % (binary, cov_binary))

    seeds = {}
    canonical = cfg["arms"].get("baseline", next(iter(arms.values())))
    for i, logical in enumerate(sorted(logicals)):
        name = canonical.get(logical, next(iter(arms.values()))[logical])
        target = manifest.get(name, manifest[next(iter(arms.values()))[logical]])
        if logical in cfg.get("seed_corpora", {}):
            source = Path(cfg["seed_corpora"][logical]).resolve()
        elif seed_dir:
            base = Path(seed_dir).resolve()
            source = next((p for p in (base / logical, base / name) if p.is_dir()), None)
            if source is None:
                raise ValueError("no shared seed directory for %s under %s" % (logical, base))
        else:
            source = runner.seed_dirs(target, SimpleNamespace(seed_dir=None))
        if source is not None and not source.is_dir():
            raise ValueError("seed directory does not exist: %s" % source)
        snapshot = exp_dir / "seeds" / str(i)
        snapshot.mkdir(parents=True)
        if source is not None:
            for p in source.iterdir():
                if p.is_file():
                    shutil.copyfile(p, snapshot / p.name)
        seeds[logical] = {"source": str(source) if source is not None else None,
                          "snapshot": str(snapshot), **runner.corpus_manifest(snapshot)}
    return seeds, cov_maps, mutator_checks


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
    ap.add_argument("--allow-salvaged", action="store_true",
                    help="do not fail on findings salvaged from a killed process (contract §3.1). Those runs are "
                         "truncated campaigns (time metrics empty; cases, coverage, valid ratio and unique crashes "
                         "also stop at the crash): do not use them in comparison statistics")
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
             "build_dir": args.build_dir, "seed_dir": seed_dir, "status": "running", "runs": [],
             "allow_salvaged": args.allow_salvaged}

    def fail(message):
        index["status"] = "failed"
        index["error"] = message
        index["failed_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
        print("ERROR: " + message, file=sys.stderr)
        raise SystemExit(2)

    try:
        seeds, cov_maps, mutator_checks = prepare_inputs(cfg, arms, args.build_dir, seed_dir, exp_dir,
                                        args.cov_build_dir if args.coverage else None)
    except (OSError, ValueError, TypeError, SystemExit) as exc:
        fail("experiment preflight failed: %s" % exc)
    index["seed_corpora"] = seeds
    index["coverage_targets"] = cov_maps
    index["custom_mutator_checks"] = mutator_checks
    (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))

    for k in range(reps):
        seed = cfg.get("base_seed", 1000) + 1000 * k  # same libFuzzer seed for every arm within a rep
        for arm, mapping in arms.items():
            run_dir = exp_dir / arm
            run_dir.mkdir(exist_ok=True)
            seed_map = run_dir / "seed-map.json"
            seed_map.write_text(json.dumps({binary: seeds[logical]["snapshot"]
                                            for logical, binary in mapping.items()}, indent=2))
            run_id = "rep%d" % k
            cmd = [sys.executable, str(ROOT / "run.py"), "--build-dir", args.build_dir, "--out", str(run_dir),
                   "--run-id", run_id, "--mode", arm, "--seed", str(seed), "--targets"] + list(mapping.values())
            if budget.get("cases"):
                cmd += ["--runs", str(budget["cases"])]
            if budget.get("seconds"):
                cmd += ["--time", str(budget["seconds"])]
            cmd += ["--seed-map", str(seed_map)]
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
            records = [json.loads(line) for line in outputs[0].read_text().splitlines() if line.strip()]
            for logical, binary in mapping.items():
                actual = [r.get("seed_corpus_sha256") for r in records if r["target"] == binary]
                if not actual or any(digest != seeds[logical]["sha256"] for digest in actual):
                    fail("initial seed corpus mismatch in %s/%s" % (arm, logical))
            salvaged = sorted({r["target"] for r in records if not r.get("timing_valid", True)})
            truncated = sorted({r["target"] for r in records
                                if not r.get("timing_valid", True) and r.get("exit_code") == 124})
            if salvaged:
                entry["salvaged_targets"] = salvaged
                entry["truncated_targets"] = truncated
                if not args.allow_salvaged:
                    detail = ("; in %s the process stalled at the crash and was killed at deadline+grace (or a slow "
                              "report close to the deadline), so the campaign is truncated and its metrics are not "
                              "comparable" % ", ".join(truncated)) if truncated else \
                        "; killed with -9/137 (the run restarted): finding times and exec/s are not valid"
                    fail("%s rep%d: finding(s) classified from a report cut off by a kill (%s, contract §3.1) in %s%s. "
                         "Run on a host without the hang, or pass --allow-salvaged"
                         % (arm, k, runner.triage.SALVAGE_WARNING, ", ".join(salvaged), detail))
            if args.coverage:
                target_map = run_dir / "coverage-map.json"
                target_map.write_text(json.dumps(cov_maps[arm], indent=2))
                cov = subprocess.run([sys.executable, str(ROOT / "coverage.py"), "--cov-build-dir",
                                      args.cov_build_dir, "--run-dir", str(run_dir / run_id),
                                      "--target-map", str(target_map), "--targets"] +
                                     list(mapping.values()))
                entry["coverage_exit"] = cov.returncode
            (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
            if entry.get("coverage_exit", 0) != 0:
                fail("coverage failed in %s rep%d" % (arm, k))
            if args.coverage:
                try:
                    cov_result = json.loads((run_dir / run_id / "coverage.json").read_text())
                    for binary in mapping.values():
                        values = cov_result["targets"][binary]
                        for metric in ("lines", "branches", "functions"):
                            if values[metric]["percent"] is None:
                                raise ValueError("missing %s for %s" % (metric, binary))
                except (OSError, ValueError, KeyError, TypeError) as exc:
                    fail("coverage output incomplete in %s rep%d: %s" % (arm, k, exc))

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
