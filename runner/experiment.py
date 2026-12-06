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
    "budget": {"seconds": 600},                 # or {"cases": 10000}
    "seed_dir": null,                           # null = default lookup corpus/<layer>/... (fails if empty, see below)
    "base_seed": 1000,
    "parallel": 0,                              # optional: targets at once within an arm (0 = runner default)
    "libfuzzer": {"timeout": 5, "rss_limit_mb": 2048, "max_len": 4096, "len_control": 100},   # optional
    "seed_stride": 1000000,                     # optional: rep k uses libFuzzer seed base_seed + stride * k
    "arms": {
      "baseline":    {"mac_ul_sch": "mac_ul_sch_pdu_fuzzer"},
      "field-aware": {"mac_ul_sch": "mac_ul_sch_pdu_fa_fuzzer"},
      "passthrough": {"mac_ul_sch": "mac_ul_sch_pdu_fa_fuzzer"}     # FA binary with the FA mutation switched off
    },
    "arm_env": {                                # optional: per-arm environment, {arm: {KEY: "string value"}}
      "passthrough": {"OCUDU_MUTATE_FA_RATIO": "0"}
    }
  }
Logical target names ("mac_ul_sch") pair the arms; the values are harness names from manifest.tsv.
Per-arm env ("arm_env"): the variables are passed to run.py as --env KEY=VALUE for that arm's runs only, on top of the
inherited environment (an --env value overrides an inherited one; the sanitizer env is applied last and cannot collide).
Allowed keys are exactly OCUDU_MUTATE_FA_RATIO (integer 0..100, no sign/space/leading zeros) and
OCUDU_MUTATE_MAC_SCHEMA (absolute path of an existing file), the only variables the binaries read: the sanitizer env is
fixed by the contract, OCUDU_FUZZ_* are runner-managed or build-time and any other key (a typo) would silently leave the
binary default. Values must be non-empty strings (run.check_env_value); arm names must exist in "arms" (also arms left
out by --arms: they are validated, not applied). Anything else is refused in preflight, before any run starts.
Arm-name semantics (checked for every config arm): a "passthrough" arm must set OCUDU_MUTATE_FA_RATIO to "0" explicitly
(otherwise it would run at the binary default 50 and be analysed as passthrough); a "field-aware" arm must not end up
with ratio 0 (its arm_env value, checked for every config arm, else the inherited one, only when the arm is selected) -
that would be a passthrough run labelled field-aware. An
inherited FA_RATIO/MAC_SCHEMA that is invalid and not overridden by a selected arm's arm_env is refused too.
Each run's run.json records "runtime_env" ({KEY: {value, source arm|inherited|unset}} and the schema file's sha256, see
run.py), experiment.json records "arm_env", each run's "runtime_env" and "inherited_runtime_env" (OCUDU_MUTATE_* of the
shell that started the experiment, warned about on stderr: arms without an arm_env entry for that key inherit it).
arm_env is not part of the same-settings check: arms differ on purpose. The "passthrough" arm name is checked like
"field-aware": its binary must define LLVMFuzzerCustomMutator.

Reproducibility (all of it is written to experiment.json and run.json):
  - Optional "parallel" and "libfuzzer" keys are passed to run.py only when present, and then as the same flags for
    every arm and rep; absent keys leave run.py's defaults (timeout 5, rss_limit_mb 2048, max_len 4096, no
    -len_control flag). --parallel N on the command line overrides "parallel"; 0 or unset uses the config's value, and
    without one run.py's default; the effective concurrency is capped by the number of targets. The effective values come from each run's run.json.
    NOTE: the same flags do not mean the same engine settings. A binary that defines LLVMFuzzerCustomMutator (the
    field-aware arm) runs libFuzzer with -len_control=0 unless -len_control is given explicitly, a baseline binary
    with 100. If "libfuzzer.len_control" is absent in such an experiment, experiment.json gets
    engine_default_differs: ["len_control"] and a warning is printed. D18 1 sets len_control 100 in
    m4-prelim/m6-axis1, so the warning only applies to configs without an explicit value.
  - Seeds: rep k runs with --seed = base_seed + seed_stride * k (the same for every arm); within a run, segment n
    (after n restarts) uses libFuzzer -seed = rep seed + n. The default stride 1,000,000 is larger than any segment
    count seen with a 600 s budget (~3,600 restarts for MAC without the known-crash skip, measured with R1's
    temporary MAC harness, oracle/noise-baseline.md), so ranges of different reps do not overlap; a target that
    exceeds seed_stride segments fails the experiment. (Before 2026-10-23 the stride was 1,000.)
  - Seed corpus: seed_corpora / seed_dir (--seed-dir) win; otherwise the default lookup is corpus/<layer>/<target>/
    then corpus/<layer>/ (README/hidden files do not count as seeds). If that finds nothing for a logical target the
    experiment is refused instead of silently starting from an empty corpus: pass --seed-dir (or seed_corpora);
    --allow-empty-seeds is for smoke tests only. An explicit but empty directory is allowed and reported in
    experiment.json (empty_seed_targets) and on stderr.

Usage
  python3 runner/experiment.py runner/experiments/m4-prelim.json --seed-dir /path/to/seeds   # optional: seeds are committed under corpus/ (D18 4)
  python3 runner/experiment.py runner/experiments/m4-prelim.json --seed-dir /path/to/seeds --coverage   # + llvm-cov
  python3 runner/experiment.py <exp.json> --arms baseline --seed-dir /tmp/seeds --out /tmp/exp

Output: <out>/<name>-<stamp>/{experiment.json, <arm>/rep<k>/ (runner output), metrics.*}
Preflight also checks the arm/binary pairing: every "baseline" binary must NOT define LLVMFuzzerCustomMutator
and every "field-aware" and "passthrough" binary must (nm --defined-only); otherwise the experiment is refused.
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
import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import run as runner

ROOT = Path(__file__).resolve().parent
REP_SEED_STRIDE = 1000000      # rep k seed = base_seed + stride * k; segment n adds n (see module docstring)
LIBFUZZER_OPTIONS = {          # experiment key -> (run.py flag, minimum)
    "timeout": ("--timeout", 1), "rss_limit_mb": ("--rss-limit-mb", 0), "max_len": ("--max-len", 1)}
# Arm name -> must the binary define LLVMFuzzerCustomMutator? Other arm names are not checked.
ARM_CUSTOM_MUTATOR = {"baseline": False, "field-aware": True, "passthrough": True}


def usable_seed_files(directory):
    """Files of a default-lookup seed directory that count as seeds (README/markdown/hidden files do not)."""
    return [q for q in sorted(Path(directory).iterdir())
            if q.is_file() and not q.name.lower().startswith("readme") and not q.name.startswith(".")
            and not q.name.endswith(".md")]


def default_seed_dir(target):
    """First default candidate (corpus/<layer>/<target>/, then corpus/<layer>/) that holds usable seed files.

    Unlike runner.seed_dirs() a candidate that only has README/.gitkeep/.md files does not hide the next one."""
    layer = target["layer"].split(":")[-1]
    for candidate in (runner.ROOT / "corpus" / layer / target["name"], runner.ROOT / "corpus" / layer):
        if candidate.is_dir() and usable_seed_files(candidate):
            return candidate
    return None


def parse_run_options(cfg, reps=1):
    """Validated optional keys parallel / libfuzzer / seed_stride -> (parallel, libfuzzer dict, stride)."""
    def integer(value, name, minimum):
        if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
            raise ValueError("%s must be an integer >= %d, got %r" % (name, minimum, value))
        return value
    parallel = integer(cfg.get("parallel", 0), "parallel", 0)
    libfuzzer = cfg.get("libfuzzer", {})
    if not isinstance(libfuzzer, dict):
        raise ValueError("libfuzzer must be an object")
    unknown = sorted(set(libfuzzer) - set(LIBFUZZER_OPTIONS) - {"len_control"})
    if unknown:
        raise ValueError("unknown libfuzzer option(s) %s; allowed: %s" %
                         (unknown, sorted(set(LIBFUZZER_OPTIONS) | {"len_control"})))
    for key, value in libfuzzer.items():
        integer(value, "libfuzzer.%s" % key, LIBFUZZER_OPTIONS[key][1] if key in LIBFUZZER_OPTIONS else 0)
    stride = integer(cfg.get("seed_stride", REP_SEED_STRIDE), "seed_stride", 1)
    base = integer(cfg.get("base_seed", 1000), "base_seed", 1)
    last = base + stride * (reps - 1)
    if last + stride > 2 ** 32 - 1:   # libFuzzer -seed is an unsigned 32-bit value; segment seeds add up to stride-1
        raise ValueError("base_seed %d + seed_stride %d x %d reps exceeds the 32-bit libFuzzer seed range (%d)" %
                         (base, stride, reps, 2 ** 32 - 1))
    return parallel, libfuzzer, stride


def parse_arm_env(cfg):
    """Validated optional key arm_env {arm: {KEY: "string"}} -> the same dict ({} when absent).

    Every arm name must exist in cfg["arms"] (all config arms, not only the --arms selection); keys must be
    one of run.ALLOWED_ENV (run.check_env_key); values must pass run.check_env_value (str, FA ratio, schema path)."""
    arm_env = cfg.get("arm_env", {})
    if not isinstance(arm_env, dict):
        raise ValueError("arm_env must be an object {arm: {KEY: \"value\"}}, got %r" % (arm_env,))
    for arm, env in arm_env.items():
        if arm not in cfg["arms"]:
            raise ValueError("arm_env names unknown arm %r; arms in this config: %s" % (arm, sorted(cfg["arms"])))
        if not isinstance(env, dict):
            raise ValueError("arm_env[%s] must be an object {KEY: \"value\"}, got %r" % (arm, env))
        for key, value in env.items():
            try:
                runner.check_env_key(key)
            except ValueError as exc:
                raise ValueError("arm_env[%s]: %s" % (arm, exc))
            try:
                runner.check_env_value(key, value)
            except ValueError as exc:
                raise ValueError("arm_env[%s]: %s" % (arm, exc))
    return arm_env


def check_arm_env_semantics(cfg, arm_env, selected):
    """Arm-name semantics of the FA ratio and inherited-env validity (see the module docstring).

    passthrough (any config arm of that name) needs an explicit "0"; field-aware must not be effectively 0, where the
    effective value is its arm_env (checked for every config arm), else the inherited one (only when field-aware is
    selected). Inherited values must be valid for every selected arm that does not override them."""
    ratio = runner.ENV_FA_RATIO
    if "passthrough" in cfg["arms"] and arm_env.get("passthrough", {}).get(ratio) != "0":
        raise ValueError("arm 'passthrough' must set arm_env.passthrough.%s to \"0\" explicitly: without it the arm "
                         "runs with the binary default 50 and would be analysed as passthrough" % ratio)
    if "field-aware" in cfg["arms"]:
        inherited = os.environ.get(ratio) if "field-aware" in selected else None
        effective = arm_env.get("field-aware", {}).get(ratio, inherited)
        if effective == "0":
            raise ValueError("arm 'field-aware' would run with %s=0 (%s): that is a passthrough run labelled "
                             "field-aware" % (ratio, "arm_env" if ratio in arm_env.get("field-aware", {}) else "inherited"))
    for arm in selected:
        runner.check_inherited_env(arm_env.get(arm, {}))


def libfuzzer_flags(libfuzzer):
    """run.py arguments for the configured libFuzzer options (empty when none: run.py defaults stay in force)."""
    flags = []
    for key, (flag, _) in LIBFUZZER_OPTIONS.items():
        if key in libfuzzer:
            flags += [flag, str(libfuzzer[key])]
    if "len_control" in libfuzzer:
        flags.append("--libfuzzer-arg=-len_control=%d" % libfuzzer["len_control"])
    return flags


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
    """Refuse a baseline binary with a custom mutator or a field-aware / passthrough binary without one."""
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


def prepare_inputs(cfg, arms, build_dir, seed_dir, exp_dir, cov_build_dir=None, allow_empty_seeds=False):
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
        default_lookup = False
        if logical in cfg.get("seed_corpora", {}):
            source = Path(cfg["seed_corpora"][logical]).resolve()
        elif seed_dir:
            base = Path(seed_dir).resolve()
            source = next((p for p in (base / logical, base / name) if p.is_dir()), None)
            if source is None:
                raise ValueError("no shared seed directory for %s under %s" % (logical, base))
        else:
            source = default_seed_dir(target)
            default_lookup = True
            if source is None and not allow_empty_seeds:
                raise ValueError(
                    "no seed corpus for %s: no seed_corpora/seed_dir entry and none under corpus/<layer>/. "
                    "Starting from an empty corpus would silently change the experiment; pass --seed-dir <dir> "
                    "(<dir>/%s/ or <dir>/%s/) or set seed_corpora (D18 4: seeds go to "
                    "corpus/<layer>/<baseline binary name>/; until they are committed, pass --seed-dir). "
                    "--allow-empty-seeds is for smoke tests only." % (logical, logical, name))
        if source is not None and not source.is_dir():
            raise ValueError("seed directory does not exist: %s" % source)
        snapshot = exp_dir / "seeds" / str(i)
        snapshot.mkdir(parents=True)
        if source is not None:
            files = usable_seed_files(source) if default_lookup else [q for q in source.iterdir() if q.is_file()]
            for p in files:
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
    ap.add_argument("--parallel", type=int, default=0,
                    help="targets at once within an arm (overrides the config's \"parallel\"; 0/unset = the config's value, "
                         "else the runner default)")
    ap.add_argument("--allow-empty-seeds", action="store_true",
                    help="smoke tests only: start from an empty corpus when no seed corpus is found")
    ap.add_argument("--coverage", action="store_true", help="replay each rep's corpus on the coverage build")
    ap.add_argument("--allow-salvaged", action="store_true",
                    help="do not fail on findings salvaged from a killed process (contract §3.1). Those runs are "
                         "truncated campaigns (time metrics empty; cases, coverage, valid ratio and unique crashes "
                         "also stop at the crash): do not use them in comparison statistics")
    args = ap.parse_args()
    if args.parallel < 0:
        ap.error("--parallel must be >= 0 (0 or unset = the config's \"parallel\", else run.py's default)")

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
             "allow_salvaged": args.allow_salvaged,
             "allow_empty_seeds": args.allow_empty_seeds, "budget": budget}

    def fail(message):
        index["status"] = "failed"
        index["error"] = message
        index["failed_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        text = json.dumps(index, indent=2, ensure_ascii=False)
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:      # e.g. a lone surrogate in a refused config value: escape instead of crashing
            text = json.dumps(index, indent=2)
        (exp_dir / "experiment.json").write_text(text)
        print("ERROR: " + message, file=sys.stderr)
        raise SystemExit(2)

    try:
        cfg_parallel, libfuzzer, seed_stride = parse_run_options(cfg, reps)
        arm_env = parse_arm_env(cfg)
        check_arm_env_semantics(cfg, arm_env, arms)
        parallel = args.parallel or cfg_parallel
        base_seed = cfg.get("base_seed", 1000)
        index["parallel_requested"] = parallel          # 0 = run.py default; the effective value is in each run
        index["libfuzzer_requested"] = libfuzzer        # {} = run.py defaults
        index["seed_rule"] = {"base_seed": base_seed, "rep_stride": seed_stride,
                              "rep_seed": "base_seed + rep_stride * rep (same for every arm)",
                              "segment_seed": "rep_seed + segment index (libFuzzer -seed of each restart)"}
        seeds, cov_maps, mutator_checks = prepare_inputs(cfg, arms, args.build_dir, seed_dir, exp_dir,
                                        args.cov_build_dir if args.coverage else None, args.allow_empty_seeds)
    except (OSError, ValueError, TypeError, SystemExit) as exc:
        fail("experiment preflight failed: %s" % exc)
    index["arm_env"] = arm_env
    index["inherited_runtime_env"] = {runner.recordable(k): runner.recordable(v) for k, v in os.environ.items()
                                      if k.startswith("OCUDU_MUTATE_")}
    if index["inherited_runtime_env"]:
        print("WARNING: the environment has %s: arms without an arm_env entry for the same key run with the inherited "
              "value (recorded as inherited_runtime_env in experiment.json and as source \"inherited\" in each run.json)"
              % ", ".join("%s=%s" % kv for kv in sorted(index["inherited_runtime_env"].items())), file=sys.stderr)
    index["seed_corpora"] = seeds
    index["coverage_targets"] = cov_maps
    index["custom_mutator_checks"] = mutator_checks
    empty_targets = sorted(logical for logical, v in seeds.items() if not v["files"])
    index["empty_seed_targets"] = empty_targets
    if empty_targets:
        print("WARNING: empty seed corpus for %s (explicit empty directory or --allow-empty-seeds): the campaigns "
              "start from nothing" % ", ".join(empty_targets), file=sys.stderr)
    # A binary with LLVMFuzzerCustomMutator runs with -len_control=0 by default, a plain one with 100: identical flags
    # do not give identical engine settings. Only a warning here; D18 1 sets 100 in m4/m6, so it applies only to
    # configs without an explicit value.
    index["engine_default_differs"] = []
    if "len_control" not in libfuzzer and "ok: custom mutator present" in mutator_checks.values():
        index["engine_default_differs"] = ["len_control"]
        print("WARNING: libfuzzer.len_control is not set but a field-aware binary defines LLVMFuzzerCustomMutator: "
              "libFuzzer then uses -len_control=0 for it and 100 for the baseline binaries. Set "
              "\"libfuzzer\": {\"len_control\": N} to run both arms with the same value (recorded as "
              "engine_default_differs in experiment.json).", file=sys.stderr)
    (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))

    def on_sigterm(signum, frame):
        raise KeyboardInterrupt()
    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        for k in range(reps):
            seed = base_seed + seed_stride * k  # same libFuzzer seed for every arm within a rep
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
                if parallel:
                    cmd += ["--parallel", str(parallel)]
                cmd += libfuzzer_flags(libfuzzer)           # identical for every arm and rep
                cmd += ["--env=%s=%s" % kv for kv in sorted(arm_env.get(arm, {}).items())]   # this arm only
                print("== rep %d/%d  arm %s" % (k + 1, reps, arm), flush=True)
                rc = subprocess.run(cmd).returncode
                entry = {"rep": k, "arm": arm, "seed": seed, "run_dir": str(run_dir / run_id), "runner_exit": rc,
                         "targets": mapping}
                index["runs"].append(entry)
                (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
                outputs = [run_dir / run_id / name for name in ("results.jsonl", "summary.json", "run.json")]
                if rc not in (0, 1) or not all(path.is_file() for path in outputs):
                    fail("runner infrastructure error in %s rep%d (see %s)" % (arm, k, run_dir / run_id))
                records = [json.loads(line) for line in outputs[0].read_text().splitlines() if line.strip()]
                effective = json.loads((run_dir / run_id / "run.json").read_text())
                entry["parallel"] = effective.get("parallel")
                entry["libfuzzer"] = effective.get("libfuzzer")
                entry["runtime_env"] = effective.get("runtime_env")
                entry["max_segments"] = {t: 1 + max(r["segment"] for r in records if r["target"] == t)
                                         for t in sorted({r["target"] for r in records})}
                this_run = {"parallel": entry["parallel"], "libfuzzer": entry["libfuzzer"]}
                if "effective" not in index:
                    index["effective"] = this_run
                elif this_run != index["effective"]:
                    fail("%s rep%d ran with different parallel/libFuzzer settings than the first run: %s vs %s" %
                         (arm, k, this_run, index["effective"]))
                # Segment n uses seed + n, so a campaign of N segments reaches seed + N - 1: it overlaps the next rep
                # only when N - 1 >= seed_stride, i.e. N > seed_stride.
                too_long = {t: n for t, n in entry["max_segments"].items() if n > seed_stride}
                if too_long:
                    fail("%s rep%d: %s ran %s segments (the first run plus restarts), exceeding seed_stride (%d); the seed "
                         "ranges of different reps could overlap. Raise \"seed_stride\"" %
                         (arm, k, ", ".join(sorted(too_long)), "/".join(str(too_long[t]) for t in sorted(too_long)),
                          seed_stride))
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
    except KeyboardInterrupt:   # Ctrl-C or SIGTERM (handler installed before the loop): do not leave "running"
        index["status"] = "interrupted"
        index["interrupted_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
        (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))
        print("ERROR: experiment interrupted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as exc:    # an unexpected error ends as "failed", not "running" (SIGKILL cannot be caught)
        fail("unexpected error: %r" % (exc,))
    index["status"] = "completed"
    index["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")
    (exp_dir / "experiment.json").write_text(json.dumps(index, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
