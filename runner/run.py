#!/usr/bin/env python3
"""Batch runner for OCUDU_Fuzz libFuzzer harnesses (owner: R1).

Runs every selected harness for a fixed time budget, restarts it after each finding so one crash does
not end the campaign, and writes the run records defined in docs/contracts/harness-runner.md.

Examples
  python3 runner/run.py --targets all --time 600
  python3 runner/run.py --targets rlc_um_data_sn6_fuzzer rlc_am_status_sn18_fuzzer --time 60 --parallel 2
  python3 runner/run.py --targets all --time 30 --seed-dir /tmp/seeds   # seeds: <dir>/<target>/
  python3 runner/run.py --targets mac_ul_sch_pdu_fa_fuzzer --time 60 --env OCUDU_MUTATE_FA_RATIO=0   # per-run env

Output (default out/runs/<run_id>/, never committed)
  run.json            run metadata (build_info incl. skip_known and FA schema path/hash, arguments, effective parallel,
                      libFuzzer settings, budget, host incl. ASLR state, runtime_env: the OCUDU_MUTATE_* values the
                      targets ran with and where each came from)
  results.jsonl       one record per harness segment (contract "run record")
  summary.json        per-target aggregate: execs, exec/s, coverage, unique findings
  <target>/corpus/    working corpus      <target>/artifacts/  crash-*/leak-*/timeout-*/oom-*
  <target>/logs/      raw libFuzzer + sanitizer output per segment

--env KEY=VALUE (repeatable) sets an environment variable for the targets, overriding an inherited one. Only the keys
the binaries read are accepted: OCUDU_MUTATE_FA_RATIO (a canonical integer 0..100, i.e. no sign,
space or leading zeros: stricter than both binaries, which read this form the same way - MAC atoi+clamp, RLC strtol that
aborts outside [0,100] or on trailing text) and OCUDU_MUTATE_MAC_SCHEMA (an absolute path of an
existing file). Values must be non-empty text without NUL. The sanitizer env is fixed by the contract and OCUDU_FUZZ_*
are runner-managed or build-time; any other key (e.g. a typo) would silently leave the binary default, so it is refused.
An inherited value of the two keys is validated the same way (exit 2). run.json "runtime_env" maps
KEY -> {"value": str|null, "source": "arm"|"inherited"|"unset"} for the two keys (always) and any other inherited
OCUDU_MUTATE_* present in the final env; the MAC_SCHEMA entry also has "sha256" of that file (null if unreadable).
"arm" means given by --env (the name comes from experiment.py's per-arm env; it is used even when run.py runs
standalone), "inherited" = from the parent environment, "unset" = absent, i.e. the binary default (value null: FA ratio
50, MAC schema = build_info.mac_schema_default).

Exit status: 0 = no new finding, 1 = at least one finding not in oracle/known_signatures.json,
             2 = infrastructure error (missing binary, contract violation, ...).
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "oracle"))
import triage  # noqa: E402

RECORD_SCHEMA = "ocudu-fuzz/run-record/v1"
FINDING_CLASSES = {"sanitizer", "abort", "leak", "timeout", "oom", "deadly_signal", "target_exited", "libfuzzer"}
EXIT_INFRA = 2
MAX_STARTUP_CRASHES = 5     # same finding before libFuzzer INITED, N times in a row -> stop (no progress)
# The only environment variables the binaries read (harness/mac/mac_fa_mutator.cpp, harness/rlc/rlc_*_mutator.cpp);
# also the ones always listed in run.json runtime_env.
ENV_FA_RATIO, ENV_MAC_SCHEMA = "OCUDU_MUTATE_FA_RATIO", "OCUDU_MUTATE_MAC_SCHEMA"
ALLOWED_ENV = WATCHED_ENV = (ENV_FA_RATIO, ENV_MAC_SCHEMA)
FA_RATIO_RE = re.compile(r"0|[1-9][0-9]?|100")        # canonical form: stricter than MAC (atoi + clamp) and RLC (strtol)


def die(msg):
    """Infrastructure / usage error: exit 2 so it is never mistaken for 'new finding' (exit 1)."""
    sys.stderr.write("ERROR: %s\n" % msg)
    sys.exit(EXIT_INFRA)


def check_env_key(key):
    """Accept only ALLOWED_ENV; raise ValueError naming the key and the reason otherwise."""
    if key in ALLOWED_ENV:
        return
    if isinstance(key, str) and key.startswith("OCUDU_FUZZ_"):
        why = "OCUDU_FUZZ_* is runner-managed (stats files) or build-time (SKIP_KNOWN), not a runtime setting"
    elif isinstance(key, str) and key.endswith("SAN_OPTIONS"):
        why = "the sanitizer environment is fixed by the contract (oracle/sanitizer.env)"
    else:
        why = ("unknown key: allowed keys are %s; a typo (e.g. OCUDU_MUTATE_FA_RATI0) would otherwise be ignored "
               "silently and the binary would run with its default" % ", ".join(ALLOWED_ENV))
    raise ValueError("env key %r is not allowed: %s" % (key, why))


def check_env_value(key, value):
    """Validate the value of an allowed key; raise ValueError otherwise. A string that is non-empty, has no NUL and
    encodes as UTF-8 (no lone surrogates); FA_RATIO must be 0|[1-9][0-9]?|100; MAC_SCHEMA an absolute existing file."""
    if not isinstance(value, str):
        raise ValueError("%s must be a string, got %r" % (key, value))
    if not value:
        raise ValueError("%s must not be empty (MAC would read an empty ratio as 0)" % key)
    if "\x00" in value:
        raise ValueError("%s=%r contains a NUL character" % (key, value))
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s=%r is not valid UTF-8 text (lone surrogate)" % (key, value))
    if key == ENV_FA_RATIO and not FA_RATIO_RE.fullmatch(value):
        raise ValueError("%s=%r must be a canonical integer 0..100 (no sign, space or leading zeros): the form "
                         "MAC (atoi+clamp) and RLC (strtol, aborts outside [0,100] or on trailing text) read the same "
                         "way" % (key, value))
    if key == ENV_MAC_SCHEMA and not (os.path.isabs(value) and os.path.isfile(value)):
        raise ValueError("%s=%r must be an absolute path of an existing file" % (key, value))


def check_inherited_env(arm_env):
    """Validate inherited values of the allowed keys that arm_env (--env) does not override."""
    for key in ALLOWED_ENV:
        if key in os.environ and key not in arm_env:
            try:
                check_env_value(key, os.environ[key])
            except ValueError as exc:
                raise ValueError("inherited environment: %s" % exc)


def parse_env_assignments(items):
    """['KEY=VALUE', ...] -> {KEY: VALUE}. ValueError on a missing '=', a disallowed key, an invalid value (see
    check_env_value) or the same key given twice with different values (an identical repeat is accepted)."""
    result = {}
    for item in items:
        if "=" not in item:
            raise ValueError("--env expects KEY=VALUE, got %r" % item)
        key, value = item.split("=", 1)
        if not key:
            raise ValueError("--env has an empty key: %r" % item)
        check_env_key(key)
        check_env_value(key, value)
        if key in result and result[key] != value:
            raise ValueError("--env %s is given twice with different values (%r vs %r)" % (key, result[key], value))
        result[key] = value
    return result


def recordable(value):
    """Text for JSON/stderr: a value or name with undecodable bytes (surrogateescape from os.environ) becomes its
    backslash-escaped form instead of failing the write; everything else is returned unchanged."""
    try:
        value.encode("utf-8")
        return value
    except UnicodeEncodeError:
        return value.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")


def runtime_env(env, arm_env):
    """run.json record of the OCUDU_MUTATE_* settings: {KEY: {"value", "source"}}, sorted. The value is what the
    targets get (env). Watched keys are always listed (value null / source "unset" = binary default), other
    OCUDU_MUTATE_* keys only when present in env (inherited). MAC_SCHEMA also records the schema file's sha256."""
    keys = sorted(set(WATCHED_ENV) | {k for k in env if k.startswith("OCUDU_MUTATE_")})
    out = {}
    for key in keys:
        source = "arm" if key in arm_env else ("inherited" if key in os.environ else "unset")
        entry = out[recordable(key)] = {"value": None if env.get(key) is None else recordable(env[key]),
                                        "source": source}
        if key == ENV_MAC_SCHEMA and env.get(key) is not None:
            try:
                entry["sha256"] = hashlib.sha256(Path(env[key]).read_bytes()).hexdigest()
            except OSError:
                entry["sha256"] = None
    return out


def load_manifest(build_dir):
    manifest = build_dir / "harnesses" / "manifest.tsv"
    if not manifest.exists():
        die("%s not found. Run ./scripts/build.sh first." % manifest)
    rows = {}
    for line in manifest.read_text().splitlines()[1:]:
        if line.strip():
            name, layer, path = line.split("\t")
            rows[name] = {"name": name, "layer": layer, "path": path}
    return rows


def load_build_info(build_dir):
    info = {}
    path = build_dir / "harnesses" / "build_info.txt"
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                info[k] = v
    return info


ADDR_NO_RANDOMIZE = 0x0040000      # linux/personality.h


def aslr_state():
    """ASLR conditions of this host/process (D18 3: record only). None = could not be read, never an error.
    randomize_va_space: 0 off, 1 stack/mmap/vdso, 2 also heap. addr_no_randomize: this process runs with
    ADDR_NO_RANDOMIZE (e.g. started via `setarch -R`); the targets inherit it, so randomization is then off
    whatever randomize_va_space says."""
    try:
        space = int(Path("/proc/sys/kernel/randomize_va_space").read_text().strip())
    except (OSError, ValueError):
        space = None
    try:
        no_random = bool(int(Path("/proc/self/personality").read_text().strip(), 16) & ADDR_NO_RANDOMIZE)
    except (OSError, ValueError):
        no_random = None
    return {"randomize_va_space": space, "addr_no_randomize": no_random}


def seed_dirs(target, args):
    """Seed lookup order: --seed-dir/<target>, corpus/<layer>/<target>, corpus/<layer>."""
    if getattr(args, "seed_map", None) is not None:
        # Experiment snapshots are authoritative, including intentionally empty corpora.
        mapping = json.loads(Path(args.seed_map).read_text())
        if not isinstance(mapping, dict):
            raise ValueError("seed map must be a JSON object")
        if target["name"] not in mapping:
            raise ValueError("seed map has no entry for %s" % target["name"])
        source = Path(mapping[target["name"]])
        if not source.is_dir():
            raise ValueError("seed directory does not exist: %s" % source)
        return source
    candidates = []
    if args.seed_dir:
        candidates.append(Path(args.seed_dir) / target["name"])
    layer = target["layer"].split(":")[-1]
    candidates += [ROOT / "corpus" / layer / target["name"], ROOT / "corpus" / layer]
    for c in candidates:
        if c.is_dir() and any(p.is_file() for p in c.iterdir()):
            return c
    return None


def corpus_manifest(directory):
    """Fingerprint initial files by name and bytes, independent of their directory."""
    files = [{"name": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
             for p in sorted(Path(directory).iterdir()) if p.is_file()]
    encoded = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    return {"sha256": hashlib.sha256(encoded).hexdigest(), "files": files}


def sha1_file(path):
    with open(path, "rb") as f:
        return hashlib.sha1(f.read()).hexdigest()


def drop_from_corpus(corpus, artifact_sha1):
    """libFuzzer names corpus files by sha1; remove a crashing entry so the next segment can start."""
    victim = corpus / artifact_sha1
    if victim.exists():
        victim.unlink()
        return True
    for p in corpus.iterdir():
        if p.is_file() and sha1_file(p) == artifact_sha1:
            p.unlink()
            return True
    return False


def read_valid(path):
    """Harness-reported parser acceptance (contract H10): two little-endian uint64 {inputs, accepted}.
    None when the harness does not call ocudu_fuzz::count_input()."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    if len(raw) != 16:
        return None
    inputs, accepted = struct.unpack("<QQ", raw)
    if inputs == 0:
        return None
    return {"inputs": inputs, "accepted": accepted, "ratio": round(accepted / inputs, 4)}


def read_mutation(path):
    """Mutation counter (contract v1.2 H11, D21): two little-endian uint64 {calls, fallback}, kept in a file separate
    from the H10 counter. None when the harness does not call ocudu_fuzz::count_mutation() (file absent / wrong size
    / no calls)."""
    try:
        raw = Path(path).read_bytes()
    except OSError:
        return None
    if len(raw) != 16:
        return None
    calls, fallback = struct.unpack("<QQ", raw)
    if calls == 0:
        return None
    return {"calls": calls, "fallback": fallback, "ratio": round(fallback / calls, 4)}


# libFuzzer flags that make one segment run several fuzzing processes (value 0 = off, the default).
MULTI_PROCESS_FLAGS = ("-jobs", "-workers", "-fork")


def runs_one_process(libfuzzer_args):
    """False when --libfuzzer-arg asks libFuzzer for several processes per segment."""
    for arg in libfuzzer_args:
        flag, _, value = arg.partition("=")
        if flag in MULTI_PROCESS_FLAGS and value != "0":
            return False
    return True


def segment_cases(log, stats, valid, one_process=True):
    """Fuzz-target executions in one segment: what --runs budgets and what cases_total (and exec/s in metrics.py)
    add up.

    A segment that ran one libFuzzer process and whose log has its final stats (triage.final_execs) is counted
    by them. The harness counter is not an execution count: a harness that feeds several PDUs per input may
    call count_input() once per PDU, and then valid.inputs is many times the number of executions.
    Everything else keeps the estimate used before final stats were read, max(last parsed count, valid.inputs):
    - no final stats (process killed, or an exit path that prints none): the last status line can lag far
      behind, and for a one-PDU-per-input harness valid.inputs is the closer number;
    - several processes (-jobs/-workers/-fork in --libfuzzer-arg): the log and the shared counter file no longer
      describe one process. The rest of the runner assumes one process per segment as well (parse_stats keeps
      the last job only), so this mode is not made more exact here, only left as it was.
    For a multi-PDU harness the estimate overcounts, and nothing marks the number as an estimate: a killed
    segment is wall_timeout (runner exit 2) or salvaged (timing_valid false), but metrics.py still reads
    cases_total of a plain wall_timeout run as is."""
    final = triage.final_execs(log) if one_process else None
    if final is not None:
        return final
    return max(stats.get("execs", 0), valid["inputs"] if valid else 0)


def run_target(target, args, run_dir, run_meta, env):
    name = target["name"]
    tdir = run_dir / name
    corpus, artifacts, logs = tdir / "corpus", tdir / "artifacts", tdir / "logs"
    for d in (corpus, artifacts, logs):
        d.mkdir(parents=True, exist_ok=True)
    seeds = seed_dirs(target, args)
    if seeds:
        for p in seeds.iterdir():
            if p.is_file():
                shutil.copy(p, corpus / p.name)
    initial_sha256 = corpus_manifest(corpus)["sha256"]

    t_start = time.monotonic()
    records, deadline, segment = [], t_start + args.time, 0
    startup_crashes, last_hash, cases_done = 0, None, 0
    while True:
        remaining = int(deadline - time.monotonic())
        if remaining < 1:
            break
        budget = []
        if args.runs:
            cases_left = args.runs - cases_done
            if cases_left < 1:
                break
            budget = ["-runs=%d" % cases_left]
        log_path = logs / ("segment-%03d.log" % segment)
        stats_path = logs / ("segment-%03d.valid.bin" % segment)
        mutation_path = logs / ("segment-%03d.mutation.bin" % segment)
        cmd = [target["path"], str(corpus),
               "-max_total_time=%d" % remaining] + budget + [
               "-timeout=%d" % args.timeout,
               "-rss_limit_mb=%d" % args.rss_limit_mb,
               "-max_len=%d" % args.max_len,
               "-error_exitcode=%d" % triage.EXIT_LIBFUZZER,
               "-timeout_exitcode=%d" % triage.EXIT_TIMEOUT,
               "-artifact_prefix=%s/" % artifacts,
               "-print_final_stats=1",
               "-seed=%d" % (args.seed + segment)] + args.libfuzzer_arg
        started = dt.datetime.now(dt.timezone.utc)
        t0 = time.monotonic()
        seg_env = dict(env, OCUDU_FUZZ_STATS_FILE=str(stats_path), OCUDU_FUZZ_MUTATION_STATS_FILE=str(mutation_path))
        with open(log_path, "wb") as log_file:
            try:
                p = subprocess.run(cmd, env=seg_env, stdout=log_file, stderr=subprocess.STDOUT,
                                   timeout=remaining + args.grace)
                code = p.returncode
            except subprocess.TimeoutExpired:
                code = triage.EXIT_WALL_TIMEOUT
            except OSError as exc:
                log_file.write(("runner launch failed: %s\n" % exc).encode())
                code = EXIT_INFRA
        duration = time.monotonic() - t0
        log = log_path.read_text(errors="replace")
        result = triage.triage(code, log)
        if result["class"] == "wall_timeout":
            result["warnings"].append("incomplete_run: process exceeded wall-clock limit or was killed")
        valid = read_valid(stats_path)
        cases_done += segment_cases(log, result["stats"], valid, runs_one_process(args.libfuzzer_arg))

        record = {"schema": RECORD_SCHEMA, "run_id": run_meta["run_id"], "target": name,
                  "layer": target["layer"], "segment": segment, "mode": args.mode,
                  "ocudu_commit": run_meta["build_info"].get("ocudu_commit"),
                  "harness_commit": run_meta["build_info"].get("ocudu_fuzz_commit"),
                  "build_type": run_meta["build_info"].get("build_type"),
                  "assert_level": run_meta["build_info"].get("assert_level"),
                  "seed": args.seed + segment, "seed_corpus": str(seeds) if seeds else None,
                  "seed_corpus_sha256": initial_sha256,
                  "started_at": started.isoformat(timespec="seconds"), "duration_s": round(duration, 2),
                  "elapsed_s": round(time.monotonic() - t_start, 2), "cases_total": cases_done,
                  "log": str(log_path.relative_to(run_dir))}
        record.update(result)
        # False when the process was killed after a cut-off report (contract §3.1): the finding is real, but it
        # happened at an unknown time before the kill, so elapsed_s/duration_s are not its time.
        record["timing_valid"] = not any(w.startswith(triage.SALVAGE_WARNING) for w in result["warnings"])
        record["valid"] = valid
        record["mutation"] = read_mutation(mutation_path)
        if record["artifact"]:
            art = Path(record["artifact"])
            if art.exists():
                record["artifact_sha1"] = sha1_file(art)
                record["artifact"] = str(art.relative_to(run_dir)) if art.is_relative_to(run_dir) else str(art)
                drop_from_corpus(corpus, record["artifact_sha1"])
        records.append(record)
        segment += 1

        if record["class"] in ("ok", "infra_error", "wall_timeout"):
            break
        # Stop if the harness crashes while loading the corpus (before "INITED") on the same stack again and
        # again: removing the artifact from the corpus did not help, so restarting makes no progress.
        # Shallow bugs found again right after INITED are fine: they only cost a restart.
        if "INITED" not in log and record["stack_hash"] == last_hash:
            startup_crashes += 1
            if startup_crashes >= MAX_STARTUP_CRASHES:
                record["warnings"].append("stopped: same finding %d times in a row at startup" % startup_crashes)
                break
        else:
            startup_crashes = 0
        last_hash = record["stack_hash"]
    return records


def summarize(name, records):
    findings = {}
    for r in records:
        if r["class"] in FINDING_CLASSES:
            key = r["stack_hash"] or r["kind"]
            f = findings.setdefault(key, {"stack_hash": r["stack_hash"], "class": r["class"], "kind": r["kind"],
                                          "known": r["known"], "frames": r["frames"], "count": 0,
                                          "first_artifact": r.get("artifact")})
            f["count"] += 1
    execs = sum(r["stats"].get("execs", 0) for r in records)
    secs = sum(r["duration_s"] for r in records)
    last = next((r["stats"] for r in reversed(records) if r["stats"].get("cov") is not None), {})
    vin = sum(r["valid"]["inputs"] for r in records if r.get("valid"))
    vacc = sum(r["valid"]["accepted"] for r in records if r.get("valid"))
    mcalls = sum(r["mutation"]["calls"] for r in records if r.get("mutation"))
    mfall = sum(r["mutation"]["fallback"] for r in records if r.get("mutation"))
    first = next((r for r in records if r["class"] in FINDING_CLASSES), None)
    first_new = next((r for r in records if r["class"] in FINDING_CLASSES and not r["known"]), None)
    timing_valid = all(r.get("timing_valid", True) for r in records)
    salvaged_codes = sorted({r["exit_code"] for r in records if not r.get("timing_valid", True)})

    def finding_time(r):
        return r["elapsed_s"] if r and r.get("timing_valid", True) else None
    return {"target": name, "segments": len(records), "duration_s": round(secs, 1), "execs": execs,
            "exec_per_sec": (int(execs / secs) if secs else 0) if timing_valid else None,
            "timing_valid": timing_valid, "salvaged_exit_codes": salvaged_codes, "cov": last.get("cov"), "ft": last.get("ft"),
            "corpus": last.get("corpus"), "infra_errors": sum(r["class"] == "infra_error" for r in records),
            "cases": records[-1]["cases_total"] if records else 0,
            "valid_ratio": round(vacc / vin, 4) if vin else None, "valid_inputs": vin,
            "fallback_ratio": round(mfall / mcalls, 4) if mcalls else None, "mutate_calls": mcalls or None,
            "first_finding_s": finding_time(first),
            "first_new_finding_s": finding_time(first_new),
            "warnings": sorted({w for r in records for w in r["warnings"]}),
            "findings": sorted(findings.values(), key=lambda f: -f["count"])}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--build-dir", default=str(ROOT / "build" / "fuzz"))
    ap.add_argument("--targets", nargs="+", default=["all"], help="harness names, or 'all' (*_fuzzer only)")
    ap.add_argument("--time", type=int, default=None,
                    help="seconds per target (default 600; with --runs the default is no time limit)")
    ap.add_argument("--runs", type=int, default=0,
                    help="case budget per target = libFuzzer executions incl. seeds, kept across restarts (R4 '케이스 수')")
    ap.add_argument("--parallel", type=int, default=0, help="targets run at once (default: nproc/2)")
    ap.add_argument("--out", default=str(ROOT / "out" / "runs"))
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--seed-dir", default=None, help="seed root; seeds for X are read from <dir>/X/")
    ap.add_argument("--seed-map", help="JSON mapping binary names to exact seed directories; no fallback")
    ap.add_argument("--seed", type=int, default=1, help="libFuzzer -seed of segment 0 (reproducibility)")
    ap.add_argument("--timeout", type=int, default=5, help="per-input timeout in seconds (default 5)")
    ap.add_argument("--rss-limit-mb", type=int, default=2048)
    ap.add_argument("--max-len", type=int, default=4096)
    ap.add_argument("--grace", type=int, default=30, help="extra wall-clock seconds before the runner kills")
    ap.add_argument("--mode", default="coverage",
                    help="arm label stored in records: baseline (libFuzzer default mutation), field-aware, coverage, ...")
    ap.add_argument("--libfuzzer-arg", action="append", default=[], help="extra libFuzzer flag, repeatable")
    ap.add_argument("--env", action="append", default=[], metavar="KEY=VALUE",
                    help="environment variable for the targets, repeatable; only OCUDU_MUTATE_FA_RATIO and OCUDU_MUTATE_MAC_SCHEMA")
    args = ap.parse_args()
    time_given = args.time is not None
    if args.time is None:
        args.time = 7 * 24 * 3600 if args.runs else 600

    build_dir = Path(args.build_dir).resolve()
    manifest = load_manifest(build_dir)
    if args.targets == ["all"]:
        names = [n for n in manifest if n.endswith("_fuzzer")]
    else:
        missing = [n for n in args.targets if n not in manifest]
        if missing:
            die("unknown target(s): %s. Known: %s" % (" ".join(missing), " ".join(manifest)))
        names = args.targets
    if not names:
        die("no *_fuzzer harness in manifest (layers not added yet?)")
    if args.seed_map:
        if args.seed_dir:
            die("use either --seed-map or --seed-dir")
        try:
            for name in names:
                seed_dirs(manifest[name], args)
        except (OSError, ValueError, TypeError) as exc:
            die("invalid seed map: %s" % exc)

    try:
        arm_env = parse_env_assignments(args.env)
        check_inherited_env(arm_env)
    except ValueError as exc:
        die(str(exc))

    run_id = args.run_id or dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    run_dir = Path(args.out).resolve() / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    # Precedence: inherited env < --env < sanitizer env (the last two cannot collide: --env keys are OCUDU_MUTATE_*).
    env = dict(os.environ)
    env.update(arm_env)
    env.update(triage.load_sanitizer_env())
    # Effective concurrency: --parallel N is capped by the number of targets; 0 (default) = min(targets, CPUs/2).
    parallel = min(args.parallel, len(names)) if args.parallel else max(1, min(len(names), (os.cpu_count() or 2) // 2))
    run_meta = {"run_id": run_id, "started_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                "build_info": load_build_info(build_dir), "targets": names, "args": vars(args),
                "parallel": parallel, "parallel_requested": args.parallel,
                "libfuzzer": {"timeout": args.timeout, "rss_limit_mb": args.rss_limit_mb, "max_len": args.max_len,
                              "extra_args": args.libfuzzer_arg},
                # With a case budget and no --time, args.time is only the 7-day safety cap, not a time budget.
                "budget": {"seconds": args.time if (time_given or not args.runs) else None, "cases": args.runs or None,
                           "time_cap_s": args.time if (args.runs and not time_given) else None},
                "host": {"node": platform.node(), "cpus": os.cpu_count(), "aslr": aslr_state()},
                "sanitizer_env": triage.load_sanitizer_env(), "runtime_env": runtime_env(env, arm_env)}
    (run_dir / "run.json").write_text(json.dumps(run_meta, indent=2, ensure_ascii=False))

    print("run %s: %d target(s) x %ds, parallel=%d -> %s" % (run_id, len(names), args.time, parallel, run_dir))
    with ThreadPoolExecutor(max_workers=parallel) as pool:
        results = dict(zip(names, pool.map(lambda n: run_target(manifest[n], args, run_dir, run_meta, env), names)))

    summaries = []
    with open(run_dir / "results.jsonl", "w") as f:
        for name in names:
            for r in results[name]:
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
            summaries.append(summarize(name, results[name]))
    (run_dir / "summary.json").write_text(json.dumps(summaries, indent=2, ensure_ascii=False))

    new_findings = infra = False
    for s in summaries:
        flag = ""
        if (not s["segments"] or s["infra_errors"]
                or any(w.startswith(("contract_violation", "incomplete_run", "stopped:"))
                       for w in s["warnings"])):
            infra, flag = True, "  !! infra/contract"
        if not s["timing_valid"]:
            # Classified from a report cut off by a kill (contract §3.1). Exit 124 = the runner's wall-clock kill at
            # deadline+grace: the campaign of this target stalled at the crash and ended there (no restart). -9/137
            # = killed before that (e.g. OOM killer): the run restarts like after any finding.
            if triage.EXIT_WALL_TIMEOUT in s["salvaged_exit_codes"]:
                flag += "  ~ report cut off, killed at deadline+grace: campaign ended, results truncated, time metrics invalid"
            else:
                flag += "  ~ report cut off by kill (-9/137): time metrics invalid"
        valid = "-" if s["valid_ratio"] is None else "%.3f" % s["valid_ratio"]
        eps = "-" if s["exec_per_sec"] is None else s["exec_per_sec"]
        print("%-28s execs=%-10d exec/s=%-7s cov=%-5s valid=%-6s findings=%d%s" %
              (s["target"], s["execs"], eps, s["cov"], valid, len(s["findings"]), flag))
        for fnd in s["findings"]:
            tag = "known:" + fnd["known"] if fnd["known"] else "NEW candidate"
            new_findings |= not fnd["known"]
            print("    [%s] %s %s x%d  %s" % (tag, fnd["class"], fnd["kind"], fnd["count"],
                                            fnd["frames"][0] if fnd["frames"] else ""))
    print("records: %s" % (run_dir / "results.jsonl"))
    sys.exit(EXIT_INFRA if infra else (1 if new_findings else 0))


if __name__ == "__main__":
    main()
