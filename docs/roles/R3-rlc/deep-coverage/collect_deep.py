#!/usr/bin/env python3
"""Collect LLVM 18 fixed-file replays described by an explicit deep-harness plan.

Labels are unique; a binary may occur in multiple cases with different corpora.
Each corpus is a nonempty set of regular files; zero-byte inputs are valid.
No mutation campaign is run, and every generated artifact stays under --out.
"""

import argparse
import csv
import importlib.util
import json
import os
import platform
import re
import sys
from pathlib import Path

sys.dont_write_bytecode = True
MAP = Path(__file__).resolve().parent.parent / "coverage-map"
sys.path.insert(0, str(MAP))
SPEC = importlib.util.spec_from_file_location("r3_coverage_collector", MAP / "collect.py")
shared = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(shared)
CollectionError, InputError = shared.CollectionError, shared.InputError
Recorder, replay, sha256 = shared.Recorder, shared.replay, shared.sha256
git_snapshot, source_inventory = shared.git_snapshot, shared.source_inventory


def corpus_files(directory):
    """Use the shared strict regular-file selector, without binary-name fallback."""
    if not directory.is_absolute() or directory != directory.resolve():
        raise CollectionError(f"corpus_dir must be an absolute canonical path without symlinks: {directory}")
    return shared.seed_files(directory.parent, {"base": directory.name}, directory.parent)


def load_plan(path):
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or document.get("schema") != "r3-deep-replay-plan/v1":
        raise CollectionError("expected r3-deep-replay-plan/v1")
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise CollectionError("plan must contain nonempty cases")
    labels = set()
    binary_scopes = {}
    for case in cases:
        if not isinstance(case, dict):
            raise CollectionError("each plan case must be an object")
        for key in ("label", "binary"):
            value = case.get(key)
            if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", value):
                raise CollectionError(f"invalid case {key}")
        if case["label"] in labels:
            raise CollectionError(f"duplicate label: {case['label']}")
        labels.add(case["label"])
        if case.get("scope") not in ("lib/mac", "lib/rlc"):
            raise CollectionError("case scope must be lib/mac or lib/rlc")
        if binary_scopes.setdefault(case["binary"], case["scope"]) != case["scope"]:
            raise CollectionError("one binary cannot have conflicting scopes")
        if not isinstance(case.get("description"), str) or not case["description"].strip():
            raise CollectionError("each case requires a nonempty description")
        if not isinstance(case.get("corpus_dir"), str) or not case["corpus_dir"]:
            raise CollectionError("each case requires corpus_dir")
        corpus_files(Path(case["corpus_dir"]))
    return document


def manifest_targets(repo, build, cases):
    with (build / "harnesses/manifest.tsv").open(newline="") as stream:
        groups = {row["name"]: row["layer"] for row in csv.DictReader(stream, delimiter="\t")}
    info = dict(line.split("=", 1) for line in (build / "harnesses/build_info.txt").read_text().splitlines() if "=" in line)
    configured = {Path(path).resolve() for path in info.get("extra_layers", "").split(";") if path}
    targets = []
    for case in cases:
        name = case["binary"]
        layer = case["scope"].split("/")[-1]
        group = groups.get(name, "")
        if group.startswith("extra:"):
            extra = group.removeprefix("extra:")
            if not re.fullmatch(r"[A-Za-z0-9_-]+", extra) or repo / "harness" / layer / extra not in configured:
                raise CollectionError(f"extra layer is not configured for {case['scope']}: {group}")
            layer = extra
        targets.append({"base": name, "field_aware": name, "layer": layer})
    return targets


def collect(args, out, recorder, plan, plan_digest):
    repo, build = Path(args.repo).resolve(), Path(args.cov_build).resolve()
    ocudu, llvm = repo / "third_party/ocudu", Path(args.llvm_bin).resolve()
    provenance = recorder.provenance
    cases = plan["cases"]
    targets = manifest_targets(repo, build, cases)
    info, binaries, metadata = shared.build_metadata(build, targets)
    project_commit, project_files = git_snapshot(repo, recorder)
    ocudu_commit, ocudu_files = git_snapshot(ocudu, recorder)
    for key, actual in (("ocudu_fuzz_commit", project_commit), ("ocudu_commit", ocudu_commit)):
        if info.get(key) != actual:
            raise CollectionError(f"build/source commit mismatch: {key}")
    for tool in ("llvm-cov", "llvm-profdata"):
        version = recorder.run([llvm / tool, "--version"], cwd=out).read_text().strip()
        if not re.search(r"LLVM version 18\.", version):
            raise CollectionError(f"{tool}: LLVM 18 required, found {version}")
        provenance.setdefault("tool_versions", {})[tool] = version
    inputs = {c["label"]: corpus_files(Path(c["corpus_dir"])) for c in cases}
    provenance.update({"repo": str(repo), "coverage_build": str(build), "source_root": str(ocudu),
        "project_commit": project_commit, "ocudu_commit": ocudu_commit, "build_info": info,
        "build_metadata_sha256": {str(p): sha256(p) for p in metadata},
        "binaries": {name: {"path": str(p), "sha256": sha256(p)} for name, p in binaries.items()},
        "cases": [{**c, "inputs": shared.file_inventory(inputs[c["label"]])} for c in cases]})
    for case in provenance["cases"]:
        case["input_count"] = len(case["inputs"])
        case["corpus_manifest_sha256"] = shared.json_hash(case["inputs"])
    before = source_inventory(repo, ocudu, project_files, ocudu_files)
    shared.save_json(out / "source-hashes.json", before)
    provenance["source_hashes_sha256"] = sha256(out / "source-hashes.json")
    provenance["tracked_source_file_count"] = len(before)
    recorder.checkpoint()
    (out / "exports").mkdir()
    manifest = {"source_root": str(ocudu), "exports": []}
    for case in provenance["cases"]:
        label, name = case["label"], case["binary"]
        target = out / "replays" / label
        target.mkdir(parents=True)
        profiles = replay(binaries[name], inputs[label], target, recorder, args.process_timeout)
        profdata = target / "coverage.profdata"
        recorder.run([llvm / "llvm-profdata", "merge", "-sparse", "-o", profdata] + profiles, cwd=out)
        if not profdata.is_file() or not profdata.stat().st_size:
            raise CollectionError(f"merge produced no complete profdata: {label}")
        export = out / "exports" / f"{label}.json"
        recorder.run([llvm / "llvm-cov", "export", f"-instr-profile={profdata}", binaries[name],
                      ocudu / case["scope"]], cwd=out, stdout_path=export)
        analyzed = shared.analyze_export(json.loads(export.read_text()), label, case["scope"], str(ocudu))
        lcov = out / "exports" / f"{label}.info"
        recorder.run([llvm / "llvm-cov", "export", "-format=lcov", f"-instr-profile={profdata}",
                      binaries[name], ocudu / case["scope"]], cwd=out, stdout_path=lcov)
        if not lcov.is_file() or not lcov.stat().st_size:
            raise CollectionError(f"export produced no LCOV data: {label}")
        provenance["replays"].append({"label": label, "binary": name, "scope": case["scope"],
            "description": case["description"], "corpus_dir": case["corpus_dir"],
            "input_count": case["input_count"], "corpus_manifest_sha256": case["corpus_manifest_sha256"],
            "profraw_sha256": {str(p.relative_to(out)): sha256(p) for p in profiles},
            "profdata_sha256": sha256(profdata), "export_sha256": sha256(export),
            "lcov_path": str(lcov.relative_to(out)), "lcov_sha256": sha256(lcov),
            "analyzed_datasets": analyzed["datasets"]})
        manifest["exports"].append({"label": label, "path": str(export.relative_to(out)), "scope": case["scope"]})
        recorder.checkpoint()
    checks = {
        "sources_unchanged": before == source_inventory(repo, ocudu, project_files, ocudu_files),
        "build_metadata_unchanged": all(sha256(p) == provenance["build_metadata_sha256"][str(p)] for p in metadata),
        "binaries_unchanged": all(sha256(p) == provenance["binaries"][n]["sha256"] for n, p in binaries.items()),
        "corpora_unchanged": all(shared.file_inventory(corpus_files(Path(c["corpus_dir"]))) == c["inputs"]
                                  for c in provenance["cases"]),
        "plan_unchanged": sha256(Path(args.plan).resolve()) == plan_digest,
    }
    provenance["frozen_input_checks"] = checks
    for path, expected in ((repo, project_commit), (ocudu, ocudu_commit)):
        current, _ = git_snapshot(path, recorder)
        if current != expected:
            raise CollectionError(f"source commit changed during collection: {path}")
    if not all(checks.values()):
        raise CollectionError(f"frozen inputs changed: {checks}")
    shared.save_json(out / "manifest.json", manifest)
    provenance["manifest_sha256"] = sha256(out / "manifest.json")
    provenance["status"] = "completed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("repo", "cov-build", "plan", "out"):
        parser.add_argument("--" + flag, required=True)
    parser.add_argument("--llvm-bin", default="/usr/lib/llvm-18/bin")
    parser.add_argument("--process-timeout", type=int, default=120)
    args = parser.parse_args(argv)
    provenance = {"schema": "r3-deep-coverage-collection/v1", "status": "incomplete",
        "started_utc": shared.now(), "commands": [], "replays": [],
        "collector_sha256": sha256(Path(__file__)), "shared_collector_sha256": sha256(MAP / "collect.py"),
        "analyzer_sha256": sha256(MAP / "analyze.py"),
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "machine": platform.machine(), "cpu_count": os.cpu_count()},
        "interpretation": "Explicit fixed-file replay only; no fuzzing throughput or FA efficacy measurement.",
        "limitations": ["Source and metadata hashes do not reconstruct the build.",
                        "Coverage denominator is instrumented linked source, not all repository functions."]}
    recorder = None
    try:
        repo, build, out = Path(args.repo).resolve(), Path(args.cov_build).resolve(), Path(args.out).resolve()
        if not repo.is_dir() or not build.is_dir() or args.process_timeout < 1:
            raise CollectionError("repo/build directories must exist and process timeout must be positive")
        if Path(args.out).is_symlink():
            raise CollectionError("output must not be a symlink")
        plan_path = Path(args.plan).resolve()
        plan_digest = sha256(plan_path)
        plan = load_plan(plan_path)
        for case in plan["cases"]:
            shared.validate_output(out, repo, build, Path(case["corpus_dir"]))
        out.mkdir(parents=True, exist_ok=False)
        recorder = Recorder(out, provenance)
        provenance["plan"] = {"path": str(plan_path), "sha256": plan_digest, "document": plan}
        provenance["configuration"] = {"llvm_bin": str(Path(args.llvm_bin).resolve()),
                                       "process_timeout_seconds": args.process_timeout}
        recorder.checkpoint()
        collect(args, out, recorder, plan, plan_digest)
        provenance["finished_utc"] = shared.now()
        recorder.checkpoint()
        print(f"collected {len(provenance['replays'])} fixed-file replays: {out}")
        return 0
    except (CollectionError, InputError, OSError, ValueError, KeyError, TypeError) as exc:
        provenance["error"] = str(exc)
        provenance["finished_utc"] = shared.now()
        if recorder:
            recorder.checkpoint()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        provenance["error"] = "interrupted"
        provenance["finished_utc"] = shared.now()
        if recorder:
            recorder.checkpoint()
        return 130


if __name__ == "__main__":
    sys.exit(main())
