#!/usr/bin/env python3
"""Replay immutable corpora into all seven parser pairs and collect LLVM 18 exports.

Run on Linux after a clean coverage build. All generated files stay in --out.
--corpus-root uses exactly <root>/<baseline-binary>/ for BOTH arms. Without it,
corpora are <repo>/corpus/<layer>/<baseline-binary>/. No FA-name fallback exists.
This is fixed-input replay, not a fuzz campaign or a throughput comparison.
"""

import argparse
import csv
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from analyze import InputError, analyze_export


class CollectionError(ValueError):
    pass


def now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def json_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def save_json(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def inside(path, parent):
    return path == parent or parent in path.parents


def validate_output(out, repo, build, corpus_root=None):
    if out.exists():
        raise CollectionError(f"output already exists: {out}")
    if inside(out, build):
        raise CollectionError("output must be outside the coverage build")
    if inside(out, repo) and not inside(out, repo / "out"):
        raise CollectionError("output inside the repository must be under its out/ directory")
    if corpus_root and inside(out, corpus_root):
        raise CollectionError("output must not be inside the input corpus root")


def seed_files(repo, target, corpus_root=None):
    directory = ((corpus_root / target["base"]) if corpus_root else
                 repo / "corpus" / target["layer"] / target["base"])
    if not directory.is_dir() or directory.is_symlink():
        raise CollectionError(f"missing or symlink baseline corpus directory: {directory}")
    files = []
    for path in sorted(directory.iterdir()):
        if path.name.startswith(".") or path.suffix.lower() in (".md", ".markdown") or path.name.lower() == "readme":
            continue
        if path.is_symlink() or not path.is_file():
            raise CollectionError(f"corpus must contain regular input files only: {path}")
        files.append(path.resolve())
    if not files:
        raise CollectionError(f"no input files in baseline corpus: {directory}")
    return files


def file_inventory(files):
    return [{"name": path.name, "size": path.stat().st_size, "sha256": sha256(path)} for path in files]


def load_targets(repo):
    document = json.loads((repo / "harness/common/targets.json").read_text())
    targets = document.get("targets")
    if document.get("version") != 1 or not isinstance(targets, list) or len(targets) != 7:
        raise CollectionError("expected targets.json v1 with seven parser profiles")
    ids, binaries = set(), set()
    for target in targets:
        if not isinstance(target, dict) or target.get("layer") not in ("mac", "rlc"):
            raise CollectionError("invalid parser target layer")
        for key in ("id", "base", "field_aware"):
            if not isinstance(target.get(key), str) or not re.fullmatch(r"[A-Za-z0-9_]+", target[key]):
                raise CollectionError(f"invalid target {key}")
        if target["id"] in ids or target["base"] in binaries or target["field_aware"] in binaries:
            raise CollectionError("duplicate target or binary in targets.json")
        if target["base"] == target["field_aware"]:
            raise CollectionError("baseline and FA must be distinct binaries")
        ids.add(target["id"])
        binaries.update((target["base"], target["field_aware"]))
    if sum(t["layer"] == "mac" for t in targets) != 1:
        raise CollectionError("expected one MAC and six RLC parser profiles")
    return targets


def build_metadata(build, targets):
    manifest = build / "harnesses/manifest.tsv"
    info_path = build / "harnesses/build_info.txt"
    info = dict(line.split("=", 1) for line in info_path.read_text().splitlines() if "=" in line)
    if info.get("build_mode") != "coverage":
        raise CollectionError("build_info must identify a coverage build")
    rows = {}
    with manifest.open(newline="") as source:
        reader = csv.reader(source, delimiter="\t")
        if next(reader, None) != ["name", "layer", "path"]:
            raise CollectionError("unexpected manifest header")
        for row in reader:
            if not row:
                continue
            if len(row) != 3 or row[0] in rows:
                raise CollectionError("malformed or duplicate manifest row")
            rows[row[0]] = (row[1], Path(row[2]))
    binaries = {}
    for target in targets:
        for arm in ("base", "field_aware"):
            name = target[arm]
            if name not in rows:
                raise CollectionError(f"missing binary from build manifest: {name}")
            layer, recorded = rows[name]
            binary = recorded.resolve()
            if layer.split(":")[-1] != target["layer"] or not binary.is_file() or not os.access(binary, os.X_OK):
                raise CollectionError(f"invalid manifest binary/layer: {name}")
            if not recorded.is_absolute() or not inside(binary, build):
                raise CollectionError(f"binary must resolve inside selected coverage build: {name}")
            binaries[name] = binary
    metadata_files = [manifest, info_path, build / "CMakeCache.txt", build / "build.ninja"]
    if any(not p.is_file() for p in metadata_files):
        raise CollectionError("missing build metadata: manifest, build_info, CMakeCache or build.ninja")
    return info, binaries, metadata_files


class Recorder:
    def __init__(self, out, provenance):
        self.out = out
        self.provenance = provenance
        (out / "logs").mkdir()

    def checkpoint(self):
        save_json(self.out / "provenance.json", self.provenance)

    def run(self, argv, *, cwd, env_overrides=None, stdout_path=None, timeout=120):
        index = len(self.provenance["commands"])
        stdout_path = stdout_path or self.out / "logs" / f"{index:04d}.stdout"
        stderr_path = self.out / "logs" / f"{index:04d}.stderr"
        record = {"argv": [str(arg) for arg in argv], "cwd": str(cwd), "started_utc": now(),
                  "environment_overrides": env_overrides or {}, "stdout": str(stdout_path.relative_to(self.out)),
                  "stderr": str(stderr_path.relative_to(self.out)), "returncode": None}
        self.provenance["commands"].append(record)
        self.checkpoint()
        started = time.monotonic()
        env = dict(os.environ)
        # Do not inherit profiling destinations or input counters from another run.
        removed = [key for key in ("LLVM_PROFILE_FILE", "OCUDU_FUZZ_STATS_FILE",
                                  "OCUDU_FUZZ_MUTATION_STATS_FILE") if key in env]
        for key in removed:
            env.pop(key)
        record["removed_inherited_environment"] = removed
        env.update(env_overrides or {})
        try:
            with stdout_path.open("wb") as stdout, stderr_path.open("wb") as stderr:
                result = subprocess.run(record["argv"], cwd=cwd, env=env, stdout=stdout, stderr=stderr, timeout=timeout)
            record["returncode"] = result.returncode
        except (OSError, subprocess.TimeoutExpired) as exc:
            record["error"] = str(exc)
            raise CollectionError(f"command failed: {record['argv']}: {exc}") from exc
        finally:
            record["finished_utc"] = now()
            record["wall_seconds"] = time.monotonic() - started
            for key, path in (("stdout_sha256", stdout_path), ("stderr_sha256", stderr_path)):
                if path.exists():
                    record[key] = sha256(path)
            self.checkpoint()
        if result.returncode:
            raise CollectionError(f"command exit {result.returncode}: {record['argv']}; see {stderr_path}")
        return stdout_path


def git_snapshot(repo, recorder):
    head_path = recorder.run(["git", "-C", repo, "rev-parse", "HEAD"], cwd=recorder.out)
    head = head_path.read_text().strip()
    status_path = recorder.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=normal"], cwd=recorder.out)
    status = status_path.read_text()
    if not re.fullmatch(r"[a-f0-9]{40}", head) or status:
        raise CollectionError(f"source checkout must be clean with a recorded commit: {repo}: {status}")
    files_path = recorder.run(["git", "-C", repo, "ls-files", "-z"], cwd=recorder.out)
    files = [repo / item.decode("utf-8") for item in files_path.read_bytes().split(b"\0") if item]
    return head, [p for p in files if p.is_file()]


def source_inventory(repo, ocudu, project_files, ocudu_files):
    # Save detailed hashes in a sidecar so the provenance remains readable.
    result = {}
    for prefix, root, files in (("project", repo, project_files), ("ocudu", ocudu, ocudu_files)):
        for path in files:
            result[prefix + "/" + str(path.relative_to(root))] = sha256(path)
    return result


def replay(binary, files, target_dir, recorder, process_timeout):
    """Explicit file arguments only; no writable corpus argument or retries."""
    profiles = []
    artifacts = target_dir / "artifacts"
    artifacts.mkdir(parents=True)
    for batch, start in enumerate(range(0, len(files), 200)):
        directory = target_dir / "profiles" / f"batch-{batch:04d}"
        directory.mkdir(parents=True)
        env = {"LLVM_PROFILE_FILE": str(directory / "%p-%m.profraw"), "OCUDU_MUTATE_FA_RATIO": "50"}
        recorder.run([binary, "-runs=1", "-timeout=10", f"-artifact_prefix={artifacts}/"] + files[start:start + 200],
                     cwd=target_dir, env_overrides=env, timeout=process_timeout)
        batch_profiles = sorted(directory.glob("*.profraw"))
        if not batch_profiles or any(p.stat().st_size == 0 for p in batch_profiles):
            raise CollectionError(f"replay produced no complete profile: {binary}")
        profiles.extend(batch_profiles)
    return profiles


def collect(args, out, recorder):
    repo, build = Path(args.repo).resolve(), Path(args.cov_build).resolve()
    ocudu = repo / "third_party/ocudu"
    llvm_bin = Path(args.llvm_bin).resolve()
    provenance = recorder.provenance
    targets = load_targets(repo)
    build_info, binaries, metadata_files = build_metadata(build, targets)
    project_commit, project_files = git_snapshot(repo, recorder)
    ocudu_commit, ocudu_files = git_snapshot(ocudu, recorder)
    for key, actual in (("ocudu_fuzz_commit", project_commit), ("ocudu_commit", ocudu_commit)):
        if build_info.get(key) != actual:
            raise CollectionError(f"build/source commit mismatch: {key}")
    for tool in ("llvm-cov", "llvm-profdata"):
        version = recorder.run([llvm_bin / tool, "--version"], cwd=out).read_text().strip()
        if not re.search(r"LLVM version 18\.", version):
            raise CollectionError(f"{tool}: LLVM 18 required, found {version}")
        provenance.setdefault("tool_versions", {})[tool] = version
    corpus_root = Path(args.corpus_root).resolve() if args.corpus_root else None
    seeds = {target["id"]: seed_files(repo, target, corpus_root) for target in targets}
    provenance.update({"repo": str(repo), "coverage_build": str(build), "project_commit": project_commit,
                       "ocudu_commit": ocudu_commit, "build_info": build_info,
                       "targets_json_sha256": sha256(repo / "harness/common/targets.json"),
                       "build_metadata_sha256": {str(p): sha256(p) for p in metadata_files},
                       "binaries": {name: {"path": str(path), "sha256": sha256(path)} for name, path in binaries.items()},
                       "corpora": {target["id"]: {"baseline_binary": target["base"],
                           "directory": str(seeds[target["id"]][0].parent), "inputs": file_inventory(seeds[target["id"]])}
                           for target in targets}})
    for corpus in provenance["corpora"].values():
        corpus["manifest_sha256"] = json_hash(corpus["inputs"])
    before = source_inventory(repo, ocudu, project_files, ocudu_files)
    save_json(out / "source-hashes.json", before)
    provenance["source_hashes_sha256"] = sha256(out / "source-hashes.json")
    provenance["tracked_source_file_count"] = len(before)
    recorder.checkpoint()
    exports = out / "exports"
    exports.mkdir()
    manifest = {"source_root": str(ocudu), "exports": []}
    for target in targets:
        files = seeds[target["id"]]
        for arm in ("base", "field_aware"):
            name = target[arm]
            label = f"{args.phase}--{name}"
            target_dir = out / "replays" / label
            target_dir.mkdir(parents=True)
            raw_profiles = replay(binaries[name], files, target_dir, recorder, args.process_timeout)
            profdata = target_dir / "coverage.profdata"
            recorder.run([llvm_bin / "llvm-profdata", "merge", "-sparse", "-o", profdata] + raw_profiles, cwd=out)
            export_path = exports / f"{label}.json"
            recorder.run([llvm_bin / "llvm-cov", "export", f"-instr-profile={profdata}", binaries[name],
                          ocudu / "lib" / target["layer"]], cwd=out, stdout_path=export_path)
            document = json.loads(export_path.read_text())
            analyzed = analyze_export(document, label, "lib/" + target["layer"], str(ocudu))
            provenance["replays"].append({"label": label, "logical_target": target["id"], "arm": arm,
                "binary": name, "input_count": len(files), "corpus_manifest_sha256": provenance["corpora"][target["id"]]["manifest_sha256"],
                "profraw_sha256": {str(p.relative_to(out)): sha256(p) for p in raw_profiles},
                "profdata_sha256": sha256(profdata), "export_sha256": sha256(export_path),
                "analyzed_datasets": analyzed["datasets"]})
            manifest["exports"].append({"label": label, "path": str(export_path.relative_to(out)), "scope": "lib/" + target["layer"]})
            recorder.checkpoint()
    after = source_inventory(repo, ocudu, project_files, ocudu_files)
    checks = {
        "sources_unchanged": before == after,
        "build_metadata_unchanged": all(sha256(p) == provenance["build_metadata_sha256"][str(p)] for p in metadata_files),
        "binaries_unchanged": all(sha256(path) == provenance["binaries"][name]["sha256"] for name, path in binaries.items()),
        "corpora_unchanged": all(file_inventory(seed_files(repo, target, corpus_root)) == provenance["corpora"][target["id"]]["inputs"] for target in targets),
    }
    provenance["frozen_input_checks"] = checks
    for path, expected in ((repo, project_commit), (ocudu, ocudu_commit)):
        current, _ = git_snapshot(path, recorder)
        if current != expected:
            raise CollectionError(f"source commit changed during collection: {path}")
    if not all(checks.values()):
        raise CollectionError(f"frozen inputs changed: {checks}")
    save_json(out / "manifest.json", manifest)
    provenance["manifest_sha256"] = sha256(out / "manifest.json")
    provenance["status"] = "completed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--cov-build", required=True)
    parser.add_argument("--out", required=True, help="new output directory")
    parser.add_argument("--corpus-root", help="exact baseline-binary subdirectories, shared by both arms")
    parser.add_argument("--phase", choices=("seed", "grown"), required=True)
    parser.add_argument("--llvm-bin", default="/usr/lib/llvm-18/bin")
    parser.add_argument("--process-timeout", type=int, default=120, help="wall limit for each fixed-file replay batch")
    args = parser.parse_args(argv)
    provenance = {"schema": "r3-coverage-collection/v1", "status": "incomplete", "phase": args.phase,
        "started_utc": now(), "commands": [], "replays": [],
        "collector_sha256": sha256(Path(__file__)),
        "analyzer_sha256": sha256(Path(__file__).with_name("analyze.py")),
        "environment": {"platform": platform.platform(), "python": platform.python_version(), "machine": platform.machine(), "cpu_count": os.cpu_count()},
        "interpretation": "Fixed-file replay of identical per-target inputs on baseline/FA coverage binaries; no mutation, fuzzing throughput or FA efficacy measurement.",
        "limitations": ["Source hashes and build metadata are recorded; a build is not reconstructed by this collector.",
                        "Coverage uses the instrumented linked-source denominator, not all repository functions."]}
    recorder = None
    try:
        repo, build, out = Path(args.repo).resolve(), Path(args.cov_build).resolve(), Path(args.out).resolve()
        corpus_root = Path(args.corpus_root).resolve() if args.corpus_root else None
        if not repo.is_dir() or not build.is_dir() or args.process_timeout < 1:
            raise CollectionError("repo/build directories must exist and process timeout must be positive")
        validate_output(out, repo, build, corpus_root)
        out.mkdir(parents=True, exist_ok=False)
        recorder = Recorder(out, provenance)
        recorder.checkpoint()
        collect(args, out, recorder)
        provenance["finished_utc"] = now()
        recorder.checkpoint()
        print(f"collected {len(provenance['replays'])} parser replays: {out}")
        return 0
    except (CollectionError, InputError, OSError, ValueError, KeyError, TypeError) as exc:
        provenance["error"] = str(exc)
        provenance["finished_utc"] = now()
        if recorder:
            recorder.checkpoint()
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        provenance["error"] = "interrupted"
        provenance["finished_utc"] = now()
        if recorder:
            recorder.checkpoint()
        return 130


if __name__ == "__main__":
    sys.exit(main())
