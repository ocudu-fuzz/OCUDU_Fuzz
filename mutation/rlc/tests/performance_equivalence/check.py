#!/usr/bin/env python3
"""Builds an ASan/UBSan differential check against the pre-optimization commit."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

BASE = "e1f95b05dab85ac8fdf2a3bad4ee974b0bf59ce1"
HERE = Path(__file__).resolve().parent
INPUT_NAMES = (
    "mutation/rlc/field_mutator.cpp", "mutation/rlc/field_mutator.h",
    "mutation/rlc/status_mutator.cpp", "mutation/rlc/status_mutator.h",
    "mutation/common/include/ocudu_mutate/mutate.h",
    "mutation/rlc/generate_layout.py", "mutation/rlc/generate_status_layout.py",
    "mutation/rlc/schema_adapter.py", "schemas/rlc_pdu_schema.json",
)


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_hashes(repo):
    return {name: sha256(repo / name) for name in INPUT_NAMES}


def seed_manifest(repo):
    # Match check.cpp: skip documentation and hidden metadata such as .gitattributes.
    root = repo / "corpus/rlc"
    paths = (path for path in root.rglob("*")
             if path.is_file() and path.suffix != ".md"
             and not any(part.startswith(".") for part in path.relative_to(root).parts))
    return {path.relative_to(repo).as_posix(): sha256(path)
            for path in sorted(paths, key=lambda path: path.as_posix())}


def directory_hashes(directory):
    return {path.name: sha256(path) for path in sorted(directory.iterdir()) if path.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=HERE.parents[3])
    parser.add_argument("--output", type=Path, required=True, help="New output directory")
    parser.add_argument("--compiler", default="clang++-18")
    parser.add_argument("--base", default=BASE)
    args = parser.parse_args()
    repo = args.repo.resolve()
    output = args.output.resolve()
    inputs = input_hashes(repo)
    checker_hash = sha256(HERE / "check.cpp")
    driver_hash = sha256(Path(__file__))
    seeds = seed_manifest(repo)
    compiler = subprocess.check_output([args.compiler, "--version"], text=True).splitlines()[0]
    output.mkdir(parents=True, exist_ok=False)
    reference = output / "reference"
    reference.mkdir()
    gen = output / "generated"
    gen.mkdir()
    for stem in ("field_mutator", "status_mutator"):
        for suffix in ("cpp", "h"):
            name = f"{stem}.{suffix}"
            data = subprocess.check_output(["git", "-C", str(repo), "show", f"{args.base}:mutation/rlc/{name}"])
            (reference / name).write_bytes(data)
    for script, header in (("generate_layout.py", "rlc_layout_generated.h"),
                           ("generate_status_layout.py", "rlc_status_layout_generated.h")):
        subprocess.run([sys.executable, str(repo / "mutation/rlc" / script),
                        str(repo / "schemas/rlc_pdu_schema.json"), str(gen / header)], check=True)
    reference_hashes = directory_hashes(reference)
    generated_hashes = directory_hashes(gen)
    flags = [args.compiler, "-std=c++17", "-O2", "-g", "-fno-omit-frame-pointer",
             "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
             "-I", str(repo / "mutation/rlc"), "-I", str(repo / "mutation/common/include"),
             "-I", str(output), "-I", str(gen)]
    objects = []
    for is_reference in (False, True):
        for stem in ("field_mutator", "status_mutator"):
            source = (reference if is_reference else repo / "mutation/rlc") / f"{stem}.cpp"
            obj = output / f"{stem}{'-reference' if is_reference else ''}.o"
            command = flags + (["-Dr3_rlc=r3_rlc_reference"] if is_reference else [])
            subprocess.run(command + ["-c", str(source), "-o", str(obj)], check=True)
            objects.append(str(obj))
    binary = output / "equivalence"
    subprocess.run(flags + [str(HERE / "check.cpp"), *objects, "-o", str(binary)], check=True)
    object_hashes = {Path(obj).name: sha256(Path(obj)) for obj in objects}
    binary_hash = sha256(binary)
    if inputs != input_hashes(repo) or checker_hash != sha256(HERE / "check.cpp"):
        raise RuntimeError("Compilation inputs changed during the build; rerun in a stable checkout")
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=1:abort_on_error=0:exitcode=86",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1:exitcode=86", LSAN_OPTIONS="")
    result = subprocess.run([str(binary), str(repo)], env=env, text=True, capture_output=True)
    (output / "run.stdout").write_text(result.stdout)
    (output / "run.stderr").write_text(result.stderr)
    if result.returncode:
        print(result.stdout, end="")
        print(result.stderr, end="", file=sys.stderr)
        raise SystemExit(result.returncode)
    if (inputs != input_hashes(repo) or checker_hash != sha256(HERE / "check.cpp")
            or driver_hash != sha256(Path(__file__))
            or reference_hashes != directory_hashes(reference)
            or generated_hashes != directory_hashes(gen)
            or object_hashes != {Path(obj).name: sha256(Path(obj)) for obj in objects}
            or binary_hash != sha256(binary) or seeds != seed_manifest(repo)):
        raise RuntimeError("Check inputs or artifacts changed during verification; rerun in a stable checkout")
    summary = json.loads(result.stdout)
    summary.update(base_commit=args.base,
                   compiler=compiler,
                   current_sha256={name: inputs[f"mutation/rlc/{name}"]
                                   for name in ("field_mutator.cpp", "status_mutator.cpp")},
                   inputs_sha256=inputs, reference_sha256=reference_hashes,
                   generated_sha256=generated_hashes, object_sha256=object_hashes,
                   check_cpp_sha256=checker_hash, check_driver_sha256=driver_hash,
                   binary_sha256=binary_hash, compile_flags=flags,
                   seed_manifest=seeds,
                   seed_manifest_sha256=hashlib.sha256(
                       json.dumps(seeds, sort_keys=True, separators=(",", ":")).encode()).hexdigest())
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
