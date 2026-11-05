#!/usr/bin/env python3
"""Checks the UM RX timer fix on an isolated copy of the pinned OCUDU source."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
import xml.etree.ElementTree as ET

PIN = "ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d"
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def git(source, *args):
    return subprocess.check_output(["git", "-C", str(source), *args], text=True).strip()


def run(command, log, *, env=None, allowed=(0,)):
    print("Running: " + " ".join(map(str, command)), flush=True)
    with log.open("w") as stream:
        result = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT, env=env)
    if result.returncode not in allowed:
        raise RuntimeError(f"exit {result.returncode}; see {log}\n{log.read_text()[-8000:]}")
    return result.returncode


def results(path):
    tree = ET.parse(path)
    cases = list(tree.iter("testcase"))
    failures = [f"{c.get('classname')}.{c.get('name')}" for c in cases if c.find("failure") is not None]
    skipped = [f"{c.get('classname')}.{c.get('name')}" for c in cases if c.find("skipped") is not None]
    return {"tests": len(cases), "failures": failures, "skipped": skipped,
            "cases": sorted(f"{c.get('classname')}.{c.get('name')}" for c in cases)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ocudu-source", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True, help="New output directory, outside the source tree")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--assert-level", choices=("NORMAL", "NONE"), default="NORMAL")
    args = parser.parse_args()
    source = args.ocudu_source.resolve()
    output = args.work_dir.resolve()
    if output == source or source in output.parents:
        parser.error("work-dir must be outside the OCUDU source tree")
    if args.jobs < 1:
        parser.error("jobs must be positive")
    if git(source, "rev-parse", "HEAD") != PIN or git(source, "status", "--porcelain"):
        parser.error(f"source must be a clean checkout of {PIN}")
    output.mkdir(parents=True, exist_ok=False)
    original_hash = hashlib.sha256((source / "lib/rlc/rlc_rx_um_entity.cpp").read_bytes()).hexdigest()
    archive = output / "source.tar"
    with archive.open("wb") as stream:
        subprocess.run(["git", "-C", str(source), "archive", "--format=tar", PIN], stdout=stream, check=True)
    copy = output / "ocudu"
    copy.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(copy, filter="data")
    archive.unlink()
    build = output / "build"
    command = ["cmake", "-S", copy, "-B", build, "-G", "Ninja",
               "-DCMAKE_C_COMPILER=clang-18", "-DCMAKE_CXX_COMPILER=clang++-18",
               "-DCMAKE_BUILD_TYPE=RelWithDebInfo", f"-DASSERT_LEVEL={args.assert_level}",
               "-DENABLE_ASAN=ON", "-DENABLE_UBSAN=ON",
               "-DCMAKE_C_FLAGS=-fno-sanitize-recover=undefined",
               "-DCMAKE_CXX_FLAGS=-fno-sanitize-recover=undefined",
               "-DBUILD_TESTING=ON", "-DENABLE_FUZZTESTS=OFF", "-DENABLE_WERROR=OFF",
               "-DENABLE_BACKWARD=OFF", "-DENABLE_UHD=OFF", "-DENABLE_ZEROMQ=OFF",
               "-DENABLE_SIDEKIQ=OFF", "-DENABLE_DIFI=OFF", "-DENABLE_DPDK=OFF",
               "-DENABLE_MKL=OFF", "-DENABLE_FFTZ=OFF", "-DENABLE_ARMPL=OFF",
               "-DENABLE_CUDA=OFF", "-DENABLE_LIBNUMA=OFF", "-DENABLE_TRX_DRIVER=OFF",
               "-DENABLE_PLUGINS=OFF", "-DENABLE_EXPORT=OFF",
               f"-DCMAKE_PROJECT_ocudu_INCLUDE={ROOT}/harness/common/cmake/ocudu_fuzz_hook.cmake",
               f"-DOCUDU_FUZZ_ROOT={ROOT}", f"-DOCUDU_FUZZ_EXTRA_LAYERS={HERE}"]
    run(command, output / "configure.log")
    targets = ["r3_um_rx_timer_test", "rlc_um_test", "rlc_um_pdu_test"]
    build_command = ["cmake", "--build", build, "--target", *targets, "-j", args.jobs]
    run(build_command, output / "build-before.log")
    binaries = {}
    for target in targets:
        matches = [p for p in build.rglob(target) if p.is_file() and os.access(p, os.X_OK)]
        if len(matches) != 1:
            raise RuntimeError(f"Expected one binary for {target}, got {matches}")
        binaries[target] = matches[0]
    env = {k: v for k, v in os.environ.items() if not k.startswith("GTEST_")}
    env.update(ASAN_OPTIONS="detect_leaks=1:abort_on_error=0:exitcode=86",
               UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1:exitcode=86", LSAN_OPTIONS="")
    before_xml = output / "before.xml"
    run([binaries[targets[0]], f"--gtest_output=xml:{before_xml}"], output / "before.log", env=env, allowed=(1,))
    before = results(before_xml)
    if before["tests"] != 22 or not before["failures"] or before["skipped"]:
        raise RuntimeError("Original source must reproduce failed assertions without skipped tests")
    # Isolate the wraparound defects exposed by correcting the three SDU lookups.
    source_file = copy / "lib/rlc/rlc_rx_um_entity.cpp"
    original = source_file.read_text()
    three_lookups = original.replace("rx_window.has_sn(st.rx_next_highest)",
                                     "rx_window.has_sn(st.rx_next_reassembly)")
    three_lookups = three_lookups.replace("rx_window[st.rx_next_highest].has_gap",
                                         "rx_window[st.rx_next_reassembly].has_gap")
    trigger_order = three_lookups.replace("st.rx_timer_trigger <= st.rx_next_reassembly",
                                         "rx_mod_base(st.rx_timer_trigger) <= rx_mod_base(st.rx_next_reassembly)")
    partial = {}
    try:
        for name, text in [("three-lookups", three_lookups), ("trigger-order", trigger_order)]:
            source_file.write_text(text)
            run(["cmake", "--build", build, "--target", targets[0], "-j", args.jobs], output / f"build-{name}.log")
            xml = output / f"{name}.xml"
            run([binaries[targets[0]], f"--gtest_output=xml:{xml}"], output / f"{name}.log", env=env, allowed=(1,))
            partial[name] = results(xml)
            if (partial[name]["cases"] != before["cases"] or partial[name]["skipped"]
                    or not partial[name]["failures"]):
                raise RuntimeError(f"The partial fix must still expose a boundary defect: {name}")
    finally:
        source_file.write_text(original)
    patch = HERE / "um-rx-timer.patch"
    # Run git apply in the archive copy: no gitlink, source checkout, or shared build is modified.
    for flags, log in [(["--check"], "patch-check.log"), ([], "patch-apply.log")]:
        run(["git", "-C", copy, "apply", *flags, patch], output / log)
    run(build_command, output / "build-after.log")
    after = {}
    for target, binary in binaries.items():
        xml = output / f"{target}.xml"
        run([binary, f"--gtest_output=xml:{xml}"], output / f"{target}.log", env=env)
        after[target] = results(xml)
        if after[target]["failures"] or after[target]["skipped"] or not after[target]["tests"]:
            raise RuntimeError(f"Unexpected test result: {target}")
    if after[targets[0]]["cases"] != before["cases"]:
        raise RuntimeError("Before/after regression test sets differ")
    if original_hash != hashlib.sha256((source / "lib/rlc/rlc_rx_um_entity.cpp").read_bytes()).hexdigest() or git(source, "status", "--porcelain"):
        raise RuntimeError("Original source changed during validation")
    summary = {"pin": PIN, "patch_sha256": hashlib.sha256(patch.read_bytes()).hexdigest(),
               "compiler": subprocess.check_output(["clang++-18", "--version"], text=True).splitlines()[0],
               "assert_level": args.assert_level, "sanitizers": "address,undefined(no-recover),leak",
               "before": before, "partial_fixes": partial, "after": after, "original_source_unchanged": True,
               "patched_source": str(copy), "scope": "local UM timer regression; not a fuzzing campaign"}
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, indent=2), flush=True)


if __name__ == "__main__":
    main()
