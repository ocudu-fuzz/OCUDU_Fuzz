#!/usr/bin/env python3
"""Check the real pinned headers; does not link or claim a fuzz run."""

import argparse
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ocudu-source", required=True, type=Path)
    parser.add_argument("--compiler", default="clang++")
    args = parser.parse_args()
    upstream = args.ocudu_source.resolve()
    harness = Path(__file__).resolve().parent
    sources = [
        (harness / "rlc_um_data_fuzzer.cpp", 6),
        (harness / "rlc_um_data_fuzzer.cpp", 12),
        (harness / "rlc_am_data_fuzzer.cpp", 12),
        (harness / "rlc_am_data_fuzzer.cpp", 18),
        (harness / "rlc_am_status_fuzzer.cpp", 12),
        (harness / "rlc_am_status_fuzzer.cpp", 18),
        (upstream / "lib/rlc/rlc_am_pdu.cpp", 12),
    ]
    command = [args.compiler, "-std=c++17", "-fsyntax-only", "-Wall", "-Wextra", "-Werror"]
    command.extend(["-I", str(harness.parent / "common/include")])
    # Treat third-party headers as system headers so their existing unused
    # parameter / missing-initializer warnings do not mask harness diagnostics.
    for relative in ("", "include", "external", "external/fmt/include"):
        command.extend(["-isystem", str(upstream / relative)])
    for source, bits in sources:
        subprocess.run(command + [f"-DR3_RLC_SN_BITS={bits}", str(source)], check=True)
        print(f"PASS: {source.name} (SN {bits})", flush=True)
    print("7 syntax checks passed; linking, sanitizers and runtime coverage are unverified.")


if __name__ == "__main__":
    main()
