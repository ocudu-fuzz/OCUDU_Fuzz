#!/usr/bin/env python3
"""Verify the small, committed RLC seed snapshot against its existing source.

This checks bytes, target names and D18 paths; it does not run a parser or prove
that field-aware binaries exist. Empty samples are retained for fixed-file replay.
"""

import argparse
import hashlib
import json
from pathlib import Path
import runpy


ROOT = Path(__file__).resolve().parents[2]


def verify(corpus_root):
    expected = runpy.run_path(str(ROOT / "harness/rlc/generate_seeds.py"))["SEEDS"]
    catalog = json.loads((ROOT / "harness/common/targets.json").read_text())
    targets = [target for target in catalog["targets"] if target["layer"] == "rlc"]
    if {target["base"] for target in targets} != set(expected):
        raise ValueError("seed source and RLC target catalog disagree")
    actual_targets = {path.name for path in corpus_root.iterdir() if path.is_dir()}
    if actual_targets != set(expected):
        raise ValueError("committed target directories do not match the RLC catalog")
    extras = [path.name for path in corpus_root.iterdir()
              if not path.is_dir() and path.name not in {"README.md", ".gitattributes"}]
    if extras:
        raise ValueError("unexpected corpus-root files: " + repr(extras))

    summaries = []
    for target in sorted(targets, key=lambda item: item["id"]):
        folder = corpus_root / target["base"]
        if folder.is_symlink():
            raise ValueError("seed directories must not be symlinks: " + str(folder))
        samples = expected[target["base"]]
        if {path.name for path in folder.iterdir()} != set(samples):
            raise ValueError("missing or extra seed files: " + target["base"])
        files = []
        size = empty = 0
        for name, hex_pdu in sorted(samples.items()):
            path = folder / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("seed is not a regular file: " + str(path))
            data = path.read_bytes()
            if data != bytes.fromhex(hex_pdu) or len(data) > 1024 * 1024:
                raise ValueError("seed bytes or size differ from the source: " + str(path))
            size += len(data)
            empty += not data
            files.append({"name": name, "sha256": hashlib.sha256(data).hexdigest()})
        # Same filename + content digest construction as runner.run.corpus_manifest.
        encoded = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
        summaries.append({"target": target["base"], "files": len(files),
                          "empty_files": empty, "bytes": size,
                          "sha256": hashlib.sha256(encoded).hexdigest()})
    return summaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--corpus-root", type=Path, default=ROOT / "corpus/rlc")
    args = parser.parse_args()
    try:
        summaries = verify(args.corpus_root.resolve())
    except (OSError, KeyError, TypeError, ValueError) as exc:
        parser.exit(1, "FAIL: " + str(exc) + "\n")
    print(json.dumps({"targets": summaries,
                      "total_files": sum(item["files"] for item in summaries),
                      "total_bytes": sum(item["bytes"] for item in summaries)}, indent=2))


if __name__ == "__main__":
    main()
