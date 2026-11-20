"""Rebuild the fixed UM, AM and MAC example inputs and their replay plan."""
import argparse
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True, help="clean measurement checkout")
    parser.add_argument("--out", type=Path, required=True, help="new directory")
    args = parser.parse_args()
    repo = args.repo.resolve()
    out = args.out.resolve()
    if out == repo or repo in out.parents:
        parser.error("use a fresh output directory outside the measurement checkout")
    out.mkdir(parents=True, exist_ok=False)
    extras = json.loads((HERE / "additional-entities.json").read_text())
    for name, corpus in extras["corpora"].items():
        directory = out / name
        directory.mkdir()
        for item in corpus["inputs"]:
            data = (repo / corpus["source"] / item["name"]).read_bytes() if corpus["source"] else b""
            if hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError(f"fixture differs from measurement: {item['name']}")
            (directory / item["name"]).write_bytes(data)
    cases = []
    for item in extras["cases"]:
        case = item.copy()
        case["corpus_dir"] = str(out / case.pop("corpus"))
        cases.append(case)

    example = json.loads((HERE / "normal-sdu.json").read_text())
    raw, sequence = out / "isolated", out / "sequence"
    raw.mkdir()
    sequence.mkdir()
    for name, encoded in zip(("01-first", "02-last"), example["pdus_hex"], strict=True):
        (raw / name).write_bytes(bytes.fromhex(encoded))
    (sequence / "one-sdu").write_bytes(bytes.fromhex(example["sequence_hex"]))
    for stage, values in example["stages"].items():
        cases.append({"label": stage, "scope": "lib/rlc", "binary": values["binary"],
                      "corpus_dir": str(sequence if stage == "seq" else raw),
                      "description": "AB and CD, isolated or sequential UM SN12 replays"})
    plan = {"schema": "r3-deep-replay-plan/v1", "cases": cases}
    (out / "plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    comparisons = extras["comparison_plan"]
    comparisons["comparisons"].append({"label": "normal-reassembly", "before": "single", "after": "seq",
                                       "files": ["lib/rlc/rlc_rx_um_entity.cpp"],
                                       "description": "Individually delivered versus sequential AB/CD segments"})
    (out / "comparison-plan.json").write_text(json.dumps(comparisons, indent=2) + "\n")


if __name__ == "__main__":
    main()
