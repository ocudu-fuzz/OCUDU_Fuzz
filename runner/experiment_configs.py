#!/usr/bin/env python3
"""Synchronize B-plan binary names with the CMake target catalog; preserve experiment budgets."""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "harness/common/targets.json"


def synchronize(config, profiles):
    result = dict(config)
    keys = {"baseline": "base", "field-aware": "field_aware"}
    result["arms"] = {arm: {p["id"]: p[keys[arm]] for p in profiles} for arm in config["arms"]}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    args = parser.parse_args()
    profiles = json.loads(CATALOG.read_text())["targets"]
    dirty = []
    for name in ("m4-prelim.json", "m6-axis1.json"):
        path = ROOT / "runner/experiments" / name
        current = json.loads(path.read_text())
        updated = synchronize(current, profiles)
        if current != updated:
            dirty.append(name)
            if args.write:
                path.write_text(json.dumps(updated, indent=2, ensure_ascii=False) + "\n")
    if args.check and dirty:
        parser.exit(2, "ERROR: target catalog differs from: %s\n" % ", ".join(dirty))
    print("B-plan experiment target mappings are synchronized")


if __name__ == "__main__":
    main()
