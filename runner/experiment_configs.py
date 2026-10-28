#!/usr/bin/env python3
"""Synchronize experiment arm mappings with harness/common/targets.json (B-plan); nothing else is changed.

  --check   exit 2 if an experiment's arms differ from the catalog
  --write   rewrite only the "arms" block of differing files (budget, reps, notes and their layout are kept)
"""
import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CATALOG = ROOT / "harness/common/targets.json"
EXPERIMENTS = ("m4-prelim.json", "m6-axis1.json")
ARM_KEYS = {"baseline": "base", "field-aware": "field_aware"}  # experiment arm -> catalog field


def synchronize(config, profiles):
    """Copy of config whose arms map every catalog id to that arm's binary. Other fields are untouched."""
    unknown = sorted(set(config["arms"]) - set(ARM_KEYS))
    if unknown:
        raise ValueError("unknown arm(s) %s; the catalog only defines %s" % (unknown, sorted(ARM_KEYS)))
    result = dict(config)
    result["arms"] = {arm: {p["id"]: p[ARM_KEYS[arm]] for p in profiles} for arm in config["arms"]}
    return result


def _block_end(text, start):
    """Index after the JSON object that starts at text[start] == '{' (strings may contain braces)."""
    depth, in_string, escaped = 0, False, False
    for i in range(start, len(text)):
        c = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
    raise ValueError("unbalanced JSON object")


def _top_level_key_end(text, name):
    """Index just after the colon that follows the top-level key `name` (depth 1, outside strings and values)."""
    depth, i, n = 0, 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            token = text[i + 1:j]
            k = j + 1
            while k < n and text[k] in " \t\r\n":
                k += 1
            if depth == 1 and token == name and k < n and text[k] == ":":
                return k + 1, i
            i = j + 1
            continue
        if c in "{[":
            depth += 1
        elif c in "}]":
            depth -= 1
        i += 1
    raise ValueError('no top-level "%s" key found' % name)


def replace_arms(text, arms):
    """Replace the text of the top-level "arms" object only, keeping the rest of the file byte for byte."""
    after_colon, key = _top_level_key_end(text, "arms")
    start = text.index("{", after_colon)
    line_start = text.rfind("\n", 0, key) + 1
    prefix = text[line_start:key]
    indent = prefix if not prefix.strip() else ""  # key not first on its line (single-line JSON): no extra indent
    block = json.dumps(arms, indent=2, ensure_ascii=False).replace("\n", "\n" + indent)
    updated = text[:start] + block + text[_block_end(text, start):]
    if json.loads(updated)["arms"] != arms:
        raise ValueError("could not rewrite the arms block")
    return updated


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--check", action="store_true")
    action.add_argument("--write", action="store_true")
    args = parser.parse_args()
    profiles = json.loads(CATALOG.read_text())["targets"]
    # Validate and compute every file first; write only if all of them succeeded (no half-updated set).
    pending = {}
    for name in EXPERIMENTS:
        path = ROOT / "runner/experiments" / name
        text = path.read_text()
        try:
            current = json.loads(text)
            updated = synchronize(current, profiles)
            if current != updated:
                pending[name] = (path, replace_arms(text, updated["arms"]) if args.write else None)
        except (ValueError, KeyError) as exc:
            parser.exit(2, "ERROR: %s: %s\n" % (name, exc))
    dirty = list(pending)
    if args.write:
        for path, new_text in pending.values():
            path.write_text(new_text)
    if args.check and dirty:
        parser.exit(2, "ERROR: target catalog differs from: %s (run --write)\n" % ", ".join(dirty))
    print("B-plan experiment target mappings are synchronized" + (" (rewrote %s)" % ", ".join(dirty) if dirty and args.write else ""))


if __name__ == "__main__":
    main()
