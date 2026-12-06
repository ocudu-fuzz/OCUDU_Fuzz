#!/usr/bin/env python3
"""Check additive RLC bindings and clean integration with R4 PR #22.

The pinned refs are main after PR #12 and PR #22's reviewed head. Both Git
objects must exist locally; this checker never fetches or changes a branch.
Use --r4-ref for a newly reviewed R4 head and --ocudu-source for source checks.
"""

import argparse
import copy
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
BASELINE = "7de2baa770cefec962cc797efd204ade2da10de3"
R4_REF = "98d44b39218a546a6f82cb31049b6931361c7d83"
CONFIG_PATH = "schemas/config_schema.json"
ADDED_KEYS = {"field_catalog", "field_catalog_format_version", "source_revision", "profile_bindings"}
EXPECTED = {
    "um6": ("UM", "data", 6, "rlc_um_data_sn6_fuzzer"),
    "um12": ("UM", "data", 12, "rlc_um_data_sn12_fuzzer"),
    "am_data12": ("AM", "data", 12, "rlc_am_data_sn12_fuzzer"),
    "am_data18": ("AM", "data", 18, "rlc_am_data_sn18_fuzzer"),
    "am_status12": ("AM", "status", 12, "rlc_am_status_sn12_fuzzer"),
    "am_status18": ("AM", "status", 18, "rlc_am_status_sn18_fuzzer"),
}


def without_additions(text):
    """Remove only our four members, leaving all existing bytes untouched."""
    rlc_match = re.search(r'^    "RLC": ', text, re.M)
    if rlc_match is None:
        raise ValueError("Missing layers.RLC at its established indentation")
    rlc, length = json.JSONDecoder().raw_decode(text[rlc_match.end():])
    rlc_end = rlc_match.end() + length
    spans = []
    for key in ADDED_KEYS:
        matches = list(re.finditer(r'^      "' + re.escape(key) + r'": ', text, re.M))
        matches = [m for m in matches if rlc_match.end() <= m.start() < rlc_end]
        if len(matches) != 1:
            raise ValueError("Expected one additive RLC member: " + key)
        match = matches[0]
        value, used = json.JSONDecoder().raw_decode(text[match.end():])
        end = match.end() + used
        if value != rlc[key] or text[end:end + 2] != ",\n":
            raise ValueError("Unexpected additive RLC member encoding: " + key)
        spans.append((match.start(), end + 2))
    for start, end in sorted(spans, reverse=True):
        text = text[:start] + text[end:]
    return text


def git_text(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True)


class ConfigEntryChecks(unittest.TestCase):
    def test_all_existing_main_content_is_byte_for_byte_unchanged(self):
        self.assertEqual(without_additions(self.current_text), self.baseline_text)
        current = copy.deepcopy(self.config)
        for key in ADDED_KEYS:
            del current["layers"]["RLC"][key]
        self.assertEqual(current, json.loads(self.baseline_text))

    def test_bindings_match_catalog_and_real_cmake_targets(self):
        bindings = self.rlc["profile_bindings"]
        self.assertEqual(set(bindings), set(EXPECTED))
        catalog = {p["id"]: p for p in self.catalog["profiles"]}
        cmake = (ROOT / "harness/rlc/CMakeLists.txt").read_text()
        for profile_id, binding in bindings.items():
            with self.subTest(profile=profile_id):
                self.assertEqual(set(binding), {"target", "entrypoint", "source"})
                self.assertEqual(binding["target"], EXPECTED[profile_id][3])
                self.assertEqual(tuple(catalog[profile_id][k] for k in ("mode", "pdu_kind", "sn_bits")),
                                 EXPECTED[profile_id][:3])
                for key in ("entrypoint", "source"):
                    self.assertEqual(binding[key], catalog[profile_id][key])
                self.assertRegex(cmake, rf"r3_add_rlc_fuzzer\({binding['target']}\s+\S+\s+{EXPECTED[profile_id][2]}\)")

    def test_catalog_reference_and_revision_are_consistent(self):
        self.assertEqual(self.rlc["field_catalog"], "schemas/rlc_pdu_schema.json")
        self.assertEqual(self.rlc["field_catalog_format_version"], self.catalog["format_version"])
        self.assertEqual(self.rlc["source_revision"], self.catalog["source_revision"])
        existing_keys = set(json.loads(self.baseline_text)["layers"]["RLC"])
        self.assertEqual(set(self.rlc) - existing_keys, ADDED_KEYS)

    def check_merge_order(self, r4_first):
        ours, theirs = (self.r4_text, self.current_text) if r4_first else (self.current_text, self.r4_text)
        with tempfile.TemporaryDirectory(prefix="r3-config-merge-") as folder:
            paths = [Path(folder) / name for name in ("ours.json", "base.json", "theirs.json")]
            for path, contents in zip(paths, (ours, self.merge_base_text, theirs)):
                path.write_text(contents)
            result = subprocess.run(["git", "merge-file", "-p", *map(str, paths)],
                                    capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout[:1000])
        self.assertEqual(without_additions(result.stdout), self.r4_text)
        merged = json.loads(result.stdout)
        rlc = merged["layers"]["RLC"]
        for key in ADDED_KEYS:
            self.assertEqual(rlc[key], self.rlc[key])
        profiles = {p["id"]: p for p in rlc["valid_profiles"]}
        self.assertEqual(len(rlc["valid_profiles"]), len(EXPECTED))
        self.assertEqual(set(profiles), set(rlc["profile_bindings"]))
        for profile_id, profile in profiles.items():
            self.assertEqual(tuple(profile[k] for k in ("mode", "pdu_kind", "sn_bits")),
                             EXPECTED[profile_id][:3])
        # Preserve all R4 fields, text, priorities, roles, boundaries and MAC data.
        for key in ADDED_KEYS:
            del rlc[key]
        self.assertEqual(merged, json.loads(self.r4_text))

    def test_three_way_merge_r3_then_r4_preserves_every_r4_value(self):
        self.check_merge_order(r4_first=False)

    def test_three_way_merge_r4_then_r3_preserves_every_r4_value(self):
        self.check_merge_order(r4_first=True)

    def test_entrypoint_locations_in_pinned_source(self):
        if self.ocudu_source is None:
            self.skipTest("Use --ocudu-source for a pinned OCUDU checkout")
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.ocudu_source, text=True).strip()
        self.assertTrue(revision.startswith(self.rlc["source_revision"]), revision)
        for profile_id, binding in self.rlc["profile_bindings"].items():
            with self.subTest(profile=profile_id):
                filename, line = binding["source"].rsplit(":", 1)
                source_line = (self.ocudu_source / filename).read_text().splitlines()[int(line) - 1]
                self.assertIn(binding["entrypoint"], source_line)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", default=BASELINE)
    parser.add_argument("--r4-ref", default=R4_REF)
    parser.add_argument("--ocudu-source", type=Path)
    args = parser.parse_args()
    checks = ConfigEntryChecks
    checks.current_text = (ROOT / CONFIG_PATH).read_text()
    try:
        checks.baseline_text = git_text("show", args.base_ref + ":" + CONFIG_PATH)
        checks.r4_text = git_text("show", args.r4_ref + ":" + CONFIG_PATH)
        merge_base = git_text("merge-base", args.base_ref, args.r4_ref).strip()
        checks.merge_base_text = git_text("show", merge_base + ":" + CONFIG_PATH)
    except subprocess.CalledProcessError as exc:
        parser.error(f"Cannot read reviewed Git refs; make both commits available locally: {exc}")
    checks.config = json.loads(checks.current_text)
    checks.rlc = checks.config["layers"]["RLC"]
    checks.catalog = json.loads((ROOT / "schemas/rlc_pdu_schema.json").read_text())
    checks.ocudu_source = args.ocudu_source.resolve() if args.ocudu_source else None
    print(f"main baseline={args.base_ref}; R4={args.r4_ref}; merge base={merge_base}", flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(checks))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
