#!/usr/bin/env python3
"""Check R3 config bindings and preservation of every non-RLC config byte.

The default baseline is main immediately after PR #12. Override --base-ref only
when intentionally reviewing this change against another approved baseline.
Use --ocudu-source to verify entrypoint source locations in a pinned checkout.
"""

import argparse
import copy
import json
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parents[3]
BASELINE = "7de2baa770cefec962cc797efd204ade2da10de3"
CONFIG_PATH = "schemas/config_schema.json"
EXPECTED = {
    "um6": ("UM", "data", 6, "rlc_um_data_sn6_fuzzer"),
    "um12": ("UM", "data", 12, "rlc_um_data_sn12_fuzzer"),
    "am_data12": ("AM", "data", 12, "rlc_am_data_sn12_fuzzer"),
    "am_data18": ("AM", "data", 18, "rlc_am_data_sn18_fuzzer"),
    "am_status12": ("AM", "status", 12, "rlc_am_status_sn12_fuzzer"),
    "am_status18": ("AM", "status", 18, "rlc_am_status_sn18_fuzzer"),
}


def outside_rlc(text):
    """Remove only the existing layers.RLC JSON value, preserving other bytes."""
    matches = list(re.finditer(r'^    "RLC": ', text, re.M))
    if len(matches) != 1:
        raise ValueError("Expected exactly one layers.RLC entry at its established indentation")
    start = matches[0].end()
    value, length = json.JSONDecoder().raw_decode(text[start:])
    if value != json.loads(text)["layers"]["RLC"]:
        raise ValueError("Matched RLC value does not equal layers.RLC")
    return text[:start], text[start + length:]


class ConfigEntryChecks(unittest.TestCase):
    def test_non_rlc_content_is_byte_for_byte_unchanged(self):
        self.assertEqual(outside_rlc(self.current_text), outside_rlc(self.baseline_text))
        current, baseline = copy.deepcopy(self.config), json.loads(self.baseline_text)
        del current["layers"]["RLC"]
        del baseline["layers"]["RLC"]
        self.assertEqual(current, baseline)

    def test_all_six_profiles_match_catalog_and_real_cmake_targets(self):
        profiles = self.rlc["profiles"]
        self.assertEqual(len(profiles), len(EXPECTED))
        self.assertEqual({p["id"] for p in profiles}, set(EXPECTED))
        catalog = {p["id"]: p for p in self.catalog["profiles"]}
        cmake = (ROOT / "harness/rlc/CMakeLists.txt").read_text()
        for profile in profiles:
            with self.subTest(profile=profile["id"]):
                self.assertEqual(tuple(profile[k] for k in ("mode", "pdu_kind", "sn_bits", "target")),
                                 EXPECTED[profile["id"]])
                for key in ("mode", "pdu_kind", "sn_bits", "entrypoint", "source"):
                    self.assertEqual(profile[key], catalog[profile["id"]][key])
                self.assertRegex(cmake, rf"r3_add_rlc_fuzzer\({profile['target']}\s+\S+\s+{profile['sn_bits']}\)")

    def test_catalog_reference_and_revision_are_consistent(self):
        self.assertEqual(self.rlc["field_catalog"], "schemas/rlc_pdu_schema.json")
        self.assertEqual(self.rlc["field_catalog_format_version"], self.catalog["format_version"])
        self.assertEqual(self.rlc["source_revision"], self.catalog["source_revision"])
        self.assertEqual(self.rlc["owner"], "R3")
        self.assertIn("D10", self.rlc["ownership_decision"])

    def test_config_is_external_and_standard_sn_options_are_retained(self):
        axes = self.rlc["config_axes"]
        self.assertEqual(set(axes), {"mode", "pdu_kind", "sn_bits"})
        self.assertEqual(axes["mode"]["values"], ["UM", "AM"])
        self.assertEqual(axes["pdu_kind"]["values"], ["data", "status"])
        self.assertEqual(axes["sn_bits"]["values_by_mode"], {"UM": [6, 12], "AM": [12, 18]})
        self.assertTrue(all(axis["source"] == "out_of_band" for axis in axes.values()))
        self.assertEqual(self.rlc["input_format"], "raw_rlc_pdu")
        self.assertEqual(self.rlc["injection"]["selector_prefix_bytes"], 0)
        self.assertEqual(self.rlc["injection"]["implementation"], "fixed_binary_per_profile")

    def test_wire_segmentation_and_poll_do_not_become_entity_state(self):
        fields = {field["name"]: field for field in self.rlc["fields"]}
        self.assertEqual(set(fields), {"SI", "P"})
        self.assertEqual(fields["SI"]["values"], self.catalog["si_values"])
        self.assertEqual(fields["SI"]["bit_width"], 2)
        self.assertEqual(set(fields["SI"]["applies_to"]), {"um6", "um12", "am_data12", "am_data18"})
        self.assertEqual(fields["P"]["applies_to"], ["am_data12", "am_data18"])
        self.assertEqual(fields["P"]["values"], [0, 1])
        self.assertTrue(all(field["location"] == "wire" for field in fields.values()))
        self.assertNotIn("reassembling", fields["SI"]["values"].values())
        self.assertEqual(self.rlc["entity_state"]["scope"], "out_of_scope_for_parser_harness")
        self.assertIn("reassembling", self.rlc["entity_state"]["examples"])

    def test_entrypoint_locations_in_pinned_source(self):
        if self.ocudu_source is None:
            self.skipTest("Use --ocudu-source for a pinned OCUDU checkout")
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.ocudu_source, text=True).strip()
        self.assertTrue(revision.startswith(self.rlc["source_revision"]), revision)
        for profile in self.rlc["profiles"]:
            with self.subTest(profile=profile["id"]):
                filename, line = profile["source"].rsplit(":", 1)
                source_line = (self.ocudu_source / filename).read_text().splitlines()[int(line) - 1]
                self.assertIn(profile["entrypoint"], source_line)
        self.assertIn("lib/rlc/rlc_am_pdu.h:175", self.rlc["entry_point_confirmed"]["AM_data"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-ref", default=BASELINE)
    parser.add_argument("--ocudu-source", type=Path)
    args = parser.parse_args()
    ConfigEntryChecks.current_text = (ROOT / CONFIG_PATH).read_text()
    ConfigEntryChecks.baseline_text = subprocess.check_output(
        ["git", "show", args.base_ref + ":" + CONFIG_PATH], cwd=ROOT, text=True)
    ConfigEntryChecks.config = json.loads(ConfigEntryChecks.current_text)
    ConfigEntryChecks.rlc = ConfigEntryChecks.config["layers"]["RLC"]
    ConfigEntryChecks.catalog = json.loads((ROOT / "schemas/rlc_pdu_schema.json").read_text())
    ConfigEntryChecks.ocudu_source = args.ocudu_source.resolve() if args.ocudu_source else None
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(ConfigEntryChecks))
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
