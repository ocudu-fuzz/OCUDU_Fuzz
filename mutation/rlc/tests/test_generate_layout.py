"""Validate the build-time table boundary; no OCUDU parser dependency."""

import copy
import json
from pathlib import Path
import sys
import unittest

RLC_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RLC_DIR))
from generate_layout import generate
from schema_adapter import export_catalog

CATALOG = json.loads((RLC_DIR.parents[1] / "schemas/rlc_pdu_schema.json").read_text())


def profile(catalog, name="um12"):
    return next(p for p in catalog["profiles"] if p["id"] == name)


def variant(catalog, name="um12", si=3):
    return next(v for v in profile(catalog, name)["variants"] if v["select"]["SI"] == si)


def field(catalog, name="SN", pid="um12", si=3):
    return next(f for f in variant(catalog, pid, si)["fields"] if f["name"] == name)


class GenerateLayoutTests(unittest.TestCase):
    def test_four_profiles_sixteen_layouts_and_independent_reserved_masks(self):
        source = copy.deepcopy(CATALOG)
        generated = generate(source)
        self.assertEqual(source, CATALOG)
        self.assertEqual(generated.count(" { // "), 4)
        self.assertEqual(generated.count("  {"), 16)
        self.assertNotIn("am_status", generated)
        # Independent expected bytes/ranges for full UM, segmented UM12, AM18.
        self.assertIn("{1, {0, 2}, {0, 0}, {0, 0}, {0, 0}, {0, 0}, 0x3f}", generated)
        self.assertIn("{4, {0, 2}, {4, 12}, {16, 16}, {0, 0}, {0, 0}, 0x30}", generated)
        self.assertIn("{5, {2, 2}, {6, 18}, {24, 16}, {0, 1}, {1, 1}, 0x0c}", generated)

    def test_source_order_does_not_change_cpp(self):
        source = copy.deepcopy(CATALOG)
        source["profiles"].reverse()
        for p in source["profiles"]:
            for variants in (p.get("variants", []), p.get("nacks", {}).get("variants", [])):
                variants.reverse()
                for v in variants:
                    v["fields"].reverse()
            if "fields" in p:
                p["fields"].reverse()
        self.assertEqual(generate(source), generate(CATALOG))

    def test_duplicate_ids_selectors_and_fields_fail_before_table_conversion(self):
        for component in ("profile", "variant", "field"):
            with self.subTest(component=component):
                source = copy.deepcopy(CATALOG)
                if component == "profile":
                    source["profiles"][-1] = copy.deepcopy(source["profiles"][0])
                elif component == "variant":
                    variants = profile(source)["variants"]
                    variants[-1] = copy.deepcopy(variants[0])
                else:
                    fields = variant(source)["fields"]
                    fields.append(copy.deepcopy(fields[0]))
                with self.assertRaises(ValueError):
                    generate(source)

    def test_bad_root_and_container_types_are_rejected(self):
        for source in (None, [], True, {}, {**CATALOG, "profiles": {}},
                       {**CATALOG, "profiles": [None] * 6},
                       {**CATALOG, "encoding": None}, {**CATALOG, "format_version": True}):
            with self.subTest(source=type(source).__name__):
                with self.assertRaises(ValueError):
                    generate(source)

    def test_scalar_types_offsets_and_widths_are_checked(self):
        changes = (("bit_offset", -1), ("bit_offset", 4.0), ("bit_offset", True),
                   ("bit_width", 0), ("bit_width", "12"), ("bit_width", 33),
                   ("priority", False), ("maximum", 4096), ("kind", []))
        for key, value in changes:
            with self.subTest(key=key, value=value):
                source = copy.deepcopy(CATALOG)
                field(source)[key] = value
                with self.assertRaises(ValueError):
                    generate(source)

    def test_overlap_gap_bad_payload_offset_and_selector_are_rejected(self):
        for change in ("overlap", "gap", "payload", "selector", "header_type"):
            with self.subTest(change=change):
                source = copy.deepcopy(CATALOG)
                v = variant(source)
                if change in ("overlap", "gap"):
                    field(source, "SO")["bit_offset"] += -1 if change == "overlap" else 1
                elif change == "payload":
                    v["payload_offset_bytes"] -= 1
                elif change == "selector":
                    v["select"]["SI"] = True
                else:
                    v["header_bytes"] = float(v["header_bytes"])
                with self.assertRaises(ValueError):
                    generate(source)

    def test_semantically_wrong_but_structurally_valid_mappings_are_rejected(self):
        # These still pass the general loader-view validation. The mutator must
        # reject mappings it cannot interpret, rather than trusting field names.
        for change in ("sn_so_swap", "dc_poll_swap", "si_reserved_swap", "kind",
                       "sn_range", "missing_si_value", "wrong_dc", "bootstrap"):
            with self.subTest(change=change):
                source = copy.deepcopy(CATALOG)
                if change == "sn_so_swap":
                    sn, so = field(source), field(source, "SO")
                    sn["name"], so["name"] = so["name"], sn["name"]
                elif change == "dc_poll_swap":
                    dc, poll = field(source, "D/C", "am_data12"), field(source, "P", "am_data12")
                    dc["bit_offset"], poll["bit_offset"] = poll["bit_offset"], dc["bit_offset"]
                elif change == "si_reserved_swap":
                    field(source, "SI", "um6", 0)["bit_offset"] = 6
                    field(source, "R", "um6", 0)["bit_offset"] = 0
                elif change == "kind":
                    field(source, "P", "am_data12")["kind"] = "enum"
                elif change == "sn_range":
                    field(source)["minimum"] = 1
                elif change == "missing_si_value":
                    del field(source, "SI")["value"]
                elif change == "wrong_dc":
                    field(source, "D/C", "am_data12")["value"] = 0
                else:
                    profile(source)["minimum_payload_bytes"] = 2
                export_catalog(source)
                with self.assertRaises(ValueError):
                    generate(source)


if __name__ == "__main__":
    unittest.main()
