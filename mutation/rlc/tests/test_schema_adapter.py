"""Check the RLC handoff format independently of any future runtime loader."""

import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ADAPTER = Path(__file__).resolve().parents[1] / "schema_adapter.py"
spec = importlib.util.spec_from_file_location("rlc_schema_adapter", ADAPTER)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
CATALOG = json.loads(adapter.DEFAULT_CATALOG.read_text())


def layouts(view):
    return {(p["id"], layout["id"]): layout for p in view["profiles"] for layout in p["layouts"]}


def field(layout, name, key="name"):
    return next(f for f in layout["fields"] if f[key] == name)


def read_wire(hex_bytes, layout):
    data = bytes.fromhex(hex_bytes)
    value = int.from_bytes(data, "big")
    return {f["name"]: (value >> (len(data) * 8 - f["bit_offset"] - f["bit_width"])) &
            ((1 << f["bit_width"]) - 1) for f in layout["fields"]}


class SchemaAdapterTests(unittest.TestCase):
    def test_all_profiles_layouts_and_fields_are_exported(self):
        view = adapter.export_catalog(CATALOG)
        self.assertEqual(len(view["profiles"]), 6)
        all_layouts = layouts(view)
        self.assertEqual(len(all_layouts), 26)
        self.assertEqual(sum(len(v["fields"]) for v in all_layouts.values()), 125)
        self.assertEqual({f["kind"] for v in all_layouts.values() for f in v["fields"]},
                         {"uint", "enum", "flag", "reserved"})
        for profile in view["profiles"]:
            self.assertEqual(set(profile["config"]), {"mode", "pdu_kind", "sn_bits"})
            for layout in profile["layouts"]:
                for row in layout["fields"]:
                    self.assertTrue(adapter.FIELD_KEYS <= row.keys())
                    self.assertTrue(row.keys() <= adapter.FIELD_KEYS | {"constraint"})
                    for key in ("bit_offset", "bit_width", "priority"):
                        self.assertIs(type(row[key]), int)
                    if "constraint" in row:
                        self.assertIsInstance(row["constraint"], str)
                        self.assertIsInstance(json.loads(row["constraint"]), dict)

    def test_name_and_id_consumers_receive_identical_scalar_records(self):
        by_name = layouts(json.loads(adapter.serialize(adapter.export_catalog(CATALOG))))
        by_id = layouts(json.loads(adapter.serialize(adapter.export_catalog(CATALOG, "id"))))
        for lid, layout in by_name.items():
            for canonical, legacy in zip(layout["fields"], by_id[lid]["fields"]):
                self.assertNotIn("id", canonical)
                self.assertNotIn("name", legacy)
                record = dict(legacy)
                record["name"] = record.pop("id")
                self.assertEqual(canonical, record)

    def test_independent_data_coordinates_and_wire_values(self):
        ls = layouts(adapter.export_catalog(CATALOG))
        self.assertEqual({f["name"] for f in ls["um6", "si_0"]["fields"]}, {"SI", "R"})
        self.assertEqual((field(ls["um12", "si_2"], "SN")["bit_offset"],
                          field(ls["um12", "si_2"], "SN")["bit_width"]), (4, 12))
        self.assertEqual(read_wire("8abc1234", ls["um12", "si_2"]),
                         {"SI": 2, "R": 0, "SN": 2748, "SO": 4660})
        self.assertEqual(read_wire("b3ffff1234", ls["am_data18", "si_3"]),
                         {"D/C": 1, "P": 0, "SI": 3, "R": 0, "SN": 262143, "SO": 4660})

    def test_independent_status_coordinates_and_wire_values(self):
        ls = layouts(adapter.export_catalog(CATALOG))
        self.assertEqual(read_wire("0ffffe", ls["am_status18", "header"]),
                         {"D/C": 0, "CPT": 0, "ACK_SN": 262143, "E1": 1, "R": 0})
        nack = ls["am_status18", "nack_e2_1_e3_1"]
        self.assertEqual((field(nack, "SOstart")["bit_offset"], field(nack, "SOend")["bit_offset"],
                          field(nack, "NACK_range")["bit_offset"]), (24, 40, 56))
        self.assertEqual(read_wire("0000581234ffff02", nack),
                         {"NACK_SN": 1, "E1": 0, "E2": 1, "E3": 1, "R": 0,
                          "SOstart": 4660, "SOend": 65535, "NACK_range": 2})

    def test_chain_is_separate_and_all_relative_layouts_are_reachable(self):
        view = adapter.export_catalog(CATALOG)
        chains = 0
        for profile in view["profiles"]:
            ls = {l["id"]: l for l in profile["layouts"]}
            for structure in profile["structures"]:
                chains += 1
                self.assertEqual(structure["kind"], "chain")
                self.assertNotIn("bit_width", structure)
                self.assertEqual(structure["first_offset_bytes"], 3)
                self.assertEqual(structure["first_present_when"], {"E1": 1})
                self.assertEqual(structure["next_present_when"], {"E1": 1})
                self.assertEqual(set(structure["layouts"]), set(ls) - {"header"})
                self.assertEqual(ls["header"]["offset_origin"], "pdu_start")
                for lid in structure["layouts"]:
                    self.assertEqual(ls[lid]["offset_origin"], "current_nack_start")
        self.assertEqual(chains, 2)

    def test_export_is_deterministic_and_does_not_mutate_source(self):
        source = copy.deepcopy(CATALOG)
        first = adapter.serialize(adapter.export_catalog(source))
        source["profiles"].reverse()
        for profile in source["profiles"]:
            for variants in (profile.get("variants", []), profile.get("nacks", {}).get("variants", [])):
                variants.reverse()
        self.assertEqual(first, adapter.serialize(adapter.export_catalog(source)))
        original = copy.deepcopy(CATALOG)
        for key in ("name", "id"):
            adapter.export_catalog(original, key)
        self.assertEqual(original, CATALOG)

    def test_priority_policy(self):
        for layout in layouts(adapter.export_catalog(CATALOG)).values():
            for row in layout["fields"]:
                expected = 1 if row["name"] == "P" else 2 if row["name"] in ("D/C", "CPT", "R") else 3
                self.assertEqual(row["priority"], expected)

    def test_rejects_bad_scalar_types_ranges_and_missing_members(self):
        changes = [("priority", True), ("priority", "3"), ("priority", 0),
                   ("bit_offset", -1), ("bit_offset", True), ("bit_width", 0),
                   ("bit_width", 2.0), ("bit_width", 9), ("kind", "chain"),
                   ("kind", "flag"), ("name", ""), ("value", 4), ("value", True),
                   ("minimum", 3), ("unexpected", 0)]
        for key, value in changes:
            with self.subTest(key=key, value=value):
                bad = copy.deepcopy(CATALOG)
                row = bad["profiles"][0]["variants"][0]["fields"][0]
                row[key] = value
                if key == "minimum":
                    row["maximum"] = 2
                with self.assertRaises(ValueError):
                    adapter.export_catalog(bad)
        for key in adapter.FIELD_KEYS:
            with self.subTest(missing=key):
                bad = copy.deepcopy(CATALOG)
                del bad["profiles"][0]["variants"][0]["fields"][0][key]
                with self.assertRaises(ValueError):
                    adapter.export_catalog(bad)

    def test_rejects_overlaps_gaps_and_duplicate_names(self):
        for key, value in (("bit_offset", 1), ("bit_offset", 3), ("bit_width", 5), ("name", "SI")):
            with self.subTest(key=key, value=value):
                bad = copy.deepcopy(CATALOG)
                bad["profiles"][0]["variants"][0]["fields"][1][key] = value
                with self.assertRaises(ValueError):
                    adapter.export_catalog(bad)

    def test_rejects_inconsistent_profiles_selectors_and_chain_metadata(self):
        def invalid(change):
            bad = copy.deepcopy(CATALOG)
            change(bad)
            with self.assertRaises(ValueError):
                adapter.export_catalog(bad)
        invalid(lambda x: x["profiles"].pop())
        invalid(lambda x: x["profiles"][0].update(sn_bits=12))
        invalid(lambda x: x["profiles"][0]["variants"].pop())
        invalid(lambda x: x["profiles"][0]["variants"][0].update(select={"SI": 1}))
        invalid(lambda x: x["profiles"][0]["variants"][0].update(select={"SI": False}))
        invalid(lambda x: x["profiles"][0]["variants"][0].update(payload_offset_bytes=2))
        invalid(lambda x: x["profiles"][4]["nacks"].update(offset_origin="pdu_start"))
        invalid(lambda x: x["profiles"][4]["nacks"].update(first_offset_bytes=4))
        invalid(lambda x: x["profiles"][4]["nacks"].update(next_present_when={"E1": True}))
        invalid(lambda x: x["profiles"][4]["nacks"]["variants"][0].update(select={"E2": 2, "E3": 0}))
        invalid(lambda x: x["encoding"].update(bit_numbering="LSB0"))
        invalid(lambda x: x["config_contract"].update(out_of_band=[]))

    def test_cli_exports_both_formats_and_round_trips_json(self):
        with tempfile.TemporaryDirectory() as folder:
            for key in ("name", "id"):
                path = Path(folder) / (key + ".json")
                result = subprocess.run([sys.executable, str(ADAPTER), "--field-key", key, "--output", str(path)],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(path.read_text()), adapter.export_catalog(CATALOG, key))

    def test_cli_rejects_bad_input_without_overwriting_output_or_source(self):
        with tempfile.TemporaryDirectory() as folder:
            source, output = Path(folder) / "bad.json", Path(folder) / "out.json"
            bad = copy.deepcopy(CATALOG)
            bad["profiles"][0]["variants"][0]["fields"][0]["priority"] = "3"
            source.write_text(json.dumps(bad))
            output.write_text("existing output")
            command = [sys.executable, str(ADAPTER), "--catalog", str(source), "--output", str(output)]
            result = subprocess.run(command, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertIn("priority", result.stderr)
            self.assertEqual(output.read_text(), "existing output")
            source.write_text(json.dumps(CATALOG))
            result = subprocess.run(command[:-1] + [str(source)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(source.read_text()), CATALOG)

    def test_cli_cannot_overwrite_source_through_a_hardlink_or_symlink(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source.json"
            source.write_text(json.dumps(CATALOG))
            for kind in ("hard", "symbolic"):
                with self.subTest(kind=kind):
                    output = Path(folder) / (kind + ".json")
                    if kind == "hard":
                        os.link(source, output)
                    else:
                        output.symlink_to(source)
                    result = subprocess.run([sys.executable, str(ADAPTER), "--catalog", str(source),
                                             "--output", str(output)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("cannot overwrite source", result.stderr)
                    self.assertEqual(json.loads(source.read_text()), CATALOG)


if __name__ == "__main__":
    unittest.main(verbosity=2)
