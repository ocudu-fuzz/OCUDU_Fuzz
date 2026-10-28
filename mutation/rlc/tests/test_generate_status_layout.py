import copy
import json
from pathlib import Path
import sys
import unittest

RLC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RLC))
from generate_status_layout import generate


class StatusGeneratorTest(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads((RLC.parents[1] / "schemas/rlc_pdu_schema.json").read_text())

    def status(self, bits=12):
        return next(p for p in self.catalog["profiles"] if p["id"] == f"am_status{bits}")

    def test_two_profiles_and_eight_nack_layouts(self):
        text = generate(self.catalog)
        self.assertIn("header_layout headers[2]", text)
        self.assertIn("nack_layout nacks[2][4]", text)
        self.assertIn("{3, {0, 1}, {1, 3}, {4, 12}, {16, 1}, {17, 7}}", text)
        self.assertIn("{3, {0, 1}, {1, 3}, {4, 18}, {22, 1}, {23, 1}}", text)
        self.assertIn("{48, 8}", text)  # 12-bit E2/E3 NACK range.
        self.assertIn("{56, 8}", text)  # 18-bit E2/E3 NACK range.

    def test_output_is_deterministic_for_catalog_order(self):
        expected = generate(self.catalog)
        self.catalog["profiles"].reverse()
        for profile in self.catalog["profiles"]:
            if "nacks" in profile:
                profile["nacks"]["variants"].reverse()
        self.assertEqual(generate(self.catalog), expected)

    def test_type_checks(self):
        original = copy.deepcopy(self.catalog)
        for member, value in (("sn_bits", "12"), ("header_bytes", True)):
            with self.subTest(member=member):
                self.catalog = copy.deepcopy(original)
                self.status()[member] = value
                with self.assertRaises(ValueError):
                    generate(self.catalog)
        self.catalog = copy.deepcopy(original)
        self.catalog["format_version"] = True
        with self.assertRaises(ValueError):
            generate(self.catalog)

    def test_duplicate_and_missing_variants(self):
        self.status()["nacks"]["variants"][1] = copy.deepcopy(self.status()["nacks"]["variants"][0])
        with self.assertRaises(ValueError):
            generate(self.catalog)

    def test_duplicate_fields(self):
        self.status(18)["fields"][1]["name"] = "D/C"
        with self.assertRaises(ValueError):
            generate(self.catalog)

    def test_complete_but_unsupported_mapping(self):
        fields = {f["name"]: f for f in self.status()["fields"]}
        fields["ACK_SN"].update(bit_width=11, maximum=2047)
        fields["E1"]["bit_offset"] = 15
        fields["R"].update(bit_offset=16, bit_width=8)
        with self.assertRaisesRegex(ValueError, "unsupported wire mapping"):
            generate(self.catalog)

    def test_full_integer_ranges_required(self):
        fields = {f["name"]: f for f in self.status()["nacks"]["variants"][3]["fields"]}
        fields["SOend"]["maximum"] = 255
        with self.assertRaisesRegex(ValueError, "full unsigned range"):
            generate(self.catalog)

    def test_status_nominal_control_values(self):
        fields = {f["name"]: f for f in self.status()["fields"]}
        fields["CPT"]["value"] = 1
        with self.assertRaisesRegex(ValueError, "nominal value 0"):
            generate(self.catalog)

    def test_status_may_not_declare_tail_or_change_chain_origin(self):
        self.status()["trailing_data_field"] = True
        with self.assertRaises(ValueError):
            generate(self.catalog)


if __name__ == "__main__":
    unittest.main()
