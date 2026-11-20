"""Boundary and provenance checks for raw-PDU / R2 TLV preparation."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("prepare_inputs.py")
SPEC = importlib.util.spec_from_file_location("prepare_inputs", SCRIPT)
prep = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prep)


class PrepareInputsTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.output = self.root / "prepared"

    def write(self, name, data):
        path = self.source / name
        path.write_bytes(data)
        return path

    def prepare(self, operation):
        result = prep.prepare(operation, self.source, self.output)
        saved = json.loads((self.output / "manifest.json").read_text())
        self.assertEqual(result, saved)
        self.assertTrue(saved["source_unchanged"])
        for item in saved["output_files"]:
            data = (self.output / item["path"]).read_bytes()
            self.assertEqual(prep.digest(data), item["sha256"])
            self.assertEqual(len(data), item["size"])
        # Every source occurrence maps to an existing output; no emitted input is orphaned.
        destinations = []
        for record in saved["records"]:
            if record["status"] == "excluded":
                self.assertNotIn("destination", record)
            elif operation == "wrap-um":
                destinations.append(record["destination"])
            else:
                events = record["sequence"]["events"]
                for event in events:
                    if event["kind"] == "pdu":
                        self.assertEqual(event["pdu_sha256"], event["destination"]["sha256"])
                        destinations.append(event["destination"])
                    else:
                        self.assertNotIn("destination", event)
        inventory = {item["path"]: item for item in saved["output_files"]}
        self.assertEqual({item["path"] for item in destinations}, set(inventory))
        self.assertEqual(len(destinations), saved["summary"]["pdu_occurrences"])
        self.assertEqual(len(saved["records"]), len(list(self.source.iterdir())))
        for destination in destinations:
            self.assertEqual(destination, inventory[destination["path"]])
        return saved

    def test_wrap_zero_255_and_256_without_truncation(self):
        inputs = {"empty arbitrary name": b"", "full-length": bytes(range(255)),
                  "too-long": bytes(range(256))}
        for name, data in inputs.items():
            self.write(name, data)
        manifest = self.prepare("wrap-um")
        by_name = {item["source"]["name"]: item for item in manifest["records"]}
        for name in ("empty arbitrary name", "full-length"):
            item = by_name[name]
            wrapped = (self.output / item["destination"]["path"]).read_bytes()
            # Compare the exact PR #71 framing independently of our decoder.
            self.assertEqual(wrapped, b"\x01" + bytes([len(inputs[name])]) + inputs[name] + b"\x02\x01\x32")
            decoded, pdus = prep.decode_sequence(wrapped)
            self.assertEqual(pdus, [(0, inputs[name])])
            self.assertEqual(decoded["event_count"], 2)
            self.assertEqual(decoded["applied_time_ms"], 50)
            self.assertEqual(decoded["ignored_tail_bytes"], 0)
        self.assertEqual(by_name["too-long"]["reason"], "pdu_exceeds_u8_length")
        self.assertNotIn("destination", by_name["too-long"])
        self.assertEqual(manifest["summary"]["unique_output_files"], 2)
        for name, data in inputs.items():
            self.assertEqual((self.source / name).read_bytes(), data)

    def test_metadata_excluded_and_audited(self):
        for name in ("README.md", "notes.MARKDOWN", "rEaDmE", ".hidden"):
            self.write(name, b"metadata")
        self.write("input.bin", b"\x40\x00a")
        manifest = self.prepare("wrap-um")
        self.assertEqual(manifest["summary"]["excluded_source_files"], 4)
        for item in manifest["records"]:
            if item["source"]["name"] != "input.bin":
                self.assertEqual(item["reason"], "metadata")
                self.assertEqual(item["source"]["sha256"], prep.digest(b"metadata"))

    def test_duplicate_wrapped_inputs_preserve_source_mappings(self):
        self.write("alpha", b"pdu")
        self.write("unrelated-name", b"pdu")
        manifest = self.prepare("wrap-um")
        self.assertEqual(manifest["summary"]["unique_output_files"], 1)
        self.assertEqual(manifest["summary"]["pdu_occurrences"], 2)
        self.assertEqual(manifest["records"][0]["destination"], manifest["records"][1]["destination"])

    def test_extract_type_fold_clamp_and_empty_pdu(self):
        # 0xff folds to PDU; 0xfe folds to TIME; final PDU's length is clamped.
        blob = b"\xff\x00\xfe\x02\x32\x99\x03\x05AB"
        self.write("sequence", blob)
        manifest = self.prepare("extract-um")
        seq = manifest["records"][0]["sequence"]
        self.assertEqual([item["kind"] for item in seq["events"]], ["pdu", "time", "pdu"])
        self.assertEqual(seq["applied_time_ms"], 50)
        self.assertEqual(seq["events"][1]["unused_content_bytes"], 1)
        self.assertTrue(seq["events"][2]["length_clamped"])
        outputs = {(self.output / item["path"]).read_bytes() for item in manifest["output_files"]}
        self.assertEqual(outputs, {b"", b"AB"})
        self.assertFalse(manifest["policy"]["timing_equivalent"])
        self.assertFalse(manifest["policy"]["sequence_equivalent"])

    def test_time_per_event_total_caps_and_empty_time(self):
        blob = b"\x02\x00" + b"\x02\x01\xff" * 5
        decoded, pdus = prep.decode_sequence(blob)
        self.assertFalse(pdus)
        self.assertEqual([e["applied_ms"] for e in decoded["events"]], [0, 100, 100, 100, 0, 0])
        self.assertEqual([e["requested_ms"] for e in decoded["events"]], [0, 255, 255, 255, 255, 255])
        self.assertEqual(decoded["applied_time_ms"], 300)

    def test_all_type_bytes_follow_low_bit_not_known_type_enum(self):
        for event_type in range(256):
            with self.subTest(event_type=event_type):
                decoded, pdus = prep.decode_sequence(bytes([event_type, 1, 37]))
                self.assertEqual(decoded["event_count"], 1)
                self.assertEqual(decoded["consumed_bytes"], 3)
                if event_type % 2:
                    self.assertEqual(pdus, [(0, b"\x25")])
                    self.assertEqual(decoded["applied_time_ms"], 0)
                else:
                    self.assertEqual(pdus, [])
                    self.assertEqual(decoded["applied_time_ms"], 37)

    def test_all_u8_lengths_use_available_bytes_without_padding(self):
        for declared in range(256):
            for available in (0, 1, 16, 255):
                with self.subTest(declared=declared, available=available):
                    decoded, pdus = prep.decode_sequence(bytes([1, declared]) + b"A" * available)
                    expected = min(declared, available)
                    self.assertEqual(pdus[0], (0, b"A" * expected))
                    self.assertEqual(decoded["events"][0]["content_length"], expected)
                    self.assertEqual(decoded["events"][0]["length_clamped"], declared > available)

    def test_time_limit_uses_partial_remaining_budget_then_still_parses_pdus(self):
        blob = b"\x02\x01\x3c" + b"\x02\x01\xff" * 4 + b"\x01\x01Z"
        decoded, pdus = prep.decode_sequence(blob)
        self.assertEqual([e["applied_ms"] for e in decoded["events"] if e["kind"] == "time"],
                         [60, 100, 100, 40, 0])
        self.assertEqual(decoded["applied_time_ms"], 300)
        self.assertEqual(pdus, [(5, b"Z")])

    def test_event_limit_and_trailing_header_are_not_parsed(self):
        decoded, pdus = prep.decode_sequence(b"\x01\x00" * 32 + b"\x01\x01Z")
        self.assertEqual(len(pdus), 32)
        self.assertEqual(decoded["stop_reason"], "event_limit")
        self.assertEqual(decoded["ignored_tail_bytes"], 3)
        lone, pdus = prep.decode_sequence(b"\x01")
        self.assertEqual(lone["stop_reason"], "incomplete_header")
        self.assertEqual(lone["ignored_tail_bytes"], 1)
        self.assertFalse(pdus)

    def test_extract_dedup_retains_each_event_and_time_schedule(self):
        self.write("first", b"\x01\x01A\x02\x01\x14\x01\x01A")
        self.write("second", b"\x01\x01A\x02\x01\x3c")
        manifest = self.prepare("extract-um")
        self.assertEqual(manifest["summary"]["pdu_occurrences"], 3)
        self.assertEqual(manifest["summary"]["unique_output_files"], 1)
        self.assertEqual(manifest["summary"]["source_schedule_time_ms"], 80)
        mapped = [e["destination"] for r in manifest["records"] for e in r["sequence"]["events"] if e["kind"] == "pdu"]
        self.assertEqual(len(mapped), 3)
        self.assertEqual(len({item["path"] for item in mapped}), 1)

    def test_time_events_consume_event_budget_and_only_observed_pdus_map(self):
        self.write("sequence", b"\x02\x00" * 31 + b"\x01\x01A\x01\x01B")
        self.write("duplicate", b"\x01\x01A")
        manifest = self.prepare("extract-um")
        self.assertEqual(manifest["summary"]["pdu_occurrences"], 2)
        self.assertEqual(manifest["summary"]["unique_output_files"], 1)
        record = next(r for r in manifest["records"] if r["source"]["name"] == "sequence")
        self.assertEqual(record["sequence"]["event_count"], 32)
        self.assertEqual(record["sequence"]["time_event_count"], 31)
        self.assertEqual(record["sequence"]["ignored_tail_bytes"], 3)
        destination = record["sequence"]["events"][31]["destination"]
        self.assertEqual((self.output / destination["path"]).read_bytes(), b"A")

    def test_time_only_or_empty_sequence_has_no_fabricated_pdu(self):
        self.write("empty", b"")
        self.write("time-only", b"\x02\x01\x32")
        manifest = self.prepare("extract-um")
        self.assertEqual(manifest["summary"]["unique_output_files"], 0)
        self.assertEqual(manifest["summary"]["pdu_occurrences"], 0)
        self.assertEqual(list((self.output / "corpus").iterdir()), [])

    def test_output_must_be_new_and_outside_input(self):
        self.write("pdu", b"data")
        for output in (self.source, self.source / "nested"):
            with self.assertRaises(prep.PreparationError):
                prep.prepare("wrap-um", self.source, output)
        self.output.mkdir()
        sentinel = self.output / "keep"
        sentinel.write_text("untouched")
        with self.assertRaises(prep.PreparationError):
            prep.prepare("wrap-um", self.source, self.output)
        self.assertEqual(sentinel.read_text(), "untouched")

    def test_symlink_and_subdirectory_rejected_before_output(self):
        self.write("pdu", b"data")
        link = self.source / "link"
        link.symlink_to(self.source / "pdu")
        with self.assertRaises(prep.PreparationError):
            self.prepare("wrap-um")
        self.assertFalse(self.output.exists())
        link.unlink()
        (self.source / "nested").mkdir()
        with self.assertRaises(prep.PreparationError):
            self.prepare("extract-um")
        self.assertFalse(self.output.exists())

    def test_cli_reports_summary_not_payload(self):
        self.write("pdu", b"DO_NOT_PRINT_PDU_BYTES")
        result = subprocess.run([sys.executable, "-B", str(SCRIPT), "wrap-um", "--input", str(self.source),
                                 "--output", str(self.output)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("DO_NOT_PRINT_PDU_BYTES", result.stdout + result.stderr)
        summary = json.loads(result.stdout)
        self.assertEqual(summary["status"], "complete")
        self.assertEqual(summary["unique_output_files"], 1)


if __name__ == "__main__":
    unittest.main()
