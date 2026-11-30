#!/usr/bin/env python3
"""Prepare immutable UM corpora for fixed-input deeper-harness comparisons.

wrap-um preserves each raw PDU as [01,u8_length,PDU][02,01,50].
extract-um decodes the R2 8bd313f sequence format and saves unique PDU contents.
The latter is a secondary, isolated-PDU diagnostic: event timing, ordering,
state accumulation and repeated-PDU multiplicity are not preserved on replay.
No fuzzer, source checkout, original corpus or team contract is changed here.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path


MAX_PDU_BYTES = 255
MAX_EVENTS = 32
MAX_TIME_PER_EVENT_MS = 100
MAX_SEQUENCE_TIME_MS = 300
SINGLETON_TIME_MS = 50


class PreparationError(ValueError):
    pass


def digest(data):
    return hashlib.sha256(data).hexdigest()


def is_metadata(path):
    return (path.name.startswith(".") or path.suffix.lower() in (".md", ".markdown")
            or path.name.lower() == "readme")


def read_corpus(directory):
    """Snapshot all files; rejected metadata still has an auditable hash."""
    result = []
    for path in sorted(directory.iterdir()):
        if path.is_symlink() or not path.is_file():
            raise PreparationError(f"input must contain regular files only: {path}")
        data = path.read_bytes()
        result.append(({"name": path.name, "size": len(data), "sha256": digest(data),
                        "metadata": is_metadata(path)}, data))
    if not result:
        raise PreparationError(f"input directory has no files: {directory}")
    return result


def decode_sequence(data):
    """Match the R2 8bd313f event loop, without constructing an RLC entity.

    Payload byte strings are returned separately from serializable event records.
    The implicit cleanup tick after entity destruction is not a TIME event.
    """
    events, pdus = [], []
    pos, time_spent = 0, 0
    while pos + 2 <= len(data) and len(events) < MAX_EVENTS:
        offset = pos
        event_type, declared = data[pos:pos + 2]
        pos += 2
        length = min(declared, len(data) - pos)
        content = data[pos:pos + length]
        event = {"index": len(events), "offset": offset, "type": event_type,
                 "declared_length": declared, "content_offset": pos,
                 "content_length": length, "length_clamped": length != declared}
        pos += length
        if event_type & 1:
            event.update(kind="pdu", pdu_sha256=digest(content))
            pdus.append((event["index"], content))
        else:
            requested = content[0] if content else 0
            applied = min(requested, MAX_TIME_PER_EVENT_MS, MAX_SEQUENCE_TIME_MS - time_spent)
            time_spent += applied
            event.update(kind="time", requested_ms=requested, applied_ms=applied,
                         cumulative_ms=time_spent, unused_content_bytes=max(0, length - 1))
        events.append(event)
    return {"events": events, "event_count": len(events), "pdu_event_count": len(pdus),
            "time_event_count": sum(event["kind"] == "time" for event in events),
            "applied_time_ms": time_spent, "consumed_bytes": pos,
            "ignored_tail_bytes": len(data) - pos,
            "stop_reason": ("event_limit" if len(events) == MAX_EVENTS and pos < len(data)
                            else "incomplete_header" if pos < len(data) else "end")}, pdus


def add_output(outputs, data):
    sha256 = digest(data)
    if sha256 in outputs and outputs[sha256] != data:
        raise PreparationError("SHA-256 collision between output inputs")
    outputs[sha256] = data
    return {"path": f"corpus/{sha256}.bin", "size": len(data), "sha256": sha256}


def prepare(operation, source, output):
    if operation not in ("wrap-um", "extract-um"):
        raise PreparationError(f"unknown operation: {operation}")
    source_arg, output_arg = Path(source), Path(output)
    if source_arg.is_symlink() or not source_arg.is_dir():
        raise PreparationError(f"input must be a regular directory: {source_arg}")
    # lexists also catches dangling output symlinks before resolve().
    if os.path.lexists(output_arg):
        raise PreparationError(f"output already exists: {output_arg}")
    source, output = source_arg.resolve(), output_arg.resolve()
    if output == source or source in output.parents:
        raise PreparationError("output must not be inside the source corpus")

    snapshot = read_corpus(source)
    outputs, records = {}, []
    total_pdus, total_time = 0, 0
    for info, data in snapshot:
        record = {"source": info}
        if info["metadata"]:
            record.update(status="excluded", reason="metadata")
        elif operation == "wrap-um":
            if len(data) > MAX_PDU_BYTES:
                record.update(status="excluded", reason="pdu_exceeds_u8_length",
                              maximum_pdu_bytes=MAX_PDU_BYTES)
            else:
                wrapped = bytes((1, len(data))) + data + bytes((2, 1, SINGLETON_TIME_MS))
                record.update(status="included", destination=add_output(outputs, wrapped),
                              pdu_event_count=1, time_event_count=1,
                              applied_time_ms=SINGLETON_TIME_MS, pdu_bytes_preserved=True)
                total_pdus += 1
                total_time += SINGLETON_TIME_MS
        else:
            decoded, pdus = decode_sequence(data)
            record.update(status="included", sequence=decoded)
            for event_index, pdu in pdus:
                decoded["events"][event_index]["destination"] = add_output(outputs, pdu)
            total_pdus += decoded["pdu_event_count"]
            total_time += decoded["applied_time_ms"]
        records.append(record)

    policy = {
        "framing": "[type:u8][length:u8][content:length]; type&1: 1=PDU, 0=TIME",
        "r2_harness_commit": "8bd313f",
        "maximum_events_per_sequence": MAX_EVENTS,
        "maximum_time_per_event_ms": MAX_TIME_PER_EVENT_MS,
        "maximum_sequence_time_ms": MAX_SEQUENCE_TIME_MS,
        "metadata_exclusion": "dotfiles, *.md, *.markdown, case-insensitive README",
        "output_deduplication": "identical bytes by SHA-256; every source occurrence remains in records",
        "empty_pdu": "preserved, including zero-byte output files for extract-um",
        "cleanup_tick": "the harness adds one tick after entity destruction; excluded from TIME totals",
    }
    if operation == "wrap-um":
        policy.update(comparison="primary: one raw UM SN12 PDU per sequence with fixed 50 ms",
                      byte_transformation="lossless wrapper only; >255-byte inputs explicitly excluded",
                      time_policy="one TIME event of 50 ms after each PDU, matching R1 single-PDU UM RX",
                      state_policy="one PDU per input; a fresh entity for every input")
    else:
        policy.update(comparison="secondary: original sequence versus isolated unique PDU contents",
                      byte_transformation="PDU contents only; type folding, length clamp and event limit match R2",
                      time_policy="original TIME events are recorded but not replayed; R1 UM RX applies 50 ms per isolated PDU",
                      state_policy="isolated replay resets entity per PDU; sequence order and cross-PDU state are lost",
                      multiplicity_policy="repeated PDU hashes are deduplicated; execution counts are not equivalent",
                      timing_equivalent=False, sequence_equivalent=False)
    manifest = {
        "schema_version": 1, "operation": operation, "status": "preparing",
        "tool_sha256": digest(Path(__file__).read_bytes()),
        "source_directory": str(source), "output_directory": str(output),
        "policy": policy, "records": records,
        "summary": {"source_files": len(snapshot),
                    "included_source_files": sum(r["status"] == "included" for r in records),
                    "excluded_source_files": sum(r["status"] == "excluded" for r in records),
                    "unique_output_files": len(outputs), "pdu_occurrences": total_pdus,
                    "source_schedule_time_ms": total_time},
        "output_files": [{"path": f"corpus/{key}.bin", "size": len(outputs[key]), "sha256": key}
                         for key in sorted(outputs)],
    }
    # Recheck the full inventory before making any output, including names and metadata.
    if snapshot != read_corpus(source):
        raise PreparationError("source corpus changed during preparation")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.mkdir()  # Exclusive: a concurrent task's output is never overwritten.
    manifest_path = output / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        (output / "corpus").mkdir()
        for key, data in sorted(outputs.items()):
            with (output / "corpus" / f"{key}.bin").open("xb") as stream:
                stream.write(data)
        if snapshot != read_corpus(source):
            raise PreparationError("source corpus changed while writing output")
        manifest.update(status="complete", source_unchanged=True)
    except Exception as exc:
        manifest.update(status="failed", error=str(exc))
        raise
    finally:
        manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="operation", required=True)
    for name in ("wrap-um", "extract-um"):
        command = subparsers.add_parser(name)
        command.add_argument("--input", required=True, type=Path)
        command.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        manifest = prepare(args.operation, args.input, args.output)
    except (OSError, PreparationError) as exc:
        parser.error(str(exc))
    print(json.dumps({"operation": args.operation, "status": manifest["status"],
                      "manifest": str(args.output.resolve() / "manifest.json"),
                      **manifest["summary"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
