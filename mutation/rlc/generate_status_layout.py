#!/usr/bin/env python3
"""Generate fixed STATUS12/18 wire layouts from the validated RLC catalog."""
import argparse
import json
from pathlib import Path

from schema_adapter import export_catalog


def expected_fields(bits, e2=None, e3=None):
    if e2 is None:
        return 3, {"D/C": (0, 1, "enum"), "CPT": (1, 3, "enum"),
                   "ACK_SN": (4, bits, "uint"), "E1": (4 + bits, 1, "flag"),
                   "R": (5 + bits, 19 - bits, "reserved")}
    base = 2 if bits == 12 else 3
    fields = {"NACK_SN": (0, bits, "uint"), "E1": (bits, 1, "flag"),
              "E2": (bits + 1, 1, "flag"), "E3": (bits + 2, 1, "flag"),
              "R": (bits + 3, base * 8 - bits - 3, "reserved")}
    if e2:
        fields.update({"SOstart": (base * 8, 16, "uint"), "SOend": (base * 8 + 16, 16, "uint")})
    if e3:
        fields["NACK_range"] = ((base + 4 * e2) * 8, 8, "uint")
    return base + 4 * e2 + e3, fields


def generate(catalog):
    if not isinstance(catalog, dict) or type(catalog.get("format_version")) is not int:
        raise ValueError("catalog must have an integer format_version")
    try:
        validated = export_catalog(catalog)
    except (KeyError, TypeError, AttributeError) as exc:
        raise ValueError(f"malformed STATUS catalog: {exc}") from exc
    profiles = {p["id"]: p for p in validated["profiles"]}
    headers, chains = [], []
    for bits in (12, 18):
        layouts = profiles[f"am_status{bits}"]["layouts"]
        header = next(v for v in layouts if v["id"] == "header")
        variants = [header] + [next(v for v in layouts if v["select"] == {"E2": e2, "E3": e3})
                               for e2 in range(2) for e3 in range(2)]
        rows = []
        for i, layout in enumerate(variants):
            length, expected = expected_fields(bits) if i == 0 else expected_fields(bits, (i - 1) // 2, (i - 1) % 2)
            fields = {f["name"]: f for f in layout["fields"]}
            actual = {name: (f["bit_offset"], f["bit_width"], f["kind"]) for name, f in fields.items()}
            if actual != expected or layout["byte_length"] != length:
                raise ValueError(f"STATUS{bits}/{layout['id']}: unsupported wire mapping")
            for name, field in fields.items():
                constraint = json.loads(field.get("constraint", "{}"))
                if field["kind"] == "uint" and (constraint.get("minimum") != 0 or
                        constraint.get("maximum") != (1 << field["bit_width"]) - 1):
                    raise ValueError(f"{name}: expected full unsigned range")
                if name in ("D/C", "CPT") and constraint.get("value") != 0:
                    raise ValueError(f"{name}: expected STATUS nominal value 0")
                if name == "R" and constraint.get("transmit_value") != 0:
                    raise ValueError("reserved: expected transmit value 0")
            order = ("D/C", "CPT", "ACK_SN", "E1", "R") if i == 0 else (
                "NACK_SN", "E1", "E2", "E3", "R", "SOstart", "SOend", "NACK_range")
            refs = ["{%d, %d}" % (fields[n]["bit_offset"], fields[n]["bit_width"]) if n in fields else "{0, 0}" for n in order]
            rows.append("{%d, %s}" % (length, ", ".join(refs)))
        headers.append("  " + rows[0])
        chains.append("  {" + ",\n   ".join(rows[1:]) + "}")
    return """// Generated from schemas/rlc_pdu_schema.json. Do not edit.
#pragma once
#include <cstddef>
namespace r3_rlc::status::detail {
struct field { unsigned offset, width; };
struct header_layout { size_t bytes; field dc, cpt, ack, e1, reserved; };
struct nack_layout { size_t bytes; field sn, e1, e2, e3, reserved, so_start, so_end, range; };
inline constexpr header_layout headers[2] = {
""" + ",\n".join(headers) + "\n};\ninline constexpr nack_layout nacks[2][4] = {\n" + ",\n".join(chains) + "\n};\n}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("catalog", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.catalog.resolve() == args.output.resolve():
        parser.error("output must not overwrite the catalog")
    result = generate(json.loads(args.catalog.read_text()))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(result)


if __name__ == "__main__":
    main()
