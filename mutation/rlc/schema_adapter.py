#!/usr/bin/env python3
"""Export the R3 wire catalog to a validated, deterministic loader input view.

This is a build-time RLC data adapter, not the R2 runtime loader or a resolver.
NACK offsets remain relative to the current NACK; structures describe traversal.
"""

import argparse
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CATALOG = ROOT / "schemas/rlc_pdu_schema.json"
PROFILES = {
    "um6": ("UM", "data", 6), "um12": ("UM", "data", 12),
    "am_data12": ("AM", "data", 12), "am_data18": ("AM", "data", 18),
    "am_status12": ("AM", "status", 12), "am_status18": ("AM", "status", 18),
}
KINDS = {"uint", "enum", "flag", "reserved"}
FIELD_KEYS = {"name", "bit_offset", "bit_width", "kind", "priority"}
CONSTRAINT_KEYS = {"value", "minimum", "maximum", "transmit_value", "receiver_rule"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def integer(value, label, minimum=0):
    require(type(value) is int and value >= minimum, f"{label}: expected integer >= {minimum}")
    return value


def fields_view(fields, byte_length, field_key):
    require(isinstance(fields, list) and fields, "fields: expected nonempty list")
    integer(byte_length, "byte length", 1)
    result, names, spans = [], set(), []
    for field in fields:
        require(isinstance(field, dict) and FIELD_KEYS <= field.keys(), "missing required field member")
        require(field.keys() <= FIELD_KEYS | CONSTRAINT_KEYS, "unknown field member")
        name = field["name"]
        require(isinstance(name, str) and name and name not in names, "empty or duplicate field name")
        names.add(name)
        offset = integer(field["bit_offset"], name + ".bit_offset")
        width = integer(field["bit_width"], name + ".bit_width", 1)
        priority = integer(field["priority"], name + ".priority", 1)
        require(field["kind"] in KINDS, name + ": unsupported scalar kind")
        require(field["kind"] != "flag" or width == 1, name + ": flag must be one bit")
        require(offset + width <= byte_length * 8, name + ": field extends beyond layout")
        spans.append((offset, offset + width))
        constraints = {key: field[key] for key in CONSTRAINT_KEYS if key in field}
        for key in ("value", "minimum", "maximum", "transmit_value"):
            if key in constraints:
                value = integer(constraints[key], name + "." + key)
                require(value.bit_length() <= width, name + ": constraint exceeds field width")
        require(constraints.get("minimum", 0) <= constraints.get("maximum", (1 << width) - 1),
                name + ": inverted constraint range")
        if "receiver_rule" in constraints:
            require(isinstance(constraints["receiver_rule"], str), name + ": receiver_rule must be a string")
        item = {field_key: name, "bit_offset": offset, "bit_width": width,
                "kind": field["kind"], "priority": priority}
        if constraints:
            # #34 declares optional constraint as a string, not a nested object.
            item["constraint"] = json.dumps(constraints, sort_keys=True, separators=(",", ":"))
        result.append(item)
    cursor = 0
    for start, end in sorted(spans):
        require(start == cursor, "overlapping fields or unrepresented header bits")
        cursor = end
    require(cursor == byte_length * 8, "unrepresented trailing header bits")
    return result


def selections(variants, expected):
    require(isinstance(variants, list), "variants must be a list")
    seen = set()
    for variant in variants:
        require(isinstance(variant, dict) and isinstance(variant.get("select"), dict), "missing selector")
        select = variant["select"]
        require(all(type(v) is int for v in select.values()), "selector values must be integers")
        key = tuple(sorted(select.items()))
        require(key in expected and key not in seen, "unknown or duplicate selector")
        seen.add(key)
    require(seen == expected, "missing selector variant")


def export_catalog(catalog, field_key="name"):
    require(field_key in ("name", "id"), "field_key must be name or id")
    require(catalog.get("format") == "r3-rlc-field-catalog" and catalog.get("format_version") == 1,
            "unsupported catalog format")
    require(catalog["encoding"]["bit_numbering"] == "MSB0" and
            catalog["encoding"]["byte_order"] == "network", "unsupported bit encoding")
    require(catalog["config_contract"]["out_of_band"] == ["mode", "pdu_kind", "sn_bits"],
            "configuration must stay out of band")
    profiles = catalog["profiles"]
    require(isinstance(profiles, list), "profiles must be a list")
    require(len(profiles) == len(PROFILES) and {p["id"] for p in profiles} == set(PROFILES),
            "expected the six RLC profiles exactly once")
    output = {"format": "r3-rlc-loader-view", "format_version": 1,
              "source_revision": catalog["source_revision"], "bit_numbering": "MSB0",
              "byte_order": "network", "field_key": field_key, "profiles": []}
    for profile in sorted(profiles, key=lambda p: p["id"]):
        pid = profile["id"]
        require(type(profile["sn_bits"]) is int and
                tuple(profile[k] for k in ("mode", "pdu_kind", "sn_bits")) == PROFILES[pid],
                pid + ": inconsistent configuration")
        entry = {"id": pid, "config": {k: profile[k] for k in ("mode", "pdu_kind", "sn_bits")},
                 "layouts": [], "structures": []}

        def add_layout(layout_id, select, length, fields, origin="pdu_start", **extra):
            rows = fields_view(fields, length, field_key)
            by_name = {f[field_key]: f for f in rows}
            for name, value in select.items():
                require(name in by_name, "selector has no matching wire field")
                field = by_name[name]
                require(value.bit_length() <= field["bit_width"], "selector exceeds wire width")
                constraints = json.loads(field.get("constraint", "{}"))
                require("value" not in constraints or constraints["value"] == value,
                        "selector contradicts nominal field value")
            entry["layouts"].append({"id": layout_id, "select": select.copy(), "byte_length": length,
                                     "offset_origin": origin, "fields": rows, **extra})

        if profile["pdu_kind"] == "data":
            selections(profile["variants"], {(("SI", si),) for si in range(4)})
            payload_minimum = integer(profile["minimum_payload_bytes"], "minimum_payload_bytes")
            for variant in sorted(profile["variants"], key=lambda v: v["select"]["SI"]):
                require(type(variant["payload_offset_bytes"]) is int and
                        variant["payload_offset_bytes"] == variant["header_bytes"], "wrong payload offset")
                add_layout("si_" + str(variant["select"]["SI"]), variant["select"],
                           variant["header_bytes"], variant["fields"],
                           payload_offset_bytes=variant["payload_offset_bytes"])
            entry["nominal_seed_minimum_payload_bytes"] = payload_minimum
        else:
            add_layout("header", {}, profile["header_bytes"], profile["fields"])
            nacks = profile["nacks"]
            require(nacks["offset_origin"] == "current_nack_start", "wrong NACK offset origin")
            require(type(nacks["first_offset_bytes"]) is int and
                    nacks["first_offset_bytes"] == profile["header_bytes"], "wrong first NACK offset")
            for key in ("first_present_when", "next_present_when"):
                require(nacks[key] == {"E1": 1} and type(nacks[key]["E1"]) is int,
                        "unsupported NACK continuation condition")
            require(profile["trailing_data_field"] is False, "STATUS cannot declare a payload")
            selections(nacks["variants"], {(("E2", e2), ("E3", e3)) for e2 in range(2) for e3 in range(2)})
            nack_ids = []
            for variant in sorted(nacks["variants"], key=lambda v: (v["select"]["E2"], v["select"]["E3"])):
                select = variant["select"]
                layout_id = f"nack_e2_{select['E2']}_e3_{select['E3']}"
                add_layout(layout_id, select, variant["bytes"], variant["fields"], "current_nack_start")
                nack_ids.append(layout_id)
            for layout in entry["layouts"]:
                require(any(f[field_key] == "E1" and f["kind"] == "flag" for f in layout["fields"]),
                        "missing one-bit E1 continuation field")
            entry["structures"].append({"name": "nacks", "kind": "chain", "header_layout": "header",
                                        "first_offset_bytes": nacks["first_offset_bytes"],
                                        "first_present_when": {"E1": 1}, "next_present_when": {"E1": 1},
                                        "offset_origin": "current_nack_start", "layouts": nack_ids})
        output["profiles"].append(entry)
    return output


def serialize(view):
    return json.dumps(view, ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG)
    parser.add_argument("--field-key", choices=("name", "id"), default="name",
                        help="name for the R4 proposal; id for the current #34 document")
    parser.add_argument("--output", type=Path, help="default: stdout; output is build data, not a second source catalog")
    args = parser.parse_args()
    try:
        result = serialize(export_catalog(json.loads(args.catalog.read_text()), args.field_key))
        if args.output:
            same_file = args.output.exists() and args.output.samefile(args.catalog)
            require(not same_file and args.output.resolve() != args.catalog.resolve(),
                    "output cannot overwrite source catalog")
            args.output.write_text(result)
        else:
            print(result, end="")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(2, f"RLC schema export failed: {exc}\n")


if __name__ == "__main__":
    main()
