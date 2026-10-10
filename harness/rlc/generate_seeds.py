#!/usr/bin/env python3
"""Write a small raw-PDU seed set into a NEW output directory outside the repo.

Names express the intended branch, not a measured parser result. These are
hand-authored project samples, not copied captures or discovered crash inputs.
"""

import argparse
import hashlib
import json
from pathlib import Path


SEEDS = {
    "rlc_um_data_sn6_fuzzer": {
        "empty": "", "full": "00aa", "full_header_only": "00",
        "first_sn_max": "7faa", "last_so_1": "800001aa",
        "middle_sn_so_max": "ffffffaa", "truncated_so": "8000",
        "reserved_full": "01aa",
    },
    "rlc_um_data_sn12_fuzzer": {
        "empty": "", "full": "00aa", "full_header_only": "00",
        "first_sn_max": "4fffaa", "last_so_1": "80010001aa",
        "middle_sn_so_max": "cfffffffaa", "truncated_sn": "40",
        "truncated_so": "800000", "reserved_first": "5000aa",
    },
    "rlc_am_data_sn12_fuzzer": {
        "empty": "", "full": "8000aa", "first_sn_max": "9fffaa",
        "last_so_1": "a0000001aa", "middle_sn_so_max": "bfffffffaa",
        "poll": "c000aa", "header_only": "8000", "truncated_so": "a00000",
        "dc_control_at_data_entry": "0000aa",
    },
    "rlc_am_data_sn18_fuzzer": {
        "empty": "", "full": "800000aa", "first_sn_max": "93ffffaa",
        "last_so_1": "a000000001aa", "middle_sn_so_max": "b3ffffffffaa",
        "poll": "c00000aa", "header_only": "800000", "truncated_so": "a0000000",
        "reserved": "8c0000aa", "dc_control_at_data_entry": "000000aa",
    },
    "rlc_am_status_sn12_fuzzer": {
        "empty": "", "ack_only": "000000", "ack_max": "0fff00",
        "one_nack": "0000800000", "nack_so": "00008000040000ffff",
        "nack_range": "000080000203", "nack_so_range": "00008000060000ffff03",
        "two_contiguous_nacks": "00008000080010", "truncated_nack": "000080",
        "truncated_so": "0000800004", "truncated_range": "0000800002",
        "unsupported_cpt": "100000", "reserved": "000001", "dc_data": "800000",
    },
    "rlc_am_status_sn18_fuzzer": {
        "empty": "", "ack_only": "000000", "ack_max": "0ffffc",
        "one_nack": "000002000000", "nack_so": "0000020000100000ffff",
        "nack_range": "00000200000803", "nack_so_range": "0000020000180000ffff03",
        "two_contiguous_nacks": "000002000020000040", "truncated_nack": "000002",
        "truncated_so": "000002000010", "truncated_range": "000002000008",
        "unsupported_cpt": "100000", "reserved": "000001", "dc_data": "800000",
    },
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    repository = Path(__file__).resolve().parents[2]
    if output == repository or repository in output.parents:
        parser.error("Use a new output directory outside the repository for generated corpus files")
    output.mkdir(parents=True, exist_ok=False)
    manifest = []
    for target, seeds in SEEDS.items():
        folder = output / target
        folder.mkdir()
        for name, hex_pdu in seeds.items():
            data = bytes.fromhex(hex_pdu)
            path = folder / name
            path.write_bytes(data)
            manifest.append({"target": target, "name": name, "hex": hex_pdu,
                             "length": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Wrote {len(manifest)} seed files in {len(SEEDS)} target directories: {output}")


if __name__ == "__main__":
    main()
