#!/usr/bin/env python3
"""Generate TLV-framed seed corpus for rlc_um_rx_seq_sn12_fuzzer.

Input framing (design [2]): one libFuzzer blob = a list of events, each
    [type:1][len:1][content:len]
  type & 1 == 1 -> PDU  : content = raw RLC UM data PDU bytes, fed to handle_pdu()
  type & 1 == 0 -> TIME : content[0] = milliseconds to advance (0 if empty)
Robustness (harness side): unknown type folds via type&1; len > remaining is clamped.

This script converts human-readable scenarios ("P <hex>" / "T <ms>") into that byte form.
Scenarios here reproduce the branches that single-PDU input cannot reach (overlap loop, RNR
advance, window cleanup, timer-running stop, expiry restart). Extend SCENARIOS as needed.

Usage:  python3 tlv_seed_gen.py <out_dir>
Place the output under corpus/rlc/rlc_um_rx_seq_sn12_fuzzer/ (contract seed path).
"""
import os
import sys

# sn12 UM header helpers. byte0 = SI<<6 | SN[11:8]; byte1 = SN[7:0]; SO (2B) present for middle/last.
FULL, FIRST, LAST, MIDDLE = 0, 1, 2, 3


def pdu(si, sn, so=0, payload_len=2, fill=0xA0):
    h = [(si << 6) | ((sn >> 8) & 0xF)]
    if si != FULL:
        h.append(sn & 0xFF)
    if si in (LAST, MIDDLE):
        h += [(so >> 8) & 0xFF, so & 0xFF]
    return "P " + bytes(h + [(fill + i) & 0xFF for i in range(payload_len)]).hex()


def time(ms):
    return "T %d" % ms


# A representative set; see README "Seeds". Each line is one event.
SCENARIOS = {
    # 6 overlap geometries + multi-segment reassembly + RNR advance (richest, ~9 events)
    "u1_overlap": ["um", pdu(MIDDLE, 0, 4, 2), pdu(MIDDLE, 0, 10, 2), pdu(MIDDLE, 0, 4, 1),
                   pdu(MIDDLE, 0, 5, 3), pdu(FIRST, 0, 0, 2), pdu(MIDDLE, 0, 9, 2),
                   pdu(MIDDLE, 0, 2, 20), pdu(LAST, 0, 22, 2), time(60)],
    # window jump: a pending SN then SN >= x+2048 -> window cleanup
    "u2_slide": ["um", pdu(FIRST, 10), pdu(LAST, 11, 0, 2), pdu(FIRST, 2058), time(0)],
    # timer start, higher SN, two expiries -> expiry trigger/restart
    "u3_expiry": ["um", pdu(FIRST, 5), pdu(LAST, 6, 0, 2), pdu(LAST, 7, 0, 2),
                  pdu(FIRST, 8), pdu(FIRST, 10), time(60), time(60)],
    # RNR >= trigger -> timer stop while running
    "u4_timer_stop": ["um", pdu(FIRST, 3, 0, 2), pdu(LAST, 1, 0, 2), pdu(LAST, 2, 0, 2),
                      pdu(LAST, 0, 0, 2), pdu(LAST, 3, 2, 2), time(60)],
    # SN wraparound; opens the t-Reassembly condition lines (:232-233) on the original pin
    "u7_wrap": ["um", pdu(FIRST, 2000), pdu(FIRST, 4000), pdu(FIRST, 10),
                pdu(LAST, 4000, 2, 2), time(60), pdu(FIRST, 2100), time(60)],
    # single missing-front segment + time (timer-start observation O1; handled upstream by #66)
    "u9_gap": ["um", pdu(MIDDLE, 0, 3, 2), time(60)],
    # SO at the 16-bit edge -> overlapping stored segments (observation O2)
    "u11_so_wrap": ["um", pdu(FIRST, 0, 0, 10), pdu(MIDDLE, 0, 0xFFFE, 4),
                    pdu(MIDDLE, 0, 0xFFFF, 8), pdu(LAST, 0, 10, 2), time(60)],
}


def to_tlv(lines):
    out = bytearray()
    for line in lines:
        if line in ("um", "am"):
            continue
        t = line.split()
        if t[0] == "P":
            b = bytes.fromhex(t[1]) if len(t) > 1 else b""
            out += bytes([0x01, min(len(b), 255)]) + b[:255]
        elif t[0] == "T":
            out += bytes([0x02, 0x01, min(int(t[1]), 255)])
    return bytes(out)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: tlv_seed_gen.py <out_dir>")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, lines in SCENARIOS.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(to_tlv(lines))
    print("wrote %d seeds to %s" % (len(SCENARIOS), out))


if __name__ == "__main__":
    main()
