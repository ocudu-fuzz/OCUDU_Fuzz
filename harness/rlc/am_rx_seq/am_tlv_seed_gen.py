#!/usr/bin/env python3
"""Generate TLV-framed seed corpus for rlc_am_rx_seq_sn12_fuzzer / sn18.

Framing (shared with um_rx_seq): one libFuzzer blob = events [type:1][len:1][content:len].
  type odd            -> PDU    : raw RLC AM PDU bytes (D/C bit in byte0 selects data vs control)
  type even, bit1 set -> STATUS : pull get_status_pdu() (drives NACK/ACK generation; O2 lives here)
  type even, bit1 clr -> TIME   : content[0] = ms to advance (reassembly + status-prohibit timers)
Robustness (harness): unknown handled by the bit rules; len>remaining is clamped.

AM sn12 data header: byte0 = D/C<<7 | P<<6 | SI<<4 | SN[11:8]; byte1 = SN[7:0]; SO (2B) for mid/last.

Usage: python3 am_tlv_seed_gen.py <out_dir>   (place under corpus/rlc/rlc_am_rx_seq_sn12_fuzzer/)
"""
import os
import sys

FULL, FIRST, LAST, MID = 0, 1, 2, 3


def pdu(si, sn, so=0, pl=2, fill=0xB0):
    b0 = 0x80 | (si << 4) | ((sn >> 8) & 0xF)   # D/C=1 (data), P=0
    h = [b0, sn & 0xFF]
    if si in (MID, LAST):
        h += [(so >> 8) & 0xFF, so & 0xFF]
    body = h + [(fill + i) & 0xFF for i in range(pl)]
    return bytes([0x01, len(body)]) + bytes(body)


def time(ms):
    return bytes([0x04, 0x01, min(ms, 255)])


def status():
    return bytes([0x02, 0x01, 0x00])


SCENARIOS = {
    # O2: overlapping segments at the 16-bit SO edge -> NACK with so_start > so_end (oracle fires)
    "o2_so_wrap": pdu(FIRST, 0, 0, 10) + pdu(MID, 0, 0xFFFE, 4) + pdu(MID, 0, 0xFFFF, 8) + time(100) + status(),
    # gaps across SNs + status pulls + a late arrival
    "a_gaps": pdu(FIRST, 3, 0, 2) + pdu(MID, 5, 4, 2) + pdu(LAST, 7, 0, 2) + time(90) + status()
              + pdu(FIRST, 9, 0, 2) + time(20) + status(),
    # reordered SNs then a late last -> RX_Next / RX_Highest_Status advance
    "a_reorder": pdu(FIRST, 2) + pdu(FIRST, 1) + pdu(FIRST, 3) + pdu(FIRST, 0) + pdu(LAST, 3, 2, 2)
                 + status() + time(100),
    # overlap geometries (not at the 16-bit edge) + reassembly + status
    "a_overlap": pdu(MID, 0, 4, 2) + pdu(MID, 0, 10, 2) + pdu(FIRST, 0, 0, 2) + pdu(MID, 0, 2, 20)
                 + pdu(LAST, 0, 22, 2) + time(100) + status(),
    # expiry + restart with status prohibit interplay
    "a_expiry": pdu(FIRST, 5) + pdu(LAST, 6, 0, 2) + pdu(FIRST, 8) + time(100) + status() + time(100) + status(),
}


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: am_tlv_seed_gen.py <out_dir>")
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, b in SCENARIOS.items():
        with open(os.path.join(out, name), "wb") as f:
            f.write(b)
    print("wrote %d seeds to %s" % (len(SCENARIOS), out))


if __name__ == "__main__":
    main()
