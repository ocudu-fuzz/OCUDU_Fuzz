#!/usr/bin/env python3
"""Seed generator for rlc_am_tx_seq_fuzzer (v2, structured STATUS).

TLV event stream, type % 5: 0=SDU, 1=PULL, 2=STATUS, 3=TIME, 4=DISCARD.
STATUS content is structured fuzzer fields (not wire format):
  [ack_sn:2] then NACK records: [flags:1][nack_sn:2](has_so?[so_start:2][so_end:2])(has_nack_range?[nack_range:1])
  flags bit0 = has_so, bit1 = has_nack_range.
These seeds prime TX state and then drive the retx state machine through the paths a whole-SDU-NACK
corpus misses: SO-range (partial-segment) retx, NACK ranges, ACK-removes-pending-retx, and discard.
"""
import os

OUT = os.path.join(os.path.dirname(__file__), "seeds")


def tlv(t, content=b""):
    return bytes([t & 0xFF, len(content) & 0xFF]) + content


def status(ack, nacks=()):
    b = bytes([(ack >> 8) & 0xFF, ack & 0xFF])
    for n in nacks:
        so = n.get("so")
        nr = n.get("nr")
        flags = (0x1 if so else 0) | (0x2 if nr else 0)
        sn = n["sn"]
        b += bytes([flags, (sn >> 8) & 0xFF, sn & 0xFF])
        if so:
            s, e = so
            b += bytes([(s >> 8) & 0xFF, s & 0xFF, (e >> 8) & 0xFF, e & 0xFF])
        if nr:
            b += bytes([nr & 0xFF])
    return b


SDU = lambda b: tlv(0, b)
PULL = lambda bufseed=0x08: tlv(1, bytes([bufseed]))  # small seed -> small buffer -> segmentation
STATUS = lambda ack, nacks=(): tlv(2, status(ack, nacks))
TIME = lambda ms: tlv(3, bytes([ms & 0xFF]))
DISCARD = lambda start, block: tlv(4, bytes([(start >> 8) & 0xFF, start & 0xFF, block & 0xFF]))


def main():
    os.makedirs(OUT, exist_ok=True)
    seeds = {}

    # 1) SO-range retx: large SDU, pull with a small buffer, then NACK a byte range -> partial-segment retx
    seeds["so_range_retx"] = (
        SDU(bytes([0xA0] * 40)) + PULL(0x08) + STATUS(0, [{"sn": 0, "so": (4, 20)}]) + PULL(0x08)
    )

    # 2) ACK removes a pending retx (hits rlc_retx_queue::remove_sn)
    seeds["nack_then_ack"] = (
        SDU(bytes([0xB0] * 24)) + SDU(bytes([0xB1] * 24)) + PULL() + PULL()
        + STATUS(0, [{"sn": 0}]) + STATUS(2)
    )

    # 3) NACK range (continuous sequence of SDUs)
    seeds["nack_range"] = (
        SDU(bytes([0xC0] * 20)) + SDU(bytes([0xC1] * 20)) + SDU(bytes([0xC2] * 20))
        + PULL() + PULL() + PULL() + STATUS(0, [{"sn": 0, "nr": 3}])
    )

    # 4) push a SO-range NACK toward max_retx across time
    s = SDU(bytes([0xD0] * 48)) + PULL(0x08)
    for _ in range(10):
        s += STATUS(0, [{"sn": 0, "so": (0, 12)}]) + PULL(0x08) + TIME(90)
    seeds["so_maxretx"] = s

    # 5) discard path (pdcp_sn_len enabled)
    seeds["discard"] = SDU(bytes([0xE0] * 24)) + SDU(bytes([0xE1] * 24)) + DISCARD(0, 2)

    # 6) multi-NACK with mixed SO / range in one STATUS
    seeds["multi_nack_mixed"] = (
        SDU(bytes([0xF0] * 40)) + SDU(bytes([0xF1] * 40)) + PULL(0x08) + PULL(0x08)
        + STATUS(0, [{"sn": 0, "so": (2, 10)}, {"sn": 1, "nr": 2}])
    )

    for name, data in seeds.items():
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(data)
    print(f"wrote {len(seeds)} seeds to {OUT}")


if __name__ == "__main__":
    main()
