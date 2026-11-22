#!/usr/bin/env python3
"""Seed generator for rlc_am_tx_seq_fuzzer.

TLV event stream (type & 3): 0=SDU, 1=PULL, 2=STATUS, 3=TIME.
STATUS content is a raw AM STATUS PDU (D/C=0 control, CPT=0); the harness unpacks it and feeds on_status_pdu().
These seeds prime TX state (SDU+PULL) then drive the retx state machine with ACK/NACK STATUS.
"""
import os
import struct

OUT = os.path.join(os.path.dirname(__file__), "seeds")


def tlv(t, content=b""):
    return bytes([t & 0xFF, len(content) & 0xFF]) + content


def status12(ack_sn, nacks=()):
    # 12-bit STATUS: byte0 = D/C(0)|CPT(000)|ACK_SN[11:8]; byte1 = ACK_SN[7:0]; E1 in bit?
    # Minimal ACK-only: D/C=0, CPT=0, ACK_SN(12b), E1=0.  Layout per TS38.322 6.2.2.5 (control).
    b0 = ((ack_sn >> 8) & 0x0F)            # D/C=0, CPT=0 in high nibble already 0
    b1 = ack_sn & 0xFF
    e1 = 1 if nacks else 0
    hdr = bytes([b0, (b1 & 0xFF)])
    # NACK entries (SN only, no SO/range for these seeds): NACK_SN(12b)+E1E2E3
    body = b""
    for i, nsn in enumerate(nacks):
        last = (i == len(nacks) - 1)
        n0 = (nsn >> 4) & 0xFF
        n1 = ((nsn & 0x0F) << 4) | (0x00 if last else 0x80)  # E1=0 on last
        body += bytes([n0, n1])
    # set E1 bit of the ACK_SN octet pair: bit after ACK_SN. Keep simple; fuzzer mutates from here.
    return hdr + body if not nacks else bytes([b0, b1 | 0x00]) + body


def main():
    os.makedirs(OUT, exist_ok=True)
    seeds = {}

    # 1) queue 3 SDUs, pull 3 PDUs, then ACK all (clean path)
    s = tlv(0x00, bytes([0xA0] * 16)) * 1
    s = tlv(0x00, bytes([0xA0] * 16)) + tlv(0x00, bytes([0xA1] * 16)) + tlv(0x00, bytes([0xA2] * 16))
    s += tlv(0x01) + tlv(0x01) + tlv(0x01)
    s += tlv(0x02, status12(3))
    seeds["sdu3_pull3_ack"] = s

    # 2) prime then NACK SN0 -> triggers retransmission bookkeeping
    s = tlv(0x00, bytes([0xB0] * 24)) + tlv(0x00, bytes([0xB1] * 24))
    s += tlv(0x01) + tlv(0x01)
    s += tlv(0x02, status12(2, nacks=(0,)))
    seeds["nack_sn0"] = s

    # 3) NACK same SN repeatedly across STATUS + time -> pushes toward max_retx
    s = tlv(0x00, bytes([0xC0] * 32)) + tlv(0x01)
    for _ in range(10):
        s += tlv(0x02, status12(1, nacks=(0,))) + tlv(0x01) + tlv(0x03, bytes([90]))
    seeds["nack_sn0_x10_maxretx"] = s

    # 4) time-only (t-poll-retx expiry with outstanding PDU)
    s = tlv(0x00, bytes([0xD0] * 20)) + tlv(0x01) + tlv(0x03, bytes([120]))
    seeds["poll_retx_expiry"] = s

    for name, data in seeds.items():
        with open(os.path.join(OUT, name), "wb") as f:
            f.write(data)
    print(f"wrote {len(seeds)} seeds to {OUT}")


if __name__ == "__main__":
    main()
