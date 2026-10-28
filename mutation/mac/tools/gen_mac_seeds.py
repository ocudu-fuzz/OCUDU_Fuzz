#!/usr/bin/env python3
"""MAC UL-SCH PDU 시드 코퍼스 생성기 (owner: R2).

field-aware 캠페인 초기 시드. 유효 subPDU 조합으로 파서의 주요 분기(가변 SDU/Long BSR·고정 CE·
CCCH·padding·다중 subPDU)에 커버리지 씨앗을 심는다. LCID 바이트 = (R<<7)|(F<<6)|lcid (MSB-first).
사용: python3 gen_mac_seeds.py <out_dir>
"""
import os
import sys


def sub(lcid: int, f: int = 0, r: int = 0) -> int:
    return (r << 7) | (f << 6) | (lcid & 0x3F)


# 각 시드: (이름, bytes). 길이 필드(L)는 뒤따르는 payload 길이와 일치시킨 유효 입력.
def seeds():
    out = []
    # CCCH (고정 payload)
    out.append(("ccch64_lcid0", bytes([sub(0)]) + b"\xAA" * 8))
    out.append(("ccch48_lcid52", bytes([sub(52)]) + b"\xBB" * 6))
    # 가변 SDU — F=0 (L 8bit), F=1 (L 16bit)
    out.append(("sdu_lcid1_f0_l3", bytes([sub(1), 3]) + b"\x11\x22\x33"))
    out.append(("sdu_lcid3_f1_l16", bytes([sub(3, f=1), 0x00, 0x10]) + b"\xCC" * 16))
    # BSR 계열
    out.append(("short_bsr_lcid61", bytes([sub(61), 0x07])))               # 1바이트 고정
    out.append(("short_trunc_bsr_lcid59", bytes([sub(59), 0x05])))
    out.append(("long_bsr_lcid62_f0_l2", bytes([sub(62), 2]) + b"\x3F\x10"))  # bitmap+1 buf
    out.append(("long_trunc_bsr_lcid60_f0_l1", bytes([sub(60), 1]) + b"\x80"))
    # 고정 CE
    out.append(("se_phr_lcid57", bytes([sub(57)]) + b"\x40\x00"))
    out.append(("crnti_lcid58", bytes([sub(58)]) + b"\xC0\xDE"))
    out.append(("ta_report_lcid44", bytes([sub(44)]) + b"\x01\x02"))
    # padding
    out.append(("padding_lcid63", bytes([sub(63)]) + b"\x00" * 4))
    # 다중 subPDU: CRNTI + Short BSR + padding
    out.append(("multi_crnti_sbsr_pad",
                bytes([sub(58)]) + b"\xC0\xDE" + bytes([sub(61), 0x07]) + bytes([sub(63)]) + b"\x00\x00"))
    # 경계 근처: 빈 Long BSR(L=0) — 알려진 MAC-LBSR-A 영역(재현 사실, 취약점 아님)
    out.append(("edge_long_bsr_l0", bytes([sub(62), 0])))
    return out


def main():
    if len(sys.argv) < 2:
        print("usage: gen_mac_seeds.py <out_dir>", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    n = 0
    for name, data in seeds():
        with open(os.path.join(out_dir, name + ".bin"), "wb") as fh:
            fh.write(data)
        n += 1
    print(f"wrote {n} seeds to {out_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
