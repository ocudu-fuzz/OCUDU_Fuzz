# decode_lbsr 빈/소진 payload 읽기 — MAC-LBSR-A / MAC-LBSR-B

- 대상: OCUDU `ef6f83ce`, `lib/mac/mac_ul/ul_bsr.cpp` `decode_lbsr()` (Long BSR / Long Truncated BSR MAC CE 디코더)
- 하니스: `mac_ul_sch_pdu_fuzzer` (공식 MAC 파서 하니스, 기본 빌드)
- 상태(triage 사다리): **④ 도달성까지 확인.** ⑤ 영향은 확정하지 않았다(DoS 계열로 열어 둠). "취약점"으로 부르지 않는다.
- 알려진 크래시 목록: [`oracle/known_signatures.json`](../../oracle/known_signatures.json)의 `MAC-LBSR-A`, `MAC-LBSR-B`

## 입력

| 파일 | 바이트 | 뜻 | 시그니처 |
|---|---|---|---|
| `sig-a.bin` | `3E 00` | subheader LCID 62(Long BSR), L = 0 → payload 0바이트 | MAC-LBSR-A: `byte_buffer_reader::operator*`(byte_buffer.h:481) ← `decode_lbsr`(ul_bsr.cpp:89) |
| `sig-b.bin` | `3E 00 38` | 위와 같고 뒤에 바이트 1개 | MAC-LBSR-B: `byte_buffer_view::length`(byte_buffer_view.h:54) ← `decode_lbsr`(ul_bsr.cpp:112) |

`3C 00`(LCID 60, Long Truncated BSR, L = 0)도 MAC-LBSR-A 경로로 간다.

## 재현

기본 빌드(`OCUDU_FUZZ_SKIP_KNOWN` 미설정)에서:

```bash
./scripts/build.sh
./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer findings/20261018-mac-decode_lbsr/sig-a.bin
./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer findings/20261018-mac-decode_lbsr/sig-b.bin
```

분류까지 보려면 `python3 oracle/triage.py repro --binary build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer --input findings/20261018-mac-decode_lbsr/sig-a.bin`.
ASan+UBSan 빌드에서는 `ubsan:member-call-on-null-pointer`로, ASan 단독 빌드에서는 ASan 리포트로 나온다. 알려진 크래시 매칭은 kind가 아니라 프레임으로 한다.

## 근거

- 발견·재현: [docs/reports/mac-decode-lbsr-discovery.md](../../docs/reports/mac-decode-lbsr-discovery.md)
- 원인·도달성(④): [docs/reports/mac-decode-lbsr-reachability.md](../../docs/reports/mac-decode-lbsr-reachability.md) — Long BSR는 가변 길이라 `unpack()`이 L = 0을 받아들이고, `decode_lbsr`는 빈 payload를 확인 없이 읽는다. 악성·오작동 UE가 자기 UL MAC PDU에 이 subheader를 넣어 보낼 수 있다.
- 재현축 실험(M6)은 이 두 시그니처를 정답지로 썼다: [eval/results/README.md](../../eval/results/README.md)
