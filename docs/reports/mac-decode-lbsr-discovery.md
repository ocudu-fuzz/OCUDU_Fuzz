# MAC decode_lbsr 크래시 발견·재현 (W1–W2)

> 상태: ASan으로 재현된 사실 + 스택트레이스만 기록. 취약점/익스플로잇 단정 아님. 분류·triage·책임공개 판단 = 인프라·총괄.
> 대상: OCUDU dev@ef6f83ce1c (gNB RAN SW). 위협모델: 악성·오작동 UE → 기지국 UL-SCH.

## 헤드라인
MAC unpack() libFuzzer 파이프라인 순수 SW 실증 + decode_lbsr 빈/소진 payload 역참조 2개 지점 ASan 재현 + 억제 후 깨끗한 baseline(exec/s≈30.7K).

## 재현된 크래시 (사실·스택만)
| Sig | 위치 | 대표 입력 | 상위 스택 |
|-----|------|----------|-----------|
| A | decode_lbsr ul_bsr.cpp:89 (`*reader`) | 2B 3E 00(LCID62)/3C 00(LCID60) | byte_buffer.h:481 operator*() → ul_bsr.cpp:89 |
| B (퍼징 발견) | decode_lbsr ul_bsr.cpp:112 (`reader.length()`) | 3E 00 38 | span.h:123 size() → byte_buffer_view.h:54 length() → ul_bsr.cpp:112 |

- 둘 다 빈/소진 payload를 사전 empty-check 없이 읽는 경로. 형제 함수 decode_sbsr(ul_bsr.h:28)·decode_se_phr(ul_phr.h:58)·decode_ta_report(ul_ta_report.h:30)는 ocudu_sanity_check(not payload.empty()) 가드 有 → 비대칭.
- Long(Trunc) BSR 가변길이 → L=0이면 unpack() 성공+0바이트 payload(mac_ul_sch_pdu.cpp:54,59) → decode_lbsr 전달 경로 존재.
- A/B는 같은 함수 다른 줄·다른 크래시 → 별개 시그니처. "같은 버그" 단정 안 함.

## 지표 — 알려진 크래시 억제 전/후
| 지표 | 억제 전 | 억제 후 |
|------|--------|--------|
| 평균 exec/s | ≈1,714 | ≈30,728 |
| cov/ft/corp | 411/685/82 | 834/1113/154 |
| 크래시(120s) | 103 (unique 2: A 35/B 62) | 0 |

- 억제 = 하니스 측 임시 skip(빈 payload면 decode_lbsr 호출 생략). OCUDU 소스 무변경, 탐색용, 수정 제안 아님.
- 억제 후 123s run 신규 크래시 0 (짧은 run, 확인 필요).

## 재현 (repro)
- build: cmake .. -DENABLE_FUZZTESTS=ON -DENABLE_ASAN=ON -DBUILD_TESTING=OFF (-fsanitize=fuzzer,address)
- run: ./mac_ul_sch_pdu_fuzzer <seed:3E00>  → Sig A 재현
- 정정(인프라 #42, 2026-10-25): Sig B 대표 입력은 `3E 00 38`. 이전 표기 `3B 3E 00 38`은 `0x3B`(LCID 59 SHORT_TRUNC_BSR, 1바이트 고정 CE)가 별도 subPDU로 소비돼 Long BSR 경로에 미도달 → 크래시 미발생(인프라 3/3). MAC-LBSR-A=ul_bsr.cpp:89, MAC-LBSR-B=:112, 둘 다 known(재현 사실·취약점 아님).
- 하니스 코드·corpus·crash 아티팩트는 submodule(인프라)+P4 정리 후 별도 기록 예정.

## 다음 / 대기
- 분류·triage·책임공개 = 인프라·총괄.
- 하니스 코드 GitHub 편입 = OCUDU submodule + harness-runner 계약(P4) 후.
- mutation API 확정 = 평가.
## Sources
- 코드 file:line: OCUDU dev@ef6f83ce1c. TS 38.321 §6.1.2/6.2.1/6.1.3.x. 웹: sharetechnote(5G MAC, MAC CE), itecspec §6.2.
