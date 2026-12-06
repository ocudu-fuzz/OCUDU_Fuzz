# 심화 퍼징 캠페인 결과 (2026-11-24)

> MAC. `run_deepening_campaign.sh`로 심화 타깃 7개 + 차등 오라클을 한 번에 실행(로컬 WSL2, fork=14, 타깃당 ~67분).
> 빌드 `ASSERT_LEVEL=NORMAL`(OCUDU 자체 ocudu_assert 오라클) + ASan/UBSan. 타깃은 main 머지된 하니스(am_rx_seq·am_tx_seq·um_rx_seq)의 빌드플래그 변형(sn12/sn18/noo2 등).
> 캠페인 스크립트(`harness/rlc/run_deepening_campaign.sh`, `campaign_status.sh`)와 변형 타깃의 CMake·하니스 변경은 main에 합치지 않았고, 태그 [`archive/deepening-campaign`](https://github.com/ocudu-fuzz/OCUDU_Fuzz/tree/archive/deepening-campaign)(`3e3e268`, 2026-11-23)에 보관했다. 로컬 WSL 실행이라 공식 실험(M4·M6)과는 구분한다.

## 실행 타깃과 결과 [사실]
| 타깃 | 크래시 | 판정 |
|---|---|---|
| `am_tx_seq_deep_sn12` (config+mutator+state) | 0 | 깨끗 |
| `am_tx_seq_deep_sn18` | 0 | 깨끗 |
| `am_rx_seq_race_sn12` (A7 tick/drain) | 12935 | **전부 O2** |
| `am_rx_seq_sn12_noo2` | 584 | **전부 O2** (50개 샘플 dedup → 유니크 1개, `rlc_rx_am_entity.cpp:611` so_start≤so_end) |
| `am_rx_seq_sn18_noo2` | 0 | 깨끗 |
| `um_rx_seq_sn6` | 0 | 깨끗 |
| `um_rx_seq_sn12` | 0 | 깨끗 |

## 차등 오라클 (원본 핀 vs #66 패치본) [사실]
- corpus 371개 중 **전달 SDU 출력 divergence 5건**, 내부 로그 divergence 176건.
- 원본(O1 버그)이 패치본은 폐기하는 SDU를 상위로 전달 → **O1 재확인**(11/22엔 451개에서 3건, 이번 371개에서 5건).

## 핵심 교훈 [사실]
- **모든 크래시 = O2**(알려진 관찰, MAC 11/11 발견). `RLC_AM_SKIP_KNOWN_O2`로 하니스 오라클을 꺼도 **`ASSERT_LEVEL=NORMAL`이 OCUDU 자체 O2 assert(`:611`)를 다시 켜서** O2가 또 잡힘 → O2가 **OCUDU 개발자도 불변식으로 박아둔 실제 위반**임을 뒷받침.
- **차등 오라클 = O1 재확인**(출력 divergence 5건).

## 바텀라인
**이번 캠페인에서 기존 O1/O2 외 신규 버그는 0.** 새로 연 공격면(TX 재전송·config·mutator·state 피드백·A7 레이스·sn6/sn18)은 **전부 크래시·불변식 위반 0 = 견고**. 포화 타깃의 지렛대(오라클·상태·입력지능)를 다 적용한 결과가 "새 버그 없음 + 기존 2건 재확인 + 새 표면 견고".

## 발표 연결 (3축)
1. 커버리지 델타(단일→다중 PDU) + TX 엔티티 75%/67%.
2. **오라클로 재확인**: 차등(O1, 출력 divergence) + assert/속성(O2) — "관찰→자동탐지".
3. **새 공격면 견고성**: 체계적 심화에도 신규 크래시 0.
- 한계 명시: 신규 버그 없음, O1/O2 ④⑤ 일부 미확정.

## 다음
- decode_lbsr ④ 도달성 완료(`decode-lbsr-reachability.md`) — 실제 크래시를 ④까지 승격.
- 여력: O1/O2 ⑤ 영향, SGFuzz 격리 실험(백업본에서만).
