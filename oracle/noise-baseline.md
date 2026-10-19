# 노이즈 기준선 (2026-10-12)

주인: R1 · M2 "노이즈 기준선 측정"

**노이즈** = 퍼저가 새로운 것을 찾지 않았는데도 나오는 sanitizer 리포트·크래시·비결정성.
이걸 미리 알아두지 않으면 캠페인 결과의 모든 크래시를 사람이 다시 봐야 하고, exec/s·coverage 지표도 흔들린다.

## 측정 조건

| 항목 | 값 |
|---|---|
| OCUDU | `dev@ef6f83ce1c` (submodule 고정) |
| 빌드 | `scripts/build.sh` 기본값: clang 18.1.3, `RelWithDebInfo`, `ASSERT_LEVEL=NONE`, `-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined` |
| 실행 | `oracle/noise_baseline.py` → 시드 재실행 5회 + `runner/run.py` 타깃당 600초, 크래시 후 재시작 |
| 호스트 | 16코어 / RAM 125GB 도커, 타깃 동시 실행 (RLC 6개 + MAC 2개는 별도 회차) |
| RLC 하니스 | R3 `r3/rlc-w1-w2` 브랜치 `harness/rlc` (수정 없음), 시드 = R3 `generate_seeds.py` 합성 시드 |
| MAC 하니스 | **임시 로컬 하니스** (R2 하니스가 레포에 없어서): `mac_ul_sch_pdu::unpack()` + `pdu_rx_handler.cpp` 와 같은 CE 디코더 호출. 시드 3개(SDU, Short BSR, padding). 커밋하지 않음 |

## 결과

| 타깃 | 시드 | 시드 리포트 | 재실행 결정성 (5회) | execs (600초) | exec/s | cov | known 크래시 | 신규 후보 |
|---|---|---|---|---|---|---|---|---|
| `rlc_um_data_sn6_fuzzer` | 8 | 0 | O | 252,264,626 | 420,160 | 87 | 0 | 0 |
| `rlc_um_data_sn12_fuzzer` | 9 | 0 | O | 249,688,203 | 415,869 | 96 | 0 | 0 |
| `rlc_am_data_sn12_fuzzer` | 9 | 0 | △ ft ±1 (N3) | 257,354,478 | 428,638 | 87 | 0 | 0 |
| `rlc_am_data_sn18_fuzzer` | 10 | 0 | △ ft ±1 (N3) | 245,024,180 | 408,101 | 94 | 0 | 0 |
| `rlc_am_status_sn12_fuzzer` | 14 | 0 | O | 55,206,870 | 91,988 | 188 | 0 | 0 |
| `rlc_am_status_sn18_fuzzer` | 14 | 0 | O | 31,416,057 | 52,347 | 190 | 0 | 0 |
| MAC 임시 하니스 | 3 | 0 | O | 4,578,046 | 8,174 | 216 | **3,606** (A 1,405 · B 2,201) | 0 |
| MAC 임시 하니스 + skip (비교용) | 3 | 0 | O | 47,075,770 | 78,436 | 232 | 0 | 0 |

- execs·exec/s 는 600초 전체(재시작 포함) 기준. cov 는 libFuzzer edge coverage(`cov:`) 마지막 값.
- 신규 후보 = `oracle/known_signatures.json` 에 없는 고유 `stack_hash`. **0건.**
- leak / timeout / oom / assert abort: 전 타깃 0건.

## 발견한 노이즈와 판정

### N1. MAC `decode_lbsr` 알려진 크래시 2종 (R2 findings Sig A/B) — 가장 큰 노이즈
알려진 크래시가 10분 동안 3,606번(분당 약 386회, 약 0.17초마다 1번) 났다. 매번 재시작하므로 퍼징은 계속되지만 비용이 크다:

| | exec/s | cov (600초) |
|---|---|---|
| 그대로 (기본 빌드) | 8,174 | 216 |
| 빈 payload 면 `decode_lbsr` 호출 생략 (`-DOCUDU_FUZZ_SKIP_KNOWN`, 비교용) | 78,436 | 232 |

약 **9.6배** 차이이고, 커버리지도 skip 쪽이 더 넓다. R2 측정(1,714 → 30,728 exec/s, 하니스 측 skip)과 같은 방향이다.
두 시그니처 모두 시드 재실행에서는 나오지 않고 퍼징 시작 직후 수초 안에 다시 발견된다.

→ `oracle/known_signatures.json` 에 `MAC-LBSR-A`, `MAC-LBSR-B` 로 등록. 러너 결과에서 `known:` 으로 표시되고 신규 후보 집계에서 빠진다.
→ **제안 (R2·R4 결정 필요):** 기본 빌드는 그대로 두고(계약 H7), MAC 비교 실험(random vs field-aware)은 두 조건을 같은 방식으로 돌린다.
  처리량을 위해 skip 이 필요하면 `OCUDU_FUZZ_SKIP_KNOWN` 같은 opt-in 정의로 **양쪽 모두에** 똑같이 적용하고 결과에 표기한다.

### N2. 같은 버그가 빌드에 따라 다른 sanitizer 로 보고됨
R2 는 ASan 단독 빌드에서 Sig A/B 를 ASan 리포트로 기록했다. 이 기준 빌드(ASan+UBSan)에서는 같은 지점을 **UBSan 이 먼저** `member call on null pointer` 로 잡는다.
그래서 known 시그니처는 bug kind 가 아니라 **OCUDU 프레임**(`byte_buffer_reader::operator*@byte_buffer.h:481` + `decode_lbsr@ul_bsr.cpp:89` 등)으로 매칭한다.
`stack_hash` 는 kind 를 포함하므로 빌드 플래그를 바꾸면 값이 바뀐다 → **빌드 플래그가 다른 run 끼리 stack_hash 를 직접 비교하지 않는다.**

### N3. RLC AM data 하니스의 hit-count 비결정성 (경미)
`rlc_am_data_sn12/sn18` 은 같은 시드를 5번 재실행했을 때 edge coverage(`cov`)는 매번 같지만 `ft` 가 1 차이 난다(예: 84/85).
엣지 하나의 hit-count 구간만 달라지는 수준이다. 원인은 확정하지 못했다. 가설: 크기가 같은 시드의 실행 순서에 따라 OCUDU 전역 byte_buffer segment pool 상태가 달라짐.
UM data·STATUS·MAC 은 5회 모두 동일.
→ **coverage 지표는 `cov`(edge)를 1차 지표로 쓰고 `ft` 는 보조로만 쓴다** (R4 지표 정의에 전달).

### N4. assert 수준에 따른 차이 (PARANOID 비교)
`ASSERT_LEVEL=PARANOID` 로 따로 빌드해 타깃당 120초 돌린 결과:
assert abort **0건**, 신규 후보 0건, 같은 Sig A/B 만 나옴. RLC 는 exec/s 가 약 20~25% 떨어지고 cov 가 약 10 늘었다(assert 코드 경로).
`decode_lbsr` 에는 형제 함수(`decode_sbsr` 등)와 달리 `ocudu_sanity_check` 가드 자체가 없어서 PARANOID 에서도 같은 sanitizer 리포트가 난다(R2 의 비대칭 관찰과 일치).
→ 기준 빌드는 배포 Release 와 같은 `ASSERT_LEVEL=NONE` 유지. assert abort 가 나오면 class `abort` 로 따로 집계.

## 판정 규칙 (러너·오라클이 적용)

1. `known` 이 붙은 finding 은 기록은 하되 **신규 후보 수에서 뺀다.** 지표 비교(R4)에서는 known 크래시 빈도도 같이 보고한다.
2. 신규 후보는 `python3 oracle/triage.py repro` 로 3회 재현되고 `stack_hash` 가 같을 때만 `findings/` 에 "후보"로 올린다.
3. `target_exited` 는 OCUDU 버그가 아니라 하니스 계약 위반(H6) → 하니스 주인에게 돌려준다.
4. `timeout` / `oom` 은 repro 로 다시 재현되지 않으면 flaky 로 표시하고 후보로 올리지 않는다.
5. coverage 는 `cov` 기준(N3).
6. 다음 경우 기준선을 다시 잰다: OCUDU 기준 커밋 변경, `scripts/build.sh` 플래그 변경, 하니스 추가·변경(**R2 MAC 하니스가 올라오면 MAC 행은 다시 측정**).

## 재측정 방법

```bash
./scripts/build.sh
python3 oracle/noise_baseline.py --fuzz-time 600 --replays 5          # 시드: corpus/<layer>/...
python3 oracle/noise_baseline.py --seed-dir /tmp/seeds --targets rlc_um_data_sn6_fuzzer --fuzz-time 60
```

결과 원본은 `out/noise/<시각>/noise_baseline.json` (커밋 안 함). 이 문서의 표는 그 출력에서 옮겼다.
