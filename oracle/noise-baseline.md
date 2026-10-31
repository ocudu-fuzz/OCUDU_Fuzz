# 노이즈 기준선 (2026-10-12, MAC 행은 2026-10-31 재측정)

주인: R1 · M2 "노이즈 기준선 측정" · W5 "MAC 노이즈·coverage 재측정 (실제 MAC 하니스 기준)"

**노이즈** = 퍼저가 새로운 것을 찾지 않았는데도 나오는 sanitizer 리포트·크래시·비결정성.
이걸 미리 알아두지 않으면 캠페인 결과의 모든 크래시를 사람이 다시 봐야 하고, exec/s·coverage 지표도 흔들린다.

## 측정 조건

| 항목 | 값 |
|---|---|
| OCUDU | `dev@ef6f83ce1c` (submodule 고정) |
| 빌드 | RLC (10-12): `scripts/build.sh` 기본값. MAC (10-31): 아래 "MAC 하니스 (10-31)" 행의 빌드 설정. 공통: clang 18.1.3, `RelWithDebInfo`, `ASSERT_LEVEL=NONE`, `-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined` |
| 실행 | `oracle/noise_baseline.py` → 시드 재실행 5회 + `runner/run.py` 타깃당 600초, 크래시 후 재시작 |
| 호스트 | RLC (10-12): 16코어 / RAM 125GB 도커, 타깃 동시 실행. MAC (10-31): i7-11700K 16 CPU 도커, ASLR 2, 기본 빌드·skip 빌드 2개 프로세스 동시 실행 (타깃당 1프로세스) |
| RLC 하니스 | R3 `r3/rlc-w1-w2` 브랜치 `harness/rlc` (수정 없음), 시드 = R3 `generate_seeds.py` 합성 시드 |
| MAC 하니스 (10-31) | R2 `harness/mac` 의 `mac_ul_sch_pdu_fuzzer` (#32 하니스, #51 skip 토글), main `878f34d` (OCUDU `ef6f83ce`), 시드 = 커밋된 `corpus/mac/mac_ul_sch_pdu_fuzzer/` 13개. 기본 빌드(`OCUDU_FUZZ_SKIP_KNOWN` 미설정)와 skip 빌드(`OCUDU_FUZZ_SKIP_KNOWN=1`, M4 공식 빌드)를 따로 만들어 `--targets mac_ul_sch_pdu_fuzzer --fuzz-time 600 --replays 5` 로 측정. 빌드 설정 차이: 기본 빌드 = worktree(`/root/wt-noise`, `878f34d`)에서 `build/noise-878f34d`, `REQUIRE_FIELD_AWARE` OFF / skip 빌드 = `/root/OCUDU_Fuzz` 에서 `build/m4-878f34d`, `OCUDU_FUZZ_SKIP_KNOWN=1`·`REQUIRE_FIELD_AWARE=ON` (coverage 빌드도 각각 같은 설정). 측정 바이너리는 둘 다 `mac_ul_sch_pdu_fuzzer` (FA 바이너리는 별도, D13·D19) |
| MAC 하니스 (10-12, 대체됨) | 임시 로컬 하니스 (R2 하니스가 레포에 없던 때): `mac_ul_sch_pdu::unpack()` + `pdu_rx_handler.cpp` 와 같은 CE 디코더 호출. 시드 3개(SDU, Short BSR, padding). 커밋하지 않음. 결과는 아래 "이전 기록" |

## 결과

| 타깃 | 시드 | 시드 리포트 | 재실행 결정성 (5회) | execs (600초) | exec/s | cov | known 크래시 | 신규 후보 |
|---|---|---|---|---|---|---|---|---|
| `rlc_um_data_sn6_fuzzer` | 8 | 0 | O | 252,264,626 | 420,160 | 87 | 0 | 0 |
| `rlc_um_data_sn12_fuzzer` | 9 | 0 | O | 249,688,203 | 415,869 | 96 | 0 | 0 |
| `rlc_am_data_sn12_fuzzer` | 9 | 0 | △ ft ±1 (N3) | 257,354,478 | 428,638 | 87 | 0 | 0 |
| `rlc_am_data_sn18_fuzzer` | 10 | 0 | △ ft ±1 (N3) | 245,024,180 | 408,101 | 94 | 0 | 0 |
| `rlc_am_status_sn12_fuzzer` | 14 | 0 | O | 55,206,870 | 91,988 | 188 | 0 | 0 |
| `rlc_am_status_sn18_fuzzer` | 14 | 0 | O | 31,416,057 | 52,347 | 190 | 0 | 0 |
| `mac_ul_sch_pdu_fuzzer` (기본 빌드, 2026-10-31) | 13 | 0 | O (cov/ft 144/159 ×5) | 7,818,231 | 14,652 | 222 | **4,848** (B 3,618 · A 1,230) | 0 |
| `mac_ul_sch_pdu_fuzzer` + skip (`OCUDU_FUZZ_SKIP_KNOWN=1`, 2026-10-31) | 13 | 0 | △ ft ±1 (N5) | 42,705,297 | 71,152 | 241 | 0 | 0 |

- RLC 6행은 2026-10-12, MAC 2행은 2026-10-31 측정. MAC 은 R2 하니스 기준 재측정값이다 (예전 임시 하니스 행은 아래 "이전 기록").
- RLC 의 execs·exec/s 는 600초 전체(재시작 포함) 기준. MAC 기본 빌드는 known 크래시 4,848번으로 실행이 4,848개 구간으로 나뉘어 `runner/run.py` 가 센 퍼징 시간이 533.6초(벽시계 600초)이고, exec/s 는 이 퍼징 시간 기준이다 (execs ÷ 533.6초). MAC skip 빌드는 재시작 없이 1개 구간, 600.2초.
- cov 는 libFuzzer edge coverage(`cov:`) 마지막 값. 참고로 MAC 의 valid ratio 는 기본 0.478, skip 0.339 (libFuzzer 마지막 corpus: 187 vs 278. coverage 재실행 입력 파일 수는 894 vs 291, `runner/coverage-baseline.md`).
- 신규 후보 = `oracle/known_signatures.json` 에 없는 고유 `stack_hash`. **0건.**
- leak / timeout / oom / assert abort: 전 타깃 0건.

### 이전 기록 (임시 하니스, 2026-10-12) — 위 MAC 행으로 대체됨
R2 하니스가 올라오기 전 임시 로컬 하니스(시드 3개)로 잰 값. 기록 보존용이며 현재 기준선이 아니다.

| 타깃 | 시드 | 시드 리포트 | 재실행 결정성 (5회) | execs (600초) | exec/s | cov | known 크래시 | 신규 후보 |
|---|---|---|---|---|---|---|---|---|
| MAC 임시 하니스 | 3 | 0 | O | 4,578,046 | 8,174 | 216 | 3,606 (A 1,405 · B 2,201) | 0 |
| MAC 임시 하니스 + skip (비교용) | 3 | 0 | O | 47,075,770 | 78,436 | 232 | 0 | 0 |

예전 N1 수치: 분당 약 386회, skip/기본 exec/s 약 9.6배. 새 하니스에서는 N1 의 수치로 갱신했다.

## 발견한 노이즈와 판정

### N1. MAC `decode_lbsr` 알려진 크래시 2종 (R2 findings Sig A/B) — 가장 큰 노이즈
알려진 크래시가 600초(퍼징 시간 533.6초) 동안 4,848번(퍼징 시간 기준 분당 약 545회, 벽시계 기준 약 485회; MAC-LBSR-B 3,618 · MAC-LBSR-A 1,230) 났다. 매번 재시작하므로 퍼징은 계속되지만 비용이 크다 (2026-10-31, R2 `mac_ul_sch_pdu_fuzzer`, 두 빌드 동시 실행):

| | exec/s | cov (600초) |
|---|---|---|
| 그대로 (기본 빌드) | 14,652 | 222 |
| 빈 payload 면 `decode_lbsr` 호출 생략 (`OCUDU_FUZZ_SKIP_KNOWN=1`) | 71,152 | 241 |

약 **4.9배** 차이이고, libFuzzer cov 도 skip 쪽이 더 넓다. 임시 하니스 때(9.6배, 8,174 → 78,436)보다 배율이 작다. R2 측정(1,714 → 30,728 exec/s, 하니스 측 skip)과 같은 방향이다.
llvm-cov 로 본 MAC 파일 범위 coverage(line/branch/function, 파일별 branch 포함)는 두 빌드가 같았다 (`runner/coverage-baseline.md`). cov 222 vs 241 차이가 어디서 나오는지는 확인하지 않았다 (두 바이너리는 하니스 skip 분기·빌드 설정이 달라 edge 집합 자체가 다르다).
두 시그니처 모두 시드 재실행에서는 나오지 않았다 (시드 리포트 0, 기본 빌드 재실행 cov/ft 144/159 ×5).

→ `oracle/known_signatures.json` 에 `MAC-LBSR-A`, `MAC-LBSR-B` 로 등록. 러너 결과에서 `known:` 으로 표시되고 신규 후보 집계에서 빠진다.
→ **결정됨 (D18⑨):** 캠페인(M4/M6)은 두 arm 모두 `OCUDU_FUZZ_SKIP_KNOWN=1` 로 돌리고, skip 목록(MAC-LBSR-A/B)은 실험 전 동결한다. 기본 빌드는 그대로 둔다(계약 H7).
  skip 빌드는 이 문서의 기준선에서는 "비교용"이 아니라 캠페인 조건의 처리량 기준이다. 기본 빌드 행은 known 크래시 노이즈 크기를 보여 주는 값으로 유지한다.

### N2. 같은 버그가 빌드에 따라 다른 sanitizer 로 보고됨
R2 는 ASan 단독 빌드에서 Sig A/B 를 ASan 리포트로 기록했다. 이 기준 빌드(ASan+UBSan)에서는 같은 지점을 **UBSan 이 먼저** `member call on null pointer` 로 잡는다.
그래서 known 시그니처는 bug kind 가 아니라 **OCUDU 프레임**(`byte_buffer_reader::operator*@byte_buffer.h:481` + `decode_lbsr@ul_bsr.cpp:89` 등)으로 매칭한다.
`stack_hash` 는 kind 를 포함하므로 빌드 플래그를 바꾸면 값이 바뀐다 → **빌드 플래그가 다른 run 끼리 stack_hash 를 직접 비교하지 않는다.**

### N3. RLC AM data 하니스의 hit-count 비결정성 (경미)
`rlc_am_data_sn12/sn18` 은 같은 시드를 5번 재실행했을 때 edge coverage(`cov`)는 매번 같지만 `ft` 가 1 차이 난다(예: 84/85).
엣지 하나의 hit-count 구간만 달라지는 수준이다. 원인은 확정하지 못했다. 가설: 크기가 같은 시드의 실행 순서에 따라 OCUDU 전역 byte_buffer segment pool 상태가 달라짐.
UM data·STATUS·MAC(기본 빌드)은 5회 모두 동일. MAC skip 빌드의 ft ±1 은 N5.
→ **coverage 지표는 `cov`(edge)를 1차 지표로 쓰고 `ft` 는 보조로만 쓴다** (R4 지표 정의에 전달).

### N5. MAC skip 빌드의 시드 재실행 ft ±1 (경미, 2026-10-31)
`OCUDU_FUZZ_SKIP_KNOWN=1` 빌드(`build/m4-878f34d`)의 `mac_ul_sch_pdu_fuzzer` 시드 13개를 5번 재실행했을 때 `cov` 는 5회 모두 146 으로 같고, `ft` 는 160/161/160/161/160 으로 1 차이 난다.
같은 시드를 기본 빌드로 재실행하면 144/159 로 5회 모두 같다. 임시 하니스(10-12)의 skip 행도 5회 모두 같았다.
관찰한 사실만 기록한다: 원인은 확정하지 못했고 (N3 과 같은 양상이나 같은 원인인지는 확인하지 않음), skip 정의·빌드 설정(`REQUIRE_FIELD_AWARE`)·하니스 변경·ASLR(2) 중 무엇 때문인지 분리 측정하지 않았다.
cov(edge)는 변하지 않으므로 규칙 5(coverage 는 `cov` 기준)와 일관되고, 재실행 결정성 열에는 △ 로 표기한다.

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
6. 다음 경우 기준선을 다시 잰다: OCUDU 기준 커밋 변경, `scripts/build.sh` 플래그 변경, 하니스 추가·변경(R2 MAC 하니스가 올라오면 MAC 행은 다시 측정 → **2026-10-31 main `878f34d` 의 `mac_ul_sch_pdu_fuzzer` 로 재측정함**. 이후 MAC 하니스·skip 정책이 바뀌면 다시 잰다).

## 재측정 방법

```bash
./scripts/build.sh
python3 oracle/noise_baseline.py --fuzz-time 600 --replays 5          # 시드: corpus/<layer>/...
python3 oracle/noise_baseline.py --seed-dir /tmp/seeds --targets rlc_um_data_sn6_fuzzer --fuzz-time 60
```

MAC 10-31 (main `878f34d`) 은 빌드를 둘로 나눠 만들고 `--build-dir` 로 지정해 동시에 돌렸다:

```bash
# 기본 빌드: 878f34d checkout (10-31 은 worktree /root/wt-noise) 에서, skip 미설정, REQUIRE_FIELD_AWARE 기본 OFF
cd /root/wt-noise
for m in fuzz coverage; do
  env -u OCUDU_FUZZ_SKIP_KNOWN BUILD_MODE=$m BUILD_DIR=/root/OCUDU_Fuzz/build/noise-878f34d/$m ./scripts/build.sh
done
# skip 빌드: /root/OCUDU_Fuzz (878f34d) 에서
cd /root/OCUDU_Fuzz
for m in fuzz coverage; do
  OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON BUILD_MODE=$m BUILD_DIR=/root/OCUDU_Fuzz/build/m4-878f34d/$m ./scripts/build.sh
done
# 측정 (빌드마다; <빌드> = noise-878f34d 또는 m4-878f34d). coverage 는 그 빌드를 만든 checkout 에서 실행 (위 경로 규칙)
python3 oracle/noise_baseline.py --build-dir /root/OCUDU_Fuzz/build/<빌드>/fuzz --targets mac_ul_sch_pdu_fuzzer --fuzz-time 600 --replays 5
```

coverage 는 그 빌드가 만들어진 소스 경로의 checkout 에서 실행한다 (`runner/coverage-baseline.md` 의 범위 필터 설명). skip 조건의 coverage 빌드도 `OCUDU_FUZZ_SKIP_KNOWN=1` 로 만들었다 (cmake "known-crash skip ON"), 기본 조건의 coverage 빌드는 skip 없음.

결과 원본은 `out/noise/<시각>/noise_baseline.json` (커밋 안 함). 이 문서의 표는 그 출력에서 옮겼다. MAC 10-31 원본은 `out/noise-20261031/{default,skip}/<시각>/noise_baseline.json`.
