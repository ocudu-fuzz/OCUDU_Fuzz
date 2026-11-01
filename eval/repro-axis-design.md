# 재현축(known-crash 재발견 시간) 설계 — MAC 파일럿 (R2, 초안·미합의)

> 상태: ⬜ 초안 (2026-11-01, R2). 근거 결정: D28(재현축 추가·실행 체계), D18(실행 옵션·보고 형식), D22/D28(같은 머신 = R1 Docker), D25(FA blend 50).
> 설정 파일: `runner/experiments/repro-axis-mac-pilot.json`(S-full), `runner/experiments/repro-axis-mac-pilot-nolbsr.json`(S-noLBSR, 보조).
> 추출: `eval/repro_axis_extract.py`.
>
> **이름 주의.** `eval/reproduction-rate-design.md`의 "재현율(축2) = 기존 테스트 인프라가 우리 crash를 재현하는 비율"과 **다른 실험**이다. 이 문서의 축은 "이미 아는 크래시를 각 arm이 처음부터 다시 찾기까지 걸리는 시간·실행 수"다. 보고서에서는 **"재발견 시간(time/execs-to-known-crash)"**으로 쓴다.

## 1. 무엇을 재는가

- 질문: 같은 coverage-guided libFuzzer 엔진 위에서, field-aware(FA, blend 50) 변형이 기본 바이트 변형(baseline)보다 **정답이 정해진 버그**에 더 빨리 도달하는가.
- 정답지: **MAC-LBSR-A** (`decode_lbsr` 빈 Long BSR payload 역참조, `ul_bsr.cpp:89`, 최소 입력 `3E 00`). `oracle/known_signatures.json` 시그니처로 판정한다.
- **가설 H-R(검증 대상, 결과 아님):** FA arm의 execs-to-MAC-LBSR-A 중앙값이 baseline보다 작다.
  - 근거(추측): FA mutator는 subheader의 L 필드·LCID를 필드 단위로 바꾸므로 "L=0" 같은 경계값을 바이트 무작위 변형보다 자주 만들 수 있다.
  - 반대 가능성(추측): blend라 generic 변형 비율이 절반이고, 정답이 바이트 1개 변경 거리라면 baseline도 즉시 찾는다(→ 4절 바닥효과).
- 새 크래시가 0이어도 arm을 비교할 수 있다는 점이 이 축의 장점이다. **발견되는 MAC-LBSR-A는 known이며 신규 crash·성과로 세지 않는다.**
- "순수 랜덤 대비"가 아니다. 두 arm 모두 같은 coverage-guided 엔진이고, 차이는 mutator뿐이다.

## 2. 설정

| 항목 | 값 | 근거 |
|---|---|---|
| 타깃 | `mac_ul_sch` 1개 | D28 (MAC 파일럿) |
| arm | baseline `mac_ul_sch_pdu_fuzzer` / field-aware `mac_ul_sch_pdu_fa_fuzzer` + `OCUDU_MUTATE_FA_RATIO=50` | D25 |
| **skip-known** | **OFF** (`OCUDU_FUZZ_SKIP_KNOWN` unset, 별도 `BUILD_DIR`) | 이 축의 전제. M4/M6 캠페인(D18⑨ ON)과 반대 |
| libFuzzer | `-len_control=100`, `max_len 4096`, `timeout 5`, `rss_limit_mb 2048` | D18①③ |
| 예산 | 300초 / run | 파일럿. 정답이 수 초 안에 나올 것으로 예상(추측) → 미발견 시 중도절단으로 처리 |
| 반복 | 5회 (base_seed 7000, rep k = 7000 + 1,000,000·k, 두 arm 같은 seed) | D18⑦. D28은 "1회 파일럿"이지만 1회로는 주장 불가라 5회로 올림. 시간이 없으면 `--reps 1`은 스모크로만 쓰고 결과로 쓰지 않는다 |
| 병렬도 | 1 | 단일 타깃이라 D18③의 4를 줘도 러너가 1로 캡 → 실효값 같음, 명시 기록 |
| 머신 | R1 Docker, 두 실험·두 arm·모든 rep 같은 컨테이너 | D22/D28 |
| 시드 | S-full = 커밋된 13개 / S-noLBSR = Long BSR 시드 2개를 뺀 11개 | 3절 |

**타이밍 오염 처리.** 러너는 rep 안에서 baseline → FA를 **순차** 실행한다(동시 실행 없음, rep마다 arm이 교대하므로 시간대 드리프트가 양쪽에 분산). 이 실험이 도는 동안 **같은 머신에서 다른 퍼징(장시간 사냥, M6 axis1 등)을 돌리지 않는다.** 7절 0단계에서 확인한다.

## 3. 시드 확인 결과 (2026-11-01, main `35a18b5`)

- `corpus/mac/mac_ul_sch_pdu_fuzzer/` 13개 전부 hex로 확인: `3E00`·`3C00`·`3E0038`을 **어느 위치에도 포함하지 않음**(부분 문자열 검사). `edge_long_bsr_l0`(`3E 00`)은 이미 제외돼 있음(`corpus/mac/README.md`).
- 그러나 두 시드가 정답에서 **바이트 1개** 거리다(사실):
  - `long_bsr_lcid62_f0_l2.bin` = `3E 02 3F 10` → L(2번째 바이트)만 `00`이면 `3E 00 …` = MAC-LBSR-A 입력
  - `long_trunc_bsr_lcid60_f0_l1.bin` = `3C 01 80` → `3C 00 …`
- 그래서 S-full에서는 **두 arm 모두 1초 안팎에 찾아 차이가 기동 시간에 묻힐 가능성이 크다(추측, 파일럿으로 확인).** 근거: noise-baseline(10-31)에서 skip OFF baseline이 분당 수백 회 LBSR 크래시를 냄.
- 보조 조건 **S-noLBSR**: 위 2개를 뺀 11개. Long BSR LCID(60/62)를 퍼저가 스스로 만들어야 하므로 거리가 늘어난다(예: `3D 07`→`3E 00`은 2바이트). 정의상 "구조 지식이 도움이 되는가"를 더 잘 가를 것으로 기대(추측).
- 파일럿은 **두 조건을 같은 세션에 모두** 돌리고, M6 본 실험의 시드 조건은 파일럿 결과로 정한다(5절 판정 규칙).

## 4. 지표

| 지표 | 출처 | 비고 |
|---|---|---|
| **first_execs** (주지표) | `results.jsonl`에서 `known == "MAC-LBSR-A"`인 첫 레코드의 `cases_total` | 기동 시간·exec/s 영향을 받지 않음. "탐색 효율" |
| **first_s** | 같은 레코드의 `elapsed_s` | 프로세스 기동·시드 로드·크래시 후 종료 포함(세그먼트 종료 시각). "실사용 시간" |
| lbsr_any | MAC-LBSR-A 또는 B 첫 발견 | 같은 근본 원인(빈 payload)의 두 증상. 참고열 |
| exec/s, cov, ft, valid_ratio | 같은 run | 보조. FA는 커스텀 mutator 비용으로 exec/s가 낮을 수 있음 |
| target_hits | run 중 MAC-LBSR-A 횟수 | 참고(발견 후 계속 재시작하므로 "재발견 빈도") |

- `runner/metrics.py`의 `first_crash_s`는 **아무 finding**(B·timeout 포함)의 첫 시각이라 이 축의 주지표가 아니다. 주지표는 `eval/repro_axis_extract.py`로 뽑는다.
- 보고 형식(D18⑦): arm별 **"발견 k/n · 발견 run 중앙값 (최소~최대)"**. 평균·표준편차는 쓰지 않는다.
- 미발견 run은 "300초 안에 못 찾음"(우측 중도절단). 발견 run만의 중앙값은 k가 다를 때 편향되므로 **k/n을 먼저 읽는다.**

## 5. 판정 규칙 (R4 해석용)

1. **유효성 먼저.** 모든 run의 `build_info.skip_known = OFF`(추출 스크립트가 아니면 거부), FA_RATIO 기록 존재, salvaged(킬 회수) run 없음.
2. **바닥효과 점검.** 7절 3단계에서 잰 기동 하한(`-runs=0` 시간)을 F라 할 때, 두 arm의 first_s 중앙값이 모두 F+1초 이내이거나 first_execs 중앙값이 초기 시드 실행 수준(수십~수백)이면 → **"S-full 판정 불가(바닥효과)"**로 보고하고 S-noLBSR 결과로 본다.
3. **방향 판정(파일럿).**
   - FA의 k ≥ baseline k **이고** first_execs 중앙값이 더 작음 → "가설 방향과 일치(파일럿, n=5)". 범위(최소~최대)가 겹치지 않으면 그 사실을 함께 적는다.
   - 비슷하거나 반대 → 그대로 "차이 없음/반대"로 보고. 기각도 결과다.
   - first_execs는 FA가 짧은데 first_s는 길다 → "실행당 효율은 우위, 벽시계는 mutator 비용으로 상쇄"로 둘 다 적는다(어느 쪽도 숨기지 않음).
4. **주장 수준.** n=5로는 유의성을 주장하지 않는다. M6 본 실험은 파일럿 분산을 보고 반복 수를 정하고(권장 10회 이상), Mann-Whitney U(양측)와 효과크기 Vargha-Delaney Â12를 함께 보고한다(퍼징 평가 관행; Klees et al., CCS 2018).
5. **일반화 한계.** 타깃 1개·버그 1개(같은 원인의 2시그니처)다. "FA가 이 버그를 더 빨리 찾는다" 이상으로 일반화하지 않는다.

## 6. 넘길 내용

**R1(실행)**
- 7절 명령 그대로. 특히 ① `--build-dir build/fuzz-noskip` 누락 금지(기본값 `build/fuzz`는 skip ON 빌드일 수 있음 → 전 rep 미발견), ② 실행 중 같은 머신 다른 퍼징 금지, ③ `OCUDU_MUTATE_FA_RATIO` 스냅샷 파일 보관(러너가 env를 아직 기록하지 않음, `runner/README.md`).
- 결과 위치(`out/experiments/<name>-<stamp>/`)와 env 스냅샷, `build_info.txt`의 skip_known 줄, 기동 하한 F를 #27(또는 상황판)에 남김.
- 예상 소요: 2조건 × 5 rep × 2 arm × 300초 ≈ 100분 + 기동·지표 계산.

**R4(해석)**
- 5절 규칙으로 판정. 표는 `repro_axis_extract.py` 요약 표를 그대로 쓰되 "known = 정답지, 신규 아님" 문구 유지.
- **FA 우수성은 가설이지 결과가 아니다.** 파일럿은 방향과 바닥효과 여부, M6 본 실험의 시드 조건·반복 수를 정하는 데만 쓴다.

**R2(본인 후속)**
- `harness/mac/mac_fa_mutator.cpp` 10행 주석이 "기본 100"으로 낡음(실제 코드 기본 50, 116행 이하). 동작 영향 없음, 다음 PR에서 정리.

## 7. 실행 명령 초안 (R1 Docker, 저장소 루트)

```bash
cd /path/to/ocudu_fuzz            # 컨테이너 안 저장소 루트
git pull && git rev-parse --short HEAD

# 0) 같은 머신에서 다른 퍼징이 없는지 (있으면 끝날 때까지 대기)
pgrep -af '_fuzzer|experiment.py' || echo "OK: 다른 퍼징 없음"

# 1) skip-known OFF 빌드 — 캠페인용 build/fuzz 와 분리
unset OCUDU_FUZZ_SKIP_KNOWN       # 정의만 돼 있어도(=0) ON 이 되므로 반드시 unset
BUILD_DIR=$PWD/build/fuzz-noskip ./scripts/build.sh
grep -E '^skip_known' build/fuzz-noskip/harnesses/build_info.txt
#   기대: skip_known=OFF / skip_known_env=unset  (아니면 중단)

# 2) 정답 확인: 3E00 이 두 바이너리에서 실제로 ul_bsr.cpp:89 로 죽는지
printf '\x3e\x00' > /tmp/lbsr_a.bin
for b in mac_ul_sch_pdu_fuzzer mac_ul_sch_pdu_fa_fuzzer; do
  echo "== $b"; build/fuzz-noskip/harnesses/$b /tmp/lbsr_a.bin 2>&1 | grep -m2 -E 'ul_bsr.cpp|runtime error|ERROR:'
done

# 3) 시드 준비·검사 + 기동 하한 F
S=out/seeds/repro-axis-mac-nolbsr
rm -rf $S && mkdir -p $S && cp corpus/mac/mac_ul_sch_pdu_fuzzer/*.bin $S/
rm $S/long_bsr_lcid62_f0_l2.bin $S/long_trunc_bsr_lcid60_f0_l1.bin
python3 - <<'PY'
from pathlib import Path
bad = [bytes.fromhex(h) for h in ("3e00", "3c00", "3e0038")]
for d in ("corpus/mac/mac_ul_sch_pdu_fuzzer", "out/seeds/repro-axis-mac-nolbsr"):
    files = sorted(Path(d).glob("*.bin"))
    hits = [f.name for f in files if any(b in f.read_bytes() for b in bad)]
    print(d, len(files), "files", "FORBIDDEN:" if hits else "clean", hits or "")
PY
#   기대: 13 files clean / 11 files clean
for b in mac_ul_sch_pdu_fuzzer mac_ul_sch_pdu_fa_fuzzer; do
  /usr/bin/time -f "$b startup %e s" build/fuzz-noskip/harnesses/$b -runs=0 corpus/mac/mac_ul_sch_pdu_fuzzer/ 2>&1 | tail -1
done

# 4) 실행 — 반복(rep 5회)·arm 교대는 러너가 한다. 바깥에서 for 루프로 감싸지 말 것(seed 중복)
export OCUDU_MUTATE_FA_RATIO=50   # FA arm 만 읽음, baseline 은 무시
STAMP=$(date +%Y%m%d-%H%M%S)
{ date -Is; git rev-parse HEAD; env | grep -E '^OCUDU_' | sort; } > out/repro-axis-env-$STAMP.txt
nohup bash -c '
  for cfg in repro-axis-mac-pilot repro-axis-mac-pilot-nolbsr; do
    python3 runner/experiment.py runner/experiments/$cfg.json --build-dir build/fuzz-noskip || exit 1
  done' > out/repro-axis-$STAMP.log 2>&1 &
echo "PID $!  log: out/repro-axis-$STAMP.log"

# 5) 추출 (두 실험 디렉터리; 'pilot-2*' 패턴은 nolbsr 디렉터리를 섞지 않기 위함)
python3 eval/repro_axis_extract.py \
  out/experiments/repro-axis-mac-pilot-2*/ out/experiments/repro-axis-mac-pilot-nolbsr-2*/ \
  --csv out/repro-axis-pilot-$STAMP.csv
```

## 8. 알려진 한계

- `elapsed_s`는 크래시가 난 세그먼트의 **종료 시각**이다(크래시 리포트 출력·종료 포함, 1초 미만 추정). 두 arm에 같게 들어가지만 바닥효과 판정 때 고려한다.
- 러너는 런타임 env(`OCUDU_MUTATE_FA_RATIO`)를 기록하지 않는다 → 7절 4단계 스냅샷 파일이 유일한 기록이다.
- `repro_axis` 블록은 러너가 읽지 않는 메타데이터다(`experiment.json`의 `config`에 그대로 보존됨). skip-known OFF는 빌드에서만 보장되므로 `build_info` 확인과 추출 스크립트의 거부 검사로 이중 확인한다.
- `repro_axis_extract.py`는 2026-11-01 합성 데이터로만 동작 확인했다. 첫 실제 결과에서 R1·R2가 표 1줄을 `results.jsonl`과 손으로 대조한다.
