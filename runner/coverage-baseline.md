# coverage 기준선 (2026-10-12)

주인: R1 · M2 "coverage 기준선 (llvm-cov, MAC/RLC 한정)"

R4 지표 정의의 Coverage = "line/branch/function, llvm-cov 기준, MAC/RLC 대상 파일 한정". 이 값을 재는 도구와 첫 기준값.

## 재는 방법

```bash
BUILD_MODE=coverage ./scripts/build.sh                    # build/coverage (sanitizer 없음, -fprofile-instr-generate -fcoverage-mapping)
python3 runner/coverage.py --run-dir out/runs/<run_id>     # 러너가 만든 corpus 재실행 → <run_dir>/coverage.json
python3 runner/coverage.py --corpus-root corpus            # 시드만
python3 runner/coverage.py --run-dir out/runs/<run_id> --html   # 파일별 HTML 리포트 (M3 "coverage 리포트")
```

- 퍼징은 `build/fuzz`(ASan+UBSan)로 하고, coverage 는 그 corpus 를 `build/coverage` 바이너리로 **재실행**해서 잰다 (OSS-Fuzz 와 같은 방식). 퍼징 속도에 영향 없음.
- **범위:** MAC 타깃 = `third_party/ocudu/lib/mac/`, RLC 타깃 = `lib/rlc/` 아래 파일 중 **그 하니스 바이너리에 들어간 것**.
  헤더에 있는 inline 함수는 하니스가 쓰지 않아도 분모에 들어간다(clang 이 unused 함수 레코드를 남김). 그래서 **같은 타깃끼리만 비교**한다.
- 크래시 입력은 러너가 corpus 에서 빼므로 재실행이 중간에 멈추지 않는다. 그래도 멈추면 하나씩 다시 돌린다.

## 기준값

시드 = 노이즈 기준선과 같은 시드(R3 합성 시드, MAC 임시 시드 3개). 600초 = libFuzzer 기본 mutation 으로 600초 퍼징한 뒤 corpus (`oracle/noise-baseline.md` 와 같은 실행).

| 타깃 | 범위 파일 | line 시드 → 600초 | branch 시드 → 600초 | function 시드 → 600초 | corpus |
|---|---|---|---|---|---|
| `rlc_um_data_sn6_fuzzer` | rlc_um_pdu.h | 27.9% → 30.2% (39/129) | 44.7% → 47.4% (18/38) | 2/5 → 2/5 | 8 → 12 |
| `rlc_um_data_sn12_fuzzer` | rlc_um_pdu.h | 37.2% → 41.9% (54/129) | 65.8% → 71.1% (27/38) | 2/5 → 2/5 | 9 → 17 |
| `rlc_am_data_sn12_fuzzer` | rlc_am_pdu.h | 27.2% → 27.2% (37/136) | 46.7% → 46.7% (14/30) | 2/11 → 2/11 | 9 → 12 |
| `rlc_am_data_sn18_fuzzer` | rlc_am_pdu.h | 33.1% → 33.1% (45/136) | 60.0% → 60.0% (18/30) | 2/11 → 2/11 | 10 → 14 |
| `rlc_am_status_sn12_fuzzer` | rlc_am_pdu.cpp/.h 등 | 28.5% → 33.6% (177/527) | 30.4% → 44.9% (62/138) | 10/25 → 10/25 | 14 → 136 |
| `rlc_am_status_sn18_fuzzer` | rlc_am_pdu.cpp/.h 등 | 29.0% → 34.2% (180/527) | 30.4% → 44.9% (62/138) | 10/25 → 10/25 | 14 → 156 |
| MAC 임시 하니스 | mac_ul_sch_pdu.cpp/.h, ul_bsr.cpp/.h, lcid_ul_sch.h, ul_phr.h, ul_ta_report.h | 30.9% → **79.3%** (218/275) | 28.3% → **60.5%** (92/152) | 20/41 → 28/41 | 3 → 517 |
| MAC 임시 하니스 + skip | 같음 | 30.9% → 79.3% | 28.3% → 60.5% | 20/41 → 28/41 | 3 → 283 |

## 읽는 법

- **RLC data 파서(UM/AM)는 시드만으로 거의 포화.** 대상 함수(`rlc_*_read_data_pdu_header`) 자체는 작고, 분모의 나머지는 같은 헤더의 쓰이지 않는 함수다.
  field-aware 와 baseline 의 차이가 coverage 로는 거의 안 보일 가능성이 크다 → 이 타깃은 **valid ratio·crash 쪽 지표가 더 중요**(R4 참고).
- **RLC STATUS 와 MAC 은 퍼징으로 늘어난다.** branch 기준 STATUS +14.5%p, MAC +32.2%p. 비교 실험에서 coverage 차이를 보기 좋은 타깃.
- **MAC skip 여부는 MAC 파일 범위 coverage 를 바꾸지 않았다** (10분 기준). libFuzzer `cov` 216 vs 232 차이는 lib/mac 밖(byte_buffer 등)이다.
- libFuzzer 의 `cov:` 숫자(edge, 전체 바이너리)와 이 표(llvm-cov, MAC/RLC 파일만)는 다른 지표다. 발표·비교에는 이 표를 쓴다.

MAC 행은 R2 하니스가 올라오면 다시 잰다 (`oracle/noise-baseline.md` 판정 규칙 6).
