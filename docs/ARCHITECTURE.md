# ARCHITECTURE — OCUDU_Fuzz 구조

OCUDU(오픈소스 5G gNB)의 MAC·RLC 계층을 무선 장비 없이 소프트웨어만으로 퍼징한다.
libFuzzer(coverage-guided, in-process) + ASan/UBSan, OCUDU 소스를 읽고 하니스를 직접 붙이는 화이트박스 방식이다.
OCUDU는 `third_party/ocudu` submodule의 고정 커밋 `ef6f83ce`만 쓰고 원본은 수정하지 않는다.

## 1. 파이프라인

```mermaid
flowchart LR
  S[schemas/<br>필드 정의] --> MU[mutation/<br>field-aware 변형]
  C[corpus/<br>시작 시드] --> RU
  H[harness/<br>퍼징 진입점] --> B[scripts/build.sh<br>OCUDU + 하니스 빌드]
  MU --> B
  B -->|manifest.tsv<br>build_info.txt| RU[runner/<br>실행·기록]
  RU -->|종료코드 + 로그| O[oracle/<br>분류·stack_hash]
  O -->|results.jsonl| E[eval/<br>지표·비교]
  O -->|재현 케이스| F[findings/]
```

## 2. 폴더 지도

| 폴더 | 역할 | 들어가는 것 → 나오는 것 |
|---|---|---|
| `third_party/ocudu` | 퍼징 대상 (submodule, 고정 커밋) | — |
| `harness/` | 퍼징 진입점(`LLVMFuzzerTestOneInput`)과 빌드 틀 | 입력 바이트 → OCUDU 함수 호출 |
| `mutation/` | 필드를 아는(field-aware, FA) 변형 라이브러리 | 스키마 + 입력 → 변형된 입력 |
| `schemas/` | MAC·RLC PDU 필드 정의 JSON, 스키마 검사 도구(`tools/`) | → mutation |
| `corpus/` | 공식 7타깃의 시작 시드 | → runner |
| `scripts/` | 의존성 설치, 빌드, 저장소 운영 스크립트 | → `build/fuzz/harnesses/` |
| `runner/` | 실행(`run.py`), 실험(`experiment.py`), 지표(`metrics.py`), coverage | 바이너리 → `out/runs/…` |
| `oracle/` | 크래시 분류(`triage.py`), 최소화, 알려진 크래시 목록, sanitizer 설정 | 종료코드·로그 → class·kind·stack_hash |
| `eval/` | 지표 정의, 실험 설계, 결과(`results/`), 분석 도구(coverage-map·deep-coverage·OAI 비교) | 실행 결과 → 표·그림 |
| `findings/` | 크래시 재현 케이스 (외부 공유 금지) | — |
| `docs/` | 계약·결정·보고서·작업 기록 | — |

## 3. 빌드 — `scripts/build.sh`

1. submodule이 `ef6f83ce`인지, 수정이 없는지 확인한다. 다르면 중단한다.
2. `cmake -S third_party/ocudu`로 OCUDU를 최상위 프로젝트로 configure한다. 우리 트리는 `CMAKE_PROJECT_ocudu_INCLUDE` hook(`harness/common/cmake/ocudu_fuzz_hook.cmake`)이 OCUDU가 `ENABLE_FUZZTESTS`를 읽는 시점에 끼워 넣는다. 연결 지점이 사라지면 configure가 에러로 멈춘다.
3. fuzz 모드는 OCUDU 라이브러리 전체에 `-fsanitize=fuzzer-no-link` + ASan + UBSan(no-recover)를 건다. coverage 모드(`BUILD_MODE=coverage`)는 sanitizer 없이 llvm-cov 계측만 한다.
4. `ocudu_fuzz_harnesses` 타깃만 빌드한다(gNB 전체 아님). 결과는 `build/fuzz/harnesses/`에 나온다.
   - `manifest.tsv`: 이름이 `*_fuzzer`·`*_probe`인 실행파일 목록(name·layer·path). 러너가 이걸로 타깃을 찾는다.
   - `field_aware.tsv`, `build_info.txt`: 커밋·빌드 옵션·FA mutator·skip-known·스키마 해시. 러너가 `run.json`에 옮겨 적는다.

`harness/common/targets.json`은 공식 타깃 7개(id·layer·sn_bits·base·field_aware 이름)의 **유일한 목록**이다. CMake(`cmake/targets.cmake`)와 러너(`runner/experiment_configs.py`)가 같은 파일을 읽는다.
등록 헬퍼는 3개다: `ocudu_fuzz_add_harness`, `ocudu_fuzz_add_field_aware`(링크 때 `LLVMFuzzerCustomMutator`가 없으면 실패), `ocudu_fuzz_add_harness_pair`.

**기본 빌드 = fuzzer 14개(MAC 1쌍 + RLC 6쌍, 각 쌍은 baseline + FA) + `r1_contract_probe` 1개 = manifest 항목 15개(헤더 1줄 별도).**
`OCUDU_FUZZ_EXTRA_LAYERS="<dir>;<dir>"`로 아래 4절의 ②~④ 하니스를 추가로 빌드한다(manifest layer = `extra:<폴더명>`).

## 4. 하니스 — `harness/`

| 종류 | 위치 | 입력 | 빌드 |
|---|---|---|---|
| ① 공식 파서 하니스 7쌍 | `harness/mac/`, `harness/rlc/` 루트 | PDU 1개 (raw bytes) | 기본 |
| ② 시퀀스 하니스 3개 (계약 국면2) | `harness/rlc/um_rx_seq`, `am_rx_seq`, `am_tx_seq` | TLV 이벤트 목록 `[type][len][content]` (PDU / 시간 진행) | extra layer |
| ③ 엔티티 하니스 4개 | `harness/rlc/um_rx`, `am_rx`, `am_tx`, `harness/mac/ul_rx` | PDU 1개 → 실제 수신 함수(`handle_pdu` 등) | extra layer |
| ④ 회귀 테스트 1개 | `harness/rlc/um_rx_timer_fix` | gtest (퍼저 아님) | extra layer |

공통 헤더 `harness/common/include/ocudu_fuzz/harness_common.h`: `silence_loggers`, `make_byte_buffer`, `observe`, `count_input`.

공식 MAC 하니스(`mac_ul_sch_pdu_fuzzer.cpp`)의 흐름:
`unpack()` → `count_input(성공 여부)` → 실패면 `return 0` → 각 subPDU를 LCID별 CE 디코더(`decode_lbsr` 등)로 넘김 → `return 0`.

### 하니스 ↔ 러너 계약 ([contracts/harness-runner.md](contracts/harness-runner.md))
H1 진입점 · H2 입력 1개 = PDU 1개(국면2는 이벤트 시퀀스) · H4 입력 사이에 상태를 남기지 않음 · H5 항상 `return 0` · H6 `exit()`·`abort()` 금지(국면2 오라클 abort는 예외) · H7 알려진 크래시 skip은 기본 빌드에 넣지 않음(`OCUDU_FUZZ_SKIP_KNOWN`으로 opt-in) · H8 이름 `<대상>_fuzzer` · H9 시드 위치 · H10 `count_input(accepted)` 입력당 1번(국면2는 PDU 이벤트마다) · H11 `count_mutation`.

## 5. 변형 — `mutation/`, `schemas/`

- **baseline**: libFuzzer 기본 변형만 쓴다.
- **FA(field-aware)**: `LLVMFuzzerCustomMutator`가 스키마의 필드 경계를 알고 값을 바꾼다. **blend 기본 50%**(D25): 호출의 50%는 FA, 50%는 libFuzzer 기본 변형. `OCUDU_MUTATE_FA_RATIO`(0~100)로 바꾼다(0 = passthrough).
- MAC: `schemas/mac_ulsch_schema.json`을 **실행할 때** 로드한다(`mutation/common`·`mutation/mac` 라이브러리, 연결부 `harness/mac/mac_fa_mutator.cpp`). 로드에 실패하면 조용히 넘어가지 않고 abort한다.
- RLC: `schemas/rlc_pdu_schema.json`을 **빌드할 때** `mutation/rlc/generate_layout.py`가 C++ 헤더로 생성한다(`harness/rlc/CMakeLists.txt`가 빌드).
- `schemas/config_schema.json`은 설계 산출물이며 코드에서 읽지 않는다.

## 6. 실행 — `runner/`

- `run.py`: manifest에서 타깃을 골라 시간·케이스 예산으로 실행한다. finding이 나면 재시작해서(segment) 캠페인을 이어 간다. sanitizer 환경은 `oracle/sanitizer.env`로 고정한다. 출력은 `out/runs/<id>/`(`run.json`, segment당 한 줄인 `results.jsonl`, `summary.json`)이고 커밋하지 않는다. 종료 상태: 0 = 신규 finding 없음, 1 = 신규 있음, 2 = 인프라 오류.
- `experiment.py`: baseline·FA(·passthrough) arm × 반복 N회. 모든 arm과 반복에 같은 시드 snapshot을 준다. 시드는 `corpus/<layer>/<target>/`에서 찾고, 없으면 실험을 거부한다. 실험 설정은 `runner/experiments/*.json`(M4 예비, M6 축1, 재현축)에 있다.
- `metrics.py`: valid_ratio(H10), exec/s, line/branch coverage, unique crash(stack_hash), 첫 crash 시각 등을 계산한다. 정의는 `eval/metrics-definitions.md`에 있다.
- `selftest.sh`: `r1_contract_probe`에 오류 종류별 입력을 넣어 종료코드·분류가 계약표와 같은지 확인한다.

## 7. 판정 — `oracle/`

`sanitizer.env`가 ASan·UBSan·LSan의 종료코드를 86으로 통일하고 `abort()`도 스택이 있는 리포트로 바꾼다. `triage.py`는 **종료코드로 class를 정하고**, 로그의 `SUMMARY:`/`runtime error:` 줄로 kind를 정한다.

| 종료코드 | class |
|---|---|
| 0 | ok |
| 86 | sanitizer / abort (`asan:abrt`) / leak |
| 77 | libFuzzer 자체 검출 (`target_exited` = H6 위반, `deadly_signal`, leak) |
| 70 / 71 | timeout / oom |
| 124 | wall_timeout (리포트 헤더가 남아 있으면 원래 class로 구제) |
| 그 외 | infra_error (sanitizer 리포트인데 1이면 `contract_violation` 경고) |

- **stack_hash** = `sha1(kind | 상위 프레임 3개)` 앞 16자리. 프레임은 `LLVMFuzzerTestOneInput` 위쪽에서 sanitizer·런타임 프레임을 뺀 `함수@파일:줄`이다. 같은 hash = 같은 크래시로 묶는다.
- **알려진 크래시**: `known_signatures.json`의 `frames_all`이 상위 프레임에 모두 있으면 `known:<id>`로 표시하고 신규 집계에서 뺀다. kind는 비교하지 않는다(ASan과 UBSan이 같은 결함을 다르게 보고할 수 있어서).
- `minimize.py`: 크래시 입력을 줄이고 stack_hash가 그대로인지 확인한다.
- 한계: 리포트가 첫 줄만 찍히고 끊기면(스택 없음) 프레임이 비어 known 매칭이 안 되고 `NEW candidate`로 집계된다. 그 입력을 `triage.py repro`로 따로 돌리면 정상 분류된다(2026-12-06 재현성 검증). 알려진 크래시가 반복되는 기본 빌드로 퍼징할 때 생겼다.

### triage 사다리
①발견(sanitizer) ②재현(3/3 + stack_hash) ③원인(코드 근거) ④도달성(악성 UE가 실제로 보낼 수 있는가) ⑤영향. "취약점"이라는 말은 ⑤ 이후에만 쓴다.
현재: decode_lbsr(MAC-LBSR-A/B) = ④, O1 = ③, O2 = ②.

## 8. 평가 — `eval/`

- 설계 문서: `metrics-definitions.md`, `baseline-design.md`, `repro-axis-design.md`(재현축), `reproduction-rate-design.md`, `final-report-outline.md`.
- 결과: [`eval/results/`](../eval/results/README.md) (M4 예비 배치, M6 축1·재현축 요약). 원본 데이터는 GitHub 릴리스에 있다.
- 분석 도구: `coverage-map/`(기존 하니스 도달 범위), `deep-coverage/`(깊은 하니스 전후 비교), `oai-evaluation/`·`oai-um/`(OAI RLC UM 비교 실험). 스크립트·테스트·결과 JSON이 함께 있다.

## 9. 이름 규칙에 대해

코드 안의 `r1_contract_probe`, `r3_rlc_*`, `R3_RLC_SN_BITS`, `R3_CHECK`, probe 입력 magic `"R1P:"` 같은 접두어는 진행 당시 작업 분담 표기의 흔적이다. 빌드·러너·테스트가 이 이름을 참조하므로 바꾸지 않았다.

## 10. 검증 상태 (2026-12-06)

| 대상 | 방법 | 결과 |
|---|---|---|
| 빌드 틀 (`harness/common`) | `harness/common/tests/test_targets.py` — 가짜 입력으로 cmake + clang-18 실제 빌드 | 25개 중 24 통과, 1 skip(OCUDU 헤더 필요) |
| oracle | `oracle/test_*.py` | 통과 |
| runner | `runner/test_*.py` (`runner/` 안에서 실행) | 통과 |
| 스키마·분석 도구 | `schemas/tools/check_rlc_schema.py`, `eval/coverage-map`·`eval/deep-coverage` 테스트 | 통과 |
| OCUDU 포함 전체 빌드·실행·decode_lbsr 재현 | clean clone에서 README 절차 그대로 (WSL2, 2026-12-06) | 빌드 ✅(기본 170초·extra 203초), decode_lbsr sig-a·sig-b 3/3 + known 매칭 ✅. 기본 빌드로 60초 퍼징하면 크래시 리포트가 끊긴 segment가 `NEW candidate`로 잡힘 → 퍼징은 skip-known 빌드로 하도록 README 수정. [기록](reports/repro-check-2026-12-06.md) |
