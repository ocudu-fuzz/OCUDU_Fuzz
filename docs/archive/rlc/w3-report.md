# R3 · W3 보고 (10/19)

- 최초 작성일은 2026-10-19이며 담당은 R3 (@wjdalswl)임.
- 2026-10-20에 PR #22와 겹치는 config 변경을 타깃 연결 메타데이터 추가로 좁히고 병합 보존 검사를 다시 수행함.
- RLC baseline 파서 6개 타깃의 Linux 빌드부터 러너·오라클·H10·coverage까지 연결 검증 완료함.
- W2에서 작성한 초기 wrapper·스키마·시드를 바탕으로 W3에서 H10 리뷰 수정, 공통 빌드 연동, 실제 Linux 실행과 config entry 반영을 완료함.
- [PR #12](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/12)가 main `7de2baa`로 병합됐으며, 실제 실행 코드 revision은 `26a292472175bf6e035f6a98bda6930d0ece32e3`임.
- D10에 따라 `config_schema.json`의 RLC entry에 A-03 참조와 실행 타깃 연결만 추가하고 검증 스크립트 보완함.
- 최종 config 구현 커밋은 `79356e89237524037ea732e675a19d1e8a29b598`임.
- 이 보고에서 E2E는 파서 퍼징 도구 흐름의 연결을 의미하며 UE↔gNB 무선 통신·재조립 엔티티 상태 검증은 포함하지 않음.

## 1. 이번 주 수행 내용과 산출물

| 작업 | 실제 코드·산출물 | 결과 |
|---|---|---|
| 기존 wrapper의 H10 리뷰 수정 | [UM wrapper](../../../harness/rlc/rlc_um_data_fuzzer.cpp), [AM data wrapper](../../../harness/rlc/rlc_am_data_fuzzer.cpp), [AM STATUS wrapper](../../../harness/rlc/rlc_am_status_fuzzer.cpp) | W2의 3개 parser family × SN 설정 2종은 유지하고 판정 및 버퍼 실패 경로에 입력당 집계를 추가함 |
| 공통 빌드·coverage 리뷰 수정 및 Linux 검증 | [R3 CMake](../../../harness/rlc/CMakeLists.txt), [재현 절차](../../../harness/rlc/README.md) | sanitizer 하드코딩을 공통 helper·모드별 flags로 바꾸고 fuzz/coverage 빌드·링크 6개씩 확인함 |
| 신규 H10 실행 회귀 검사 | [check_runtime.py](../../../harness/rlc/check_runtime.py) | 실제 바이너리에 정상·빈·잘린 입력 18개를 넣고 parser 결과와 callback 수를 대조함 |
| RLC config 연결 정보 추가 | [config_schema.json의 layers.RLC](../../../schemas/config_schema.json) | 기존 내용을 유지하고 6개 profile ID에 target·함수·소스 위치 및 A-03 참조 연결함 |
| config 병합·회귀 검사 | [check_config_entry.py](../../../schemas/tools/check_config_entry.py) | main 전체 내용 보존, profile/CMake/원본 소스 정합성, PR #22 양방향 3-way 병합 검사 6개 통과함 |
| 스키마 기준 유지 | [RLC field catalog](../../../schemas/rlc_pdu_schema.json), [check_schema.py](../../../schemas/tools/check_rlc_schema.py) | 기존 비트 배치·조건부 필드 검사 6개 재통과함 |
| 실행 증거 정리 | [PR #12 리뷰 대응 검증 기록](review-validation-2026-10-19.md) | 환경·실행 예산·coverage 범위·원본 로그 위치 기록함 |

### H10 판정 집계

```cpp
  auto pdu = ocudu_fuzz::make_byte_buffer(data, size);
  if (!pdu) {
    ocudu_fuzz::count_input(false);
    return 0;
  }
  ocudu::rlc_um_pdu_header header{};
  // false means an ordinary rejected input, never a fuzzer crash/oracle.
  const bool accepted = ocudu::rlc_um_read_data_pdu_header(pdu.value(), sn_size, &header);
  ocudu_fuzz::count_input(accepted);
```

- `make_byte_buffer`는 빈·잘린 바이트도 그대로 복사하며 생성 실패 시 rejected 1회를 집계하고 반환함.
- `accepted`에는 실제 UM parser의 `bool` 반환값을 저장하며 AM data·STATUS wrapper도 같은 규칙을 적용함.
- `count_input(accepted)`는 parser 판정 직후 한 번 호출하여 입력 수와 accepted 수를 기록함.
- rejected를 crash로 바꾸지 않으며 parser 판정과 sanitizer 오류를 구분함.
- LSan이 같은 입력을 다시 실행하면 callback도 다시 발생하므로 검사 스크립트가 libFuzzer의 실제 callback 수와 H10 증가량을 비교함.

## 2. RLC config 연결 정보와 PR #22 보존

- [decision-log.md의 D10](../../decision-log.md)에 따라 RLC entry는 R3, config 전체 완성은 R4 소관으로 구분함.
- PR #36은 main `7de2baa`를 기준으로 유지하며 R4 브랜치의 파일이나 커밋을 가져오지 않음.
- `schemas/config_schema.json`의 `layers.RLC`에 다음 4개 키만 추가함.
- 추가 키를 제거하면 기존 RLC fields·설명부터 MAC·top-level까지 원본 main 파일의 모든 바이트가 같음을 검사함.

| 추가 키 | 값 또는 구조 | 연결 의미 |
|---|---|---|
| `field_catalog` | `schemas/rlc_pdu_schema.json` | R3의 기존 A-03 필드 정의를 참조함 |
| `field_catalog_format_version` | `1` | 참조하는 A-03 형식 버전을 고정함 |
| `source_revision` | `ef6f83ce1c` | 함수 위치를 확인한 OCUDU 소스 revision을 고정함 |
| `profile_bindings` | profile ID → `target`, `entrypoint`, `source` | 기존 profile ID를 실제 실행 파일과 함수에 연결함 |

- `profile_bindings`에는 `mode`, `pdu_kind`, `sn_bits`를 중복 정의하지 않음.
- AM18 표준 옵션, SI와 재조립 상태 분리, TM 제외, poll 적용 범위 및 기존 entry 설명 정정은 [R4 PR #22](https://github.com/ocudu-fuzz/OCUDU_Fuzz/pull/22)에 이미 반영된 범위임.
- 이 정정 내용을 PR #36에서 별도 구조로 덮어쓰지 않고 PR #22의 `valid_profiles`, `fields`, `role`, `kind`, 정수 `priority`를 보존함.
- 현재 main에 남은 과거 설명의 정정은 PR #22 검토·병합으로 반영할 범위이며 이번 추가 메타데이터의 완료 실적과 구분함.

### AM18 실행 타깃 연결

```json
{
  "am_data18": {
    "target": "rlc_am_data_sn18_fuzzer",
    "entrypoint": "rlc_am_read_data_pdu_header",
    "source": "lib/rlc/rlc_am_pdu.h:175"
  }
}
```

- `am_data18` 키는 A-03 profile ID 및 PR #22 `valid_profiles[].id`와 같아 두 정의를 변경 없이 연결함.
- `target`은 이미 CMake에 등록된 baseline 실행 파일 이름이며 raw PDU에 포함되는 필드가 아님.
- `entrypoint`는 AM data parser 함수명이고 `source`는 고정 OCUDU 원본의 실제 정의 위치임.
- Mode·kind·SN 값은 A-03 및 PR #22의 기존 profile 정의와 대조한 값이며 `profile_bindings`에 재정의하지 않음.

| Profile | Mode / kind | SN | 실제 baseline target | 함수 정의 위치 |
|---|---|---:|---|---|
| `um6` | UM / data | 6 | `rlc_um_data_sn6_fuzzer` | `lib/rlc/rlc_um_pdu.h:58` |
| `um12` | UM / data | 12 | `rlc_um_data_sn12_fuzzer` | `lib/rlc/rlc_um_pdu.h:58` |
| `am_data12` | AM / data | 12 | `rlc_am_data_sn12_fuzzer` | `lib/rlc/rlc_am_pdu.h:175` |
| `am_data18` | AM / data | 18 | `rlc_am_data_sn18_fuzzer` | `lib/rlc/rlc_am_pdu.h:175` |
| `am_status12` | AM / status | 12 | `rlc_am_status_sn12_fuzzer` | `lib/rlc/rlc_am_pdu.cpp:398` |
| `am_status18` | AM / status | 18 | `rlc_am_status_sn18_fuzzer` | `lib/rlc/rlc_am_pdu.cpp:398` |

### PR #22와 실제 3-way 병합 검사

- 비교 대상은 PR #22 HEAD `98d44b39218a546a6f82cb31049b6931361c7d83`로 고정함.
- `git merge-base`로 구한 공통 조상 `8bc6a667e961d1b6905790c9ff70008379ee7a92`의 실제 config 파일을 사용함.
- 임시 파일에서 `git merge-file`을 실행했으며 저장소 브랜치의 merge나 PR base 변경은 수행하지 않음.

| 병합 순서 | 결과 | 보존 검사 |
|---|---|---|
| PR #36 변경 위에 PR #22 변경 병합 | exit 0, 충돌 없음 | 추가 키 4개만 제거하면 PR #22 파일과 바이트·JSON 값 전체가 같음 |
| PR #22 변경 위에 PR #36 변경 병합 | exit 0, 충돌 없음 | 추가 키 4개만 제거하면 PR #22 파일과 바이트·JSON 값 전체가 같음 |

- 두 병합 결과 모두 PR #22의 `valid_profiles` 6개와 `profile_bindings`의 키가 일치함.
- R4의 `role`, `kind`, 정수 `priority`, RLC 경계값, MAC 수정, top-level 설명을 포함한 모든 데이터가 보존됨.
- baseline 6개 타깃은 병합된 PR #12에서 이미 등록·실행 검증됐으므로 타깃 이름 연결을 위해 추가 등록을 기다릴 필요가 없음.

## 3. 실제 검증 결과

- PR #12에서 수행한 Linux 실행 결과와 원본 `run.json`, `summary.json`, `coverage.json`, H10 `summary.json`, selftest 로그를 다시 대조함.
- 실행 환경은 Ubuntu 24.04 / Linux aarch64 / Clang·LLVM 18.1.3 / CMake 3.28.3 / Ninja임.
- OCUDU는 `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`로 고정했으며 원본 파서 소스를 변경하지 않음.
- fuzz 실행은 ASan·UBSan(no-recover)과 공통 `oracle/sanitizer.env`를 적용함.
- coverage는 sanitizer를 제외한 별도 계측 바이너리로 생성 corpus를 재실행함.

| 검사 | 결과 | 증거 또는 검사 범위 |
|---|---|---|
| fuzz 빌드·링크 | 6/6 통과함 | wrapper 6개 및 STATUS 본체의 compile 7개·link 6개 명령 확인함 |
| coverage 빌드·링크 | 6/6 통과함 | mode별 flags 및 sanitizer 제외 확인함 |
| C++ 문법 | 7/7 통과함 | 6개 profile 및 STATUS 본체 확인함 |
| 합성 시드 | 64개 / 6개 타깃임 | 빈 입력 6개를 별도로 보존함 |
| H10 runtime | 18/18 통과함 | 정상·빈·잘린 입력 × 6개 타깃 확인함 |
| 러너 selftest | 10/10 통과함 | 정상·ASan·UBSan·abort·leak·exit·timeout·OOM 분류 확인함 |
| baseline 반복 실행 | 총 600,000회 완료함 | 타깃당 100,000회, 모두 exit 0임 |
| finding / infra error / warning | 각각 0건임 | 6개 타깃의 summary를 대조함 |
| source coverage 재실행 | 6/6 완료함 | 오류 및 중단 chunk 0건임 |
| 최종 config 검사 재실행(10/20) | 6/6 통과함 | 원본 main 전체 보존·고정 소스 위치·PR #22 양방향 실제 3-way 병합 포함함 |
| 기존 스키마 검사 재실행(10/20) | 6/6 통과함 | 최종 추가 메타데이터 반영 후 기존 wire 스키마 검사 유지됨 |

- 10/19 초기 config·스키마 검사 12/12는 당시 구조에 대한 과거 결과임.
- 10/20에는 최종 추가 키 방식에 맞춘 config 검사 6개와 기존 스키마 검사 6개를 새로 실행하여 12/12 통과함.
- PR #12의 Linux 600,000회 실행 수치는 10/19 측정값이며 config 문서 수정 후 재측정했다고 기록하지 않음.
- H10 검사에서는 libFuzzer의 실제 callback 수와 16-byte `{inputs, accepted}` 파일을 비교함.
- 해당 환경에서는 LSan 재검사를 포함해 고정 파일당 callback 2회가 관측됨.
- 정상 입력은 2회 accepted, 빈·잘린 입력은 2회 rejected로 집계됨.
- corpus 디렉터리 재실행은 빈 파일을 생략할 수 있어 빈 입력을 고정 파일 모드로 따로 확인함.
- 반복 실행 조건은 `--runs 100000 --seed 1 --max-len 4096 --parallel 2 --mode baseline`임.

| Target | H10 inputs | Parser valid ratio | Line coverage | Branch coverage | Function coverage | Finding |
|---|---:|---:|---:|---:|---:|---:|
| `rlc_um_data_sn6_fuzzer` | 100,000 | 63.72% | 30.23% | 47.37% | 2/5 | 0 |
| `rlc_um_data_sn12_fuzzer` | 100,000 | 54.27% | 41.86% | 71.05% | 2/5 | 0 |
| `rlc_am_data_sn12_fuzzer` | 100,000 | 74.70% | 27.21% | 46.67% | 2/11 | 0 |
| `rlc_am_data_sn18_fuzzer` | 100,000 | 46.10% | 33.09% | 60.00% | 2/11 | 0 |
| `rlc_am_status_sn12_fuzzer` | 100,000 | 37.73% | 33.21% | 42.75% | 10/25 | 0 |
| `rlc_am_status_sn18_fuzzer` | 100,000 | 51.39% | 33.78% | 42.75% | 10/25 | 0 |

- coverage 분모는 해당 바이너리에 연결된 OCUDU `lib/rlc/` 소스 범위이며 libFuzzer의 `cov` 값과 구분함.
- valid ratio는 이 seed와 실행 예산에서 parser가 수용한 비율이며 표준 적합률이나 field-aware 개선율이 아님.
- finding 0은 이번 smoke 실행에서 미발견이라는 뜻이며 취약점 부재를 의미하지 않음.
- x86_64 실행, 장시간 캠페인, 실제 무선 통신, 상태를 유지하는 재조립 검증은 이번 실적에 포함하지 않음.

## 4. 재현 명령과 증거 보존

- 아래 명령은 저장소 루트와 초기화된 고정 OCUDU checkout을 기준으로 작성함.
- `check_config_entry.py`는 main `7de2baa` 및 PR #22 HEAD `98d44b3`를 기본 비교 기준으로 사용함.
- 추가한 4개 키를 제외한 main의 모든 내용을 검사하고 실제 공통 조상으로 PR #22 양방향 병합 보존을 검증함.
- 검사에 지정한 두 Git commit은 로컬에 있어야 하며 스크립트가 원격 fetch나 브랜치 변경을 수행하지 않음.

```sh
python3 schemas/tools/check_config_entry.py --r4-ref 98d44b39218a546a6f82cb31049b6931361c7d83 --ocudu-source third_party/ocudu
python3 schemas/tools/check_rlc_schema.py
python3 harness/rlc/check_runtime.py --build-dir build/fuzz --seed-dir /tmp/r3-pr12-seeds --output out/r3-runtime-check-new
```

- 설치·fuzz/coverage 빌드·runner 실행 전체 명령은 [하니스 README](../../../harness/rlc/README.md)에 기록함.
- 원본 저장소의 `out/r3-review-validation/`에 빌드·계측 옵션·문법·H10·selftest 로그 보존함.
- 원본 저장소의 `out/runs/r3-pr12-20261019/`에 run·summary·coverage JSON과 타깃별 corpus/log 보존함.
- W3 config 검사에서는 원본 저장소의 초기화된 `third_party/ocudu`를 읽기 전용으로 참조함.
- 로그·빌드 결과·대량 corpus·크래시 입력은 이번 문서 커밋에 포함하지 않음.
- 문서 원본은 GitHub `docs/`이며 Notion은 D2에 따른 팀 읽기용 복사본으로 관리함.

## 5. 결정 및 W4 분리 항목

- P2는 D10, P4는 D11, P5는 D12에 따라 확정된 범위를 적용함.
- 현재 6개 하니스는 주입 전략 B 형태로 구현됐으나 A4/D13의 팀 결정 상태는 OPEN/보류로 남아 있음.
- A4/D13 최종 기록은 총괄 소관이며 이번 작업에서 decision-log를 변경하지 않음.
- 이번 W3 수치는 libFuzzer 기본 바이트 mutation을 사용한 baseline 결과만 반영함.
- RLC field resolver, custom mutator, 별도 FA 타깃 및 baseline/FA 비교 검증은 W4의 별도 PR·검증 기록으로 관리함.
- W4 구현 결과를 이번 W3 실행 코드 revision의 성과로 소급해서 기록하지 않음.
