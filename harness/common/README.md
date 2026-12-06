# harness/common

하니스 공통 유틸 + OCUDU 빌드 연결. **MAC·RLC 담당은 자기 폴더에 `CMakeLists.txt` 와 `.cpp` 만 두면 자동으로 빌드·등록된다.**

## 빌드

```bash
./scripts/install_deps.sh   # 처음 한 번 (clang-18, libFuzzer/ASan/UBSan 런타임 등)
./scripts/build.sh          # OCUDU(고정 커밋) + 모든 하니스 빌드
ls build/fuzz/harnesses/    # 결과 바이너리 + manifest.tsv + build_info.txt
```

기본 설정: `RelWithDebInfo` + `ASSERT_LEVEL=NONE` (배포 Release 와 같은 assert 동작 + 디버그 심볼),
OCUDU 라이브러리 전체와 하니스에 `-fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined`.
옵션은 `scripts/build.sh` 머리말 참고.

## 구조 — OCUDU 를 수정하지 않고 붙이는 방법

OCUDU CMake 는 자기가 최상위 프로젝트라고 가정해서(`CMAKE_SOURCE_DIR` 사용 ~370곳) `add_subdirectory()` 로 끌어올 수 없다.
그래서 OCUDU 를 그대로 configure 하되, `CMAKE_PROJECT_ocudu_INCLUDE` 로 [cmake/ocudu_fuzz_hook.cmake](cmake/ocudu_fuzz_hook.cmake) 를 주입한다.
이 훅은 OCUDU 가 자기 `tests/fuzz` 를 붙이는 지점(`if (ENABLE_FUZZTESTS)`, `add_subdirectory(lib)` 이후)에서
이 폴더를 `add_subdirectory` 한다. 그 시점엔 `ocudu_support`, `ocudulog`, `ocudu_mac` 등 모든 OCUDU 타깃이 존재한다.
기준 커밋을 올렸는데 이 지점이 사라지면 configure 가 명시적으로 실패한다.

## 하니스 작성자(MAC·RLC)가 쓰는 것

| 항목 | 내용 |
|---|---|
| `ocudu_fuzz_add_harness(<name> SOURCES ... [LIBS ...] [DEFINITIONS ...])` | 계약된 sanitizer 플래그로 libFuzzer 실행 파일 생성 (권장) |
| `ocudu_fuzz_common` | INTERFACE 타깃: OCUDU include 경로 + 이 폴더 `include/` + `ocudu_support` `ocudulog` |
| `OCUDU_FUZZ_OCUDU_DIR`, `R3_OCUDU_SOURCE_DIR` | 고정 OCUDU 소스 경로 |
| `OCUDU_FUZZ_COMPILE_FLAGS` / `OCUDU_FUZZ_LINK_FLAGS` | 직접 타깃을 만들 때 쓸 플래그 |
| `include/ocudu_fuzz/harness_common.h` | `silence_loggers()`, `make_byte_buffer()`, `observe()`, `observe_object()`, `count_input()` (H10) |
| `include/ocudu_fuzz/mutation_counter.h` | `count_mutation(bool fallback)` (H11, D21). OCUDU 헤더 비의존(표준 라이브러리+POSIX)이라 `mutation/common` 도 포함 가능. `harness_common.h` 가 re-export 하므로 둘 중 아무 헤더로 써도 같은 함수·같은 카운터 |
| `ocudu_fuzz_mutation_counter` | INTERFACE 타깃: `include/` 경로만 (OCUDU 경로·라이브러리 없음). OCUDU 비의존 라이브러리가 링크용으로 사용. `ocudu_fuzz_common` 이 이미 포함 |

자동 등록 규칙: `harness/mac/CMakeLists.txt`, `harness/rlc/CMakeLists.txt` 가 있으면 추가되고,
그 안의 실행 파일 중 이름이 **`*_fuzzer`** 인 것이 `build/fuzz/harnesses/` 와 `manifest.tsv` 에 등록된다.
`ocudu_fuzz_add_harness()` 를 쓰지 않은 기존 fragment(RLC)도 이름 규칙만 맞으면 그대로 등록된다.

하니스가 지켜야 할 규칙(입력 주입, 반환값, 로그, 금지 사항)은 [docs/contracts/harness-runner.md](../../docs/contracts/harness-runner.md).

## B안: 7개 프로파일 × 기본/FA 2종

`targets.json`이 CMake와 실험 설정에서 함께 쓰는 타깃 목록이다. JSON 을 읽느라 CMake 3.19 이상이 필요하다 (OCUDU 자체 최소는 3.14, Ubuntu 22.04 apt 3.22·24.04 3.28). 파일을 고치면 다음 빌드에서 자동으로 다시 configure 된다.
`OCUDU_FUZZ_PROFILES`에는 7개 논리 id가 있고 프로파일별
`OCUDU_FUZZ_base_<id>`, `OCUDU_FUZZ_field_aware_<id>`, `OCUDU_FUZZ_sn_bits_<id>`가 제공된다.
기본 이름은 main 에서 쓰는 긴 이름(`mac_ul_sch_pdu_fuzzer`, `rlc_um_data_sn6_fuzzer`, … `rlc_am_status_sn18_fuzzer`),
FA 는 `<기본 이름에서 _fuzzer 를 뺀 것>_fa_fuzzer` 이다. JSON의 id는 기존 논리 타깃 이름을 유지한다.
최종 이름은 P4 확정 대기이며, 바뀌면 `targets.json` 만 고친다 (CMake·실험 설정이 이 파일을 따른다).

헬퍼 두 개 (정의: `CMakeLists.txt`):

| 헬퍼 | 만드는 것 | 용도 |
|---|---|---|
| `ocudu_fuzz_add_harness_pair(<id> SOURCES … [LIBS …] [DEFINITIONS …] [MUTATOR_SOURCES …] [MUTATOR_LIBS …])` | 기본 + FA (mutator 없으면 기본만) | 새 하니스 |
| `ocudu_fuzz_add_field_aware(<id> SOURCES … [LIBS …] [DEFINITIONS …] MUTATOR_SOURCES … \| MUTATOR_LIBS …)` | FA 만 | 기본 바이너리를 이미 직접 등록하는 레이어 |

RLC `harness/rlc` 처럼 기존 등록(`r3_add_rlc_fuzzer`)을 그대로 두고 FA 만 붙이는 예 (mutation 라이브러리 target 은 P5 인계물):

```cmake
foreach(profile rlc_am_status_sn12 rlc_am_status_sn18)
    ocudu_fuzz_add_field_aware(${profile}
        SOURCES rlc_am_status_fuzzer.cpp
        DEFINITIONS R3_RLC_SN_BITS=${OCUDU_FUZZ_sn_bits_${profile}}
        LIBS r3_rlc_status_parser
        MUTATOR_LIBS <mutation library target>)
endforeach()
```

- mutator 는 FA 에만 링크한다. FA 링크에는 `-Wl,--require-defined=LLVMFuzzerCustomMutator` 가 붙어서
  `extern "C"` 누락·미링크면 **링크가 실패**하고, static archive(INTERFACE target 뒤에 있어도) 안의 mutator 는 끌어온다.
  이름만 FA 인 기본 복제품은 만들어지지 않는다.
- mutator 소스를 `SOURCES` 에 넣으면 기본 바이너리까지 오염되는데, 빌드로는 막을 수 없다.
  `runner/experiment.py` 사전 검사(`nm`)가 `baseline` arm 에 mutator 가 있으면 실험을 거부한다.
- 위 헬퍼에 넘긴 `DEFINITIONS` 의 `R3_RLC_SN_BITS=<n>` (`-DR3_RLC_SN_BITS=<n>` 형태 포함)이 `targets.json` 의 `sn_bits` 와 다르면 configure 실패. **헬퍼 호출에 한한 검사**이고, 헬퍼를 거치지 않는 등록(RLC `harness/rlc` 의 기존 `r3_add_rlc_fuzzer`)은 검사하지 않는다.
- 헬퍼로 만든 FA 는 `harnesses/field_aware.tsv` (빈 칸은 `-`) 와 `build_info.txt` (`fa_mutator.<name>=sources:… libs:…`, `scripts/fa_build_info.sh`) 에 mutator 출처가 남는다.
  헬퍼를 쓰지 않고 직접 만든 FA 는 기록되지 않는다.
- `build_info.txt` 에는 모든 빌드에서 `skip_known`·`skip_known_env`·`mac_schema_default`·`schema_sha256.<파일>` 줄도 남고(`scripts/fa_build_info.sh`; 해시는 빌드 시점 값 — MAC FA 는 실행 시 스키마를 읽고 RLC FA 는 빌드 때 생성 헤더에 반영) 러너가 `run.json` 의 `build_info` 로 옮긴다(`runner/README.md`).
- 직접 작성한 CMake fragment는 `ocudu_fuzz_common`을 링크해 공통 헤더 경로를 받아야 한다.

CMake target 이름 = 실행 파일 이름 = manifest 이름이다 (이름 변환 없음). RLC `harness/rlc` 의 기존 6개 target 이
그대로 기본 바이너리가 되고, `ocudu_fuzz_add_harness_pair()` 를 쓰지 않아도 등록된다.

```bash
# 정식 14개 구성이 필요한 경우. 담당자의 모든 하니스·mutator 인계가 선행돼야 한다.
REQUIRE_FIELD_AWARE=ON ./scripts/build.sh
python3 runner/experiment_configs.py --check
```

14개를 모두 등록하지 않으면 위 빌드는 configure 단계에서 누락 목록과 함께 실패한다.
등록 여부 검사는 mutation 전략의 구현 정확성까지 보증하지 않는다.
공통 OCUDU 라이브러리·동일 모드 파서 라이브러리는 재사용하지만 wrapper는 타깃별로 컴파일·링크된다.
7쌍을 빌드하는 것과 14개 프로세스를 동시에 실행하는 것은 다르며, 최종 병렬도는 평가 담당과 정한다.

`count_input(ok)` 의 의미 명확화는 계약 문서 B안 절의 v1.2 제안을 따른다 (P4 리뷰 대기).

`count_mutation()` 호출 위치는 공통 `mutate()` 안이다 (D21). 헤더만 분리했고 `ocudu_mutate::count_mutation` → `ocudu_fuzz::count_mutation` 이관은 MAC·RLC 담당이다.

## 검증 기록 (2026-10-12)

- RLC `r3/rlc-w1-w2` 브랜치의 `harness/rlc` fragment 를 **수정 없이** 얹어 6개 타깃 빌드·링크 성공, 각 20초 스모크 실행 크래시 0.
- MAC findings 의 MAC Sig A/B 를 임시 로컬 MAC 하니스(커밋 안 함)로 재현 확인.
- `contract_probe/` 로 sanitizer/timeout/OOM 별 종료코드 실측 → 계약 문서에 반영.

## 로컬 실험

커밋하지 않을 하니스 폴더를 붙여 빌드할 수 있다:

```bash
OCUDU_FUZZ_EXTRA_LAYERS=/path/to/my_harness_dir ./scripts/build.sh
```

## contract_probe/

퍼징 대상이 아닌 인프라 검증용 바이너리(`r1_contract_probe`). `R1P:<모드>` 입력마다 정해진 오류(heap overflow, UAF, UBSan,
SEGV, leak, hang, OOM, abort, exit)를 일으켜 러너·오라클의 분류와 종료코드가 계약대로인지 확인한다.
