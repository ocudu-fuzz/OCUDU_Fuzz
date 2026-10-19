# harness/common

주인: R1

하니스 공통 유틸 + OCUDU 빌드 연결. **R2·R3는 자기 폴더에 `CMakeLists.txt` 와 `.cpp` 만 두면 자동으로 빌드·등록된다.**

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

## 하니스 작성자(R2·R3)가 쓰는 것

| 항목 | 내용 |
|---|---|
| `ocudu_fuzz_add_harness(<name> SOURCES ... [LIBS ...] [DEFINITIONS ...])` | 계약된 sanitizer 플래그로 libFuzzer 실행 파일 생성 (권장) |
| `ocudu_fuzz_common` | INTERFACE 타깃: OCUDU include 경로 + 이 폴더 `include/` + `ocudu_support` `ocudulog` |
| `OCUDU_FUZZ_OCUDU_DIR`, `R3_OCUDU_SOURCE_DIR` | 고정 OCUDU 소스 경로 |
| `OCUDU_FUZZ_COMPILE_FLAGS` / `OCUDU_FUZZ_LINK_FLAGS` | 직접 타깃을 만들 때 쓸 플래그 |
| `include/ocudu_fuzz/harness_common.h` | `silence_loggers()`, `make_byte_buffer()`, `observe()`, `observe_object()` |

자동 등록 규칙: `harness/mac/CMakeLists.txt`, `harness/rlc/CMakeLists.txt` 가 있으면 추가되고,
그 안의 실행 파일 중 이름이 **`*_fuzzer`** 인 것이 `build/fuzz/harnesses/` 와 `manifest.tsv` 에 등록된다.
`ocudu_fuzz_add_harness()` 를 쓰지 않은 기존 fragment(R3)도 이름 규칙만 맞으면 그대로 등록된다.

하니스가 지켜야 할 규칙(입력 주입, 반환값, 로그, 금지 사항)은 [docs/contracts/harness-runner.md](../../docs/contracts/harness-runner.md).

## 검증 기록 (2026-10-12)

- R3 `r3/rlc-w1-w2` 브랜치의 `harness/rlc` fragment 를 **수정 없이** 얹어 6개 타깃 빌드·링크 성공, 각 20초 스모크 실행 크래시 0.
- R2 findings 의 MAC Sig A/B 를 임시 로컬 MAC 하니스(커밋 안 함)로 재현 확인.
- `contract_probe/` 로 sanitizer/timeout/OOM 별 종료코드 실측 → 계약 문서에 반영.

## 로컬 실험

커밋하지 않을 하니스 폴더를 붙여 빌드할 수 있다:

```bash
OCUDU_FUZZ_EXTRA_LAYERS=/path/to/my_harness_dir ./scripts/build.sh
```

## contract_probe/

퍼징 대상이 아닌 R1 검증용 바이너리(`r1_contract_probe`). `R1P:<모드>` 입력마다 정해진 오류(heap overflow, UAF, UBSan,
SEGV, leak, hang, OOM, abort, exit)를 일으켜 러너·오라클의 분류와 종료코드가 계약대로인지 확인한다.
