# RLC 파서 하니스 — W2 착수

주인: R3 · A-05 · OCUDU `dev@ef6f83ce1c` · 2026-10-10

UM data, AM data, AM STATUS의 raw PDU 파서용 libFuzzer 진입점을 작성했다. 각 바이너리가 SN 폭을 고정하므로 seed 앞에 selector byte를 넣지 않는다. W2 소스/문법 검증까지 완료했으며 Linux 링크·실행은 R1 빌드 통합 이후 확인할 항목이다.

| target | 소스 | SN |
|---|---|---|
| `rlc_um_data_sn6_fuzzer` | `rlc_um_data_fuzzer.cpp` | 6 |
| `rlc_um_data_sn12_fuzzer` | 동일 | 12 |
| `rlc_am_data_sn12_fuzzer` | `rlc_am_data_fuzzer.cpp` | 12 |
| `rlc_am_data_sn18_fuzzer` | 동일 | 18 |
| `rlc_am_status_sn12_fuzzer` | `rlc_am_status_fuzzer.cpp` | 12 |
| `rlc_am_status_sn18_fuzzer` | 동일 | 18 |

모든 target은 input당 새 byte_buffer/header/STATUS 객체를 사용한다. 빈 입력, 잘린 입력, 잘못된 control/reserved 비트도 원 함수에 전달한다. `false`는 정상 parse 거부이며 crash로 변환하지 않는다. logger는 초기화 함수에서 끄고, sanitizer 출력은 억제하지 않는다. 버퍼 생성 실패 시 반환하며 잘못된 `expected::value()` 접근을 피한다.

## R1 통합 조건

`CMakeLists.txt`는 R3 영역의 integration fragment이다. 단독으로 configure하면 필요한 OCUDU target이 없다고 명시적으로 실패한다. R1의 공통 CMake·스캐폴딩과 `third_party`는 수정하지 않았다.

R1 쪽에서 고정 OCUDU 소스와 `ocudu_support`, `ocudulog` target을 준비한 **다음** 이 디렉터리를 등록한다. R3 fragment는 source root/include뿐 아니라 upstream `external`, `external/fmt/include`도 명시해 형제 디렉터리 통합 시 헤더 탐색을 유지한다. 예시(실제 경로는 R1이 결정):

```cmake
set(R3_OCUDU_SOURCE_DIR "/absolute/path/to/ocudu-ef6f83ce1c" CACHE PATH "" FORCE)
add_subdirectory("/absolute/path/to/OCUDU_Fuzz/harness/rlc" "r3-rlc")
```

- Clang과 libFuzzer runtime이 필요하다. 공통 support/logging 의존 라이브러리도 R1의 sanitizer 설정으로 빌드한다.
- R3 wrapper와 STATUS 본체에 `fuzzer-no-link,address,undefined`를 컴파일 옵션으로 적용하고 실행 파일 링크에 `fuzzer,address,undefined`를 적용한다. UBSan은 recover하지 않는다.
- STATUS는 `lib/rlc/rlc_am_pdu.cpp`를 별도 `r3_rlc_status_parser`에 직접 계측한다. 이미 같은 심볼을 갖는 `ocudu_rlc`는 동시에 링크하지 않는다.
- 이 CMake fragment는 실제 CMake configure/link 실행으로 검증하지 못했다. target 등록·coverage 범위·로그 format은 R1/P4 확인이 필요하다.
- P5 공통 mutation API는 미확정이다. `LLVMFuzzerCustomMutator`를 별도 구현하지 않았으며 공통 엔진 연결 완료를 주장하지 않는다.

## 지금 재실행 가능한 검사

저장소 루트에서 고정 OCUDU 소스 경로를 지정한다. upstream 파일은 변경하지 않는다.

```sh
python3 harness/rlc/check_syntax.py --ocudu-source /absolute/path/to/ocudu-ef6f83ce1c
python3 docs/roles/R3-rlc/check_schema.py
python3 harness/rlc/generate_seeds.py --output /tmp/r3-rlc-seeds-new
```

`check_syntax.py`는 `clang++ -std=c++17 -fsyntax-only -Wall -Wextra -Werror`로 6개 target 조합과 STATUS 본체를 검사한다. `generate_seeds.py`는 **존재하지 않는 외부 폴더**에 64개의 작은 합성 seed와 SHA-256 manifest를 생성한다. 기존 corpus를 덮어쓰지 않는다. 실제 캡처/발견된 crash를 포함하지 않으며 이름은 의도한 필드 분기를 표현한다. nominal protocol validity나 파서 수용 여부가 측정된 것은 아니다. empty seed도 별도 보존한다.

## R1 통합 후 실행 예시 — 아직 수행하지 않음

```sh
cmake --build /absolute/path/to/integrated-build --target r3_rlc_fuzzers -j2
/path/to/rlc_um_data_sn6_fuzzer /tmp/r3-rlc-seeds-new/rlc_um_data_sn6_fuzzer -runs=1000 -max_len=4096
```

동일한 방식으로 나머지 target도 각자 corpus를 사용한다. 위 `1000`, `4096`은 smoke 예시값이며 baseline 시간/입력 상한의 팀 합의가 아니다. 실행 결과는 함수 수준 테스트이며 UE→gNB 통신 재현과 구분한다. binary·source revision·profile·명령·sanitizer 로그를 남겨 W3 E2E와 연결한다.

## 검증 결과와 한계

- Apple Clang 17 / C++17: 6 target 조합 및 STATUS 본체, 총 7개 문법 검사 통과.
- A-03 schema: 6개 Python 검사 통과(비트 배치·known header·조건부 길이·절단).
- seed 생성 및 manifest 검증: W2 보고 참고.
- 이 Mac에는 CMake/libFuzzer runtime이 없고 Docker daemon도 연결되지 않았다. 원본 support 코드의 `MAP_HUGETLB`/`MAP_POPULATE`와 logging의 `htons` 사용에서 macOS 플랫폼 오류가 확인됐다. 원본 패치·대체 stub은 추가하지 않았다.
- 링크, libFuzzer 실행, ASan/UBSan runtime, coverage, exec/s, crash 수는 **미검증**이다.

[진입점·호출자](../../docs/roles/R3-rlc/entrypoints.md) · [TS 38.322 근거](../../docs/roles/R3-rlc/ts-38.322-notes.md) · [P5 적용 검토](../../docs/roles/R3-rlc/mutation-api-review.md)
