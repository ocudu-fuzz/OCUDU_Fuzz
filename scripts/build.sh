#!/usr/bin/env bash
# OCUDU(고정 커밋) + 모든 하니스를 libFuzzer + ASan + UBSan 으로 빌드한다.
#
# 사용:
#   ./scripts/build.sh                 # 기본: RelWithDebInfo, ASSERT_LEVEL=NONE
#   ASSERT_LEVEL=PARANOID ./scripts/build.sh
#   BUILD_DIR=/tmp/fuzz-build JOBS=8 ./scripts/build.sh
#   BUILD_MODE=coverage ./scripts/build.sh   # llvm-cov 측정용 빌드 → build/coverage
#
# 환경 변수
#   BUILD_MODE     fuzz (기본: libFuzzer + ASan + UBSan) | coverage (source-based coverage, sanitizer 없음)
#   BUILD_DIR      빌드 디렉터리 (기본: <repo>/build/fuzz, coverage 모드는 <repo>/build/coverage)
#   BUILD_TYPE     Release | RelWithDebInfo | Debug (기본: RelWithDebInfo)
#   ASSERT_LEVEL   NONE | NORMAL | PARANOID (기본: NONE = 배포 Release 와 같은 assert 동작)
#   CC / CXX       기본 clang-18 / clang++-18
#   JOBS           병렬 빌드 수 (기본: nproc)
#   OCUDU_FUZZ_EXTRA_LAYERS  기본 빌드 밖 하니스 디렉터리(;로 구분). 시퀀스·엔티티·회귀 하니스(harness/*/ 하위 폴더)를 이걸로 빌드
#   OCUDU_FUZZ_SKIP_KNOWN   정의만 돼 있으면(0 이어도) known-crash skip ON. 캠페인은 두 arm 모두 1 로 빌드 (D18 ⑨, #51)
#   REQUIRE_FIELD_AWARE     ON 이면 공통 목록의 7쌍(14개)이 모두 등록돼야 configure 성공
#
# 결과: ${BUILD_DIR}/harnesses/ 에 하니스 바이너리 + manifest.tsv
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
# shellcheck source=scripts/fa_build_info.sh
source "${ROOT}/scripts/fa_build_info.sh"
OCUDU_DIR="${ROOT}/third_party/ocudu"
OCUDU_PIN="ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d"

BUILD_MODE=${BUILD_MODE:-fuzz}
case "${BUILD_MODE}" in
    fuzz)     BUILD_DIR=${BUILD_DIR:-${ROOT}/build/fuzz} ;;
    coverage) BUILD_DIR=${BUILD_DIR:-${ROOT}/build/coverage} ;;
    *) echo "ERROR: BUILD_MODE 는 fuzz 또는 coverage" >&2; exit 1 ;;
esac
BUILD_TYPE=${BUILD_TYPE:-RelWithDebInfo}
ASSERT_LEVEL=${ASSERT_LEVEL:-NONE}
CC=${CC:-clang-18}
CXX=${CXX:-clang++-18}
JOBS=${JOBS:-$(nproc)}

# 1. submodule 이 고정 커밋인지 확인 (다른 커밋으로 만든 결과는 비교 불가)
if [[ ! -f "${OCUDU_DIR}/CMakeLists.txt" ]]; then
    echo "third_party/ocudu 가 비어 있음 → git submodule update --init 실행" >&2
    git -C "${ROOT}" submodule update --init third_party/ocudu
fi
actual=$(git -C "${OCUDU_DIR}" rev-parse HEAD)
if [[ "${actual}" != "${OCUDU_PIN}" ]]; then
    echo "ERROR: third_party/ocudu 가 ${actual} 에 있음 (기준: ${OCUDU_PIN})." >&2
    echo "       git submodule update third_party/ocudu 로 맞추거나, 기준 변경은 decision-log 에 먼저 기록." >&2
    exit 1
fi
if [[ -n "$(git -C "${OCUDU_DIR}" status --porcelain)" ]]; then
    echo "ERROR: third_party/ocudu 에 수정 사항이 있음. OCUDU 원본은 수정하지 않는다." >&2
    exit 1
fi

command -v "${CXX}" >/dev/null || { echo "ERROR: ${CXX} 없음 → ./scripts/install_deps.sh" >&2; exit 1; }

# 2. configure
#    OCUDU 라이브러리 전체에 coverage 계측(fuzzer-no-link) + ASan + UBSan(-fno-sanitize-recover) 적용.
#    ENABLE_ASAN/ENABLE_UBSAN 은 OCUDU 자체 옵션, 하니스 트리는 CMAKE_PROJECT_ocudu_INCLUDE 훅으로 붙는다.
#    coverage 모드: sanitizer 없이 -fprofile-instr-generate -fcoverage-mapping (OSS-Fuzz coverage 빌드와 같은 방식).
#    퍼징에 쓰지 않고, 퍼징이 만든 corpus 를 재실행해 llvm-cov line/branch/function 을 잴 때만 쓴다.
if [[ "${BUILD_MODE}" == "fuzz" ]]; then
    SAN_FLAGS="-fsanitize=fuzzer-no-link -fno-sanitize-recover=undefined"
    SANITIZE=ON
    EXE_LINK_FLAGS=""
else
    SAN_FLAGS="-fprofile-instr-generate -fcoverage-mapping"
    SANITIZE=OFF
    EXE_LINK_FLAGS="-fprofile-instr-generate"
fi
cmake -S "${OCUDU_DIR}" -B "${BUILD_DIR}" -G Ninja \
    -DCMAKE_C_COMPILER="${CC}" \
    -DCMAKE_CXX_COMPILER="${CXX}" \
    -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
    -DASSERT_LEVEL="${ASSERT_LEVEL}" \
    -DCMAKE_C_FLAGS="${SAN_FLAGS}" \
    -DCMAKE_CXX_FLAGS="${SAN_FLAGS}" \
    -DCMAKE_EXE_LINKER_FLAGS="${EXE_LINK_FLAGS}" \
    -DENABLE_ASAN="${SANITIZE}" \
    -DENABLE_UBSAN="${SANITIZE}" \
    -DOCUDU_FUZZ_MODE="${BUILD_MODE}" \
    -DENABLE_FUZZTESTS=OFF \
    -DBUILD_TESTING=OFF \
    -DENABLE_WERROR=OFF \
    -DENABLE_BACKWARD=OFF \
    -DENABLE_UHD=OFF -DENABLE_ZEROMQ=OFF -DENABLE_SIDEKIQ=OFF -DENABLE_DIFI=OFF \
    -DENABLE_DPDK=OFF -DENABLE_MKL=OFF -DENABLE_FFTZ=OFF -DENABLE_ARMPL=OFF -DENABLE_CUDA=OFF \
    -DENABLE_LIBNUMA=OFF -DENABLE_TRX_DRIVER=OFF -DENABLE_PLUGINS=OFF -DENABLE_EXPORT=OFF \
    -DCMAKE_PROJECT_ocudu_INCLUDE="${ROOT}/harness/common/cmake/ocudu_fuzz_hook.cmake" \
    -DOCUDU_FUZZ_ROOT="${ROOT}" \
    -DOCUDU_FUZZ_REQUIRE_FIELD_AWARE="${REQUIRE_FIELD_AWARE:-OFF}" \
    -DOCUDU_FUZZ_EXTRA_LAYERS="${OCUDU_FUZZ_EXTRA_LAYERS:-}"

# 3. 하니스와 그 의존 라이브러리만 빌드 (gNB 전체 빌드 아님)
cmake --build "${BUILD_DIR}" --target ocudu_fuzz_harnesses -j "${JOBS}"

# 4. 빌드 정보 기록 (러너가 로그에 같이 남김)
{
    echo "ocudu_commit=${OCUDU_PIN}"
    echo "ocudu_fuzz_commit=$(git -C "${ROOT}" rev-parse HEAD)"
    echo "build_type=${BUILD_TYPE}"
    echo "assert_level=${ASSERT_LEVEL}"
    echo "compiler=$(${CXX} --version | head -1)"
    echo "build_mode=${BUILD_MODE}"
    echo "extra_layers=${OCUDU_FUZZ_EXTRA_LAYERS:-}"
    echo "require_field_aware=${REQUIRE_FIELD_AWARE:-OFF}"
    # field-aware binary -> mutator sources/libs (harness/common: ocudu_fuzz_add_field_aware)
    print_fa_mutators "${BUILD_DIR}/harnesses/field_aware.tsv"
    # known-crash skip (H7, D18 9) and FA schema path/hash (#50, #51) -> run.json build_info
    print_skip_known
    print_schema_info "${ROOT}"
    if [[ "${BUILD_MODE}" == "fuzz" ]]; then
        echo "sanitizers=fuzzer,address,undefined(no-recover)"
    else
        echo "sanitizers=none(coverage: profile-instr-generate,coverage-mapping)"
    fi
} > "${BUILD_DIR}/harnesses/build_info.txt"

echo
echo "✅ 빌드 완료: ${BUILD_DIR}/harnesses"
cat "${BUILD_DIR}/harnesses/manifest.tsv"
