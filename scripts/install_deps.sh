#!/usr/bin/env bash
# 퍼징 빌드 환경 설치 (Ubuntu 24.04 기준, root 또는 sudo 필요).
#   - OCUDU 빌드 의존성: third_party/ocudu/docker/scripts/install_dependencies.sh 의 build 목록과 동일
#   - 퍼징 툴체인: clang-18 + libFuzzer/ASan/UBSan 런타임(libclang-rt-18-dev) + llvm-18(symbolizer, llvm-cov)
#
# 사용: ./scripts/install_deps.sh
set -euo pipefail

SUDO=""
if [[ $(id -u) -ne 0 ]]; then
    SUDO="sudo"
fi

OCUDU_BUILD_PKGS=(
    cmake make gcc g++ pkg-config
    libfftw3-dev libmbedtls-dev libsctp-dev libyaml-cpp-dev libgtest-dev
)
FUZZ_PKGS=(
    clang-18 llvm-18 libclang-rt-18-dev lld-18 ninja-build python3 git
)

export DEBIAN_FRONTEND=noninteractive
${SUDO} apt-get update
${SUDO} apt-get install -y --no-install-recommends "${OCUDU_BUILD_PKGS[@]}" "${FUZZ_PKGS[@]}"

echo
clang++-18 --version | head -1
echo "✅ 의존성 설치 완료. 다음: ./scripts/build.sh"
