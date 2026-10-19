# scripts

주인: R1

환경 세팅·빌드 스크립트. (의존성 근거: OCUDU `docker/scripts/install_dependencies.sh`)

| 스크립트 | 용도 |
|---|---|
| `setup-hooks.sh` | clone 후 1회. main 직접 push 차단 hook |
| `check-main.sh` | 주간 점검 |
| `install_deps.sh` | OCUDU 빌드 의존성 + clang-18 / libFuzzer·ASan·UBSan 런타임 / llvm-18 설치 (Ubuntu 24.04) |
| `build.sh` | 고정 OCUDU + 모든 하니스를 libFuzzer + ASan + UBSan 으로 빌드 → `build/fuzz/harnesses/`. `BUILD_MODE=coverage` 면 llvm-cov 측정용 → `build/coverage/` |

처음 세팅:

```bash
git submodule update --init third_party/ocudu
./scripts/install_deps.sh
./scripts/build.sh
```

`build.sh` 는 `third_party/ocudu` 가 기준 커밋이 아니거나 수정돼 있으면 멈춘다. 자세한 구조는 [harness/common](../harness/common/README.md).
