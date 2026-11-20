# 11/16 기준선 재검증

[빌드 절차](BUILD.md)로 준비한 깨끗한 측정 소스와 coverage 빌드를 사용한다. 아래 명령은 도구와 결과 문서가 있는 PR 체크아웃의 루트에서 실행한다. 출력은 처음 쓰는 경로를 지정한다.

```sh
export SRC=/tmp/r3-deep-source-20261120
export COV=/tmp/r3-deep-coverage-20261120
RUN=$(mktemp -d)
TOOLS=docs/roles/R3-rlc
python3 -B "$TOOLS/coverage-map/collect.py" --repo "$SRC" --cov-build "$COV" \
  --phase seed --out "$RUN/parser-anchor"
python3 -B "$TOOLS/coverage-map/analyze.py" --manifest "$RUN/parser-anchor/manifest.json" \
  --output "$RUN/parser-anchor-map"
```

[parser-baseline-check.json](parser-baseline-check.json)에 명시한 열로 기존 [시드 측정](../coverage-map/results/seed)과 새 결과의 CSV 행을 비교했다. `files.csv`는 프로파일·파일별 줄, 분기, 함수, 인스턴스, 영역의 분자·분모를 대조했다. `functions.csv`는 함수명·소스 위치·실행 횟수와 각 행의 중복 횟수까지 대조했다. 원본 export와 실행 파일은 빌드 경로가 달라질 수 있어 각각의 해시를 기록했다.

## UM SN12의 같은 입력 재생

[um-historical-check.json](um-historical-check.json)의 `replay_plan`은 실제 재생에 사용한 9개 조건을 모두 담는다. `corpus_dir`을 준비한 사본의 절대 경로로 바꾸고 `collect_deep.py --repo "$SRC" --cov-build "$COV" --plan PLAN.json --out NEW_DIR`로 실행한다.

- `control-*`: 0바이트 파일 1개를 담은 디렉터리.
- `seed-parser`와 `seed-single`: 소스의 `corpus/rlc/rlc_um_data_sn12_fuzzer`에 있는 입력 9개.
- `grown-parser`와 `grown-single`: 11/16에 보관한 60초 실행의 동일 프로파일 입력 15개. 해당 원자료는 로컬 보관이며, 공개 PR에는 [입력별 해시](../coverage-map/results/grown/provenance.json)가 있다. 시드 조건은 저장소만으로 재생할 수 있다.
- `seed-seq`와 `grown-seq`: 각각 `python3 -B "$TOOLS/deep-coverage/prepare_inputs.py" wrap-um --input RAW_DIR --output NEW_WRAPPER_DIR` 실행 후 생성된 `NEW_WRAPPER_DIR/corpus` 사용. PDU 바이트를 보존하고 각 파일에 50 ms 시간 이벤트 한 개를 붙였다. 두 세트 모두 제외된 입력은 0개다.

공통 파서 줄은 LCOV의 같은 파일·같은 줄 번호 중 양쪽에 계측된 줄의 교집합이다. 파일 전체 줄 수는 LLVM JSON의 file summary다. 두 집계의 분모는 도구의 표현 차이로 달라질 수 있다. 원본 JSON, LCOV, profile, 변환 대응표는 로컬 `out/deep-coverage-20261120/{parser-anchor,parser-anchor-map,um-history}`에 보관했다.

## 정상 재조립 사례 및 AM·MAC 고정 시드 재생

Linux의 Python 3.10 이상에서 위의 환경 변수와 새 `RUN` 디렉터리를 사용한다. 첫 명령은 저장소 시드의 SHA-256을 검증하고 정상 분할 PDU의 개별/시퀀스 입력과 빈 입력 대조군을 구성한다. 두 번째 명령은 모든 입력을 coverage 빌드에 재생한다. 세 번째 명령은 같은 파일의 공통 계측 줄을 비교한다.

```sh
python3 -B "$TOOLS/deep-coverage/prepare_examples.py" --repo "$SRC" --out "$RUN/examples"
python3 -B "$TOOLS/deep-coverage/collect_deep.py" --repo "$SRC" --cov-build "$COV" \
  --plan "$RUN/examples/plan.json" --out "$RUN/replay"
python3 -B "$TOOLS/deep-coverage/compare.py" --replay-dir "$RUN/replay" \
  --plan "$RUN/examples/comparison-plan.json" --out "$RUN/comparison"
```

위 절차로 19개 사례를 새 디렉터리에 다시 준비·재생했다. 최초 실행과 재실행에서 19/19의 입력 목록 해시, 모든 파일의 LLVM 요약, 함수별 실행 횟수가 일치했다. 분석·입력 준비 도구 테스트는 35/35 통과했다.
