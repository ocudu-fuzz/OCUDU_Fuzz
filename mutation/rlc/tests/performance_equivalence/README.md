# RLC FA 동등성 검사와 성능 측정

RLC 변형 코어의 수정 전·후 동작과 처리 비용을 확인하는 도구임. 저장소 루트에서 실행하며 기본 컴파일러는 `clang++-18`임. 모든 `--output`에는 아직 없는 디렉터리를 지정해야 함.

## 수정 전·후 동작 비교

```sh
python3 mutation/rlc/tests/performance_equivalence/check.py \
  --base 878f34d --output /tmp/r3-check-878f34d
```

- 공식 M4 커밋 `878f34d`의 원본 코어를 출력 디렉터리에 추출해 현재 코어와 함께 ASan·UBSan으로 빌드함.
- 같은 입력·설정·난수 상태에서 해석 결과, 변형한 바이트, 길이, 결과 플래그, 선택 연산, 난수 소비를 비교함.
- 시작 시드, 잘린 입력, 경계값, 긴 STATUS NACK 목록 등을 검사함.
- 작은 STATUS 목록은 첫 난수 값을 제어해 모든 후보 선택 위치를 검사함. SN12·SN18, NACK 0·1·2·9개, 모든 확장 조합·혼합 목록·절단·용량 경계와 8→9개 저장 경계를 포함함.
- 참조 해석의 NACK 수를 N이라 할 때 후보 수의 독립 상한 `11 + 29N`까지 첫 난수 값을 순회함. `below(total)`가 모든 후보 번호를 방문하므로 그룹 단위 선택의 경계를 확인할 수 있음.
- `run.stdout`에 검사 건수와 `status: equal`이 기록되며 `run.stderr`에 오류 출력이 남음.
- `summary.json`에는 결과와 기준 커밋, 컴파일러, 소스·헤더·스키마·객체·시드 해시가 기록됨.
- 검사 건수는 고정 합격 기준이 아님. 입력과 검사 코드에 따라 달라지므로 실제 `assertions`, `mutations`, `explicit_applications`, `resolutions`, `forced_selection_cases`, `forced_selection_mutations` 값을 확인해야 함.

## 변형 코어만 측정

```sh
python3 mutation/rlc/tests/performance_equivalence/benchmark_core.py \
  --checked-output /tmp/r3-check-878f34d \
  --output /tmp/r3-core-878f34d --cpu 0
```

- 성공한 차등 검사의 객체 4개를 재사용하며 소스·입력·객체 해시와 컴파일러가 검사 당시와 일치하는지 확인함.
- `--cpu`는 Linux에서 사용할 수 있는 CPU 번호로 지정함. 생략하면 CPU를 고정하지 않음.
- 시작 시드 6종과 STATUS NACK 32개·600개 입력을 고정하고 수정 전·후 실행 순서를 바꿔 5회 측정함.
- 기본 반복 수는 자동 조정되며 `--iterations`로 직접 지정할 수 있음.
- 매 호출의 입력을 원본으로 되돌리므로 퍼징 피드백에 따라 corpus가 진화하는 실험이 아님.
- ASan·UBSan을 포함한 변형 함수 비용을 측정함. 입력 복사·반환 출력 해시 계산·OCUDU 파서·libFuzzer 피드백·byte fallback 비용은 측정에서 제외함.
- `run.csv`와 `run.stderr`, 빌드 로그, `metadata.json`, 타깃별 중앙값·최솟값·최댓값을 담은 `summary.json`을 저장함.
- 출력 체크섬 일치는 해당 입력의 반환 바이트·결과·난수 상태가 일치한다는 뜻임. 실제 퍼징의 최종 corpus나 coverage까지 같다는 뜻은 아님.

## 실제 퍼저의 짧은 반복 비교

- 원본·후보의 작업 복사본은 공식 커밋 `878f34d`로 맞추고 후보에는 이 변경의 `field_mutator.cpp`·`status_mutator.cpp`만 적용함.
- 두 복사본의 OCUDU pin·컴파일러·빌드 옵션을 같게 하고 기존 `scripts/build.sh`로 빌드함.
- 재사용 빌드에서는 후보 소스가 실제로 재컴파일됐는지 명령과 실행 파일 해시로 확인함.
- MAC 대조군은 원본 `mac_ul_sch_pdu_fa_fuzzer` 실행 파일을 후보 디렉터리에 그대로 복사함. 별도 빌드는 경로 정보만 달라도 해시가 달라질 수 있음.
- 코어 검사의 출력 디렉터리만으로는 아래 퍼저 실행 파일이 만들어지지 않음.

```sh
python3 mutation/rlc/tests/performance_equivalence/benchmark_fuzzer.py \
  --before /path/to/original/harnesses \
  --after /path/to/candidate/harnesses \
  --seeds /path/to/official/corpus \
  --sanitizer-env /path/to/official/oracle/sanitizer.env \
  --output /tmp/r3-fuzzer-repeated-new \
  --seconds 15 --repetitions 3 --cpu 0
```

- 원본 FA와 수정 FA를 같은 CPU에서 하나씩 실행하며 회차마다 실행 순서를 바꿈.
- RLC 6종과 MAC 대조군 1종을 비교하며 MAC 실행 파일 해시가 다르면 중단함.
- 매 실행마다 같은 시작 시드를 새 corpus로 복사하며 원본 시드·바이너리·sanitizer 설정의 변경 여부를 확인함.
- `FA_RATIO=50`, `skip-known=1`, `len_control=100`, `max_len=4096`, `timeout=5`, `rss_limit_mb=2048`을 사용함.
- 원본과 수정본의 같은 회차는 같은 seed를 사용하며 회차별 seed는 `1000 + 회차 × 1000000`임.
- 명령·통제 환경·시드와 최종 corpus 해시·정상 종료 여부·실행 수·정밀 wall time·libFuzzer 평균 exec/s를 저장함.
- 오류나 finding artifact가 나오면 측정을 중단하고 해당 로그와 실패 상태를 남김.
- 짧은 로컬 탐색 측정이며 공식 600초·병렬도 4의 M4 실험을 대체하지 않음.
- 같은 시작 입력과 seed가 동일한 전체 퍼징 경로를 뜻하지 않으므로 반복별 분산과 MAC 대조군을 함께 해석함.
- 산출물에는 실행 중 추가된 corpus가 포함되므로 결과 폴더를 저장소에 커밋하지 않음.

## 기본 퍼저 대비 기존·수정 FA 비교

```sh
python3 mutation/rlc/tests/performance_equivalence/benchmark_three_arms.py \
  --original /path/to/original/harnesses \
  --optimized /path/to/candidate/harnesses \
  --seeds /path/to/official/corpus/rlc \
  --sanitizer-env /path/to/official/oracle/sanitizer.env \
  --output /tmp/r3-three-arms-new \
  --seconds 15 --repetitions 3 --cpu 0
```

- `--original`에는 같은 원본 빌드의 `<stem>_fuzzer`와 `<stem>_fa_fuzzer`가 모두 있어야 함.
- `--optimized`에는 코어 두 파일만 수정한 FA 실행 파일을 둠. 빌드·OCUDU·시드 조건은 위 비교와 같게 맞춤.
- RLC 6종에서 기본 퍼저·기존 FA·수정 FA를 모두 새로 실행하며 이전 2-arm 결과에 새 baseline 값만 붙이지 않음.
- 3회 순서는 기본→기존 FA→수정 FA, 기존 FA→수정 FA→기본, 수정 FA→기본→기존 FA로 회전함.
- 같은 회차는 같은 RNG seed와 시작 corpus를 사용하며 총 54개 실행을 수행함.
- STATUS만 비교하려면 `--targets rlc_am_status_sn12 rlc_am_status_sn18`을 추가함. 3회 기준 총 18개 실행이며, 각 실행 시간을 늘리려면 `--seconds 30`처럼 지정함.
- 각 arm의 처리량 중앙값을 B·O·N이라 두고 기존 FA의 기본 대비 비율은 `100 × O/B`, 수정 FA는 `100 × N/B`, 기존 FA 대비 변화율은 `100 × (N/O − 1)`로 계산함.
- 각 회차끼리 계산한 비율 범위도 별도로 기록하며 중앙값끼리의 비율과 혼동하지 않음.
- `--dry-run`은 입력·해시·CPU와 실행 계획만 확인하고 퍼저를 실행하지 않음.
- `--build-metadata`에 `source_sha256`·`output_sha256`을 가진 후보 빌드 JSON을 지정하면 후보 실행 파일을 해당 기록과 대조함.
- 이전 도구와 같이 로그·시드·바이너리·설정 해시와 오류를 기록하며, 이 측정도 공식 600초·병렬 4의 결과를 대체하지 않음.

## 공식 조건과 비교하는 범위

- 공식 비교의 환경·명령·진행 상태·실측 결과는 [RLC FA 성능 보고서](../../../../docs/roles/R3-rlc/FA-performance-report.md)에 기록함.
- 공식 조건 비교는 공식 커밋의 러너로 타깃당 600초, 병렬도 4를 적용하며 RLC FA 6종과 수정하지 않은 MAC FA 대조 타깃을 실행함.
- R1 공식 수치, 로컬 수정 전 수치, 로컬 수정 후 수치를 구분함. 기존 FA는 기본 변형을 사용하는 `baseline` arm과 다른 비교 대상임.
- 코드 수정 효과는 같은 로컬 환경의 수정 전·후 결과로 계산함. 서로 다른 머신의 차이나 코어 측정 배율을 전체 퍼저 개선율로 바꾸지 않음.
- 1회 전체 실행으로 반복 실험의 개선율이나 통계적 유의성을 확정하지 않음. 측정하지 않은 값은 채우지 않음.
- 이 도구는 출력 디렉터리에 검사·측정 자료를 생성함. 공통 엔진·MAC·러너·OCUDU 원본 소스를 변경하지 않음.

```sh
python3 mutation/rlc/tests/performance_equivalence/summarize_m4.py \
  --official eval/results/m4-20261031/metrics.csv \
  --before /path/to/completed-before-experiment \
  --after /path/to/completed-after-experiment \
  --output /tmp/r3-m4-comparison-new
```

- 완료된 실험의 조건·시드 해시·정상 종료·처리량을 확인하고 공식·로컬 수정 전·로컬 수정 후 표를 생성함.
- 원본 지표를 보존한 `summary.json`, `comparison.csv`, `comparison.md`를 저장함.
