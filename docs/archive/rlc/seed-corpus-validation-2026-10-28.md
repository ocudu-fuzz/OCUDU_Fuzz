# R3 · RLC 시작 시드 커밋 및 검사

- D18④·D22에 따라 `corpus/rlc/<기본 바이너리 이름>/`에 시드를 추가함.
- 기준 main은 `fe34939`이며 기존 `generate_seeds.py`의 합성 입력을 그대로 사용함.
- RLC 6개 타깃의 64개 파일이며 전체 raw 데이터는 244 bytes임.
- 빈 입력은 타깃마다 1개씩 총 6개임.
- 시드·검사 스크립트·R3 문서만 추가하고 R1 러너·공통 타깃 목록·R2 MAC은 변경하지 않음.

| 확인 항목 | 2026-10-28 결과 |
|---|---|
| 생성 원본과 파일 이름·바이트 일치 | 64/64 통과함 |
| 공통 타깃 목록과 디렉터리 대응 | RLC 6/6 일치함 |
| 실제 러너의 기본 시드 경로 선택 | RLC 6/6에서 지정 폴더를 찾음 |
| 실제 러너의 corpus fingerprint | 검사 스크립트의 6개 SHA-256과 일치함 |
| 변조된 시드·타깃 폴더 안의 불필요한 metadata | 각각 실패로 거부함 |
| 기존 카탈로그 검사 | 6/6 통과함 |
| 실험 설정 타깃 동기화 검사 | `experiment_configs.py --check` 통과함 |
| 기존 Linux baseline 바이너리 고정 파일 재생 | 시드 64/64를 처리하고 각 프로세스가 exit 0으로 종료함 |
| 정상·빈·잘린 입력의 판정 및 H10 집계 | 기존 `check_runtime.py`의 18/18 통과함 |

## 검사 범위와 환경

- Linux aarch64 / Ubuntu 24.04 / Clang 18.1.3 환경의 기존 검증된 baseline 바이너리를 재사용함.
- 바이너리 build-info의 OCUDU revision은 `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d`임.
- 바이너리 build-info의 팀 소스 revision은 `26a292472175bf6e035f6a98bda6930d0ece32e3`임.
- `RelWithDebInfo`, `ASSERT_LEVEL=NONE`, libFuzzer·ASan·UBSan(no-recover) 빌드임.
- 현재 main의 RLC wrapper 3개·시드 생성기가 바이너리 소스 revision `26a292`와 같음을 대조함.
- H10 검사 스크립트는 이후 PR #12 병합본 `7de2baa`와 같음을 대조함.
- 이번에는 최신 main 전체를 새로 빌드하거나 FA 실행 파일을 검사하지 않음.
- 64개는 기존 파일 재생 개수이며 새로운 fuzz campaign의 실행 예산이나 coverage 수치가 아님.
- fixed-file 재생에서 LSan 재검사로 callback이 추가될 수 있으며 H10은 실제 callback 수와 대조함.
- 시드 이름에 `full` 등이 있어도 표준 적합성이나 파서 승인을 일괄 가정하지 않음.
- 18개 지정 입력의 파서 판정은 별도로 검증했으며 나머지 재생에서는 정상 종료와 sanitizer 출력 유무를 확인함.
- 로컬 `out/r3-seeds-20261028/`에 재생 로그, 검사 결과 및 바이너리 SHA-256을 보존함.
- 바이너리·로그·증식 corpus는 PR에 포함하지 않음.

## 재검증

```sh
python3 harness/rlc/check_committed_seeds.py
python3 schemas/tools/check_rlc_schema.py
python3 runner/experiment_configs.py --check
python3 harness/rlc/check_runtime.py --build-dir build/fuzz \
  --seed-dir corpus/rlc --output out/r3-seed-runtime-new
```

- 생성 원본과의 별도 대조가 필요하면 `generate_seeds.py --output <저장소 밖의 새 경로>`로 생성함.
- `check_committed_seeds.py`는 일반 파일 여부·1MB 제한·정확한 이름과 내용·타깃 대응을 검사함.
- 수정된 바이트나 추가 파일이 있으면 검사에 실패함.
- JSON 출력의 SHA-256은 파일 이름과 내용 hash를 사용하며 경로가 다른 머신에서도 비교할 수 있음.

## 공식 실험 인계 조건

- 기본 시드 위치는 D18④에 맞췄으므로 이 PR 병합 후 RLC 시드 경로를 별도로 넘길 필요가 없음.
- `runner/experiment.py`가 기본 바이너리 폴더에서 snapshot한 시드를 같은 논리 타깃의 두 arm·모든 반복에 공유함.
- 기본 타깃별 폴더에는 raw 입력 파일만 두고 별도의 FA 시드 폴더를 만들지 않음.
- D24는 baseline 7개와 FA 7개를 요구하므로 RLC data FA 4개와 STATUS FA 2개가 모두 필요함.
- #45의 data 코어·FA 연결, STATUS 구현, H11 연결 및 실제 바이너리 검증은 이 PR 범위 밖의 미완료 작업임.
- 이번 시드 검사를 전체 실험 준비 완료나 FA 효과 검증으로 기록하지 않음.
- 기존 W3의 600,000회 결과나 다른 머신의 과거 Docker baseline을 M4 FA 결과와 합쳐 비교하지 않음.
- 공식 머신을 R1·R2가 확정한 뒤 같은 소스·시드 snapshot·빌드 조건과 D18·D24의 동일 예산·플래그로 두 arm을 새로 실행해야 함.
