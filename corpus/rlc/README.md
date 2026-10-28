# RLC 시작 시드

- D18④·D22에 따라 기존 합성 시드 64개를 기본 바이너리 이름별 폴더에 고정함.
- 원본은 `harness/rlc/generate_seeds.py`의 `SEEDS`이며 바이트를 변경하지 않음.
- 실제 트래픽 캡처·발견된 크래시·퍼징으로 증식한 corpus는 포함하지 않음.
- 각 파일은 설정 접두 바이트가 없는 raw RLC PDU 한 개임.
- 정상 형식뿐 아니라 빈 입력·잘린 헤더·예약 비트 사례도 포함함.
- 파일 이름은 의도한 입력 형태이며 실제 파서의 수용 결과를 보증하지 않음.

| 기본 바이너리 폴더 | 시드 수 | 빈 파일 |
|---|---:|---:|
| `rlc_um_data_sn6_fuzzer` | 8 | 1 |
| `rlc_um_data_sn12_fuzzer` | 9 | 1 |
| `rlc_am_data_sn12_fuzzer` | 9 | 1 |
| `rlc_am_data_sn18_fuzzer` | 10 | 1 |
| `rlc_am_status_sn12_fuzzer` | 14 | 1 |
| `rlc_am_status_sn18_fuzzer` | 14 | 1 |
| 합계 | 64 | 6 |

- `runner/experiment.py`가 기본 바이너리 경로의 시드를 한 번 snapshot하고 같은 논리 타깃의 baseline·FA와 모든 반복에 공유함.
- 별도 FA 시드 폴더를 만들지 않음.
- `manifest.json`이나 설명 파일을 개별 타깃 폴더에 넣지 않음.
- libFuzzer의 디렉터리 입력은 빈 파일을 생략할 수 있어 빈 입력 검증은 `check_runtime.py`의 고정 파일 재생으로 수행함.
- 실험 중 늘어나는 corpus와 로그는 `out/`에 저장하고 이 폴더를 덮어쓰지 않음.

```sh
python3 harness/rlc/check_committed_seeds.py
python3 harness/rlc/check_runtime.py --build-dir build/fuzz \
  --seed-dir corpus/rlc --output out/r3-seed-runtime-new
```

- 시드 준비만으로 FA 연결이나 D24 실험 준비가 완료된 것은 아님.
- RLC FA 6개와 MAC FA를 포함한 14개 바이너리·H11·실험 조건 검증 후 공식 머신에서 두 arm을 함께 실행해야 함.
- 기존 W3 600,000회 결과는 과거 기본 하니스 검사이며 새 M4 비교의 baseline으로 재사용하지 않음.

- 직접 수행한 검사 범위와 결과는 [2026-10-28 시드 검증 기록](../../docs/roles/R3-rlc/seed-corpus-validation-2026-10-28.md)에 정리함.
