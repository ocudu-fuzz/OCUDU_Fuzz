# 작업 규칙

## 브랜치·PR
- `main`에 직접 push하지 않는다. 브랜치 → PR → **Squash and merge**. clone 후 `./scripts/setup-hooks.sh`를 한 번 실행하면 main push가 막힌다.
- 브랜치 이름: `영역/작업명` (예: `harness/mac-ul-rx`, `docs/architecture`). 브랜치 하나 = 작업 하나.
- 커밋·PR 제목: `영역: 무엇을 했는지` (예: `harness(rlc): UM RX 엔티티 하니스 추가`, `docs: ARCHITECTURE 갱신`). squash 후 main에 남는 한 줄이 된다.
- 합친 브랜치는 삭제한다. `./scripts/check-main.sh`는 PR 없이 main에 들어간 커밋을 찾는다.

## 바꾸면 안 되는 것
- `third_party/ocudu`(OCUDU 원본). 기준 커밋을 바꾸려면 decision-log에 먼저 기록하고 `scripts/build.sh`의 `OCUDU_PIN`과 submodule을 같이 올린다.
- 하니스↔러너 계약([docs/contracts/harness-runner.md](docs/contracts/harness-runner.md)). 하니스를 추가하면 H1~H11을 지킨다.
- 공식 타깃 목록 `harness/common/targets.json`. 바꾸면 CMake와 러너가 같이 바뀐다.

## 올리면 안 되는 것
- 빌드 결과물, 퍼징 중 늘어난 corpus, 로그(`out/`, `build/`는 gitignore).
- 1MB 넘는 파일. 큰 실험 데이터는 GitHub 릴리스에 올리고 `eval/results/`에 요약과 링크만 둔다.
- 크래시 입력을 repo 밖으로 공유하는 것. 재현 케이스는 `findings/`에만 둔다.

## 결정·용어
- 결정은 [docs/decision-log.md](docs/decision-log.md)에 기록돼야 확정이다.
- 크래시는 triage 단계(①발견 ②재현 ③원인 ④도달성 ⑤영향)로 표기한다. "취약점"은 ⑤ 뒤에만 쓴다.
