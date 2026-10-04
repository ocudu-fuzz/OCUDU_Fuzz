# 작업 규칙 (1페이지)

## 1. 브랜치
- `main`은 직접 push하지 않는다. 항상 브랜치 → PR.
- 이름: `역할/작업명` (소문자, 하이픈)
  - `r1/sanitizer-build`, `r2/mac-harness`, `r3/rlc-um-harness`, `r4/eval-metrics`, `docs/owners-update`
- 브랜치 하나 = 작업 하나. 오래 끌지 말고(2~3일) 작게 자주 합친다.
- clone 후 `./scripts/setup-hooks.sh` 한 번 실행 (main push 차단 hook).


## 2. 커밋 메시지
```
[역할] 영역: 무엇을 했는지
```
예) `[R2] mac: unpack 하니스 추가` · `[R4] eval: baseline 스크립트` · `[R1] oracle: ASan 옵션 정리`

## 3. PR
1. GitHub → Pull requests → New → base `main` ← compare `내 브랜치`
2. 제목은 커밋 메시지 규칙과 같게 (이게 main에 남는 한 줄이 됨)
3. 템플릿 채우기 (무엇·왜·확인 방법)
4. 리뷰어: CODEOWNERS가 자동 지정. 승인 1개 후 **Squash and merge**
5. 합친 뒤 브랜치는 자동 삭제됨 → 로컬에서 `git switch main && git pull`

## 4. 충돌 줄이는 법
- 자기 역할 폴더 안에서만 작업한다.
- 공용 폴더(`mutation/`, `schemas/`, `docs/contracts/`)는 먼저 카톡/Issue로 알리고 고친다.
- PR에 "Update branch" 버튼이 뜨면 눌러서 최신화한 뒤 합친다.

## 5. 올리면 안 되는 것
- 빌드 결과물, 퍼징 중 생성된 대량 corpus, 로그, 개인 설정
- 1MB 넘는 파일 (필요하면 총괄과 상의)
- 크래시 입력을 repo 밖(카톡·Notion·공개 사이트)으로 공유

## 6. 산출물·결정
- 새 산출물(스키마, 하니스, 지표 등)을 만들기 전에 [docs/OWNERS.md](docs/OWNERS.md) 산출물 목록에 있는지 확인 → 없으면 총괄에게 등록 요청 (중복 방지).
- 결정이 필요하면 Issue `결정 요청` 템플릿으로 올리거나 주간보고 "결정 필요" 칸에 적는다.
