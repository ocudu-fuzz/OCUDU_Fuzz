# OCUDU_Fuzz

오픈소스 5G RAN(gNB) 구현체 **OCUDU**의 하위 계층(MAC/RLC)을 대상으로, 무선 장비 없이 순수 소프트웨어로 메모리 손상 취약점을 자동 탐지하는 **in-process libFuzzer 퍼징 프레임워크**.

> 대상은 기지국(gNB) 소프트웨어이며, 스마트폰 베이스밴드가 아님.

---

## ⚠️ 주의점 (작업 전 필독)

1. **`main`에 직접 push 금지.** 작업은 브랜치에서 하고 PR로 합친다. → [CONTRIBUTING.md](CONTRIBUTING.md)
2. **자기 역할 폴더만 수정.** 다른 역할 폴더나 공용 폴더(`mutation/`, `schemas/`, `docs/contracts/`)를 고칠 땐 PR에 해당 주인을 리뷰어로 지정한다. (CODEOWNERS가 자동 지정)
3. **크래시 입력·재현 케이스는 외부 유출 금지.** 이 repo는 private. 발견 내용은 `findings/`에만 두고 카톡·Notion에는 요약만 올린다.
4. **"취약점"이라고 단정하지 않는다.** 재현·root-cause 확인 전까지는 "후보"로 표기한다.
5. **큰 파일 금지.** 빌드 산출물, 퍼징 중 생기는 대량 corpus, 로그는 커밋하지 않는다(`.gitignore` 처리됨). seed 파일은 각 1MB 이하.
6. **OCUDU 원본 코드는 이 repo에서 직접 수정하지 않는다.** OCUDU는 `third_party/ocudu`(submodule, 고정 커밋)로만 참조한다.
7. **결정은 `docs/decision-log.md`에 기록되기 전까지 결정이 아니다.** 카톡에서 정한 건 총괄에게 넘겨 기록한다.

---

## 📁 폴더 현황

| 폴더 | 내용 | 주인 | 상태 |
|---|---|---|---|
| `harness/mac/` | MAC UL-SCH `unpack()` libFuzzer 하니스 | R2 | ⬜ 준비 |
| `harness/rlc/` | RLC UM/AM PDU 하니스 | R3 | ⬜ 준비 |
| `harness/common/` | 하니스 공통 유틸·빌드 연결 | R1 | ⬜ 준비 |
| `mutation/` | 공통 mutation API + 타깃별 구현 | 공용 (R2·R3·R4 합의) | ⬜ API 미합의 |
| `schemas/` | 필드 스키마 JSON (MAC / RLC / config) | 공용 (각 파일 주인은 [OWNERS](docs/OWNERS.md)) | 🟡 MAC·config 초안 |
| `runner/` | 배치 실행·로그 수집 | R1 | ⬜ 준비 |
| `oracle/` | sanitizer 설정·크래시 분류(triage) | R1 | ⬜ 준비 |
| `eval/` | 지표·baseline·결과 정리 | R4 | 🟡 설계 완료 |
| `corpus/` | seed 입력 (작은 파일만) | 각 타깃 주인 | ⬜ 준비 |
| `findings/` | 크래시 재현 케이스·분석 (민감) | 발견자 + R1 | ⬜ 없음 |
| `scripts/` | 환경 세팅·빌드 스크립트 | R1 | ⬜ 준비 |
| `third_party/` | OCUDU submodule | R1 | ⬜ 연결 예정 |
| `docs/` | 팀 공식 문서 (결정·소유·계약·마일스톤) | 총괄 | 🟡 양식 |

상태: ⬜ 준비 · 🟡 진행 · ✅ 완료 — 폴더 주인이 갱신.

---

## 🛠 기본 작업

### 처음 한 번
```bash
gh auth login                      # GitHub 로그인 (private repo)
git clone https://github.com/ocudu-fuzz/OCUDU_Fuzz.git
cd OCUDU_Fuzz
git config user.email "<GitHub 계정 이메일>"
./scripts/setup-hooks.sh           # main 직접 push 차단 (필수)
```

### 매번 작업할 때
```bash
git switch main && git pull                 # 1. 최신화
git switch -c r2/mac-harness                # 2. 브랜치 생성 (역할/작업명)
# ... 작업 ...
git add <파일> && git commit -m "[R2] mac: unpack 하니스 추가"   # 3. 커밋
git push -u origin r2/mac-harness           # 4. push
# 5. GitHub에서 PR 생성 → 리뷰 → Squash and merge
```
자세한 규칙: [CONTRIBUTING.md](CONTRIBUTING.md)

### 빌드·실행
> 하니스가 들어오면 채움. (OCUDU 기준 커밋: `dev@ef6f83ce1c`, `ENABLE_FUZZTESTS`)

---

## 📅 일정

| 일정 | 날짜 |
|---|---|
| 중간 발표 | 2026-11-09 |
| 기말 발표 | 2026-12-07 |
| GitHub 검사 | 2026-12-14 (발표 전주까지 완성 목표) |

마일스톤 진행 상태 → [docs/milestones.md](docs/milestones.md)

## 📚 문서

- [docs/README.md](docs/README.md) — 문서 지도
- [docs/OWNERS.md](docs/OWNERS.md) — 역할·산출물 주인
- [docs/decision-log.md](docs/decision-log.md) — 결정 기록 (미결 포함)

## 팀

| 역할 | GitHub |
|---|---|
| R1 인프라·오라클 | @my-rtle |
| R2 MAC (총괄) | @jaece9699 |
| R3 RLC | @wjdalswl |
| R4 State·Config + 평가 | @yjudy0531 |

## 라이선스

- OCUDU: BSD-3-Clause (원 저작권 고지 유지)
- 이 repo의 팀 코드: TBD
