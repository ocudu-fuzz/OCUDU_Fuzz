# um_rx_seq/diff — 차등 오라클

같은 TLV 시퀀스를 **원본 핀 vs #66 패치본** 두 `rlc_rx_um_entity`에 먹여 동작을 비교한다.
OCUDU 소스는 수정하지 않는다 — 바뀐 파일 하나(`rlc_rx_um_entity.cpp`)만 패치한 사본을 빌드 트리에 만들어
기존 fuzz 빌드에 재링크한다(15분 재빌드 없음).

두 관찰값:
- **전달 SDU 지문**(`##FP##` 줄) — 보안상 핵심. 두 버전이 상위로 올리는 데이터가 다르면 divergence (출력 바꾸는 버그).
- **의미 로그 이벤트**(타임스탬프 제거) — 내부 상태 divergence. O1(타이머 조건) 특성화용.

## 실행 (repo 루트에서)

```bash
# 선행: fuzz 빌드 + seq 하니스가 빌드돼 있어야 함
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/um_rx_seq ./scripts/build.sh
bash harness/rlc/um_rx_seq/diff/build_and_diff.sh
```

환경변수로 덮어쓰기: `BUILD`(기본 build/fuzz) · `CORPUS`(기본 corpus/rlc/rlc_um_rx_seq_sn12_fuzzer) ·
`ENT` · `PATCH`. 빌드 플래그는 `rlc_um_rx_seq_sn12_fuzzer` 타깃에서 추출하므로 그 하니스가 먼저 빌드돼 있어야 한다.

## 결과 해석
- `전달 SDU 차이 = 0` → 두 버전 **출력 동등**. O1은 여기 해당(내부 타이머만 다르고 전달 데이터는 같음) → 데이터 무결성 영향 없음.
- `로그 이벤트 차이 > 0` → 내부 divergence. 보관된 divergence 입력으로 개별 확인.

## 파일
- `seq_trace.cpp` — TLV 파일 1개 → 전달 SDU 지문(+ 로그). 하니스 생명주기 재사용, 자체 main.
- `build_and_diff.sh` — 패치본 빌드 + 두 드라이버 링크 + corpus 재생 diff.
