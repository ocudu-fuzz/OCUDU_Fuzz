# OCUDU_Fuzz

오픈소스 5G RAN(gNB) 구현체 **OCUDU**의 하위 계층(MAC/RLC)을 무선 장비 없이 순수 소프트웨어로 퍼징하는 **in-process libFuzzer 프레임워크**.
coverage-guided libFuzzer + ASan/UBSan, OCUDU 소스에 하니스를 직접 붙이는 화이트박스 방식이며, 필드를 아는 변형(field-aware)과 libFuzzer 기본 변형(baseline)을 비교 평가한다.

> 대상은 기지국(gNB) 소프트웨어이며 스마트폰 베이스밴드가 아니다. OCUDU는 `third_party/ocudu`(submodule, 고정 커밋 `ef6f83ce`)로만 참조하고 수정하지 않는다.

**구조와 파이프라인 → [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**

---

## 폴더

| 폴더 | 역할 |
|---|---|
| [`harness/`](harness/) | 퍼징 진입점. 공식 파서 하니스 7쌍(baseline + FA), 시퀀스·엔티티 하니스, 공통 빌드 틀 |
| [`mutation/`](mutation/) | field-aware 변형 라이브러리 (MAC·RLC) |
| [`schemas/`](schemas/) | MAC·RLC PDU 필드 정의 JSON, 스키마 검사 도구 |
| [`corpus/`](corpus/) | 공식 7타깃의 시작 시드 |
| [`scripts/`](scripts/) | 의존성 설치, 빌드(`build.sh`), 저장소 운영 스크립트 |
| [`runner/`](runner/) | 실행·실험(arm × 반복)·지표·coverage 수집 |
| [`oracle/`](oracle/) | 크래시 분류(종료코드 → class, stack_hash), 최소화, 알려진 크래시 목록 |
| [`eval/`](eval/) | 지표 정의, 실험 설계, 결과, 분석 도구 |
| [`findings/`](findings/) | 크래시 재현 케이스 (외부 공유 금지) |
| [`docs/`](docs/) | 구조 문서, 계약, 결정 기록, 보고서 |
| `third_party/ocudu` | 퍼징 대상 OCUDU (submodule) |

---

## 빌드·실행

Ubuntu 24.04, clang-18 기준. OCUDU submodule은 gitlab에서 받는다.

```bash
git clone https://github.com/ocudu-fuzz/OCUDU_Fuzz.git
cd OCUDU_Fuzz
git submodule update --init third_party/ocudu   # 고정 커밋 ef6f83ce
./scripts/install_deps.sh                        # OCUDU 빌드 의존성 + clang-18·sanitizer 런타임·llvm-18 (sudo)
./scripts/build.sh                               # → build/fuzz/harnesses/ (fuzzer 14개 + contract probe, manifest.tsv)
```

시퀀스·엔티티 하니스까지 빌드하려면:

```bash
OCUDU_FUZZ_EXTRA_LAYERS="$PWD/harness/rlc/um_rx_seq;$PWD/harness/rlc/am_rx_seq;$PWD/harness/rlc/am_tx_seq;$PWD/harness/rlc/um_rx;$PWD/harness/rlc/am_rx;$PWD/harness/rlc/am_tx;$PWD/harness/mac/ul_rx" \
  BUILD_DIR=build/extra ./scripts/build.sh
```

퍼징 실행은 공식 실험(M4·M6 축1)과 같이 **알려진 크래시를 건너뛰는 빌드**로 한다. 기본 빌드는 decode_lbsr 크래시가 실행 직후 반복돼 재시작만 되풀이한다.

```bash
OCUDU_FUZZ_SKIP_KNOWN=1 REQUIRE_FIELD_AWARE=ON BUILD_DIR=build/campaign ./scripts/build.sh
python3 runner/run.py --build-dir build/campaign --targets all --time 600                     # 공식 14개, 타깃당 600초
python3 runner/experiment.py runner/experiments/m6-axis1.json --build-dir build/campaign     # baseline vs FA 반복 실험
```

알려진 크래시 재현(decode_lbsr, MAC-LBSR-A/B)은 기본 빌드(`OCUDU_FUZZ_SKIP_KNOWN` 미설정)로 한다. `triage.py repro`가 sanitizer 설정(`oracle/sanitizer.env`)을 적용해 실행하고 분류까지 한다.

```bash
python3 oracle/triage.py repro --binary build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer --input findings/20261018-mac-decode_lbsr/sig-a.bin   # → known: MAC-LBSR-A
python3 oracle/triage.py repro --binary build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer --input findings/20261018-mac-decode_lbsr/sig-b.bin   # → known: MAC-LBSR-B
```

재현 입력과 설명은 [`findings/20261018-mac-decode_lbsr/`](findings/20261018-mac-decode_lbsr/). clean clone에서 이 절을 따라 한 기록은 [docs/reports/repro-check-2026-12-06.md](docs/reports/repro-check-2026-12-06.md).

---

## 결과 요약

- 공식 파서 하니스 7쌍: 소규모 배치(M4)와 장시간 실행에서 신규 crash 0, 최종 coverage는 두 arm이 같음(포화). → [decision-log D27·D30](docs/decision-log.md)
- 다중 PDU 시퀀스 하니스: UM RX 줄 coverage 192 → 274(빈 시드) / 280(시드), 120초 기준. → [harness/rlc/um_rx_seq](harness/rlc/um_rx_seq/README.md)
- 크래시 triage(①발견 ②재현 ③원인 ④도달성 ⑤영향): decode_lbsr = ④ 도달성까지 확인, O1 = ③, O2 = ②. → [docs/reports](docs/reports/)
- M6 축1(7타깃 × 5회 × 600초): 신규 crash 0, 최종 coverage 두 arm 동일(포화). 재현축(MAC, 20회 × 120초): 알려진 crash까지 FA가 baseline보다 적은 실행 수로 도달(조건 A, LBSR-A 1,516 vs 4,480, p<0.001), Long BSR 시드를 빼면 차이가 유의하지 않음. → [eval/results](eval/results/README.md)

"취약점"이라는 말은 ⑤ 영향 확인 뒤에만 쓴다.

---

## 문서

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 구조·파이프라인
- [docs/contracts/](docs/contracts/) — 하니스↔러너 계약 등
- [docs/decision-log.md](docs/decision-log.md) — 결정 기록
- [docs/milestones.md](docs/milestones.md) — 마일스톤
- [docs/reports/](docs/reports/) — 핵심 결과 문서
- [CONTRIBUTING.md](CONTRIBUTING.md) — 작업 규칙

## 라이선스

- OCUDU: BSD-3-Clause (원 저작권 고지 유지)
- 이 repo의 코드: BSD-3-Clause ([LICENSE](LICENSE))
