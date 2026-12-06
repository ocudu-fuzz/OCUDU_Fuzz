# 하니스 ↔ 러너 계약 (P4)

| 항목 | 내용 |
|---|---|
| 사이 | 인프라(러너·오라클) ↔ MAC(MAC 하니스) · RLC(RLC 하니스) |
| 버전 | **v1.3** (2026-11-23 발효, D38) — 이력: v1.1 2026-10-12 인프라 제안 (v1 + H10 valid ratio 보고, 케이스 예산) · v1.2 일부 확정 2026-10-26 (D20·D21) · v1.3 국면 2 규칙 (D35·D36·D38) |
| 개정 | **v1.2 일부 확정** — §3.1 wall_timeout 리포트 구제 = D20 (2026-10-26, #40 머지), H11 `count_mutation(bool fallback)` = D21 (2026-10-26, #42 머지로 발효); H10 문구 명확화는 제안(아래 절). D11 개정. **v1.3** — 국면 2 하니스 규칙 = D35·D36 (2026-11-21, #74 머지로 발효, 문서 끝 절) |
| 상태 | v1.1 확정 (D11, 2026-10-12, #14·#17 머지로 발효). v1.2·v1.3 은 위 개정 행 참조 |
| 구현 | `harness/common/` (빌드), `runner/run.py` (실행·기록), `oracle/` (분류), `runner/selftest.sh` (검증) |

이 문서의 모든 종료코드·분류는 `harness/common/contract_probe` 로 **실측한 값**이고, `./runner/selftest.sh` 로 언제든 다시 확인할 수 있다.

---

## 1. 하니스가 지킬 것 (입력 주입 방식)

| # | 규칙 | 이유 |
|---|---|---|
| H1 | 진입점은 `extern "C" int LLVMFuzzerTestOneInput(const uint8_t*, size_t)`. 1회 초기화(logger 끄기 등)는 `LLVMFuzzerInitialize` 에서 | libFuzzer 표준 |
| H2 | **입력 1개 = PDU 1개의 raw bytes.** 앞에 selector·메타 바이트를 붙이지 않는다. SN 길이 같은 파라미터는 바이너리를 나눈다 (예: `rlc_um_data_sn6_fuzzer` / `_sn12_`) | 시드·크래시 입력이 그대로 실제 PDU 가 되어 재현·스키마 변형이 쉬움 |
| H3 | 상태·설정(state/config) 주입은 `state-config-injection.md` (평가) 를 따른다. 그 전까지 MVP 는 상태 없는 파서 단독 (`unpack()` 등) | P4 현재 제안: MVP 입력 = unpack 단독 |
| H4 | 입력마다 새 객체를 쓰고, 입력 사이에 프로토콜 상태를 남기지 않는다. 상태를 의도적으로 유지하는 하니스는 README 에 명시하고 따로 합의 | 재현성: 크래시 입력 하나로 다시 터져야 함 |
| H5 | **항상 `return 0`.** 파싱 거부(`false`, `error_type`)는 정상 결과이며 크래시로 바꾸지 않는다 | 오라클은 sanitizer·signal 만 버그로 본다 |
| H6 | 금지: `exit()`/`abort()` 직접 호출, 시그널 핸들러 설치, sanitizer 옵션 변경·출력 억제, 매 입력 로그 출력, 파일·네트워크 I/O, 입력 간 메모리 누적 | 분류가 깨지거나(`target_exited`, `leak`, `oom`) 속도 저하 |
| H7 | **알려진 크래시를 피하는 skip 코드를 기본 빌드에 넣지 않는다.** 알려진 크래시는 오라클의 `oracle/known_signatures.json` 으로 표시·집계한다. 탐색용 skip 이 필요하면 컴파일 정의(예: `-DOCUDU_FUZZ_SKIP_KNOWN`)로 opt-in 하고 결과에 표기 | 하니스마다 skip 이 다르면 baseline 비교(평가)가 무의미해짐 |
| H8 | 실행 파일 이름은 `<대상>_fuzzer`. 폴더에 `CMakeLists.txt` 를 두면 자동 등록(`harness/common/README.md`). `ocudu_fuzz_add_harness()` 사용 권장 | 러너가 manifest 로 타깃을 찾음 |
| H9 | 시드는 `corpus/<layer>/<target>/` (타깃 공용이면 `corpus/<layer>/`), 파일당 1MB 이하 | 러너 seed 탐색 순서와 동일 |
| H10 | **파서 판정 직후 `ocudu_fuzz::count_input(accepted)` 를 입력당 한 번 호출한다** (`harness_common.h`). `accepted` = 파서 초기 검증을 통과해 대상 함수까지 도달함 (예: MAC `unpack()` 성공, RLC header 파싱 `true`) | 평가 지표 "valid ratio". 호출하지 않으면 그 타깃의 valid ratio 는 `null` |

`LLVMFuzzerCustomMutator` (공통 mutation API, P5) 는 하니스 안에 둘 수 있다. 위 규칙과 충돌하지 않는다.
단, baseline 과 field-aware 비교(평가 축1)를 위해 **custom mutator 가 들어간 하니스는 별도 실행 파일**(예: `<target>_fa_fuzzer`)로 만든다. libFuzzer 에는 custom mutator 를 끄는 플래그가 없다.

## 2. 러너가 하니스를 실행하는 방식

환경 변수는 `oracle/sanitizer.env` 를 그대로 적용한다 (손으로 재현할 때도 `set -a; source oracle/sanitizer.env; set +a`).

| 설정 | 값 | 비고 |
|---|---|---|
| `ASAN_OPTIONS` | `exitcode=86:abort_on_error=0:handle_abort=1:detect_leaks=1:symbolize=1` | ASan·UBSan 은 런타임이 하나라 exitcode 를 같은 값으로 둬야 함 |
| `UBSAN_OPTIONS` | `exitcode=86:halt_on_error=1:print_stacktrace=1:symbolize=1` | 빌드도 `-fno-sanitize-recover=undefined` |
| libFuzzer | `-timeout=5 -rss_limit_mb=2048 -max_len=4096 -error_exitcode=77 -timeout_exitcode=70 -print_final_stats=1 -artifact_prefix=<run>/<target>/artifacts/ -seed=<n>` | `runner/run.py` 인자로 조정 가능 |
| 시간 | `-max_total_time=<남은 시간>`, 러너는 +30초 뒤 강제 종료 | |
| 케이스 예산 | `--runs N` 이면 `-runs=<남은 케이스>`. 재시작해도 합계 N 을 지킨다 (시드 실행 포함, 크래시 입력 때문에 최대 수십 건 초과 가능). 케이스 수(`cases_total`)는 libFuzzer 가 센 실행 수(`stat::number_of_executed_units`)다. `valid.inputs` 는 실행 수로 쓰지 않는다 (하니스가 입력 하나에서 `count_input()` 을 여러 번 부를 수 있음). 로그에 final stats 가 없는 segment(kill 등)와 `--libfuzzer-arg` 로 `-jobs`·`-workers`·`-fork`(0 이 아닌 값)를 준 실행만 이전처럼 `parse_stats()` 가 읽은 실행 수와 `valid.inputs` 중 큰 값으로 추정한다 | 평가 "케이스 수". 러너 구현 설명 (`run.py` `segment_cases`) |
| valid 보고 | `OCUDU_FUZZ_STATS_FILE=<run>/<target>/logs/segment-NNN.valid.bin` — `count_input()` 이 이 파일을 mmap 해 {inputs, accepted} uint64 2개를 갱신 | 크래시로 죽어도 값이 남음 |
| 실험 seed | `experiment.py`: rep k 의 `--seed` = `base_seed + seed_stride × k`(기본 stride 1,000,000, 모든 arm 동일), segment n 의 libFuzzer `-seed` = rep seed + n. 이전(~2026-10-23)에는 stride 1,000 | `runner/README.md` "시간 예산 실험". 실제 parallel·libFuzzer 값·budget 은 `run.json`/`experiment.json` 에 기록 |
| mutation 보고 (**v1.2 H11, D21**) | `OCUDU_FUZZ_MUTATION_STATS_FILE=<run>/<target>/logs/segment-NNN.mutation.bin` — `count_mutation()` 이 이 파일을 mmap 해 {calls, fallback} uint64 2개를 갱신. **H10 의 `…valid.bin`(16바이트) 과 별개 파일** | 평가 "fallback ratio". 호출하지 않는 바이너리(baseline 등)는 값 없음(`null`) |
| 비교군 라벨 | `--mode baseline`(libFuzzer 기본 mutation) / `field-aware` / 기타 → record 의 `mode` | `runner/experiment.py` 가 설정 |
| 크래시 후 | 같은 corpus 로 **재시작**해 시간 예산을 끝까지 쓴다. 크래시 입력은 artifacts 로 옮기고 corpus 에서 뺀다 | 크래시 하나로 캠페인이 끝나지 않게 |

빌드는 `RelWithDebInfo` + `ASSERT_LEVEL=NONE` (배포 Release 와 같은 assert 동작) + `-fsanitize=fuzzer-no-link,address,undefined`.

## 3. 종료코드 (실측)

| 종료코드 | class | kind 예 | 무엇 |
|---|---|---|---|
| 0 | `ok` | — | 시간 예산을 끝까지 돌았거나 입력 정상 처리 |
| 86 | `sanitizer` | `asan:heap-buffer-overflow`, `asan:segv`, `ubsan:signed-integer-overflow` | ASan/UBSan 리포트 (SEGV 포함) |
| 86 | `abort` | `asan:abrt` | `abort()` — 실패한 `ocudu_assert` 포함 |
| 77 | `leak` | `lsan:leak` | 메모리 누수 (libFuzzer 가 입력 단위로 검출) |
| 77 | `target_exited` | `libfuzzer:fuzz-target-exited` | 하니스가 `exit()` 호출 → **하니스 버그 (H6 위반)** |
| 77 | `deadly_signal` / `libfuzzer` | `libfuzzer:deadly-signal` | sanitizer 가 못 잡은 시그널 등 libFuzzer 자체 검출 |
| 70 | `timeout` | `libfuzzer:timeout` | 입력 1개가 `-timeout` 초 초과 (무한 루프 후보) |
| 71 | `oom` | `libfuzzer:out-of-memory` | `-rss_limit_mb` 초과 또는 그보다 큰 단일 malloc (libFuzzer 고정값) |
| 124 | `wall_timeout` | — | 러너가 강제 종료 (하니스 멈춤). 단 로그에 리포트 헤더가 있으면 §3.1 (v1.2, D20) |
| 그 외 | `infra_error` | — | 실행 실패, 잘못된 플래그 등. sanitizer 리포트인데 1 이 나오면 `contract_violation` 경고 (env 미적용) |

`class` 는 종료코드로 정하고, 같은 종료코드 안의 세부 구분은 로그의 `SUMMARY:` / `runtime error:` 줄로 정한다.

### 3.1 리포트 도중 강제 종료된 경우 (v1.2 확정, D20)

> **확정 (D20, 2026-10-26)**: MAC 가 #32 코멘트(2026-10-19)에서 제안, 인프라 구현. MAC WSL2 selftest 10/10, 10-26 회의 RLC 동의,
> #40 머지로 D11(계약 v1.1) 개정(v1.2 §3.1) 발효.

WSL2(커널 6.x, MAC 실측)에서는 ASan 이 버그를 잡고 `ERROR: AddressSanitizer: …` 헤더까지 찍은 뒤 스택 트레이스 전에 멈춘다.
`sanitizer.env` 조정(detect_leaks=0, symbolize=0, abort_on_error=1)으로는 피할 수 없었고, 러너가 강제 종료해 종료코드는 124 가 된다.
MAC 보고로는 selftest 가 N 외 전부 실패했다 (E/T/M 의 WSL2 원문 로그 형태는 아직 확인 못 함).
공식 Docker 머신(네이티브 커널)에서는 재현되지 않는다 (selftest 10/10).

| 조건 | 결과 |
|---|---|
| 종료코드 124 / -9 / 137 이고, 로그의 **완결된 줄 맨 앞**에 리포트 헤더가 있음: `[==<pid>==]ERROR: AddressSanitizer:` · `…LeakSanitizer:` · `…UndefinedBehaviorSanitizer:` · `…libFuzzer:` · `<파일>:<줄>[:<열>]: runtime error:` (`<unknown>` / `(<모듈>+0x<오프셋>)` 위치 포함) | 헤더로 `kind` 를 정하고, `class` 는 그 kind 가 원래 받을 값 (`sanitizer`/`abort`/`leak`/`timeout`/`oom`/`target_exited`/`deadly_signal`/`libfuzzer`, §3 표와 같은 구분). `exit_code` 는 **124 그대로** 기록. 경고 `report_despite_kill: exit <n> after '<헤더 줄>'`, record `timing_valid: false` |
| 헤더 없음 (진짜 멈춤) | 지금처럼 `wall_timeout` + `incomplete_run` 경고, 러너 종료 2 |

헤더가 여러 개면 로그에서 먼저 나온 것을 쓴다 (예: ASan 헤더 뒤에 libFuzzer timeout 이 와도 ASan). 로그에 `SUMMARY:` 줄이 있어도 **선택된 헤더와 같은 도구의 것일 때만** kind 에 쓴다 (ASan 헤더가 잘렸는데 뒤에 `SUMMARY: libFuzzer: timeout` 이 있으면 무시).

- `kind`: `SUMMARY:` 줄이 있으면 기존 규칙, 없으면 헤더 줄에서 정규화한다 (`heap-buffer-overflow on address …` → `asan:heap-buffer-overflow`, `timeout after 11 seconds` → `libfuzzer:timeout`). 주요 kind 는 완결 리포트와 같다. 첫 단어가 SUMMARY 와 다른 ASan 헤더(`attempting double-free` → `double-free`, `calloc parameters overflow` → `calloc-overflow`, `invalid alignment requested in aligned_alloc` → `invalid-aligned-alloc-alignment`, `specified RSS limit exceeded` → `rss-limit-exceeded` 등, `oracle/triage.py` `ASAN_HEADER_KINDS`)는 compiler-rt 문구 기준으로 맞췄고, libFuzzer 의 `fuzz target overwrites its const input` 은 SUMMARY 문구가 달라(`overwrites-const-input`) 공식 Docker 머신 의 libFuzzer 18 로 실측해 `libfuzzer:overwrites-const-input` 으로 맞췄다. 그 밖에 공식 Docker 머신 에서 실측한 것은 selftest 종류(heap-buffer-overflow, UAF, SEGV, ABRT, leak, UBSan, libFuzzer timeout/oom/exit) 뿐이다.
- `frames` / `stack_hash`: 잘리지 않은 줄의 프레임만 쓴다 (마지막 줄이 개행 없이 끊겼으면 버림). 시그니처가 완성된 경우(프레임 3개 이상 또는 `LLVMFuzzerTestOneInput` 까지 출력)에만 `stack_hash` 를 계산하고 — 이 경우 같은 버그의 완결 리포트와 해시가 같다 — 아니면 `stack_hash = null`. 그러면 스택 없는 finding 처럼 `stack_hash or kind` 로 dedup·집계된다 (`runner/metrics.py` `run_metrics`, `runner/run.py` `summarize`).
- `known`: 남은 프레임으로 `known_signatures.json` 매칭. WSL2 에서는 리포트가 스택 전에 끊기므로 사실상 프레임이 없고, **알려진 MAC-LBSR-A/B 도 매번 신규 후보(`known: null`)로 집계될 것으로 예상된다** (해결은 이 개정 범위 밖).
- 러너(`run.py`): 이 record 는 finding 이라 `incomplete_run` 을 붙이지 않는다. 그래서 **WSL2 에서 크래시가 난 실행의 러너 종료코드는 기존 2(인프라)에서 0/1(신규 없음/신규 후보)로 바뀐다.** 다만 종료코드 124 는 프로세스가 `-max_total_time` 이 아니라 러너의 deadline+grace 에 죽은 경우이므로 **그 타깃의 캠페인은 크래시 시점에 멈췄다가 그 deadline+grace 에 kill 되어 거기서 끝나고 재시작하지 않는다.** (-9/137 은 deadline 전에 죽었으면 일반 finding 처럼 재시작한다. deadline 직전의 느린 리포트도 같은 경고를 받을 수 있다.) 크래시 입력 파일(`artifact`)이 안 남을 수 있다 (libFuzzer 가 리포트 뒤에 씀). 케이스 예산(`--runs`)만 주면 기본 시간 한도가 7일이라 그만큼 기다린다.
- 시간 지표: record `timing_valid: false` — `elapsed_s`/`duration_s` 는 kill 시각이지 발견 시각이 아니다. `summary.json` 의 `first_finding_s`·`first_new_finding_s`·`exec_per_sec` 와 `metrics.py` 의 `first_crash_s`·`first_new_crash_s`·`exec_per_sec` 는 그 record 를 쓰지 않고 빈칸(`null`)으로 두며, `metrics.py` 는 `timing_invalid` 에 사유를 적는다. finding 개수·unique crash 는 그대로 집계한다. 단 그 실행은 크래시 시점에서 멈춘 **절단 캠페인**이라 cases·coverage·valid ratio·unique crash 도 다른 실행과 비교할 수 없다 (종료코드 124 인 경우; `metrics.py` 가 해당 (arm, target) 에 ⚠절단 표시. -9/137 은 재시작하므로 시간 지표 무효로만 표시).
- 비교 실험(`experiment.py`): 이런 run 이 하나라도 있으면 **기본으로 실험을 `failed` 처리**한다. `--allow-salvaged` 를 줄 때만 계속하고 `experiment.json` 에 `allow_salvaged: true` 와 run 별 `salvaged_targets` 를 남긴다 — 이 결과는 **비교 통계에 쓰지 않는다**. 비교 실험은 이 현상이 없는 환경(네이티브 Linux 커널(그 위의 Docker 포함). Windows Docker Desktop(WSL2 백엔드)은 WSL2 커널을 공유하므로 해당 안 됨)에서 돌린다.
- `./runner/selftest.sh`: 기본은 strict(종료코드까지 비교). `/proc/version` 에 `microsoft` 가 있으면(WSL) 자동으로, 아니면 `SELFTEST_ALLOW_CUT=1` 일 때 "cut 허용" 모드 — 종료코드 124 + 이 경고 + class·kind 일치를 `OK*` 로 통과. `SELFTEST_ALLOW_CUT=0` 이면 WSL 에서도 strict. 어느 모드였는지 출력(실패 줄 포함)하고, cut 허용으로 통과하면 "이 호스트에서는 종료코드 계약 미검증" 을 출력한다 — runner/oracle 변경의 최종 확인은 네이티브 Linux 커널(그 위의 Docker 포함). Windows Docker Desktop(WSL2 백엔드)은 WSL2 커널을 공유하므로 해당 안 됨 의 strict 결과로 한다.
- 참고: 하니스를 `sanitizer.env` 없이 직접 실행하면 sanitizer 기본 exitcode 1 이 나온다 (MAC 가 본 exit=1). `run.py`·`triage.py repro`·`selftest.sh` 는 env 를 적용한다 (§2).

## 4. 로그 포맷

### 4.1 원본 로그
libFuzzer·sanitizer 출력(stdout+stderr)은 **가공하지 않고** `<run>/<target>/logs/segment-NNN.log` 에 저장한다. 오라클은 여기서 파싱한다.

### 4.2 run record (`results.jsonl`, 한 줄 = 한 segment)

```json
{"schema": "ocudu-fuzz/run-record/v1", "run_id": "20261012-120000", "target": "mac_ul_sch_pdu_fuzzer",
 "layer": "mac", "segment": 3, "mode": "coverage",
 "ocudu_commit": "ef6f83ce1c0e…", "harness_commit": "…", "build_type": "RelWithDebInfo", "assert_level": "NONE",
 "seed": 4, "seed_corpus": "corpus/mac/mac_ul_sch_pdu_fuzzer", "started_at": "2026-10-12T03:28:25+00:00",
 "duration_s": 0.8, "elapsed_s": 2.4, "cases_total": 5210, "log": "mac_ul_sch_pdu_fuzzer/logs/segment-003.log",
 "exit_code": 86, "class": "sanitizer", "kind": "ubsan:member-call-on-null-pointer",
 "frames": ["…byte_buffer_segment_byte_iterator_impl<unsigned char>::operator*@byte_buffer_segment_list.h:140",
            "ocudu::byte_buffer_reader::operator*@byte_buffer.h:481", "ocudu::decode_lbsr@ul_bsr.cpp:89"],
 "stack_hash": "df71831b104c7692", "known": "MAC-LBSR-A",
 "artifact": "mac_ul_sch_pdu_fuzzer/artifacts/crash-3c1f…", "artifact_sha1": "3c1f…",
 "stats": {"execs": 5210, "exec_per_sec": 6512, "cov": 214, "ft": 301, "corpus": 40, "rss_mb": 80},
 "valid": {"inputs": 5210, "accepted": 1630, "ratio": 0.3129},
 "timing_valid": true, "warnings": []}
```

| 필드 | 의미 |
|---|---|
| `class` / `kind` | §3 표 |
| `frames` | 시그니처 프레임: sanitizer·libFuzzer·libc 프레임을 빼고 `LLVMFuzzerTestOneInput` 위의 상위 3개, `함수@파일:줄` |
| `stack_hash` | `sha1(kind + "|" + frames)` 앞 16자. **crash dedup 기준 (M3)** |
| `known` | `oracle/known_signatures.json` 에 있는 시그니처면 그 ID, 아니면 `null` (= 신규 후보) |
| `stats` | libFuzzer 마지막 상태줄 + final stats. **평가 지표 수집기 입력** |
| `valid` | H10 카운터. `null` = 하니스가 보고하지 않음 |
| `mutation` | **v1.2 H11 (D21).** `{calls, fallback, ratio}`. `null` = 보고하지 않음 (baseline 바이너리 등) |
| `elapsed_s` / `cases_total` | 타깃 시작부터 이 segment 끝까지 누적 시간·케이스 → "첫 crash까지 걸린 시간". **예외: `timing_valid: false` 이면 kill 시각이라 발견 시각이 아니다** |
| `timing_valid` | **v1.2 §3.1 (D20).** `false` = 리포트 도중 kill 로 구제된 finding (경고 `report_despite_kill`): `elapsed_s`/`duration_s` 가 크래시 시각이 아니므로 시간 지표에 쓰지 않는다. 없거나 `true` = 정상. `run.py` 가 항상 기록 (v1.1 record 에는 없을 수 있음) |

### 4.3 기타 산출물
- `run.json`: 빌드 정보·인자·호스트·sanitizer env. **D18 ③⑨ (#50·#51):** `build_info` 에 `skip_known`(ON/OFF)·`skip_known_env`·`mac_schema_default`·`schema_sha256.<파일>`(빌드 시점 값; MAC FA 는 실행 시 스키마 파일을 읽고 RLC FA 는 빌드 때 생성 헤더에 반영하므로 RLC 해시는 컴파일된 layout 식별용), `host` 에 `aslr`{`randomize_va_space`, `addr_no_randomize`} 기록. `build_info`·`host` 는 기존 필드 안에 추가했고, 최상위 신규 키는 `runtime_env` 하나. `runtime_env`{`OCUDU_MUTATE_*`: {`value`, `source`(`arm`=`--env` 로 받음 / `inherited` / `unset`)}} 는 타깃이 받은 런타임 env 를 기록(`value` null = 바이너리 기본값; `OCUDU_MUTATE_FA_RATIO`·`OCUDU_MUTATE_MAC_SCHEMA` 는 항상 포함, 그 밖의 `OCUDU_MUTATE_*` 는 셸에서 상속된 경우만; `MAC_SCHEMA` 항목은 파일 `sha256` 포함). `--env` 로 줄 수 있는 키는 `OCUDU_MUTATE_FA_RATIO`(정수 0..100)·`OCUDU_MUTATE_MAC_SCHEMA`(절대경로) 둘뿐. 필드 설명은 `runner/README.md` "빌드·호스트 조건 기록"
- `summary.json`: 타깃별 execs, exec/s, cov/ft, 고유 finding(stack_hash 별 count, known 여부). **v1.2 §3.1 (D20): `timing_valid: false` record 가 있는 타깃은 `exec_per_sec`·`first_finding_s`·`first_new_finding_s` 가 `null` 이 될 수 있다** (소비 코드는 `null` 을 처리해야 함: `oracle/noise_baseline.py`, `runner/metrics.py` 는 처리함). `salvaged_exit_codes`(예: `[124]`)와 `timing_valid` 도 기록
- 러너 종료: `0` 신규 없음 · `1` 신규 후보 있음 · `2` 인프라/계약 위반

크래시 입력과 로그는 `out/` (gitignore) 에만 둔다. 재현 케이스로 정리할 것만 `findings/` 규칙대로 옮긴다.

## 5. 검증

```bash
./scripts/build.sh
./runner/selftest.sh                       # 종료코드·분류 10종 계약 일치 확인
python3 runner/run.py --targets all --time 30
```

2026-10-12 확인 결과: selftest 10/10 일치. RLC RLC 6개 + 임시 MAC 하니스로 30초 E2E 실행 → RLC 크래시 0,
MAC 은 MAC findings 의 Sig A/B 가 재시작을 반복하며 각각 하나의 `stack_hash` 로 묶임.

## 6. 미결 / 다음 결정

- MAC `-max_len`: UL-SCH TB 는 4096B 보다 클 수 있음. 기본 4096 유지 여부 (MAC)
- random baseline 모드(평가 설계)의 libFuzzer 플래그 — `--mode random` 라벨과 함께 별도 정의 예정 (인프라·평가)
- 상태를 유지하는 하니스(H4 예외)를 허용할지 — state/config 계약(평가) 확정 후. 국면 2 하니스에 한해서는 문서 끝 "국면 2 하니스" 절로 확정 (v1.3, D36)
- §3.1 은 D20 으로 확정. 후속 선택지(미결): 리포트 헤더가 찍힌 뒤 N초 안에 끝나지 않으면 러너가 바로 죽이고 재시작하는 감시(watchdog) — WSL2 에서도 캠페인이 첫 finding 에서 끝나지 않게 함 (인프라, 미구현)

변경은 양쪽 동의 + decision-log 기록 후 이 문서 버전을 올린다.


## B안 타깃 구성 — 인프라 반영안, P4 리뷰·결정 기록 대기

공통 목록은 `harness/common/targets.json`: MAC 1 + RLC UM6/12, AM data12/18, STATUS12/18 = 7개 논리 타깃이다.
기본/field-aware 2종으로 14개 실행 파일을 구성한다. 이름은 main·#12·#32 에서 이미 쓰는 긴 이름을 그대로 쓴다
(#23 인프라 코멘트 2026-10-23 제안, **최종 이름은 P4 확정 대기** — 바뀌면 `targets.json` 한 곳만 고친다).

| 논리 타깃 id | 기본 | field-aware |
|---|---|---|
| `mac_ul_sch` | `mac_ul_sch_pdu_fuzzer` | `mac_ul_sch_pdu_fa_fuzzer` |
| `rlc_um_data_sn6` | `rlc_um_data_sn6_fuzzer` | `rlc_um_data_sn6_fa_fuzzer` |
| `rlc_um_data_sn12` | `rlc_um_data_sn12_fuzzer` | `rlc_um_data_sn12_fa_fuzzer` |
| `rlc_am_data_sn12` | `rlc_am_data_sn12_fuzzer` | `rlc_am_data_sn12_fa_fuzzer` |
| `rlc_am_data_sn18` | `rlc_am_data_sn18_fuzzer` | `rlc_am_data_sn18_fa_fuzzer` |
| `rlc_am_status_sn12` | `rlc_am_status_sn12_fuzzer` | `rlc_am_status_sn12_fa_fuzzer` |
| `rlc_am_status_sn18` | `rlc_am_status_sn18_fuzzer` | `rlc_am_status_sn18_fa_fuzzer` |

FA 는 기본 이름의 `_fuzzer` 앞에 `_fa` 를 넣는다 (`<stem>_fa_fuzzer`, §1 끝 문단과 같은 규칙).

등록은 `harness/common` 헬퍼로 한다 (`harness/common/README.md`).
- `ocudu_fuzz_add_harness_pair(<id> …)`: 같은 wrapper·SN 정의로 기본 + FA. mutator 를 안 주면 기본만 만든다.
- `ocudu_fuzz_add_field_aware(<id> …)`: FA 만. 기본 바이너리를 이미 직접 등록하는 레이어(RLC `harness/rlc`)용.
- mutator 는 FA 에만 링크하고, FA 링크는 `LLVMFuzzerCustomMutator` 정의를 요구한다(`--require-defined`).
  `extern "C"` 누락·미링크면 링크 실패, static archive 안에 있으면 끌어온다.
- 헬퍼 호출에 넘긴 `DEFINITIONS` 의 `R3_RLC_SN_BITS=<n>`(`-D` 접두 포함)이 `targets.json` 의 `sn_bits` 와 다르면 configure 실패. 헬퍼를 거치지 않는 등록(RLC `r3_add_rlc_fuzzer` 등)은 검사하지 않는다.
- `REQUIRE_FIELD_AWARE=ON` 빌드는 14개 중 누락이 있으면 configure 실패. 이 검사는 mutator 의 field-aware 전략 구현 완료를 대신하지 않는다.
- `runner/experiment.py` 사전 검사: `baseline` arm 바이너리에 `LLVMFuzzerCustomMutator` 정의가 있거나 `field-aware` arm 바이너리에 없으면 실험을 거부한다 (`nm`).

### H10 문구 명확화 — v1.2 제안 (P4 리뷰 대기, 확정 전까지 위 v1.1 문구가 기준)

`count_input(accepted)` 의 `accepted` 는 **파서가 성공을 반환했는지**다 (MAC `unpack()` 성공, RLC header/STATUS 파싱 `true`).
`false` 는 정상 거부이며 프로토콜 의미 유효성 판정이 아니다. 파서에 넘기기 전 입력 준비(`make_byte_buffer`)가
실패하면 지금 MAC·RLC 하니스처럼 `count_input(false)` 를 호출한다 (분모에 포함). 파서 안에서 크래시한 입력은
호출 전에 프로세스가 끝나 집계되지 않는다. 기본/FA 는 같은 위치에서 입력당 한 번 호출한다.

실험은 arm별 7개를 명시한다. `--targets all`은 기본/FA 모두 선택하므로 최종 비교에는 사용하지 않는다.
타깃 병렬도·실행 예산·coverage 파일 범위는 평가 정책을 따르며 이번 변경에서 새로 확정하지 않는다.

### H11 count_mutation — v1.2 확정 (D21, #42 머지로 발효)

평가 "fallback ratio" (field-aware `mutate()` 호출 중 필드 변형을 적용하지 못하고 libFuzzer 기본 변형으로 되돌린 비율, field-aware arm 만)를
재기 위한 공유 카운터. **결정 (D21, 10-26 회의, MAC 결정)**: API 이름 = `count_mutation(bool fallback)`, 호출 위치 = **공통 `mutate()` 안**
(MAC·RLC 동일 방식 = 공정성, `docs/contracts/mutation-api.md` Q7). 인프라 구현: `ocudu_fuzz::count_mutation(bool fallback)` —
`harness/common/include/ocudu_fuzz/mutation_counter.h` (OCUDU 헤더 비의존, 표준 라이브러리+POSIX 만; `harness_common.h` 가 re-export 하므로 기존 사용처 API 동일)
(별도 mmap 파일 `OCUDU_FUZZ_MUTATION_STATS_FILE`, `{calls, fallback}`), 러너가 segment 별 파일을 지정·읽어 record `mutation`·summary
`fallback_ratio`·`mutate_calls`·metrics `fallback_ratio`(Σfallback / Σcalls, 호출이 없으면 빈칸)로 올린다.
- **현황 (origin/main fe34939 확인)**: 공통 `mutate()` (`mutation/common/src/mutate_common.cpp`) 와 MAC FA 의 `LLVMFuzzerCustomMutator`
  (`harness/mac/mac_fa_mutator.cpp`, #50·#51) 가 `ocudu_mutate::count_mutation` 을 부른다. 이것은 프로세스 안 임시 자체 카운터(`mutate.h` 주석:
  H11 확정 후 이관 예정)라 파일이 없고 러너가 읽지 못한다. `mutation/common` 은 #50 부터 `harness/mac/CMakeLists.txt` 의 `MUTATOR_LIBS` 로
  `mac_ul_sch_pdu_fa_fuzzer` 에 링크된다 (`harness/` 의 다른 레이어에는 링크가 없음). #42 머지 후 MAC 가 `ocudu_fuzz::count_mutation` 으로
  이관할 예정이고(#27), 그때까지 record `mutation` 은 `null`, metrics `fallback_ratio` 는 빈칸이다.
  #51 blend (env `OCUDU_MUTATE_FA_RATIO`, 기본 50) 는 generic 을 고른 호출도 `count_mutation(true)` 로 센다 (`mutation-api.md` Q9·§P11).
  그래서 이관 후 MAC FA 의 `fallback_ratio` 는 위 정의 (필드 변형을 적용하지 못한 비율) 와 다르게 읽힐 수 있다. P11 결정 기록은
  `mutation-api.md` (MAC 결정) 와 decision-log D24 (평가 결정) 가 달라, 확정 기록 후 정의를 맞춘다.
  - **헤더 분리 (#27 4번 요청 반영)**: 카운터는 `mutation_counter.h` 에 있어 `mutation/common` (OCUDU 비의존 라이브러리) 이 포함할 수 있다.
    `#include "ocudu_fuzz/mutation_counter.h"` + include 경로 `harness/common/include` (CMake 로는 `harness/common` 의 INTERFACE 타깃
    `ocudu_fuzz_mutation_counter` — include 경로만 가짐, OCUDU 경로·라이브러리 없음; `harness/` 밖에서 단독 빌드하면 경로를 직접 지정).
    동작은 그대로(환경 변수 `OCUDU_FUZZ_MUTATION_STATS_FILE`, 16바이트 `{calls, fallback}`, 변수 없으면 메모리만). 호출 위치 이관
    (`ocudu_mutate::count_mutation` → `ocudu_fuzz::count_mutation`) 은 MAC·RLC 작업이고 이 변경에는 포함하지 않는다.
- 호출 규칙 (RLC #38 §5·§7): 실제 바이트가 안 바뀌어도 기본 변형을 불렀으면 fallback, `max_size=0` 경로는 호출 수에만 포함,
  mutator 안에서 `count_input()` 호출 금지, H10 과 분리.
- H10 파일(`OCUDU_FUZZ_STATS_FILE`, 16바이트 `{inputs, accepted}`)의 형식·환경 변수는 **변경하지 않았다** (바꾸면 `read_valid` 의 길이 검사로 valid ratio 가 사라진다).
- 발효: #42 머지 (D21, decision-log).

### 국면 2 하니스 (다중 PDU 시퀀스 입력) — v1.3 확정 (D35·D36, #74 머지로 발효)

`state-config-injection.md` 국면 2 는 입력 단위를 "PDU 여러 개 + 시간 진행 이벤트의 시퀀스"로 둔다. 그 입력을 받는
하니스가 §1 규칙 중 무엇을 그대로 지키고 무엇을 예외로 하는지 정한다. 근거는 평가 제안(2026-11-16, Notion `팀원 간 요청 사항`),
인프라 답변(11-17), MAC 확정(#74 코멘트 11-21), D35·D36(11-21), 평가 문구 동의(#74 코멘트 11-23)이다.
첫 구현은 #71 `rlc_um_rx_seq_sn12_fuzzer`(main `22e681a`)와 #81(main `2b940c2`, `count_input` PDU 이벤트 단위)이다.
대상은 README 에 "국면 2"라고 적은 하니스뿐이다. 공식 7쌍(`targets.json`)과 PDU 1개를 받는 하니스는 지금 규칙 그대로다.

| 규칙 | 국면 2 하니스에서 | 비고 |
|---|---|---|
| H2 | **예외.** 입력 1개 = 이벤트 시퀀스 1개. 형식은 아래 "레코드 형식". 설정(SN 길이 등)을 입력 바이트로 고르지 않는 것은 그대로다 (바이너리 분리) | 평가 제안 |
| H4 | 입력(시퀀스)마다 엔티티를 새로 만들고 끝에 없애면 **예외가 아니다**: 상태는 시퀀스 안에서만 쌓이고 입력 사이에는 남지 않는다. 무거운 객체(timer_manager, 풀, executor 등)를 프로세스 수명으로 **공유**하는 하니스만 예외이고, 조건은 아래 "공유 객체 조건" 3개다 | 평가 제안 + 인프라 조건. PDU 1개를 받는 엔티티 하니스(#65 계열)도 공유 객체를 쓰면 같은 조건 |
| H5 | 그대로 (`return 0`) | |
| H6 | `abort()` 금지에 **예외 하나**: README 에 적은 불변식(오라클)이 깨졌을 때 하니스가 `std::abort()` 를 직접 불러도 된다. 종료코드 86 · class `abort` · kind `asan:abrt` 로 분류되고(§3) `stack_hash` 로 묶인다. `exit()` 등 나머지 금지는 그대로다 | #71 의 "전달 바이트 ≤ 투입 바이트" 검사 |
| H7 | 그대로. 국면 2 하니스가 따로 둔 skip 정의(#71 `RLC_SEQ_SKIP_KNOWN`)는 `build_info.skip_known` 에 남지 않는다. `OCUDU_FUZZ_SKIP_KNOWN` 에 묶거나 README 와 결과에 표기한다 | #57 |
| H9 | 그대로. `OCUDU_FUZZ_EXTRA_LAYERS` 로 빌드한 하니스는 manifest layer 가 `extra:<폴더명>` 이라 러너가 `corpus/<폴더명>/<target>` 을 찾는다. 정식 편입 전에는 `--seed-dir` 로 준다 | `harness/common/CMakeLists.txt`, `run.py` `seed_dirs` |
| H10 | **PDU 이벤트마다** `count_input(accepted)` 를 한 번 부른다. `accepted` 는 그 PDU 의 헤더 파싱 성공으로, PDU 1개를 받는 하니스와 뜻이 같다. PDU 준비(`make_byte_buffer`)가 실패한 이벤트와 시간 이벤트는 세지 않는다 | 평가 제안, 인프라 동의. #81 로 반영됨 (D35). 준비 실패 이벤트를 세지 않는 것은 main 코드 기준이다: 위 "H10 문구 명확화"(v1.2 제안)의 실패 시 `count_input(false)` 와 다르고, 평가 가 11-23 에 본 문구에서 이 부분만 고쳤다 |

H10 을 이렇게 세면 `valid.inputs` 는 PDU 수이고 실행 수가 아니다. 러너가 케이스 수를 `valid.inputs` 로 세지 않게 하는 변경은
#75 로 반영됨 (D35): libFuzzer 프로세스 하나로 돈 segment 의 로그에 final stats `stat::number_of_executed_units` 가
정확히 한 줄 있으면 `runner/run.py` `segment_cases` 가 그 값(`oracle/triage.py` `final_execs`)을 쓴다. final stats 가 없는
segment(kill 등)와 `-jobs`·`-workers`·`-fork`(0 이 아닌 값) 실행은 이전처럼 `max(stats.execs, valid.inputs)` 로 추정하므로,
국면 2 하니스에서는 그 경우 케이스 수(`cases_total`)와 `metrics.py` 의 exec/s 가 부풀 수 있다.

**레코드 형식 (TLV, #71 구현 기준)**

- 입력은 이벤트를 이어 붙인 것이고, 이벤트는 `[type:1][len:1][content:len]` 이다.
- `type & 1` 이 1 이면 PDU 이벤트(`content` = PDU raw bytes), 0 이면 시간 이벤트(`content[0]` = 진행할 ms, 비어 있으면 0)다.
- 모든 `type` 값이 둘 중 하나로 읽힌다. `len` 이 남은 바이트보다 크면 남은 바이트 전부가 `content` 다 (잘린 PDU 도 주입한다).
  헤더 2바이트가 남지 않으면 거기서 끝난다.
- 그래서 어떤 바이트열도 형식에 맞는 시퀀스다. "시퀀스가 형식에 맞는가"로 valid ratio 를 세면 항상 100% 라 뜻이 없으므로
  PDU 단위(H10)로 센다.
- `len` 이 1바이트라 PDU 이벤트 하나는 255바이트까지다. 더 긴 PDU(MAC TB 등)가 필요해지면 형식을 다시 정한다.

**상한과 실행 조건** (decision-log D36·D38의 "TICK" 규칙)

- 하니스는 이벤트 수와 시퀀스 전체 시간 진행량에 상한을 둔다. 값은 타깃마다 다르므로 README 에 적는다
  (#71: 이벤트 32개, 시간 이벤트당 100 ms, 전체 300 ms). 상한을 넘는 부분은 거부하지 않고 무시하거나 잘라 낸다.
- `-max_len` 은 하니스가 강제하지 않는 실행 플래그다 (#71: 2048). `experiment.py` 의 `libfuzzer.max_len` 은 실험 전체에
  하나라서, 국면 2 타깃은 실험 설정 파일을 따로 둔다.
- 크래시 입력은 시퀀스 전체다. libFuzzer 의 바이트 단위 최소화는 이벤트 경계를 모른다. 이벤트 단위 최소화는 후속이다 (인프라).

**공유 객체 조건 (H4 예외를 쓰는 하니스)**

1. 공유 객체가 프로토콜 상태를 갖지 않는다는 것을 README 에 근거(코드 위치)와 함께 적는다.
2. 입력이 끝날 때 엔티티를 없앤 뒤 대기 작업과 타이머를 비운다.
3. 누수 검사 결과를 README 에 적는다: 같은 입력 집합을 순서를 바꾸거나 반복해 돌려도 도달한 코드(PC 집합 또는 줄 coverage)와
   실행 횟수가 같다.

**결정 기록**

| # | 항목 | 결정 |
|---|---|---|
| 1 | 레코드 형식을 #71 의 TLV 로 통일 | D35 (F1 철회) |
| 2 | H10 을 PDU 단위로 | D35 (구현: 하니스 #81, 러너 #75). D36 에도 같은 방향 |
| 3 | H4 공유 객체 조건 3개 | D36 에 적힌 범위: 공유 객체 재사용(R-b)만 예외 + 누수 검사(순서·반복을 바꿔도 실행 횟수 같음) README 기재. 조건 1·2 와 조건 3 의 "도달한 코드 같음"은 D36 에 글자로 없고, 이 절 문구에 평가 가 동의함 (#74 코멘트 11-23, 이 부분은 D번호 없음) |
| 4 | H6 의 불변식 `abort()` 예외 | D36 (종료코드 86) |
| 5 | 공식 수치의 assert 수준 | 공식 수치는 `ASSERT_LEVEL=NONE` 기준: 평가 동의 (#74 코멘트 11-23, D번호 없음). 인프라 의견: #69 기준선·M4 와 같은 조건이고, assert 를 켠 빌드는 `BUILD_DIR` 를 따로 둔 탐색용 (#71 열린 질문 2) |

- 발효: #74 머지 (D35·D36, decision-log).
