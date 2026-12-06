# 재현성 검증 — README "빌드·실행" 절 (2026-12-06)

12/14 GitHub 검사에 앞서, `main` clean clone에서 루트 README의 "빌드·실행" 절 명령만 보고 그대로 따라 해서 되는지 확인했다.
표기 규칙: **[사실]** = 이번 실행에서 관찰한 것(로그·종료코드). **[추정]** = 관찰에서 끌어낸 해석으로 따로 확인하지 않은 것.

## 요약

| 단계 | 명령 | 결과 | 소요 |
|---|---|---|---|
| 1 | `git submodule update --init third_party/ocudu` | ✅ `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d` | 13 s |
| 2 | `./scripts/install_deps.sh` | ✅ (사용자 터미널에서 sudo로 실행) | 미측정 |
| 3 | `./scripts/build.sh` | ✅ exit 0, manifest 엔트리 15개 | 170 s |
| 4 | extra layer 빌드 (`BUILD_DIR=build/extra`) | ✅ exit 0, manifest 엔트리 28개 | 203 s |
| 5 | `python3 runner/run.py --targets mac_ul_sch_pdu_fuzzer --time 60` | ⚠️ **exit 1**, summary exec/s = 빈칸(`timing_valid: false`) | 90 s |
| 6 | `findings/20261018-mac-decode_lbsr/` 재현 + `triage.py repro` | ✅ sig-a 3/3, sig-b 3/3 크래시. triage `known:MAC-LBSR-A` / `known:MAC-LBSR-B` | 20 s |

README 명령 자체가 틀린 줄은 찾지 못했다 → README는 수정하지 않았다.
5단계의 exit 1은 명령 오류가 아니라 runner가 "NEW candidate" 1건을 보고한 결과다(아래 5단계 참조).

## 환경

- 호스트: Windows 11 + WSL2, 커널 `6.18.58.1-microsoft-standard-WSL2`, x86_64
- OS: Ubuntu 24.04.2 LTS
- CPU 20개, RAM 15 GiB
- 툴체인: Ubuntu clang 18.1.3 (1ubuntu1), cmake 3.28.3, ninja 1.11.1, Python 3.12.3, lld-18 `1:18.1.3-1ubuntu1`
- ASLR: `randomize_va_space=2` (run.json `host.aslr`)

## 커밋

- OCUDU_Fuzz: `main` `2bb2c42d4bfe4e53327a8300f4e58f5e702640e2` ("eval: M6 결과 요약 + findings decode_lbsr 재현 케이스 (#88)")
- OCUDU submodule: `ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d` (`release_26_04-2291-gef6f83ce1c`)
- build_info: `build_type=RelWithDebInfo`, `assert_level=NONE`, `sanitizers=fuzzer,address,undefined(no-recover)`, `skip_known=OFF`, `skip_known_env=unset`
- 작업 트리: 시작 시 추적 파일 변경 없음. 저장소와 무관한 미추적 파일 1개(`github-cleanup.sh:Zone.Identifier`, Windows 다운로드 표식)가 있었고 손대지 않았다.

## 단계별 기록

### 1. submodule

```bash
git submodule update --init third_party/ocudu
```

[사실] `Submodule path 'third_party/ocudu': checked out 'ef6f83ce1c0eeb2833f14efbf5f290d7c23ae94d'`. README의 "고정 커밋 ef6f83ce"와 일치. 13 s (gitlab clone 포함).

### 2. 의존성

```bash
./scripts/install_deps.sh
```

[사실] 실행 전 점검: 스크립트가 설치하는 17개 패키지 중 `lld-18`만 없었다. sudo가 비밀번호를 요구해서 자동화 세션에서는 실행하지 못했고, 사용자가 터미널에서 직접 실행했다. 실행 후 `lld-18` `1:18.1.3-1ubuntu1` 설치 확인.
스크립트 출력과 소요시간은 이 문서에 넣지 않았다(수집하지 않음).

### 3. 기본 빌드

```bash
./scripts/build.sh
```

[사실] exit 0, 170 s (22:06:45 → 22:09:35 KST), ninja 358 스텝. 경고 1종 반복: `clang++-18: warning: -Wl,--disable-new-dtags: 'linker' input unused [-Wunused-command-line-argument]` (빌드 결과에는 영향 없음).

`build/fuzz/harnesses/manifest.tsv`: **파일은 16줄 = 헤더 1줄(`name layer path`) + 엔트리 15개.**
엔트리 = `r1_contract_probe`(common) + fuzzer 14개(mac 2, rlc 12). 기대값 "fuzzer 14 + probe = 15"는 헤더를 뺀 엔트리 수로 충족한다.

<details><summary>엔트리 목록</summary>

```
r1_contract_probe            common
mac_ul_sch_pdu_fuzzer        mac
mac_ul_sch_pdu_fa_fuzzer     mac
rlc_um_data_sn6_fuzzer       rlc
rlc_um_data_sn12_fuzzer      rlc
rlc_am_data_sn12_fuzzer      rlc
rlc_am_data_sn18_fuzzer      rlc
rlc_am_status_sn12_fuzzer    rlc
rlc_am_status_sn18_fuzzer    rlc
rlc_um_data_sn6_fa_fuzzer    rlc
rlc_um_data_sn12_fa_fuzzer   rlc
rlc_am_data_sn12_fa_fuzzer   rlc
rlc_am_data_sn18_fa_fuzzer   rlc
rlc_am_status_sn12_fa_fuzzer rlc
rlc_am_status_sn18_fa_fuzzer rlc
```
</details>

### 4. extra layer 빌드

README의 명령 그대로:

```bash
OCUDU_FUZZ_EXTRA_LAYERS="$PWD/harness/rlc/um_rx_seq;$PWD/harness/rlc/am_rx_seq;$PWD/harness/rlc/am_tx_seq;$PWD/harness/rlc/um_rx;$PWD/harness/rlc/am_rx;$PWD/harness/rlc/am_tx;$PWD/harness/mac/ul_rx" \
  BUILD_DIR=build/extra ./scripts/build.sh
```

[사실] exit 0, 203 s, ninja 395 스텝. 실패 없음(기록할 에러 원문 없음). 3단계와 같은 `-Wunused-command-line-argument` 경고만 있었다.
`build/extra/harnesses/manifest.tsv` 29줄 = 헤더 + 엔트리 28개 = 기본 15개 + extra 13개:
`rlc_um_rx_seq_sn12`, `rlc_am_rx_seq_sn12`, `rlc_am_rx_seq_sn18`, `rlc_am_rx_seq_sn12_noo2`, `rlc_am_tx_seq_sn12`, `rlc_am_tx_seq_sn18`, `rlc_um_rx_sn12`, `rlc_am_rx_sn12`, `rlc_am_rx_sn18`, `rlc_am_status_tx`, `mac_ul_rx_ue`, `mac_ul_rx_msg3`, `mac_ul_rx_msga` (모두 `_fuzzer` 접미사).

### 5. 60초 퍼징

```bash
python3 runner/run.py --targets mac_ul_sch_pdu_fuzzer --time 60
```

같은 명령을 2회 실행했다(두 번째는 첫 결과가 우연인지 보려고 추가로 돌림). 두 회 모두 같은 양상이었다.

| run_id | 종료 | 전체 소요 | execs | summary exec/s | segment 0 | segment 1 |
|---|---|---|---|---|---|---|
| `20261206-221317` | **exit 1** | 90 s | 7524 | 빈칸 (`timing_valid: false`) | exit 86, 10.44 s, 528 exec/s, `known:MAC-LBSR-B` | exit 124, 79.01 s, libFuzzer exec/s 0, `NEW candidate`(frames 없음) |
| `20261206-221546` | **exit 1** | 89 s | 12918 | 빈칸 (`timing_valid: false`) | exit 86, 10.35 s, 606 exec/s, `known:MAC-LBSR-B` | exit 124, 79.01 s, libFuzzer exec/s 0, `NEW candidate`(frames 없음) |

runner 출력 원문(첫 회):

```
run 20261206-221317: 1 target(s) x 60s, parallel=1 -> .../out/runs/20261206-221317
mac_ul_sch_pdu_fuzzer        execs=7524       exec/s=-       cov=222   valid=0.259  findings=2  ~ report cut off, killed at deadline+grace: campaign ended, results truncated, time metrics invalid
    [known:MAC-LBSR-B] sanitizer ubsan:member-call-on-null-pointer x1  ocudu::detail::byte_buffer_segment_byte_iterator_impl<unsigned char>::operator-@byte_buffer_segment_list.h:182
    [NEW candidate] sanitizer ubsan:member-call-on-null-pointer x1
```

[사실]
- `run.py` 종료코드 규칙은 `sys.exit(EXIT_INFRA if infra else (1 if new_findings else 0))` (run.py:574). infra_errors = 0이므로 exit 1은 "NEW candidate" 때문이다.
- segment 1 로그 끝부분: UBSan `runtime error: member call on null pointer ...`(첫 회 `byte_buffer_segment_list.h:182:20`, 두 번째 회 `:140:59`) 한 줄이 찍힌 뒤 스택 트레이스 없이 `ALARM: working on the last Unit for 5 seconds` → `timeout-*` 아티팩트 기록 → `ERROR: libFuzzer: timeout after 5 seconds`. 그 뒤 runner가 deadline+grace(60+30 s 언저리)에 kill(exit 124)하고 `report_despite_kill` 경고를 남겼다.
- frames가 비어 있어서 known 매칭이 안 됐고, 그래서 "NEW candidate"로 집계됐다.
- 첫 회의 그 timeout 아티팩트(`3a c0 de 3e 00 ff be 2c 3b 00 3a 0b`, sha1 `992ca914…`)를 단독으로 `triage.py repro`에 넣으면 exit 86, frames `operator-@byte_buffer_segment_list.h:182 ← byte_buffer_view::length@byte_buffer_view.h:54 ← decode_lbsr@ul_bsr.cpp:0`, **`known: MAC-LBSR-B`** 로 나온다.

[추정]
- 이번 "NEW candidate"는 새 크래시가 아니라 MAC-LBSR 계열 크래시의 리포트가 중간에 끊겨 분류되지 못한 것으로 보인다(근거: 같은 아티팩트를 단독 재현하면 MAC-LBSR-B로 매칭됨). 두 번째 회의 timeout 아티팩트는 단독 triage를 하지 않았다.
- 재시작된 segment에서 UBSan이 첫 줄을 쓴 뒤 스택 트레이스(심볼라이즈) 단계에서 멈춘 것으로 보인다. 원인은 확인하지 않았다. segment 0에서는 같은 계열 리포트가 끝까지 찍혔으므로 "재시작 후 두 번째 리포트"에서만 생기는 현상일 수 있다.
- 따라서 60 s 실행의 summary exec/s는 이 환경에서 얻을 수 없었다. 참고값은 segment 0의 libFuzzer final stats 528 / 606 exec/s(약 10 s 구간).

이 문제는 기록만 했고 고치지 않았다.

### 6. 알려진 크래시 재현 (decode_lbsr)

`findings/20261018-mac-decode_lbsr/report.md`의 재현 명령 그대로, 각 3회:

```bash
./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer findings/20261018-mac-decode_lbsr/sig-a.bin
./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer findings/20261018-mac-decode_lbsr/sig-b.bin
```

| 입력 | 바이트 | 1회 | 2회 | 3회 | 첫 리포트 줄 |
|---|---|---|---|---|---|
| `sig-a.bin` | `3E 00` | 크래시 (rc 1) | 크래시 (rc 1) | 크래시 (rc 1) | `byte_buffer_segment_list.h:140:59: runtime error: member call on null pointer of type 'ocudu::detail::byte_buffer_segment'` |
| `sig-b.bin` | `3E 00 38` | 크래시 (rc 1) | 크래시 (rc 1) | 크래시 (rc 1) | `byte_buffer_segment_list.h:182:20: runtime error: member call on null pointer of type 'ocudu::detail::byte_buffer_segment'` |

→ **sig-a 3/3, sig-b 3/3 크래시.**
rc가 1인 것은 `oracle/sanitizer.env`를 source하지 않고 직접 실행했기 때문이다(sanitizer.env는 `exitcode=86`, runner·triage는 이를 적용함). report.md의 명령은 env를 요구하지 않으므로 명령대로 실행한 결과다.

분류:

```bash
python3 oracle/triage.py repro --binary build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer --input findings/20261018-mac-decode_lbsr/sig-a.bin
python3 oracle/triage.py repro --binary build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer --input findings/20261018-mac-decode_lbsr/sig-b.bin
```

| 입력 | triage exit | exit_code | kind | frames | stack_hash | known |
|---|---|---|---|---|---|---|
| sig-a | 0 | 86 | `ubsan:member-call-on-null-pointer` | `operator*@byte_buffer_segment_list.h:140` ← `byte_buffer_reader::operator*@byte_buffer.h:481` ← `decode_lbsr@ul_bsr.cpp:89` | `df71831b104c7692` | **MAC-LBSR-A** |
| sig-b | 0 | 86 | `ubsan:member-call-on-null-pointer` | `operator-@byte_buffer_segment_list.h:182` ← `byte_buffer_view::length@byte_buffer_view.h:54` ← `decode_lbsr@ul_bsr.cpp:0` | `4ba2809eae0703c8` | **MAC-LBSR-B** |

[사실] 기대값(`known:MAC-LBSR-A` / `known:MAC-LBSR-B`)과 일치.
[사실] sig-b의 `decode_lbsr` 프레임은 줄 번호가 `ul_bsr.cpp:0`으로 나온다(report.md 표에는 `ul_bsr.cpp:112`). `oracle/known_signatures.json`의 MAC-LBSR-B는 `frames_note`에 "decode_lbsr 프레임은 줄 번호 없이 함수 단위로 매칭한다. 문서의 ':112'는 소스상 위치 표기다"라고 적어 두었고, 실제로 매칭은 성공했다. 불일치가 아니라 문서화된 차이다.

추가로 README의 한 줄 재현(`printf '\x3e\x00' > /tmp/lbsr.bin && ./build/fuzz/harnesses/mac_ul_sch_pdu_fuzzer /tmp/lbsr.bin`)도 실행했다: rc 1, sig-a와 같은 `:140:59` 리포트.

triage 사다리상 이 크래시의 상태는 report.md대로 ④(도달성 확인)이며, 이번 검증은 그 상태를 바꾸지 않는다.

## README 수정 여부

없음. "빌드·실행" 절의 명령(clone 이후 submodule, install_deps, build, extra layer 빌드, 알려진 크래시 한 줄 재현)은 모두 적힌 그대로 동작했다. `run.py --targets all --time 600`·`experiment.py`는 이번 범위 밖이라 실행하지 않았다.

## 후속 확인이 필요한 것

1. **5단계 "NEW candidate"·exit 1**: 재시작된 segment에서 UBSan 리포트가 첫 줄 뒤에 멈추고 timeout/kill로 끝나는 현상이 60 s 실행 2회에서 2회 모두 나왔다. 12/14에 `run.py` 데모나 exec/s 수치를 보여 줄 계획이면 이 현상이 그대로 노출된다. 원인(심볼라이저 등)은 확인하지 않았다.
2. 2단계 install_deps 출력과 소요시간은 이번 기록에 없다. 깨끗한 환경 기준 시간이 필요하면 따로 측정해야 한다.
