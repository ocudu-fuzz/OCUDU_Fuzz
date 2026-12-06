# decode_lbsr 크래시 A/B — ④ 도달성 판정 (2026-11-24)

> MAC. 대상 OCUDU `ef6f83ce1c`. 위협모델: 악성·오작동 UE → 기지국 UL-SCH. w5 회의 배정("decode_lbsr ④ 도달성 = MAC").
> 사다리: ①발견 ②재현 ③원인 완료(findings-w1w2.md). 이 문서는 **④ 도달성**을 소스로 판정. '취약점' 호칭은 ⑤ 후에만.

## 대상 크래시 (기존, ①②③)
| Sig | 위치 | 성격 |
|---|---|---|
| A | `ul_bsr.cpp` decode_lbsr, LCG bitmap 읽기 `*reader` | 빈/소진 payload 역참조 (시드 발견) |
| B | `ul_bsr.cpp` decode_lbsr, `reader.length()` 경로 | 소진 payload (퍼징 발견) |

## ④ 도달성 — YES (악성 UE가 실제로 도달 가능)

**(1) 코드 경로 — L=0 Long BSR이 빈 payload로 decode_lbsr에 전달됨 [사실, file:line]**
- Long BSR LCID은 **가변길이**(`lcid_val.has_length_field()` 참, `mac_ul_sch_pdu.cpp:35`) → unpack이 L 바이트를 읽음(`sdu_length = *subpdu_reader`, :43).
- **L=0이면 `sdu_length=0`** → 길이 체크 `if (subpdu_len < header_length + sdu_length)`(:54)가 **L=0을 거부하지 않음**(header만 있으면 통과) → `payload_view = split_and_advance(0)` = **빈 payload**(:60).
- 그 빈 payload가 `decode_lbsr(LONG_BSR, subpdu.payload())`(`mac_ul_sch_pdu.h:129`)로 전달 → 본문이 **빈 체크 없이** `const uint8_t bitmap = *reader;`로 첫 바이트 역참조 → OOB read (Sig A).

**(2) 가드 비대칭 — decode_lbsr만 빈-payload 가드 없음 [사실, file:line]**
- `decode_sbsr`(`ul_bsr.h:28`), `decode_se_phr`(`ul_phr.h:58`)는 `ocudu_sanity_check(not payload.empty(), ...)` 보유.
- `decode_lbsr`(`ul_bsr.h:40` 선언 / `ul_bsr.cpp` 본문)는 **그 가드가 없음.**
- SBSR은 **고정 크기**라 payload가 빌 수 없음(가드가 사실상 방어적 여분). **Long BSR만 L필드로 빌 수 있는데 하필 가드가 없다** = 이 비대칭이 버그의 핵심.

**(3) 공중 도달성 [판정]**
- 악성·오작동 UE는 자신의 UL-SCH MAC PDU 바이트를 직접 구성 → Long BSR 서브헤더(LCID 62) + **L=0**을 넣어 전송 가능. gNB는 공격자 UL MAC을 unpack → 위 경로 도달. 위협모델 정합.
- **코드·프로토콜상 막는 장벽 없음** → **④ 도달성 = YES.** A/B를 ③ → ④로 승격.

## ⑤ 영향 — DoS 계열(추정, 미확정)
- 본질은 **OOB read**(빈 reader의 첫 바이트 역참조). ASan 빌드 = 크래시로 포착(A/B가 그것). 프로덕션(ASSERT_LEVEL=NONE)에선 가드가 없어 **버퍼 밖 읽기(UB)** → 쓰레기 읽힘 또는 세그폴트 → **gNB MAC UL 처리 중단(DoS) 계열.**
- read라 상한은 **DoS/정보노출**, RCE 아님(추정). 확정하려면 `byte_buffer_reader::operator*`의 프로덕션 동작 확인 필요. **여기까지는 ⑤ 미확정 → '취약점' 호칭 안 함.**

## 결론
- **④ 도달성 확정**: 악성 UE가 L=0 Long BSR로 빈 payload를 decode_lbsr에 도달시켜 OOB read를 유발할 수 있음. 원인은 **형제 함수에 다 있는 빈-payload 가드가 decode_lbsr에만 없는 비대칭.**
- 발표용: "재현된 MAC 크래시 2건이 ④ 도달성까지 확정 — 악성 UE가 실제 보낼 수 있는 입력." ⑤는 DoS 계열로 열어둠(RCE 아님).
- 다음(여력): `operator*` 프로덕션 동작으로 ⑤ 확정 / 책임공개 여부는 팀·총괄.
