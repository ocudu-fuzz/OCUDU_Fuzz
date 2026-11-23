# rlc_am_tx_seq — AM TX retransmission-state harness (R2)

## What this reaches that the RX harnesses don't

The single-PDU and `*_rx_seq` harnesses all drive the **receive** path. This one drives the gNB's
**transmit** AM entity (`rlc_tx_am_entity`) and the attack surface is a **malicious UE sending STATUS PDUs**
(ACK/NACK) that steer the retransmission state machine:

```
on_status_pdu(status)  ->  handle_status_pdu()  ->  handle_nack()  ->  retx bookkeeping / segmentation
```

`rlc_am_status_fuzzer` already fuzzes the STATUS **parser** (`unpack()`). The new, previously unexercised
code here is the **stateful handling** of attacker STATUS against live TX window state — retx counts, the
retx queue, SO-range (partial-segment) retransmission, `check_sn_reached_max_retx`, and t-Poll-Retx.

## Input format (TLV event stream)

One libFuzzer blob is a list of `[type:1][len:1][content:len]` events. `type % 5` selects the event:

| `type%5` | event   | effect                                                                 |
|----------|---------|------------------------------------------------------------------------|
| 0        | SDU     | queue `content` as an SDU for transmission (`handle_sdu`)               |
| 1        | PULL    | `pull_pdu()` with a fuzzer-sized buffer (small buffer -> segmentation)  |
| 2        | STATUS  | build a STATUS from fuzzer fields and feed `on_status_pdu()` — the attack |
| 3        | TIME    | advance `content[0]` ms of t-Poll-Retx (clamped)                       |
| 4        | DISCARD | `discard_sdu(pdcp_sn_start, block_size)` (upper-layer SDU discard)      |

**STATUS is structured, not wire-format** (v2): `[ack_sn:2]` then NACK records
`[flags:1][nack_sn:2] (has_so? [so_start:2][so_end:2]) (has_nack_range? [nack_range:1])`,
`flags` bit0 = has_so, bit1 = has_nack_range. This bypasses the narrow byte-level `unpack()` format so the
retx state machine — including SO-range and NACK-range retx — is driven directly, instead of waiting for the
fuzzer to stumble onto a valid wire STATUS. Robustness: `len` clamps to remaining bytes. One TX entity per
input, reset + flushed after (contract 국면2: state leak = result void).

## Oracle

ASan + UBSan on the retx state machine (integer over/underflow in retx counts, OOB in the retx
queue/window, segment-offset arithmetic, UB in max-retx handling). No property oracle yet.
`-fno-sanitize-recover=undefined` makes UBSan findings fatal.

## Coverage (measured, sn12, guided corpus)

`rlc_tx_am_entity.cpp`: **lines 75.1%, branches 66.8%** (v1 whole-SDU-NACK harness was 70.9% / 61.5%).
v2 newly covers `discard_sdu` (0->64%), `build_new_pdu` (62->75%), and more of the SO-segmentation path.

Remaining uncovered is mostly low-value: the status-provider piggyback branch (the fake provider returns
"no status"), logging/error branches, and config-variation branches.

`rlc_retx_queue.h` reads ~54% lines, but ~95% of its *missed* lines are **dead code** —
`has_sn`, `remove_sn`, `clear`, `rlc_tx_amd_retx::includes`, and the fmt formatters have **zero call sites
anywhere in OCUDU**. They are not reachable by any harness and are not a coverage target. The retx queue's
*used* operations (`try_push`, `pop`, `front`, `replace_front`, `subtract`, `add`) are ~100% line-covered.

## Deepening variants (compile-flag targets)

Beyond the base ASan/UBSan harness, three deepening levers are compiled in via flags (each its own target),
plus a `deep` target with all three on for the real campaign:

| target | flag | what it adds |
|---|---|---|
| `rlc_am_tx_seq_cfg_sn12_fuzzer` | `RLC_AM_TX_FUZZ_CONFIG` | first 5 input bytes derive the config (max_retx/poll/t-poll-retx/max_window) → opens config-dependent branches (on_max_retx timing, is_tx_window_full) |
| `rlc_am_tx_seq_mut_sn12_fuzzer` | `RLC_AM_TX_FUZZ_MUTATOR` | `LLVMFuzzerCustomMutator`: structure-aware event-level mutation (duplicate/delete/swap/retype/insert events, flip field bits) instead of byte mutation |
| `rlc_am_tx_seq_state_sn12_fuzzer` | `RLC_AM_TX_FUZZ_STATE` | coarse state-coverage feedback — observable retx-state bucket (max-retx/proto-failure/pull/STATUS counts) exposed as an extra 8-bit counter region so new states count as new coverage |
| `rlc_am_tx_seq_deep_sn12_fuzzer` | all three | campaign target |

The oracle is orthogonal: rebuild any target with `ASSERT_LEVEL=NORMAL` to turn OCUDU's own 9 TX-path
`ocudu_assert` into live oracles (zero false-positive risk). Replaying an existing corpus through an
assert-enabled binary (`-runs=0`) needs no new campaign.

## Config

- `R3_RLC_SN_BITS=12` → `rlc_am_tx_seq_sn12_fuzzer`; `=18` → `rlc_am_tx_seq_sn18_fuzzer`
- AM TX (base): `pdcp_sn_len=12`, `t_poll_retx=80`, `max_retx_thresh=8`, `poll_pdu=4`, `poll_byte=100`, `queue_size=256`

## Build & run

```bash
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_tx_seq ./scripts/build.sh
python3 harness/rlc/am_tx_seq/am_tx_tlv_seed_gen.py
./build/fuzz/harnesses/rlc_am_tx_seq_sn12_fuzzer -fork=<N> -ignore_crashes=1 \
    -max_total_time=<sec> -artifact_prefix=./amtx_crashes/ harness/rlc/am_tx_seq/seeds
```

To measure coverage: `BUILD_MODE=coverage OCUDU_FUZZ_EXTRA_LAYERS=... ./scripts/build.sh`, replay the corpus
through `build/coverage/harnesses/rlc_am_tx_seq_sn12_fuzzer -runs=0 <corpus>`, then `llvm-profdata merge` +
`llvm-cov report` scoped to `rlc_tx_am_entity.cpp`.

Scope: OCUDU is read-only (pin ef6f83ce). `harness/rlc` is R3-owned; `targets.json` registration is
**propose-only**. New crash → stop at reproduction fact (3/3 + stack_hash); do not exceed the triage ladder.
