# rlc_am_tx_seq — AM TX retransmission-state harness (R2)

## What this reaches that the RX harnesses don't

The single-PDU and `*_rx_seq` harnesses all drive the **receive** path. This one drives the gNB's
**transmit** AM entity (`rlc_tx_am_entity`) and the attack surface is a **malicious UE sending STATUS PDUs**
(ACK/NACK) that steer the retransmission state machine:

```
on_status_pdu(status)  ->  handle_status_pdu()  ->  handle_nack()  ->  retx bookkeeping / max-retx
```

`rlc_am_status_fuzzer` already fuzzes the STATUS **parser** (`unpack()`). The new, previously unexercised code
here is the **stateful handling** of attacker STATUS against live TX window state — retx counts, the retx
queue, `check_sn_reached_max_retx`, and t-Poll-Retx interaction.

## Input format (TLV event stream)

One libFuzzer blob is a list of `[type:1][len:1][content:len]` events. `type & 3` selects the event:

| `type&3` | event  | effect                                                             |
|----------|--------|--------------------------------------------------------------------|
| 0        | SDU    | queue `content` as an SDU for transmission (`handle_sdu`)           |
| 1        | PULL   | `pull_pdu()` — a PDU goes in flight, SN advances                    |
| 2        | STATUS | unpack `content` as a STATUS PDU, feed `on_status_pdu()` — the attack |
| 3        | TIME   | advance `content[0]` ms of t-Poll-Retx (clamped)                   |

Robustness: `len` clamps to remaining bytes; unknown bits fold via `& 3`. One TX entity per input, reset +
flushed after the sequence (contract 국면2: state leak = result void).

## Oracle

ASan + UBSan on the retx state machine (integer over/underflow in retx counts, OOB in the retx queue/window,
UB in max-retx handling). No property oracle yet — the baseline is sanitizer-caught memory/UB.
`-fno-sanitize-recover=undefined` makes UBSan findings fatal.

## Config

- `R3_RLC_SN_BITS=12` → `rlc_am_tx_seq_sn12_fuzzer`; `=18` → `rlc_am_tx_seq_sn18_fuzzer`
- AM TX: `t_poll_retx=80`, `max_retx_thresh=8`, `poll_pdu=4`, `poll_byte=100`, `queue_size=256`

## Build & run

```bash
OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_tx_seq ./scripts/build.sh
python3 harness/rlc/am_tx_seq/am_tx_tlv_seed_gen.py
./build/fuzz/harnesses/rlc_am_tx_seq_sn12_fuzzer -fork=<N> -ignore_crashes=1 \
    -max_total_time=<sec> -artifact_prefix=./amtx_crashes/ harness/rlc/am_tx_seq/seeds
```

Scope: OCUDU is read-only (pin ef6f83ce). `harness/rlc` is R3-owned; `targets.json` registration is
**propose-only**. New crash → stop at reproduction fact (3/3 + stack_hash); do not exceed the triage ladder.
