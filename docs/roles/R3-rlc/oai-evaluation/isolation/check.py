"""Compare every ordered delivery trace with its reference and semantic oracle."""
import hashlib
import json
import platform
import subprocess
import sys
from pathlib import Path

pin, here = sys.argv[1], Path(sys.argv[2])
digest = lambda file: hashlib.sha256(Path(file).read_bytes()).hexdigest()
results = []
for layout in ("ordinary", "swapped"):
    a_id, b_id = (101, 102) if layout == "ordinary" else (102, 101)
    for mode in ("solo", "idle", "complete", "missing", "duplicate", "rejected"):
        log = Path(f"{mode}.{layout}.log")
        traces = {"A": [], "B": []}
        stats = []
        discard = []
        for line in log.read_text().splitlines():
            if line.startswith("OBS "):
                _, ue, dst, at, payload = line.split()
                traces[ue].append([int(dst), int(at), bytes.fromhex(payload).decode("ascii")])
            if line.startswith("AREJECT "):
                discard.append([int(v) for v in line.split()[1:]])
            if line.startswith("BSTATS "):
                stats.append([int(v) for v in line.split()[1:]])
        expected_b = [[b_id, 1, "b"], [b_id, 6, "B1B2"], [b_id, 61, "z"]]
        expected_a = []
        if mode in ("complete", "duplicate"):
            expected_a.append([a_id, 5, "A1A2"])
        if mode in ("complete", "duplicate", "missing", "rejected"):
            expected_a.append([a_id, 60, "a"])
        if traces != {"A": expected_a, "B": expected_b} or stats != [[4, 14]]:
            raise ValueError(f"{log}: trace={traces}, stats={stats}")
        if discard != ([[0, 1, 0]] if mode == "rejected" else []):
            raise ValueError(f"{log}: discard counter and callbacks={discard}")
        if mode == "solo":
            reference = (traces["B"], stats)
        if (traces["B"], stats) != reference:
            raise ValueError(f"{log}: B differs from solo")
        results.append({"mode": mode, "layout": layout, "a_trace": traces["A"],
                        "b_trace": traces["B"], "b_rx_pdus_bytes": stats[0],
                        "a_reject_before_after_callback_count": discard[0] if discard else None,
                        "matches_solo": True, "log_sha256": digest(log)})
report = {"oai_commit": pin, "compiler": subprocess.check_output(["clang-18", "--version"],text=True).splitlines()[0],
          "platform": platform.platform(), "clock": "fixed virtual milliseconds", "sn_bits": 12,
          "lcid": 4, "drb": 1, "timer_ms": 50, "rx_tx_limit_bytes": 65536,
          "files_sha256": {name: digest(here/name) for name in ("replay.c","run.sh","check.py")},
          "dispatch_inc_sha256": digest("dispatch.inc"), "binary_sha256": digest("replay"),
          "trace_fields": ["destination_ue_id","virtual_ms","ascii_payload"], "cases": results}
Path("result.json").write_text(json.dumps(report, indent=2) + "\n")
print(f"{len(results)} cases passed; all B traces and RX counters match their solo reference")
