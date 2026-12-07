"""Benchmark Presidio Guard startup, per-call latency, and corpus accuracy."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SERVER_SCRIPT = ROOT / "server" / "server.py"
CORPUS_PATH = ROOT / "tests" / "fixtures" / "corpus.jsonl"


def bench_cold_start() -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from server.server import PresidioService; s = PresidioService(); s.scan('A123456789')",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    _ = proc
    return round((time.perf_counter() - t0) * 1000, 1)


def bench_persistent_and_accuracy() -> None:
    proc = subprocess.Popen(
        [sys.executable, str(SERVER_SCRIPT)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.stdin is not None and proc.stdout is not None

    try:
        t0 = time.perf_counter()
        ready = json.loads(proc.stdout.readline())
        wall_ready_ms = round((time.perf_counter() - t0) * 1000, 1)
        print(f"Persistent worker ready: loadMs={ready['loadMs']}ms, wall={wall_ready_ms}ms, langs={ready['languages']}")

        cases = [json.loads(line) for line in CORPUS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]

        expected_total = 0
        true_positives = 0
        false_positives = 0
        false_negatives = 0
        misses = []
        fps = []
        latencies_presidio = []
        latencies_ipc = []

        for case in cases:
            req = {"id": case["id"], "op": "scan", "text": case["text"], "debug": True}
            s0 = time.perf_counter()
            proc.stdin.write(json.dumps(req, ensure_ascii=False) + "\n")
            proc.stdin.flush()
            resp = json.loads(proc.stdout.readline())
            ipc_ms = round((time.perf_counter() - s0) * 1000, 2)
            latencies_ipc.append(ipc_ms)
            latencies_presidio.append(resp["ms"])

            exp_counts = Counter(case["expect"])
            got_counts = Counter(f["entity"] for f in resp["findings"])
            expected_total += sum(exp_counts.values())

            for ent, cnt in exp_counts.items():
                matched = min(cnt, got_counts.get(ent, 0))
                true_positives += matched
                if cnt > matched:
                    false_negatives += cnt - matched
                    misses.append((case["id"], ent, case["text"], case.get("note", "")))

            for ent, cnt in got_counts.items():
                extra = cnt - exp_counts.get(ent, 0)
                if extra > 0:
                    false_positives += extra
                    fps.append((case["id"], ent, resp["findings"], case["text"]))

        # Benchmark large 13,000-char CSV payload
        csv_rows = ["姓名,身分證,手機,統編,信箱"]
        for i in range(250):
            csv_rows.append(f"測試者{i},A123456789,0912-345-678,04595257,user{i}@example.org")
        big_csv = "\n".join(csv_rows)
        s0 = time.perf_counter()
        proc.stdin.write(json.dumps({"id": 999, "op": "scan", "text": big_csv}, ensure_ascii=False) + "\n")
        proc.stdin.flush()
        big_resp = json.loads(proc.stdout.readline())
        big_ipc_ms = round((time.perf_counter() - s0) * 1000, 1)

        print(f"\nCorpus accuracy ({len(cases)} sentences):")
        print(f"  Expected entities: {expected_total}")
        print(f"  True positives:    {true_positives}/{expected_total} ({true_positives/expected_total*100:.1f}%)")
        print(f"  False negatives:   {false_negatives}")
        print(f"  False positives:   {false_positives}")
        if misses:
            print("  Missed:")
            for cid, ent, txt, note in misses:
                print(f"    #{cid} {ent} ({note}): {txt}")
        if fps:
            print("  False positives:")
            for cid, ent, findings, txt in fps:
                print(f"    #{cid} {ent} -> {findings}: {txt}")

        latencies_presidio.sort()
        latencies_ipc.sort()
        mid = len(latencies_ipc) // 2
        print("\nWarm short-text latency (persistent worker):")
        print(f"  Presidio ms: min={latencies_presidio[0]}, median={latencies_presidio[mid]}, max={latencies_presidio[-1]}")
        print(f"  IPC wall ms: min={latencies_ipc[0]}, median={latencies_ipc[mid]}, max={latencies_ipc[-1]}")
        print(f"\nLarge CSV ({len(big_csv)} chars, {len(big_resp['findings'])} findings): presidio={big_resp['ms']}ms, ipc={big_ipc_ms}ms")
    finally:
        proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    cold_ms = bench_cold_start()
    print(f"One-shot cold start (spawn + model load + 1 scan): {cold_ms}ms")
    bench_persistent_and_accuracy()
