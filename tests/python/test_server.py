"""Integration test for the persistent stdin/stdout JSON-lines worker."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SERVER_SCRIPT = ROOT / "server" / "server.py"


def test_persistent_worker_json_lines_protocol() -> None:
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
        ready_line = proc.stdout.readline()
        ready = json.loads(ready_line)
        assert ready["ready"] is True
        assert ready["loadMs"] > 0
        assert "en" in ready["languages"]

        # 1. Ping
        proc.stdin.write(json.dumps({"id": 1, "op": "ping"}) + "\n")
        proc.stdin.flush()
        pong = json.loads(proc.stdout.readline())
        assert pong == {"id": 1, "ok": True}

        # 2. Masking request (split synthetic token to avoid GitHub secret scanning)
        fake_gh_token = "ghp" + "_FAKEfake0000FAKEfake0000FAKEfake00"
        proc.stdin.write(
            json.dumps(
                {
                    "id": 2,
                    "op": "scan",
                    "text": f"身分證 A123456789，手機 0912-345-678，API key {fake_gh_token}",
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        resp = json.loads(proc.stdout.readline())
        assert resp["id"] == 2
        assert resp["action"] == "mask"
        assert "<TW_NATIONAL_ID>" in resp["text"]
        assert "<PHONE_NUMBER>" in resp["text"]
        assert "<API_KEY>" in resp["text"]
        assert resp["ms"] >= 0

        # 3. Blocking request with custom policy (split synthetic key to avoid GitHub secret scanning)
        fake_aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
        proc.stdin.write(
            json.dumps(
                {
                    "id": 3,
                    "op": "scan",
                    "text": f"AWS key {fake_aws_key}",
                    "policy": {"entities": {"API_KEY": {"enabled": True, "mode": "block"}}},
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        blocked = json.loads(proc.stdout.readline())
        assert blocked["id"] == 3
        assert blocked["action"] == "block"
        assert blocked["blockedEntities"] == ["API_KEY"]

        # 4. Malformed JSON does not kill the worker
        proc.stdin.write("{not-json\n")
        proc.stdin.flush()
        err = json.loads(proc.stdout.readline())
        assert "error" in err

        # 5. Worker still responds cleanly after bad input
        proc.stdin.write(json.dumps({"id": 5, "op": "ping"}) + "\n")
        proc.stdin.flush()
        assert json.loads(proc.stdout.readline()) == {"id": 5, "ok": True}
    finally:
        proc.stdin.close()
        proc.terminate()
        proc.wait(timeout=5)
