"""Start the demo stack: mock merchant on :8100 and the demo console on :8200. Ctrl-C stops both.

python apps/demo-agent/run.py
"""

import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1].parent


def wait(url: str, name: str) -> None:
    for _ in range(60):
        try:
            urllib.request.urlopen(url, timeout=1)
            return
        except OSError:
            time.sleep(0.25)
    sys.exit(f"{name} did not start; see its output above")


def main() -> None:
    env = {**os.environ, "PYTHONUNBUFFERED": "1"}
    procs = [
        subprocess.Popen(
            [sys.executable, "-m", "mock_merchant.app"],
            cwd=ROOT / "services/mock-merchant",
            env=env,
        )
    ]
    try:
        wait("http://127.0.0.1:8100/admin/scenario", "mock merchant")
        procs.append(
            subprocess.Popen(
                [sys.executable, "-m", "demo_agent.console"], cwd=ROOT / "apps/demo-agent", env=env
            )
        )
        wait("http://127.0.0.1:8200/api/state", "console")
        print("\n  Mandit demo console: http://127.0.0.1:8200\n")
        procs[-1].wait()
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()
