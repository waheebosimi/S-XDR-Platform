from __future__ import annotations

import subprocess
from typing import Tuple


SXDR_FW_PATH = "/usr/local/bin/sxdr-fw"


def _run_fw(action: str, ip: str) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            [SXDR_FW_PATH, action, ip],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except Exception as e:
        return False, f"executor error: {e}"

    output = (proc.stdout or proc.stderr or "").strip()

    if proc.returncode == 0:
        return True, output or "ok"

    return False, output or f"command failed with code {proc.returncode}"


def block_ip(ip: str) -> Tuple[bool, str]:
    return _run_fw("block", ip)


def unblock_ip(ip: str) -> Tuple[bool, str]:
    return _run_fw("unblock", ip)


def status_ip(ip: str) -> Tuple[bool, str]:
    return _run_fw("status", ip)