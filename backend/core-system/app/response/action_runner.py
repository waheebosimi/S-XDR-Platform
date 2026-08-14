from __future__ import annotations

import os
import subprocess
from typing import Any, Dict


class ActionRunner:
    def __init__(self) -> None:
        self.mode = os.getenv("SXDR_ACTION_RUNNER_MODE", "dry_run").strip().lower()
        self.isolate_script = os.getenv("SXDR_ISOLATE_SCRIPT", "/usr/local/bin/sxdr-isolate")
        self.service_script = os.getenv("SXDR_SERVICE_SCRIPT", "/usr/local/bin/sxdr-service")
        self.process_script = os.getenv("SXDR_PROCESS_SCRIPT", "/usr/local/bin/sxdr-process")

    def _run_cmd(self, cmd: list[str]) -> Dict[str, Any]:
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=20,
            )
            return {
                "ok": proc.returncode == 0,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
                "returncode": proc.returncode,
                "cmd": cmd,
            }
        except Exception as exc:
            return {
                "ok": False,
                "stdout": "",
                "stderr": str(exc),
                "returncode": 1,
                "cmd": cmd,
            }

    def run(self, action: str, target_type: str, target_value: str, metadata: Dict[str, Any] | None = None) -> Dict[str, Any]:
        metadata = metadata or {}

        if self.mode == "dry_run":
            return {
                "ok": True,
                "mode": "dry_run",
                "requested": True,
                "action": action,
                "target_type": target_type,
                "target_value": target_value,
                "metadata": metadata,
            }

        if self.mode != "local_scripts":
            return {
                "ok": False,
                "mode": self.mode,
                "requested": False,
                "stderr": f"unsupported runner mode: {self.mode}",
                "returncode": 1,
            }

        if action == "isolate_endpoint":
            return self._run_cmd([self.isolate_script, "isolate", target_value])

        if action == "unisolate_endpoint":
            return self._run_cmd([self.isolate_script, "unisolate", target_value])

        if action == "stop_service":
            service_name = str(metadata.get("service_name") or "").strip()
            if not service_name:
                return {
                    "ok": False,
                    "stderr": "service_name is required",
                    "returncode": 1,
                    "mode": self.mode,
                }
            return self._run_cmd([self.service_script, "stop", target_value, service_name])

        if action == "kill_process":
            process_name = str(metadata.get("process_name") or "").strip()
            pid = str(metadata.get("pid") or "").strip()

            if not process_name and not pid:
                return {
                    "ok": False,
                    "stderr": "process_name or pid is required",
                    "returncode": 1,
                    "mode": self.mode,
                }

            if pid:
                return self._run_cmd([self.process_script, "kill-pid", target_value, pid])

            return self._run_cmd([self.process_script, "kill-name", target_value, process_name])

        return {
            "ok": False,
            "stderr": f"unsupported runner action: {action}",
            "returncode": 1,
            "mode": self.mode,
        }
