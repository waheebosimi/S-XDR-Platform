from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict, Optional

from .parser import extract_first_json_object


class LocalLLMClient:
    def __init__(self):
        self.mode = os.getenv("AI_ORCH_MODE", "ollama").strip().lower()
        self.ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
        self.model = os.getenv("OLLAMA_MODEL", "llama3.1:8b-instruct")

    def is_enabled(self) -> bool:
        return self.mode == "ollama"

    def generate_json(self, system_prompt: str, user_prompt: str) -> Optional[Dict[str, Any]]:
        if not self.is_enabled():
            return None

        payload = {
            "model": self.model,
            "prompt": f"{system_prompt}\n\n{user_prompt}",
            "stream": False,
            "format": "json",
            "options": {
                "temperature": 0.2,
                "num_predict": 500,
            },
        }

        req = urllib.request.Request(
            f"{self.ollama_url}/api/generate",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )

        try:
            with urllib.request.urlopen(req, timeout=45) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                parsed = json.loads(body)
                text = parsed.get("response") or ""
                obj = extract_first_json_object(text)
                return obj
        except Exception:
            return None
