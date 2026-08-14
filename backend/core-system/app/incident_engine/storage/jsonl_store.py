from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import aiofiles


@dataclass
class RotatingJsonlStore:
    """
    JSONL writer with simple rotation.

    Rotation strategies:
    - daily: write to incidents-YYYY-MM-DD.jsonl (recommended)
    - size based: when file exceeds max_bytes, roll to *.1, *.2 ... (best-effort)

    Notes:
    - To keep storage small, the engine should call append only on OPEN/CLOSE,
      not on every update.
    """
    base_path: str
    daily: bool = True
    max_bytes: int = 50 * 1024 * 1024  # 50MB

    def _dated_path(self) -> str:
        if not self.daily:
            return self.base_path
        d = time.strftime("%Y-%m-%d", time.gmtime())
        base_dir = os.path.dirname(self.base_path)
        base_name = os.path.splitext(os.path.basename(self.base_path))[0]  # incidents
        return os.path.join(base_dir, f"{base_name}-{d}.jsonl")

    async def append(self, record: Dict[str, Any]) -> None:
        path = self._dated_path()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

        # best-effort size rotation
        try:
            if (not self.daily) and self.max_bytes > 0 and os.path.exists(path):
                if os.path.getsize(path) >= self.max_bytes:
                    await self._rotate_size(path)
        except Exception:
            # rotation should never block incident processing
            pass

        try:
            async with aiofiles.open(path, "a", encoding="utf-8") as f:
                await f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except Exception:
            # swallow errors (we still have Redis state)
            return

    async def _rotate_size(self, path: str, keep: int = 5) -> None:
        # Rename: incidents.jsonl -> incidents.jsonl.1 -> ... -> .5 (drop oldest)
        for i in range(keep, 0, -1):
            src = f"{path}.{i}"
            dst = f"{path}.{i+1}"
            if os.path.exists(src):
                if i == keep:
                    try:
                        os.remove(src)
                    except Exception:
                        pass
                else:
                    try:
                        os.replace(src, dst)
                    except Exception:
                        pass
        try:
            os.replace(path, f"{path}.1")
        except Exception:
            pass
