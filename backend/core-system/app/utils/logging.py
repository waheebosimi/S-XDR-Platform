"""Logging setup.

We log to stdout (Docker best practice) and keep a simple format.
"""

import logging
import os


def setup_logging(level: str = "INFO") -> None:
    # Prevent duplicate handlers when reloading
    root = logging.getLogger()
    if root.handlers:
        return

    lvl = getattr(logging, level.upper(), logging.INFO)
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    )

    # Quiet noisy libs a bit
    logging.getLogger("httpx").setLevel(os.getenv("HTTPX_LOG_LEVEL", "WARNING"))
