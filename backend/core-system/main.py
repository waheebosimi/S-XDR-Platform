"""Entrypoint for the S-XDR Core System (v3 - modular).

We keep this file tiny on purpose:
- Docker runs: python main.py
- main.py delegates to app.main:create_app()

This makes local debugging and future testing easier.
"""

from app.main import create_app

app = create_app()

if __name__ == "__main__":
    import os
    import uvicorn

    host = os.getenv("CORE_SYSTEM_HOST", "0.0.0.0")
    port = int(os.getenv("CORE_SYSTEM_PORT", "8000"))
    uvicorn.run(app, host=host, port=port)
