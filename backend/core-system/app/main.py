from __future__ import annotations

import asyncio
import os
import logging
import time
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.demo_scenario_routes import router as demo_scenario_router
from app.api.audit_intent_routes import router as audit_intent_router
from app.api.runtime_snapshot_routes import router as runtime_snapshot_router
from app.api.agent_live_routes import router as agent_live_router
from app.api.realtime_routes import router as realtime_router
from app.api.response_apply_routes import router as response_apply_router
from app.api.alerts_history_routes import router as alerts_history_router
from app.api.inventory_routes import router as inventory_router
from app.api.ai_routes import router as ai_router
from app.api.case_routes import router as case_router
from app.api.wazuh_routes import router as wazuh_router
from app.api.routes import router as api_router
from app.api.response_routes import router as response_router
from app.api.hunt_routes import router as hunt_router
from app.api.reports_routes import router as reports_router
from app.api.rules_routes import router as rules_router
from app.api.playbooks_routes import router as playbooks_router
from app.api.system_routes import router as system_router
from app.api.settings_routes import router as settings_router
from app.api.audit_routes import router as audit_router
from app.api.auth_routes import router as auth_router
from app.api.users_routes import router as users_router
from app.api.watchlist_routes import router as watchlist_router
from app.api.response_governance_routes import router as response_governance_router
from app.api.reports_detail_routes import router as reports_detail_router
from app.api.identity_routes import router as identity_router
from app.api.alerts_workbench_routes import router as alerts_workbench_router
from app.api.assets_workbench_routes import router as assets_workbench_router
from app.api.cases_workbench_routes import router as cases_workbench_router

from app.config import load_settings
from app.correlation.basic import Correlator
from app.incident_engine import IncidentEngine
from app.incident_engine.policy import IncidentPolicy
from app.incident_engine.storage import IncidentRedisIndex, RotatingJsonlStore
from app.schemas import HealthResponse
from app.services import ServiceContext, processing_loop
from app.state.redis_store import RedisStore
from app.utils.logging import setup_logging

logger = logging.getLogger("sxdr")

_CTX: Optional[ServiceContext] = None


def get_context() -> ServiceContext:
    assert _CTX is not None, "Service context not initialized"
    return _CTX


def create_app() -> FastAPI:
    settings = load_settings()
    setup_logging(settings.log_level)

    app = FastAPI(title="S-XDR Core System", version="3.3.0")

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    store = RedisStore(host=settings.redis_host, port=settings.redis_port, db=settings.redis_db, prefix=settings.redis_prefix)
    correlator = Correlator(window_seconds=300, min_events=3, min_severity_sum=10)

    policy = IncidentPolicy(
        cooldown_seconds=int(settings.incident_cooldown_seconds),
        auto_close_seconds=int(settings.incident_auto_close_seconds),
        max_evidence=int(settings.incident_max_evidence),
    )
    jsonl = RotatingJsonlStore(
        base_path=settings.incidents_jsonl_path,
        daily=bool(settings.incidents_jsonl_daily_rotation),
        max_bytes=int(settings.incidents_jsonl_max_mb) * 1024 * 1024,
    )
    incident_engine = IncidentEngine(redis_index=IncidentRedisIndex(store), jsonl_store=jsonl, policy=policy)

    global _CTX
    _CTX = ServiceContext(store=store, correlator=correlator, incident_engine=incident_engine, settings=settings)

    start_time = time.time()
    store.set_start_time(datetime.now(timezone.utc).isoformat())

    stop_event = asyncio.Event()
    worker_task: Optional[asyncio.Task] = None

    @app.on_event("startup")
    async def on_startup():
        nonlocal worker_task
        logger.info("🚀 S-XDR Core System starting...")
        if not store.ping():
            logger.warning("Redis not reachable yet (will retry in loop)")
        # Phase 13: API / Worker role isolation.
        # api    = serve dashboard/API only; no heavy intelligence loop.
        # worker = run intelligence loop in the background service.
        sxdr_role = os.getenv("SXDR_ROLE", "all").strip().lower()
        sxdr_start_worker = sxdr_role not in {"api", "web", "frontend"}
        if sxdr_start_worker:
            worker_task = asyncio.create_task(processing_loop(_CTX, stop_event))
            logger.info("🧠 S-XDR worker loop started | role=%s", sxdr_role)
        else:
            worker_task = None
            logger.info("⚡ S-XDR API-only mode enabled | role=%s", sxdr_role)
        logger.info("✅ S-XDR Core System ready")

    @app.on_event("shutdown")
    async def on_shutdown():
        logger.info("🛑 Shutting down...")
        stop_event.set()
        if worker_task:
            try:
                await asyncio.wait_for(worker_task, timeout=10.0)
            except Exception:
                pass

    @app.get("/health", response_model=HealthResponse)
    def health():
        redis_ok = store.ping()
        wazuh_ok = bool(store.get_latest("wazuh")) or bool(store.get_wazuh_cursor_sort())
        return {
            "status": "healthy" if redis_ok else "degraded",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "redis": "✓" if redis_ok else "✗",
            "wazuh": "✓" if wazuh_ok else "?",
            "uptime": time.time() - start_time,
        }

    app.include_router(api_router)
    app.include_router(response_router)
    app.include_router(wazuh_router)
    app.include_router(case_router)
    app.include_router(ai_router)
    app.include_router(inventory_router)
    app.include_router(alerts_history_router)
    app.include_router(realtime_router)
    app.include_router(response_apply_router)
    app.include_router(agent_live_router)
    app.include_router(runtime_snapshot_router)
    app.include_router(demo_scenario_router)
    app.include_router(audit_intent_router)

    app.include_router(hunt_router)
    app.include_router(reports_router)
    app.include_router(rules_router)
    app.include_router(playbooks_router)
    app.include_router(system_router)
    app.include_router(settings_router)
    app.include_router(audit_router)
    app.include_router(auth_router)
    app.include_router(users_router)
    app.include_router(watchlist_router)
    app.include_router(response_governance_router)
    app.include_router(reports_detail_router)
    app.include_router(identity_router)
    app.include_router(alerts_workbench_router)
    app.include_router(assets_workbench_router)
    app.include_router(cases_workbench_router)

    return app
