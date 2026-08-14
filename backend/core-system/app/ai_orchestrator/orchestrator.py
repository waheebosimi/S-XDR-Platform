from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List

from app.intelligence.store import IntelligenceStore

from .cache import AiAnalysisCache
from .context_builder import build_case_context
from .local_llm import LocalLLMClient
from .playbook_selector import choose_playbook
from .priority_ranker import compute_priority_delta, final_priority_score
from .prompt_templates import SYSTEM_PROMPT_AR, build_user_prompt
from .schemas import AiAnalysisResult
from .similarity_memory import find_similar_cases
from .tuning_advisor import suggest_tuning


class AiOrchestrator:
    def __init__(self, store):
        self.store = store
        self.intel_store = IntelligenceStore(store)
        self.cache = AiAnalysisCache(store)
        self.llm = LocalLLMClient()

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _related_recommendations(self, case_id: str) -> List[Dict[str, Any]]:
        recs = self.intel_store.list_recommendations(limit=100)
        return [r for r in recs if r.get("case_id") == case_id]

    def _related_patterns(self, pattern_ids: List[str]) -> List[Dict[str, Any]]:
        all_patterns = self.intel_store.list_patterns(limit=200)
        wanted = set(pattern_ids or [])
        return [p for p in all_patterns if p.get("id") in wanted]

    def _deterministic_fallback(
        self,
        case_item: Dict[str, Any],
        playbook: Dict[str, Any],
        similar_cases: List[Dict[str, Any]],
        tuning: List[str],
        final_score: int,
        recommendations: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        reasons = case_item.get("reasons_ar") or []
        short_reasons = "، ".join(reasons[:3]) if reasons else "توجد مؤشرات مترابطة على الهدف."

        safe_auto_action = None
        if recommendations:
            first = recommendations[0]
            if first.get("mode") == "auto":
                safe_auto_action = first.get("action")

        return {
            "summary_ar": f"القضية تركز على الهدف {case_item.get('target_value')} مع إشارات مترابطة تشير إلى أولوية تحقيق مرتفعة.",
            "scenario_ar": f"السيناريو الأقرب هو: {case_item.get('title_ar')}، وذلك استنادًا إلى {short_reasons}.",
            "analyst_notes_ar": "التحليل مبني على القضية الموحدة والأنماط المرتبطة بها، وليس على logs خام منفصلة.",
            "next_steps_ar": playbook.get("steps_ar", [])[:4],
            "safe_auto_action": safe_auto_action,
            "tuning_suggestions": tuning,
        }

    def analyze_case(self, case_id: str, force_refresh: bool = False) -> Dict[str, Any]:
        case_item = self.intel_store.get_case(case_id)
        if not case_item:
            raise ValueError("case not found")

        updated_at = str(case_item.get("updated_at") or case_item.get("opened_at") or "")
        if not force_refresh:
            cached = self.cache.get(case_id, updated_at)
            if cached:
                return cached

        all_cases = self.intel_store.list_cases(limit=100)
        recommendations = self._related_recommendations(case_id)
        patterns = self._related_patterns(case_item.get("pattern_ids") or [])
        similar_cases = find_similar_cases(case_item, all_cases, limit=3)
        watch_agents = self.intel_store.watchlist_agents()
        watch_ips = self.intel_store.watchlist_ips()

        context = build_case_context(
            case_item=case_item,
            recommendations=recommendations,
            patterns=patterns,
            similar_cases=similar_cases,
            watch_agents=watch_agents,
            watch_ips=watch_ips,
        )

        playbook = choose_playbook(case_item, recommendations)
        delta = compute_priority_delta(case_item, recommendations, similar_cases, watch_agents, watch_ips)
        final_score = final_priority_score(case_item, delta)
        tuning = suggest_tuning(patterns)

        llm_payload = self.llm.generate_json(
            system_prompt=SYSTEM_PROMPT_AR,
            user_prompt=build_user_prompt(context.to_dict()),
        )

        if not llm_payload:
            llm_payload = self._deterministic_fallback(
                case_item=case_item,
                playbook=playbook,
                similar_cases=similar_cases,
                tuning=tuning,
                final_score=final_score,
                recommendations=recommendations,
            )
            engine_mode = "deterministic_local"
        else:
            engine_mode = "ollama"

        result = AiAnalysisResult(
            case_id=case_id,
            engine_mode=engine_mode,
            analyzed_at=self._now(),
            summary_ar=str(llm_payload.get("summary_ar") or case_item.get("summary_ar") or ""),
            scenario_ar=str(llm_payload.get("scenario_ar") or case_item.get("title_ar") or ""),
            analyst_notes_ar=str(llm_payload.get("analyst_notes_ar") or "تحليل AI مبني على القضية المنظمة."),
            chosen_playbook=playbook["name"],
            playbook_steps_ar=playbook["steps_ar"],
            priority_delta=int(delta),
            final_priority_score=int(final_score),
            next_steps_ar=list(llm_payload.get("next_steps_ar") or playbook["steps_ar"]),
            recommended_actions=[str(r.get("action")) for r in recommendations if r.get("action")],
            safe_auto_action=llm_payload.get("safe_auto_action"),
            tuning_suggestions=list(llm_payload.get("tuning_suggestions") or tuning),
            similar_cases=similar_cases,
        ).to_dict()

        self.cache.set(case_id, updated_at, result, ttl_seconds=900)
        return result

    def analyze_top_cases(self, limit: int = 5, force_refresh: bool = False) -> Dict[str, Any]:
        cases = self.intel_store.list_cases(limit=limit)
        items = []
        for item in cases[:limit]:
            try:
                items.append(self.analyze_case(str(item.get("id")), force_refresh=force_refresh))
            except Exception:
                continue
        return {"items": items, "total": len(items)}
