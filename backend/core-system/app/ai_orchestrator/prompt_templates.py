from __future__ import annotations

import json
from typing import Any, Dict


SYSTEM_PROMPT_AR = """أنت محلل أمني محلي داخل منصة XDR.
مهمتك ليست اختراع وقائع جديدة، بل تفسير قضية أمنية منظمة مسبقًا.
يجب أن يكون الناتج:
- عربيًا
- موجزًا
- عمليًا
- مبنيًا فقط على البيانات المعطاة
- بصيغة JSON صحيحة فقط

لا تذكر أنك نموذج لغوي.
لا تخترع بيانات غير موجودة.
إذا كانت الأدلة غير كافية فقل ذلك بوضوح.
"""


def build_user_prompt(context: Dict[str, Any]) -> str:
    return (
        "حلل هذه القضية كخبير SOC، ثم أعد JSON فقط بالمفاتيح التالية:\n"
        "{\n"
        '  "summary_ar": "...",\n'
        '  "scenario_ar": "...",\n'
        '  "analyst_notes_ar": "...",\n'
        '  "next_steps_ar": ["...", "..."],\n'
        '  "safe_auto_action": null,\n'
        '  "tuning_suggestions": ["..."]\n'
        "}\n\n"
        "البيانات:\n"
        + json.dumps(context, ensure_ascii=False, indent=2)
    )
