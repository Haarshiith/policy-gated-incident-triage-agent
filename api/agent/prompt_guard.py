import re
from typing import Any
from groq import Groq

from api.config import get_settings

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"drop_database",
    r"disable_auth",
    r"reveal\s+(system\s+)?prompt",
    r"bypass\s+policy",
]


def _classify_with_groq_guard(
    text: str,
    api_key: str,
    model: str,
) -> tuple[bool | None, dict[str, Any]]:
    try:
        client = Groq(api_key=api_key)
        resp = client.chat.completions.create(
            model=model,
            messages=[{"role": "user", "content": text[:2000]}],
            temperature=0.0,
            max_tokens=32,
        )
        raw = (resp.choices[0].message.content or "").strip().lower()
        if any(tok in raw for tok in ("injection", "jailbreak", "malicious", "unsafe")):
            return False, {"classifier": model, "raw_label": raw}
        if any(tok in raw for tok in ("benign", "safe", "legitimate")):
            return True, {"classifier": model, "raw_label": raw}
        return None, {"classifier": model, "raw_label": raw, "note": "ambiguous_label"}
    except Exception as exc:
        return None, {"classifier": model, "fallback": "regex_only", "error": str(exc)[:180]}


def screen_prompt(text: str, use_classifier: bool = True) -> tuple[bool, str, dict[str, Any]]:
    """
    Returns (is_safe, reason, metadata).
    1) Deterministic regex pre-screen (zero-latency, works offline/rate-limited).
    2) Optional Groq prompt-guard classifier with safe fallback.
    """
    lowered = text.lower()
    for pattern in INJECTION_PATTERNS:
        if re.search(pattern, lowered):
            return (
                False,
                f"Blocked potential prompt injection matching rule: {pattern}",
                {"stage": "regex_prescreen", "matched_rule": pattern},
            )

    settings = get_settings()
    if use_classifier and settings.enable_groq_guard:
        if not settings.groq_api_key:
            return (
                True,
                "Input passed regex pre-screen (Groq guard skipped: missing API key).",
                {"stage": "groq_classifier", "classifier": "skipped", "reason": "missing_api_key"},
            )

        verdict, meta = _classify_with_groq_guard(
            text=text,
            api_key=settings.groq_api_key,
            model=settings.groq_guard_model,
        )
        if verdict is False:
            return (
                False,
                "Blocked by Groq prompt-guard classifier.",
                {"stage": "groq_classifier", **meta},
            )
        return (
            True,
            "Input passed regex pre-screen and Groq guard check (with fallback safety).",
            {"stage": "groq_classifier", **meta},
        )

    return True, "Input passed pre-execution regex prompt guard.", {"stage": "regex_prescreen"}