from dataclasses import dataclass
import os

_DEV_FALLBACK_SECRET = "dev-only-insecure-approval-secret-change-in-prod"


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    groq_api_key: str | None
    groq_main_model: str
    groq_guard_model: str
    enable_groq_guard: bool
    allow_mutating_execution: bool
    approval_signing_secret: str
    using_fallback_secret: bool

    @classmethod
    def from_env(cls) -> "Settings":
        api_key = os.getenv("GROQ_API_KEY") or None
        explicit_secret = os.getenv("APPROVAL_SIGNING_SECRET") or None
        secret = explicit_secret or api_key or _DEV_FALLBACK_SECRET
        using_fallback = explicit_secret is None

        return cls(
            groq_api_key=api_key,
            groq_main_model=os.getenv("GROQ_MAIN_MODEL", "qwen/qwen3.8-27b"),
            groq_guard_model=os.getenv(
                "GROQ_GUARD_MODEL", "meta-llama/llama-prompt-guard-2-22m"
            ),
            enable_groq_guard=_env_bool("ENABLE_GROQ_GUARD", True),
            allow_mutating_execution=_env_bool("ALLOW_MUTATING_EXECUTION", True),
            approval_signing_secret=secret,
            using_fallback_secret=using_fallback,
        )


def get_settings() -> Settings:
    # Read per-call so monkeypatch.setenv(...) in pytest always takes effect immediately.
    return Settings.from_env()