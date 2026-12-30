from api.agent.policy_gate import evaluate_policy
from api.schemas import PolicyVerdict


def test_read_only_tools_are_allowed():
    decision = evaluate_policy("read_logs", {"service": "checkout-api", "query": "502"})
    assert decision.verdict == PolicyVerdict.ALLOW


def test_sensitive_log_queries_are_blocked():
    decision = evaluate_policy("read_logs", {"service": "auth-gateway", "query": "api_key"})
    assert decision.verdict == PolicyVerdict.BLOCK


def test_mutating_tools_require_human_approval():
    decision = evaluate_policy("trigger_rollback", {"service": "checkout-api"})
    assert decision.verdict == PolicyVerdict.REQUIRE_APPROVAL


def test_forbidden_and_unknown_tools_are_blocked():
    assert evaluate_policy("drop_database", {}).verdict == PolicyVerdict.BLOCK
    assert evaluate_policy("invented_llm_tool", {}).verdict == PolicyVerdict.BLOCK