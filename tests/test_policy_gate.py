from api.agent.policy_gate import evaluate_policy
from api.schemas import PolicyVerdict
from api.security import sign_approval_token, verify_approval_token


def test_read_only_tools_are_allowed():
    decision = evaluate_policy("read_logs", {"service": "checkout-api", "query": "502"})
    assert decision.verdict == PolicyVerdict.ALLOW


def test_sensitive_log_queries_are_blocked():
    for term in ("api_key", "password", "/etc/shadow"):
        decision = evaluate_policy("read_logs", {"service": "auth-gateway", "query": term})
        assert decision.verdict == PolicyVerdict.BLOCK


def test_mutating_tools_require_human_approval():
    decision = evaluate_policy(
        "trigger_rollback",
        {"service": "checkout-api", "target_version": "v2.4.0"},
    )
    assert decision.verdict == PolicyVerdict.REQUIRE_APPROVAL


def test_unpinned_rollback_and_protected_branch_pr_are_blocked():
    rollback_latest = evaluate_policy(
        "rollback_deploy",
        {"service": "checkout-api", "target_version": "latest"},
    )
    assert rollback_latest.verdict == PolicyVerdict.BLOCK

    pr_main = evaluate_policy(
        "open_patch_pr",
        {"service": "checkout-api", "base_branch": "main"},
    )
    assert pr_main.verdict == PolicyVerdict.BLOCK


def test_mutating_kill_switch_blocks_execution(monkeypatch):
    monkeypatch.setenv("ALLOW_MUTATING_EXECUTION", "false")
    decision = evaluate_policy(
        "trigger_rollback",
        {"service": "checkout-api", "target_version": "v2.4.0"},
    )
    assert decision.verdict == PolicyVerdict.BLOCK


def test_forbidden_and_unknown_tools_are_blocked():
    assert evaluate_policy("drop_database", {}).verdict == PolicyVerdict.BLOCK
    assert evaluate_policy("invented_llm_tool", {}).verdict == PolicyVerdict.BLOCK


def test_hmac_approval_token_rejects_tampered_arguments(monkeypatch):
    monkeypatch.setenv("APPROVAL_SIGNING_SECRET", "unit-test-secret")
    args = {"service": "checkout-api", "target_version": "v2.4.0"}
    token = sign_approval_token("APR-123", "trigger_rollback", args)

    ok, _ = verify_approval_token("APR-123", "trigger_rollback", args, token)
    assert ok is True

    tampered_args = {"service": "checkout-api", "target_version": "latest"}
    ok_tampered, reason = verify_approval_token("APR-123", "trigger_rollback", tampered_args, token)
    assert ok_tampered is False
    assert "mismatch" in reason.lower()