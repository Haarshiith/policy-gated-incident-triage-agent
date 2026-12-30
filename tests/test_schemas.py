import pytest
from pydantic import ValidationError

from api.schemas import ApprovalActionRequest, TriageRequest


def test_triage_request_rejects_oversized_description():
    with pytest.raises(ValidationError):
        TriageRequest(custom_description="x" * 2000)


def test_approval_request_requires_token_and_bool():
    with pytest.raises(ValidationError):
        ApprovalActionRequest(
            approval_id="APR-1",
            tool_name="trigger_rollback",
            arguments={},
        )


def test_valid_approval_request_parses():
    req = ApprovalActionRequest(
        approval_id="APR-1",
        tool_name="trigger_rollback",
        arguments={"service": "checkout-api"},
        approved=True,
        approval_token="9999999999.deadbeef",
    )
    assert req.approved is True