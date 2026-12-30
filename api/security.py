import hashlib
import hmac
import json
import time
from typing import Any

from api.config import get_settings


def _signing_key() -> bytes:
    return get_settings().approval_signing_secret.encode("utf-8")


def _canonical_payload(
    approval_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    exp: int,
) -> bytes:
    body = json.dumps(
        {
            "approval_id": approval_id,
            "tool_name": tool_name,
            "arguments": arguments,
            "exp": exp,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return body.encode("utf-8")


def sign_approval_token(
    approval_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    ttl_seconds: int = 900,
) -> str:
    exp = int(time.time()) + ttl_seconds
    sig = hmac.new(
        _signing_key(),
        _canonical_payload(approval_id, tool_name, arguments, exp),
        hashlib.sha256,
    ).hexdigest()
    return f"{exp}.{sig}"


def verify_approval_token(
    approval_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    token: str,
) -> tuple[bool, str]:
    try:
        exp_str, sig = token.split(".", 1)
        exp = int(exp_str)
    except ValueError:
        return False, "Malformed approval token."

    if int(time.time()) > exp:
        return False, "Approval token has expired."

    expected = hmac.new(
        _signing_key(),
        _canonical_payload(approval_id, tool_name, arguments, exp),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return False, "Approval token signature mismatch (payload may have been tampered with)."
    return True, "Valid"