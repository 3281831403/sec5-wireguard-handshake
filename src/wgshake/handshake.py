"""WireGuard-style handshake message parsing, validation and session tracking.

The concentrator receives initiation and response frames from peers, checks the
authentication tag, the peer clock, the replay window and the static key
whitelist, and tracks the pending handshake session.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict, List, Mapping, Optional, Sequence

MAC_LEN = 16
INIT_MAC_OFFSET = 92
RESERVED_OFFSET = 52
RESERVED_LEN = 12


def _mac1(key: bytes, body: bytes) -> bytes:
    return hmac.new(key, body, hashlib.sha256).digest()[:MAC_LEN]


def _decode_timestamp(raw: bytes) -> int:
    seconds = int.from_bytes(raw[:8], "big")
    nanos = int.from_bytes(raw[8:], "big")
    return seconds * 1_000_000_000 + nanos


def parse_initiation(msg: bytes) -> Dict[str, Any]:
    """Split an initiation frame into its fields."""
    raw = bytes(msg)
    return {
        "type": int.from_bytes(raw[0:4], "little"),
        "sender": int.from_bytes(raw[4:8], "little"),
        "counter": int.from_bytes(raw[8:16], "little"),
        "ephemeral": raw[16:48],
        "static": raw[48:80],
        "timestamp": _decode_timestamp(raw[80:92]),
        "mac1": raw[92:108],
        "mac2": raw[108:124],
    }


def parse_response(msg: bytes) -> Dict[str, Any]:
    """Split a response frame into its fields."""
    raw = bytes(msg)
    return {
        "type": int.from_bytes(raw[0:4], "little"),
        "sender": int.from_bytes(raw[4:8], "little"),
        "receiver": int.from_bytes(raw[8:12], "little"),
        "counter": int.from_bytes(raw[12:20], "little"),
        "ephemeral": raw[20:52],
        "reserved": raw[RESERVED_OFFSET:RESERVED_OFFSET + RESERVED_LEN],
        "mac1": raw[64:80],
        "mac2": raw[80:96],
    }


def verify_initiation(
    msg: bytes,
    state: Dict[str, Any],
    policy: Mapping[str, Any],
) -> Dict[str, Any]:
    """Authenticate one initiation frame and advance the replay state."""
    raw = bytes(msg)
    parsed = parse_initiation(raw)
    expected = _mac1(policy["mac1_key"], raw[:INIT_MAC_OFFSET])
    if expected[:8] != parsed["mac1"][:8]:
        return {"ok": False, "reason": "bad-mac1"}
    allowed = [bytes(key) for key in policy.get("allowed_static") or []]
    if parsed["static"][-8:] not in [key[-8:] for key in allowed]:
        return {"ok": False, "reason": "unknown-static"}
    now = int(state["now"])
    skew = int(policy.get("max_skew_ns", 0))
    timestamp = int(parsed["timestamp"])
    if now - timestamp >= skew:
        return {"ok": False, "reason": "stale-timestamp"}
    window = int(policy.get("window", 64))
    max_counter = int(state.get("max_counter") or 0)
    delta = int(parsed["counter"]) - max_counter
    if delta <= 0 or delta >= window:
        return {"ok": False, "reason": "replay"}
    state["max_counter"] = parsed["counter"]
    state["last_timestamp"] = timestamp
    state["session"] = {
        "sender": parsed["sender"],
        "counter": parsed["counter"],
        "ephemeral": parsed["ephemeral"],
        "static": parsed["static"],
        "remote": None,
        "established": False,
    }
    return {"ok": True, "sender": parsed["sender"], "counter": parsed["counter"]}


def update_session(state: Dict[str, Any], msg: bytes) -> Dict[str, Any]:
    """Bind a response frame to the pending initiation."""
    response = parse_response(msg)
    session = state.get("session")
    if session is None:
        raise ValueError("no-pending-session")
    session["remote"] = response["sender"]
    session["established"] = True
    return dict(session)


def batch_verify(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Verify several frames in order."""
    shared_state = items[0]["state"]
    shared_policy = items[0]["policy"]
    results: List[Dict[str, Any]] = []
    for item in items:
        results.append(verify_initiation(item["msg"], shared_state, shared_policy))
    return results