"""WireGuard-style handshake message parsing, validation and session tracking.

The concentrator receives initiation and response frames from peers, checks the
authentication tag, the peer clock, the replay window and the static key
whitelist, and tracks the pending handshake session.

Security contract:

* Malformed frames (bad length/type, non-zero response reserved area) always
  raise ValueError.
* Every authentication / clock / replay / key-whitelist failure of an
  initiation returns the exact same rejection result, so callers cannot tell
  the failure cause apart, and no failure mutates the replay state or the
  pending session.
* A response can only consume the session registered by its initiation; the
  session is invalidated as soon as it is established.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any, Dict, List, Mapping, Sequence

MAC_LEN = 16
INIT_MAC_OFFSET = 92
RESERVED_OFFSET = 52
RESERVED_LEN = 12

INITIATION_LEN = 124
RESPONSE_LEN = 96
INITIATION_TYPE = 1
RESPONSE_TYPE = 2

COUNTER_MOD = 1 << 64

# One generic error for every failure: neither the exception message nor the
# rejection result may reveal which check failed.
_GENERIC_ERROR = "handshake rejected"


def _rejected() -> Dict[str, Any]:
    return {"ok": False}


def _mac1(key: bytes, body: bytes) -> bytes:
    return hmac.new(key, body, hashlib.sha256).digest()[:MAC_LEN]


def _decode_timestamp(raw: bytes) -> int:
    seconds = int.from_bytes(raw[:8], "big")
    nanos = int.from_bytes(raw[8:], "big")
    return seconds * 1_000_000_000 + nanos


def parse_initiation(msg: bytes) -> Dict[str, Any]:
    """Split an initiation frame into its fields.

    Raises ValueError for any malformed frame: a length other than 124 bytes
    or a type field other than the initiation type.
    """
    raw = bytes(msg)
    if len(raw) != INITIATION_LEN:
        raise ValueError(_GENERIC_ERROR)
    frame_type = int.from_bytes(raw[0:4], "little")
    if frame_type != INITIATION_TYPE:
        raise ValueError(_GENERIC_ERROR)
    return {
        "type": frame_type,
        "sender": int.from_bytes(raw[4:8], "little"),
        "counter": int.from_bytes(raw[8:16], "little"),
        "ephemeral": raw[16:48],
        "static": raw[48:80],
        "timestamp": _decode_timestamp(raw[80:92]),
        "mac1": raw[92:108],
        "mac2": raw[108:124],
    }


def parse_response(msg: bytes) -> Dict[str, Any]:
    """Split a response frame into its fields.

    Raises ValueError for any malformed frame: a length other than 96 bytes,
    a type field other than the response type, or any non-zero byte in the
    12-byte reserved area.
    """
    raw = bytes(msg)
    if len(raw) != RESPONSE_LEN:
        raise ValueError(_GENERIC_ERROR)
    frame_type = int.from_bytes(raw[0:4], "little")
    if frame_type != RESPONSE_TYPE:
        raise ValueError(_GENERIC_ERROR)
    reserved = raw[RESERVED_OFFSET:RESERVED_OFFSET + RESERVED_LEN]
    if reserved != b"\x00" * RESERVED_LEN:
        raise ValueError(_GENERIC_ERROR)
    return {
        "type": frame_type,
        "sender": int.from_bytes(raw[4:8], "little"),
        "receiver": int.from_bytes(raw[8:12], "little"),
        "counter": int.from_bytes(raw[12:20], "little"),
        "ephemeral": raw[20:52],
        "reserved": reserved,
        "mac1": raw[64:80],
        "mac2": raw[80:96],
    }


def verify_initiation(
    msg: bytes,
    state: Dict[str, Any],
    policy: Mapping[str, Any],
) -> Dict[str, Any]:
    """Authenticate one initiation frame and advance the replay state.

    Returns a uniform rejection result for every failed check. The state is
    mutated only after every check has passed.
    """
    raw = bytes(msg)
    # Malformed frames are reported as errors, not ordinary rejections.
    parsed = parse_initiation(raw)

    # The 16-byte authentication tag covers the first 92 bytes and must match
    # byte for byte (constant time); a matching prefix alone is not enough.
    expected_mac = _mac1(bytes(policy["mac1_key"]), raw[:INIT_MAC_OFFSET])
    if not hmac.compare_digest(expected_mac, parsed["mac1"]):
        return _rejected()

    # The peer static public key must equal a whitelist entry byte for byte.
    allowed = [bytes(key) for key in policy.get("allowed_static") or []]
    static_ok = any(
        len(key) == len(parsed["static"])
        and hmac.compare_digest(key, parsed["static"])
        for key in allowed
    )
    if not static_ok:
        return _rejected()

    # |now - timestamp| must not exceed the tolerance; equality is accepted,
    # one nanosecond beyond it is rejected. Rejects stale and future frames.
    now = int(state["now"])
    skew = int(policy.get("max_skew_ns", 0))
    timestamp = int(parsed["timestamp"])
    if abs(now - timestamp) > skew:
        return _rejected()

    # Replay window in modular 64-bit counter space: 0 < delta < window.
    # delta == 0 is a duplicate; modular arithmetic keeps wraparound valid.
    window = int(policy.get("window", 64))
    max_counter = int(state.get("max_counter", 0))
    delta = (int(parsed["counter"]) - max_counter) % COUNTER_MOD
    if delta == 0 or delta >= window:
        return _rejected()

    # All checks passed: only accepted frames advance the window, timestamp
    # and session registration.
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
    """Bind a response frame to the pending initiation.

    The response receiver index must equal the initiation sender index. On
    success the pending session is consumed immediately (it can never be used
    twice) and the local send counter increments modulo 2**64. Any failure
    raises ValueError and leaves the state untouched.
    """
    response = parse_response(msg)

    session = state.get("session")
    if session is None:
        raise ValueError(_GENERIC_ERROR)
    if int(response["receiver"]) != int(session["sender"]):
        raise ValueError(_GENERIC_ERROR)

    session["remote"] = response["sender"]
    session["established"] = True
    established = dict(session)

    # Invalidate the session so the same (or any) response cannot consume it
    # again, and advance the local send counter in modular 64-bit space.
    state["session"] = None
    state["send_counter"] = (int(state.get("send_counter", 0)) + 1) % COUNTER_MOD
    return established


def batch_verify(items: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    """Verify several frames, each with its own state and policy.

    An empty batch returns an empty list and the result order matches the
    input order.
    """
    results: List[Dict[str, Any]] = []
    for item in items:
        results.append(
            verify_initiation(item["msg"], item["state"], item["policy"])
        )
    return results
