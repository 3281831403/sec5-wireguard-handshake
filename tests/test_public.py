"""Public smoke tests for WireGuard-style handshake validation."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from wgshake import batch_verify, parse_response, update_session, verify_initiation

NOW = 1_700_000_000_000_000_000
MAC_KEY = bytes(range(32))
PEER_KEY = b"\xa5" * 32
POLICY = {
    "mac1_key": MAC_KEY,
    "allowed_static": [PEER_KEY],
    "max_skew_ns": 120_000_000_000,
    "window": 64,
}


def _timestamp(ns: int) -> bytes:
    seconds, nanos = divmod(ns, 1_000_000_000)
    return seconds.to_bytes(8, "big") + nanos.to_bytes(4, "big")


def _initiation(
    counter: int,
    timestamp: int,
    static: bytes = PEER_KEY,
    sender: int = 7,
    key: bytes = MAC_KEY,
) -> bytes:
    body = (
        b"\x01\x00\x00\x00"
        + sender.to_bytes(4, "little")
        + counter.to_bytes(8, "little")
        + b"\x11" * 32
        + static
        + _timestamp(timestamp)
    )
    mac1 = hmac.new(key, body, hashlib.sha256).digest()[:16]
    return body + mac1 + b"\x00" * 16


def _response(
    receiver: int,
    sender: int = 9,
    counter: int = 1,
    reserved: bytes = b"\x00" * 12,
    key: bytes = MAC_KEY,
) -> bytes:
    body = (
        b"\x02\x00\x00\x00"
        + sender.to_bytes(4, "little")
        + receiver.to_bytes(4, "little")
        + counter.to_bytes(8, "little")
        + b"\x22" * 32
        + reserved
    )
    mac1 = hmac.new(key, body, hashlib.sha256).digest()[:16]
    return body + mac1 + b"\x00" * 16


def _state(counter: int = 0) -> dict:
    return {"now": NOW, "max_counter": counter, "last_timestamp": 0, "session": None}


def test_tampered_authentication_tag_is_rejected() -> None:
    msg = bytearray(_initiation(5, NOW))
    msg[100:108] = b"\x00" * 8
    assert verify_initiation(bytes(msg), _state(), POLICY)["ok"] is False


def test_timestamp_from_the_future_is_rejected() -> None:
    msg = _initiation(5, NOW + 600_000_000_000)
    assert verify_initiation(msg, _state(), POLICY)["ok"] is False


def test_response_with_non_zero_reserved_field_is_rejected() -> None:
    with pytest.raises(ValueError):
        parse_response(_response(receiver=7, reserved=b"\x00" * 11 + b"\x01"))


def test_response_must_match_the_pending_session() -> None:
    state = _state()
    assert verify_initiation(_initiation(5, NOW, sender=7), state, POLICY)["ok"] is True
    with pytest.raises(ValueError):
        update_session(state, _response(receiver=99))


def test_batch_items_use_their_own_state() -> None:
    items = [
        {"msg": _initiation(5, NOW), "state": _state(), "policy": POLICY},
        {"msg": _initiation(5, NOW), "state": _state(), "policy": POLICY},
    ]
    results = batch_verify(items)
    assert [entry["ok"] for entry in results] == [True, True]