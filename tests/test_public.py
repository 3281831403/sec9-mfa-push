"""Public smoke tests for push approval."""

from __future__ import annotations

import pytest

from pushauth import (
    BLOB_LEN,
    STAGES,
    decode_challenge,
    encode_challenge,
    issue,
    policy,
    render_code,
    respond,
    verify_code,
)

SEED = bytes(range(32))


def raw_challenge(ident=b"chal0001", device=b"phone001", code=10, expires=1000,
                  attempts=3, digits=2):
    return (
        ident
        + device
        + code.to_bytes(2, "big")
        + expires.to_bytes(4, "big")
        + bytes([attempts, digits])
    )


def off_by_one(challenge):
    width = policy(challenge["profile"])["digits"]
    return str((int(challenge["code"]) + 1) % (10 ** width)).zfill(width)


def test_policy_reports_digits_attempts_and_lifetime() -> None:
    standard = policy()
    assert (standard["digits"], standard["attempts"], standard["ttl"]) == (2, 3, 120)
    assert standard["blob_len"] == 24
    sensitive = policy("sensitive")
    assert (sensitive["digits"], sensitive["attempts"], sensitive["ttl"]) == (3, 2, 60)
    with pytest.raises(ValueError):
        policy("strict")


def test_challenge_bytes_are_exact_and_bounded() -> None:
    challenge = issue(SEED, now=1000)
    blob = encode_challenge(challenge)
    assert len(blob) == BLOB_LEN
    decoded = decode_challenge(blob)
    assert decoded["code"] == challenge["code"]
    assert decoded["device"] == challenge["device"]
    assert decoded["expires"] == challenge["expires"]
    assert decoded["profile"] == "standard"
    assert encode_challenge(decoded) == blob
    with pytest.raises(ValueError):
        encode_challenge(dict(challenge, code=10 ** policy()["digits"]))
    with pytest.raises(ValueError):
        decode_challenge(raw_challenge(code=100, digits=2))
    with pytest.raises(ValueError):
        decode_challenge(blob[:-1])


def test_issue_is_deterministic_and_codes_render_with_leading_zeros() -> None:
    first = issue(SEED, now=1000)
    assert first == issue(SEED, now=1000)
    assert first["state"] == "pending"
    assert first["expires"] == 1000 + policy()["ttl"]
    assert first["attempts"] == policy()["attempts"]
    assert len(first["id"]) == 8
    assert render_code(dict(first, code=7)) == "07"
    assert render_code(dict(first, code=0)) == "00"
    assert len(render_code(first)) == policy()["digits"]
    sensitive = issue(SEED, profile="sensitive", now=0)
    assert sensitive["code"] < 1000
    assert len(render_code(sensitive)) == 3


def test_a_correct_answer_approves_the_challenge_once() -> None:
    challenge = issue(SEED, now=1000)
    answer = {"device": challenge["device"], "code": render_code(challenge)}
    done = respond(challenge, answer, now=1100)
    assert done["state"] == "approved"
    assert done["stage"] == "settle"
    assert done["stages"] == list(STAGES)
    assert done["matched"] is True
    assert done["challenge"]["state"] == "approved"
    assert done["attempts_left"] == challenge["attempts"]
    assert verify_code(dict(challenge, code=7), "07") is True
    assert verify_code(dict(challenge, code=7), "7") is False
    again = respond(done["challenge"], answer, now=1150)
    assert again["state"] == "rejected"
    assert again["stage"] == "parse"
    assert again["reason"] == "challenge_closed"
    assert again["challenge"] is None


def test_refusals_stop_at_their_stage_and_leave_no_challenge() -> None:
    challenge = issue(SEED, now=1000)
    answer = {"device": challenge["device"], "code": render_code(challenge)}
    expired = respond(challenge, answer, now=int(challenge["expires"]))
    assert expired["stage"] == "window"
    assert expired["reason"] == "expired"
    assert expired["stages"] == ["parse", "device", "window"]
    assert expired["challenge"] is None
    assert expired["attempts_left"] is None
    foreign = respond(challenge, dict(answer, device="phone"), now=1100)
    assert foreign["stage"] == "device"
    assert foreign["reason"] == "device_mismatch"
    assert foreign["challenge"] is None
    wrong = respond(
        challenge, {"device": challenge["device"], "code": off_by_one(challenge)}, now=1100
    )
    assert wrong["stage"] == "match"
    assert wrong["reason"] == "code_mismatch"
    assert wrong["attempts_left"] == 2
    assert wrong["challenge"]["attempts"] == 2
    locked = respond(
        dict(challenge, attempts=1),
        {"device": challenge["device"], "code": off_by_one(challenge)},
        now=1100,
    )
    assert locked["reason"] == "locked_out"
    assert locked["challenge"]["state"] == "locked"