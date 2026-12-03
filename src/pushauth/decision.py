"""Push approval with number matching, device binding and attempt limits.

A challenge blob is laid out as

    id (8 ascii) | device (8 ascii) | code (2, big endian) | expires (4, big
    endian) | attempts (1) | digits (1)

The digits byte selects the profile: two digits for the standard profile and
three for the sensitive one, so the code must stay below ten to that power.
A response walks parse, device, window, match and settle.  Parse refuses a
challenge that is already closed, device requires the whole identifier, window
is half open at the expiry second, a wrong code spends one attempt and locks at
zero, and only a full pass settles as approved.  A refusal before the match
stage hands back neither a challenge nor an attempt count.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid push challenge"

PROFILES = {
    "standard": {"digits": 2, "attempts": 3, "ttl": 120},
    "sensitive": {"digits": 3, "attempts": 2, "ttl": 60},
}
DEFAULT_PROFILE = "standard"
STAGES = ("parse", "device", "window", "match", "settle")
MAX_TIME = 0xFFFFFFFF
BLOB_LEN = 24


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _profile(name):
    if name not in PROFILES:
        raise ValueError(ERROR)
    return PROFILES[name]


def _profile_for_digits(digits):
    for name, entry in PROFILES.items():
        if entry["digits"] == digits:
            return name
    raise ValueError(ERROR)


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason, challenge=None):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage) + 1])
    result["challenge"] = challenge
    result["attempts_left"] = None if challenge is None else int(challenge["attempts"])
    return result


def policy(profile=DEFAULT_PROFILE):
    """Report the digit count, attempt budget and lifetime of a profile."""
    entry = _profile(profile)
    return {
        "profile": profile,
        "digits": entry["digits"],
        "attempts": entry["attempts"],
        "ttl": entry["ttl"],
        "blob_len": BLOB_LEN,
    }


def encode_challenge(challenge):
    """Write a challenge blob, refusing codes wider than the profile."""
    profile = str(challenge["profile"])
    entry = _profile(profile)
    ident = _pad(str(challenge["id"]).encode("ascii"), 8)
    device = _pad(str(challenge["device"]).encode("ascii"), 8)
    code = int(challenge["code"])
    expires = int(challenge["expires"])
    attempts = int(challenge["attempts"])
    if not 0 <= code < 10 ** entry["digits"]:
        raise ValueError(ERROR)
    if not 0 <= attempts <= 9 or not 0 <= expires <= MAX_TIME:
        raise ValueError(ERROR)
    return (
        ident
        + device
        + code.to_bytes(2, "big")
        + expires.to_bytes(4, "big")
        + bytes([attempts, entry["digits"]])
    )


def decode_challenge(blob):
    """Read a challenge blob, bounding the code by the stored digit count."""
    data = bytes(blob)
    if len(data) != BLOB_LEN:
        raise ValueError(ERROR)
    digits = data[23]
    profile = _profile_for_digits(digits)
    entry = PROFILES[profile]
    code = int.from_bytes(data[16:18], "big")
    if code >= 10 ** entry["digits"]:
        raise ValueError(ERROR)
    attempts = data[22]
    if attempts > 9:
        raise ValueError(ERROR)
    return {
        "profile": profile,
        "id": _unpad(data[0:8]),
        "device": _unpad(data[8:16]),
        "code": code,
        "expires": int.from_bytes(data[18:22], "big"),
        "attempts": attempts,
        "state": "pending",
    }


def issue(seed, device="phone001", profile=DEFAULT_PROFILE, now=0):
    """Derive one pending challenge from a 32 byte seed."""
    entry = _profile(profile)
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    stream = _digest(b"pushauth-challenge", raw)
    return {
        "profile": profile,
        "id": stream.hex()[:8],
        "device": device,
        "code": int.from_bytes(stream[8:10], "big") % (10 ** entry["digits"]),
        "expires": int(now) + entry["ttl"],
        "attempts": entry["attempts"],
        "state": "pending",
    }


def render_code(challenge):
    """Show the code with leading zeros up to the profile width."""
    entry = _profile(str(challenge["profile"]))
    return str(int(challenge["code"])).zfill(entry["digits"])


def verify_code(challenge, text):
    """Compare a typed code against the rendered one, width included."""
    return str(text) == render_code(challenge)


def respond(challenge, answer, now):
    """Walk parse, device, window, match and settle against one answer."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "challenge": None,
        "attempts_left": None,
        "matched": False,
    }
    if not isinstance(challenge, dict) or challenge.get("state") != "pending":
        return _fail(result, "parse", "challenge_closed")
    try:
        profile = _profile(str(challenge["profile"]))
        device = str(answer["device"])
        text = str(answer["code"])
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_challenge")
    if str(challenge["device"]) != device:
        return _fail(result, "device", "device_mismatch")
    if int(now) >= int(challenge["expires"]):
        return _fail(result, "window", "expired")
    if int(challenge["attempts"]) <= 0:
        locked = dict(challenge)
        locked["attempts"] = 0
        locked["state"] = "locked"
        return _fail(result, "match", "locked_out", challenge=locked)
    if not verify_code(challenge, text):
        left = int(challenge["attempts"]) - 1
        spent = dict(challenge)
        spent["attempts"] = max(left, 0)
        if left <= 0:
            spent["state"] = "locked"
            return _fail(result, "match", "locked_out", challenge=spent)
        return _fail(result, "match", "code_mismatch", challenge=spent)
    closed = dict(challenge)
    closed["state"] = "approved"
    result["state"] = "approved"
    result["stage"] = "settle"
    result["stages"] = list(STAGES)
    result["challenge"] = closed
    result["attempts_left"] = int(challenge["attempts"])
    result["matched"] = True
    return result