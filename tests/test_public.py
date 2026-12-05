"""Public smoke tests for signed model artifacts."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from modelsign import (
    PAYLOAD_TYPE,
    STAGES,
    bind_manifest,
    evaluate_policy,
    manifest_digest,
    pae,
    parse_envelope,
    profile,
    run_publish,
    verify_threshold,
)

D1 = "a" * 64
D2 = "b" * 64
KEYS = {
    "k1": {"secret": b"model-signing-secret-one", "revoked": 500, "expires": 2000},
    "k2": {"secret": b"model-signing-secret-two", "revoked": 600, "expires": 3000},
    "k3": {"secret": b"model-signing-secret-three", "revoked": 700, "expires": 200},
}
MANIFEST = {
    "model": "iris",
    "version": 2,
    "files": [
        {"name": "weights.bin", "sha256": D1},
        {"name": "config.json", "sha256": D2},
    ],
}


def dsse(kind, payload):
    encoded = kind.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(encoded)).encode()
        + b" "
        + encoded
        + b" "
        + str(len(payload)).encode()
        + b" "
        + payload
    )


def canonical(manifest=None):
    value = MANIFEST if manifest is None else manifest
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def envelope(signers=("k1", "k2"), manifest=None, keys=KEYS):
    payload = canonical(manifest)
    rows = []
    for keyid in signers:
        secret = keys.get(keyid, {}).get("secret", b"unknown-secret")
        digest = hmac.new(secret, dsse(PAYLOAD_TYPE, payload), hashlib.sha256)
        rows.append({"keyid": keyid, "sig": digest.hexdigest()})
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": rows,
    }


def bound(value=None):
    return bind_manifest(parse_envelope(envelope() if value is None else value))


def counted(value=None):
    return verify_threshold(bound(value), KEYS)


def test_profile_and_pre_authentication_encoding():
    front = profile()
    assert front["payload_type"] == PAYLOAD_TYPE
    assert front["threshold"] == 2 and front["max_files"] == 8
    assert front["stages"] == list(STAGES)
    payload = b"{}"
    expected = (
        b"DSSEv1 "
        + str(len(PAYLOAD_TYPE)).encode()
        + b" "
        + PAYLOAD_TYPE.encode()
        + b" "
        + b"2"
        + b" "
        + payload
    )
    assert pae(PAYLOAD_TYPE, payload) == expected
    with pytest.raises(ValueError):
        profile("loose")


def test_envelope_shape_and_signature_form():
    good = envelope()
    with pytest.raises(ValueError):
        parse_envelope(dict(good, payloadType="application/json"))
    spaced = dict(good)
    spaced["payload"] = base64.b64encode(
        json.dumps(MANIFEST, sort_keys=False).encode()
    ).decode()
    with pytest.raises(ValueError):
        parse_envelope(spaced)
    twice = dict(good)
    twice["signatures"] = [good["signatures"][0], dict(good["signatures"][0])]
    with pytest.raises(ValueError):
        parse_envelope(twice)
    upper = dict(good)
    upper["signatures"] = [dict(good["signatures"][0], sig=good["signatures"][0]["sig"].upper())]
    with pytest.raises(ValueError):
        parse_envelope(upper)
    assert parse_envelope(good)["state"] == "parsed"


def test_manifest_digest_is_sorted_and_guarded():
    digest = manifest_digest(MANIFEST)
    assert len(digest) == 64
    swapped = dict(MANIFEST, files=list(reversed(MANIFEST["files"])))
    assert manifest_digest(swapped) == digest
    twice = dict(
        MANIFEST,
        files=[
            {"name": "weights.bin", "sha256": D1},
            {"name": "weights.bin", "sha256": D2},
        ],
    )
    with pytest.raises(ValueError):
        manifest_digest(twice)
    for name in ("../weights.bin", "/etc/passwd", "dir\\file.bin", "with space.bin"):
        broken = dict(MANIFEST, files=[{"name": name, "sha256": D1}])
        with pytest.raises(ValueError):
            manifest_digest(broken)


def test_threshold_counts_only_valid_distinct_keys():
    assert counted()["signers"] == ["k1", "k2"]
    with pytest.raises(ValueError):
        verify_threshold(bound(envelope(("k1",))), KEYS)
    forged = envelope(("k1", "k2"))
    forged["signatures"][1]["sig"] = "0" * 64
    with pytest.raises(ValueError):
        verify_threshold(bound(forged), KEYS)
    unknown = envelope(("k1", "k9"))
    with pytest.raises(ValueError):
        verify_threshold(bound(unknown), KEYS)


def test_policy_checks_revocation_and_expiry():
    with pytest.raises(ValueError):
        evaluate_policy(counted(), KEYS, 500)
    short = counted(envelope(("k1", "k3")))
    with pytest.raises(ValueError):
        evaluate_policy(short, KEYS, 201)
    assert evaluate_policy(short, KEYS, 200)["state"] == "cleared"
    assert run_publish(envelope(), KEYS, 120)["stages"] == list(STAGES)
