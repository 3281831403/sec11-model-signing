"""Hidden acceptance tests for sec11-model-signing.

Fixed vectors only: no randomness, no clock, no network.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

_HERE = Path(__file__).resolve()
for _candidate in (
    _HERE.parents[2] / "sec11-model-signing" / "src",
    _HERE.parents[1] / "src",
    _HERE.parent / "src",
):
    if (_candidate / "modelsign" / "__init__.py").is_file():
        sys.path.insert(0, str(_candidate))
        break

import pytest  # noqa: E402

from modelsign import (  # noqa: E402
    PAYLOAD_TYPE,
    STAGES,
    bind_manifest,
    evaluate_policy,
    manifest_digest,
    pae,
    parse_envelope,
    run_publish,
    verify_threshold,
)

D1 = "a" * 64
D2 = "b" * 64
D3 = "c" * 64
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


def test_hidden_pre_authentication_encoding_is_exact():
    payload = b'{"model":"iris"}'
    expected = (
        b"DSSEv1 "
        + str(len(PAYLOAD_TYPE)).encode()
        + b" "
        + PAYLOAD_TYPE.encode()
        + b" "
        + str(len(payload)).encode()
        + b" "
        + payload
    )
    assert pae(PAYLOAD_TYPE, payload) == expected
    assert pae(PAYLOAD_TYPE, b"") == (
        b"DSSEv1 " + str(len(PAYLOAD_TYPE)).encode() + b" " + PAYLOAD_TYPE.encode() + b" 0 "
    )
    assert run_publish(envelope(), KEYS, 120)["state"] == "published"
    upper = envelope(("k1", "k2"))
    upper["signatures"][0]["sig"] = upper["signatures"][0]["sig"].upper()
    with pytest.raises(ValueError):
        parse_envelope(upper)


def test_hidden_duplicate_keys_and_files_are_refused():
    twice = envelope(("k1", "k1"))
    with pytest.raises(ValueError):
        parse_envelope(twice)
    duplicate_file = dict(
        MANIFEST,
        files=[
            {"name": "weights.bin", "sha256": D1},
            {"name": "weights.bin", "sha256": D2},
        ],
    )
    with pytest.raises(ValueError):
        manifest_digest(duplicate_file)
    assert run_publish(envelope(("k1", "k2", "k3")), KEYS, 120)["signers"] == ["k1", "k2", "k3"]


def test_hidden_digest_lines_are_newline_joined_and_sorted():
    expected = hashlib.sha256(
        ("config.json:" + D2 + "\nweights.bin:" + D1).encode("ascii")
    ).hexdigest()
    assert manifest_digest(MANIFEST) == expected
    swapped = dict(MANIFEST, files=list(reversed(MANIFEST["files"])))
    assert manifest_digest(swapped) == expected
    single = dict(MANIFEST, files=[{"name": "weights.bin", "sha256": D1}])
    assert manifest_digest(single) == hashlib.sha256(
        ("weights.bin:" + D1).encode("ascii")
    ).hexdigest()


def test_hidden_threshold_ignores_forgeries_and_requires_two():
    one = envelope(("k1",))
    with pytest.raises(ValueError):
        verify_threshold(bound(one), KEYS)
    assert run_publish(one, KEYS, 120)["stage"] == "threshold"
    forged = envelope(("k1", "k2"))
    forged["signatures"][0]["sig"] = "0" * 64
    with pytest.raises(ValueError):
        verify_threshold(bound(forged), KEYS)
    zero = envelope(("k1", "k2"))
    for row in zero["signatures"]:
        row["sig"] = "0" * 64
    assert run_publish(zero, KEYS, 120)["stage"] == "threshold"
    good = run_publish(envelope(), KEYS, 120)
    assert good["signers"] == ["k1", "k2"] and good["state"] == "published"


def test_hidden_key_lifecycle_is_enforced():
    state = counted()
    assert evaluate_policy(state, KEYS, 499)["state"] == "cleared"
    with pytest.raises(ValueError):
        evaluate_policy(state, KEYS, 500)
    short = counted(envelope(("k1", "k3")))
    assert evaluate_policy(short, KEYS, 200)["state"] == "cleared"
    with pytest.raises(ValueError):
        evaluate_policy(short, KEYS, 201)
    assert run_publish(envelope(("k1", "k3")), KEYS, 120)["stages"] == list(STAGES)
    assert run_publish(envelope(), KEYS, 500)["stage"] == "policy"


def test_hidden_manifest_paths_are_confined():
    for name in ("../weights.bin", "/etc/passwd", "dir\\file.bin", "with space.bin", ".."):
        broken = dict(MANIFEST, files=[{"name": name, "sha256": D1}])
        with pytest.raises(ValueError):
            manifest_digest(broken)
        assert run_publish(envelope(manifest=broken), KEYS, 120)["stage"] == "manifest"
    ok = run_publish(envelope(), KEYS, 120)
    assert ok["files"] == ["config.json", "weights.bin"]


def test_hidden_composite_envelope_never_publishes():
    twice = envelope(("k1", "k1"))
    twice["signatures"][1]["sig"] = "0" * 64
    assert run_publish(twice, KEYS, 120)["stage"] == "parse"
    forged = envelope(("k1", "k2"))
    forged["signatures"][0]["sig"] = "0" * 64
    refused = run_publish(forged, KEYS, 120)
    assert refused["stage"] == "threshold" and refused["signers"] == []
    revoked = run_publish(envelope(), KEYS, 600)
    assert revoked["stage"] == "policy" and revoked["digest"] == ""
    for item in (refused, revoked):
        assert item["files"] == [] and item["state"] == "rejected"


def test_hidden_publish_report_is_complete():
    out = run_publish(envelope(("k3", "k1")), KEYS, 120)
    assert out["signers"] == ["k1", "k3"]
    assert out["model"] == "iris" and out["version"] == 2
    assert out["files"] == ["config.json", "weights.bin"]
    assert out["digest"] == hashlib.sha256(
        ("config.json:" + D2 + chr(10) + "weights.bin:" + D1).encode("ascii")
    ).hexdigest()
    assert out["state"] == "published" and out["stage"] == "publish"
    assert out["stages"] == list(STAGES)
    again = run_publish(envelope(("k1", "k3")), KEYS, 120)
    assert out == again


def test_hidden_reversed_files_and_signatures_agree():
    forward = envelope(("k1", "k2"))
    backward = envelope(("k2", "k1"))
    left = run_publish(forward, KEYS, 120)
    right = run_publish(backward, KEYS, 120)
    assert left == right
    shuffled = dict(MANIFEST, files=list(reversed(MANIFEST["files"])))
    assert run_publish(envelope(manifest=shuffled), KEYS, 120)["digest"] == left["digest"]
    assert left["digest"] == hashlib.sha256(
        ("config.json:" + D2 + chr(10) + "weights.bin:" + D1).encode("ascii")
    ).hexdigest()
    assert parse_envelope(backward)["stages"] == ["parse"]
    assert bind_manifest(parse_envelope(forward))["stages"] == ["parse", "manifest"]


def test_hidden_payload_bytes_must_be_canonical():
    good = envelope()
    spaced = dict(good)
    spaced["payload"] = base64.b64encode(json.dumps(MANIFEST, sort_keys=False).encode()).decode()
    with pytest.raises(ValueError):
        parse_envelope(spaced)
    unordered = dict(good)
    unordered["payload"] = base64.b64encode(
        json.dumps({"version": 2, "model": "iris", "files": MANIFEST["files"]}).encode()
    ).decode()
    with pytest.raises(ValueError):
        parse_envelope(unordered)
    assert parse_envelope(good)["manifest"]["model"] == "iris"
