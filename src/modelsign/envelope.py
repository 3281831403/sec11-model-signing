"""Model artifact signing: DSSE envelopes, manifest digests, threshold policy."""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re

ERROR = "invalid signed model"
STAGES = ("parse", "manifest", "threshold", "policy", "publish")
PAYLOAD_TYPE = "application/vnd.in-toto+json"
THRESHOLD = 2
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
MAX_FILES = 8
MAX_SIGNATURES = 4
MAX_NAME = 128
MAX_MODEL = 64
SIG_LEN = 64
HEX_CHARS = frozenset("0123456789abcdef")
KEYID_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,31}")
B64_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="
)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _unb64(text):
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    if any(char not in B64_CHARS for char in text):
        raise ValueError(ERROR)
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if base64.b64encode(raw).decode("ascii") != text:
        raise ValueError(ERROR)
    return raw


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "digest": "",
        "signers": [],
        "files": [],
    }


def profile(policy=DEFAULT_POLICY):
    """Report the signing budget and the payload type an envelope must use."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "payload_type": PAYLOAD_TYPE,
        "threshold": THRESHOLD,
        "max_files": MAX_FILES,
        "max_signatures": MAX_SIGNATURES,
        "stages": list(STAGES),
    }


def pae(payload_type, payload):
    """Encode the pre authentication encoding that every signature covers."""
    kind = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(kind)).encode("ascii")
        + b" "
        + kind
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def manifest_digest(manifest):
    """Hash the sorted name digest lines of a model manifest."""
    if not isinstance(manifest, dict) or set(manifest) != {"model", "version", "files"}:
        raise ValueError(ERROR)
    _text(manifest["model"], MAX_MODEL)
    version = manifest["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise ValueError(ERROR)
    files = manifest["files"]
    if not isinstance(files, list) or not 1 <= len(files) <= MAX_FILES:
        raise ValueError(ERROR)
    names = set()
    lines = []
    for item in files:
        if not isinstance(item, dict) or set(item) != {"name", "sha256"}:
            raise ValueError(ERROR)
        name = _text(item["name"], MAX_NAME)
        if name in names:
            raise ValueError(ERROR)
        if name.startswith(("/", "\\")) or ".." in name or "\\" in name:
            raise ValueError(ERROR)
        if any(char.isspace() for char in name):
            raise ValueError(ERROR)
        digest = item["sha256"]
        if not isinstance(digest, str) or len(digest) != 64:
            raise ValueError(ERROR)
        if any(char not in HEX_CHARS for char in digest):
            raise ValueError(ERROR)
        names.add(name)
        lines.append(name + ":" + digest)
    lines.sort()
    return hashlib.sha256("\n".join(lines).encode("ascii")).hexdigest()


def parse_envelope(envelope):
    """Read a DSSE envelope without trusting any signature yet."""
    if not isinstance(envelope, dict):
        raise ValueError(ERROR)
    if set(envelope) != {"payloadType", "payload", "signatures"}:
        raise ValueError(ERROR)
    if envelope["payloadType"] != PAYLOAD_TYPE:
        raise ValueError(ERROR)
    payload = _unb64(envelope["payload"])
    try:
        manifest = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(ERROR) from exc
    if not isinstance(manifest, dict):
        raise ValueError(ERROR)
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    if canonical != payload:
        raise ValueError(ERROR)
    signatures = envelope["signatures"]
    if not isinstance(signatures, list) or not 1 <= len(signatures) <= MAX_SIGNATURES:
        raise ValueError(ERROR)
    parsed = []
    keyids = set()
    for item in signatures:
        if not isinstance(item, dict) or set(item) != {"keyid", "sig"}:
            raise ValueError(ERROR)
        keyid = item["keyid"]
        if not isinstance(keyid, str) or not KEYID_PATTERN.fullmatch(keyid):
            raise ValueError(ERROR)
        if keyid in keyids:
            raise ValueError(ERROR)
        keyids.add(keyid)
        signature = item["sig"]
        if not isinstance(signature, str) or len(signature) != SIG_LEN:
            raise ValueError(ERROR)
        if any(char not in HEX_CHARS for char in signature):
            raise ValueError(ERROR)
        parsed.append({"keyid": keyid, "sig": signature})
    state = {
        "state": "parsed",
        "payloadType": PAYLOAD_TYPE,
        "payload": payload,
        "manifest": manifest,
        "signatures": sorted(parsed, key=lambda entry: entry["keyid"]),
    }
    state["stage"] = "parse"
    state["stages"] = list(STAGES[:1])
    return state


def bind_manifest(parsed):
    """Validate the manifest and bind its digest into the pipeline state."""
    if parsed.get("state") != "parsed":
        return parsed
    digest = manifest_digest(parsed["manifest"])
    state = dict(parsed)
    state["digest"] = digest
    state["model"] = parsed["manifest"]["model"]
    state["version"] = parsed["manifest"]["version"]
    state["files"] = sorted(entry["name"] for entry in parsed["manifest"]["files"])
    state["state"] = "bound"
    state["stage"] = "manifest"
    state["stages"] = list(STAGES[:2])
    return state


def verify_threshold(bound, keys):
    """Count distinct signing keys that produced a valid authenticator."""
    if bound.get("state") != "bound":
        return bound
    signers = []
    for entry in bound["signatures"]:
        record = keys.get(entry["keyid"])
        if not isinstance(record, dict) or "secret" not in record:
            continue
        expected = hmac.new(
            bytes(record["secret"]), pae(bound["payloadType"], bound["payload"]), hashlib.sha256
        ).hexdigest()
        if hmac.compare_digest(expected, entry["sig"]):
            signers.append(entry["keyid"])
    distinct = sorted(set(signers))
    if len(distinct) < THRESHOLD:
        raise ValueError(ERROR)
    state = dict(bound)
    state["signers"] = distinct
    state["state"] = "threshold"
    state["stage"] = "threshold"
    state["stages"] = list(STAGES[:3])
    return state


def evaluate_policy(state, keys, now, policy=DEFAULT_POLICY):
    """Judge key revocation, expiry and unknown signers under a policy."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if state.get("state") != "threshold":
        return state
    if not isinstance(now, int) or isinstance(now, bool) or now < 0:
        raise ValueError(ERROR)
    accepted = []
    for keyid in state["signers"]:
        record = keys.get(keyid)
        if not isinstance(record, dict):
            if policy == "strict":
                raise ValueError(ERROR)
            continue
        if now >= record.get("revoked", 1 << 62):
            raise ValueError(ERROR)
        expires = record.get("expires")
        if expires is not None and now > expires:
            raise ValueError(ERROR)
        accepted.append(keyid)
    if len(accepted) < THRESHOLD:
        raise ValueError(ERROR)
    state = dict(state)
    state["signers"] = sorted(accepted)
    state["policy"] = policy
    state["now"] = now
    state["state"] = "cleared"
    state["stage"] = "policy"
    state["stages"] = list(STAGES[:4])
    return state


def run_publish(envelope, keys, now, policy=DEFAULT_POLICY):
    """Walk parse, manifest, threshold, policy and publish over one envelope."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        parsed = parse_envelope(envelope)
    except ValueError:
        return _reject("parse", "malformed_envelope")
    try:
        bound = bind_manifest(parsed)
    except ValueError:
        return _reject("manifest", "malformed_manifest")
    try:
        counted = verify_threshold(bound, keys)
    except ValueError:
        return _reject("threshold", "threshold_not_met")
    try:
        cleared = evaluate_policy(counted, keys, now, policy)
    except ValueError:
        return _reject("policy", "key_policy_denied")
    return {
        "state": "published",
        "stage": "publish",
        "reason": "",
        "stages": list(STAGES),
        "digest": cleared["digest"],
        "signers": list(cleared["signers"]),
        "files": list(cleared["files"]),
        "model": cleared["model"],
        "version": cleared["version"],
        "policy": policy,
    }