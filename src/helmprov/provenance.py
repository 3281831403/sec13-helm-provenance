"""Chart provenance review: archive seal, detached signatures, key trust."""

from __future__ import annotations

import hashlib
import hmac
import json

ERROR = "invalid chart provenance"
STAGES = ("parse", "seal", "sign", "trust", "verdict")
API_VERSIONS = ("v1", "v2")
TRUST = ("verified", "unverified", "expired")
THRESHOLD = 2
MAX_FILES = 12
MAX_DEPS = 8
MAX_SIGS = 4
MAX_KEYS = 8
MAX_NAME = 40
MAX_PATH = 96
MAX_VERSION = 16
HEX = frozenset("0123456789abcdef")
CHART_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _int(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _name(value, limit=MAX_NAME):
    text = _text(value, limit)
    if any(char not in CHART_CHARS for char in text):
        raise ValueError(ERROR)
    if text.startswith("-") or text.endswith("-") or "--" in text:
        raise ValueError(ERROR)
    return text


def _release(value, limit=MAX_VERSION):
    text = _text(value, limit)
    parts = text.split(".")
    if len(parts) != 3:
        raise ValueError(ERROR)
    for part in parts:
        if not part.isdigit() or len(part) > 3:
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
    return text


def _version(text):
    return tuple(int(part) for part in text.split("."))


def _path(value):
    text = _text(value, MAX_PATH)
    if text.startswith(("/", "\\")) or "\\" in text or ".." in text:
        raise ValueError(ERROR)
    return text


def _archive_name(name, version):
    return _text("%s-%s.tgz" % (name, version), MAX_PATH)


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "seal": "",
        "version": "",
        "signers": [],
        "owners": [],
        "publisher": "",
        "count": 0,
    }


def profile():
    """Report the provenance vocabulary and the archive budgets."""
    return {
        "stages": list(STAGES),
        "api_versions": list(API_VERSIONS),
        "trust": list(TRUST),
        "threshold": THRESHOLD,
        "max_files": MAX_FILES,
        "max_deps": MAX_DEPS,
        "max_sigs": MAX_SIGS,
        "max_keys": MAX_KEYS,
    }


def canonical_seal(entries):
    """Serialize an archive listing into the exact bytes a seal covers."""
    lines = [
        "%s  %s" % (_hex(item["sha256"], 64), _path(item["path"])) for item in entries
    ]
    lines.sort(key=lambda line: line.split("  ", 1)[1])
    return "\n".join(lines).encode("ascii")


def _parse_deps(raw):
    if not isinstance(raw, list) or len(raw) > MAX_DEPS:
        raise ValueError(ERROR)
    deps = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"name", "version", "repository", "digest"}:
            raise ValueError(ERROR)
        deps.append(
            {
                "name": _name(item["name"]),
                "version": _release(item["version"]),
                "repository": _text(item["repository"], MAX_PATH),
                "digest": _hex(item["digest"], 64),
            }
        )
    names = [item["name"] for item in deps]
    if len(set(names)) != len(names):
        raise ValueError(ERROR)
    if names != sorted(names):
        raise ValueError(ERROR)
    return sorted(deps, key=lambda item: item["name"])


def _parse_sigs(raw):
    if not isinstance(raw, list) or not 1 <= len(raw) <= MAX_SIGS:
        raise ValueError(ERROR)
    out = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"keyid", "sig", "signer"}:
            raise ValueError(ERROR)
        out.append(
            {
                "keyid": _hex(item["keyid"], 32),
                "sig": _hex(item["sig"], 64),
                "signer": _text(item["signer"], MAX_NAME),
            }
        )
    return out


def parse_provenance(document):
    """Validate one provenance block and normalize its dependency order."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"provenance", "signatures"}:
        raise ValueError(ERROR)
    body = document["provenance"]
    if not isinstance(body, dict):
        raise ValueError(ERROR)
    if set(body) != {"chart", "files", "dependencies"}:
        raise ValueError(ERROR)
    chart = body["chart"]
    if not isinstance(chart, dict):
        raise ValueError(ERROR)
    if set(chart) != {"name", "version", "apiVersion", "appVersion"}:
        raise ValueError(ERROR)
    name = _name(chart["name"])
    version = _release(chart["version"])
    if chart["apiVersion"] not in API_VERSIONS:
        raise ValueError(ERROR)
    app = _text(chart["appVersion"], MAX_VERSION)
    files = body["files"]
    if not isinstance(files, dict) or len(files) != 1:
        raise ValueError(ERROR)
    archive = _archive_name(name, version)
    if set(files) != {archive}:
        raise ValueError(ERROR)
    digest = _hex(files[archive], 64)
    deps = _parse_deps(body["dependencies"])
    signatures = _parse_sigs(document["signatures"])
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "chart": {
            "name": name,
            "version": version,
            "apiVersion": chart["apiVersion"],
            "appVersion": app,
        },
        "archive": archive,
        "digest": digest,
        "dependencies": deps,
        "signatures": signatures,
    }


def seal_archive(parsed, archive):
    """Seal a chart archive listing and compare it with the declared digest."""
    if parsed.get("state") != "parsed":
        return parsed
    if not isinstance(archive, list) or not 1 <= len(archive) <= MAX_FILES:
        raise ValueError(ERROR)
    entries = []
    paths = []
    for item in archive:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) != {"path", "sha256", "size"}:
            raise ValueError(ERROR)
        path = _path(item["path"])
        if path in paths:
            raise ValueError(ERROR)
        paths.append(path)
        entries.append(
            {
                "path": path,
                "sha256": _hex(item["sha256"], 64),
                "size": _int(item["size"], 0, 10**9),
            }
        )
    prefix = parsed["chart"]["name"] + "/"
    for entry in entries:
        if not entry["path"].startswith(prefix):
            raise ValueError(ERROR)
        if not entry["path"][len(prefix):]:
            raise ValueError(ERROR)
    digest = hashlib.sha256(canonical_seal(entries)).hexdigest()
    if not parsed["digest"] or digest != parsed["digest"]:
        raise ValueError(ERROR)
    state = dict(parsed)
    state["state"] = "sealed"
    state["stage"] = "seal"
    state["stages"] = list(STAGES[:2])
    state["seal"] = digest
    state["count"] = len(entries)
    return state


def _payload(state):
    return json.dumps(
        {
            "archive": state["archive"],
            "chart": state["chart"]["name"],
            "digest": state["seal"],
            "version": state["chart"]["version"],
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def verify_signatures(sealed, keyring):
    """Check every detached signature and count distinct signers."""
    if sealed.get("state") != "sealed":
        return sealed
    if not isinstance(keyring, dict) or not 1 <= len(keyring) <= MAX_KEYS:
        raise ValueError(ERROR)
    keys = {}
    for keyid, value in keyring.items():
        if _hex(keyid, 32) != keyid:
            raise ValueError(ERROR)
        if not isinstance(value, dict):
            raise ValueError(ERROR)
        if set(value) != {"public", "owner", "trust"}:
            raise ValueError(ERROR)
        if value["trust"] not in TRUST:
            raise ValueError(ERROR)
        keys[keyid] = {
            "public": _text(value["public"], 64),
            "owner": _name(value["owner"]),
            "trust": value["trust"],
        }
    payload = _payload(sealed)
    seen = []
    for item in sealed["signatures"]:
        keyid = item["keyid"]
        if keyid in seen:
            raise ValueError(ERROR)
        if keyid not in keys:
            raise ValueError(ERROR)
        expected = hmac.new(
            keys[keyid]["public"].encode("ascii"), payload, hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(expected, item["sig"]):
            raise ValueError(ERROR)
        seen.append(keyid)
    if len(seen) < THRESHOLD:
        raise ValueError(ERROR)
    state = dict(sealed)
    state["state"] = "verified"
    state["stage"] = "sign"
    state["stages"] = list(STAGES[:3])
    state["keyring"] = keys
    state["signers"] = sorted(seen)
    return state


def judge_keys(verified, owners):
    """Judge key owners and trust levels for every counted signature."""
    if verified.get("state") != "verified":
        return verified
    if not isinstance(owners, (list, tuple)) or not 1 <= len(owners) <= MAX_KEYS:
        raise ValueError(ERROR)
    allowed = [_name(item) for item in owners]
    if not allowed:
        raise ValueError(ERROR)
    publisher = allowed[0]
    for keyid in verified["signers"]:
        entry = verified["keyring"][keyid]
        if entry["owner"] not in allowed:
            raise ValueError(ERROR)
        if entry["trust"] != "verified":
            raise ValueError(ERROR)
    from_publisher = [
        keyid for keyid in verified["signers"] if verified["keyring"][keyid]["owner"] == publisher
    ]
    if not from_publisher:
        raise ValueError(ERROR)
    state = dict(verified)
    state["state"] = "judged"
    state["stage"] = "trust"
    state["stages"] = list(STAGES[:4])
    state["owners"] = allowed
    state["publisher"] = publisher
    state["publisher_signer"] = from_publisher[0]
    return state


def run_provenance(document, archive, keyring, owners, min_version="0.0.0"):
    """Drive parse, seal, sign, trust and verdict over one provenance block."""
    if not isinstance(min_version, str):
        raise ValueError(ERROR)
    floor = _version(_release(min_version))
    try:
        parsed = parse_provenance(document)
    except ValueError:
        return _reject("parse", "malformed_provenance")
    try:
        sealed = seal_archive(parsed, archive)
    except ValueError:
        return _reject("seal", "archive_seal")
    try:
        verified = verify_signatures(sealed, keyring)
    except ValueError:
        return _reject("sign", "signature_denied")
    try:
        judged = judge_keys(verified, owners)
    except ValueError:
        return _reject("trust", "trust_denied")
    if judged["chart"]["apiVersion"] != "v2":
        return _reject("verdict", "chart_api")
    if _version(judged["chart"]["version"]) < floor:
        return _reject("verdict", "version_floor")
    return {
        "state": "released",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "seal": judged["seal"],
        "version": judged["chart"]["version"],
        "archive": judged["archive"],
        "count": judged["count"],
        "signers": list(judged["signers"]),
        "owners": list(judged["owners"]),
        "publisher": judged["publisher"],
        "publisher_signer": judged["publisher_signer"],
        "dependencies": [item["name"] for item in judged["dependencies"]],
    }
