"""Public acceptance tests for chart provenance review."""

from __future__ import annotations

import hashlib
import hmac
import json

import pytest

from helmprov import (
    STAGES,
    canonical_seal,
    judge_keys,
    parse_provenance,
    profile,
    run_provenance,
    seal_archive,
    verify_signatures,
)

NAME = "demo-chart"
VERSION = "1.9.0"
ARCHIVE = NAME + "-" + VERSION + ".tgz"
D1 = "a" * 64
D2 = "b" * 64
D3 = "c" * 64
ENTRIES = [
    {"path": NAME + "/values.yaml", "sha256": D1, "size": 120},
    {"path": NAME + "/Chart.yaml", "sha256": D2, "size": 80},
]
KEY_A = "1" * 32
KEY_B = "2" * 32
OWNERS = ["release-team", "security-team"]
KEYRING = {
    KEY_A: {"public": "pub-release", "owner": "release-team", "trust": "verified"},
    KEY_B: {"public": "pub-security", "owner": "security-team", "trust": "verified"},
}


def listing(entries):
    return "\n".join(
        "%s  %s" % (item["sha256"], item["path"])
        for item in sorted(entries, key=lambda entry: entry["path"])
    ).encode("ascii")


def seal_of(entries):
    return hashlib.sha256(listing(entries)).hexdigest()


def payload(name, version, archive, digest):
    return json.dumps(
        {"archive": archive, "chart": name, "digest": digest, "version": version},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")


def sign(public, name, version, archive, digest):
    return hmac.new(public.encode("ascii"), payload(name, version, archive, digest), hashlib.sha256).hexdigest()


def dep(name, digest=D3):
    return {"name": name, "version": "7.0.1", "repository": "https://charts.example.test", "digest": digest}


def provenance(entries=None, deps=None, version=VERSION, api="v2", digest=None):
    entries = ENTRIES if entries is None else entries
    body = {
        "chart": {"name": NAME, "version": version, "apiVersion": api, "appVersion": "2.4.1"},
        "files": {NAME + "-" + version + ".tgz": seal_of(entries) if digest is None else digest},
        "dependencies": list(deps or []),
    }
    return body


def document(entries=None, deps=None, version=VERSION, api="v2", digest=None, signers=(KEY_A, KEY_B), sigs=None):
    entries = ENTRIES if entries is None else entries
    archive = NAME + "-" + version + ".tgz"
    final = seal_of(entries) if digest is None else digest
    if sigs is None:
        sigs = []
        for keyid in signers:
            public = KEYRING[keyid]["public"]
            sigs.append(
                {
                    "keyid": keyid,
                    "sig": sign(public, NAME, version, archive, final),
                    "signer": KEYRING[keyid]["owner"],
                }
            )
    return {"provenance": provenance(entries, deps, version, api, digest), "signatures": sigs}


def test_profile_and_canonical_listing():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["api_versions"] == ["v1", "v2"]
    assert front["threshold"] == 2 and front["max_files"] == 12
    assert canonical_seal(ENTRIES) == listing(ENTRIES)
    assert canonical_seal(list(reversed(ENTRIES))) == canonical_seal(ENTRIES)
    assert canonical_seal([{"path": NAME + "/Chart.yaml", "sha256": D2, "size": 80}]) == (
        D2 + "  " + NAME + "/Chart.yaml"
    ).encode("ascii")
    with pytest.raises(ValueError):
        canonical_seal([{"path": "/abs.yaml", "sha256": D2, "size": 1}])


def test_provenance_shape_and_chart_versions():
    assert parse_provenance(document())["state"] == "parsed"
    assert parse_provenance(document(version="1.10.0"))["chart"]["version"] == "1.10.0"

    with pytest.raises(ValueError):
        parse_provenance(document(version="1.02.3"))

    with pytest.raises(ValueError):
        parse_provenance(document(api="v3"))

    with pytest.raises(ValueError):
        parse_provenance(document(deps=[dep("zeta"), dep("alpha")]))

    with pytest.raises(ValueError):
        parse_provenance(document(deps=[dep("redis"), dep("redis")]))

    broken = document()
    broken["provenance"]["files"] = {"other-1.9.0.tgz": seal_of(ENTRIES)}
    with pytest.raises(ValueError):
        parse_provenance(broken)

    with pytest.raises(ValueError):
        parse_provenance(document(deps=[dep("Redis")]))


def test_archive_seal_prefix_and_digest():
    sealed = seal_archive(parse_provenance(document()), ENTRIES)
    assert sealed["state"] == "sealed" and sealed["stages"] == list(STAGES[:2])
    assert sealed["seal"] == seal_of(ENTRIES) and sealed["count"] == 2

    outside = [{"path": NAME + "x/values.yaml", "sha256": D1, "size": 120}]
    with pytest.raises(ValueError):
        seal_archive(parse_provenance(document(entries=outside)), outside)

    tampered = document(digest="9" * 64)
    with pytest.raises(ValueError):
        seal_archive(parse_provenance(tampered), ENTRIES)

    doubled = [ENTRIES[0], ENTRIES[0]]
    with pytest.raises(ValueError):
        seal_archive(parse_provenance(document(entries=doubled)), doubled)

    with pytest.raises(ValueError):
        seal_archive(parse_provenance(document()), [])


def test_signatures_threshold_and_material():
    sealed = seal_archive(parse_provenance(document()), ENTRIES)
    verified = verify_signatures(sealed, KEYRING)
    assert verified["state"] == "verified" and verified["stages"] == list(STAGES[:3])
    assert verified["signers"] == sorted([KEY_A, KEY_B])

    good = document()
    cut = dict(good["signatures"][1])
    cut["sig"] = cut["sig"][:32] + "0" * 32
    with pytest.raises(ValueError):
        verify_signatures(seal_archive(parse_provenance(document(sigs=[good["signatures"][0], cut])), ENTRIES), KEYRING)

    twice = [good["signatures"][0], dict(good["signatures"][0])]
    with pytest.raises(ValueError):
        verify_signatures(seal_archive(parse_provenance(document(sigs=twice)), ENTRIES), KEYRING)

    with pytest.raises(ValueError):
        verify_signatures(seal_archive(parse_provenance(document(signers=(KEY_A,))), ENTRIES), KEYRING)

    stranger = dict(good["signatures"][1], keyid="3" * 32)
    with pytest.raises(ValueError):
        verify_signatures(
            seal_archive(parse_provenance(document(sigs=[good["signatures"][0], stranger])), ENTRIES),
            KEYRING,
        )


def test_trust_judgement_and_release_verdict():
    verified = verify_signatures(seal_archive(parse_provenance(document()), ENTRIES), KEYRING)
    judged = judge_keys(verified, OWNERS)
    assert judged["state"] == "judged" and judged["stages"] == list(STAGES[:4])
    assert judged["publisher"] == "release-team" and judged["publisher_signer"] == sorted([KEY_A, KEY_B])[0]

    lapsed = dict(KEYRING)
    lapsed[KEY_B] = dict(KEYRING[KEY_B], trust="expired")
    with pytest.raises(ValueError):
        judge_keys(verify_signatures(seal_archive(parse_provenance(document()), ENTRIES), lapsed), OWNERS)

    outsider = dict(KEYRING)
    outsider[KEY_B] = dict(KEYRING[KEY_B], owner="other-team")
    with pytest.raises(ValueError):
        judge_keys(verify_signatures(seal_archive(parse_provenance(document()), ENTRIES), outsider), OWNERS)

    security = dict(KEYRING)
    security[KEY_A] = dict(KEYRING[KEY_A], owner="security-team")
    with pytest.raises(ValueError):
        judge_keys(verify_signatures(seal_archive(parse_provenance(document()), ENTRIES), security), OWNERS)

    out = run_provenance(document(), ENTRIES, KEYRING, OWNERS, min_version="1.9.0")
    assert out["state"] == "released" and out["stages"] == list(STAGES)
    assert out["seal"] == seal_of(ENTRIES) and out["signers"] == sorted([KEY_A, KEY_B])

    newer = run_provenance(document(version="1.10.0"), ENTRIES, KEYRING, OWNERS, min_version="1.9.0")
    assert newer["state"] == "released" and newer["version"] == "1.10.0"

    old = run_provenance(document(version="1.2.0"), ENTRIES, KEYRING, OWNERS, min_version="1.9.0")
    assert old["state"] == "rejected" and old["stage"] == "verdict"
    assert old["stages"] == list(STAGES) and old["signers"] == []

    legacy = run_provenance(document(api="v1"), ENTRIES, KEYRING, OWNERS, min_version="1.0.0")
    assert legacy["state"] == "rejected" and legacy["stage"] == "verdict"
