"""Black-box regression tests for the confirmed vulnerabilities (variant 24).

The same suite runs against both builds:
    TARGET_URL=http://target:5050        -> vulnerable baseline, tests must FAIL
    TARGET_URL=http://target-fixed:5050  -> remediated build,    tests must PASS

All checks are benign: malformed input, a harmless YAML type tag, a tampered
signature on a read-only request and inspection of returned fields.
"""

import base64
import hashlib
import hmac
import os
import re

import pytest
import requests

BASE = os.environ.get("TARGET_URL", "http://target-fixed:5050").rstrip("/")
ADMIN = {"username": "admin", "password": "admin123"}  # synthetic seed account


@pytest.fixture(scope="session")
def token():
    r = requests.post(f"{BASE}/login", json=ADMIN, timeout=10)
    assert r.status_code == 200, f"login failed: {r.status_code}"
    tok = r.headers.get("Authorization")
    assert tok, "no token issued"
    return tok


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# --- CWE-502: insecure deserialization -------------------------------------
def test_yaml_rejects_language_specific_tags():
    """A python/* tag must be refused, not turned into a Python object."""
    doc = b"!!python/tuple [1, 2, 3]\n"
    r = requests.post(
        f"{BASE}/yaml_hammer", files={"file": ("t.yaml", doc)}, timeout=10
    )
    assert r.status_code == 400, (
        f"server accepted a python/* tag (HTTP {r.status_code}); "
        "yaml.load builds arbitrary objects"
    )


def test_yaml_still_parses_plain_data():
    """Functional guard: ordinary YAML keeps working after the fix."""
    r = requests.post(
        f"{BASE}/yaml_hammer",
        files={"file": ("t.yaml", b"a: 1\nb: [x, y]\n")},
        timeout=10,
    )
    assert r.status_code == 200
    assert "x" in r.text and "y" in r.text


# --- CWE-798: hardcoded signing key ----------------------------------------
@pytest.mark.parametrize("known_key", [b"secret", b"am0r3C0mpl3xK3y"])
def test_jwt_not_signed_with_key_from_source(token, known_key):
    header, payload, sig = token.split(".")
    calc = _b64url(
        hmac.new(known_key, f"{header}.{payload}".encode(), hashlib.sha256).digest()
    )
    assert calc != sig, (
        f"token is signed with the key published in source: {known_key!r}"
    )


# --- CWE-347: signature not verified ---------------------------------------
def test_get_customer_rejects_tampered_signature(token):
    bad = token[:-1] + ("A" if token[-1] != "A" else "B")
    r = requests.get(f"{BASE}/get/1", headers={"Authorization": bad}, timeout=10)
    assert r.status_code == 403, f"tampered token accepted (HTTP {r.status_code})"


def test_get_customer_accepts_valid_token(token):
    """Functional guard: legitimate access still works."""
    r = requests.get(f"{BASE}/get/1", headers={"Authorization": token}, timeout=10)
    assert r.status_code == 200


# --- CWE-89: SQL injection --------------------------------------------------
def test_search_quote_does_not_break_sql(token):
    """A single quote must be treated as data, not as SQL syntax."""
    r = requests.post(
        f"{BASE}/search",
        headers={"Authorization": token},
        json={"search": "x'"},
        timeout=10,
    )
    assert r.status_code == 200, f"SQL error path reached (HTTP {r.status_code})"
    assert "OperationalError" not in r.text and "SELECT" not in r.text
    assert r.json() == []


# --- CWE-359: exposure of card numbers -------------------------------------
def test_customer_card_number_is_masked(token):
    r = requests.post(
        f"{BASE}/fetch/customer",
        headers={"Authorization": token},
        json={"id": 1},
        timeout=10,
    )
    assert r.status_code == 200
    ccn = str(r.json().get("cc_num", ""))
    assert not re.fullmatch(r"\d{12,19}", ccn), f"full PAN returned: {ccn}"
    assert re.fullmatch(r"(\*{4}-){3}\d{4}", ccn)
