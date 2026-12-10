"""Source-level regression checks for findings not observable over HTTP.

    APP_SOURCE=/src/target/app/app.py        -> vulnerable baseline, must FAIL
    APP_SOURCE=/src/target-fixed/app/app.py  -> remediated build,    must PASS
"""
import os
import re
from pathlib import Path

import pytest

SRC = Path(os.environ.get("APP_SOURCE", "/src/target-fixed/app/app.py")).read_text()


# --- CWE-916: weak password hashing ----------------------------------------
def test_no_md5_for_passwords():
    assert "hashlib.md5(" not in SRC, "MD5 is used for password hashing"


def test_passwords_hashed_with_kdf():
    assert "generate_password_hash" in SRC and "check_password_hash" in SRC


def test_login_does_not_compare_plaintext_password():
    assert not re.search(r"filter_by\([^)]*password\s*=", SRC), \
        "login looks up the user by plaintext password"


# --- CWE-798: secrets in source --------------------------------------------
@pytest.mark.parametrize("literal", ["'secret'", "am0r3C0mpl3xK3y", "F12Zr47j"])
def test_no_hardcoded_secret_literals(literal):
    assert literal not in SRC, f"hardcoded secret literal in source: {literal}"
