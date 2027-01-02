"""Unit tests for the credential helpers in app/security.py.

These exist because the accepted wire shapes were measured on real devices, not assumed: the
Basic-auth cases below are the exact payloads stock OpenWrt's uclient-fetch sends.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
from pathlib import Path

import pytest

from app.security import (
    MIN_PASSWORD_LENGTH,
    SCRYPT_MAX_N,
    SCRYPT_MAX_R,
    SCRYPT_N,
    SCRYPT_R,
    WWW_AUTHENTICATE_BASIC,
    basic_auth_username,
    hash_password,
    password_problem,
    password_needs_rehash,
    rehash_password,
    verify_password,
)


def _scrypt_hash(password: str, n: int, r: int = 8, p: int = 1) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode(), salt=salt, n=n, r=r, p=p, maxmem=128 * r * (n + p + 2) + 1024 * 1024
    )
    return f"scrypt${n}${r}${p}${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def _basic(payload: str) -> str:
    return "Basic " + base64.b64encode(payload.encode()).decode()


# ------------------------------------------------------------------- payload shapes
def test_colon_less_payload_is_the_username():
    """The shape uclient-fetch actually sends: base64(TOKEN), no colon.

    Measured on OpenWrt 19.07.10/22.03.7/23.05.5/24.10.1 for both the URL-userinfo retry and
    --user=TOKEN --password=''. Rejecting it made every stock device fail with 401 forever.
    """
    assert basic_auth_username(_basic("tok123")) == "tok123"


def test_trailing_colon_is_the_same_username():
    """base64("TOKEN:") and base64("TOKEN") are the same credential, empty password."""
    assert basic_auth_username(_basic("tok123:")) == "tok123"


def test_password_half_is_ignored():
    assert basic_auth_username(_basic("tok123:tunnelgate")) == "tok123"


def test_token_needing_base64_characters_survives_the_round_trip():
    """URL-safe tokens can contain characters base64 has to encode; none may be mangled."""
    token = "ab+/=cd-_XYZ.0123"
    assert basic_auth_username(_basic(token)) == token
    assert basic_auth_username(_basic(f"{token}:")) == token


def test_surrounding_whitespace_in_the_username_is_trimmed():
    assert basic_auth_username(_basic("  tok123  ")) == "tok123"


# ------------------------------------------------------------------- rejections
@pytest.mark.parametrize("payload", ["", ":", ":pass", "   "])
def test_an_empty_username_is_not_a_token(payload):
    """A device that authenticated as nobody must not authenticate as anybody."""
    assert basic_auth_username(_basic(payload)) is None


@pytest.mark.parametrize(
    "header",
    [
        None,
        "",
        "Bearer abc",
        "Digest username=admin",
        "Basic",
        "Basic ",
        "basic",
        "Basic !!!not-base64",
        "Basic bm9jb2xvbg",  # no padding
    ],
)
def test_a_header_that_is_not_basic_auth_is_simply_absent(header):
    """These run before authentication, so a raise here would be a public 500."""
    assert basic_auth_username(header) is None


def test_base64_containing_invalid_utf8_is_rejected():
    """base64 that decodes to bytes which are not UTF-8 must not become a credential."""
    header = "Basic " + base64.b64encode(b"\xff\xfe\x00").decode()
    assert basic_auth_username(header) is None


def test_the_challenge_is_the_one_uclient_fetch_needs():
    assert WWW_AUTHENTICATE_BASIC == 'Basic realm="tunnelgate"'


# ------------------------------------------------------------------- password policy
# WP-3: the minimum is 12 characters plus a few cheap guesses that were previously accepted:
# the username itself, a single character class, and the top of every credential-stuffing list.
# Only creation and change run this - existing hashes must keep logging in.
def test_minimum_password_length_is_twelve():
    assert MIN_PASSWORD_LENGTH == 12


@pytest.mark.parametrize(
    "password",
    [
        "short",
        "eleven-char",  # 11 characters, one short of the bound
        "12345678901234",  # digits only
        "abcdefghijklmno",  # letters only
        "!!!!!!!!!!!!!!!",  # symbols only
        "  strong-pass-123  ",  # leading/trailing whitespace
        "password1234",  # common, mixed case handled by the test below
        "tunnelgate123",  # product name plus digits
    ],
)
def test_weak_passwords_are_rejected(password):
    assert password_problem(password) is not None


def test_a_password_that_is_the_username_is_rejected_case_insensitively():
    assert password_problem("bobby-tables", username="bobby-tables") == (
        "password must not be your username"
    )
    assert password_problem("Bobby-Tables", username="bobby-tables") == (
        "password must not be your username"
    )
    assert password_problem("bobby-tables", username="someone-else") is None


def test_common_password_list_is_checked_case_insensitively():
    assert password_problem("Password1234") == (
        "password is too common; choose something less guessable"
    )
    assert password_problem("TUNNELGATE123") == (
        "password is too common; choose something less guessable"
    )


@pytest.mark.parametrize(
    "password",
    [
        "a1b2c3d4e5f6",  # exactly 12, letters + digits
        "correct-horse-battery",  # letters + symbols
        "Str0ng-Passw0rd!2026",
        "admin-t3st-pass",  # the fixture admin password must stay valid
        "fresh-admin-pass",  # used by test_auth's password-change test
    ],
)
def test_strong_passwords_are_accepted(password):
    assert password_problem(password) is None


def test_the_length_error_names_the_new_bound():
    assert password_problem("eleven-char") == "password must be at least 12 characters"


def test_docs_state_the_twelve_character_bound():
    repo = Path(__file__).resolve().parent.parent
    cli = (repo / "docs" / "CLI.md").read_text()
    security = (repo / "docs" / "SECURITY.md").read_text()
    assert "MIN_PASSWORD_LENGTH` (12) characters" in cli
    assert "at least 12 characters" in cli
    assert "Minimum 12 characters" in security
    for text in (cli, security):
        assert "at least 8 characters" not in text
        assert "Minimum 8 characters" not in text


# ------------------------------------------------------------------- API bounds
def test_create_user_api_enforces_the_policy(admin_client):
    # Pydantic rejects the 11-character minimum with 422 before the handler runs.
    short = admin_client.post(
        "/api/v1/users",
        json={"username": "short-pw-user", "password": "eleven-char", "role": "viewer"},
    )
    assert short.status_code == 422
    # The other rules are handler checks: 400 validation_error with the reason.
    digits = admin_client.post(
        "/api/v1/users",
        json={"username": "digits-user", "password": "123456789012", "role": "viewer"},
    )
    assert digits.status_code == 400
    assert digits.json()["error"]["code"] == "validation_error"
    same = admin_client.post(
        "/api/v1/users",
        json={"username": "twelve-chars", "password": "twelve-chars", "role": "viewer"},
    )
    assert same.status_code == 400
    assert same.json()["error"]["code"] == "validation_error"
    common = admin_client.post(
        "/api/v1/users",
        json={"username": "common-user", "password": "password1234", "role": "viewer"},
    )
    assert common.status_code == 400
    # Exactly 12 characters with two classes is accepted, and the new account can log in.
    ok = admin_client.post(
        "/api/v1/users",
        json={"username": "new-user", "password": "a1b2c3d4e5f6", "role": "viewer"},
    )
    assert ok.status_code == 201, ok.text
    assert ok.json()["username"] == "new-user"


def test_update_user_api_enforces_the_policy(admin_client):
    created = admin_client.post(
        "/api/v1/users",
        json={"username": "patch-user", "password": "a1b2c3d4e5f6", "role": "viewer"},
    )
    assert created.status_code == 201, created.text
    user_id = created.json()["id"]
    short = admin_client.patch(f"/api/v1/users/{user_id}", json={"password": "eleven-char"})
    assert short.status_code == 422
    weak = admin_client.patch(f"/api/v1/users/{user_id}", json={"password": "123456789012"})
    assert weak.status_code == 400
    assert weak.json()["error"]["code"] == "validation_error"


def test_change_password_api_enforces_the_policy(admin_client):
    from tests.conftest import ADMIN_PASSWORD

    short = admin_client.post(
        "/api/auth/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "eleven-char"},
    )
    assert short.status_code == 422
    weak = admin_client.post(
        "/api/auth/password",
        json={"current_password": ADMIN_PASSWORD, "new_password": "123456789012"},
    )
    assert weak.status_code == 400
    assert weak.json()["error"]["code"] == "validation_error"


def test_a_legacy_short_hash_still_logs_in(client, make_user):
    """The policy applies to new passwords; it is never run on the login path."""
    make_user("legacy-user", role="viewer", password="short")
    r = client.post("/api/auth/login", json={"username": "legacy-user", "password": "short"})
    # The policy is not run on the login path: the password is accepted and the response asks
    # for a second factor (enrolment) rather than refusing the short password.
    assert r.status_code == 200, r.text
    assert r.json()["mfa_enrolment_required"] is True
    assert "csrf_token" not in r.json()


def test_the_ceiling_rejects_a_hash_that_asks_for_too_much_memory_or_cpu():
    """A corrupted or attacker-written row must not make one verification huge."""
    # The ceiling sits just above the current policy, not at the "anything goes" bound.
    assert SCRYPT_MAX_N <= 2**17 and SCRYPT_MAX_R <= 16
    # Rejected before a single scrypt byte is computed, so these shapes are cheap to write.
    salt = base64.b64encode(b"0123456789abcdef").decode()
    digest = base64.b64encode(b"d" * 32).decode()
    assert verify_password("pw", f"scrypt${SCRYPT_MAX_N * 2}$1$1${salt}${digest}") is False
    assert verify_password("pw", f"scrypt$16384${SCRYPT_MAX_R * 2}$1${salt}${digest}") is False
    assert verify_password("pw", f"scrypt$16384$8${SCRYPT_MAX_N}$1${salt}${digest}") is False
    # A legacy n=2**14 hash and the current policy hash still verify.
    assert verify_password("pw", _scrypt_hash("pw", n=2**14, r=8, p=1)) is True
    assert verify_password("pw", hash_password("pw")) is True


def test_rehash_only_upgrades_weaker_stored_hashes():
    legacy = _scrypt_hash("pw", n=2**14, r=8, p=1)
    assert password_needs_rehash(legacy) is True
    fresh = hash_password("pw")
    assert password_needs_rehash(fresh) is False
    assert rehash_password("pw", fresh) is None
    upgraded = rehash_password("pw", legacy)
    assert upgraded is not None
    assert upgraded.split("$")[1:4] == [str(SCRYPT_N), str(SCRYPT_R), "1"]
    assert verify_password("pw", upgraded) is True
    assert password_needs_rehash("") is True


def test_a_legacy_password_hash_is_upgraded_on_successful_login(client, make_user, db):
    """Old 2^14 hashes must not stay at the old cost for an account that never changes it."""
    from app.models import User

    user_id = make_user("legacy-upgrade", role="viewer", password="x")
    legacy = _scrypt_hash("legacy-upgrade-pass", n=2**14, r=8, p=1)
    row = db.query(User).filter_by(id=user_id).one()
    row.password_hash = legacy
    db.commit()

    r = client.post(
        "/api/auth/login",
        json={"username": "legacy-upgrade", "password": "legacy-upgrade-pass"},
    )
    # No MFA enrolled yet: the password step answers with an enrolment challenge, still a
    # successful password verification and enough to upgrade the stored hash.
    assert r.status_code == 200, r.text
    db.expire_all()
    stored = db.query(User).filter_by(id=user_id).one().password_hash
    assert stored != legacy
    assert stored.split("$")[1] == str(SCRYPT_N)
    assert verify_password("legacy-upgrade-pass", stored) is True
