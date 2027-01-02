"""Agent-bundle signing: usign Ed25519 key files, signatures, and persistence in data_dir."""

from __future__ import annotations

import base64
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from app.services import agent_signing


def test_public_key_is_a_42_byte_usign_struct() -> None:
    pair = agent_signing.generate_keypair()
    raw = base64.b64decode(agent_signing.keypair_public_b64(pair), validate=True)
    assert len(raw) == 42
    assert raw[:2] == b"Ed"
    assert raw[10:] == pair.public
    assert raw[2:10] == pair.fingerprint


def test_signatures_are_74_byte_usign_structs() -> None:
    pair = agent_signing.generate_keypair()
    sig = agent_signing.keypair_sign(pair, b"bundle bytes")
    raw = base64.b64decode(sig, validate=True)
    assert len(raw) == 74
    assert raw[:2] == b"Ed"
    assert raw[2:10] == pair.fingerprint


def test_verify_round_trip_and_tamper_detection() -> None:
    pair = agent_signing.generate_keypair()
    pub = agent_signing.keypair_public_b64(pair)
    sig = agent_signing.keypair_sign(pair, b"bundle bytes")
    assert agent_signing.verify(b"bundle bytes", sig, pub) is True
    assert agent_signing.verify(b"other bytes", sig, pub) is False
    assert (
        agent_signing.verify(
            b"bundle bytes", sig, agent_signing.keypair_public_b64(agent_signing.generate_keypair())
        )
        is False
    )


def test_verify_rejects_garbage() -> None:
    pair = agent_signing.generate_keypair()
    pub = agent_signing.keypair_public_b64(pair)
    sig = agent_signing.keypair_sign(pair, b"x")
    assert agent_signing.verify(b"x", "not base64!!", pub) is False
    assert agent_signing.verify(b"x", sig, "not base64!!") is False
    assert agent_signing.verify(b"x", base64.b64encode(b"Ed" + b"\0" * 72).decode(), pub) is False


def test_parse_pubkey_accepts_a_two_line_file() -> None:
    pair = agent_signing.generate_keypair()
    body = agent_signing.keypair_public_b64(pair)
    text = f"untrusted comment: public key\n{body}\n"
    assert agent_signing.parse_pubkey(text) == base64.b64decode(body)


def test_key_is_persisted_in_data_dir_with_private_permissions(settings) -> None:
    key_path = settings.data_dir / agent_signing.KEY_FILE
    pub_path = settings.data_dir / agent_signing.PUB_FILE
    assert not key_path.exists()
    assert agent_signing.existing_public_key(settings) is None
    pair = agent_signing.load_or_create_keypair(settings)
    assert key_path.exists()
    assert pub_path.exists()
    assert key_path.stat().st_mode & 0o777 == 0o600
    assert pub_path.stat().st_mode & 0o777 == 0o644
    # The same key comes back on every later call.
    assert agent_signing.load_or_create_keypair(settings) == pair
    assert agent_signing.existing_public_key(settings) == agent_signing.keypair_public_b64(pair)
    sig = agent_signing.sign(b"payload", settings)
    assert agent_signing.verify(b"payload", sig, agent_signing.public_key_b64(settings))


def test_a_corrupt_key_file_is_an_error_not_a_silent_new_key(settings) -> None:
    agent_signing.load_or_create_keypair(settings)
    key_path = settings.data_dir / agent_signing.KEY_FILE
    key_path.write_text("untrusted comment: private key\nAAAA\n")
    with pytest.raises(agent_signing.AgentSigningError):
        agent_signing.load_or_create_keypair(settings)
    assert agent_signing.existing_public_key(settings) is None


@pytest.mark.parametrize("binary", ["usign", "signify-openbsd", "signify"])
def test_external_verifier_accepts_the_signature(binary: str) -> None:
    real = shutil.which(binary)
    if real is None:
        pytest.skip(f"no {binary} on this host")
    pair = agent_signing.generate_keypair()
    tail = agent_signing.keypair_sign(pair, b"signed bundle")
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        (base / "msg").write_bytes(b"signed bundle")
        (base / "pub").write_text(
            f"untrusted comment: public key\n{agent_signing.keypair_public_b64(pair)}\n"
        )
        (base / "sig").write_text(f"untrusted comment: signed by key\n{tail}\n")
        result = subprocess.run(
            [
                real,
                "-V",
                "-q",
                "-m",
                str(base / "msg"),
                "-p",
                str(base / "pub"),
                "-x",
                str(base / "sig"),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr


def test_generated_key_signs_a_bundle_that_the_panel_verifies(settings) -> None:
    """The full path: sign() and public_key_b64() come from the same persisted pair."""
    data = b"deterministic tar.gz bytes"
    sig = agent_signing.sign(data, settings)
    pub = agent_signing.public_key_b64(settings)
    assert agent_signing.verify(data, sig, pub)
