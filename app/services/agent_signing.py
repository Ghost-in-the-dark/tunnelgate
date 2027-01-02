"""Signing of the router agent bundle with the OpenWrt `usign` key format.

The agent self-update bundle used to be protected only by a checksum the panel itself hands
out: a compromised panel could advertise a malicious bundle with its own matching "legit"
checksum. The router now pins a signing public key at install time (the installer header
carries it as `TG_AGENT_PUBKEY`, written to `tunnelgate.main.agent_pubkey`) and demands a
matching Ed25519 signature on every bundle it applies. The key format is OpenWrt usign
(signify-compatible, the format routers already know):

    public key  42 bytes = "Ed" + fingerprint(8) + ed25519 public key(32)
    signature   74 bytes = "Ed" + fingerprint(8) + ed25519 signature(64)
    secret key 104 bytes = "Ed" + "BK" + kdfrounds(u32 LE, 0) + salt(16)
                            + checksum(8) + fingerprint(8) + seed(32) + public key(32)

Key files use the usual usign two-line format: an `untrusted comment:` line and a standard
base64 body. The private key lives in `<data_dir>/agent-signing.key` (mode 0600) and the
public half in `<data_dir>/agent-signing.pub`. The panel signs in pure Python (cryptography
Ed25519), so no usign binary is needed on the panel host - only the router verifies.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from ..config import Settings, get_settings

KEY_FILE = "agent-signing.key"
PUB_FILE = "agent-signing.pub"
ALG = b"Ed"
KEY_STRUCT_SIZE = 104
PUB_STRUCT_SIZE = 42
SIG_STRUCT_SIZE = 74


class AgentSigningError(Exception):
    """The panel has no usable agent-signing key."""


@dataclass(frozen=True)
class KeyPair:
    seed: bytes
    public: bytes
    fingerprint: bytes
    salt: bytes


def _paths(settings: Settings | None = None) -> tuple[Path, Path]:
    s = settings or get_settings()
    base = Path(s.data_dir)
    return base / KEY_FILE, base / PUB_FILE


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _derive_public(seed: bytes) -> bytes:
    private = Ed25519PrivateKey.from_private_bytes(seed)
    return private.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def _pubkey_struct(pub: bytes, fingerprint: bytes) -> bytes:
    return ALG + fingerprint + pub


def _seckey_struct(seed: bytes, pub: bytes, fingerprint: bytes, salt: bytes) -> bytes:
    body = seed + pub
    checksum = hashlib.sha512(body).digest()[:8]
    return ALG + b"BK" + (0).to_bytes(4, "little") + salt + checksum + fingerprint + body


def generate_keypair() -> KeyPair:
    """A fresh usign-format Ed25519 key: random seed, fingerprint, salt."""
    seed = os.urandom(32)
    pub = _derive_public(seed)
    return KeyPair(seed=seed, public=pub, fingerprint=os.urandom(8), salt=os.urandom(16))


def parse_pubkey(text: str) -> bytes:
    """Decode a usign public key file (two lines) or a bare base64 body into 42 bytes."""
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise AgentSigningError("agent signing public key is empty")
    body = lines[1] if len(lines) >= 2 and lines[0].startswith("untrusted comment:") else lines[0]
    try:
        raw = base64.b64decode(body, validate=True)
    except Exception as exc:
        raise AgentSigningError("agent signing public key is not valid base64") from exc
    if len(raw) != PUB_STRUCT_SIZE or raw[:2] != ALG:
        raise AgentSigningError("agent signing public key is not a usign Ed25519 key")
    return raw


def _read_keypair(settings: Settings | None = None) -> KeyPair | None:
    key_path, pub_path = _paths(settings)
    if not key_path.exists() or not pub_path.exists():
        return None
    try:
        key_lines = [ln.strip() for ln in key_path.read_text().splitlines() if ln.strip()]
        raw_key = base64.b64decode(key_lines[1], validate=True)
        raw_pub = parse_pubkey(pub_path.read_text())
    except (OSError, IndexError, ValueError, AgentSigningError) as exc:
        raise AgentSigningError(f"agent signing key is unreadable: {exc}") from exc
    if len(raw_key) != KEY_STRUCT_SIZE or raw_key[:2] != ALG or raw_key[2:4] != b"BK":
        raise AgentSigningError("agent signing private key is not a usign Ed25519 key")
    fingerprint = raw_key[32:40]
    salt = raw_key[8:24]
    seed = raw_key[40:72]
    pub = raw_key[72:104]
    # The stored public half, the seed and the fingerprint must agree: a mismatched pair would
    # sign with one key while the panel advertises another, and every router would reject it.
    if _pubkey_struct(pub, fingerprint) != raw_pub or _derive_public(seed) != pub:
        raise AgentSigningError("agent signing key pair does not match")
    return KeyPair(seed=seed, public=pub, fingerprint=fingerprint, salt=salt)


def _write_keypair(pair: KeyPair, settings: Settings | None = None) -> None:
    key_path, pub_path = _paths(settings)
    key_path.parent.mkdir(parents=True, exist_ok=True)
    fp_hex = pair.fingerprint.hex()
    pub = _pubkey_struct(pair.public, pair.fingerprint)
    sec = _seckey_struct(pair.seed, pair.public, pair.fingerprint, pair.salt)
    old_umask = os.umask(0o077)
    try:
        tmp = key_path.with_name(key_path.name + ".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, f"untrusted comment: private key {fp_hex}\n{_b64(sec)}\n".encode())
        finally:
            os.close(fd)
        os.chmod(tmp, 0o600)
        os.replace(tmp, key_path)
        tmp_pub = pub_path.with_name(pub_path.name + ".tmp")
        fd = os.open(tmp_pub, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(fd, f"untrusted comment: public key {fp_hex}\n{_b64(pub)}\n".encode())
        finally:
            os.close(fd)
        os.chmod(tmp_pub, 0o644)
        os.replace(tmp_pub, pub_path)
    finally:
        os.umask(old_umask)


def load_or_create_keypair(settings: Settings | None = None) -> KeyPair:
    """The deployment agent-signing key, created in data_dir on first use."""
    existing = _read_keypair(settings)
    if existing is not None:
        return existing
    pair = generate_keypair()
    _write_keypair(pair, settings)
    return pair


def existing_public_key(settings: Settings | None = None) -> str | None:
    """The base64 body of the pinned public key, or None when no key was generated yet."""
    try:
        pair = _read_keypair(settings)
    except AgentSigningError:
        return None
    if pair is None:
        return None
    return _b64(_pubkey_struct(pair.public, pair.fingerprint))


def keypair_public_b64(pair: KeyPair) -> str:
    """The base64 body of a given key pair's usign public key (42 bytes)."""
    return _b64(_pubkey_struct(pair.public, pair.fingerprint))


def keypair_sign(pair: KeyPair, message: bytes) -> str:
    """Sign with a given key pair; returns the base64 usign signature struct (74 bytes)."""
    private = Ed25519PrivateKey.from_private_bytes(pair.seed)
    raw_sig = private.sign(message)
    return _b64(ALG + pair.fingerprint + raw_sig)


def public_key_b64(settings: Settings | None = None) -> str:
    """The base64 body of the usign public key (written into the installer header)."""
    pair = load_or_create_keypair(settings)
    return _b64(_pubkey_struct(pair.public, pair.fingerprint))


def public_key_fingerprint(settings: Settings | None = None) -> str:
    return load_or_create_keypair(settings).fingerprint.hex()


def sign(message: bytes, settings: Settings | None = None) -> str:
    """Sign a bundle (or any message); returns the base64 usign signature struct (74 bytes)."""
    pair = load_or_create_keypair(settings)
    return keypair_sign(pair, message)


def verify(message: bytes, signature_b64: str, public_key: str) -> bool:
    """Check a usign-format signature against a usign public key."""
    try:
        pub = parse_pubkey(public_key)
        sig = base64.b64decode(signature_b64, validate=True)
    except Exception:
        return False
    if len(sig) != SIG_STRUCT_SIZE or sig[:2] != ALG:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(pub[10:42]).verify(sig[10:74], message)
    except (InvalidSignature, ValueError):
        return False
    return True
