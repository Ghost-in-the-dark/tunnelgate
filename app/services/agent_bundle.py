"""The router agent files the panel ships to installed routers.

The router agent is embedded in the panel repository (`agent/`). When the panel ships a newer
agent version, installed routers learn about it from the heartbeat `desired` payload and pull
a deterministic tar.gz bundle from `POST /api/v1/routers/{id}/agent-update`, authenticated
with the same router API token as the heartbeat. The agent verifies the archive checksum and
each file checksum before atomically replacing its own scripts, and never restarts the tunnel.

Why a tarball rather than JSON: `json.sh` is a busybox-awk parser that reads a file character
by character, so shipping ~30 KB of scripts inside JSON would be needlessly slow. Busybox tar
and gzip are present on every supported OpenWrt release (18.06 through 24.10 measured);
base64 is not present on 18.06, so no base64 encoding is used. The archive is built with fixed
metadata and gzip mtime=0, so the same tree always yields the same bytes and checksum.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
AGENT_DIR = REPO_ROOT / "agent"

_VERSION_RE = re.compile(r'^CLIENT_VERSION="(?P<version>[^"]+)"', re.MULTILINE)

# Archive member name -> source file in the repository. Keep this list tight: the agent
# refuses to extract an archive that mentions anything else, which also blocks path traversal.
AGENT_MEMBERS: dict[str, Path] = {
    "json.sh": AGENT_DIR / "lib" / "json.sh",
    "ssh-loop": AGENT_DIR / "lib" / "ssh-loop.sh",
    "tunnelgate-heartbeat": AGENT_DIR / "lib" / "heartbeat.sh",
    "tunnelgate-uninstall": AGENT_DIR / "uninstall.sh",
    "tunnelgate.init": AGENT_DIR / "tunnelgate.init",
}


class AgentBundleError(Exception):
    """The panel cannot build an agent bundle (missing tree or unreadable version)."""


@dataclass(frozen=True)
class AgentBundle:
    version: str
    sha256: str
    data: bytes


def agent_version() -> str:
    """The agent version shipped in this tree, read from `agent/install.sh`."""
    installer = AGENT_DIR / "install.sh"
    try:
        text = installer.read_text(encoding="utf-8")
    except OSError as exc:
        raise AgentBundleError(f"agent installer is missing: {installer}") from exc
    match = _VERSION_RE.search(text)
    if not match:
        raise AgentBundleError(f"agent installer has no CLIENT_VERSION: {installer}")
    return match.group("version")


def shipped_agent_version() -> str | None:
    """Agent version, or None when this deployment has no agent tree (e.g. old image)."""
    try:
        return agent_version()
    except AgentBundleError:
        return None


def _bundle_files(version: str) -> dict[str, bytes]:
    files: dict[str, bytes] = {"VERSION": (version + "\n").encode()}
    for name, path in AGENT_MEMBERS.items():
        try:
            files[name] = path.read_bytes()
        except OSError as exc:
            raise AgentBundleError(f"agent file is missing: {path}") from exc
    # SHA256SUMS covers VERSION and every script; the archive file itself is covered by the
    # sha256 the panel puts in desired.agent_update.sha256 (and the agent checks both).
    lines = [f"{hashlib.sha256(files[name]).hexdigest()}  {name}\n" for name in sorted(files)]
    files["SHA256SUMS"] = "".join(lines).encode()
    return files


def build_agent_bundle() -> AgentBundle:
    """Build the deterministic tar.gz bundle the agent self-update endpoint serves."""
    version = agent_version()
    files = _bundle_files(version)
    tar_buffer = io.BytesIO()
    with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
        for name in sorted(files):
            payload = files[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(payload)
            info.mtime = 0
            info.mode = 0o644 if name in ("VERSION", "SHA256SUMS") else 0o755
            info.uid = 0
            info.gid = 0
            info.uname = ""
            info.gname = ""
            archive.addfile(info, io.BytesIO(payload))
    data = gzip.compress(tar_buffer.getvalue(), mtime=0)
    return AgentBundle(version=version, sha256=hashlib.sha256(data).hexdigest(), data=data)


def _version_key(value: str) -> tuple[int, ...] | None:
    try:
        return tuple(int(part) for part in value.split("."))
    except ValueError:
        return None


def needs_update(reported: str | None, shipped: str | None = None) -> bool:
    """True when an installed router reports an agent older than the panel ships.

    A router that has never sent a heartbeat has no version yet (it may even be running an
    agent predating the "client_version" field); treating that as an update would promise a
    self-update that old code cannot perform, so it is left alone until it reports one.
    """
    if reported is None or reported == "":
        return False
    if shipped is None:
        shipped = shipped_agent_version()
    if shipped is None:
        return False
    reported_key = _version_key(reported)
    shipped_key = _version_key(shipped)
    if reported_key is not None and shipped_key is not None:
        return reported_key < shipped_key
    return reported != shipped
