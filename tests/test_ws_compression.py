"""The console WebSocket must never negotiate per-message compression.

Keystrokes typed at a console password or PIN prompt travel through the same WebSocket as the
terminal output, and a compressed stream leaks the plaintext it carries (the CRIME/BREACH class
of oracle). uvicorn enables the websockets extension by default; the fix is the launcher flag
--ws-per-message-deflate False in every launcher the repo ships. These tests read the launchers
directly because the app cannot see the protocol handshake.
"""

from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _read(relative: str) -> str:
    return (REPO / relative).read_text()


def test_every_uvicorn_launcher_disables_websocket_compression() -> None:
    launchers = {
        "deploy/systemd/tunnelgate.service": None,
        "deploy/docker/entrypoint.sh": None,
        "scripts/dev.sh": None,
    }
    for launcher in launchers:
        text = _read(launcher)
        assert "--ws-per-message-deflate False" in text, (
            f"{launcher} starts uvicorn without --ws-per-message-deflate False; the console "
            "WebSocket would offer permessage-deflate and compress typed passwords"
        )


def test_no_launcher_starts_uvicorn_without_the_flag() -> None:
    checked = 0
    for launcher in (
        "deploy/systemd/tunnelgate.service",
        "deploy/docker/entrypoint.sh",
        "scripts/dev.sh",
    ):
        lines = _read(launcher).splitlines()
        for number, line in enumerate(lines):
            if line.lstrip().startswith("#") or "uvicorn" not in line:
                continue
            # Only an actual exec of uvicorn counts; an echo naming it does not.
            if "exec " not in line:
                continue
            # A launcher may wrap the command over continuation lines, so look at the
            # command block (the line and its backslash continuations), not just one line.
            block = [line]
            index = number
            while lines[index].rstrip().endswith("\\") and index + 1 < len(lines):
                index += 1
                block.append(lines[index])
            command = " ".join(block)
            if "--ws-per-message-deflate False" not in command:
                raise AssertionError(
                    f"{launcher}:{number + 1} starts uvicorn without --ws-per-message-deflate False"
                )
            checked += 1
    assert checked >= 3


def test_nginx_gzip_stays_for_http_only() -> None:
    # gzip on for HTML/JSON responses is unrelated to WebSocket frames and must stay.
    text = _read("deploy/nginx/tunnelgate.conf")
    assert "gzip on;" in text
    assert "gzip_types" in text
