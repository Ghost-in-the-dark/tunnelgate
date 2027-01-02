"""Guards for scripts/update.sh.

The updater is the one script that runs as root against a host that is already
serving traffic, so every interesting decision in it is a claim about safety:
the backup happens before any mutation, the live database is never written
before the new code has proved it can start, a release that needs hand work
stops the update instead of half-applying it, and a rollback that worked must
not report itself as a failure. Each of those was a real bug found by running
the script against a live instance, so they are pinned here rather than left to
review.
"""

from __future__ import annotations

import re
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
UPDATE_SH = REPO / "scripts" / "update.sh"
INSTALL_DOC = REPO / "docs" / "INSTALL_SERVER.md"
OPERATIONS_DOC = REPO / "docs" / "OPERATIONS.md"
README = REPO / "README.md"

DOLLAR = chr(36)
EXPAND = DOLLAR + chr(123)


def _text() -> str:
    return UPDATE_SH.read_text()


def _directives(text: str) -> list[str]:
    """Lines that actually execute, so comments may discuss a forbidden thing."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _index_of(text: str, needle: str) -> int:
    position = text.find(needle)
    assert position != -1, f"the updater no longer contains {needle!r}"
    return position


def test_update_script_is_executable_and_parses() -> None:
    assert UPDATE_SH.exists(), "scripts/update.sh is missing"
    assert UPDATE_SH.stat().st_mode & stat.S_IXUSR, "update.sh must be executable"
    result = subprocess.run(
        ["sh", "-n", str(UPDATE_SH)], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert result.returncode == 0, result.stderr
    busybox = subprocess.run(
        ["busybox", "sh", "-n", str(UPDATE_SH)],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    if busybox.returncode != 127:  # busybox is optional on a dev box; CI has it
        assert busybox.returncode == 0, busybox.stderr


def test_update_script_is_posix_and_aborts_on_error() -> None:
    text = _text()
    assert text.startswith("#!/bin/sh"), "the updater must stay POSIX sh for a minimal host"
    assert "set -eu" in text, "an unset variable must abort, not silently expand to empty"
    # bash-only constructs would fail on dash/busybox, which is what a minimal VPS
    # or a router-adjacent jump host actually has. Note that the arithmetic
    # expansion "$((" is POSIX, so only a bare "((" command is a bashism.
    for bashism in ("[[ ", "function ", "pipefail", EXPAND + "!", "\n((", "if (("):
        assert bashism not in text, f"{bashism!r} is not POSIX sh"
    for line in _directives(text):
        assert not re.match(r"\s*local\s", line), f"bash 'local' keyword: {line!r}"


def test_backup_happens_before_the_first_mutation() -> None:
    """A backup taken after the first write records the damage instead of preventing it."""
    text = _text()
    backup = _index_of(text, "backing up")
    for mutation in (
        "installing the Python dependencies",
        "checking the database schema",
        "installing the new code",
        "rsync -a --delete",
    ):
        assert backup < _index_of(text, mutation), f"{mutation!r} runs before the backup"


def test_the_live_database_is_never_checked_in_place() -> None:
    """check-schema calls init-db, which CREATES tables: on the live file that is a write."""
    text = _text()
    assert "TUNNELGATE_DB_URL=sqlite:///" + DOLLAR + "SCHEMA_DB" in text, (
        "the schema check must point at a snapshot of the database"
    )
    assert "TUNNELGATE_DATA_DIR=" + DOLLAR + "SCHEMA_TMP" in text, (
        "the check also needs its own data dir, or init-db writes beside production"
    )
    # The snapshot is taken with .backup (a copied -wal is not a consistent database)
    # and it is handed to the service account, which is who runs the check.
    assert ".backup" in text
    assert (
        'chown -R "' + DOLLAR + "RUN_USER:" + DOLLAR + 'RUN_GROUP" "' + DOLLAR + 'SCHEMA_TMP"'
    ) in text, "mktemp -d is 0700 root; the service account cannot open an un-handed-over snapshot"


def test_the_agent_signing_key_is_backed_up_with_its_private_mode() -> None:
    """Restoring without the key makes the panel mint a new one and every router reject updates."""
    text = _text()
    assert (
        'cp -p "'
        + DOLLAR
        + 'DATA_DIR/agent-signing.key" "'
        + DOLLAR
        + 'BACKUP_DIR/agent-signing.key"'
        in text
    )
    assert 'chmod 0600 "' + DOLLAR + 'BACKUP_DIR/agent-signing.key"' in text
    assert (
        'cp -p "'
        + DOLLAR
        + 'DATA_DIR/agent-signing.pub" "'
        + DOLLAR
        + 'BACKUP_DIR/agent-signing.pub"'
        in text
    )
    # The key copy must happen before the swap, like the other key material.
    key = _index_of(text, "agent-signing.key")
    assert key < _index_of(text, "rsync -a --delete")


def test_a_release_that_needs_hand_work_stops_the_update() -> None:
    text = _text()
    assert "--skip-schema-check" in text, "there must be a documented way past a known-good check"
    assert "ALTER TABLE" in text, "the operator needs the statements, not just a refusal"
    stop = _index_of(text, "the database schema needs hand work first")
    assert stop < _index_of(text, "rsync -a --delete"), "the refusal must precede the swap"


def test_a_failed_check_is_not_reported_as_schema_drift() -> None:
    """A probe that could not run must not tell the operator to write ALTER TABLEs."""
    text = _text()
    assert "the schema check could not run" in text, (
        "distinguish 'the release needs migrations' from 'the check itself broke'"
    )


def test_restart_not_reload_and_a_rollback_that_worked_says_so() -> None:
    text = _text()
    assert "systemctl restart" in text
    assert "systemctl reload" not in text, (
        "uvicorn keeps already-imported modules across a reload: the old code would "
        "keep serving behind a new version number"
    )
    assert "is running again" in text, "a successful rollback must say service is restored"
    assert text.count("wait_for_health") >= 3, (
        "the health wait must be shared by the update path and the rollback path"
    )


def test_the_unit_file_is_never_silently_restored() -> None:
    """An operator may have hardened the unit; a shipped copy must not undo that."""
    text = _text()
    for forbidden in ("install -m 0644 deploy/systemd", "cp deploy/systemd", "cp -f"):
        assert forbidden not in text
    assert "deploy/systemd/" + DOLLAR + "SERVICE.service" in text
    assert "diff " in text, "it must offer the diff instead of overwriting"


def test_cleanup_only_removes_paths_the_script_created() -> None:
    """A bad variable must never become an rm -rf of the install directory."""
    text = _text()
    start = text.index("cleanup() {")
    cleanup = text[start : text.index("trap cleanup EXIT")]
    removals = [line.strip() for line in cleanup.splitlines() if "rm -rf" in line]
    assert removals, "cleanup still removes something"
    for line in removals:
        assert (
            "tunnelgate-update-src." in line
            or ".update-staging" in line
            or "tunnelgate-update-probe." in line
        ), f"unguarded cleanup: {line!r}"
    assert "case " in cleanup, "cleanup must gate each removal on a path pattern"


def test_an_update_from_a_dirty_checkout_is_refused() -> None:
    text = _text()
    assert "An update that silently discards local edits is not an update." in text
    # The staging tree lives inside the install dir, so the dirty check must exclude
    # it or every git-mode update refuses itself.
    assert ":(exclude).update-staging" in text, (
        "the staging dir would fail the dirty check that guards the same tree"
    )


def test_git_operations_survive_root_acting_on_a_service_owned_tree() -> None:
    """Production ownership makes bare git die with 'dubious ownership'."""
    text = _text()
    for line in _directives(text):
        if "git -C" in line and "git_install" not in line:
            raise AssertionError(f"bare 'git -C' ignores safe.directory: {line!r}")
    assert 'git -c "safe.directory=' + DOLLAR + 'INSTALL_DIR"' in text
    assert "git config --global" not in text, (
        "the updater must not rewrite the host's global git config"
    )


def test_prompts_never_read_the_script_from_stdin() -> None:
    """The supported invocation pipes this file into sh; stdin is the program."""
    text = _text()
    assert "curl -fsSL" in text
    reads = [
        line.strip() for line in _directives(text) if re.match(r"\s*(IFS=[^ ]* )?read\b", line)
    ]
    assert reads, "the confirmation prompt is gone"
    for line in reads:
        assert "</dev/tty" in line, f"a prompt reads stdin: {line!r}"
    assert "have_tty()" in text
    assert "[ -t 1 ]" in text, "prompting into a redirected log must not happen"


def test_downloaded_and_staged_trees_are_handed_to_the_service_account() -> None:
    """mktemp -d and a root-owned stage both break a check that runs as the panel."""
    text = _text()
    needle = 'chown -R "' + DOLLAR + "RUN_USER:" + DOLLAR + 'RUN_GROUP"'
    assert text.count(needle) >= 4, (
        "the schema snapshot, the downloaded tree, the stage and the install dir all "
        "need to be readable/writable by the service account"
    )


def test_the_health_check_asks_the_panel_which_version_it_runs() -> None:
    text = _text()
    assert "/api/v1/health" in text
    assert "systemctl is-active" not in text, (
        "a unit whose process dies on its first bind is briefly ACTIVE and then in "
        "auto-restart, so systemd's own verdict is not proof of health"
    )
    # WP-6: the version moved from the health JSON body to the X-TunnelGate-Version header.
    assert "X-TunnelGate-Version" in text
    assert "-D -" in text, "one request must return the headers and body together"
    header_probe = text.index("X-TunnelGate-Version")
    body_fallback = text.index('"version":')
    assert header_probe < body_fallback, (
        "the header must be tried before the legacy body fallback, or a new panel's "
        "response (no version in the body) looks like no answer"
    )


def _probe_version_block() -> str:
    """The real probe_version/wait_for_health functions, run with a stubbed curl."""
    text = _text()
    start = text.index("probe_version() {")
    end = text.index('say "restarting ')
    return text[start:end]


def _probe_version(response: str = "", mode: str = "ok") -> subprocess.CompletedProcess:
    script = (
        "set -eu\n"
        "curl() {\n"
        '    if [ "${CURL_MODE:-ok}" = fail ]; then return 22; fi\n'
        '    printf "%s" "${CURL_RESPONSE:-}"\n'
        "}\n" + _probe_version_block() + "probe_version http://panel.test/api/v1/health\n"
    )
    return subprocess.run(
        ["sh", "-c", script],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        env={"PATH": "/usr/bin:/bin", "CURL_RESPONSE": response, "CURL_MODE": mode},
    )


def test_probe_version_reads_the_version_header() -> None:
    response = (
        "HTTP/1.1 200 OK\r\n"
        "X-TunnelGate-Version: 1.3.2\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"status":"ok","time":"2026-11-17T21:42:34Z"}'
    )
    result = _probe_version(response)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "1.3.2"


def test_probe_version_accepts_a_lowercase_header_name() -> None:
    response = 'HTTP/1.1 200 OK\r\nx-tunnelgate-version: 9.9.9\r\n\r\n{"status":"ok"}'
    result = _probe_version(response)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "9.9.9"


def test_probe_version_prefers_the_header_over_a_body_version() -> None:
    response = (
        "HTTP/1.1 200 OK\r\n"
        "X-TunnelGate-Version: 2.0.0\r\n"
        "\r\n"
        '{"status":"ok","version":"1.0.0","time":"2026-11-17T21:42:34Z"}'
    )
    result = _probe_version(response)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "2.0.0"


def test_probe_version_falls_back_to_the_body_for_an_older_panel() -> None:
    """A rollback to a release that predates the header must not look like a dead panel."""
    response = (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"status":"ok","version":"1.2.0","time":"2026-11-17T21:42:34Z"}'
    )
    result = _probe_version(response)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "1.2.0"


def test_probe_version_returns_nothing_when_the_panel_does_not_answer() -> None:
    result = _probe_version("", mode="fail")
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


def test_check_only_touches_nothing() -> None:
    text = _text()
    assert "--check-only" in text and "--dry-run" in text
    check_only = _index_of(text, "Nothing was changed (--check-only)")
    assert check_only < _index_of(text, "backing up"), (
        "--check-only must report and exit before the backup, i.e. before any write"
    )


def test_bad_arguments_exit_two() -> None:
    """A caller scripting this needs 'you asked something impossible' != 'I stopped safely'."""
    result = subprocess.run(
        ["sh", str(UPDATE_SH), "--nonsense"], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert result.returncode == 2, result.stdout + result.stderr
    assert "unknown argument" in (result.stdout + result.stderr)
    for bad in (["--ref", "bad ref!"], ["--install-dir", "relative/path"]):
        result = subprocess.run(
            ["sh", str(UPDATE_SH), *bad], capture_output=True, text=True, check=False, cwd=REPO
        )
        assert result.returncode == 2, f"{bad} -> {result.returncode}"


def test_help_documents_the_refusals_and_the_rollback() -> None:
    result = subprocess.run(
        ["sh", str(UPDATE_SH), "--help"], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert result.returncode == 0
    help_text = result.stdout
    for expected in ("--check-only", "--skip-schema-check", "--ref", "EXIT CODES", "ROLLBACK"):
        assert expected in help_text, f"--help no longer documents {expected}"


SYSTEMD_UNIT = REPO / "deploy" / "systemd" / "tunnelgate.service"


def _exec_start_block() -> str:
    """The part of update.sh that turns systemd's ExecStart value into a binary path."""
    text = _text()
    start = text.index("# ExecStart= arrives as")
    end = text.index('[ -n "' + DOLLAR + 'EXEC_PATH" ] || die')
    return text[start:end]


def _resolve_exec_path(exec_start: str) -> subprocess.CompletedProcess:
    """Run the real resolution block, with systemd's own rendering as the input."""
    script = (
        "set -eu\nUNIT_FILE=\n" + _exec_start_block() + "\nprintf '%s' \"" + DOLLAR + 'EXEC_PATH"\n'
    )
    return subprocess.run(
        ["sh", "-c", script],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        env={"PATH": "/usr/bin:/bin", "EXEC_START": exec_start},
    )


def test_the_updater_finds_the_virtualenv_when_the_unit_wraps_the_server_in_a_shell() -> None:
    """The shipped unit starts uvicorn through /bin/sh, so path= is /bin/sh.

    deploy/systemd/tunnelgate.service resolves the panel listen address with a
    ${VAR:-default} chain, which systemd does not expand, so it runs the server through
    /bin/sh -c. systemctl then reports ExecStart as "{ path=/bin/sh ; argv[]=/bin/sh -c
    exec /opt/tunnelgate/.venv/bin/uvicorn ... }", and reading path= yields /bin/sh. The
    updater's "does this look like a virtualenv install?" check then refused EVERY install
    of the shipped unit - the update path was broken for the default deployment, and the
    operator only saw "ExecStart does not run from a virtualenv: /bin/sh".
    """
    unit = SYSTEMD_UNIT.read_text()
    exec_lines = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    assert len(exec_lines) == 1, "the unit must keep a single ExecStart="
    command = exec_lines[0][len("ExecStart=") :]
    expected = next(token.strip("'\"") for token in command.split() if "/.venv/bin/" in token)
    # Exactly how systemd renders ExecStart= in "systemctl show -p ExecStart".
    rendered = (
        "{ path=" + command.split(" ", 1)[0] + " ; argv[]=" + command + " ; ignore_errors=no ; }"
    )

    result = _resolve_exec_path(rendered)
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected, (
        "the updater must recover the virtualenv path from the wrapped ExecStart, "
        f"got {result.stdout!r}"
    )
    # The old, path=-only extraction is what produced /bin/sh; it must not be the answer.
    assert result.stdout != "/bin/sh"


def test_the_updater_still_accepts_a_plain_exec_start() -> None:
    """A unit installed by an older release runs its venv binary directly."""
    rendered = (
        "{ path=/opt/tunnelgate/.venv/bin/uvicorn ; "
        "argv[]=/opt/tunnelgate/.venv/bin/uvicorn app.main:app ; ignore_errors=no ; }"
    )
    result = _resolve_exec_path(rendered)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "/opt/tunnelgate/.venv/bin/uvicorn"


def test_the_updater_gives_up_on_something_that_is_not_an_installation() -> None:
    """Unwrapping must not turn "unknown layout" into a wrong path it then rsyncs over."""
    rendered = "{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -m uvicorn app:app ; }"
    result = _resolve_exec_path(rendered)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "/usr/bin/python3", (
        "with no virtualenv anywhere the updater must keep the path it read, so the "
        "existing 'not a virtualenv install' refusal still fires"
    )


def test_docs_point_at_the_update_script() -> None:
    for name, path in (("INSTALL_SERVER.md", INSTALL_DOC), ("OPERATIONS.md", OPERATIONS_DOC)):
        assert "scripts/update.sh" in path.read_text(), f"{name} must document the updater"
    # The tour moved to docs/README.md, but the front page and the tour both show the updater,
    # and whichever one a reader lands on has to name the script it tells them to run.
    assert "scripts/update.sh" in README.read_text()
    assert "scripts/update.sh" in (REPO / "docs" / "README.md").read_text()
