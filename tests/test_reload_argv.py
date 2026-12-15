"""Reload commands are argv, not shell: guard tests for the shell=True removal.

Both reload knobs (TUNNELGATE_PROXY_RELOAD_COMMAND and TUNNELGATE_SSHD_RELOAD_COMMAND) used
to run through /bin/sh. The panel splits them with shlex and executes them directly now, so
shell syntax is literal text. These tests pin the difference: a redirect or a pipe must NOT
be interpreted, while quoted arguments, exit codes and missing binaries still behave sanely.

The sshd half lives in tests/test_keys.py; this file covers proxy.run_command, an end-to-end
ProxyManager sync, and doctor's reload-command check.
"""

from __future__ import annotations

import asyncio
import sys

import pytest

from app.config import Settings
from app.services.proxy import ProxyError, ProxyManager, run_command


# --------------------------------------------------------------------------- run_command argv
def test_run_command_runs_an_executable_with_arguments():
    code, output = asyncio.run(run_command("printf %s hello", 5))
    assert code == 0
    assert output == "hello"


def test_run_command_quotes_become_one_argument_not_a_shell_word_split():
    code, output = asyncio.run(run_command("printf '%s' 'a b'", 5))
    assert code == 0
    assert output == "a b"


def test_run_command_does_not_interpret_redirection(tmp_path):
    """Under shell=True this wrote the stamp; under argv the '>' is an ordinary argument."""
    stamp = tmp_path / "written"
    code, output = asyncio.run(run_command(f"echo hi > {stamp}", 5))
    assert code == 0
    assert not stamp.exists(), "redirection was interpreted by a shell"
    assert ">" in output and str(stamp) in output


def test_run_command_does_not_interpret_a_pipe():
    code, output = asyncio.run(run_command("echo hi | cat", 5))
    assert code == 0
    assert "|" in output


def test_run_command_propagates_a_nonzero_exit_code():
    code, output = asyncio.run(run_command(f"{sys.executable} -c 'import sys; sys.exit(3)'", 5))
    assert code == 3
    assert output == ""


def test_run_command_times_out_and_kills_the_child():
    with pytest.raises(ProxyError, match="timed out"):
        asyncio.run(run_command("sleep 5", 0.2))


def test_run_command_wraps_a_missing_executable():
    with pytest.raises(ProxyError, match="failed to start") as excinfo:
        asyncio.run(run_command("/nonexistent/nginx -s reload", 5))
    assert "/nonexistent/nginx" in str(excinfo.value)


def test_run_command_refuses_bad_quoting_without_running_anything(tmp_path):
    stamp = tmp_path / "written"
    with pytest.raises(ProxyError, match="not a valid command line"):
        asyncio.run(run_command(f"touch {stamp} 'unterminated", 5))
    assert not stamp.exists()


def test_run_command_refuses_an_empty_command():
    for command in ("", "   "):
        with pytest.raises(ProxyError, match="empty"):
            asyncio.run(run_command(command, 5))


# --------------------------------------------------------------------------- manager integration
def test_a_reload_command_with_a_redirect_does_not_write_the_file(db, settings, tmp_path):
    """End to end: a stale 'printf x >> file' reload no longer creates the file.

    The manager treats the command as a plain executable + args; echo exits 0, so last_error
    stays None while the redirect is visible in the captured output only as literal text.
    """
    from tests.test_proxy import _make_router  # reuse the router factory from the proxy tests

    stamp = tmp_path / "reloaded"
    settings.proxy_driver = "nginx"
    settings.proxy_reload_command = f"echo x > {stamp}"
    _make_router(db, settings, slug="edge-one")
    manager = ProxyManager(settings)
    asyncio.run(manager.sync_routes())
    assert not stamp.exists(), "the reload command was run through a shell"
    assert manager.info()["reload_pending"] is False


def test_the_manager_records_a_missing_reload_binary_with_the_command(db, settings):
    from tests.test_proxy import _make_router

    settings.proxy_driver = "nginx"
    settings.proxy_reload_command = "/nonexistent/nginx -s reload"
    _make_router(db, settings, slug="edge-one")
    manager = ProxyManager(settings)
    assert asyncio.run(manager.sync_routes()) is False
    info = manager.info()
    assert info["last_error"] is not None
    assert "reload command failed to start" in info["last_error"]
    assert "/nonexistent/nginx" in info["last_error"]
    assert info["reload_pending"] is True


# --------------------------------------------------------------------------- doctor check
def test_doctor_warns_about_shell_syntax_in_the_reload_command(settings, monkeypatch):
    from app.cli import WARN, Report, _check_proxy

    settings.proxy_driver = "nginx"
    settings.proxy_reload_command = "nginx -t && nginx -s reload"
    monkeypatch.setattr("app.cli.shutil.which", lambda name: f"/usr/bin/{name}")
    report = Report()
    _check_proxy(settings, report)
    # The same check name is used for the OK line and the warning; assert on the warn itself.
    warns = [c for c in report.checks if c.name == "reload command" and c.status == WARN]
    assert warns, report.checks
    assert "NOT interpreted" in warns[0].detail


def test_doctor_fails_a_reload_command_with_bad_quoting(settings, monkeypatch):
    from app.cli import FAIL, Report, _check_proxy

    settings.proxy_driver = "nginx"
    settings.proxy_reload_command = "nginx -s 'unterminated"
    monkeypatch.setattr("app.cli.shutil.which", lambda name: f"/usr/bin/{name}")
    report = Report()
    _check_proxy(settings, report)
    check = next(c for c in report.checks if c.name == "reload command")
    assert check.status == FAIL
    assert "not a valid command line" in check.detail


def test_doctor_accepts_a_plain_argv_reload_command(settings, monkeypatch):
    from app.cli import OK, Report, _check_proxy

    settings.proxy_driver = "nginx"
    settings.proxy_reload_command = "nginx -s reload"
    monkeypatch.setattr("app.cli.shutil.which", lambda name: f"/usr/bin/{name}")
    report = Report()
    _check_proxy(settings, report)
    check = next(c for c in report.checks if c.name == "reload command")
    assert check.status == OK


def test_has_shell_syntax_flags_operators_and_substitutions():
    from app.cli import _has_shell_syntax

    assert _has_shell_syntax(["nginx", "-t", "&&", "nginx", "-s", "reload"])
    assert _has_shell_syntax(["printf", "x", ">", "/tmp/x"])
    assert _has_shell_syntax(["echo", "$(id)"])
    assert _has_shell_syntax(["a", "b;c"])
    assert not _has_shell_syntax(["nginx", "-s", "reload"])


# --------------------------------------------------------------------------- settings surface
def test_the_allow_private_probe_flag_is_a_known_setting():
    assert "agent_probe_allow_private" in Settings.model_fields
    assert Settings.model_fields["agent_probe_allow_private"].default is False
