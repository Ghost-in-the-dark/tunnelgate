"""Guards for scripts/quick-install.sh.

That script exists for one deployment shape: TLS is terminated by the operator's own
reverse proxy, so this host speaks plain HTTP on one port and the installer must stop
before any certificate work. These tests pin the decisions that shape makes, because
every one of them is a security or availability claim that a later edit could quietly
undo.
"""

from __future__ import annotations

import re
import shlex
import stat
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
QUICK_SH = REPO / "scripts" / "quick-install.sh"
BEHIND_PROXY_CONF = REPO / "deploy" / "nginx" / "tunnelgate-behind-proxy.conf"
GATEWAY_CONF = REPO / "deploy" / "nginx" / "tunnelgate-gateway-behind-proxy.conf"
TLS_CONF = REPO / "deploy" / "nginx" / "tunnelgate.conf"


def _text() -> str:
    return QUICK_SH.read_text()


def _directives(text: str) -> list[str]:
    """Lines that actually execute, so comments may discuss a forbidden thing."""
    return [line for line in text.splitlines() if not line.lstrip().startswith("#")]


def _ufw_lines() -> list[str]:
    return [line.strip() for line in _directives(_text()) if line.strip().startswith("ufw ")]


def _render_routes_include(layout: str, *, routes: str = "/etc/nginx/tunnelgate/routes.conf"):
    """Run the installer's own include rewriter over the shipped panel vhost.

    The two layouts differ in ONE line of that file, and getting it wrong is invisible:
    in the separate layout an include left in the panel vhost puts every /<slug>/ back on
    the panel's origin, which parses, serves, and quietly undoes the security fix. So the
    test drives the real function out of the script rather than grepping for a comment.
    """
    text = _text()
    start = text.index("render_routes_include() {")
    end = text.index("\n}\n", start) + len("\n}\n")
    function = text[start:end]
    script = f"""
set -eu
{function}
ROUTER_LAYOUT={layout}
GATEWAY_HOST=gate.example.com
GATEWAY_VHOST_AVAILABLE=/etc/nginx/sites-available/tunnelgate-gateway.conf
ROUTES={routes}
render_routes_include < deploy/nginx/tunnelgate-behind-proxy.conf
"""
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=False, cwd=REPO
    )


def _render_edge_proxy(template: Path, edge_proxy: str):
    """Run the installer's own realip rewriter over a shipped vhost template."""
    text = _text()
    start = text.index("render_edge_proxy() {")
    end = text.index("\n}\n", start) + len("\n}\n")
    function = text[start:end]
    script = f"""
set -eu
{function}
EDGE_PROXY={shlex.quote(edge_proxy)}
render_edge_proxy < {shlex.quote(str(template))}
"""
    return subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=False, cwd=REPO
    )


def test_edge_proxy_renders_realip_lines_into_both_vhosts() -> None:
    """--edge-proxy turns the marker into set_real_ip_from + the recursive XFF walk."""
    for template in (BEHIND_PROXY_CONF, GATEWAY_CONF):
        result = _render_edge_proxy(template, "192.0.2.10")
        assert result.returncode == 0, result.stderr
        text = result.stdout
        assert "#@@EDGE_PROXY_REALIP@@" not in text
        directives = _directives(text)
        assert "    set_real_ip_from 192.0.2.10;" in directives, template.name
        assert "    real_ip_header X-Forwarded-For;" in directives, template.name
        assert "    real_ip_recursive on;" in directives, template.name
        server = text.index("server {")
        assert (
            server
            < text.index("set_real_ip_from 192.0.2.10;")
            < text.index("client_max_body_size")
        )
        assert "server_name" in text[: text.index("set_real_ip_from 192.0.2.10;")]


def test_edge_proxy_accepts_a_list_of_addresses() -> None:
    result = _render_edge_proxy(BEHIND_PROXY_CONF, "192.0.2.10,10.0.0.0/8")
    assert result.returncode == 0, result.stderr
    directives = _directives(result.stdout)
    assert "    set_real_ip_from 192.0.2.10;" in directives
    assert "    set_real_ip_from 10.0.0.0/8;" in directives
    assert directives.count("    real_ip_header X-Forwarded-For;") == 1
    assert directives.count("    real_ip_recursive on;") == 1


def test_without_edge_proxy_the_marker_becomes_a_comment_not_a_directive() -> None:
    result = _render_edge_proxy(BEHIND_PROXY_CONF, "")
    assert result.returncode == 0, result.stderr
    directives = _directives(result.stdout)
    assert not any("set_real_ip_from" in line for line in directives)
    assert not any("real_ip_header" in line for line in directives)
    assert "--edge-proxy" in result.stdout
    assert "audit log records your proxy's address" in result.stdout


def test_edge_proxy_rewriter_refuses_a_template_without_the_marker() -> None:
    text = _text()
    start = text.index("render_edge_proxy() {")
    end = text.index("\n}\n", start) + len("\n}\n")
    script = "set -eu\n" + text[start:end] + "\nEDGE_PROXY=192.0.2.10\n"
    result = subprocess.run(
        ["sh", "-c", script + "printf 'server {}" + chr(10) + "' | render_edge_proxy"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    assert result.returncode == 3
    assert "edge-proxy marker line this installer rewrites" in text


def test_quick_install_summary_states_what_the_audit_log_will_record() -> None:
    base = ["sh", str(QUICK_SH), "--host", "gate.example.com", "--allow-shared-origin", "--dry-run"]
    without = subprocess.run(base, capture_output=True, text=True, check=False, cwd=REPO)
    assert without.returncode == 0, without.stderr
    assert "The audit log records the address your proxy reports" in without.stdout
    assert "--edge-proxy" in without.stdout
    with_edge = subprocess.run(
        [*base, "--edge-proxy", "192.0.2.10"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    assert with_edge.returncode == 0, with_edge.stderr
    assert "The audit log records the real client address" in with_edge.stdout
    assert "192.0.2.10" in with_edge.stdout


def test_quick_install_is_executable_and_parses(tmp_path: Path) -> None:
    assert QUICK_SH.exists(), "scripts/quick-install.sh is missing"
    assert QUICK_SH.stat().st_mode & stat.S_IXUSR, "quick-install.sh must be executable"
    result = subprocess.run(
        ["sh", "-n", str(QUICK_SH)], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert result.returncode == 0, result.stderr


def test_quick_install_never_opens_the_console_or_tunnel_pools() -> None:
    """Both pools are 127.0.0.1 sshd listeners; publishing them bypasses the panel.

    This is the single most damaging thing an installer of this shape could do: the
    tunnel pool answers a plain SSH server for router shells, and the console pool
    answers the panel's own console sockets. Neither has any authentication of its own.
    """
    opened = _ufw_lines()
    assert opened, "the quick installer must still state a firewall posture"
    for line in opened:
        for forbidden in ("20000", "25000", "25001", "30000", "20000:25000", "25001:30000"):
            assert forbidden not in line, f"{line!r} opens a loopback-only range"
    text = _text()
    # It also has to say so out loud, or an operator "helpfully" opens them later.
    assert "25001-30000" in text
    assert "20000-25000" in text
    assert "127.0.0.1" in text


def test_quick_install_only_opens_the_one_http_port() -> None:
    for line in _ufw_lines():
        if line.startswith("ufw allow"):
            assert "$HTTP_PORT" in line, f"{line!r} opens more than the proxy port"
    # --skip-firewall is a supported opt-out, and it must warn rather than go quiet.
    assert "--skip-firewall" in _text()


def test_quick_install_makes_the_routes_dir_writable_for_the_panel() -> None:
    """The panel writes routes.conf with temp+rename, so it needs CREATE on the dir.

    The owner follows the account the panel runs as (--run-as), because the panel is the
    process that writes the file. It defaults to the dedicated account, which the SSH
    section pins separately.
    """
    text = _text()
    line = next(
        (ln.strip() for ln in _directives(text) if "$ROUTES_DIR" in ln and "install -d" in ln),
        None,
    )
    assert line is not None, "the installer must create the nginx routes directory"
    assert '-o "$RUN_USER"' in line
    assert '-g "$RUN_GROUP"' in line
    # 0750 leaves the panel CREATE but keeps the directory unlistable by others.
    assert "-m 0750" in line


def test_quick_install_unlocks_the_tunnel_account() -> None:
    """useradd writes '!' and sshd with UsePAM no then says "account is locked".

    The symptom is indistinguishable from a broken key, so the installer must fix the
    password field explicitly.
    """
    text = _text()
    assert "usermod -p '*'" in text
    assert "account is locked" in text


def test_quick_install_validates_sshd_before_reloading_it() -> None:
    """A broken Match block locks the operator out of the machine."""
    text = _text()
    assert "sshd -t" in text
    check = text.index("sshd -t")
    reload = text.index("systemctl reload ssh")
    assert check < reload, "sshd -t must run before the reload"
    assert "sh -c" not in text[check:reload], "the comparison above only holds for one file"


def test_quick_install_proves_ssh_still_listens_before_claiming_success() -> None:
    """A reload that passes sshd -t can still leave :22 with no listener.

    Some LXC images lose the socket on the first reload after a drop-in appears
    ("fatal: Cannot bind any address"). sshd -t cannot detect that - only a look at the
    socket can - so the installer must check the listener and, when it is gone, say so
    instead of reporting success while new logins are refused. The operator is usually
    connected over that very port, so the message has to say the session survives.
    """
    text = _text()
    reload_at = text.index("systemctl reload ssh")
    # The check must be a socket check, not a "did the unit start" check.
    assert "ssh_listening()" in text or "ss -ltn" in text
    check_at = text.index("ssh_listening()") if "ssh_listening()" in text else text.index("ss -ltn")
    assert check_at < reload_at, "define the listener check before using it"
    # A restart is the escalation, not the first move: it can kill existing children on
    # hosts whose unit uses KillMode=stop, so it may only follow a lost listener.
    restart_at = text.index("systemctl restart ssh")
    assert restart_at > reload_at, "reload first; restart only when :22 is gone"
    assert ":22 is listening" in text
    fallback = text[restart_at:]
    assert "KEEP THIS SHELL OPEN" in fallback, "a lost listener must be reported loudly"
    # And the escalation must be re-verified, otherwise a failed restart looks like a win.
    assert fallback.count("wait_for_ssh") >= 1


def test_quick_install_proves_the_panel_answers_before_claiming_success() -> None:
    """`systemctl restart` returns while a panel that cannot bind is still restarting.

    A live run printed "started, listening on ..." and exited 0 with the service in
    auto-restart, because something else held the panel port; the operator's first clue
    was a 404 from nginx three sections later. The installer has to ask the panel.
    """
    text = _text()
    restart_at = text.index('systemctl restart "$SERVICE"')
    health_at = text.index('"$PANEL_URL/api/v1/health"')
    assert restart_at < health_at, "the readiness probe must follow the unit start"
    assert 'journalctl -u "$SERVICE" -n 20' in text
    # And a panel that never answers must stop the install, not print a happy summary.
    assert 'die "the unit is installed but the panel is not serving' in text
    # The summary section must not be reachable when the panel never came up.
    assert text.index('die "the unit is installed but the panel is not serving') < text.index(
        "TunnelGate is installed on this host."
    )


def test_quick_install_validates_nginx_before_reloading_it() -> None:
    text = _text()
    assert text.index("nginx -t") < text.index("systemctl reload nginx")
    # And it restores the distribution vhost if the result is rejected.
    assert "restored /etc/nginx/sites-enabled/default" in text


def test_quick_install_refuses_the_tls_vhost_side_by_side() -> None:
    """Both vhosts declare map $http_upgrade $connection_upgrade - one map per target.

    Installing this one over the TLS one either fails nginx -t with a message naming
    neither file, or silently drops upgrade handling, which looks like "the console
    connects and then hangs".
    """
    text = _text()
    assert "sites-enabled/tunnelgate.conf" in text
    assert "cannot coexist" in text
    assert "deploy/nginx/tunnelgate-behind-proxy.conf" in text


def test_quick_install_ships_the_plain_http_vhost_not_the_tls_one() -> None:
    text = _text()
    sources = [ln.strip() for ln in _directives(text) if "deploy/nginx/" in ln]
    assert sources, "the installer must render a vhost from deploy/nginx/"
    assert any("tunnelgate-behind-proxy.conf" in ln for ln in sources)
    assert not [ln for ln in sources if ln.endswith("tunnelgate.conf")]


def test_quick_install_never_itself_handles_certificates() -> None:
    """TLS is the operator's job here: certificates, DNS and ACME must not run here.

    certbot may still be *named* in a comment (to explain why it is absent), so only
    executable lines are inspected.
    """
    for line in _directives(_text()):
        stripped = line.strip()
        for tool in ("certbot", "acme.sh", "lego"):
            assert tool not in stripped, f"the installer must not run {tool}: {stripped!r}"


def test_quick_install_preserves_an_existing_environment_file() -> None:
    """Secrets are generated once: a re-run must never rotate SECRET_KEY."""
    text = _text()
    guard = text.index('if [ -f "$ENV_FILE" ]')
    write = text.index('cat >"$ENV_FILE" <<ENVEOF')
    assert guard < write
    assert "leaving it alone" in text
    assert "never overwrites an existing environment file" in text


def test_quick_install_keeps_the_single_trusted_hop_documented() -> None:
    """FORWARDED_ALLOW_HOPS=2 is only safe when the edge appends and is private.

    The panel cannot tell "the proxy appended this" from "the client sent this", so the
    installer documents the trade instead of silently trusting two hops.
    """
    text = _text()
    assert "TUNNELGATE_FORWARDED_ALLOW_HOPS=$PROXY_HOPS" in text
    assert "--proxy-hops" in text
    assert "TUNNELGATE_COOKIE_SECURE=$COOKIE_SECURE" in text
    assert "TUNNELGATE_TRUSTED_PROXIES=" in text


def test_quick_install_runs_the_panel_commands_as_the_service_user() -> None:
    """init-db as root leaves a root-owned sqlite file the panel cannot write.

    Every panel-side command goes through as_panel(), which drops to the dedicated
    account by default and only runs bare in the explicit --run-as root mode.
    """
    text = _text()
    assert "as_panel() {" in text
    assert 'runuser -u "$RUN_USER" --preserve-environment' in text
    assert 'as_panel "$INSTALL_DIR/.venv/bin/python" -m app.cli' in text
    assert "panel_cli init-db" in text
    assert "seed-admin" in text


def test_quick_install_asks_which_account_to_run_as() -> None:
    """The question is asked, defaults to the safe answer, and names the risk.

    m05654: the operator chooses between a dedicated account and root, and root must be
    labelled as not recommended rather than merely offered.
    """
    text = _text()
    assert "--run-as" in text
    assert "Which account should the PANEL SERVICE run as?" in text
    assert "[recommended]" in text
    assert "[NOT recommended]" in text
    # Asked before the hostname: it decides the account every later step uses.
    assert text.index("Which account should the PANEL SERVICE run as?") < text.index("HOST=$(ask ")
    # A non-interactive run must never stop on the question, and must pick the safe mode.
    assert "RUN_AS=user" in text
    assert "--non-interactive" in text


def test_quick_install_never_widens_the_account_the_routers_use() -> None:
    """--run-as root moves the panel, never the SSH account routers log in as.

    A leaked router key must stay confined to the unprivileged tunnelgate account, so
    the service account and the SSH account are separate variables on purpose.
    """
    text = _text()
    assert "RUN_USER=tunnelgate" in text
    assert "RUN_GROUP=tunnelgate" in text
    # The sshd drop-in is shipped verbatim, so its Match block cannot follow $RUN_USER.
    assert 'install -m 0644 "$REPO/deploy/sshd/tunnelgate.conf"' in text
    dropin = (REPO / "deploy" / "sshd" / "tunnelgate.conf").read_text()
    assert "Match User tunnelgate" in dropin
    assert "ForceCommand /bin/false" in dropin
    assert "AllowTcpForwarding remote" in dropin
    assert "GatewayPorts no" in dropin
    # And the installer says, in the dry-run-resolvable banner, which account that is.
    assert "routers log in here; always unprivileged" in text


def test_quick_install_gives_the_ssh_material_to_the_ssh_account() -> None:
    """sshd opens authorized_keys AS the tunnel account, whatever account runs the panel.

    --run-as root made the data dir root-owned, and the .ssh directory inherited that: a
    0700 root-owned directory is unreadable to uid tunnelgate, so sshd logged only
    "Could not open user 'tunnelgate' authorized keys: Permission denied" and every router
    failed with "Permission denied (publickey)" while the panel looked healthy. Proven with a
    real sshd: root:root/700 + root:root/600 fails, tunnelgate:700 + tunnelgate:600 works.
    """
    lines = [ln.strip() for ln in _directives(_text())]
    ssh_dir = next(ln for ln in lines if '"$DATA_DIR/.ssh"' in ln and "install -d" in ln)
    assert "-o tunnelgate" in ssh_dir
    assert "-g tunnelgate" in ssh_dir
    assert "-m 0700" in ssh_dir
    # The data dir itself still follows the panel account: it holds the database.
    data_dir = next(ln for ln in lines if ln.endswith('"$DATA_DIR"') and "install -d" in ln)
    assert '-o "$RUN_USER"' in data_dir
    # And a pre-existing file with the wrong owner is repaired rather than left alone.
    assert 'run chown tunnelgate:tunnelgate "$AUTHORIZED_KEYS"' in _text()
    assert 'chmod 0600 "$AUTHORIZED_KEYS"' in _text()


def test_quick_install_fetches_its_sources_when_piped() -> None:
    """ "curl ... | sh" leaves no checkout behind, so the tree must be downloaded.

    Piped, "$0" is "sh" and dirname(".") resolves to "/", so a tree-relative lookup would
    silently point at the filesystem root and every deploy/ file would be missing.
    """
    text = _text()
    assert "*/quick-install.sh) SCRIPT_DIR=" in text, "only trust $0 when it is the script"
    assert '"$SCRIPT_DIR/../requirements.txt"' in text
    assert '"$SCRIPT_DIR/../deploy/sshd/tunnelgate.conf"' in text
    # The fallback download, at a pinned ref, into a directory we remember to remove.
    assert '"$REPO_URL/archive/$REF.tar.gz"' in text
    assert "--strip-components=1" in text
    assert "tunnelgate-src.XXXXXX" in text
    # The cleanup may only ever delete the directory mktemp created for us.
    assert "*/tunnelgate-src.*) rm -rf -- " in text
    assert "trap cleanup_source EXIT" in text
    # Offline installs must still be possible, from a tree the operator names.
    assert "--source DIR" in text or "--source" in text


def test_quick_install_reads_answers_from_the_terminal_not_the_pipe() -> None:
    """ "curl ... | sh" means stdin IS the script: a plain read eats the next line.

    So prompts must open /dev/tty, and a run whose output is redirected (no tty) must take
    the defaults instead of blocking on a prompt nobody can see.
    """
    text = _text()
    assert "read -r ask_reply </dev/tty" in text
    assert "-r /dev/tty" in text and "-w /dev/tty" in text
    # No bare read from stdin anywhere: every prompt goes through ask().
    for line in _directives(text):
        stripped = line.strip()
        if stripped.startswith("read ") or stripped.startswith("read -r "):
            assert "/dev/tty" in stripped, f"prompt reads stdin: {stripped!r}"
    assert "--non-interactive" in text


def test_quick_install_has_no_sed_delimiter_swallowed_by_the_shell() -> None:
    r"""A sed "s#...#...#" written with # delimiters inside double quotes is a trap.

    "$#" is the shell's argument count, so "s#^User=tunnelgate$#User=root#" expands to
    "s#^User=tunnelgate<argc>User=root#": the delimiter disappears and sed dies with
    "unterminated s command" - in the middle of section 8, after the database exists.
    Only the two legitimate "[ $# -gt 0 ]" style tests may contain that pair.
    """
    text = _text()
    for number, line in enumerate(_directives(text), start=1):
        index = 0
        while (index := line.find("$#", index)) != -1:
            escaped = index > 0 and line[index - 1] == "\\"
            in_arg_count_test = line[max(0, index - 2) : index] == "[ "
            assert escaped or in_arg_count_test, (
                f"line {number} has an unescaped $# outside an argument-count test: {line.strip()!r}"
            )
            index += 2
    # And the sed expressions themselves must still be present, so the test cannot pass by
    # the lines simply being deleted.
    assert "s#^User=tunnelgate\\$#User=" in text
    assert "s#^Group=tunnelgate\\$#Group=" in text


def test_quick_install_is_honest_about_dry_run() -> None:
    """Every mutation goes through run(), which prints instead of executing."""
    text = _text()
    assert 'if [ "$DRY_RUN" -eq 1 ]; then' in text
    assert "[dry-run]" in text
    # The steps that cannot go through run() (heredocs, sed, package installs) must sit
    # inside an explicit guard, not merely print and continue.
    assert text.count('if [ "$DRY_RUN" -eq 0 ]') >= 5


def test_quick_install_help_and_argument_errors() -> None:
    ok_run = subprocess.run(
        ["sh", str(QUICK_SH), "--help"], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert ok_run.returncode == 0
    assert "--host" in ok_run.stdout
    assert "--dry-run" in ok_run.stdout
    assert "--edge-proxy" in ok_run.stdout

    missing = subprocess.run(
        ["sh", str(QUICK_SH)], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert missing.returncode == 2
    assert "--host is required" in missing.stderr

    for bad in (
        ["--host", "https://gate.example.com"],
        ["--host", "gate.example.com/luci"],
        ["--host", "gate.example.com:8443"],
        ["--host", "gate.example.com", "--public-scheme", "ftp"],
        ["--host", "gate.example.com", "--proxy-hops", "0"],
        ["--host", "gate.example.com", "--port", "8080", "--panel-port", "8080"],
        ["--host", "gate.example.com", "--edge-proxy", "https://1.2.3.4"],
        ["--host", "gate.example.com", "--edge-proxy", "1.2.3.4:80"],
        ["--host", "gate.example.com", "--edge-proxy", "example.com"],
        ["--host", "gate.example.com", "--edge-proxy", "1.2.3.256"],
        ["--host", "gate.example.com", "--edge-proxy", "10.0.0.0/33"],
        ["--host", "gate.example.com", "--edge-proxy", ",1.2.3.4"],
        ["--host", "gate.example.com", "--edge-proxy", "1.2.3.4,"],
        ["--host", "gate.example.com", "--edge-proxy="],
    ):
        run = subprocess.run(
            ["sh", str(QUICK_SH), *bad], capture_output=True, text=True, check=False, cwd=REPO
        )
        assert run.returncode == 1, f"{bad} should be rejected"
        assert "error:" in run.stderr


def test_quick_install_dry_run_touches_nothing() -> None:
    """A dry run must be safe for an operator to run against a production host."""
    before = sorted(str(p) for p in REPO.rglob("scripts/*") if p.is_file())
    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            # The one-name layout is still supported, but it now has to be asked for: a
            # dry run that stops on the consent question proves nothing about the steps.
            "--allow-shared-origin",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    assert run.returncode == 0, run.stderr
    # It exits non-zero only when a preflight check fires (a TLS vhost or a busy port);
    # it must never exit successfully having written something.
    assert "[dry-run]" in run.stdout
    assert "DRY RUN" in run.stdout
    after = sorted(str(p) for p in REPO.rglob("scripts/*") if p.is_file())
    assert before == after


# ------------------------------------------------- router layout: one name or two
def test_quick_install_refuses_the_merged_layout_unattended() -> None:
    """Silence is not consent: no tty and no flag must stop the run.

    This is the regression this whole change exists for. The installer used to write
    TUNNELGATE_GATEWAY_HOST=<the panel's own host> with a comment and no question, so the
    documented one-command install produced a deployment in which a hostile router page
    runs in the panel's origin and can call the panel API as the signed-in operator -
    proven in a browser. A scripted run has nobody to warn, so it must refuse.
    """
    run = subprocess.run(
        ["sh", str(QUICK_SH), "--host", "gate.example.com", "--dry-run"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert run.returncode == 1
    assert "refusing to install the shared-origin layout unattended" in run.stderr
    # It must name both ways out, or the operator has to guess.
    assert "--gateway-host" in run.stderr
    assert "--allow-shared-origin" in run.stderr
    assert "setup-server.sh" in run.stderr
    # Nothing was installed, so it must not print the success summary.
    assert "TunnelGate is installed on this host." not in run.stdout


def test_quick_install_accepts_the_merged_layout_with_explicit_consent() -> None:
    """Consent has to be possible, and it has to be loud when given."""
    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            "--allow-shared-origin",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert run.returncode == 0, run.stderr
    # The consequence must be stated, not merely accepted.
    assert "act as a signed-in operator" in run.stdout
    assert "LuCI" in run.stdout
    assert run.stdout.count("--allow-shared-origin") >= 1
    # And the merged layout really is what the run decided on: the summary names the
    # panel's own origin for the routers rather than a gateway name of their own.
    assert "(the panel's OWN origin: merged layout)" in run.stdout


def test_quick_install_puts_the_routers_on_their_own_name() -> None:
    """--gateway-host publishes routers on a second name, on the same plain port."""
    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "panel.example.com",
            "--gateway-host",
            "gate.example.com",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert run.returncode == 0, run.stderr
    # The two names go into the environment file as different values: that is the whole
    # mechanism, since app/config.py derives the layout from gateway_host != panel_host.
    # A dry run writes nothing, so the heredoc itself is asserted on its text below.
    text = _text()
    assert "TUNNELGATE_PANEL_HOST=$HOST" in text
    assert "TUNNELGATE_GATEWAY_HOST=$GATEWAY_HOST" in text
    assert "TUNNELGATE_GATEWAY_HOST=$HOST" in text
    # The router URL the summary prints must be the gateway's, not the panel's.
    assert "https://gate.example.com/<slug>/" in run.stdout
    assert "https://panel.example.com/<slug>/" not in run.stdout
    # The operator's edge has to route a second name; the summary has to say so.
    assert "TWO names on one port" in run.stdout
    assert "gate.example.com" in run.stdout


def test_quick_install_ships_the_gateway_vhost_only_for_the_second_name() -> None:
    text = _text()
    gateway = text.index("tunnelgate-gateway-behind-proxy.conf")
    # Rendered only in the separate layout, and only onto the gateway site file.
    guard = text.rindex('if [ "$ROUTER_LAYOUT" = separate ]', 0, gateway)
    assert guard != -1, "the gateway vhost must be gated on the separate layout"
    assert '"$GATEWAY_VHOST_AVAILABLE"' in text[gateway:]
    assert '"$GATEWAY_VHOST_ENABLED"' in text[gateway:]
    # And the template it installs must exist, with the two properties that make the
    # arrangement work: a plain listener on the SAME port and the include inside the
    # server block (the rendered file holds locations only).
    assert GATEWAY_CONF.exists()
    conf = GATEWAY_CONF.read_text()
    directives = "\n".join(_directives(conf))
    assert "listen 80;" in directives
    assert "default_server" not in directives, "the panel vhost owns the default listener"
    assert "ssl_certificate" not in directives
    assert "map $http_upgrade" not in conf, "the panel vhost declares that map; one is allowed"
    include = conf.index("include /etc/nginx/tunnelgate/routes.conf;")
    assert conf.index("server {") < include
    assert "server_name gateway.example.com;" in conf


def test_quick_install_removes_the_routes_include_from_the_panel_vhost() -> None:
    """The fix itself: the router locations must not exist on the panel's origin.

    Commenting the include out rather than deleting it keeps the rendered file readable,
    and this test runs the installer's own rewriter, so it fails if either layout starts
    emitting the other layout's line.
    """
    merged = _render_routes_include("merged")
    assert merged.returncode == 0, merged.stderr
    assert "include /etc/nginx/tunnelgate/routes.conf;" in merged.stdout

    separate = _render_routes_include("separate")
    assert separate.returncode == 0, separate.stderr
    directives = "\n".join(_directives(separate.stdout))
    assert "include /etc/nginx/tunnelgate/routes.conf;" not in directives
    assert "routes.conf" not in directives
    # The router prefixes reach the panel's name through no other include either.
    assert directives.count("include ") == directives.count("include /etc/nginx/")
    assert "gate.example.com" in separate.stdout, "the comment must say where they went"
    assert "tunnelgate-gateway.conf" in separate.stdout


def test_quick_install_refuses_a_template_without_the_routes_include() -> None:
    """awk exits 3 on no match; the installer must stop, not ship a half-rendered vhost.

    A sed-based rewriter silently left the line untouched when the template changed; the
    vhost then included the routers twice, or not at all, and only nginx -t three steps
    later noticed - after the database had been created.
    """
    text = _text()
    assert "render_routes_include() {" in text
    assert "exit replaced ? 0 : 3" in text
    # The refusal has to be a die, and it has to happen before the file is left behind.
    assert "routes include line this installer rewrites" in text
    assert "router locations were not resolved" in text
    # And it is a real refusal: a template without the line must make the rewriter fail.
    broken = REPO / "deploy" / "nginx" / "tunnelgate-behind-proxy.conf"
    assert "include /etc/nginx/tunnelgate/routes.conf;" in broken.read_text()
    newline = chr(10)
    function = text[text.index("render_routes_include() {") :]
    function = function[: function.index(newline + "}" + newline) + 2]
    script = "set -eu" + newline + function + newline
    script += "ROUTER_LAYOUT=merged" + newline + "ROUTES=/x" + newline
    result = subprocess.run(
        ["sh", "-c", script + "printf 'server {}" + newline + "' | render_routes_include"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    assert result.returncode == 3, "a template without the include must not render silently"


def test_quick_install_writes_the_two_listen_addresses() -> None:
    """The panel and the tunnel listener are separate settings, and the env file says so.

    They used to be one variable (TUNNELGATE_BIND_ADDRESS), which is why moving the panel
    off loopback also moved every sshd reverse listener - and moving the listeners opened
    the tunnel pool without anyone deciding to. Writing BOTH keys is the whole fix on this
    side; leaving the deprecated variable in the file would silently pin both again,
    because app/config.py reads TUNNELGATE_BIND_ADDRESS as the fallback for each.
    """
    text = _text()
    assert "PANEL_BIND=127.0.0.1" in text, "the panel bind must default to loopback"
    assert "TUNNEL_BIND=127.0.0.1" in text, "the tunnel bind must default to loopback"
    assert "TUNNELGATE_PANEL_BIND_ADDRESS=$PANEL_BIND" in text
    assert "TUNNELGATE_TUNNEL_BIND_ADDRESS=$TUNNEL_BIND" in text
    # The deprecated single variable must not be written: it would override both.
    env_body = text[text.index('cat >"$ENV_FILE" <<ENVEOF') :]
    assert "TUNNELGATE_BIND_ADDRESS=" not in env_body, (
        "writing the deprecated TUNNELGATE_BIND_ADDRESS pins both addresses again"
    )


def test_quick_install_takes_the_bind_flags_in_both_forms() -> None:
    """Both spellings, and a rejected value, because a typo here silently binds 0.0.0.0."""
    help_run = subprocess.run(
        ["sh", str(QUICK_SH), "--help"], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert help_run.returncode == 0
    for flag in ("--panel-bind", "--tunnel-bind"):
        assert flag in help_run.stdout, flag
    text = _text()
    for pattern in ("--panel-bind)", "--panel-bind=*)", "--tunnel-bind)", "--tunnel-bind=*)"):
        assert pattern in text, "the argument loop must handle " + pattern

    base = ["--host", "gate.example.com", "--allow-shared-origin", "--dry-run"]
    accepted = subprocess.run(
        ["sh", str(QUICK_SH), *base, "--panel-bind", "10.0.0.5", "--tunnel-bind=::1"],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert accepted.returncode == 0, accepted.stderr
    # An empty value is refused too: written as "TUNNELGATE_TUNNEL_BIND_ADDRESS=" it would
    # be indistinguishable from unset for the launcher default chain only by luck, and for
    # an operator reading the env file not at all.
    for bad in ("https://10.0.0.5", "10.0.0.5:8080", "bad address", ""):
        run = subprocess.run(
            ["sh", str(QUICK_SH), *base, "--panel-bind", bad],
            capture_output=True,
            text=True,
            check=False,
            cwd=REPO,
            stdin=subprocess.DEVNULL,
        )
        assert run.returncode == 1, "--panel-bind " + bad + " should be rejected"
        assert "error:" in run.stderr


def test_quick_install_dials_the_panel_where_it_actually_listens() -> None:
    """nginx on this host dials the panel, so the vhost upstream must follow --panel-bind.

    The shipped vhost says proxy_pass http://127.0.0.1:8080 and the installer rewrites it.
    Rewriting only the PORT would leave nginx dialing 127.0.0.1 while the panel listens on a
    private address: nginx -t stays green, the health probe on the public port works, and
    every panel request 502s.
    """
    text = _text()
    assert "s#127\\.0\\.0\\.1:8080#$SED_PANEL_DIAL:$PANEL_PORT#g" in text, (
        "the vhost upstream rewrite must use the panel dial address, not a literal"
    )
    assert 'SED_PANEL_DIAL=$(sed_repl "$PANEL_DIAL")' in text
    # A wildcard bind is not dialable; the address nginx uses has to fall back to loopback.
    for wildcard in ("0.0.0.0", "::"):
        run = subprocess.run(
            [
                "sh",
                str(QUICK_SH),
                "--host",
                "gate.example.com",
                "--allow-shared-origin",
                "--dry-run",
                "--panel-bind",
                wildcard,
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=REPO,
            stdin=subprocess.DEVNULL,
        )
        assert run.returncode == 0, run.stderr
        assert "(nginx here dials 127.0.0.1)" in run.stdout, (
            wildcard + " is not a dialable address; nginx must fall back to 127.0.0.1"
        )


def test_quick_install_stops_promising_a_closed_pool_on_a_public_tunnel_bind() -> None:
    """sshd binds the tunnel listeners wherever it is told; the firewall claim must follow.

    With the default the pools really are loopback sshd sockets, which is why they need no
    firewall rule. Set --tunnel-bind to anything else and that sentence becomes false: the
    pools are reachable from the network, ufw blocks nothing, and the sshd drop-in still
    says GatewayPorts no, so sshd drops the address and binds 127.0.0.1 anyway. A summary
    that keeps claiming "closed" is how a tunnel pool ends up on the LAN by accident.
    """
    text = _text()
    assert "TUNNEL_BIND_LOOPBACK=1" in text
    assert 'if [ "$TUNNEL_BIND_LOOPBACK" -eq 0 ]; then' in text
    assert "$SUMMARY_TUNNEL" in text, "the pool paragraph must be assembled per bind address"
    assert "GatewayPorts clientspecified" in text, (
        "a non-loopback tunnel bind is silently discarded by the shipped drop-in"
    )

    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            "--allow-shared-origin",
            "--dry-run",
            "--tunnel-bind",
            "10.1.2.3",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert run.returncode == 0, run.stderr
    assert "tunnel bind   10.1.2.3" in run.stdout
    # The claim that must NOT survive on a public tunnel bind.
    assert "every socket must be bound to 127.0.0.1" not in run.stdout
    assert "GatewayPorts clientspecified" in run.stdout
    assert "ufw allow" in run.stdout  # the operator is told to write the rule themselves

    # ... and with the default it is still the old, true sentence.
    default = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            "--allow-shared-origin",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert default.returncode == 0, default.stderr
    assert "tunnel and console pools stay CLOSED" in default.stdout


def test_the_sshd_dropin_keeps_gatewayports_no_and_explains_the_way_out() -> None:
    """The shipped default must not widen exposure, and the alternative must be documented.

    GatewayPorts clientspecified lets sshd bind a reverse listener on ANY address a router
    asks for. That is a reasonable choice for an operator who deliberately puts the tunnel
    pool on a private network - and a security regression for every host that never asked
    for it, because nothing else in the install opens a firewall rule for 20000-30000.
    """
    dropin = (REPO / "deploy" / "sshd" / "tunnelgate.conf").read_text()
    # The Match block carries "GatewayPorts no                # listeners stay on loopback";
    # the value is what matters, and it must be "no" on every line that sets it.
    directive_values = [
        line.split("#", 1)[0].split(None, 1)[1].strip()
        for line in dropin.splitlines()
        if line.strip().startswith("GatewayPorts")
    ]
    assert directive_values == ["no"], (
        "the shipped drop-in must keep GatewayPorts no: flipping it publishes every "
        "installed host's tunnel and console pools without a firewall rule"
    )
    assert "clientspecified" in dropin, (
        "an operator who sets a non-loopback TUNNELGATE_TUNNEL_BIND_ADDRESS has to be told "
        "where the switch is, or sshd silently binds loopback instead"
    )
    assert "TUNNELGATE_TUNNEL_BIND_ADDRESS" in dropin
    assert "firewall" in dropin.lower()


def test_the_unit_resolves_the_panel_bind_address_in_the_shell() -> None:
    """systemd cannot default a variable the EnvironmentFile also defines.

    Measured on this host: Environment= loses to EnvironmentFile even when the file assigns
    an empty value, so the default has to be resolved by the command itself. And it MUST be
    resolved, because uvicorn --host with an empty string binds 0.0.0.0 and [::] - a panel
    reachable from the world with no firewall rule in front of it.
    """
    unit = (REPO / "deploy" / "systemd" / "tunnelgate.service").read_text()
    exec_lines = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    assert len(exec_lines) == 1, "the unit must keep a single ExecStart="
    exec_start = exec_lines[0]
    assert exec_start.startswith("ExecStart=/bin/sh -c '"), (
        "the default chain only survives if a shell expands it"
    )
    # The body opens with shell assignments and ends in the exec it builds up to, so the
    # launcher cannot be read as a bare argv: anything rewriting this line has to keep both
    # ends, or the derived --forwarded-allow-ips disappears and uvicorn silently falls back
    # to loopback-only trust.
    assert exec_start.endswith("'"), "the whole body must stay inside the shell quotes"
    assert "exec /opt/tunnelgate/.venv/bin/uvicorn app.main:app" in exec_start
    assert (
        '--host "${TUNNELGATE_PANEL_BIND_ADDRESS:-${TUNNELGATE_BIND_ADDRESS:-127.0.0.1}}"'
        in exec_start
    ), "the panel address must fall back to the deprecated name and then to loopback"
    # An escaped default chain makes systemd-analyze print "Ignoring unknown escape
    # sequences", which names the unit and fails the CI check; a dev box would not notice.
    assert "\\${" not in unit
    assert "Environment=TUNNELGATE_PANEL_BIND_ADDRESS" not in unit, (
        "Environment= cannot default a variable EnvironmentFile also defines"
    )
    # Hardening is not part of this change; a rewrite of the unit must not drop it.
    for directive in ("NoNewPrivileges=yes", "ProtectSystem=strict", "CapabilityBoundingSet="):
        assert directive in unit, directive


def test_the_docker_entrypoint_resolves_the_same_chain() -> None:
    """The container launcher is the second place a panel address is ever bound."""
    entrypoint = (REPO / "deploy" / "docker" / "entrypoint.sh").read_text()
    assert "${TUNNELGATE_PANEL_BIND_ADDRESS:-${TUNNELGATE_BIND_ADDRESS:-127.0.0.1}}" in entrypoint
    assert '--host "${PANEL_BIND_ADDRESS}"' in entrypoint, (
        "uvicorn --host with an empty value binds 0.0.0.0 and [::]"
    )
    assert '--host "${TUNNELGATE_BIND_ADDRESS:-127.0.0.1}"' not in entrypoint


def _run_launcher_body(body: str, env: dict[str, str]) -> str:
    """Run a launcher's shell body with its final exec replaced by an echo.

    The bodies end in `exec ... uvicorn`, so running one as-is would START a panel - which a
    probe on this box actually did, leaving two stray uvicorn processes on 127.0.0.1:8080. The
    exec line is replaced first, and the derived values are printed instead.
    """
    import os

    # The unit body is ONE line (`ADDR=...; TRUSTED=...; case ...; exec ...`), so the exec
    # has to be replaced as a substring: matching a line that STARTS with "exec " matched
    # nothing, ran the real command, and started a second panel on 127.0.0.1:8080.
    script = re.sub(
        r"exec /opt/tunnelgate/\.venv/bin/uvicorn[^']*",
        'printf "%s|%s" "$ADDR" "$TRUSTED"',
        body,
    )
    merged = {**os.environ, **env}
    for key in ("TUNNELGATE_PANEL_BIND_ADDRESS", "TUNNELGATE_BIND_ADDRESS"):
        if key not in env:
            merged.pop(key, None)
    run = subprocess.run(
        ["sh", "-c", script], capture_output=True, text=True, check=False, env=merged
    )
    assert run.returncode == 0, run.stderr
    return run.stdout


def _unit_body() -> str:
    unit = (REPO / "deploy" / "systemd" / "tunnelgate.service").read_text()
    exec_start = next(line for line in unit.splitlines() if line.startswith("ExecStart="))
    inner = exec_start[len("ExecStart=/bin/sh -c '") :]
    assert inner.endswith("'")
    return inner[:-1]


def test_the_unit_widens_the_forwarded_allow_list_to_the_panel_address() -> None:
    """Both flags have to follow the address, and the derivation is measured, not read.

    uvicorn's --forwarded-allow-ips is a SECOND trust list, separate from the app own
    (Settings.proxy_trust_entries). A proxy on this host dialling a non-loopback panel
    address is seen by uvicorn with that address as its socket peer, so leaving the flag at
    its loopback default makes uvicorn discard the X-Forwarded-For it was just sent - every
    client collapses into one rate-limit bucket and every audit row names the panel. A unit
    that only derives --host looks correct and silently loses the client address.
    """
    for address, expected in [
        ("127.0.0.1", "127.0.0.1,::1"),
        ("10.20.30.41", "127.0.0.1,::1,10.20.30.41"),
        # An operator copying a bracketed literal out of nginx must not produce "[::1]" in a
        # comma list, which uvicorn would parse as a different (non-matching) peer.
        ("[::1]", "127.0.0.1,::1,::1"),
        ("2001:db8::5", "127.0.0.1,::1,2001:db8::5"),
        # Neither the wildcard nor an empty value is a peer, so neither widens anything.
        ("0.0.0.0", "127.0.0.1,::1"),
        ("", "127.0.0.1,::1"),
    ]:
        out = _run_launcher_body(_unit_body(), {"TUNNELGATE_PANEL_BIND_ADDRESS": address})
        addr, trusted = out.split("|")
        assert trusted == expected, f"{address!r} produced {trusted!r}"
        assert addr == (address or "127.0.0.1")


def test_the_unit_falls_back_to_the_deprecated_name_before_loopback() -> None:
    """The deprecated knob still decides both the bind and the trust list."""
    out = _run_launcher_body(_unit_body(), {"TUNNELGATE_BIND_ADDRESS": "10.9.8.7"})
    addr, trusted = out.split("|")
    assert addr == "10.9.8.7"
    assert trusted == "127.0.0.1,::1,10.9.8.7"


def test_the_docker_entrypoint_derives_the_same_list() -> None:
    """The container is the second launcher, and it had the same shape of gap."""
    entrypoint = (REPO / "deploy" / "docker" / "entrypoint.sh").read_text()
    body = entrypoint[entrypoint.index('PANEL_BIND_ADDRESS="') :]
    body = body[: body.index("exec python -m uvicorn")]
    body += 'printf "%s|%s" "$PANEL_BIND_ADDRESS" "$FORWARDED_ALLOW_IPS"'
    import os

    for address, expected in [
        ("127.0.0.1", "127.0.0.1,::1"),
        ("10.20.30.41", "127.0.0.1,::1,10.20.30.41"),
        ("[::1]", "127.0.0.1,::1,::1"),
        ("0.0.0.0", "127.0.0.1,::1"),
    ]:
        merged = {**os.environ, "TUNNELGATE_PANEL_BIND_ADDRESS": address}
        merged.pop("TUNNELGATE_BIND_ADDRESS", None)
        run = subprocess.run(
            ["sh", "-c", body], capture_output=True, text=True, check=False, env=merged
        )
        assert run.returncode == 0, run.stderr
        addr, trusted = run.stdout.strip().splitlines()[-1].split("|")
        assert addr == address
        assert trusted == expected, f"{address!r} produced {trusted!r}"


def test_quick_install_documents_both_layouts_and_the_flags() -> None:
    help_run = subprocess.run(
        ["sh", str(QUICK_SH), "--help"], capture_output=True, text=True, check=False, cwd=REPO
    )
    assert help_run.returncode == 0
    assert "--gateway-host" in help_run.stdout
    assert "--allow-shared-origin" in help_run.stdout
    assert "no wildcard" in help_run.stdout
    # The difference between the layouts has to be stated where an operator reads it.
    assert "separate" in help_run.stdout
    assert "merged" in help_run.stdout
    text = _text()
    assert "--allow-shared-origin" in text
    assert "Install with routers on the panel" in text


def test_quick_install_summary_states_what_the_shared_origin_costs() -> None:
    """The last thing an operator reads must name the loss, not a doc reference only."""
    text = _text()
    summary = text[text.index("TunnelGate is installed on this host.") :]
    # The consequence is assembled per layout before the heredoc, so it is asserted
    # there: $SUMMARY_SECURITY is what the operator actually reads.
    assert "$SUMMARY_SECURITY" in summary
    assert "$SUMMARY_ROUTERS" in summary
    assert "a signed-in operator" in text
    assert "LuCI" in text
    assert "--gateway-host" in text
    assert "one DNS record" in text
    assert "no wildcard" in text
    # ... and the separate layout's summary has to say what keeps it separate.
    assert "Do not add routes.conf to the panel vhost" in text
    assert "do not aim the gateway name at the panel server block" in text
    # Both layouts have to reach the operator through the same two lines.
    assert "SECURITY NOTES" + chr(10) + "$SUMMARY_SECURITY" in text


def test_quick_install_treats_gateway_equal_to_host_as_merged() -> None:
    """Same name twice is the merged layout with extra steps; saying so beats pretending."""
    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            "--gateway-host",
            "gate.example.com",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
        stdin=subprocess.DEVNULL,
    )
    assert run.returncode == 1
    assert "same name as --host" in run.stderr or "same name as --host" in run.stdout
    assert "refusing to install the shared-origin layout unattended" in run.stderr


def test_behind_proxy_conf_is_http_only_and_includes_the_routes_inside_the_server() -> None:
    """The merged layout includes routes.conf INSIDE the panel server block.

    Including it at http level would install the per-router locations globally, and a
    separate server{} for the same name would shadow the panel - nginx serves the FIRST
    server block matching a name, so the panel would 404 while nginx -t stayed green.
    """
    text = BEHIND_PROXY_CONF.read_text()
    assert "listen 80 default_server;" in text
    directives = "\n".join(_directives(text))
    assert "ssl_certificate" not in directives, "this vhost must not reference a certificate"
    # HSTS over a plain-HTTP hop is a lie; the comment explaining that must survive, so
    # only directive lines are inspected.
    assert "Strict-Transport-Security" not in directives
    # The include must sit inside the server block: after "server {" and before the
    # first location, which is where nginx accepts server-level directives.
    start = text.index("server {")
    include = text.index("include /etc/nginx/tunnelgate/routes.conf;")
    first_location = text.index("location /assets/ {")
    assert start < include < first_location, "routes.conf must be included in the server block"
    assert "location / {" in text
    # One map per target variable, and never the one the TLS vhost already declares.
    assert text.count("map $http_upgrade $connection_upgrade {") == 1
    assert "map $http_upgrade $tg_connection_upgrade" not in text
    # The console WebSocket rides /api/, so that location must forward the upgrade.
    api = text[text.index("location /api/ {") :]
    api = api[: api.index("\n    }")]
    assert "proxy_http_version 1.1;" in api
    assert "proxy_set_header Upgrade" in api
    assert "$connection_upgrade" in api
    assert "proxy_read_timeout 3600s;" in api
    assert "proxy_buffering" in api and "off" in api


def test_behind_proxy_conf_and_the_tls_vhost_are_mutually_exclusive() -> None:
    """They both declare the same map, so an operator must be told which one to use."""
    behind = BEHIND_PROXY_CONF.read_text()
    assert "tunnelgate.conf" in behind
    assert TLS_CONF.exists()
    directive_maps = [
        line
        for line in _directives(TLS_CONF.read_text())
        if line.strip().startswith("map $http_upgrade")
    ]
    assert directive_maps == ["map $http_upgrade $connection_upgrade {"]
    assert behind.count("map $http_upgrade $connection_upgrade {") == 1


def test_every_environment_setting_is_written_inside_a_heredoc() -> None:
    """A TUNNELGATE_* line outside a heredoc is a shell assignment, not a setting.

    This is the bug this test was written for: the env writer was split into three pieces
    (base block, layout branch, shared tail) and the tail lost its heredoc opener. Nothing
    failed - the script ran, `sh -n` was happy, and the assignments simply vanished - so the
    panel started with none of those settings and fell back to defaults, including an
    authorized_keys path sshd never reads. Only an operator noticing "every router says
    Permission denied (publickey)" would have caught it, which is far too late.

    So: walk the script, track whether we are inside a heredoc, and require that every line
    assigning TUNNELGATE_<SOMETHING>= while writing the env file sits inside one.
    """
    text = _text()
    opener = 'cat >"$ENV_FILE" <<ENVEOF'
    start = text.index(opener)
    assert start > 0

    inside = False
    offenders: list[str] = []
    for line in text[start:].splitlines():
        stripped = line.strip()
        if stripped.endswith("<<ENVEOF") or stripped.endswith("<<'ENVEOF'"):
            inside = True
            continue
        if stripped == "ENVEOF":
            inside = False
            continue
        if not inside and stripped.startswith("TUNNELGATE_"):
            offenders.append(stripped)
    assert not offenders, (
        "these settings are outside any heredoc, so they become shell assignments and never "
        f"reach the environment file: {offenders}"
    )


def test_the_environment_file_gets_both_layouts_and_the_shared_tail() -> None:
    """The three heredocs must cover the layout branch AND the settings that follow it."""
    text = _text()
    for key in (
        "TUNNELGATE_PANEL_HOST=$HOST",
        "TUNNELGATE_PROXY_PLAIN_HTTP=true",
        "TUNNELGATE_GATEWAY_HOST=$HOST",
        "TUNNELGATE_GATEWAY_HOST=$GATEWAY_HOST",
        "TUNNELGATE_TRUSTED_PROXIES=",
        "TUNNELGATE_FORWARDED_ALLOW_HOPS=$PROXY_HOPS",
        "TUNNELGATE_DB_URL=",
        "TUNNELGATE_AUTHORIZED_KEYS_PATH=",
        "TUNNELGATE_SECRET_KEY=$SECRET",
        "TUNNELGATE_ADMIN_PASSWORD=$ADMIN_PW",
    ):
        assert key in text, f"the env writer must still emit {key}"


# ------------------------------------------------- password policy (WP-3)
def _generated_password_block(script: Path) -> str:
    """The lines that turn a base64 draw into TUNNELGATE_ADMIN_PASSWORD."""
    text = script.read_text()
    marker = "ADMIN_PW=$(openssl rand -base64 24"
    assert marker in text, f"{script.name} must generate the admin password"
    start = text.index(marker)
    end = text.index("esac", start)
    return text[start : end + len("esac")]


def test_generated_admin_passwords_always_carry_a_digit() -> None:
    """WP-3 rejects a single-character-class password; base64 can be all letters.

    An all-letter 24-char draw is rare (~1%) but happens, and then seed-admin exits 2
    and the install dies after writing the env file. Both installers must append a
    digit when the draw has none.
    """
    for script in (QUICK_SH, REPO / "scripts" / "setup-server.sh"):
        block = _generated_password_block(script)
        assert "*[0-9]*)" in block, f"{script.name} must test for an existing digit"
        assert 'ADMIN_PW="${ADMIN_PW}7"' in block, f"{script.name} must add a digit when absent"


# ------------------------------------------------- public SSH port (--ssh-port)
def test_quick_install_skips_the_ssh_port_dropin_on_the_default_port() -> None:
    """Port 22 needs no drop-in: a 'Port 22' line would only restate the default."""
    text = _text()
    assert 'if [ "$SSH_PORT" != "22" ]; then' in text
    assert "/etc/ssh/sshd_config.d/10-tunnelgate-port.conf" in text
    # A bare Port directive REPLACES the default 22, so both lines must be written.
    start = text.index("/etc/ssh/sshd_config.d/10-tunnelgate-port.conf")
    block = text[start : start + 600]
    assert "Port 22" in block, "the drop-in must keep 22 listed beside $SSH_PORT"
    assert "Port $SSH_PORT" in block


def test_quick_install_handles_socket_activated_sshd_for_the_extra_port() -> None:
    """On Debian 13 ssh.socket owns the listeners; Port lines alone open nothing."""
    text = _text()
    assert "systemctl is-active --quiet ssh.socket" in text
    assert "/etc/systemd/system/ssh.socket.d/10-tunnelgate-port.conf" in text
    start = text.index("/etc/systemd/system/ssh.socket.d/10-tunnelgate-port.conf")
    block = text[start : start + 800]
    assert "ListenStream=" in block
    assert "ListenStream=22" in block
    assert "ListenStream=$SSH_PORT" in block
    assert "systemctl restart ssh.socket" in block


def test_quick_install_requires_both_ports_to_listen_after_the_change() -> None:
    """A reload that loses 22 locks the operator out; losing $SSH_PORT breaks routers."""
    text = _text()
    start = text.index("ssh_listening() {")
    body = text[start : text.index("}", start)]
    assert "22" in body and "$SSH_PORT" in body, "ssh_listening must check both ports"


def test_quick_install_does_not_open_the_ssh_port_in_ufw() -> None:
    """The firewall step stays HTTP-only; a non-default SSH port is the edge's job."""
    for line in _ufw_lines():
        assert "SSH_PORT" not in line, f"ufw must not be asked to open the SSH port: {line}"
        assert "9445" not in line
    text = _text()
    assert "--ssh-port" in text and "TUNNELGATE_SSH_PORT=$SSH_PORT" in text
    # The summary has to say so, or an operator believes the port is already public.
    assert "make $SSH_PORT reachable from the fleet yourself" in text


def test_quick_install_rejects_a_bad_ssh_port() -> None:
    for bad in ("0", "65536", "abc", ""):
        run = subprocess.run(
            [
                "sh",
                str(QUICK_SH),
                "--host",
                "gate.example.com",
                "--allow-shared-origin",
                "--ssh-port",
                bad,
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
            cwd=REPO,
        )
        assert run.returncode != 0, f"--ssh-port {bad!r} should be rejected"
        assert "--ssh-port" in run.stderr


def test_quick_install_dry_run_reports_the_ssh_dial_address() -> None:
    run = subprocess.run(
        [
            "sh",
            str(QUICK_SH),
            "--host",
            "gate.example.com",
            "--allow-shared-origin",
            "--ssh-port",
            "9445",
            "--dry-run",
        ],
        capture_output=True,
        text=True,
        check=False,
        cwd=REPO,
    )
    assert run.returncode == 0, run.stderr
    assert "ssh dial" in run.stdout
    assert "gate.example.com:9445" in run.stdout


def test_setup_server_ships_the_same_ssh_port_handling() -> None:
    """setup-server.sh is the full-install sibling; both must add the port drop-ins."""
    text = (REPO / "scripts" / "setup-server.sh").read_text()
    assert "TUNNELGATE_SSH_PORT=$SSH_PORT" in text
    assert "/etc/ssh/sshd_config.d/10-tunnelgate-port.conf" in text
    assert "/etc/systemd/system/ssh.socket.d/10-tunnelgate-port.conf" in text
    assert "--ssh-port" in text


def test_quick_install_accepts_a_custom_panel_account() -> None:
    """--run-as NAME moves the panel, keeps tunnelgate as the SSH login, and wires the helper."""
    text = _text()
    assert "authorized_keys_reader()" in text
    assert "AuthorizedKeysCommandUser $KEY_READER" in text
    assert 'AuthorizedKeysCommand /bin/cat "$AUTHORIZED_KEYS"' in text
    assert "/etc/ssh/sshd_config.d/tunnelgate-authorized-keys.conf" in text
    assert "check_run_as_name" in text
    assert "--run-as must be user, root or a plain account name" in text
    assert "DATA_DIR=/var/lib/$RUN_USER/data" in text


def test_setup_server_accepts_a_custom_panel_account() -> None:
    """The full-install sibling supports the same custom account and helper drop-in."""
    text = (REPO / "scripts" / "setup-server.sh").read_text()
    assert "--run-as" in text
    assert "--data-dir" in text
    assert "tunnelgate-authorized-keys.conf" in text
    assert 'AuthorizedKeysCommand /bin/cat "$DATA_DIR/.ssh/authorized_keys"' in text
    assert "AuthorizedKeysCommandUser $RUN_USER" in text
    assert "s#^User=tunnelgate\\$#User=$RUN_USER#" in text
    assert "s#^Group=tunnelgate\\$#Group=$RUN_GROUP#" in text


def test_installers_refuse_a_data_dir_under_tmp() -> None:
    """The shipped unit sets PrivateTmp=yes, so a database under /tmp would vanish."""
    for script in (QUICK_SH, REPO / "scripts" / "setup-server.sh"):
        text = script.read_text()
        assert "/tmp/*" in text or "PrivateTmp" in text, script.name


def test_setup_server_runs_the_panel_commands_as_the_service_account() -> None:
    """init-db as root would leave the custom account unable to write its own database."""
    text = (REPO / "scripts" / "setup-server.sh").read_text()
    assert 'chown -R "$RUN_USER:$RUN_GROUP" "$REPO"' in text
    assert 'chown "$RUN_USER:$RUN_GROUP" "$f"' in text


# ------------------------------------------------- rotate-key confirmation
def test_rotate_key_of_an_installed_router_requires_confirmation() -> None:
    """A mis-click must not revoke the key a live tunnel is using."""
    text = (REPO / "app" / "api" / "routers.py").read_text()
    assert "rotate_confirmation_required" in text
    assert 'details={"requires_confirmation": True}' in text
    assert "confirm: bool = Query(default=False)" in text


def test_rotate_key_dialog_requires_the_router_name_for_installed_routers() -> None:
    dialog = (REPO / "web" / "src" / "components" / "RotateKeyDialog.tsx").read_text()
    assert "rotate-confirm-name" in dialog
    assert "installed" in dialog
    for page in ("Hosts.tsx", "RouterDetail.tsx", "NewRouter.tsx"):
        body = (REPO / "web" / "src" / "pages" / page).read_text()
        assert "RotateKeyDialog" in body, f"{page} must use the shared rotate dialog"
    assert (
        "api.rotateKey(id, { confirm: true })"
        in (REPO / "web" / "src" / "pages" / "Hosts.tsx").read_text()
    )
