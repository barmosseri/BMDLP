import typer
import os
import requests
import re
import shutil
import subprocess  # nosec B404 - fixed argument lists only
import sys
import tempfile
from typing import Optional

from src import LEGACY_ENV_ADOPTED, __version__
from src.config import config

app = typer.Typer()


SSL_BUMP_DEPRECATED = (
    "WARNING: ssl_bump is deprecated and no longer has any effect.\n"
    "  It never enabled TLS interception, whatever the name suggested: its\n"
    "  only effect was to disable verification of the upstream server's\n"
    "  certificate, and it was on by default.\n"
    "  Verification is now ON. If you really need to talk to an upstream\n"
    "  with an untrusted certificate, ask for it explicitly with\n"
    "  --upstream-insecure (or proxy.upstream_insecure in config.yaml)."
)

# Distinct exit codes so a wrapper script can tell these apart; every failure
# used to exit 1, which is indistinguishable from any other error.
EXIT_MITMDUMP_MISSING = 3
EXIT_EMPTY_TERM = 4
EXIT_VAULT_MANAGED_TERMS = 5

UPSTREAM_INSECURE_WARNING = (
    "WARNING: upstream TLS certificate verification is DISABLED.\n"
    "  The proxy will accept any certificate the upstream presents, so the\n"
    "  prompts it forwards can be intercepted and altered in transit.\n"
    "  Redaction does not protect you from that. Use this only against a\n"
    "  known upstream with a private CA, never on the open internet."
)


def _version_callback(value: bool):
    if value:
        typer.echo(f"bmdlp {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the version and exit.",
    ),
):
    """BMDLP proxy."""


@app.command()
def version():
    """Print the running version."""
    typer.echo(f"bmdlp {__version__}")


@app.command()
def start(
    port: Optional[int] = None,
    host: Optional[str] = None,
    upstream_insecure: Optional[bool] = None,
    ssl_bump: Optional[bool] = None,
    workers: Optional[int] = typer.Option(
        None, help="Proxy processes (default: proxy.workers; 0 = auto). Use >1 for many users."
    ),
):
    """
    Start the DLP Proxy.
    """
    # Fall back to config.yaml / BMDLP_* env vars when not given on the CLI.
    port = port if port is not None else config.proxy.port
    host = host if host is not None else config.proxy.host

    if ssl_bump is not None or config.proxy.ssl_bump is not None:
        typer.secho(SSL_BUMP_DEPRECATED, fg=typer.colors.YELLOW, err=True)
    if LEGACY_ENV_ADOPTED:
        typer.secho("Using pre-rename variables " + ", ".join(sorted(LEGACY_ENV_ADOPTED))
                    + "; rename them to BMDLP_* (setup-network.bat does this for its own).",
                    fg=typer.colors.YELLOW, err=True)

    if upstream_insecure is None:
        upstream_insecure = config.proxy.upstream_insecure

    typer.echo(
        f"Starting DLP Proxy on {host}:{port}... "
        f"(BMDLP, startup mode: {config.dual.mode})"
    )
    if config.dual.dashboard_enabled:
        typer.echo(
            f"Dashboard: http://{config.dual.dashboard_host}:{config.dual.dashboard_port}/"
        )

    # Construct mitmdump command.
    # NOTE: --ssl-version-client/--ssl-version-server were removed in
    # mitmproxy; the current spelling is --set tls_version_*_min.
    cmd = [
        "mitmdump",
        "-s",
        "src/dual/entry.py",
        "-p",
        str(port),
        "--listen-host",
        str(host),
        "--set",
        "tls_version_client_min=TLS1_2",
        "--set",
        "tls_version_server_min=TLS1_2",
    ]

    if upstream_insecure:
        cmd.extend(["--ssl-insecure"])
        typer.secho(UPSTREAM_INSECURE_WARNING, fg=typer.colors.RED, err=True)

    # Set PYTHONPATH so mitmproxy can find src modules
    env = os.environ.copy()
    env["PYTHONPATH"] = os.getcwd()

    # Prefer the mitmdump installed next to this Python (an unactivated venv).
    exe = shutil.which("mitmdump", path=os.path.dirname(sys.executable)) or "mitmdump"

    if workers is None:
        workers = config.proxy.worker_count()
    elif workers <= 0:
        workers = config.proxy.model_copy(update={"workers": 0}).worker_count()
    if workers > 1:
        # One coordinator (dashboard, PAC, shared state) and `workers` proxy
        # processes; the PAC file spreads clients across their ports.
        ports = [port] + [config.proxy.worker_base_port + i for i in range(workers - 1)]
        if port in ports[1:]:
            typer.echo(f"Error: proxy.worker_base_port overlaps the proxy port {port}.")
            raise typer.Exit(2)
        typer.echo(f"Proxy workers: {workers} (ports {', '.join(map(str, ports))}; "
                   "PAC clients are spread across them automatically)")
        cmd = [sys.executable, "-m", "src.dual.cluster", "--ports", ",".join(map(str, ports)),
               "--", exe, *cmd[1:]]
        exe = sys.executable

    try:
        _launch(exe, cmd, env)
    except FileNotFoundError as exc:
        typer.echo("Error: mitmdump not found. Are you in the poetry shell?")
        raise typer.Exit(EXIT_MITMDUMP_MISSING) from exc


RESTART_EXIT_CODE = 75  # src/dual/entry.py exits with this when its code changed


def _launch(exe, cmd, env):
    """Run mitmdump in the foreground (Windows has no real exec) and relaunch
    it when it exits asking for a restart after a code change."""
    while True:
        try:
            rc = subprocess.call([exe, *cmd[1:]], env=env)  # nosec B603 - fixed argument list, no shell
        except KeyboardInterrupt:
            rc = 130
        if rc != RESTART_EXIT_CODE:
            raise typer.Exit(rc)
        typer.echo("Restarting DLP Proxy...")


def _dashboard_stats() -> dict | None:
    """Read live counters from the dashboard's /api/stats (the dual pipeline).

    Needs BMDLP_ADMIN_PASSWORD (and BMDLP_ADMIN_USER if the admin isn't "admin").
    """
    password = os.environ.get("BMDLP_ADMIN_PASSWORD")
    if not password:
        return None
    host = config.dual.dashboard_host
    if host in ("0.0.0.0", "::", ""):  # nosec B104 - wildcard host is normalized here, not bound
        host = "127.0.0.1"
    base = f"http://{host}:{config.dual.dashboard_port}"
    with requests.Session() as s:
        s.post(f"{base}/login", data={"username": os.environ.get("BMDLP_ADMIN_USER", "admin"),
                                      "password": password}, timeout=10)
        r = s.get(f"{base}/api/stats", timeout=10)
        if r.status_code != 200 or "json" not in r.headers.get("content-type", ""):
            raise RuntimeError(f"dashboard login or /api/stats failed at {base} (HTTP {r.status_code})")
        return r.json()


@app.command()
def stats():
    """
    Show live stats from the dashboard (or the Prometheus endpoint).
    """
    try:
        snap = _dashboard_stats()
    except Exception as e:
        typer.echo(f"Dashboard stats unavailable: {e}")
        snap = None
    if snap is not None:
        c = snap.get("counters", {})
        lat = snap.get("latency_ms", {})
        typer.echo("DLP Proxy Stats (dashboard):")
        typer.echo(f"  Total Requests: {c.get('requests_total', 0)}")
        for action in ("allow", "mask", "block", "review"):
            typer.echo(f"  {action.capitalize()}: {c.get('action_' + action, 0)}")
        typer.echo(f"  Entities Detected: {sum(snap.get('entity_types', {}).values())}")
        typer.echo(f"  Latency p50/p95: {lat.get('p50')} / {lat.get('p95')} ms")
        return

    metrics_port = config.proxy.metrics_port
    metrics_url = f"http://localhost:{metrics_port}"
    try:
        response = requests.get(metrics_url, timeout=10)
        response.raise_for_status()
        metrics = response.text
    except Exception as e:
        typer.echo(f"Failed to fetch metrics from {metrics_url}: {e}")
        typer.echo("Ensure the proxy is running.")
        typer.echo("Set BMDLP_ADMIN_PASSWORD to read the live dashboard stats instead.")
        raise typer.Exit(1) from e

    # Parse simple metrics using regex
    def get_metric(name):
        match = re.search(f"^{re.escape(name)} ([\\d\\.eE+-]+)", metrics, re.MULTILINE)
        return float(match.group(1)) if match else 0

    def sum_labelled_metric(name, label_filter=""):
        """Sum a labelled counter across its label values.

        dlp_pii_detected_total is emitted per type, as
        `dlp_pii_detected_total{type="PERSON"} 3.0`, so the unlabelled
        pattern above never matches it -- which is why it was missing from
        this command despite README listing it.
        """
        pattern = rf"^{re.escape(name)}\{{[^}}]*{re.escape(label_filter)}[^}}]*\}} ([\d\.eE+-]+)"
        return sum(float(v) for v in re.findall(pattern, metrics, re.MULTILINE))

    if re.search(r"^bmdlp_requests_total ", metrics, re.MULTILINE):
        typer.echo("DLP Proxy Stats (Prometheus):")
        typer.echo(f"  Total Requests: {int(get_metric('bmdlp_requests_total'))}")
        for action in ("allow", "mask", "block", "review"):
            n = sum_labelled_metric("bmdlp_decisions_total", f'action="{action}"')
            typer.echo(f"  {action.capitalize()}: {int(n)}")
        typer.echo(f"  Entities Detected: {int(sum_labelled_metric('bmdlp_entities_detected_total'))}")
        return

    total_requests = get_metric("dlp_requests_total")
    redacted_requests = get_metric("dlp_redacted_total")
    active_connections = get_metric("dlp_active_connections")
    pii_detected = sum_labelled_metric("dlp_pii_detected_total")

    typer.echo("DLP Proxy Stats (Prometheus):")
    typer.echo(f"  Total Requests: {int(total_requests)}")
    typer.echo(f"  Redacted Requests: {int(redacted_requests)}")
    typer.echo(f"  PII Entities Detected: {int(pii_detected)}")
    typer.echo(f"  Active Connections: {int(active_connections)}")


TERMS_BACKUP_SUFFIX = ".bak"


def write_terms_atomically(terms_file: str, terms: list) -> str:
    """Replace `terms_file` with `terms`, keeping the previous copy alongside.

    The old in-place append could be interrupted between open() and the
    buffered write reaching disk, leaving anything from no change at all to a
    truncated trailing line -- which the next start would load as a keyword.
    Writing to a temp file and renaming makes the update all-or-nothing.

    The `.bak` written first is the known-good state to restore from if the
    file is later damaged; there was previously nothing to recover from.

    Returns the backup path (which may not exist on a first write).
    """
    directory = os.path.dirname(os.path.abspath(terms_file)) or "."
    backup_path = terms_file + TERMS_BACKUP_SUFFIX

    if os.path.exists(terms_file):
        shutil.copy2(terms_file, backup_path)

    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".terms-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("".join(f"{term}\n" for term in terms))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, terms_file)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise

    # Without fsync on the directory the rename itself can still be lost.
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return backup_path  # platform without directory fds; the rename stands
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

    return backup_path


@app.command()
def add_term(
    term: Optional[str] = typer.Argument(
        None,
        help="Term to add. Omit it to be prompted without echo, which keeps "
        "the secret out of shell history and the process list.",
    ),
):
    """
    Add a static term to the blacklist.
    """
    if term is None:
        term = typer.prompt("Term", hide_input=True, default="", show_default=False)
        shown = "the term"
    else:
        shown = f"'{term}'"
    if not term or term.strip() == "":
        typer.echo("Error: Term cannot be empty or whitespace-only.")
        raise typer.Exit(EXIT_EMPTY_TERM)

    provider_type = config.dlp.secrets_provider.type
    if provider_type == "vault":
        typer.echo(
            "Error: Configured to use Vault. Add secrets directly in Vault."
        )
        raise typer.Exit(EXIT_VAULT_MANAGED_TERMS)

    terms_file = config.dlp.static_terms_file

    existing = []
    if os.path.exists(terms_file):
        with open(terms_file, "r", encoding="utf-8") as f:
            existing = [line.strip() for line in f if line.strip()]

    if term in existing:
        typer.echo(f"{shown[0].upper()}{shown[1:]} already exists in {terms_file}.")
        return

    backup_path = write_terms_atomically(terms_file, existing + [term])
    typer.echo(f"Added {shown} to {terms_file}.")

    if os.path.exists(backup_path):
        typer.echo(f"Previous contents saved to {backup_path}.")

    typer.echo(
        f"A running proxy re-reads {terms_file} within "
        f"{int(config.dlp.reload_interval)}s. No restart needed."
    )


if __name__ == "__main__":
    app()
