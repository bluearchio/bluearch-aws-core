"""Typer CLI for the BlueArch Core local runtime."""

from __future__ import annotations

import os
import re
import shlex
import signal
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import requests
import typer
import uvicorn
from rich.console import Console

from . import __version__
from .config import DEFAULT_HOST, DEFAULT_PORT, PATHS
from .database import initialize_database
from .migrations import migrate_database
from .product_versions import MINIMUM_PRODUCT_VERSIONS
from .security import ensure_service_token
from .tls import configure_tls_ca_bundle

console = Console()
app = typer.Typer(help="BlueArch Core shared local runtime.")
setup_app = typer.Typer(help="Setup and deployed infrastructure commands.")
db_app = typer.Typer(help="Core database commands.")
event_sync_app = typer.Typer(help="Event sync queue commands.")
app.add_typer(setup_app, name="setup")
app.add_typer(db_app, name="db")
app.add_typer(event_sync_app, name="event-sync")

DEFAULT_DAEMON_READY_TIMEOUT_SECONDS = 90.0
DAEMON_READY_POLL_INTERVAL_SECONDS = 0.1
DAEMON_READY_TIMEOUT_ENV = "BLUEARCH_CORE_DAEMON_READY_TIMEOUT_SECONDS"
DEFAULT_WEB_APP_VERSION_TIMEOUT_SECONDS = 60.0
WEB_APP_VERSION_TIMEOUT_ENV = "BLUEARCH_CORE_WEB_APP_VERSION_TIMEOUT_SECONDS"
DEFAULT_WEB_APP_START_TIMEOUT_SECONDS = 120.0
WEB_APP_START_TIMEOUT_ENV = "BLUEARCH_CORE_WEB_APP_START_TIMEOUT_SECONDS"
DEFAULT_WEB_APP_STOP_TIMEOUT_SECONDS = 20.0
WEB_APP_STOP_TIMEOUT_ENV = "BLUEARCH_CORE_WEB_APP_STOP_TIMEOUT_SECONDS"
PUBLIC_CORE_EXECUTABLE = "bluearch-aws-core"
PUBLIC_CORE_EXECUTABLE_NAMES = frozenset({PUBLIC_CORE_EXECUTABLE, f"{PUBLIC_CORE_EXECUTABLE}.bin"})


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", help="Show version and exit."),
):
    if version:
        console.print(f"{PUBLIC_CORE_EXECUTABLE} {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())
        raise typer.Exit()


@app.command()
def start(
    host: str = typer.Option(DEFAULT_HOST, "--host", help="Host to bind."),
    port: int = typer.Option(DEFAULT_PORT, "--port", help="Port to bind."),
    daemon: bool = typer.Option(False, "--daemon", help="Run in the background."),
    web_apps: str = typer.Option(
        "all",
        "--web-apps",
        help=(
            "Comma-separated web apps to start when daemonized: all, bluearch-aws-ops, "
            "bluearch-aws-tags, bluearch-aws-governance."
        ),
        hidden=True,
    ),
    web_host: str = typer.Option(
        "127.0.0.1",
        "--web-host",
        help="Host used for product web dashboards.",
        hidden=True,
    ),
):
    """Start the local BlueArch Core API."""
    PATHS.ensure()
    configure_tls_ca_bundle()
    _prepare_local_development_aliases()
    try:
        _stop_known_core_servers(port, host)
    except PermissionError as exc:
        console.print(f"[red]{PUBLIC_CORE_EXECUTABLE} could not update its local runtime files.[/red]")
        console.print(f"[dim]{exc}[/dim]")
        console.print("[cyan]Fix permissions and retry:[/cyan] chown -R $(whoami) ~/.bluearch-core")
        raise typer.Exit(1) from exc
    if not _is_port_available(host, port):
        if _is_core_api_running(host, port):
            console.print(f"[yellow]{PUBLIC_CORE_EXECUTABLE} is already responding on http://{host}:{port}.[/yellow]")
            console.print("[dim]No restart was performed because the listener PID could not be resolved.[/dim]")
            if daemon:
                results = _start_web_apps(selection=web_apps, host=web_host, core_url=_core_url_for_web_apps(host, port))
                _print_web_app_summary(results)
            return
        console.print(f"[red]Port {port} is already in use by a non-{PUBLIC_CORE_EXECUTABLE} process.[/red]")
        console.print(f"[dim]Inspect it with: lsof -nP -iTCP:{port} -sTCP:LISTEN[/dim]")
        raise typer.Exit(1)
    ensure_service_token()
    migrate_database(import_legacy=True)
    if daemon:
        log_path = PATHS.log_dir / "bluearch-core.log"
        cmd = _daemon_server_command(host, port)
        with log_path.open("ab") as log:
            process = subprocess.Popen(cmd, stdout=log, stderr=log, start_new_session=True)
        PATHS.pid_path.write_text(str(process.pid), encoding="utf-8")
        _wait_for_daemon(process, host, port, log_path)
        console.print(f"[green]{PUBLIC_CORE_EXECUTABLE}:[/green] http://{host}:{port} (pid {process.pid})")
        results = _start_web_apps(selection=web_apps, host=web_host, core_url=_core_url_for_web_apps(host, port))
        _print_web_app_summary(results)
        return
    uvicorn.run("bluearch_core.app:app", host=host, port=port, proxy_headers=True)


@app.command("run-server", hidden=True)
def run_server(
    host: str = typer.Option(DEFAULT_HOST, "--host", help="Host to bind."),
    port: int = typer.Option(DEFAULT_PORT, "--port", help="Port to bind."),
):
    """Internal daemon entry point for packaged binaries."""
    PATHS.ensure()
    configure_tls_ca_bundle()
    ensure_service_token()
    migrate_database(import_legacy=True)
    uvicorn.run("bluearch_core.app:app", host=host, port=port, proxy_headers=True)


@app.command()
def stop(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    web_apps: str = typer.Option(
        "all",
        "--web-apps",
        help=(
            "Comma-separated web apps to stop: all, bluearch-aws-ops, bluearch-aws-tags, "
            "bluearch-aws-governance."
        ),
    ),
):
    """Stop the daemon and product web dashboard daemons."""
    PATHS.ensure()
    web_failures = _stop_web_apps(selection=web_apps)
    stopped = _stop_known_core_servers(port, host)
    if stopped:
        console.print(f"[green]Stopped {PUBLIC_CORE_EXECUTABLE}.[/green]")
        if web_failures:
            raise typer.Exit(1)
        return

    if not _listener_pids(port):
        console.print(f"[yellow]{PUBLIC_CORE_EXECUTABLE} is not running.[/yellow]")
        PATHS.pid_path.unlink(missing_ok=True)
        if web_failures:
            raise typer.Exit(1)
        return

    if _is_core_api_running(host, port):
        console.print(
            f"[yellow]{PUBLIC_CORE_EXECUTABLE} is responding on port {port}, "
            "but no verified public process ID could be stopped.[/yellow]"
        )
    else:
        console.print(f"[red]Port {port} is in use by a non-{PUBLIC_CORE_EXECUTABLE} process.[/red]")
    console.print(f"[dim]Inspect it with: lsof -nP -iTCP:{port} -sTCP:LISTEN[/dim]")
    raise typer.Exit(1)


@app.command()
def status(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    """Show local daemon status."""
    pid = _read_pid()
    running = _is_pid_running(pid)
    console.print(f"Process: {'running' if running else 'stopped'}")
    if pid:
        console.print(f"PID: {pid}")
    try:
        response = requests.get(f"http://{host}:{port}/api/v1/core/health", timeout=2)
        console.print(f"API: {response.status_code} {response.json().get('status')}")
    except Exception as exc:
        console.print(f"API: unavailable ({exc})")


def _stop_known_core_servers(target_port: int, host: str = DEFAULT_HOST) -> list[int]:
    """Stop only processes whose command line identifies this public Core."""
    listener_pids = _listener_pids(target_port)
    pids = set(listener_pids)
    pid = _read_pid()
    if pid:
        pids.add(pid)

    stopped = []
    for pid in sorted(pids):
        if pid == os.getpid() or not _is_pid_running(pid):
            continue
        if _is_bluearch_core_process(pid):
            _terminate_process(pid)
            stopped.append(pid)

    if stopped:
        console.print(
            f"[yellow]Stopped existing {PUBLIC_CORE_EXECUTABLE} process(es): "
            f"{', '.join(map(str, stopped))}[/yellow]"
        )

    if not _is_pid_running(_read_pid()):
        PATHS.pid_path.unlink(missing_ok=True)
    return stopped


def _is_port_available(host: str, port: int) -> bool:
    test_host = "127.0.0.1" if host == "0.0.0.0" else host
    if _listener_pids(port):
        return False
    try:
        with socket.create_connection((test_host, port), timeout=0.2):
            return False
    except (ConnectionRefusedError, TimeoutError, OSError):
        return True


def _is_core_api_running(host: str, port: int) -> bool:
    test_host = "127.0.0.1" if host == "0.0.0.0" else host
    try:
        response = requests.get(f"http://{test_host}:{port}/api/v1/core/health", timeout=0.3)
        return response.status_code == 200 and response.json().get("service") == "bluearch-core"
    except Exception:
        return False


def _listener_pids(port: int) -> set[int]:
    pids: set[int] = set()
    try:
        import psutil

        for conn in psutil.net_connections(kind="inet"):
            if conn.status == "LISTEN" and conn.laddr and conn.laddr.port == port and conn.pid:
                pids.add(conn.pid)
    except Exception:
        try:
            proc = subprocess.run(
                ["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-t"],
                capture_output=True,
                text=True,
                check=False,
            )
            for line in proc.stdout.splitlines():
                try:
                    pids.add(int(line.strip()))
                except ValueError:
                    pass
        except Exception:
            pass
    return pids


def _is_bluearch_core_process(pid: int) -> bool:
    """Return true only for the public packaged command or known source entry points."""
    raw_cmdline = _process_cmdline(pid)
    try:
        tokens = shlex.split(raw_cmdline)
    except ValueError:
        return False
    if not tokens:
        return False

    executable_name = Path(tokens[0]).name
    arguments = tokens[1:]
    if executable_name in PUBLIC_CORE_EXECUTABLE_NAMES:
        return any(argument in {"start", "run-server"} for argument in arguments)

    if not _is_python_executable_name(executable_name):
        return False
    if _contains_module_invocation(arguments, "bluearch_core.cli"):
        return any(argument in {"start", "run-server"} for argument in arguments)
    return _contains_module_invocation(arguments, "uvicorn") and "bluearch_core.app:app" in arguments


def _is_python_executable_name(name: str) -> bool:
    return bool(re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", name))


def _contains_module_invocation(arguments: list[str], module: str) -> bool:
    return any(
        arguments[index : index + 2] == ["-m", module]
        for index in range(max(0, len(arguments) - 1))
    )


def _process_cmdline(pid: int) -> str:
    try:
        import psutil

        return shlex.join(psutil.Process(pid).cmdline())
    except Exception:
        try:
            proc = subprocess.run(
                ["ps", "-p", str(pid), "-o", "command="],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.stdout.strip()
        except Exception:
            return ""


def _terminate_process(pid: int) -> None:
    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return
    for _ in range(50):
        if not _is_pid_running(pid):
            return
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def _wait_for_daemon(process: subprocess.Popen, host: str, port: int, log_path: Path) -> None:
    url = f"http://{host}:{port}/api/v1/core/health"
    deadline = time.monotonic() + _daemon_ready_timeout_seconds()
    while time.monotonic() < deadline:
        if process.poll() is not None:
            PATHS.pid_path.unlink(missing_ok=True)
            console.print(f"[red]{PUBLIC_CORE_EXECUTABLE} exited before it became ready. See logs: {log_path}[/red]")
            raise typer.Exit(1)
        try:
            response = requests.get(url, timeout=0.2)
            if response.status_code < 500:
                return
        except requests.RequestException:
            pass
        time.sleep(DAEMON_READY_POLL_INTERVAL_SECONDS)

    _terminate_process(process.pid)
    PATHS.pid_path.unlink(missing_ok=True)
    console.print(f"[red]{PUBLIC_CORE_EXECUTABLE} did not become ready on {url}. See logs: {log_path}[/red]")
    raise typer.Exit(1)


def _daemon_ready_timeout_seconds() -> float:
    raw = os.environ.get(DAEMON_READY_TIMEOUT_ENV)
    if not raw:
        return DEFAULT_DAEMON_READY_TIMEOUT_SECONDS
    try:
        return max(float(raw), DAEMON_READY_POLL_INTERVAL_SECONDS)
    except ValueError:
        return DEFAULT_DAEMON_READY_TIMEOUT_SECONDS


def _daemon_server_command(host: str, port: int) -> list[str]:
    if _is_packaged_runtime():
        return [
            sys.executable,
            "run-server",
            "--host",
            host,
            "--port",
            str(port),
        ]
    return [
        sys.executable,
        "-m",
        "uvicorn",
        "bluearch_core.app:app",
        "--host",
        host,
        "--port",
        str(port),
        "--proxy-headers",
    ]


def _is_packaged_runtime() -> bool:
    executable_name = Path(sys.executable).name
    if executable_name not in PUBLIC_CORE_EXECUTABLE_NAMES:
        return False
    if getattr(sys, "frozen", False):
        return True
    main_module = sys.modules.get("__main__")
    return getattr(main_module, "__compiled__", None) is not None or executable_name in PUBLIC_CORE_EXECUTABLE_NAMES


def _prepare_local_development_aliases() -> None:
    """Refresh local command shims when running from a BlueArch workspace checkout."""
    workspace_root = Path(__file__).resolve().parents[2]
    makefile = workspace_root / "Makefile"
    alias_file = workspace_root / ".bluearch-local-aliases"
    local_bin = workspace_root / ".local-bin"
    command_name = Path(sys.argv[0]).name
    if command_name != "bluearch-core-local" and not alias_file.exists():
        return
    if not makefile.exists():
        return

    subprocess.run(
        ["make", "-s", "aliases"],
        cwd=workspace_root,
        check=False,
        capture_output=True,
        text=True,
    )
    if local_bin.exists():
        os.environ["PATH"] = f"{local_bin}{os.pathsep}{os.environ.get('PATH', '')}"


@dataclass(frozen=True)
class WebAppSpec:
    key: str
    label: str
    display_name: str
    env_var: str
    commands: tuple[str, ...]
    port: int
    install_command: str
    dev_install_command: str
    minimum_version: str


@dataclass(frozen=True)
class WebAppStartResult:
    spec: WebAppSpec
    status: Literal["started", "missing", "failed", "outdated", "unsupported"]
    url: str
    message: str = ""
    exit_code: int = 0


@dataclass(frozen=True)
class WebAppVersionCheck:
    status: Literal["ok", "failed", "outdated", "unsupported"]
    message: str = ""


WEB_APP_SPECS = (
    WebAppSpec(
        "bluearch",
        "bluearch-aws-ops",
        "bluearch-aws-ops web",
        "BLUEARCH_CORE_BLUEARCH_CMD",
        ("bluearch-aws-ops", "bluearch-local"),
        8095,
        "brew trust --formula bluearchio/tap/bluearch-aws-ops && "
        "brew install bluearchio/tap/bluearch-aws-ops",
        "pipx install -e ../bluearch-aws-ops",
        MINIMUM_PRODUCT_VERSIONS.get("bluearch", "0.0.0"),
    ),
    WebAppSpec(
        "tag-manager",
        "bluearch-aws-tags",
        "bluearch-aws-tags web",
        "BLUEARCH_CORE_TAG_MANAGER_CMD",
        ("bluearch-aws-tags", "tag-manager-local"),
        8096,
        "brew trust --formula bluearchio/tap/bluearch-aws-tags && "
        "brew install bluearchio/tap/bluearch-aws-tags",
        "pipx install -e ../bluearch-aws-tags",
        MINIMUM_PRODUCT_VERSIONS.get("tag-manager", "0.0.0"),
    ),
    WebAppSpec(
        "governance-hub",
        "bluearch-aws-governance",
        "bluearch-aws-governance web",
        "BLUEARCH_CORE_GOVERNANCE_CMD",
        ("bluearch-aws-governance", "cloud-governance-local"),
        8097,
        "brew trust --formula bluearchio/tap/bluearch-aws-governance && "
        "brew install bluearchio/tap/bluearch-aws-governance",
        "pipx install -e ../bluearch-aws-governance",
        MINIMUM_PRODUCT_VERSIONS.get("governance-hub", "0.0.0"),
    ),
)

SEMVER_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?\b")
COMMIT_SHA_RE = re.compile(r"\b[0-9a-f]{7,40}\b", re.IGNORECASE)


def _start_web_apps(selection: str, host: str, core_url: str | None = None) -> list[WebAppStartResult]:
    selected = _selected_web_apps(selection)
    if not selected:
        return []
    core_url = core_url or _core_url_for_web_apps(DEFAULT_HOST, DEFAULT_PORT)

    results: list[WebAppStartResult | None] = [None] * len(selected)
    with ThreadPoolExecutor(max_workers=len(selected)) as executor:
        future_to_index = {
            executor.submit(_start_single_web_app, spec, host, core_url): index
            for index, spec in enumerate(selected)
        }
        for future in as_completed(future_to_index):
            index = future_to_index[future]
            try:
                results[index] = future.result()
            except Exception as exc:
                spec = selected[index]
                results[index] = WebAppStartResult(
                    spec=spec,
                    status="failed",
                    url=f"http://{host}:{spec.port}",
                    message=str(exc),
                    exit_code=1,
                )
    return [result for result in results if result is not None]


def _start_single_web_app(spec: WebAppSpec, host: str, core_url: str) -> WebAppStartResult:
    url = f"http://{host}:{spec.port}"
    executable = _resolve_web_app_executable(spec)
    if executable is None:
        return WebAppStartResult(spec=spec, status="missing", url=url)
    version_check = _check_web_app_version(spec, executable)
    if version_check.status != "ok":
        return WebAppStartResult(
            spec=spec,
            status=version_check.status,
            url=url,
            message=version_check.message,
            exit_code=1,
        )

    cmd = [
        executable,
        "web",
        "start",
        "--daemon",
        "--host",
        host,
        "--port",
        str(spec.port),
    ]
    if spec.key in {"bluearch", "tag-manager"}:
        cmd.append("--no-browser")

    env = os.environ.copy()
    env["BLUEARCH_CORE_MANAGED_WEB_START"] = "1"
    env["BLUEARCH_CORE_URL"] = core_url
    try:
        result = subprocess.run(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            env=env,
            timeout=_web_app_start_timeout_seconds(),
        )
    except subprocess.TimeoutExpired as exc:
        output = "\n".join(
            part.strip()
            for part in (exc.stderr, exc.stdout)
            if isinstance(part, str) and part.strip()
        )
        message = f"Timed out starting {spec.label} from {executable}."
        if output:
            message = f"{output}\n{message}"
        return WebAppStartResult(
            spec=spec,
            status="failed",
            url=url,
            message=message,
            exit_code=1,
        )

    output = "\n".join(part.strip() for part in (result.stderr, result.stdout) if part and part.strip())
    if result.returncode != 0:
        return WebAppStartResult(
            spec=spec,
            status="failed",
            url=url,
            message=output,
            exit_code=result.returncode,
        )
    ready, ready_message = _wait_for_web_app_ready(host, spec.port)
    if not ready:
        message = ready_message
        if output:
            message = f"{output}\n{message}"
        return WebAppStartResult(
            spec=spec,
            status="failed",
            url=url,
            message=message,
            exit_code=1,
        )
    return WebAppStartResult(spec=spec, status="started", url=url)


def _wait_for_web_app_ready(host: str, port: int) -> tuple[bool, str]:
    health_url = f"http://{_test_host(host)}:{port}/api/v1/system/health"
    deadline = time.monotonic() + 8
    last_error = ""
    while time.monotonic() < deadline:
        try:
            response = requests.get(health_url, timeout=0.3)
            if response.status_code < 500:
                return True, ""
            last_error = f"HTTP {response.status_code}"
        except requests.RequestException as exc:
            last_error = str(exc)
        time.sleep(0.2)
    detail = f": {last_error}" if last_error else ""
    return False, f"{health_url} did not become ready{detail}."


def _test_host(host: str) -> str:
    return "127.0.0.1" if host == "0.0.0.0" else host


def _core_url_for_web_apps(host: str, port: int) -> str:
    return f"http://{_test_host(host)}:{port}"


def _print_web_app_summary(results: list[WebAppStartResult]) -> None:
    if not results:
        return
    console.print("[bold]web apps:[/bold]")
    failures = 0
    for result in results:
        if result.status == "started":
            console.print(f"  [green]{result.spec.display_name}:[/green] {result.url}")
            continue
        if result.status == "missing":
            console.print(
                f"  [yellow]{result.spec.display_name}:[/yellow] "
                f"NOT INSTALLED. Install by running: {result.spec.install_command}"
            )
            continue
        if result.status == "unsupported":
            failures += 1
            console.print(f"  [red]{result.spec.display_name}:[/red] UNSUPPORTED.")
            if result.message:
                console.print(f"    [dim]{result.message}[/dim]")
            continue
        if result.status == "outdated":
            failures += 1
            console.print(f"  [red]{result.spec.display_name}:[/red] OUTDATED.")
            if result.message:
                console.print(f"    [dim]{result.message}[/dim]")
            continue
        failures += 1
        console.print(
            f"  [red]{result.spec.display_name}:[/red] FAILED "
            f"(exit {result.exit_code})."
        )
        if result.message:
            console.print(f"    [dim]{result.message.splitlines()[-1]}[/dim]")
    if failures:
        raise typer.Exit(1)


def _stop_web_apps(selection: str) -> int:
    selected = _selected_web_apps(selection)
    failures = 0
    for spec in selected:
        executable = _resolve_web_app_executable(spec)
        if executable is None:
            console.print(f"[yellow]Unable to find {spec.label} CLI. Skipping {spec.key} web dashboard stop.[/yellow]")
            console.print(f"[dim]Set {spec.env_var} to the executable path if it is installed in a custom location.[/dim]")
            continue

        console.print(f"[cyan]Stopping {spec.label} web dashboard...[/cyan]")
        try:
            result = subprocess.run(
                [executable, "web", "stop"],
                check=False,
                timeout=_web_app_stop_timeout_seconds(),
            )
        except subprocess.TimeoutExpired:
            failures += 1
            console.print(f"[red]{spec.label} web dashboard stop timed out.[/red]")
            console.print(f"[dim]Executable: {executable}[/dim]")
            continue
        if result.returncode != 0:
            failures += 1
            console.print(f"[red]{spec.label} web dashboard stop failed with exit code {result.returncode}.[/red]")
            continue
        console.print(f"[green]{spec.label} web dashboard stop requested.[/green]")
    return failures


def _selected_web_apps(selection: str) -> list[WebAppSpec]:
    requested = {item.strip().lower() for item in selection.split(",") if item.strip()}
    if requested & {"none", "off", "false"}:
        return []
    if not requested or requested == {"all"}:
        return list(WEB_APP_SPECS)

    aliases = {
        "bluearch-aws-ops": "bluearch",
        "bluearch-aws-tags": "tag-manager",
        "bluearch-aws-governance": "governance-hub",
    }
    unknown = sorted(requested - set(aliases))
    if unknown:
        console.print(f"[red]Unknown web app selection: {', '.join(unknown)}[/red]")
        console.print(
            "[dim]Use all, bluearch-aws-ops, bluearch-aws-tags, or bluearch-aws-governance.[/dim]"
        )
        raise typer.Exit(1)
    normalized = {aliases[item] for item in requested}
    return [spec for spec in WEB_APP_SPECS if spec.key in normalized]


def _resolve_web_app_executable(spec: WebAppSpec) -> str | None:
    public_command = spec.commands[0]
    explicit = os.environ.get(spec.env_var)
    if explicit:
        explicit_path = Path(explicit).expanduser()
        if explicit_path.name != public_command:
            return None
        candidate = explicit_path if explicit_path.is_absolute() else shutil.which(explicit)
        return _pin_public_executable(candidate, public_command)

    workspace_root = Path(__file__).resolve().parents[2]
    local_candidates = {
        "bluearch-local": workspace_root / ".local-bin" / "bluearch-local",
        "tag-manager-local": workspace_root / ".local-bin" / "tag-manager-local",
        "cloud-governance-local": workspace_root / ".local-bin" / "cloud-governance-local",
    }
    development_command = spec.commands[1] if len(spec.commands) > 1 else ""
    local = local_candidates.get(development_command)
    if local and not local.is_symlink() and local.is_file() and os.access(local, os.X_OK):
        return str(local.resolve())

    pinned = _pin_public_executable(shutil.which(public_command), public_command)
    if pinned:
        return pinned
    return None


def _pin_public_executable(executable: str | Path | None, public_command: str) -> str | None:
    """Validate both invoked and canonical names, then return the immutable target path."""
    if not executable:
        return None
    path = Path(executable).expanduser()
    if path.name != public_command or not path.is_file() or not os.access(path, os.X_OK):
        return None
    try:
        target = path.resolve(strict=True)
    except OSError:
        return None
    if target.name != public_command or not target.is_file() or not os.access(target, os.X_OK):
        return None
    return str(target)


def _check_web_app_version(spec: WebAppSpec, executable: str) -> WebAppVersionCheck:
    if _core_uses_development_channel() and _is_homebrew_binary(executable):
        return WebAppVersionCheck(
            "unsupported",
            "The development core build will not start a Homebrew production product binary. "
            f"Install the development build with: {spec.dev_install_command}",
        )

    env = os.environ.copy()
    env["BLUEARCH_CORE_VERSION_PROBE"] = "1"
    env["BLUEARCH_SKIP_UPDATE_CHECK"] = "1"
    env["TAG_MANAGER_SKIP_UPDATE_CHECK"] = "1"
    env["CLOUD_GOVERNANCE_SKIP_UPDATE_CHECK"] = "1"
    try:
        result = subprocess.run(
            [executable, "--version"],
            check=False,
            capture_output=True,
            text=True,
            timeout=_web_app_version_timeout_seconds(),
            env=env,
        )
    except subprocess.TimeoutExpired:
        return WebAppVersionCheck("failed", f"Timed out reading {spec.label} version from {executable}.")
    output = "\n".join(
        part.strip()
        for part in (result.stdout, result.stderr)
        if part and part.strip()
    )
    if result.returncode != 0:
        message = output.splitlines()[-1] if output else "version command failed"
        return WebAppVersionCheck(
            "failed",
            f"Unable to read {spec.label} version from {executable}: {message}",
        )

    installed_version = _extract_semver(output)
    minimum_version = _parse_semver(spec.minimum_version)
    if _core_uses_development_channel() and not _is_development_web_app_binary(executable, output):
        return WebAppVersionCheck(
            "unsupported",
            "The development core build will not start a production product binary. "
            f"Install the development build with: {spec.dev_install_command}",
        )

    if installed_version and minimum_version and installed_version < minimum_version:
        return WebAppVersionCheck(
            "outdated",
            f"Installed {spec.label} version {_format_version(installed_version)} is older than "
            f"the required {spec.minimum_version}. Update with: {spec.install_command}",
        )

    return WebAppVersionCheck("ok")


def _web_app_version_timeout_seconds() -> float:
    raw = os.environ.get(WEB_APP_VERSION_TIMEOUT_ENV)
    if not raw:
        return DEFAULT_WEB_APP_VERSION_TIMEOUT_SECONDS
    try:
        return max(float(raw), DAEMON_READY_POLL_INTERVAL_SECONDS)
    except ValueError:
        return DEFAULT_WEB_APP_VERSION_TIMEOUT_SECONDS


def _web_app_start_timeout_seconds() -> float:
    raw = os.environ.get(WEB_APP_START_TIMEOUT_ENV)
    if not raw:
        return DEFAULT_WEB_APP_START_TIMEOUT_SECONDS
    try:
        return max(float(raw), DAEMON_READY_POLL_INTERVAL_SECONDS)
    except ValueError:
        return DEFAULT_WEB_APP_START_TIMEOUT_SECONDS


def _web_app_stop_timeout_seconds() -> float:
    raw = os.environ.get(WEB_APP_STOP_TIMEOUT_ENV)
    if not raw:
        return DEFAULT_WEB_APP_STOP_TIMEOUT_SECONDS
    try:
        return max(float(raw), DAEMON_READY_POLL_INTERVAL_SECONDS)
    except ValueError:
        return DEFAULT_WEB_APP_STOP_TIMEOUT_SECONDS


def _core_uses_development_channel() -> bool:
    command_name = Path(sys.argv[0]).name
    if command_name == "bluearch-core-local":
        return True
    return _parse_semver(__version__) is None


def _is_development_web_app_binary(executable: str, version_output: str) -> bool:
    path = Path(executable)
    if path.name.endswith("-local") or ".local-bin" in path.parts:
        return True
    lower_output = version_output.lower()
    if "development" in lower_output or "dev build" in lower_output:
        return True
    return _extract_semver(version_output) is None and bool(COMMIT_SHA_RE.search(version_output))


def _is_homebrew_binary(executable: str) -> bool:
    path = Path(executable)
    candidates = {str(path).lower()}
    try:
        candidates.add(str(path.resolve()).lower())
    except OSError:
        pass
    return any("/homebrew/" in item or "/cellar/" in item for item in candidates)


def _extract_semver(value: str) -> tuple[int, int, int] | None:
    match = SEMVER_RE.search(value)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


def _parse_semver(value: str | None) -> tuple[int, int, int] | None:
    return _extract_semver(value or "")


def _format_version(value: tuple[int, int, int]) -> str:
    return f"v{value[0]}.{value[1]}.{value[2]}"


@app.command()
def doctor():
    """Run local runtime checks."""
    PATHS.ensure()
    initialize_database()
    token = ensure_service_token()
    console.print("[green]Core directories ready.[/green]")
    console.print(f"DB: {PATHS.db_path}")
    console.print(f"Service token: {PATHS.service_token_path} ({len(token)} chars)")


@setup_app.command("validate")
def setup_validate():
    """Validate local core setup prerequisites."""
    doctor()


@setup_app.command("multi-account")
def setup_multi_account(
    accounts: str | None = typer.Option(None, "--accounts", help="Comma-separated account IDs. Defaults to the organization root."),
    organizational_units: str | None = typer.Option(None, "--ous", help="Comma-separated OU IDs. Defaults to the organization root."),
    regions: str | None = typer.Option(None, "--regions", help="Comma-separated regions. Defaults to the current AWS region."),
    force_recreate: bool = typer.Option(False, "--force-recreate", help="Delete and recreate existing StackSet resources."),
):
    """Deploy or update core-owned multi-account infrastructure."""
    from .infrastructure_deployer import deploy_cross_account

    parsed_accounts = _csv(accounts)
    parsed_organizational_units = _csv(organizational_units)
    parsed_regions = _csv(regions)
    _run_cli_job(
        "multi_account_deploy",
        "Deploying cross-account infrastructure",
        lambda job: deploy_cross_account(
            job,
            accounts=parsed_accounts or None,
            organizational_units=parsed_organizational_units or None,
            regions=parsed_regions or None,
            force_recreate=force_recreate,
        ),
    )


@setup_app.command("assume-role")
def setup_assume_role(
    trust_mode: str = typer.Option("CurrentUser", "--trust-mode", help="CurrentUser, SpecificArn, or AnyPrincipal."),
    specific_arn: str | None = typer.Option(None, "--specific-arn", help="IAM ARN used when trust-mode is SpecificArn."),
    external_id: str | None = typer.Option(None, "--external-id", help="Optional STS external ID."),
    role_name: str = typer.Option("BlueArchCLIRole", "--role-name", help="Role name created by the bundled template."),
):
    """Deploy or update the single-account assume-role stack."""
    from .infrastructure_deployer import deploy_assume_role

    _run_cli_job(
        "assume_role_deploy",
        f"Deploying {role_name}",
        lambda job: deploy_assume_role(
            job,
            trust_mode=trust_mode,
            specific_arn=specific_arn,
            external_id=external_id,
            role_name=role_name,
        ),
    )


@setup_app.command("event-tracking")
def setup_event_tracking():
    """Activate event tracking by syncing deployed queue records."""
    from .infrastructure_deployer import sync_event_tracking_records

    updated = sync_event_tracking_records()
    console.print(f"[green]Event tracking sync complete. Updated {updated} record(s).[/green]")


@setup_app.command("cost-reports")
def setup_cost_reports(
    bucket_name: str | None = typer.Option(None, "--bucket", help="S3 bucket name for CUR data. Defaults to tag-manager-cur-<account>."),
    report_name: str = typer.Option("tag-manager-cur", "--report-name", help="CUR report name."),
):
    """Deploy or reuse the core-owned CUR stack."""
    from .infrastructure_deployer import deploy_cur_stack

    _run_cli_job(
        "cur_deploy",
        "Deploying CUR infrastructure",
        lambda job: deploy_cur_stack(job, bucket_name=bucket_name, report_name=report_name),
    )


@event_sync_app.command("poll")
def event_sync_poll(
    max_messages: int = typer.Option(10, "--max-messages", help="SQS messages per queue, capped at 10."),
    wait_time_seconds: int = typer.Option(0, "--wait-time-seconds", help="SQS long poll wait time."),
):
    """Poll active event queues once and apply resource changes."""
    from .event_sync import poll_event_queues

    result = poll_event_queues(max_messages=max_messages, wait_time_seconds=wait_time_seconds)
    console.print(
        "[green]Event sync poll complete.[/green] "
        f"queues={result['queues_polled']} messages={result['messages_processed']} "
        f"events={result['events_applied']}"
    )
    if result["errors"]:
        console.print(f"[yellow]{len(result['errors'])} queue(s) returned errors.[/yellow]")


@app.command()
def scan(
    services: str = typer.Option("all", "--services", "-s", help="Comma-separated services or all."),
    regions: str = typer.Option("all", "--regions", "-r", help="Comma-separated regions or all."),
    profile: str | None = typer.Option(None, "--profile", help="AWS profile to use."),
):
    """Run a core-owned inventory scan and write resources to the core DB."""
    from datetime import datetime, timezone

    from .collectors import run_inventory_scan
    from .database import ScanJob, get_session

    requested_services = [] if services.strip().lower() == "all" else [item.strip() for item in services.split(",")]
    requested_regions = [] if regions.strip().lower() == "all" else [item.strip() for item in regions.split(",")]
    with get_session() as session:
        job = ScanJob(
            source="core",
            status="running",
            services=requested_services,
            regions=requested_regions,
            progress=1,
            progress_message="Starting inventory scan",
            message="Starting inventory scan",
            started_at=datetime.now(timezone.utc),
        )
        session.add(job)
        session.flush()
        job_id = job.id
    console.print(f"[cyan]Started scan job {job_id}.[/cyan]")

    def _progress(progress: int, message: str, data=None):
        with get_session() as session:
            row = session.query(ScanJob).filter_by(id=job_id).first()
            if row:
                row.progress = progress
                row.progress_message = message
                row.progress_data = data or {}
        console.print(f"[dim]{progress:>3}% {message}[/dim]")

    try:
        result = run_inventory_scan(
            services=requested_services or None,
            regions=requested_regions or None,
            profile=profile,
            progress_callback=_progress,
        )
        with get_session() as session:
            row = session.query(ScanJob).filter_by(id=job_id).first()
            if row:
                row.status = "completed"
                row.progress = 100
                row.progress_message = "Scan complete"
                row.message = f"Found {result.resources_found} resources"
                row.result = {
                    "resources_found": result.resources_found,
                    "resources_written": result.resources_written,
                    "services": result.services,
                    "regions": result.regions,
                    "errors": result.errors,
                }
                row.completed_at = datetime.now(timezone.utc)
        console.print(
            f"[green]Scan complete. Found {result.resources_found}, wrote {result.resources_written} resources.[/green]"
        )
        if result.errors:
            console.print(f"[yellow]{len(result.errors)} services/regions returned errors.[/yellow]")
    except Exception as exc:
        with get_session() as session:
            row = session.query(ScanJob).filter_by(id=job_id).first()
            if row:
                row.status = "failed"
                row.error = str(exc)
                row.progress_message = str(exc)
                row.message = str(exc)
                row.completed_at = datetime.now(timezone.utc)
        console.print(f"[red]Scan failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc


@db_app.command("migrate")
def db_migrate(import_legacy: bool = typer.Option(True, "--import-legacy/--no-import-legacy")):
    """Initialize the core DB and import legacy DBs if available."""
    results = migrate_database(import_legacy=import_legacy)
    console.print(f"[green]Database ready: {PATHS.db_path}[/green]")
    for result in results:
        status_text = "imported" if result.imported else "skipped"
        if result.error:
            status_text = f"failed: {result.error}"
        console.print(f"{result.source_path}: {status_text} ({result.tables_seen} tables)")


@db_app.command("status")
def db_status():
    """Show database path and current file state."""
    initialize_database()
    console.print(f"DB path: {PATHS.db_path}")
    console.print(f"Exists: {PATHS.db_path.exists()}")
    console.print(f"Size: {PATHS.db_path.stat().st_size if PATHS.db_path.exists() else 0} bytes")


@db_app.command("backup")
def db_backup(destination: Path | None = typer.Option(None, "--destination", "-d")):
    """Create a file copy backup of the core database."""
    initialize_database()
    destination = destination or PATHS.db_path.with_suffix(f".backup-{int(time.time())}.db")
    destination.parent.mkdir(parents=True, exist_ok=True)
    import shutil

    shutil.copy2(PATHS.db_path, destination)
    console.print(f"[green]Backup written to {destination}[/green]")


def _run_cli_job(job_type: str, message: str, runner):
    from datetime import datetime, timezone

    from .database import ScanJob, get_session
    from .jobs import run_job

    initialize_database()
    with get_session() as session:
        row = ScanJob(
            source="core",
            status="pending",
            progress=0,
            progress_message=message,
            message=message,
            progress_data={"job_type": job_type},
            started_at=datetime.now(timezone.utc),
            services=[],
            regions=[],
        )
        session.add(row)
        session.flush()
        job_id = row.id

    console.print(f"[cyan]{message} (job {job_id})[/cyan]")
    run_job(job_id, lambda job: runner(_ConsoleJob(job)))
    with get_session() as session:
        row = session.query(ScanJob).filter_by(id=job_id).first()
        if not row:
            console.print("[red]Job record disappeared.[/red]")
            raise typer.Exit(code=1)
        if row.status == "completed":
            console.print(f"[green]Complete: {row.result or {}}[/green]")
            return
        console.print(f"[red]Failed: {row.error or row.message}[/red]")
        raise typer.Exit(code=1)


class _ConsoleJob:
    def __init__(self, wrapped):
        self._wrapped = wrapped
        self.id = wrapped.id

    def update_progress(self, progress: int, message: str, data=None):
        self._wrapped.update_progress(progress, message, data)
        console.print(f"[dim]{progress:>3}% {message}[/dim]")


def _csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _read_pid() -> int | None:
    if not PATHS.pid_path.exists():
        return None
    try:
        return int(PATHS.pid_path.read_text(encoding="utf-8").strip())
    except ValueError:
        return None


def _is_pid_running(pid: int | None) -> bool:
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


if __name__ == "__main__":
    app()
