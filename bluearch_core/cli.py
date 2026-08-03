"""Typer CLI for the BlueArch Core local runtime."""

from __future__ import annotations

import fcntl
import json
import os
import re
import signal
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator, Literal

import psutil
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
PUBLIC_CORE_LOG_NAME = "bluearch-aws-core.log"
PUBLIC_CORE_EXECUTABLE_NAMES = frozenset({PUBLIC_CORE_EXECUTABLE, f"{PUBLIC_CORE_EXECUTABLE}.bin"})
LEGACY_CORE_EXECUTABLE = "bluearch-core.bin"
LEGACY_CORE_MIGRATABLE_VERSIONS = frozenset({"0.2.5"})
LEGACY_CORE_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_LIFECYCLE_MUTEX = threading.RLock()
_LIFECYCLE_STATE = threading.local()


class PublicLauncherResolutionError(RuntimeError):
    """Raised when a packaged daemon cannot pin its exact public onefile launcher."""


def _open_lifecycle_lock() -> int:
    """Open the persistent lifecycle lock without following a replacement symlink."""
    try:
        PATHS.runtime_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        flags = os.O_CREAT | os.O_RDWR
        if hasattr(os, "O_CLOEXEC"):
            flags |= os.O_CLOEXEC
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(PATHS.lifecycle_lock_path, flags, 0o600)
    except OSError as exc:
        raise PermissionError(
            f"Unable to open Core lifecycle lock {PATHS.lifecycle_lock_path}: {exc}"
        ) from exc

    try:
        lock_stat = os.fstat(descriptor)
        if not stat.S_ISREG(lock_stat.st_mode):
            raise PermissionError(
                f"Core lifecycle lock is not a regular file: {PATHS.lifecycle_lock_path}"
            )
        if hasattr(os, "getuid") and lock_stat.st_uid != os.getuid():
            raise PermissionError(
                f"Core lifecycle lock is not owned by the current user: "
                f"{PATHS.lifecycle_lock_path}"
            )
        os.fchmod(descriptor, 0o600)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


@contextmanager
def _core_lifecycle_lock() -> Iterator[None]:
    """Serialize Core lifecycle state and signals across threads and processes."""
    with _LIFECYCLE_MUTEX:
        depth = getattr(_LIFECYCLE_STATE, "depth", 0)
        if depth:
            _LIFECYCLE_STATE.depth = depth + 1
            try:
                yield
            finally:
                _LIFECYCLE_STATE.depth -= 1
            return

        descriptor = _open_lifecycle_lock()
        try:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX)
            except OSError as exc:
                raise PermissionError(
                    f"Unable to acquire Core lifecycle lock "
                    f"{PATHS.lifecycle_lock_path}: {exc}"
                ) from exc
            _LIFECYCLE_STATE.depth = 1
            try:
                yield
            finally:
                _LIFECYCLE_STATE.depth = 0
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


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
    daemon_command: list[str] | None = None
    if daemon:
        try:
            daemon_command = _daemon_server_command(host, port)
        except PublicLauncherResolutionError as exc:
            console.print(
                f"[red]{PUBLIC_CORE_EXECUTABLE} could not verify its installed public launcher.[/red]"
            )
            console.print(f"[dim]{exc}[/dim]")
            raise typer.Exit(1) from exc
    managed: ManagedCoreProcessRecord | None = None
    web_results: list[WebAppStartResult] | None = None
    try:
        with _core_lifecycle_lock():
            _stop_known_core_servers(port, host)
            _migrate_legacy_core_server(port, host)
            if not _is_port_available(host, port):
                console.print(
                    f"[red]Port {port} is already in use by a process that was not "
                    f"verified as {PUBLIC_CORE_EXECUTABLE}.[/red]"
                )
                console.print(
                    f"[dim]Inspect it with: "
                    f"lsof -nP -iTCP:{port} -sTCP:LISTEN[/dim]"
                )
                raise typer.Exit(1)
            ensure_service_token()
            migrate_database(import_legacy=True)
            if daemon:
                log_path = PATHS.log_dir / PUBLIC_CORE_LOG_NAME
                if daemon_command is None:
                    raise PublicLauncherResolutionError(
                        "Daemon launcher preflight did not return a command."
                    )
                with log_path.open("ab") as log:
                    process = subprocess.Popen(
                        daemon_command,
                        stdout=log,
                        stderr=log,
                        start_new_session=True,
                    )
                managed = _wait_for_daemon(process, host, port, log_path)
                _write_managed_core_record(managed)
                # Keep Core replacement and dashboard startup in one serialized
                # lifecycle transaction. Otherwise concurrent starts can replace
                # the just-launched Core and start the same dashboards twice.
                web_results = _start_web_apps(
                    selection=web_apps,
                    host=web_host,
                    core_url=_core_url_for_web_apps(host, port),
                )
    except PermissionError as exc:
        console.print(f"[red]{PUBLIC_CORE_EXECUTABLE} could not update its local runtime files.[/red]")
        console.print(f"[dim]{exc}[/dim]")
        console.print("[cyan]Fix permissions and retry:[/cyan] chown -R $(whoami) ~/.bluearch-core")
        raise typer.Exit(1) from exc
    if managed is not None:
        console.print(
            f"[green]{PUBLIC_CORE_EXECUTABLE}:[/green] "
            f"http://{host}:{port} (pid {managed.listener.pid})"
        )
        _print_web_app_summary(web_results or [])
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
    stopped: list[int] = []
    web_failures = 0
    try:
        with _core_lifecycle_lock():
            stopped.extend(_stop_known_core_servers(port, host))
            stopped.extend(_migrate_legacy_core_server(port, host))
            listener_remaining = bool(_listener_pids(port))
            if not listener_remaining:
                _unlink_managed_core_record()
                # Serialize dashboard shutdown with Core stop/start so a
                # concurrent start cannot recreate dashboards mid-stop.
                web_failures = _stop_web_apps(selection=web_apps)
    except PermissionError as exc:
        console.print(
            f"[red]{PUBLIC_CORE_EXECUTABLE} could not inspect its local runtime files.[/red]"
        )
        console.print(f"[dim]{exc}[/dim]")
        raise typer.Exit(1) from exc

    if listener_remaining:
        console.print(
            f"[red]Port {port} is in use, but its listener was not verified as "
            f"{PUBLIC_CORE_EXECUTABLE} or a migratable legacy Core and was not stopped.[/red]"
        )
        console.print(f"[dim]Inspect it with: lsof -nP -iTCP:{port} -sTCP:LISTEN[/dim]")
        raise typer.Exit(1)

    if stopped:
        console.print(f"[green]Stopped {PUBLIC_CORE_EXECUTABLE}.[/green]")
    else:
        console.print(f"[yellow]{PUBLIC_CORE_EXECUTABLE} is not running.[/yellow]")
    if web_failures:
        raise typer.Exit(1)


@app.command()
def status(host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    """Show local daemon status."""
    PATHS.ensure()
    try:
        with _core_lifecycle_lock():
            listeners = _verified_public_core_listeners(port)
            recorded_pid = _read_pid()
            unverified_listener = not listeners and bool(_listener_pids(port))
    except PermissionError as exc:
        console.print(f"Process: unavailable ({exc})")
        raise typer.Exit(1) from exc
    pid = next(
        (snapshot.pid for snapshot in listeners if snapshot.pid == recorded_pid),
        None,
    )
    if pid is None and listeners:
        pid = listeners[0].pid
    running = bool(listeners)
    console.print(f"Process: {'running' if running else 'stopped'}")
    if pid:
        console.print(f"PID: {pid}")
    if not running:
        if unverified_listener:
            console.print("API: unverified listener (not queried)")
        else:
            console.print("API: unavailable")
        return
    try:
        response = requests.get(f"http://{host}:{port}/api/v1/core/health", timeout=2)
        payload = response.json()
        if _is_valid_core_health(response.status_code, payload):
            console.print(f"API: {response.status_code} {payload.get('status')}")
        else:
            console.print("API: incompatible response")
    except Exception as exc:
        console.print(f"API: unavailable ({exc})")


@dataclass(frozen=True)
class ProcessSnapshot:
    """Immutable identity captured before classifying or signalling a process."""

    pid: int
    create_time: float
    argv: tuple[str, ...]
    exe: str
    process: psutil.Process
    uid: int | None = None


@dataclass(frozen=True)
class ProcessIdentity:
    """Serializable process identity used to reject stale or reused PIDs."""

    pid: int
    create_time: float
    argv: tuple[str, ...]
    exe: str


@dataclass(frozen=True)
class ManagedCoreProcessRecord:
    """Listener ownership established from the exact process tree launched by Core."""

    listener: ProcessIdentity
    launcher: ProcessIdentity


def _stop_known_core_servers(target_port: int, host: str = DEFAULT_HOST) -> list[int]:
    """Stop persisted identities, falling back to public names only without a record."""
    with _core_lifecycle_lock():
        return _stop_known_core_servers_locked(target_port, host)


def _stop_known_core_servers_locked(
    target_port: int,
    host: str = DEFAULT_HOST,
) -> list[int]:
    """Perform stop selection, signalling, and stale cleanup under the lifecycle lock."""
    identity_record_exists = _managed_core_identity_record_exists()
    record = _read_managed_core_record()
    identity_record_exists = (
        identity_record_exists or _managed_core_identity_record_exists()
    )
    listener_pids = sorted(_listener_pids(target_port))
    if identity_record_exists:
        ordered_pids = []
        if record is not None:
            ordered_pids.append(record.listener.pid)
            if record.launcher.pid != record.listener.pid:
                ordered_pids.append(record.launcher.pid)
    else:
        ordered_pids = list(listener_pids)
        legacy_pid = _read_pid()
        if legacy_pid and legacy_pid not in ordered_pids:
            ordered_pids.insert(0, legacy_pid)

    stopped: list[int] = []
    for pid in ordered_pids:
        if pid == os.getpid():
            continue
        expected = _record_identity_for_pid(record, pid)
        if expected is not None:
            snapshot = _snapshot_matching_identity(expected)
            if snapshot is None:
                continue
        else:
            snapshot = _public_core_snapshot(pid)
        if snapshot is None:
            continue
        if (
            record is not None
            and expected == record.launcher
            and not _is_bluearch_core_snapshot(snapshot)
        ):
            continue
        if _terminate_process(snapshot, expected_identity=expected):
            stopped.append(pid)

    if stopped:
        console.print(
            f"[yellow]Stopped existing {PUBLIC_CORE_EXECUTABLE} process(es): "
            f"{', '.join(map(str, stopped))}[/yellow]"
        )

    if record is None or (
        _snapshot_matching_identity(record.listener) is None
        and _snapshot_matching_identity(record.launcher) is None
    ):
        _unlink_managed_core_record()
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


def _is_valid_core_health(status_code: int, payload: object) -> bool:
    return (
        200 <= status_code < 300
        and isinstance(payload, dict)
        and payload.get("service") == "bluearch-core"
        and str(payload.get("status", "")).lower() in {"healthy", "ok"}
    )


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


def _capture_process_snapshot(pid: int | None, process: psutil.Process | None = None) -> ProcessSnapshot | None:
    if not pid:
        return None
    try:
        process = process or psutil.Process(pid)
        with process.oneshot():
            uid: int | None = None
            if hasattr(os, "getuid"):
                try:
                    uid = int(process.uids().real)
                except (psutil.AccessDenied, AttributeError, OSError, TypeError, ValueError):
                    uid = None
            return ProcessSnapshot(
                pid=process.pid,
                create_time=process.create_time(),
                argv=tuple(process.cmdline()),
                exe=process.exe(),
                process=process,
                uid=uid,
            )
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None


def _is_bluearch_core_snapshot(snapshot: ProcessSnapshot) -> bool:
    """Accept only the public packaged executable or exact documented source entry points."""
    if not snapshot.argv or not snapshot.exe:
        return False
    executable_name = Path(snapshot.argv[0]).name
    backing_executable_name = Path(snapshot.exe).name
    arguments = list(snapshot.argv[1:])
    if executable_name in PUBLIC_CORE_EXECUTABLE_NAMES:
        if backing_executable_name not in PUBLIC_CORE_EXECUTABLE_NAMES:
            return False
        return bool(arguments) and arguments[0] in {"start", "run-server"}

    if not (
        _is_python_executable_name(executable_name)
        and _is_python_executable_name(backing_executable_name)
    ):
        return False
    if _contains_module_invocation(arguments, "bluearch_core.cli"):
        return len(arguments) > 2 and arguments[2] in {"start", "run-server"}
    return (
        _contains_module_invocation(arguments, "uvicorn")
        and len(arguments) > 2
        and arguments[2] == "bluearch_core.app:app"
    )


def _is_python_executable_name(name: str) -> bool:
    return bool(re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", name.lower()))


def _contains_module_invocation(arguments: list[str], module: str) -> bool:
    return arguments[:2] == ["-m", module]


def _public_core_snapshot(pid: int | None) -> ProcessSnapshot | None:
    snapshot = _capture_process_snapshot(pid)
    if snapshot is None or not _is_bluearch_core_snapshot(snapshot):
        return None
    return snapshot


def _lexical_absolute_path(value: str | Path) -> Path:
    """Normalize an absolute path without resolving symlinks."""
    return Path(os.path.abspath(os.fspath(Path(value).expanduser())))


def _canonicalize_path_ancestors(value: str | Path) -> Path | None:
    """Resolve existing ancestor symlinks while preserving the final path component."""
    lexical_path = _lexical_absolute_path(value)
    try:
        canonical_parent = lexical_path.parent.resolve(strict=True)
    except OSError:
        return None
    return canonical_parent / lexical_path.name


def _legacy_core_executable_path() -> Path:
    return _lexical_absolute_path(PATHS.home / "bin" / LEGACY_CORE_EXECUTABLE)


def _read_safe_legacy_pid_metadata() -> tuple[int, os.stat_result] | None:
    """Read legacy PID metadata without following links or trusting unsafe modes."""
    path = PATHS.legacy_pid_path
    flags = os.O_RDONLY
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        descriptor = os.open(path, flags)
    except OSError:
        return None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            return None
        if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
            return None
        if stat.S_IMODE(metadata.st_mode) & 0o022:
            return None
        if metadata.st_size <= 0 or metadata.st_size > 64:
            return None
        raw_pid = os.read(descriptor, 65).decode("utf-8").strip()
        recorded_pid = int(raw_pid)
        if recorded_pid <= 0:
            return None
        return recorded_pid, metadata
    except (OSError, UnicodeError, ValueError):
        return None
    finally:
        os.close(descriptor)


def _has_safe_legacy_executable_evidence(path: Path, pid: int) -> bool:
    """Accept the exact file, or matching safe PID metadata after brew cleanup."""
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        pid_metadata = _read_safe_legacy_pid_metadata()
        return pid_metadata is not None and pid_metadata[0] == pid
    except OSError:
        return False
    if not stat.S_ISREG(metadata.st_mode):
        return False
    if hasattr(os, "getuid") and metadata.st_uid != os.getuid():
        return False
    if stat.S_IMODE(metadata.st_mode) & 0o022:
        return False
    return os.access(path, os.X_OK)


def _legacy_core_command_host(
    snapshot: ProcessSnapshot,
    target_port: int,
) -> str | None:
    """Return the loopback host only for the exact 0.2.5 packaged daemon command."""
    expected_executable = _legacy_core_executable_path()
    snapshot_executable = _lexical_absolute_path(snapshot.exe)
    invoked_executable = (
        _lexical_absolute_path(snapshot.argv[0]) if snapshot.argv else None
    )
    canonical_expected = _canonicalize_path_ancestors(expected_executable)
    canonical_snapshot = _canonicalize_path_ancestors(snapshot_executable)
    canonical_invoked = (
        _canonicalize_path_ancestors(invoked_executable)
        if invoked_executable is not None
        else None
    )
    if (
        snapshot_executable.name != LEGACY_CORE_EXECUTABLE
        or invoked_executable is None
        or invoked_executable.name != LEGACY_CORE_EXECUTABLE
        or canonical_expected is None
        or canonical_snapshot != canonical_expected
        or canonical_invoked != canonical_expected
        or not _has_safe_legacy_executable_evidence(expected_executable, snapshot.pid)
    ):
        return None
    if hasattr(os, "getuid") and snapshot.uid != os.getuid():
        return None
    arguments = snapshot.argv[1:]
    if len(arguments) != 5:
        return None
    command, host_option, host, port_option, raw_port = arguments
    if (
        command != "run-server"
        or host_option != "--host"
        or host not in LEGACY_CORE_LOOPBACK_HOSTS
        or port_option != "--port"
        or raw_port != str(target_port)
    ):
        return None
    return host


def _is_exact_legacy_core_snapshot(
    snapshot: ProcessSnapshot,
    target_port: int,
) -> bool:
    return _legacy_core_command_host(snapshot, target_port) is not None


def _legacy_core_health_matches(snapshot: ProcessSnapshot, target_port: int) -> bool:
    host = _legacy_core_command_host(snapshot, target_port)
    if host is None:
        return False
    url_host = f"[{host}]" if ":" in host else host
    try:
        response = requests.get(
            f"http://{url_host}:{target_port}/api/v1/core/health",
            timeout=0.3,
        )
        payload = response.json()
    except (requests.RequestException, TypeError, ValueError):
        return False
    if not _is_valid_core_health(response.status_code, payload):
        return False
    if not isinstance(payload, dict):
        return False
    payload_port = payload.get("port")
    return (
        str(payload.get("version", "")) in LEGACY_CORE_MIGRATABLE_VERSIONS
        and str(payload.get("host", "")) in LEGACY_CORE_LOOPBACK_HOSTS
        and isinstance(payload_port, int)
        and not isinstance(payload_port, bool)
        and payload_port == target_port
    )


def _migratable_legacy_core_snapshot_locked(
    target_port: int,
) -> ProcessSnapshot | None:
    listener_pids = sorted(_listener_pids(target_port))
    if len(listener_pids) != 1:
        return None
    snapshot = _capture_process_snapshot(listener_pids[0])
    if snapshot is None or not _is_exact_legacy_core_snapshot(snapshot, target_port):
        return None
    current = _revalidate_process_snapshot(snapshot)
    if current is None or not _is_exact_legacy_core_snapshot(current, target_port):
        return None
    if not _legacy_core_health_matches(current, target_port):
        return None
    return current


def _classify_core_listener(
    target_port: int = DEFAULT_PORT,
    host: str = DEFAULT_HOST,
) -> Literal["stopped", "managed", "migratable-legacy", "unknown"]:
    """Classify the listener without signalling or executing any discovered process."""
    del host
    with _core_lifecycle_lock():
        if not _listener_pids(target_port):
            return "stopped"
        if _verified_public_core_listeners_locked(target_port):
            return "managed"
        if _migratable_legacy_core_snapshot_locked(target_port) is not None:
            return "migratable-legacy"
        return "unknown"


def _terminate_legacy_core_process_locked(
    snapshot: ProcessSnapshot,
    target_port: int,
) -> bool:
    """Signal an already-running 0.2.5 daemon after exact identity revalidation."""
    expected_identity = _process_identity(snapshot)
    if _listener_pids(target_port) != {snapshot.pid}:
        return False
    current = _revalidate_process_snapshot(snapshot)
    if (
        current is None
        or not _identity_matches_snapshot(expected_identity, current)
        or not _is_exact_legacy_core_snapshot(current, target_port)
    ):
        return False
    try:
        current.process.send_signal(signal.SIGTERM)
        current.process.wait(timeout=5)
        return True
    except psutil.NoSuchProcess:
        return True
    except (psutil.AccessDenied, psutil.ZombieProcess):
        return False
    except psutil.TimeoutExpired:
        pass

    current = _revalidate_process_snapshot(snapshot)
    if (
        current is None
        or not _identity_matches_snapshot(expected_identity, current)
        or not _is_exact_legacy_core_snapshot(current, target_port)
    ):
        return False
    try:
        current.process.send_signal(signal.SIGKILL)
        current.process.wait(timeout=5)
        return True
    except psutil.NoSuchProcess:
        return True
    except (psutil.AccessDenied, psutil.ZombieProcess, psutil.TimeoutExpired):
        return False


def _unlink_safe_legacy_pid(migrated_pid: int) -> None:
    """Remove only current-user-owned legacy PID metadata tied to the handoff."""
    path = PATHS.legacy_pid_path
    pid_metadata = _read_safe_legacy_pid_metadata()
    if pid_metadata is None:
        return
    recorded_pid, metadata = pid_metadata
    if recorded_pid != migrated_pid:
        return
    try:
        current = path.lstat()
    except OSError:
        return
    if (current.st_dev, current.st_ino) != (metadata.st_dev, metadata.st_ino):
        return
    path.unlink(missing_ok=True)


def _migrate_legacy_core_server(
    target_port: int,
    host: str = DEFAULT_HOST,
) -> list[int]:
    """Perform the narrow 0.2.5-to-public-runtime handoff without executing legacy code."""
    del host
    with _core_lifecycle_lock():
        snapshot = _migratable_legacy_core_snapshot_locked(target_port)
        if snapshot is None:
            return []
        if not _terminate_legacy_core_process_locked(snapshot, target_port):
            return []
        _unlink_safe_legacy_pid(snapshot.pid)
        console.print(
            f"[yellow]Stopped migratable BlueArch Core {next(iter(LEGACY_CORE_MIGRATABLE_VERSIONS))} "
            f"process: {snapshot.pid}[/yellow]"
        )
        return [snapshot.pid]


def _process_identity(snapshot: ProcessSnapshot) -> ProcessIdentity:
    return ProcessIdentity(
        pid=snapshot.pid,
        create_time=snapshot.create_time,
        argv=snapshot.argv,
        exe=snapshot.exe,
    )


def _identity_matches_snapshot(identity: ProcessIdentity, snapshot: ProcessSnapshot) -> bool:
    return identity == _process_identity(snapshot)


def _revalidate_process_snapshot(snapshot: ProcessSnapshot) -> ProcessSnapshot | None:
    """Re-read all identity fields so PID reuse and executable changes fail closed."""
    current = _capture_process_snapshot(snapshot.pid)
    if current is None:
        return None
    if (
        current.create_time != snapshot.create_time
        or current.argv != snapshot.argv
        or current.exe != snapshot.exe
        or current.uid != snapshot.uid
    ):
        return None
    return current


def _revalidate_public_core_snapshot(snapshot: ProcessSnapshot) -> ProcessSnapshot | None:
    current = _revalidate_process_snapshot(snapshot)
    if current is None or not _is_bluearch_core_snapshot(current):
        return None
    return current


def _snapshot_matching_identity(identity: ProcessIdentity | None) -> ProcessSnapshot | None:
    if identity is None:
        return None
    snapshot = _capture_process_snapshot(identity.pid)
    if snapshot is None or not _identity_matches_snapshot(identity, snapshot):
        return None
    current = _revalidate_process_snapshot(snapshot)
    if current is None or not _identity_matches_snapshot(identity, current):
        return None
    return current


def _record_identity_for_pid(
    record: ManagedCoreProcessRecord | None,
    pid: int,
) -> ProcessIdentity | None:
    if record is None:
        return None
    if record.listener.pid == pid:
        return record.listener
    if record.launcher.pid == pid:
        return record.launcher
    return None


def _verified_public_core_listeners(port: int) -> list[ProcessSnapshot]:
    with _core_lifecycle_lock():
        return _verified_public_core_listeners_locked(port)


def _verified_public_core_listeners_locked(port: int) -> list[ProcessSnapshot]:
    record = _read_managed_core_record()
    verified: list[ProcessSnapshot] = []
    for pid in sorted(_listener_pids(port)):
        snapshot = _capture_process_snapshot(pid)
        if snapshot is None:
            continue
        current = _revalidate_process_snapshot(snapshot)
        if current is None:
            continue
        managed_identity = _record_identity_for_pid(record, pid)
        if _is_bluearch_core_snapshot(current) or (
            record is not None
            and managed_identity is not None
            and managed_identity == record.listener
            and _identity_matches_snapshot(managed_identity, current)
        ):
            verified.append(current)
    return verified


def _terminate_process(
    snapshot: ProcessSnapshot,
    expected_identity: ProcessIdentity | None = None,
) -> bool:
    with _core_lifecycle_lock():
        return _terminate_process_locked(snapshot, expected_identity)


def _terminate_process_locked(
    snapshot: ProcessSnapshot,
    expected_identity: ProcessIdentity | None = None,
) -> bool:
    current = _revalidate_process_snapshot(snapshot)
    if current is not None and expected_identity is not None:
        if not _identity_matches_snapshot(expected_identity, current):
            current = None
    elif current is not None and not _is_bluearch_core_snapshot(current):
        current = None
    if current is None:
        return False
    try:
        current.process.send_signal(signal.SIGTERM)
        current.process.wait(timeout=5)
        return True
    except psutil.NoSuchProcess:
        return True
    except (psutil.AccessDenied, psutil.ZombieProcess):
        return False
    except psutil.TimeoutExpired:
        pass

    current = _revalidate_process_snapshot(snapshot)
    if current is not None and expected_identity is not None:
        if not _identity_matches_snapshot(expected_identity, current):
            current = None
    elif current is not None and not _is_bluearch_core_snapshot(current):
        current = None
    if current is None:
        return False
    try:
        current.process.send_signal(signal.SIGKILL)
        current.process.wait(timeout=5)
        return True
    except psutil.NoSuchProcess:
        return True
    except (psutil.AccessDenied, psutil.ZombieProcess):
        return False
    except psutil.TimeoutExpired:
        return False


def _is_packaged_public_core_snapshot(snapshot: ProcessSnapshot) -> bool:
    if not _is_bluearch_core_snapshot(snapshot) or not snapshot.argv:
        return False
    return (
        Path(snapshot.argv[0]).name in PUBLIC_CORE_EXECUTABLE_NAMES
        and Path(snapshot.exe).name in PUBLIC_CORE_EXECUTABLE_NAMES
    )


def _stable_listener_owned_by_launch(
    listener_pid: int,
    launcher: ProcessSnapshot,
) -> ProcessSnapshot | None:
    """Verify that a listener is the launched process or a stable onefile descendant."""
    current_launcher = _revalidate_public_core_snapshot(launcher)
    if current_launcher is None:
        return None
    listener = _capture_process_snapshot(listener_pid)
    if listener is None:
        return None
    listener = _revalidate_process_snapshot(listener)
    if listener is None:
        return None
    if listener.pid == current_launcher.pid:
        return listener if _is_bluearch_core_snapshot(listener) else None
    if not (
        _is_bluearch_core_snapshot(listener)
        or _is_packaged_public_core_snapshot(current_launcher)
    ):
        return None
    if listener.create_time < current_launcher.create_time:
        return None

    process = listener.process
    visited = {listener.pid}
    for _ in range(64):
        try:
            parent_process = process.parent()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return None
        if parent_process is None or parent_process.pid in visited:
            return None
        visited.add(parent_process.pid)
        parent = _capture_process_snapshot(parent_process.pid, parent_process)
        if parent is None:
            return None
        parent = _revalidate_process_snapshot(parent)
        if parent is None:
            return None
        if parent.pid == current_launcher.pid:
            if _process_identity(parent) == _process_identity(current_launcher):
                return listener
            return None
        process = parent.process
    return None


def _owned_listener_snapshots(
    listener_pids: set[int],
    launcher: ProcessSnapshot,
) -> list[ProcessSnapshot]:
    owned: list[ProcessSnapshot] = []
    for pid in sorted(listener_pids):
        listener = _stable_listener_owned_by_launch(pid, launcher)
        if listener is not None:
            owned.append(listener)
    return owned


def _stop_launched_core_tree(launcher: ProcessSnapshot, port: int) -> None:
    with _core_lifecycle_lock():
        _stop_launched_core_tree_locked(launcher, port)


def _stop_launched_core_tree_locked(launcher: ProcessSnapshot, port: int) -> None:
    for listener in _owned_listener_snapshots(_listener_pids(port), launcher):
        if listener.pid == launcher.pid:
            continue
        _terminate_process(listener, expected_identity=_process_identity(listener))
    current_launcher = _revalidate_public_core_snapshot(launcher)
    if current_launcher is not None:
        _terminate_process(
            current_launcher,
            expected_identity=_process_identity(current_launcher),
        )


def _wait_for_daemon(
    process: subprocess.Popen,
    host: str,
    port: int,
    log_path: Path,
) -> ManagedCoreProcessRecord:
    with _core_lifecycle_lock():
        return _wait_for_daemon_locked(process, host, port, log_path)


def _wait_for_daemon_locked(
    process: subprocess.Popen,
    host: str,
    port: int,
    log_path: Path,
) -> ManagedCoreProcessRecord:
    url = f"http://{host}:{port}/api/v1/core/health"
    launcher = _public_core_snapshot(process.pid)
    if launcher is None:
        _unlink_managed_core_record()
        console.print(
            f"[red]{PUBLIC_CORE_EXECUTABLE} launcher identity could not be verified. "
            f"See logs: {log_path}[/red]"
        )
        raise typer.Exit(1)
    deadline = time.monotonic() + _daemon_ready_timeout_seconds()
    while time.monotonic() < deadline:
        if process.poll() is not None:
            _unlink_managed_core_record()
            console.print(f"[red]{PUBLIC_CORE_EXECUTABLE} exited before it became ready. See logs: {log_path}[/red]")
            raise typer.Exit(1)
        current_launcher = _revalidate_public_core_snapshot(launcher)
        if current_launcher is None:
            _unlink_managed_core_record()
            console.print(
                f"[red]{PUBLIC_CORE_EXECUTABLE} launcher identity changed before readiness. "
                f"See logs: {log_path}[/red]"
            )
            raise typer.Exit(1)
        owned_listeners = _owned_listener_snapshots(_listener_pids(port), current_launcher)
        if owned_listeners:
            try:
                response = requests.get(url, timeout=0.2)
                if _is_valid_core_health(response.status_code, response.json()):
                    listener = owned_listeners[0]
                    return ManagedCoreProcessRecord(
                        listener=_process_identity(listener),
                        launcher=_process_identity(current_launcher),
                    )
            except requests.RequestException:
                pass
        time.sleep(DAEMON_READY_POLL_INTERVAL_SECONDS)

    _stop_launched_core_tree(launcher, port)
    _unlink_managed_core_record()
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
        public_launcher = _resolve_packaged_public_launcher()
        if public_launcher is None:
            raise PublicLauncherResolutionError(
                "Refusing to spawn the extracted onefile payload or an unverified command. "
                f"Reinstall {PUBLIC_CORE_EXECUTABLE} and invoke it by its exact public name."
            )
        return [
            public_launcher,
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


def _pin_public_outer_launcher(value: str | Path | None) -> str | None:
    """Return the immutable public onefile target, rejecting aliases and writable targets."""
    if not value:
        return None
    candidate = Path(value).expanduser()
    if candidate.name != PUBLIC_CORE_EXECUTABLE:
        return None
    if not candidate.is_absolute():
        resolved_from_path = shutil.which(os.fspath(candidate))
        if not resolved_from_path:
            return None
        candidate = Path(resolved_from_path)
    if candidate.name != PUBLIC_CORE_EXECUTABLE:
        return None
    try:
        target = candidate.resolve(strict=True)
        metadata = target.lstat()
    except OSError:
        return None
    if (
        target.name != PUBLIC_CORE_EXECUTABLE
        or not stat.S_ISREG(metadata.st_mode)
        or stat.S_IMODE(metadata.st_mode) & 0o022
        or not os.access(target, os.X_OK)
    ):
        return None
    return str(target)


def _current_public_outer_launcher() -> str | None:
    """Pin the live Nuitka supervisor which owns the current extracted CLI payload."""
    try:
        current = psutil.Process(os.getpid())
        parent = current.parent()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        return None
    if parent is None:
        return None
    snapshot = _capture_process_snapshot(parent.pid, parent)
    if snapshot is None or not snapshot.argv:
        return None
    invoked = _pin_public_outer_launcher(snapshot.argv[0])
    executable = _pin_public_outer_launcher(snapshot.exe)
    if invoked is None or executable is None or invoked != executable:
        return None
    return executable


def _resolve_packaged_public_launcher() -> str | None:
    """Resolve the outer onefile launcher without ever falling back to its `.bin` payload."""
    if not sys.argv:
        return None
    invoked_name = Path(sys.argv[0]).name
    live_supervisor = _current_public_outer_launcher()
    if invoked_name == f"{PUBLIC_CORE_EXECUTABLE}.bin":
        return live_supervisor
    if invoked_name != PUBLIC_CORE_EXECUTABLE:
        return None

    invoked_launcher = _pin_public_outer_launcher(sys.argv[0])
    if invoked_launcher is None:
        return None
    if Path(sys.argv[0]).is_absolute():
        if live_supervisor is not None and live_supervisor != invoked_launcher:
            return None
        return invoked_launcher
    if live_supervisor is None or live_supervisor != invoked_launcher:
        return None
    return invoked_launcher


def _is_packaged_runtime() -> bool:
    executable_name = Path(sys.executable).name
    if executable_name not in PUBLIC_CORE_EXECUTABLE_NAMES:
        return False
    if getattr(sys, "frozen", False):
        return True
    main_module = sys.modules.get("__main__")
    return getattr(main_module, "__compiled__", None) is not None or executable_name in PUBLIC_CORE_EXECUTABLE_NAMES


@dataclass(frozen=True)
class WebAppSpec:
    key: str
    label: str
    display_name: str
    env_var: str
    command: str
    port: int
    health_path: str
    health_service: str
    install_command: str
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
        "bluearch-aws-ops",
        8095,
        "/api/v1/health",
        "bluearch-aws-ops",
        "brew trust --formula bluearchio/tap/bluearch-aws-ops && "
        "brew install bluearchio/tap/bluearch-aws-ops",
        MINIMUM_PRODUCT_VERSIONS.get("bluearch", "0.0.0"),
    ),
    WebAppSpec(
        "tag-manager",
        "bluearch-aws-tags",
        "bluearch-aws-tags web",
        "BLUEARCH_CORE_TAG_MANAGER_CMD",
        "bluearch-aws-tags",
        8096,
        "/api/v1/health",
        "bluearch-aws-tags",
        "brew trust --formula bluearchio/tap/bluearch-aws-tags && "
        "brew install bluearchio/tap/bluearch-aws-tags",
        MINIMUM_PRODUCT_VERSIONS.get("tag-manager", "0.0.0"),
    ),
    WebAppSpec(
        "governance-hub",
        "bluearch-aws-governance",
        "bluearch-aws-governance web",
        "BLUEARCH_CORE_GOVERNANCE_CMD",
        "bluearch-aws-governance",
        8097,
        "/api/v1/health",
        "bluearch-aws-governance",
        "brew trust --formula bluearchio/tap/bluearch-aws-governance && "
        "brew install bluearchio/tap/bluearch-aws-governance",
        MINIMUM_PRODUCT_VERSIONS.get("governance-hub", "0.0.0"),
    ),
)

SEMVER_RE = re.compile(r"\bv?(\d+)\.(\d+)\.(\d+)(?:[-+][0-9A-Za-z.-]+)?\b")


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
    ready, ready_message = _wait_for_web_app_ready(spec, host)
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


def _wait_for_web_app_ready(spec: WebAppSpec, host: str) -> tuple[bool, str]:
    health_url = f"http://{_test_host(host)}:{spec.port}{spec.health_path}"
    deadline = time.monotonic() + 8
    last_error = ""
    while time.monotonic() < deadline:
        try:
            response = requests.get(health_url, timeout=0.3)
            try:
                payload = response.json()
            except ValueError:
                payload = None
            if (
                200 <= response.status_code < 300
                and isinstance(payload, dict)
                and payload.get("service") == spec.health_service
                and str(payload.get("status", "")).lower() in {"healthy", "ok"}
            ):
                return True, ""
            if not 200 <= response.status_code < 300:
                last_error = f"HTTP {response.status_code}"
            elif not isinstance(payload, dict):
                last_error = "invalid JSON health response"
            elif payload.get("service") != spec.health_service:
                last_error = f"unexpected service {payload.get('service')!r}"
            else:
                last_error = f"unhealthy status {payload.get('status')!r}"
        except (requests.RequestException, ValueError) as exc:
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
    public_command = spec.command
    explicit = os.environ.get(spec.env_var)
    if explicit:
        explicit_path = Path(explicit).expanduser()
        if explicit_path.name != public_command:
            return None
        candidate = explicit_path if explicit_path.is_absolute() else shutil.which(explicit)
        return _pin_public_executable(candidate, public_command)

    return _pin_public_executable(shutil.which(public_command), public_command)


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

    installed_version = _extract_identified_semver(output, spec.command)
    minimum_version = _parse_semver(spec.minimum_version)
    if installed_version is None:
        return WebAppVersionCheck(
            "failed",
            f"{spec.label} --version did not identify {spec.command} with a semantic version.",
        )
    if minimum_version is None:
        return WebAppVersionCheck(
            "failed",
            f"Core has an invalid minimum version configured for {spec.label}: {spec.minimum_version}.",
        )
    if installed_version < minimum_version:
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


def _extract_identified_semver(value: str, command: str) -> tuple[int, int, int] | None:
    pattern = re.compile(
        rf"(?m)^\s*{re.escape(command)}\s+v?(\d+)\.(\d+)\.(\d+)(?:\+[0-9A-Za-z.-]+)?(?:\s|$)"
    )
    match = pattern.search(value)
    if not match:
        return None
    return tuple(int(part) for part in match.groups())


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
    listener_classification = _classify_core_listener(DEFAULT_PORT, DEFAULT_HOST)
    console.print("[green]Core directories ready.[/green]")
    console.print(f"DB: {PATHS.db_path}")
    console.print(f"Service token: {PATHS.service_token_path} ({len(token)} chars)")
    console.print(f"Runtime listener: {listener_classification}")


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


def _identity_payload(identity: ProcessIdentity) -> dict[str, object]:
    return {
        "pid": identity.pid,
        "create_time": identity.create_time,
        "argv": list(identity.argv),
        "exe": identity.exe,
    }


def _identity_from_payload(value: object) -> ProcessIdentity | None:
    if not isinstance(value, dict):
        return None
    pid = value.get("pid")
    create_time = value.get("create_time")
    argv = value.get("argv")
    exe = value.get("exe")
    if (
        not isinstance(pid, int)
        or isinstance(pid, bool)
        or pid <= 0
        or not isinstance(create_time, (int, float))
        or isinstance(create_time, bool)
        or create_time <= 0
        or not isinstance(argv, list)
        or not argv
        or not all(isinstance(item, str) and item for item in argv)
        or not isinstance(exe, str)
        or not exe
    ):
        return None
    return ProcessIdentity(
        pid=pid,
        create_time=float(create_time),
        argv=tuple(argv),
        exe=exe,
    )


def _write_managed_core_record(record: ManagedCoreProcessRecord) -> None:
    with _core_lifecycle_lock():
        _write_managed_core_record_locked(record)


def _write_managed_core_record_locked(record: ManagedCoreProcessRecord) -> None:
    payload = {
        "schema": 1,
        "listener": _identity_payload(record.listener),
        "launcher": _identity_payload(record.launcher),
    }
    identity_temporary = PATHS.identity_path.with_name(
        f".{PATHS.identity_path.name}.{os.getpid()}.tmp"
    )
    pid_temporary = PATHS.pid_path.with_name(f".{PATHS.pid_path.name}.{os.getpid()}.tmp")
    try:
        identity_temporary.write_text(
            json.dumps(payload, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        identity_temporary.chmod(0o600)
        pid_temporary.write_text(str(record.listener.pid), encoding="utf-8")
        pid_temporary.chmod(0o600)
        identity_temporary.replace(PATHS.identity_path)
        pid_temporary.replace(PATHS.pid_path)
    finally:
        identity_temporary.unlink(missing_ok=True)
        pid_temporary.unlink(missing_ok=True)


def _read_managed_core_record() -> ManagedCoreProcessRecord | None:
    with _core_lifecycle_lock():
        return _read_managed_core_record_locked()


def _read_managed_core_record_locked() -> ManagedCoreProcessRecord | None:
    try:
        raw = PATHS.identity_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None
    if len(raw) > 65536:
        return None
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return None
    if not isinstance(payload, dict) or payload.get("schema") != 1:
        return None
    listener = _identity_from_payload(payload.get("listener"))
    launcher = _identity_from_payload(payload.get("launcher"))
    if listener is None or launcher is None:
        return None
    if _read_pid() != listener.pid:
        return None
    return ManagedCoreProcessRecord(listener=listener, launcher=launcher)


def _managed_core_identity_record_exists() -> bool:
    """Treat an inaccessible identity path as present so process cleanup fails closed."""
    with _core_lifecycle_lock():
        return _managed_core_identity_record_exists_locked()


def _managed_core_identity_record_exists_locked() -> bool:
    try:
        PATHS.identity_path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return True


def _read_pid() -> int | None:
    with _core_lifecycle_lock():
        return _read_pid_locked()


def _read_pid_locked() -> int | None:
    if not PATHS.pid_path.exists():
        return None
    try:
        return int(PATHS.pid_path.read_text(encoding="utf-8").strip())
    except (OSError, UnicodeError, ValueError):
        return None


def _unlink_managed_core_record() -> None:
    with _core_lifecycle_lock():
        _unlink_managed_core_record_locked()


def _unlink_managed_core_record_locked() -> None:
    PATHS.pid_path.unlink(missing_ok=True)
    PATHS.identity_path.unlink(missing_ok=True)


if __name__ == "__main__":
    app()
