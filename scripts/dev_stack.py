#!/usr/bin/env python3
"""Run the four BlueArch AWS repos as a local source checkout stack."""

from __future__ import annotations

import argparse
import json
import ipaddress
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Service:
    key: str
    label: str
    repo: str
    port: int
    health_path: str
    pythonpath: str
    args: tuple[str, ...]
    expected_health_service: str | None = None

    def url(self, host: str) -> str:
        return f"http://{display_host(host)}:{self.port}"

    def health_url(self, host: str) -> str:
        return f"http://{test_host(host)}:{self.port}{self.health_path}"


SERVICES = (
    Service(
        key="core",
        label="Core",
        repo="bluearch-aws-core",
        port=8094,
        health_path="/api/v1/core/health",
        pythonpath=".",
        expected_health_service="bluearch-core",
        args=(
            "-m",
            "bluearch_core.cli",
            "start",
            "--host",
            "{host}",
            "--port",
            "{port}",
            "--web-apps",
            "none",
        ),
    ),
    Service(
        key="ops",
        label="Ops",
        repo="bluearch-aws-ops",
        port=8095,
        health_path="/api/v1/health",
        pythonpath="src/api",
        args=(
            "-m",
            "uvicorn",
            "web.app:create_app",
            "--factory",
            "--host",
            "{host}",
            "--port",
            "{port}",
        ),
    ),
    Service(
        key="tags",
        label="Tags",
        repo="bluearch-aws-tags",
        port=8096,
        health_path="/api/v1/health",
        pythonpath=".",
        args=(
            "-m",
            "uvicorn",
            "tag_manager_cli.web.app:create_app",
            "--factory",
            "--host",
            "{host}",
            "--port",
            "{port}",
        ),
    ),
    Service(
        key="governance",
        label="Governance",
        repo="bluearch-aws-governance",
        port=8097,
        health_path="/api/v1/health",
        pythonpath=".",
        args=(
            "-m",
            "uvicorn",
            "cloud_governance.web:create_app",
            "--factory",
            "--host",
            "{host}",
            "--port",
            "{port}",
        ),
    ),
)


def parse_args() -> argparse.Namespace:
    default_root = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(
        description="Run bluearch-aws-core, ops, tags, and governance from sibling source repos.",
    )
    parser.add_argument(
        "--workspace-root",
        type=Path,
        default=default_root,
        help=f"Directory containing the four repos. Default: {default_root}",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host for all services.")
    parser.add_argument(
        "--allow-non-loopback",
        action="store_true",
        help="Allow binding services to a non-loopback address such as 0.0.0.0.",
    )
    parser.add_argument("--ready-timeout", type=float, default=90.0, help="Seconds to wait for each service.")
    parser.add_argument("--open", action="store_true", help="Open product dashboards after the stack is ready.")
    parser.add_argument(
        "--use-existing-core",
        action="store_true",
        help="Trust an already-running Core listener instead of starting Core from this checkout.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    workspace_root = args.workspace_root.expanduser().resolve()
    host = args.host
    if not is_loopback_host(host) and not args.allow_non_loopback:
        raise SystemExit(
            f"Refusing to bind the dev stack to non-loopback host {host!r}. "
            "Use --allow-non-loopback only when you intentionally want LAN-accessible local APIs."
        )
    if not is_loopback_host(host):
        say(f"[warning] Binding all services to non-loopback host {host}. Local APIs may be reachable from other machines.")
    core_url = f"http://{test_host(host)}:8094"
    started: list[tuple[Service, subprocess.Popen[str]]] = []

    try:
        for service in SERVICES:
            repo_dir = workspace_root / service.repo
            ensure_service_ready_to_start(service, repo_dir, host)
            if health_ok(service.health_url(host), service.expected_health_service):
                if service.key == "core" and not args.use_existing_core:
                    raise RuntimeError(
                        f"Core is already responding at {service.url(host)}. "
                        "Stop it first, or rerun with --use-existing-core if you intentionally want "
                        "products to use that existing Core listener."
                    )
                say(f"[ready] {service.label}: {service.url(host)} (already running)")
                continue
            process = start_service(service, repo_dir, host, core_url)
            started.append((service, process))
            wait_for_service(service, process, host, args.ready_timeout)
            say(f"[ready] {service.label}: {service.url(host)}")

        print_urls(host)
        if args.open:
            for service in SERVICES[1:]:
                webbrowser.open(service.url(host))

        if not started:
            return 0
        say("Press Ctrl-C to stop the source stack.")
        return monitor_processes(started)
    except KeyboardInterrupt:
        say("\nStopping BlueArch source stack...")
        return 130
    except RuntimeError as exc:
        say(f"\n[error] {exc}", file=sys.stderr)
        return 1
    finally:
        stop_processes(started)


def ensure_service_ready_to_start(service: Service, repo_dir: Path, host: str) -> None:
    if not repo_dir.exists():
        raise RuntimeError(
            f"{service.repo} was not found at {repo_dir}. Clone all four repos as siblings first."
        )
    python = repo_dir / ".venv" / "bin" / "python"
    if not python.exists():
        raise RuntimeError(f"{service.repo} is missing .venv. Run `make setup` inside {repo_dir}.")
    if port_open(host, service.port) and not health_ok(service.health_url(host), service.expected_health_service):
        raise RuntimeError(
            f"{service.label} port {service.port} is already in use but {service.health_url(host)} is not healthy."
        )


def start_service(service: Service, repo_dir: Path, host: str, core_url: str) -> subprocess.Popen[str]:
    python = repo_dir / ".venv" / "bin" / "python"
    cmd = [
        os.fspath(python),
        *[part.format(host=host, port=service.port) for part in service.args],
    ]
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = service.pythonpath
    env["BLUEARCH_CORE_URL"] = core_url

    say(f"[start] {service.label}: {' '.join(cmd)}")
    process = subprocess.Popen(
        cmd,
        cwd=repo_dir,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        start_new_session=True,
    )
    thread = threading.Thread(target=stream_output, args=(service, process), daemon=True)
    thread.start()
    return process


def stream_output(service: Service, process: subprocess.Popen[str]) -> None:
    if process.stdout is None:
        return
    for line in process.stdout:
        say(f"[{service.key}] {line}", end="")


def wait_for_service(service: Service, process: subprocess.Popen[str], host: str, timeout: float) -> None:
    health_url = service.health_url(host)
    deadline = time.monotonic() + timeout
    last_error = "not ready"
    while time.monotonic() < deadline:
        return_code = process.poll()
        if return_code is not None:
            raise RuntimeError(f"{service.label} exited before becoming ready (exit {return_code}).")
        ok, error = health_result(health_url, service.expected_health_service)
        if ok:
            return
        last_error = error
        time.sleep(0.5)
    raise RuntimeError(f"{service.label} did not become ready at {health_url}: {last_error}")


def monitor_processes(processes: list[tuple[Service, subprocess.Popen[str]]]) -> int:
    while True:
        for service, process in processes:
            return_code = process.poll()
            if return_code is not None:
                say(f"[exit] {service.label} exited with code {return_code}.")
                return return_code or 0
        time.sleep(1.0)


def stop_processes(processes: list[tuple[Service, subprocess.Popen[str]]]) -> None:
    for service, process in reversed(processes):
        if process.poll() is None:
            say(f"[stop] {service.label}")
            terminate_process_group(process, signal.SIGTERM)
    deadline = time.monotonic() + 8
    for _service, process in reversed(processes):
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.1)
    for service, process in reversed(processes):
        if process.poll() is None:
            say(f"[kill] {service.label}")
            terminate_process_group(process, signal.SIGKILL)


def terminate_process_group(process: subprocess.Popen[str], sig: int) -> None:
    try:
        os.killpg(process.pid, sig)
    except ProcessLookupError:
        return
    except OSError:
        try:
            process.send_signal(sig)
        except ProcessLookupError:
            return


def print_urls(host: str) -> None:
    say("\nBlueArch source stack:")
    for service in SERVICES:
        say(f"  {service.label:<10} {service.url(host)}")
    say("")


def say(message: str = "", *, end: str = "\n", file=None) -> None:
    print(message, end=end, file=file, flush=True)


def health_ok(url: str, expected_service: str | None = None) -> bool:
    ok, _error = health_result(url, expected_service)
    return ok


def health_result(url: str, expected_service: str | None = None) -> tuple[bool, str]:
    try:
        with urllib.request.urlopen(url, timeout=0.5) as response:
            if not (200 <= response.status < 300):
                return False, f"HTTP {response.status}"
            if expected_service:
                raw = response.read(4096)
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    return False, "health response was not JSON"
                actual = payload.get("service")
                if actual != expected_service:
                    return False, f"unexpected health service {actual!r}"
            return True, f"HTTP {response.status}"
    except urllib.error.HTTPError as exc:
        return False, f"HTTP {exc.code}"
    except OSError as exc:
        return False, str(exc)


def port_open(host: str, port: int) -> bool:
    try:
        with socket.create_connection((test_host(host), port), timeout=0.2):
            return True
    except OSError:
        return False


def test_host(host: str) -> str:
    return "127.0.0.1" if host == "0.0.0.0" else host


def display_host(host: str) -> str:
    return host


def is_loopback_host(host: str) -> bool:
    normalized = host.strip().lower()
    if normalized == "localhost":
        return True
    try:
        return ipaddress.ip_address(normalized).is_loopback
    except ValueError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
