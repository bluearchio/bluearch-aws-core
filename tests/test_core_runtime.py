import os
import sys
import json
import importlib.util
import subprocess
import threading
import time
import urllib.error
from datetime import datetime, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient


def _clear_core_modules():
    for name in list(sys.modules):
        if name == "bluearch_core" or name.startswith("bluearch_core."):
            sys.modules.pop(name)


def _core_test_client(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    monkeypatch.setenv("BLUEARCH_CORE_TELEMETRY_AUTO_FLUSH", "0")

    from bluearch_core.app import create_app

    client = TestClient(create_app())
    health = client.get("/api/v1/core/health")
    assert health.status_code == 200

    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    return client, {"Authorization": f"Bearer {token}"}


def test_health_and_db_status(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app

    client = TestClient(create_app())
    health = client.get("/api/v1/core/health")
    assert health.status_code == 200
    body = health.json()
    assert body["service"] == "bluearch-core"
    assert body["db_ready"] is True

    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    status = client.get("/api/v1/core/db/status", headers={"Authorization": f"Bearer {token}"})
    assert status.status_code == 200
    assert "resources" in status.json()["tables"]


def test_health_reports_request_host_and_port(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app

    client = TestClient(create_app(), base_url="http://127.0.0.1:19094")
    response = client.get("/api/v1/core/health")

    assert response.status_code == 200
    body = response.json()
    assert body["host"] == "127.0.0.1"
    assert body["port"] == 19094


def test_core_creates_shared_and_product_tables(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    response = client.get("/api/v1/core/db/status", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 200
    tables = set(response.json()["tables"])
    assert {
        "resources",
        "account_status",
        "assume_role_configurations",
        "event_sync_configuration",
        "scan_jobs",
        "notification_events",
        "recommendations",
        "recommendation_notes",
        "alarms",
        "misconfig_policies",
        "log_scans",
        "log_findings",
        "tagging_rules",
        "tagging_executions",
        "tagging_audit_log",
        "resource_lifecycle_policies",
        "lifecycle_notifications",
        "lifecycle_decisions",
        "cloudwatch_alarms",
        "alarm_audit_log",
        "cur_configurations",
        "cost_baselines",
        "cost_anomaly_alerts",
        "system_executions",
        "governance_misconfig_catalog",
        "governance_executable_mapping",
    }.issubset(tables)


def test_dependency_status_honors_minimum_version(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app

    client = TestClient(create_app())
    compatible = client.get("/api/v1/core/dependency/status?app=bluearch&minimum_version=0.1.0")
    assert compatible.status_code == 200
    assert compatible.json()["compatible"] is True

    incompatible = client.get("/api/v1/core/dependency/status?app=tag-manager&minimum_version=99.0.0")
    assert incompatible.status_code == 200
    assert incompatible.json()["compatible"] is False


def test_dependency_status_accepts_development_core_sha(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.routers import core as core_router

    monkeypatch.setattr(core_router, "__version__", "dd8574c")
    client = TestClient(create_app())
    response = client.get("/api/v1/core/dependency/status?app=bluearch&minimum_version=99.0.0")

    assert response.status_code == 200
    body = response.json()
    assert body["compatible"] is True
    assert body["core_version"] == "dd8574c"
    assert "development build" in body["message"]


def test_tls_ca_bundle_is_persisted_for_daemon_child(tmp_path, monkeypatch):
    _clear_core_modules()
    core_home = tmp_path / "home"
    source_bundle = tmp_path / "certifi" / "cacert.pem"
    source_bundle.parent.mkdir()
    source_bundle.write_text("test-ca", encoding="utf-8")
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(core_home))
    monkeypatch.delenv("REQUESTS_CA_BUNDLE", raising=False)
    monkeypatch.delenv("SSL_CERT_FILE", raising=False)

    import certifi

    monkeypatch.setattr(certifi, "where", lambda: str(source_bundle))

    from bluearch_core.tls import configure_tls_ca_bundle

    bundle = configure_tls_ca_bundle()
    target = core_home / "runtime" / "cacert.pem"

    assert bundle == str(target)
    assert target.read_text(encoding="utf-8") == "test-ca"
    assert target.stat().st_mode & 0o777 == 0o600
    assert os.environ["REQUESTS_CA_BUNDLE"] == str(target)
    assert os.environ["SSL_CERT_FILE"] == str(target)


def test_daemon_server_command_respawns_exact_public_outer_launcher_for_packaged_runtime(
    tmp_path, monkeypatch
):
    _clear_core_modules()

    from bluearch_core import cli

    outer_launcher = tmp_path / "Cellar" / "bluearch-aws-core" / "0.2.9" / "bin" / "bluearch-aws-core"
    outer_launcher.parent.mkdir(parents=True)
    outer_launcher.write_text("onefile launcher", encoding="utf-8")
    outer_launcher.chmod(0o700)
    extracted_payload = (
        tmp_path
        / "bluearch-aws-core_4242_1720000000_123456"
        / "bluearch-aws-core.bin"
    )
    monkeypatch.setattr(cli.sys, "executable", str(extracted_payload))
    monkeypatch.setattr(cli.sys, "argv", [str(outer_launcher), "start", "--daemon"])
    monkeypatch.setattr(cli.sys, "frozen", False, raising=False)
    monkeypatch.setattr(cli, "_current_public_outer_launcher", lambda: str(outer_launcher))

    assert cli._daemon_server_command("127.0.0.1", 8099) == [
        str(outer_launcher),
        "run-server",
        "--host",
        "127.0.0.1",
        "--port",
        "8099",
    ]


def test_packaged_launcher_pins_exact_homebrew_argv0_target(tmp_path, monkeypatch):
    _clear_core_modules()
    from bluearch_core import cli

    target = tmp_path / "Cellar" / "bluearch-aws-core" / "0.2.9" / "bin" / "bluearch-aws-core"
    target.parent.mkdir(parents=True)
    target.write_text("onefile launcher", encoding="utf-8")
    target.chmod(0o700)
    public_link = tmp_path / "bin" / "bluearch-aws-core"
    public_link.parent.mkdir()
    public_link.symlink_to(target)
    monkeypatch.setattr(cli.sys, "argv", [str(public_link), "start", "--daemon"])
    monkeypatch.setattr(cli, "_current_public_outer_launcher", lambda: str(target))

    assert cli._resolve_packaged_public_launcher() == str(target)


def test_packaged_launcher_fails_closed_on_path_supervisor_conflict(tmp_path, monkeypatch):
    _clear_core_modules()
    from bluearch_core import cli

    formula = tmp_path / "formula" / "bluearch-aws-core"
    conflict = tmp_path / "conflict" / "bluearch-aws-core"
    for executable in (formula, conflict):
        executable.parent.mkdir()
        executable.write_text("onefile launcher", encoding="utf-8")
        executable.chmod(0o700)
    monkeypatch.setattr(
        cli.sys,
        "executable",
        str(
            tmp_path
            / "bluearch-aws-core_500_1720000001_123456"
            / "bluearch-aws-core.bin"
        ),
    )
    monkeypatch.setattr(cli.sys, "argv", ["bluearch-aws-core", "start", "--daemon"])
    monkeypatch.setattr(cli.shutil, "which", lambda command: str(conflict))
    monkeypatch.setattr(cli, "_current_public_outer_launcher", lambda: str(formula))

    assert cli._resolve_packaged_public_launcher() is None
    with pytest.raises(cli.PublicLauncherResolutionError):
        cli._daemon_server_command("127.0.0.1", 8099)


def test_packaged_launcher_never_falls_back_to_extracted_payload(tmp_path, monkeypatch):
    _clear_core_modules()
    from bluearch_core import cli

    extracted_payload = (
        tmp_path
        / "bluearch-aws-core_600_1720000002_123456"
        / "bluearch-aws-core.bin"
    )
    monkeypatch.setattr(cli.sys, "executable", str(extracted_payload))
    monkeypatch.setattr(cli.sys, "argv", [str(extracted_payload), "start", "--daemon"])
    monkeypatch.setattr(cli, "_current_public_outer_launcher", lambda: None)

    assert cli._resolve_packaged_public_launcher() is None
    with pytest.raises(cli.PublicLauncherResolutionError):
        cli._daemon_server_command("127.0.0.1", 8099)


def test_legacy_core_executable_is_not_treated_as_public_packaged_runtime(monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    monkeypatch.setattr(cli.sys, "executable", "/tmp/bluearch-core.bin")
    monkeypatch.setattr(cli.sys, "frozen", True, raising=False)

    assert cli._is_packaged_runtime() is False


def test_version_output_uses_public_core_command():
    _clear_core_modules()

    from typer.testing import CliRunner

    from bluearch_core import cli

    result = CliRunner().invoke(cli.app, ["--version"])

    assert result.exit_code == 0
    assert result.output.startswith("bluearch-aws-core ")
    assert "bluearch-core " not in result.output


def test_daemon_server_command_uses_uvicorn_for_python_runtime(monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    monkeypatch.setattr(cli.sys, "executable", "/tmp/python")
    monkeypatch.setattr(cli.sys, "frozen", False, raising=False)

    assert cli._daemon_server_command("127.0.0.1", 8099) == [
        "/tmp/python",
        "-m",
        "uvicorn",
        "bluearch_core.app:app",
        "--host",
        "127.0.0.1",
        "--port",
        "8099",
        "--proxy-headers",
    ]


def test_local_startup_timeouts_use_env_overrides(monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    monkeypatch.setenv(cli.DAEMON_READY_TIMEOUT_ENV, "12.5")
    assert cli._daemon_ready_timeout_seconds() == 12.5

    monkeypatch.setenv(cli.DAEMON_READY_TIMEOUT_ENV, "invalid")
    assert cli._daemon_ready_timeout_seconds() == cli.DEFAULT_DAEMON_READY_TIMEOUT_SECONDS

    monkeypatch.setenv(cli.WEB_APP_VERSION_TIMEOUT_ENV, "22.5")
    assert cli._web_app_version_timeout_seconds() == 22.5

    monkeypatch.setenv(cli.WEB_APP_VERSION_TIMEOUT_ENV, "invalid")
    assert cli._web_app_version_timeout_seconds() == cli.DEFAULT_WEB_APP_VERSION_TIMEOUT_SECONDS

    monkeypatch.setenv(cli.WEB_APP_START_TIMEOUT_ENV, "32.5")
    assert cli._web_app_start_timeout_seconds() == 32.5

    monkeypatch.setenv(cli.WEB_APP_START_TIMEOUT_ENV, "invalid")
    assert cli._web_app_start_timeout_seconds() == cli.DEFAULT_WEB_APP_START_TIMEOUT_SECONDS

    monkeypatch.setenv(cli.WEB_APP_STOP_TIMEOUT_ENV, "9.5")
    assert cli._web_app_stop_timeout_seconds() == 9.5

    monkeypatch.setenv(cli.WEB_APP_STOP_TIMEOUT_ENV, "invalid")
    assert cli._web_app_stop_timeout_seconds() == cli.DEFAULT_WEB_APP_STOP_TIMEOUT_SECONDS


def test_accounts_status_uses_default_stackset_region(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    monkeypatch.delenv("BLUEARCH_STACKSET_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    from botocore.exceptions import ClientError

    from bluearch_core.app import create_app
    from bluearch_core.routers import accounts

    class RegionlessSession:
        region_name = None

    class FakeCloudFormation:
        def describe_stack_set(self, StackSetName):
            raise ClientError(
                {"Error": {"Code": "StackSetNotFoundException", "Message": "not found"}},
                "DescribeStackSet",
            )

    seen_regions = []

    def fake_client(service_name, region_name=None):
        assert service_name == "cloudformation"
        seen_regions.append(region_name)
        return FakeCloudFormation()

    monkeypatch.setattr(accounts.boto3, "client", fake_client)
    monkeypatch.setattr(accounts.boto3.session, "Session", RegionlessSession)

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/v1/accounts/status", headers=headers)

    assert response.status_code == 200
    assert response.json() == {"exists": False, "instance_count": 0, "instances": []}
    assert seen_regions == ["us-east-1"]


def test_accounts_status_degrades_when_aws_credentials_are_unavailable(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from botocore.exceptions import NoCredentialsError

    from bluearch_core.app import create_app
    from bluearch_core.routers import accounts

    class FakeCloudFormation:
        def describe_stack_set(self, StackSetName):
            raise NoCredentialsError()

    def fake_client(service_name, region_name=None):
        assert service_name == "cloudformation"
        assert region_name == "us-east-1"
        return FakeCloudFormation()

    monkeypatch.setattr(accounts.boto3, "client", fake_client)

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/v1/accounts/status", headers=headers)

    assert response.status_code == 200
    body = response.json()
    assert body["exists"] is False
    assert body["instance_count"] == 0
    assert body["instances"] == []
    assert body["unavailable"] is True
    assert "Unable to locate credentials" in body["unavailable_reason"]


def test_setup_validate_reports_aws_identity_and_service_token(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    class FakeSTS:
        def get_caller_identity(self):
            return {
                "Account": "123456789012",
                "Arn": "arn:aws:iam::123456789012:user/test",
                "UserId": "test",
            }

    def fake_client(service_name, *args, **kwargs):
        assert service_name == "sts"
        return FakeSTS()

    monkeypatch.setattr("boto3.client", fake_client)

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    client = TestClient(create_app())

    response = client.get("/api/v1/setup/validate", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is True
    assert body["overall"] == "degraded"
    checks = {check["name"]: check for check in body["checks"]}
    assert checks["AWS Credentials"]["details"]["identity"]["Account"] == "123456789012"
    assert checks["Core Service Token"]["status"] == "ok"
    assert checks["Assume Role"]["status"] == "warning"
    assert checks["Multi-Account"]["status"] == "warning"


def test_jobs_and_notifications_feed_return_core_records(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.database import NotificationEvent, ScanJob, get_session

    with get_session() as session:
        job = ScanJob(
            id="job-1",
            source="governance-hub",
            status="running",
            progress=25,
            progress_message="Scanning",
            services=["s3"],
            regions=["us-east-1"],
        )
        notification = NotificationEvent(
            source="cloudformation-template",
            event_key="template-outdated",
            severity="warning",
            title="Template update available",
            message="Update the deployed template",
            payload={"setup_url": "/setup/multi-account"},
        )
        session.add(job)
        session.add(notification)

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}

    jobs = client.get("/api/v1/jobs?job_type=scan", headers=headers)
    assert jobs.status_code == 200
    assert jobs.json()[0]["id"] == "job-1"

    job_detail = client.get("/api/v1/jobs/job-1", headers=headers)
    assert job_detail.status_code == 200
    assert job_detail.json()["source"] == "governance-hub"

    notifications = client.get("/api/v1/notifications", headers=headers)
    assert notifications.status_code == 200
    assert notifications.json()[0]["payload"]["setup_url"] == "/setup/multi-account"


def test_scan_jobs_normalizes_legacy_string_errors(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.database import ScanJob, get_session

    with get_session() as session:
        session.add(
            ScanJob(
                id="legacy-scan-1",
                source="bluearch",
                status="failed",
                progress=80,
                services=["lambda"],
                regions=["us-east-1"],
                result={"errors": ["lambda/us-east-1: collector failed"]},
            )
        )

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/v1/scans/jobs", headers=headers)

    assert response.status_code == 200
    body = response.json()
    assert body[0]["id"] == "legacy-scan-1"
    assert body[0]["errors"] == [{"message": "lambda/us-east-1: collector failed"}]


def test_core_start_cleanup_stops_known_core_processes(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.config import PATHS
    from bluearch_core import cli

    PATHS.ensure()
    PATHS.pid_path.write_text("123", encoding="utf-8")
    running = {123, 456}
    stopped = []

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {456})
    monkeypatch.setattr(
        cli,
        "_public_core_snapshot",
        lambda pid: _fake_core_snapshot(cli, pid) if pid in running else None,
    )

    def fake_terminate(snapshot, expected_identity=None):
        stopped.append(snapshot.pid)
        running.discard(snapshot.pid)
        return True

    monkeypatch.setattr(cli, "_terminate_process", fake_terminate)

    cli._stop_known_core_servers(8094)

    assert stopped == [123, 456]
    assert not PATHS.pid_path.exists()


def test_core_start_cleanup_leaves_unrelated_listener(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.config import PATHS
    from bluearch_core import cli

    PATHS.ensure()
    stopped = []

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {999})
    monkeypatch.setattr(cli, "_public_core_snapshot", lambda pid: None)
    monkeypatch.setattr(cli, "_terminate_process", lambda snapshot: stopped.append(snapshot.pid))

    cli._stop_known_core_servers(8094)

    assert stopped == []


def test_core_start_cleanup_never_stops_unknown_health_checked_listener(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.config import PATHS
    from bluearch_core import cli

    PATHS.ensure()
    running = {777}
    stopped = []

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {777})
    monkeypatch.setattr(cli, "_public_core_snapshot", lambda pid: None)

    def fake_terminate(snapshot):
        stopped.append(snapshot.pid)
        running.discard(snapshot.pid)
        return True

    monkeypatch.setattr(cli, "_terminate_process", fake_terminate)

    cli._stop_known_core_servers(8094)

    assert stopped == []


def test_start_fails_closed_on_legacy_health_compatible_listener(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from typer.testing import CliRunner
    from bluearch_core import cli

    web_starts = []
    monkeypatch.setattr(cli, "configure_tls_ca_bundle", lambda: None)
    monkeypatch.setattr(cli, "_stop_known_core_servers", lambda port, host: [])
    monkeypatch.setattr(cli, "_is_port_available", lambda host, port: False)
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {777})
    monkeypatch.setattr(
        cli,
        "_start_web_apps",
        lambda **kwargs: web_starts.append(kwargs),
    )

    result = CliRunner().invoke(cli.app, ["start", "--daemon"])

    assert result.exit_code == 1
    assert "not verified as" in result.output
    assert "bluearch-aws-core" in result.output
    assert web_starts == []


def test_status_does_not_query_or_report_unverified_listener(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from typer.testing import CliRunner
    from bluearch_core import cli

    monkeypatch.setattr(cli, "_verified_public_core_listeners", lambda port: [])
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {777})
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda *args, **kwargs: pytest.fail("unverified listeners must never be queried for status"),
    )

    result = CliRunner().invoke(cli.app, ["status"])

    assert result.exit_code == 0
    assert "Process: stopped" in result.output
    assert "API: unverified listener (not queried)" in result.output


def _fake_core_snapshot(
    cli,
    pid=54310,
    argv=None,
    exe=None,
    create_time=100.0,
    process=None,
    uid=None,
):
    argv = tuple(argv or ("/opt/homebrew/bin/bluearch-aws-core", "run-server"))
    exe = exe or argv[0]
    return cli.ProcessSnapshot(
        pid=pid,
        create_time=create_time,
        argv=argv,
        exe=exe,
        process=process or object(),
        uid=os.getuid() if uid is None and hasattr(os, "getuid") else uid,
    )


class _LegacyCoreProcess:
    def __init__(self):
        self.signals = []

    def send_signal(self, value):
        self.signals.append(value)

    def wait(self, timeout):
        return 0


class _LegacyCoreHealthResponse:
    status_code = 200

    @staticmethod
    def json():
        return {
            "service": "bluearch-core",
            "status": "ok",
            "version": "0.2.5",
            "host": "127.0.0.1",
            "port": 8094,
        }


def _legacy_core_snapshot(cli, home, *, process=None, **overrides):
    executable = home / "bin" / "bluearch-core.bin"
    executable.parent.mkdir(parents=True, exist_ok=True)
    executable.write_text("legacy packaged runtime", encoding="utf-8")
    executable.chmod(0o700)
    values = {
        "pid": 777,
        "argv": (
            str(executable),
            "run-server",
            "--host",
            "127.0.0.1",
            "--port",
            "8094",
        ),
        "exe": str(executable),
        "create_time": 100.0,
        "process": process or _LegacyCoreProcess(),
    }
    values.update(overrides)
    return _fake_core_snapshot(cli, **values)


def test_legacy_v025_handoff_is_migration_only_and_cleans_matching_pid_metadata(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, home, process=process)
    PATHS.legacy_pid_path.write_text(str(snapshot.pid), encoding="utf-8")
    running = {snapshot.pid}

    monkeypatch.setattr(cli, "_listener_pids", lambda port: set(running))
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshot if pid in running else None,
    )
    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: _LegacyCoreHealthResponse())

    assert cli._classify_core_listener(8094) == "migratable-legacy"
    assert cli._migrate_legacy_core_server(8094) == [snapshot.pid]
    assert process.signals == [cli.signal.SIGTERM]
    assert not PATHS.legacy_pid_path.exists()
    assert cli._is_bluearch_core_snapshot(snapshot) is False


@pytest.mark.parametrize(
    ("override", "health_payload"),
    [
        ({"exe": "/tmp/bluearch-core.bin"}, None),
        ({"argv": ("{exe}", "run-server", "--host", "0.0.0.0", "--port", "8094")}, None),
        ({"argv": ("{exe}", "run-server", "--host", "127.0.0.1", "--port", "8095")}, None),
        ({"uid": -1}, None),
        ({}, {"service": "bluearch-core", "status": "ok", "version": "0.2.4", "host": "127.0.0.1", "port": 8094}),
        ({}, {"service": "not-bluearch-core", "status": "ok", "version": "0.2.5", "host": "127.0.0.1", "port": 8094}),
    ],
)
def test_legacy_handoff_rejects_nonexact_identity_or_health(
    tmp_path, monkeypatch, override, health_payload
):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli

    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, home, process=process)
    executable = snapshot.exe
    normalized_override = {
        key: tuple(executable if item == "{exe}" else item for item in value)
        if key == "argv"
        else value
        for key, value in override.items()
    }
    snapshot = _legacy_core_snapshot(
        cli,
        home,
        process=process,
        **normalized_override,
    )

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return health_payload or _LegacyCoreHealthResponse.json()

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {snapshot.pid})
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: snapshot)
    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: Response())

    assert cli._classify_core_listener(8094) == "unknown"
    assert cli._migrate_legacy_core_server(8094) == []
    assert process.signals == []


def test_legacy_handoff_revalidates_process_identity_before_signal(tmp_path, monkeypatch):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli

    process = _LegacyCoreProcess()
    original = _legacy_core_snapshot(cli, home, process=process, create_time=100.0)
    reused = _legacy_core_snapshot(cli, home, process=process, create_time=101.0)
    snapshots = iter([original, original, reused])
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {original.pid})
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: next(snapshots),
    )
    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: _LegacyCoreHealthResponse())

    assert cli._migrate_legacy_core_server(8094) == []
    assert process.signals == []


def test_legacy_handoff_preserves_nonmatching_pid_metadata(tmp_path, monkeypatch):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    snapshot = _legacy_core_snapshot(cli, home)
    PATHS.legacy_pid_path.write_text("999", encoding="utf-8")

    cli._unlink_safe_legacy_pid(snapshot.pid)

    assert PATHS.legacy_pid_path.read_text(encoding="utf-8") == "999"


def test_legacy_handoff_never_follows_pid_metadata_symlink(tmp_path, monkeypatch):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    sentinel = tmp_path / "sentinel.pid"
    sentinel.write_text("777", encoding="utf-8")
    PATHS.legacy_pid_path.symlink_to(sentinel)

    cli._unlink_safe_legacy_pid(777)

    assert PATHS.legacy_pid_path.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "777"


@pytest.mark.parametrize(
    ("pid_contents", "pid_mode", "expected_classification"),
    [
        ("777", 0o600, "migratable-legacy"),
        (None, None, "unknown"),
        ("778", 0o600, "unknown"),
        ("777", 0o666, "unknown"),
    ],
)
def test_deleted_legacy_binary_requires_exact_safe_pid_metadata(
    tmp_path,
    monkeypatch,
    pid_contents,
    pid_mode,
    expected_classification,
):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, home, process=process)
    Path(snapshot.exe).unlink()
    if pid_contents is not None:
        PATHS.legacy_pid_path.write_text(pid_contents, encoding="utf-8")
        PATHS.legacy_pid_path.chmod(pid_mode)

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {snapshot.pid})
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: snapshot)
    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: _LegacyCoreHealthResponse())

    assert cli._classify_core_listener(8094) == expected_classification
    stopped = cli._migrate_legacy_core_server(8094)

    if expected_classification == "migratable-legacy":
        assert stopped == [snapshot.pid]
        assert process.signals == [cli.signal.SIGTERM]
        assert not PATHS.legacy_pid_path.exists()
    else:
        assert stopped == []
        assert process.signals == []


@pytest.mark.parametrize("unsafe_mode", [0o720, 0o702])
def test_existing_legacy_binary_rejects_group_or_world_writable_mode(
    tmp_path,
    monkeypatch,
    unsafe_mode,
):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli

    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, home, process=process)
    Path(snapshot.exe).chmod(unsafe_mode)
    health_queries = []
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {snapshot.pid})
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: snapshot)
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda url, timeout: health_queries.append(url) or _LegacyCoreHealthResponse(),
    )

    assert cli._classify_core_listener(8094) == "unknown"
    assert cli._migrate_legacy_core_server(8094) == []
    assert process.signals == []
    assert health_queries == []


def test_legacy_handoff_normalizes_only_executable_ancestor_symlinks(
    tmp_path,
    monkeypatch,
):
    _clear_core_modules()
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    alias_parent = tmp_path / "alias-parent"
    alias_parent.symlink_to(real_parent, target_is_directory=True)
    configured_home = alias_parent / "home"
    actual_home = real_parent / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(configured_home))
    from bluearch_core import cli

    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, actual_home, process=process)
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {snapshot.pid})
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: snapshot)
    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: _LegacyCoreHealthResponse())

    assert cli._classify_core_listener(8094) == "migratable-legacy"
    assert cli._migrate_legacy_core_server(8094) == [snapshot.pid]
    assert process.signals == [cli.signal.SIGTERM]


def test_legacy_handoff_rejects_symlink_as_final_executable(tmp_path, monkeypatch):
    _clear_core_modules()
    home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(home))
    from bluearch_core import cli

    process = _LegacyCoreProcess()
    snapshot = _legacy_core_snapshot(cli, home, process=process)
    expected_executable = Path(snapshot.exe)
    real_executable = expected_executable.with_name("legacy-real.bin")
    expected_executable.replace(real_executable)
    expected_executable.symlink_to(real_executable)
    health_queries = []
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {snapshot.pid})
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: snapshot)
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda url, timeout: health_queries.append(url) or _LegacyCoreHealthResponse(),
    )

    assert cli._classify_core_listener(8094) == "unknown"
    assert cli._migrate_legacy_core_server(8094) == []
    assert process.signals == []
    assert health_queries == []


def test_core_process_detection_accepts_packaged_run_server(monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    snapshot = _fake_core_snapshot(
        cli,
        argv=(
            "/tmp/.bluearch-core/bin/bluearch-aws-core.bin",
            "run-server",
            "--host",
            "127.0.0.1",
            "--port",
            "19094",
        ),
    )

    assert cli._is_bluearch_core_snapshot(snapshot) is True


@pytest.mark.parametrize(
    ("argv", "exe"),
    [
        (("/opt/homebrew/bin/bluearch-core", "start", "--daemon"), "/opt/homebrew/bin/bluearch-core"),
        (("/tmp/.bluearch-core/bin/bluearch-core.bin", "run-server", "--port", "8094"), "/tmp/.bluearch-core/bin/bluearch-core.bin"),
        (("/tmp/bluearch-aws-core-helper", "run-server", "--port", "8094"), "/tmp/bluearch-aws-core-helper"),
        (("/usr/bin/python", "-m", "unrelated", "bluearch_core.app:app"), "/usr/bin/python"),
        (("/usr/bin/python", "-m", "unrelated", "-m", "bluearch_core.cli", "start"), "/usr/bin/python"),
        (("/usr/bin/uvicorn", "bluearch_core.app:app"), "/usr/bin/python3"),
        (("/bin/sh", "-c", "bluearch-aws-core run-server"), "/bin/sh"),
        (("/opt/homebrew/bin/bluearch-aws-core", "run-server"), "/opt/homebrew/bin/bluearch-core"),
    ],
)
def test_core_process_detection_rejects_legacy_wrapped_and_unrelated_commands(monkeypatch, argv, exe):
    _clear_core_modules()

    from bluearch_core import cli

    assert cli._is_bluearch_core_snapshot(_fake_core_snapshot(cli, argv=argv, exe=exe)) is False


@pytest.mark.parametrize(
    ("argv", "exe"),
    [
        (("/opt/homebrew/bin/bluearch-aws-core", "start", "--daemon"), "/opt/homebrew/bin/bluearch-aws-core"),
        (("/usr/bin/python3", "-m", "bluearch_core.cli", "start", "--daemon"), "/usr/bin/python3"),
        (("/usr/bin/python3.11", "-m", "uvicorn", "bluearch_core.app:app", "--port", "8094"), "/Library/Frameworks/Python"),
    ],
)
def test_core_process_detection_accepts_public_and_known_source_commands(monkeypatch, argv, exe):
    _clear_core_modules()

    from bluearch_core import cli

    assert cli._is_bluearch_core_snapshot(_fake_core_snapshot(cli, argv=argv, exe=exe)) is True


def test_process_snapshot_revalidation_rejects_pid_reuse(monkeypatch):
    _clear_core_modules()
    from bluearch_core import cli

    original = _fake_core_snapshot(cli, create_time=100.0)
    reused = _fake_core_snapshot(cli, create_time=101.0)
    monkeypatch.setattr(cli, "_capture_process_snapshot", lambda pid, process=None: reused)

    assert cli._revalidate_public_core_snapshot(original) is None


def test_process_termination_revalidates_before_kill(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli

    class FakeProcess:
        def __init__(self):
            self.signals = []

        def send_signal(self, value):
            self.signals.append(value)

        def wait(self, timeout):
            raise cli.psutil.TimeoutExpired(timeout)

    process = FakeProcess()
    original = _fake_core_snapshot(cli, process=process)
    calls = iter([original, None])
    monkeypatch.setattr(cli, "_revalidate_process_snapshot", lambda snapshot: next(calls))

    assert cli._terminate_process(original) is False
    assert process.signals == [cli.signal.SIGTERM]


class _FakeTreeProcess:
    def __init__(self, pid, parent_process=None):
        self.pid = pid
        self._parent_process = parent_process

    def parent(self):
        return self._parent_process


def _onefile_tree_snapshots(cli):
    launcher_process = _FakeTreeProcess(100)
    listener_process = _FakeTreeProcess(101, launcher_process)
    exact_unrelated_process = _FakeTreeProcess(998)
    unrelated_process = _FakeTreeProcess(999)
    launcher = _fake_core_snapshot(
        cli,
        pid=100,
        argv=("/opt/homebrew/bin/bluearch-aws-core", "run-server"),
        exe="/opt/homebrew/bin/bluearch-aws-core",
        create_time=100.0,
        process=launcher_process,
    )
    listener = _fake_core_snapshot(
        cli,
        pid=101,
        argv=("/Users/test/.bluearch-aws-core/bin/onefile-payload", "run-server"),
        exe="/Users/test/.bluearch-aws-core/bin/onefile-payload",
        create_time=101.0,
        process=listener_process,
    )
    exact_unrelated = _fake_core_snapshot(
        cli,
        pid=998,
        argv=("/opt/homebrew/bin/bluearch-aws-core", "run-server"),
        exe="/opt/homebrew/bin/bluearch-aws-core",
        create_time=102.0,
        process=exact_unrelated_process,
    )
    unrelated = _fake_core_snapshot(
        cli,
        pid=999,
        argv=("/opt/homebrew/bin/bluearch-core", "run-server"),
        exe="/opt/homebrew/bin/bluearch-core",
        create_time=99.0,
        process=unrelated_process,
    )
    return {100: launcher, 101: listener, 998: exact_unrelated, 999: unrelated}


def test_wait_for_daemon_accepts_only_listener_child_owned_by_onefile_tree(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli

    snapshots = _onefile_tree_snapshots(cli)
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshots.get(pid),
    )
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {101, 998, 999})

    class Process:
        pid = 100

        @staticmethod
        def poll():
            return None

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"service": "bluearch-core", "status": "ok"}

    requests_seen = []

    def fake_get(url, timeout):
        requests_seen.append(url)
        return Response()

    monkeypatch.setattr(cli.requests, "get", fake_get)
    record = cli._wait_for_daemon(Process(), "127.0.0.1", 8094, tmp_path / "core.log")

    assert record.listener.pid == 101
    assert record.listener.exe.endswith("onefile-payload")
    assert record.launcher.pid == 100
    assert requests_seen == ["http://127.0.0.1:8094/api/v1/core/health"]


def test_unique_onefile_supervisor_owns_listener_after_extraction_path_cleanup(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    launcher_process = _FakeTreeProcess(300)
    listener_process = _FakeTreeProcess(301, launcher_process)
    outer_launcher = "/opt/homebrew/Cellar/bluearch-aws-core/0.2.9/bin/bluearch-aws-core"
    extracted_payload = str(
        tmp_path
        / "bluearch-aws-core_300_1720000003_123456"
        / "bluearch-aws-core.bin"
    )
    launcher = _fake_core_snapshot(
        cli,
        pid=300,
        argv=(outer_launcher, "run-server", "--host", "127.0.0.1", "--port", "8094"),
        exe=outer_launcher,
        create_time=300.0,
        process=launcher_process,
    )
    listener = _fake_core_snapshot(
        cli,
        pid=301,
        argv=(extracted_payload, "run-server", "--host", "127.0.0.1", "--port", "8094"),
        exe=extracted_payload,
        create_time=301.0,
        process=listener_process,
    )
    snapshots = {300: launcher, 301: listener}
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshots.get(pid),
    )
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {301})

    class Process:
        pid = 300

        @staticmethod
        def poll():
            return None

    class Response:
        status_code = 200

        @staticmethod
        def json():
            return {"service": "bluearch-core", "status": "ok"}

    monkeypatch.setattr(cli.requests, "get", lambda url, timeout: Response())
    record = cli._wait_for_daemon(Process(), "127.0.0.1", 8094, tmp_path / "core.log")
    PATHS.ensure()
    cli._write_managed_core_record(record)

    assert record.launcher.exe == outer_launcher
    assert record.listener.exe == extracted_payload
    assert not Path(extracted_payload).exists()
    assert [item.pid for item in cli._verified_public_core_listeners(8094)] == [301]


def test_wait_for_daemon_never_accepts_or_health_checks_unrelated_listener(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DAEMON_READY_TIMEOUT_SECONDS", "0.1")
    from bluearch_core import cli

    snapshots = _onefile_tree_snapshots(cli)
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshots.get(pid),
    )
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {998, 999})
    times = iter([0.0, 0.0, 1.0])
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    stopped = []
    monkeypatch.setattr(
        cli,
        "_stop_launched_core_tree",
        lambda launcher, port: stopped.append((launcher.pid, port)),
    )
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda *args, **kwargs: pytest.fail("unowned listeners must not be health checked"),
    )

    class Process:
        pid = 100

        @staticmethod
        def poll():
            return None

    with pytest.raises(cli.typer.Exit):
        cli._wait_for_daemon(Process(), "127.0.0.1", 8094, tmp_path / "core.log")

    assert stopped == [(100, 8094)]


def test_managed_record_owns_actual_onefile_listener_and_rejects_pid_reuse(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    snapshots = _onefile_tree_snapshots(cli)
    record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(snapshots[101]),
        launcher=cli._process_identity(snapshots[100]),
    )
    PATHS.ensure()
    cli._write_managed_core_record(record)

    assert cli._read_managed_core_record() == record
    assert cli._read_pid() == 101
    assert PATHS.pid_path.read_text(encoding="utf-8") == "101"
    assert PATHS.pid_path.stat().st_mode & 0o777 == 0o600
    assert PATHS.identity_path.stat().st_mode & 0o777 == 0o600

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {101, 999})
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshots.get(pid),
    )
    assert [snapshot.pid for snapshot in cli._verified_public_core_listeners(8094)] == [101]

    snapshots[101] = _fake_core_snapshot(
        cli,
        pid=101,
        argv=record.listener.argv,
        exe=record.listener.exe,
        create_time=202.0,
        process=_FakeTreeProcess(101),
    )
    assert cli._verified_public_core_listeners(8094) == []

    PATHS.pid_path.write_text("102", encoding="utf-8")
    assert cli._read_managed_core_record() is None


def test_core_lifecycle_lock_is_reentrant_and_serializes_another_process(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    core_home = tmp_path / "home"
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(core_home))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    attempted = tmp_path / "child-attempted"
    acquired = tmp_path / "child-acquired"
    child_code = "\n".join(
        [
            "import sys",
            "from pathlib import Path",
            "from bluearch_core import cli",
            "Path(sys.argv[1]).write_text('attempted', encoding='utf-8')",
            "with cli._core_lifecycle_lock():",
            "    Path(sys.argv[2]).write_text('acquired', encoding='utf-8')",
        ]
    )
    child_env = os.environ.copy()
    child_env["BLUEARCH_CORE_HOME"] = str(core_home)
    process = None

    with cli._core_lifecycle_lock():
        with cli._core_lifecycle_lock():
            assert PATHS.lifecycle_lock_path.exists()
            assert PATHS.lifecycle_lock_path.stat().st_mode & 0o777 == 0o600
        process = subprocess.Popen(
            [sys.executable, "-c", child_code, str(attempted), str(acquired)],
            cwd=Path(__file__).resolve().parents[1],
            env=child_env,
        )
        deadline = time.monotonic() + 5
        while not attempted.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert attempted.exists()
        assert not acquired.exists()
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(timeout=0.1)

    assert process.wait(timeout=5) == 0
    assert acquired.read_text(encoding="utf-8") == "acquired"


def test_listener_verification_blocks_identity_creation_during_enumeration(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    snapshots = _onefile_tree_snapshots(cli)
    new_record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(snapshots[101]),
        launcher=cli._process_identity(snapshots[100]),
    )
    writer_attempted = threading.Event()
    writer_finished = threading.Event()
    writers = []

    def write_record():
        writer_attempted.set()
        cli._write_managed_core_record(new_record)
        writer_finished.set()

    def listener_pids(port):
        writer = threading.Thread(target=write_record)
        writers.append(writer)
        writer.start()
        assert writer_attempted.wait(timeout=1)
        assert not writer_finished.wait(timeout=0.1)
        assert not PATHS.identity_path.exists()
        return {998}

    monkeypatch.setattr(cli, "_listener_pids", listener_pids)
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: snapshots.get(pid),
    )

    verified = cli._verified_public_core_listeners(8094)
    for writer in writers:
        writer.join(timeout=5)

    assert [snapshot.pid for snapshot in verified] == [998]
    assert writer_finished.is_set()
    assert cli._read_managed_core_record() == new_record


def test_stale_cleanup_cannot_delete_record_written_by_waiting_lifecycle_participant(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    snapshots = _onefile_tree_snapshots(cli)
    old_record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(snapshots[101]),
        launcher=cli._process_identity(snapshots[100]),
    )
    new_listener = _fake_core_snapshot(cli, pid=201, create_time=201.0)
    new_launcher = _fake_core_snapshot(cli, pid=200, create_time=200.0)
    new_record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(new_listener),
        launcher=cli._process_identity(new_launcher),
    )
    cli._write_managed_core_record(old_record)
    running = {100, 101}
    writer_attempted = threading.Event()
    writer_finished = threading.Event()
    writers = []

    def replace_record():
        writer_attempted.set()
        cli._write_managed_core_record(new_record)
        writer_finished.set()

    def fake_terminate(snapshot, expected_identity=None):
        if not writers:
            writer = threading.Thread(target=replace_record)
            writers.append(writer)
            writer.start()
            assert writer_attempted.wait(timeout=1)
            assert not writer_finished.wait(timeout=0.1)
            assert cli._read_managed_core_record() == old_record
        running.discard(snapshot.pid)
        return True

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {101})
    monkeypatch.setattr(
        cli,
        "_snapshot_matching_identity",
        lambda identity: snapshots[identity.pid] if identity.pid in running else None,
    )
    monkeypatch.setattr(
        cli,
        "_public_core_snapshot",
        lambda pid: pytest.fail("a managed record must disable public-name fallback"),
    )
    monkeypatch.setattr(cli, "_terminate_process", fake_terminate)

    assert cli._stop_known_core_servers(8094) == [101, 100]
    for writer in writers:
        writer.join(timeout=5)

    assert writer_finished.is_set()
    assert cli._read_managed_core_record() == new_record


def test_stop_handles_managed_onefile_listener_then_launcher_without_unrelated_process(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    snapshots = _onefile_tree_snapshots(cli)
    record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(snapshots[101]),
        launcher=cli._process_identity(snapshots[100]),
    )
    PATHS.ensure()
    cli._write_managed_core_record(record)
    running = {100, 101, 998, 999}
    stopped = []
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {101, 998, 999})
    monkeypatch.setattr(
        cli,
        "_snapshot_matching_identity",
        lambda identity: snapshots[identity.pid] if identity.pid in running else None,
    )
    monkeypatch.setattr(
        cli,
        "_public_core_snapshot",
        lambda pid: pytest.fail(
            "a valid managed record must disable name-based listener fallback"
        ),
    )

    def fake_terminate(snapshot, expected_identity=None):
        stopped.append(snapshot.pid)
        running.discard(snapshot.pid)
        return True

    monkeypatch.setattr(cli, "_terminate_process", fake_terminate)

    assert cli._stop_known_core_servers(8094) == [101, 100]
    assert stopped == [101, 100]
    assert 998 in running
    assert 999 in running
    assert not PATHS.pid_path.exists()
    assert not PATHS.identity_path.exists()


@pytest.mark.parametrize(
    ("reused_pid", "listener_pids"),
    [
        pytest.param(101, {101}, id="listener"),
        pytest.param(100, set(), id="launcher"),
    ],
)
def test_stop_does_not_fall_back_to_public_name_after_managed_pid_reuse(
    tmp_path, monkeypatch, reused_pid, listener_pids
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    original = _onefile_tree_snapshots(cli)
    record = cli.ManagedCoreProcessRecord(
        listener=cli._process_identity(original[101]),
        launcher=cli._process_identity(original[100]),
    )
    PATHS.ensure()
    cli._write_managed_core_record(record)

    reused = _fake_core_snapshot(
        cli,
        pid=reused_pid,
        argv=("/opt/homebrew/bin/bluearch-aws-core", "run-server"),
        exe="/opt/homebrew/bin/bluearch-aws-core",
        create_time=999.0,
        process=_FakeTreeProcess(reused_pid),
    )
    monkeypatch.setattr(cli, "_listener_pids", lambda port: listener_pids)
    monkeypatch.setattr(
        cli,
        "_capture_process_snapshot",
        lambda pid, process=None: reused if pid == reused_pid else None,
    )
    signalled = []
    monkeypatch.setattr(
        cli,
        "_terminate_process",
        lambda snapshot, expected_identity=None: signalled.append(snapshot.pid) or True,
    )

    assert cli._stop_known_core_servers(8094) == []
    assert signalled == []
    assert not PATHS.pid_path.exists()
    assert not PATHS.identity_path.exists()


@pytest.mark.parametrize("invalid_record_state", ["malformed", "unreadable", "pid-mismatch"])
def test_stop_does_not_use_any_fallback_when_identity_record_is_invalid(
    tmp_path, monkeypatch, invalid_record_state
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    PATHS.ensure()
    snapshots = _onefile_tree_snapshots(cli)
    if invalid_record_state == "pid-mismatch":
        record = cli.ManagedCoreProcessRecord(
            listener=cli._process_identity(snapshots[101]),
            launcher=cli._process_identity(snapshots[100]),
        )
        cli._write_managed_core_record(record)
        PATHS.pid_path.write_text("777", encoding="utf-8")
    else:
        PATHS.identity_path.write_text("{invalid", encoding="utf-8")
        PATHS.pid_path.write_text("777", encoding="utf-8")

    if invalid_record_state == "unreadable":
        original_read_text = Path.read_text

        def unreadable_identity(path, *args, **kwargs):
            if path == PATHS.identity_path:
                raise PermissionError("identity record is unreadable")
            return original_read_text(path, *args, **kwargs)

        monkeypatch.setattr(Path, "read_text", unreadable_identity)

    monkeypatch.setattr(cli, "_listener_pids", lambda port: {998})
    monkeypatch.setattr(cli, "_public_core_snapshot", lambda pid: snapshots[pid])
    signalled = []
    monkeypatch.setattr(
        cli,
        "_terminate_process",
        lambda snapshot, expected_identity=None: signalled.append(snapshot.pid) or True,
    )

    assert cli._stop_known_core_servers(8094) == []
    assert signalled == []
    assert not PATHS.pid_path.exists()
    assert not PATHS.identity_path.exists()


def test_core_start_web_app_selection_accepts_public_product_aliases(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    selected = cli._selected_web_apps(
        "bluearch-aws-ops,bluearch-aws-tags,bluearch-aws-governance"
    )

    assert [spec.key for spec in selected] == ["bluearch", "tag-manager", "governance-hub"]


@pytest.mark.parametrize(
    ("spec_key", "public_command"),
    [
        ("bluearch", "bluearch-aws-ops"),
        ("tag-manager", "bluearch-aws-tags"),
        ("governance-hub", "bluearch-aws-governance"),
    ],
)
def test_resolver_uses_only_public_product_commands(tmp_path, monkeypatch, spec_key, public_command):
    _clear_core_modules()

    from bluearch_core import cli

    looked_up = []
    public_executable = tmp_path / public_command
    public_executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    public_executable.chmod(0o755)

    def fake_which(command):
        looked_up.append(command)
        return str(public_executable) if command == public_command else None

    monkeypatch.setattr(cli.shutil, "which", fake_which)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == spec_key)

    assert cli._resolve_web_app_executable(spec) == str(public_executable.resolve())
    assert not {"bluearch", "tag-manager", "cloud-governance"} & set(looked_up)


def test_core_start_web_apps_invokes_product_daemons(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    commands = []
    monkeypatch.setenv(cli.WEB_APP_STOP_TIMEOUT_ENV, "4")
    monkeypatch.setenv(cli.WEB_APP_VERSION_TIMEOUT_ENV, "20")
    monkeypatch.setenv(cli.WEB_APP_START_TIMEOUT_ENV, "30")

    def fake_resolve(spec):
        return f"/bin/{spec.command}"

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_run(cmd, check=False, capture_output=False, text=False, env=None, timeout=None):
        if cmd[1:] == ["--version"]:
            assert capture_output is True
            assert text is True
            assert timeout == 20
            assert env["BLUEARCH_CORE_VERSION_PROBE"] == "1"
            result = Result()
            result.stdout = f"{Path(cmd[0]).name} {next(spec.minimum_version for spec in cli.WEB_APP_SPECS if spec.command == Path(cmd[0]).name)}\n"
            return result
        commands.append(cmd)
        assert capture_output is True
        assert text is True
        assert timeout == 30
        assert env["BLUEARCH_CORE_MANAGED_WEB_START"] == "1"
        assert env["BLUEARCH_CORE_URL"] == "http://127.0.0.1:19194"
        return Result()

    monkeypatch.setattr(cli, "_resolve_web_app_executable", fake_resolve)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(cli, "_wait_for_web_app_ready", lambda spec, host: (True, ""))

    results = cli._start_web_apps(selection="all", host="127.0.0.1", core_url="http://127.0.0.1:19194")

    expected_commands = [
        [
            "/bin/bluearch-aws-ops",
            "web",
            "start",
            "--daemon",
            "--host",
            "127.0.0.1",
            "--port",
            "8095",
            "--no-browser",
        ],
        [
            "/bin/bluearch-aws-tags",
            "web",
            "start",
            "--daemon",
            "--host",
            "127.0.0.1",
            "--port",
            "8096",
            "--no-browser",
        ],
        [
            "/bin/bluearch-aws-governance",
            "web",
            "start",
            "--daemon",
            "--host",
            "127.0.0.1",
            "--port",
            "8097",
        ],
    ]
    assert {tuple(command) for command in commands} == {tuple(command) for command in expected_commands}
    assert [result.status for result in results] == ["started", "started", "started"]


def test_core_start_web_apps_never_executes_closed_source_path_shims(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    legacy_bin = tmp_path / "legacy-bin"
    public_bin = tmp_path / "public-bin"
    legacy_bin.mkdir()
    public_bin.mkdir()
    sentinel = tmp_path / "closed-source-command-executed"

    for command in ("bluearch", "tag-manager", "cloud-governance"):
        shim = legacy_bin / command
        shim.write_text(
            "#!/bin/sh\n"
            f"printf '%s\\n' \"$0\" > {sentinel}\n"
            "exit 97\n"
        )
        shim.chmod(0o755)

    for command in ("bluearch-aws-ops", "bluearch-aws-tags", "bluearch-aws-governance"):
        version = next(spec.minimum_version for spec in cli.WEB_APP_SPECS if spec.command == command)
        shim = public_bin / command
        shim.write_text(
            "#!/bin/sh\n"
            "if [ \"$1\" = \"--version\" ]; then\n"
            f"  printf '{command} {version}\\n'\n"
            "fi\n"
            "exit 0\n"
        )
        shim.chmod(0o755)

    monkeypatch.setenv("PATH", f"{legacy_bin}{os.pathsep}{public_bin}")
    monkeypatch.setattr(cli, "_wait_for_web_app_ready", lambda spec, host: (True, ""))

    results = cli._start_web_apps(selection="all", host="127.0.0.1")

    assert [result.status for result in results] == ["started", "started", "started"]
    assert not sentinel.exists()


@pytest.mark.parametrize(
    ("spec_key", "legacy_command"),
    [
        ("bluearch", "bluearch"),
        ("tag-manager", "tag-manager"),
        ("governance-hub", "cloud-governance"),
    ],
)
@pytest.mark.parametrize("override_kind", ["bare-name", "absolute-path"])
def test_core_start_web_apps_rejects_legacy_executable_overrides(
    tmp_path, monkeypatch, spec_key, legacy_command, override_kind
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    legacy_bin = tmp_path / "legacy-bin"
    legacy_bin.mkdir()
    sentinel = tmp_path / "closed-source-override-executed"
    legacy_executable = legacy_bin / legacy_command
    legacy_executable.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$0\" > {sentinel}\n"
        "exit 97\n"
    )
    legacy_executable.chmod(0o755)
    monkeypatch.setenv("PATH", str(legacy_bin))

    spec = next(item for item in cli.WEB_APP_SPECS if item.key == spec_key)
    override = legacy_command if override_kind == "bare-name" else str(legacy_executable)
    monkeypatch.setenv(spec.env_var, override)

    results = cli._start_web_apps(selection=spec.command, host="127.0.0.1")

    assert [result.status for result in results] == ["missing"]
    assert not sentinel.exists()


@pytest.mark.parametrize(
    ("spec_key", "public_command"),
    [
        ("bluearch", "bluearch-aws-ops"),
        ("tag-manager", "bluearch-aws-tags"),
        ("governance-hub", "bluearch-aws-governance"),
    ],
)
def test_resolver_accepts_only_exact_public_executable_overrides(
    tmp_path, monkeypatch, spec_key, public_command
):
    _clear_core_modules()

    from bluearch_core import cli

    executable = tmp_path / public_command
    executable.write_text("#!/bin/sh\nexit 0\n")
    executable.chmod(0o755)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == spec_key)
    monkeypatch.setenv(spec.env_var, str(executable))

    assert cli._resolve_web_app_executable(spec) == str(executable.resolve())


def test_resolver_pins_bare_public_override_from_path(tmp_path, monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    executable = tmp_path / "bluearch-aws-tags"
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == "tag-manager")
    monkeypatch.setenv(spec.env_var, "bluearch-aws-tags")
    monkeypatch.setattr(cli.shutil, "which", lambda command: str(executable))

    assert cli._resolve_web_app_executable(spec) == str(executable.resolve())


def test_resolver_pins_public_symlink_to_exact_public_target(tmp_path, monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    target_dir = tmp_path / "cellar"
    link_dir = tmp_path / "bin"
    target_dir.mkdir()
    link_dir.mkdir()
    target = target_dir / "bluearch-aws-governance"
    target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    target.chmod(0o755)
    link = link_dir / "bluearch-aws-governance"
    link.symlink_to(target)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == "governance-hub")
    monkeypatch.setenv(spec.env_var, str(link))

    assert cli._resolve_web_app_executable(spec) == str(target.resolve())


def test_resolver_rejects_workspace_development_shim(tmp_path, monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    fake_module = tmp_path / "core" / "bluearch_core" / "cli.py"
    fake_module.parent.mkdir(parents=True)
    local_bin = tmp_path / ".local-bin"
    local_bin.mkdir()
    local = local_bin / "bluearch-local"
    local.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    local.chmod(0o755)
    monkeypatch.setattr(cli, "__file__", str(fake_module))
    monkeypatch.setattr(cli.shutil, "which", lambda command: None)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == "bluearch")

    assert cli._resolve_web_app_executable(spec) is None


def test_resolver_rejects_workspace_development_symlink_to_legacy_binary(tmp_path, monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    fake_module = tmp_path / "core" / "bluearch_core" / "cli.py"
    fake_module.parent.mkdir(parents=True)
    local_bin = tmp_path / ".local-bin"
    local_bin.mkdir()
    legacy = tmp_path / "bluearch"
    legacy.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    legacy.chmod(0o755)
    (local_bin / "bluearch-local").symlink_to(legacy)
    monkeypatch.setattr(cli, "__file__", str(fake_module))
    monkeypatch.setattr(cli.shutil, "which", lambda command: None)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == "bluearch")

    assert cli._resolve_web_app_executable(spec) is None


@pytest.mark.parametrize(
    ("spec_key", "custom_name"),
    [
        ("bluearch", "custom-ops-launcher"),
        ("tag-manager", "custom-tags-launcher"),
        ("governance-hub", "custom-governance-launcher"),
    ],
)
def test_resolver_rejects_arbitrary_executable_overrides(tmp_path, monkeypatch, spec_key, custom_name):
    _clear_core_modules()

    from bluearch_core import cli

    executable = tmp_path / custom_name
    executable.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    executable.chmod(0o755)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == spec_key)
    monkeypatch.setenv(spec.env_var, str(executable))

    assert cli._resolve_web_app_executable(spec) is None


def test_resolver_rejects_public_named_symlink_to_nonpublic_target(tmp_path, monkeypatch):
    _clear_core_modules()

    from bluearch_core import cli

    legacy_target = tmp_path / "bluearch"
    legacy_target.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    legacy_target.chmod(0o755)
    public_link = tmp_path / "bluearch-aws-ops"
    public_link.symlink_to(legacy_target)
    spec = next(item for item in cli.WEB_APP_SPECS if item.key == "bluearch")
    monkeypatch.setenv(spec.env_var, str(public_link))

    assert cli._resolve_web_app_executable(spec) is None


def test_core_start_web_apps_times_out_blocked_product(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    monkeypatch.setenv(cli.WEB_APP_START_TIMEOUT_ENV, "3")

    class Result:
        returncode = 0
        stdout = ""
        stderr = ""

    def fake_resolve(spec):
        return f"/bin/{spec.command}"

    def fake_run(cmd, check=False, capture_output=False, text=False, env=None, timeout=None):
        if cmd[1:] == ["--version"]:
            result = Result()
            result.stdout = f"{Path(cmd[0]).name} {next(spec.minimum_version for spec in cli.WEB_APP_SPECS if spec.command == Path(cmd[0]).name)}\n"
            return result
        if cmd[0] == "/bin/bluearch-aws-tags":
            exc = cli.subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
            exc.stdout = ""
            exc.stderr = ""
            raise exc
        return Result()

    monkeypatch.setattr(cli, "_resolve_web_app_executable", fake_resolve)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)
    monkeypatch.setattr(cli, "_wait_for_web_app_ready", lambda spec, host: (True, ""))

    results = cli._start_web_apps(selection="all", host="127.0.0.1")

    assert [result.status for result in results] == ["started", "failed", "started"]
    assert "Timed out starting bluearch-aws-tags" in results[1].message


def test_core_start_web_apps_reports_missing_products(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    monkeypatch.setattr(cli, "_resolve_web_app_executable", lambda spec: None)

    results = cli._start_web_apps(selection="all", host="127.0.0.1")

    assert [result.status for result in results] == ["missing", "missing", "missing"]
    assert results[0].spec.install_command == (
        "brew trust --formula bluearchio/tap/bluearch-aws-ops && "
        "brew install bluearchio/tap/bluearch-aws-ops"
    )


def test_all_product_remediation_uses_formula_specific_trust():
    _clear_core_modules()

    from bluearch_core import cli

    for spec in cli.WEB_APP_SPECS:
        formula = spec.command
        assert spec.install_command == (
            f"brew trust --formula bluearchio/tap/{formula} && "
            f"brew install bluearchio/tap/{formula}"
        )
        assert "HOMEBREW_NO_REQUIRE_TAP_TRUST" not in spec.install_command
        assert "brew trust bluearchio/tap" not in spec.install_command


def test_product_contracts_pin_release_floors_and_health_identities():
    _clear_core_modules()
    from bluearch_core import cli

    assert {
        spec.command: (spec.minimum_version, spec.health_path, spec.health_service)
        for spec in cli.WEB_APP_SPECS
    } == {
        "bluearch-aws-ops": ("0.13.4", "/api/v1/health", "bluearch-aws-ops"),
        "bluearch-aws-tags": ("0.12.4", "/api/v1/health", "bluearch-aws-tags"),
        "bluearch-aws-governance": (
            "0.2.4",
            "/api/v1/health",
            "bluearch-aws-governance",
        ),
    }


@pytest.mark.parametrize(
    ("output", "expected_status"),
    [
        ("bluearch 0.13.4\n", "failed"),
        ("bluearch-aws-ops development\n", "failed"),
        ("bluearch-aws-ops 0.13.4-rc1\n", "failed"),
        ("bluearch-aws-ops 0.13.3\n", "outdated"),
        ("bluearch-aws-ops 0.13.4 (production)\n", "ok"),
    ],
)
def test_version_probe_requires_exact_public_identity_and_floor(monkeypatch, output, expected_status):
    _clear_core_modules()
    from bluearch_core import cli

    class Result:
        returncode = 0
        stdout = output
        stderr = ""

    monkeypatch.setattr(cli.subprocess, "run", lambda *args, **kwargs: Result())
    spec = next(spec for spec in cli.WEB_APP_SPECS if spec.command == "bluearch-aws-ops")

    assert cli._check_web_app_version(spec, "/bin/bluearch-aws-ops").status == expected_status


class _ProductHealthResponse:
    def __init__(self, status_code, payload):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return self._payload


def test_product_readiness_requires_exact_health_contract(monkeypatch):
    _clear_core_modules()
    from bluearch_core import cli

    spec = next(spec for spec in cli.WEB_APP_SPECS if spec.command == "bluearch-aws-tags")
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda url, timeout: _ProductHealthResponse(
            200,
            {"service": "bluearch-aws-tags", "status": "healthy"},
        ),
    )

    assert cli._wait_for_web_app_ready(spec, "127.0.0.1") == (True, "")


@pytest.mark.parametrize(
    ("status_code", "payload", "detail"),
    [
        (404, {"service": "bluearch-aws-tags", "status": "healthy"}, "HTTP 404"),
        (200, {"service": "tag-manager", "status": "healthy"}, "unexpected service"),
        (200, {"service": "bluearch-aws-tags", "status": "starting"}, "unhealthy status"),
    ],
)
def test_product_readiness_rejects_wrong_endpoint_identity_or_status(
    monkeypatch, status_code, payload, detail
):
    _clear_core_modules()
    from bluearch_core import cli

    spec = next(spec for spec in cli.WEB_APP_SPECS if spec.command == "bluearch-aws-tags")
    times = iter([0.0, 0.0, 9.0])
    monkeypatch.setattr(cli.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(cli.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(
        cli.requests,
        "get",
        lambda url, timeout: _ProductHealthResponse(status_code, payload),
    )

    ready, message = cli._wait_for_web_app_ready(spec, "127.0.0.1")

    assert ready is False
    assert "/api/v1/health did not become ready" in message
    assert detail in message


def test_core_runtime_uses_public_pid_and_log_names(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    from bluearch_core import cli
    from bluearch_core.config import PATHS

    assert PATHS.pid_path.name == "bluearch-aws-core.pid"
    assert PATHS.legacy_pid_path.name == "bluearch-core.pid"
    assert PATHS.identity_path.name == "bluearch-aws-core.identity.json"
    assert cli.PUBLIC_CORE_LOG_NAME == "bluearch-aws-core.log"
    assert PATHS.db_path.name == "core.db"
    assert PATHS.service_token_path.name == "api-token"


def test_core_stop_web_apps_invokes_product_daemon_stops(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    commands = []
    monkeypatch.setenv(cli.WEB_APP_STOP_TIMEOUT_ENV, "4")

    def fake_resolve(spec):
        return f"/bin/{spec.command}"

    class Result:
        returncode = 0

    def fake_run(cmd, check=False, timeout=None):
        commands.append(cmd)
        assert timeout == 4
        return Result()

    monkeypatch.setattr(cli, "_resolve_web_app_executable", fake_resolve)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    failures = cli._stop_web_apps(selection="all")

    assert failures == 0
    assert commands == [
        ["/bin/bluearch-aws-ops", "web", "stop"],
        ["/bin/bluearch-aws-tags", "web", "stop"],
        ["/bin/bluearch-aws-governance", "web", "stop"],
    ]


def test_core_stop_web_apps_times_out_blocked_product(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    monkeypatch.setenv(cli.WEB_APP_STOP_TIMEOUT_ENV, "3")
    commands = []

    def fake_resolve(spec):
        return f"/bin/{spec.command}"

    class Result:
        returncode = 0

    def fake_run(cmd, check=False, timeout=None):
        commands.append(cmd)
        if cmd[0] == "/bin/bluearch-aws-tags":
            raise cli.subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)
        return Result()

    monkeypatch.setattr(cli, "_resolve_web_app_executable", fake_resolve)
    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    failures = cli._stop_web_apps(selection="all")

    assert failures == 1
    assert commands == [
        ["/bin/bluearch-aws-ops", "web", "stop"],
        ["/bin/bluearch-aws-tags", "web", "stop"],
        ["/bin/bluearch-aws-governance", "web", "stop"],
    ]


def test_core_stop_verifies_and_stops_core_before_product_daemons(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core import cli

    calls = []

    def fake_stop_web_apps(selection):
        calls.append(("web", selection))
        return 0

    def fake_stop_core(port, host):
        calls.append(("core", port, host))
        return [123]

    monkeypatch.setattr(cli, "_stop_web_apps", fake_stop_web_apps)
    monkeypatch.setattr(cli, "_stop_known_core_servers", fake_stop_core)
    monkeypatch.setattr(cli, "_migrate_legacy_core_server", lambda port, host: [])

    cli.stop(host="127.0.0.1", port=8094, web_apps="all")

    assert calls == [("core", 8094, "127.0.0.1"), ("web", "all")]


def test_daemon_start_keeps_web_orchestration_inside_lifecycle_lock(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from bluearch_core import cli

    state = {"depth": 0, "web_calls": 0}

    class TrackingLock:
        def __enter__(self):
            state["depth"] += 1

        def __exit__(self, exc_type, exc, traceback):
            state["depth"] -= 1

    class Managed:
        class Listener:
            pid = 4321

        listener = Listener()

    monkeypatch.setattr(cli, "_core_lifecycle_lock", TrackingLock)
    monkeypatch.setattr(cli, "configure_tls_ca_bundle", lambda: None)
    monkeypatch.setattr(cli, "_daemon_server_command", lambda host, port: ["core"])
    monkeypatch.setattr(cli, "_stop_known_core_servers", lambda port, host: [])
    monkeypatch.setattr(cli, "_migrate_legacy_core_server", lambda port, host: [])
    monkeypatch.setattr(cli, "_is_port_available", lambda host, port: True)
    monkeypatch.setattr(cli, "ensure_service_token", lambda: "token")
    monkeypatch.setattr(cli, "migrate_database", lambda import_legacy: None)
    monkeypatch.setattr(cli.subprocess, "Popen", lambda *args, **kwargs: object())
    monkeypatch.setattr(cli, "_wait_for_daemon", lambda *args: Managed())
    monkeypatch.setattr(cli, "_write_managed_core_record", lambda record: None)

    def fake_start_web_apps(**kwargs):
        assert state["depth"] > 0
        state["web_calls"] += 1
        return []

    monkeypatch.setattr(cli, "_start_web_apps", fake_start_web_apps)

    cli.start(
        host="127.0.0.1",
        port=8094,
        daemon=True,
        web_apps="all",
        web_host="127.0.0.1",
    )

    assert state == {"depth": 0, "web_calls": 1}


def test_stop_keeps_web_orchestration_inside_lifecycle_lock(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from bluearch_core import cli

    state = {"depth": 0, "web_calls": 0}

    class TrackingLock:
        def __enter__(self):
            state["depth"] += 1

        def __exit__(self, exc_type, exc, traceback):
            state["depth"] -= 1

    monkeypatch.setattr(cli, "_core_lifecycle_lock", TrackingLock)
    monkeypatch.setattr(cli, "_stop_known_core_servers", lambda port, host: [123])
    monkeypatch.setattr(cli, "_migrate_legacy_core_server", lambda port, host: [])
    monkeypatch.setattr(cli, "_listener_pids", lambda port: set())
    monkeypatch.setattr(cli, "_unlink_managed_core_record", lambda: None)

    def fake_stop_web_apps(selection):
        assert state["depth"] > 0
        state["web_calls"] += 1
        return 0

    monkeypatch.setattr(cli, "_stop_web_apps", fake_stop_web_apps)

    cli.stop(host="127.0.0.1", port=8094, web_apps="all")

    assert state == {"depth": 0, "web_calls": 1}


def test_core_start_attempts_public_then_legacy_handoff_before_port_preflight(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from typer.testing import CliRunner
    from bluearch_core import cli

    calls = []
    monkeypatch.setattr(cli, "configure_tls_ca_bundle", lambda: None)
    monkeypatch.setattr(
        cli,
        "_stop_known_core_servers",
        lambda port, host: calls.append(("public", port, host)) or [],
    )
    monkeypatch.setattr(
        cli,
        "_migrate_legacy_core_server",
        lambda port, host: calls.append(("legacy", port, host)) or [777],
    )
    monkeypatch.setattr(
        cli,
        "_is_port_available",
        lambda host, port: calls.append(("port", port, host)) or False,
    )

    result = CliRunner().invoke(cli.app, ["start", "--daemon"])

    assert result.exit_code == 1
    assert calls == [
        ("public", 8094, "127.0.0.1"),
        ("legacy", 8094, "127.0.0.1"),
        ("port", 8094, "127.0.0.1"),
    ]


def test_core_stop_uses_legacy_handoff_before_stopping_product_daemons(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from bluearch_core import cli

    calls = []
    monkeypatch.setattr(cli, "_stop_known_core_servers", lambda port, host: [])
    monkeypatch.setattr(
        cli,
        "_migrate_legacy_core_server",
        lambda port, host: calls.append(("legacy", port, host)) or [777],
    )
    monkeypatch.setattr(cli, "_listener_pids", lambda port: set())
    monkeypatch.setattr(
        cli,
        "_stop_web_apps",
        lambda selection: calls.append(("web", selection)) or 0,
    )

    cli.stop(host="127.0.0.1", port=8094, web_apps="all")

    assert calls == [("legacy", 8094, "127.0.0.1"), ("web", "all")]


def test_core_stop_keeps_product_daemons_running_when_core_listener_is_uncontrollable(
    tmp_path, monkeypatch
):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from bluearch_core import cli

    web_stops = []
    monkeypatch.setattr(cli, "_stop_known_core_servers", lambda port, host: [])
    monkeypatch.setattr(cli, "_migrate_legacy_core_server", lambda port, host: [])
    monkeypatch.setattr(cli, "_listener_pids", lambda port: {999})
    monkeypatch.setattr(
        cli,
        "_stop_web_apps",
        lambda selection: web_stops.append(selection) or 0,
    )

    with pytest.raises(cli.typer.Exit) as exc:
        cli.stop(host="127.0.0.1", port=8094, web_apps="all")

    assert exc.value.exit_code == 1
    assert web_stops == []


def test_doctor_reports_migratable_legacy_listener(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    from typer.testing import CliRunner
    from bluearch_core import cli

    monkeypatch.setattr(cli, "initialize_database", lambda: None)
    monkeypatch.setattr(cli, "ensure_service_token", lambda: "token")
    monkeypatch.setattr(cli, "_classify_core_listener", lambda port, host: "migratable-legacy")

    result = CliRunner().invoke(cli.app, ["doctor"])

    assert result.exit_code == 0
    assert "Runtime listener: migratable-legacy" in result.output


def test_template_registry_serves_known_template(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app

    client = TestClient(create_app())
    response = client.get("/api/v1/system/templates/single_account_role.yaml")
    assert response.status_code == 200
    assert response.json()["name"] == "single_account_role.yaml"
    content = response.json()["content"]
    assert "AWSTemplateFormatVersion" in content
    assert "__CLI_VERSION__" not in content


def test_events_collector_naming_is_core_owned(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.infrastructure_deployer import MANAGEMENT_STACK_NAME, MANAGEMENT_STACK_NAMES
    from bluearch_core.notifications import CLOUDFORMATION_TARGETS
    from bluearch_core.template_registry import get_template_content

    assert MANAGEMENT_STACK_NAME == "BlueArch-Events-Collector"
    assert "BlueArchCLI-Management-Account-Resources" in MANAGEMENT_STACK_NAMES
    assert any(
        target["name"] == "BlueArch-Events-Collector"
        and target["template"] == "management_account_resources.yaml"
        for target in CLOUDFORMATION_TARGETS
    )

    management_template = get_template_content("management_account_resources.yaml")
    cross_account_template = get_template_content("cross_account_stack.yaml")
    assert "QueueName: BlueArch-Events-Collector" in management_template
    assert "Name: BlueArch-Events-Collector-EC2Events" in management_template
    assert "BlueArch-TagManager-EC2Events" not in management_template
    assert "QueueName: BlueArch-Events-Collector" in cross_account_template
    assert "Name: BlueArch-Events-Collector-IAMEvents" in cross_account_template


def test_storage_requires_service_token(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    client = TestClient(create_app())
    assert client.get("/api/v1/storage/bluearch/transitional-records").status_code == 401

    token = ensure_service_token(PATHS.service_token_path)
    response = client.put(
        "/api/v1/storage/bluearch/transitional-records/rec-1",
        headers={"Authorization": f"Bearer {token}"},
        json={"record_key": "rec-1", "payload": {"title": "Test"}},
    )
    assert response.status_code == 200
    assert response.json()["payload"]["title"] == "Test"


def test_sensitive_runtime_reads_require_service_token(tmp_path, monkeypatch):
    client, headers = _core_test_client(tmp_path, monkeypatch)

    assert client.get("/api/v1/core/health").status_code == 200
    assert client.get("/api/v1/core/version").status_code == 200
    for path in [
        "/api/v1/core/db/status",
        "/api/v1/resources/summary",
        "/api/v1/jobs",
        "/api/v1/notifications",
        "/api/v1/setup/validate",
        "/api/v1/accounts/status",
        "/api/v1/assume-role/status",
        "/api/v1/event-tracking/status",
        "/api/v1/infrastructure/status",
        "/api/v1/system/context",
    ]:
        assert client.get(path).status_code == 401, path
        assert client.get(path, headers=headers).status_code != 401, path


def test_typed_bluearch_recommendation_storage(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    client = TestClient(create_app())
    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}

    create_response = client.post(
        "/api/v1/storage/bluearch/recommendations",
        headers=headers,
        json={
            "payload": {
                "unique_id": "rec-unique-1",
                "recommendation_type": "S3_PUBLIC_ACCESS",
                "region_name": "us-east-1",
                "account_id": "123456789012",
                "account_name": "security",
                "attributes": {"severity": "high"},
            }
        },
    )
    assert create_response.status_code == 200
    created = create_response.json()
    assert created["collection"] == "recommendations"
    assert created["payload"]["unique_id"] == "rec-unique-1"
    record_key = created["record_key"]

    update_response = client.put(
        f"/api/v1/storage/bluearch/recommendations/{record_key}",
        headers=headers,
        json={
            "payload": {
                "unique_id": "rec-unique-1",
                "recommendation_type": "S3_PUBLIC_ACCESS",
                "region_name": "us-east-1",
                "account_id": "123456789012",
                "attributes": {"severity": "medium"},
            }
        },
    )
    assert update_response.status_code == 200
    assert update_response.json()["payload"]["attributes"]["severity"] == "medium"

    list_response = client.get("/api/v1/storage/bluearch/recommendations", headers=headers)
    assert list_response.status_code == 200
    assert len(list_response.json()) == 1

    filtered_response = client.get(
        "/api/v1/storage/bluearch/recommendations?filter=recommendation_type%3DS3_PUBLIC_ACCESS&limit=5000",
        headers=headers,
    )
    assert filtered_response.status_code == 200
    assert filtered_response.json()[0]["payload"]["unique_id"] == "rec-unique-1"


def test_typed_tag_manager_rule_storage(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    client = TestClient(create_app())
    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}

    response = client.post(
        "/api/v1/storage/tag-manager/tagging-rules",
        headers=headers,
        json={
            "payload": {
                "name": "RequireOwner",
                "description": "Require Owner on S3 buckets",
                "resource_types": ["AWS::S3::Bucket"],
                "conditions": [{"field": "tags.Owner", "operator": "not_exists"}],
                "tag_templates": {"Owner": "platform"},
                "priority": 10,
                "enabled": True,
            }
        },
    )
    assert response.status_code == 200
    created = response.json()
    assert created["collection"] == "tagging-rules"
    assert created["payload"]["resource_types"] == ["AWS::S3::Bucket"]
    assert created["payload"]["tag_templates"]["Owner"] == "platform"

    get_response = client.get(
        f"/api/v1/storage/tag-manager/tagging-rules/{created['record_key']}",
        headers=headers,
    )
    assert get_response.status_code == 200
    assert get_response.json()["payload"]["name"] == "RequireOwner"


def test_typed_account_context_storage_boolean_filter(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    client = TestClient(create_app())
    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}

    response = client.post(
        "/api/v1/storage/core/account-context",
        headers=headers,
        json={
            "payload": {
                "account_id": "123456789012",
                "account_alias": "sandbox",
                "aws_profile": "sample-sso",
                "region": "us-east-1",
                "user_arn": "arn:aws:iam::123456789012:user/test",
                "is_current": True,
            }
        },
    )
    assert response.status_code == 200

    filtered = client.get(
        "/api/v1/storage/core/account-context?filter=is_current%3Dtrue",
        headers=headers,
    )
    assert filtered.status_code == 200
    rows = filtered.json()
    assert len(rows) == 1
    assert rows[0]["payload"]["account_id"] == "123456789012"


def test_cloudformation_template_warning_detector(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from botocore.exceptions import ClientError
    from bluearch_core.app import create_app

    class FakeCloudFormation:
        def describe_stack_set(self, StackSetName):
            if StackSetName != "BlueArchCLI-CrossAccount-Infrastructure":
                raise ClientError(
                    {"Error": {"Code": "StackSetNotFoundException", "Message": "not found"}},
                    "DescribeStackSet",
                )
            return {
                "StackSet": {
                    "StackSetName": StackSetName,
                    "Status": "ACTIVE",
                    "Tags": [{"Key": "bluearch:version", "Value": "v0.0.1"}],
                }
            }

        def describe_stacks(self, StackName):
            raise ClientError(
                {"Error": {"Code": "ValidationError", "Message": "not found"}},
                "DescribeStacks",
            )

    def fake_client(service_name, region_name=None):
        assert service_name == "cloudformation"
        return FakeCloudFormation()

    monkeypatch.setattr("boto3.client", fake_client)
    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    response = client.get("/api/v1/notifications?refresh=true", headers=headers)
    assert response.status_code == 200
    body = response.json()
    assert len(body) == 1
    assert body[0]["source"] == "cloudformation-template"
    assert body[0]["payload"]["setup_url"] == "/setup/multi-account"


def test_legacy_import_copies_unknown_table(tmp_path, monkeypatch):
    import sqlite3

    _clear_core_modules()
    core_home = tmp_path / "home"
    legacy = tmp_path / "legacy.db"
    with sqlite3.connect(legacy) as conn:
        conn.execute("CREATE TABLE product_table (id TEXT PRIMARY KEY, payload TEXT)")
        conn.execute("INSERT INTO product_table VALUES ('1', 'value')")

    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(core_home))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(core_home / "data" / "core.db"))

    from bluearch_core.migrations import migrate_database
    from bluearch_core.config import PATHS

    results = migrate_database(import_legacy=True, legacy_paths=[legacy])
    assert results[0].imported is True

    with sqlite3.connect(PATHS.db_path) as conn:
        row = conn.execute("SELECT payload FROM product_table WHERE id='1'").fetchone()
    assert row[0] == "value"


def test_legacy_import_merges_bluearch_and_tag_manager_tables(tmp_path, monkeypatch):
    import sqlite3

    _clear_core_modules()
    core_home = tmp_path / "home"
    legacy = tmp_path / "legacy_product.db"
    with sqlite3.connect(legacy) as conn:
        conn.execute(
            """
            CREATE TABLE resources (
                id TEXT PRIMARY KEY,
                resource_arn TEXT UNIQUE,
                resource_type TEXT,
                service_name TEXT,
                region TEXT,
                account_id TEXT,
                resource_id TEXT,
                discovered_at TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO resources (
                id, resource_arn, resource_type, service_name, region,
                account_id, resource_id, discovered_at
            ) VALUES (
                'res-1', 'arn:aws:s3:::bluearch-test', 'AWS::S3::Bucket', 's3',
                'us-east-1', '123456789012', 'bluearch-test', '2026-01-01T00:00:00'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE recommendations (
                id TEXT PRIMARY KEY,
                unique_id TEXT UNIQUE,
                recommendation_type TEXT,
                region_name TEXT,
                account_id TEXT,
                attributes TEXT
            )
            """
        )
        conn.execute(
            """
            INSERT INTO recommendations (
                id, unique_id, recommendation_type, region_name, account_id, attributes
            ) VALUES (
                'rec-1', 'unique-rec-1', 'S3_PUBLIC_ACCESS', 'us-east-1',
                '123456789012', '{"severity": "high"}'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE tagging_rules (
                id TEXT PRIMARY KEY,
                name TEXT UNIQUE,
                resource_types TEXT NOT NULL,
                conditions TEXT NOT NULL,
                tag_templates TEXT NOT NULL,
                enabled INTEGER NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO tagging_rules (
                id, name, resource_types, conditions, tag_templates, enabled, created_at
            ) VALUES (
                'rule-1', 'RequireOwner', '["AWS::S3::Bucket"]', '[]',
                '{"Owner": "platform"}', 1, '2026-01-01T00:00:00'
            )
            """
        )

    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(core_home))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(core_home / "data" / "core.db"))

    from bluearch_core.config import PATHS
    from bluearch_core.migrations import migrate_database

    results = migrate_database(import_legacy=True, legacy_paths=[legacy])
    assert results[0].imported is True
    assert results[0].tables_seen == 3

    with sqlite3.connect(PATHS.db_path) as conn:
        assert conn.execute("SELECT count(*) FROM resources").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM recommendations").fetchone()[0] == 1
        assert conn.execute("SELECT count(*) FROM tagging_rules").fetchone()[0] == 1

    second = migrate_database(import_legacy=True, legacy_paths=[legacy])
    assert second[0].imported is False


def test_inventory_scan_upserts_resources(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    class FakePaginator:
        def __init__(self, pages):
            self.pages = pages

        def paginate(self, **_kwargs):
            return self.pages

    class FakeSTS:
        def get_caller_identity(self):
            return {"Account": "123456789012"}

    class FakeEC2:
        def get_paginator(self, operation):
            pages = {
                "describe_instances": [
                    {
                        "Reservations": [
                            {
                                "Instances": [
                                    {
                                        "InstanceId": "i-123",
                                        "InstanceType": "t3.micro",
                                        "State": {"Name": "running"},
                                        "Tags": [{"Key": "Name", "Value": "core-test"}],
                                    }
                                ]
                            }
                        ]
                    }
                ],
                "describe_volumes": [{"Volumes": []}],
                "describe_security_groups": [{"SecurityGroups": []}],
            }
            return FakePaginator(pages[operation])

    class FakeS3:
        def list_buckets(self):
            return {"Buckets": [{"Name": "core-bucket"}]}

        def get_bucket_location(self, Bucket):
            return {"LocationConstraint": None}

        def get_bucket_tagging(self, Bucket):
            return {"TagSet": [{"Key": "Owner", "Value": "platform"}]}

    class FakeSession:
        def __init__(self, profile_name=None):
            self.profile_name = profile_name

        def client(self, service_name, region_name=None):
            clients = {
                "sts": FakeSTS(),
                "ec2": FakeEC2(),
                "s3": FakeS3(),
            }
            return clients[service_name]

    monkeypatch.setattr("bluearch_core.collectors.boto3.Session", FakeSession)

    from bluearch_core.collectors import run_inventory_scan
    from bluearch_core.database import Resource, get_session

    result = run_inventory_scan(services=["ec2", "s3"], regions=["us-east-1"])

    assert result.resources_found == 2
    assert result.resources_written == 2
    with get_session() as session:
        rows = session.query(Resource).order_by(Resource.service_name).all()
        assert [row.service_name for row in rows] == ["ec2", "s3"]
        assert rows[0].current_tags["Name"] == "core-test"
        assert rows[1].current_tags["Owner"] == "platform"


def test_resource_endpoints_support_product_shapes(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.database import Resource, get_session

    with get_session() as session:
        session.add(
            Resource(
                resource_arn="arn:aws:s3:::core-shape-test",
                resource_type="AWS::S3::Bucket",
                service_name="s3",
                region="us-east-1",
                account_id="123456789012",
                resource_id="core-shape-test",
                current_tags={"Owner": "platform"},
                metadata_json={"encrypted": True},
            )
        )

    client = TestClient(create_app())
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}
    listing = client.get("/api/v1/resources?service_name=s3&page=1&page_size=10", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["page"] == 1
    assert body["page_size"] == 10
    assert body["items"][0]["metadata_json"]["encrypted"] is True

    summary = client.get("/api/v1/resources/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["by_service"][0] == {"service_name": "s3", "count": 1}

    stats = client.get("/api/v1/resources/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["by_service"] == {"s3": 1}

    by_arn = client.get("/api/v1/resources/by-arn?arn=arn%3Aaws%3As3%3A%3A%3Acore-shape-test", headers=headers)
    assert by_arn.status_code == 200
    assert by_arn.json()["resource_id"] == "core-shape-test"


def test_governance_catalog_import_and_filtering(tmp_path, monkeypatch):
    import json

    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))
    catalog_dir = tmp_path / "catalog-source" / "data" / "by-service"
    catalog_dir.mkdir(parents=True)
    (catalog_dir / "s3.json").write_text(
        json.dumps(
            {
                "service": "s3",
                "count": 2,
                "misconfigurations": [
                    {
                        "id": "s3-executable",
                        "service_name": "s3",
                        "scenario": "S3 bucket is public",
                        "risk_detail": "security",
                        "risk_value": 3,
                    },
                    {
                        "id": "s3-unsupported",
                        "service_name": "s3",
                        "scenario": "S3 usage pattern needs review",
                        "risk_detail": "operations",
                        "risk_value": 1,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    client = TestClient(create_app())
    token = ensure_service_token(PATHS.service_token_path)
    headers = {"Authorization": f"Bearer {token}"}

    blocked = client.get("/api/v1/governance/catalog")
    assert blocked.status_code == 401

    imported = client.post(
        "/api/v1/governance/catalog/import",
        headers=headers,
        json={
            "source_path": str(tmp_path / "catalog-source"),
            "executable_mapping": {
                "s3-executable": {
                    "executable": True,
                    "evaluator_key": "s3-public",
                    "resource_types": ["s3_bucket"],
                }
            },
        },
    )
    assert imported.status_code == 200
    assert imported.json()["entries_imported"] == 2

    listing = client.get("/api/v1/governance/catalog?service=s3&executable=true", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 1
    assert body["entries"][0]["catalog_id"] == "s3-executable"
    assert body["entries"][0]["selectable"] is True
    assert body["entries"][0]["resource_requirements"]["resource_types"] == ["s3_bucket"]

    summary = client.get("/api/v1/governance/catalog/summary", headers=headers)
    assert summary.status_code == 200
    assert summary.json()["total"] == 2
    assert summary.json()["executable"] == 1

    imported_again = client.post(
        "/api/v1/governance/catalog/import",
        headers=headers,
        json={"source_path": str(tmp_path / "catalog-source")},
    )
    assert imported_again.status_code == 200
    summary_after_reimport = client.get("/api/v1/governance/catalog/summary", headers=headers)
    assert summary_after_reimport.json()["executable"] == 1


def test_runtime_mutations_require_service_token(tmp_path, monkeypatch):
    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.security import ensure_service_token

    def fake_deploy(job, accounts=None, organizational_units=None, regions=None, force_recreate=False):
        job.update_progress(50, "fake deploy")
        return {
            "success": True,
            "accounts": accounts or [],
            "organizational_units": organizational_units or [],
            "regions": regions or [],
            "force_recreate": force_recreate,
        }

    def fake_cur_deploy(job, bucket_name=None, report_name="tag-manager-cur"):
        job.update_progress(50, "fake cur deploy")
        return {
            "success": True,
            "bucket_name": bucket_name,
            "report_name": report_name,
            "stack_name": "BlueArchCUR",
        }

    monkeypatch.setattr("bluearch_core.routers.accounts.deploy_cross_account", fake_deploy)
    monkeypatch.setattr("bluearch_core.routers.infrastructure.deploy_cur_stack", fake_cur_deploy)

    client = TestClient(create_app())
    assert client.post("/api/v1/accounts/deploy").status_code == 401
    assert client.post("/api/v1/infrastructure/stacks/cost-reports/deploy").status_code == 401
    token = ensure_service_token(PATHS.service_token_path)
    response = client.post(
        "/api/v1/accounts/deploy",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "accounts": ["123456789012"],
            "organizational_units": ["ou-abcd-12345678"],
            "regions": ["us-east-1"],
        },
    )
    assert response.status_code == 200
    job_id = response.json()["job_id"]

    job_response = client.get(f"/api/v1/jobs/{job_id}", headers={"Authorization": f"Bearer {token}"})
    assert job_response.status_code == 200
    body = job_response.json()
    assert body["job_type"] == "multi_account_deploy"
    assert body["status"] == "completed"
    assert body["result"]["accounts"] == ["123456789012"]
    assert body["result"]["organizational_units"] == ["ou-abcd-12345678"]

    listing = client.get("/api/v1/jobs?job_type=multi_account_deploy", headers={"Authorization": f"Bearer {token}"})
    assert listing.status_code == 200
    assert listing.json()[0]["id"] == job_id

    cur_response = client.post(
        "/api/v1/infrastructure/stacks/cost-reports/deploy",
        headers={"Authorization": f"Bearer {token}"},
        json={"bucket_name": "tag-manager-cur-123456789012", "report_name": "tag-manager-cur"},
    )
    assert cur_response.status_code == 200
    cur_job_id = cur_response.json()["job_id"]
    cur_job_response = client.get(f"/api/v1/jobs/{cur_job_id}", headers={"Authorization": f"Bearer {token}"})
    assert cur_job_response.status_code == 200
    cur_body = cur_job_response.json()
    assert cur_body["job_type"] == "cur_deploy"
    assert cur_body["status"] == "completed"
    assert cur_body["result"]["stack_name"] == "BlueArchCUR"
    assert cur_body["result"]["report_name"] == "tag-manager-cur"


def test_event_sync_poll_updates_resource_tags(tmp_path, monkeypatch):
    import json

    _clear_core_modules()
    monkeypatch.setenv("BLUEARCH_CORE_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("BLUEARCH_CORE_DB_PATH", str(tmp_path / "home" / "data" / "core.db"))

    deleted_messages = []

    class FakeSQS:
        def receive_message(self, **_kwargs):
            return {
                "Messages": [
                    {
                        "MessageId": "msg-1",
                        "ReceiptHandle": "receipt-1",
                        "Body": json.dumps(
                            {
                                "source": "aws.ec2",
                                "detail": {
                                    "eventName": "CreateTags",
                                    "eventSource": "ec2.amazonaws.com",
                                    "awsRegion": "us-east-1",
                                    "recipientAccountId": "123456789012",
                                    "eventTime": "2026-05-25T12:00:00Z",
                                    "userIdentity": {"arn": "arn:aws:iam::123456789012:user/tester"},
                                    "requestParameters": {
                                        "resourcesSet": {"items": [{"resourceId": "i-123"}]},
                                        "tagSet": {"items": [{"key": "Owner", "value": "platform"}]},
                                    },
                                },
                            }
                        ),
                    }
                ]
            }

        def delete_message(self, **kwargs):
            deleted_messages.append(kwargs["ReceiptHandle"])

    class FakeSession:
        def client(self, service_name, region_name=None):
            assert service_name == "sqs"
            assert region_name == "us-east-1"
            return FakeSQS()

    monkeypatch.setattr("bluearch_core.event_sync.boto3.Session", FakeSession)

    from bluearch_core.app import create_app
    from bluearch_core.config import PATHS
    from bluearch_core.database import EventSyncConfiguration, Resource, get_session
    from bluearch_core.security import ensure_service_token

    with get_session() as session:
        session.add(
            EventSyncConfiguration(
                account_id="123456789012",
                region="us-east-1",
                queue_url="https://sqs.us-east-1.amazonaws.com/123456789012/BlueArch-Events",
                queue_arn="arn:aws:sqs:us-east-1:123456789012:BlueArch-Events",
                stack_name="BlueArchCLI-CrossAccount-Infrastructure",
                sync_status="active",
            )
        )
        session.add(
            Resource(
                resource_arn="arn:aws:ec2:us-east-1:123456789012:instance/i-123",
                resource_type="AWS::EC2::Instance",
                service_name="ec2",
                region="us-east-1",
                account_id="123456789012",
                resource_id="i-123",
                current_tags={"Name": "existing"},
            )
        )

    client = TestClient(create_app())
    token = ensure_service_token(PATHS.service_token_path)
    response = client.post(
        "/api/v1/event-tracking/poll",
        headers={"Authorization": f"Bearer {token}"},
        json={"max_messages": 10, "wait_time_seconds": 0},
    )
    assert response.status_code == 200
    assert response.json()["messages_processed"] == 1
    assert response.json()["events_applied"] == 1
    assert deleted_messages == ["receipt-1"]

    with get_session() as session:
        resource = session.query(Resource).filter_by(resource_id="i-123").one()
        assert resource.current_tags["Name"] == "existing"
        assert resource.current_tags["Owner"] == "platform"
        assert resource.metadata_json["last_event"]["event_name"] == "CreateTags"
        queue = session.query(EventSyncConfiguration).one()
        assert queue.messages_processed == 1
        assert queue.error_message is None


def _load_dev_stack_module():
    module_path = Path(__file__).resolve().parents[1] / "scripts" / "dev_stack.py"
    spec = importlib.util.spec_from_file_location("bluearch_core_dev_stack_test", module_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class _FakeHealthResponse:
    def __init__(self, status: int, payload: bytes = b"{}"):
        self.status = status
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read(self, _limit: int = -1) -> bytes:
        return self._payload


def test_dev_stack_health_rejects_non_success_http(monkeypatch):
    dev_stack = _load_dev_stack_module()

    def fake_urlopen(url, timeout=0.5):
        raise urllib.error.HTTPError(url, 404, "not found", hdrs=None, fp=None)

    monkeypatch.setattr(dev_stack.urllib.request, "urlopen", fake_urlopen)
    ok, detail = dev_stack.health_result("http://127.0.0.1:8094/api/v1/core/health", "bluearch-core")

    assert ok is False
    assert detail == "HTTP 404"


def test_dev_stack_health_requires_expected_core_identity(monkeypatch):
    dev_stack = _load_dev_stack_module()

    monkeypatch.setattr(
        dev_stack.urllib.request,
        "urlopen",
        lambda url, timeout=0.5: _FakeHealthResponse(200, b'{"service":"not-bluearch-core"}'),
    )
    ok, detail = dev_stack.health_result("http://127.0.0.1:8094/api/v1/core/health", "bluearch-core")

    assert ok is False
    assert "unexpected health service" in detail


def test_dev_stack_health_accepts_expected_core_identity(monkeypatch):
    dev_stack = _load_dev_stack_module()

    monkeypatch.setattr(
        dev_stack.urllib.request,
        "urlopen",
        lambda url, timeout=0.5: _FakeHealthResponse(200, b'{"service":"bluearch-core"}'),
    )
    ok, detail = dev_stack.health_result("http://127.0.0.1:8094/api/v1/core/health", "bluearch-core")

    assert ok is True
    assert detail == "HTTP 200"
