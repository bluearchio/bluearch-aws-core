from __future__ import annotations

import importlib.util
import platform
import re
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "release.yml"
CI_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
DEVELOPMENT_BINARIES_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "development-binaries.yml"
DEVELOPMENT_QUALITY_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "development-quality.yml"
RELEASE_PREFLIGHT_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "release-preflight.yml"
SCORECARD_WORKFLOW_PATH = ROOT / ".github" / "workflows" / "scorecard.yml"


def _workflow() -> dict:
    return yaml.load(WORKFLOW_PATH.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def _needs(job: dict) -> set[str]:
    value = job.get("needs", [])
    return {value} if isinstance(value, str) else set(value)


def _step(job: dict, name: str) -> dict:
    return next(step for step in job["steps"] if step.get("name") == name)


def _load_version_setter():
    path = ROOT / "scripts" / "set_release_version.py"
    spec = importlib.util.spec_from_file_location("core_release_version", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_release_graph_gates_both_builds_and_publication_on_verification():
    jobs = _workflow()["jobs"]

    assert _needs(jobs["linux"]) == {"verify"}
    assert _needs(jobs["macos"]) == {"verify"}
    assert _needs(jobs["sbom"]) == {"linux", "macos"}
    assert _needs(jobs["publish"]) == {"verify", "linux", "macos", "sbom"}
    assert _needs(jobs["homebrew"]) == {"publish"}
    assert any(step.get("name") == "Run full test suite" for step in jobs["verify"]["steps"])
    assert any(step.get("name") == "Validate release workflow schema" for step in jobs["verify"]["steps"])


def test_expensive_development_binaries_are_manual_and_cancel_duplicates():
    workflow = yaml.load(
        DEVELOPMENT_BINARIES_WORKFLOW_PATH.read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )

    assert set(workflow["on"]) == {"workflow_dispatch"}
    assert workflow["concurrency"] == {
        "group": "${{ github.workflow }}-${{ github.ref }}",
        "cancel-in-progress": "true",
    }


def test_release_concurrency_is_scoped_per_tag_without_cancelling_releases():
    concurrency = _workflow()["concurrency"]

    assert concurrency == {
        "group": "release-${{ github.ref_name }}",
        "cancel-in-progress": "false",
    }


def test_normal_ci_runs_on_dev_before_main_promotion():
    workflow = yaml.load(CI_WORKFLOW_PATH.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)

    assert set(workflow["on"]["push"]["branches"]) == {"dev", "main"}


def test_scorecard_write_permissions_are_scoped_to_its_job():
    workflow = yaml.load(
        SCORECARD_WORKFLOW_PATH.read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )

    assert all(permission != "write" for permission in workflow["permissions"].values())
    assert workflow["jobs"]["scorecard"]["permissions"] == {
        "actions": "read",
        "contents": "read",
        "id-token": "write",
        "security-events": "write",
    }


def test_release_gate_requires_exact_tag_version_and_origin_main_sha():
    gate = _step(_workflow()["jobs"]["verify"], "Validate tag, committed version, and main SHA")["run"]

    assert "GITHUB_REF_TYPE" in gate
    assert "^v[0-9]+\\.[0-9]+\\.[0-9]+$" in gate
    assert '"v${VERSION}"' in gate
    assert "main:refs/remotes/origin/main" in gate
    assert "dev:refs/remotes/origin/dev" in gate
    assert 'git rev-parse "refs/tags/${RELEASE_TAG}^{commit}"' in gate
    assert 'git rev-parse "HEAD^{commit}"' in gate
    assert 'git rev-parse "origin/main^{commit}"' in gate
    assert '"${TAG_SHA}" != "${HEAD_SHA}"' in gate
    assert '"${HEAD_SHA}" != "${MAIN_SHA}"' in gate
    assert 'git merge-base --is-ancestor "origin/dev^{commit}" "${TAG_SHA}"' in gate


def test_manual_non_tag_release_cannot_skip_verification():
    verify = _workflow()["jobs"]["verify"]

    assert "if" not in verify
    gate = _step(verify, "Validate tag, committed version, and main SHA")["run"]
    assert '"${GITHUB_REF_TYPE}" != "tag"' in gate


def test_release_credentials_fail_fast_after_source_validation():
    verify = _workflow()["jobs"]["verify"]
    names = [step.get("name") for step in verify["steps"]]
    credentials = _step(verify, "Validate release credentials")

    assert names.index("Validate tag, committed version, and main SHA") < names.index(
        "Validate release credentials"
    ) < names.index("Run full test suite")
    assert credentials["env"] == {
        "MACOS_CERTIFICATE_P12_BASE64": "${{ secrets.MACOS_CERTIFICATE_P12_BASE64 || secrets.APPLE_CERTIFICATE_BASE64 || secrets.MACOS_CERTIFICATE }}",
        "MACOS_CERTIFICATE_PASSWORD": "${{ secrets.MACOS_CERTIFICATE_PASSWORD || secrets.APPLE_CERTIFICATE_PASSWORD || secrets.MACOS_CERTIFICATE_PWD }}",
        "APPLE_API_KEY_P8_BASE64": "${{ secrets.APPLE_API_KEY_P8_BASE64 }}",
        "APPLE_API_KEY_ID": "${{ secrets.APPLE_API_KEY_ID }}",
        "APPLE_API_ISSUER_ID": "${{ secrets.APPLE_API_ISSUER_ID }}",
        "APPLE_ID": "${{ secrets.APPLE_ID }}",
        "APPLE_ID_PASSWORD": "${{ secrets.APPLE_ID_PASSWORD || secrets.APPLE_APP_SPECIFIC_PASSWORD }}",
        "APPLE_TEAM_ID": "${{ secrets.APPLE_TEAM_ID }}",
        "HOMEBREW_TAP_TOKEN_2": "${{ secrets.HOMEBREW_TAP_TOKEN_2 }}",
    }
    gate = credentials["run"]
    assert "MACOS_CERTIFICATE_P12_BASE64 MACOS_CERTIFICATE_PASSWORD HOMEBREW_TAP_TOKEN_2" in gate
    assert "APPLE_API_KEY_P8_BASE64" in gate
    assert "APPLE_API_KEY_ID" in gate
    assert "APPLE_API_ISSUER_ID" in gate
    assert "APPLE_ID_PASSWORD" in gate
    assert "APPLE_TEAM_ID" in gate
    assert "api_notarization_ready == 0 && apple_id_notarization_ready == 0" in gate
    assert 'GH_TOKEN="$HOMEBREW_TAP_TOKEN_2" gh api "repos/${HOMEBREW_TAP_REPO}"' in gate
    assert ".permissions.push" in gate
    assert ".allow_auto_merge" in gate
    assert '"$actual_repo" != "$HOMEBREW_TAP_REPO"' in gate
    assert '"$can_push" != "true"' in gate
    assert '"$auto_merge" != "true"' in gate
    assert 'GH_TOKEN="$HOMEBREW_TAP_TOKEN_2" gh pr list' in gate
    assert "base64 --decode" in gate
    assert "openssl pkcs12" in gate
    assert "-legacy" in gate
    assert "-passin env:MACOS_CERTIFICATE_PASSWORD" in gate
    assert "-noout >/dev/null 2>&1" in gate
    assert gate.index("base64 --decode") < gate.index("openssl pkcs12") < gate.index("api_notarization_ready=0")
    assert "GH_TOKEN" not in credentials["env"]
    assert "secrets." not in gate


def test_manual_release_preflight_is_cheap_and_validates_all_required_credentials():
    workflow_text = RELEASE_PREFLIGHT_WORKFLOW_PATH.read_text(encoding="utf-8")
    workflow = yaml.load(workflow_text, Loader=yaml.BaseLoader)
    job = workflow["jobs"]["validate"]
    step = _step(job, "Validate release preflight")
    gate = step["run"]

    assert set(workflow["on"]) == {"workflow_dispatch"}
    assert workflow["permissions"] == {"contents": "read"}
    assert workflow["concurrency"] == {
        "group": "${{ github.workflow }}-${{ github.ref }}",
        "cancel-in-progress": "true",
    }
    assert workflow["env"]["HOMEBREW_TAP_REPO"] == "bluearchio/homebrew-tap"
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"] == "5"
    assert len(job["steps"]) == 1
    assert step["env"] == {
        "MACOS_CERTIFICATE_P12_BASE64": "${{ secrets.MACOS_CERTIFICATE_P12_BASE64 || secrets.APPLE_CERTIFICATE_BASE64 || secrets.MACOS_CERTIFICATE }}",
        "MACOS_CERTIFICATE_PASSWORD": "${{ secrets.MACOS_CERTIFICATE_PASSWORD || secrets.APPLE_CERTIFICATE_PASSWORD || secrets.MACOS_CERTIFICATE_PWD }}",
        "APPLE_ID": "${{ secrets.APPLE_ID }}",
        "APPLE_ID_PASSWORD": "${{ secrets.APPLE_ID_PASSWORD || secrets.APPLE_APP_SPECIFIC_PASSWORD }}",
        "APPLE_TEAM_ID": "${{ secrets.APPLE_TEAM_ID }}",
        "HOMEBREW_TAP_TOKEN_2": "${{ secrets.HOMEBREW_TAP_TOKEN_2 }}",
    }
    for name in (
        "MACOS_CERTIFICATE_P12_BASE64",
        "MACOS_CERTIFICATE_PASSWORD",
        "APPLE_ID",
        "APPLE_ID_PASSWORD",
        "APPLE_TEAM_ID",
        "HOMEBREW_TAP_TOKEN_2",
    ):
        assert name in gate
    assert "base64 --decode" in gate
    assert "openssl pkcs12" in gate
    assert "-legacy" in gate
    assert "-passin env:MACOS_CERTIFICATE_PASSWORD" in gate
    assert "-noout >/dev/null 2>&1" in gate
    assert 'GH_TOKEN="$HOMEBREW_TAP_TOKEN_2" gh api "repos/${HOMEBREW_TAP_REPO}"' in gate
    assert ".permissions.push" in gate
    assert ".allow_auto_merge" in gate
    assert 'GH_TOKEN="$HOMEBREW_TAP_TOKEN_2" gh pr list' in gate
    assert "GH_TOKEN" not in step["env"]
    assert "secrets." not in gate
    assert "set -x" not in gate
    for line in gate.splitlines():
        if "echo" in line:
            assert "$MACOS_CERTIFICATE_P12_BASE64" not in line
            assert "$MACOS_CERTIFICATE_PASSWORD" not in line
            assert "$APPLE_ID_PASSWORD" not in line
            assert "$HOMEBREW_TAP_TOKEN_2" not in line
    for prohibited in ("actions/checkout", "actions/setup-python", "pip install", "pytest", "build_nuitka", "nuitka"):
        assert prohibited not in workflow_text.lower()


def test_release_generates_both_sboms_in_a_separate_linux_job():
    jobs = _workflow()["jobs"]
    linux_steps = jobs["linux"]["steps"]
    macos_steps = jobs["macos"]["steps"]
    sbom = jobs["sbom"]
    linux_download = _step(sbom, "Download final Linux artifact")
    macos_download = _step(sbom, "Download final macOS artifact")
    extract = _step(sbom, "Extract final archives for SBOM generation")
    linux_sbom = _step(sbom, "Generate final Linux archive SBOM")
    macos_sbom = _step(sbom, "Generate final macOS archive SBOM")
    upload = _step(sbom, "Upload release SBOMs")
    macos_verify = _step(jobs["macos"], "Verify exact notarized macOS archive")
    macos_package = _step(jobs["macos"], "Codesign and notarize final macOS archive")
    publish_steps = jobs["publish"]["steps"]

    assert sbom["runs-on"] == "ubuntu-24.04"
    assert sbom["timeout-minutes"] == "15"
    assert all("sbom" not in str(step).lower() for step in linux_steps)
    assert all("sbom" not in str(step).lower() for step in macos_steps)
    assert linux_download["with"] == {
        "name": "release-linux-x86_64",
        "path": "release-assets",
    }
    assert macos_download["with"] == {
        "name": "release-macos-arm64",
        "path": "release-assets",
    }
    assert 'linux_archive="release-assets/$BINARY_NAME-linux-x86_64.tar.gz"' in extract["run"]
    assert 'macos_archive="release-assets/$BINARY_NAME-macos-arm64.zip"' in extract["run"]
    assert 'linux_dir="$RUNNER_TEMP/sbom-linux-x86_64"' in extract["run"]
    assert 'macos_dir="$RUNNER_TEMP/sbom-macos-arm64"' in extract["run"]
    assert 'tar -xzf "$linux_archive"' in extract["run"]
    assert 'unzip -q "$macos_archive"' in extract["run"]
    assert linux_sbom["with"]["path"] == "${{ runner.temp }}/sbom-linux-x86_64"
    assert macos_sbom["with"]["path"] == "${{ runner.temp }}/sbom-macos-arm64"
    assert linux_sbom["with"]["output-file"] == "sbom-artifacts/${{ env.BINARY_NAME }}-linux-x86_64.cyclonedx.json"
    assert macos_sbom["with"]["output-file"] == "sbom-artifacts/${{ env.BINARY_NAME }}-macos-arm64.cyclonedx.json"
    assert upload["with"] == {
        "name": "release-sboms",
        "path": "sbom-artifacts/*.cyclonedx.json",
        "if-no-files-found": "error",
    }
    macos_step_names = [step.get("name") for step in macos_steps]
    notarize_index = macos_step_names.index("Codesign and notarize final macOS archive")
    verify_index = macos_step_names.index("Verify exact notarized macOS archive")
    assert notarize_index < verify_index
    assert "--keepParent" not in macos_package["run"]
    assert "notarytool submit" in macos_package["run"]
    assert "--wait" in macos_package["run"]
    assert 'expected_version="${RELEASE_TAG#v}"' in macos_verify["run"]
    assert '"$expected_version"' in macos_verify["run"]
    linux_verify = _step(jobs["linux"], "Verify and smoke-test final Linux archive")["run"]
    assert 'expected_version="$BINARY_NAME ${RELEASE_TAG#v}"' in linux_verify
    assert '[[ "$actual_version" != "$expected_version" ]]' in linux_verify
    assert "grep -F \"$BINARY_NAME $expected_version\"" not in linux_verify
    checksum_index = next(i for i, step in enumerate(publish_steps) if step.get("name") == "Generate and verify final checksums")
    attest_index = next(i for i, step in enumerate(publish_steps) if step.get("name") == "Generate final artifact provenance attestations")
    publish_index = next(i for i, step in enumerate(publish_steps) if step.get("name") == "Publish or resume verified draft release")
    assert checksum_index < attest_index < publish_index
    assert publish_steps[attest_index]["with"]["subject-checksums"] == "release-assets/SHA256SUMS"


def test_release_build_includes_pinned_process_identity_runtime():
    requirements = (ROOT / "requirements-release.txt").read_text(encoding="utf-8")
    linux_build = (ROOT / "scripts" / "build_nuitka_linux.sh").read_text(encoding="utf-8")
    macos_build = (ROOT / "scripts" / "build_nuitka_macos.sh").read_text(encoding="utf-8")

    assert re.search(r"(?m)^psutil==\d+\.\d+\.\d+$", requirements)
    assert "--include-package=psutil" in linux_build
    assert "--include-package=psutil" in macos_build


@pytest.mark.parametrize(
    "script_name",
    ["build_nuitka_linux.sh", "build_nuitka_macos.sh"],
)
def test_onefile_runtime_uses_unique_product_specific_system_temp_directory(script_name):
    build_script = (ROOT / "scripts" / script_name).read_text(encoding="utf-8")

    assert 'if [ -z "${ONEFILE_TEMPDIR:-}" ]; then' in build_script
    assert 'ONEFILE_TEMPDIR="{TEMP}/bluearch-aws-core_{PID}_{TIME}"' in build_script
    assert '--onefile-tempdir-spec="$ONEFILE_TEMPDIR"' in build_script
    assert "{HOME}/.bluearch-aws-core/bin" not in build_script


def test_macos_release_runs_pinned_v025_brownfield_handoff():
    macos = _workflow()["jobs"]["macos"]
    names = [step.get("name") for step in macos["steps"]]
    brownfield = _step(macos, "Brownfield smoke-test v0.2.5 daemon handoff")["run"]

    assert names.index("Verify exact notarized macOS archive") < names.index(
        "Brownfield smoke-test v0.2.5 daemon handoff"
    )
    assert 'legacy_version="0.2.5"' in brownfield
    assert (
        'legacy_sha256="783493fdcd18ac0a27c06a37b96ab90cd2c35e64a027f02d26d05910b86121fd"'
        in brownfield
    )
    assert "releases/download/v${legacy_version}/bluearch-aws-core-macos-arm64.zip" in brownfield
    assert '[[ "$("$legacy_binary" --version)" == "bluearch-core $legacy_version" ]]' in brownfield
    assert 'ditto -x -k "artifacts/$BINARY_NAME-macos-arm64.zip" "$candidate_dir"' in brownfield
    assert '"$legacy_binary" start --daemon --port "$test_port" --web-apps none' in brownfield
    assert '"$candidate_binary" start --daemon --port "$test_port" --web-apps none' in brownfield
    assert 'legacy_pid_file="$core_home/runtime/bluearch-core.pid"' in brownfield
    assert 'candidate_pid_file="$core_home/runtime/bluearch-aws-core.pid"' in brownfield
    assert '[[ "$candidate_health_version" == "${RELEASE_TAG#v}" ]]' in brownfield
    assert '"$candidate_binary" stop --port "$test_port" --web-apps none' in brownfield


def test_macos_release_runs_pinned_v028_handoff_and_serialized_candidate_restart():
    macos = _workflow()["jobs"]["macos"]
    names = [step.get("name") for step in macos["steps"]]
    step_name = "Public-runtime smoke-test v0.2.8 handoff and serialized restart"
    runtime_gate = _step(macos, step_name)["run"]

    assert names.index("Brownfield smoke-test v0.2.5 daemon handoff") < names.index(
        step_name
    )
    assert 'previous_version="0.2.8"' in runtime_gate
    assert (
        'previous_sha256="3b997ba0d314c1a711a06cf3c864756646be6292edb6d44837e76cbebedc509b"'
        in runtime_gate
    )
    assert "releases/download/v${previous_version}/bluearch-aws-core-macos-arm64.zip" in runtime_gate
    assert 'rm -rf "$previous_dir"' in runtime_gate
    assert runtime_gate.count(
        '"$candidate_binary" start --daemon --port "$test_port" --web-apps none'
    ) >= 4
    assert 'first_start_pid="$!"' in runtime_gate
    assert 'second_start_pid="$!"' in runtime_gate
    assert '[[ "$listener_count" == "1" ]]' in runtime_gate
    assert '[[ "$final_health_version" == "${RELEASE_TAG#v}" ]]' in runtime_gate
    assert '"$candidate_binary" stop --port "$test_port" --web-apps none' in runtime_gate


def test_secure_compatible_build_toolchain_is_pinned_across_build_and_audit():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    workflow = yaml.load(
        DEVELOPMENT_QUALITY_WORKFLOW_PATH.read_text(encoding="utf-8"),
        Loader=yaml.BaseLoader,
    )
    audit = _step(workflow["jobs"]["dependency-audit"], "Audit Python dependencies")["run"]

    assert 'requires = ["setuptools>=83", "wheel>=0.46.2"]' in pyproject
    assert 'python -m pip install -U pip "setuptools>=83"' in audit
    for requirements_path in (
        ROOT / "build-requirements.txt",
        ROOT / "build-requirements-macos.txt",
        ROOT / "requirements-release.txt",
    ):
        requirements = requirements_path.read_text(encoding="utf-8")
        assert re.search(r"(?m)^nuitka==4\.1\.3$", requirements), requirements_path
        assert re.search(r"(?m)^setuptools==83\.0\.0$", requirements), requirements_path
        assert re.search(r"(?m)^wheel==0\.46\.2$", requirements), requirements_path


def test_release_validates_cross_repo_token_before_publication():
    workflow = _workflow()
    publish_steps = workflow["jobs"]["publish"]["steps"]
    names = [step.get("name") for step in publish_steps]
    token_step = _step(workflow["jobs"]["publish"], "Validate Homebrew tap token")
    gate = token_step["run"]

    assert workflow["env"]["HOMEBREW_TAP_REPO"] == "bluearchio/homebrew-tap"
    assert token_step["env"]["GH_TOKEN"] == "${{ secrets.HOMEBREW_TAP_TOKEN_2 }}"
    assert names.index("Validate Homebrew tap token") < names.index("Publish or resume verified draft release")
    assert '[[ -z "${GH_TOKEN:-}" ]]' in gate
    assert 'gh api "repos/${HOMEBREW_TAP_REPO}"' in gate
    assert ".permissions.push // false" in gate
    assert ".allow_auto_merge // false" in gate
    assert 'gh pr list --repo "${HOMEBREW_TAP_REPO}"' in gate
    assert "|| true" not in gate


def test_release_updates_formula_from_exact_verified_macos_asset():
    jobs = _workflow()["jobs"]
    publish = jobs["publish"]
    homebrew = jobs["homebrew"]
    checkout = next(step for step in homebrew["steps"] if step.get("name") == "Checkout Homebrew tap main")
    checksums = _step(publish, "Generate and verify final checksums")
    update = _step(homebrew, "Update Homebrew formula from verified asset")["run"]

    assert publish["outputs"]["formula_asset"] == "${{ steps.final_checksums.outputs.formula_asset }}"
    assert publish["outputs"]["formula_sha256"] == "${{ steps.final_checksums.outputs.formula_sha256 }}"
    assert checksums["id"] == "final_checksums"
    assert 'formula_asset="${BINARY_NAME}-macos-arm64.zip"' in checksums["run"]
    assert 'formula_sha256="$(sha256sum "${formula_asset}"' in checksums["run"]
    assert homebrew["env"]["FORMULA_ASSET"] == "${{ needs.publish.outputs.formula_asset }}"
    assert homebrew["env"]["FORMULA_SHA256"] == "${{ needs.publish.outputs.formula_sha256 }}"
    assert checkout["with"]["repository"] == "${{ env.HOMEBREW_TAP_REPO }}"
    assert checkout["with"]["ref"] == "main"
    assert checkout["with"]["token"] == "${{ secrets.HOMEBREW_TAP_TOKEN_2 }}"
    assert checkout["with"]["persist-credentials"] == "false"
    assert '"${FORMULA_ASSET}" == "${BINARY_NAME}-macos-arm64.zip"' in update
    assert '"${FORMULA_SHA256}" =~ ^[0-9a-f]{64}$' in update
    assert 'git checkout -B "${branch}" refs/remotes/origin/main' in update
    assert "python3 scripts/update_formula.py" in update
    for argument in (
        "--formula",
        "--repo",
        "--version",
        "--asset",
        "--sha256",
        "--binary",
        "--legacy-exceptions",
    ):
        assert argument in update
    assert '"config/legacy-dist-exceptions.json"' in update


def test_release_pr_is_main_scoped_and_auto_merge_is_conditional():
    homebrew = _workflow()["jobs"]["homebrew"]
    update = _step(homebrew, "Update Homebrew formula from verified asset")["run"]
    pr_step = _step(homebrew, "Create or update Homebrew tap pull request")
    merge_step = _step(homebrew, "Request Homebrew tap auto-merge after required checks")
    commands = pr_step["run"]
    merge = merge_step["run"]

    assert pr_step["env"]["GH_TOKEN"] == "${{ secrets.HOMEBREW_TAP_TOKEN_2 }}"
    assert 'branch="release/${HOMEBREW_FORMULA}-${RELEASE_TAG}"' in update
    assert 'git push --force-with-lease="refs/heads/${branch}:${remote_sha}" origin "HEAD:refs/heads/${branch}"' in commands
    assert commands.count('--repo "${HOMEBREW_TAP_REPO}"') >= 3
    assert commands.count("--base main") >= 2
    assert commands.count('--head "${branch}"') >= 2
    assert 'echo "pr_number=${pr_number}" >> "${GITHUB_OUTPUT}"' in commands
    assert 'git add "Formula/${HOMEBREW_FORMULA}.rb" "config/legacy-dist-exceptions.json"' in commands
    assert merge_step["if"] == "steps.homebrew_pr.outputs.pr_number != ''"
    assert 'gh pr merge "${PR_NUMBER}"' in merge
    assert "--auto" in merge
    assert "--squash" in merge
    assert "--delete-branch" in merge
    assert "--admin" not in merge
    assert 'git push origin main' not in commands


def test_homebrew_job_waits_for_actual_merge_and_retries_transient_reads():
    step = _step(_workflow()["jobs"]["homebrew"], "Wait for Homebrew formula merge")
    commands = step["run"]

    assert step["if"] == "steps.homebrew_pr.outputs.pr_number != ''"
    assert step["timeout-minutes"] == "125"
    assert 'gh pr view "${PR_NUMBER}" --repo "${HOMEBREW_TAP_REPO}" --json state --jq' in commands
    assert "MERGED)" in commands
    assert "CLOSED)" in commands
    assert "deadline=$((SECONDS + 7200))" in commands
    assert "while (( SECONDS < deadline ))" in commands
    assert "view_failures=$((view_failures + 1))" in commands
    assert "sleep 30" in commands
    assert "Timed out after 2 hours" in commands


def test_publish_recovers_only_exact_public_release_and_verifies_remote_digests():
    jobs = _workflow()["jobs"]
    publish = jobs["publish"]
    commands = _step(publish, "Publish or resume verified draft release")["run"]

    assert not any(step.get("name") == "Checkout Homebrew tap main" for step in publish["steps"])
    assert 'gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY" --json databaseId,isDraft,tagName' in commands
    assert 'repos/${GITHUB_REPOSITORY}/commits/${RELEASE_TAG}' in commands
    assert '"${tag_commit}" == "${GITHUB_SHA}"' in commands
    assert 'if [[ "${release_is_draft}" == "false" ]]' in commands
    assert "continuing without mutation" in commands
    assert "must never be mutated" in commands
    assert "Resuming existing draft release" in commands
    assert 'gh release create "$RELEASE_TAG" \\' in commands
    assert 'gh release create "$RELEASE_TAG" release-assets' not in commands
    assert 'gh release upload "$RELEASE_TAG" release-assets/* --repo "$GITHUB_REPOSITORY" --clobber' in commands
    assert "(.digest // \"\")" in commands
    assert "sha256:%s" in commands
    assert 'cmp -s "${local_assets}" "${remote_assets}"' in commands
    public_index = commands.index('if [[ "${release_is_draft}" == "false" ]]')
    upload_index = commands.index("gh release upload")
    assert public_index < commands.index("if verify_remote_assets", public_index) < upload_index
    assert commands.index("continuing without mutation", public_index) < upload_index
    assert commands.index("must never be mutated", public_index) < upload_index
    assert upload_index < commands.index("if ! verify_remote_assets")
    assert commands.index("if ! verify_remote_assets") < commands.index('gh release edit "$RELEASE_TAG"')
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    normalized_readme = " ".join(readme.replace("**", "").split())
    assert "Re-run failed jobs" in normalized_readme
    assert "Re-run all jobs" in normalized_readme
    assert "existing public release is accepted only when" in normalized_readme
    assert "without mutating it" in normalized_readme


def test_release_commands_are_explicitly_repository_scoped():
    commands = _step(_workflow()["jobs"]["publish"], "Publish or resume verified draft release")["run"]

    assert commands.count('--repo "$GITHUB_REPOSITORY"') == 5
    assert 'gh release view "$RELEASE_TAG" --repo "$GITHUB_REPOSITORY"' in commands


@pytest.mark.parametrize(
    "value",
    ["0.2.6", "v0.2", "v0.2.6-rc1", "ea7d8e5", " latest ", " v0.2.6 ", ""],
)
def test_release_version_setter_rejects_nonfinal_tags(value):
    setter = _load_version_setter()

    with pytest.raises(ValueError):
        setter.normalize_release_version(value)


def test_release_version_setter_writes_bare_matching_metadata(tmp_path, monkeypatch):
    setter = _load_version_setter()
    init_file = tmp_path / "__init__.py"
    pyproject_file = tmp_path / "pyproject.toml"
    init_file.write_text('__version__ = "0.2.5"\n', encoding="utf-8")
    pyproject_file.write_text('[project]\nversion = "0.2.5"\n', encoding="utf-8")
    monkeypatch.setattr(setter, "INIT_FILE", init_file)
    monkeypatch.setattr(setter, "PYPROJECT_FILE", pyproject_file)

    assert setter.main(["v0.2.6"]) == 0
    assert init_file.read_text(encoding="utf-8") == '__version__ = "0.2.6"\n'
    assert pyproject_file.read_text(encoding="utf-8") == '[project]\nversion = "0.2.6"\n'


def test_release_version_setter_does_not_partially_update_metadata(tmp_path, monkeypatch):
    setter = _load_version_setter()
    init_file = tmp_path / "__init__.py"
    pyproject_file = tmp_path / "pyproject.toml"
    init_original = '__version__ = "0.2.5"\n'
    pyproject_original = '[project]\nversion = "0.2.5"\nversion = "9.9.9"\n'
    init_file.write_text(init_original, encoding="utf-8")
    pyproject_file.write_text(pyproject_original, encoding="utf-8")
    monkeypatch.setattr(setter, "INIT_FILE", init_file)
    monkeypatch.setattr(setter, "PYPROJECT_FILE", pyproject_file)

    with pytest.raises(SystemExit):
        setter.main(["v0.2.6"])

    assert init_file.read_text(encoding="utf-8") == init_original
    assert pyproject_file.read_text(encoding="utf-8") == pyproject_original


def test_committed_release_metadata_is_0_2_9():
    pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    project_match = re.search(
        r'^\[project\]\s.*?^version\s*=\s*"([^"]+)"$',
        pyproject_text,
        re.MULTILINE | re.DOTALL,
    )
    assert project_match is not None
    package_version = project_match.group(1)
    namespace: dict[str, object] = {}
    exec((ROOT / "bluearch_core" / "__init__.py").read_text(encoding="utf-8"), namespace)

    assert package_version == "0.2.9"
    assert namespace["__version__"] == "0.2.9"


def test_release_shell_scripts_have_valid_bash_syntax():
    scripts = [
        ROOT / "scripts" / "build_nuitka_linux.sh",
        ROOT / "scripts" / "build_nuitka_macos.sh",
        ROOT / "scripts" / "install-linux.sh",
        ROOT / "scripts" / "verify_macos_artifact.sh",
    ]

    result = subprocess.run(["bash", "-n", *map(str, scripts)], text=True, capture_output=True, check=False)

    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(platform.system() != "Darwin", reason="macOS signature tools are required")
def test_macos_verifier_rejects_unsigned_final_archive(tmp_path):
    archive = tmp_path / "bluearch-aws-core-macos-arm64.zip"
    info = zipfile.ZipInfo("bluearch-aws-core")
    info.create_system = 3
    info.external_attr = (0o100755 & 0xFFFF) << 16
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(info, "#!/bin/sh\nexit 0\n")

    result = subprocess.run(
        [
            str(ROOT / "scripts" / "verify_macos_artifact.sh"),
            str(archive),
            "bluearch-aws-core",
            "0.2.6",
        ],
        text=True,
        capture_output=True,
        check=False,
    )

    assert result.returncode != 0
    assert "not signed" in (result.stdout + result.stderr).lower()


def test_macos_verifier_requires_exact_public_version_output():
    verifier = (ROOT / "scripts" / "verify_macos_artifact.sh").read_text(encoding="utf-8")

    assert 'EXPECTED_VERSION="$3"' in verifier
    assert 'expected_output="$PUBLIC_BINARY_NAME $EXPECTED_VERSION"' in verifier
    assert '[[ "$actual_version" == "$expected_output" ]]' in verifier


def test_macos_verifier_checks_standalone_cli_notarization_without_spctl():
    verifier = (ROOT / "scripts" / "verify_macos_artifact.sh").read_text(encoding="utf-8")

    assert "codesign --verify" in verifier
    assert "--check-notarization" in verifier
    assert '-R="notarized"' in verifier
    assert "spctl --assess" not in verifier
