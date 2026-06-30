# Contributing

Thanks for helping improve `bluearch-aws-core`.

## Local Setup

```bash
python -m venv .venv
. .venv/bin/activate
pip install -U pip
pip install -e . pytest httpx2
```

## Run Locally

```bash
bluearch-core start --host 127.0.0.1 --port 8094
```

## Test

```bash
python -m pytest
python -m compileall bluearch_core
```

Or use:

```bash
make setup
make test
```

## Pull Requests

- Keep changes small and focused.
- Include tests or explain why a test is not practical.
- Update the README when commands, configuration, APIs, or AWS permissions change.
- Do not commit secrets, local SQLite databases, generated reports, screenshots with account data, or local `.env` files.
- Do not add hosted telemetry, hosted sign-in, private release URLs, license gates, internal AWS account IDs, or private deployment automation.

## Security-Sensitive Changes

Changes to loopback binding, service-token validation, account context, local persistence, or AWS credential handling need extra review. Describe the security impact in the PR.
