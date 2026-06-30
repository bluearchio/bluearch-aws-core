# Security Policy

## Supported Versions

Security fixes are provided for the latest released version. If you are running from source, test against the current `main` branch before reporting.

## Reporting A Vulnerability

Do not open a public issue for a suspected vulnerability. Report it privately through GitHub Security Advisories for this repository, or email the maintainers if advisories are not enabled yet.

Include:

- Affected version or commit.
- Reproduction steps.
- Expected and actual impact.
- Whether AWS credentials, local files, service tokens, or generated reports are exposed.

## Security Boundaries

- The runtime must bind to loopback by default.
- Product backends must use the local core service token when calling core APIs.
- User AWS credentials stay on the user's machine and must not be sent to BlueArch-hosted services.
- Do not add hosted telemetry, hosted sign-in, license gates, private release services, internal AWS account IDs, or private bucket URLs.

## Maintainer Checklist

- Keep GitHub secret scanning and Dependabot enabled.
- Run the secret scan workflow before publishing releases.
- Review new AWS permissions for least privilege.
- Treat generated logs, SQLite databases, reports, and screenshots as potentially sensitive.
