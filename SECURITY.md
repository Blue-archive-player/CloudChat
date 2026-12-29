# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| 1.1.x | ✅ security fixes |
| < 1.1 | ❌ upgrade recommended |

## Reporting a vulnerability

**Do not open a public issue, discussion or pull request containing exploit details, credentials, private messages or personal data.**

After the repository is published, use GitHub's **private vulnerability reporting**: open the repository's **Security** tab → **Report a vulnerability**. Include:

- affected version and deployment mode (TLS direct / behind proxy),
- minimal reproduction or proof of concept against a test account,
- security impact and prerequisites,
- suggested fix if available.

Maintainers should acknowledge a report within a reasonable best-effort window and coordinate disclosure after a fix is available. This is a community project with no bug bounty or guaranteed response SLA.

If private vulnerability reporting is not yet enabled on a fork, contact the repository maintainers through a private channel listed on their GitHub profile rather than posting details publicly.

## In scope

- Authentication/session bypass, privilege escalation to administrator, or missing server-side authorization on `/api/admin/*`.
- Stored/reflected XSS, CSRF with meaningful impact, WebSocket Origin bypass, clickjacking.
- SQL injection, path traversal, arbitrary file read/write, unsafe avatar parsing, denial of service with practical impact.
- Session fixation, failure to revoke sessions after password reset/disable/delete, password hash disclosure.
- TLS/redirect/cookie misconfiguration in the provided production templates.

## Out of scope / known limitations

- The server can read messages by design; lack of end-to-end encryption is documented, not a vulnerability.
- Administrators can moderate messages and manage users by design. Reports about a legitimate administrator reading content are not security bugs.
- No SMTP-based password recovery or email verification is implemented.
- Rate limits are in-memory per process and are not a defense against a large distributed botnet.
- Missing security headers on third-party proxies or CDNs are the deployer's responsibility.
- Automated scanner output without a concrete exploitable finding and reproduction steps.
- Social engineering, physical access, compromised administrator/root credentials, or outdated operating system packages.

## Deployment hardening checklist

- Use the supplied systemd unit with its dedicated low-privilege user and capability bounding set.
- Never expose `http_only_test`/`http://` mode to the public internet.
- Use strong unique administrator and database host credentials; protect SSH keys and root.
- Protect `/root/.acme.sh`, `/etc/cloudchat/tls` and `/opt/cloudchat/config.json`.
- Restrict outbound/inbound firewall rules to what is required (80/443 and protected SSH).
- Keep backups encrypted or on trusted storage; test restore. A backup contains all messages and password hashes.
- Apply OS/Python security updates and upgrade CloudChat after reading `CHANGELOG.md`.
- Enable GitHub private vulnerability reporting, secret scanning and Dependabot alerts after publication (runtime has no third-party packages, but Actions supply chain still matters).
