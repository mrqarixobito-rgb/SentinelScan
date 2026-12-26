# Secure SDLC for SentinelScan

This is the process the project follows, and where the evidence for each step lives in the repository.
It is a small-team version of a secure software development life cycle: security is checked at every stage, not only at the end.

| Stage | What we do | Evidence in the repo |
|---|---|---|
| 1. Requirements | Security requirements are written first: each user sees only their own data, only the admin changes the AI key, admins must use MFA, secrets never sit in code, scans must not reach internal networks. | README "Features", `.env.example` |
| 2. Design | Threat model (below). Choices follow from it: server-side checks only, SSRF guard with DNS pinning, encrypted secrets, hashed passwords, per-user ownership on every query. | this file, `scans/security.py`, `core/crypto.py` |
| 3. Implementation | Django defaults for CSRF, XSS escaping and the ORM. Secrets only from environment variables. Code review with the pull request checklist. | `.github/pull_request_template.md`, `config/settings.py` |
| 4. Testing | Unit and integration tests (`python manage.py test`). SAST with Bandit. Dependency audit with pip-audit. Deploy-settings check with `manage.py check --deploy`. DAST with OWASP ZAP against the running site. | `*/tests.py`, `.github/workflows/ci.yml`, `.github/workflows/dast.yml` |
| 5. Deployment | Config comes from environment variables on the host. Debug is off, HTTPS and secure cookies are forced. The database is an external Postgres, so a redeploy does not wipe data. | `build.sh`, `Procfile`, README "Deploy" |
| 6. Maintenance | Dependabot opens weekly update pull requests. The scheduled ZAP scan runs every Monday. Admin can reset MFA and passwords without seeing secrets. | `.github/dependabot.yml`, panel "Reset MFA / Reset password" |

## Testing layers

| Layer | Tool | Runs | What it finds |
|---|---|---|---|
| Unit and integration | Django test framework | every push | logic bugs, broken access control, login and MFA flaws |
| SAST (static) | Bandit | every push | unsafe code patterns such as hard-coded secrets, `eval`, weak crypto |
| SCA (dependencies) | pip-audit, Dependabot | every push, weekly | known vulnerabilities in installed packages |
| Config check | `manage.py check --deploy` | every push | unsafe production settings |
| DAST (dynamic) | OWASP ZAP baseline | weekly and on demand | missing headers, cookie flags, information leaks on the live site |
| DAST (built in) | SentinelScan scanner | on demand, by users | 11 security-configuration checks mapped to OWASP Top 10:2025 |

Limits: the ZAP baseline scan is passive (it crawls and inspects responses, it does not attack), and the built-in scanner only checks
configuration. Neither finds SQL injection or business-logic flaws. A full active scan or a manual penetration test would be a separate,
planned step, and only against a system you own.

## Threat model (STRIDE, short)

| Threat | Example | Control |
|---|---|---|
| Spoofing | guessing or stealing a password | password hashing, lockout after 5 failures, MFA with replay protection, forced change of temporary passwords |
| Tampering | editing another user's scan | every query is filtered by owner, other users get 404 |
| Repudiation | an admin changes something and denies it | approvals record who decided and when; AI prompts are stored. Wider audit logging is a known gap |
| Information disclosure | reading the Gemini key or MFA secrets from the database | encrypted with a key derived from `DJANGO_SECRET_KEY`; passwords stored only as hashes |
| Denial of service | flooding scans or AI calls | per-user hourly limits kept in the database, scan timeouts |
| Elevation of privilege | a user opens the admin panel | `admin_required` returns 403, Django admin login is redirected to the app login |
| SSRF (via the scanner) | scanning `http://169.254.169.254` or `localhost` | only public IPs and ports 80 and 443, every redirect re-checked, resolved IPs pinned against DNS rebinding |

## Known risks we accept for now

- No alerting or central log review (OWASP A09).
- Pillow CVE-2026-137940 is reported by pip-audit. Pillow is only a ReportLab dependency, the app never opens uploaded images and never calls ImageMath, so it is not reachable. It is ignored in CI with a comment and must be removed from the ignore list once a fixed Pillow exists.
- Free hosting sleeps when idle, so the first request after a pause is slow.
- Rate-limit counters in the database are not perfectly atomic under heavy parallel load.

## Release checklist

1. Tests, Bandit, pip-audit and the deploy check are green.
2. No secrets in the diff.
3. `DJANGO_DEBUG=0`, a long `DJANGO_SECRET_KEY`, correct `DJANGO_ALLOWED_HOSTS`.
4. After deploy, run the DAST workflow once and read the report.
