"""OWASP Top 10:2025 reference data and how SentinelScan covers each category.

The in-app scanner is a lightweight DAST: it sends real HTTP requests to a running site and judges the responses.
It only sees configuration (headers, cookies, HTTPS, TLS). The rest of the categories are covered by the development
pipeline (tests, Bandit, pip-audit, OWASP ZAP) or need manual review. The page says so honestly.
"""
from .checks import CHECKS

# status: "scanner" = checked by the in-app scanner, "pipeline" = covered in CI, "manual" = needs human review
TOP10 = [
    ("A01", "Broken Access Control", "Users acting outside their permissions. Includes server-side request forgery (SSRF).",
     "pipeline", "Own tests: every user sees only their own data, admin pages return 403 for others. Scanner target checks block private addresses (SSRF)."),
    ("A02", "Security Misconfiguration", "Missing security headers, unsafe defaults, verbose errors.",
     "scanner", "Scanner checks 9 headers and cookie settings. ZAP baseline in CI adds more passive checks."),
    ("A03", "Software Supply Chain Failures", "Vulnerable, outdated or tampered dependencies and build systems.",
     "pipeline", "pip-audit and Dependabot watch the packages in requirements.txt."),
    ("A04", "Cryptographic Failures", "Missing or weak encryption in transit or at rest.",
     "scanner", "Scanner checks HTTPS redirect and legacy TLS. The app hashes passwords and encrypts the API key and MFA secrets."),
    ("A05", "Injection", "Untrusted input run as code or queries (SQL, XSS, commands).",
     "pipeline", "Django ORM and template escaping, Bandit static analysis, CSP. ZAP baseline is passive, so a full active scan is a separate, manual step."),
    ("A06", "Insecure Design", "Missing security thinking before the code is written.",
     "manual", "Threat model and security requirements in docs/SDLC.md. Needs human review."),
    ("A07", "Authentication Failures", "Weak login, session or password handling.",
     "pipeline", "Own tests cover password hashing, MFA, lockout, replay protection and forced password change."),
    ("A08", "Software or Data Integrity Failures", "Trusting code or data without verifying it.",
     "pipeline", "Version ranges in requirements.txt, CI on every push, Bandit checks for unsafe deserialisation."),
    ("A09", "Logging & Alerting Failures", "Attacks go unnoticed because nothing is logged or alerted.",
     "manual", "AI prompts and scans are stored, but there is no alerting yet. This is a known gap."),
    ("A10", "Mishandling of Exceptional Conditions", "Errors handled badly, failing open or leaking details.",
     "pipeline", "Own tests for blocked scan targets and failed AI calls. Bandit flags empty except blocks. DEBUG is off in production."),
]
STATUS_LABEL = {"scanner": "Checked by the scanner", "pipeline": "Covered in the pipeline", "manual": "Needs manual review"}


def coverage():
    """Rows for the coverage page, with the scanner checks that belong to each category."""
    out = []
    for code, name, what, status, how in TOP10:
        out.append({"code": code, "name": name, "what": what, "status": status, "label": STATUS_LABEL[status], "how": how,
                    "checks": [c for c in CHECKS if c.owasp == code]})
    return out


def by_category(findings):
    """Open findings grouped by OWASP category: [{code, name, count}] for categories that have at least one."""
    names = {code: name for code, name, *_ in TOP10}
    counts = {}
    for f in findings:
        if f.failed and f.meta.owasp:
            counts[f.meta.owasp] = counts.get(f.meta.owasp, 0) + 1
    return [{"code": c, "name": names[c], "count": n} for c, n in sorted(counts.items())]
