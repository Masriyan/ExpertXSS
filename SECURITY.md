# Security Policy

ExpertXSS is an offensive-security tool intended **only** for authorized testing.
This document covers two distinct things:

1. **Responsible use** of the tool, and
2. **How to report a vulnerability _in ExpertXSS itself_.**

---

## 1. Responsible Use

- Use ExpertXSS **only** on systems you **own** or have **explicit, written permission** to test
  (e.g. a signed engagement, a bug-bounty program scope, or your own lab).
- Respect `robots.txt`, scope boundaries, and rate limits. Use `--rate` and `--delay` to avoid
  disrupting production services.
- Do **not** use ExpertXSS for unauthorized access, denial of service, or any unlawful activity.
- All findings are **heuristic** — verify manually before acting on or reporting them.

Misuse of this tool is your responsibility. See the [Disclaimer](README.md#-disclaimer).

---

## 2. Supported Versions

Security fixes are applied to the latest minor release. Older versions are not maintained.

| Version | Supported          |
| ------- | ------------------ |
| 4.0.x   | :white_check_mark: |
| 3.5.x   | :warning: critical fixes only |
| < 3.5   | :x:                |

---

## 3. Reporting a Vulnerability

If you discover a security issue **in ExpertXSS's own code** (for example, a path-traversal in
report writing, a dependency vulnerability, or unsafe handling of attacker-controlled responses),
please report it privately.

**Preferred:** Use GitHub's [private vulnerability reporting](https://github.com/Masriyan/ExpertXSS/security/advisories/new)
(Security → *Report a vulnerability*).

**Alternative:** Email the maintainer at `riyan.pratama@outlook.co.id`.
> 🔧 _Maintainer: replace the placeholder above with a real contact address before publishing._

Please include:

- A clear description and the affected version/commit.
- Steps to reproduce (a minimal proof of concept is ideal).
- The potential impact, and any suggested remediation.

### What to expect

| Stage              | Target time         |
|--------------------|---------------------|
| Acknowledgement    | within **72 hours** |
| Initial assessment | within **7 days**   |
| Fix or mitigation  | depends on severity |

Please **do not** open a public issue for security reports, and allow a reasonable time for a fix
before any public disclosure. We will credit reporters who wish to be acknowledged.

---

## 4. Out of Scope

- Vulnerabilities you find **on third-party websites _using_ ExpertXSS** — report those to the
  affected site/program, not here.
- Findings produced by ExpertXSS against your own targets — those are scan results, not tool bugs.
