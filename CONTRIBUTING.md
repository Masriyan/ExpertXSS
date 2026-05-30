# Contributing to ExpertXSS

Thanks for your interest in improving **ExpertXSS**! 🎉
Contributions of all kinds are welcome — bug reports, features, docs, and tests.

By participating, you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

> ⚠️ **Ethics first:** ExpertXSS is an authorized-testing tool. Never test or demonstrate it against
> systems you don't own or lack written permission to test. Use the local test server described
> below for development.

---

## Ways to Contribute

- 🐛 **Report bugs** — open an [issue](https://github.com/Masriyan/ExpertXSS/issues) using the bug template.
- 💡 **Request features** — open a feature-request issue and describe the use case.
- 📝 **Improve docs** — fix typos, clarify usage, add examples.
- 🔧 **Submit code** — fix bugs or add features via pull request.

---

## Development Setup

```bash
git clone https://github.com/<your-username>/ExpertXSS.git
cd ExpertXSS
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python ExpertXSS.py --version
```

### Test safely against a local target

Create a throwaway vulnerable server **on localhost only** for development:

```python
# vuln_server.py  — FOR LOCAL TESTING ONLY
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        body = f"You searched: {q.get('q', [''])[0]}".encode()  # intentionally reflected raw
        self.send_response(200); self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

ThreadingHTTPServer(("127.0.0.1", 8099), H).serve_forever()
```

```bash
python vuln_server.py &
python ExpertXSS.py -u "http://127.0.0.1:8099/?q=test" --no-waf-check --max-payloads 6
```

You should see **High**-severity findings for the raw reflection.

---

## Pull Request Guidelines

1. **Branch** off `main`: `git checkout -b feat/short-description`.
2. **Keep PRs focused** — one logical change per PR is easier to review.
3. **Match the existing style** — standard library + the current dependencies; type hints and
   `dataclass`es where they fit; keep functions small and readable.
4. **Don't break the CLI** — preserve existing flags and defaults unless the change is intentional
   and documented in `CHANGELOG.md`.
5. **Verify it compiles & runs:**
   ```bash
   python -m py_compile ExpertXSS.py
   python ExpertXSS.py -u "http://127.0.0.1:8099/?q=test" --no-waf-check --max-payloads 6
   ```
6. **Update docs** — README/CHANGELOG/docs as needed for user-facing changes.
7. **Describe your change** in the PR: what, why, and how you tested it.

### Commit messages

Use clear, imperative messages, optionally with a [Conventional Commits](https://www.conventionalcommits.org/)
prefix:

```
feat: add SARIF report output
fix: strip query string on GET to prevent duplicate params
docs: expand DOM-scan explanation
```

---

## Code Style

- Python 3.8+ compatible.
- Prefer the standard library and the already-declared dependencies; discuss new dependencies in an
  issue first.
- Use the existing logging helpers (`log_info`, `log_ok`, `log_warn`, `log_err`, `log_verbose`,
  `log_debug`) rather than bare `print`.
- Keep network behavior polite by default (respect `--rate`, `--delay`, retries, and `robots.txt`).

---

## Reporting Security Issues

For vulnerabilities **in ExpertXSS itself**, please follow [SECURITY.md](SECURITY.md) instead of
opening a public issue.

Thank you for helping make ExpertXSS better! 🙏
