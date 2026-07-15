# scanner/

**Confirmed dead code — recommended for removal.** `grep` for `from scanner` /
`import scanner` across the entire repo returns zero hits — nothing imports this
package. It's also excluded from `pyproject.toml`'s packaging `include` list (unlike
every other top-level package), suggesting it was already known to be out of scope.

Contents:
- `auth.py` — a standalone authentication helper (session login flow).
- `config.yaml` — **tracked in git with hardcoded test credentials**: `username: admin`,
  `password: password`, a target URL (`http://192.168.0.97:9090/login.php`, an internal
  IP unrelated to this project's actual targets), and a ZAP `api_key: changeme`. Low
  severity (looks like a local DVWA-style test fixture, not a live credential), but
  should not be committed to version control regardless.
- `cookies.json` — session cookie cache (already gitignored, see root `.gitignore`).

Superseded by nothing in particular — this looks like an early draft of session/auth
handling that was abandoned once `attack_surface/_zap.py` and the `server/*` MCP tool
servers took over that responsibility. Not deleted per explicit instruction to leave
files in place this pass, but safe to remove whenever that's approved. If removed,
also `git rm --cached scanner/config.yaml` (or rotate/scrub those test credentials from
history) since it's currently tracked.
