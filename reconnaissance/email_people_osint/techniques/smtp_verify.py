## smtp_verify.py — technique #8: SMTP address verification (ACTIVE, double-gated)
#
# The ONE active technique in this domain. It confirms which candidate addresses (the
# generated ones from email_pattern + any observed) actually exist, by talking to the
# target's own mail server: MAIL FROM then RCPT TO, reading the 250 (accepted) vs 550
# (no such user) reply — without ever sending a message (RSET/QUIT before DATA).
#
# This constitutes account enumeration against the target's mail server, so it is
# DOUBLE-gated:
#   1. PASSIVE=False — the orchestrator skips it entirely under --only-passive.
#   2. Even when active, it does nothing unless RECON_ALLOW_SMTP_VERIFY is explicitly set
#      (same opt-in pattern cloud_thirdparty's write-test uses). Off by default.
# It also scope-guards the MX host: the target's own mail server is in scope by
# construction, but a target can point MX at a third party (Google/Microsoft), and probing
# THEIR servers for account enumeration is neither in scope nor reliable — so we skip when
# the resolved MX isn't within the engagement's scope.

from __future__ import annotations

import smtplib
import socket
from typing import Any, Dict, List, Tuple

from ..._config import RECON_ALLOW_SMTP_VERIFY, RECON_DNS_TIMEOUT, log
from ..context import PeopleReconContext
from ..models import Finding

NAME = "smtp_verify"
PASSIVE = False
DEPENDS_ON = ["email_pattern", "employee_enum"]
TOOLS = ["smtp_user_enum"]

# Never probe more than this many addresses — SMTP enumeration is slow and noisy, and a
# runaway generated list could hammer a mail server. A representative sample proves
# whether enumeration is possible, which is the finding.
_MAX_PROBE = 25
_PROBE_FROM = "recon-probe@example.com"


def _resolve_mx(domain: str) -> List[str]:
    """Best-effort MX resolution without a hard dnspython dependency: try dnspython if
    present, else fall back to the domain's A record (many small orgs run mail on the
    apex). Returns an ordered host list."""
    try:
        import dns.resolver  # type: ignore
        answers = dns.resolver.resolve(domain, "MX", lifetime=RECON_DNS_TIMEOUT)
        return [str(r.exchange).rstrip(".") for r in sorted(answers, key=lambda r: r.preference)]
    except Exception:
        # Fallback: does the apex resolve at all? If so, try it as the mail host.
        try:
            socket.gethostbyname(domain)
            return [domain]
        except OSError:
            return []


def _probe(mx_host: str, addresses: List[str], timeout: float) -> Tuple[List[str], List[str], str]:
    """Returns (valid, unknown, note). 'unknown' = server accepted-all or was ambiguous
    (catch-all), which means enumeration ISN'T possible here — an important distinction."""
    valid, accepted = [], 0
    try:
        server = smtplib.SMTP(mx_host, 25, timeout=timeout)
    except (socket.error, smtplib.SMTPException) as e:
        return [], addresses, f"could not connect to MX {mx_host}: {e}"
    try:
        server.ehlo_or_helo_if_needed()
        server.mail(_PROBE_FROM)
        for addr in addresses:
            try:
                code, _ = server.rcpt(addr)
            except smtplib.SMTPServerDisconnected:
                return valid, [], f"MX {mx_host} disconnected mid-probe (rate-limited?)"
            if code in (250, 251):
                valid.append(addr)
                accepted += 1
        server.rset()
    finally:
        try:
            server.quit()
        except Exception:
            pass
    # If the server accepted EVERY address it's a catch-all — the 'valid' list is
    # meaningless, so report it as a catch-all rather than a huge false-positive set.
    if accepted == len(addresses) and len(addresses) > 1:
        return [], [], f"MX {mx_host} is a catch-all (accepted all {accepted}) — enumeration not possible"
    return valid, [], ""


def run(ctx: PeopleReconContext) -> Dict[str, Any]:
    if not RECON_ALLOW_SMTP_VERIFY:
        return {
            "technique": NAME,
            "backend": "skipped",
            "note": "SMTP verification is active account-enumeration; disabled by default. "
                    "Set RECON_ALLOW_SMTP_VERIFY=true to enable, and only within scope.",
        }

    candidates = ctx.get_emails(domain_only=True)[:_MAX_PROBE]
    if not candidates:
        return {"technique": NAME, "backend": "smtp", "note": "no candidate addresses to verify"}

    mx_hosts = _resolve_mx(ctx.domain)
    if not mx_hosts:
        return {"technique": NAME, "backend": "smtp", "note": f"no MX/A record resolved for {ctx.domain}"}

    mx = mx_hosts[0]
    if not ctx.scope.guard(mx):
        return {
            "technique": NAME, "backend": "smtp",
            "note": f"MX {mx} is out of scope (third-party mail provider?) — not probed",
        }

    valid, _, note = _probe(mx, candidates, timeout=ctx.timeout)
    ctx.record_request()

    for addr in valid:
        # Promote a verified generated guess to a real, confirmed address.
        ctx.add_email(addr, source="smtp_verified", generated=False)

    if valid:
        ctx.add_finding(Finding(
            technique=NAME,
            title="Mail server permits SMTP address enumeration",
            severity="medium",
            evidence=f"{len(valid)} of {len(candidates)} probed addresses confirmed via RCPT on {mx}",
            detail={"mx": mx, "verified": valid},
        ))

    return {
        "technique": NAME,
        "backend": "smtp",
        "mx": mx,
        "probed": len(candidates),
        "verified": valid,
        "verified_count": len(valid),
        "note": note,
    }
