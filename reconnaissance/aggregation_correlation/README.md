# Aggregation & Correlation

← Back to [reconnaissance/](../README.md)

## Purpose

Every other recon domain produces a pile of raw data — subdomains from DNS, IPs and ports
from network scans, URLs from crawling, buckets from cloud recon, emails from OSINT. On
their own these are disconnected fragments. **Aggregation & correlation is the step that
turns them into a single, deduplicated, scope-validated, prioritized asset inventory** —
the one artifact the rest of this repo actually consumes.

This is also where recon becomes *useful* rather than just *voluminous*. A pentester
doesn't test 500 hosts equally; they merge everything into one map, throw out what's
out-of-scope, correlate signals (this host has an open admin panel *and* an old framework
version *and* appears in a breach), and rank targets so the limited, expensive testing
budget (ZAP scans, agentic exploitation) goes at the most promising assets first.

## Passive vs Active

Entirely **offline/passive** — this domain does no network activity of its own. It only
reads, merges, dedupes, scores, and diffs the outputs the other seven domains already
produced.

## Techniques

| Technique | What it is | Why it matters (purpose) | P/A | Typical tools/methods | Output produced | Feeds downstream |
|---|---|---|---|---|---|---|
| **Asset-inventory consolidation** | Merge all domains' outputs into one host-centric map | One deduped source of truth instead of scattered files | P | Join on host/IP; dedup | `asset_inventory.json` | The pipeline's input |
| **Scope validation** | Filter assets against in/out-of-scope rules | Prevents testing (and legal exposure on) out-of-scope hosts | P | Scope rules (regex/CIDR/allowlist) | Scoped asset set | Only in-scope hosts proceed |
| **Correlation** | Link related signals across domains per asset | Turns weak signals into strong, prioritizable leads | P | Join by host/IP/email | Enriched asset records | Prioritization |
| **Change detection** | Diff this run's inventory against prior runs | Catches newly appeared assets (new = untested = risky) | P | Inventory diffing | New/changed/removed lists | Re-scan triggers |
| **Risk prioritization** | Score assets by attractiveness/exposure | Focuses expensive scanning on the highest-value targets first | P | Weighted scoring heuristic | Ranked target list | Scan/exploit ordering |

## The asset inventory — the integration hook

This README defines the **canonical output of the whole reconnaissance module**: a single
`asset_inventory.json` that every recon domain contributes to and that the DAST pipeline
reads. It follows the existing `Output/<hostname>/` convention (see `main.py:29-41`),
writing under `Output/<hostname>/recon/`:

```
Output/<hostname>/recon/
├── asset_inventory.json                 # ← the consolidated, scored, scope-validated map
├── domain_dns/*.json                    # per-domain raw dumps (mirrors attack_surface/_storage.py)
├── network_infrastructure/*.json
├── web_application/*.json
├── content_discovery/*.json
├── email_people_osint/*.json
├── certificates_identity/*.json
└── cloud_thirdparty/*.json
```

**Proposed `asset_inventory.json` schema** (documented now; implemented later):

```jsonc
{
  "target": "example.com",
  "generated_at": "2026-07-15T00:00:00Z",     // scan/layout.py: utc_now_iso()
  "run_id": "20260715T000000Z_recon_<uuid>",   // scan/layout.py: build_run_id("recon")
  "scope": {
    "in":  ["*.example.com", "203.0.113.0/24"],
    "out": ["blog.example.com"]
  },
  "assets": [
    {
      "host": "staging.example.com",
      "ips": ["203.0.113.10"],
      "ports": [80, 443, 8443],
      "tech": ["nginx", "Spring Boot 2.1", "React"],
      "urls": ["https://staging.example.com/login", ".../actuator"],
      "in_scope": true,
      "source": ["ct_logs", "dns_brute"],       // provenance
      "confidence": 0.9,
      "risk_score": 0.82,                        // from prioritization
      "signals": ["old_framework", "admin_panel_exposed"]
    }
  ],
  "emails": ["a.dev@example.com"],
  "leaks": [{ "type": "aws_key", "source": "github", "ref": "..." }],
  "cloud_assets": [{ "type": "s3_bucket", "name": "example-backups", "access": "listable" }],
  "takeover_candidates": [{ "host": "old.example.com", "cname": "unclaimed.s3.amazonaws.com" }]
}
```

### How the pipeline consumes it (documented, not wired this pass)

A later pass adds a pre-step (conceptually "STEP −1") that:

1. Reads `Output/<hostname>/recon/asset_inventory.json`.
2. Iterates `assets[]` where `in_scope == true`, ordered by `risk_score`.
3. For each asset's `host`/`urls`, calls
   `attack_surface.extract_all_attack_surfaces(host)`
   (`attack_surface/orchestration.py:162`) and `zap.zap_scanner.ZAPScanner(host).run()`,
   then the agentic stage (`main_attack.py`).
4. Passes `cloud_assets`/metadata data into the agentic stage's memory so SSRF findings can
   be correlated to reachable cloud metadata endpoints.

`takeover_candidates`, `leaks`, and `cloud_assets` with confirmed exposure are **already
findings** and flow straight to the report (`report_html.py`) without needing a scan.

## Planned module layout (future code)

```
aggregation_correlation/
├── __init__.py
├── asset_inventory.py   # merge/dedup all recon domain outputs → asset_inventory.json
├── scope_filter.py      # in/out-of-scope validation (regex/CIDR/allowlist)
├── correlate.py         # cross-domain signal linking per asset
├── change_detection.py  # diff against previous runs
└── prioritize.py        # risk_score heuristic
```

**Reuse from the repo:** `scan/layout.py` already provides `utc_now_iso`, `build_run_id`,
`slugify`, `target_folder_from_url`, and `write_json_atomic` — the inventory writer should
use these rather than re-implementing timestamp/run-id/atomic-write logic. This mirrors how
`attack_surface/_storage.py` writes per-surface JSON files today.

## Legal & scope caution

This domain performs no network activity, but it is where **scope enforcement lives** — a
bug here (a too-broad in-scope regex, a missed out-of-scope entry) could cause every
downstream *active* stage to hit hosts it shouldn't. Treat `scope_filter.py` as
security-critical: fail closed (exclude when uncertain), and require an explicit scope
definition rather than defaulting to "everything discovered."

## Related

- Consumes the outputs of **all seven other recon domains**.
- [domain_dns/](../domain_dns/README.md), [certificates_identity/](../certificates_identity/README.md)
  — the two biggest host sources that get deduped here.
- Feeds the existing pipeline: `attack_surface/` → `zap.ZAPScanner` → `main_attack.py` →
  `report_html.py`. See the top-level [reconnaissance/README.md](../README.md#5-how-this-plugs-into-this-repo-the-integration-hook).
