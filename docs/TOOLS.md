# BrassKnuckle Tool Reference

This page describes the built-in tool palette exposed by BrassKnuckle Mk.VII - Trench.
These are the runtime tool ids the agents actually see.

Compatibility note: internal package names, config directories, and many tool contracts still use the upstream `numasec` name (`@numasec/*`, `.numasec`, `NUMASEC_*`). The operator-facing fork name is BrassKnuckle.

## File and code tools

- `read`, `write`, `edit`, `apply_patch`
- `glob`, `grep`, `code`
- `bash`

These are the base filesystem and search primitives. `bash` remains the escape hatch when you need to drive installed local binaries directly.

## Session and orchestration tools

- `task`
- `todo`
- `skill`
- `webfetch`
- `websearch`
- `codesearch`
- `question` when the current client allows operator prompts
- `plan` when experimental plan mode is enabled in the CLI

These tools keep long sessions usable: background work, planning, web fetch, web search, code search, and skill loading.

## Security primitives

- `http_request`
- `browser`
- `scanner`
- `crypto`
- `net`
- `vault`
- `interact`
- `methodology`
- `cve`
- `cloud_posture`
- `container_surface`
- `iac_triage`
- `binary_triage`
- `active_web_scan`
- `kali_inventory`

In practice, this is the cyber operator core.

`http_request` handles raw HTTP with auth, cookies, redirects, and replay.
`browser` is the Playwright-driven browser for navigation, interaction, and state inspection.
`scanner` covers surface mapping primitives such as crawl, dir fuzz, JavaScript analysis, port scan, service probe, and banner grabs.
`vault` provides one place for local credentials and profiles.
`kali_inventory` is a read-only Kali/Linux tool inventory. It checks known security tools on PATH and returns tool cards with category, risk, safe defaults, evidence to capture, and avoid notes. It does not execute scanners or touch targets. See [`KALI_TOOLING.md`](./KALI_TOOLING.md).
`cve` is a compatibility alias for CVE-style vulnerability lookups; prefer `knowledge` for new work so CVE/advisory, tradecraft, exploit-signal, and tool-doc context stay in one provenance-aware surface.

The adapter tools expose deeper vertical workflows without bundling every
security binary into BrassKnuckle:

- `cloud_posture` runs cloud posture checks through local adapters such as `prowler`
- `container_surface` triages container images through local adapters such as `trivy`
- `iac_triage` checks infrastructure-as-code through the local `checkov` adapter
- `binary_triage` gathers binary metadata and quick reverse-engineering signals from local utilities
- `active_web_scan` runs a bounded, template-driven scan against a single authorized target through the local `nuclei` adapter, in `quick` (CRITICAL/HIGH only) or `full` mode. Each match becomes a candidate finding linked to evidence and, where a CVE is present, is queued through the Cyber Knowledge Broker for enrichment. It is part of the `active-web-testing` vertical capability; `ffuf`, `httpx`, `gobuster`, and `sqlmap` adapters for that same capability are not implemented yet.
- `kali_inventory` is not an adapter. It is an orientation tool for installed capability and operator-safe command planning before using `bash`.

If an adapter is missing, the tool reports an unavailable or degraded state instead of pretending work was performed.

## Cyber workflow tools

- `doctor`
- `runbook`
- `play`
- `pwn_bootstrap`
- `workspace`
- `scope`
- `opsec`
- `identity`
- `evidence`
- `observation`
- `knowledge`
- `finding`
- `report`
- `autonomy`
- `share`
- `remediate`
- `appsec_probe`
- `analyze`

These tools turn the primitive palette into an operator workflow.

- `doctor` checks runtime, workspace, Cyber Knowledge Broker sources/cache, vault mode, and missing local tools
- `runbook` is the primary semantic capsule surface for operator workflows
- `play` is the lower-level primitive behind `runbook`
- `pwn_bootstrap` classifies a target and initializes a pentest operation
- `workspace` manages operation state, operation metadata, and current posture
- `scope` records and evaluates operation boundaries
- `opsec` inspects or changes the operation guard level
- `identity` tracks active personas, credentials, and test identities without exposing secrets
- `evidence` stores or references proof artifacts
- `observation` records evidence-backed signals that are not yet findings
- `knowledge` routes vulnerability intelligence, methodology, tradecraft, exploit signals, and installed tool docs through the Cyber Knowledge Broker with provenance, workspace cache, component/version matching, KEV/EPSS enrichment, and explicit applicability states
- `finding` manages candidate, verified, rejected, and stale finding state
- `report` builds deliverables and report output
- `autonomy` switches between permissioned and auto execution posture
- `share` builds a redacted handoff archive for the active operation
- `remediate` turns an observation into reviewable advice or patch scaffolding
- `appsec_probe` runs bounded, observed-surface AppSec probes without hardcoded lab paths
- `analyze` summarizes operation state and projected cyber signals

## A note on external binaries

BrassKnuckle does not bundle tools like `nmap`, `sqlmap`, `ffuf`, `nuclei`, `prowler`, `trivy`, `checkov`, `checksec`, or Burp.
It can still use them through `bash`. `/doctor` tells you broad readiness, while `kali_inventory` gives Kali-oriented tool cards and safer command-planning context.
