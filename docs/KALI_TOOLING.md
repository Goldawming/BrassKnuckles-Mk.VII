# Kali Tooling

BrassKnuckle Mk.VII - Trench is moving toward a Kali-first operator workflow.

That does not mean bundling Kali, replacing Burp, or hiding raw tools behind a fake
"autopentest" layer. The product shape is:

```text
operator intent -> local tool inventory -> tool card -> command/tool use -> evidence -> findings/report
```

## Current Surface

The first implemented piece is `kali_inventory`.

`kali_inventory` is read-only. It checks known Kali/Linux security tools on `PATH` and
returns static tool cards. It does not scan a target, run a scanner, mutate the host,
or enforce scope.

Supported actions:

- `summary` - installed/missing counts by category
- `list` - known tools, optionally filtered by category and present/missing state
- `card` - one or more tool cards with category, risk, safe defaults, evidence, and avoid notes

Example cards include:

- `nmap`
- `masscan`
- `httpx`
- `ffuf`
- `gobuster`
- `nuclei`
- `sqlmap`
- `msfconsole`
- `searchsploit`
- `john`
- `hashcat`
- `hydra`
- `tshark`
- `tcpdump`
- `trivy`
- `checkov`

## What Tool Cards Are For

Tool cards help the model stop guessing from memory.

Each card gives:

- category
- risk level
- intended use
- safer starting flags/defaults
- evidence to capture
- behaviors to avoid
- short notes when the tool has special handling concerns

The agent prompts tell `security`, `pentest`, and `hacking` to use `kali_inventory`
before assuming a tool is installed or before relying on memory for flags, evidence, or
risk.

## What This Is Not Yet

The current Kali layer intentionally does not implement:

- wrappers/adapters for every Kali tool
- new scope enforcement
- MITM/phishing workflows
- autonomous exploitation chains
- stealth, evasion, persistence, or credential theft support

Those require separate product decisions, tests, and guardrails. For now, the useful
step is making the agent aware of local capability and better at planning commands that
produce evidence.

## Next Useful Work

Good next increments:

1. Add more cards for tools already common in the operator's Kali image.
2. Add local `--help`/manpage capture into the knowledge service.
3. Teach reports to mention which local tool and version produced evidence.
4. Add optional parsers for common outputs while preserving raw evidence.
5. Add tests that missing tools degrade clearly and never pretend success.

Wrappers can come later, after the inventory and evidence model are boringly reliable.
