# packages/numasec

Core application package for BrassKnuckle Mk.VII - Trench.

The package is still named `numasec` internally for compatibility with the upstream codebase, imports, generated SDK paths, config, and storage. It contains the TUI, server, agents, tools, operations, evidence, replay, and cyber kernel integration.

Start at the root [README](../../README.md) for product docs and release notes.

Package-local commands:

```bash
bun test --timeout 30000
bun run build
bun run bench:cyber --domain appsec
bun run bench:cyber --domain pentest
```

From the repository root, use `bun run dev:terminal` for the fork's isolated development launcher.
