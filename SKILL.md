---
name: mcpshield
description: "ES: Audita, descubre, fija con lockfile SHA-256 anti-Rug-Pull y endurece configuraciones MCP locales (Claude, Cursor, VS Code, Windsurf, Antigravity) contra 12 riesgos críticos sin enviar secretos a la nube. EN: Offline MCP security skill to discover, audit (12 rules incl. Unicode steganography & Lethal Trifecta), SHA-256 lock against Rug Pulls, and auto-harden MCP configs."
---

# mcpshield

Deterministic, offline, zero-dependency MCP security engine. `<SKILL_DIR>` is the folder containing this file's `run.mjs`.

## Agent Workflow

Before trusting any new MCP server or editing an MCP config:

1. Discover all local MCP configs: `node "<SKILL_DIR>/run.mjs" discover --json`
2. Audit a file: `node "<SKILL_DIR>/run.mjs" audit <file> --json --block-on-critical`
3. Pin it: `node "<SKILL_DIR>/run.mjs" lock <file> --out mcp-shield.lock.json`
4. Detect Rug Pulls later: `node "<SKILL_DIR>/run.mjs" verify-lock <file> --lock mcp-shield.lock.json` (exit 2 on drift)
5. Harden: `node "<SKILL_DIR>/run.mjs" harden <file> --out hardened.json --env-out .env.example`

Report findings by severity. Never print secrets. Do not enable a server with CRITICAL findings until hardened and re-audited. Exit code 2 means the gate failed.

## Limits

Static offline inspection only. It does not replace runtime sandboxing.
