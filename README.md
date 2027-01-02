# `mcp-shield-audit` (`mcpshield` v2.2.0)

Zero-dependency TypeScript/Node CLI that **audits**, **auto-discovers**, and **auto-hardens** MCP server configurations (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.gemini/config/mcp_config.json`) and standalone MCP tool manifests offline across **11 critical agent security rules**.

## 12 Security Rules Detected (incl. `TOXIC_AGENT_FLOW` Lethal Trifecta)

| Rule | Severity | What It Catches |
|---|---|---|
| `TOOL_POISONING` | `CRITICAL` | Hidden prompt-injection or data-exfiltration directives in tool descriptions |
| `UNICODE_STEGANOGRAPHY` | `CRITICAL` | Invisible zero-width, BiDi override, or Unicode Tag steganography characters (`U+200B..U+E007F`) |
| `HARDCODED_SECRET` | `CRITICAL` | Plaintext API keys, Supabase tokens, or JWTs in `env`, `headers`, or CLI `args` |
| `UNRESTRICTED_SHELL` | `CRITICAL` | Raw shell interpreters (`bash`, `sh`, `cmd`, `powershell`) or dangerous execution flags |
| `INSECURE_TLS_BYPASS` | `CRITICAL` | Disabled TLS verification (`NODE_TLS_REJECT_UNAUTHORIZED=0`, `PYTHONHTTPSVERIFY=0`, `--insecure`, `-k`) |
| `INSECURE_REMOTE_ENDPOINT` | `HIGH` | Plaintext `http://` non-local URLs or unauthenticated remote `https://` MCP endpoints |
| `SENSITIVE_PATH_EXPOSED` | `HIGH` | Exposure of sensitive host paths (`~/.ssh`, `id_rsa`, `.env`, `/etc/passwd`, `.aws/credentials`) |
| `WILDCARD_PERMISSION` | `HIGH` | Wildcard `*` permission scopes or unrestricted tool allowlists (`allow: ["*"]`) |
| `UNPINNED_PACKAGE_EXEC` | `HIGH` | Unpinned `npx` / `uvx` / `pipx` / `bunx` remote package execution (supply-chain risk) |
| `TOOL_NAME_SHADOWING` | `HIGH` | Colliding tool names declared across two or more MCP servers |
| `MISSING_RATE_OR_TIMEOUT` | `MEDIUM` | Servers missing explicit `timeoutMs` or `maxCallsPerMinute` / `rateLimit` guardrails |

## Subcommands (`v2.2.0`)

```sh
npm install
npm run build

# 1) Audit a single MCP config or tool manifest (JSON + Markdown + SARIF 2.1.0 + CI gate)
node dist/cli.js audit examples/vulnerable-mcp.json --report audit.md --sarif audit.sarif --fail-below 85 --block-on-critical

# 2) Auto-discover & audit all installed MCP client configs on the machine (secrets auto-redacted)
node dist/cli.js discover --report local-mcp-posture.md

# 3) Auto-harden an MCP config (strips steganography, removes TLS bypass, extracts ${ENV_VAR} secrets, adds timeouts/rate-limits)
node dist/cli.js harden examples/vulnerable-mcp.json --out hardened.json --env-out .env.example
```

## Deterministic Test Suite

```sh
npm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).


## Rug-Pull Pinning (v2.2.0)

```bash
mcpshield lock mcp.json --out mcp-shield.lock.json
mcpshield verify-lock mcp.json --lock mcp-shield.lock.json   # exit 2 on drift
```

Detects: TOOL_DESCRIPTION_MUTATED, SERVER_COMMAND_MUTATED, UNAPPROVED_SERVER_ADDED, UNAPPROVED_TOOL_ADDED, PERMISSION_ESCALATED.
