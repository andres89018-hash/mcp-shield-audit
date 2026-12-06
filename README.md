# `mcp-shield-audit` (`mcpshield`)

Zero-dependency TypeScript/Node CLI that audits `mcp.json`, `claude_desktop_config.json`, and MCP tool manifests offline for **7 critical agent security risks**.

## 7 Risks Detected

| Rule | Severity | What It Catches |
|---|---|---|
| `TOOL_POISONING` | `CRITICAL` | Hidden prompt-injection / exfiltration directives in tool `description` |
| `HARDCODED_SECRET` | `CRITICAL` | Plaintext API keys/tokens in `env` or `headers` |
| `UNRESTRICTED_SHELL` | `CRITICAL` | Raw shell interpreters (`bash`, `sh`, `cmd`, `powershell`) or dangerous flags |
| `INSECURE_REMOTE_ENDPOINT` | `HIGH` | Plaintext `http://` remote URLs or unauthenticated remote MCP servers |
| `SENSITIVE_PATH_EXPOSED` | `HIGH` | References to `~/.ssh`, `.env`, `/etc`, `id_rsa`, `.aws` |
| `WILDCARD_PERMISSION` | `HIGH` | Wildcard `*` scopes/tools (`allow: ["*"]`, `tools: ["*"]`) |
| `MISSING_RATE_OR_TIMEOUT` | `MEDIUM` | Servers without `timeoutMs` or `rateLimit` / `maxCallsPerMinute` |

## Install & Usage

```sh
npm install
npm run build
npx tsc --noEmit

# Audit a vulnerable config (JSON + Markdown report + CI gate)
node dist/cli.js audit examples/vulnerable-mcp.json --json --report audit.md --fail-below 80

# Audit a hardened config (score 100/100)
node dist/cli.js audit examples/hardened-mcp.json
```

## Tests

```sh
npm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
