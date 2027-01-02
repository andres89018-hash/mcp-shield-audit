# mcpshield (`mcp-shield-audit` v2.2.0)

**Agent Skill + Escáner Determinista de Seguridad MCP (`Claude Code · Codex · Antigravity · Cursor · GitHub Actions` · Node 20+ · 0 Dependencias)**

ES: Audita, descubre, fija con lockfile SHA-256 anti Rug Pull y endurece configuraciones MCP localmente, sin enviar secretos a la nube.
EN: Offline skill and CLI to discover, audit, lock and harden MCP configs.

## Instalación como Skill (1 comando)

```sh
git clone https://github.com/andres89018-hash/mcp-shield-audit
node mcp-shield-audit/run.mjs discover
```

`dist/` viene precompilado y no hay dependencias de runtime, así que funciona justo después de `git clone`, sin `npm install`. Copia `skills/mcpshield/` (o `.agents/skills/mcpshield/`) a tu carpeta de skills. Plugin de Claude Code: `.claude-plugin/plugin.json`. Regla de Cursor: `.cursor/rules/mcpshield.mdc`.

Prompts de ejemplo: "Audita mis servidores MCP", "Descubre y revisa mis configs MCP antes de confiar en este servidor", "Fija mi mcp.json con lockfile y avísame si cambia", "Endurece este mcp.json".

## Comandos

```sh
node run.mjs discover --json
node run.mjs audit mcp.json --fail-below 85 --block-on-critical
node run.mjs lock mcp.json --out mcp-shield.lock.json
node run.mjs verify-lock mcp.json --lock mcp-shield.lock.json   # exit 2 si hay deriva
node run.mjs harden mcp.json --out hardened.json --env-out .env.example
```

## Alcance y Veracidad Técnica

**Qué audita y blinda con exactitud determinista**
- Inspección estática offline de 12 vectores: `TOOL_POISONING`, esteganografía Unicode (`U+200B..U+E007F`), `HARDCODED_SECRET`, `UNRESTRICTED_SHELL`, TLS bypass, `INSECURE_REMOTE_ENDPOINT`, `SENSITIVE_PATH_EXPOSED`, `WILDCARD_PERMISSION`, `UNPINNED_PACKAGE_EXEC`, `TOOL_NAME_SHADOWING`, `MISSING_RATE_OR_TIMEOUT` y Lethal Trifecta (`TOXIC_AGENT_FLOW`).
- Detección criptográfica SHA-256 de mutaciones *Rug Pull* en esquemas: `TOOL_DESCRIPTION_MUTATED`, `SERVER_COMMAND_MUTATED`, `UNAPPROVED_SERVER_ADDED`, `UNAPPROVED_TOOL_ADDED`, `PERMISSION_ESCALATED`.

**Límites honestos**
- No ejecuta los servidores ni observa su comportamiento en runtime.
- No reemplaza sandboxing de kernel/contenedores en tiempo de ejecución.

## Tests

```sh
npm run build && npm test
```

## License

Apache License 2.0. See [LICENSE](LICENSE).
