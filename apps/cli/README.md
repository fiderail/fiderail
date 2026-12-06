# @fiderail/cli

One-line, 100% non-custodial CLI for configuring FideRail MCP & anti-drain firewall skills across AI IDEs and agents (**Claude Code**, **Cursor**, **Windsurf**, **Codex**, **OpenClaw**), scaffolding seller `x402#2299` `onBeforeSettle` middleware, and querying FideRail Cloud (`https://api.fiderail.com`) from the terminal.

- **Zero third-party runtime dependencies** (Node.js `>= 22.13.0`, built on `@fiderail/spec` + `@fiderail/core`)
- **Zero custody**: never reads, generates, stores, or asks for wallet private keys or seed phrases
- **Safe & idempotent**: automatically backs up modified files (`.fiderail.bak.<timestamp>`) and preserves existing `mcpServers` entries and unrelated TOML tables

## Quick Usage

```bash
# Auto-detect installed AI IDEs & configure remote Streamable HTTP MCP + SKILL.md
npx -y @fiderail/cli install

# Target all supported IDEs (Claude Code, Cursor, Windsurf, Codex, OpenClaw) with local stdio MCP + SQLite WAL host caps
npx -y @fiderail/cli install --target all --mode stdio

# Preview exact file edits without writing anything
npx -y @fiderail/cli install --target all --dry-run --json

# Scaffold non-custodial x402 seller buyer-screening middleware (TS or Python)
npx -y @fiderail/cli seller-init --lang ts --chain base

# Live terminal checks & pre-flight queries
npx -y @fiderail/cli check
npx -y @fiderail/cli trust base 0x7284d41b5b852f2bd4c99bdf95043d84452d299c
npx -y @fiderail/cli preflight base 0x7284d41b5b852f2bd4c99bdf95043d84452d299c 0.05
npx -y @fiderail/cli services --chain base --limit 5
npx -y @fiderail/cli diagnose https://x402.clashofcoins.com/x402/cheap-health
```

The identical CLI experience is also shipped in the zero-dependency Python package via `pipx run fiderail install` / `fiderail install`.

## Links

- Portal & Live Grader: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
