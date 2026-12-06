# Demo 04 · Claude Code & Cursor MCP Integration Kit

Connect any MCP-compatible AI coding agent (Claude Code, Cursor, Windsurf, Codex, OpenClaw, Cline) to FideRail in under 1 minute with **zero local database**:

### One-Line CLI Auto-Setup (Recommended)
```bash
# Node.js (>= 22.13.0)
npx -y @fiderail/cli install

# Or zero-dependency Python (>= 3.9)
pipx run fiderail install
```
Pass `--target claude|cursor|windsurf|codex|openclaw|all` or `--mode stdio` to customize targets and transport.

### Manual Option A · Zero-Install Remote Streamable HTTP MCP
Point your MCP client to `https://api.fiderail.com/mcp`:
- Generic Streamable HTTP config: [`remote-streamable-http-mcp.json`](./remote-streamable-http-mcp.json)
- Cursor `.cursor/mcp.json`: [`cursor-mcp.json`](./cursor-mcp.json)

### Option B · Local `stdio` MCP with Immutable Host Policy Clamps & Edge SQLite Ledger
Use [`claude-code-mcp.json`](./claude-code-mcp.json) to enforce hard host-side spending caps (`FIDERAIL_HOST_MAX_SINGLE_USDC`, `FIDERAIL_HOST_MAX_DAILY_USDC`, `FIDERAIL_HOST_BLOCK_LOOPS`) and a local concurrent SQLite WAL ledger while fetching live trust intelligence from `https://api.fiderail.com`.

### Agent Skill
Copy [`SKILL.md`](./SKILL.md) into your agent's `.agents/skills/fiderail-payment-firewall/` directory so the agent automatically screens counterparties before paying.
