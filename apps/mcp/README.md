# @fiderail/mcp

[FideRail](https://fiderail.com) Model Context Protocol (MCP) server (`fiderail-mcp` stdio CLI exposing all 6 tools, and transport-agnostic JSON-RPC 2.0 dispatcher shared with Streamable HTTP `/mcp`, supporting protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05`). On the public remote `POST /mcp` endpoint, 5 stateless trust, pre-flight firewall, discovery, and x402 diagnostic tools are enabled while `guarded_x402_fetch` remains local-only for non-custodial security.

## Install

```bash
npm install @fiderail/mcp
```

## Quick Usage

Add the local `stdio` server to your MCP client configuration (keys and edge spend ledger stay 100% local):

```json
{
  "mcpServers": {
    "fiderail": {
      "command": "npx",
      "args": ["-y", "@fiderail/mcp"],
      "env": {
        "FIDERAIL_API_URL": "https://api.fiderail.com",
        "FIDERAIL_OUTAGE_POLICY": "fail-closed",
        "FIDERAIL_SPEND_LEDGER_PATH": "./edge-ledger.db",
        "FIDERAIL_HOST_MAX_SINGLE_USDC": "1.0",
        "FIDERAIL_HOST_MAX_DAILY_USDC": "10.0",
        "FIDERAIL_HOST_MIN_TRUST_SCORE": "40"
      }
    }
  }
}
```

Remote zero-install Streamable HTTP MCP (5 stateless tools) is also available at `https://api.fiderail.com/mcp`.

### CLI Utility Flags

```bash
npx -y @fiderail/mcp --version   # Print fiderail-mcp version
npx -y @fiderail/mcp --help      # Print stdio usage and FIDERAIL_* env vars
npx -y @fiderail/mcp --check     # Run a live read-only check against FIDERAIL_API_URL (/healthz + /v1/agents)
```

## Key Exports & Active Tools

- **Programmatic Exports**: `createMcpJsonRpcHandler`, `createMcpToolHandler`, `loadHostPolicyFromEnv`, `negotiateProtocolVersion`, `MCP_TOOLS`, `REMOTE_MCP_TOOLS`, `SERVER_INFO`, `PROTOCOL_VERSION`, `SUPPORTED_PROTOCOL_VERSIONS`
- **Local `stdio` MCP Tools (6)**: `check_agent_trust`, `preflight_payment_guard`, `list_audited_agents`, `discover_trusted_services`, `guarded_x402_fetch`, `diagnose_x402_endpoint`
- **Remote HTTP `/mcp` Tools (5)**: `check_agent_trust`, `preflight_payment_guard`, `list_audited_agents`, `discover_trusted_services`, `diagnose_x402_endpoint` (`guarded_x402_fetch` disabled remotely)

### Tool Parameters & Availability Summary

| Tool | Remote `/mcp` | Local `stdio` | Required Args | Key Optional Defaults & Constraints |
|---|---|---|---|---|
| `check_agent_trust` | Yes | Yes | `chain`, `address` | `chain`: `base`, `solana`, `arbitrum`, or `polygon` |
| `preflight_payment_guard` | Yes | Yes | `chain`, `counterparty`, `amountUsdc` | `spentTodayUsdc=0`, `maxSingleTxUsdc=1.0`, `maxDailyUsdc=10.0`, `minTrustScore=40` |
| `list_audited_agents` | Yes | Yes | None | `chain="all"`, `minScore=0`, `excludeFlagged=false`, `limit=15` (`1-100`) |
| `discover_trusted_services` | Yes | Yes | None | `query=""`, `chain="all"`, `excludeFlagged=true`, `limit=15` (`1-100`) |
| `diagnose_x402_endpoint` | Yes | Yes | `url` | `method="GET"` (`GET` or `POST`); `url <= 2048` chars; public `http(s)` via Worker proxy |
| `guarded_x402_fetch` | Disabled | Yes | `url` | `method="GET"`, `preferredChain="base"`, `maxSingleTxUsdc=1.0`, `maxDailyUsdc=10.0`, `minTrustScore=40` |

### Public Hosted `/mcp` Limits (`https://api.fiderail.com/mcp`)

- **Rate Limits**: `120 req/min/IP` general (`/mcp` + `/v1/*`); `6 req/min/IP` + global concurrency cap `4` shared between `diagnose_x402_endpoint` and `POST /v1/diagnose`; Cloudflare burst shield `30 req/10s/IP`.
- **Batch & Payload Caps**: max `5` JSON-RPC items per batch, max `1` `diagnose_x402_endpoint` call per batch (`-32600` if exceeded), max `64 KB` JSON body (`HTTP 413`).
- **Full Reference**: [MCP Tools, Usage & Rate Limits](https://fiderail.com/docs/mcp) (`docs/05-mcp-tools-and-limits.md`).

## Runtime Requirements

Requires **Node.js `>= 22.13.0`**.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
