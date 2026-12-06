# FideRail — Local-First Non-Custodial Payment Control Plane & Reliability Infrastructure for AI Agents

> **Release**: `v2.4.4` | **License**: [`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE) · [`TRADEMARK.md`](./TRADEMARK.md)  
> **Live Portal & Grader**: [https://fiderail.com](https://fiderail.com)  
> **REST API & Streamable HTTP MCP**: [https://api.fiderail.com](https://api.fiderail.com)  
> **Source Repositories**: **GitHub (Primary)** [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail) · **GitLab (Mirror)** [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)  
> **Machine Specs**: [`/.well-known/openapi.json`](https://api.fiderail.com/.well-known/openapi.json) · [`/.well-known/fiderail-manifest.json`](https://api.fiderail.com/.well-known/fiderail-manifest.json) · [`/.well-known/fiderail-keys.json`](https://api.fiderail.com/.well-known/fiderail-keys.json) · [`/llms.txt`](https://fiderail.com/llms.txt) · [`/reports/1m-audit`](https://fiderail.com/reports/1m-audit)  
> **Contacts**: `founder@fiderail.com` · `security@fiderail.com`

**FideRail** (from Latin *fides* "trust" + *rail* "payment rail") is a **local-first, 100% non-custodial AI Agent payment guardrail & reliability infrastructure** (`@fiderail/guard` / `pip install fiderail`) protecting autonomous wallets against runaway spend, prompt-injected limit overrides, 5xx retry drains, and duplicate charges — paired with the **FideRail Cloud** 4-chain anti-sybil trust radar (`api.fiderail.com`) and Ed25519-signed Merkle `stateRoot` commitments.

FideRail is a **permissionless, technically neutral reliability layer**: it focuses strictly on payment execution safety and counterparty technical reliability (not KYC, AML, or legal compliance adjudication).

---

## Open-Core Model & Constitutional Boundaries

FideRail enforces a clean **Open-Core split**:
- **Open-Source Edge Layer (`Apache-2.0`)**: Deterministic client execution guardrails, protocol specs, SDKs & CLI (`@fiderail/spec`, `@fiderail/zk-types`, `@fiderail/core`, `@fiderail/guard`, `@fiderail/seller`, `@fiderail/mcp`, `@fiderail/cli`, and Python `fiderail`), and offline cryptographic verifiers are 100% open-source. Any individual, enterprise, or AI agent can integrate and modify them with zero licensing friction.
- **Proprietary Cloud Intelligence Plane (`api.fiderail.com`)**: The 4-chain indexer, endpoint grader, and anti-sybil risk engine run closed-source in FideRail Cloud so adversarial agents cannot use white-box scoring weights to game the trust graph, while every published snapshot remains cryptographically committed via Ed25519-signed Merkle `stateRoot` proofs (`/.well-known/fiderail-keys.json`).

Six fixed boundaries are enforced in [`spec/fiderail.manifest.json`](./spec/fiderail.manifest.json) and [`docs/01-scope-and-boundaries.md`](./docs/01-scope-and-boundaries.md):

1. **Zero Custody**: Never holds private keys, session keys, or user funds; never operates a custodial facilitator, lending book, or underwriting pool; never charges a percentage take rate on agent payments.
2. **Zero Token**: Never issues a platform or governance token; all pricing and settlement rely strictly on fiat-pegged stablecoins.
3. **Zero Human Arbitration**: Maintainers never act as subjective dispute arbitrators or manually override scores; enforcement is strictly deterministic or cryptographically verified.
4. **Cryptographic Verifiability**: RFC 8785 JCS canonical encoding, Ed25519-signed attenuated capability mandates, salted delivery receipts (`fiderail-sar-v2`), and Ed25519-signed Merkle `stateRoot` commitments verifiable offline via `/.well-known/fiderail-keys.json`.
5. **Code Is Law**: 100% Apache-2.0 open-source deterministic policy guards and protocol contracts, proprietary cloud anti-sybil intelligence, and tamper-evident cryptographically signed outputs bound to versioned `modelHash`.
6. **Locked 4 Chains x 2 Stablecoins Boundary**: Fixed at **Base** (`USDC`, `EURC`), **Solana** (`USDC`, `USDT`), **Arbitrum** (`USDC`, `USDT0` — allowlisted x402), and **Polygon** (`USDC`, `USDT` — allowlisted x402).

---

## Capabilities in `v2.4.4`

- **Local-First Edge Guardrails & Attenuated Delegation (`packages/guard`, `packages/core`, `sdks/python`, `apps/mcp`, `apps/cli`)**:
  - One-line dual-ecosystem setup & diagnostics CLI (`npx -y @fiderail/cli install` and `pipx run fiderail install`) configuring Claude Code, Cursor, Windsurf, Codex, and OpenClaw MCP + `SKILL.md` with automatic backups, non-custodial `seller-init`, and live `check` / `trust` / `preflight` / `services` / `diagnose` commands.
  - Concurrent SQLite WAL atomic budget holds (`BEGIN IMMEDIATE` two-phase reservations) plus async `SpendLedger` / `ExternalTrustCache` interfaces (and Python `SpendLedgerProtocol` / `ExternalTrustCacheProtocol`) for distributed Redis Lua / PostgreSQL locks, immutable `clampPolicy` host guardrails, 60s idempotency, HTTP 5xx circuit breakers, transient disconnect proof recovery, and Quote-to-Pay cryptographic digest binding (`computeQuoteDigest`).
  - Offline Ed25519 Attenuated Capability Mandates (`SPECIFIED` / `BOUNDED`, hierarchical monotonic narrowing, lifecycle revocation, auto-revoke on task completion), accidental-leakage plaintext secret/PII scrubbing (`scanOutboundSecrets`), salted `fiderail-sar-v2` L2 delivery receipts, and dual-mode MCP (`stdio` + Streamable HTTP `POST /mcp` supporting `2025-06-18` / `2025-03-26` / `2024-11-05`).
  - Runtime-agnostic pure core (`@fiderail/spec`, `@fiderail/zk-types`, `@fiderail/core` — zero Node deps), `RemoteTrustClient` with TTL cache and outage fallback (`fail-closed` / `fail-open-micro`), protocol adapters (`x402`, `mcp-pay`, `a2a`, `session-key`), and seller `x402#2299` `onBeforeSettle` hook (`@fiderail/seller`).
- **Cryptographic Verifiability & Cloud Anti-Sybil Trust Radar (`api.fiderail.com`)**:
  - Evaluates counterparties across `trust-v3` (time-decayed cross-ecosystem payer diversity with internal funding/gas clustering `metrics.logicalPayers`, organic volume persistence, dual HHI dispersion with optional buyer-anchored `trustedSeeds` / `personalizedTrust`, multi-hop wash-trading cycle detection, isolated farm detection, endpoint `payToStability` drift/cross-region alerting, `L2_ACTIVE_CANARY_VERIFIED` fulfillment checks, and anomaly drift) — issuing `0–100` scores, independent `confidence`, `dataCoverage`, isolated `ASSOCIATED_CREDIT`, delta history (`GET /v1/history/{chain}/{address}`), and offline Merkle inclusion proofs (`hashTrustProfileLeaf`, `hashMerkleLeaf`, `verifyMerkleInclusionProof`).
  - Ed25519 signing of per-epoch Merkle `stateRoot` commitments across all 4 chains + public key discovery at `GET /.well-known/fiderail-keys.json` (`keyId`, SPKI PEM, base64url DER) and machine SSOT at `GET /.well-known/fiderail-manifest.json`.
  - Free x402 Endpoint Grader (`POST /v1/diagnose`), Open Bazaar discovery (`GET /v1/services`), and stratified audit report (`GET /reports/1m-audit`).

---

## Quickstart

Requires **Node.js `>= 22.13.0`** (and **Python `>= 3.9`** for the Python SDK & CLI).

### One-Line AI IDE & Agent CLI Setup (Zero Custody)

```bash
# Auto-detect Claude Code, Cursor, Windsurf, Codex & OpenClaw -> install Remote MCP + SKILL.md
npx -y @fiderail/cli install
# Or via Python (zero dependencies):
pipx run fiderail install

# Verify live connectivity & remote MCP endpoint health
npx -y @fiderail/cli check
npx -y @fiderail/mcp --check
```

Use `--target all --mode stdio` for local SQLite WAL host-clamped MCP, `--dry-run --json` to preview edits, or `seller-init` to scaffold non-custodial `x402#2299` buyer screening.

### SDK Quick-Install (Local Edge Guard + FideRail Cloud)

```bash
# TypeScript / Node.js Local Edge Guard SDK (re-exports @fiderail/core primitives)
npm install @fiderail/guard

# Zero-Dependency Python SDK & CLI (>= 3.9)
pip install fiderail
```

**Public Package Registries**: npm ([`@fiderail/cli`](https://www.npmjs.com/package/@fiderail/cli) · [`@fiderail/guard`](https://www.npmjs.com/package/@fiderail/guard) · [`@fiderail/mcp`](https://www.npmjs.com/package/@fiderail/mcp) · [`@fiderail/seller`](https://www.npmjs.com/package/@fiderail/seller) · [`@fiderail/core`](https://www.npmjs.com/package/@fiderail/core) · [`@fiderail/spec`](https://www.npmjs.com/package/@fiderail/spec) · [`@fiderail/zk-types`](https://www.npmjs.com/package/@fiderail/zk-types)) · PyPI ([`fiderail`](https://pypi.org/project/fiderail/))

### Access, Licensing & Pricing Contract

1. **Apache-2.0 Edge SDK & Protocol (`$0 Forever`)**: `@fiderail/spec`, `@fiderail/zk-types`, `@fiderail/core`, `@fiderail/guard`, `@fiderail/seller`, `@fiderail/mcp`, `@fiderail/cli`, and Python `fiderail` are licensed under **Apache-2.0**. Any individual, enterprise, or AI agent can integrate, modify, and deploy them inside commercial or open-source projects without restrictions. Trademark impersonation, rebranded resale of modified FideRail forks as official FideRail products, and removing [`NOTICE`](./NOTICE)/attribution are prohibited ([`TRADEMARK.md`](./TRADEMARK.md)).
2. **FideRail Cloud Free Tier (`Technical Rate Limits`)**: `https://api.fiderail.com` provides a permanent limited free tier governed strictly by technical per-IP rate limits (`120 req/min` general API & `/mcp`, `6 req/min` grader, `10 req/min` telemetry) with zero account registration and zero entity or KYC discrimination (best-effort availability, no SLA).
3. **Automated Paid Capacity & Anti-Resale Terms**: Usage beyond free-tier quotas transitions automatically to paid settlement via HTTP `402` (`$0.001 USDC / call` on `GET /v1/trust/{chain}/{address}` when enabled) or prepaid high-throughput access (`founder@fiderail.com`) — zero custody and zero percentage take rate on agent payments. Integrating cloud responses into your own commercial applications is permitted; reselling, mirroring, or bulk-scraping FideRail Cloud data as a standalone or competing feed is prohibited.

### Build & Verify Open-Core Workspace from Source

```bash
git clone https://github.com/fiderail/fiderail.git
# Or clone from GitLab mirror: git clone https://gitlab.com/fiderail/fiderail.git
cd fiderail
npm install

# Build all TypeScript packages and run the full edge test suite (Node + Python + SSOT guards)
npm test

# Run included open-source demos (zero private keys or cloud DB required)
npm run demo:buyer:ts
npm run demo:buyer:py
npm run demo:seller
```

### Dual-Mode MCP Configuration (6 Local `stdio` Tools / 5 Stateless Remote HTTP Tools)

- **Remote Streamable HTTP MCP (zero local install)**: connect directly to `https://api.fiderail.com/mcp` (`POST /mcp`, JSON-RPC 2.0, supports `2025-06-18` / `2025-03-26` / `2024-11-05`). Exposes the 5 stateless trust, pre-flight firewall, service discovery, and diagnostic tools (`guarded_x402_fetch` stays local-only for non-custodial security).
- **Local `stdio` MCP (`npx -y @fiderail/mcp`, remote cloud intelligence + local SQLite edge ledger, all 6 tools)**:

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
        "FIDERAIL_HOST_MIN_TRUST_SCORE": "40",
        "FIDERAIL_HOST_ALLOWED_ASSETS": "USDC"
      }
    }
  }
}
```

Active MCP tools (`6` local `stdio` / `5` remote HTTP): `check_agent_trust`, `preflight_payment_guard`, `list_audited_agents`, `discover_trusted_services`, `guarded_x402_fetch` (local-only), `diagnose_x402_endpoint`.

| Tool | Remote `/mcp` | Local `stdio` | Key Defaults & Public Hosted Limits |
|---|---|---|---|
| `check_agent_trust` | Yes | Yes | Required: `chain`, `address` (`120 req/min/IP`) |
| `preflight_payment_guard` | Yes | Yes | `maxSingleTxUsdc=1.0`, `maxDailyUsdc=10.0`, `minTrustScore=40` (`120 req/min/IP`) |
| `list_audited_agents` | Yes | Yes | `chain="all"`, `minScore=0`, `limit=15` (`1-100`; `120 req/min/IP`) |
| `discover_trusted_services` | Yes | Yes | `excludeFlagged=true`, `limit=15` (`1-100`; `120 req/min/IP`) |
| `diagnose_x402_endpoint` | Yes | Yes | `method="GET"` or `"POST"`, `url <= 2048` chars (`6 req/min/IP`, conc. `4`, via Worker proxy) |
| `guarded_x402_fetch` | Disabled | Yes | Local SQLite WAL ledger & `FIDERAIL_HOST_*` clamp only |

Public `POST /mcp` also enforces a `64 KB` body cap (`HTTP 413`), max `5` requests per JSON-RPC batch (max `1` `diagnose_x402_endpoint` per batch, else `-32600`), and a `30 req/10s` Cloudflare burst shield. See the full [MCP Tools, Usage & Rate Limits Reference](docs/05-mcp-tools-and-limits.md) (hosted at `https://fiderail.com/docs/mcp`).

### Zero-Dependency Python SDK (`sdks/python`, Python `>= 3.9`)

```bash
pip install fiderail
# or install editable from a local source checkout:
pip install -e ./sdks/python
npm run test:python
```

```python
from fiderail import FideRailClient

client = FideRailClient("https://api.fiderail.com", ledger_path="./edge-ledger.db", on_outage="fail-closed")
verdict = client.preflight_guard(chain="base", counterparty="0x7284d41b5b852f2bd4c99bdf95043d84452d299c", amount_usdc=0.05)
```

---

## Active HTTP REST & Discovery API (`https://api.fiderail.com`)

| Method & Endpoint | Purpose |
|---|---|
| `GET /healthz` | Live indexer telemetry, active storage backend, Ed25519 signing status, L1/L2 health, and dataset freshness |
| `GET /v1/trust/{chain}/{address}` | Anti-sybil trust profile, confidence, dual HHI, `dataCoverage`, `associatedCredit`, Bazaar services & L1 diagnostics |
| `GET /v1/history/{chain}/{address}` | Delta trust score history, risk flag transitions, current trust profile & latest Ed25519-signed Merkle `stateRoot` |
| `GET /v1/agents` | SQL-paginated cross-chain leaderboard (`chain`, `tier`, `channel=x402\|all`, `sort`, `minScore`, `q`, `offset`, `limit`) |
| `GET /v1/services` | Aggregated CDP Bazaar, PayAI & Open Bazaar directory joined with trust and liveness |
| `POST /v1/preflight` | Pre-flight payment firewall simulator (`ALLOW` / `WARN` / `BLOCK`) |
| `POST /v1/diagnose` | Zero-payment A-F x402 endpoint diagnostic grader & Open Bazaar self-submission |
| `POST /v1/trust-provider/before-settle` | `x402#2299` `Trust-Provider` (`onBeforeSettle`) behavioral risk hook |
| `POST /v1/telemetry/delivery` | L2 post-payment delivery telemetry (`fiderail-sar-v2` required, deduplicated, unverified negative claims quarantined) |
| `POST /mcp` | Remote Streamable HTTP MCP (JSON-RPC 2.0) endpoint exposing the 5 stateless FideRail tools (`2025-06-18` / `2025-03-26` / `2024-11-05`) |
| `GET /.well-known/fiderail-keys.json` | Public Ed25519 verification keys (`keyId` + SPKI PEM) for independently verifying Merkle `stateRoot` signatures |
| `GET /.well-known/fiderail-manifest.json` | Machine-readable Single Source of Truth (SSOT) manifest for FideRail `v2.4.4` |
| `GET /reports/1m-audit` | Published stratified 1M+ On-Chain Agent Payments Audit Report (HTML & raw Markdown `/reports/1m-audit.md`) |

---

## Canonical Documentation (Single Source of Truth)

Every authoritative specification is enforced by `npm test`:

- [`spec/fiderail.manifest.json`](./spec/fiderail.manifest.json) — Machine-readable SSOT (synced 1:1 with `@fiderail/spec`)
- [`docs/01-scope-and-boundaries.md`](./docs/01-scope-and-boundaries.md) — Scope, six constitutional boundaries, Open-Core split, and locked 4-chain x 2-stablecoin matrix
- [`docs/02-architecture.md`](./docs/02-architecture.md) — Hybrid Edge-Cloud control plane, protocol-agnostic edge core, attenuated delegation chain, and cryptographic primitives
- [`docs/03-trust-model.md`](./docs/03-trust-model.md) — Trust intelligence contract, risk flag taxonomy, tier semantics, and offline cryptographic verifiability
- [`docs/04-operations.md`](./docs/04-operations.md) — Edge operations, immutable policy clamping, outage degradation, and offline Ed25519 Merkle verification guide
- [`docs/05-mcp-tools-and-limits.md`](./docs/05-mcp-tools-and-limits.md) — MCP tools parameter reference, remote vs local availability, rate limits, and error codes (`https://fiderail.com/docs/mcp`)
- [`TRADEMARK.md`](./TRADEMARK.md) — Trademark boundaries, permitted commercial integration, and anti-impersonation / anti-resale rules
- [`CHANGELOG.md`](./CHANGELOG.md) — Public Open-Core release changelog (`https://fiderail.com/changelog`)
- [`SECURITY.md`](./SECURITY.md) — Non-custodial security boundary and vulnerability disclosure process

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE) · [`TRADEMARK.md`](./TRADEMARK.md)
