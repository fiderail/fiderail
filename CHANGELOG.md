# Changelog

All notable public Open-Core changes to FideRail are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

- **Authoritative Release**: `v2.4.2` ([`spec/fiderail.manifest.json`](spec/fiderail.manifest.json))
- **Primary Source (GitHub, Apache-2.0)**: `https://github.com/fiderail/fiderail`
- **Mirror Repository (GitLab, Apache-2.0)**: `https://gitlab.com/fiderail/fiderail`

---

## [Unreleased]

---

## [2.4.2] - 2026-12-06

### Changed & Fixed

- **Overage HTTP 402 Rate Adjustment (`@fiderail/spec`)**:
  - Reduced the automated HTTP `402` overage metering fee on `GET /v1/trust/{chain}/{address}` from `$0.002` to `$0.001 USDC / call` (`1000` atomic units).
- **`fiderail-mcp` CLI Utility Flags (`@fiderail/mcp`)**:
  - Added `--version` / `-v`, `--help` / `-h`, and `--check` (live connectivity self-check against `FIDERAIL_API_URL` `/healthz` and `/v1/agents`) while preserving pure `stdio` JSON-RPC 2.0 mode when invoked with no flags.
- **Documentation & Example Accuracy**:
  - Corrected MCP tool output field documentation in [`docs/05-mcp-tools-and-limits.md`](docs/05-mcp-tools-and-limits.md) to match live API responses (`metrics.*`, `services[]`, `policyApplied`, `trustProfile`, `agents[]`, `trustScore`).
  - Fixed offline Merkle inclusion verification instructions in [`docs/04-operations.md`](docs/04-operations.md) to include the domain-separated `hashMerkleLeaf(hashTrustProfileLeaf(currentProfile))` wrapper and a runnable Node.js verification snippet.
  - Updated [`examples/04-mcp-ide-integration/claude-code-mcp.json`](examples/04-mcp-ide-integration/claude-code-mcp.json) to use `npx -y @fiderail/mcp` instead of a placeholder local path, and updated [`packages/seller/README.md`](packages/seller/README.md) to document fail-closed proof verification defaults.

---

## [2.4.1] - 2026-12-06

### Security & Changed

- **Fail-Closed Seller Verification (`@fiderail/seller`)**:
  - `createFideRailSellerGuard` now enforces strict fail-closed payment proof verification by default when no `verifyPayment` callback or `facilitatorVerifyUrl` is provided (requiring explicit `allowUnverifiedProofForDev: true` for unverified local mock testing) and strictly checks `data.isValid === true || data.valid === true` on remote facilitator verification responses.
- **Repository Contract & Rate-Limit Documentation Sync**:
  - Added optional `listCapabilityAddresses(chain)` to `FideRailRepository` in `@fiderail/core` so capability address lookups avoid pagination truncation.
  - Updated [`docs/05-mcp-tools-and-limits.md`](docs/05-mcp-tools-and-limits.md) to document per-JSON-RPC-batch-item rate limiting on `POST /mcp` and HTTP `402` challenge behavior when `x402Enforce` is enabled.
- **Open-Core CI Workflow**:
  - Added GitHub Actions CI (`.github/workflows/ci.yml`) running clean TypeScript builds, Node & Python test suites, and all three open-source demos.

---

## [2.4.0] - 2026-12-06

### Added

- **Clean Open-Core Architecture & Apache-2.0 Licensing**:
  - Established the public Open-Core repository baseline under [`Apache-2.0`](./LICENSE) with [`NOTICE`](./NOTICE) and [`TRADEMARK.md`](./TRADEMARK.md), granting unrestricted integration, modification, and commercial use of all edge packages (`@fiderail/spec`, `@fiderail/zk-types`, `@fiderail/core`, `@fiderail/guard`, `@fiderail/seller`, `@fiderail/mcp`, and Python `fiderail`) while protecting FideRail trademarks and prohibiting unauthorized rebranded reselling or cloud data scraping.
  - Separated proprietary cloud indexing and anti-sybil risk scoring into FideRail Cloud (`https://api.fiderail.com`) to prevent white-box model gaming, while keeping every published snapshot offline-verifiable via `modelHash`, `hashTrustProfileLeaf`, `verifyMerkleInclusionProof`, and Ed25519-signed Merkle `stateRoot` commitments (`/.well-known/fiderail-keys.json`).
- **4-Chain x 2-Stablecoin Non-Custodial Edge Guardrails**:
  - Enforces locked stablecoin boundaries across Base (`USDC`, `EURC`), Solana (`USDC`, `USDT`), Arbitrum (`USDC`, `USDT0`), and Polygon (`USDC`, `USDT`) with zero custody, zero platform token, and zero human dispute arbitration.
  - Ships runtime-agnostic `@fiderail/spec`, `@fiderail/zk-types`, and `@fiderail/core` (zero `node:*` imports) alongside `@fiderail/guard` (concurrent SQLite WAL `BEGIN IMMEDIATE` budget holds, Ed25519 Attenuated Capability Mandates, accidental-leakage outbound secret scrubbing, Quote-to-Pay digest binding, 60s idempotency, 5xx circuit breakers, and `fiderail-sar-v2` receipts), `@fiderail/seller` (`x402#2299` `onBeforeSettle` hook), `@fiderail/mcp` (decoupled `stdio` MCP client connecting to `api.fiderail.com`), and the zero-dependency Python SDK (`sdks/python`).
- **Technical Rate-Limited Free Tier & Automated Paid Capacity**:
  - Documented the permissionless, technically neutral access model: limited free tier on `api.fiderail.com` governed strictly by per-IP rate limits with zero account registration or KYC gates, paired with automated HTTP `402` USDC overage metering and prepaid high-throughput access.
