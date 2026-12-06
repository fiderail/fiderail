# Changelog

All notable public Open-Core changes to FideRail are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and releases adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

- **Authoritative Release**: `v2.4.1` ([`spec/fiderail.manifest.json`](spec/fiderail.manifest.json))
- **Primary Source (GitHub, Apache-2.0)**: `https://github.com/fiderail/fiderail`
- **Mirror Repository (GitLab, Apache-2.0)**: `https://gitlab.com/fiderail/fiderail`

---

## [Unreleased]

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
