# 03 · Trust Intelligence Contract & Cryptographic Verifiability

> **SSOT Status**: Authoritative Specification  
> **Machine Source**: [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json) (`schemaVersion: 1.0.0`)  
> **Release**: `v2.4.4` | **Active Model**: `trust-v3` (`PROPRIETARY_CLOUD_VERIFIABLE_OUTPUT`)

---

## 1. Open-Core Principle: Auditable Execution, Protected Scoring, Verifiable Outputs

FideRail strictly separates open-source edge policy enforcement from proprietary cloud risk scoring:

1. **Deterministic Edge Policy Layer (`Apache-2.0` Open Source)**: Enforces spending caps, rate limits, asset allowlists, Ed25519 mandate chains, outbound secret/PII scrubbing, Quote-to-Pay digest binding, and idempotency locally inside the caller's environment.
2. **Proprietary Cloud Risk Intelligence (`api.fiderail.com`)**: Computes `0–100` counterparty reliability scores, confidence, risk flags, and endpoint liveness diagnostics in FideRail Cloud. Keeping scoring weights, decay parameters, and graph heuristics closed-source prevents automated adversarial agents from reverse-engineering exact white-box bypass thresholds.
3. **Cryptographically Verifiable Commitments**: Every published trust snapshot and score history transition binds `modelVersion`, an opaque `modelHash`, and an Ed25519-signed per-epoch Merkle `stateRoot` commitment verifiable offline against `GET /.well-known/fiderail-keys.json`.

---

## 2. Evaluation Dimensions (`trust-v3`)

Counterparty profiles on Base, Solana, Arbitrum, and Polygon are evaluated across five qualitative dimensions defined in [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json):

- **Time-Decayed Cross-Ecosystem Payer Diversity with Internal Funding & Gas Clustering**: Distinguishes independent multi-counterparty buyers from isolated single-target wallets and shared-funder or private gas-relayer clusters, requiring verified external commerce and applying recency weighting so stale history decays over time.
- **Organic Stablecoin Volume & Persistence**: Evaluates fiat-pegged stablecoin settlement volume and multi-day active cadence, applying maturity constraints to brand-new wallets.
- **Dual Transaction & Volume Dispersion with Optional Buyer-Anchored Seed Graphs**: Evaluates both transaction-count concentration and USD-volume concentration so high-value single-source flows cannot be masked by tiny decoy transactions, while letting buyers supply optional `trustedSeeds` (`personalizedTrust`) so legitimate concentrated B2B relationships anchored by trusted providers are not misclassified.
- **Multi-Hop Cycle & Sybil Farm Topology Detection**: Identifies self-transfers, multi-hop circular wash-trading cycles, and isolated single-target payer clusters.
- **Endpoint Liveness, Active Canary Fulfillment & Anomaly Drift**: Combines HTTP 402 header/schema grading (`POST /v1/diagnose`), L2 salted delivery receipts (`fiderail-sar-v2`), active canary paid fulfillment verification (`L2_ACTIVE_CANARY_VERIFIED`, surfaced via `deliveryVerificationLevel` and `canarySummary`), endpoint-to-`payTo` stability and cross-region hijack alerting (`payToStability`), and abrupt ticket-size spikes relative to historical baselines (severe spikes downgrade below the default firewall pass threshold).

---

## 3. Risk Flag & Tier Taxonomy

### 3.1 Risk Flags

| Risk Flag | Severity | Resulting Tier | Semantic Meaning |
|---|---|---|---|
| `RECIPROCAL_LOOP` | `CRITICAL` | `FLAGGED_LOOP` | Circular or reciprocal wash-trading payment cycles |
| `SINGLE_PAYER_CONCENTRATED` | `HIGH` | `FLAGGED_CONCENTRATED` | Extreme payer or volume concentration from a dominant source |
| `ISOLATED_PAYER_FARM` | `HIGH` | `FLAGGED_FARM` | Cluster of single-target isolated payers exhibiting sybil farm topology |
| `BEHAVIOR_DRIFT` | `HIGH` | `MODERATE_TRUST` (or `< 40` on severe spikes) | Abrupt ticket-size escalation relative to established historical baseline (severe spikes downgrade below firewall pass threshold) |
| `MICRO_PING_ONLY` | `MEDIUM` | `ADVISORY_PENALTY` (score penalty) | Predominantly trivial micro-ping stablecoin activity (excluded from Tier 4 organic commerce aggregates) |
| `NON_X402_WHALE_FLOW` | `MEDIUM` | `MODERATE_TRUST` (cap) | High-value non-x402 transfer pattern outside verified facilitator channels |
| `NEW_WALLET_MATURITY_CAP` | `MEDIUM` | `MODERATE_TRUST` (cap) | Score maturity cap applied to newly observed wallets with short on-chain history (excluded from Tier 4 organic commerce aggregates) |
| `PAYTO_DRIFT_DETECTED` | `HIGH` | `ENDPOINT_ALERT` (firewall block) | Established x402 endpoint abruptly switched to an unlinked `payTo` wallet without verified continuity proof |
| `CROSS_REGION_PAYTO_MISMATCH` | `CRITICAL` | `ENDPOINT_ALERT` (firewall block) | Multi-region probe egress nodes observed conflicting `payTo` wallets for the same endpoint within the same observation window |

### 3.2 Tier Classification & Default Firewall Gate
- `FLAGGED_LOOP`, `FLAGGED_CONCENTRATED`, `FLAGGED_FARM`: Deterministic sybil-flagged tiers strictly below the default firewall gate (`defaultFirewallPassScore: 40`).
- `HIGH_TRUST`: Verified organic multi-day commerce eligible for high-confidence autonomous spend.
- `MODERATE_TRUST`: Mid-tier or flagged-drift counterparties meeting the default `>= 40` gate under tighter caller caps.
- `LOW_HISTORY`: Insufficient or trivial payment history below the default `40` pass threshold.
- `UNVERIFIED`: No indexed payment history (handled at the edge according to caller policy, e.g. `allowUnknownMaxUsdc`).

---

## 4. Explainability, Delta History, and Isolated `ASSOCIATED_CREDIT`

- **Independent `confidence` (`0–1` + `LOW` / `MEDIUM` / `HIGH`)**: Reflects observation span, effective buyer diversity, sample size, and active canary/stability health separately from raw score.
- **Optional Buyer-Anchored `trustedSeeds` (`personalizedTrust`)**: Buyers may pass 2–5 established trusted provider addresses to `GET /v1/trust`, `POST /v1/preflight`, or SDK/MCP helpers. The cloud oracle computes a read-only `personalizedTrust` overlay (`personalizedScore`, `personalizedTier`, `hhiExemptionApplied`) without altering the counterparty's global profile or Merkle leaf hash, exempting legitimate anchored B2B relationships from `SINGLE_PAYER_CONCENTRATED` while never exempting wash loops, isolated farms, active `payTo` drift/cross-region mismatches, or severe ticket spikes.
- **Delta Audit Trail & Offline Merkle Proof (`GET /v1/history/{chain}/{address}`)**: Returns score transitions alongside the chain's latest Ed25519-signed Merkle `stateRoot` and an inclusion `merkleProof` verifiable offline via `hashTrustProfileLeaf`, `hashMerkleLeaf`, and `verifyMerkleInclusionProof` in `@fiderail/core`.
- **Isolated `ASSOCIATED_CREDIT`**: Parent-to-child cold-start endorsements remain strictly isolated in `associatedCredit` (never mutating `creditScore`) and revoke automatically on child sybil flags.
- **ERC-8004 Identity Metadata (Informational Only)**: Profiles on Base expose `erc8004Registered` (and `/healthz` reports `erc8004Owners`) as read-only on-chain registry metadata; ERC-8004 ownership never mutates `creditScore`.

---

## 5. Technical Neutrality & Risk Disclosure

FideRail provides cryptographically committed on-chain and endpoint reliability intelligence — not financial guarantees, legal/KYC compliance verdicts, or manual dispute arbitration. Final allow/block enforcement executes deterministically according to caller policy in the open-source edge layer.
