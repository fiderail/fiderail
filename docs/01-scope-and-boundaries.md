# 01 · Scope and Operational Boundaries

> **SSOT Status**: Authoritative Specification  
> **Machine Source**: [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json) (`schemaVersion: 1.0.0`)  
> **Release**: `v2.4.2`

---

## 1. Scope

**FideRail** (from Latin *fides* "trust" + *rail* "payment rail") is a **100% non-custodial** AI Agent payment control plane, pre-flight risk firewall, and reliability infrastructure.

FideRail is a **permissionless, technically neutral reliability layer**: it evaluates execution safety and counterparty technical reliability before stablecoin funds leave a caller's wallet, and does not perform or replace KYC, AML, sanctions screening, or legal compliance adjudication.

FideRail does not operate a wallet, custodial payment facilitator, lending book, or underwriting pool. It operates strictly at the control and verification layer:

- **Attenuated Capability Delegation**: Offline-verifiable Ed25519 capability mandates with strict monotonic narrowing across multi-agent delegation chains.
- **Pre-Flight Risk Firewall**: Deterministic local budget/policy enforcement (`Apache-2.0` open-source edge layer) combined with live cross-chain anti-sybil reputation intelligence (`FideRail Cloud`) before any client wallet signs a transfer.
- **Cryptographic Verifiability**: Versioned scoring commitments (`modelHash`), salted delivery receipts (`fiderail-sar-v2`), and Ed25519-signed per-epoch Merkle `stateRoot` commitments verifiable offline via `GET /.well-known/fiderail-keys.json`.

---

## 2. Constitutional Boundaries

Six permanent operational boundaries are defined in [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json) and enforced in code:

| ID | Boundary | Requirement |
|---|---|---|
| `ZERO_CUSTODY` | **Non-Custodial / Zero Fund Touch** | Never hold, custody, or access user private keys, session keys, or funds; never operate a centralized custodial facilitator, lending book, or underwriting pool; never charge a percentage take rate on agent payments. |
| `ZERO_TOKEN` | **No Platform Token** | Never issue a platform, utility, or governance token; all pricing and settlement rely strictly on fiat-pegged stablecoins. |
| `ZERO_HUMAN_ARBITRATION` | **Zero Human Arbitration** | Maintainers never manually adjudicate payment disputes or hand-edit scores or blacklists; all scoring, penalties, and verdicts execute deterministically or are cryptographically proven. |
| `CRYPTOGRAPHIC_VERIFIABILITY` | **Cryptographic Verifiability** | Verify delegated capability mandates, salted delivery receipts (`fiderail-sar-v2`), and per-epoch Merkle `stateRoot` commitments using RFC 8785 JCS and Ed25519 signatures. |
| `CODE_IS_LAW` | **Code Is Law** | Open-Core verifiability: 100% `Apache-2.0` open-source deterministic client execution guardrails and protocol contracts; proprietary cloud anti-sybil risk intelligence to prevent white-box gaming; cryptographically signed outputs bound to versioned model hashes (`modelHash`) and Ed25519 Merkle `stateRoot` commitments. |
| `LOCKED_FOUR_CHAINS_EIGHT_STABLECOINS` | **Locked 4 Chains x 2 Stablecoins** | Fixed boundary of 4 chains (Base, Solana, Arbitrum, Polygon) and 2 fiat-pegged stablecoins per chain (8 assets total). Volatile assets and additional chains are excluded. |

---

## 3. Fixed Network and Asset Matrix (4 Chains x 2 Stablecoins)

Exact contract addresses, CAIP-2 identifiers, and indexing modes are defined in [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json):

| Chain | CAIP-2 | VM | Primary Asset | Secondary Asset | Indexing Mode | Status |
|---|---|---|---|---|---|---|
| **Base** | `eip155:8453` | EVM | `USDC` (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) | `EURC` (`0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42`) | Permit2 x402 + EIP-3009 classified + ERC-8004 | `ACTIVE` |
| **Solana** | `solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp` | SVM | `USDC` (`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`) | `USDT` (`Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB`) | Known x402 facilitator incremental + SPL Memo | `ACTIVE` |
| **Arbitrum** | `eip155:42161` | EVM | `USDC` (`0xaf88d065e77c8cC2239327C5EDb3A432268e5831`) | `USDT0` (`0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9`) | Allowlisted x402 Permit2 Proxy + Bazaar Transfer | `ACTIVE` |
| **Polygon** | `eip155:137` | EVM | `USDC` (`0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359`) | `USDT` (`0xc2132D05D31c914a87C6611C10748AEb04B58e8F`) | Allowlisted x402 Permit2 Proxy + Bazaar Transfer | `ACTIVE` |

### Boundary Rationale
1. **Exclude Volatile-Asset Wash Trading**: Restricting indexing to fiat-pegged stablecoins prevents low-cost volatile altcoin wash loops from polluting reliability profiles.
2. **Normalized USD Risk Accounting**: All spending caps, mandate limits, and risk accounting metrics normalize amounts to USD (Base `EURC` converts via the configured `EUR_USD_RATE`).
3. **Noise-Shielded Allowlist Indexing**: Arbitrum and Polygon filter receipts strictly to x402 Permit2 proxies, known facilitators, and Bazaar-registered payees so unrelated DeFi activity does not enter the agent payment graph.

---

## 4. Contacts

- **General & Licensing Inquiries**: `founder@fiderail.com`
- **Security & Vulnerability Disclosures**: `security@fiderail.com`
