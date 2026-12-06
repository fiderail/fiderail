---
name: fiderail-payment-firewall
description: Non-custodial pre-flight payment risk check, anti-sybil counterparty audit, and free x402 endpoint grader via FideRail MCP (Base, Solana, Arbitrum, Polygon).
---

# FideRail Pre-Flight Payment Safety Skill

Use FideRail's MCP tools **before** authorizing any autonomous AI Agent stablecoin payment (x402, MCP-Pay, A2A, or delegated session key) across Base, Solana, Arbitrum, or Polygon:

1. **Pre-Flight Check First**: Always call `preflight_payment_guard` (or `check_agent_trust`) with the counterparty `chain`, `address`, and `amountUsdc` before signing any payment.
   - If the verdict is **`BLOCK`** (e.g. `RECIPROCAL_LOOP_DETECTED`, `ISOLATED_PAYER_FARM_ABOVE_CAP`, `SINGLE_PAYER_CONCENTRATED_ABOVE_CAP`, or budget cap exceeded), abort payment immediately.
   - If the verdict is **`WARN`** (e.g. `BEHAVIOR_DRIFT_DETECTED`, `NON_X402_WHALE_FLOW`, or `UNKNOWN_COUNTERPARTY_MICRO_ALLOWED`), verify the endpoint and respect micro caps.
2. **Grade New x402 Endpoints Free**: Call `diagnose_x402_endpoint` before integrating a new paid HTTP API to check HTTP 402 compliance, 8 KB aiohttp / 16 KB Node header safety (`x402#3803`), and price drift.
3. **Discover Verified Services**: Use `discover_trusted_services` with `excludeFlagged: true` to find live, audited x402 services ranked by `trust-v3` score and L1/L2 liveness.
4. **Never Bypass Host Policy**: Respect immutable host-clamped limits (`maxSingleTxUsdc`, `maxDailyUsdc`, `allowedAssets`) and never transmit API keys, private keys, or PII in outbound requests.
