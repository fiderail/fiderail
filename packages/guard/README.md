# @fiderail/guard

Non-custodial buyer-side Guard-and-Pay adapter for [FideRail](https://fiderail.com) supporting `x402`, `mcp-pay`, `a2a`, and `session-key` rails. Enforces two-phase atomic budget holds, concurrent SQLite WAL edge spend ledgers, outbound secret scrubbing, quote-digest binding, HTTP 5xx circuit breakers, offline Ed25519 Attenuated Capability Mandates, and salted `fiderail-sar-v2` delivery receipts.

## Install

```bash
npm install @fiderail/guard
# Or configure your AI IDE (Claude Code, Cursor, Windsurf, Codex, OpenClaw) in one line:
npx -y @fiderail/cli install
```

## Quick Usage

```ts
import { createRemoteTrustClient, createSpendLedger, guardedX402Fetch } from "@fiderail/guard";

const engine = createRemoteTrustClient({ apiBaseUrl: "https://api.fiderail.com" });
const ledger = createSpendLedger("./edge-ledger.db");

const result = await guardedX402Fetch({
  url: "https://api.example.com/paid-resource",
  engine,
  ledger,
  policy: { maxSingleTxUsdc: 0.5, maxDailyUsdc: 5.0, minTrustScore: 40 },
});

console.log(result.decision, result.readyToSign);
```

## Key Exports

- **Guard-and-Pay & Protocol Adapters**: `guardedX402Fetch`, `parseX402Challenge`, `parseX402ChallengeWithMeta`, `guardPaymentIntent`, `guardMcpToolPayment`, `guardA2aTaskPayment`, `guardSessionKeyIntent`
- **Edge Spend Ledgers**: `createSpendLedger`, `createSqliteSpendLedger` (`SyncSpendLedger`, async-capable `SpendLedger`, `EdgeSpendLedger`, `ExternalTrustCache`, `MaybePromise`) — both `guardedX402Fetch` and `guardPaymentIntent` `await` `SpendLedger` methods so distributed Redis Lua / PostgreSQL `FOR UPDATE` budget locks drop in with zero core dependencies. See [Edge Operations](https://fiderail.com/docs/operations).
- **Ed25519 Capability Mandates**: `generateMandateKeypair`, `issueRootMandate`, `delegateChildMandate`, `verifyEd25519MandateSignature`, `verifySignedMandateChain`, `encodeEd25519Identity`, `decodeEd25519Identity`
- **Policy & Digest Helpers**: `CANONICAL_USDC_ASSETS`, `clampPolicy`, `scanOutboundSecrets`, `computeQuoteDigest`, `computePaymentFingerprint`, `computeDeliveryReceipt`, `isAssetAllowed`

## Important Integration Semantics

- **Strict blocking of unknown / low-trust addresses (including micro-payments)**: By default, `DEFAULT_FIREWALL_POLICY` sets `allowUnknownMaxUsdc: 0.05` so unknown or low-score counterparties pass micro-probes `<= $0.05 USDC` with `WARN`. **To hard-block all unknown or low-trust counterparties including micro-payments, explicitly pass `allowUnknownMaxUsdc: 0` alongside `minTrustScore`.**
- **`onOutage` scope**: **`onOutage` (`"fail-closed"` / `"fail-open-micro"`) applies only to `preflightPaymentGuard` and `guardedX402Fetch`; direct `getAgentTrust` calls always throw when the cloud oracle is unreachable and no stale cache entry exists.**
- **`RemoteTrustClient.getPayerActivity` remote default**: **Remote `RemoteTrustClient.getPayerActivity` returns `null` by default; for remote seller-side buyer screening, use `POST /v1/trust-provider/before-settle` (or `@fiderail/seller`).**
- **Outbound Secret Scrubber Threat Model**: `scanOutboundSecrets()` is a deterministic **accidental-leakage guardrail** for plaintext credentials (API keys, PEM keys, JWTs, labeled seed phrases), not an adversarial exfiltration sandbox against prompt-injection encoding/obfuscation. Never place high-privilege secrets inside LLM prompt context.

## Runtime Requirements

Requires **Node.js `>= 22.13.0`** (uses built-in `node:sqlite` and `node:crypto`). Keys and funds remain 100% local on the buyer's machine.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
