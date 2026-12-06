# @fiderail/core

Protocol-agnostic [FideRail](https://fiderail.com) Payment Control Plane kernel: pre-flight payment firewall policy engine, offline Attenuated Capability Mandate validator, outbound secret scrubber, offline Merkle trust inclusion proof helpers, and `RemoteTrustClient` with TTL cache and outage fallback.

## Install

```bash
npm install @fiderail/core
```

## Quick Usage

```ts
import { createRemoteTrustClient } from "@fiderail/core";

const engine = createRemoteTrustClient({
  apiBaseUrl: "https://api.fiderail.com",
  onOutage: "fail-closed",
});

const verdict = await engine.preflightPaymentGuard({
  chain: "base",
  counterparty: "0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
  amountUsdc: 0.05,
  policy: { maxSingleTxUsdc: 1.0, maxDailyUsdc: 10.0, minTrustScore: 40 },
});

console.log(verdict.decision, verdict.reasons);
```

## Key Exports

- **Remote Cloud Client**: `createRemoteTrustClient` (`TrustEngine`, `TrustHistoryLookupResult`, `RemoteOutagePolicy`)
- **Firewall & Mandates**: `DEFAULT_FIREWALL_POLICY`, `clampPolicy`, `validateMandateChain`, `createMandateSigningPayload`, `scanOutboundSecrets`, `isAssetAllowed`, `computeQuoteDigest`, `computePaymentFingerprint`, `computeDeliveryReceipt`
- **Offline Merkle Proofs**: `buildTrustProfileLeafPayload`, `hashTrustProfileLeaf`, `buildMerkleInclusionProof`, `hashMerkleLeaf`, `verifyMerkleInclusionProof`

## Important Integration Semantics

- **Strict blocking of unknown / low-trust addresses (including micro-payments)**: By default, `DEFAULT_FIREWALL_POLICY` sets `allowUnknownMaxUsdc: 0.05` so unknown or low-score addresses are permitted up to `$0.05 USDC` with `WARN`. **If you need to hard-block all unknown or low-trust counterparties regardless of amount, set `allowUnknownMaxUsdc: 0` alongside `minTrustScore`.**
- **`onOutage` applies only to firewall decisions**: **`onOutage` (`"fail-closed"` / `"fail-open-micro"`) is enforced only inside `preflightPaymentGuard` (and `@fiderail/guard`'s `guardedX402Fetch`); `getAgentTrust` always throws when the cloud oracle is unreachable and no stale cache entry exists.**
- **`RemoteTrustClient.getPayerActivity` returns `null` remotely**: **In `RemoteTrustClient`, `getPayerActivity` returns `null` by default (only direct repository engines query local indexed outgoing flows); for remote seller-side buyer screening, call `POST /v1/trust-provider/before-settle`.**

## Runtime Requirements

Runtime-agnostic ESM with **zero `node:*` imports** (depends only on `@fiderail/spec` and `@fiderail/zk-types`). Works in Node.js, Bun, Deno, Cloudflare Workers, and browsers.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
