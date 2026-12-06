# @fiderail/seller

Non-custodial seller-side HTTP 402 adapter and `x402#2299` `Trust-Provider` (`onBeforeSettle`) behavioral risk hook for [FideRail](https://fiderail.com). Issues x402 v2 payment challenges across Base, Solana, Arbitrum, and Polygon directly to seller wallets, screens incoming payers for reciprocal loops and sybil concentration without blocking legitimate pure payers, and serves `/.well-known/fiderail-service.json`.

## Install

```bash
npm install @fiderail/seller
```

## Quick Usage

```ts
import http from "node:http";
import { createRemoteTrustClient } from "@fiderail/core";
import { createFideRailSellerGuard, createTrustProviderHook } from "@fiderail/seller";

const engine = createRemoteTrustClient({ apiBaseUrl: "https://api.fiderail.com" });
const trustHook = createTrustProviderHook({ engine, blockLoops: true });

const sellerGuard = createFideRailSellerGuard({
  payToBase: "0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
  priceUsdc: 0.01,
  engine,
  // Proof verification is strictly fail-closed by default:
  facilitatorVerifyUrl: "https://x402.org/facilitator/verify",
  // Or supply a custom callback: verifyPayment: async (proof, req) => verifyLocally(proof, req),
  // For local mock testing without a verifier, explicitly set: allowUnverifiedProofForDev: true,
});

const server = http.createServer((req, res) => sellerGuard.handleRequest(req, res));
// Standalone x402#2299 hook usage:
// const verdict = await trustHook.onBeforeSettle({ chain: "base", payer, amountUsdc: 0.01 });
server.listen(8787);
```

## Key Exports

- **`createTrustProviderHook`**: Creates an `x402#2299` `onBeforeSettle` screening hook returning `BeforeSettleVerdict` with `payerRole` (`PAYEE_INDEXED` | `PURE_PAYER` | `UNVERIFIED`), `payerActivity`, and `riskFlags`.
- **`createFideRailSellerGuard`**: Creates a non-custodial HTTP 402 middleware (`handleRequest`, `buildServiceDescriptor`) supporting all 4 chains and `/.well-known/fiderail-service.json`.
- **Types**: `TrustProviderHookOptions`, `BeforeSettleContext`, `BeforeSettleVerdict`, `PayerRole`, `SellerGuardOptions`.

## Runtime Requirements

Requires **Node.js `>= 22.13.0`**. 100% non-custodial: payment challenges route directly to the seller's own wallet addresses.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
