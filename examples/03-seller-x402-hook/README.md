# Demo 03 · x402 Seller API with `x402#2299` Trust-Provider Hook

Shows how an x402 resource server embeds `@fiderail/seller` (`createTrustProviderHook` / `onBeforeSettle`) backed by `RemoteTrustClient` to screen incoming payers before on-chain settlement:

1. Verifies compact `< 8 KB` `PAYMENT-REQUIRED` header compliance (aiohttp + Node safe);
2. Permits an honest multi-day buyer (`ALLOW` → HTTP `200`);
3. Rejects a reciprocal wash-loop attacker (`REJECT` → HTTP `403`) prior to settlement.

## Run

```bash
npm run build && npm run demo:seller
```
