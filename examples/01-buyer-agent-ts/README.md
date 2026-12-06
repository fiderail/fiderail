# Demo 01 · Non-Custodial TypeScript / Node.js Buyer Agent

Runs a complete Hybrid Edge-Cloud workflow in < 1 second with **zero private keys or funds**:

1. Issues an offline Ed25519 root mandate and delegates a strictly narrowed sub-agent mandate;
2. Blocks outbound secret exfiltration (`OUTBOUND_SECRET_DETECTED`);
3. Blocks a circular wash-loop payee (`RECIPROCAL_LOOP_DETECTED`);
4. Executes a compliant `$0.05 USDC` x402 payment through `RemoteTrustClient` + concurrent `SqliteSpendLedger`;
5. Verifies the salted `fiderail-sar-v2` delivery receipt, confirms L2 telemetry delivery, and auto-revokes the completed sub-mandate.

## Run

```bash
npm run build && npm run demo:buyer:ts
```
