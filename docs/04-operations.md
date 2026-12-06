# 04 · Edge Operations, Policy Hardening & Offline Verification

> **SSOT Status**: Authoritative Specification  
> **Machine Source**: [`spec/fiderail.manifest.json`](../spec/fiderail.manifest.json) (`schemaVersion: 1.0.0`)  
> **Release**: `v2.4.2`

---

## 1. Public Endpoints & Contacts

- **Web Portal & Live Grader**: `https://fiderail.com`
- **REST API & Streamable HTTP MCP**: `https://api.fiderail.com`
- **OpenAPI 3.1 Spec**: `https://api.fiderail.com/.well-known/openapi.json`
- **SSOT Manifest**: `https://api.fiderail.com/.well-known/fiderail-manifest.json`
- **Ed25519 Verification Keys**: `https://api.fiderail.com/.well-known/fiderail-keys.json`
- **General & Licensing Inquiries**: `founder@fiderail.com`
- **Security Disclosures**: `security@fiderail.com`

---

## 2. Production Edge Guardrail Configuration

When integrating `@fiderail/guard`, `@fiderail/mcp`, or Python `fiderail` in production autonomous agents:

1. **Persistent Concurrent Spend Ledger**:
   - Always point `FIDERAIL_SPEND_LEDGER_PATH` (or `createSqliteSpendLedger(path)` / `SqliteSpendLedger(path)`) to a persistent local `.db` file rather than `:memory:` so SQLite WAL `BEGIN IMMEDIATE` atomic holds, daily budgets, 60s idempotency keys, and 5xx circuit breakers survive process restarts and protect concurrent worker processes.
2. **Immutable Host Policy Clamping**:
   - Configure `FIDERAIL_HOST_MAX_SINGLE_USDC`, `FIDERAIL_HOST_MAX_DAILY_USDC`, `FIDERAIL_HOST_MIN_TRUST_SCORE`, `FIDERAIL_HOST_ALLOWED_ASSETS`, `FIDERAIL_HOST_HITL_ABOVE_USDC`, and `FIDERAIL_HOST_BLOCK_LOOPS` in the host environment outside LLM prompt visibility. `clampPolicy` guarantees agent-supplied arguments can narrow limits but never raise host ceilings.
   - Set `allowUnknownMaxUsdc: 0` whenever strict blocking of all unindexed counterparties (including micro-payments) is required.
3. **Resilient Cloud Connectivity (`RemoteTrustClient`)**:
   - Configure `cacheTtlMs` and `staleGraceMs` to minimize latency and avoid unnecessary calls to `api.fiderail.com`.
   - Set `onOutage: "fail-closed"` for strict protection during network outages, or `"fail-open-micro"` only when micro-probes within `allowUnknownMaxUsdc` are acceptable offline.
4. **Key Isolation**:
   - Keep wallet private keys, session keys, and API tokens strictly outside LLM prompt context. Treat `scanOutboundSecrets()` as an accidental-leakage safety net, not an adversarial sandbox.
5. **Anonymous L2 Delivery Telemetry (Opt-Out)**:
   - `@fiderail/guard` and Python `fiderail` submit anonymous salted `fiderail-sar-v2` delivery telemetry (`POST /v1/telemetry/delivery`) by default when connected to FideRail Cloud, containing only cryptographic hashes, HTTP status codes, and latency metrics (never request bodies, caller identities, or private keys). Disable locally at any time by passing `telemetryOptOut: true` (TypeScript) or `telemetry_opt_out=True` (Python).

---

## 3. Offline Ed25519 `stateRoot` & Merkle Inclusion Verification

Any caller or auditor can verify a FideRail Cloud trust snapshot completely offline without trusting transport TLS alone:

1. Fetch the active Ed25519 SPKI public keys from `GET https://api.fiderail.com/.well-known/fiderail-keys.json`.
2. Fetch a counterparty's delta history and Merkle inclusion proof from `GET https://api.fiderail.com/v1/history/{chain}/{address}`.
3. Verify the Ed25519 signature over the canonical payload `fiderail-state-root-v1:{epochId}:{merkleRoot}` against the public key matching `keyId`.
4. Compute the canonical RFC 8785 JCS leaf hash with `hashTrustProfileLeaf(currentProfile)` (`@fiderail/core`), apply domain separation with `hashMerkleLeaf(...)` so `hashMerkleLeaf(hashTrustProfileLeaf(currentProfile)) === merkleProof.leafHash`, and verify inclusion against `latestStateRoot.merkleRoot` using `verifyMerkleInclusionProof(merkleProof)` (`@fiderail/core` / `@fiderail/zk-types`).

```js
import crypto from "node:crypto";
import { hashMerkleLeaf, hashTrustProfileLeaf, verifyMerkleInclusionProof } from "@fiderail/core";

const keysDoc = await fetch("https://api.fiderail.com/.well-known/fiderail-keys.json").then((r) => r.json());
const hist = await fetch("https://api.fiderail.com/v1/history/base/0x7284d41b5b852f2bd4c99bdf95043d84452d299c").then((r) => r.json());
const sr = hist.latestStateRoot;
const payload = `fiderail-state-root-v1:${sr.epochId}:${sr.merkleRoot}`;
const sigOk = crypto.verify(null, Buffer.from(payload, "utf8"), keysDoc.keys[0].publicKeyPem, Buffer.from(sr.signature, "base64"));
const leafOk = hashMerkleLeaf(hashTrustProfileLeaf(hist.currentProfile)) === hist.merkleProof.leafHash;
const proofOk = verifyMerkleInclusionProof(hist.merkleProof) && hist.merkleProof.merkleRoot === sr.merkleRoot;
console.log({ sigOk, leafOk, proofOk });
```

---

## 4. Public Cloud Quotas, Verification & Health Checks

- Respect published public node rate limits (`120 req/min/IP` general API & `/mcp`, `6 req/min/IP` endpoint grader, `10 req/min/IP` L2 telemetry; see [05 · MCP Tools, Usage & Rate Limits](./05-mcp-tools-and-limits.md)).
- Verify live node status and signing health at any time:
  - `curl -sS https://api.fiderail.com/healthz` confirms `status: "ok"`, `version: "2.4.2"`, active `stateRootSigning.enabled: true`, and 4-chain sync status;
  - `curl -sS https://api.fiderail.com/.well-known/fiderail-keys.json` returns active Ed25519 SPKI public keys.
- Teams needing dedicated high-QPS capacity or real-time anomaly webhooks beyond free-tier quotas can contact `founder@fiderail.com`.
