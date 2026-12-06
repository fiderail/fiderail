# @fiderail/zk-types

Deterministic, zero-dependency cryptographic primitives for [FideRail](https://fiderail.com): RFC 8785 JSON Canonicalization Scheme (JCS), pure TypeScript FIPS 180-4 SHA-256, pluggable `ProofEnvelope`, salted causal Settlement Attestation Receipts (`fiderail-sar-v2`), and binary SHA-256 Merkle `stateRoot` commitments with offline inclusion proofs.

## Install

```bash
npm install @fiderail/zk-types
```

## Quick Usage

```ts
import {
  canonicalizeJcs,
  hashJcs,
  computeMerkleRoot,
  buildMerkleInclusionProof,
  verifyMerkleInclusionProof,
} from "@fiderail/zk-types";

const leaves = [hashJcs({ agent: "a", score: 88 }), hashJcs({ agent: "b", score: 72 })];
const merkleRoot = computeMerkleRoot(leaves);
const proof = buildMerkleInclusionProof(leaves, 0);
const verified = proof !== null && verifyMerkleInclusionProof(proof);

console.log(canonicalizeJcs({ merkleRoot, verified }));
```

## Key Exports

- **Canonicalization & Hashing**: `canonicalizeJcs`, `sha256Hex`, `hashJcs`, `generateRandomSaltHex`
- **Proof Envelopes**: `createProofEnvelope`, `verifyProofEnvelopeIntegrity` (`ProofEnvelope`, `ProofType`, `VerificationFailureCode`)
- **Salted Delivery Receipts**: `createSaltedDeliveryReceiptV2`, `verifySaltedDeliveryReceiptV2` (`SettlementAttestationReceiptV1`, `SettlementAttestationReceiptV2`, `DeliveryVerificationTier`)
- **Merkle State Roots & Proofs**: `hashMerkleLeaf`, `computeMerkleRoot`, `buildMerkleInclusionProof`, `verifyMerkleInclusionProof` (`TrustStateRootCommitment`, `MerkleInclusionProof`, `MerkleProofStep`)

## Runtime Requirements

Runtime-agnostic ESM with **zero dependencies** and **zero `node:*` imports** (uses standard `TextEncoder` and Web Crypto `globalThis.crypto.getRandomValues`). Works in Node.js, Bun, Deno, Cloudflare Workers, and browsers.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
