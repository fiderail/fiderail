/**
 * @fiderail/zk-types — Runtime-agnostic, zero-dependency deterministic cryptographic primitives.
 *
 * Implements:
 * - RFC 8785 JSON Canonicalization Scheme (JCS)
 * - FIPS 180-4 SHA-256 (pure TS, works in Node, Bun, Deno, CF Workers, and Browser)
 * - Pluggable ProofEnvelope (`ed25519` | `eip712`)
 * - Salted causal Settlement Attestation Receipt (`fiderail-sar-v2`, min 128-bit salt)
 * - Deterministic SHA-256 Merkle root builder for trust snapshot commitments (`stateRoot`)
 */

export type ProofType = "ed25519" | "eip712";

export type DeliveryVerificationTier =
  | "L0_UNVERIFIED"
  | "L1_LIVENESS_PROBE"
  | "L2_SIGNED_SAR_TELEMETRY"
  | "L2_ACTIVE_CANARY_VERIFIED";

export type VerificationFailureCode =
  | "HASH_MISMATCH"
  | "SIGNATURE_INVALID"
  | "EXPIRED"
  | "REVOKED"
  | "ATTENUATION_VIOLATION"
  | "RPC_QUERY_TIMEOUT"
  | "KEY_UNAVAILABLE";

export interface ProofEnvelope<TPayload = unknown> {
  readonly envelopeVersion: "fiderail-proof-v1";
  readonly payloadType: string;
  readonly canonicalization: "rfc8785-jcs";
  readonly payload: TPayload;
  readonly payloadHash: string;
  readonly proofType: ProofType;
  readonly signerOrCircuitId: string;
  readonly proof: string;
  readonly issuedAt: string;
  readonly expiresAt?: string | null;
}

export interface SettlementAttestationReceiptV1 {
  readonly version: "fiderail-sar-v1";
  readonly quoteDigest: string;
  readonly requestHash: string;
  readonly responseHash: string;
  readonly chain: string;
  readonly payTo: string;
  readonly amountUsdc: number;
  readonly httpStatus: number | null;
  readonly delivered: boolean;
  readonly attestedAt: string;
}

export interface SettlementAttestationReceiptV2 {
  readonly version: "fiderail-sar-v2";
  readonly canonicalization: "rfc8785-jcs";
  readonly taskId: string | null;
  readonly parentReceiptHash: string | null;
  readonly saltHex: string;
  readonly quoteDigest: string;
  readonly requestCommitment: string;
  readonly responseCommitment: string;
  readonly receiptHash: string;
  readonly chain: string;
  readonly assetSymbol: string;
  readonly assetContract: string;
  readonly payTo: string;
  readonly amountRaw: string;
  readonly amountUsd: number;
  readonly httpStatus: number | null;
  readonly delivered: boolean;
  readonly verificationTier: DeliveryVerificationTier;
  readonly eventTime: string;
  readonly recordedAt: string;
  readonly proofEnvelope?: ProofEnvelope | null;
}

export interface TrustStateRootCommitment {
  readonly epochId: string;
  readonly modelVersion: string;
  readonly modelHash: string;
  readonly merkleRoot: string;
  readonly leafCount: number;
  readonly createdAt: string;
  readonly proofType: ProofType;
  readonly signature: string | null;
}

export interface MerkleProofStep {
  readonly position: "left" | "right";
  readonly hash: string;
}

export interface MerkleInclusionProof {
  readonly leafHash: string;
  readonly leafIndex: number;
  readonly leafCount: number;
  readonly merkleRoot: string;
  readonly steps: readonly MerkleProofStep[];
}

/**
 * Deterministic RFC 8785 JSON Canonicalization Scheme (JCS).
 * Rejects NaN and Infinity to prevent non-deterministic encodings.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return "null";
  const t = typeof value;
  if (t === "boolean") return value ? "true" : "false";
  if (t === "number") {
    if (!Number.isFinite(value as number)) {
      throw new Error("RFC 8785 JCS forbids NaN and Infinity numbers.");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (t === "bigint") {
    return JSON.stringify((value as bigint).toString());
  }
  if (Array.isArray(value)) {
    const items = value.map((item) => (item === undefined ? "null" : canonicalizeJcs(item)));
    return `[${items.join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${pairs.join(",")}}`;
  }
  throw new Error(`Unsupported JCS value type: ${t}`);
}

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const TEXT_ENCODER = new TextEncoder();

/**
 * Pure TypeScript FIPS 180-4 SHA-256 returning lowercase 64-char hex.
 * Runs synchronously in Node, Bun, Deno, Cloudflare Workers, and Browsers.
 */
export function sha256Hex(input: string | Uint8Array): string {
  const bytes = typeof input === "string" ? TEXT_ENCODER.encode(input) : input;
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const padded = new Uint8Array(paddedLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;

  const view = new DataView(padded.buffer);
  const hiBits = Math.floor(bitLen / 0x100000000);
  const loBits = bitLen >>> 0;
  view.setUint32(paddedLen - 8, hiBits, false);
  view.setUint32(paddedLen - 4, loBits, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const w15 = w[i - 15];
      const w2 = w[i - 2];
      const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
      const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((n) => n.toString(16).padStart(8, "0"))
    .join("");
}

export function hashJcs(value: unknown): string {
  return sha256Hex(canonicalizeJcs(value));
}

export function generateRandomSaltHex(byteLength = 16): string {
  const len = Math.max(16, byteLength);
  const bytes = new Uint8Array(len);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function createProofEnvelope<TPayload>(params: {
  payloadType: string;
  payload: TPayload;
  proofType: ProofType;
  signerOrCircuitId: string;
  proof: string;
  issuedAt?: string;
  expiresAt?: string | null;
}): ProofEnvelope<TPayload> {
  const payloadHash = hashJcs(params.payload);
  return {
    envelopeVersion: "fiderail-proof-v1",
    payloadType: params.payloadType,
    canonicalization: "rfc8785-jcs",
    payload: params.payload,
    payloadHash,
    proofType: params.proofType,
    signerOrCircuitId: params.signerOrCircuitId,
    proof: params.proof,
    issuedAt: params.issuedAt || new Date().toISOString(),
    expiresAt: params.expiresAt ?? null,
  };
}

export function verifyProofEnvelopeIntegrity(envelope: ProofEnvelope): {
  valid: boolean;
  failureCode: VerificationFailureCode | null;
} {
  const recomputed = hashJcs(envelope.payload);
  if (recomputed !== envelope.payloadHash) {
    return { valid: false, failureCode: "HASH_MISMATCH" };
  }
  if (envelope.expiresAt && Date.parse(envelope.expiresAt) <= Date.now()) {
    return { valid: false, failureCode: "EXPIRED" };
  }
  return { valid: true, failureCode: null };
}

export function createSaltedDeliveryReceiptV2(params: {
  method?: string;
  url: string;
  body?: unknown;
  quoteDigest: string;
  chain: string;
  assetSymbol: string;
  assetContract: string;
  payTo: string;
  amountRaw: string;
  amountUsd: number;
  httpStatus?: number | null;
  responseBody?: string;
  delivered: boolean;
  taskId?: string | null;
  parentReceiptHash?: string | null;
  saltHex?: string;
  eventTime?: string;
  recordedAt?: string;
  verificationTier?: DeliveryVerificationTier;
  proofEnvelope?: ProofEnvelope | null;
}): SettlementAttestationReceiptV2 {
  const saltHex = params.saltHex && params.saltHex.length >= 32
    ? params.saltHex
    : generateRandomSaltHex(16);
  const nowIso = new Date().toISOString();
  const eventTime = params.eventTime || nowIso;
  const recordedAt = params.recordedAt || nowIso;

  const requestCommitment = hashJcs({
    method: String(params.method || "GET").toUpperCase(),
    url: params.url,
    body: params.body ?? "",
    saltHex,
  });

  const responseCommitment = hashJcs({
    httpStatus: params.httpStatus ?? null,
    responseBody: params.responseBody ?? "",
    saltHex,
  });

  const bodyForHash = {
    version: "fiderail-sar-v2" as const,
    canonicalization: "rfc8785-jcs" as const,
    taskId: params.taskId ?? null,
    parentReceiptHash: params.parentReceiptHash ?? null,
    saltHex,
    quoteDigest: params.quoteDigest,
    requestCommitment,
    responseCommitment,
    chain: params.chain,
    assetSymbol: params.assetSymbol,
    assetContract: params.assetContract,
    payTo: params.payTo,
    amountRaw: params.amountRaw,
    amountUsd: Number(Number(params.amountUsd).toFixed(6)),
    httpStatus: params.httpStatus ?? null,
    delivered: Boolean(params.delivered),
    verificationTier: params.verificationTier || "L2_SIGNED_SAR_TELEMETRY",
    eventTime,
    recordedAt,
  };

  const receiptHash = hashJcs(bodyForHash);

  return {
    ...bodyForHash,
    receiptHash,
    proofEnvelope: params.proofEnvelope ?? null,
  };
}

export function verifySaltedDeliveryReceiptV2(receipt: SettlementAttestationReceiptV2): {
  valid: boolean;
  failureCode: VerificationFailureCode | null;
} {
  if (!receipt.saltHex || receipt.saltHex.length < 32) {
    return { valid: false, failureCode: "HASH_MISMATCH" };
  }
  const { receiptHash, proofEnvelope, ...rest } = receipt;
  const recomputed = hashJcs(rest);
  if (recomputed !== receiptHash) {
    return { valid: false, failureCode: "HASH_MISMATCH" };
  }
  if (proofEnvelope) {
    return verifyProofEnvelopeIntegrity(proofEnvelope);
  }
  return { valid: true, failureCode: null };
}

const HEX64_RE = /^[0-9a-f]{64}$/;

/**
 * Domain-separated leaf hash used as level-0 nodes in FideRail Merkle trees.
 */
export function hashMerkleLeaf(leaf: string): string {
  return sha256Hex(`leaf:${leaf}`);
}

/**
 * Computes a deterministic binary SHA-256 Merkle root from leaf hashes or strings.
 * Used to commit per-epoch trust snapshots (`stateRoot`).
 */
export function computeMerkleRoot(leaves: readonly string[]): string {
  if (leaves.length === 0) {
    return sha256Hex("fiderail:empty-merkle-tree");
  }
  let level = leaves.map((leaf) => hashMerkleLeaf(leaf));
  while (level.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha256Hex(`node:${left}:${right}`));
    }
    level = next;
  }
  return level[0];
}

/**
 * Builds a deterministic binary SHA-256 Merkle inclusion proof for `leaves[targetIndex]`,
 * matching `computeMerkleRoot`'s exact domain separation (`leaf:` / `node:`) and
 * odd-node duplication rule.
 */
export function buildMerkleInclusionProof(
  leaves: readonly string[],
  targetIndex: number
): MerkleInclusionProof | null {
  if (
    leaves.length === 0 ||
    !Number.isInteger(targetIndex) ||
    targetIndex < 0 ||
    targetIndex >= leaves.length
  ) {
    return null;
  }

  let level = leaves.map((leaf) => hashMerkleLeaf(leaf));
  const leafHash = level[targetIndex];
  let idx = targetIndex;
  const steps: MerkleProofStep[] = [];

  while (level.length > 1) {
    const isRightNode = idx % 2 === 1;
    const siblingHash = isRightNode ? level[idx - 1] : (level[idx + 1] ?? level[idx]);
    steps.push({
      position: isRightNode ? "left" : "right",
      hash: siblingHash,
    });

    const next: string[] = [];
    for (let i = 0; i < level.length; i += 2) {
      const left = level[i];
      const right = level[i + 1] ?? left;
      next.push(sha256Hex(`node:${left}:${right}`));
    }
    level = next;
    idx = Math.floor(idx / 2);
  }

  return {
    leafHash,
    leafIndex: targetIndex,
    leafCount: leaves.length,
    merkleRoot: level[0],
    steps,
  };
}

/**
 * Verifies a deterministic SHA-256 Merkle inclusion proof completely offline.
 */
export function verifyMerkleInclusionProof(proof: MerkleInclusionProof): boolean {
  if (!proof || typeof proof !== "object") return false;
  if (!Number.isInteger(proof.leafCount) || proof.leafCount < 1) return false;
  if (
    !Number.isInteger(proof.leafIndex) ||
    proof.leafIndex < 0 ||
    proof.leafIndex >= proof.leafCount
  ) {
    return false;
  }
  if (typeof proof.leafHash !== "string" || !HEX64_RE.test(proof.leafHash)) return false;
  if (typeof proof.merkleRoot !== "string" || !HEX64_RE.test(proof.merkleRoot)) return false;
  if (!Array.isArray(proof.steps)) return false;

  let expectedSteps = 0;
  let width = proof.leafCount;
  while (width > 1) {
    expectedSteps += 1;
    width = Math.ceil(width / 2);
  }
  if (proof.steps.length !== expectedSteps) return false;

  let current = proof.leafHash;
  let idx = proof.leafIndex;
  let levelWidth = proof.leafCount;
  for (const step of proof.steps) {
    if (!step || typeof step !== "object") return false;
    if (typeof step.hash !== "string" || !HEX64_RE.test(step.hash)) return false;
    const expectedPosition: "left" | "right" = idx % 2 === 1 ? "left" : "right";
    if (step.position !== expectedPosition) return false;
    if (idx % 2 === 0 && idx === levelWidth - 1 && step.hash !== current) {
      return false;
    }
    current =
      step.position === "left"
        ? sha256Hex(`node:${step.hash}:${current}`)
        : sha256Hex(`node:${current}:${step.hash}`);
    idx = Math.floor(idx / 2);
    levelWidth = Math.ceil(levelWidth / 2);
  }

  return current === proof.merkleRoot;
}
