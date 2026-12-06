import crypto from "node:crypto";
import {
  createMandateSigningPayload,
  validateMandateChain,
  type AttenuatedMandate,
  type MandateConstraints,
  type MandateMode,
  type MandateValidationResult,
  type PaymentIntent,
} from "@fiderail/core";

const ED25519_ID_PREFIX = "ed25519:";

export interface MandateKeypair {
  identity: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

/**
 * Encodes an Ed25519 SPKI public key into a self-contained offline-verifiable identity string.
 * Format: `ed25519:<base64url-spki-der>`
 */
export function encodeEd25519Identity(publicKeyPem: string): string {
  const keyObj = crypto.createPublicKey(publicKeyPem);
  const spkiDer = keyObj.export({ type: "spki", format: "der" }) as Buffer;
  return `${ED25519_ID_PREFIX}${spkiDer.toString("base64url")}`;
}

/**
 * Decodes an `ed25519:<base64url-spki-der>` identity (or raw SPKI PEM) back into a crypto.KeyObject.
 */
export function decodeEd25519Identity(identity: string): crypto.KeyObject | null {
  if (!identity || typeof identity !== "string") return null;
  try {
    if (identity.startsWith(ED25519_ID_PREFIX)) {
      const der = Buffer.from(identity.slice(ED25519_ID_PREFIX.length), "base64url");
      return crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    }
    if (identity.includes("BEGIN PUBLIC KEY")) {
      return crypto.createPublicKey(identity);
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Generates an Ed25519 keypair for a root human authority, orchestrator agent, or sub-agent.
 * Private keys stay 100% local on the user's or agent's machine (Zero Custody).
 */
export function generateMandateKeypair(): MandateKeypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const privateKeyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    identity: encodeEd25519Identity(publicKeyPem),
    publicKeyPem,
    privateKeyPem,
  };
}

function deriveIdentityFromPrivateKey(privateKeyPem: string): string {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const pubKey = crypto.createPublicKey(privKey);
  const spkiDer = pubKey.export({ type: "spki", format: "der" }) as Buffer;
  return `${ED25519_ID_PREFIX}${spkiDer.toString("base64url")}`;
}

function isSubsetCI(child: readonly string[], parent: readonly string[]): boolean {
  const set = new Set(parent.map((v) => v.toLowerCase()));
  return child.every((v) => set.has(v.toLowerCase()));
}

/**
 * Issues and Ed25519-signs a root Attenuated Capability Mandate (`SPECIFIED` or `BOUNDED`).
 */
export function issueRootMandate(params: {
  issuerPrivateKeyPem: string;
  subjectIdentity: string;
  mode: MandateMode;
  constraints: MandateConstraints;
  ttlSec?: number;
  expiresAt?: string;
  issuedAt?: string;
  mandateId?: string;
}): AttenuatedMandate {
  const rootIssuer = deriveIdentityFromPrivateKey(params.issuerPrivateKeyPem);
  const nowMs = params.issuedAt ? Date.parse(params.issuedAt) : Date.now();
  const issuedAt = new Date(nowMs).toISOString();
  const expiresAt =
    params.expiresAt ||
    new Date(nowMs + Math.max(10, Number(params.ttlSec ?? 3600)) * 1000).toISOString();

  const unsigned: Omit<AttenuatedMandate, "proof"> = {
    mandateId: params.mandateId || `mnd_root_${crypto.randomBytes(8).toString("hex")}`,
    parentMandateId: null,
    rootIssuer,
    subject: params.subjectIdentity,
    mode: params.mode,
    status: "ACTIVE",
    constraints: params.constraints,
    issuedAt,
    expiresAt,
    proofType: "ed25519",
  };

  const payload = createMandateSigningPayload(unsigned);
  const proof = crypto
    .sign(null, Buffer.from(payload, "utf8"), params.issuerPrivateKeyPem)
    .toString("base64");

  return { ...unsigned, proof };
}

/**
 * Offline monotonic sub-agent delegation (UCAN/Biscuit style).
 * An orchestrator agent signs a strictly narrower child mandate using its own private key
 * (which MUST correspond to `parentMandate.subject`), with zero central server approval.
 */
export function delegateChildMandate(params: {
  parentMandate: AttenuatedMandate;
  parentPrivateKeyPem: string;
  childSubjectIdentity: string;
  mode?: MandateMode;
  constraints: Partial<MandateConstraints>;
  ttlSec?: number;
  expiresAt?: string;
  issuedAt?: string;
  mandateId?: string;
}): AttenuatedMandate {
  const parent = params.parentMandate;
  const signerIdentity = deriveIdentityFromPrivateKey(params.parentPrivateKeyPem);
  if (signerIdentity !== parent.subject) {
    throw new Error(
      "Attenuation signer mismatch: parentPrivateKeyPem does not match parentMandate.subject."
    );
  }
  if (parent.status !== "ACTIVE") {
    throw new Error(`Cannot delegate from non-ACTIVE parent mandate (${parent.status}).`);
  }

  const nowMs = params.issuedAt ? Date.parse(params.issuedAt) : Date.now();
  const issuedAt = new Date(nowMs).toISOString();
  const parentExpMs = Date.parse(parent.expiresAt);
  const requestedExpMs = params.expiresAt
    ? Date.parse(params.expiresAt)
    : params.ttlSec !== undefined
      ? nowMs + Math.max(1, Number(params.ttlSec)) * 1000
      : parentExpMs;

  if (requestedExpMs > parentExpMs) {
    throw new Error("Monotonic attenuation violation: child expiresAt exceeds parent expiresAt.");
  }

  const nextMode: MandateMode = params.mode ?? parent.mode;
  if (parent.mode === "SPECIFIED" && nextMode !== "SPECIFIED") {
    throw new Error("Monotonic attenuation violation: cannot widen SPECIFIED mode to BOUNDED.");
  }

  const p = parent.constraints;
  const req = params.constraints || {};

  const maxSingleTxUsd = req.maxSingleTxUsd ?? p.maxSingleTxUsd;
  const maxTotalUsd = req.maxTotalUsd ?? p.maxTotalUsd;
  const minTrustScore = req.minTrustScore ?? p.minTrustScore;
  const blockLoops = req.blockLoops ?? p.blockLoops;
  const allowedChains = req.allowedChains ?? [...p.allowedChains];
  const allowedAssets = req.allowedAssets ?? [...p.allowedAssets];
  const allowedDomains = req.allowedDomains ?? (p.allowedDomains ? [...p.allowedDomains] : undefined);
  const allowedPayees = req.allowedPayees ?? (p.allowedPayees ? [...p.allowedPayees] : undefined);
  const allowedServiceTags =
    req.allowedServiceTags ?? (p.allowedServiceTags ? [...p.allowedServiceTags] : undefined);

  if (maxSingleTxUsd > p.maxSingleTxUsd) {
    throw new Error("Monotonic attenuation violation: child maxSingleTxUsd exceeds parent.");
  }
  if (maxTotalUsd > p.maxTotalUsd) {
    throw new Error("Monotonic attenuation violation: child maxTotalUsd exceeds parent.");
  }
  if (minTrustScore < p.minTrustScore) {
    throw new Error("Monotonic attenuation violation: child minTrustScore is lower than parent.");
  }
  if (p.blockLoops && !blockLoops) {
    throw new Error("Monotonic attenuation violation: child cannot disable parent blockLoops.");
  }
  if (!isSubsetCI(allowedChains, p.allowedChains)) {
    throw new Error("Monotonic attenuation violation: child allowedChains widens parent.");
  }
  if (!isSubsetCI(allowedAssets, p.allowedAssets)) {
    throw new Error("Monotonic attenuation violation: child allowedAssets widens parent.");
  }
  if (p.allowedDomains && p.allowedDomains.length > 0) {
    if (!allowedDomains || allowedDomains.length === 0 || !isSubsetCI(allowedDomains, p.allowedDomains)) {
      throw new Error("Monotonic attenuation violation: child allowedDomains widens parent.");
    }
  }
  if (p.allowedPayees && p.allowedPayees.length > 0) {
    if (!allowedPayees || allowedPayees.length === 0 || !isSubsetCI(allowedPayees, p.allowedPayees)) {
      throw new Error("Monotonic attenuation violation: child allowedPayees widens parent.");
    }
  }
  if (p.allowedServiceTags && p.allowedServiceTags.length > 0) {
    if (
      !allowedServiceTags ||
      allowedServiceTags.length === 0 ||
      !isSubsetCI(allowedServiceTags, p.allowedServiceTags)
    ) {
      throw new Error("Monotonic attenuation violation: child allowedServiceTags widens parent.");
    }
  }

  const childConstraints: MandateConstraints = {
    maxSingleTxUsd,
    maxTotalUsd,
    allowedChains,
    allowedAssets,
    ...(allowedPayees ? { allowedPayees } : {}),
    ...(allowedDomains ? { allowedDomains } : {}),
    ...(allowedServiceTags ? { allowedServiceTags } : {}),
    minTrustScore,
    blockLoops,
  };

  const unsigned: Omit<AttenuatedMandate, "proof"> = {
    mandateId: params.mandateId || `mnd_sub_${crypto.randomBytes(8).toString("hex")}`,
    parentMandateId: parent.mandateId,
    rootIssuer: parent.rootIssuer,
    subject: params.childSubjectIdentity,
    mode: nextMode,
    status: "ACTIVE",
    constraints: childConstraints,
    issuedAt,
    expiresAt: new Date(requestedExpMs).toISOString(),
    proofType: "ed25519",
  };

  const payload = createMandateSigningPayload(unsigned);
  const proof = crypto
    .sign(null, Buffer.from(payload, "utf8"), params.parentPrivateKeyPem)
    .toString("base64");

  return { ...unsigned, proof };
}

/**
 * Verifies an Ed25519 signature over a mandate's canonical JCS payload against `expectedSigner`.
 * `signingPayload` may be omitted (auto-computed from `mandate`); when supplied, it MUST match
 * `createMandateSigningPayload(mandate)` exactly or verification returns `false`.
 */
export function verifyEd25519MandateSignature(
  mandate: AttenuatedMandate,
  expectedSigner?: string
): boolean;
export function verifyEd25519MandateSignature(
  mandate: AttenuatedMandate,
  signingPayload: string | undefined,
  expectedSigner: string
): boolean;
export function verifyEd25519MandateSignature(
  mandate: AttenuatedMandate,
  signingPayloadOrExpectedSigner?: string,
  expectedSignerArg?: string
): boolean {
  if (!mandate || !mandate.proof || mandate.proofType !== "ed25519") return false;
  const canonicalPayload = createMandateSigningPayload(mandate);

  let expectedSigner: string;
  if (expectedSignerArg !== undefined) {
    if (
      signingPayloadOrExpectedSigner !== undefined &&
      signingPayloadOrExpectedSigner !== canonicalPayload
    ) {
      return false;
    }
    expectedSigner = expectedSignerArg;
  } else if (signingPayloadOrExpectedSigner !== undefined) {
    expectedSigner = signingPayloadOrExpectedSigner;
  } else {
    if (mandate.parentMandateId) return false;
    expectedSigner = mandate.rootIssuer;
  }

  const pubKey = decodeEd25519Identity(expectedSigner);
  if (!pubKey) return false;
  try {
    return crypto.verify(
      null,
      Buffer.from(canonicalPayload, "utf8"),
      pubKey,
      Buffer.from(mandate.proof, "base64")
    );
  } catch {
    return false;
  }
}

/**
 * Offline cryptographic verification of a complete Attenuated Capability Mandate chain.
 */
export function verifySignedMandateChain(
  chain: readonly AttenuatedMandate[],
  intent: PaymentIntent,
  options: {
    nowMs?: number;
    spentUnderMandateUsd?: number;
    revokedMandateIds?: ReadonlySet<string>;
  } = {}
): MandateValidationResult {
  return validateMandateChain(chain, intent, {
    ...options,
    requireSignatures: true,
    verifySignature: verifyEd25519MandateSignature,
  });
}
