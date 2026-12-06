import {
  getAssetSpec,
  getPrimaryAsset,
  isEvmChain,
  normalizeChainAddress,
  type ChainKey,
} from "@fiderail/spec";
import {
  canonicalizeJcs,
  sha256Hex,
  type SettlementAttestationReceiptV1,
  type VerificationFailureCode,
} from "@fiderail/zk-types";
import type {
  AttenuatedMandate,
  FirewallPolicy,
  MandateConstraints,
  MandateValidationResult,
  PaymentIntent,
  ResolvedFirewallPolicy,
} from "./types.js";

export const DEFAULT_FIREWALL_POLICY: Readonly<ResolvedFirewallPolicy> = Object.freeze({
  maxSingleTxUsdc: 1.0,
  maxDailyUsdc: 10.0,
  minTrustScore: 40,
  blockLoops: true,
  blockPayToDrift: true,
  blockSinglePayerConcentratedAboveUsdc: 0.05,
  allowUnknownMaxUsdc: 0.05,
  allowlist: [],
  blocklist: [],
});

export function serializeBody(body: unknown): string {
  if (typeof body === "string") return body;
  if (body === undefined || body === null) return "";
  return JSON.stringify(body);
}

export function normalizeEndpointKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const normPath = u.pathname.length > 1 ? u.pathname.replace(/\/+$/, "") || "/" : u.pathname;
    return `${u.origin.toLowerCase()}${normPath}`;
  } catch {
    return String(rawUrl || "").split("?")[0];
  }
}

export function computePaymentFingerprint(params: {
  method?: string;
  url: string;
  body?: unknown;
  chain: string;
  payTo: string;
  amountUsdc: number;
}): string {
  const bodyStr = serializeBody(params.body);
  return sha256Hex(
    `${String(params.method || "GET").toUpperCase()}|${String(params.url)}|${bodyStr}|${params.chain}|${params.payTo}|${Number(params.amountUsdc).toFixed(6)}`
  );
}

/**
 * Deterministic cryptographic digest binding exact quote terms
 * (method, URL, request body hash, chain, payTo, asset, amount) before approval/signing.
 * Accepts either a precomputed `bodyHash` or raw `body` (hashed via `sha256Hex(serializeBody(body))`).
 */
export function computeQuoteDigest(params: {
  method?: string;
  url: string;
  bodyHash?: string;
  body?: unknown;
  chain: string;
  payTo: string;
  asset?: string | null;
  amountUsdc: number;
}): string {
  const resolvedBodyHash =
    params.bodyHash !== undefined && params.bodyHash !== null && params.bodyHash !== ""
      ? String(params.bodyHash)
      : params.body !== undefined && params.body !== null
        ? sha256Hex(serializeBody(params.body))
        : "";
  return sha256Hex(
    `${String(params.method || "GET").toUpperCase()}|${String(params.url)}|${resolvedBodyHash}|${String(params.chain)}|${String(params.payTo)}|${String(params.asset || "")}|${Number(params.amountUsdc).toFixed(6)}`
  );
}

/**
 * Tamper-evident Settlement Attestation Receipt v1 (`fiderail-sar-v1`).
 * For salted JCS causal receipts, use `createSaltedDeliveryReceiptV2` from `@fiderail/zk-types`.
 */
export function computeDeliveryReceipt(params: {
  method?: string;
  url: string;
  body?: unknown;
  quoteDigest?: string;
  chain: string;
  payTo: string;
  amountUsdc: number;
  httpStatus?: number | null;
  responseBody?: string;
  delivered?: boolean;
}): SettlementAttestationReceiptV1 {
  return {
    version: "fiderail-sar-v1",
    quoteDigest: params.quoteDigest || "",
    requestHash: sha256Hex(
      `${String(params.method || "GET").toUpperCase()}|${String(params.url)}|${serializeBody(params.body)}`
    ),
    responseHash: sha256Hex(
      typeof params.responseBody === "string" ? params.responseBody : String(params.responseBody || "")
    ),
    chain: params.chain,
    payTo: params.payTo,
    amountUsdc: Number(Number(params.amountUsdc).toFixed(6)),
    httpStatus: params.httpStatus ?? null,
    delivered: Boolean(params.delivered),
    attestedAt: new Date().toISOString(),
  };
}

/**
 * Checks whether a quote asset is permitted under `allowedAssets` across all 4 chains x 2 stablecoins.
 * Accepts canonical symbols ("USDC", "EURC", "USDT", "USDT0") or exact contract/mint addresses.
 */
export function isAssetAllowed(
  chain: ChainKey,
  asset: string | null | undefined,
  allowedAssets: readonly string[] = ["USDC"],
  strictAssetCheck = false
): boolean {
  if (!Array.isArray(allowedAssets) || allowedAssets.length === 0) return true;
  if (!asset) return !strictAssetCheck;

  const evm = isEvmChain(chain);
  const normAsset = evm ? String(asset).trim().toLowerCase() : String(asset).trim();
  const matchedSpec = getAssetSpec(chain, asset);
  const primarySpec = getPrimaryAsset(chain);

  for (const allowed of allowedAssets) {
    if (!allowed || typeof allowed !== "string") continue;
    const token = allowed.trim();
    const tokenUpper = token.toUpperCase().replace("USD₮0", "USDT0");

    if (matchedSpec && matchedSpec.symbol === tokenUpper) {
      return true;
    }
    if (tokenUpper === primarySpec.symbol) {
      const primaryContract = evm ? primarySpec.contract.toLowerCase() : primarySpec.contract;
      if (normAsset.toUpperCase() === primarySpec.symbol || normAsset === primaryContract) {
        return true;
      }
    }
    const normAllowed = evm ? token.toLowerCase() : token;
    if (normAsset === normAllowed) return true;
  }
  return false;
}

const SECRET_RULES: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: "OPENAI_OR_STRIPE_KEY", re: /\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { id: "GITHUB_TOKEN", re: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { id: "AWS_ACCESS_KEY", re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: "GOOGLE_API_KEY", re: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { id: "PEM_PRIVATE_KEY", re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
  { id: "JWT_TOKEN", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  {
    id: "LABELED_PRIVATE_KEY_OR_SEED",
    re: /(?:private[_-]?key|mnemonic|seed[_-]?phrase)\s*[:=]\s*["']?(?:0x[0-9a-fA-F]{64}|[a-z]+(?:\s+[a-z]+){11,23})["']?/i,
  },
];

const PII_RULES: ReadonlyArray<{ id: string; re: RegExp }> = [
  { id: "EMAIL_PII", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { id: "SSN_PII", re: /\b\d{3}-\d{2}-\d{4}\b/ },
];

/**
 * Deterministic outbound scrubber ("Agents Have a Mouth" protection).
 */
export function scanOutboundSecrets(params: {
  url?: string;
  headers?: Record<string, unknown>;
  body?: unknown;
  blockPii?: boolean;
} = {}): { safe: boolean; matches: string[] } {
  const headerChunks: string[] = [];
  if (params.headers && typeof params.headers === "object") {
    for (const [k, v] of Object.entries(params.headers)) {
      const lk = k.toLowerCase();
      if (lk === "x-payment" || lk === "payment-signature") continue;
      headerChunks.push(`${k}: ${String(v ?? "")}`);
    }
  }
  const haystack = `${String(params.url || "")}\n${headerChunks.join("\n")}\n${serializeBody(params.body)}`;
  const matches: string[] = [];
  for (const rule of SECRET_RULES) {
    if (rule.re.test(haystack)) matches.push(rule.id);
  }
  if (params.blockPii) {
    for (const rule of PII_RULES) {
      if (rule.re.test(haystack)) matches.push(rule.id);
    }
  }
  return { safe: matches.length === 0, matches };
}

/**
 * Clamps caller/LLM-supplied policy against immutable host policy.
 * Callers can only tighten caps or raise minimum trust scores—never relax host guardrails.
 */
export function clampPolicy(
  hostPolicy: FirewallPolicy = {},
  callerPolicy: FirewallPolicy = {}
): FirewallPolicy {
  const host = hostPolicy && typeof hostPolicy === "object" ? hostPolicy : {};
  const caller = callerPolicy && typeof callerPolicy === "object" ? callerPolicy : {};
  const hostActive = Object.keys(host).length > 0;
  const out: FirewallPolicy = { ...caller };

  const minCapKeys = [
    "maxSingleTxUsdc",
    "maxDailyUsdc",
    "allowUnknownMaxUsdc",
    "hitlAboveUsdc",
    "blockSinglePayerConcentratedAboveUsdc",
  ] as const;

  for (const key of minCapKeys) {
    const hVal = host[key];
    const cVal = caller[key];
    if (hVal !== undefined && hVal !== null && Number.isFinite(Number(hVal))) {
      if (cVal !== undefined && cVal !== null && Number.isFinite(Number(cVal))) {
        out[key] = Math.min(Number(hVal), Number(cVal));
      } else {
        out[key] = Number(hVal);
      }
    }
  }

  if (
    host.minTrustScore !== undefined &&
    host.minTrustScore !== null &&
    Number.isFinite(Number(host.minTrustScore))
  ) {
    const cMin =
      caller.minTrustScore !== undefined &&
      caller.minTrustScore !== null &&
      Number.isFinite(Number(caller.minTrustScore))
        ? Number(caller.minTrustScore)
        : 0;
    out.minTrustScore = Math.max(Number(host.minTrustScore), cMin);
  }

  for (const flagKey of ["blockLoops", "blockPayToDrift", "blockOutboundSecrets", "blockPii"] as const) {
    if (host[flagKey] === true) {
      out[flagKey] = true;
    }
  }

  if (Array.isArray(host.blocklist) || Array.isArray(caller.blocklist)) {
    out.blocklist = [...new Set([...(host.blocklist || []), ...(caller.blocklist || [])])];
  }

  if (Array.isArray(host.allowlist)) {
    if (Array.isArray(caller.allowlist) && caller.allowlist.length > 0) {
      const hostSet = new Set(host.allowlist.map((a) => String(a).toLowerCase()));
      out.allowlist = caller.allowlist.filter((a) => hostSet.has(String(a).toLowerCase()));
    } else {
      out.allowlist = [...host.allowlist];
    }
  } else if (hostActive) {
    out.allowlist = [];
  }

  if (Array.isArray(host.trustedSeeds)) {
    if (Array.isArray(caller.trustedSeeds) && caller.trustedSeeds.length > 0) {
      const hostSeeds = new Set(host.trustedSeeds.map((a) => String(a).toLowerCase()));
      out.trustedSeeds = caller.trustedSeeds.filter((a) => hostSeeds.has(String(a).toLowerCase()));
    } else {
      out.trustedSeeds = [...host.trustedSeeds];
    }
  } else if (hostActive) {
    out.trustedSeeds = [];
  }

  if (Array.isArray(host.allowedAssets)) {
    if (Array.isArray(caller.allowedAssets) && caller.allowedAssets.length > 0) {
      const hostAssetSet = new Set(host.allowedAssets.map((a) => String(a).toLowerCase()));
      const intersected = caller.allowedAssets.filter((a) =>
        hostAssetSet.has(String(a).toLowerCase())
      );
      out.allowedAssets = intersected.length > 0 ? intersected : [...host.allowedAssets];
    } else {
      out.allowedAssets = [...host.allowedAssets];
    }
  }

  return out;
}

function isSubsetCaseInsensitive(child: readonly string[], parent: readonly string[]): boolean {
  const pSet = new Set(parent.map((x) => x.toLowerCase()));
  return child.every((x) => pSet.has(x.toLowerCase()));
}

/**
 * Canonical RFC 8785 JCS signing payload for an Attenuated Capability Mandate.
 * Detached `proof` is deliberately excluded so signatures bind exact capability terms.
 */
export function createMandateSigningPayload(mandate: Omit<AttenuatedMandate, "proof">): string {
  return `fiderail-mandate-v1:${canonicalizeJcs({
    mandateId: mandate.mandateId,
    parentMandateId: mandate.parentMandateId ?? null,
    rootIssuer: mandate.rootIssuer,
    subject: mandate.subject,
    mode: mandate.mode,
    status: mandate.status,
    constraints: mandate.constraints,
    issuedAt: mandate.issuedAt,
    expiresAt: mandate.expiresAt,
    proofType: mandate.proofType,
  })}`;
}

/**
 * Pure deterministic verifier for hierarchical Attenuated Capability Mandates.
 * Enforces strict monotonic attenuation down multi-agent delegation trees (UCAN/Biscuit semantics):
 * permissions may ONLY narrow at each hop—never expand.
 */
export function validateMandateChain(
  chain: readonly AttenuatedMandate[],
  intent: PaymentIntent,
  options: {
    nowMs?: number;
    spentUnderMandateUsd?: number;
    revokedMandateIds?: ReadonlySet<string>;
    requireSignatures?: boolean;
    verifySignature?: (
      mandate: AttenuatedMandate,
      signingPayload: string,
      expectedSigner: string
    ) => boolean;
  } = {}
): MandateValidationResult {
  const nowMs = options.nowMs ?? Date.now();
  const spent = Math.max(0, Number(options.spentUnderMandateUsd) || 0);
  const revoked = options.revokedMandateIds || new Set<string>();
  const checkSignatures = Boolean(options.requireSignatures || options.verifySignature);
  const reasons: string[] = [];

  if (!Array.isArray(chain) || chain.length === 0) {
    return {
      valid: false,
      failureCode: "ATTENUATION_VIOLATION",
      reasons: ["EMPTY_MANDATE_CHAIN"],
      effectiveConstraints: null,
    };
  }

  let failCode: VerificationFailureCode | null = null;
  const recordFail = (code: VerificationFailureCode, reason: string) => {
    if (!failCode) failCode = code;
    reasons.push(reason);
  };

  for (let i = 0; i < chain.length; i += 1) {
    const m = chain[i];
    if (revoked.has(m.mandateId) || m.status === "REVOKED") {
      recordFail("REVOKED", `MANDATE_REVOKED:${m.mandateId}`);
    } else if (m.status === "SUSPENDED") {
      recordFail("REVOKED", `MANDATE_SUSPENDED:${m.mandateId}`);
    } else if (m.status === "EXPIRED" || Date.parse(m.expiresAt) <= nowMs) {
      recordFail("EXPIRED", `MANDATE_EXPIRED:${m.mandateId}`);
    }

    if (checkSignatures) {
      const expectedSigner = i === 0 ? m.rootIssuer : chain[i - 1].subject;
      const signingPayload = createMandateSigningPayload(m);
      if (
        !m.proof ||
        typeof options.verifySignature !== "function" ||
        !options.verifySignature(m, signingPayload, expectedSigner)
      ) {
        recordFail("SIGNATURE_INVALID", `MANDATE_SIGNATURE_INVALID:${m.mandateId}`);
      }
    }

    if (i > 0) {
      const parent = chain[i - 1];
      if (
        (m.parentMandateId && m.parentMandateId !== parent.mandateId) ||
        (checkSignatures && m.parentMandateId !== parent.mandateId)
      ) {
        recordFail("ATTENUATION_VIOLATION", `BROKEN_PARENT_LINK:${m.mandateId}`);
      }
      if (m.rootIssuer !== parent.rootIssuer) {
        recordFail("ATTENUATION_VIOLATION", `ROOT_ISSUER_MISMATCH:${m.mandateId}`);
      }
      if (Date.parse(m.expiresAt) > Date.parse(parent.expiresAt)) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_EXPIRY_EXCEEDS_PARENT:${m.mandateId}`);
      }
      if (parent.mode === "SPECIFIED" && m.mode !== "SPECIFIED") {
        recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_SPECIFIED_MODE:${m.mandateId}`);
      }
      if (m.constraints.maxSingleTxUsd > parent.constraints.maxSingleTxUsd) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_MAX_SINGLE_EXCEEDS_PARENT:${m.mandateId}`);
      }
      if (m.constraints.maxTotalUsd > parent.constraints.maxTotalUsd) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_MAX_TOTAL_EXCEEDS_PARENT:${m.mandateId}`);
      }
      if (m.constraints.minTrustScore < parent.constraints.minTrustScore) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_LOWERED_MIN_TRUST:${m.mandateId}`);
      }
      if (parent.constraints.blockLoops && !m.constraints.blockLoops) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_DISABLED_LOOP_BLOCK:${m.mandateId}`);
      }
      if (!isSubsetCaseInsensitive(m.constraints.allowedChains, parent.constraints.allowedChains)) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_CHAINS:${m.mandateId}`);
      }
      if (!isSubsetCaseInsensitive(m.constraints.allowedAssets, parent.constraints.allowedAssets)) {
        recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_ASSETS:${m.mandateId}`);
      }
      if (parent.constraints.allowedDomains && parent.constraints.allowedDomains.length > 0) {
        if (
          !m.constraints.allowedDomains ||
          m.constraints.allowedDomains.length === 0 ||
          !isSubsetCaseInsensitive(m.constraints.allowedDomains, parent.constraints.allowedDomains)
        ) {
          recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_DOMAINS:${m.mandateId}`);
        }
      }
      if (parent.constraints.allowedPayees && parent.constraints.allowedPayees.length > 0) {
        if (
          !m.constraints.allowedPayees ||
          m.constraints.allowedPayees.length === 0 ||
          !isSubsetCaseInsensitive(m.constraints.allowedPayees, parent.constraints.allowedPayees)
        ) {
          recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_PAYEES:${m.mandateId}`);
        }
      }
      if (parent.constraints.allowedServiceTags && parent.constraints.allowedServiceTags.length > 0) {
        if (
          !m.constraints.allowedServiceTags ||
          m.constraints.allowedServiceTags.length === 0 ||
          !isSubsetCaseInsensitive(
            m.constraints.allowedServiceTags,
            parent.constraints.allowedServiceTags
          )
        ) {
          recordFail("ATTENUATION_VIOLATION", `CHILD_WIDENED_SERVICE_TAGS:${m.mandateId}`);
        }
      }
    }
  }

  const leaf = chain[chain.length - 1];
  const c: MandateConstraints = leaf.constraints;

  if (!c.allowedChains.includes(intent.chain)) {
    recordFail("ATTENUATION_VIOLATION", `INTENT_CHAIN_NOT_ALLOWED:${intent.chain}`);
  }
  if (!isAssetAllowed(intent.chain, intent.assetContract || intent.assetSymbol, c.allowedAssets, true)) {
    recordFail("ATTENUATION_VIOLATION", `INTENT_ASSET_NOT_ALLOWED:${intent.assetSymbol}`);
  }
  if (intent.amountUsd > c.maxSingleTxUsd + 1e-9) {
    recordFail(
      "ATTENUATION_VIOLATION",
      `INTENT_EXCEEDS_MANDATE_SINGLE_CAP:${intent.amountUsd}>${c.maxSingleTxUsd}`
    );
  }
  if (spent + intent.amountUsd > c.maxTotalUsd + 1e-9) {
    recordFail(
      "ATTENUATION_VIOLATION",
      `INTENT_EXCEEDS_MANDATE_TOTAL_CAP:${(spent + intent.amountUsd).toFixed(6)}>${c.maxTotalUsd}`
    );
  }
  if (c.allowedPayees && c.allowedPayees.length > 0) {
    const normPayee = normalizeChainAddress(intent.chain, intent.payee);
    const allowedSet = new Set(c.allowedPayees.map((p) => normalizeChainAddress(intent.chain, p)));
    if (!allowedSet.has(normPayee)) {
      recordFail("ATTENUATION_VIOLATION", `INTENT_PAYEE_NOT_ALLOWED:${normPayee}`);
    }
  }
  if (c.allowedDomains && c.allowedDomains.length > 0) {
    const domain = (intent.domain || "").trim().toLowerCase();
    const allowedDomains = new Set(c.allowedDomains.map((d) => d.trim().toLowerCase()));
    if (!domain || !allowedDomains.has(domain)) {
      recordFail("ATTENUATION_VIOLATION", `INTENT_DOMAIN_NOT_ALLOWED:${domain || "none"}`);
    }
  }
  if (c.allowedServiceTags && c.allowedServiceTags.length > 0) {
    const allowedTags = new Set(c.allowedServiceTags.map((t) => t.trim().toLowerCase()));
    const intentTags = (intent.serviceTags || []).map((t) => t.trim().toLowerCase());
    if (!intentTags.some((t) => allowedTags.has(t))) {
      recordFail("ATTENUATION_VIOLATION", `INTENT_SERVICE_TAG_NOT_ALLOWED`);
    }
  }

  return {
    valid: failCode === null,
    failureCode: failCode,
    reasons,
    effectiveConstraints: c,
  };
}
