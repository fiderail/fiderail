import type http from "node:http";
import {
  getChainSpec,
  getPrimaryAssetContract,
  normalizeChainAddress,
  normalizeChainName,
  type ChainKey,
} from "@fiderail/spec";
import type {
  AgentTrustLookupResult,
  PayerActivitySummary,
  TrustEngine,
} from "@fiderail/core";

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {}
) {
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    ...extraHeaders,
  });
  res.end(JSON.stringify(payload, null, 2));
}

export interface TrustProviderHookOptions {
  engine: TrustEngine;
  minTrustScore?: number;
  blockLoops?: boolean;
  blockConcentratedAboveUsdc?: number;
  allowUnknown?: boolean;
  allowUnknownMaxUsdc?: number;
}

export interface BeforeSettleContext {
  chain?: string;
  network?: string;
  payer?: string;
  buyer?: string;
  from?: string;
  amountUsdc?: number | string | null;
  amountAtomic?: number | string | null;
}

export type PayerRole = "PAYEE_INDEXED" | "PURE_PAYER" | "UNVERIFIED";

export interface BeforeSettleVerdict {
  allow: boolean;
  decision: "ALLOW" | "WARN" | "REJECT";
  reason: string;
  chain: ChainKey;
  payer: string;
  payerRole: PayerRole;
  payerActivity: PayerActivitySummary | null;
  trustScore: number | null;
  tier: string;
  riskFlags: string[];
  trustProfile: AgentTrustLookupResult;
  provider: "fiderail";
  spec: "x402-trust-provider-2299";
  checkedAt: string;
}

/**
 * x402#2299 Trust-Provider adapter (`onBeforeSettle` behavioral risk screening).
 * Supports all 4 locked chains (Base, Solana, Arbitrum, Polygon) with zero custody.
 */
export function createTrustProviderHook({
  engine,
  minTrustScore = 0,
  blockLoops = true,
  blockConcentratedAboveUsdc = 0.05,
  allowUnknown = true,
  allowUnknownMaxUsdc = 0.05,
}: TrustProviderHookOptions) {
  if (!engine || typeof engine.getAgentTrust !== "function") {
    throw new Error("A valid FideRail trust engine instance is required for Trust-Provider.");
  }

  async function onBeforeSettle(context: BeforeSettleContext = {}): Promise<BeforeSettleVerdict> {
    const chainInput = context.chain || context.network;
    const chain = normalizeChainName(chainInput);
    if (!chain) {
      throw new Error(
        `Unsupported chain/network "${chainInput}". Expected Base, Solana, Arbitrum, or Polygon.`
      );
    }
    const payerInput = context.payer || context.buyer || context.from;
    const payer = normalizeChainAddress(chain, payerInput);
    if (!payer) {
      throw new Error("A non-empty payer/buyer wallet address is required.");
    }

    const amountUsdc =
      context.amountUsdc !== undefined && context.amountUsdc !== null
        ? Number(context.amountUsdc)
        : context.amountAtomic !== undefined && context.amountAtomic !== null
          ? Number(context.amountAtomic) / 1e6
          : 0;

    const [profile, payerActivity] = await Promise.all([
      engine.getAgentTrust(chain, payer),
      typeof engine.getPayerActivity === "function"
        ? engine.getPayerActivity(chain, payer)
        : Promise.resolve(null),
    ]);
    const flags = [...(profile.riskFlags || [])];
    const hasActivePayerHistory = Boolean(payerActivity && payerActivity.txCount > 0);
    const payerRole: PayerRole = profile.found
      ? "PAYEE_INDEXED"
      : hasActivePayerHistory
        ? "PURE_PAYER"
        : "UNVERIFIED";

    let allow = true;
    let decision: "ALLOW" | "WARN" | "REJECT" = "ALLOW";
    let reason = "TRUST_PROVIDER_APPROVED";

    if (!profile.found && hasActivePayerHistory && payerActivity) {
      if (blockLoops && payerActivity.hasReciprocalLoop) {
        if (!flags.includes("RECIPROCAL_LOOP")) {
          flags.push("RECIPROCAL_LOOP");
        }
        allow = false;
        decision = "REJECT";
        reason = "RECIPROCAL_LOOP_DETECTED";
      } else if (payerActivity.distinctPayees >= 2 && payerActivity.txCount >= 3) {
        allow = true;
        decision = "ALLOW";
        reason = "PURE_PAYER_CROSS_ECOSYSTEM_VERIFIED";
      } else if (minTrustScore === 0) {
        allow = true;
        decision = "ALLOW";
        reason = "PURE_PAYER_ACTIVITY_VERIFIED";
      } else if (
        !allowUnknown ||
        (Number.isFinite(amountUsdc) && amountUsdc > 0 && amountUsdc > allowUnknownMaxUsdc)
      ) {
        allow = false;
        decision = "REJECT";
        reason = "PURE_PAYER_NO_PAYEE_SCORE_ABOVE_CAP";
      } else {
        allow = true;
        decision = "WARN";
        reason = "PURE_PAYER_NO_PAYEE_SCORE_MICRO_ALLOWED";
      }
    } else if (!profile.found) {
      if (
        !allowUnknown ||
        (Number.isFinite(amountUsdc) && amountUsdc > 0 && amountUsdc > allowUnknownMaxUsdc)
      ) {
        allow = false;
        decision = "REJECT";
        reason = "UNKNOWN_PAYER_ABOVE_CAP";
      } else {
        allow = true;
        decision = "WARN";
        reason = "UNKNOWN_PAYER_WITHIN_MICRO_CAP";
      }
    } else if (
      blockLoops &&
      (flags.includes("RECIPROCAL_LOOP") || Boolean(payerActivity?.hasReciprocalLoop))
    ) {
      if (!flags.includes("RECIPROCAL_LOOP")) {
        flags.push("RECIPROCAL_LOOP");
      }
      allow = false;
      decision = "REJECT";
      reason = "RECIPROCAL_LOOP_DETECTED";
    } else if (
      flags.includes("SINGLE_PAYER_CONCENTRATED") &&
      Number.isFinite(amountUsdc) &&
      amountUsdc > blockConcentratedAboveUsdc
    ) {
      allow = false;
      decision = "REJECT";
      reason = "SINGLE_PAYER_CONCENTRATED_ABOVE_CAP";
    } else if (
      flags.includes("ISOLATED_PAYER_FARM") &&
      Number.isFinite(amountUsdc) &&
      amountUsdc > blockConcentratedAboveUsdc
    ) {
      allow = false;
      decision = "REJECT";
      reason = "ISOLATED_PAYER_FARM_ABOVE_CAP";
    } else if (minTrustScore > 0 && (profile.creditScore ?? 0) < minTrustScore) {
      allow = false;
      decision = "REJECT";
      reason = "TRUST_SCORE_BELOW_THRESHOLD";
    }

    return {
      allow,
      decision,
      reason,
      chain,
      payer,
      payerRole,
      payerActivity,
      trustScore: profile.creditScore ?? null,
      tier: profile.tier,
      riskFlags: flags,
      trustProfile: profile,
      provider: "fiderail",
      spec: "x402-trust-provider-2299",
      checkedAt: new Date().toISOString(),
    };
  }

  return { onBeforeSettle };
}

export interface SellerGuardOptions {
  payToBase?: string;
  payToSolana?: string;
  payToArbitrum?: string;
  payToPolygon?: string;
  priceUsdc?: number;
  resourceUrl?: string;
  serviceName?: string;
  description?: string;
  tags?: string[];
  engine?: TrustEngine | null;
  facilitatorVerifyUrl?: string | null;
  verifyPayment?: ((proof: string, req: http.IncomingMessage) => Promise<boolean> | boolean) | null;
  allowUnverifiedProofForDev?: boolean;
  blockFlaggedBuyers?: boolean;
  minBuyerTrustScore?: number;
  fetchImpl?: typeof globalThis.fetch;
}

/**
 * Non-custodial seller-side HTTP 402 adapter across all 4 locked chains.
 * Issues x402 challenges directly to the seller's own wallets, filters sybil buyers via
 * x402#2299 Trust-Provider, and exposes `/.well-known/fiderail-service.json`.
 */
export function createFideRailSellerGuard({
  payToBase = "",
  payToSolana = "",
  payToArbitrum = "",
  payToPolygon = "",
  priceUsdc = 0.01,
  resourceUrl,
  serviceName = "FideRail Protected API",
  description = "x402 protected service endpoint",
  tags = [],
  engine = null,
  facilitatorVerifyUrl = null,
  verifyPayment = null,
  allowUnverifiedProofForDev = false,
  blockFlaggedBuyers = true,
  minBuyerTrustScore = 0,
  fetchImpl = globalThis.fetch,
}: SellerGuardOptions = {}) {
  const payees: Partial<Record<ChainKey, string>> = {};
  if (payToBase) payees.base = normalizeChainAddress("base", payToBase);
  if (payToSolana) payees.solana = normalizeChainAddress("solana", payToSolana);
  if (payToArbitrum) payees.arbitrum = normalizeChainAddress("arbitrum", payToArbitrum);
  if (payToPolygon) payees.polygon = normalizeChainAddress("polygon", payToPolygon);

  if (Object.keys(payees).length === 0) {
    throw new Error(
      "At least one seller receiving wallet (payToBase, payToSolana, payToArbitrum, or payToPolygon) is required."
    );
  }

  const trustHook =
    engine && blockFlaggedBuyers
      ? createTrustProviderHook({
          engine,
          minTrustScore: minBuyerTrustScore,
          blockLoops: true,
          blockConcentratedAboveUsdc: Number.POSITIVE_INFINITY,
          allowUnknown: true,
          allowUnknownMaxUsdc: Number.POSITIVE_INFINITY,
        })
      : null;

  const atomicAmount = String(Math.round(Number(priceUsdc) * 1e6));

  function buildAccepts() {
    const accepts: Array<Record<string, unknown>> = [];
    for (const [chainKey, payTo] of Object.entries(payees) as Array<[ChainKey, string]>) {
      const chainSpec = getChainSpec(chainKey);
      const asset = getPrimaryAssetContract(chainKey);
      accepts.push({
        scheme: "exact",
        network: chainSpec.caip2,
        amount: atomicAmount,
        asset,
        payTo,
        maxTimeoutSeconds: 60,
        ...(chainSpec.vm === "evm" ? { extra: { name: "USD Coin", version: "2" } } : {}),
      });
    }
    return accepts;
  }

  function buildServiceDescriptor() {
    return {
      x402Version: 2,
      type: "http",
      serviceName,
      description,
      resource: resourceUrl || "/",
      tags,
      accepts: buildAccepts(),
    };
  }

  async function verifyProof(proof: string, req: http.IncomingMessage): Promise<boolean> {
    const trimmed = typeof proof === "string" ? proof.trim() : "";
    if (!trimmed || Buffer.byteLength(trimmed, "utf8") > 8192) {
      return false;
    }
    if (typeof verifyPayment === "function") {
      return Boolean(await verifyPayment(trimmed, req));
    }
    if (facilitatorVerifyUrl) {
      const res = await fetchImpl(facilitatorVerifyUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          x402Version: 2,
          paymentHeader: trimmed,
          accepts: buildAccepts(),
        }),
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) return false;
      const data = (await res.json().catch(() => ({}))) as Record<string, any>;
      return data.isValid === true || data.valid === true;
    }
    return Boolean(allowUnverifiedProofForDev && trimmed.length > 0);
  }

  async function handleRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    next?: () => Promise<void> | void
  ) {
    const url = new URL(req.url || "/", "http://localhost");
    if (req.method === "GET" && url.pathname === "/.well-known/fiderail-service.json") {
      sendJson(res, 200, buildServiceDescriptor());
      return;
    }

    if (trustHook) {
      const buyerAddr = req.headers["x-buyer-address"];
      const buyerChain = normalizeChainName(req.headers["x-buyer-chain"]);
      if (buyerAddr && buyerChain) {
        const verdict = await trustHook.onBeforeSettle({
          chain: buyerChain,
          payer: String(buyerAddr),
          amountUsdc: Number(priceUsdc),
        });
        if (!verdict.allow) {
          sendJson(res, 403, {
            error: "Buyer wallet blocked by FideRail anti-sybil seller guard",
            reason: verdict.reason,
            riskFlags: verdict.riskFlags,
            trustProfile: verdict.trustProfile,
          });
          return;
        }
      }
    }

    const proofHeader = req.headers["x-payment"] || req.headers["payment-signature"];
    const proof = Array.isArray(proofHeader) ? proofHeader[0] : proofHeader;
    const challenge = {
      x402Version: 2,
      error: "Payment Required",
      resource: { url: resourceUrl || url.pathname, description },
      accepts: buildAccepts(),
    };

    if (!proof) {
      const encoded = Buffer.from(JSON.stringify(challenge)).toString("base64");
      sendJson(res, 402, challenge, {
        "X-PAYMENT-REQUIRED": encoded,
        "PAYMENT-REQUIRED": encoded,
      });
      return;
    }

    const valid = await verifyProof(proof, req);
    if (!valid) {
      const encoded = Buffer.from(JSON.stringify(challenge)).toString("base64");
      sendJson(
        res,
        402,
        { ...challenge, error: "Invalid payment proof" },
        {
          "X-PAYMENT-REQUIRED": encoded,
          "PAYMENT-REQUIRED": encoded,
        }
      );
      return;
    }

    if (typeof next === "function") {
      await next();
      return;
    }
    sendJson(res, 200, { ok: true, paid: true });
  }

  return {
    buildServiceDescriptor,
    handleRequest,
  };
}
