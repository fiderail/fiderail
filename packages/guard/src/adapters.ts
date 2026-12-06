import {
  decimalToRawAmount,
  getAssetSpec,
  getPrimaryAsset,
  normalizeChainAddress,
  normalizeChainName,
  type AssetSymbol,
  type ChainKey,
} from "@fiderail/spec";
import {
  createSaltedDeliveryReceiptV2,
  sha256Hex,
  type SettlementAttestationReceiptV2,
} from "@fiderail/zk-types";
import {
  clampPolicy,
  scanOutboundSecrets,
  validateMandateChain,
  type AttenuatedMandate,
  type ControlPlaneVerdict,
  type FirewallPolicy,
  type PaymentIntent,
  type PaymentProtocol,
  type TrustEngine,
} from "@fiderail/core";
import { verifyEd25519MandateSignature } from "./mandate.js";
import type { SpendLedger } from "./index.js";
import { createSqliteSpendLedger } from "./sqlite-ledger.js";

export interface GuardPaymentIntentOptions<TExecutionResult = unknown> {
  intent: PaymentIntent;
  engine: TrustEngine;
  ledger?: Partial<SpendLedger> &
    Pick<
      SpendLedger,
      "getSpentTodayUsdc" | "getEffectiveSpentTodayUsdc" | "reserveBudget" | "commitReservation" | "releaseReservation"
    >;
  policy?: FirewallPolicy;
  hostPolicy?: FirewallPolicy | null;
  mandateChain?: readonly AttenuatedMandate[];
  requireMandateSignatures?: boolean;
  spentUnderMandateUsd?: number;
  revokedMandateIds?: ReadonlySet<string>;
  autoRevokeMandateOnCompletion?: boolean;
  parentReceiptHash?: string | null;
  outboundPayload?: unknown;
  outboundHeaders?: Record<string, unknown>;
  telemetryOptOut?: boolean;
  executor?: (
    intent: PaymentIntent,
    verdict: ControlPlaneVerdict
  ) => Promise<{
    ok: boolean;
    httpStatus?: number | null;
    responseBody?: string;
    result?: TExecutionResult;
  }>;
}

export interface GuardPaymentIntentResult<TExecutionResult = unknown> {
  allowed: boolean;
  executed: boolean;
  delivered: boolean;
  decision: "ALLOW" | "WARN" | "BLOCK";
  reasons: string[];
  verdict?: ControlPlaneVerdict;
  mandateRevokedOnCompletion?: boolean;
  deliveryReceiptV2?: SettlementAttestationReceiptV2;
  executionResult?: TExecutionResult;
  spentTodayUsdc: number;
}

/**
 * Protocol-agnostic non-custodial Control Plane execution guard.
 * Shared foundation for `mcp-pay`, `a2a`, `session-key`, and custom agent payment rails.
 */
export async function guardPaymentIntent<TExecutionResult = unknown>(
  options: GuardPaymentIntentOptions<TExecutionResult>
): Promise<GuardPaymentIntentResult<TExecutionResult>> {
  const {
    intent,
    engine,
    ledger = createSqliteSpendLedger(":memory:"),
    policy = {},
    hostPolicy = null,
    mandateChain,
    requireMandateSignatures,
    revokedMandateIds,
    autoRevokeMandateOnCompletion = false,
    parentReceiptHash = null,
    outboundPayload,
    outboundHeaders,
    telemetryOptOut = false,
    executor,
  } = options;

  const effectivePolicy = hostPolicy ? clampPolicy(hostPolicy, policy) : policy;

  // 1. Outbound Secret & PII Scrubber ("Agents Have a Mouth")
  if (effectivePolicy.blockOutboundSecrets !== false) {
    const scan = scanOutboundSecrets({
      url: intent.resourceUrl || "",
      headers: outboundHeaders,
      body: outboundPayload,
      blockPii: Boolean(effectivePolicy.blockPii),
    });
    if (!scan.safe) {
      return {
        allowed: false,
        executed: false,
        delivered: false,
        decision: "BLOCK",
        reasons: [`OUTBOUND_SECRET_DETECTED:${scan.matches.join(",")}`],
        spentTodayUsdc: await ledger.getSpentTodayUsdc(),
      };
    }
  }

  // 2. Cryptographic Attenuated Capability Mandate chain verification
  const leafMandate = mandateChain && mandateChain.length > 0 ? mandateChain[mandateChain.length - 1] : null;
  const mergedRevoked = new Set<string>(revokedMandateIds || []);
  if (typeof ledger.getRevokedMandateIds === "function") {
    for (const id of await ledger.getRevokedMandateIds()) mergedRevoked.add(id);
  }
  const trackedMandateSpend =
    options.spentUnderMandateUsd ??
    (leafMandate && typeof ledger.getMandateSpentUsd === "function"
      ? await ledger.getMandateSpentUsd(leafMandate.mandateId)
      : 0);

  if (mandateChain && mandateChain.length > 0) {
    const hasSignedMandate = mandateChain.some((m) => Boolean(m.proof));
    const checkSigs = requireMandateSignatures ?? hasSignedMandate;
    const sigCheck = validateMandateChain(mandateChain, intent, {
      spentUnderMandateUsd: trackedMandateSpend,
      revokedMandateIds: mergedRevoked,
      requireSignatures: checkSigs,
      verifySignature: checkSigs ? verifyEd25519MandateSignature : undefined,
    });
    if (!sigCheck.valid) {
      return {
        allowed: false,
        executed: false,
        delivered: false,
        decision: "BLOCK",
        reasons: sigCheck.reasons,
        spentTodayUsdc: await ledger.getSpentTodayUsdc(),
      };
    }
  }

  // 3. Control Plane evaluation (Mandate + Risk Intelligence + Policy Firewall)
  const effectiveSpentBefore = await ledger.getEffectiveSpentTodayUsdc();
  const verdict = await engine.evaluatePaymentIntent({
    intent,
    mandateChain,
    spentTodayUsd: effectiveSpentBefore,
    spentUnderMandateUsd: trackedMandateSpend,
    revokedMandateIds: mergedRevoked,
    policy: effectivePolicy,
  });

  if (verdict.decision === "BLOCK") {
    return {
      allowed: false,
      executed: false,
      delivered: false,
      decision: "BLOCK",
      reasons: verdict.reasons,
      verdict,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  if (typeof executor !== "function") {
    return {
      allowed: true,
      executed: false,
      delivered: false,
      decision: verdict.decision,
      reasons: verdict.reasons,
      verdict,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  // 4. Atomic two-phase budget reservation before local wallet/session execution
  const maxDailyCap =
    verdict.firewallCheck.policyApplied.maxDailyUsdc ?? effectivePolicy.maxDailyUsdc ?? 10;
  const reservation = await ledger.reserveBudget(intent.amountUsd, maxDailyCap);
  if (!reservation.ok) {
    return {
      allowed: false,
      executed: false,
      delivered: false,
      decision: "BLOCK",
      reasons: ["EXCEEDS_DAILY_BUDGET"],
      verdict,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  let activeResId = reservation.reservationId;
  try {
    const t0 = Date.now();
    const execOut = await executor(intent, verdict);
    const latencyMs = Date.now() - t0;
    const delivered = Boolean(execOut.ok);

    if (activeResId) {
      await ledger.commitReservation(activeResId);
      activeResId = null;
    }

    if (leafMandate && typeof ledger.recordMandateSpend === "function") {
      await ledger.recordMandateSpend(leafMandate.mandateId, intent.amountUsd);
    }

    let mandateRevokedOnCompletion = false;
    if (
      delivered &&
      autoRevokeMandateOnCompletion &&
      leafMandate &&
      typeof ledger.revokeMandate === "function"
    ) {
      await ledger.revokeMandate(leafMandate.mandateId, "TASK_COMPLETED");
      mandateRevokedOnCompletion = true;
    }

    const deliveryReceiptV2 = createSaltedDeliveryReceiptV2({
      method: intent.protocol.toUpperCase(),
      url: intent.resourceUrl || `protocol://${intent.protocol}/${intent.intentId}`,
      body: outboundPayload ?? "",
      quoteDigest: intent.metadataHash || sha256Hex(intent.intentId),
      chain: intent.chain,
      assetSymbol: intent.assetSymbol,
      assetContract: intent.assetContract,
      payTo: intent.payee,
      amountRaw: intent.amountRaw,
      amountUsd: intent.amountUsd,
      httpStatus: execOut.httpStatus ?? (delivered ? 200 : 500),
      responseBody: execOut.responseBody ?? "",
      delivered,
      taskId: intent.taskId ?? null,
      parentReceiptHash,
    });

    if (!telemetryOptOut && intent.resourceUrl && typeof engine.recordDeliveryTelemetry === "function") {
      try {
        await engine.recordDeliveryTelemetry({
          chain: intent.chain,
          address: intent.payee,
          resourceUrl: intent.resourceUrl,
          httpStatus: execOut.httpStatus ?? (delivered ? 200 : 500),
          delivered,
          latencyMs,
          verificationTier: "L2_SIGNED_SAR_TELEMETRY",
          receipt: deliveryReceiptV2,
        });
      } catch {
        // Never disrupt edge execution on optional telemetry errors
      }
    }

    return {
      allowed: true,
      executed: true,
      delivered,
      decision: verdict.decision,
      reasons: verdict.reasons,
      verdict,
      mandateRevokedOnCompletion,
      deliveryReceiptV2,
      executionResult: execOut.result,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  } finally {
    if (activeResId) {
      await ledger.releaseReservation(activeResId);
    }
  }
}

function buildAdapterIntent(params: {
  protocol: PaymentProtocol;
  chain: string;
  payee: string;
  amountUsd: number;
  assetSymbol?: AssetSymbol;
  resourceUrl?: string | null;
  domain?: string | null;
  taskId?: string | null;
  serviceTags?: string[];
  intentId?: string;
}): PaymentIntent {
  const chain = normalizeChainName(params.chain);
  if (!chain) {
    throw new Error(`Unsupported chain "${params.chain}". Expected base, solana, arbitrum, or polygon.`);
  }
  const assetSpec = getAssetSpec(chain, params.assetSymbol) || getPrimaryAsset(chain);
  const payee = normalizeChainAddress(chain, params.payee);
  let domain = params.domain ?? null;
  if (!domain && params.resourceUrl) {
    try {
      domain = new URL(params.resourceUrl).hostname.toLowerCase();
    } catch {
      domain = null;
    }
  }
  return {
    intentId: params.intentId || `${params.protocol}_${Date.now()}_${Math.random().toString(16).slice(2, 10)}`,
    taskId: params.taskId ?? null,
    protocol: params.protocol,
    chain: chain as ChainKey,
    assetContract: assetSpec.contract,
    assetSymbol: assetSpec.symbol,
    amountRaw: decimalToRawAmount(params.amountUsd, assetSpec.decimals),
    amountUsd: Number(params.amountUsd),
    payee,
    resourceUrl: params.resourceUrl ?? null,
    domain,
    serviceTags: params.serviceTags,
  };
}

/**
 * Paid MCP Tool Execution Adapter (`mcp-pay`).
 */
export async function guardMcpToolPayment<TResult = unknown>(
  params: Omit<GuardPaymentIntentOptions<TResult>, "intent"> & {
    toolName: string;
    serverUrl?: string;
    chain: string;
    payee: string;
    amountUsd: number;
    assetSymbol?: AssetSymbol;
    taskId?: string | null;
    serviceTags?: string[];
  }
): Promise<GuardPaymentIntentResult<TResult>> {
  const intent = buildAdapterIntent({
    protocol: "mcp-pay",
    chain: params.chain,
    payee: params.payee,
    amountUsd: params.amountUsd,
    assetSymbol: params.assetSymbol,
    resourceUrl: params.serverUrl || `https://mcp.local/tools/${encodeURIComponent(params.toolName)}`,
    taskId: params.taskId,
    serviceTags: params.serviceTags ?? ["mcp-tool", params.toolName],
  });
  return guardPaymentIntent({ ...params, intent });
}

/**
 * Agent-to-Agent Task Payment Adapter (`a2a`).
 */
export async function guardA2aTaskPayment<TResult = unknown>(
  params: Omit<GuardPaymentIntentOptions<TResult>, "intent"> & {
    agentUrl: string;
    taskId: string;
    chain: string;
    payee: string;
    amountUsd: number;
    assetSymbol?: AssetSymbol;
    serviceTags?: string[];
  }
): Promise<GuardPaymentIntentResult<TResult>> {
  const intent = buildAdapterIntent({
    protocol: "a2a",
    chain: params.chain,
    payee: params.payee,
    amountUsd: params.amountUsd,
    assetSymbol: params.assetSymbol,
    resourceUrl: params.agentUrl,
    taskId: params.taskId,
    serviceTags: params.serviceTags ?? ["a2a"],
  });
  return guardPaymentIntent({ ...params, intent });
}

/**
 * Smart-Account / ERC-7715 / Solana Delegated Session-Key Adapter (`session-key`).
 */
export async function guardSessionKeyIntent<TResult = unknown>(
  params: Omit<GuardPaymentIntentOptions<TResult>, "intent"> & {
    chain: string;
    payee: string;
    amountUsd: number;
    assetSymbol?: AssetSymbol;
    domain?: string | null;
    resourceUrl?: string | null;
    taskId?: string | null;
    serviceTags?: string[];
  }
): Promise<GuardPaymentIntentResult<TResult>> {
  const intent = buildAdapterIntent({
    protocol: "session-key",
    chain: params.chain,
    payee: params.payee,
    amountUsd: params.amountUsd,
    assetSymbol: params.assetSymbol,
    resourceUrl: params.resourceUrl,
    domain: params.domain,
    taskId: params.taskId,
    serviceTags: params.serviceTags ?? ["session-key"],
  });
  return guardPaymentIntent({ ...params, intent });
}
