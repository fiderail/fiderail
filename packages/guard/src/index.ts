import fs from "node:fs";
import path from "node:path";
import {
  getAssetSpec,
  getPrimaryAsset,
  getPrimaryAssetContract,
  normalizeChainAddress,
  normalizeChainName,
  rawAmountToDecimal,
  toUsdAmount,
  type AssetSymbol,
  type ChainKey,
} from "@fiderail/spec";
import {
  createSaltedDeliveryReceiptV2,
  sha256Hex,
  type SettlementAttestationReceiptV1,
  type SettlementAttestationReceiptV2,
} from "@fiderail/zk-types";
import {
  clampPolicy,
  computeDeliveryReceipt,
  computePaymentFingerprint,
  computeQuoteDigest,
  isAssetAllowed,
  normalizeEndpointKey,
  scanOutboundSecrets,
  serializeBody,
  validateMandateChain,
  type AttenuatedMandate,
  type FirewallPolicy,
  type MaybePromise,
  type PaymentIntent,
  type TrustEngine,
} from "@fiderail/core";
import { verifyEd25519MandateSignature } from "./mandate.js";
import { createSqliteSpendLedger, type EdgeSpendLedger } from "./sqlite-ledger.js";

export * from "./mandate.js";
export * from "./sqlite-ledger.js";
export * from "./adapters.js";

export {
  buildTrustProfileLeafPayload,
  clampPolicy,
  computeDeliveryReceipt,
  computePaymentFingerprint,
  computeQuoteDigest,
  createRemoteTrustClient,
  DEFAULT_FIREWALL_POLICY,
  hashTrustProfileLeaf,
  isAssetAllowed,
  normalizeEndpointKey,
  scanOutboundSecrets,
  serializeBody,
  validateMandateChain,
  verifyMerkleInclusionProof,
  type AddressCanarySummary,
  type AddressPayToStabilitySummary,
  type AgentTrustLookupResult,
  type AgentTrustProfile,
  type AttenuatedMandate,
  type CanaryHealthStatus,
  type ControlPlaneVerdict,
  type EndpointCanarySummary,
  type EndpointPayToStability,
  type ExternalTrustCache,
  type FirewallDecision,
  type FirewallPolicy,
  type MaybePromise,
  type PayToStabilityStatus,
  type PaymentIntent,
  type PersonalizedTrustOverlay,
  type PreflightGuardResult,
  type RemoteOutagePolicy,
  type RemoteTrustClientOptions,
  type ResolvedFirewallPolicy,
  type TrustEngine,
  type TrustMerkleProofResult,
  type TrustProfileLeafPayload,
} from "@fiderail/core";

export const CANONICAL_USDC_ASSETS = Object.freeze({
  base: getPrimaryAssetContract("base").toLowerCase(),
  solana: getPrimaryAssetContract("solana"),
  arbitrum: getPrimaryAssetContract("arbitrum").toLowerCase(),
  polygon: getPrimaryAssetContract("polygon").toLowerCase(),
});

function getUtcDayKey(nowDate = new Date()): string {
  return nowDate.toISOString().slice(0, 10);
}

export interface SyncSpendLedger {
  getSpentTodayUsdc(nowDate?: Date): number;
  getPendingReservedTodayUsdc(nowDate?: Date, nowMs?: number): number;
  getEffectiveSpentTodayUsdc(nowDate?: Date): number;
  getTxCountToday(nowDate?: Date): number;
  recordSpend(amountUsdc: number, nowDate?: Date): number;
  reserveBudget(
    amountUsdc: number,
    maxDailyUsdc: number,
    nowDate?: Date
  ): { ok: boolean; reservationId: string | null; effectiveSpentUsdc: number };
  commitReservation(reservationId: string, nowDate?: Date): number;
  releaseReservation(reservationId: string | null): boolean;
  recordRecoverableProof(
    fingerprint: string,
    opts: { proofValue: string; quoteDigest: string; ttlMs?: number; nowMs?: number }
  ): void;
  getRecoverableProof(
    fingerprint: string,
    nowMs?: number
  ): { proofValue: string; quoteDigest: string; expiresAtMs: number } | null;
  clearRecoverableProof(fingerprint: string): void;
  checkIdempotency(
    fingerprint: string,
    windowMs?: number,
    nowMs?: number
  ): { isDuplicate: boolean; secondsSinceLast: number | null };
  recordPaymentFingerprint(fingerprint: string, nowMs?: number): void;
  checkCircuitBreaker(
    endpointKey: string,
    nowMs?: number
  ): { open: boolean; retryAfterSec: number; consecutiveFailures: number; lastStatus: number | null };
  recordEndpointFailure(
    endpointKey: string,
    opts?: { status?: number | null; maxConsecutiveFailures?: number; cooldownMs?: number; nowMs?: number }
  ): { opened: boolean; consecutiveFailures: number; retryAfterSec: number };
  recordEndpointSuccess(endpointKey: string): void;
  getMandateSpentUsd?(mandateId: string): number;
  recordMandateSpend?(mandateId: string, amountUsd: number): number;
  revokeMandate?(mandateId: string, reason?: string): void;
  isMandateRevoked?(mandateId: string): boolean;
  getRevokedMandateIds?(): Set<string>;
  close?(): void;
}

export interface SpendLedger {
  getSpentTodayUsdc(nowDate?: Date): MaybePromise<number>;
  getPendingReservedTodayUsdc(nowDate?: Date, nowMs?: number): MaybePromise<number>;
  getEffectiveSpentTodayUsdc(nowDate?: Date): MaybePromise<number>;
  getTxCountToday(nowDate?: Date): MaybePromise<number>;
  recordSpend(amountUsdc: number, nowDate?: Date): MaybePromise<number>;
  reserveBudget(
    amountUsdc: number,
    maxDailyUsdc: number,
    nowDate?: Date
  ): MaybePromise<{ ok: boolean; reservationId: string | null; effectiveSpentUsdc: number }>;
  commitReservation(reservationId: string, nowDate?: Date): MaybePromise<number>;
  releaseReservation(reservationId: string | null): MaybePromise<boolean>;
  recordRecoverableProof(
    fingerprint: string,
    opts: { proofValue: string; quoteDigest: string; ttlMs?: number; nowMs?: number }
  ): MaybePromise<void>;
  getRecoverableProof(
    fingerprint: string,
    nowMs?: number
  ): MaybePromise<{ proofValue: string; quoteDigest: string; expiresAtMs: number } | null>;
  clearRecoverableProof(fingerprint: string): MaybePromise<void>;
  checkIdempotency(
    fingerprint: string,
    windowMs?: number,
    nowMs?: number
  ): MaybePromise<{ isDuplicate: boolean; secondsSinceLast: number | null }>;
  recordPaymentFingerprint(fingerprint: string, nowMs?: number): MaybePromise<void>;
  checkCircuitBreaker(
    endpointKey: string,
    nowMs?: number
  ): MaybePromise<{ open: boolean; retryAfterSec: number; consecutiveFailures: number; lastStatus: number | null }>;
  recordEndpointFailure(
    endpointKey: string,
    opts?: { status?: number | null; maxConsecutiveFailures?: number; cooldownMs?: number; nowMs?: number }
  ): MaybePromise<{ opened: boolean; consecutiveFailures: number; retryAfterSec: number }>;
  recordEndpointSuccess(endpointKey: string): MaybePromise<void>;
  getMandateSpentUsd?(mandateId: string): MaybePromise<number>;
  recordMandateSpend?(mandateId: string, amountUsd: number): MaybePromise<number>;
  revokeMandate?(mandateId: string, reason?: string): MaybePromise<void>;
  isMandateRevoked?(mandateId: string): MaybePromise<boolean>;
  getRevokedMandateIds?(): MaybePromise<Set<string>>;
  close?(): MaybePromise<void>;
}

/**
 * Local UTC-day spend, two-phase atomic reservation, idempotency, recoverable proof cache,
 * and HTTP 5xx circuit-breaker ledger. Keys and funds stay 100% local.
 * Automatically upgrades to concurrent-safe SQLite WAL when `ledgerPath` ends with `.db` / `.sqlite` / `.sqlite3`.
 */
export function createSpendLedger(ledgerPath = ":memory:"): SyncSpendLedger {
  if (
    typeof ledgerPath === "string" &&
    /\.(?:db|sqlite|sqlite3)$/i.test(ledgerPath.trim())
  ) {
    return createSqliteSpendLedger(ledgerPath.trim());
  }
  const isMemory = !ledgerPath || ledgerPath === ":memory:";
  let state: Record<string, any> = {};
  const pendingReservations = new Map<
    string,
    { day: string; amountUsdc: number; createdAtMs: number }
  >();
  const recoverableProofs = new Map<
    string,
    { proofValue: string; quoteDigest: string; expiresAtMs: number }
  >();
  let reservationSeq = 0;

  if (!isMemory && fs.existsSync(ledgerPath)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(ledgerPath, "utf8"));
      if (parsed && typeof parsed === "object") state = parsed;
    } catch {
      state = {};
    }
  }

  function ensureMaps() {
    if (!state._recentPayments || typeof state._recentPayments !== "object") {
      state._recentPayments = {};
    }
    if (!state._endpointHealth || typeof state._endpointHealth !== "object") {
      state._endpointHealth = {};
    }
  }

  function persist() {
    if (isMemory) return;
    const abs = path.resolve(ledgerPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    const tmp = `${abs}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), "utf8");
    fs.renameSync(tmp, abs);
  }

  function getSpentTodayUsdc(nowDate = new Date()): number {
    const day = getUtcDayKey(nowDate);
    return Number((state[day]?.spentUsdc || 0).toFixed(6));
  }

  function getPendingReservedTodayUsdc(nowDate = new Date(), nowMs = Date.now()): number {
    const day = getUtcDayKey(nowDate);
    let total = 0;
    for (const [id, r] of pendingReservations.entries()) {
      if (nowMs - r.createdAtMs > 120000) {
        pendingReservations.delete(id);
        continue;
      }
      if (r.day === day) total += r.amountUsdc;
    }
    return Number(total.toFixed(6));
  }

  function getEffectiveSpentTodayUsdc(nowDate = new Date()): number {
    return Number((getSpentTodayUsdc(nowDate) + getPendingReservedTodayUsdc(nowDate)).toFixed(6));
  }

  function getTxCountToday(nowDate = new Date()): number {
    const day = getUtcDayKey(nowDate);
    return Number(state[day]?.txCount || 0);
  }

  function recordSpend(amountUsdc: number, nowDate = new Date()): number {
    const amt = Number(amountUsdc);
    if (!Number.isFinite(amt) || amt <= 0) return getSpentTodayUsdc(nowDate);
    const day = getUtcDayKey(nowDate);
    const prev = state[day] || { spentUsdc: 0, txCount: 0 };
    state[day] = {
      spentUsdc: Number((prev.spentUsdc + amt).toFixed(6)),
      txCount: prev.txCount + 1,
      updatedAt: nowDate.toISOString(),
    };
    persist();
    return state[day].spentUsdc;
  }

  function reserveBudget(amountUsdc: number, maxDailyUsdc: number, nowDate = new Date()) {
    const amt = Number(amountUsdc);
    if (!Number.isFinite(amt) || amt <= 0) {
      return {
        ok: false,
        reservationId: null,
        effectiveSpentUsdc: getEffectiveSpentTodayUsdc(nowDate),
      };
    }
    const effective = getEffectiveSpentTodayUsdc(nowDate);
    const cap = Number(maxDailyUsdc);
    if (Number.isFinite(cap) && effective + amt > cap + 1e-9) {
      return { ok: false, reservationId: null, effectiveSpentUsdc: effective };
    }
    reservationSeq += 1;
    const reservationId = `res_${reservationSeq}_${Date.now()}`;
    pendingReservations.set(reservationId, {
      day: getUtcDayKey(nowDate),
      amountUsdc: Number(amt.toFixed(6)),
      createdAtMs: Date.now(),
    });
    return {
      ok: true,
      reservationId,
      effectiveSpentUsdc: Number((effective + amt).toFixed(6)),
    };
  }

  function commitReservation(reservationId: string, nowDate = new Date()): number {
    const rec = pendingReservations.get(reservationId);
    if (!rec) return getSpentTodayUsdc(nowDate);
    pendingReservations.delete(reservationId);
    return recordSpend(rec.amountUsdc, nowDate);
  }

  function releaseReservation(reservationId: string | null): boolean {
    if (!reservationId) return false;
    return pendingReservations.delete(reservationId);
  }

  function recordRecoverableProof(
    fingerprint: string,
    { proofValue, quoteDigest, ttlMs = 60000, nowMs = Date.now() }: { proofValue: string; quoteDigest: string; ttlMs?: number; nowMs?: number }
  ) {
    if (!fingerprint || !proofValue) return;
    recoverableProofs.set(fingerprint, {
      proofValue,
      quoteDigest,
      expiresAtMs: nowMs + Math.max(1000, Number(ttlMs) || 60000),
    });
  }

  function getRecoverableProof(fingerprint: string, nowMs = Date.now()) {
    const rec = recoverableProofs.get(fingerprint);
    if (!rec) return null;
    if (rec.expiresAtMs <= nowMs) {
      recoverableProofs.delete(fingerprint);
      return null;
    }
    return rec;
  }

  function clearRecoverableProof(fingerprint: string) {
    if (!fingerprint) return;
    recoverableProofs.delete(fingerprint);
  }

  function checkIdempotency(fingerprint: string, windowMs = 60000, nowMs = Date.now()) {
    ensureMaps();
    if (!fingerprint || windowMs <= 0) {
      return { isDuplicate: false, secondsSinceLast: null };
    }
    for (const [fp, entry] of Object.entries<any>(state._recentPayments)) {
      if (!entry || nowMs - Number(entry.lastPaidAtMs || 0) > Math.max(windowMs * 2, 300000)) {
        delete state._recentPayments[fp];
      }
    }
    const existing = state._recentPayments[fingerprint];
    if (!existing) return { isDuplicate: false, secondsSinceLast: null };
    const elapsedMs = nowMs - Number(existing.lastPaidAtMs || 0);
    if (elapsedMs >= 0 && elapsedMs < windowMs) {
      return {
        isDuplicate: true,
        secondsSinceLast: Number((elapsedMs / 1000).toFixed(2)),
      };
    }
    return { isDuplicate: false, secondsSinceLast: null };
  }

  function recordPaymentFingerprint(fingerprint: string, nowMs = Date.now()) {
    ensureMaps();
    if (!fingerprint) return;
    const prev = state._recentPayments[fingerprint] || { count: 0 };
    state._recentPayments[fingerprint] = {
      lastPaidAtMs: nowMs,
      count: prev.count + 1,
    };
    persist();
  }

  function checkCircuitBreaker(endpointKey: string, nowMs = Date.now()) {
    ensureMaps();
    const rec = state._endpointHealth[endpointKey];
    if (!rec) {
      return { open: false, retryAfterSec: 0, consecutiveFailures: 0, lastStatus: null };
    }
    const openUntil = Number(rec.circuitOpenUntilMs || 0);
    if (openUntil > nowMs) {
      return {
        open: true,
        retryAfterSec: Math.max(1, Math.ceil((openUntil - nowMs) / 1000)),
        consecutiveFailures: Number(rec.consecutiveFailures || 0),
        lastStatus: rec.lastStatus ?? null,
      };
    }
    if (openUntil > 0 && openUntil <= nowMs) {
      rec.circuitOpenUntilMs = 0;
      rec.consecutiveFailures = 0;
      persist();
    }
    return {
      open: false,
      retryAfterSec: 0,
      consecutiveFailures: Number(rec.consecutiveFailures || 0),
      lastStatus: rec.lastStatus ?? null,
    };
  }

  function recordEndpointFailure(
    endpointKey: string,
    { status = null, maxConsecutiveFailures = 3, cooldownMs = 600000, nowMs = Date.now() } = {}
  ) {
    ensureMaps();
    const prev = state._endpointHealth[endpointKey] || { consecutiveFailures: 0 };
    const consecutiveFailures = Number(prev.consecutiveFailures || 0) + 1;
    const threshold = Math.max(1, Number(maxConsecutiveFailures) || 3);
    const opened = consecutiveFailures >= threshold;
    const circuitOpenUntilMs = opened ? nowMs + Math.max(1000, Number(cooldownMs) || 600000) : 0;

    state._endpointHealth[endpointKey] = {
      consecutiveFailures,
      lastFailureAtMs: nowMs,
      lastStatus: status,
      circuitOpenUntilMs,
    };
    persist();

    return {
      opened,
      consecutiveFailures,
      retryAfterSec: opened ? Math.ceil((circuitOpenUntilMs - nowMs) / 1000) : 0,
    };
  }

  function recordEndpointSuccess(endpointKey: string) {
    ensureMaps();
    if (state._endpointHealth[endpointKey]) {
      delete state._endpointHealth[endpointKey];
      persist();
    }
  }

  return {
    getSpentTodayUsdc,
    getPendingReservedTodayUsdc,
    getEffectiveSpentTodayUsdc,
    getTxCountToday,
    recordSpend,
    reserveBudget,
    commitReservation,
    releaseReservation,
    recordRecoverableProof,
    getRecoverableProof,
    clearRecoverableProof,
    checkIdempotency,
    recordPaymentFingerprint,
    checkCircuitBreaker,
    recordEndpointFailure,
    recordEndpointSuccess,
  };
}

export function readHeaderCaseInsensitive(
  headers: Headers | Record<string, string | undefined> | null | undefined,
  name: string
): string | null {
  if (!headers) return null;
  if (typeof (headers as Headers).get === "function") {
    return (headers as Headers).get(name);
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v ?? null;
  }
  return null;
}

export interface ParsedX402PaymentOption {
  chain: ChainKey;
  network: string;
  scheme: string;
  asset: string | null;
  assetSymbol: AssetSymbol;
  payTo: string;
  amountRaw: string;
  amountDecimal: number;
  amountUsdc: number;
  raw: Record<string, any>;
}

export function parseX402ChallengeWithMeta(
  headers: Headers | Record<string, string | undefined> | null | undefined,
  bodyObj: Record<string, any> | null = null
): {
  options: ParsedX402PaymentOption[];
  challenge: Record<string, any> | null;
  headerBytes: number | null;
  hasPaymentRequiredHeader: boolean;
} {
  let challenge = bodyObj && typeof bodyObj === "object" ? bodyObj : null;
  const paymentRequiredHeader = readHeaderCaseInsensitive(headers, "payment-required");
  const xPaymentRequiredHeader = readHeaderCaseInsensitive(headers, "x-payment-required");
  const headerEncoded = xPaymentRequiredHeader || paymentRequiredHeader;
  const headerBytes =
    typeof headerEncoded === "string" ? Buffer.byteLength(headerEncoded, "utf8") : null;

  if (headerEncoded && typeof headerEncoded === "string") {
    try {
      const decoded = JSON.parse(Buffer.from(headerEncoded, "base64").toString("utf8"));
      if (decoded && typeof decoded === "object") challenge = decoded;
    } catch {
      // fall back to bodyObj
    }
  }

  const accepts = Array.isArray(challenge?.accepts) ? challenge.accepts : [];
  const options: ParsedX402PaymentOption[] = [];
  for (const acc of accepts) {
    if (!acc || typeof acc !== "object") continue;
    const chain = normalizeChainName(acc.network);
    if (!chain) continue;
    const payTo = normalizeChainAddress(chain, acc.payTo);
    if (!payTo) continue;
    const rawStr = String(acc.amount ?? acc.maxAmountRequired ?? "").trim();
    const atomic = Number(rawStr);
    if (!Number.isFinite(atomic) || atomic <= 0) continue;

    const primary = getPrimaryAsset(chain);
    const assetSpec = getAssetSpec(chain, acc.asset) || primary;
    const amountDecimal = rawAmountToDecimal(rawStr, assetSpec.decimals);
    const amountUsd = toUsdAmount(amountDecimal, assetSpec.fiatPeg);

    options.push({
      chain,
      network: String(acc.network),
      scheme: String(acc.scheme || "exact"),
      asset: acc.asset ? String(acc.asset) : null,
      assetSymbol: assetSpec.symbol,
      payTo,
      amountRaw: rawStr,
      amountDecimal,
      amountUsdc: amountUsd,
      raw: acc,
    });
  }

  return {
    options,
    challenge,
    headerBytes,
    hasPaymentRequiredHeader: Boolean(headerEncoded),
  };
}

export function parseX402Challenge(
  headers: Headers | Record<string, string | undefined> | null | undefined,
  bodyObj: Record<string, any> | null = null
): ParsedX402PaymentOption[] {
  return parseX402ChallengeWithMeta(headers, bodyObj).options;
}

export interface GuardedX402FetchOptions {
  url: string;
  method?: string;
  headers?: Record<string, string>;
  body?: unknown;
  preferredChain?: string;
  engine: TrustEngine;
  ledger?: SpendLedger;
  policy?: FirewallPolicy;
  hostPolicy?: FirewallPolicy | null;
  trustedSeeds?: readonly string[] | null;
  mandateChain?: readonly AttenuatedMandate[];
  requireMandateSignatures?: boolean;
  spentUnderMandateUsd?: number;
  revokedMandateIds?: ReadonlySet<string>;
  autoRevokeMandateOnCompletion?: boolean;
  telemetryOptOut?: boolean;
  taskId?: string | null;
  parentReceiptHash?: string | null;
  fetchImpl?: typeof globalThis.fetch;
  signer?:
    | ((
        quote: ParsedX402PaymentOption & { quoteDigest: string },
        guard: any
      ) => Promise<
        | string
        | {
            xPayment?: string;
            headerValue?: string;
            paymentHeader?: string;
            quoteDigest?: string;
            boundQuote?: any;
          }
      >)
    | null;
  onApprovalRequired?: ((ctx: any) => Promise<boolean | { approved: boolean; quoteDigest?: string }>) | null;
  onDeliveryTelemetry?: ((payload: any) => Promise<void> | void) | null;
}

export async function guardedX402Fetch({
  url,
  method = "GET",
  headers = {},
  body = undefined,
  preferredChain = "base",
  engine,
  ledger = createSpendLedger(":memory:"),
  policy = {},
  hostPolicy = null,
  trustedSeeds = null,
  mandateChain,
  requireMandateSignatures,
  spentUnderMandateUsd,
  revokedMandateIds,
  autoRevokeMandateOnCompletion = false,
  telemetryOptOut = false,
  taskId = null,
  parentReceiptHash = null,
  fetchImpl = globalThis.fetch,
  signer = null,
  onApprovalRequired = null,
  onDeliveryTelemetry = null,
}: GuardedX402FetchOptions): Promise<Record<string, any>> {
  if (!url || typeof url !== "string") {
    throw new Error("A valid target URL is required.");
  }
  if (!engine || typeof engine.preflightPaymentGuard !== "function") {
    throw new Error("A valid FideRail trust engine instance is required.");
  }

  const callerPolicy =
    trustedSeeds !== undefined && trustedSeeds !== null
      ? { ...policy, trustedSeeds: [...trustedSeeds] }
      : policy;
  const effectivePolicy = hostPolicy ? clampPolicy(hostPolicy, callerPolicy) : callerPolicy;

  if (effectivePolicy.blockOutboundSecrets !== false) {
    const scan = scanOutboundSecrets({
      url,
      headers,
      body,
      blockPii: Boolean(effectivePolicy.blockPii),
    });
    if (!scan.safe) {
      return {
        paid: false,
        blocked: true,
        readyToSign: false,
        decision: "BLOCK",
        reason: "OUTBOUND_SECRET_DETECTED",
        detectedPatterns: scan.matches,
        spentTodayUsdc: await ledger.getSpentTodayUsdc(),
      };
    }
  }

  const endpointKey = normalizeEndpointKey(url);
  const idempotencyWindowMs = Math.max(0, Number(effectivePolicy.idempotencyWindowSec ?? 60) * 1000);
  const maxConsecutiveFailures = Math.max(1, Number(effectivePolicy.maxConsecutiveFailures ?? 3));
  const cooldownMs = Math.max(1000, Number(effectivePolicy.circuitBreakerCooldownSec ?? 600) * 1000);

  const breaker = await ledger.checkCircuitBreaker(endpointKey);
  if (breaker.open) {
    return {
      paid: false,
      blocked: true,
      readyToSign: false,
      decision: "BLOCK",
      reason: "CIRCUIT_BREAKER_OPEN",
      retryAfterSec: breaker.retryAfterSec,
      consecutiveFailures: breaker.consecutiveFailures,
      lastStatus: breaker.lastStatus,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  let probeRes: Response;
  try {
    probeRes = await fetchImpl(url, {
      method,
      headers,
      body: body as BodyInit | undefined,
      signal: AbortSignal.timeout(15000),
    });
  } catch (err: any) {
    const failure = await ledger.recordEndpointFailure(endpointKey, {
      status: null,
      maxConsecutiveFailures,
      cooldownMs,
    });
    return {
      paid: false,
      blocked: failure.opened,
      readyToSign: false,
      decision: failure.opened ? "BLOCK" : "ERROR",
      reason: failure.opened ? "CIRCUIT_BREAKER_OPEN" : "ENDPOINT_NETWORK_ERROR",
      error: err.message,
      consecutiveFailures: failure.consecutiveFailures,
      retryAfterSec: failure.retryAfterSec,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  if (probeRes.status >= 500) {
    const failure = await ledger.recordEndpointFailure(endpointKey, {
      status: probeRes.status,
      maxConsecutiveFailures,
      cooldownMs,
    });
    return {
      paid: false,
      blocked: failure.opened,
      readyToSign: false,
      decision: failure.opened ? "BLOCK" : "ERROR",
      reason: failure.opened ? "CIRCUIT_BREAKER_OPEN" : "ENDPOINT_SERVER_ERROR",
      status: probeRes.status,
      consecutiveFailures: failure.consecutiveFailures,
      retryAfterSec: failure.retryAfterSec,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  if (probeRes.status !== 402) {
    if (probeRes.ok) await ledger.recordEndpointSuccess(endpointKey);
    const bodyText = await probeRes.text();
    return {
      paid: false,
      blocked: false,
      readyToSign: false,
      decision: "NO_PAYMENT_REQUIRED",
      status: probeRes.status,
      bodyText,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  let bodyJson: Record<string, any> | null = null;
  const rawBody = await probeRes.text();
  try {
    bodyJson = rawBody ? JSON.parse(rawBody) : null;
  } catch {
    bodyJson = null;
  }

  const parsedMeta = parseX402ChallengeWithMeta(probeRes.headers, bodyJson);
  const options = parsedMeta.options;
  if (options.length === 0) {
    throw new Error(
      "HTTP 402 response contained no supported Base, Solana, Arbitrum, or Polygon payment options."
    );
  }

  const allowedAssets = effectivePolicy.allowedAssets ?? ["USDC"];
  const strictAssetCheck = Boolean(effectivePolicy.strictAssetCheck);
  const pref = normalizeChainName(preferredChain);

  const permittedOptions = options.filter((o) =>
    isAssetAllowed(o.chain, o.asset, allowedAssets, strictAssetCheck)
  );
  if (permittedOptions.length === 0) {
    const rejectedSample = options.find((o) => o.chain === pref) || options[0];
    return {
      paid: false,
      blocked: true,
      readyToSign: false,
      decision: "BLOCK",
      reason: "DISALLOWED_PAYMENT_ASSET",
      paymentOption: rejectedSample,
      allowedAssets,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  const chosen = permittedOptions.find((o) => o.chain === pref) || permittedOptions[0];
  const spentTodayUsdc = await ledger.getSpentTodayUsdc();
  const effectiveSpentBeforeUsdc = await ledger.getEffectiveSpentTodayUsdc();

  const bodyHash = sha256Hex(serializeBody(body));
  const quoteDigest = computeQuoteDigest({
    method,
    url,
    bodyHash,
    chain: chosen.chain,
    payTo: chosen.payTo,
    asset: chosen.asset,
    amountUsdc: chosen.amountUsdc,
  });
  const frozenQuote = Object.freeze({ ...chosen, quoteDigest });

  const fingerprint = computePaymentFingerprint({
    method,
    url,
    body,
    chain: chosen.chain,
    payTo: chosen.payTo,
    amountUsdc: chosen.amountUsdc,
  });

  const dup = await ledger.checkIdempotency(fingerprint, idempotencyWindowMs);
  if (dup.isDuplicate) {
    return {
      paid: false,
      blocked: true,
      readyToSign: false,
      decision: "BLOCK",
      reason: "DUPLICATE_PAYMENT_DETECTED",
      secondsSinceLast: dup.secondsSinceLast,
      quoteDigest,
      paymentOption: frozenQuote,
      spentTodayUsdc,
    };
  }

  // Optional Attenuated Mandate Chain check (Control Plane capability gate)
  const leafMandate =
    mandateChain && mandateChain.length > 0 ? mandateChain[mandateChain.length - 1] : null;
  const mergedRevoked = new Set<string>(revokedMandateIds || []);
  if (typeof ledger.getRevokedMandateIds === "function") {
    for (const id of await ledger.getRevokedMandateIds()) mergedRevoked.add(id);
  }
  const effectiveMandateSpent =
    spentUnderMandateUsd ??
    (leafMandate && typeof ledger.getMandateSpentUsd === "function"
      ? await ledger.getMandateSpentUsd(leafMandate.mandateId)
      : 0);

  if (mandateChain && mandateChain.length > 0) {
    let domain: string | null = null;
    try {
      domain = new URL(url).hostname.toLowerCase();
    } catch {
      domain = null;
    }
    const intent: PaymentIntent = {
      intentId: quoteDigest,
      taskId,
      protocol: "x402",
      chain: chosen.chain,
      assetContract: chosen.asset || getPrimaryAssetContract(chosen.chain),
      assetSymbol: chosen.assetSymbol,
      amountRaw: chosen.amountRaw,
      amountUsd: chosen.amountUsdc,
      payee: chosen.payTo,
      resourceUrl: url,
      domain,
    };
    const hasSignedMandate = mandateChain.some((m) => Boolean(m.proof));
    const checkSigs = requireMandateSignatures ?? hasSignedMandate;
    const mandateCheck = validateMandateChain(mandateChain, intent, {
      spentUnderMandateUsd: effectiveMandateSpent,
      revokedMandateIds: mergedRevoked,
      requireSignatures: checkSigs,
      verifySignature: checkSigs ? verifyEd25519MandateSignature : undefined,
    });
    if (!mandateCheck.valid) {
      return {
        paid: false,
        blocked: true,
        readyToSign: false,
        decision: "BLOCK",
        reason: mandateCheck.reasons[0] || "MANDATE_VALIDATION_FAILED",
        mandateCheck,
        quoteDigest,
        paymentOption: frozenQuote,
        spentTodayUsdc,
      };
    }
  }

  const guard = await engine.preflightPaymentGuard({
    chain: chosen.chain,
    counterparty: chosen.payTo,
    amountUsdc: chosen.amountUsdc,
    assetSymbol: chosen.assetSymbol,
    spentTodayUsdc: effectiveSpentBeforeUsdc,
    resourceUrl: url,
    ...(effectivePolicy.trustedSeeds && effectivePolicy.trustedSeeds.length > 0
      ? { trustedSeeds: effectivePolicy.trustedSeeds }
      : {}),
    policy: effectivePolicy,
  });

  if (guard.decision === "BLOCK") {
    return {
      paid: false,
      blocked: true,
      readyToSign: false,
      decision: "BLOCK",
      reason: guard.reasons[0] || "FIREWALL_BLOCKED",
      quoteDigest,
      paymentOption: frozenQuote,
      guard,
      spentTodayUsdc,
    };
  }

  const hitlAboveUsdc =
    effectivePolicy.hitlAboveUsdc !== undefined && effectivePolicy.hitlAboveUsdc !== null
      ? Number(effectivePolicy.hitlAboveUsdc)
      : null;
  const hitlRequired =
    hitlAboveUsdc !== null && Number.isFinite(hitlAboveUsdc) && chosen.amountUsdc > hitlAboveUsdc;

  if (typeof signer !== "function") {
    return {
      paid: false,
      blocked: false,
      readyToSign: true,
      decision: guard.decision,
      hitlRequired,
      quoteDigest,
      paymentRequiredHeaderBytes: parsedMeta.headerBytes,
      paymentOption: frozenQuote,
      guard,
      spentTodayUsdc,
      message:
        "Pre-flight firewall passed; provide a local non-custodial signer callback to execute payment.",
    };
  }

  const maxDailyCap = guard.policyApplied?.maxDailyUsdc ?? effectivePolicy.maxDailyUsdc ?? 10.0;
  const reservation = await ledger.reserveBudget(chosen.amountUsdc, maxDailyCap);
  if (!reservation.ok) {
    return {
      paid: false,
      blocked: true,
      readyToSign: false,
      decision: "BLOCK",
      reason: "EXCEEDS_DAILY_BUDGET",
      quoteDigest,
      paymentOption: frozenQuote,
      guard,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  }

  let activeReservationId = reservation.reservationId;
  try {
    const cachedProof = await ledger.getRecoverableProof(fingerprint);
    let proofValue: string | null =
      cachedProof && cachedProof.quoteDigest === quoteDigest ? cachedProof.proofValue : null;
    const recoveredProof = Boolean(proofValue);

    if (!proofValue) {
      if (hitlRequired) {
        if (typeof onApprovalRequired !== "function") {
          return {
            paid: false,
            blocked: true,
            readyToSign: false,
            decision: "APPROVAL_REQUIRED",
            reason: "HITL_APPROVAL_REQUIRED",
            quoteDigest,
            paymentOption: frozenQuote,
            guard,
            spentTodayUsdc: await ledger.getSpentTodayUsdc(),
          };
        }
        const approval = await onApprovalRequired({
          quote: frozenQuote,
          quoteDigest,
          guard,
          spentTodayUsdc: await ledger.getSpentTodayUsdc(),
        });
        if (
          approval &&
          typeof approval === "object" &&
          approval.quoteDigest &&
          approval.quoteDigest !== quoteDigest
        ) {
          return {
            paid: false,
            blocked: true,
            readyToSign: false,
            decision: "BLOCK",
            reason: "QUOTE_TAMPERING_DETECTED",
            quoteDigest,
            paymentOption: frozenQuote,
            guard,
            spentTodayUsdc: await ledger.getSpentTodayUsdc(),
          };
        }
        const approved = approval === true || Boolean(typeof approval === "object" && approval?.approved);
        if (!approved) {
          return {
            paid: false,
            blocked: true,
            readyToSign: false,
            decision: "BLOCK",
            reason: "HITL_APPROVAL_DENIED",
            quoteDigest,
            paymentOption: frozenQuote,
            guard,
            spentTodayUsdc: await ledger.getSpentTodayUsdc(),
          };
        }
      }

      const signed = await signer({ ...frozenQuote }, guard);
      if (
        signed &&
        typeof signed === "object" &&
        signed.quoteDigest &&
        signed.quoteDigest !== quoteDigest
      ) {
        return {
          paid: false,
          blocked: true,
          readyToSign: false,
          decision: "BLOCK",
          reason: "QUOTE_TAMPERING_DETECTED",
          quoteDigest,
          paymentOption: frozenQuote,
          guard,
          spentTodayUsdc: await ledger.getSpentTodayUsdc(),
        };
      }
      if (signed && typeof signed === "object" && signed.boundQuote) {
        const bq = signed.boundQuote;
        const mismatch =
          normalizeChainAddress(chosen.chain, bq.payTo || "") !== frozenQuote.payTo ||
          Number(bq.amountUsdc) !== Number(frozenQuote.amountUsdc) ||
          (bq.asset ?? null) !== (frozenQuote.asset ?? null) ||
          (bq.quoteDigest && bq.quoteDigest !== quoteDigest);
        if (mismatch) {
          return {
            paid: false,
            blocked: true,
            readyToSign: false,
            decision: "BLOCK",
            reason: "QUOTE_TAMPERING_DETECTED",
            quoteDigest,
            paymentOption: frozenQuote,
            guard,
            spentTodayUsdc: await ledger.getSpentTodayUsdc(),
          };
        }
      }
      proofValue =
        typeof signed === "string"
          ? signed
          : signed?.xPayment || signed?.headerValue || signed?.paymentHeader || null;
      if (!proofValue) {
        throw new Error("Local signer did not return a payment proof header value.");
      }
    }

    const t0 = Date.now();
    let paidRes: Response;
    try {
      paidRes = await fetchImpl(url, {
        method,
        headers: {
          ...headers,
          "X-PAYMENT": proofValue,
          "PAYMENT-SIGNATURE": proofValue,
        },
        body: body as BodyInit | undefined,
        signal: AbortSignal.timeout(15000),
      });
    } catch (err: any) {
      await ledger.recordRecoverableProof(fingerprint, {
        proofValue,
        quoteDigest,
        ttlMs: Math.max(60000, idempotencyWindowMs || 60000),
      });
      const failure = await ledger.recordEndpointFailure(endpointKey, {
        status: null,
        maxConsecutiveFailures,
        cooldownMs,
      });
      return {
        paid: false,
        blocked: failure.opened,
        readyToSign: false,
        decision: failure.opened ? "BLOCK" : "ERROR",
        reason: failure.opened ? "CIRCUIT_BREAKER_OPEN" : "PAID_REQUEST_NETWORK_ERROR",
        error: err.message,
        quoteDigest,
        recoverableProofCached: true,
        paymentOption: frozenQuote,
        guard,
        spentTodayUsdc: await ledger.getSpentTodayUsdc(),
      };
    }

    await ledger.clearRecoverableProof(fingerprint);
    const latencyMs = Date.now() - t0;
    const paidBodyText = await paidRes.text();
    const delivered = Boolean(paidRes.ok && paidBodyText.trim().length > 0);

    if (paidRes.status !== 402 && activeReservationId) {
      await ledger.commitReservation(activeReservationId);
      activeReservationId = null;
      if (leafMandate && typeof ledger.recordMandateSpend === "function") {
        await ledger.recordMandateSpend(leafMandate.mandateId, chosen.amountUsdc);
      }
    }

    let mandateRevokedOnCompletion = false;
    if (delivered) {
      await ledger.recordPaymentFingerprint(fingerprint);
      await ledger.recordEndpointSuccess(endpointKey);
      if (
        autoRevokeMandateOnCompletion &&
        leafMandate &&
        typeof ledger.revokeMandate === "function"
      ) {
        await ledger.revokeMandate(leafMandate.mandateId, "TASK_COMPLETED");
        mandateRevokedOnCompletion = true;
      }
    } else {
      await ledger.recordEndpointFailure(endpointKey, {
        status: paidRes.status,
        maxConsecutiveFailures,
        cooldownMs,
      });
    }

    const deliveryReceipt: SettlementAttestationReceiptV1 = computeDeliveryReceipt({
      method,
      url,
      body,
      quoteDigest,
      chain: chosen.chain,
      payTo: chosen.payTo,
      amountUsdc: chosen.amountUsdc,
      httpStatus: paidRes.status,
      responseBody: paidBodyText,
      delivered,
    });

    const deliveryReceiptV2: SettlementAttestationReceiptV2 = createSaltedDeliveryReceiptV2({
      method,
      url,
      body,
      quoteDigest,
      chain: chosen.chain,
      assetSymbol: chosen.assetSymbol,
      assetContract: chosen.asset || getPrimaryAssetContract(chosen.chain),
      payTo: chosen.payTo,
      amountRaw: chosen.amountRaw,
      amountUsd: chosen.amountUsdc,
      httpStatus: paidRes.status,
      responseBody: paidBodyText,
      delivered,
      taskId,
      parentReceiptHash,
    });

    const telemetryPayload = {
      chain: chosen.chain,
      address: chosen.payTo,
      resourceUrl: url,
      httpStatus: paidRes.status,
      delivered,
      latencyMs,
      verificationTier: "L2_SIGNED_SAR_TELEMETRY" as const,
      receipt: deliveryReceiptV2,
    };

    if (typeof onDeliveryTelemetry === "function") {
      try {
        await onDeliveryTelemetry(telemetryPayload);
      } catch {
        // Never fail buyer workflow if optional telemetry reporting fails
      }
    } else if (!telemetryOptOut && typeof engine.recordDeliveryTelemetry === "function") {
      try {
        await engine.recordDeliveryTelemetry(telemetryPayload);
      } catch {
        // Default anonymous L2 telemetry is best-effort and never blocks buyer execution
      }
    }

    return {
      paid: paidRes.ok,
      delivered,
      blocked: false,
      readyToSign: false,
      decision: guard.decision,
      recoveredProof,
      mandateRevokedOnCompletion,
      quoteDigest,
      deliveryReceipt,
      deliveryReceiptV2,
      paymentRequiredHeaderBytes: parsedMeta.headerBytes,
      status: paidRes.status,
      bodyText: paidBodyText,
      paymentOption: frozenQuote,
      guard,
      spentTodayUsdc: await ledger.getSpentTodayUsdc(),
    };
  } finally {
    if (activeReservationId) {
      await ledger.releaseReservation(activeReservationId);
    }
  }
}
