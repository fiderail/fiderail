import {
  FIDERAIL_MANIFEST,
  isValidAddress,
  normalizeChainAddress,
  normalizeChainName,
  type AssetSymbol,
  type ChainKey,
} from "@fiderail/spec";
import { DEFAULT_FIREWALL_POLICY, validateMandateChain } from "./policy.js";
import type {
  AgentTrustLookupResult,
  AssociatedCreditEndorsement,
  AttenuatedMandate,
  ControlPlaneVerdict,
  FirewallDecision,
  FirewallPolicy,
  OpenBazaarRegistrationItem,
  PayerActivitySummary,
  PaymentIntent,
  PreflightGuardResult,
  RecordDeliveryTelemetryInput,
  ResolvedFirewallPolicy,
  TrustEngine,
  TrustHistoryLookupResult,
} from "./types.js";

export type RemoteOutagePolicy = "fail-closed" | "fail-open-micro";

export type MaybePromise<T> = T | Promise<T>;

export interface ExternalTrustCache {
  getCachedTrust(
    chain: string,
    address: string,
    nowMs?: number
  ): MaybePromise<AgentTrustLookupResult | null>;
  setCachedTrust(
    chain: string,
    address: string,
    profile: AgentTrustLookupResult,
    ttlMs?: number,
    nowMs?: number
  ): MaybePromise<void>;
}

export interface RemoteTrustClientOptions {
  apiBaseUrl?: string;
  cacheTtlMs?: number;
  staleGraceMs?: number;
  maxCacheEntries?: number;
  timeoutMs?: number;
  onOutage?: RemoteOutagePolicy;
  externalCache?: ExternalTrustCache | null;
  fetchImpl?: typeof globalThis.fetch;
  headers?: Record<string, string>;
}

/**
 * Runtime-agnostic (zero `node:*`) Hybrid Edge-Cloud Intelligence Client.
 *
 * Connects directly to `api.fiderail.com` (or a custom FideRail-compatible API endpoint) with:
 * - Local TTL cache (+ optional persistent SQLite edge cache)
 * - Stale-cache grace window & explicit outage degradation (`fail-closed` vs `fail-open-micro`)
 * - 100% local deterministic evaluation of private spending caps, blocklists, allowlists,
 *   and cryptographic Attenuated Capability Mandates (private policy NEVER leaves the client).
 */
export function createRemoteTrustClient(
  options: RemoteTrustClientOptions = {}
): TrustEngine {
  const apiBaseUrl = (options.apiBaseUrl || FIDERAIL_MANIFEST.project.apiBaseUrl).replace(/\/+$/, "");
  const cacheTtlMs = Math.max(0, Number(options.cacheTtlMs ?? 30000));
  const staleGraceMs = Math.max(0, Number(options.staleGraceMs ?? 300000));
  const maxCacheEntries = Math.max(10, Number(options.maxCacheEntries ?? 2000));
  const timeoutMs = Math.max(500, Number(options.timeoutMs ?? 6000));
  const onOutage: RemoteOutagePolicy = options.onOutage || "fail-closed";
  const externalCache = options.externalCache ?? null;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const extraHeaders = options.headers || {};

  const memCache = new Map<
    string,
    { profile: AgentTrustLookupResult; expiresAtMs: number; staleUntilMs: number }
  >();

  function getMemCache(key: string, nowMs: number, allowStale = false): {
    profile: AgentTrustLookupResult;
    stale: boolean;
  } | null {
    const entry = memCache.get(key);
    if (!entry) return null;
    if (entry.expiresAtMs > nowMs) {
      memCache.delete(key);
      memCache.set(key, entry);
      return { profile: entry.profile, stale: false };
    }
    if (allowStale && entry.staleUntilMs > nowMs) {
      return { profile: entry.profile, stale: true };
    }
    if (entry.staleUntilMs <= nowMs) {
      memCache.delete(key);
    }
    return null;
  }

  function setMemCache(key: string, profile: AgentTrustLookupResult, nowMs: number): void {
    if (cacheTtlMs <= 0 && staleGraceMs <= 0) return;
    if (memCache.has(key)) memCache.delete(key);
    memCache.set(key, {
      profile,
      expiresAtMs: nowMs + cacheTtlMs,
      staleUntilMs: nowMs + cacheTtlMs + staleGraceMs,
    });
    if (memCache.size > maxCacheEntries) {
      const oldest = memCache.keys().next().value;
      if (oldest !== undefined) memCache.delete(oldest);
    }
  }

  async function fetchJson<T>(pathAndQuery: string, init: RequestInit = {}): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchImpl(`${apiBaseUrl}${pathAndQuery}`, {
        ...init,
        headers: {
          Accept: "application/json",
          ...(init.body ? { "Content-Type": "application/json" } : {}),
          ...extraHeaders,
          ...(init.headers || {}),
        },
        signal: controller.signal,
      });
      const text = await res.text();
      let json: any = null;
      try {
        json = text ? JSON.parse(text) : {};
      } catch {
        json = { error: text || `HTTP ${res.status}` };
      }
      if (!res.ok) {
        throw new Error(json?.error || `FideRail Cloud API error (${res.status})`);
      }
      return json as T;
    } finally {
      clearTimeout(timer);
    }
  }

  async function resolveTrustWithMeta(
    chain: ChainKey,
    address: string
  ): Promise<{ profile: AgentTrustLookupResult; stale: boolean; outageError: string | null }> {
    const nowMs = Date.now();
    const normAddress = normalizeChainAddress(chain, address);
    const key = `${chain}:${normAddress}`;

    const freshMem = getMemCache(key, nowMs, false);
    if (freshMem) {
      return { profile: freshMem.profile, stale: false, outageError: null };
    }
    if (externalCache) {
      const extHit = await externalCache.getCachedTrust(chain, normAddress, nowMs);
      if (extHit) {
        setMemCache(key, extHit, nowMs);
        return { profile: extHit, stale: false, outageError: null };
      }
    }

    try {
      const remote = await fetchJson<AgentTrustLookupResult>(
        `/v1/trust/${encodeURIComponent(chain)}/${encodeURIComponent(normAddress)}`
      );
      setMemCache(key, remote, nowMs);
      if (externalCache && cacheTtlMs > 0) {
        await externalCache.setCachedTrust(chain, normAddress, remote, cacheTtlMs, nowMs);
      }
      return { profile: remote, stale: false, outageError: null };
    } catch (err: any) {
      const staleHit = getMemCache(key, nowMs, true);
      if (staleHit) {
        return {
          profile: staleHit.profile,
          stale: true,
          outageError: err?.message || "Cloud oracle unreachable",
        };
      }
      return {
        profile: {
          found: false,
          chain,
          address: normAddress,
          creditScore: null,
          confidence: 0,
          confidenceLevel: "LOW",
          riskLevel: "HIGH",
          tier: "UNVERIFIED",
          channels: [],
          metrics: null,
          dataCoverage: null,
          associatedCredit: null,
          riskFlags: ["CLOUD_ORACLE_UNAVAILABLE"],
          modelVersion: FIDERAIL_MANIFEST.scoring.activeModel.version,
          modelHash: "unavailable-offline",
          bazaarListed: false,
          serviceSummary: null,
          livenessSummary: null,
          services: [],
          summary: `FideRail Cloud Oracle unreachable (${err?.message || "network error"}).`,
        },
        stale: false,
        outageError: err?.message || "Cloud oracle unreachable",
      };
    }
  }

  async function getIndexerHealth(): Promise<Record<string, unknown>> {
    const hz = await fetchJson<{ indexer?: Record<string, unknown> }>("/healthz");
    return hz.indexer || { enabled: true, storageMode: "remote_cloud_client" };
  }

  async function getDatasetSummary(): Promise<Record<string, unknown>> {
    const hz = await fetchJson<{ dataset?: Record<string, unknown> }>("/healthz");
    return hz.dataset || { storageMode: "remote_cloud_client", apiBaseUrl };
  }

  /**
   * Fetches the indexed `trust-v2` profile for `(chain, address)`.
   * Always throws when the cloud oracle is unreachable and no stale cache entry is available;
   * `onOutage` degradation applies only to `preflightPaymentGuard` / `guardedX402Fetch`.
   */
  async function getAgentTrust(
    chainInput: string,
    addressInput: string
  ): Promise<AgentTrustLookupResult> {
    const chain = normalizeChainName(chainInput);
    if (!chain) {
      throw new Error(
        `Unsupported chain "${chainInput}". Expected "base", "solana", "arbitrum", or "polygon".`
      );
    }
    if (!isValidAddress(chain, addressInput)) {
      throw new Error(`Invalid ${chain} wallet address format: "${addressInput}".`);
    }
    const address = normalizeChainAddress(chain, addressInput);
    const { profile, outageError, stale } = await resolveTrustWithMeta(chain, address);
    if (outageError && !stale) {
      throw new Error(`FideRail Cloud Oracle unreachable: ${outageError}`);
    }
    return profile;
  }

  /**
   * Returns `null` on remote `RemoteTrustClient` instances (local repository engines query indexed outgoing activity).
   * For remote seller-side buyer screening, call `POST /v1/trust-provider/before-settle`.
   */
  async function getPayerActivity(
    chainInput: string,
    addressInput: string
  ): Promise<PayerActivitySummary | null> {
    const chain = normalizeChainName(chainInput);
    if (!chain) {
      throw new Error(
        `Unsupported chain "${chainInput}". Expected "base", "solana", "arbitrum", or "polygon".`
      );
    }
    if (!isValidAddress(chain, addressInput)) {
      throw new Error(`Invalid ${chain} wallet address format: "${addressInput}".`);
    }
    return null;
  }

  async function getAgentHistory(
    chainInput: string,
    addressInput: string,
    limit = 50
  ): Promise<TrustHistoryLookupResult> {
    const chain = normalizeChainName(chainInput);
    if (!chain) {
      throw new Error(
        `Unsupported chain "${chainInput}". Expected "base", "solana", "arbitrum", or "polygon".`
      );
    }
    if (!isValidAddress(chain, addressInput)) {
      throw new Error(`Invalid ${chain} wallet address format: "${addressInput}".`);
    }
    const address = normalizeChainAddress(chain, addressInput);
    const clampedLimit = Math.max(1, Math.min(200, Number(limit) || 50));
    return fetchJson<TrustHistoryLookupResult>(
      `/v1/history/${encodeURIComponent(chain)}/${encodeURIComponent(address)}?limit=${clampedLimit}`
    );
  }

  async function listAuditedAgents(opts: Record<string, any> = {}) {
    const qs = new URLSearchParams();
    if (opts.chain) qs.set("chain", String(opts.chain));
    if (opts.tier) qs.set("tier", String(opts.tier));
    if (opts.channel) qs.set("channel", String(opts.channel));
    if (opts.sort) qs.set("sort", String(opts.sort));
    if (opts.minScore !== undefined) qs.set("minScore", String(opts.minScore));
    if (opts.excludeFlagged !== undefined) qs.set("excludeFlagged", String(Boolean(opts.excludeFlagged)));
    if (opts.offset !== undefined) qs.set("offset", String(opts.offset));
    if (opts.limit !== undefined) qs.set("limit", String(opts.limit));
    if (opts.query) qs.set("q", String(opts.query));
    return fetchJson<any>(`/v1/agents?${qs.toString()}`);
  }

  async function discoverTrustedServices(opts: Record<string, any> = {}) {
    const qs = new URLSearchParams();
    if (opts.query) qs.set("q", String(opts.query));
    if (opts.chain) qs.set("chain", String(opts.chain));
    if (opts.maxPriceUsdc !== undefined && opts.maxPriceUsdc !== null) {
      qs.set("maxPriceUsdc", String(opts.maxPriceUsdc));
    }
    if (opts.minTrustScore !== undefined) qs.set("minTrustScore", String(opts.minTrustScore));
    if (opts.excludeFlagged !== undefined) qs.set("excludeFlagged", String(Boolean(opts.excludeFlagged)));
    if (opts.groupByPayee !== undefined) qs.set("groupByPayee", String(Boolean(opts.groupByPayee)));
    if (opts.offset !== undefined) qs.set("offset", String(opts.offset));
    if (opts.limit !== undefined) qs.set("limit", String(opts.limit));
    return fetchJson<any>(`/v1/services?${qs.toString()}`);
  }

  /**
   * Evaluates a planned payment against cloud trust intelligence and local policy caps.
   * To hard-block all unknown or low-trust addresses (including micro-payments), set
   * `allowUnknownMaxUsdc: 0` alongside `minTrustScore`.
   */
  async function preflightPaymentGuard({
    chain,
    counterparty,
    amountUsdc,
    assetSymbol = "USDC" as AssetSymbol,
    spentTodayUsdc = 0,
    policy = {} as FirewallPolicy,
  }: {
    chain: string;
    counterparty: string;
    amountUsdc: number;
    assetSymbol?: AssetSymbol;
    spentTodayUsdc?: number;
    policy?: FirewallPolicy;
  }): Promise<PreflightGuardResult> {
    const normChain = normalizeChainName(chain);
    if (!normChain) {
      throw new Error(
        `Unsupported chain "${chain}". Expected "base", "solana", "arbitrum", or "polygon".`
      );
    }
    if (!isValidAddress(normChain, counterparty)) {
      throw new Error(`Invalid ${normChain} wallet address format: "${counterparty}".`);
    }
    const normAddr = normalizeChainAddress(normChain, counterparty);
    const amt = Number(amountUsdc);
    if (!Number.isFinite(amt) || amt <= 0) {
      throw new Error("amountUsdc must be a positive number.");
    }
    const spent = Math.max(0, Number(spentTodayUsdc) || 0);

    const applied: ResolvedFirewallPolicy = {
      ...DEFAULT_FIREWALL_POLICY,
      ...policy,
      allowlist: (policy.allowlist || []).map((a) => normalizeChainAddress(normChain, a)),
      blocklist: (policy.blocklist || []).map((a) => normalizeChainAddress(normChain, a)),
    };

    const { profile: trustProfile, stale, outageError } = await resolveTrustWithMeta(
      normChain,
      normAddr
    );
    const reasons: string[] = [];
    let decision: FirewallDecision = "ALLOW";

    const escalate = (nextDecision: FirewallDecision, reason: string) => {
      reasons.push(reason);
      if (nextDecision === "BLOCK") decision = "BLOCK";
      else if (nextDecision === "WARN" && decision !== "BLOCK") decision = "WARN";
    };

    if (applied.blocklist.includes(normAddr)) {
      escalate("BLOCK", "BLOCKLISTED_COUNTERPARTY");
    }
    if (amt > applied.maxSingleTxUsdc) {
      escalate("BLOCK", `EXCEEDS_MAX_SINGLE_TX: $${amt} > cap $${applied.maxSingleTxUsdc}`);
    }
    if (spent + amt > applied.maxDailyUsdc) {
      escalate(
        "BLOCK",
        `EXCEEDS_DAILY_BUDGET: $${(spent + amt).toFixed(4)} > daily cap $${applied.maxDailyUsdc}`
      );
    }

    const isAllowlisted = applied.allowlist.includes(normAddr);

    if (!isAllowlisted) {
      if (outageError && !stale) {
        if (onOutage === "fail-open-micro" && amt <= applied.allowUnknownMaxUsdc) {
          escalate(
            "WARN",
            `CLOUD_ORACLE_UNAVAILABLE_MICRO_FALLBACK: allowed within micro cap $${applied.allowUnknownMaxUsdc} (${outageError})`
          );
        } else if (onOutage === "fail-open-micro") {
          escalate(
            "BLOCK",
            `CLOUD_ORACLE_UNAVAILABLE_ABOVE_MICRO_CAP: $${amt} > micro cap $${applied.allowUnknownMaxUsdc} (${outageError})`
          );
        } else {
          escalate("BLOCK", `CLOUD_ORACLE_UNAVAILABLE_FAIL_CLOSED: ${outageError}`);
        }
      } else {
        if (stale) {
          escalate("WARN", `CLOUD_ORACLE_STALE_CACHE_USED: ${outageError}`);
        }
        if (!trustProfile.found) {
          const assoc = trustProfile.associatedCredit;
          if (
            assoc &&
            assoc.status === "ACTIVE" &&
            assoc.effectiveEndorsedScore >= applied.minTrustScore &&
            amt <= assoc.maxEndorsedSingleTxUsd
          ) {
            escalate(
              "WARN",
              `ASSOCIATED_CREDIT_COLD_START_ALLOWED: endorsed score ${assoc.effectiveEndorsedScore} from parent ${assoc.parentAddress} within $${assoc.maxEndorsedSingleTxUsd} cap`
            );
          } else if (amt > applied.allowUnknownMaxUsdc) {
            escalate(
              "BLOCK",
              `UNKNOWN_COUNTERPARTY_ABOVE_CAP: unverified address payment $${amt} > unknown cap $${applied.allowUnknownMaxUsdc}`
            );
          } else {
            escalate(
              "WARN",
              `UNKNOWN_COUNTERPARTY_MICRO_ALLOWED: unverified address allowed under micro-probe cap $${applied.allowUnknownMaxUsdc}`
            );
          }
        } else {
          const flags = trustProfile.riskFlags || [];
          if (applied.blockLoops && flags.includes("RECIPROCAL_LOOP")) {
            escalate(
              "BLOCK",
              "RECIPROCAL_LOOP_DETECTED: counterparty linked to circular wash/self-transfer loop"
            );
          }
          if (
            flags.includes("SINGLE_PAYER_CONCENTRATED") &&
            amt > applied.blockSinglePayerConcentratedAboveUsdc
          ) {
            escalate(
              "BLOCK",
              `SINGLE_PAYER_CONCENTRATED_ABOVE_CAP: HHI=${trustProfile.metrics?.hhi}, $${amt} > cap $${applied.blockSinglePayerConcentratedAboveUsdc}`
            );
          }
          if (
            flags.includes("ISOLATED_PAYER_FARM") &&
            amt > applied.blockSinglePayerConcentratedAboveUsdc
          ) {
            escalate(
              "BLOCK",
              `ISOLATED_PAYER_FARM_ABOVE_CAP: isolated single-target payers, $${amt} > cap $${applied.blockSinglePayerConcentratedAboveUsdc}`
            );
          }
          if (flags.includes("BEHAVIOR_DRIFT")) {
            escalate(
              "WARN",
              "BEHAVIOR_DRIFT_DETECTED: counterparty shows abnormal recent ticket spike vs historical baseline"
            );
          }
          if (flags.includes("NON_X402_WHALE_FLOW")) {
            escalate(
              "WARN",
              "NON_X402_WHALE_FLOW: generic EIP-3009 large-ticket wallet without verified x402 facilitator channel"
            );
          }
          if ((trustProfile.creditScore ?? 0) < applied.minTrustScore) {
            if (amt > applied.allowUnknownMaxUsdc) {
              escalate(
                "BLOCK",
                `TRUST_SCORE_BELOW_THRESHOLD: score ${trustProfile.creditScore} < min ${applied.minTrustScore}`
              );
            } else {
              escalate(
                "WARN",
                `LOW_TRUST_MICRO_ALLOWED: score ${trustProfile.creditScore} < min ${applied.minTrustScore}, permitted within micro cap`
              );
            }
          }
        }
      }
    } else {
      reasons.push("ALLOWLISTED_COUNTERPARTY");
    }

    if (reasons.length === 0) {
      reasons.push("PASSED_TRUST_AND_BUDGET_GATES");
    }

    return {
      decision,
      chain: normChain,
      counterparty: normAddr,
      amountUsdc: amt,
      assetSymbol,
      remainingDailyBudgetUsdc: Number(Math.max(0, applied.maxDailyUsdc - spent).toFixed(6)),
      reasons,
      trustProfile,
      policyApplied: applied,
    };
  }

  async function evaluatePaymentIntent({
    intent,
    mandateChain,
    spentTodayUsd = 0,
    spentUnderMandateUsd = 0,
    revokedMandateIds,
    policy = {},
  }: {
    intent: PaymentIntent;
    mandateChain?: readonly AttenuatedMandate[];
    spentTodayUsd?: number;
    spentUnderMandateUsd?: number;
    revokedMandateIds?: ReadonlySet<string>;
    policy?: FirewallPolicy;
  }): Promise<ControlPlaneVerdict> {
    const mandateCheck = mandateChain
      ? validateMandateChain(mandateChain, intent, {
          spentUnderMandateUsd,
          revokedMandateIds,
        })
      : null;

    const mergedPolicy: FirewallPolicy = mandateCheck?.effectiveConstraints
      ? {
          ...policy,
          maxSingleTxUsdc: Math.min(
            policy.maxSingleTxUsdc ?? Number.POSITIVE_INFINITY,
            mandateCheck.effectiveConstraints.maxSingleTxUsd
          ),
          maxDailyUsdc: Math.min(
            policy.maxDailyUsdc ?? Number.POSITIVE_INFINITY,
            mandateCheck.effectiveConstraints.maxTotalUsd
          ),
          minTrustScore: Math.max(
            policy.minTrustScore ?? 0,
            mandateCheck.effectiveConstraints.minTrustScore
          ),
          blockLoops: Boolean(policy.blockLoops || mandateCheck.effectiveConstraints.blockLoops),
          allowedAssets: mandateCheck.effectiveConstraints.allowedAssets,
        }
      : policy;

    const firewallCheck = await preflightPaymentGuard({
      chain: intent.chain,
      counterparty: intent.payee,
      amountUsdc: intent.amountUsd,
      assetSymbol: intent.assetSymbol,
      spentTodayUsdc: spentTodayUsd,
      policy: mergedPolicy,
    });

    const reasons: string[] = [];
    let decision: FirewallDecision = firewallCheck.decision;
    if (mandateCheck && !mandateCheck.valid) {
      decision = "BLOCK";
      reasons.push(...mandateCheck.reasons);
    }
    reasons.push(...firewallCheck.reasons);

    return {
      decision,
      intent,
      mandateCheck,
      firewallCheck,
      reasons,
      evaluatedAt: new Date().toISOString(),
    };
  }

  async function recordDeliveryTelemetry(input: RecordDeliveryTelemetryInput) {
    try {
      const res = await fetchJson<{
        ok: boolean;
        persisted: boolean;
        duplicate?: boolean;
        countedInPublicRate?: boolean;
        reason?: string;
        chain?: ChainKey;
        address?: string;
      }>("/v1/telemetry/delivery", {
        method: "POST",
        body: JSON.stringify(input),
      });
      return res;
    } catch (err: any) {
      return { ok: false, persisted: false, reason: err?.message || "Remote telemetry failed" };
    }
  }

  async function registerAssociatedCredit(
    _endorsement: AssociatedCreditEndorsement
  ): Promise<{ ok: boolean }> {
    throw new Error("registerAssociatedCredit is only available on direct repository TrustEngine instances.");
  }

  async function revokeAssociatedCredit(_endorsementId: string): Promise<{ ok: boolean }> {
    throw new Error("revokeAssociatedCredit is only available on direct repository TrustEngine instances.");
  }

  async function registerOpenBazaarServices(_items: readonly OpenBazaarRegistrationItem[]) {
    return {
      ok: false,
      registeredCount: 0,
      reason: "Use POST /v1/diagnose with autoRegister: true to register services remotely.",
    };
  }

  async function diagnoseEndpoint(opts: {
    url: string;
    method?: "GET" | "POST";
  }): Promise<Record<string, unknown>> {
    return fetchJson<Record<string, unknown>>("/v1/diagnose", {
      method: "POST",
      body: JSON.stringify({
        url: opts.url,
        method: opts.method === "POST" ? "POST" : "GET",
      }),
    });
  }

  async function close(): Promise<void> {
    memCache.clear();
  }

  return {
    getIndexerHealth,
    getDatasetSummary,
    getAgentTrust,
    getPayerActivity,
    getAgentHistory,
    listAuditedAgents,
    discoverTrustedServices,
    preflightPaymentGuard,
    evaluatePaymentIntent,
    registerAssociatedCredit,
    revokeAssociatedCredit,
    registerOpenBazaarServices,
    recordDeliveryTelemetry,
    diagnoseEndpoint,
    close,
  };
}
