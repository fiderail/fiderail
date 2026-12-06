import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { normalizeChainAddress, normalizeChainName } from "@fiderail/spec";
import type { AgentTrustLookupResult } from "@fiderail/core";

function getUtcDayKey(nowDate = new Date()): string {
  return nowDate.toISOString().slice(0, 10);
}

function buildTrustCacheKey(chain: string, address: string): string {
  const raw = String(address || "");
  const sepIdx = raw.indexOf("|");
  const walletPart = sepIdx >= 0 ? raw.slice(0, sepIdx) : raw;
  const suffixPart = sepIdx >= 0 ? raw.slice(sepIdx) : "";
  const normChain = normalizeChainName(chain);
  if (normChain) {
    return `${normChain}:${normalizeChainAddress(normChain, walletPart)}${suffixPart}`;
  }
  return `${String(chain || "").trim().toLowerCase()}:${walletPart.trim()}${suffixPart}`;
}

export interface EdgeSpendLedger {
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
    opts?: {
      status?: number | null;
      maxConsecutiveFailures?: number;
      cooldownMs?: number;
      nowMs?: number;
    }
  ): { opened: boolean; consecutiveFailures: number; retryAfterSec: number };
  recordEndpointSuccess(endpointKey: string): void;
  // Mandate spend, revocation, and persistent TTL risk cache
  getMandateSpentUsd(mandateId: string): number;
  recordMandateSpend(mandateId: string, amountUsd: number): number;
  revokeMandate(mandateId: string, reason?: string): void;
  isMandateRevoked(mandateId: string): boolean;
  getRevokedMandateIds(): Set<string>;
  getCachedTrust(chain: string, address: string, nowMs?: number): AgentTrustLookupResult | null;
  setCachedTrust(
    chain: string,
    address: string,
    profile: AgentTrustLookupResult,
    ttlMs?: number,
    nowMs?: number
  ): void;
  clearTrustCache(): void;
  close(): void;
}

/**
 * Concurrent-safe embedded SQLite WAL edge ledger (zero npm deps; uses Node 22+ `node:sqlite`).
 * Uses `BEGIN IMMEDIATE` write locks so concurrent Promise.all bursts AND multiple separate
 * agent processes sharing the same `.db` file cannot overspend `maxDailyUsdc`.
 */
export function createSqliteSpendLedger(dbPath = ":memory:"): EdgeSpendLedger {
  const isMemory = !dbPath || dbPath === ":memory:";
  if (!isMemory) {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS daily_spend (
      day TEXT PRIMARY KEY,
      spent_usdc REAL NOT NULL DEFAULT 0,
      tx_count INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS pending_reservations (
      reservation_id TEXT PRIMARY KEY,
      day TEXT NOT NULL,
      amount_usdc REAL NOT NULL,
      created_at_ms INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_res_day ON pending_reservations(day);

    CREATE TABLE IF NOT EXISTS recent_payments (
      fingerprint TEXT PRIMARY KEY,
      last_paid_at_ms INTEGER NOT NULL,
      count INTEGER NOT NULL DEFAULT 1
    );

    CREATE TABLE IF NOT EXISTS recoverable_proofs (
      fingerprint TEXT PRIMARY KEY,
      proof_value TEXT NOT NULL,
      quote_digest TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL
    );

    CREATE TABLE IF NOT EXISTS endpoint_health (
      endpoint_key TEXT PRIMARY KEY,
      consecutive_failures INTEGER NOT NULL DEFAULT 0,
      last_failure_at_ms INTEGER,
      last_status INTEGER,
      circuit_open_until_ms INTEGER NOT NULL DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS mandate_spend (
      mandate_id TEXT PRIMARY KEY,
      spent_usd REAL NOT NULL DEFAULT 0,
      tx_count INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS revoked_mandates (
      mandate_id TEXT PRIMARY KEY,
      reason TEXT,
      revoked_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS trust_cache (
      cache_key TEXT PRIMARY KEY,
      profile_json TEXT NOT NULL,
      expires_at_ms INTEGER NOT NULL,
      updated_at_ms INTEGER NOT NULL
    );
  `);

  function runImmediate<T>(fn: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const res = fn();
      db.exec("COMMIT");
      return res;
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  const stmtGetDaily = db.prepare(`SELECT spent_usdc, tx_count FROM daily_spend WHERE day = ?`);
  const stmtUpsertDaily = db.prepare(`
    INSERT INTO daily_spend (day, spent_usdc, tx_count, updated_at)
    VALUES (?, ?, 1, ?)
    ON CONFLICT (day) DO UPDATE SET
      spent_usdc = ROUND(daily_spend.spent_usdc + excluded.spent_usdc, 6),
      tx_count = daily_spend.tx_count + 1,
      updated_at = excluded.updated_at
  `);
  const stmtPruneExpiredRes = db.prepare(`DELETE FROM pending_reservations WHERE created_at_ms < ?`);
  const stmtSumRes = db.prepare(
    `SELECT COALESCE(SUM(amount_usdc), 0) AS total FROM pending_reservations WHERE day = ?`
  );
  const stmtInsertRes = db.prepare(
    `INSERT INTO pending_reservations (reservation_id, day, amount_usdc, created_at_ms) VALUES (?, ?, ?, ?)`
  );
  const stmtGetRes = db.prepare(`SELECT day, amount_usdc FROM pending_reservations WHERE reservation_id = ?`);
  const stmtDeleteRes = db.prepare(`DELETE FROM pending_reservations WHERE reservation_id = ?`);

  const stmtUpsertProof = db.prepare(`
    INSERT OR REPLACE INTO recoverable_proofs (fingerprint, proof_value, quote_digest, expires_at_ms)
    VALUES (?, ?, ?, ?)
  `);
  const stmtGetProof = db.prepare(`SELECT * FROM recoverable_proofs WHERE fingerprint = ?`);
  const stmtDeleteProof = db.prepare(`DELETE FROM recoverable_proofs WHERE fingerprint = ?`);

  const stmtGetIdemp = db.prepare(`SELECT last_paid_at_ms, count FROM recent_payments WHERE fingerprint = ?`);
  const stmtPruneIdemp = db.prepare(`DELETE FROM recent_payments WHERE last_paid_at_ms < ?`);
  const stmtUpsertIdemp = db.prepare(`
    INSERT INTO recent_payments (fingerprint, last_paid_at_ms, count)
    VALUES (?, ?, 1)
    ON CONFLICT (fingerprint) DO UPDATE SET
      last_paid_at_ms = excluded.last_paid_at_ms,
      count = recent_payments.count + 1
  `);

  const stmtGetHealth = db.prepare(`SELECT * FROM endpoint_health WHERE endpoint_key = ?`);
  const stmtUpsertHealth = db.prepare(`
    INSERT OR REPLACE INTO endpoint_health (
      endpoint_key, consecutive_failures, last_failure_at_ms, last_status, circuit_open_until_ms
    ) VALUES (?, ?, ?, ?, ?)
  `);
  const stmtDeleteHealth = db.prepare(`DELETE FROM endpoint_health WHERE endpoint_key = ?`);

  const stmtGetMandateSpend = db.prepare(`SELECT spent_usd FROM mandate_spend WHERE mandate_id = ?`);
  const stmtUpsertMandateSpend = db.prepare(`
    INSERT INTO mandate_spend (mandate_id, spent_usd, tx_count, updated_at)
    VALUES (?, ?, 1, ?)
    ON CONFLICT (mandate_id) DO UPDATE SET
      spent_usd = ROUND(mandate_spend.spent_usd + excluded.spent_usd, 6),
      tx_count = mandate_spend.tx_count + 1,
      updated_at = excluded.updated_at
  `);

  const stmtRevokeMandate = db.prepare(`
    INSERT OR REPLACE INTO revoked_mandates (mandate_id, reason, revoked_at) VALUES (?, ?, ?)
  `);
  const stmtCheckRevoked = db.prepare(`SELECT 1 AS ok FROM revoked_mandates WHERE mandate_id = ?`);
  const stmtListRevoked = db.prepare(`SELECT mandate_id FROM revoked_mandates`);

  const stmtGetCache = db.prepare(
    `SELECT profile_json, expires_at_ms FROM trust_cache WHERE cache_key = ?`
  );
  const stmtSetCache = db.prepare(`
    INSERT OR REPLACE INTO trust_cache (cache_key, profile_json, expires_at_ms, updated_at_ms)
    VALUES (?, ?, ?, ?)
  `);
  const stmtDeleteCacheKey = db.prepare(`DELETE FROM trust_cache WHERE cache_key = ?`);
  const stmtClearCache = db.prepare(`DELETE FROM trust_cache`);

  function getSpentTodayUsdc(nowDate = new Date()): number {
    const row = stmtGetDaily.get(getUtcDayKey(nowDate)) as { spent_usdc: number } | undefined;
    return Number((row?.spent_usdc || 0).toFixed(6));
  }

  function getPendingReservedTodayUsdc(nowDate = new Date(), nowMs = Date.now()): number {
    stmtPruneExpiredRes.run(nowMs - 120000);
    const row = stmtSumRes.get(getUtcDayKey(nowDate)) as { total: number } | undefined;
    return Number((row?.total || 0).toFixed(6));
  }

  function getEffectiveSpentTodayUsdc(nowDate = new Date()): number {
    return Number((getSpentTodayUsdc(nowDate) + getPendingReservedTodayUsdc(nowDate)).toFixed(6));
  }

  function getTxCountToday(nowDate = new Date()): number {
    const row = stmtGetDaily.get(getUtcDayKey(nowDate)) as { tx_count: number } | undefined;
    return Number(row?.tx_count || 0);
  }

  function recordSpend(amountUsdc: number, nowDate = new Date()): number {
    const amt = Number(amountUsdc);
    if (!Number.isFinite(amt) || amt <= 0) return getSpentTodayUsdc(nowDate);
    const day = getUtcDayKey(nowDate);
    return runImmediate(() => {
      stmtUpsertDaily.run(day, Number(amt.toFixed(6)), nowDate.toISOString());
      const row = stmtGetDaily.get(day) as { spent_usdc: number } | undefined;
      return Number((row?.spent_usdc || 0).toFixed(6));
    });
  }

  function reserveBudget(amountUsdc: number, maxDailyUsdc: number, nowDate = new Date()) {
    const amt = Number(amountUsdc);
    const day = getUtcDayKey(nowDate);
    const nowMs = Date.now();
    if (!Number.isFinite(amt) || amt <= 0) {
      return {
        ok: false,
        reservationId: null,
        effectiveSpentUsdc: getEffectiveSpentTodayUsdc(nowDate),
      };
    }

    return runImmediate(() => {
      stmtPruneExpiredRes.run(nowMs - 120000);
      const spentRow = stmtGetDaily.get(day) as { spent_usdc: number } | undefined;
      const resRow = stmtSumRes.get(day) as { total: number } | undefined;
      const effective = Number(((spentRow?.spent_usdc || 0) + (resRow?.total || 0)).toFixed(6));
      const cap = Number(maxDailyUsdc);
      if (Number.isFinite(cap) && effective + amt > cap + 1e-9) {
        return { ok: false, reservationId: null, effectiveSpentUsdc: effective };
      }
      const reservationId = `sres_${crypto.randomBytes(6).toString("hex")}_${nowMs}`;
      stmtInsertRes.run(reservationId, day, Number(amt.toFixed(6)), nowMs);
      return {
        ok: true,
        reservationId,
        effectiveSpentUsdc: Number((effective + amt).toFixed(6)),
      };
    });
  }

  function commitReservation(reservationId: string, nowDate = new Date()): number {
    const day = getUtcDayKey(nowDate);
    return runImmediate(() => {
      const rec = stmtGetRes.get(reservationId) as
        | { day: string; amount_usdc: number }
        | undefined;
      if (!rec) {
        const spentRow = stmtGetDaily.get(day) as { spent_usdc: number } | undefined;
        return Number((spentRow?.spent_usdc || 0).toFixed(6));
      }
      stmtDeleteRes.run(reservationId);
      stmtUpsertDaily.run(rec.day, Number(rec.amount_usdc.toFixed(6)), nowDate.toISOString());
      const spentRow = stmtGetDaily.get(rec.day) as { spent_usdc: number } | undefined;
      return Number((spentRow?.spent_usdc || 0).toFixed(6));
    });
  }

  function releaseReservation(reservationId: string | null): boolean {
    if (!reservationId) return false;
    const info = stmtDeleteRes.run(reservationId);
    return Number(info.changes || 0) > 0;
  }

  function recordRecoverableProof(
    fingerprint: string,
    {
      proofValue,
      quoteDigest,
      ttlMs = 60000,
      nowMs = Date.now(),
    }: { proofValue: string; quoteDigest: string; ttlMs?: number; nowMs?: number }
  ) {
    if (!fingerprint || !proofValue) return;
    stmtUpsertProof.run(
      fingerprint,
      proofValue,
      quoteDigest,
      nowMs + Math.max(1000, Number(ttlMs) || 60000)
    );
  }

  function getRecoverableProof(fingerprint: string, nowMs = Date.now()) {
    const row = stmtGetProof.get(fingerprint) as
      | { proof_value: string; quote_digest: string; expires_at_ms: number }
      | undefined;
    if (!row) return null;
    if (Number(row.expires_at_ms) <= nowMs) {
      stmtDeleteProof.run(fingerprint);
      return null;
    }
    return {
      proofValue: row.proof_value,
      quoteDigest: row.quote_digest,
      expiresAtMs: Number(row.expires_at_ms),
    };
  }

  function clearRecoverableProof(fingerprint: string) {
    if (!fingerprint) return;
    stmtDeleteProof.run(fingerprint);
  }

  function checkIdempotency(fingerprint: string, windowMs = 60000, nowMs = Date.now()) {
    if (!fingerprint || windowMs <= 0) {
      return { isDuplicate: false, secondsSinceLast: null };
    }
    stmtPruneIdemp.run(nowMs - Math.max(windowMs * 2, 300000));
    const existing = stmtGetIdemp.get(fingerprint) as { last_paid_at_ms: number } | undefined;
    if (!existing) return { isDuplicate: false, secondsSinceLast: null };
    const elapsedMs = nowMs - Number(existing.last_paid_at_ms || 0);
    if (elapsedMs >= 0 && elapsedMs < windowMs) {
      return {
        isDuplicate: true,
        secondsSinceLast: Number((elapsedMs / 1000).toFixed(2)),
      };
    }
    return { isDuplicate: false, secondsSinceLast: null };
  }

  function recordPaymentFingerprint(fingerprint: string, nowMs = Date.now()) {
    if (!fingerprint) return;
    stmtUpsertIdemp.run(fingerprint, nowMs);
  }

  function checkCircuitBreaker(endpointKey: string, nowMs = Date.now()) {
    const rec = stmtGetHealth.get(endpointKey) as
      | {
          consecutive_failures: number;
          last_status: number | null;
          circuit_open_until_ms: number;
          last_failure_at_ms: number | null;
        }
      | undefined;
    if (!rec) {
      return { open: false, retryAfterSec: 0, consecutiveFailures: 0, lastStatus: null };
    }
    const openUntil = Number(rec.circuit_open_until_ms || 0);
    if (openUntil > nowMs) {
      return {
        open: true,
        retryAfterSec: Math.max(1, Math.ceil((openUntil - nowMs) / 1000)),
        consecutiveFailures: Number(rec.consecutive_failures || 0),
        lastStatus: rec.last_status ?? null,
      };
    }
    if (openUntil > 0 && openUntil <= nowMs) {
      stmtUpsertHealth.run(endpointKey, 0, rec.last_failure_at_ms, rec.last_status, 0);
    }
    return {
      open: false,
      retryAfterSec: 0,
      consecutiveFailures: openUntil > 0 && openUntil <= nowMs ? 0 : Number(rec.consecutive_failures || 0),
      lastStatus: rec.last_status ?? null,
    };
  }

  function recordEndpointFailure(
    endpointKey: string,
    { status = null, maxConsecutiveFailures = 3, cooldownMs = 600000, nowMs = Date.now() } = {}
  ) {
    return runImmediate(() => {
      const prev = stmtGetHealth.get(endpointKey) as { consecutive_failures: number } | undefined;
      const consecutiveFailures = Number(prev?.consecutive_failures || 0) + 1;
      const threshold = Math.max(1, Number(maxConsecutiveFailures) || 3);
      const opened = consecutiveFailures >= threshold;
      const circuitOpenUntilMs = opened ? nowMs + Math.max(1000, Number(cooldownMs) || 600000) : 0;
      stmtUpsertHealth.run(endpointKey, consecutiveFailures, nowMs, status, circuitOpenUntilMs);
      return {
        opened,
        consecutiveFailures,
        retryAfterSec: opened ? Math.ceil((circuitOpenUntilMs - nowMs) / 1000) : 0,
      };
    });
  }

  function recordEndpointSuccess(endpointKey: string) {
    stmtDeleteHealth.run(endpointKey);
  }

  function getMandateSpentUsd(mandateId: string): number {
    const row = stmtGetMandateSpend.get(mandateId) as { spent_usd: number } | undefined;
    return Number((row?.spent_usd || 0).toFixed(6));
  }

  function recordMandateSpend(mandateId: string, amountUsd: number): number {
    const amt = Number(amountUsd);
    if (!mandateId || !Number.isFinite(amt) || amt <= 0) return getMandateSpentUsd(mandateId);
    return runImmediate(() => {
      stmtUpsertMandateSpend.run(mandateId, Number(amt.toFixed(6)), new Date().toISOString());
      const row = stmtGetMandateSpend.get(mandateId) as { spent_usd: number } | undefined;
      return Number((row?.spent_usd || 0).toFixed(6));
    });
  }

  function revokeMandate(mandateId: string, reason = "REVOKED"): void {
    if (!mandateId) return;
    stmtRevokeMandate.run(mandateId, reason, new Date().toISOString());
  }

  function isMandateRevoked(mandateId: string): boolean {
    if (!mandateId) return false;
    return Boolean(stmtCheckRevoked.get(mandateId));
  }

  function getRevokedMandateIds(): Set<string> {
    const rows = stmtListRevoked.all() as Array<{ mandate_id: string }>;
    return new Set(rows.map((r) => r.mandate_id));
  }

  function getCachedTrust(
    chain: string,
    address: string,
    nowMs = Date.now()
  ): AgentTrustLookupResult | null {
    const key = buildTrustCacheKey(chain, address);
    const row = stmtGetCache.get(key) as { profile_json: string; expires_at_ms: number } | undefined;
    if (!row) return null;
    if (Number(row.expires_at_ms) <= nowMs) {
      stmtDeleteCacheKey.run(key);
      return null;
    }
    try {
      return JSON.parse(row.profile_json) as AgentTrustLookupResult;
    } catch {
      return null;
    }
  }

  function setCachedTrust(
    chain: string,
    address: string,
    profile: AgentTrustLookupResult,
    ttlMs = 30000,
    nowMs = Date.now()
  ): void {
    if (ttlMs <= 0) return;
    const key = buildTrustCacheKey(chain, address);
    stmtSetCache.run(key, JSON.stringify(profile), nowMs + ttlMs, nowMs);
  }

  function clearTrustCache(): void {
    stmtClearCache.run();
  }

  function close(): void {
    db.close();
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
    getMandateSpentUsd,
    recordMandateSpend,
    revokeMandate,
    isMandateRevoked,
    getRevokedMandateIds,
    getCachedTrust,
    setCachedTrust,
    clearTrustCache,
    close,
  };
}
