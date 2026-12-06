"""Concurrent-safe embedded SQLite WAL edge ledger (Python stdlib sqlite3)."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Protocol, Set, runtime_checkable

from .spec import normalize_chain_address, normalize_chain_name


def _utc_day_key() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _trust_cache_key(chain: str, address: str) -> str:
    raw = str(address or "")
    if "|" in raw:
        wallet_part, suffix_part = raw.split("|", 1)
        suffix = f"|{suffix_part}"
    else:
        wallet_part = raw
        suffix = ""
    norm_chain = normalize_chain_name(chain)
    if norm_chain:
        return f"{norm_chain}:{normalize_chain_address(norm_chain, wallet_part)}{suffix}"
    return f"{str(chain).strip().lower()}:{wallet_part.strip()}{suffix}"


@runtime_checkable
class ExternalTrustCacheProtocol(Protocol):
    """Protocol for pluggable shared/distributed trust-profile caches (e.g. Redis)."""

    def get_cached_trust(self, chain: str, address: str) -> Optional[Dict[str, Any]]: ...

    def set_cached_trust(
        self, chain: str, address: str, profile: Dict[str, Any], ttl_ms: int = 30000
    ) -> None: ...


@runtime_checkable
class SpendLedgerProtocol(Protocol):
    """Protocol for custom or distributed (Redis Lua / PostgreSQL FOR UPDATE) spend ledgers."""

    def get_spent_today_usdc(self) -> float: ...

    def get_effective_spent_today_usdc(self) -> float: ...

    def reserve_budget(self, amount_usdc: float, max_daily_usdc: float) -> Dict[str, Any]: ...

    def commit_reservation(self, reservation_id: str) -> float: ...

    def release_reservation(self, reservation_id: Optional[str]) -> bool: ...

    def check_idempotency(self, fingerprint: str, window_ms: int = 60000) -> Dict[str, Any]: ...

    def record_payment_fingerprint(self, fingerprint: str) -> None: ...

    def check_circuit_breaker(self, endpoint_key: str) -> Dict[str, Any]: ...

    def record_endpoint_failure(
        self,
        endpoint_key: str,
        status: Optional[int] = None,
        max_consecutive_failures: int = 3,
        cooldown_ms: int = 600000,
    ) -> Dict[str, Any]: ...

    def record_endpoint_success(self, endpoint_key: str) -> None: ...

    def get_mandate_spent_usd(self, mandate_id: str) -> float: ...

    def record_mandate_spend(self, mandate_id: str, amount_usd: float) -> float: ...

    def revoke_mandate(self, mandate_id: str, reason: str = "REVOKED") -> None: ...

    def get_revoked_mandate_ids(self) -> Set[str]: ...

    def close(self) -> None: ...


class SqliteSpendLedger:
    """Thread-safe and multi-process-safe SQLite WAL budget, mandate, and trust-cache ledger."""

    def __init__(self, db_path: str = ":memory:") -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        if db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        # isolation_level=None gives explicit BEGIN IMMEDIATE transaction control
        self._conn = sqlite3.connect(db_path, timeout=5.0, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.executescript(
                """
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
                CREATE TABLE IF NOT EXISTS recent_payments (
                    fingerprint TEXT PRIMARY KEY,
                    last_paid_at_ms INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 1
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
                """
            )

    def _run_immediate(self, fn):
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                res = fn(self._conn)
                self._conn.execute("COMMIT")
                return res
            except Exception:
                try:
                    self._conn.execute("ROLLBACK")
                except Exception:
                    pass
                raise

    def get_spent_today_usdc(self) -> float:
        with self._lock:
            row = self._conn.execute(
                "SELECT spent_usdc FROM daily_spend WHERE day = ?", (_utc_day_key(),)
            ).fetchone()
            return round(float(row["spent_usdc"]) if row else 0.0, 6)

    def get_effective_spent_today_usdc(self) -> float:
        now_ms = int(time.time() * 1000)
        day = _utc_day_key()
        with self._lock:
            self._conn.execute("DELETE FROM pending_reservations WHERE created_at_ms < ?", (now_ms - 120000,))
            s = self._conn.execute("SELECT spent_usdc FROM daily_spend WHERE day = ?", (day,)).fetchone()
            r = self._conn.execute(
                "SELECT COALESCE(SUM(amount_usdc), 0) AS total FROM pending_reservations WHERE day = ?",
                (day,),
            ).fetchone()
            return round((float(s["spent_usdc"]) if s else 0.0) + float(r["total"]), 6)

    def reserve_budget(self, amount_usdc: float, max_daily_usdc: float) -> Dict[str, Any]:
        amt = float(amount_usdc)
        cap = float(max_daily_usdc)
        if amt <= 0:
            return {"ok": False, "reservationId": None, "effectiveSpentUsdc": self.get_effective_spent_today_usdc()}
        day = _utc_day_key()
        now_ms = int(time.time() * 1000)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            conn.execute("DELETE FROM pending_reservations WHERE created_at_ms < ?", (now_ms - 120000,))
            s = conn.execute("SELECT spent_usdc FROM daily_spend WHERE day = ?", (day,)).fetchone()
            r = conn.execute(
                "SELECT COALESCE(SUM(amount_usdc), 0) AS total FROM pending_reservations WHERE day = ?",
                (day,),
            ).fetchone()
            effective = round((float(s["spent_usdc"]) if s else 0.0) + float(r["total"]), 6)
            if effective + amt > cap + 1e-9:
                return {"ok": False, "reservationId": None, "effectiveSpentUsdc": effective}
            res_id = f"pyres_{secrets.token_hex(6)}_{now_ms}"
            conn.execute(
                "INSERT INTO pending_reservations (reservation_id, day, amount_usdc, created_at_ms) VALUES (?, ?, ?, ?)",
                (res_id, day, round(amt, 6), now_ms),
            )
            return {"ok": True, "reservationId": res_id, "effectiveSpentUsdc": round(effective + amt, 6)}

        return self._run_immediate(_tx)

    def commit_reservation(self, reservation_id: str) -> float:
        now_iso = _utc_now_iso()
        day = _utc_day_key()

        def _tx(conn: sqlite3.Connection) -> float:
            rec = conn.execute(
                "SELECT day, amount_usdc FROM pending_reservations WHERE reservation_id = ?",
                (reservation_id,),
            ).fetchone()
            if not rec:
                s = conn.execute("SELECT spent_usdc FROM daily_spend WHERE day = ?", (day,)).fetchone()
                return round(float(s["spent_usdc"]) if s else 0.0, 6)
            conn.execute("DELETE FROM pending_reservations WHERE reservation_id = ?", (reservation_id,))
            conn.execute(
                """
                INSERT INTO daily_spend (day, spent_usdc, tx_count, updated_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT (day) DO UPDATE SET
                    spent_usdc = ROUND(daily_spend.spent_usdc + excluded.spent_usdc, 6),
                    tx_count = daily_spend.tx_count + 1,
                    updated_at = excluded.updated_at
                """,
                (rec["day"], round(float(rec["amount_usdc"]), 6), now_iso),
            )
            s = conn.execute("SELECT spent_usdc FROM daily_spend WHERE day = ?", (rec["day"],)).fetchone()
            return round(float(s["spent_usdc"]) if s else 0.0, 6)

        return self._run_immediate(_tx)

    def release_reservation(self, reservation_id: Optional[str]) -> bool:
        if not reservation_id:
            return False
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM pending_reservations WHERE reservation_id = ?", (reservation_id,)
            )
            return cur.rowcount > 0

    def check_idempotency(self, fingerprint: str, window_ms: int = 60000) -> Dict[str, Any]:
        if not fingerprint or window_ms <= 0:
            return {"isDuplicate": False, "secondsSinceLast": None}
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                "DELETE FROM recent_payments WHERE last_paid_at_ms < ?",
                (now_ms - max(window_ms * 2, 300000),),
            )
            row = self._conn.execute(
                "SELECT last_paid_at_ms FROM recent_payments WHERE fingerprint = ?", (fingerprint,)
            ).fetchone()
            if not row:
                return {"isDuplicate": False, "secondsSinceLast": None}
            elapsed = now_ms - int(row["last_paid_at_ms"])
            if 0 <= elapsed < window_ms:
                return {"isDuplicate": True, "secondsSinceLast": round(elapsed / 1000.0, 2)}
            return {"isDuplicate": False, "secondsSinceLast": None}

    def record_payment_fingerprint(self, fingerprint: str) -> None:
        if not fingerprint:
            return
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO recent_payments (fingerprint, last_paid_at_ms, count)
                VALUES (?, ?, 1)
                ON CONFLICT (fingerprint) DO UPDATE SET
                    last_paid_at_ms = excluded.last_paid_at_ms,
                    count = recent_payments.count + 1
                """,
                (fingerprint, now_ms),
            )

    def check_circuit_breaker(self, endpoint_key: str) -> Dict[str, Any]:
        now_ms = int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM endpoint_health WHERE endpoint_key = ?", (endpoint_key,)
            ).fetchone()
            if not row:
                return {"open": False, "retryAfterSec": 0, "consecutiveFailures": 0, "lastStatus": None}
            open_until = int(row["circuit_open_until_ms"] or 0)
            if open_until > now_ms:
                return {
                    "open": True,
                    "retryAfterSec": max(1, int((open_until - now_ms + 999) // 1000)),
                    "consecutiveFailures": int(row["consecutive_failures"]),
                    "lastStatus": row["last_status"],
                }
            return {"open": False, "retryAfterSec": 0, "consecutiveFailures": int(row["consecutive_failures"]), "lastStatus": row["last_status"]}

    def record_endpoint_failure(
        self, endpoint_key: str, status: Optional[int] = None, max_consecutive_failures: int = 3, cooldown_ms: int = 600000
    ) -> Dict[str, Any]:
        now_ms = int(time.time() * 1000)

        def _tx(conn: sqlite3.Connection) -> Dict[str, Any]:
            row = conn.execute(
                "SELECT consecutive_failures FROM endpoint_health WHERE endpoint_key = ?", (endpoint_key,)
            ).fetchone()
            fails = (int(row["consecutive_failures"]) if row else 0) + 1
            opened = fails >= max(1, int(max_consecutive_failures))
            open_until = now_ms + max(1000, int(cooldown_ms)) if opened else 0
            conn.execute(
                """
                INSERT OR REPLACE INTO endpoint_health (
                    endpoint_key, consecutive_failures, last_failure_at_ms, last_status, circuit_open_until_ms
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (endpoint_key, fails, now_ms, status, open_until),
            )
            return {
                "opened": opened,
                "consecutiveFailures": fails,
                "retryAfterSec": int((open_until - now_ms + 999) // 1000) if opened else 0,
            }

        return self._run_immediate(_tx)

    def record_endpoint_success(self, endpoint_key: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM endpoint_health WHERE endpoint_key = ?", (endpoint_key,))

    def get_mandate_spent_usd(self, mandate_id: str) -> float:
        with self._lock:
            row = self._conn.execute(
                "SELECT spent_usd FROM mandate_spend WHERE mandate_id = ?", (mandate_id,)
            ).fetchone()
            return round(float(row["spent_usd"]) if row else 0.0, 6)

    def record_mandate_spend(self, mandate_id: str, amount_usd: float) -> float:
        if not mandate_id or float(amount_usd) <= 0:
            return self.get_mandate_spent_usd(mandate_id)
        now_iso = _utc_now_iso()

        def _tx(conn: sqlite3.Connection) -> float:
            conn.execute(
                """
                INSERT INTO mandate_spend (mandate_id, spent_usd, tx_count, updated_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT (mandate_id) DO UPDATE SET
                    spent_usd = ROUND(mandate_spend.spent_usd + excluded.spent_usd, 6),
                    tx_count = mandate_spend.tx_count + 1,
                    updated_at = excluded.updated_at
                """,
                (mandate_id, round(float(amount_usd), 6), now_iso),
            )
            row = conn.execute(
                "SELECT spent_usd FROM mandate_spend WHERE mandate_id = ?", (mandate_id,)
            ).fetchone()
            return round(float(row["spent_usd"]) if row else 0.0, 6)

        return self._run_immediate(_tx)

    def revoke_mandate(self, mandate_id: str, reason: str = "REVOKED") -> None:
        if not mandate_id:
            return
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO revoked_mandates (mandate_id, reason, revoked_at) VALUES (?, ?, ?)",
                (mandate_id, reason, _utc_now_iso()),
            )

    def get_revoked_mandate_ids(self) -> Set[str]:
        with self._lock:
            rows = self._conn.execute("SELECT mandate_id FROM revoked_mandates").fetchall()
            return {str(r["mandate_id"]) for r in rows}

    def get_cached_trust(self, chain: str, address: str) -> Optional[Dict[str, Any]]:
        key = _trust_cache_key(chain, address)
        now_ms = int(time.time() * 1000)
        with self._lock:
            row = self._conn.execute(
                "SELECT profile_json, expires_at_ms FROM trust_cache WHERE cache_key = ?", (key,)
            ).fetchone()
            if not row:
                return None
            if int(row["expires_at_ms"]) <= now_ms:
                self._conn.execute("DELETE FROM trust_cache WHERE cache_key = ?", (key,))
                return None
            return json.loads(row["profile_json"])

    def set_cached_trust(self, chain: str, address: str, profile: Dict[str, Any], ttl_ms: int = 30000) -> None:
        if ttl_ms <= 0:
            return
        key = _trust_cache_key(chain, address)
        now_ms = int(time.time() * 1000)
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO trust_cache (cache_key, profile_json, expires_at_ms, updated_at_ms) VALUES (?, ?, ?, ?)",
                (key, json.dumps(profile), now_ms + int(ttl_ms), now_ms),
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()
