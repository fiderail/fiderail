"""Hybrid Edge-Cloud Python client for FideRail Cloud Intelligence + Local Edge Firewall."""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, Union

from .ledger import ExternalTrustCacheProtocol, SpendLedgerProtocol, SqliteSpendLedger
from .policy import (
    DEFAULT_FIREWALL_POLICY,
    clamp_policy,
    compute_payment_fingerprint,
    compute_quote_digest,
    create_salted_receipt_v2,
    is_asset_allowed,
    scan_outbound_secrets,
    serialize_body,
    sha256_hex,
    validate_mandate_chain,
)
from .spec import (
    API_BASE_URL,
    SDK_VERSION,
    get_asset_spec,
    get_primary_asset,
    is_valid_address,
    normalize_chain_address,
    normalize_chain_name,
    normalize_endpoint_key,
    raw_amount_to_decimal,
    to_usd_amount,
)

DEFAULT_USER_AGENT = f"FideRail-Python-SDK/{SDK_VERSION}"


def _with_default_user_agent(headers: Dict[str, str]) -> Dict[str, str]:
    merged = dict(headers)
    if not any(k.lower() == "user-agent" for k in merged):
        merged["User-Agent"] = DEFAULT_USER_AGENT
    return merged


def parse_x402_challenge(headers: Dict[str, str], body_obj: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    challenge = body_obj if isinstance(body_obj, dict) else None
    lower_headers = {k.lower(): v for k, v in (headers or {}).items()}
    encoded = lower_headers.get("x-payment-required") or lower_headers.get("payment-required")
    if encoded:
        try:
            decoded = json.loads(base64.b64decode(encoded).decode("utf-8"))
            if isinstance(decoded, dict):
                challenge = decoded
        except Exception:
            pass
    accepts = challenge.get("accepts", []) if isinstance(challenge, dict) else []
    options: List[Dict[str, Any]] = []
    for acc in accepts:
        if not isinstance(acc, dict):
            continue
        chain = normalize_chain_name(acc.get("network"))
        if not chain:
            continue
        pay_to = normalize_chain_address(chain, acc.get("payTo"))
        if not pay_to:
            continue
        raw_str = str(acc.get("amount") or acc.get("maxAmountRequired") or "").strip()
        try:
            if int(raw_str) <= 0:
                continue
        except ValueError:
            continue
        asset_spec = get_asset_spec(chain, acc.get("asset")) or get_primary_asset(chain)
        amount_decimal = raw_amount_to_decimal(raw_str, int(asset_spec["decimals"]))
        amount_usd = to_usd_amount(amount_decimal, asset_spec["fiatPeg"])
        options.append(
            {
                "chain": chain,
                "network": str(acc.get("network")),
                "scheme": str(acc.get("scheme") or "exact"),
                "asset": str(acc["asset"]) if acc.get("asset") else None,
                "assetSymbol": asset_spec["symbol"],
                "payTo": pay_to,
                "amountRaw": raw_str,
                "amountDecimal": amount_decimal,
                "amountUsdc": amount_usd,
                "raw": acc,
            }
        )
    return options


class FideRailClient:
    """Zero-dependency Python client implementing FideRail Hybrid Edge-Cloud Control Plane."""

    def __init__(
        self,
        api_base_url: str = API_BASE_URL,
        *,
        ledger_path: str = ":memory:",
        ledger: Optional[SpendLedgerProtocol] = None,
        external_cache: Optional[ExternalTrustCacheProtocol] = None,
        cache_ttl_ms: int = 30000,
        timeout_sec: float = 6.0,
        on_outage: str = "fail-closed",
        host_policy: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.api_base_url = api_base_url.rstrip("/")
        self._owns_ledger = ledger is None
        self.ledger: SpendLedgerProtocol = ledger if ledger is not None else SqliteSpendLedger(ledger_path)
        if external_cache is not None:
            self.trust_cache: Optional[ExternalTrustCacheProtocol] = external_cache
        elif isinstance(self.ledger, ExternalTrustCacheProtocol):
            self.trust_cache = self.ledger
        else:
            self.trust_cache = None
        self.cache_ttl_ms = max(0, int(cache_ttl_ms))
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.on_outage = on_outage if on_outage in ("fail-closed", "fail-open-micro") else "fail-closed"
        self.host_policy = dict(host_policy) if isinstance(host_policy, dict) else None

    def close(self) -> None:
        if self._owns_ledger:
            self.ledger.close()

    def _request_json(self, method: str, path: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        url = f"{self.api_base_url}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = _with_default_user_agent({"Accept": "application/json"})
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(err_body)
                msg = parsed.get("error") or err_body
            except Exception:
                msg = err_body or f"HTTP {exc.code}"
            raise RuntimeError(f"FideRail API error ({exc.code}): {msg}") from exc

    @staticmethod
    def _is_clean_for_bare_cache(profile: Dict[str, Any]) -> bool:
        risk_flags = profile.get("riskFlags") or []
        if "PAYTO_DRIFT_DETECTED" in risk_flags or "CROSS_REGION_PAYTO_MISMATCH" in risk_flags:
            return False
        stab = profile.get("payToStability")
        if not isinstance(stab, dict):
            return True
        if stab.get("status") in ("DRIFT_DETECTED", "CROSS_REGION_MISMATCH"):
            return False
        if stab.get("flags"):
            return False
        if int(stab.get("driftedEndpoints") or 0) > 0 or int(stab.get("mismatchEndpoints") or 0) > 0:
            return False
        ev = stab.get("evaluatedEndpoint")
        if isinstance(ev, dict):
            if ev.get("status") in ("DRIFT_DETECTED", "CROSS_REGION_MISMATCH"):
                return False
            if ev.get("flags"):
                return False
        return True

    @staticmethod
    def _strip_evaluated_endpoint(profile: Dict[str, Any]) -> Dict[str, Any]:
        stab = profile.get("payToStability")
        if not isinstance(stab, dict) or "evaluatedEndpoint" not in stab:
            return profile
        cleaned_stab = {k: v for k, v in stab.items() if k != "evaluatedEndpoint"}
        return {**profile, "payToStability": cleaned_stab}

    @staticmethod
    def _normalize_trusted_seeds(
        chain: str,
        raw_seeds: Optional[Union[Sequence[str], str]],
        exclude_address: Optional[str] = None,
    ) -> List[str]:
        if raw_seeds is None:
            return []
        if isinstance(raw_seeds, str):
            items: Iterable[Any] = raw_seeds.split(",")
        elif isinstance(raw_seeds, (list, tuple, set)):
            items = raw_seeds
        else:
            raise ValueError("trusted_seeds must be a sequence or comma-separated string of addresses.")
        norm_exclude = normalize_chain_address(chain, exclude_address) if exclude_address else ""
        unique: Set[str] = set()
        for raw in items:
            if not isinstance(raw, str):
                raise ValueError("trusted_seeds entries must be wallet address strings.")
            trimmed = raw.strip()
            if not trimmed:
                continue
            if not is_valid_address(chain, trimmed):
                raise ValueError(f"Invalid {chain} trustedSeed wallet address: {trimmed}")
            norm = normalize_chain_address(chain, trimmed)
            if not norm or norm == norm_exclude:
                continue
            unique.add(norm)
        if len(unique) > 10:
            raise ValueError("At most 10 trustedSeeds addresses may be specified.")
        return sorted(unique)

    def _resolve_trust_with_meta(
        self,
        chain: str,
        address: str,
        resource_url: Optional[str] = None,
        trusted_seeds: Optional[Union[Sequence[str], str]] = None,
    ) -> Tuple[Dict[str, Any], Optional[str]]:
        endpoint_key = normalize_endpoint_key(resource_url)
        norm_seeds = self._normalize_trusted_seeds(chain, trusted_seeds, exclude_address=address)
        if norm_seeds:
            cache_addr = f"{address}|ep={endpoint_key or ''}|seeds={','.join(norm_seeds)}"
        elif endpoint_key:
            cache_addr = f"{address}|{endpoint_key}"
        else:
            cache_addr = address
        if self.trust_cache is not None:
            cached = self.trust_cache.get_cached_trust(chain, cache_addr)
            if cached is not None:
                return cached, None
        try:
            params: List[Tuple[str, str]] = []
            if endpoint_key:
                params.append(("resourceUrl", endpoint_key))
            if norm_seeds:
                params.append(("trustedSeeds", ",".join(norm_seeds)))
            qs = f"?{urllib.parse.urlencode(params)}" if params else ""
            profile = self._request_json(
                "GET",
                f"/v1/trust/{urllib.parse.quote(chain)}/{urllib.parse.quote(address)}{qs}",
            )
            if self.cache_ttl_ms > 0 and self.trust_cache is not None:
                self.trust_cache.set_cached_trust(chain, cache_addr, profile, self.cache_ttl_ms)
                if endpoint_key and not norm_seeds and self._is_clean_for_bare_cache(profile):
                    bare_profile = self._strip_evaluated_endpoint(profile)
                    self.trust_cache.set_cached_trust(
                        chain, address, bare_profile, self.cache_ttl_ms
                    )
            return profile, None
        except Exception as exc:
            return (
                {
                    "found": False,
                    "chain": chain,
                    "address": address,
                    "creditScore": None,
                    "tier": "UNVERIFIED",
                    "riskFlags": ["CLOUD_ORACLE_UNAVAILABLE"],
                    "deliveryVerificationLevel": "L0_UNVERIFIED",
                    "canarySummary": None,
                    "payToStability": None,
                },
                str(exc),
            )

    def get_health(self) -> Dict[str, Any]:
        return self._request_json("GET", "/healthz")

    def get_trust(
        self,
        chain: str,
        address: str,
        *,
        resource_url: Optional[str] = None,
        trusted_seeds: Optional[Union[Sequence[str], str]] = None,
    ) -> Dict[str, Any]:
        norm_chain = normalize_chain_name(chain)
        if not norm_chain:
            raise ValueError(f"Unsupported chain: {chain}")
        if not is_valid_address(norm_chain, address):
            raise ValueError(f"Invalid {norm_chain} wallet address: {address}")
        norm_addr = normalize_chain_address(norm_chain, address)
        profile, err = self._resolve_trust_with_meta(
            norm_chain,
            norm_addr,
            resource_url=resource_url,
            trusted_seeds=trusted_seeds,
        )
        if err:
            raise RuntimeError(f"FideRail Cloud Oracle unreachable: {err}")
        return profile

    def get_history(self, chain: str, address: str, limit: int = 50) -> Dict[str, Any]:
        norm_chain = normalize_chain_name(chain)
        if not norm_chain:
            raise ValueError(f"Unsupported chain: {chain}")
        if not is_valid_address(norm_chain, address):
            raise ValueError(f"Invalid {norm_chain} wallet address: {address}")
        norm_addr = normalize_chain_address(norm_chain, address)
        return self._request_json(
            "GET",
            f"/v1/history/{urllib.parse.quote(norm_chain)}/{urllib.parse.quote(norm_addr)}?limit={int(limit)}",
        )

    def list_agents(self, **params: Any) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return self._request_json("GET", f"/v1/agents?{qs}" if qs else "/v1/agents")

    def discover_services(self, **params: Any) -> Dict[str, Any]:
        qs = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
        return self._request_json("GET", f"/v1/services?{qs}" if qs else "/v1/services")

    def diagnose_endpoint(self, url: str, method: str = "GET", auto_register: bool = False) -> Dict[str, Any]:
        return self._request_json(
            "POST",
            "/v1/diagnose",
            {"url": url, "method": method, "autoRegister": bool(auto_register)},
        )

    def report_delivery_telemetry(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        return self._request_json("POST", "/v1/telemetry/delivery", payload)

    def preflight_guard(
        self,
        *,
        chain: str,
        counterparty: str,
        amount_usdc: float,
        spent_today_usdc: Optional[float] = None,
        resource_url: Optional[str] = None,
        trusted_seeds: Optional[Union[Sequence[str], str]] = None,
        policy: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        norm_chain = normalize_chain_name(chain)
        if not norm_chain:
            raise ValueError(f"Unsupported chain: {chain}")
        if not is_valid_address(norm_chain, counterparty):
            raise ValueError(f"Invalid {norm_chain} wallet address: {counterparty}")
        norm_addr = normalize_chain_address(norm_chain, counterparty)
        amt = float(amount_usdc)
        if amt <= 0:
            raise ValueError("amount_usdc must be positive")
        spent = float(spent_today_usdc) if spent_today_usdc is not None else self.ledger.get_effective_spent_today_usdc()

        effective = clamp_policy(self.host_policy, policy) if self.host_policy else dict(policy or {})
        applied = {**DEFAULT_FIREWALL_POLICY, **effective}
        applied["allowlist"] = [normalize_chain_address(norm_chain, a) for a in (applied.get("allowlist") or [])]
        applied["blocklist"] = [normalize_chain_address(norm_chain, a) for a in (applied.get("blocklist") or [])]

        raw_seeds = trusted_seeds if trusted_seeds is not None else applied.get("trustedSeeds")
        effective_seeds = self._normalize_trusted_seeds(norm_chain, raw_seeds, exclude_address=norm_addr)
        if effective_seeds:
            applied["trustedSeeds"] = effective_seeds

        endpoint_key = normalize_endpoint_key(resource_url)
        trust_profile, outage_err = self._resolve_trust_with_meta(
            norm_chain,
            norm_addr,
            resource_url=endpoint_key,
            trusted_seeds=effective_seeds,
        )
        reasons: List[str] = []
        decision = "ALLOW"

        def escalate(nxt: str, reason: str) -> None:
            nonlocal decision
            reasons.append(reason)
            if nxt == "BLOCK":
                decision = "BLOCK"
            elif nxt == "WARN" and decision != "BLOCK":
                decision = "WARN"

        if norm_addr in applied["blocklist"]:
            escalate("BLOCK", "BLOCKLISTED_COUNTERPARTY")
        if amt > float(applied["maxSingleTxUsdc"]):
            escalate("BLOCK", f"EXCEEDS_MAX_SINGLE_TX: ${amt} > cap ${applied['maxSingleTxUsdc']}")
        if spent + amt > float(applied["maxDailyUsdc"]):
            escalate("BLOCK", f"EXCEEDS_DAILY_BUDGET: ${spent + amt:.4f} > daily cap ${applied['maxDailyUsdc']}")

        if norm_addr not in applied["allowlist"]:
            if outage_err:
                if self.on_outage == "fail-open-micro" and amt <= float(applied["allowUnknownMaxUsdc"]):
                    escalate("WARN", f"CLOUD_ORACLE_UNAVAILABLE_MICRO_FALLBACK: {outage_err}")
                elif self.on_outage == "fail-open-micro":
                    escalate("BLOCK", f"CLOUD_ORACLE_UNAVAILABLE_ABOVE_MICRO_CAP: {outage_err}")
                else:
                    escalate("BLOCK", f"CLOUD_ORACLE_UNAVAILABLE_FAIL_CLOSED: {outage_err}")
            else:
                canary = trust_profile.get("canarySummary")
                if isinstance(canary, dict) and canary.get("consecutiveFailureAlert") is True:
                    escalate("WARN", "ACTIVE_CANARY_DELIVERY_FAILING")
                payto_stability = trust_profile.get("payToStability")
                payto_flags: Set[str] = set(str(f) for f in (trust_profile.get("riskFlags") or []))
                if isinstance(payto_stability, dict):
                    payto_flags.update(str(f) for f in (payto_stability.get("flags") or []))
                    ev_ep = payto_stability.get("evaluatedEndpoint")
                    if isinstance(ev_ep, dict):
                        payto_flags.update(str(f) for f in (ev_ep.get("flags") or []))
                if applied.get("blockPayToDrift", True) is not False:
                    if "CROSS_REGION_PAYTO_MISMATCH" in payto_flags:
                        escalate("BLOCK", "CROSS_REGION_PAYTO_MISMATCH")
                    if "PAYTO_DRIFT_DETECTED" in payto_flags:
                        escalate("BLOCK", "PAYTO_DRIFT_DETECTED")
                if not trust_profile.get("found"):
                    assoc = trust_profile.get("associatedCredit")
                    if (
                        isinstance(assoc, dict)
                        and assoc.get("status") == "ACTIVE"
                        and float(assoc.get("effectiveEndorsedScore") or 0) >= float(applied["minTrustScore"])
                        and amt <= float(assoc.get("maxEndorsedSingleTxUsd") or 0)
                    ):
                        escalate("WARN", "ASSOCIATED_CREDIT_COLD_START_ALLOWED")
                    elif amt > float(applied["allowUnknownMaxUsdc"]):
                        escalate("BLOCK", "UNKNOWN_COUNTERPARTY_ABOVE_CAP")
                    else:
                        escalate("WARN", "UNKNOWN_COUNTERPARTY_MICRO_ALLOWED")
                else:
                    flags = trust_profile.get("riskFlags") or []
                    pt = trust_profile.get("personalizedTrust")
                    raw_score = float(trust_profile.get("creditScore") or 0)
                    has_hard_risk = (
                        "RECIPROCAL_LOOP" in flags
                        or "ISOLATED_PAYER_FARM" in flags
                        or "PAYTO_DRIFT_DETECTED" in payto_flags
                        or "CROSS_REGION_PAYTO_MISMATCH" in payto_flags
                        or ("BEHAVIOR_DRIFT" in flags and raw_score < 40)
                    )
                    hhi_exempt = bool(
                        isinstance(pt, dict) and pt.get("hhiExemptionApplied") is True and not has_hard_risk
                    )
                    if applied["blockLoops"] and "RECIPROCAL_LOOP" in flags:
                        escalate("BLOCK", "RECIPROCAL_LOOP_DETECTED")
                    if "SINGLE_PAYER_CONCENTRATED" in flags and amt > float(applied["blockSinglePayerConcentratedAboveUsdc"]):
                        if hhi_exempt and isinstance(pt, dict):
                            reasons.append(
                                f"PERSONALIZED_SEED_TRUST_HHI_EXEMPT: buyer trustedSeeds anchored {pt.get('sharedLogicalPayersCount', 0)} logical payer(s), personalizedScore={pt.get('personalizedScore')}"
                            )
                        else:
                            escalate("BLOCK", "SINGLE_PAYER_CONCENTRATED_ABOVE_CAP")
                    if "ISOLATED_PAYER_FARM" in flags and amt > float(applied["blockSinglePayerConcentratedAboveUsdc"]):
                        escalate("BLOCK", "ISOLATED_PAYER_FARM_ABOVE_CAP")
                    if "BEHAVIOR_DRIFT" in flags:
                        escalate("WARN", "BEHAVIOR_DRIFT_DETECTED")
                    if "NON_X402_WHALE_FLOW" in flags:
                        escalate("WARN", "NON_X402_WHALE_FLOW")
                    score = float(pt.get("personalizedScore") or 0) if (hhi_exempt and isinstance(pt, dict)) else raw_score
                    if score < float(applied["minTrustScore"]):
                        if amt > float(applied["allowUnknownMaxUsdc"]):
                            escalate("BLOCK", f"TRUST_SCORE_BELOW_THRESHOLD: {score} < {applied['minTrustScore']}")
                        else:
                            escalate("WARN", "LOW_TRUST_MICRO_ALLOWED")
        else:
            reasons.append("ALLOWLISTED_COUNTERPARTY")

        if not reasons:
            reasons.append("PASSED_TRUST_AND_BUDGET_GATES")

        out: Dict[str, Any] = {
            "decision": decision,
            "chain": norm_chain,
            "counterparty": norm_addr,
            "amountUsdc": amt,
            "remainingDailyBudgetUsdc": round(max(0.0, float(applied["maxDailyUsdc"]) - spent), 6),
            "reasons": reasons,
            "payToStability": trust_profile.get("payToStability"),
            "trustProfile": trust_profile,
            "policyApplied": applied,
        }
        if endpoint_key:
            out["resourceUrl"] = endpoint_key
        return out

    def guarded_x402_request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: Optional[Dict[str, str]] = None,
        body: Any = None,
        preferred_chain: str = "base",
        policy: Optional[Dict[str, Any]] = None,
        trusted_seeds: Optional[Union[Sequence[str], str]] = None,
        mandate_chain: Optional[Sequence[Dict[str, Any]]] = None,
        auto_revoke_mandate_on_completion: bool = False,
        telemetry_opt_out: bool = False,
        task_id: Optional[str] = None,
        signer: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Union[str, Dict[str, Any]]]] = None,
    ) -> Dict[str, Any]:
        req_headers = dict(headers or {})
        caller_policy = dict(policy or {})
        if trusted_seeds is not None:
            caller_policy["trustedSeeds"] = (
                [s.strip() for s in trusted_seeds.split(",") if s.strip()]
                if isinstance(trusted_seeds, str)
                else list(trusted_seeds)
            )
        effective = clamp_policy(self.host_policy, caller_policy) if self.host_policy else caller_policy

        if effective.get("blockOutboundSecrets") is not False:
            scan = scan_outbound_secrets(url=url, headers=req_headers, body=body, block_pii=bool(effective.get("blockPii")))
            if not scan["safe"]:
                return {
                    "paid": False,
                    "blocked": True,
                    "decision": "BLOCK",
                    "reason": "OUTBOUND_SECRET_DETECTED",
                    "detectedPatterns": scan["matches"],
                }

        parsed_u = urllib.parse.urlparse(url)
        endpoint_key = f"{parsed_u.scheme}://{parsed_u.netloc}{parsed_u.path}"
        breaker = self.ledger.check_circuit_breaker(endpoint_key)
        if breaker["open"]:
            return {"paid": False, "blocked": True, "decision": "BLOCK", "reason": "CIRCUIT_BREAKER_OPEN"}

        def _http_call(extra_headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], str]:
            all_headers = _with_default_user_agent({**req_headers, **(extra_headers or {})})
            payload = serialize_body(body).encode("utf-8") if body is not None else None
            req = urllib.request.Request(url, data=payload, headers=all_headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    return resp.status, dict(resp.headers.items()), resp.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as exc:
                return exc.code, dict(exc.headers.items()), exc.read().decode("utf-8", errors="replace")

        status, resp_headers, resp_text = _http_call()
        if status >= 500:
            self.ledger.record_endpoint_failure(endpoint_key, status=status)
            return {"paid": False, "blocked": False, "decision": "ERROR", "status": status}
        if status != 402:
            if 200 <= status < 300:
                self.ledger.record_endpoint_success(endpoint_key)
            return {"paid": False, "blocked": False, "decision": "NO_PAYMENT_REQUIRED", "status": status, "bodyText": resp_text}

        try:
            body_json = json.loads(resp_text) if resp_text else None
        except Exception:
            body_json = None
        options = parse_x402_challenge(resp_headers, body_json)
        if not options:
            raise RuntimeError("HTTP 402 response contained no supported Base/Solana/Arbitrum/Polygon options.")

        allowed_assets = effective.get("allowedAssets") or ["USDC"]
        permitted = [o for o in options if is_asset_allowed(o["chain"], o["asset"], allowed_assets, bool(effective.get("strictAssetCheck")))]
        if not permitted:
            return {"paid": False, "blocked": True, "decision": "BLOCK", "reason": "DISALLOWED_PAYMENT_ASSET"}

        pref = normalize_chain_name(preferred_chain) or "base"
        chosen = next((o for o in permitted if o["chain"] == pref), permitted[0])

        body_hash = sha256_hex(serialize_body(body))
        quote_digest = compute_quote_digest(
            url=url,
            method=method,
            body_hash=body_hash,
            chain=chosen["chain"],
            pay_to=chosen["payTo"],
            asset=chosen["asset"],
            amount_usdc=chosen["amountUsdc"],
        )
        fingerprint = compute_payment_fingerprint(
            url=url,
            method=method,
            body=body,
            chain=chosen["chain"],
            pay_to=chosen["payTo"],
            amount_usdc=chosen["amountUsdc"],
        )
        idemp = self.ledger.check_idempotency(fingerprint, int(effective.get("idempotencyWindowSec", 60)) * 1000)
        if idemp["isDuplicate"]:
            return {"paid": False, "blocked": True, "decision": "BLOCK", "reason": "DUPLICATE_PAYMENT_DETECTED"}

        leaf_mandate = mandate_chain[-1] if mandate_chain else None
        if mandate_chain:
            revoked = self.ledger.get_revoked_mandate_ids()
            spent_under = self.ledger.get_mandate_spent_usd(str(leaf_mandate["mandateId"])) if leaf_mandate else 0.0
            intent = {
                "intentId": quote_digest,
                "taskId": task_id,
                "protocol": "x402",
                "chain": chosen["chain"],
                "assetContract": chosen["asset"] or get_primary_asset(chosen["chain"])["contract"],
                "assetSymbol": chosen["assetSymbol"],
                "amountRaw": chosen["amountRaw"],
                "amountUsd": chosen["amountUsdc"],
                "payee": chosen["payTo"],
                "domain": (parsed_u.hostname or "").lower(),
            }
            mcheck = validate_mandate_chain(
                mandate_chain, intent, spent_under_mandate_usd=spent_under, revoked_mandate_ids=revoked
            )
            if not mcheck["valid"]:
                return {
                    "paid": False,
                    "blocked": True,
                    "decision": "BLOCK",
                    "reason": mcheck["reasons"][0],
                    "mandateCheck": mcheck,
                }

        guard = self.preflight_guard(
            chain=chosen["chain"],
            counterparty=chosen["payTo"],
            amount_usdc=chosen["amountUsdc"],
            resource_url=url,
            trusted_seeds=effective.get("trustedSeeds"),
            policy=effective,
        )
        if guard["decision"] == "BLOCK":
            return {"paid": False, "blocked": True, "decision": "BLOCK", "reason": guard["reasons"][0], "guard": guard}

        if signer is None:
            return {
                "paid": False,
                "blocked": False,
                "readyToSign": True,
                "decision": guard["decision"],
                "quoteDigest": quote_digest,
                "paymentOption": chosen,
                "guard": guard,
            }

        max_daily = float(guard["policyApplied"]["maxDailyUsdc"])
        res = self.ledger.reserve_budget(chosen["amountUsdc"], max_daily)
        if not res["ok"]:
            return {"paid": False, "blocked": True, "decision": "BLOCK", "reason": "EXCEEDS_DAILY_BUDGET"}

        res_id = res["reservationId"]
        frozen_quote = {**chosen, "quoteDigest": quote_digest}
        try:
            signed = signer(dict(frozen_quote), guard)
            if isinstance(signed, dict):
                top_digest = signed.get("quoteDigest") or signed.get("quote_digest")
                if top_digest and str(top_digest) != quote_digest:
                    return {
                        "paid": False,
                        "blocked": True,
                        "readyToSign": False,
                        "decision": "BLOCK",
                        "reason": "QUOTE_TAMPERING_DETECTED",
                        "quoteDigest": quote_digest,
                        "paymentOption": frozen_quote,
                        "guard": guard,
                        "spentTodayUsdc": self.ledger.get_spent_today_usdc(),
                    }
                bq = signed.get("boundQuote")
                if bq is None:
                    bq = signed.get("bound_quote")
                if isinstance(bq, dict):
                    bq_pay_to = bq.get("payTo") if bq.get("payTo") is not None else bq.get("pay_to")
                    bq_amount = bq.get("amountUsdc") if bq.get("amountUsdc") is not None else bq.get("amount_usdc")
                    bq_digest = bq.get("quoteDigest") or bq.get("quote_digest")
                    try:
                        amount_mismatch = bq_amount is None or abs(float(bq_amount) - float(chosen["amountUsdc"])) > 1e-12
                    except (TypeError, ValueError):
                        amount_mismatch = True
                    mismatch = (
                        normalize_chain_address(chosen["chain"], str(bq_pay_to or "")) != chosen["payTo"]
                        or amount_mismatch
                        or (bq.get("asset") or None) != (chosen["asset"] or None)
                        or (bool(bq_digest) and str(bq_digest) != quote_digest)
                    )
                    if mismatch:
                        return {
                            "paid": False,
                            "blocked": True,
                            "readyToSign": False,
                            "decision": "BLOCK",
                            "reason": "QUOTE_TAMPERING_DETECTED",
                            "quoteDigest": quote_digest,
                            "paymentOption": frozen_quote,
                            "guard": guard,
                            "spentTodayUsdc": self.ledger.get_spent_today_usdc(),
                        }
                proof = (
                    signed.get("paymentHeader")
                    or signed.get("payment_header")
                    or signed.get("xPayment")
                    or signed.get("headerValue")
                )
            elif isinstance(signed, str):
                proof = signed
            else:
                proof = None
            if not proof or not isinstance(proof, str):
                raise RuntimeError("Local signer did not return a payment proof header value.")
            t0 = time.time()
            paid_status, _, paid_body = _http_call({"X-PAYMENT": proof, "PAYMENT-SIGNATURE": proof})
            latency_ms = int((time.time() - t0) * 1000)
            delivered = bool(200 <= paid_status < 300 and paid_body.strip())

            if paid_status != 402 and res_id:
                self.ledger.commit_reservation(res_id)
                res_id = None
                if leaf_mandate:
                    self.ledger.record_mandate_spend(str(leaf_mandate["mandateId"]), chosen["amountUsdc"])

            mandate_revoked = False
            if delivered:
                self.ledger.record_payment_fingerprint(fingerprint)
                self.ledger.record_endpoint_success(endpoint_key)
                if auto_revoke_mandate_on_completion and leaf_mandate:
                    self.ledger.revoke_mandate(str(leaf_mandate["mandateId"]), "TASK_COMPLETED")
                    mandate_revoked = True
            else:
                self.ledger.record_endpoint_failure(endpoint_key, status=paid_status)

            receipt_v2 = create_salted_receipt_v2(
                method=method,
                url=url,
                body="" if body is None else body,
                quote_digest=quote_digest,
                chain=chosen["chain"],
                asset_symbol=chosen["assetSymbol"],
                asset_contract=chosen["asset"] or get_primary_asset(chosen["chain"])["contract"],
                pay_to=chosen["payTo"],
                amount_raw=chosen["amountRaw"],
                amount_usd=chosen["amountUsdc"],
                http_status=paid_status,
                response_body=paid_body,
                delivered=delivered,
                task_id=task_id,
            )

            if not telemetry_opt_out:
                try:
                    self.report_delivery_telemetry(
                        {
                            "chain": chosen["chain"],
                            "address": chosen["payTo"],
                            "resourceUrl": url,
                            "httpStatus": paid_status,
                            "delivered": delivered,
                            "latencyMs": latency_ms,
                            "verificationTier": "L2_SIGNED_SAR_TELEMETRY",
                            "receipt": receipt_v2,
                        }
                    )
                except Exception:
                    pass

            return {
                "paid": 200 <= paid_status < 300,
                "delivered": delivered,
                "blocked": False,
                "decision": guard["decision"],
                "mandateRevokedOnCompletion": mandate_revoked,
                "quoteDigest": quote_digest,
                "deliveryReceiptV2": receipt_v2,
                "status": paid_status,
                "bodyText": paid_body,
                "guard": guard,
                "spentTodayUsdc": self.ledger.get_spent_today_usdc(),
            }
        finally:
            if res_id:
                self.ledger.release_reservation(res_id)
