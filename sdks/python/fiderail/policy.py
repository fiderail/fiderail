"""Deterministic edge policy guard, RFC 8785 JCS, salted SAR v2, and mandate verifier."""

from __future__ import annotations

import hashlib
import json
import math
import re
import secrets
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .spec import get_asset_spec, get_primary_asset, is_evm_chain, normalize_chain_address

DEFAULT_FIREWALL_POLICY: Dict[str, Any] = {
    "maxSingleTxUsdc": 1.0,
    "maxDailyUsdc": 10.0,
    "minTrustScore": 40,
    "blockLoops": True,
    "blockPayToDrift": True,
    "blockSinglePayerConcentratedAboveUsdc": 0.05,
    "allowUnknownMaxUsdc": 0.05,
    "allowlist": [],
    "blocklist": [],
}

_SECRET_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("OPENAI_OR_STRIPE_KEY", re.compile(r"\bsk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{20,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "LABELED_PRIVATE_KEY_OR_SEED",
        re.compile(
            r"""(?:private[_-]?key|mnemonic|seed[_-]?phrase)\s*[:=]\s*["']?(?:0x[0-9a-fA-F]{64}|[a-z]+(?:\s+[a-z]+){11,23})["']?""",
            re.IGNORECASE,
        ),
    ),
)

_PII_RULES: Tuple[Tuple[str, re.Pattern], ...] = (
    ("EMAIL_PII", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SSN_PII", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _parse_iso_ms(ts: str) -> float:
    norm = ts.strip()
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    return datetime.fromisoformat(norm).timestamp() * 1000.0


def canonicalize_jcs(value: Any) -> str:
    """RFC 8785 JCS serializer matching @fiderail/zk-types byte-for-byte."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("RFC 8785 JCS forbids NaN and Infinity numbers.")
        if value == 0.0:
            return "0"
        if value.is_integer():
            return str(int(value))
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(k for k, v in value.items() if v is not None or k in value)
        # Preserve explicit None as null; match TS JSON serialization
        pairs = [f"{json.dumps(str(k), ensure_ascii=False)}:{canonicalize_jcs(value[k])}" for k in keys]
        return "{" + ",".join(pairs) + "}"
    return json.dumps(str(value), ensure_ascii=False)


def sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def hash_jcs(value: Any) -> str:
    return sha256_hex(canonicalize_jcs(value))


def serialize_body(body: Any) -> str:
    if body is None:
        return ""
    if isinstance(body, str):
        return body
    if isinstance(body, (bytes, bytearray)):
        return body.decode("utf-8", errors="replace")
    return json.dumps(body, separators=(",", ":"))


def compute_payment_fingerprint(
    url: str,
    chain: str,
    pay_to: str,
    amount_usdc: float,
    method: str = "GET",
    body: Any = None,
) -> str:
    body_str = serialize_body(body)
    return sha256_hex(
        f"{method.upper()}|{url}|{body_str}|{chain}|{pay_to}|{float(amount_usdc):.6f}"
    )


def compute_quote_digest(
    url: str,
    chain: str,
    pay_to: str,
    amount_usdc: float,
    method: str = "GET",
    body_hash: str = "",
    asset: Optional[str] = None,
    body: Any = None,
) -> str:
    resolved_body_hash = (
        body_hash
        if body_hash
        else (sha256_hex(serialize_body(body)) if body is not None else "")
    )
    return sha256_hex(
        f"{method.upper()}|{url}|{resolved_body_hash}|{chain}|{pay_to}|{asset or ''}|{float(amount_usdc):.6f}"
    )


def is_asset_allowed(
    chain: str,
    asset: Optional[str],
    allowed_assets: Sequence[str] = ("USDC",),
    strict_asset_check: bool = False,
) -> bool:
    if not allowed_assets:
        return True
    if not asset:
        return not strict_asset_check

    evm = is_evm_chain(chain)
    norm_asset = asset.strip().lower() if evm else asset.strip()
    matched_spec = get_asset_spec(chain, asset)
    primary_spec = get_primary_asset(chain)

    for allowed in allowed_assets:
        if not allowed or not isinstance(allowed, str):
            continue
        token = allowed.strip()
        token_upper = token.upper().replace("USD₮0", "USDT0")
        if matched_spec and matched_spec["symbol"] == token_upper:
            return True
        if token_upper == primary_spec["symbol"]:
            primary_contract = primary_spec["contract"].lower() if evm else primary_spec["contract"]
            if norm_asset.upper() == primary_spec["symbol"] or norm_asset == primary_contract:
                return True
        norm_allowed = token.lower() if evm else token
        if norm_asset == norm_allowed:
            return True
    return False


def scan_outbound_secrets(
    url: str = "",
    headers: Optional[Dict[str, Any]] = None,
    body: Any = None,
    block_pii: bool = False,
) -> Dict[str, Any]:
    header_chunks: List[str] = []
    if isinstance(headers, dict):
        for k, v in headers.items():
            lk = str(k).lower()
            if lk in ("x-payment", "payment-signature"):
                continue
            header_chunks.append(f"{k}: {'' if v is None else v}")
    haystack = f"{url or ''}\n" + "\n".join(header_chunks) + f"\n{serialize_body(body)}"
    matches: List[str] = []
    for rule_id, pattern in _SECRET_RULES:
        if pattern.search(haystack):
            matches.append(rule_id)
    if block_pii:
        for rule_id, pattern in _PII_RULES:
            if pattern.search(haystack):
                matches.append(rule_id)
    return {"safe": len(matches) == 0, "matches": matches}


def clamp_policy(
    host_policy: Optional[Dict[str, Any]] = None,
    caller_policy: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Clamps caller/LLM policy against immutable host policy (monotonic tightening only)."""
    host = host_policy if isinstance(host_policy, dict) else {}
    caller = caller_policy if isinstance(caller_policy, dict) else {}
    host_active = len(host) > 0
    out: Dict[str, Any] = dict(caller)

    for key in (
        "maxSingleTxUsdc",
        "maxDailyUsdc",
        "allowUnknownMaxUsdc",
        "hitlAboveUsdc",
        "blockSinglePayerConcentratedAboveUsdc",
    ):
        h_val = host.get(key)
        c_val = caller.get(key)
        if h_val is not None:
            out[key] = min(float(h_val), float(c_val)) if c_val is not None else float(h_val)

    if host.get("minTrustScore") is not None:
        c_min = float(caller["minTrustScore"]) if caller.get("minTrustScore") is not None else 0.0
        out["minTrustScore"] = max(float(host["minTrustScore"]), c_min)

    for flag in ("blockLoops", "blockPayToDrift", "blockOutboundSecrets", "blockPii"):
        if host.get(flag) is True:
            out[flag] = True

    if isinstance(host.get("blocklist"), list) or isinstance(caller.get("blocklist"), list):
        out["blocklist"] = list(dict.fromkeys([*(host.get("blocklist") or []), *(caller.get("blocklist") or [])]))

    if isinstance(host.get("allowlist"), list):
        if isinstance(caller.get("allowlist"), list) and caller["allowlist"]:
            host_set = {str(a).lower() for a in host["allowlist"]}
            out["allowlist"] = [a for a in caller["allowlist"] if str(a).lower() in host_set]
        else:
            out["allowlist"] = list(host["allowlist"])
    elif host_active:
        out["allowlist"] = []

    if isinstance(host.get("trustedSeeds"), list):
        if isinstance(caller.get("trustedSeeds"), list) and caller["trustedSeeds"]:
            host_seeds = {str(a).lower() for a in host["trustedSeeds"]}
            out["trustedSeeds"] = [a for a in caller["trustedSeeds"] if str(a).lower() in host_seeds]
        else:
            out["trustedSeeds"] = list(host["trustedSeeds"])
    elif host_active:
        out["trustedSeeds"] = []

    if isinstance(host.get("allowedAssets"), list):
        if isinstance(caller.get("allowedAssets"), list) and caller["allowedAssets"]:
            host_assets = {str(a).lower() for a in host["allowedAssets"]}
            intersected = [a for a in caller["allowedAssets"] if str(a).lower() in host_assets]
            out["allowedAssets"] = intersected if intersected else list(host["allowedAssets"])
        else:
            out["allowedAssets"] = list(host["allowedAssets"])

    return out


def _is_subset_ci(child: Iterable[str], parent: Iterable[str]) -> bool:
    p_set = {str(x).lower() for x in parent}
    return all(str(x).lower() in p_set for x in child)


def validate_mandate_chain(
    chain: Sequence[Dict[str, Any]],
    intent: Dict[str, Any],
    now_ms: Optional[float] = None,
    spent_under_mandate_usd: float = 0.0,
    revoked_mandate_ids: Optional[Set[str]] = None,
) -> Dict[str, Any]:
    """Deterministic verifier enforcing monotonic attenuation across hierarchical mandates."""
    now = now_ms if now_ms is not None else datetime.now(timezone.utc).timestamp() * 1000.0
    spent = max(0.0, float(spent_under_mandate_usd or 0.0))
    revoked = revoked_mandate_ids or set()
    reasons: List[str] = []
    fail_code: Optional[str] = None

    def record_fail(code: str, reason: str) -> None:
        nonlocal fail_code
        if fail_code is None:
            fail_code = code
        reasons.append(reason)

    if not chain:
        return {
            "valid": False,
            "failureCode": "ATTENUATION_VIOLATION",
            "reasons": ["EMPTY_MANDATE_CHAIN"],
            "effectiveConstraints": None,
        }

    for i, m in enumerate(chain):
        mid = str(m.get("mandateId", ""))
        status = m.get("status", "ACTIVE")
        if mid in revoked or status == "REVOKED":
            record_fail("REVOKED", f"MANDATE_REVOKED:{mid}")
        elif status == "SUSPENDED":
            record_fail("REVOKED", f"MANDATE_SUSPENDED:{mid}")
        elif status == "EXPIRED" or _parse_iso_ms(str(m["expiresAt"])) <= now:
            record_fail("EXPIRED", f"MANDATE_EXPIRED:{mid}")

        if i > 0:
            parent = chain[i - 1]
            pc = parent["constraints"]
            mc = m["constraints"]
            if m.get("parentMandateId") and m["parentMandateId"] != parent["mandateId"]:
                record_fail("ATTENUATION_VIOLATION", f"BROKEN_PARENT_LINK:{mid}")
            if m.get("rootIssuer") != parent.get("rootIssuer"):
                record_fail("ATTENUATION_VIOLATION", f"ROOT_ISSUER_MISMATCH:{mid}")
            if _parse_iso_ms(str(m["expiresAt"])) > _parse_iso_ms(str(parent["expiresAt"])):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_EXPIRY_EXCEEDS_PARENT:{mid}")
            if parent.get("mode") == "SPECIFIED" and m.get("mode") != "SPECIFIED":
                record_fail("ATTENUATION_VIOLATION", f"CHILD_WIDENED_SPECIFIED_MODE:{mid}")
            if float(mc["maxSingleTxUsd"]) > float(pc["maxSingleTxUsd"]):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_MAX_SINGLE_EXCEEDS_PARENT:{mid}")
            if float(mc["maxTotalUsd"]) > float(pc["maxTotalUsd"]):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_MAX_TOTAL_EXCEEDS_PARENT:{mid}")
            if float(mc["minTrustScore"]) < float(pc["minTrustScore"]):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_LOWERED_MIN_TRUST:{mid}")
            if pc.get("blockLoops") and not mc.get("blockLoops"):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_DISABLED_LOOP_BLOCK:{mid}")
            if not _is_subset_ci(mc.get("allowedChains", []), pc.get("allowedChains", [])):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_WIDENED_CHAINS:{mid}")
            if not _is_subset_ci(mc.get("allowedAssets", []), pc.get("allowedAssets", [])):
                record_fail("ATTENUATION_VIOLATION", f"CHILD_WIDENED_ASSETS:{mid}")
            if pc.get("allowedDomains"):
                if not mc.get("allowedDomains") or not _is_subset_ci(mc["allowedDomains"], pc["allowedDomains"]):
                    record_fail("ATTENUATION_VIOLATION", f"CHILD_WIDENED_DOMAINS:{mid}")
            if pc.get("allowedPayees"):
                if not mc.get("allowedPayees") or not _is_subset_ci(mc["allowedPayees"], pc["allowedPayees"]):
                    record_fail("ATTENUATION_VIOLATION", f"CHILD_WIDENED_PAYEES:{mid}")

    leaf = chain[-1]
    c = leaf["constraints"]
    intent_chain = str(intent["chain"])
    intent_amount = float(intent["amountUsd"])
    if intent_chain not in c.get("allowedChains", []):
        record_fail("ATTENUATION_VIOLATION", f"INTENT_CHAIN_NOT_ALLOWED:{intent_chain}")
    if not is_asset_allowed(
        intent_chain,
        intent.get("assetContract") or intent.get("assetSymbol"),
        c.get("allowedAssets", []),
        strict_asset_check=True,
    ):
        record_fail("ATTENUATION_VIOLATION", f"INTENT_ASSET_NOT_ALLOWED:{intent.get('assetSymbol')}")
    if intent_amount > float(c["maxSingleTxUsd"]) + 1e-9:
        record_fail("ATTENUATION_VIOLATION", f"INTENT_EXCEEDS_MANDATE_SINGLE_CAP:{intent_amount}>{c['maxSingleTxUsd']}")
    if spent + intent_amount > float(c["maxTotalUsd"]) + 1e-9:
        record_fail(
            "ATTENUATION_VIOLATION",
            f"INTENT_EXCEEDS_MANDATE_TOTAL_CAP:{spent + intent_amount:.6f}>{c['maxTotalUsd']}",
        )
    if c.get("allowedPayees"):
        norm_payee = normalize_chain_address(intent_chain, str(intent["payee"]))
        allowed_payees = {normalize_chain_address(intent_chain, p) for p in c["allowedPayees"]}
        if norm_payee not in allowed_payees:
            record_fail("ATTENUATION_VIOLATION", f"INTENT_PAYEE_NOT_ALLOWED:{norm_payee}")
    if c.get("allowedDomains"):
        domain = str(intent.get("domain") or "").strip().lower()
        allowed_domains = {str(d).strip().lower() for d in c["allowedDomains"]}
        if not domain or domain not in allowed_domains:
            record_fail("ATTENUATION_VIOLATION", f"INTENT_DOMAIN_NOT_ALLOWED:{domain or 'none'}")

    return {
        "valid": fail_code is None,
        "failureCode": fail_code,
        "reasons": reasons,
        "effectiveConstraints": c,
    }


def create_salted_receipt_v2(
    *,
    url: str,
    quote_digest: str,
    chain: str,
    asset_symbol: str,
    asset_contract: str,
    pay_to: str,
    amount_raw: str,
    amount_usd: float,
    delivered: bool,
    method: str = "GET",
    body: Any = "",
    http_status: Optional[int] = None,
    response_body: str = "",
    task_id: Optional[str] = None,
    parent_receipt_hash: Optional[str] = None,
    salt_hex: Optional[str] = None,
    event_time: Optional[str] = None,
    recorded_at: Optional[str] = None,
    verification_tier: str = "L2_SIGNED_SAR_TELEMETRY",
) -> Dict[str, Any]:
    """Generates a salted RFC 8785 JCS causal receipt (`fiderail-sar-v2`) interoperable with @fiderail/zk-types."""
    salt = salt_hex if salt_hex and len(salt_hex) >= 32 else secrets.token_hex(16)
    now_iso = _utc_now_iso()
    ev_time = event_time or now_iso
    rec_time = recorded_at or now_iso

    request_commitment = hash_jcs(
        {
            "method": method.upper(),
            "url": url,
            "body": "" if body is None else body,
            "saltHex": salt,
        }
    )
    response_commitment = hash_jcs(
        {
            "httpStatus": http_status,
            "responseBody": response_body or "",
            "saltHex": salt,
        }
    )

    body_for_hash: Dict[str, Any] = {
        "version": "fiderail-sar-v2",
        "canonicalization": "rfc8785-jcs",
        "taskId": task_id,
        "parentReceiptHash": parent_receipt_hash,
        "saltHex": salt,
        "quoteDigest": quote_digest,
        "requestCommitment": request_commitment,
        "responseCommitment": response_commitment,
        "chain": chain,
        "assetSymbol": asset_symbol,
        "assetContract": asset_contract,
        "payTo": pay_to,
        "amountRaw": str(amount_raw),
        "amountUsd": round(float(amount_usd), 6),
        "httpStatus": http_status,
        "delivered": bool(delivered),
        "verificationTier": verification_tier,
        "eventTime": ev_time,
        "recordedAt": rec_time,
    }
    receipt_hash = hash_jcs(body_for_hash)
    return {**body_for_hash, "receiptHash": receipt_hash, "proofEnvelope": None}


def verify_salted_receipt_v2(receipt: Dict[str, Any]) -> Dict[str, Any]:
    salt = receipt.get("saltHex", "")
    if not isinstance(salt, str) or len(salt) < 32:
        return {"valid": False, "failureCode": "HASH_MISMATCH"}
    rest = {k: v for k, v in receipt.items() if k not in ("receiptHash", "proofEnvelope")}
    if hash_jcs(rest) != receipt.get("receiptHash"):
        return {"valid": False, "failureCode": "HASH_MISMATCH"}
    return {"valid": True, "failureCode": None}
