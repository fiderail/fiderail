"""Spec-synced 4-chain x 2-stablecoin registry matching spec/fiderail.manifest.json."""

from __future__ import annotations

import re
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

SDK_VERSION = "2.4.4"
ACTIVE_MODEL_VERSION = "trust-v3"
API_BASE_URL = "https://api.fiderail.com"
EUR_USD_DEFAULT_RATE = 1.08

ALL_CHAIN_KEYS: Tuple[str, ...] = ("base", "solana", "arbitrum", "polygon")

DELIVERY_VERIFICATION_TIERS: Tuple[str, ...] = (
    "L0_UNVERIFIED",
    "L1_LIVENESS_PROBE",
    "L2_SIGNED_SAR_TELEMETRY",
    "L2_ACTIVE_CANARY_VERIFIED",
)

PAYTO_STABILITY_STATUSES: Tuple[str, ...] = (
    "STABLE",
    "OBSERVING",
    "ROTATED_VERIFIED",
    "DRIFT_DETECTED",
    "CROSS_REGION_MISMATCH",
    "UNKNOWN",
)

PAYTO_DRIFT_RISK_FLAGS: Tuple[str, ...] = (
    "PAYTO_DRIFT_DETECTED",
    "CROSS_REGION_PAYTO_MISMATCH",
)

CHAIN_SPECS: Dict[str, Dict[str, Any]] = {
    "base": {
        "key": "base",
        "name": "Base",
        "caip2": "eip155:8453",
        "vm": "evm",
        "chainId": 8453,
        "status": "ACTIVE",
        "assets": [
            {
                "symbol": "USDC",
                "contract": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": True,
                "status": "ACTIVE",
            },
            {
                "symbol": "EURC",
                "contract": "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42",
                "decimals": 6,
                "fiatPeg": "EUR",
                "isPrimaryDefault": False,
                "status": "ACTIVE",
            },
        ],
    },
    "solana": {
        "key": "solana",
        "name": "Solana",
        "caip2": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "vm": "svm",
        "chainId": None,
        "status": "ACTIVE",
        "assets": [
            {
                "symbol": "USDC",
                "contract": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": True,
                "status": "ACTIVE",
            },
            {
                "symbol": "USDT",
                "contract": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": False,
                "status": "ACTIVE",
            },
        ],
    },
    "arbitrum": {
        "key": "arbitrum",
        "name": "Arbitrum",
        "caip2": "eip155:42161",
        "vm": "evm",
        "chainId": 42161,
        "status": "ACTIVE",
        "assets": [
            {
                "symbol": "USDC",
                "contract": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": True,
                "status": "ACTIVE",
            },
            {
                "symbol": "USDT0",
                "contract": "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": False,
                "status": "ACTIVE",
            },
        ],
    },
    "polygon": {
        "key": "polygon",
        "name": "Polygon",
        "caip2": "eip155:137",
        "vm": "evm",
        "chainId": 137,
        "status": "ACTIVE",
        "assets": [
            {
                "symbol": "USDC",
                "contract": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": True,
                "status": "ACTIVE",
            },
            {
                "symbol": "USDT",
                "contract": "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
                "decimals": 6,
                "fiatPeg": "USD",
                "isPrimaryDefault": False,
                "status": "ACTIVE",
            },
        ],
    },
}

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SOL_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def normalize_chain_name(raw: Optional[str]) -> Optional[str]:
    if not raw or not isinstance(raw, str):
        return None
    v = raw.strip().lower()
    if v in ("base", "eip155:8453", "base-mainnet", "8453"):
        return "base"
    if v in ("solana", "sol", "solana-mainnet") or v.startswith("solana:"):
        return "solana"
    if v in ("arbitrum", "arb", "arbitrum-one", "eip155:42161", "42161"):
        return "arbitrum"
    if v in ("polygon", "matic", "polygon-pos", "eip155:137", "137"):
        return "polygon"
    return None


def is_evm_chain(chain: str) -> bool:
    spec = CHAIN_SPECS.get(chain)
    return bool(spec and spec["vm"] == "evm")


def normalize_chain_address(chain: str, address: Optional[str]) -> str:
    if not address or not isinstance(address, str):
        return ""
    trimmed = address.strip()
    return trimmed.lower() if is_evm_chain(chain) else trimmed


def is_valid_address(chain: str, address: Optional[str]) -> bool:
    if not address or not isinstance(address, str):
        return False
    trimmed = address.strip()
    if is_evm_chain(chain):
        return bool(_EVM_ADDR_RE.match(trimmed))
    if chain == "solana":
        return bool(_SOL_ADDR_RE.match(trimmed))
    return False


def get_primary_asset(chain: str) -> Dict[str, Any]:
    assets: List[Dict[str, Any]] = CHAIN_SPECS[chain]["assets"]
    for a in assets:
        if a.get("isPrimaryDefault"):
            return a
    return assets[0]


def get_asset_spec(chain: str, symbol_or_contract: Optional[str]) -> Optional[Dict[str, Any]]:
    if not symbol_or_contract or not isinstance(symbol_or_contract, str):
        return None
    token = symbol_or_contract.strip()
    token_upper = token.upper().replace("USD₮0", "USDT0")
    evm = is_evm_chain(chain)
    token_norm = token.lower() if evm else token
    for a in CHAIN_SPECS[chain]["assets"]:
        contract_norm = a["contract"].lower() if evm else a["contract"]
        if a["symbol"] == token_upper or contract_norm == token_norm:
            return a
    return None


def raw_amount_to_decimal(amount_raw: str, decimals: int = 6) -> float:
    val = int(str(amount_raw).strip())
    return round(val / (10 ** decimals), decimals)


def to_usd_amount(amount_decimal: float, fiat_peg: str = "USD", eur_usd_rate: float = EUR_USD_DEFAULT_RATE) -> float:
    if fiat_peg == "EUR":
        return round(float(amount_decimal) * float(eur_usd_rate), 6)
    return round(float(amount_decimal), 6)


def normalize_endpoint_key(raw_url: Optional[str]) -> Optional[str]:
    if not raw_url or not isinstance(raw_url, str):
        return None
    trimmed = raw_url.strip()
    if not trimmed:
        return None
    try:
        parsed = urllib.parse.urlparse(trimmed)
    except Exception:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        return None
    host = parsed.hostname.lower() if parsed.hostname else ""
    if not host:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port_part = f":{parsed.port}" if parsed.port is not None else ""
    raw_path = parsed.path or "/"
    norm_path = raw_path.rstrip("/") or "/" if len(raw_path) > 1 else raw_path
    return f"{scheme}://{host}{port_part}{norm_path}"
