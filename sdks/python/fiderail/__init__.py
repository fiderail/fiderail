"""FideRail Python SDK — Non-Custodial Payment Control Plane & Edge Firewall (zero dependencies)."""

from __future__ import annotations

from .spec import (
    ACTIVE_MODEL_VERSION,
    ALL_CHAIN_KEYS,
    API_BASE_URL,
    CHAIN_SPECS,
    DELIVERY_VERIFICATION_TIERS,
    EUR_USD_DEFAULT_RATE,
    PAYTO_DRIFT_RISK_FLAGS,
    PAYTO_STABILITY_STATUSES,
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
from .policy import (
    DEFAULT_FIREWALL_POLICY,
    canonicalize_jcs,
    clamp_policy,
    compute_payment_fingerprint,
    compute_quote_digest,
    create_salted_receipt_v2,
    hash_jcs,
    is_asset_allowed,
    scan_outbound_secrets,
    sha256_hex,
    validate_mandate_chain,
    verify_salted_receipt_v2,
)
from .ledger import ExternalTrustCacheProtocol, SpendLedgerProtocol, SqliteSpendLedger
from .client import FideRailClient, parse_x402_challenge

__version__ = SDK_VERSION

__all__ = [
    "__version__",
    "SDK_VERSION",
    "ACTIVE_MODEL_VERSION",
    "API_BASE_URL",
    "ALL_CHAIN_KEYS",
    "CHAIN_SPECS",
    "DELIVERY_VERIFICATION_TIERS",
    "PAYTO_STABILITY_STATUSES",
    "PAYTO_DRIFT_RISK_FLAGS",
    "EUR_USD_DEFAULT_RATE",
    "DEFAULT_FIREWALL_POLICY",
    "normalize_chain_name",
    "normalize_chain_address",
    "normalize_endpoint_key",
    "is_valid_address",
    "get_primary_asset",
    "get_asset_spec",
    "raw_amount_to_decimal",
    "to_usd_amount",
    "canonicalize_jcs",
    "sha256_hex",
    "hash_jcs",
    "clamp_policy",
    "scan_outbound_secrets",
    "is_asset_allowed",
    "compute_payment_fingerprint",
    "compute_quote_digest",
    "create_salted_receipt_v2",
    "verify_salted_receipt_v2",
    "validate_mandate_chain",
    "ExternalTrustCacheProtocol",
    "SpendLedgerProtocol",
    "SqliteSpendLedger",
    "FideRailClient",
    "parse_x402_challenge",
]
