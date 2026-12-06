"""Unit and end-to-end tests for the zero-dependency FideRail Python SDK."""

from __future__ import annotations

import base64
import http.server
import io
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SDK_ROOT.parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

import fiderail  # noqa: E402
from fiderail import (  # noqa: E402
    CHAIN_SPECS,
    DELIVERY_VERIFICATION_TIERS,
    ExternalTrustCacheProtocol,
    FideRailClient,
    SpendLedgerProtocol,
    SqliteSpendLedger,
    clamp_policy,
    compute_quote_digest,
    create_salted_receipt_v2,
    scan_outbound_secrets,
    sha256_hex,
    validate_mandate_chain,
    verify_salted_receipt_v2,
)
from fiderail.cli import main as cli_main, run_install, run_seller_init  # noqa: E402
from fiderail.policy import serialize_body  # noqa: E402


class FideRailPythonSdkTests(unittest.TestCase):
    def test_ssot_manifest_parity(self) -> None:
        manifest_path = REPO_ROOT / "spec" / "fiderail.manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(fiderail.__version__, manifest["project"]["currentRelease"])
        self.assertEqual(len(CHAIN_SPECS), manifest["networkBoundary"]["maxChains"])
        self.assertEqual(
            list(DELIVERY_VERIFICATION_TIERS),
            manifest["architecture"]["cryptographicPrimitives"]["deliveryVerificationTiers"],
        )

        for chain_entry in manifest["networkBoundary"]["chains"]:
            py_chain = CHAIN_SPECS[chain_entry["key"]]
            self.assertEqual(py_chain["caip2"], chain_entry["caip2"])
            self.assertEqual(len(py_chain["assets"]), 2)
            for idx, asset in enumerate(chain_entry["assets"]):
                self.assertEqual(py_chain["assets"][idx]["symbol"], asset["symbol"])
                self.assertEqual(py_chain["assets"][idx]["contract"], asset["contract"])
                self.assertEqual(py_chain["assets"][idx]["decimals"], asset["decimals"])

    def test_outbound_secret_scrubber_and_policy_clamp(self) -> None:
        leak = scan_outbound_secrets(
            url="https://api.example/pay",
            headers={"Authorization": "Bearer sk-proj-abcdefghijklmnopqrstuvwxyz1234"},
            body={"note": "normal"},
        )
        self.assertFalse(leak["safe"])
        self.assertIn("OPENAI_OR_STRIPE_KEY", leak["matches"])

        clamped = clamp_policy(
            {"maxSingleTxUsdc": 0.2, "maxDailyUsdc": 2.0, "minTrustScore": 70, "allowedAssets": ["USDC"]},
            {"maxSingleTxUsdc": 50.0, "maxDailyUsdc": 500.0, "minTrustScore": 10, "allowedAssets": ["USDT"]},
        )
        self.assertEqual(clamped["maxSingleTxUsdc"], 0.2)
        self.assertEqual(clamped["maxDailyUsdc"], 2.0)
        self.assertEqual(clamped["minTrustScore"], 70.0)
        self.assertEqual(clamped["allowedAssets"], ["USDC"])

    def test_mandate_monotonic_attenuation_and_revocation(self) -> None:
        now = datetime.now(timezone.utc)
        root = {
            "mandateId": "py-root-1",
            "parentMandateId": None,
            "rootIssuer": "human-1",
            "subject": "orch-1",
            "mode": "BOUNDED",
            "status": "ACTIVE",
            "constraints": {
                "maxSingleTxUsd": 1.0,
                "maxTotalUsd": 5.0,
                "allowedChains": ["base", "solana"],
                "allowedAssets": ["USDC"],
                "allowedDomains": ["api.trusted.example"],
                "minTrustScore": 60,
                "blockLoops": True,
            },
            "issuedAt": now.isoformat(),
            "expiresAt": (now + timedelta(hours=2)).isoformat(),
            "proofType": "ed25519",
        }
        valid_child = {
            "mandateId": "py-sub-1",
            "parentMandateId": "py-root-1",
            "rootIssuer": "human-1",
            "subject": "worker-1",
            "mode": "SPECIFIED",
            "status": "ACTIVE",
            "constraints": {
                "maxSingleTxUsd": 0.25,
                "maxTotalUsd": 1.0,
                "allowedChains": ["base"],
                "allowedAssets": ["USDC"],
                "allowedDomains": ["api.trusted.example"],
                "minTrustScore": 75,
                "blockLoops": True,
            },
            "issuedAt": now.isoformat(),
            "expiresAt": (now + timedelta(minutes=30)).isoformat(),
            "proofType": "ed25519",
        }
        intent = {
            "chain": "base",
            "assetSymbol": "USDC",
            "assetContract": CHAIN_SPECS["base"]["assets"][0]["contract"],
            "amountUsd": 0.10,
            "payee": "0x1111111111111111111111111111111111111111",
            "domain": "api.trusted.example",
        }

        ok_res = validate_mandate_chain([root, valid_child], intent)
        self.assertTrue(ok_res["valid"])

        revoked_res = validate_mandate_chain(
            [root, valid_child], intent, revoked_mandate_ids={"py-sub-1"}
        )
        self.assertFalse(revoked_res["valid"])
        self.assertEqual(revoked_res["failureCode"], "REVOKED")

        widened_child = json.loads(json.dumps(valid_child))
        widened_child["constraints"]["maxSingleTxUsd"] = 2.0
        bad_res = validate_mandate_chain([root, widened_child], intent)
        self.assertFalse(bad_res["valid"])
        self.assertEqual(bad_res["failureCode"], "ATTENUATION_VIOLATION")

    def test_salted_sar_v2_integrity(self) -> None:
        rec = create_salted_receipt_v2(
            method="POST",
            url="https://seller.example/paid",
            body={"q": "hello"},
            quote_digest="abc123",
            chain="base",
            asset_symbol="USDC",
            asset_contract=CHAIN_SPECS["base"]["assets"][0]["contract"],
            pay_to="0x1111111111111111111111111111111111111111",
            amount_raw="50000",
            amount_usd=0.05,
            http_status=200,
            response_body='{"ok":true}',
            delivered=True,
            task_id="task-py-1",
        )
        self.assertEqual(rec["version"], "fiderail-sar-v2")
        self.assertGreaterEqual(len(rec["saltHex"]), 32)
        self.assertTrue(verify_salted_receipt_v2(rec)["valid"])

        tampered = dict(rec, delivered=False)
        self.assertFalse(verify_salted_receipt_v2(tampered)["valid"])

    def test_concurrent_sqlite_wal_atomic_budget_reservations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = os.path.join(tmp, "edge-ledger.db")
            ledger = SqliteSpendLedger(db_path)
            try:
                results = []
                results_lock = threading.Lock()

                def worker() -> None:
                    r = ledger.reserve_budget(0.4, 1.0)
                    with results_lock:
                        results.append(r)

                threads = [threading.Thread(target=worker) for _ in range(10)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join()

                approved = [r for r in results if r["ok"]]
                # Strictly at most 2 * $0.40 = $0.80 fits inside $1.00 cap!
                self.assertEqual(len(approved), 2)
                for r in approved:
                    ledger.commit_reservation(r["reservationId"])
                self.assertAlmostEqual(ledger.get_spent_today_usdc(), 0.8, places=6)
            finally:
                ledger.close()

    def test_trust_cache_keys_preserve_solana_base58_case_and_fold_evm_checksum(self) -> None:
        ledger = SqliteSpendLedger(":memory:")
        try:
            sol_upper = "SoLaNaAa11111111111111111111111111111111111"
            sol_lower = "solanaaa11111111111111111111111111111111111"
            self.assertEqual(sol_upper.lower(), sol_lower.lower())

            ledger.set_cached_trust(
                "solana",
                sol_upper,
                {"address": sol_upper, "creditScore": 88, "tier": "HIGH_TRUST"},
                ttl_ms=60000,
            )
            ledger.set_cached_trust(
                "solana",
                sol_lower,
                {"address": sol_lower, "creditScore": 12, "tier": "FLAGGED_LOOP"},
                ttl_ms=60000,
            )

            hit_upper = ledger.get_cached_trust("solana", sol_upper)
            hit_lower = ledger.get_cached_trust("solana", sol_lower)
            hit_alias = ledger.get_cached_trust("SOL", sol_upper)
            self.assertIsNotNone(hit_upper)
            self.assertIsNotNone(hit_lower)
            self.assertIsNotNone(hit_alias)
            self.assertEqual(hit_upper["address"], sol_upper)
            self.assertEqual(hit_upper["creditScore"], 88)
            self.assertEqual(hit_lower["address"], sol_lower)
            self.assertEqual(hit_lower["creditScore"], 12)
            self.assertEqual(hit_alias["creditScore"], 88)

            evm_mixed = "0xAbCdEf1234567890AbCdEf1234567890AbCdEf12"
            evm_lower = evm_mixed.lower()
            evm_upper_hex = "0xABCDEF1234567890ABCDEF1234567890ABCDEF12"
            ledger.set_cached_trust(
                "base",
                evm_mixed,
                {"address": evm_lower, "creditScore": 77, "tier": "HIGH_TRUST"},
                ttl_ms=60000,
            )

            self.assertEqual(ledger.get_cached_trust("base", evm_lower)["creditScore"], 77)
            self.assertEqual(ledger.get_cached_trust("base", evm_upper_hex)["creditScore"], 77)
            self.assertEqual(ledger.get_cached_trust("eip155:8453", evm_mixed)["creditScore"], 77)
        finally:
            ledger.close()

    def test_remote_client_live_guarded_x402_and_outage_fallback(self) -> None:
        good_payee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"
        telemetry_received = []
        trust_calls = {"count": 0}

        class MockHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                if self.path.startswith("/v1/trust/base/"):
                    trust_calls["count"] += 1
                    payload = {
                        "found": True,
                        "chain": "base",
                        "address": good_payee,
                        "creditScore": 92,
                        "confidence": 0.95,
                        "confidenceLevel": "HIGH",
                        "tier": "HIGH_TRUST",
                        "riskFlags": [],
                    }
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.startswith("/paid"):
                    if self.headers.get("X-PAYMENT") == "signed-py-proof":
                        body = json.dumps({"answer": 42}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    challenge = {
                        "x402Version": 2,
                        "accepts": [
                            {
                                "scheme": "exact",
                                "network": "eip155:8453",
                                "asset": CHAIN_SPECS["base"]["assets"][0]["contract"],
                                "payTo": good_payee,
                                "amount": "50000",
                            }
                        ],
                    }
                    encoded = base64.b64encode(json.dumps(challenge).encode("utf-8")).decode("utf-8")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("PAYMENT-REQUIRED", encoded)
                    self.end_headers()
                    self.wfile.write(json.dumps(challenge).encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length).decode("utf-8")
                if self.path == "/v1/telemetry/delivery":
                    telemetry_received.append(json.loads(raw))
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "persisted": True}).encode("utf-8"))
                    return
                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        client = FideRailClient(f"http://127.0.0.1:{port}", cache_ttl_ms=60000)
        try:
            now = datetime.now(timezone.utc)
            mandate = {
                "mandateId": "py-task-mnd-1",
                "parentMandateId": None,
                "rootIssuer": "root",
                "subject": "py-agent",
                "mode": "BOUNDED",
                "status": "ACTIVE",
                "constraints": {
                    "maxSingleTxUsd": 0.25,
                    "maxTotalUsd": 1.0,
                    "allowedChains": ["base"],
                    "allowedAssets": ["USDC"],
                    "minTrustScore": 70,
                    "blockLoops": True,
                },
                "issuedAt": now.isoformat(),
                "expiresAt": (now + timedelta(hours=1)).isoformat(),
                "proofType": "ed25519",
            }
            res = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid",
                mandate_chain=[mandate],
                auto_revoke_mandate_on_completion=True,
                signer=lambda quote, guard: "signed-py-proof",
            )
            self.assertTrue(res["paid"])
            self.assertTrue(res["delivered"])
            self.assertTrue(res["mandateRevokedOnCompletion"])
            self.assertEqual(res["deliveryReceiptV2"]["version"], "fiderail-sar-v2")
            self.assertEqual(len(telemetry_received), 1)
            self.assertEqual(telemetry_received[0]["receipt"]["version"], "fiderail-sar-v2")

            # Second trust lookup hits SQLite TTL cache (no extra HTTP call)
            client.get_trust("base", good_payee)
            self.assertEqual(trust_calls["count"], 1)

            # Auto-revoked mandate blocks subsequent reuse even for different URL
            reused = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid?retry=2",
                mandate_chain=[mandate],
                signer=lambda quote, guard: "signed-py-proof",
            )
            self.assertTrue(reused["blocked"])
            self.assertIn("MANDATE_REVOKED", reused["reason"])
        finally:
            client.close()
            server.shutdown()
            server.server_close()

        # Outage degradation test: unreachable port
        dead_closed = FideRailClient("http://127.0.0.1:1", timeout_sec=0.5, on_outage="fail-closed")
        dead_micro = FideRailClient("http://127.0.0.1:1", timeout_sec=0.5, on_outage="fail-open-micro")
        try:
            closed_verdict = dead_closed.preflight_guard(
                chain="base", counterparty=good_payee, amount_usdc=0.02
            )
            self.assertEqual(closed_verdict["decision"], "BLOCK")
            self.assertTrue(any("FAIL_CLOSED" in r for r in closed_verdict["reasons"]))

            micro_ok = dead_micro.preflight_guard(
                chain="base", counterparty=good_payee, amount_usdc=0.02
            )
            self.assertEqual(micro_ok["decision"], "WARN")

            micro_blocked = dead_micro.preflight_guard(
                chain="base", counterparty=good_payee, amount_usdc=0.50
            )
            self.assertEqual(micro_blocked["decision"], "BLOCK")
        finally:
            dead_closed.close()
            dead_micro.close()

    def test_compute_quote_digest_body_and_quote_tampering_detected(self) -> None:
        payload = {"task": "summarize", "count": 2}
        body_hash = sha256_hex(serialize_body(payload))
        digest_from_hash = compute_quote_digest(
            method="POST",
            url="https://api.vendor.example/run",
            body_hash=body_hash,
            chain="base",
            pay_to="0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
            asset="USDC",
            amount_usdc=0.05,
        )
        digest_from_body = compute_quote_digest(
            method="POST",
            url="https://api.vendor.example/run",
            body=payload,
            chain="base",
            pay_to="0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
            asset="USDC",
            amount_usdc=0.05,
        )
        self.assertEqual(digest_from_body, digest_from_hash)

        custom_hash = "ab" * 32
        self.assertEqual(
            compute_quote_digest(
                url="https://api.vendor.example/run",
                body_hash=custom_hash,
                body=payload,
                chain="base",
                pay_to="0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
                amount_usdc=0.05,
            ),
            compute_quote_digest(
                url="https://api.vendor.example/run",
                body_hash=custom_hash,
                chain="base",
                pay_to="0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
                amount_usdc=0.05,
            ),
        )

        good_payee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"
        attacker_payee = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        paid_calls = {"count": 0}

        class MockHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                if self.path.startswith("/v1/trust/base/"):
                    body = json.dumps(
                        {
                            "found": True,
                            "chain": "base",
                            "address": good_payee,
                            "creditScore": 91,
                            "tier": "HIGH_TRUST",
                            "riskFlags": [],
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if self.path.startswith("/paid"):
                    if self.headers.get("X-PAYMENT") == "bound-py-proof":
                        paid_calls["count"] += 1
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))
                        return
                    challenge = {
                        "x402Version": 2,
                        "accepts": [
                            {
                                "scheme": "exact",
                                "network": "eip155:8453",
                                "asset": CHAIN_SPECS["base"]["assets"][0]["contract"],
                                "payTo": good_payee,
                                "amount": "50000",
                            }
                        ],
                    }
                    encoded = base64.b64encode(json.dumps(challenge).encode("utf-8")).decode("utf-8")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("PAYMENT-REQUIRED", encoded)
                    self.end_headers()
                    self.wfile.write(json.dumps(challenge).encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = FideRailClient(f"http://127.0.0.1:{port}", cache_ttl_ms=60000)
        try:
            # 1. Tampered boundQuote.payTo -> QUOTE_TAMPERING_DETECTED, 0 paid calls, reservation released
            tampered_payee = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid?case=payee",
                telemetry_opt_out=True,
                signer=lambda quote, guard: {
                    "paymentHeader": "bound-py-proof",
                    "boundQuote": {
                        "payTo": attacker_payee,
                        "amountUsdc": quote["amountUsdc"],
                        "asset": quote["asset"],
                        "quoteDigest": quote["quoteDigest"],
                    },
                },
            )
            self.assertTrue(tampered_payee["blocked"])
            self.assertEqual(tampered_payee["reason"], "QUOTE_TAMPERING_DETECTED")
            self.assertEqual(paid_calls["count"], 0)
            self.assertEqual(client.ledger.get_effective_spent_today_usdc(), 0.0)

            # 2. Tampered boundQuote.amountUsdc -> QUOTE_TAMPERING_DETECTED
            tampered_amt = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid?case=amount",
                telemetry_opt_out=True,
                signer=lambda quote, guard: {
                    "paymentHeader": "bound-py-proof",
                    "boundQuote": {
                        "payTo": quote["payTo"],
                        "amountUsdc": 0.99,
                        "asset": quote["asset"],
                    },
                },
            )
            self.assertTrue(tampered_amt["blocked"])
            self.assertEqual(tampered_amt["reason"], "QUOTE_TAMPERING_DETECTED")
            self.assertEqual(paid_calls["count"], 0)

            # 3. Tampered top-level quoteDigest -> QUOTE_TAMPERING_DETECTED
            tampered_digest = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid?case=digest",
                telemetry_opt_out=True,
                signer=lambda quote, guard: {
                    "paymentHeader": "bound-py-proof",
                    "quoteDigest": "0" * 64,
                },
            )
            self.assertTrue(tampered_digest["blocked"])
            self.assertEqual(tampered_digest["reason"], "QUOTE_TAMPERING_DETECTED")
            self.assertEqual(paid_calls["count"], 0)

            # 4. Exact boundQuote & quoteDigest match succeeds
            ok = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/paid?case=ok",
                telemetry_opt_out=True,
                signer=lambda quote, guard: {
                    "paymentHeader": "bound-py-proof",
                    "quoteDigest": quote["quoteDigest"],
                    "boundQuote": {
                        "payTo": quote["payTo"],
                        "amountUsdc": quote["amountUsdc"],
                        "asset": quote["asset"],
                        "quoteDigest": quote["quoteDigest"],
                    },
                },
            )
            self.assertTrue(ok["paid"])
            self.assertTrue(ok["delivered"])
            self.assertEqual(paid_calls["count"], 1)
        finally:
            client.close()
            server.shutdown()
            server.server_close()

    def test_09_custom_user_agent_header(self) -> None:
        observed_uas = []

        class UaHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                observed_uas.append((self.path, self.headers.get("User-Agent")))
                if self.path == "/healthz":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"status": "ok"}).encode("utf-8"))
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True}).encode("utf-8"))

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), UaHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        client = FideRailClient(f"http://127.0.0.1:{port}")
        try:
            client.get_health()
            client.guarded_x402_request(f"http://127.0.0.1:{port}/free", telemetry_opt_out=True)
            expected_ua = f"FideRail-Python-SDK/{fiderail.SDK_VERSION}"
            self.assertEqual(len(observed_uas), 2)
            for req_path, ua in observed_uas:
                self.assertEqual(ua, expected_ua, f"Unexpected User-Agent on {req_path}: {ua}")
                self.assertFalse((ua or "").startswith("Python-urllib/"))
        finally:
            client.close()
            server.shutdown()
            server.server_close()

    def test_10_custom_ledger_protocol_and_external_cache_injection(self) -> None:
        base_ledger = SqliteSpendLedger(":memory:")
        self.assertIsInstance(base_ledger, SpendLedgerProtocol)
        self.assertIsInstance(base_ledger, ExternalTrustCacheProtocol)
        base_ledger.close()

        closed_called = {"count": 0}
        cache_store = {}
        good_addr = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"

        class CustomLedger:
            def get_spent_today_usdc(self) -> float:
                return 9.8

            def get_effective_spent_today_usdc(self) -> float:
                return 9.8

            def reserve_budget(self, amount_usdc: float, max_daily_usdc: float):
                return {"ok": False, "reservationId": None, "effectiveSpentUsdc": 9.8}

            def commit_reservation(self, reservation_id: str) -> float:
                return 9.8

            def release_reservation(self, reservation_id) -> bool:
                return True

            def check_idempotency(self, fingerprint: str, window_ms: int = 60000):
                return {"isDuplicate": False, "secondsSinceLast": None}

            def record_payment_fingerprint(self, fingerprint: str) -> None:
                pass

            def check_circuit_breaker(self, endpoint_key: str):
                return {"open": False, "retryAfterSec": 0, "consecutiveFailures": 0, "lastStatus": None}

            def record_endpoint_failure(self, endpoint_key: str, status=None, max_consecutive_failures: int = 3, cooldown_ms: int = 600000):
                return {"opened": False, "consecutiveFailures": 0, "retryAfterSec": 0}

            def record_endpoint_success(self, endpoint_key: str) -> None:
                pass

            def get_mandate_spent_usd(self, mandate_id: str) -> float:
                return 0.0

            def record_mandate_spend(self, mandate_id: str, amount_usd: float) -> float:
                return 0.0

            def revoke_mandate(self, mandate_id: str, reason: str = "REVOKED") -> None:
                pass

            def get_revoked_mandate_ids(self):
                return set()

            def close(self) -> None:
                closed_called["count"] += 1

        class CustomCache:
            def get_cached_trust(self, chain: str, address: str):
                return cache_store.get((chain, address.lower()))

            def set_cached_trust(self, chain: str, address: str, profile, ttl_ms: int = 30000) -> None:
                cache_store[(chain, address.lower())] = profile

        custom_ledger = CustomLedger()
        custom_cache = CustomCache()
        self.assertIsInstance(custom_ledger, SpendLedgerProtocol)
        self.assertIsInstance(custom_cache, ExternalTrustCacheProtocol)

        cache_store[("base", good_addr)] = {
            "found": True,
            "chain": "base",
            "address": good_addr,
            "creditScore": 91,
            "tier": "HIGH_TRUST",
            "riskFlags": [],
        }

        client = FideRailClient("http://127.0.0.1:1", ledger=custom_ledger, external_cache=custom_cache)
        try:
            prof = client.get_trust("base", good_addr)
            self.assertEqual(prof["creditScore"], 91)
            blocked = client.preflight_guard(
                chain="base", counterparty=good_addr, amount_usdc=0.5, policy={"maxDailyUsdc": 10.0}
            )
            self.assertEqual(blocked["decision"], "BLOCK")
            self.assertTrue(any("EXCEEDS_DAILY_BUDGET" in r for r in blocked["reasons"]))
        finally:
            client.close()
        # Externally owned pools/ledgers must NOT be closed by FideRailClient.close()
        self.assertEqual(closed_called["count"], 0)

    def test_11_python_cli_install_seller_init_and_check(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = cli_main(["--version"])
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue().strip(), f"fiderail v{fiderail.SDK_VERSION}")

        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "project"
            home = Path(tmp) / "home"
            proj.mkdir()
            home.mkdir()

            dry = run_install(
                target="all",
                mode="remote",
                project_dir=str(proj),
                home_dir=str(home),
                dry_run=True,
            )
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["dryRun"])
            self.assertFalse(dry["privateKeysTouched"])
            self.assertFalse((proj / ".mcp.json").exists())

            (proj / ".mcp.json").write_text(
                json.dumps({"mcpServers": {"other": {"command": "python3"}}}) + "\n",
                encoding="utf-8",
            )
            (proj / ".codex").mkdir()
            (proj / ".codex" / "config.toml").write_text(
                'model = "o3"\n\n[mcp_servers.other]\nurl = "https://example.invalid/mcp"\n',
                encoding="utf-8",
            )

            first = run_install(
                target="all",
                mode="remote",
                project_dir=str(proj),
                home_dir=str(home),
                dry_run=False,
            )
            claude_act = next(a for a in first["actions"] if a["target"] == "claude" and a["kind"] == "mcp_config")
            self.assertEqual(claude_act["status"], "updated")
            self.assertTrue(claude_act["backupPath"] and Path(claude_act["backupPath"]).exists())

            merged = json.loads((proj / ".mcp.json").read_text(encoding="utf-8"))
            self.assertEqual(merged["mcpServers"]["other"], {"command": "python3"})
            self.assertEqual(merged["mcpServers"]["fiderail"]["type"], "http")

            second = run_install(
                target="all",
                mode="remote",
                project_dir=str(proj),
                home_dir=str(home),
                dry_run=False,
            )
            self.assertTrue(all(a["status"] == "unchanged" and a["backupPath"] is None for a in second["actions"]))

            # Switch codex to stdio and back to remote
            run_install(target="codex", mode="stdio", project_dir=str(proj), home_dir=str(home))
            self.assertIn("[mcp_servers.fiderail.env]", (proj / ".codex" / "config.toml").read_text(encoding="utf-8"))
            run_install(target="codex", mode="remote", project_dir=str(proj), home_dir=str(home))
            codex_remote = (proj / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertNotIn("[mcp_servers.fiderail.env]", codex_remote)
            self.assertIn("[mcp_servers.other]", codex_remote)

            # seller-init py + ts parity and syntax check
            py_res = run_seller_init(lang="py", project_dir=str(proj), chain="base")
            self.assertEqual(py_res["action"]["status"], "created")
            py_src = Path(py_res["action"]["path"]).read_text(encoding="utf-8")
            compile(py_src, str(py_res["action"]["path"]), "exec")
            with self.assertRaises(ValueError):
                Path(py_res["action"]["path"]).write_text(py_src + "\n# dirty\n", encoding="utf-8")
                run_seller_init(lang="py", project_dir=str(proj), chain="base")
            forced = run_seller_init(lang="py", project_dir=str(proj), chain="base", force=True)
            self.assertEqual(forced["action"]["status"], "updated")
            self.assertTrue(forced["action"]["backupPath"])

            # Mock /healthz + /mcp for `check` subcommand
            class CheckHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format: str, *args) -> None:  # noqa: A002
                    pass

                def do_GET(self) -> None:
                    if self.path == "/healthz":
                        body = json.dumps(
                            {
                                "status": "ok",
                                "version": fiderail.SDK_VERSION,
                                "priceUsdc": 0.001,
                                "storageMode": "sqlite+snapshot",
                                "stateRootSigning": {"enabled": True},
                                "indexer": {"base": {}, "solana": {}, "arbitrum": {}, "polygon": {}},
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(404)
                    self.end_headers()

                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    _ = self.rfile.read(length)
                    if self.path == "/mcp":
                        body = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "check_agent_trust"}]}}).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    self.send_response(404)
                    self.end_headers()

            srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), CheckHandler)
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                chk_out = io.StringIO()
                with redirect_stdout(chk_out):
                    chk_code = cli_main(["check", "--api-url", f"http://127.0.0.1:{port}", "--json"])
                self.assertEqual(chk_code, 0)
                chk_json = json.loads(chk_out.getvalue())
                self.assertTrue(chk_json["ok"])
                self.assertEqual(chk_json["mcpToolCount"], 1)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_12_preflight_warns_on_active_canary_delivery_failing(self) -> None:
        failing_payee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"

        class FailingCanaryHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                if self.path.startswith("/v1/trust/base/"):
                    body = json.dumps(
                        {
                            "found": True,
                            "chain": "base",
                            "address": failing_payee,
                            "creditScore": 85,
                            "confidence": 0.9,
                            "confidenceLevel": "HIGH",
                            "tier": "HIGH_TRUST",
                            "riskFlags": [],
                            "deliveryVerificationLevel": "L1_LIVENESS_PROBE",
                            "canarySummary": {
                                "status": "FAILING",
                                "deliveryVerificationLevel": "L1_LIVENESS_PROBE",
                                "probes7dTotal": 2,
                                "probes7dOk": 0,
                                "fulfillmentRate7d": 0.0,
                                "probes30dTotal": 2,
                                "probes30dOk": 0,
                                "fulfillmentRate30d": 0.0,
                                "consecutiveFailures": 2,
                                "consecutiveFailureAlert": True,
                            },
                        }
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FailingCanaryHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        client = FideRailClient(f"http://127.0.0.1:{port}", cache_ttl_ms=0)
        try:
            res = client.preflight_guard(
                chain="base",
                counterparty=failing_payee,
                amount_usdc=0.01,
            )
            self.assertEqual(res["decision"], "WARN")
            self.assertIn("ACTIVE_CANARY_DELIVERY_FAILING", res["reasons"])
        finally:
            client.close()
            srv.shutdown()
            srv.server_close()

    def test_13_payto_drift_and_cross_region_hard_block(self) -> None:
        unknown_payee = "0x9999888877776666555544443333222211110000"
        good_payee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"
        seen_resource_urls: List[Optional[str]] = []
        paid_hits = {"count": 0}
        usdc_base = CHAIN_SPECS["base"]["assets"][0]["contract"]

        class DriftHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                if parsed.path.startswith("/v1/trust/base/"):
                    r_url = qs.get("resourceUrl", [None])[0]
                    seen_resource_urls.append(r_url)
                    if parsed.path.endswith(unknown_payee):
                        is_split = bool(r_url and "/split" in r_url)
                        flag = "CROSS_REGION_PAYTO_MISMATCH" if is_split else "PAYTO_DRIFT_DETECTED"
                        status = "CROSS_REGION_MISMATCH" if is_split else "DRIFT_DETECTED"
                        payload = {
                            "found": False,
                            "chain": "base",
                            "address": unknown_payee,
                            "creditScore": None,
                            "tier": "UNVERIFIED",
                            "riskFlags": [],
                            "payToStability": {
                                "status": status,
                                "flags": [flag],
                                "trackedEndpoints": 1,
                                "stableEndpoints": 0,
                                "driftedEndpoints": 0 if is_split else 1,
                                "mismatchEndpoints": 1 if is_split else 0,
                                "affectedEndpoints": [r_url or ""],
                                "continuityVerified": False,
                            },
                        }
                    else:
                        is_bad = bool(r_url and "/hijacked" in r_url)
                        payload = {
                            "found": True,
                            "chain": "base",
                            "address": good_payee,
                            "creditScore": 94,
                            "confidence": 0.96,
                            "confidenceLevel": "HIGH",
                            "tier": "HIGH_TRUST",
                            "riskFlags": [],
                            "payToStability": {
                                "status": "DRIFT_DETECTED" if is_bad else "STABLE",
                                "flags": ["PAYTO_DRIFT_DETECTED"] if is_bad else [],
                                "trackedEndpoints": 2,
                                "stableEndpoints": 1,
                                "driftedEndpoints": 1 if is_bad else 0,
                                "mismatchEndpoints": 0,
                                "affectedEndpoints": [],
                                "continuityVerified": False,
                            },
                        }
                    body = json.dumps(payload).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if parsed.path in ("/paid", "/split"):
                    if self.headers.get("X-PAYMENT") or self.headers.get("PAYMENT-SIGNATURE"):
                        paid_hits["count"] += 1
                        self.send_response(200)
                        self.end_headers()
                        self.wfile.write(b"{}")
                        return
                    challenge = {
                        "x402Version": 2,
                        "accepts": [
                            {
                                "scheme": "exact",
                                "network": "eip155:8453",
                                "asset": usdc_base,
                                "payTo": unknown_payee,
                                "amount": "10000",
                            }
                        ],
                    }
                    b64 = base64.b64encode(json.dumps(challenge).encode("utf-8")).decode("ascii")
                    self.send_response(402)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("PAYMENT-REQUIRED", b64)
                    self.end_headers()
                    self.wfile.write(json.dumps(challenge).encode("utf-8"))
                    return

                self.send_response(404)
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DriftHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        clamped = fiderail.clamp_policy({"blockPayToDrift": True}, {"blockPayToDrift": False})
        self.assertIs(clamped["blockPayToDrift"], True)

        client = FideRailClient(f"http://127.0.0.1:{port}", cache_ttl_ms=60000)
        try:
            clean = client.get_trust(
                "base",
                good_payee,
                resource_url="https://Svc.Example/healthy/?secret=abc#frag",
            )
            self.assertEqual(clean["payToStability"]["status"], "STABLE")
            self.assertEqual(seen_resource_urls[0], "https://svc.example/healthy")
            bare_cached = client.trust_cache.get_cached_trust("base", good_payee)
            self.assertEqual(bare_cached["payToStability"]["status"], "STABLE")

            drifted = client.get_trust(
                "base",
                good_payee,
                resource_url="https://Svc.Example/hijacked/?secret=xyz",
            )
            self.assertEqual(drifted["payToStability"]["status"], "DRIFT_DETECTED")
            self.assertEqual(
                client.trust_cache.get_cached_trust("base", good_payee)["payToStability"]["status"],
                "STABLE",
            )

            pf_drift = client.preflight_guard(
                chain="base",
                counterparty=unknown_payee,
                amount_usdc=0.01,
                resource_url="https://svc.example/paid?secret=1",
            )
            self.assertEqual(pf_drift["decision"], "BLOCK")
            self.assertIn("PAYTO_DRIFT_DETECTED", pf_drift["reasons"])

            pf_cross = client.preflight_guard(
                chain="base",
                counterparty=unknown_payee,
                amount_usdc=0.01,
                resource_url="https://svc.example/split?secret=2",
            )
            self.assertEqual(pf_cross["decision"], "BLOCK")
            self.assertIn("CROSS_REGION_PAYTO_MISMATCH", pf_cross["reasons"])

            req_res = client.guarded_x402_request(
                f"http://127.0.0.1:{port}/split?secret=3",
                signer=lambda q, g: "should-not-sign",
            )
            self.assertTrue(req_res["blocked"])
            self.assertEqual(req_res["decision"], "BLOCK")
            self.assertIn("CROSS_REGION_PAYTO_MISMATCH", req_res["reason"])
            self.assertEqual(paid_hits["count"], 0)
        finally:
            client.close()
            srv.shutdown()
            srv.server_close()

    def test_14_trusted_seeds_cache_isolation_and_hhi_exemption(self):
        merchant_b2b = "0xbbbb000000000000000000000000000000000001"
        drift_severe = "0xcccc000000000000000000000000000000000002"
        host_seed = "0xdddd000000000000000000000000000000000003"
        injected_seed = "0xeeee000000000000000000000000000000000004"

        host_pol = {"trustedSeeds": [host_seed], "minTrustScore": 60}
        blocked_injected = clamp_policy(host_pol, {"trustedSeeds": [injected_seed], "minTrustScore": 40})
        self.assertEqual(blocked_injected["trustedSeeds"], [])
        self.assertEqual(blocked_injected["minTrustScore"], 60)
        narrowed = clamp_policy(host_pol, {"trustedSeeds": [host_seed, injected_seed], "minTrustScore": 40})
        self.assertEqual(narrowed["trustedSeeds"], [host_seed])
        inherited = clamp_policy(host_pol, {"minTrustScore": 40})
        self.assertEqual(inherited["trustedSeeds"], [host_seed])

        seen_paths = []

        class SeedHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                seen_paths.append(self.path)
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                has_seed = host_seed in qs.get("trustedSeeds", [""])[0]
                addr = parsed.path.rsplit("/", 1)[-1].lower()
                if addr == drift_severe:
                    payload = {
                        "found": True,
                        "chain": "base",
                        "address": drift_severe,
                        "creditScore": 30,
                        "confidence": 0.8,
                        "confidenceLevel": "HIGH",
                        "riskLevel": "HIGH",
                        "tier": "LOW_HISTORY",
                        "channels": ["base_x402_permit2"],
                        "metrics": {"hhi": 0.85},
                        "riskFlags": ["BEHAVIOR_DRIFT", "SINGLE_PAYER_CONCENTRATED"],
                        "personalizedTrust": {
                            "seedCount": 1,
                            "validSeeds": [host_seed],
                            "sharedPayersCount": 1,
                            "sharedLogicalPayersCount": 1,
                            "sharedSeedSpendUsd": 5,
                            "sharedTargetSpendUsd": 10,
                            "seedOverlapRatio": 0.5,
                            "personalizedScore": 80,
                            "personalizedTier": "HIGH_TRUST",
                            "hhiExemptionApplied": True,
                            "reason": "B2B_SEED_ANCHORED_HHI_EXEMPTION",
                        } if has_seed else None,
                    }
                else:
                    payload = {
                        "found": True,
                        "chain": "base",
                        "address": merchant_b2b,
                        "creditScore": 28,
                        "confidence": 0.8,
                        "confidenceLevel": "HIGH",
                        "riskLevel": "HIGH",
                        "tier": "FLAGGED_CONCENTRATED",
                        "channels": ["base_x402_permit2"],
                        "metrics": {"hhi": 0.82},
                        "riskFlags": ["SINGLE_PAYER_CONCENTRATED"],
                        "personalizedTrust": {
                            "seedCount": 1,
                            "validSeeds": [host_seed],
                            "sharedPayersCount": 2,
                            "sharedLogicalPayersCount": 2,
                            "sharedSeedSpendUsd": 10,
                            "sharedTargetSpendUsd": 25,
                            "seedOverlapRatio": 1.0,
                            "personalizedScore": 78,
                            "personalizedTier": "HIGH_TRUST",
                            "hhiExemptionApplied": True,
                            "reason": "B2B_SEED_ANCHORED_HHI_EXEMPTION",
                        } if has_seed else None,
                    }
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SeedHandler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        client = FideRailClient(api_base_url=f"http://127.0.0.1:{srv.server_address[1]}")
        try:
            pf_seeded = client.preflight_guard(
                chain="base",
                counterparty=merchant_b2b,
                amount_usdc=1.0,
                trusted_seeds=[host_seed],
            )
            self.assertEqual(pf_seeded["decision"], "ALLOW")
            self.assertTrue(any(r.startswith("PERSONALIZED_SEED_TRUST_HHI_EXEMPT") for r in pf_seeded["reasons"]))
            self.assertIsNone(client.trust_cache.get_cached_trust("base", merchant_b2b))

            pf_bare = client.preflight_guard(
                chain="base",
                counterparty=merchant_b2b,
                amount_usdc=1.0,
            )
            self.assertEqual(pf_bare["decision"], "BLOCK")
            self.assertEqual(len(seen_paths), 2)

            pf_severe_drift = client.preflight_guard(
                chain="base",
                counterparty=drift_severe,
                amount_usdc=0.95,
                trusted_seeds=[host_seed],
            )
            self.assertEqual(pf_severe_drift["decision"], "BLOCK")
        finally:
            client.close()
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
