"""Unit and end-to-end tests for the zero-dependency FideRail Python SDK."""

from __future__ import annotations

import base64
import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

SDK_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = SDK_ROOT.parents[1]
if str(SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(SDK_ROOT))

import fiderail  # noqa: E402
from fiderail import (  # noqa: E402
    CHAIN_SPECS,
    FideRailClient,
    SqliteSpendLedger,
    clamp_policy,
    compute_quote_digest,
    create_salted_receipt_v2,
    scan_outbound_secrets,
    sha256_hex,
    validate_mandate_chain,
    verify_salted_receipt_v2,
)
from fiderail.policy import serialize_body  # noqa: E402


class FideRailPythonSdkTests(unittest.TestCase):
    def test_ssot_manifest_parity(self) -> None:
        manifest_path = REPO_ROOT / "spec" / "fiderail.manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertEqual(fiderail.__version__, manifest["project"]["currentRelease"])
        self.assertEqual(len(CHAIN_SPECS), manifest["networkBoundary"]["maxChains"])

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


if __name__ == "__main__":
    unittest.main()
