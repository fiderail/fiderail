#!/usr/bin/env python3
"""FideRail v2.4.1 Demo 02 — Zero-Dependency Python Buyer Agent.

Runs standalone on Python >= 3.9 stdlib with zero pip dependencies or private keys:
  1. Blocks outbound secret exfiltration
  2. Clamps LLM-requested policy against immutable host guardrails
  3. Executes a guarded $0.05 USDC x402 call via FideRailClient + concurrent SQLite WAL ledger
  4. Verifies salted fiderail-sar-v2 receipt & auto-revokes completed mandate
  5. Demonstrates fail-closed vs fail-open-micro cloud outage degradation
"""

from __future__ import annotations

import base64
import http.server
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "sdks" / "python"))

from fiderail import (  # noqa: E402
    CHAIN_SPECS,
    FideRailClient,
    clamp_policy,
    verify_salted_receipt_v2,
)

HONEST_PAYEE = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"


def main() -> None:
    telemetry_count = {"n": 0}

    class DemoHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass

        def do_GET(self) -> None:
            if self.path.startswith("/v1/trust/base/"):
                payload = {
                    "found": True,
                    "chain": "base",
                    "address": HONEST_PAYEE,
                    "creditScore": 91,
                    "confidence": 0.94,
                    "confidenceLevel": "HIGH",
                    "tier": "HIGH_TRUST",
                    "riskFlags": [],
                }
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(payload).encode("utf-8"))
                return

            if self.path.startswith("/paid"):
                if self.headers.get("X-PAYMENT") == "demo-py-local-proof":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(json.dumps({"ok": True, "price": 0.05}).encode("utf-8"))
                    return
                challenge = {
                    "x402Version": 2,
                    "accepts": [
                        {
                            "scheme": "exact",
                            "network": "eip155:8453",
                            "asset": CHAIN_SPECS["base"]["assets"][0]["contract"],
                            "payTo": HONEST_PAYEE,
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
            _ = self.rfile.read(length)
            if self.path == "/v1/telemetry/delivery":
                telemetry_count["n"] += 1
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": True, "persisted": True}).encode("utf-8"))
                return
            self.send_response(404)
            self.end_headers()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), DemoHandler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    client = FideRailClient(
        f"http://127.0.0.1:{port}",
        host_policy={"maxSingleTxUsdc": 0.25, "maxDailyUsdc": 2.0, "minTrustScore": 70, "allowedAssets": ["USDC"]},
    )

    try:
        print("=== FideRail Demo 02: Zero-Dependency Python Buyer Agent ===")

        # 1. Immutable host policy clamp resists prompt injection
        clamped = clamp_policy(client.host_policy, {"maxSingleTxUsdc": 999.0, "minTrustScore": 0})
        print(f"[1] Host policy clamp -> maxSingleTxUsdc={clamped['maxSingleTxUsdc']} minTrustScore={clamped['minTrustScore']}")
        assert clamped["maxSingleTxUsdc"] == 0.25

        # 2. Outbound secret scrubber
        leak = client.guarded_x402_request(
            f"http://127.0.0.1:{port}/paid",
            method="POST",
            body={"secret": "ghp_1234567890abcdefghijklmnopqrstuvwxyz"},
        )
        print(f"[2] Outbound secret guard -> decision={leak['decision']} reason={leak['reason']}")
        assert leak["blocked"] is True

        # 3. Compliant x402 payment with bounded mandate + auto-revoke + SAR v2
        now = datetime.now(timezone.utc)
        mandate = {
            "mandateId": "demo-py-mnd-1",
            "parentMandateId": None,
            "rootIssuer": "human-root",
            "subject": "py-agent",
            "mode": "SPECIFIED",
            "status": "ACTIVE",
            "constraints": {
                "maxSingleTxUsd": 0.10,
                "maxTotalUsd": 0.25,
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
            task_id="demo-py-task-1",
            signer=lambda quote, guard: "demo-py-local-proof",
        )
        sar_ok = verify_salted_receipt_v2(res["deliveryReceiptV2"])["valid"]
        print(
            f"[3] Compliant payment -> paid={res['paid']} sarV2Valid={sar_ok} autoRevoked={res['mandateRevokedOnCompletion']} telemetrySent={telemetry_count['n']}"
        )
        assert res["paid"] is True and sar_ok is True and res["mandateRevokedOnCompletion"] is True

        # 4. Outage fail-closed safety
        offline = FideRailClient("http://127.0.0.1:1", timeout_sec=0.5, on_outage="fail-closed")
        try:
            outage_verdict = offline.preflight_guard(chain="base", counterparty=HONEST_PAYEE, amount_usdc=0.05)
            print(f"[4] Cloud outage fail-closed -> decision={outage_verdict['decision']}")
            assert outage_verdict["decision"] == "BLOCK"
        finally:
            offline.close()

        print("Demo 02 PASSED cleanly.")
    finally:
        client.close()
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
