#!/usr/bin/env node
/**
 * FideRail v2.4.0 Demo 03 — x402 Seller API with x402#2299 Trust-Provider Hook
 *
 * Demonstrates using ONLY public Open-Core packages:
 *   1. Compliant HTTP 402 resource server (compact < 8KB PAYMENT-REQUIRED header check)
 *   2. `createTrustProviderHook` (`x402#2299` `onBeforeSettle`) via `RemoteTrustClient`
 *      allowing an honest buyer and rejecting a reciprocal wash-loop attacker prior to settlement.
 */

import http from "node:http";
import { getPrimaryAssetContract, normalizeChainAddress } from "@fiderail/spec";
import { createRemoteTrustClient } from "@fiderail/core";
import { createTrustProviderHook } from "@fiderail/seller";

const SELLER_PAYTO = "0x333333333333333333333333333333333333c001";
const HONEST_BUYER = "0x444444444444444444444444444444444444d001";
const LOOP_BUYER = "0x555555555555555555555555555555555555e001";

async function main() {
  const mockCloudServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && reqUrl.pathname.startsWith("/v1/trust/base/")) {
      const address = normalizeChainAddress("base", reqUrl.pathname.split("/").pop() || "");
      if (address === HONEST_BUYER) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            chain: "base",
            address: HONEST_BUYER,
            creditScore: 86,
            confidence: 0.89,
            confidenceLevel: "HIGH",
            riskLevel: "LOW",
            tier: "HIGH_TRUST",
            channels: ["base_x402_permit2"],
            metrics: null,
            dataCoverage: null,
            associatedCredit: null,
            riskFlags: [],
            bazaarListed: false,
            serviceSummary: null,
            livenessSummary: null,
            services: [],
            summary: "Honest multi-day buyer",
          })
        );
        return;
      }
      if (address === LOOP_BUYER) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            chain: "base",
            address: LOOP_BUYER,
            creditScore: 10,
            confidence: 0.25,
            confidenceLevel: "LOW",
            riskLevel: "CRITICAL",
            tier: "FLAGGED_LOOP",
            channels: ["base_x402_permit2"],
            metrics: null,
            dataCoverage: null,
            associatedCredit: null,
            riskFlags: ["RECIPROCAL_LOOP"],
            bazaarListed: false,
            serviceSummary: null,
            livenessSummary: null,
            services: [],
            summary: "Flagged wash-loop attacker",
          })
        );
        return;
      }
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ found: false, tier: "UNVERIFIED" }));
  });
  await new Promise((r) => mockCloudServer.listen(0, "127.0.0.1", r));
  const cloudUrl = `http://127.0.0.1:${mockCloudServer.address().port}`;

  const engine = createRemoteTrustClient({ apiBaseUrl: cloudUrl, onOutage: "fail-closed" });
  const sellerGuard = createTrustProviderHook({
    engine,
    minTrustScore: 40,
    blockLoops: true,
    allowUnknown: true,
    allowUnknownMaxUsdc: 0.05,
  });

  const server = http.createServer(async (req, res) => {
    const challenge = {
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          asset: getPrimaryAssetContract("base"),
          payTo: SELLER_PAYTO,
          amount: "50000",
        },
      ],
    };
    const encoded = Buffer.from(JSON.stringify(challenge)).toString("base64");

    const payerHeader = req.headers["x-demo-payer"];
    if (!payerHeader) {
      res.writeHead(402, {
        "Content-Type": "application/json",
        "PAYMENT-REQUIRED": encoded,
      });
      res.end(JSON.stringify(challenge));
      return;
    }

    const screening = await sellerGuard.onBeforeSettle({
      network: "eip155:8453",
      payer: String(payerHeader),
      amountUsdc: 0.05,
    });
    if (screening.decision === "REJECT") {
      res.writeHead(403, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Rejected by FideRail x402#2299 guard", screening }));
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: true, delivered: "oracle-response", screening }));
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const endpointUrl = `http://127.0.0.1:${server.address().port}/v1/oracle`;

  try {
    console.log("=== FideRail Demo 03: x402 Seller API & x402#2299 Trust-Provider Hook ===");

    // 1. Verify compact HTTP 402 header byte size (< 8 KB aiohttp / < 16 KB Node safe)
    const probeRes = await fetch(endpointUrl);
    const prHeader = probeRes.headers.get("payment-required") || "";
    const headerBytes = Buffer.byteLength(prHeader, "utf8");
    const aiohttpSafe = headerBytes < 8192;
    console.log(
      `[1] Seller 402 Challenge -> HTTP ${probeRes.status} headerBytes=${headerBytes}B aiohttpSafe=${aiohttpSafe}`
    );
    if (probeRes.status !== 402 || !aiohttpSafe) {
      throw new Error("Expected HTTP 402 with aiohttp-safe PAYMENT-REQUIRED header");
    }

    // 2. Honest buyer passes onBeforeSettle -> HTTP 200
    const honestRes = await fetch(endpointUrl, { headers: { "x-demo-payer": HONEST_BUYER } });
    const honestJson = await honestRes.json();
    console.log(`[2] Honest multi-day buyer -> HTTP ${honestRes.status} decision=${honestJson.screening.decision}`);
    if (honestRes.status !== 200 || honestJson.screening.decision !== "ALLOW") {
      throw new Error("Expected honest buyer to be ALLOWED");
    }

    // 3. Wash-loop attacker rejected before settlement -> HTTP 403
    const loopRes = await fetch(endpointUrl, { headers: { "x-demo-payer": LOOP_BUYER } });
    const loopJson = await loopRes.json();
    console.log(`[3] Wash-loop attacker -> HTTP ${loopRes.status} decision=${loopJson.screening.decision}`);
    if (loopRes.status !== 403 || loopJson.screening.decision !== "REJECT") {
      throw new Error("Expected wash-loop buyer to be REJECTED");
    }

    console.log("Demo 03 PASSED cleanly.");
  } finally {
    await engine.close();
    await new Promise((r) => server.close(r));
    await new Promise((r) => mockCloudServer.close(r));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
