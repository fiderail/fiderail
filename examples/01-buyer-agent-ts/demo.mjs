#!/usr/bin/env node
/**
 * FideRail v2.4.4 Demo 01 — Non-Custodial TypeScript/Node Buyer Agent
 *
 * End-to-end demonstration using ONLY public Open-Core packages (zero private keys or cloud DB needed):
 *   1. Offline Ed25519 root mandate issuance -> strictly narrowed sub-agent delegation
 *   2. Outbound secret leak prevention ("Agents Have a Mouth")
 *   3. Blocking a circular wash-loop counterparty
 *   4. Compliant $0.05 USDC x402 payment via RemoteTrustClient + concurrent SQLite WAL ledger
 *   5. Salted fiderail-sar-v2 receipt verification, automatic L2 telemetry, and mandate auto-revocation
 */

import http from "node:http";
import { getPrimaryAssetContract, normalizeChainAddress } from "@fiderail/spec";
import { verifySaltedDeliveryReceiptV2 } from "@fiderail/zk-types";
import { createRemoteTrustClient } from "@fiderail/core";
import {
  createSqliteSpendLedger,
  delegateChildMandate,
  generateMandateKeypair,
  guardedX402Fetch,
  issueRootMandate,
} from "@fiderail/guard";

const HONEST_PAYEE = "0x111111111111111111111111111111111111a001";
const LOOP_ATTACKER = "0x222222222222222222222222222222222222b002";

async function main() {
  let telemetryCount = 0;

  // Lightweight local mock FideRail Cloud API (replaces live https://api.fiderail.com offline)
  const mockCloudServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && reqUrl.pathname.startsWith("/v1/trust/base/")) {
      const address = normalizeChainAddress("base", reqUrl.pathname.split("/").pop() || "");
      if (address === HONEST_PAYEE) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            chain: "base",
            address: HONEST_PAYEE,
            creditScore: 88,
            confidence: 0.91,
            confidenceLevel: "HIGH",
            riskLevel: "LOW",
            tier: "HIGH_TRUST",
            channels: ["base_x402_permit2"],
            metrics: {
              txCount: 24,
              totalUsdc: 21.6,
              uniquePayers: 12,
              medianTicketUsdc: 0.9,
              hhi: 0.09,
              top1PayerShare: 0.14,
              activeSpanHours: 240,
              activeUtcDays: 10,
            },
            dataCoverage: null,
            associatedCredit: null,
            riskFlags: [],
            bazaarListed: false,
            serviceSummary: null,
            livenessSummary: null,
            services: [],
            summary: "Verified organic multi-day payee",
          })
        );
        return;
      }
      if (address === LOOP_ATTACKER) {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: true,
            chain: "base",
            address: LOOP_ATTACKER,
            creditScore: 10,
            confidence: 0.25,
            confidenceLevel: "LOW",
            riskLevel: "CRITICAL",
            tier: "FLAGGED_LOOP",
            channels: ["base_x402_permit2"],
            metrics: {
              txCount: 3,
              totalUsdc: 15,
              uniquePayers: 1,
              medianTicketUsdc: 5,
              hhi: 1,
              top1PayerShare: 1,
              activeSpanHours: 1,
              activeUtcDays: 1,
            },
            dataCoverage: null,
            associatedCredit: null,
            riskFlags: ["RECIPROCAL_LOOP"],
            bazaarListed: false,
            serviceSummary: null,
            livenessSummary: null,
            services: [],
            summary: "Flagged circular wash-trading loop",
          })
        );
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ found: false, chain: "base", address, tier: "UNVERIFIED" }));
      return;
    }

    if (req.method === "POST" && reqUrl.pathname === "/v1/telemetry/delivery") {
      telemetryCount += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, persisted: true, countedInPublicRate: true }));
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
  await new Promise((r) => mockCloudServer.listen(0, "127.0.0.1", r));
  const apiUrl = `http://127.0.0.1:${mockCloudServer.address().port}`;

  // Mock x402 APIs (one honest, one run by the wash-loop attacker)
  const sellerServer = http.createServer((req, res) => {
    const isAttacker = req.url?.startsWith("/sybil");
    const payTo = isAttacker ? LOOP_ATTACKER : HONEST_PAYEE;
    if (req.headers["x-payment"] === "demo-local-wallet-proof") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, signal: "alpha-report-2026" }));
      return;
    }
    const challenge = {
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          asset: getPrimaryAssetContract("base"),
          payTo,
          amount: "50000", // $0.05 USDC
        },
      ],
    };
    const encoded = Buffer.from(JSON.stringify(challenge)).toString("base64");
    res.writeHead(402, { "Content-Type": "application/json", "PAYMENT-REQUIRED": encoded });
    res.end(JSON.stringify(challenge));
  });
  await new Promise((r) => sellerServer.listen(0, "127.0.0.1", r));
  const sellerBase = `http://127.0.0.1:${sellerServer.address().port}`;

  const edgeLedger = createSqliteSpendLedger(":memory:");
  const remoteClient = createRemoteTrustClient({
    apiBaseUrl: apiUrl,
    externalCache: edgeLedger,
    onOutage: "fail-closed",
  });

  try {
    console.log("=== FideRail Demo 01: Non-Custodial TypeScript Buyer Agent ===");

    // 1. Offline Ed25519 root mandate -> narrowed sub-agent mandate
    const humanKey = generateMandateKeypair();
    const orchestratorKey = generateMandateKeypair();
    const workerKey = generateMandateKeypair();
    const rootMandate = issueRootMandate({
      issuerPrivateKeyPem: humanKey.privateKeyPem,
      subjectIdentity: orchestratorKey.identity,
      mode: "BOUNDED",
      ttlSec: 3600,
      constraints: {
        maxSingleTxUsd: 1.0,
        maxTotalUsd: 5.0,
        allowedChains: ["base"],
        allowedAssets: ["USDC"],
        allowedDomains: ["127.0.0.1"],
        minTrustScore: 60,
        blockLoops: true,
      },
    });
    const subMandate = delegateChildMandate({
      parentMandate: rootMandate,
      parentPrivateKeyPem: orchestratorKey.privateKeyPem,
      childSubjectIdentity: workerKey.identity,
      mode: "SPECIFIED",
      ttlSec: 300,
      constraints: {
        maxSingleTxUsd: 0.1,
        maxTotalUsd: 0.2,
        allowedChains: ["base"],
        allowedAssets: ["USDC"],
        allowedDomains: ["127.0.0.1"],
        minTrustScore: 70,
        blockLoops: true,
      },
    });
    console.log(`[1] Issued signed mandate chain: ${rootMandate.mandateId} -> ${subMandate.mandateId}`);

    // 2. Outbound secret leak blocked before any network call
    const secretBlocked = await guardedX402Fetch({
      url: `${sellerBase}/paid`,
      method: "POST",
      body: { apiKey: "sk-proj-abcdefghijklmnopqrstuvwxyz123456" },
      engine: remoteClient,
      ledger: edgeLedger,
    });
    console.log(`[2] Secret exfiltration guard -> decision=${secretBlocked.decision} reason=${secretBlocked.reason}`);
    if (!secretBlocked.blocked) throw new Error("Expected secret leak to be blocked");

    // 3. Wash-loop attacker blocked before signing
    const sybilBlocked = await guardedX402Fetch({
      url: `${sellerBase}/sybil`,
      engine: remoteClient,
      ledger: edgeLedger,
      mandateChain: [rootMandate, subMandate],
      signer: async () => "demo-local-wallet-proof",
    });
    console.log(`[3] Wash-loop attacker -> decision=${sybilBlocked.decision} reason=${sybilBlocked.reason}`);
    if (!sybilBlocked.blocked) throw new Error("Expected wash-loop payee to be blocked");

    // 4. Compliant $0.05 USDC payment succeeds + L2 SAR v2 + auto-revoke mandate
    const paid = await guardedX402Fetch({
      url: `${sellerBase}/paid`,
      engine: remoteClient,
      ledger: edgeLedger,
      mandateChain: [rootMandate, subMandate],
      autoRevokeMandateOnCompletion: true,
      taskId: "demo-ts-task-1",
      signer: async () => "demo-local-wallet-proof",
    });
    const sarValid = verifySaltedDeliveryReceiptV2(paid.deliveryReceiptV2).valid;
    console.log(
      `[4] Compliant payment -> paid=${paid.paid} delivered=${paid.delivered} sarV2Valid=${sarValid} telemetry=${telemetryCount} autoRevoked=${paid.mandateRevokedOnCompletion}`
    );
    if (!paid.paid || !paid.delivered || !sarValid || telemetryCount < 1 || !paid.mandateRevokedOnCompletion) {
      throw new Error("Expected compliant payment to succeed and auto-revoke mandate");
    }

    // 5. Reusing revoked sub-mandate is immediately rejected offline
    const reuseBlocked = await guardedX402Fetch({
      url: `${sellerBase}/paid?retry=2`,
      engine: remoteClient,
      ledger: edgeLedger,
      mandateChain: [rootMandate, subMandate],
      signer: async () => "demo-local-wallet-proof",
    });
    console.log(`[5] Revoked mandate reuse -> decision=${reuseBlocked.decision} reason=${reuseBlocked.reason}`);
    if (!reuseBlocked.blocked) throw new Error("Expected revoked mandate reuse to be blocked");

    console.log("Demo 01 PASSED cleanly.");
  } finally {
    edgeLedger.close();
    await remoteClient.close();
    await new Promise((r) => sellerServer.close(r));
    await new Promise((r) => mockCloudServer.close(r));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
