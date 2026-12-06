import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { FIDERAIL_MANIFEST, getPrimaryAssetContract, isValidAddress } from "@fiderail/spec";
import {
  buildMerkleInclusionProof,
  computeMerkleRoot,
  createSaltedDeliveryReceiptV2,
  hashMerkleLeaf,
  verifyMerkleInclusionProof,
  verifySaltedDeliveryReceiptV2,
} from "@fiderail/zk-types";
import {
  clampPolicy,
  createRemoteTrustClient,
  hashTrustProfileLeaf,
  scanOutboundSecrets,
} from "@fiderail/core";
import {
  createSqliteSpendLedger,
  delegateChildMandate,
  generateMandateKeypair,
  guardedX402Fetch,
  guardPaymentIntent,
  issueRootMandate,
  verifySignedMandateChain,
} from "@fiderail/guard";
import { createFideRailSellerGuard, createTrustProviderHook } from "@fiderail/seller";
import { createMcpToolHandler } from "@fiderail/mcp";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");

test("Edge guardrails, offline Merkle verification, mandates, seller hook, and stdio MCP work standalone", async () => {
  assert.equal(isValidAddress("base", "0x7284d41b5b852f2bd4c99bdf95043d84452d299c"), true);
  assert.equal(scanOutboundSecrets({ body: { key: "sk-proj-abcdefghijklmnopqrstuvwxyz123456" } }).safe, false);

  const clamped = clampPolicy(
    { maxSingleTxUsdc: 0.25, maxDailyUsdc: 2.0, minTrustScore: 60 },
    { maxSingleTxUsdc: 50, maxDailyUsdc: 100, minTrustScore: 0 }
  );
  assert.equal(clamped.maxSingleTxUsdc, 0.25);
  assert.equal(clamped.maxDailyUsdc, 2.0);
  assert.equal(clamped.minTrustScore, 60);

  // Offline Merkle proof verification
  const profiles = [
    {
      chain: "base",
      address: "0x111111111111111111111111111111111111a001",
      creditScore: 88,
      confidence: 0.91,
      tier: "HIGH_TRUST",
      riskFlags: [],
    },
    {
      chain: "base",
      address: "0x222222222222222222222222222222222222b002",
      creditScore: 10,
      confidence: 0.25,
      tier: "FLAGGED_LOOP",
      riskFlags: ["RECIPROCAL_LOOP"],
    },
  ];
  const leaves = profiles.map((p) => hashTrustProfileLeaf(p));
  const root = computeMerkleRoot(leaves);
  const proof = buildMerkleInclusionProof(leaves, 0);
  assert.ok(proof);
  assert.equal(proof.merkleRoot, root);
  assert.equal(proof.leafHash, hashMerkleLeaf(leaves[0]));
  assert.equal(verifyMerkleInclusionProof(proof), true);

  // Attenuated Ed25519 mandate chain
  const rootKp = generateMandateKeypair();
  const childKp = generateMandateKeypair();
  const rootMandate = issueRootMandate({
    issuerPrivateKeyPem: rootKp.privateKeyPem,
    subjectIdentity: childKp.identity,
    mode: "BOUNDED",
    ttlSec: 600,
    constraints: {
      maxSingleTxUsd: 1.0,
      maxTotalUsd: 5.0,
      allowedChains: ["base"],
      allowedAssets: ["USDC"],
      minTrustScore: 40,
      blockLoops: true,
    },
  });
  const subMandate = delegateChildMandate({
    parentMandate: rootMandate,
    parentPrivateKeyPem: childKp.privateKeyPem,
    childSubjectIdentity: generateMandateKeypair().identity,
    mode: "SPECIFIED",
    ttlSec: 300,
    constraints: {
      maxSingleTxUsd: 0.2,
      maxTotalUsd: 0.5,
      allowedChains: ["base"],
      allowedAssets: ["USDC"],
      minTrustScore: 60,
      blockLoops: true,
    },
  });
  assert.equal(
    verifySignedMandateChain([rootMandate, subMandate], {
      intentId: "intent_mandate_check_1",
      protocol: "x402",
      chain: "base",
      assetContract: getPrimaryAssetContract("base"),
      assetSymbol: "USDC",
      amountRaw: "50000",
      amountUsd: 0.05,
      payee: profiles[0].address,
    }).valid,
    true
  );

  // Mock FideRail Cloud + mock x402 seller
  const honestPayee = profiles[0].address;
  const mockCloud = http.createServer((req, res) => {
    const u = new URL(req.url || "/", "http://127.0.0.1");
    if (req.method === "GET" && u.pathname.startsWith("/v1/trust/base/")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          found: true,
          chain: "base",
          address: honestPayee,
          creditScore: 88,
          confidence: 0.91,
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
          summary: "Mock honest payee",
        })
      );
      return;
    }
    if (req.method === "POST" && u.pathname === "/v1/diagnose") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ grade: "A", healthy: true, livenessStatus: "LIVE_402" }));
      return;
    }
    if (req.method === "POST" && u.pathname === "/v1/telemetry/delivery") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, persisted: true }));
      return;
    }
    res.writeHead(404).end("{}");
  });
  const mockSeller = http.createServer((req, res) => {
    if (req.headers["x-payment"] === "proof-ok") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
      return;
    }
    const ch = {
      x402Version: 2,
      accepts: [
        {
          scheme: "exact",
          network: "eip155:8453",
          asset: getPrimaryAssetContract("base"),
          payTo: honestPayee,
          amount: "50000",
        },
      ],
    };
    res.writeHead(402, {
      "Content-Type": "application/json",
      "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(ch)).toString("base64"),
    });
    res.end(JSON.stringify(ch));
  });
  await new Promise((r) => mockCloud.listen(0, "127.0.0.1", r));
  await new Promise((r) => mockSeller.listen(0, "127.0.0.1", r));
  const cloudUrl = `http://127.0.0.1:${mockCloud.address().port}`;
  const sellerUrl = `http://127.0.0.1:${mockSeller.address().port}/paid`;

  const ledger = createSqliteSpendLedger(":memory:");
  const client = createRemoteTrustClient({ apiBaseUrl: cloudUrl, externalCache: ledger, onOutage: "fail-closed" });
  try {
    const paid = await guardedX402Fetch({
      url: sellerUrl,
      engine: client,
      ledger,
      mandateChain: [rootMandate, subMandate],
      autoRevokeMandateOnCompletion: true,
      signer: async () => "proof-ok",
    });
    assert.equal(paid.paid, true);
    assert.equal(paid.delivered, true);
    assert.equal(verifySaltedDeliveryReceiptV2(paid.deliveryReceiptV2).valid, true);

    const sellerHook = createTrustProviderHook({ engine: client, minTrustScore: 40 });
    const settleRes = await sellerHook.onBeforeSettle({ chain: "base", payer: honestPayee, amountUsdc: 0.05 });
    assert.equal(settleRes.decision, "ALLOW");

    // stdio MCP server
    const mcpResponses = [];
    const child = spawn(process.execPath, [path.join(ROOT_DIR, "apps/mcp/dist/server.js")], {
      stdio: ["pipe", "pipe", "pipe"],
      env: { ...process.env, FIDERAIL_API_URL: cloudUrl },
    });
    let buf = "";
    child.stdout.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const lines = buf.split("\n");
      buf = lines.pop() || "";
      for (const l of lines) if (l.trim()) mcpResponses.push(JSON.parse(l));
    });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }) + "\n");
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
    child.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "diagnose_x402_endpoint", arguments: { url: sellerUrl } },
      }) + "\n"
    );
    const deadline = Date.now() + 5000;
    while (mcpResponses.length < 3 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 25));
    }
    child.stdin.end();
    await new Promise((r) => child.once("exit", r));
    assert.equal(mcpResponses.length, 3);
    assert.equal(mcpResponses[0].result.serverInfo.version, FIDERAIL_MANIFEST.project.currentRelease);
    assert.equal(mcpResponses[1].result.tools.length, 6);
    const diagOut = JSON.parse(mcpResponses[2].result.content[0].text);
    assert.equal(diagOut.grade, "A");
  } finally {
    ledger.close();
    await client.close();
    await new Promise((r) => mockSeller.close(r));
    await new Promise((r) => mockCloud.close(r));
  }

  // Test receipt helper sanity
  const sar = createSaltedDeliveryReceiptV2({
    method: "GET",
    url: "https://example.com/paid",
    quoteDigest: "digest_sample_1234",
    chain: "base",
    assetSymbol: "USDC",
    assetContract: getPrimaryAssetContract("base"),
    payTo: honestPayee,
    amountRaw: "50000",
    amountUsd: 0.05,
    delivered: true,
    httpStatus: 200,
    responseBody: JSON.stringify({ ok: true }),
  });
  assert.equal(verifySaltedDeliveryReceiptV2(sar).valid, true);
});

test("createFideRailSellerGuard enforces strict fail-closed payment proof verification by default", async () => {
  const payTo = "0x333333333333333333333333333333333333c001";
  const failClosedGuard = createFideRailSellerGuard({ payToBase: payTo, priceUsdc: 0.01 });

  let verifierServer = null;
  let verifierPayload = { isValid: false };
  verifierServer = http.createServer((_req, res) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(verifierPayload));
  });
  await new Promise((r) => verifierServer.listen(0, "127.0.0.1", r));
  const verifierUrl = `http://127.0.0.1:${verifierServer.address().port}`;

  const facGuard = createFideRailSellerGuard({
    payToBase: payTo,
    priceUsdc: 0.01,
    facilitatorVerifyUrl: verifierUrl,
  });
  const devGuard = createFideRailSellerGuard({
    payToBase: payTo,
    priceUsdc: 0.01,
    allowUnverifiedProofForDev: true,
  });
  const customGuard = createFideRailSellerGuard({
    payToBase: payTo,
    priceUsdc: 0.01,
    verifyPayment: (proof) => proof === "ok-signature",
  });

  const sClosed = http.createServer((req, res) => void failClosedGuard.handleRequest(req, res));
  const sFac = http.createServer((req, res) => void facGuard.handleRequest(req, res));
  const sDev = http.createServer((req, res) => void devGuard.handleRequest(req, res));
  const sCustom = http.createServer((req, res) => void customGuard.handleRequest(req, res));

  await Promise.all([
    new Promise((r) => sClosed.listen(0, "127.0.0.1", r)),
    new Promise((r) => sFac.listen(0, "127.0.0.1", r)),
    new Promise((r) => sDev.listen(0, "127.0.0.1", r)),
    new Promise((r) => sCustom.listen(0, "127.0.0.1", r)),
  ]);

  try {
    // 1. Default fail-closed rejects arbitrary non-empty X-PAYMENT
    const r1 = await fetch(`http://127.0.0.1:${sClosed.address().port}/paid`, {
      headers: { "X-PAYMENT": "1" },
    });
    assert.equal(r1.status, 402);

    // 2. Empty object `{}` from facilitatorVerifyUrl must NOT fail open
    verifierPayload = {};
    const r2 = await fetch(`http://127.0.0.1:${sFac.address().port}/paid`, {
      headers: { "X-PAYMENT": "some-proof" },
    });
    assert.equal(r2.status, 402);

    verifierPayload = { isValid: true };
    const r3 = await fetch(`http://127.0.0.1:${sFac.address().port}/paid`, {
      headers: { "X-PAYMENT": "some-proof" },
    });
    assert.equal(r3.status, 200);

    // 3. Explicit dev flag and custom verifier allow expected proofs
    const r4 = await fetch(`http://127.0.0.1:${sDev.address().port}/paid`, {
      headers: { "X-PAYMENT": "dev-mock" },
    });
    assert.equal(r4.status, 200);

    const r5 = await fetch(`http://127.0.0.1:${sCustom.address().port}/paid`, {
      headers: { "X-PAYMENT": "wrong" },
    });
    assert.equal(r5.status, 402);
    const r6 = await fetch(`http://127.0.0.1:${sCustom.address().port}/paid`, {
      headers: { "X-PAYMENT": "ok-signature" },
    });
    assert.equal(r6.status, 200);
  } finally {
    await Promise.all([
      new Promise((r) => verifierServer.close(r)),
      new Promise((r) => sClosed.close(r)),
      new Promise((r) => sFac.close(r)),
      new Promise((r) => sDev.close(r)),
      new Promise((r) => sCustom.close(r)),
    ]);
  }
});

test("fiderail-mcp CLI supports --version, --help, and --check without hanging", async () => {
  const mcpBin = path.join(ROOT_DIR, "apps", "mcp", "dist", "server.js");

  const runCli = (args, extraEnv = {}) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [mcpBin, ...args], {
        env: { ...process.env, ...extraEnv },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error(`fiderail-mcp ${args.join(" ")} timed out`));
      }, 5000);
      child.once("exit", (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
    });

  const ver = await runCli(["--version"]);
  assert.equal(ver.code, 0);
  assert.equal(ver.stdout.trim(), `fiderail-mcp v${FIDERAIL_MANIFEST.project.currentRelease}`);

  const help = await runCli(["--help"]);
  assert.equal(help.code, 0);
  assert.ok(help.stdout.includes("--check"));
  assert.ok(help.stdout.includes("FIDERAIL_API_URL"));

  const mockCloud = http.createServer((req, res) => {
    if (req.url === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          status: "ok",
          version: FIDERAIL_MANIFEST.project.currentRelease,
          priceUsdc: FIDERAIL_MANIFEST.pricing.meteredOracleUsdc,
          stateRootSigning: { enabled: true },
          dataset: { indexedPayees: { total: 42 } },
        })
      );
      return;
    }
    if (req.url?.startsWith("/v1/agents")) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          count: 1,
          totalMatched: 42,
          agents: [
            {
              chain: "base",
              address: "0x7284d41b5b852f2bd4c99bdf95043d84452d299c",
              creditScore: 100,
              tier: "HIGH_TRUST",
            },
          ],
        })
      );
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
  await new Promise((r) => mockCloud.listen(0, "127.0.0.1", r));
  const mockUrl = `http://127.0.0.1:${mockCloud.address().port}`;
  try {
    const chk = await runCli(["--check"], { FIDERAIL_API_URL: mockUrl });
    assert.equal(chk.code, 0, chk.stderr);
    const parsed = JSON.parse(chk.stdout);
    assert.equal(parsed.ok, true);
    assert.equal(parsed.serverVersion, FIDERAIL_MANIFEST.project.currentRelease);
    assert.equal(parsed.priceUsdc, FIDERAIL_MANIFEST.pricing.meteredOracleUsdc);
    assert.equal(parsed.indexedPayeesTotal, 42);
    assert.equal(parsed.sampleAgent.tier, "HIGH_TRUST");
  } finally {
    await new Promise((r) => mockCloud.close(r));
  }
});

test("Async Promise-based ExternalTrustCache & SpendLedger enforce concurrent locks cleanly", async () => {
  const payee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c";
  const usdcBase = getPrimaryAssetContract("base");
  const sleepTick = () => new Promise((r) => setTimeout(r, 5));

  // Async ExternalTrustCache mock
  let trustFetches = 0;
  const cacheStore = new Map();
  const asyncExternalCache = {
    async getCachedTrust(chain, addr) {
      await sleepTick();
      return cacheStore.get(`${chain}:${addr.toLowerCase()}`) || null;
    },
    async setCachedTrust(chain, addr, profile) {
      await sleepTick();
      cacheStore.set(`${chain}:${addr.toLowerCase()}`, profile);
    },
  };

  // Mock cloud + paid server
  let paidDeliveries = 0;
  const srv = http.createServer((req, res) => {
    if (req.url?.startsWith("/v1/trust/base/")) {
      trustFetches += 1;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          found: true,
          chain: "base",
          address: payee,
          creditScore: 94,
          confidence: 0.96,
          confidenceLevel: "HIGH",
          riskLevel: "LOW",
          tier: "HIGH_TRUST",
          riskFlags: [],
        })
      );
      return;
    }
    if (req.url === "/v1/telemetry/delivery") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, persisted: true }));
      return;
    }
    if (req.url?.startsWith("/paid")) {
      if (req.headers["x-payment"] === "async-proof-ok") {
        paidDeliveries += 1;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, n: paidDeliveries }));
        return;
      }
      const challenge = {
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: usdcBase,
            payTo: payee,
            amount: "400000",
          },
        ],
      };
      res.writeHead(402, {
        "Content-Type": "application/json",
        "PAYMENT-REQUIRED": Buffer.from(JSON.stringify(challenge)).toString("base64"),
      });
      res.end(JSON.stringify(challenge));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const baseUrl = `http://127.0.0.1:${srv.address().port}`;

  // Async Promise-backed SpendLedger with serialized reservation state
  const buildAsyncLedger = () => {
    let spent = 0;
    let seq = 0;
    const reserved = new Map();
    const proofs = new Map();
    const mandateSpend = new Map();
    const revoked = new Set();
    let lock = Promise.resolve();
    const synchronized = (fn) => {
      const p = lock.then(fn, fn);
      lock = p.then(
        () => undefined,
        () => undefined
      );
      return p;
    };

    return {
      async getSpentTodayUsdc() {
        await sleepTick();
        return Number(spent.toFixed(6));
      },
      async getPendingReservedTodayUsdc() {
        await sleepTick();
        let sum = 0;
        for (const v of reserved.values()) sum += v;
        return Number(sum.toFixed(6));
      },
      async getEffectiveSpentTodayUsdc() {
        await sleepTick();
        let sum = spent;
        for (const v of reserved.values()) sum += v;
        return Number(sum.toFixed(6));
      },
      async getTxCountToday() {
        return 0;
      },
      async recordSpend(amt) {
        return synchronized(async () => {
          spent += amt;
          return Number(spent.toFixed(6));
        });
      },
      async reserveBudget(amt, cap) {
        return synchronized(async () => {
          await sleepTick();
          let pending = 0;
          for (const v of reserved.values()) pending += v;
          if (spent + pending + amt > cap + 1e-9) {
            return { ok: false, reservationId: null, effectiveSpentUsdc: Number((spent + pending).toFixed(6)) };
          }
          seq += 1;
          const id = `ares_${seq}`;
          reserved.set(id, amt);
          return {
            ok: true,
            reservationId: id,
            effectiveSpentUsdc: Number((spent + pending + amt).toFixed(6)),
          };
        });
      },
      async commitReservation(id) {
        return synchronized(async () => {
          await sleepTick();
          const amt = reserved.get(id) || 0;
          reserved.delete(id);
          spent += amt;
          return Number(spent.toFixed(6));
        });
      },
      async releaseReservation(id) {
        return synchronized(async () => {
          if (!id) return false;
          return reserved.delete(id);
        });
      },
      async recordRecoverableProof(fp, opts) {
        proofs.set(fp, { ...opts, expiresAtMs: Date.now() + 60000 });
      },
      async getRecoverableProof(fp) {
        return proofs.get(fp) || null;
      },
      async clearRecoverableProof(fp) {
        proofs.delete(fp);
      },
      async checkIdempotency() {
        return { isDuplicate: false, secondsSinceLast: null };
      },
      async recordPaymentFingerprint() {},
      async checkCircuitBreaker() {
        return { open: false, retryAfterSec: 0, consecutiveFailures: 0, lastStatus: null };
      },
      async recordEndpointFailure() {
        return { opened: false, consecutiveFailures: 0, retryAfterSec: 0 };
      },
      async recordEndpointSuccess() {},
      async getMandateSpentUsd(id) {
        return mandateSpend.get(id) || 0;
      },
      async recordMandateSpend(id, amt) {
        const next = (mandateSpend.get(id) || 0) + amt;
        mandateSpend.set(id, next);
        return next;
      },
      async revokeMandate(id) {
        revoked.add(id);
      },
      async getRevokedMandateIds() {
        return new Set(revoked);
      },
    };
  };

  const engine = createRemoteTrustClient({
    apiBaseUrl: baseUrl,
    externalCache: asyncExternalCache,
    cacheTtlMs: 60000,
  });
  const asyncLedger = buildAsyncLedger();

  try {
    // 1. Concurrent Promise.all burst (5 x $0.40 against $1.00 daily cap -> strictly 2 succeed)
    const burst = await Promise.all(
      [1, 2, 3, 4, 5].map((i) =>
        guardedX402Fetch({
          url: `${baseUrl}/paid?i=${i}`,
          engine,
          ledger: asyncLedger,
          policy: { maxSingleTxUsdc: 0.5, maxDailyUsdc: 1.0, idempotencyWindowSec: 0 },
          telemetryOptOut: true,
          signer: async () => {
            await sleepTick();
            return "async-proof-ok";
          },
        })
      )
    );
    assert.equal(burst.filter((r) => r.paid).length, 2);
    assert.equal(burst.filter((r) => r.reason === "EXCEEDS_DAILY_BUDGET").length, 3);
    assert.equal(await asyncLedger.getSpentTodayUsdc(), 0.8);

    // 2. Async ExternalTrustCache hit avoided repeat remote /v1/trust fetch across separate client instance
    const fetchesBeforeCachedLookup = trustFetches;
    const engineCachedOnly = createRemoteTrustClient({
      apiBaseUrl: "http://127.0.0.1:1",
      externalCache: asyncExternalCache,
      cacheTtlMs: 60000,
    });
    const hitProfile = await engineCachedOnly.getAgentTrust("base", payee);
    assert.equal(hitProfile.creditScore, 94);
    assert.equal(trustFetches, fetchesBeforeCachedLookup);

    // 3. guardPaymentIntent awaits async SpendLedger (commit + release on error)
    const adapterLedger = buildAsyncLedger();
    const resFail = await assert.rejects(
      () =>
        guardPaymentIntent({
          intent: {
            intentId: "async-intent-fail",
            protocol: "a2a",
            chain: "base",
            assetContract: usdcBase,
            assetSymbol: "USDC",
            amountRaw: "200000",
            amountUsd: 0.2,
            payee,
            resourceUrl: "https://agent.example/task",
          },
          engine,
          ledger: adapterLedger,
          policy: { maxDailyUsdc: 1.0 },
          telemetryOptOut: true,
          executor: async () => {
            throw new Error("boom");
          },
        }),
      /boom/
    );
    void resFail;
    assert.equal(await adapterLedger.getEffectiveSpentTodayUsdc(), 0);

    const mandateKp = generateMandateKeypair();
    const mnd = issueRootMandate({
      issuerPrivateKeyPem: mandateKp.privateKeyPem,
      subjectIdentity: generateMandateKeypair().identity,
      mode: "SPECIFIED",
      ttlSec: 300,
      constraints: {
        maxSingleTxUsd: 0.5,
        maxTotalUsd: 1.0,
        allowedChains: ["base"],
        allowedAssets: ["USDC"],
      },
    });
    const resOk = await guardPaymentIntent({
      intent: {
        intentId: "async-intent-ok",
        protocol: "mcp-pay",
        chain: "base",
        assetContract: usdcBase,
        assetSymbol: "USDC",
        amountRaw: "250000",
        amountUsd: 0.25,
        payee,
        resourceUrl: "https://mcp.example/tool",
      },
      engine,
      ledger: adapterLedger,
      mandateChain: [mnd],
      autoRevokeMandateOnCompletion: true,
      policy: { maxDailyUsdc: 1.0 },
      telemetryOptOut: true,
      executor: async () => ({ ok: true, httpStatus: 200, responseBody: '{"ok":true}' }),
    });
    assert.equal(resOk.allowed, true);
    assert.equal(resOk.delivered, true);
    assert.equal(resOk.mandateRevokedOnCompletion, true);
    assert.equal(resOk.spentTodayUsdc, 0.25);
    assert.equal((await adapterLedger.getRevokedMandateIds()).has(mnd.mandateId), true);
  } finally {
    await engine.close();
    await new Promise((r) => srv.close(r));
  }
});

test("@fiderail/cli handles install (dry-run, backup, idempotent merge, stdio), seller-init, and check", async () => {
  const cliBin = path.join(ROOT_DIR, "apps", "cli", "dist", "cli.js");
  const runFiderailCli = (args, extraEnv = {}) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [cliBin, ...args], {
        env: { ...process.env, ...extraEnv },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
      const timer = setTimeout(() => {
        child.kill("SIGKILL");
        reject(new Error(`fiderail ${args.join(" ")} timed out`));
      }, 8000);
      child.once("exit", (code) => {
        clearTimeout(timer);
        resolve({ code, stdout, stderr });
      });
    });

  const ver = await runFiderailCli(["--version"]);
  assert.equal(ver.code, 0);
  assert.equal(ver.stdout.trim(), `fiderail v${FIDERAIL_MANIFEST.project.currentRelease}`);

  const help = await runFiderailCli(["--help"]);
  assert.equal(help.code, 0);
  for (const cmd of ["install", "seller-init", "check", "trust", "preflight", "services", "diagnose"]) {
    assert.ok(help.stdout.includes(cmd), `CLI --help missing ${cmd}`);
  }

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "fiderail-ts-cli-"));
  const projDir = path.join(tmpRoot, "project");
  const homeDir = path.join(tmpRoot, "home");
  fs.mkdirSync(projDir, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });

  try {
    // 1. --dry-run creates zero files
    const dry = await runFiderailCli([
      "install",
      "--target",
      "all",
      "--mode",
      "remote",
      "--dir",
      projDir,
      "--home",
      homeDir,
      "--dry-run",
      "--json",
    ]);
    assert.equal(dry.code, 0, dry.stderr);
    const dryJson = JSON.parse(dry.stdout);
    assert.equal(dryJson.ok, true);
    assert.equal(dryJson.dryRun, true);
    assert.equal(dryJson.privateKeysTouched, false);
    assert.deepEqual(dryJson.targets, ["claude", "cursor", "windsurf", "codex", "openclaw"]);
    assert.equal(fs.existsSync(path.join(projDir, ".mcp.json")), false);

    // 2. Seed existing JSON & TOML configs -> preserve unrelated servers & tables + create backups
    fs.writeFileSync(
      path.join(projDir, ".mcp.json"),
      JSON.stringify({ customFlag: true, mcpServers: { existingTool: { command: "echo" } } }, null, 2) + "\n"
    );
    fs.mkdirSync(path.join(projDir, ".codex"), { recursive: true });
    fs.writeFileSync(
      path.join(projDir, ".codex", "config.toml"),
      'model = "gpt-5"\n\n[mcp_servers.other]\nurl = "https://other.example/mcp"\n'
    );

    const first = await runFiderailCli([
      "install",
      "--target",
      "all",
      "--mode",
      "remote",
      "--dir",
      projDir,
      "--home",
      homeDir,
      "--json",
    ]);
    assert.equal(first.code, 0, first.stderr);
    const firstJson = JSON.parse(first.stdout);
    const claudeAct = firstJson.actions.find((a) => a.target === "claude" && a.kind === "mcp_config");
    assert.equal(claudeAct.status, "updated");
    assert.ok(claudeAct.backupPath && fs.existsSync(claudeAct.backupPath));
    const codexAct = firstJson.actions.find((a) => a.target === "codex" && a.kind === "mcp_config");
    assert.equal(codexAct.status, "updated");
    assert.ok(codexAct.backupPath && fs.existsSync(codexAct.backupPath));

    const mergedMcp = JSON.parse(fs.readFileSync(path.join(projDir, ".mcp.json"), "utf8"));
    assert.equal(mergedMcp.customFlag, true);
    assert.deepEqual(mergedMcp.mcpServers.existingTool, { command: "echo" });
    assert.deepEqual(mergedMcp.mcpServers.fiderail, {
      type: "http",
      url: "https://api.fiderail.com/mcp",
    });

    const codexToml = fs.readFileSync(path.join(projDir, ".codex", "config.toml"), "utf8");
    assert.ok(codexToml.includes('model = "gpt-5"'));
    assert.ok(codexToml.includes("[mcp_servers.other]"));
    assert.ok(codexToml.includes("[mcp_servers.fiderail]"));
    assert.ok(codexToml.includes('url = "https://api.fiderail.com/mcp"'));
    assert.ok(
      fs
        .readFileSync(path.join(projDir, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"), "utf8")
        .includes("fiderail-payment-firewall")
    );

    // 3. Second identical run is 100% idempotent (unchanged, zero extra backups)
    const second = await runFiderailCli([
      "install",
      "--target",
      "all",
      "--mode",
      "remote",
      "--dir",
      projDir,
      "--home",
      homeDir,
      "--json",
    ]);
    assert.equal(second.code, 0, second.stderr);
    const secondJson = JSON.parse(second.stdout);
    assert.ok(secondJson.actions.every((a) => a.status === "unchanged" && a.backupPath === null));

    // 4. Switch claude + codex to stdio and back to remote (verifies [mcp_servers.fiderail.env] cleanup)
    const stdioRes = await runFiderailCli([
      "install",
      "--target",
      "claude,codex",
      "--mode",
      "stdio",
      "--dir",
      projDir,
      "--home",
      homeDir,
      "--json",
    ]);
    assert.equal(stdioRes.code, 0, stdioRes.stderr);
    const claudeStdio = JSON.parse(fs.readFileSync(path.join(projDir, ".mcp.json"), "utf8"));
    assert.equal(claudeStdio.mcpServers.fiderail.env.FIDERAIL_HOST_MAX_SINGLE_USDC, "1.0");
    assert.ok(
      fs
        .readFileSync(path.join(projDir, ".codex", "config.toml"), "utf8")
        .includes("[mcp_servers.fiderail.env]")
    );

    const backRemote = await runFiderailCli([
      "install",
      "--target",
      "codex",
      "--mode",
      "remote",
      "--dir",
      projDir,
      "--home",
      homeDir,
      "--json",
    ]);
    assert.equal(backRemote.code, 0, backRemote.stderr);
    const codexBack = fs.readFileSync(path.join(projDir, ".codex", "config.toml"), "utf8");
    assert.ok(!codexBack.includes("[mcp_servers.fiderail.env]"));
    assert.ok(codexBack.includes('url = "https://api.fiderail.com/mcp"'));

    // 5. seller-init TS & Python (plus node --check validation & --force guard)
    const sDry = await runFiderailCli(["seller-init", "--lang", "ts", "--dir", projDir, "--dry-run", "--json"]);
    assert.equal(sDry.code, 0, sDry.stderr);
    assert.equal(fs.existsSync(path.join(projDir, "fiderail-seller-guard.mjs")), false);

    const sTs = await runFiderailCli(["seller-init", "--lang", "ts", "--dir", projDir, "--json"]);
    assert.equal(sTs.code, 0, sTs.stderr);
    const tsStarterPath = path.join(projDir, "fiderail-seller-guard.mjs");
    assert.ok(fs.existsSync(tsStarterPath));
    execFileSync(process.execPath, ["--check", tsStarterPath]);

    // Modify and verify overwrite protection without --force, then --force
    fs.appendFileSync(tsStarterPath, "\n// custom user edit\n");
    const blockedOverwrite = await runFiderailCli(["seller-init", "--lang", "ts", "--dir", projDir]);
    assert.notEqual(blockedOverwrite.code, 0);
    const forcedOverwrite = await runFiderailCli(["seller-init", "--lang", "ts", "--dir", projDir, "--force", "--json"]);
    assert.equal(forcedOverwrite.code, 0, forcedOverwrite.stderr);
    assert.ok(JSON.parse(forcedOverwrite.stdout).action.backupPath);

    // 6. check --api-url against mock HTTP /healthz + /mcp server
    const mockSrv = http.createServer((req, res) => {
      if (req.url === "/healthz") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            status: "ok",
            version: FIDERAIL_MANIFEST.project.currentRelease,
            priceUsdc: FIDERAIL_MANIFEST.pricing.meteredOracleUsdc,
            storageMode: "sqlite+snapshot",
            stateRootSigning: { enabled: true },
            indexer: { base: {}, solana: {}, arbitrum: {}, polygon: {} },
          })
        );
        return;
      }
      if (req.url === "/mcp" && req.method === "POST") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            result: { tools: [{ name: "check_agent_trust" }, { name: "preflight_payment_guard" }] },
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise((r) => mockSrv.listen(0, "127.0.0.1", r));
    try {
      const mockUrl = `http://127.0.0.1:${mockSrv.address().port}`;
      const chk = await runFiderailCli(["check", "--api-url", mockUrl, "--json"]);
      assert.equal(chk.code, 0, chk.stderr);
      const chkJson = JSON.parse(chk.stdout);
      assert.equal(chkJson.ok, true);
      assert.equal(chkJson.serverVersion, FIDERAIL_MANIFEST.project.currentRelease);
      assert.equal(chkJson.mcpToolCount, 2);
      assert.deepEqual(chkJson.indexerChains, ["base", "solana", "arbitrum", "polygon"]);
    } finally {
      await new Promise((r) => mockSrv.close(r));
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("Edge SDK & MCP strip ?resourceUrl queries, isolate drifted cache keys, lock blockPayToDrift, and hard-block payTo drift/cross-region at $0.01", async () => {
  const unknownPayee = "0x9999888877776666555544443333222211110000";
  const goodPayee = "0x7284d41b5b852f2bd4c99bdf95043d84452d299c";
  const seenResourceParams = [];

  const apiMock = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (reqUrl.pathname.startsWith("/v1/trust/base/")) {
      const rParam = reqUrl.searchParams.get("resourceUrl");
      seenResourceParams.push(rParam);
      if (reqUrl.pathname.endsWith(unknownPayee)) {
        const isCrossRegion = Boolean(rParam && rParam.includes("/split"));
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            found: false,
            chain: "base",
            address: unknownPayee,
            creditScore: null,
            confidence: 0,
            confidenceLevel: "LOW",
            riskLevel: "HIGH",
            tier: "UNVERIFIED",
            riskFlags: [],
            payToStability: {
              status: isCrossRegion ? "CROSS_REGION_MISMATCH" : "DRIFT_DETECTED",
              flags: [isCrossRegion ? "CROSS_REGION_PAYTO_MISMATCH" : "PAYTO_DRIFT_DETECTED"],
              trackedEndpoints: 1,
              stableEndpoints: 0,
              driftedEndpoints: isCrossRegion ? 0 : 1,
              mismatchEndpoints: isCrossRegion ? 1 : 0,
              affectedEndpoints: [rParam || "https://svc.example/paid"],
              continuityVerified: false,
            },
          })
        );
        return;
      }
      const isBadEp = Boolean(rParam && rParam.includes("/hijacked"));
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          found: true,
          chain: "base",
          address: goodPayee,
          creditScore: 95,
          confidence: 0.98,
          confidenceLevel: "HIGH",
          riskLevel: "LOW",
          tier: "HIGH_TRUST",
          riskFlags: [],
          payToStability: {
            status: isBadEp ? "DRIFT_DETECTED" : "STABLE",
            flags: isBadEp ? ["PAYTO_DRIFT_DETECTED"] : [],
            trackedEndpoints: 2,
            stableEndpoints: 1,
            driftedEndpoints: isBadEp ? 1 : 0,
            mismatchEndpoints: 0,
            affectedEndpoints: [],
            continuityVerified: false,
          },
        })
      );
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((r) => apiMock.listen(0, "127.0.0.1", r));
  const apiUrl = `http://127.0.0.1:${apiMock.address().port}`;

  const cacheWrites = [];
  const memStore = new Map();
  const extCache = {
    getCachedTrust(chain, addr) {
      return memStore.get(`${chain}:${addr}`) || null;
    },
    setCachedTrust(chain, addr, prof) {
      cacheWrites.push(`${chain}:${addr}`);
      memStore.set(`${chain}:${addr}`, prof);
    },
  };

  try {
    // 1. clampPolicy enforces host blockPayToDrift: true even if caller tries false
    const clamped = clampPolicy({ blockPayToDrift: true }, { blockPayToDrift: false });
    assert.equal(clamped.blockPayToDrift, true);

    const client = createRemoteTrustClient({
      apiBaseUrl: apiUrl,
      externalCache: extCache,
      cacheTtlMs: 60000,
    });

    // 2. Query & fragment are stripped before ?resourceUrl=; clean endpoint warms bare cache, drifted endpoint does NOT
    const cleanProf = await client.getAgentTrust("base", goodPayee, {
      resourceUrl: "https://Svc.Example/healthy/?secret=tok#frag",
    });
    assert.equal(cleanProf.payToStability.status, "STABLE");
    assert.equal(seenResourceParams[0], "https://svc.example/healthy");
    assert.ok(memStore.has(`base:${goodPayee}`));

    const driftProf = await client.getAgentTrust("base", goodPayee, {
      resourceUrl: "https://Svc.Example/hijacked/?secret=tok",
    });
    assert.equal(driftProf.payToStability.status, "DRIFT_DETECTED");
    assert.equal(seenResourceParams[1], "https://svc.example/hijacked");
    assert.equal(memStore.get(`base:${goodPayee}`).payToStability.status, "STABLE");

    // 3. $0.01 unknown counterparty hard-blocked on both PAYTO_DRIFT_DETECTED and CROSS_REGION_PAYTO_MISMATCH
    const pfDrift = await client.preflightPaymentGuard({
      chain: "base",
      counterparty: unknownPayee,
      amountUsdc: 0.01,
      resourceUrl: "https://svc.example/paid?secret=1",
    });
    assert.equal(pfDrift.decision, "BLOCK");
    assert.ok(pfDrift.reasons.some((r) => r.includes("PAYTO_DRIFT_DETECTED")));

    const pfCross = await client.preflightPaymentGuard({
      chain: "base",
      counterparty: unknownPayee,
      amountUsdc: 0.01,
      resourceUrl: "https://svc.example/split?secret=2",
    });
    assert.equal(pfCross.decision, "BLOCK");
    assert.ok(pfCross.reasons.some((r) => r.includes("CROSS_REGION_PAYTO_MISMATCH")));

    // 4. MCP preflight_payment_guard forwards optional resourceUrl
    const mcpHandler = createMcpToolHandler({ engine: client, remoteMode: true });
    const mcpRes = await mcpHandler("preflight_payment_guard", {
      chain: "base",
      counterparty: unknownPayee,
      amountUsdc: 0.01,
      resourceUrl: "https://svc.example/split?x=1",
    });
    assert.equal(mcpRes.decision, "BLOCK");
    assert.ok(mcpRes.reasons.some((r) => r.includes("CROSS_REGION_PAYTO_MISMATCH")));
  } finally {
    await new Promise((r) => apiMock.close(r));
  }
});

test("Edge SDK & MCP isolate ?trustedSeeds cache keys, honor safe B2B HHI exemptions, clamp host seeds, and block hard risks", async () => {
  const merchantB2B = "0xbbbb000000000000000000000000000000000001";
  const loopAttacker = "0xcccc000000000000000000000000000000000002";
  const hostSeed = "0xdddd000000000000000000000000000000000003";
  const promptInjectedSeed = "0xeeee000000000000000000000000000000000004";

  const hostPolicy = { trustedSeeds: [hostSeed], minTrustScore: 60 };
  const blockedInjected = clampPolicy(hostPolicy, {
    trustedSeeds: [promptInjectedSeed],
    minTrustScore: 40,
  });
  assert.deepEqual(blockedInjected.trustedSeeds, []);
  assert.equal(blockedInjected.minTrustScore, 60);

  const narrowedToHost = clampPolicy(hostPolicy, {
    trustedSeeds: [hostSeed, promptInjectedSeed],
    minTrustScore: 40,
  });
  assert.deepEqual(narrowedToHost.trustedSeeds, [hostSeed]);
  assert.equal(narrowedToHost.minTrustScore, 60);

  const inheritedHost = clampPolicy(hostPolicy, { minTrustScore: 40 });
  assert.deepEqual(inheritedHost.trustedSeeds, [hostSeed]);

  const memStore = new Map();
  const extCache = {
    getCachedTrust(chain, addr) {
      return memStore.get(`${chain}:${addr}`) ?? null;
    },
    setCachedTrust(chain, addr, value) {
      memStore.set(`${chain}:${addr}`, value);
    },
  };
  const seenUrls = [];

  const apiMock = http.createServer((req, res) => {
    const u = new URL(req.url, "http://127.0.0.1");
    seenUrls.push(req.url);
    const seedsParam = u.searchParams.get("trustedSeeds") || "";
    const addr = u.pathname.split("/").pop().toLowerCase();

    if (addr === loopAttacker) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          found: true,
          chain: "base",
          address: loopAttacker,
          creditScore: 8,
          confidence: 0.8,
          confidenceLevel: "HIGH",
          riskLevel: "CRITICAL",
          tier: "FLAGGED_LOOP",
          channels: ["base_x402_permit2"],
          metrics: { txCount: 20, totalUsdc: 20, uniquePayers: 2, medianTicketUsdc: 1, hhi: 0.85, top1PayerShare: 0.9, activeSpanHours: 120, activeUtcDays: 5 },
          dataCoverage: null,
          associatedCredit: null,
          riskFlags: ["RECIPROCAL_LOOP", "SINGLE_PAYER_CONCENTRATED"],
          bazaarListed: false,
          serviceSummary: null,
          livenessSummary: null,
          personalizedTrust: seedsParam
            ? {
                seedCount: 1,
                validSeeds: [hostSeed],
                sharedPayersCount: 1,
                sharedLogicalPayersCount: 1,
                sharedSeedSpendUsd: 5,
                sharedTargetSpendUsd: 10,
                seedOverlapRatio: 0.5,
                personalizedScore: 85,
                personalizedTier: "HIGH_TRUST",
                hhiExemptionApplied: true,
                reason: "B2B_SEED_ANCHORED_HHI_EXEMPTION",
              }
            : null,
          services: [],
          summary: "loop",
        })
      );
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(
      JSON.stringify({
        found: true,
        chain: "base",
        address: merchantB2B,
        creditScore: 29,
        confidence: 0.8,
        confidenceLevel: "HIGH",
        riskLevel: "HIGH",
        tier: "FLAGGED_CONCENTRATED",
        channels: ["base_x402_permit2"],
        metrics: { txCount: 15, totalUsdc: 30, uniquePayers: 2, medianTicketUsdc: 2, hhi: 0.82, top1PayerShare: 0.9, activeSpanHours: 200, activeUtcDays: 8 },
        dataCoverage: null,
        associatedCredit: null,
        riskFlags: ["SINGLE_PAYER_CONCENTRATED"],
        bazaarListed: false,
        serviceSummary: null,
        livenessSummary: null,
        personalizedTrust:
          seedsParam === hostSeed
            ? {
                seedCount: 1,
                validSeeds: [hostSeed],
                sharedPayersCount: 2,
                sharedLogicalPayersCount: 2,
                sharedSeedSpendUsd: 10,
                sharedTargetSpendUsd: 30,
                seedOverlapRatio: 1,
                personalizedScore: 76,
                personalizedTier: "HIGH_TRUST",
                hhiExemptionApplied: true,
                reason: "B2B_SEED_ANCHORED_HHI_EXEMPTION",
              }
            : null,
        services: [],
        summary: "b2b",
      })
    );
  });

  await new Promise((r) => apiMock.listen(0, "127.0.0.1", r));
  const apiUrl = `http://127.0.0.1:${apiMock.address().port}`;
  try {
    const client = createRemoteTrustClient({
      apiBaseUrl: apiUrl,
      externalCache: extCache,
      cacheTtlMs: 60000,
    });

    // 1. Seeded lookup does NOT pollute bare cache
    const seededPf = await client.preflightPaymentGuard({
      chain: "base",
      counterparty: merchantB2B,
      amountUsdc: 1.0,
      trustedSeeds: [hostSeed],
    });
    assert.equal(seededPf.decision, "ALLOW");
    assert.ok(seededPf.reasons.some((r) => r.startsWith("PERSONALIZED_SEED_TRUST_HHI_EXEMPT")));
    assert.equal(memStore.has(`base:${merchantB2B}`), false, "Seeded query must not populate bare cache key");

    // 2. Subsequent bare preflight sees global FLAGGED_CONCENTRATED and blocks
    const barePf = await client.preflightPaymentGuard({
      chain: "base",
      counterparty: merchantB2B,
      amountUsdc: 1.0,
    });
    assert.equal(barePf.decision, "BLOCK");
    assert.ok(barePf.reasons.some((r) => r.startsWith("SINGLE_PAYER_CONCENTRATED")));
    assert.equal(seenUrls.length, 2);

    // 3. Hard risk (RECIPROCAL_LOOP) cannot be exempted even with host seed
    const loopPf = await client.preflightPaymentGuard({
      chain: "base",
      counterparty: loopAttacker,
      amountUsdc: 0.25,
      trustedSeeds: [hostSeed],
    });
    assert.equal(loopPf.decision, "BLOCK");
    assert.ok(loopPf.reasons.some((r) => r.includes("RECIPROCAL_LOOP")));

    // 4. MCP handler host policy rejects rogue seeds and strips untrusted entries
    const mcpHandler = createMcpToolHandler({
      engine: client,
      remoteMode: true,
      hostPolicy: { trustedSeeds: [hostSeed], minTrustScore: 60 },
    });
    const mcpRogue = await mcpHandler("preflight_payment_guard", {
      chain: "base",
      counterparty: merchantB2B,
      amountUsdc: 1.0,
      trustedSeeds: [promptInjectedSeed],
    });
    assert.equal(mcpRogue.decision, "BLOCK");
    assert.equal(seenUrls.at(-1).includes(promptInjectedSeed), false);

    const mcpNarrowed = await mcpHandler("preflight_payment_guard", {
      chain: "base",
      counterparty: merchantB2B,
      amountUsdc: 1.0,
      trustedSeeds: [hostSeed, promptInjectedSeed],
    });
    assert.equal(mcpNarrowed.decision, "ALLOW");
    assert.equal(seenUrls.at(-1).includes(promptInjectedSeed), false);
  } finally {
    await new Promise((r) => apiMock.close(r));
  }
});
