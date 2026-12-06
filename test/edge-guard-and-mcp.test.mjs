import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import http from "node:http";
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
  issueRootMandate,
  verifySignedMandateChain,
} from "@fiderail/guard";
import { createFideRailSellerGuard, createTrustProviderHook } from "@fiderail/seller";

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
