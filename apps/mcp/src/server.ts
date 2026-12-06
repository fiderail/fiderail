#!/usr/bin/env node
import readline from "node:readline";
import { FIDERAIL_MANIFEST } from "@fiderail/spec";
import { createRemoteTrustClient, type RemoteOutagePolicy } from "@fiderail/core";
import { createSpendLedger, createSqliteSpendLedger } from "@fiderail/guard";
import { createMcpJsonRpcHandler, loadHostPolicyFromEnv } from "./index.js";

function send(msg: unknown) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

function printHelp(): void {
  const version = FIDERAIL_MANIFEST.project.currentRelease;
  const lines = [
    `fiderail-mcp v${version} — Non-custodial FideRail stdio MCP server & diagnostics CLI`,
    "",
    "Usage:",
    "  fiderail-mcp              Run stdio JSON-RPC 2.0 MCP server (default)",
    "  fiderail-mcp --check      Run live read-only check against FIDERAIL_API_URL (/healthz + /v1/agents)",
    "  fiderail-mcp --version    Print CLI version",
    "  fiderail-mcp --help       Print this help message",
    "",
    "Environment Variables:",
    `  FIDERAIL_API_URL                FideRail Cloud API base URL (default: ${FIDERAIL_MANIFEST.project.apiBaseUrl})`,
    "  FIDERAIL_OUTAGE_POLICY          fail-closed (default) | fail-open-micro",
    "  FIDERAIL_SPEND_LEDGER_PATH      :memory: (default) or path to local .db SQLite WAL ledger",
    "  FIDERAIL_USE_SQLITE_LEDGER      Set true to force SQLite WAL even with :memory:",
    "  FIDERAIL_CACHE_TTL_MS           Trust cache TTL in ms (default: 30000)",
    "  FIDERAIL_HOST_MAX_SINGLE_USDC   Immutable host single-tx cap",
    "  FIDERAIL_HOST_MAX_DAILY_USDC    Immutable host daily budget cap",
    "  FIDERAIL_HOST_MIN_TRUST_SCORE   Immutable host minimum trust score (0-100)",
    "  FIDERAIL_HOST_HITL_ABOVE_USDC   HITL approval threshold in USDC",
    "  FIDERAIL_HOST_ALLOWED_ASSETS    Comma-separated allowed assets (e.g. USDC,EURC)",
    "  FIDERAIL_HOST_BLOCK_LOOPS       Set true to force-block RECIPROCAL_LOOP payees",
    "  FIDERAIL_HOST_TRUSTED_SEEDS     Comma-separated buyer-trusted anchor provider addresses",
    "",
  ];
  process.stdout.write(lines.join("\n"));
}

async function runConnectivityCheck(
  apiBaseUrl: string,
  outagePolicy: RemoteOutagePolicy
): Promise<void> {
  const baseUrl = apiBaseUrl.replace(/\/+$/, "");
  const engine = createRemoteTrustClient({
    apiBaseUrl: baseUrl,
    onOutage: outagePolicy,
    timeoutMs: 8000,
  });
  try {
    const res = await fetch(`${baseUrl}/healthz`, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${baseUrl}/healthz`);
    }
    const health = (await res.json()) as Record<string, any>;
    if (health?.status !== "ok") {
      throw new Error(`Unexpected /healthz status: ${String(health?.status)}`);
    }
    const agentsRes = await engine.listAuditedAgents({ limit: 1 });
    const first = Array.isArray(agentsRes?.agents) ? agentsRes.agents[0] : null;
    const summary = {
      ok: true,
      cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
      apiBaseUrl: baseUrl,
      serverStatus: health.status,
      serverVersion: health.version ?? null,
      priceUsdc: health.priceUsdc ?? null,
      stateRootSigningEnabled: Boolean(health.stateRootSigning?.enabled),
      indexedPayeesTotal: health.dataset?.indexedPayees?.total ?? null,
      sampleAgent: first
        ? {
            chain: first.chain ?? null,
            address: first.address ?? null,
            creditScore: first.creditScore ?? null,
            tier: first.tier ?? null,
          }
        : null,
    };
    process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  } catch (err: any) {
    process.stderr.write(
      JSON.stringify(
        {
          ok: false,
          cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
          apiBaseUrl: baseUrl,
          error: err?.message || String(err),
        },
        null,
        2
      ) + "\n"
    );
    process.exitCode = 1;
  } finally {
    await engine.close();
  }
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.includes("--version") || argv.includes("-v")) {
    process.stdout.write(`fiderail-mcp v${FIDERAIL_MANIFEST.project.currentRelease}\n`);
    return;
  }
  if (argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return;
  }

  const remoteApiUrl = (process.env.FIDERAIL_API_URL || FIDERAIL_MANIFEST.project.apiBaseUrl).trim();
  const outagePolicy: RemoteOutagePolicy =
    process.env.FIDERAIL_OUTAGE_POLICY === "fail-open-micro" ? "fail-open-micro" : "fail-closed";

  if (argv.includes("--check")) {
    await runConnectivityCheck(remoteApiUrl, outagePolicy);
    return;
  }

  const ledgerPath = process.env.FIDERAIL_SPEND_LEDGER_PATH || ":memory:";
  const useSqliteLedger =
    ledgerPath === ":memory:"
      ? process.env.FIDERAIL_USE_SQLITE_LEDGER === "true"
      : /\.(?:db|sqlite|sqlite3)$/i.test(ledgerPath);
  const sqliteLedger = useSqliteLedger ? createSqliteSpendLedger(ledgerPath) : null;
  const spendLedger = sqliteLedger || createSpendLedger(ledgerPath);

  const engine = createRemoteTrustClient({
    apiBaseUrl: remoteApiUrl,
    cacheTtlMs: Number(process.env.FIDERAIL_CACHE_TTL_MS ?? "30000"),
    onOutage: outagePolicy,
    externalCache: sqliteLedger,
  });

  const dispatch = createMcpJsonRpcHandler({
    engine,
    spendLedger,
    hostPolicy: loadHostPolicyFromEnv(),
  });

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
  });

  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;

    let req: any;
    try {
      req = JSON.parse(trimmed);
    } catch {
      send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }

    const response = await dispatch(req);
    if (response !== null) {
      send(response);
    }
  });

  rl.on("close", () => {
    if (sqliteLedger) sqliteLedger.close();
    void engine.close();
  });
}

main().catch((err) => {
  process.stderr.write(`[MCP] Fatal error: ${err.message}\n`);
  process.exit(1);
});
