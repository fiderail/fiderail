#!/usr/bin/env node
import readline from "node:readline";
import { FIDERAIL_MANIFEST } from "@fiderail/spec";
import { createRemoteTrustClient, type RemoteOutagePolicy } from "@fiderail/core";
import { createSpendLedger, createSqliteSpendLedger } from "@fiderail/guard";
import { createMcpJsonRpcHandler, loadHostPolicyFromEnv } from "./index.js";

function send(msg: unknown) {
  process.stdout.write(JSON.stringify(msg) + "\n");
}

async function main() {
  const ledgerPath = process.env.FIDERAIL_SPEND_LEDGER_PATH || ":memory:";
  const useSqliteLedger =
    ledgerPath === ":memory:"
      ? process.env.FIDERAIL_USE_SQLITE_LEDGER === "true"
      : /\.(?:db|sqlite|sqlite3)$/i.test(ledgerPath);
  const sqliteLedger = useSqliteLedger ? createSqliteSpendLedger(ledgerPath) : null;
  const spendLedger = sqliteLedger || createSpendLedger(ledgerPath);

  const remoteApiUrl = (process.env.FIDERAIL_API_URL || FIDERAIL_MANIFEST.project.apiBaseUrl).trim();
  const outagePolicy: RemoteOutagePolicy =
    process.env.FIDERAIL_OUTAGE_POLICY === "fail-open-micro" ? "fail-open-micro" : "fail-closed";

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
