#!/usr/bin/env node
import { FIDERAIL_MANIFEST } from "@fiderail/spec";
import {
  createCliTrustClient,
  runInstall,
  runLiveCheck,
  runSellerInit,
  type CliInstallMode,
  type CliInstallScope,
  type CliSellerLang,
  type InstallResult,
  type SellerInitResult,
} from "./index.js";

interface ParsedFlags {
  flags: Record<string, string | boolean>;
  positionals: string[];
}

const VALUE_FLAGS = new Set([
  "target",
  "mode",
  "scope",
  "dir",
  "home",
  "api-url",
  "lang",
  "out",
  "chain",
  "payee",
  "min-score",
  "max-single",
  "max-daily",
  "allow-unknown-max",
  "spent-today",
  "q",
  "max-price",
  "limit",
  "method",
  "url",
  "trusted-seeds",
]);

function parseArgs(argv: string[]): ParsedFlags {
  const flags: Record<string, string | boolean> = {};
  const positionals: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "-h") {
      flags.help = true;
      continue;
    }
    if (arg === "-v") {
      flags.version = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        flags[key] = arg.slice(eqIdx + 1);
      } else {
        const key = arg.slice(2);
        if (VALUE_FLAGS.has(key)) {
          const val = argv[i + 1];
          if (val === undefined || val.startsWith("--")) {
            throw new Error(`Missing value for flag --${key}`);
          }
          flags[key] = val;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
      continue;
    }
    positionals.push(arg);
  }
  return { flags, positionals };
}

function getStringFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const v = flags[key];
  return typeof v === "string" ? v : undefined;
}

function getNumberFlag(flags: Record<string, string | boolean>, key: string): number | undefined {
  const v = getStringFlag(flags, key);
  if (v === undefined) return undefined;
  const n = Number(v);
  if (!Number.isFinite(n)) {
    throw new Error(`Flag --${key} must be a finite number (received "${v}").`);
  }
  return n;
}

function printHelp(): void {
  const version = FIDERAIL_MANIFEST.project.currentRelease;
  const lines = [
    `fiderail v${version} — Non-custodial FideRail setup, seller starter & live trust CLI`,
    "",
    "Usage:",
    "  fiderail install [options]                 Configure AI IDE MCP + anti-drain SKILL.md (alias: init)",
    "  fiderail seller-init [options]             Generate non-custodial x402 before-settle starter",
    "  fiderail check [--api-url URL]             Verify /healthz + remote MCP tools/list (alias: health)",
    "  fiderail trust <chain> <address>           Fetch anti-sybil trust-v3 profile",
    "  fiderail preflight <chain> <addr> <amount> Run pre-flight payment firewall evaluation",
    "  fiderail services [options]                Search audited x402 services directory",
    "  fiderail diagnose <url> [--method GET|POST] Grade x402 endpoint A-F (free)",
    "  fiderail --version | --help                Show version or this help",
    "",
    "install options:",
    "  --target <claude|cursor|windsurf|codex|openclaw|all|auto>  (default: auto)",
    "  --mode <remote|stdio>      remote uses api.fiderail.com/mcp; stdio uses @fiderail/mcp (default: remote)",
    "  --scope <project|user>     Write into current project or user home config (default: project)",
    "  --dir <path>               Project root directory (default: cwd)",
    "  --home <path>              User home override (for testing/CI)",
    "  --api-url <url>            Override API base URL (default: https://api.fiderail.com)",
    "  --dry-run                  Preview planned changes without writing files",
    "  --no-skill                 Skip writing SKILL.md firewall instructions",
    "  --json                     Print structured JSON output",
    "",
    "seller-init options:",
    "  --lang <ts|py>             Starter language (default: ts)",
    "  --chain <base|solana|arbitrum|polygon>  Target settlement chain (default: base)",
    "  --payee <address>          Optional payee wallet address comment hint",
    "  --out <path>               Output file path",
    "  --dir <path>               Working directory (default: cwd)",
    "  --force                    Overwrite an existing modified file (creates backup)",
    "  --dry-run --json           Preview / JSON output",
    "",
    "Non-custodial guarantee: fiderail never asks for, reads, or stores private keys or seed phrases.",
    "",
  ];
  process.stdout.write(lines.join("\n"));
}

function formatInstallText(res: InstallResult): string {
  const lines = [
    `FideRail v${res.cliVersion} (${res.dryRun ? "dry-run" : "applied"})`,
    `Mode: ${res.mode} · Scope: ${res.scope} · API: ${res.apiUrl} · Non-custodial: yes (zero private keys touched)`,
    `Targets (${res.autoDetected ? "auto-detected" : "selected"}): ${res.targets.join(", ")}`,
    "",
  ];
  for (const act of res.actions) {
    const tag = act.status.toUpperCase().padEnd(9, " ");
    const backup = act.backupPath ? ` (backup: ${act.backupPath})` : "";
    lines.push(`  [${tag}] ${act.kind}: ${act.path}${backup}`);
  }
  lines.push("");
  return lines.join("\n");
}

function formatSellerText(res: SellerInitResult): string {
  const lines = [
    `FideRail v${res.cliVersion} seller-init (${res.dryRun ? "dry-run" : "applied"})`,
    `Language: ${res.lang} · Chain: ${res.chain} · API: ${res.apiUrl} · Non-custodial: yes`,
    `  [${res.action.status.toUpperCase()}] ${res.action.path}${res.action.backupPath ? ` (backup: ${res.action.backupPath})` : ""}`,
    "",
  ];
  return lines.join("\n");
}

async function main() {
  const { flags, positionals } = parseArgs(process.argv.slice(2));
  const version = FIDERAIL_MANIFEST.project.currentRelease;

  if (flags.version && positionals.length === 0) {
    process.stdout.write(`fiderail v${version}\n`);
    return;
  }
  if (flags.help || positionals.length === 0) {
    printHelp();
    return;
  }

  const cmd = positionals[0].toLowerCase();
  const asJson = Boolean(flags.json);
  const apiUrl = getStringFlag(flags, "api-url");

  if (cmd === "install" || cmd === "init") {
    const modeRaw = (getStringFlag(flags, "mode") || "remote").toLowerCase();
    if (modeRaw !== "remote" && modeRaw !== "stdio") {
      throw new Error(`Invalid --mode "${modeRaw}". Expected "remote" or "stdio".`);
    }
    const scopeRaw = (getStringFlag(flags, "scope") || "project").toLowerCase();
    if (scopeRaw !== "project" && scopeRaw !== "user") {
      throw new Error(`Invalid --scope "${scopeRaw}". Expected "project" or "user".`);
    }
    const res = runInstall({
      target: getStringFlag(flags, "target"),
      mode: modeRaw as CliInstallMode,
      scope: scopeRaw as CliInstallScope,
      dir: getStringFlag(flags, "dir"),
      home: getStringFlag(flags, "home"),
      apiUrl,
      dryRun: Boolean(flags["dry-run"]),
      installSkill: !Boolean(flags["no-skill"]),
    });
    process.stdout.write(asJson ? JSON.stringify(res, null, 2) + "\n" : formatInstallText(res));
    return;
  }

  if (cmd === "seller-init") {
    const langRaw = (getStringFlag(flags, "lang") || "ts").toLowerCase();
    if (langRaw !== "ts" && langRaw !== "py") {
      throw new Error(`Invalid --lang "${langRaw}". Expected "ts" or "py".`);
    }
    const res = runSellerInit({
      lang: langRaw as CliSellerLang,
      out: getStringFlag(flags, "out"),
      dir: getStringFlag(flags, "dir"),
      chain: getStringFlag(flags, "chain"),
      payee: getStringFlag(flags, "payee"),
      apiUrl,
      dryRun: Boolean(flags["dry-run"]),
      force: Boolean(flags.force),
    });
    process.stdout.write(asJson ? JSON.stringify(res, null, 2) + "\n" : formatSellerText(res));
    return;
  }

  if (cmd === "check" || cmd === "health") {
    const res = await runLiveCheck(apiUrl);
    if (asJson) {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    } else {
      process.stdout.write(
        [
          `FideRail Cloud OK · ${res.apiUrl}`,
          `  Server: v${res.serverVersion ?? "unknown"} · Storage: ${res.storageMode ?? "unknown"} · HTTP 402 overage: $${res.priceUsdc ?? "?"} USDC`,
          `  Ed25519 stateRoot signing: ${res.stateRootSigningEnabled} · Remote MCP tools: ${res.mcpToolCount} · Chains: ${res.indexerChains.join(", ")}`,
          "",
        ].join("\n")
      );
    }
    return;
  }

  const client = createCliTrustClient(apiUrl);
  try {
    if (cmd === "trust") {
      const [, chain, address] = positionals;
      if (!chain || !address) {
        throw new Error(
          "Usage: fiderail trust <chain> <address> [--url URL] [--trusted-seeds A,B] [--api-url URL] [--json]"
        );
      }
      const resourceUrl = getStringFlag(flags, "url");
      const trustedSeedsRaw = getStringFlag(flags, "trusted-seeds");
      const trustedSeeds = trustedSeedsRaw
        ? trustedSeedsRaw.split(",").map((s) => s.trim()).filter(Boolean)
        : undefined;
      const profile = await client.getAgentTrust(
        chain,
        address,
        resourceUrl || trustedSeeds
          ? {
              ...(resourceUrl ? { resourceUrl } : {}),
              ...(trustedSeeds ? { trustedSeeds } : {}),
            }
          : undefined
      );
      if (asJson) {
        process.stdout.write(JSON.stringify(profile, null, 2) + "\n");
      } else {
        const lines = [
          `${profile.chain}:${profile.address}`,
          `  Found: ${profile.found} · Score: ${profile.creditScore ?? "N/A"} · Tier: ${profile.tier} · Risk: ${profile.riskLevel} · Confidence: ${profile.confidenceLevel} (${profile.confidence})`,
          `  Flags: ${(profile.riskFlags || []).length > 0 ? profile.riskFlags.join(", ") : "none"}`,
        ];
        if (profile.personalizedTrust) {
          lines.push(
            `  Personalized Trust: score=${profile.personalizedTrust.personalizedScore} (${profile.personalizedTrust.personalizedTier}) · hhiExempt=${profile.personalizedTrust.hhiExemptionApplied} · reason=${profile.personalizedTrust.reason}`
          );
        }
        if (profile.payToStability && profile.payToStability.status !== "UNKNOWN") {
          const pFlags =
            profile.payToStability.flags.length > 0
              ? ` (${profile.payToStability.flags.join(", ")})`
              : "";
          lines.push(`  PayTo Stability: ${profile.payToStability.status}${pFlags}`);
        }
        lines.push("");
        process.stdout.write(lines.join("\n"));
      }
      return;
    }

    if (cmd === "preflight") {
      const [, chain, counterparty, amountStr] = positionals;
      if (!chain || !counterparty || !amountStr) {
        throw new Error(
          "Usage: fiderail preflight <chain> <counterparty> <amountUsdc> [--url URL] [--trusted-seeds A,B] [--min-score N] [--max-single N] [--max-daily N] [--allow-unknown-max N] [--json]"
        );
      }
      const amountUsdc = Number(amountStr);
      const policy: Record<string, number> = {};
      const minScore = getNumberFlag(flags, "min-score");
      const maxSingle = getNumberFlag(flags, "max-single");
      const maxDaily = getNumberFlag(flags, "max-daily");
      const allowUnknownMax = getNumberFlag(flags, "allow-unknown-max");
      const spentToday = getNumberFlag(flags, "spent-today") ?? 0;
      const resourceUrl = getStringFlag(flags, "url");
      const trustedSeedsRaw = getStringFlag(flags, "trusted-seeds");
      const trustedSeeds = trustedSeedsRaw
        ? trustedSeedsRaw.split(",").map((s) => s.trim()).filter(Boolean)
        : undefined;
      if (minScore !== undefined) policy.minTrustScore = minScore;
      if (maxSingle !== undefined) policy.maxSingleTxUsdc = maxSingle;
      if (maxDaily !== undefined) policy.maxDailyUsdc = maxDaily;
      if (allowUnknownMax !== undefined) policy.allowUnknownMaxUsdc = allowUnknownMax;

      const verdict = await client.preflightPaymentGuard({
        chain,
        counterparty,
        amountUsdc,
        spentTodayUsdc: spentToday,
        ...(resourceUrl ? { resourceUrl } : {}),
        ...(trustedSeeds ? { trustedSeeds } : {}),
        policy,
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(verdict, null, 2) + "\n");
      } else {
        const lines = [
          `Decision: ${verdict.decision} · ${verdict.chain}:${verdict.counterparty} ($${verdict.amountUsdc} ${verdict.assetSymbol})`,
          `  Reasons: ${verdict.reasons.join(" | ")}`,
          `  Counterparty Score: ${verdict.trustProfile?.creditScore ?? "N/A"} (${verdict.trustProfile?.tier ?? "UNVERIFIED"}) · Remaining Daily Budget: $${verdict.remainingDailyBudgetUsdc}`,
        ];
        if (verdict.payToStability && verdict.payToStability.status !== "UNKNOWN") {
          const pFlags =
            verdict.payToStability.flags.length > 0
              ? ` (${verdict.payToStability.flags.join(", ")})`
              : "";
          lines.push(`  PayTo Stability: ${verdict.payToStability.status}${pFlags}`);
        }
        lines.push("");
        process.stdout.write(lines.join("\n"));
      }
      return;
    }

    if (cmd === "services") {
      const svcs = await client.discoverTrustedServices({
        chain: getStringFlag(flags, "chain") || "all",
        query: getStringFlag(flags, "q") || "",
        maxPriceUsdc: getNumberFlag(flags, "max-price"),
        minTrustScore: getNumberFlag(flags, "min-score") ?? 0,
        excludeFlagged: !Boolean(flags["include-flagged"]),
        limit: getNumberFlag(flags, "limit") ?? 10,
      });
      if (asJson) {
        process.stdout.write(JSON.stringify(svcs, null, 2) + "\n");
      } else {
        const items = Array.isArray(svcs.services) ? svcs.services : [];
        process.stdout.write(`Found ${svcs.totalMatched ?? items.length} matched x402 services (showing ${items.length}):\n`);
        for (const s of items) {
          process.stdout.write(
            `  - [${s.chain}] score=${s.trustScore ?? "N/A"} $${s.priceUsdc ?? "?"} ${s.name || s.resourceUrl} -> ${s.resourceUrl}\n`
          );
        }
      }
      return;
    }

    if (cmd === "diagnose") {
      const [, url] = positionals;
      if (!url) {
        throw new Error("Usage: fiderail diagnose <url> [--method GET|POST] [--api-url URL] [--json]");
      }
      const methodRaw = (getStringFlag(flags, "method") || "GET").toUpperCase();
      if (methodRaw !== "GET" && methodRaw !== "POST") {
        throw new Error(`Invalid --method "${methodRaw}". Expected "GET" or "POST".`);
      }
      if (!client.diagnoseEndpoint) {
        throw new Error("Remote diagnoseEndpoint is unavailable on this trust client.");
      }
      const diag = await client.diagnoseEndpoint({ url, method: methodRaw });
      if (asJson) {
        process.stdout.write(JSON.stringify(diag, null, 2) + "\n");
      } else {
        process.stdout.write(
          `Grade: ${diag.grade ?? "N/A"} · ${diag.url ?? url} · Compliant 402: ${diag.compliant402 ?? "unknown"} · Header bytes: ${diag.headerBytes ?? "N/A"}\n`
        );
      }
      return;
    }

    throw new Error(`Unknown command "${cmd}". Run "fiderail --help" for usage.`);
  } finally {
    await client.close();
  }
}

main().catch((err: any) => {
  process.stderr.write(`fiderail error: ${err?.message || String(err)}\n`);
  process.exit(1);
});
