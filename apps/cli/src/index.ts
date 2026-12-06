import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  FIDERAIL_MANIFEST,
  isValidAddress,
  normalizeChainAddress,
  normalizeChainName,
  type ChainKey,
} from "@fiderail/spec";
import { createRemoteTrustClient } from "@fiderail/core";

export type CliIdeTarget = "claude" | "cursor" | "windsurf" | "codex" | "openclaw";
export type CliInstallTargetInput = CliIdeTarget | "all" | "auto";
export type CliInstallMode = "remote" | "stdio";
export type CliInstallScope = "project" | "user";
export type CliSellerLang = "ts" | "py";

export const SUPPORTED_IDE_TARGETS: readonly CliIdeTarget[] = [
  "claude",
  "cursor",
  "windsurf",
  "codex",
  "openclaw",
];

export const CANONICAL_PAYMENT_FIREWALL_SKILL = `---
name: fiderail-payment-firewall
description: Non-custodial pre-flight payment risk check, anti-sybil counterparty audit, and free x402 endpoint grader via FideRail MCP (Base, Solana, Arbitrum, Polygon).
---

# FideRail Pre-Flight Payment Safety Skill

Use FideRail's MCP tools **before** authorizing any autonomous AI Agent stablecoin payment (x402, MCP-Pay, A2A, or delegated session key) across Base, Solana, Arbitrum, or Polygon:

1. **Pre-Flight Check First**: Always call \`preflight_payment_guard\` (or \`check_agent_trust\`) with the counterparty \`chain\`, \`address\`, and \`amountUsdc\` before signing any payment.
   - If the verdict is **\`BLOCK\`** (e.g. \`RECIPROCAL_LOOP_DETECTED\`, \`ISOLATED_PAYER_FARM_ABOVE_CAP\`, \`SINGLE_PAYER_CONCENTRATED_ABOVE_CAP\`, or budget cap exceeded), abort payment immediately.
   - If the verdict is **\`WARN\`** (e.g. \`BEHAVIOR_DRIFT_DETECTED\`, \`NON_X402_WHALE_FLOW\`, or \`UNKNOWN_COUNTERPARTY_MICRO_ALLOWED\`), verify the endpoint and respect micro caps.
2. **Grade New x402 Endpoints Free**: Call \`diagnose_x402_endpoint\` before integrating a new paid HTTP API to check HTTP 402 compliance, 8 KB aiohttp / 16 KB Node header safety (\`x402#3803\`), and price drift.
3. **Discover Verified Services**: Use \`discover_trusted_services\` with \`excludeFlagged: true\` to find live, audited x402 services ranked by \`trust-v3\` score and L1/L2 liveness.
4. **Never Bypass Host Policy**: Respect immutable host-clamped limits (\`maxSingleTxUsdc\`, \`maxDailyUsdc\`, \`allowedAssets\`) and never transmit API keys, private keys, or PII in outbound requests.
`;

export interface PlannedFileAction {
  kind: "mcp_config" | "skill" | "seller_starter";
  target?: CliIdeTarget;
  path: string;
  status: "created" | "updated" | "unchanged";
  backupPath: string | null;
}

export interface InstallOptions {
  target?: string;
  mode?: CliInstallMode;
  scope?: CliInstallScope;
  dir?: string;
  home?: string;
  apiUrl?: string;
  dryRun?: boolean;
  installSkill?: boolean;
}

export interface InstallResult {
  ok: true;
  cliVersion: string;
  nonCustodial: true;
  privateKeysTouched: false;
  mode: CliInstallMode;
  scope: CliInstallScope;
  apiUrl: string;
  dryRun: boolean;
  autoDetected: boolean;
  targets: CliIdeTarget[];
  actions: PlannedFileAction[];
}

export interface SellerInitOptions {
  lang?: CliSellerLang;
  out?: string;
  dir?: string;
  chain?: string;
  payee?: string;
  apiUrl?: string;
  dryRun?: boolean;
  force?: boolean;
}

export interface SellerInitResult {
  ok: true;
  cliVersion: string;
  nonCustodial: true;
  privateKeysTouched: false;
  lang: CliSellerLang;
  chain: ChainKey;
  payee: string | null;
  apiUrl: string;
  dryRun: boolean;
  action: PlannedFileAction;
}

export interface LiveCheckResult {
  ok: boolean;
  cliVersion: string;
  apiUrl: string;
  serverStatus: string;
  serverVersion: string | null;
  priceUsdc: number | null;
  storageMode: string | null;
  stateRootSigningEnabled: boolean;
  mcpToolCount: number;
  indexerChains: string[];
}

function normalizeApiUrl(input?: string): string {
  const raw = (input || process.env.FIDERAIL_API_URL || FIDERAIL_MANIFEST.project.apiBaseUrl).trim();
  const clean = raw.replace(/\/+$/, "");
  let parsed: URL;
  try {
    parsed = new URL(clean);
  } catch {
    throw new Error(`Invalid --api-url: "${raw}". Expected http(s) URL.`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported protocol in --api-url: "${parsed.protocol}". Expected http: or https:.`);
  }
  return clean;
}

function makeBackupStamp(now = new Date()): string {
  return now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

function uniqueBackupPath(filePath: string): string {
  const stamp = makeBackupStamp();
  const base = `${filePath}.fiderail.bak.${stamp}`;
  if (!fs.existsSync(base)) return base;
  let seq = 1;
  while (fs.existsSync(`${base}.${seq}`)) {
    seq += 1;
  }
  return `${base}.${seq}`;
}

export function detectInstalledTargets(dir: string, home: string): CliIdeTarget[] {
  const detected: CliIdeTarget[] = [];
  if (
    fs.existsSync(path.join(dir, ".claude")) ||
    fs.existsSync(path.join(dir, ".mcp.json")) ||
    fs.existsSync(path.join(home, ".claude.json")) ||
    fs.existsSync(path.join(home, ".claude"))
  ) {
    detected.push("claude");
  }
  if (fs.existsSync(path.join(dir, ".cursor")) || fs.existsSync(path.join(home, ".cursor"))) {
    detected.push("cursor");
  }
  if (
    fs.existsSync(path.join(dir, ".windsurf")) ||
    fs.existsSync(path.join(home, ".codeium", "windsurf"))
  ) {
    detected.push("windsurf");
  }
  if (fs.existsSync(path.join(dir, ".codex")) || fs.existsSync(path.join(home, ".codex"))) {
    detected.push("codex");
  }
  if (fs.existsSync(path.join(dir, ".openclaw")) || fs.existsSync(path.join(home, ".openclaw"))) {
    detected.push("openclaw");
  }
  return detected;
}

export function resolveInstallTargets(
  targetInput: string | undefined,
  dir: string,
  home: string
): { targets: CliIdeTarget[]; autoDetected: boolean } {
  const raw = String(targetInput || "auto").trim().toLowerCase();
  if (!raw || raw === "auto") {
    const found = detectInstalledTargets(dir, home);
    return {
      targets: found.length > 0 ? found : ["claude", "cursor"],
      autoDetected: true,
    };
  }
  if (raw === "all") {
    return { targets: [...SUPPORTED_IDE_TARGETS], autoDetected: false };
  }
  const parts = raw
    .split(",")
    .map((p) => p.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new Error(`Invalid --target value: "${targetInput}".`);
  }
  const out: CliIdeTarget[] = [];
  for (const part of parts) {
    if (!SUPPORTED_IDE_TARGETS.includes(part as CliIdeTarget)) {
      throw new Error(
        `Unsupported --target "${part}". Expected claude, cursor, windsurf, codex, openclaw, all, or auto.`
      );
    }
    if (!out.includes(part as CliIdeTarget)) {
      out.push(part as CliIdeTarget);
    }
  }
  return { targets: out, autoDetected: false };
}

function getTargetPaths(
  target: CliIdeTarget,
  scope: CliInstallScope,
  dir: string,
  home: string
): { configPath: string; format: "json" | "toml"; skillPath: string } {
  if (target === "claude") {
    return scope === "project"
      ? {
          configPath: path.join(dir, ".mcp.json"),
          format: "json",
          skillPath: path.join(dir, ".claude", "skills", "fiderail-payment-firewall", "SKILL.md"),
        }
      : {
          configPath: path.join(home, ".claude.json"),
          format: "json",
          skillPath: path.join(home, ".claude", "skills", "fiderail-payment-firewall", "SKILL.md"),
        };
  }
  if (target === "cursor") {
    return scope === "project"
      ? {
          configPath: path.join(dir, ".cursor", "mcp.json"),
          format: "json",
          skillPath: path.join(dir, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"),
        }
      : {
          configPath: path.join(home, ".cursor", "mcp.json"),
          format: "json",
          skillPath: path.join(home, ".cursor", "skills", "fiderail-payment-firewall", "SKILL.md"),
        };
  }
  if (target === "windsurf") {
    return scope === "project"
      ? {
          configPath: path.join(dir, ".windsurf", "mcp.json"),
          format: "json",
          skillPath: path.join(dir, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"),
        }
      : {
          configPath: path.join(home, ".codeium", "windsurf", "mcp_config.json"),
          format: "json",
          skillPath: path.join(
            home,
            ".codeium",
            "windsurf",
            "skills",
            "fiderail-payment-firewall",
            "SKILL.md"
          ),
        };
  }
  if (target === "codex") {
    return scope === "project"
      ? {
          configPath: path.join(dir, ".codex", "config.toml"),
          format: "toml",
          skillPath: path.join(dir, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"),
        }
      : {
          configPath: path.join(home, ".codex", "config.toml"),
          format: "toml",
          skillPath: path.join(home, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"),
        };
  }
  return scope === "project"
    ? {
        configPath: path.join(dir, ".openclaw", "mcp.json"),
        format: "json",
        skillPath: path.join(dir, ".agents", "skills", "fiderail-payment-firewall", "SKILL.md"),
      }
    : {
        configPath: path.join(home, ".openclaw", "mcp.json"),
        format: "json",
        skillPath: path.join(home, ".openclaw", "skills", "fiderail-payment-firewall", "SKILL.md"),
      };
}

function buildJsonServerEntry(
  target: Exclude<CliIdeTarget, "codex">,
  mode: CliInstallMode,
  apiUrl: string
): Record<string, unknown> {
  if (mode === "stdio") {
    return {
      command: "npx",
      args: ["-y", "@fiderail/mcp"],
      env: {
        FIDERAIL_API_URL: apiUrl,
        FIDERAIL_OUTAGE_POLICY: "fail-closed",
        FIDERAIL_SPEND_LEDGER_PATH: "./edge-ledger.db",
        FIDERAIL_HOST_MAX_SINGLE_USDC: "1.0",
        FIDERAIL_HOST_MAX_DAILY_USDC: "10.0",
        FIDERAIL_HOST_MIN_TRUST_SCORE: "40",
        FIDERAIL_HOST_ALLOWED_ASSETS: "USDC",
      },
    };
  }
  if (target === "claude") {
    return {
      type: "http",
      url: `${apiUrl}/mcp`,
    };
  }
  return {
    url: `${apiUrl}/mcp`,
    transport: "streamable-http",
  };
}

function escapeTomlString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function buildCodexTomlBlock(mode: CliInstallMode, apiUrl: string): string {
  const escapedUrl = escapeTomlString(apiUrl);
  if (mode === "stdio") {
    return [
      "[mcp_servers.fiderail]",
      'command = "npx"',
      'args = ["-y", "@fiderail/mcp"]',
      "",
      "[mcp_servers.fiderail.env]",
      `FIDERAIL_API_URL = "${escapedUrl}"`,
      'FIDERAIL_OUTAGE_POLICY = "fail-closed"',
      'FIDERAIL_SPEND_LEDGER_PATH = "./edge-ledger.db"',
      'FIDERAIL_HOST_MAX_SINGLE_USDC = "1.0"',
      'FIDERAIL_HOST_MAX_DAILY_USDC = "10.0"',
      'FIDERAIL_HOST_MIN_TRUST_SCORE = "40"',
      'FIDERAIL_HOST_ALLOWED_ASSETS = "USDC"',
      "",
    ].join("\n");
  }
  return `[mcp_servers.fiderail]\nurl = "${escapedUrl}/mcp"\n`;
}

function mergeJsonConfig(
  existingContent: string | null,
  filePath: string,
  target: Exclude<CliIdeTarget, "codex">,
  mode: CliInstallMode,
  apiUrl: string
): string {
  let parsed: Record<string, any> = {};
  if (existingContent !== null && existingContent.trim() !== "") {
    let rawParsed: unknown;
    try {
      rawParsed = JSON.parse(existingContent);
    } catch (err: any) {
      throw new Error(
        `Refusing to overwrite malformed JSON in ${filePath}: ${err?.message || "parse failed"}`
      );
    }
    if (!rawParsed || typeof rawParsed !== "object" || Array.isArray(rawParsed)) {
      throw new Error(`Expected top-level JSON object in ${filePath}`);
    }
    parsed = rawParsed as Record<string, any>;
  }
  if (
    parsed.mcpServers !== undefined &&
    (parsed.mcpServers === null || typeof parsed.mcpServers !== "object" || Array.isArray(parsed.mcpServers))
  ) {
    throw new Error(`Expected "mcpServers" to be a JSON object in ${filePath}`);
  }
  const nextDoc: Record<string, any> = {
    ...parsed,
    mcpServers: {
      ...(parsed.mcpServers || {}),
      fiderail: buildJsonServerEntry(target, mode, apiUrl),
    },
  };
  return JSON.stringify(nextDoc, null, 2) + "\n";
}

function mergeTomlConfig(existingContent: string | null, mode: CliInstallMode, apiUrl: string): string {
  const block = buildCodexTomlBlock(mode, apiUrl);
  if (existingContent === null || existingContent.trim() === "") {
    return block;
  }
  const normalized = existingContent.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  const kept: string[] = [];
  let skipping = false;

  for (const line of lines) {
    const tableMatch = /^\s*\[([^\[\]]+)\]\s*(?:#.*)?$/.exec(line);
    if (tableMatch) {
      const tableName = tableMatch[1].trim();
      if (tableName === "mcp_servers.fiderail" || tableName.startsWith("mcp_servers.fiderail.")) {
        skipping = true;
        continue;
      }
      skipping = false;
    }
    if (!skipping) {
      kept.push(line);
    }
  }

  while (kept.length > 0 && kept[kept.length - 1].trim() === "") {
    kept.pop();
  }
  if (kept.length === 0) {
    return block;
  }
  return `${kept.join("\n")}\n\n${block}`;
}

interface PendingWrite {
  kind: "mcp_config" | "skill";
  target?: CliIdeTarget;
  absPath: string;
  existingContent: string | null;
  nextContent: string;
}

export function runInstall(options: InstallOptions = {}): InstallResult {
  const mode: CliInstallMode = options.mode === "stdio" ? "stdio" : "remote";
  const scope: CliInstallScope = options.scope === "user" ? "user" : "project";
  const dir = path.resolve(options.dir || process.cwd());
  const home = path.resolve(options.home || os.homedir());
  const apiUrl = normalizeApiUrl(options.apiUrl);
  const dryRun = Boolean(options.dryRun);
  const installSkill = options.installSkill !== false;

  const { targets, autoDetected } = resolveInstallTargets(options.target, dir, home);

  const pendingWrites: PendingWrite[] = [];
  const seenSkillPaths = new Set<string>();

  for (const target of targets) {
    const paths = getTargetPaths(target, scope, dir, home);
    const configAbs = path.resolve(paths.configPath);
    const existingCfg = fs.existsSync(configAbs) ? fs.readFileSync(configAbs, "utf8") : null;
    const nextCfg =
      paths.format === "toml"
        ? mergeTomlConfig(existingCfg, mode, apiUrl)
        : mergeJsonConfig(existingCfg, configAbs, target as Exclude<CliIdeTarget, "codex">, mode, apiUrl);
    pendingWrites.push({
      kind: "mcp_config",
      target,
      absPath: configAbs,
      existingContent: existingCfg,
      nextContent: nextCfg,
    });

    if (installSkill) {
      const skillAbs = path.resolve(paths.skillPath);
      if (!seenSkillPaths.has(skillAbs)) {
        seenSkillPaths.add(skillAbs);
        const existingSkill = fs.existsSync(skillAbs) ? fs.readFileSync(skillAbs, "utf8") : null;
        pendingWrites.push({
          kind: "skill",
          target,
          absPath: skillAbs,
          existingContent: existingSkill,
          nextContent: CANONICAL_PAYMENT_FIREWALL_SKILL,
        });
      }
    }
  }

  const actions: PlannedFileAction[] = [];
  for (const w of pendingWrites) {
    if (w.existingContent === w.nextContent) {
      actions.push({
        kind: w.kind,
        target: w.target,
        path: w.absPath,
        status: "unchanged",
        backupPath: null,
      });
      continue;
    }

    const status: "created" | "updated" = w.existingContent === null ? "created" : "updated";
    let backupPath: string | null = null;
    if (!dryRun) {
      fs.mkdirSync(path.dirname(w.absPath), { recursive: true });
      if (w.existingContent !== null) {
        backupPath = uniqueBackupPath(w.absPath);
        fs.writeFileSync(backupPath, w.existingContent, "utf8");
      }
      fs.writeFileSync(w.absPath, w.nextContent, "utf8");
    }
    actions.push({
      kind: w.kind,
      target: w.target,
      path: w.absPath,
      status,
      backupPath,
    });
  }

  return {
    ok: true,
    cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
    nonCustodial: true,
    privateKeysTouched: false,
    mode,
    scope,
    apiUrl,
    dryRun,
    autoDetected,
    targets,
    actions,
  };
}

function buildSellerStarterTs(chain: ChainKey, payee: string | null, apiUrl: string): string {
  const payeeHint = payee || "0xYOUR_SELLER_WALLET_OR_X402_PAYTO";
  return `// Non-custodial FideRail x402#2299 seller buyer-screening starter (zero third-party deps)
// Target chain: ${chain} | Example payTo: ${payeeHint}
import http from "node:http";

const API_BASE = (process.env.FIDERAIL_API_URL || "${apiUrl}").replace(/\\/+$/, "");

/**
 * Screens an incoming buyer wallet before settlement via FideRail Cloud
 * (\`POST /v1/trust-provider/before-settle\`), evaluating both payee profiles
 * and pure-payer outgoing activity across Base, Solana, Arbitrum, and Polygon.
 */
export async function screenBuyerBeforeSettle({ payer, amountUsdc = 0.05, chain = "${chain}" }) {
  const res = await fetch(\`\${API_BASE}/v1/trust-provider/before-settle\`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({ chain, payer, amountUsdc }),
    signal: AbortSignal.timeout(6000),
  });
  if (!res.ok) {
    throw new Error(\`FideRail before-settle check failed (HTTP \${res.status})\`);
  }
  return res.json();
}

// Optional full HTTP 402 resource server middleware via \`@fiderail/seller\`:
// import { createRemoteTrustClient } from "@fiderail/core";
// import { createFideRailSellerGuard } from "@fiderail/seller";
// const sellerGuard = createFideRailSellerGuard({
//   payToBase: "${payeeHint}",
//   priceUsdc: 0.05,
//   engine: createRemoteTrustClient({ apiBaseUrl: API_BASE }),
//   facilitatorVerifyUrl: "https://your-facilitator.example/verify",
// });

// Standalone local HTTP webhook adapter preview (optional):
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {
  const server = http.createServer(async (req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Method not allowed" }));
      return;
    }
    let body = "";
    for await (const chunk of req) body += chunk;
    const payload = body ? JSON.parse(body) : {};
    const verdict = await screenBuyerBeforeSettle({
      payer: String(payload.payer || payload.payerAddress || ""),
      amountUsdc: Number(payload.amountUsdc || 0.05),
    });
    res.writeHead(verdict.allow ? 200 : 403, { "Content-Type": "application/json" });
    res.end(JSON.stringify(verdict, null, 2));
  });
  const port = Number(process.env.PORT || 4021);
  server.listen(port, "127.0.0.1", () => {
    console.log(\`FideRail seller guard listening on http://127.0.0.1:\${port} (${chain})\`);
  });
}
`;
}

function buildSellerStarterPy(chain: ChainKey, payee: string | null, apiUrl: string): string {
  const payeeHint = payee || "0xYOUR_SELLER_WALLET_OR_X402_PAYTO";
  return `\"\"\"Non-custodial FideRail x402#2299 seller buyer-screening starter (zero deps).
Target chain: ${chain} | Example payTo: ${payeeHint}
\"\"\"

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict


def screen_buyer_before_settle(
    payer_address: str,
    amount_usdc: float = 0.05,
    chain: str = "${chain}",
    api_base_url: str = "${apiUrl}",
) -> Dict[str, Any]:
    base = (os.environ.get("FIDERAIL_API_URL") or api_base_url).rstrip("/")
    payload = json.dumps(
        {"chain": chain, "payer": payer_address, "amountUsdc": float(amount_usdc)}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/v1/trust-provider/before-settle",
        data=payload,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=6.0) as resp:
        return json.loads(resp.read().decode("utf-8"))
`;
}

export function runSellerInit(options: SellerInitOptions = {}): SellerInitResult {
  const lang: CliSellerLang = options.lang === "py" ? "py" : "ts";
  const dir = path.resolve(options.dir || process.cwd());
  const chainInput = options.chain || "base";
  const chain = normalizeChainName(chainInput);
  if (!chain) {
    throw new Error(
      `Unsupported --chain "${chainInput}". Expected "base", "solana", "arbitrum", or "polygon".`
    );
  }
  let payee: string | null = null;
  if (options.payee) {
    if (!isValidAddress(chain, options.payee)) {
      throw new Error(`Invalid ${chain} wallet address: "${options.payee}".`);
    }
    payee = normalizeChainAddress(chain, options.payee);
  }
  const apiUrl = normalizeApiUrl(options.apiUrl);
  const defaultName = lang === "py" ? "fiderail_seller_guard.py" : "fiderail-seller-guard.mjs";
  const outAbs = path.resolve(dir, options.out || defaultName);
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);

  const nextContent =
    lang === "py"
      ? buildSellerStarterPy(chain, payee, apiUrl)
      : buildSellerStarterTs(chain, payee, apiUrl);

  const existing = fs.existsSync(outAbs) ? fs.readFileSync(outAbs, "utf8") : null;
  if (existing === nextContent) {
    return {
      ok: true,
      cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
      nonCustodial: true,
      privateKeysTouched: false,
      lang,
      chain,
      payee,
      apiUrl,
      dryRun,
      action: {
        kind: "seller_starter",
        path: outAbs,
        status: "unchanged",
        backupPath: null,
      },
    };
  }
  if (existing !== null && !force) {
    throw new Error(`Refusing to overwrite existing file ${outAbs}. Re-run with --force to replace.`);
  }

  let backupPath: string | null = null;
  const status: "created" | "updated" = existing === null ? "created" : "updated";
  if (!dryRun) {
    fs.mkdirSync(path.dirname(outAbs), { recursive: true });
    if (existing !== null) {
      backupPath = uniqueBackupPath(outAbs);
      fs.writeFileSync(backupPath, existing, "utf8");
    }
    fs.writeFileSync(outAbs, nextContent, "utf8");
  }

  return {
    ok: true,
    cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
    nonCustodial: true,
    privateKeysTouched: false,
    lang,
    chain,
    payee,
    apiUrl,
    dryRun,
    action: {
      kind: "seller_starter",
      path: outAbs,
      status,
      backupPath,
    },
  };
}

export async function runLiveCheck(apiUrlInput?: string): Promise<LiveCheckResult> {
  const apiUrl = normalizeApiUrl(apiUrlInput);
  const headers = {
    Accept: "application/json",
    "User-Agent": `@fiderail/cli/${FIDERAIL_MANIFEST.project.currentRelease}`,
  };

  const healthRes = await fetch(`${apiUrl}/healthz`, {
    headers,
    signal: AbortSignal.timeout(8000),
  });
  if (!healthRes.ok) {
    throw new Error(`HTTP ${healthRes.status} from ${apiUrl}/healthz`);
  }
  const health = (await healthRes.json()) as Record<string, any>;
  if (health?.status !== "ok") {
    throw new Error(`Unexpected /healthz status: ${String(health?.status)}`);
  }

  const mcpRes = await fetch(`${apiUrl}/mcp`, {
    method: "POST",
    headers: { ...headers, "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    signal: AbortSignal.timeout(8000),
  });
  if (!mcpRes.ok) {
    throw new Error(`HTTP ${mcpRes.status} from ${apiUrl}/mcp`);
  }
  const mcpJson = (await mcpRes.json()) as Record<string, any>;
  const tools = Array.isArray(mcpJson?.result?.tools) ? mcpJson.result.tools : [];
  if (tools.length === 0) {
    throw new Error(`Remote MCP /mcp tools/list returned zero tools`);
  }

  const indexerChains =
    health.indexer && typeof health.indexer === "object" ? Object.keys(health.indexer) : [];

  return {
    ok: true,
    cliVersion: FIDERAIL_MANIFEST.project.currentRelease,
    apiUrl,
    serverStatus: String(health.status),
    serverVersion: health.version ?? null,
    priceUsdc: typeof health.priceUsdc === "number" ? health.priceUsdc : null,
    storageMode: health.storageMode ? String(health.storageMode) : null,
    stateRootSigningEnabled: Boolean(health.stateRootSigning?.enabled),
    mcpToolCount: tools.length,
    indexerChains,
  };
}

export function createCliTrustClient(apiUrlInput?: string) {
  const apiBaseUrl = normalizeApiUrl(apiUrlInput);
  return createRemoteTrustClient({
    apiBaseUrl,
    timeoutMs: 10000,
    headers: {
      "User-Agent": `@fiderail/cli/${FIDERAIL_MANIFEST.project.currentRelease}`,
    },
  });
}
