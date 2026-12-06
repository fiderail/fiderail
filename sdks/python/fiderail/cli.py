"""Non-custodial FideRail CLI for AI IDE MCP + skill setup, seller init, and live checks."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .client import FideRailClient
from .spec import (
    API_BASE_URL,
    SDK_VERSION,
    is_valid_address,
    normalize_chain_address,
    normalize_chain_name,
)

SUPPORTED_IDE_TARGETS: Tuple[str, ...] = ("claude", "cursor", "windsurf", "codex", "openclaw")

CANONICAL_PAYMENT_FIREWALL_SKILL = """---
name: fiderail-payment-firewall
description: Non-custodial pre-flight payment risk check, anti-sybil counterparty audit, and free x402 endpoint grader via FideRail MCP (Base, Solana, Arbitrum, Polygon).
---

# FideRail Pre-Flight Payment Safety Skill

Use FideRail's MCP tools **before** authorizing any autonomous AI Agent stablecoin payment (x402, MCP-Pay, A2A, or delegated session key) across Base, Solana, Arbitrum, or Polygon:

1. **Pre-Flight Check First**: Always call `preflight_payment_guard` (or `check_agent_trust`) with the counterparty `chain`, `address`, and `amountUsdc` before signing any payment.
   - If the verdict is **`BLOCK`** (e.g. `RECIPROCAL_LOOP_DETECTED`, `ISOLATED_PAYER_FARM_ABOVE_CAP`, `SINGLE_PAYER_CONCENTRATED_ABOVE_CAP`, or budget cap exceeded), abort payment immediately.
   - If the verdict is **`WARN`** (e.g. `BEHAVIOR_DRIFT_DETECTED`, `NON_X402_WHALE_FLOW`, or `UNKNOWN_COUNTERPARTY_MICRO_ALLOWED`), verify the endpoint and respect micro caps.
2. **Grade New x402 Endpoints Free**: Call `diagnose_x402_endpoint` before integrating a new paid HTTP API to check HTTP 402 compliance, 8 KB aiohttp / 16 KB Node header safety (`x402#3803`), and price drift.
3. **Discover Verified Services**: Use `discover_trusted_services` with `excludeFlagged: true` to find live, audited x402 services ranked by `trust-v3` score and L1/L2 liveness.
4. **Never Bypass Host Policy**: Respect immutable host-clamped limits (`maxSingleTxUsdc`, `maxDailyUsdc`, `allowedAssets`) and never transmit API keys, private keys, or PII in outbound requests.
"""

_VALUE_FLAGS = {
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
}

_TOML_TABLE_RE = re.compile(r"^\s*\[([^\[\]]+)\]\s*(?:#.*)?$")


def _normalize_api_url(api_url: Optional[str]) -> str:
    raw = (api_url or os.environ.get("FIDERAIL_API_URL") or API_BASE_URL).strip()
    clean = raw.rstrip("/")
    if not (clean.startswith("http://") or clean.startswith("https://")) or len(clean) < 10:
        raise ValueError(f'Invalid --api-url: "{raw}". Expected http(s) URL.')
    return clean


def _unique_backup_path(file_path: Path) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = Path(f"{file_path}.fiderail.bak.{stamp}")
    if not base.exists():
        return base
    seq = 1
    while True:
        candidate = Path(f"{base}.{seq}")
        if not candidate.exists():
            return candidate
        seq += 1


def detect_installed_targets(project_dir: Path, home_dir: Path) -> List[str]:
    detected: List[str] = []
    if (
        (project_dir / ".claude").exists()
        or (project_dir / ".mcp.json").exists()
        or (home_dir / ".claude.json").exists()
        or (home_dir / ".claude").exists()
    ):
        detected.append("claude")
    if (project_dir / ".cursor").exists() or (home_dir / ".cursor").exists():
        detected.append("cursor")
    if (project_dir / ".windsurf").exists() or (home_dir / ".codeium" / "windsurf").exists():
        detected.append("windsurf")
    if (project_dir / ".codex").exists() or (home_dir / ".codex").exists():
        detected.append("codex")
    if (project_dir / ".openclaw").exists() or (home_dir / ".openclaw").exists():
        detected.append("openclaw")
    return detected


def resolve_install_targets(
    target_input: Optional[str], project_dir: Path, home_dir: Path
) -> Tuple[List[str], bool]:
    raw = str(target_input or "auto").strip().lower()
    if not raw or raw == "auto":
        found = detect_installed_targets(project_dir, home_dir)
        return (found if found else ["claude", "cursor"], True)
    if raw == "all":
        return (list(SUPPORTED_IDE_TARGETS), False)
    parts = [p.strip() for p in raw.split(",") if p.strip()]
    if not parts:
        raise ValueError(f'Invalid --target value: "{target_input}".')
    out: List[str] = []
    for part in parts:
        if part not in SUPPORTED_IDE_TARGETS:
            raise ValueError(
                f'Unsupported --target "{part}". Expected claude, cursor, windsurf, codex, openclaw, all, or auto.'
            )
        if part not in out:
            out.append(part)
    return (out, False)


def _get_target_paths(
    target: str, scope: str, project_dir: Path, home_dir: Path
) -> Tuple[Path, str, Path]:
    if target == "claude":
        return (
            (project_dir / ".mcp.json", "json", project_dir / ".claude" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
            if scope == "project"
            else (home_dir / ".claude.json", "json", home_dir / ".claude" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
        )
    if target == "cursor":
        return (
            (project_dir / ".cursor" / "mcp.json", "json", project_dir / ".agents" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
            if scope == "project"
            else (home_dir / ".cursor" / "mcp.json", "json", home_dir / ".cursor" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
        )
    if target == "windsurf":
        return (
            (project_dir / ".windsurf" / "mcp.json", "json", project_dir / ".agents" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
            if scope == "project"
            else (
                home_dir / ".codeium" / "windsurf" / "mcp_config.json",
                "json",
                home_dir / ".codeium" / "windsurf" / "skills" / "fiderail-payment-firewall" / "SKILL.md",
            )
        )
    if target == "codex":
        return (
            (project_dir / ".codex" / "config.toml", "toml", project_dir / ".agents" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
            if scope == "project"
            else (home_dir / ".codex" / "config.toml", "toml", home_dir / ".agents" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
        )
    return (
        (project_dir / ".openclaw" / "mcp.json", "json", project_dir / ".agents" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
        if scope == "project"
        else (home_dir / ".openclaw" / "mcp.json", "json", home_dir / ".openclaw" / "skills" / "fiderail-payment-firewall" / "SKILL.md")
    )


def _build_json_server_entry(target: str, mode: str, api_url: str) -> Dict[str, Any]:
    if mode == "stdio":
        return {
            "command": "npx",
            "args": ["-y", "@fiderail/mcp"],
            "env": {
                "FIDERAIL_API_URL": api_url,
                "FIDERAIL_OUTAGE_POLICY": "fail-closed",
                "FIDERAIL_SPEND_LEDGER_PATH": "./edge-ledger.db",
                "FIDERAIL_HOST_MAX_SINGLE_USDC": "1.0",
                "FIDERAIL_HOST_MAX_DAILY_USDC": "10.0",
                "FIDERAIL_HOST_MIN_TRUST_SCORE": "40",
                "FIDERAIL_HOST_ALLOWED_ASSETS": "USDC",
            },
        }
    if target == "claude":
        return {"type": "http", "url": f"{api_url}/mcp"}
    return {"url": f"{api_url}/mcp", "transport": "streamable-http"}


def _escape_toml(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _build_codex_toml_block(mode: str, api_url: str) -> str:
    esc = _escape_toml(api_url)
    if mode == "stdio":
        return "\n".join(
            [
                "[mcp_servers.fiderail]",
                'command = "npx"',
                'args = ["-y", "@fiderail/mcp"]',
                "",
                "[mcp_servers.fiderail.env]",
                f'FIDERAIL_API_URL = "{esc}"',
                'FIDERAIL_OUTAGE_POLICY = "fail-closed"',
                'FIDERAIL_SPEND_LEDGER_PATH = "./edge-ledger.db"',
                'FIDERAIL_HOST_MAX_SINGLE_USDC = "1.0"',
                'FIDERAIL_HOST_MAX_DAILY_USDC = "10.0"',
                'FIDERAIL_HOST_MIN_TRUST_SCORE = "40"',
                'FIDERAIL_HOST_ALLOWED_ASSETS = "USDC"',
                "",
            ]
        )
    return f'[mcp_servers.fiderail]\nurl = "{esc}/mcp"\n'


def _merge_json_config(
    existing_content: Optional[str], file_path: Path, target: str, mode: str, api_url: str
) -> str:
    parsed: Dict[str, Any] = {}
    if existing_content is not None and existing_content.strip() != "":
        try:
            raw_parsed = json.loads(existing_content)
        except Exception as exc:
            raise ValueError(f"Refusing to overwrite malformed JSON in {file_path}: {exc}") from exc
        if not isinstance(raw_parsed, dict):
            raise ValueError(f"Expected top-level JSON object in {file_path}")
        parsed = raw_parsed

    existing_servers = parsed.get("mcpServers")
    if existing_servers is not None and not isinstance(existing_servers, dict):
        raise ValueError(f'Expected "mcpServers" to be a JSON object in {file_path}')

    next_doc = dict(parsed)
    merged_servers = dict(existing_servers or {})
    merged_servers["fiderail"] = _build_json_server_entry(target, mode, api_url)
    next_doc["mcpServers"] = merged_servers
    return json.dumps(next_doc, indent=2) + "\n"


def _merge_toml_config(existing_content: Optional[str], mode: str, api_url: str) -> str:
    block = _build_codex_toml_block(mode, api_url)
    if existing_content is None or existing_content.strip() == "":
        return block

    lines = existing_content.replace("\r\n", "\n").split("\n")
    kept: List[str] = []
    skipping = False
    for line in lines:
        m = _TOML_TABLE_RE.match(line)
        if m:
            table_name = m.group(1).strip()
            if table_name == "mcp_servers.fiderail" or table_name.startswith("mcp_servers.fiderail."):
                skipping = True
                continue
            skipping = False
        if not skipping:
            kept.append(line)

    while kept and kept[-1].strip() == "":
        kept.pop()
    if not kept:
        return block
    return "\n".join(kept) + "\n\n" + block


def run_install(
    *,
    target: Optional[str] = None,
    mode: str = "remote",
    scope: str = "project",
    project_dir: Optional[str] = None,
    home_dir: Optional[str] = None,
    api_url: Optional[str] = None,
    dry_run: bool = False,
    install_skill: bool = True,
) -> Dict[str, Any]:
    if mode not in ("remote", "stdio"):
        raise ValueError(f'Invalid --mode "{mode}". Expected "remote" or "stdio".')
    if scope not in ("project", "user"):
        raise ValueError(f'Invalid --scope "{scope}". Expected "project" or "user".')

    proj = Path(project_dir or os.getcwd()).resolve()
    home = Path(home_dir or os.path.expanduser("~")).resolve()
    api_base = _normalize_api_url(api_url)
    targets, auto_detected = resolve_install_targets(target, proj, home)

    pending: List[Tuple[str, str, Path, Optional[str], str]] = []
    seen_skills = set()

    for tgt in targets:
        cfg_path, fmt, skill_path = _get_target_paths(tgt, scope, proj, home)
        cfg_abs = cfg_path.resolve()
        existing_cfg = cfg_abs.read_text(encoding="utf-8") if cfg_abs.exists() else None
        next_cfg = (
            _merge_toml_config(existing_cfg, mode, api_base)
            if fmt == "toml"
            else _merge_json_config(existing_cfg, cfg_abs, tgt, mode, api_base)
        )
        pending.append(("mcp_config", tgt, cfg_abs, existing_cfg, next_cfg))

        if install_skill:
            skill_abs = skill_path.resolve()
            skill_key = str(skill_abs)
            if skill_key not in seen_skills:
                seen_skills.add(skill_key)
                existing_skill = skill_abs.read_text(encoding="utf-8") if skill_abs.exists() else None
                pending.append(("skill", tgt, skill_abs, existing_skill, CANONICAL_PAYMENT_FIREWALL_SKILL))

    actions: List[Dict[str, Any]] = []
    for kind, tgt, abs_path, existing_content, next_content in pending:
        if existing_content == next_content:
            actions.append(
                {
                    "kind": kind,
                    "target": tgt,
                    "path": str(abs_path),
                    "status": "unchanged",
                    "backupPath": None,
                }
            )
            continue

        status = "created" if existing_content is None else "updated"
        backup_path: Optional[str] = None
        if not dry_run:
            abs_path.parent.mkdir(parents=True, exist_ok=True)
            if existing_content is not None:
                bpath = _unique_backup_path(abs_path)
                shutil.copy2(abs_path, bpath)
                backup_path = str(bpath)
            abs_path.write_text(next_content, encoding="utf-8")

        actions.append(
            {
                "kind": kind,
                "target": tgt,
                "path": str(abs_path),
                "status": status,
                "backupPath": backup_path,
            }
        )

    return {
        "ok": True,
        "cliVersion": SDK_VERSION,
        "nonCustodial": True,
        "privateKeysTouched": False,
        "mode": mode,
        "scope": scope,
        "apiUrl": api_base,
        "dryRun": bool(dry_run),
        "autoDetected": auto_detected,
        "targets": targets,
        "actions": actions,
    }


def _build_seller_starter_ts(chain: str, payee: Optional[str], api_url: str) -> str:
    payee_hint = payee or "0xYOUR_SELLER_WALLET_OR_X402_PAYTO"
    return f"""// Non-custodial FideRail x402#2299 seller buyer-screening starter (zero third-party deps)
// Target chain: {chain} | Example payTo: {payee_hint}
import http from "node:http";

const API_BASE = (process.env.FIDERAIL_API_URL || "{api_url}").replace(/\\/+$/, "");

/**
 * Screens an incoming buyer wallet before settlement via FideRail Cloud
 * (`POST /v1/trust-provider/before-settle`), evaluating both payee profiles
 * and pure-payer outgoing activity across Base, Solana, Arbitrum, and Polygon.
 */
export async function screenBuyerBeforeSettle({{ payer, amountUsdc = 0.05, chain = "{chain}" }}) {{
  const res = await fetch(`${{API_BASE}}/v1/trust-provider/before-settle`, {{
    method: "POST",
    headers: {{ "Content-Type": "application/json", Accept: "application/json" }},
    body: JSON.stringify({{ chain, payer, amountUsdc }}),
    signal: AbortSignal.timeout(6000),
  }});
  if (!res.ok) {{
    throw new Error(`FideRail before-settle check failed (HTTP ${{res.status}})`);
  }}
  return res.json();
}}

// Optional full HTTP 402 resource server middleware via `@fiderail/seller`:
// import {{ createRemoteTrustClient }} from "@fiderail/core";
// import {{ createFideRailSellerGuard }} from "@fiderail/seller";
// const sellerGuard = createFideRailSellerGuard({{
//   payToBase: "{payee_hint}",
//   priceUsdc: 0.05,
//   engine: createRemoteTrustClient({{ apiBaseUrl: API_BASE }}),
//   facilitatorVerifyUrl: "https://your-facilitator.example/verify",
// }});

// Standalone local HTTP webhook adapter preview (optional):
if (process.argv[1] && import.meta.url.endsWith(process.argv[1].split("/").pop())) {{
  const server = http.createServer(async (req, res) => {{
    if (req.method !== "POST") {{
      res.writeHead(405, {{ "Content-Type": "application/json" }});
      res.end(JSON.stringify({{ error: "Method not allowed" }}));
      return;
    }}
    let body = "";
    for await (const chunk of req) body += chunk;
    const payload = body ? JSON.parse(body) : {{}};
    const verdict = await screenBuyerBeforeSettle({{
      payer: String(payload.payer || payload.payerAddress || ""),
      amountUsdc: Number(payload.amountUsdc || 0.05),
    }});
    res.writeHead(verdict.allow ? 200 : 403, {{ "Content-Type": "application/json" }});
    res.end(JSON.stringify(verdict, null, 2));
  }});
  const port = Number(process.env.PORT || 4021);
  server.listen(port, "127.0.0.1", () => {{
    console.log(`FideRail seller guard listening on http://127.0.0.1:${{port}} ({chain})`);
  }});
}}
"""


def _build_seller_starter_py(chain: str, payee: Optional[str], api_url: str) -> str:
    payee_hint = payee or "0xYOUR_SELLER_WALLET_OR_X402_PAYTO"
    return f'''"""Non-custodial FideRail x402#2299 seller buyer-screening starter (zero deps).
Target chain: {chain} | Example payTo: {payee_hint}
"""

from __future__ import annotations

import json
import os
import urllib.request
from typing import Any, Dict


def screen_buyer_before_settle(
    payer_address: str,
    amount_usdc: float = 0.05,
    chain: str = "{chain}",
    api_base_url: str = "{api_url}",
) -> Dict[str, Any]:
    base = (os.environ.get("FIDERAIL_API_URL") or api_base_url).rstrip("/")
    payload = json.dumps(
        {{"chain": chain, "payer": payer_address, "amountUsdc": float(amount_usdc)}}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{{base}}/v1/trust-provider/before-settle",
        data=payload,
        headers={{"Content-Type": "application/json", "Accept": "application/json"}},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=6.0) as resp:
        return json.loads(resp.read().decode("utf-8"))
'''


def run_seller_init(
    *,
    lang: str = "py",
    out: Optional[str] = None,
    project_dir: Optional[str] = None,
    chain: str = "base",
    payee: Optional[str] = None,
    api_url: Optional[str] = None,
    dry_run: bool = False,
    force: bool = False,
) -> Dict[str, Any]:
    if lang not in ("ts", "py"):
        raise ValueError(f'Invalid --lang "{lang}". Expected "ts" or "py".')
    norm_chain = normalize_chain_name(chain)
    if not norm_chain:
        raise ValueError(
            f'Unsupported --chain "{chain}". Expected "base", "solana", "arbitrum", or "polygon".'
        )
    norm_payee: Optional[str] = None
    if payee:
        if not is_valid_address(norm_chain, payee):
            raise ValueError(f'Invalid {norm_chain} wallet address: "{payee}".')
        norm_payee = normalize_chain_address(norm_chain, payee)

    api_base = _normalize_api_url(api_url)
    proj = Path(project_dir or os.getcwd()).resolve()
    default_name = "fiderail_seller_guard.py" if lang == "py" else "fiderail-seller-guard.mjs"
    out_abs = (proj / (out or default_name)).resolve()

    next_content = (
        _build_seller_starter_py(norm_chain, norm_payee, api_base)
        if lang == "py"
        else _build_seller_starter_ts(norm_chain, norm_payee, api_base)
    )
    existing = out_abs.read_text(encoding="utf-8") if out_abs.exists() else None
    if existing == next_content:
        return {
            "ok": True,
            "cliVersion": SDK_VERSION,
            "nonCustodial": True,
            "privateKeysTouched": False,
            "lang": lang,
            "chain": norm_chain,
            "payee": norm_payee,
            "apiUrl": api_base,
            "dryRun": bool(dry_run),
            "action": {
                "kind": "seller_starter",
                "path": str(out_abs),
                "status": "unchanged",
                "backupPath": None,
            },
        }
    if existing is not None and not force:
        raise ValueError(f"Refusing to overwrite existing file {out_abs}. Re-run with --force to replace.")

    status = "created" if existing is None else "updated"
    backup_path: Optional[str] = None
    if not dry_run:
        out_abs.parent.mkdir(parents=True, exist_ok=True)
        if existing is not None:
            bpath = _unique_backup_path(out_abs)
            shutil.copy2(out_abs, bpath)
            backup_path = str(bpath)
        out_abs.write_text(next_content, encoding="utf-8")

    return {
        "ok": True,
        "cliVersion": SDK_VERSION,
        "nonCustodial": True,
        "privateKeysTouched": False,
        "lang": lang,
        "chain": norm_chain,
        "payee": norm_payee,
        "apiUrl": api_base,
        "dryRun": bool(dry_run),
        "action": {
            "kind": "seller_starter",
            "path": str(out_abs),
            "status": status,
            "backupPath": backup_path,
        },
    }


def run_live_check(api_url: Optional[str] = None) -> Dict[str, Any]:
    api_base = _normalize_api_url(api_url)
    ua = f"FideRail-Python-CLI/{SDK_VERSION}"
    client = FideRailClient(api_base, timeout_sec=8.0)
    try:
        health = client.get_health()
    finally:
        client.close()
    if health.get("status") != "ok":
        raise RuntimeError(f"Unexpected /healthz status: {health.get('status')}")

    mcp_req = urllib.request.Request(
        f"{api_base}/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).encode("utf-8"),
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": ua,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(mcp_req, timeout=8.0) as resp:
            mcp_json = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} from {api_base}/mcp") from exc

    tools = (mcp_json.get("result") or {}).get("tools") or []
    if not tools:
        raise RuntimeError("Remote MCP /mcp tools/list returned zero tools")

    indexer = health.get("indexer")
    chains = list(indexer.keys()) if isinstance(indexer, dict) else []
    sr_signing = health.get("stateRootSigning")
    price_val = health.get("priceUsdc")

    return {
        "ok": True,
        "cliVersion": SDK_VERSION,
        "apiUrl": api_base,
        "serverStatus": str(health.get("status")),
        "serverVersion": health.get("version"),
        "priceUsdc": float(price_val) if isinstance(price_val, (int, float)) else None,
        "storageMode": str(health["storageMode"]) if health.get("storageMode") else None,
        "stateRootSigningEnabled": bool(isinstance(sr_signing, dict) and sr_signing.get("enabled")),
        "mcpToolCount": len(tools),
        "indexerChains": chains,
    }


def _parse_args(argv: Sequence[str]) -> Tuple[Dict[str, Any], List[str]]:
    flags: Dict[str, Any] = {}
    positionals: List[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "-h":
            flags["help"] = True
        elif arg == "-v":
            flags["version"] = True
        elif arg.startswith("--"):
            if "=" in arg:
                k, v = arg[2:].split("=", 1)
                flags[k] = v
            else:
                k = arg[2:]
                if k in _VALUE_FLAGS:
                    if i + 1 >= len(argv) or argv[i + 1].startswith("--"):
                        raise ValueError(f"Missing value for flag --{k}")
                    flags[k] = argv[i + 1]
                    i += 1
                else:
                    flags[k] = True
        else:
            positionals.append(arg)
        i += 1
    return flags, positionals


def _get_str_flag(flags: Dict[str, Any], key: str) -> Optional[str]:
    v = flags.get(key)
    return v if isinstance(v, str) else None


def _get_float_flag(flags: Dict[str, Any], key: str) -> Optional[float]:
    v = _get_str_flag(flags, key)
    if v is None:
        return None
    try:
        return float(v)
    except ValueError as exc:
        raise ValueError(f'Flag --{key} must be a number (received "{v}").') from exc


def _print_help() -> None:
    lines = [
        f"fiderail v{SDK_VERSION} — Non-custodial FideRail setup, seller starter & live trust CLI",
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
        "  --lang <py|ts>             Starter language (default: py)",
        "  --chain <base|solana|arbitrum|polygon>  Target settlement chain (default: base)",
        "  --payee <address>          Optional payee wallet address comment hint",
        "  --out <path>               Output file path",
        "  --dir <path>               Working directory (default: cwd)",
        "  --force                    Overwrite an existing modified file (creates backup)",
        "  --dry-run --json           Preview / JSON output",
        "",
        "Non-custodial guarantee: fiderail never asks for, reads, or stores private keys or seed phrases.",
        "",
    ]
    sys.stdout.write("\n".join(lines))


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        args = list(sys.argv[1:] if argv is None else argv)
        flags, positionals = _parse_args(args)

        if flags.get("version") and not positionals:
            sys.stdout.write(f"fiderail v{SDK_VERSION}\n")
            return 0
        if flags.get("help") or not positionals:
            _print_help()
            return 0

        cmd = positionals[0].lower()
        as_json = bool(flags.get("json"))
        api_url = _get_str_flag(flags, "api-url")

        if cmd in ("install", "init"):
            res = run_install(
                target=_get_str_flag(flags, "target"),
                mode=(_get_str_flag(flags, "mode") or "remote").lower(),
                scope=(_get_str_flag(flags, "scope") or "project").lower(),
                project_dir=_get_str_flag(flags, "dir"),
                home_dir=_get_str_flag(flags, "home"),
                api_url=api_url,
                dry_run=bool(flags.get("dry-run")),
                install_skill=not bool(flags.get("no-skill")),
            )
            if as_json:
                sys.stdout.write(json.dumps(res, indent=2) + "\n")
            else:
                mode_lbl = "dry-run" if res["dryRun"] else "applied"
                tgt_lbl = "auto-detected" if res["autoDetected"] else "selected"
                out_lines = [
                    f"FideRail v{res['cliVersion']} ({mode_lbl})",
                    f"Mode: {res['mode']} · Scope: {res['scope']} · API: {res['apiUrl']} · Non-custodial: yes (zero private keys touched)",
                    f"Targets ({tgt_lbl}): {', '.join(res['targets'])}",
                    "",
                ]
                for act in res["actions"]:
                    tag = act["status"].upper().ljust(9)
                    bak = f" (backup: {act['backupPath']})" if act["backupPath"] else ""
                    out_lines.append(f"  [{tag}] {act['kind']}: {act['path']}{bak}")
                out_lines.append("")
                sys.stdout.write("\n".join(out_lines))
            return 0

        if cmd == "seller-init":
            res = run_seller_init(
                lang=(_get_str_flag(flags, "lang") or "py").lower(),
                out=_get_str_flag(flags, "out"),
                project_dir=_get_str_flag(flags, "dir"),
                chain=_get_str_flag(flags, "chain") or "base",
                payee=_get_str_flag(flags, "payee"),
                api_url=api_url,
                dry_run=bool(flags.get("dry-run")),
                force=bool(flags.get("force")),
            )
            if as_json:
                sys.stdout.write(json.dumps(res, indent=2) + "\n")
            else:
                act = res["action"]
                bak = f" (backup: {act['backupPath']})" if act["backupPath"] else ""
                sys.stdout.write(
                    "\n".join(
                        [
                            f"FideRail v{res['cliVersion']} seller-init ({'dry-run' if res['dryRun'] else 'applied'})",
                            f"Language: {res['lang']} · Chain: {res['chain']} · API: {res['apiUrl']} · Non-custodial: yes",
                            f"  [{act['status'].upper()}] {act['path']}{bak}",
                            "",
                        ]
                    )
                )
            return 0

        if cmd in ("check", "health"):
            res = run_live_check(api_url)
            if as_json:
                sys.stdout.write(json.dumps(res, indent=2) + "\n")
            else:
                sys.stdout.write(
                    "\n".join(
                        [
                            f"FideRail Cloud OK · {res['apiUrl']}",
                            f"  Server: v{res.get('serverVersion') or 'unknown'} · Storage: {res.get('storageMode') or 'unknown'} · HTTP 402 overage: ${res.get('priceUsdc') if res.get('priceUsdc') is not None else '?'} USDC",
                            f"  Ed25519 stateRoot signing: {res['stateRootSigningEnabled']} · Remote MCP tools: {res['mcpToolCount']} · Chains: {', '.join(res['indexerChains'])}",
                            "",
                        ]
                    )
                )
            return 0

        client = FideRailClient(_normalize_api_url(api_url), timeout_sec=10.0)
        try:
            if cmd == "trust":
                if len(positionals) < 3:
                    raise ValueError(
                        "Usage: fiderail trust <chain> <address> [--url URL] [--trusted-seeds A,B] [--api-url URL] [--json]"
                    )
                url_flag = _get_str_flag(flags, "url")
                seeds_flag = _get_str_flag(flags, "trusted-seeds")
                profile = client.get_trust(
                    positionals[1],
                    positionals[2],
                    resource_url=url_flag,
                    trusted_seeds=seeds_flag,
                )
                if as_json:
                    sys.stdout.write(json.dumps(profile, indent=2) + "\n")
                else:
                    flags_str = ", ".join(profile.get("riskFlags") or []) or "none"
                    out_lines = [
                        f"{profile['chain']}:{profile['address']}",
                        f"  Found: {profile.get('found')} · Score: {profile.get('creditScore') if profile.get('creditScore') is not None else 'N/A'} · Tier: {profile.get('tier')} · Risk: {profile.get('riskLevel')} · Confidence: {profile.get('confidenceLevel')} ({profile.get('confidence')})",
                        f"  Flags: {flags_str}",
                    ]
                    pt = profile.get("personalizedTrust")
                    if isinstance(pt, dict):
                        out_lines.append(
                            f"  Personalized Trust: score={pt.get('personalizedScore')} ({pt.get('personalizedTier')}) · hhiExempt={pt.get('hhiExemptionApplied')} · reason={pt.get('reason')}"
                        )
                    pts = profile.get("payToStability")
                    if isinstance(pts, dict) and pts.get("status") not in (None, "UNKNOWN"):
                        pts_flags = ", ".join(pts.get("flags") or [])
                        suffix = f" ({pts_flags})" if pts_flags else ""
                        out_lines.append(f"  PayTo Stability: {pts.get('status')}{suffix}")
                    out_lines.append("")
                    sys.stdout.write("\n".join(out_lines))
                return 0

            if cmd == "preflight":
                if len(positionals) < 4:
                    raise ValueError(
                        "Usage: fiderail preflight <chain> <counterparty> <amountUsdc> [--url URL] [--trusted-seeds A,B] [--min-score N] [--max-single N] [--max-daily N] [--allow-unknown-max N] [--json]"
                    )
                policy: Dict[str, Any] = {}
                for flag_key, pol_key in (
                    ("min-score", "minTrustScore"),
                    ("max-single", "maxSingleTxUsdc"),
                    ("max-daily", "maxDailyUsdc"),
                    ("allow-unknown-max", "allowUnknownMaxUsdc"),
                ):
                    val = _get_float_flag(flags, flag_key)
                    if val is not None:
                        policy[pol_key] = val
                spent_today = _get_float_flag(flags, "spent-today") or 0.0
                url_flag = _get_str_flag(flags, "url")
                seeds_flag = _get_str_flag(flags, "trusted-seeds")
                verdict = client.preflight_guard(
                    chain=positionals[1],
                    counterparty=positionals[2],
                    amount_usdc=float(positionals[3]),
                    spent_today_usdc=spent_today,
                    resource_url=url_flag,
                    trusted_seeds=seeds_flag,
                    policy=policy,
                )
                if as_json:
                    sys.stdout.write(json.dumps(verdict, indent=2) + "\n")
                else:
                    tp = verdict.get("trustProfile") or {}
                    out_lines = [
                        f"Decision: {verdict['decision']} · {verdict['chain']}:{verdict['counterparty']} (${verdict['amountUsdc']} USDC)",
                        f"  Reasons: {' | '.join(verdict.get('reasons') or [])}",
                        f"  Counterparty Score: {tp.get('creditScore') if tp.get('creditScore') is not None else 'N/A'} ({tp.get('tier') or 'UNVERIFIED'}) · Remaining Daily Budget: ${verdict.get('remainingDailyBudgetUsdc')}",
                    ]
                    pts = verdict.get("payToStability")
                    if isinstance(pts, dict) and pts.get("status") not in (None, "UNKNOWN"):
                        pts_flags = ", ".join(pts.get("flags") or [])
                        suffix = f" ({pts_flags})" if pts_flags else ""
                        out_lines.append(f"  PayTo Stability: {pts.get('status')}{suffix}")
                    out_lines.append("")
                    sys.stdout.write("\n".join(out_lines))
                return 0

            if cmd == "services":
                svcs = client.discover_services(
                    chain=_get_str_flag(flags, "chain") or "all",
                    q=_get_str_flag(flags, "q") or "",
                    maxPriceUsdc=_get_float_flag(flags, "max-price"),
                    minTrustScore=int(_get_float_flag(flags, "min-score") or 0),
                    excludeFlagged="false" if flags.get("include-flagged") else "true",
                    limit=int(_get_float_flag(flags, "limit") or 10),
                )
                if as_json:
                    sys.stdout.write(json.dumps(svcs, indent=2) + "\n")
                else:
                    items = svcs.get("services") or []
                    sys.stdout.write(
                        f"Found {svcs.get('totalMatched', len(items))} matched x402 services (showing {len(items)}):\n"
                    )
                    for s in items:
                        sys.stdout.write(
                            f"  - [{s.get('chain')}] score={s.get('trustScore', 'N/A')} ${s.get('priceUsdc', '?')} {s.get('name') or s.get('resourceUrl')} -> {s.get('resourceUrl')}\n"
                        )
                return 0

            if cmd == "diagnose":
                if len(positionals) < 2:
                    raise ValueError("Usage: fiderail diagnose <url> [--method GET|POST] [--api-url URL] [--json]")
                method_raw = (_get_str_flag(flags, "method") or "GET").upper()
                if method_raw not in ("GET", "POST"):
                    raise ValueError(f'Invalid --method "{method_raw}". Expected "GET" or "POST".')
                diag = client.diagnose_endpoint(positionals[1], method=method_raw)
                if as_json:
                    sys.stdout.write(json.dumps(diag, indent=2) + "\n")
                else:
                    sys.stdout.write(
                        f"Grade: {diag.get('grade', 'N/A')} · {diag.get('url', positionals[1])} · Compliant 402: {diag.get('compliant402', 'unknown')} · Header bytes: {diag.get('headerBytes', 'N/A')}\n"
                    )
                return 0

            raise ValueError(f'Unknown command "{cmd}". Run "fiderail --help" for usage.')
        finally:
            client.close()
    except Exception as exc:
        sys.stderr.write(f"fiderail error: {exc}\n")
        return 1
