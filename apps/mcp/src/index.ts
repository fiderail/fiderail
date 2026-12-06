import { ALL_CHAIN_KEYS, FIDERAIL_MANIFEST } from "@fiderail/spec";
import { clampPolicy, type FirewallPolicy, type TrustEngine } from "@fiderail/core";
import { createSpendLedger, guardedX402Fetch, type SpendLedger } from "@fiderail/guard";

export type DiagnoseEndpointFn = (opts: {
  url: string;
  method?: "GET" | "POST";
  allowPrivateHosts?: boolean;
  proxyUrl?: string;
  proxyToken?: string;
}) => Promise<Record<string, unknown>>;

export const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"] as const;
export const PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0];
export const SERVER_INFO = Object.freeze({
  name: "fiderail-mcp",
  version: FIDERAIL_MANIFEST.project.currentRelease,
});

export function negotiateProtocolVersion(requested?: unknown): string {
  if (
    typeof requested === "string" &&
    (SUPPORTED_PROTOCOL_VERSIONS as readonly string[]).includes(requested)
  ) {
    return requested;
  }
  return PROTOCOL_VERSION;
}

export function loadHostPolicyFromEnv(env: NodeJS.ProcessEnv = process.env): FirewallPolicy {
  const host: FirewallPolicy = {};
  if (env.FIDERAIL_HOST_MAX_SINGLE_USDC !== undefined && env.FIDERAIL_HOST_MAX_SINGLE_USDC !== "") {
    host.maxSingleTxUsdc = Number(env.FIDERAIL_HOST_MAX_SINGLE_USDC);
  }
  if (env.FIDERAIL_HOST_MAX_DAILY_USDC !== undefined && env.FIDERAIL_HOST_MAX_DAILY_USDC !== "") {
    host.maxDailyUsdc = Number(env.FIDERAIL_HOST_MAX_DAILY_USDC);
  }
  if (env.FIDERAIL_HOST_MIN_TRUST_SCORE !== undefined && env.FIDERAIL_HOST_MIN_TRUST_SCORE !== "") {
    host.minTrustScore = Number(env.FIDERAIL_HOST_MIN_TRUST_SCORE);
  }
  if (env.FIDERAIL_HOST_HITL_ABOVE_USDC !== undefined && env.FIDERAIL_HOST_HITL_ABOVE_USDC !== "") {
    host.hitlAboveUsdc = Number(env.FIDERAIL_HOST_HITL_ABOVE_USDC);
  }
  if (env.FIDERAIL_HOST_ALLOWED_ASSETS) {
    host.allowedAssets = env.FIDERAIL_HOST_ALLOWED_ASSETS.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (env.FIDERAIL_HOST_BLOCK_LOOPS === "true") {
    host.blockLoops = true;
  }
  if (env.FIDERAIL_HOST_TRUSTED_SEEDS) {
    host.trustedSeeds = env.FIDERAIL_HOST_TRUSTED_SEEDS.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  return host;
}

const CHAIN_ENUM = [...ALL_CHAIN_KEYS];
const CHAIN_FILTER_ENUM = ["all", ...ALL_CHAIN_KEYS];

export const MCP_TOOLS = [
  {
    name: "check_agent_trust",
    description:
      "Look up the cross-chain (Base, Solana, Arbitrum, or Polygon) anti-sybil trust score, HHI payer concentration, USD volume, Bazaar service listing, and risk flags for an AI agent or x402 service wallet before paying it.",
    inputSchema: {
      type: "object",
      properties: {
        chain: {
          type: "string",
          enum: CHAIN_ENUM,
          description: "Target blockchain network ('base', 'solana', 'arbitrum', or 'polygon').",
        },
        address: {
          type: "string",
          description: "Counterparty wallet address (0x... on EVM chains or Base58 pubkey on Solana).",
        },
        resourceUrl: {
          type: "string",
          description: "Optional x402 endpoint URL for endpoint-to-payTo drift and cross-region hijack verification.",
        },
        trustedSeeds: {
          type: "array",
          items: { type: "string" },
          maxItems: 10,
          description: "Optional 2-5 established service provider addresses trusted by the buyer for personalized trust-graph scoring.",
        },
      },
      required: ["chain", "address"],
    },
  },
  {
    name: "preflight_payment_guard",
    description:
      "Pre-flight payment firewall. Evaluates a planned stablecoin payment against hard single-tx/daily spending caps, counterparty trust score, reciprocal wash-trading loops, and single-payer concentration before signing.",
    inputSchema: {
      type: "object",
      properties: {
        chain: {
          type: "string",
          enum: CHAIN_ENUM,
          description: "Target blockchain network ('base', 'solana', 'arbitrum', or 'polygon').",
        },
        counterparty: { type: "string", description: "Recipient agent/API wallet address." },
        amountUsdc: { type: "number", description: "Requested payment amount in USD/USDC (e.g. 0.05)." },
        spentTodayUsdc: { type: "number", description: "Optional cumulative USD already spent today (default 0)." },
        resourceUrl: {
          type: "string",
          description: "Optional x402 endpoint URL for endpoint-to-payTo drift and cross-region hijack verification.",
        },
        trustedSeeds: {
          type: "array",
          items: { type: "string" },
          maxItems: 10,
          description: "Optional 2-5 established service provider addresses trusted by the buyer for personalized trust-graph scoring (clamped by host policy if configured).",
        },
        maxSingleTxUsdc: { type: "number", description: "Optional single-transaction hard cap (default 1.0)." },
        maxDailyUsdc: { type: "number", description: "Optional daily budget hard cap (default 10.0)." },
        minTrustScore: { type: "number", description: "Optional minimum required trust score 0-100 (default 40)." },
      },
      required: ["chain", "counterparty", "amountUsdc"],
    },
  },
  {
    name: "list_audited_agents",
    description:
      "List audited AI agent / x402 payee wallets across Base, Solana, Arbitrum, and Polygon sorted by anti-sybil trust score.",
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", enum: CHAIN_FILTER_ENUM, description: "Chain filter (default 'all')." },
        minScore: { type: "number", description: "Minimum trust score (0-100). Default 0." },
        excludeFlagged: { type: "boolean", description: "Exclude wallets flagged for loops or concentration." },
        limit: { type: "number", description: "Max results to return (1-100). Default 15." },
      },
    },
  },
  {
    name: "discover_trusted_services",
    description:
      "Search x402 Bazaar, PayAI, and Open Bazaar service capabilities joined with live cross-chain anti-sybil trust scores, ranked by verified reputation and price.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Keyword to search in service name, description, tags, or URL." },
        chain: { type: "string", enum: CHAIN_FILTER_ENUM, description: "Filter by chain (default 'all')." },
        maxPriceUsdc: { type: "number", description: "Optional maximum price per call in USD/USDC." },
        minTrustScore: { type: "number", description: "Optional minimum anti-sybil trust score (0-100)." },
        excludeFlagged: { type: "boolean", description: "Exclude flagged services. Default true." },
        limit: { type: "number", description: "Max results (1-100). Default 15." },
      },
    },
  },
  {
    name: "guarded_x402_fetch",
    description:
      "Non-custodial Guard-and-Pay probe for x402 URLs. Requests the endpoint, parses any HTTP 402 quote across all 4 locked chains, evaluates it against FideRail trust & daily budget caps, and returns ALLOW/WARN/BLOCK before any local wallet signing.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target x402 HTTP endpoint URL." },
        method: { type: "string", enum: ["GET", "POST"], description: "HTTP method (default GET)." },
        preferredChain: { type: "string", enum: CHAIN_ENUM, description: "Preferred payment chain (default 'base')." },
        maxSingleTxUsdc: { type: "number", description: "Optional single-transaction hard cap (default 1.0)." },
        maxDailyUsdc: { type: "number", description: "Optional daily budget hard cap (default 10.0)." },
        minTrustScore: { type: "number", description: "Optional minimum required trust score 0-100 (default 40)." },
      },
      required: ["url"],
    },
  },
  {
    name: "diagnose_x402_endpoint",
    description:
      "Zero-payment diagnostic grader for an x402 HTTP endpoint. Checks 402 compliance, PAYMENT-REQUIRED header size limits (8KB aiohttp / 16KB Node), Bazaar schema quirks, and price consistency.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "Target public x402 HTTP(S) endpoint URL." },
        method: { type: "string", enum: ["GET", "POST"], description: "HTTP method (default GET)." },
      },
      required: ["url"],
    },
  },
];

export const REMOTE_MCP_TOOLS = MCP_TOOLS.filter((tool) => tool.name !== "guarded_x402_fetch");

const MCP_MAX_URL_LENGTH = 2048;
const MCP_DANGEROUS_INPUT_CHARS_RE =
  /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
const MCP_DANGEROUS_ENCODED_URL_RE = /%(?:00|0a|0d)/i;

function parseOptionalMcpResourceUrl(raw: unknown): string | undefined {
  if (raw === undefined || raw === null || raw === "") return undefined;
  if (typeof raw !== "string") {
    throw new Error("resourceUrl must be a string.");
  }
  const trimmed = raw.trim();
  if (
    trimmed.length > MCP_MAX_URL_LENGTH ||
    MCP_DANGEROUS_INPUT_CHARS_RE.test(trimmed) ||
    MCP_DANGEROUS_ENCODED_URL_RE.test(trimmed)
  ) {
    throw new Error("resourceUrl contains disallowed encoding or exceeds length limit.");
  }
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(trimmed);
  } catch {
    throw new Error("resourceUrl must be a valid http(s) URL.");
  }
  if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
    throw new Error("resourceUrl must use http or https.");
  }
  return trimmed;
}

function parseOptionalMcpTrustedSeeds(raw: unknown): string[] | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!Array.isArray(raw)) {
    throw new Error("trustedSeeds must be an array of wallet address strings.");
  }
  if (raw.length > 10) {
    throw new Error("At most 10 trustedSeeds addresses may be specified.");
  }
  const out: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") {
      throw new Error("trustedSeeds entries must be strings.");
    }
    const trimmed = item.trim();
    if (!trimmed) continue;
    if (MCP_DANGEROUS_INPUT_CHARS_RE.test(trimmed) || trimmed.length > 128) {
      throw new Error("trustedSeeds contains invalid characters or length.");
    }
    out.push(trimmed);
  }
  return out;
}

export function createMcpToolHandler({
  engine,
  spendLedger = createSpendLedger(":memory:"),
  hostPolicy = loadHostPolicyFromEnv(),
  allowPrivateProbeHosts = false,
  remoteMode = false,
  probeProxyUrl = "",
  probeProxyToken = "",
  diagnoseFn,
}: {
  engine: TrustEngine;
  spendLedger?: SpendLedger;
  hostPolicy?: FirewallPolicy;
  allowPrivateProbeHosts?: boolean;
  remoteMode?: boolean;
  probeProxyUrl?: string;
  probeProxyToken?: string;
  diagnoseFn?: DiagnoseEndpointFn;
}) {
  return async function handleToolCall(name: string, args: Record<string, any> = {}) {
    if (name === "check_agent_trust") {
      const resourceUrl = parseOptionalMcpResourceUrl(args.resourceUrl);
      const rawSeeds = parseOptionalMcpTrustedSeeds(args.trustedSeeds);
      const policy =
        Object.keys(hostPolicy).length > 0
          ? clampPolicy(hostPolicy, rawSeeds ? { trustedSeeds: rawSeeds } : {})
          : rawSeeds
            ? { trustedSeeds: rawSeeds }
            : {};
      const effectiveSeeds = policy.trustedSeeds && policy.trustedSeeds.length > 0
        ? policy.trustedSeeds
        : undefined;
      return await engine.getAgentTrust(
        args.chain,
        args.address,
        resourceUrl || effectiveSeeds
          ? {
              ...(resourceUrl ? { resourceUrl } : {}),
              ...(effectiveSeeds ? { trustedSeeds: effectiveSeeds } : {}),
            }
          : undefined
      );
    }
    if (name === "preflight_payment_guard") {
      const callerPolicy: FirewallPolicy = {};
      if (args.maxSingleTxUsdc !== undefined) callerPolicy.maxSingleTxUsdc = args.maxSingleTxUsdc;
      if (args.maxDailyUsdc !== undefined) callerPolicy.maxDailyUsdc = args.maxDailyUsdc;
      if (args.minTrustScore !== undefined) callerPolicy.minTrustScore = args.minTrustScore;
      const rawSeeds = parseOptionalMcpTrustedSeeds(args.trustedSeeds);
      if (rawSeeds !== undefined) callerPolicy.trustedSeeds = rawSeeds;
      const resourceUrl = parseOptionalMcpResourceUrl(args.resourceUrl);
      const policy =
        Object.keys(hostPolicy).length > 0 ? clampPolicy(hostPolicy, callerPolicy) : callerPolicy;
      return await engine.preflightPaymentGuard({
        chain: args.chain,
        counterparty: args.counterparty,
        amountUsdc: args.amountUsdc,
        spentTodayUsdc: args.spentTodayUsdc ?? 0,
        ...(resourceUrl ? { resourceUrl } : {}),
        ...(policy.trustedSeeds && policy.trustedSeeds.length > 0
          ? { trustedSeeds: policy.trustedSeeds }
          : {}),
        policy,
      });
    }
    if (name === "list_audited_agents") {
      return await engine.listAuditedAgents({
        chain: args.chain ?? "all",
        minScore: args.minScore ?? 0,
        excludeFlagged: Boolean(args.excludeFlagged),
        limit: args.limit ?? 15,
      });
    }
    if (name === "discover_trusted_services") {
      return await engine.discoverTrustedServices({
        query: args.query ?? "",
        chain: args.chain ?? "all",
        maxPriceUsdc: args.maxPriceUsdc ?? null,
        minTrustScore: args.minTrustScore ?? 0,
        excludeFlagged: args.excludeFlagged ?? true,
        limit: args.limit ?? 15,
      });
    }
    if (name === "guarded_x402_fetch") {
      if (remoteMode) {
        throw new Error(
          "guarded_x402_fetch is disabled on the public remote /mcp endpoint for non-custodial security. Run local stdio MCP (@fiderail/mcp) or @fiderail/guard locally."
        );
      }
      const policy: FirewallPolicy = {};
      if (args.maxSingleTxUsdc !== undefined) policy.maxSingleTxUsdc = args.maxSingleTxUsdc;
      if (args.maxDailyUsdc !== undefined) policy.maxDailyUsdc = args.maxDailyUsdc;
      if (args.minTrustScore !== undefined) policy.minTrustScore = args.minTrustScore;
      return await guardedX402Fetch({
        url: args.url,
        method: args.method || "GET",
        preferredChain: args.preferredChain || "base",
        engine,
        ledger: spendLedger,
        policy,
        hostPolicy: Object.keys(hostPolicy).length > 0 ? hostPolicy : null,
      });
    }
    if (name === "diagnose_x402_endpoint") {
      if (!args.url || typeof args.url !== "string") {
        throw new Error("A valid target url is required.");
      }
      const targetUrl = args.url.trim();
      if (
        !targetUrl ||
        targetUrl.length > MCP_MAX_URL_LENGTH ||
        MCP_DANGEROUS_INPUT_CHARS_RE.test(targetUrl) ||
        MCP_DANGEROUS_ENCODED_URL_RE.test(targetUrl)
      ) {
        throw new Error("Target url contains disallowed encoding or exceeds length limit.");
      }
      const rawMethod =
        args.method === undefined ? "GET" : String(args.method).trim().toUpperCase();
      if (rawMethod !== "GET" && rawMethod !== "POST") {
        throw new Error('Unsupported HTTP method. Expected "GET" or "POST".');
      }
      if (diagnoseFn) {
        return await diagnoseFn({
          url: targetUrl,
          method: rawMethod,
          allowPrivateHosts: allowPrivateProbeHosts,
          proxyUrl: probeProxyUrl,
          proxyToken: probeProxyToken,
        });
      }
      if (typeof engine.diagnoseEndpoint === "function") {
        return await engine.diagnoseEndpoint({
          url: targetUrl,
          method: rawMethod,
        });
      }
      throw new Error(
        "diagnose_x402_endpoint requires either FIDERAIL_API_URL (RemoteTrustClient) or an injected diagnoseFn."
      );
    }
    throw new Error(`Unknown tool: ${name}`);
  };
}

export interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, any>;
}

export interface JsonRpcResponse {
  jsonrpc: "2.0";
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string };
}

/**
 * Transport-agnostic MCP JSON-RPC 2.0 dispatcher shared by both `stdio` and `Streamable HTTP` (`/mcp`).
 * Returns `null` for notifications (no response required), a single response object, or a batch array.
 */
export function createMcpJsonRpcHandler(opts: {
  engine: TrustEngine;
  spendLedger?: SpendLedger;
  hostPolicy?: FirewallPolicy;
  allowPrivateProbeHosts?: boolean;
  remoteMode?: boolean;
  probeProxyUrl?: string;
  probeProxyToken?: string;
  diagnoseFn?: DiagnoseEndpointFn;
  maxBatchSize?: number;
  maxDiagnoseCallsPerBatch?: number;
}) {
  const remoteMode = Boolean(opts.remoteMode);
  const maxBatchSize = Math.max(1, Number(opts.maxBatchSize ?? (remoteMode ? 5 : 50)));
  const maxDiagnoseCallsPerBatch = Math.max(
    1,
    Number(opts.maxDiagnoseCallsPerBatch ?? (remoteMode ? 1 : 10))
  );
  const visibleTools = remoteMode ? REMOTE_MCP_TOOLS : MCP_TOOLS;
  const handleToolCall = createMcpToolHandler(opts);

  async function handleSingle(req: JsonRpcRequest): Promise<JsonRpcResponse | null> {
    if (!req || typeof req !== "object") {
      return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
    }
    const { id, method, params } = req;
    const isNotification = id === undefined || id === null;

    if (method === "initialize") {
      const protocolVersion = negotiateProtocolVersion(params?.protocolVersion);
      return isNotification
        ? null
        : {
            jsonrpc: "2.0",
            id,
            result: {
              protocolVersion,
              capabilities: { tools: {} },
              serverInfo: SERVER_INFO,
            },
          };
    }

    if (method === "notifications/initialized") {
      return null;
    }

    if (method === "ping") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: {} };
    }

    if (method === "tools/list") {
      return isNotification ? null : { jsonrpc: "2.0", id, result: { tools: visibleTools } };
    }

    if (method === "tools/call") {
      if (isNotification) return null;
      try {
        const output = await handleToolCall(params?.name, params?.arguments);
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
            isError: false,
          },
        };
      } catch (err: any) {
        return {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: `Error: ${err.message}` }],
            isError: true,
          },
        };
      }
    }

    if (isNotification) return null;
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${String(method || "")}` },
    };
  }

  return async function dispatchMcpJsonRpc(
    payload: JsonRpcRequest | JsonRpcRequest[]
  ): Promise<JsonRpcResponse | JsonRpcResponse[] | null> {
    if (Array.isArray(payload)) {
      if (payload.length === 0) {
        return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Empty batch" } };
      }
      if (payload.length > maxBatchSize) {
        return {
          jsonrpc: "2.0",
          id: null,
          error: { code: -32600, message: `Batch size exceeds maximum of ${maxBatchSize} requests` },
        };
      }
      const diagnoseCalls = payload.filter(
        (item) => item?.method === "tools/call" && item?.params?.name === "diagnose_x402_endpoint"
      ).length;
      if (diagnoseCalls > maxDiagnoseCallsPerBatch) {
        return {
          jsonrpc: "2.0",
          id: null,
          error: {
            code: -32600,
            message: `Batch may contain at most ${maxDiagnoseCallsPerBatch} diagnose_x402_endpoint call(s)`,
          },
        };
      }
      const results: JsonRpcResponse[] = [];
      for (const item of payload) {
        const r = await handleSingle(item);
        if (r !== null) results.push(r);
      }
      return results.length > 0 ? results : null;
    }
    return handleSingle(payload);
  };
}
