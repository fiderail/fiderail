export type ChainKey = "base" | "solana" | "arbitrum" | "polygon";
export type AssetSymbol = "USDC" | "EURC" | "USDT" | "USDT0";
export type ChainVm = "evm" | "svm";
export type FiatPeg = "USD" | "EUR";
export type RailStatus = "ACTIVE" | "VALIDATING" | "PAUSED" | "DEPRECATED";

export interface StablecoinAssetSpec {
  readonly symbol: AssetSymbol;
  readonly contract: string;
  readonly decimals: number;
  readonly fiatPeg: FiatPeg;
  readonly isPrimaryDefault: boolean;
  readonly status: RailStatus;
}

export interface ChainSpec {
  readonly key: ChainKey;
  readonly name: string;
  readonly caip2: string;
  readonly vm: ChainVm;
  readonly chainId: number | null;
  readonly status: RailStatus;
  readonly indexingMode: string;
  readonly assets: readonly StablecoinAssetSpec[];
}

export interface ConstitutionalRedLine {
  readonly id: string;
  readonly title: string;
  readonly rule: string;
}

export interface RestEndpointSpec {
  readonly method: "GET" | "POST";
  readonly path: string;
  readonly summary: string;
  readonly status: "ACTIVE";
}

export interface McpToolSpec {
  readonly name: string;
  readonly status: "ACTIVE";
  readonly transports: readonly ("stdio" | "streamable-http")[];
}

export interface RiskFlagContractSpec {
  readonly severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW";
  readonly tier: string;
  readonly description: string;
}

export interface FideRailManifest {
  readonly schemaVersion: string;
  readonly updatedAt: string;
  readonly project: {
    readonly name: string;
    readonly packageName: string;
    readonly currentRelease: string;
    readonly tagline: string;
    readonly website: string;
    readonly apiBaseUrl: string;
    readonly repository: string;
    readonly repositoryMirror: string;
    readonly repositories: {
      readonly gitlab: string;
      readonly github: string;
    };
    readonly license: string;
    readonly contacts: {
      readonly general: string;
      readonly security: string;
    };
  };
  readonly constitutionalRedLines: readonly ConstitutionalRedLine[];
  readonly architecture: Record<string, unknown>;
  readonly networkBoundary: {
    readonly maxChains: 4;
    readonly maxAssetsPerChain: 2;
    readonly maxTotalAssets: 8;
    readonly chains: readonly ChainSpec[];
  };
  readonly scoring: {
    readonly deploymentModel: "PROPRIETARY_CLOUD_VERIFIABLE_OUTPUT";
    readonly activeModel: {
      readonly version: string;
      readonly pluggableIntelligenceLayer: boolean;
      readonly scoreRange: {
        readonly min: number;
        readonly max: number;
      };
      readonly defaultFirewallPassScore: number;
      readonly verifiableCommitment: string;
      readonly evaluationDimensions: readonly string[];
      readonly tiers: readonly string[];
      readonly riskFlags: Record<string, RiskFlagContractSpec>;
    };
  };
  readonly pricing: {
    readonly openSourceSdk: string;
    readonly publicFreeTier: string;
    readonly overageMetering: string;
    readonly enterpriseSupport: string;
    readonly meteredOracleUsdc: number;
    readonly meteredEndpoint: string;
  };
  readonly restEndpoints: readonly RestEndpointSpec[];
  readonly mcpTools: readonly McpToolSpec[];
  readonly canonicalDocs: readonly string[];
}

export const FIDERAIL_MANIFEST: FideRailManifest = Object.freeze<FideRailManifest>({
  schemaVersion: "1.0.0",
  updatedAt: "2026-12-06",
  project: {
    name: "FideRail",
    packageName: "fiderail",
    currentRelease: "2.4.4",
    tagline:
      "Local-First Non-Custodial Payment Control Plane & Reliability Infrastructure for AI Agents",
    website: "https://fiderail.com",
    apiBaseUrl: "https://api.fiderail.com",
    repository: "https://github.com/fiderail/fiderail",
    repositoryMirror: "https://gitlab.com/fiderail/fiderail",
    repositories: {
      github: "https://github.com/fiderail/fiderail",
      gitlab: "https://gitlab.com/fiderail/fiderail",
    },
    license: "Apache-2.0",
    contacts: {
      general: "founder@fiderail.com",
      security: "security@fiderail.com",
    },
  },
  constitutionalRedLines: [
    {
      id: "ZERO_CUSTODY",
      title: "Non-Custodial / Zero Fund Touch",
      rule: "Never hold, custody, or access user private keys, session keys, or funds; never operate a centralized custodial payment facilitator, lending book, or underwriting pool; never charge a percentage take rate on agent payments.",
    },
    {
      id: "ZERO_TOKEN",
      title: "No Platform Token",
      rule: "Never issue a platform coin, utility token, or governance token; all pricing and settlement rely strictly on fiat-pegged stablecoins.",
    },
    {
      id: "ZERO_HUMAN_ARBITRATION",
      title: "Zero Human Intervention & Arbitration",
      rule: "Maintainers never act as subjective dispute arbitrators or manually override scores/blacklists; all enforcement, penalties, and verification are deterministic or cryptographically proven.",
    },
    {
      id: "CRYPTOGRAPHIC_VERIFIABILITY",
      title: "Cryptographic Verifiability",
      rule: "Verify delegated capability mandates, salted delivery receipts (fiderail-sar-v2), and per-epoch Merkle stateRoot commitments using deterministic canonical encoding (RFC 8785 JCS) and Ed25519 signatures.",
    },
    {
      id: "CODE_IS_LAW",
      title: "Code Is Law",
      rule: "Open-Core verifiability: 100% Apache-2.0 open-source deterministic client execution guardrails and protocol contracts; proprietary cloud anti-sybil risk intelligence to prevent white-box gaming; cryptographically signed outputs bound to versioned model hashes (modelHash) and Ed25519 Merkle stateRoot commitments.",
    },
    {
      id: "LOCKED_FOUR_CHAINS_EIGHT_STABLECOINS",
      title: "Locked 4 Chains x 2 Stablecoins Boundary",
      rule: "Fixed network and asset boundary of 4 chains (Base, Solana, Arbitrum, Polygon) and 2 fiat-pegged stablecoins per chain (8 assets total). Volatile assets and additional chains are excluded.",
    },
  ],
  architecture: {
    controlPlaneModel: "HYBRID_EDGE_CLOUD",
    corePipeline: [
      "PaymentIntent",
      "AttenuatedMandateVerification",
      "RiskAndIdentityEvaluation",
      "DeterministicVerdictAndAttestation",
    ],
    paymentAdapters: [
      {
        id: "x402",
        status: "ACTIVE",
        description:
          "HTTP 402 payment challenges, buyer Guard-and-Pay, seller middleware, and x402#2299 Trust-Provider hook",
      },
      {
        id: "mcp-pay",
        status: "ACTIVE",
        description: "Paid MCP tool execution guard and delegated mandate verification",
      },
      {
        id: "a2a",
        status: "ACTIVE",
        description: "Agent-to-Agent task payment intent and verifiable delivery envelope",
      },
      {
        id: "session-key",
        status: "ACTIVE",
        description: "Smart-account / ERC-7715 / Solana delegated session key policy guard",
      },
    ],
    delegationModel: {
      name: "Attenuated Capability Delegation Chain",
      modes: ["SPECIFIED", "BOUNDED"],
      properties: [
        "Offline cryptographic verification in microseconds",
        "Strict monotonic attenuation (sub-agent child mandates can only narrow limits, never expand)",
        "Lifecycle state machine: ACTIVE -> SUSPENDED | REVOKED | EXPIRED",
      ],
    },
    cryptographicPrimitives: {
      canonicalEncoding: "RFC 8785 JCS",
      saltedReceiptFormat: "fiderail-sar-v2 (min 128-bit salt + taskId + parentReceiptHash)",
      trustSnapshotCommitment:
        "Ed25519-signed deterministic Merkle stateRoot per recomputation epoch",
      proofTypes: ["ed25519", "eip712"],
      deliveryVerificationTiers: [
        "L0_UNVERIFIED",
        "L1_LIVENESS_PROBE",
        "L2_SIGNED_SAR_TELEMETRY",
        "L2_ACTIVE_CANARY_VERIFIED",
      ],
    },
    runtimeAndStorage: {
      currentRuntime: {
        language: "Node.js >= 22.13 + TypeScript (strict Monorepo) + Python >= 3.9 thin SDK",
        openSourceEdgeLayer:
          "Apache-2.0 runtime-agnostic edge packages (@fiderail/spec, @fiderail/zk-types, @fiderail/core, @fiderail/guard, @fiderail/seller, @fiderail/mcp, Python fiderail) with local SQLite WAL spend ledger, Ed25519 mandates, secret scrubbing, and offline verification",
        proprietaryCloudPlane:
          "Hosted anti-sybil trust oracle, 4-chain indexer, endpoint grader, and Ed25519 stateRoot signing at api.fiderail.com (closed-source risk engine with cryptographically verifiable outputs)",
        edgeCoreRuntime:
          "Runtime-agnostic pure core (@fiderail/spec, @fiderail/zk-types, @fiderail/core — zero Node deps) + RemoteTrustClient with TTL cache & outage degradation",
        clientSdks:
          "TypeScript SDK (@fiderail/core, @fiderail/guard, @fiderail/seller, @fiderail/mcp) + spec-synced zero-dependency Python SDK (sdks/python)",
        edgeLedger:
          "Concurrent-safe embedded SQLite (node:sqlite / Python sqlite3) with atomic reservations, mandate spend tracking, and TTL risk cache",
        mcpTransports: ["stdio", "streamable-http"],
      },
    },
  },
  networkBoundary: {
    maxChains: 4,
    maxAssetsPerChain: 2,
    maxTotalAssets: 8,
    chains: [
      {
        key: "base",
        name: "Base",
        caip2: "eip155:8453",
        vm: "evm",
        chainId: 8453,
        status: "ACTIVE",
        indexingMode: "permit2_and_eip3009_classified",
        assets: [
          {
            symbol: "USDC",
            contract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: true,
            status: "ACTIVE",
          },
          {
            symbol: "EURC",
            contract: "0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42",
            decimals: 6,
            fiatPeg: "EUR",
            isPrimaryDefault: false,
            status: "ACTIVE",
          },
        ],
      },
      {
        key: "solana",
        name: "Solana",
        caip2: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        vm: "svm",
        chainId: null,
        status: "ACTIVE",
        indexingMode: "facilitator_incremental",
        assets: [
          {
            symbol: "USDC",
            contract: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: true,
            status: "ACTIVE",
          },
          {
            symbol: "USDT",
            contract: "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: false,
            status: "ACTIVE",
          },
        ],
      },
      {
        key: "arbitrum",
        name: "Arbitrum",
        caip2: "eip155:42161",
        vm: "evm",
        chainId: 42161,
        status: "ACTIVE",
        indexingMode: "allowlisted_x402_only",
        assets: [
          {
            symbol: "USDC",
            contract: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: true,
            status: "ACTIVE",
          },
          {
            symbol: "USDT0",
            contract: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: false,
            status: "ACTIVE",
          },
        ],
      },
      {
        key: "polygon",
        name: "Polygon",
        caip2: "eip155:137",
        vm: "evm",
        chainId: 137,
        status: "ACTIVE",
        indexingMode: "allowlisted_x402_only",
        assets: [
          {
            symbol: "USDC",
            contract: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: true,
            status: "ACTIVE",
          },
          {
            symbol: "USDT",
            contract: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
            decimals: 6,
            fiatPeg: "USD",
            isPrimaryDefault: false,
            status: "ACTIVE",
          },
        ],
      },
    ],
  },
  scoring: {
    deploymentModel: "PROPRIETARY_CLOUD_VERIFIABLE_OUTPUT",
    activeModel: {
      version: "trust-v3",
      pluggableIntelligenceLayer: true,
      scoreRange: {
        min: 0,
        max: 100,
      },
      defaultFirewallPassScore: 40,
      verifiableCommitment: "Ed25519-signed per-epoch Merkle stateRoot + opaque modelHash",
      evaluationDimensions: [
        "Time-decayed cross-ecosystem payer diversity with internal funding and gas clustering",
        "Organic stablecoin volume and multi-day persistence",
        "Dual transaction and volume concentration dispersion with optional buyer-anchored seed graphs",
        "Multi-hop directed wash-trading cycle and isolated farm detection",
        "Endpoint liveness, paid active canary fulfillment, payTo stability diagnostics, and ticket anomaly drift",
      ],
      tiers: [
        "HIGH_TRUST",
        "MODERATE_TRUST",
        "LOW_HISTORY",
        "FLAGGED_LOOP",
        "FLAGGED_CONCENTRATED",
        "FLAGGED_FARM",
        "UNVERIFIED",
      ],
      riskFlags: {
        RECIPROCAL_LOOP: {
          severity: "CRITICAL",
          tier: "FLAGGED_LOOP",
          description: "Circular or reciprocal wash-trading payment cycles",
        },
        SINGLE_PAYER_CONCENTRATED: {
          severity: "HIGH",
          tier: "FLAGGED_CONCENTRATED",
          description: "Extreme payer or volume concentration from a dominant source",
        },
        ISOLATED_PAYER_FARM: {
          severity: "HIGH",
          tier: "FLAGGED_FARM",
          description: "Cluster of single-target isolated payers exhibiting sybil farm topology",
        },
        BEHAVIOR_DRIFT: {
          severity: "HIGH",
          tier: "MODERATE_TRUST",
          description:
            "Abrupt ticket-size escalation relative to established historical baseline (severe spikes downgrade below firewall pass threshold)",
        },
        MICRO_PING_ONLY: {
          severity: "MEDIUM",
          tier: "ADVISORY_PENALTY",
          description:
            "Predominantly trivial micro-ping stablecoin activity (excluded from Tier 4 organic commerce aggregates)",
        },
        NON_X402_WHALE_FLOW: {
          severity: "MEDIUM",
          tier: "MODERATE_TRUST",
          description: "High-value non-x402 transfer pattern outside verified facilitator channels",
        },
        NEW_WALLET_MATURITY_CAP: {
          severity: "MEDIUM",
          tier: "MODERATE_TRUST",
          description:
            "Score maturity cap applied to newly observed wallets with short on-chain history (excluded from Tier 4 organic commerce aggregates)",
        },
        PAYTO_DRIFT_DETECTED: {
          severity: "HIGH",
          tier: "ENDPOINT_ALERT",
          description:
            "Established x402 endpoint abruptly switched to an unlinked payTo wallet without verified continuity proof",
        },
        CROSS_REGION_PAYTO_MISMATCH: {
          severity: "CRITICAL",
          tier: "ENDPOINT_ALERT",
          description:
            "Multi-region probe egress nodes observed conflicting payTo wallets for the same endpoint within the same observation window",
        },
      },
    },
  },
  pricing: {
    openSourceSdk:
      "Apache-2.0 open-source protocol and local deterministic Edge Guard SDK (@fiderail/guard, @fiderail/core, @fiderail/seller, @fiderail/spec, @fiderail/zk-types, @fiderail/mcp, @fiderail/cli, Python fiderail) — $0 forever. Unrestricted integration and modification for individuals, enterprises, and AI agents; trademark impersonation and unapproved reselling or rebranded redistribution of FideRail cloud intelligence are prohibited.",
    publicFreeTier:
      "Permanent limited free tier on api.fiderail.com governed strictly by technical rate limits (120 req/min general API & /mcp, 6 req/min grader, 10 req/min telemetry) — zero account registration, zero entity or KYC discrimination, best-effort availability (no SLA).",
    overageMetering:
      "Automated paid usage beyond free-tier quotas via HTTP 402 stablecoin settlement ($0.001 USDC/call on GET /v1/trust/{chain}/{address} when overage metering and a payment verifier are configured on the node; otherwise HTTP 429 with Retry-After) or prepaid high-throughput capacity — zero custody, zero percentage take rate on agent payments.",
    enterpriseSupport:
      "Dedicated high-QPS throughput, real-time anomaly webhooks, and custom reliability data feeds via founder@fiderail.com (zero black-box score overrides or manual whitelisting).",
    meteredOracleUsdc: 0.001,
    meteredEndpoint: "/v1/trust/{chain}/{address}",
  },
  restEndpoints: [
    {
      method: "GET",
      path: "/healthz",
      summary: "Live indexer telemetry, dataset freshness, and L1/L2 health summary",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/v1/trust/{chain}/{address}",
      summary:
        "Anti-sybil credit score, confidence, dual HHI metrics, dataCoverage, associatedCredit, Bazaar services, and liveness",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/v1/history/{chain}/{address}",
      summary: "Delta trust score history, risk flag transitions, and latest Merkle stateRoot commitment",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/v1/agents",
      summary: "Paginated cross-chain credit leaderboard with channel, tier, and sort filters",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/v1/services",
      summary: "Search CDP Bazaar, PayAI, and Open Bazaar services enriched with trust and liveness",
      status: "ACTIVE",
    },
    {
      method: "POST",
      path: "/v1/preflight",
      summary: "Simulate pre-flight payment firewall check (ALLOW / WARN / BLOCK)",
      status: "ACTIVE",
    },
    {
      method: "POST",
      path: "/v1/diagnose",
      summary: "Zero-payment x402 endpoint diagnostic grader & Open Bazaar self-submission",
      status: "ACTIVE",
    },
    {
      method: "POST",
      path: "/v1/trust-provider/before-settle",
      summary: "x402#2299 Trust-Provider onBeforeSettle behavioral risk hook",
      status: "ACTIVE",
    },
    {
      method: "POST",
      path: "/v1/telemetry/delivery",
      summary:
        "Report L2 post-payment delivery telemetry (fiderail-sar-v2 required, deduplicated, unverified negative claims quarantined)",
      status: "ACTIVE",
    },
    {
      method: "POST",
      path: "/mcp",
      summary:
        "Remote Streamable HTTP MCP (JSON-RPC 2.0) endpoint exposing the 5 stateless FideRail trust, pre-flight firewall, service discovery, and diagnostic tools (guarded_x402_fetch stays local stdio-only)",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/.well-known/fiderail-keys.json",
      summary:
        "Public Ed25519 verification keys and canonical signing format for Merkle stateRoot commitments",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/.well-known/fiderail-manifest.json",
      summary: "Machine-readable Single Source of Truth (SSOT) manifest for FideRail v2.4.4",
      status: "ACTIVE",
    },
    {
      method: "GET",
      path: "/reports/1m-audit",
      summary: "Published stratified 1M+ On-Chain Agent Payments Audit Report (HTML/Markdown)",
      status: "ACTIVE",
    },
  ],
  mcpTools: [
    { name: "check_agent_trust", status: "ACTIVE", transports: ["stdio", "streamable-http"] },
    { name: "preflight_payment_guard", status: "ACTIVE", transports: ["stdio", "streamable-http"] },
    { name: "list_audited_agents", status: "ACTIVE", transports: ["stdio", "streamable-http"] },
    { name: "discover_trusted_services", status: "ACTIVE", transports: ["stdio", "streamable-http"] },
    { name: "guarded_x402_fetch", status: "ACTIVE", transports: ["stdio"] },
    { name: "diagnose_x402_endpoint", status: "ACTIVE", transports: ["stdio", "streamable-http"] },
  ],
  canonicalDocs: [
    "README.md",
    "CHANGELOG.md",
    "SECURITY.md",
    "TRADEMARK.md",
    "docs/01-scope-and-boundaries.md",
    "docs/02-architecture.md",
    "docs/03-trust-model.md",
    "docs/04-operations.md",
    "docs/05-mcp-tools-and-limits.md",
  ],
});
