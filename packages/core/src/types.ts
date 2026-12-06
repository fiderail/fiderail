import type { AssetSymbol, ChainKey } from "@fiderail/spec";
import type {
  DeliveryVerificationTier,
  MerkleInclusionProof,
  MerkleProofStep,
  ProofEnvelope,
  ProofType,
  SettlementAttestationReceiptV1,
  SettlementAttestationReceiptV2,
  TrustStateRootCommitment,
  VerificationFailureCode,
} from "@fiderail/zk-types";

export type { MerkleInclusionProof, MerkleProofStep };

export type TrustTier =
  | "HIGH_TRUST"
  | "MODERATE_TRUST"
  | "LOW_HISTORY"
  | "FLAGGED_FARM"
  | "FLAGGED_CONCENTRATED"
  | "FLAGGED_LOOP"
  | "UNVERIFIED";

export type ConfidenceLevel = "LOW" | "MEDIUM" | "HIGH";
export type RiskLevel = "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";

export type FirewallDecision = "ALLOW" | "WARN" | "BLOCK";

export type PaymentProtocol = "x402" | "mcp-pay" | "a2a" | "session-key" | "direct";

export type ConfirmationStatus = "CONFIRMED" | "FINALIZED" | "REORGED";

export interface PaymentRecord {
  chain: ChainKey;
  txId: string;
  eventIndex?: number;
  assetContract?: string;
  assetSymbol?: AssetSymbol;
  amountRaw?: string;
  amountUsd?: number;
  /** Backward-compatible USD/USDC alias */
  amountUsdc?: number;
  amount_usdc?: number;
  blockNumber?: number | null;
  blockTime?: number | null;
  block_time?: number | null;
  confirmationStatus?: ConfirmationStatus;
  channel: string;
  facilitator?: string | null;
  relayer?: string | null;
  payer: string;
  payee: string;
  hasMemo?: boolean;
}

export interface AgentMetrics {
  txCount: number;
  totalUsdc: number;
  totalUsd?: number;
  uniquePayers: number;
  logicalPayers?: number;
  effectiveUniquePayers?: number;
  crossEcoPayers?: number;
  isolatedPayerRatio?: number;
  medianTicketUsdc: number;
  hhi: number;
  txHhi?: number;
  volumeHhi?: number;
  top1PayerShare: number;
  top1PayerVolumeShare?: number;
  activeSpanHours: number;
  activeUtcDays: number;
  recent30dTxCount?: number;
  recent30dUsd?: number;
  decayedUsd?: number;
}

export interface DataCoverageMetadata {
  chain: ChainKey;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  activeSpanHours: number;
  activeUtcDays: number;
  txCount: number;
  uniquePayers: number;
  crossEcoPayers: number;
  isolatedPayerRatio: number;
  verifiedX402: boolean;
}

export interface AssociatedCreditEndorsement {
  endorsementId: string;
  parentChain: ChainKey;
  parentAddress: string;
  childChain: ChainKey;
  childAddress: string;
  discountFactor: number;
  maxEndorsedScore: number;
  maxEndorsedSingleTxUsd: number;
  ruleVersion: string;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED";
  issuedAt: string;
  expiresAt: string;
  proofType: ProofType;
  proofPayload?: Record<string, unknown> | null;
}

export interface AssociatedCreditView {
  source: "ASSOCIATED_CREDIT";
  endorsementId: string;
  parentChain: ChainKey;
  parentAddress: string;
  parentCreditScore: number | null;
  effectiveEndorsedScore: number;
  maxEndorsedSingleTxUsd: number;
  discountFactor: number;
  ruleVersion: string;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED" | "EXPIRED";
  contagionSlashed: boolean;
  reason: string;
  expiresAt: string;
}

export interface AgentTrustProfile {
  chain: ChainKey;
  address: string;
  creditScore: number;
  confidence?: number;
  confidenceLevel?: ConfidenceLevel;
  riskLevel?: RiskLevel;
  tier: TrustTier;
  channels: string[];
  metrics: AgentMetrics;
  dataCoverage?: DataCoverageMetadata;
  riskFlags: string[];
  erc8004Registered: boolean;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  sourceSnapshot: string | null;
  source: string;
  modelVersion?: string;
  modelHash?: string;
}

export interface TrustScoreHistoryEntry {
  id?: number;
  chain: ChainKey;
  address: string;
  modelVersion: string;
  previousScore: number | null;
  currentScore: number;
  reasonCodes: string[];
  recordedAt: string;
}

export interface TrustScoringContext {
  erc8004OwnerSet?: ReadonlySet<string>;
  source?: string;
  referenceTimeSec?: number;
}

/**
 * Pluggable Risk Intelligence Scorer interface.
 * Decouples deterministic protocol enforcement from evolving anti-sybil models.
 */
export interface TrustScorer {
  readonly modelVersion: string;
  readonly modelHash: string;
  scoreChain(
    chain: ChainKey,
    payments: Iterable<PaymentRecord>,
    context?: TrustScoringContext
  ): AgentTrustProfile[];
}

export interface ServiceCapability {
  chain: ChainKey;
  address: string;
  resourceUrl: string;
  serviceName: string | null;
  description: string | null;
  method: string | null;
  priceUsdc: number | null;
  assetSymbol?: AssetSymbol | null;
  tags: string[];
  source: string;
  lastUpdated: string | null;
  syncedAt?: string;
}

export interface ServiceSummary {
  serviceCount: number;
  primaryServiceName: string | null;
  primaryDescription: string | null;
  primaryResourceUrl: string;
  minPriceUsdc: number | null;
  tags?: string[];
  sources?: string[];
}

export interface ServiceLiveness {
  chain: ChainKey;
  address: string;
  resourceUrl: string;
  livenessStatus: string;
  lastHttpStatus: number | null;
  lastLatencyMs: number | null;
  probeTotal: number;
  probeHealthy: number;
  livenessRate: number | null;
  deliveryReportsTotal: number;
  deliveryReportsOk: number;
  deliverySuccessRate: number | null;
  headerBytes: number | null;
  aiohttpSafe: boolean | null;
  nodeHttpSafe: boolean | null;
  observedPriceUsdc: number | null;
  diagnosticFlags: string[];
  lastError: string | null;
  lastProbedAt: string | null;
  updatedAt: string;
}

export interface AddressLivenessSummary {
  probedEndpoints: number;
  healthyEndpoints: number;
  downEndpoints: number;
  avgLatencyMs: number | null;
  deliveryReportsTotal: number;
  deliverySuccessRate: number | null;
}

export type CanaryHealthStatus = "VERIFIED" | "DEGRADED" | "FAILING" | "UNPROBED";

export type PayToStabilityStatus =
  | "STABLE"
  | "OBSERVING"
  | "ROTATED_VERIFIED"
  | "DRIFT_DETECTED"
  | "CROSS_REGION_MISMATCH"
  | "UNKNOWN";

export interface EndpointPayToStability {
  endpointKey: string;
  chain: ChainKey;
  status: PayToStabilityStatus;
  flags: string[];
  establishedPayTo: string | null;
  currentPayTo: string | null;
  candidatePayTo?: string | null;
  distinctPayToCount: number;
  continuityVerified: boolean;
  observedRegions: string[];
  conflictingRegions: string[];
  firstSeenAt: string | null;
  lastObservedAt: string | null;
}

export interface AddressPayToStabilitySummary {
  status: PayToStabilityStatus;
  flags: string[];
  trackedEndpoints: number;
  stableEndpoints: number;
  driftedEndpoints: number;
  mismatchEndpoints: number;
  affectedEndpoints: string[];
  continuityVerified: boolean;
  lastObservedAt: string | null;
  evaluatedEndpoint?: EndpointPayToStability | null;
}

export interface EndpointCanarySummary {
  status: CanaryHealthStatus;
  deliveryVerificationLevel: DeliveryVerificationTier;
  probes7dTotal: number;
  probes7dOk: number;
  fulfillmentRate7d: number | null;
  probes30dTotal: number;
  probes30dOk: number;
  fulfillmentRate30d: number | null;
  consecutiveFailures: number;
  consecutiveFailureAlert: boolean;
  avgLatencyMs: number | null;
  lastLatencyMs: number | null;
  lastHttpStatus: number | null;
  lastVerifiedAt: string | null;
  lastProbedAt: string | null;
  lastFailureReason: string | null;
}

export interface AddressCanarySummary {
  status: CanaryHealthStatus;
  deliveryVerificationLevel: DeliveryVerificationTier;
  verifiedEndpoints: number;
  failingEndpoints: number;
  probes7dTotal: number;
  probes7dOk: number;
  fulfillmentRate7d: number | null;
  probes30dTotal: number;
  probes30dOk: number;
  fulfillmentRate30d: number | null;
  maxConsecutiveFailures: number;
  consecutiveFailureAlert: boolean;
  avgLatencyMs: number | null;
  lastVerifiedAt: string | null;
  lastProbedAt: string | null;
}

export interface EnrichedServiceCapability extends ServiceCapability {
  livenessStatus: string;
  livenessRate: number | null;
  lastLatencyMs: number | null;
  deliveryReportsTotal: number;
  deliverySuccessRate: number | null;
  headerBytes: number | null;
  aiohttpSafe: boolean | null;
  nodeHttpSafe: boolean | null;
  observedPriceUsdc: number | null;
  diagnosticFlags: string[];
  deliveryVerificationLevel?: DeliveryVerificationTier;
  canarySummary?: EndpointCanarySummary | null;
  payToStability?: EndpointPayToStability | null;
}

export interface PersonalizedTrustOverlay {
  seedCount: number;
  validSeeds: string[];
  sharedPayersCount: number;
  sharedLogicalPayersCount: number;
  sharedSeedSpendUsd: number;
  sharedTargetSpendUsd: number;
  seedOverlapRatio: number;
  personalizedScore: number;
  personalizedTier: TrustTier;
  hhiExemptionApplied: boolean;
  reason: string;
}

export interface AgentTrustLookupResult {
  found: boolean;
  chain: ChainKey;
  address: string;
  creditScore: number | null;
  confidence: number;
  confidenceLevel: ConfidenceLevel;
  riskLevel: RiskLevel;
  tier: TrustTier;
  channels: string[];
  metrics: AgentMetrics | null;
  dataCoverage: DataCoverageMetadata | null;
  associatedCredit: AssociatedCreditView | null;
  riskFlags: string[];
  erc8004Registered?: boolean;
  firstSeenAt?: string | null;
  lastSeenAt?: string | null;
  sourceSnapshot?: string | null;
  source?: string;
  modelVersion?: string;
  modelHash?: string;
  bazaarListed: boolean;
  serviceSummary: ServiceSummary | null;
  livenessSummary: AddressLivenessSummary | null;
  deliveryVerificationLevel?: DeliveryVerificationTier;
  canarySummary?: AddressCanarySummary | null;
  payToStability?: AddressPayToStabilitySummary | null;
  personalizedTrust?: PersonalizedTrustOverlay | null;
  services: EnrichedServiceCapability[];
  summary: string;
}

export interface FirewallPolicy {
  maxSingleTxUsdc?: number;
  maxDailyUsdc?: number;
  minTrustScore?: number;
  blockLoops?: boolean;
  blockPayToDrift?: boolean;
  blockSinglePayerConcentratedAboveUsdc?: number;
  allowUnknownMaxUsdc?: number;
  allowlist?: string[];
  blocklist?: string[];
  trustedSeeds?: string[];
  allowedAssets?: string[];
  strictAssetCheck?: boolean;
  hitlAboveUsdc?: number | null;
  blockOutboundSecrets?: boolean;
  blockPii?: boolean;
  idempotencyWindowSec?: number;
  maxConsecutiveFailures?: number;
  circuitBreakerCooldownSec?: number;
}

export interface ResolvedFirewallPolicy {
  maxSingleTxUsdc: number;
  maxDailyUsdc: number;
  minTrustScore: number;
  blockLoops: boolean;
  blockPayToDrift?: boolean;
  blockSinglePayerConcentratedAboveUsdc: number;
  allowUnknownMaxUsdc: number;
  allowlist: string[];
  blocklist: string[];
  trustedSeeds?: string[];
  allowedAssets?: string[];
  strictAssetCheck?: boolean;
  hitlAboveUsdc?: number | null;
  blockOutboundSecrets?: boolean;
  blockPii?: boolean;
  idempotencyWindowSec?: number;
  maxConsecutiveFailures?: number;
  circuitBreakerCooldownSec?: number;
}

export interface PaymentIntent {
  intentId: string;
  taskId?: string | null;
  protocol: PaymentProtocol;
  chain: ChainKey;
  assetContract: string;
  assetSymbol: AssetSymbol;
  amountRaw: string;
  amountUsd: number;
  payer?: string | null;
  payee: string;
  resourceUrl?: string | null;
  domain?: string | null;
  serviceTags?: string[];
  metadataHash?: string | null;
}

export type MandateMode = "SPECIFIED" | "BOUNDED";
export type MandateStatus = "ACTIVE" | "SUSPENDED" | "REVOKED" | "EXPIRED";

export interface MandateConstraints {
  maxSingleTxUsd: number;
  maxTotalUsd: number;
  allowedChains: ChainKey[];
  allowedAssets: string[];
  allowedPayees?: string[];
  allowedDomains?: string[];
  allowedServiceTags?: string[];
  minTrustScore: number;
  blockLoops: boolean;
}

export interface AttenuatedMandate {
  mandateId: string;
  parentMandateId?: string | null;
  rootIssuer: string;
  subject: string;
  mode: MandateMode;
  status: MandateStatus;
  constraints: MandateConstraints;
  issuedAt: string;
  expiresAt: string;
  proofType: ProofType;
  proof?: string | null;
}

export interface MandateValidationResult {
  valid: boolean;
  failureCode: VerificationFailureCode | null;
  reasons: string[];
  effectiveConstraints: MandateConstraints | null;
}

export interface PreflightGuardResult {
  decision: FirewallDecision;
  chain: ChainKey;
  counterparty: string;
  amountUsdc: number;
  assetSymbol?: AssetSymbol;
  remainingDailyBudgetUsdc: number;
  reasons: string[];
  resourceUrl?: string | null;
  payToStability?: AddressPayToStabilitySummary | EndpointPayToStability | null;
  trustProfile: AgentTrustLookupResult;
  policyApplied: ResolvedFirewallPolicy;
}

export interface ControlPlaneVerdict {
  decision: FirewallDecision;
  intent: PaymentIntent;
  mandateCheck: MandateValidationResult | null;
  firewallCheck: PreflightGuardResult;
  reasons: string[];
  evaluatedAt: string;
  proofEnvelope?: ProofEnvelope | null;
}

export interface ChainCountMap {
  base: number;
  solana: number;
  arbitrum: number;
  polygon: number;
  total: number;
}

export interface PayerActivitySummary {
  chain: ChainKey;
  address: string;
  txCount: number;
  distinctPayees: number;
  totalUsd: number;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  activeUtcDays: number;
  hasReciprocalLoop: boolean;
}

export interface RepositoryStats {
  storageBackend: "postgresql" | "sqlite";
  payments: ChainCountMap;
  profiles: ChainCountMap;
  erc8004Owners: ChainCountMap;
  capabilities: ChainCountMap;
  capabilitiesDistinctPayees: number;
  liveness: {
    totalProbed: number;
    healthy: number;
    degradedOrDown: number;
    deliveryReportsTotal: number;
    deliveryReportsOk: number;
  };
  highTrustProfiles: number;
  moderateTrustProfiles?: number;
  flaggedProfiles: number;
  earliestPaymentAt?: string | null;
  dbSizeBytes: number;
}

export interface ListProfilesQuery {
  chain?: ChainKey | "all";
  minScore?: number;
  excludeFlagged?: boolean;
  tier?: string;
  channel?: string;
  sort?: "score" | "volume" | "txs" | "risk";
  offset?: number;
  limit?: number;
  query?: string;
}

export interface ListProfilesResult {
  totalMatched: number;
  agents: AgentTrustProfile[];
}

export interface SearchCapabilitiesQuery {
  query?: string;
  chain?: ChainKey | "all";
  maxPriceUsdc?: number | null;
  limit?: number;
}

export interface RecordLivenessProbeInput {
  chain: ChainKey | string;
  address: string;
  resourceUrl: string;
  livenessStatus: string;
  httpStatus?: number | null;
  latencyMs?: number | null;
  headerBytes?: number | null;
  observedPriceUsdc?: number | null;
  diagnosticFlags?: string[];
  error?: string | null;
}

export interface RecordDeliveryTelemetryInput {
  chain: ChainKey | string;
  address: string;
  resourceUrl: string;
  httpStatus?: number | null;
  delivered: boolean;
  latencyMs?: number | null;
  verificationTier?: DeliveryVerificationTier | "L2_UNVERIFIED_NEGATIVE_CLAIM";
  applyToPublicRate?: boolean;
  receipt?:
    | SettlementAttestationReceiptV1
    | SettlementAttestationReceiptV2
    | Record<string, unknown>
    | null;
}

export interface OpenBazaarRegistrationItem {
  chain: ChainKey | string;
  address: string;
  resourceUrl: string;
  serviceName?: string | null;
  description?: string | null;
  method?: string | null;
  priceUsdc?: number | null;
  tags?: string[];
  source?: string;
  lastUpdated?: string | null;
  livenessStatus?: string;
  httpStatus?: number | null;
  latencyMs?: number | null;
  headerBytes?: number | null;
  observedPriceUsdc?: number | null;
  diagnosticFlags?: string[];
  error?: string | null;
}

export interface Erc8004OwnerRow {
  chain: ChainKey;
  ownerAddress: string;
  tokenId?: number | null;
  blockNumber?: number | null;
  blockTime?: number | null;
}

export interface ServiceProbeTarget {
  chain: ChainKey;
  address: string;
  resourceUrl: string;
  method: string | null;
  catalogPriceUsdc: number | null;
}

export interface FideRailRepository {
  readonly backend: "postgresql" | "sqlite";
  insertPayments(rows: readonly PaymentRecord[]): Promise<{ inserted: number }>;
  upsertErc8004Owners(rows: readonly Erc8004OwnerRow[]): Promise<{ upserted: number }>;
  upsertServiceCapabilities(rows: readonly Partial<ServiceCapability>[]): Promise<{ upserted: number }>;
  registerOpenBazaarService(item: OpenBazaarRegistrationItem): Promise<{ upserted: number }>;
  getCapabilitiesForAddress(chain: ChainKey, address: string): Promise<ServiceCapability[]>;
  getCapabilitiesSummaryForAddresses(
    keys: ReadonlyArray<{ chain: ChainKey; address: string }>
  ): Promise<Map<string, ServiceSummary>>;
  searchCapabilities(query?: SearchCapabilitiesQuery): Promise<ServiceCapability[]>;
  listCapabilityAddresses?(chain: ChainKey): Promise<string[]>;
  recordLivenessProbe(input: RecordLivenessProbeInput): Promise<void>;
  recordDeliveryTelemetry(
    input: RecordDeliveryTelemetryInput
  ): Promise<{ duplicate?: boolean } | void>;
  getLivenessForAddress(chain: ChainKey, address: string): Promise<Map<string, ServiceLiveness>>;
  getAddressLivenessSummary(chain: ChainKey, address: string): Promise<AddressLivenessSummary | null>;
  getLivenessForResources(
    keys: ReadonlyArray<{ chain: ChainKey; address: string; resourceUrl: string }>
  ): Promise<Map<string, ServiceLiveness>>;
  getAddressLivenessSummariesForAddresses(
    keys: ReadonlyArray<{ chain: ChainKey; address: string }>
  ): Promise<Map<string, AddressLivenessSummary>>;
  listServicesToProbe(opts?: { limit?: number }): Promise<ServiceProbeTarget[]>;
  recomputeProfiles(
    chain: ChainKey,
    options?: {
      scorer?: TrustScorer;
      referenceTimeSec?: number;
      signRoot?: (merkleRoot: string, epochId: string) => string | null;
    }
  ): Promise<{ profileCount: number; stateRoot: TrustStateRootCommitment }>;
  getProfile(chain: ChainKey, address: string): Promise<AgentTrustProfile | null>;
  getProfilesForAddresses?(
    keys: ReadonlyArray<{ chain: ChainKey; address: string }>
  ): Promise<Map<string, AgentTrustProfile>>;
  listProfiles(query?: ListProfilesQuery): Promise<ListProfilesResult>;
  listChainProfiles?(chain: ChainKey): Promise<AgentTrustProfile[]>;
  getPayerActivity?(chain: ChainKey, address: string): Promise<PayerActivitySummary | null>;
  getScoreHistory(chain: ChainKey, address: string, limit?: number): Promise<TrustScoreHistoryEntry[]>;
  getLatestStateRoot(chain: ChainKey): Promise<TrustStateRootCommitment | null>;
  upsertAssociatedCredit(endorsement: AssociatedCreditEndorsement): Promise<void>;
  revokeAssociatedCredit(endorsementId: string): Promise<void>;
  getAssociatedCreditForChild(
    chain: ChainKey,
    childAddress: string
  ): Promise<AssociatedCreditEndorsement | null>;
  setState(key: string, value: string): Promise<void>;
  getState(): Promise<Record<string, string>>;
  getStats(): Promise<RepositoryStats>;
  pruneOldPayments(retentionDays?: number): Promise<{ deleted: number; cutoffTimestamp: number }>;
  close(): Promise<void>;
}

export interface BaselineSnapshots {
  round1GeneratedAt: string | null;
  round2GeneratedAt: string | null;
  observedDailyBaseline: {
    basePermit2ProxyTx24h: number | null;
    baseEip3009Tx24h: number | null;
    solanaPayAiTx24h: number | null;
  };
  profilesByChain: Record<ChainKey, Map<string, AgentTrustProfile>>;
}

export interface TrustEngineOptions {
  repo?: FideRailRepository | null;
  baseline?: BaselineSnapshots;
}

export interface TrustHistoryLookupResult {
  chain: ChainKey;
  address: string;
  currentProfile: AgentTrustLookupResult;
  history: TrustScoreHistoryEntry[];
  latestStateRoot: TrustStateRootCommitment | null;
  merkleProof?: MerkleInclusionProof | null;
}

export interface TrustEngine {
  getIndexerHealth(): Promise<Record<string, unknown>>;
  getDatasetSummary(): Promise<Record<string, unknown>>;
  getAgentTrust(
    chain: string,
    address: string,
    opts?: { resourceUrl?: string | null; trustedSeeds?: readonly string[] | null }
  ): Promise<AgentTrustLookupResult>;
  getPayerActivity?(chain: string, address: string): Promise<PayerActivitySummary | null>;
  getAgentHistory(chain: string, address: string, limit?: number): Promise<TrustHistoryLookupResult>;
  listAuditedAgents(opts?: {
    chain?: string;
    minScore?: number;
    excludeFlagged?: boolean;
    tier?: string;
    channel?: string;
    sort?: string;
    offset?: number;
    limit?: number;
    query?: string;
  }): Promise<{
    count: number;
    totalMatched: number;
    offset: number;
    limit: number;
    hasMore: boolean;
    agents: Array<
      AgentTrustProfile & {
        bazaarListed: boolean;
        serviceSummary: ServiceSummary | null;
        livenessSummary: Record<string, unknown> | null;
      }
    >;
  }>;
  discoverTrustedServices(opts?: {
    query?: string;
    chain?: string;
    maxPriceUsdc?: number | null;
    minTrustScore?: number;
    excludeFlagged?: boolean;
    groupByPayee?: boolean;
    offset?: number;
    limit?: number;
  }): Promise<{
    count: number;
    totalMatched: number;
    totalEndpoints?: number;
    groupedByPayee?: boolean;
    offset: number;
    limit: number;
    hasMore: boolean;
    services: Array<Record<string, unknown>>;
  }>;
  preflightPaymentGuard(params: {
    chain: string;
    counterparty: string;
    amountUsdc: number;
    assetSymbol?: AssetSymbol;
    spentTodayUsdc?: number;
    resourceUrl?: string | null;
    trustedSeeds?: readonly string[] | null;
    policy?: FirewallPolicy;
  }): Promise<PreflightGuardResult>;
  evaluatePaymentIntent(params: {
    intent: PaymentIntent;
    mandateChain?: readonly AttenuatedMandate[];
    spentTodayUsd?: number;
    spentUnderMandateUsd?: number;
    revokedMandateIds?: ReadonlySet<string>;
    policy?: FirewallPolicy;
  }): Promise<ControlPlaneVerdict>;
  registerAssociatedCredit(endorsement: AssociatedCreditEndorsement): Promise<{ ok: boolean }>;
  revokeAssociatedCredit(endorsementId: string): Promise<{ ok: boolean }>;
  registerOpenBazaarServices(
    items: readonly OpenBazaarRegistrationItem[]
  ): Promise<{ ok: boolean; registeredCount: number; reason?: string }>;
  recordDeliveryTelemetry(
    input: RecordDeliveryTelemetryInput
  ): Promise<{
    ok: boolean;
    persisted: boolean;
    duplicate?: boolean;
    countedInPublicRate?: boolean;
    reason?: string;
    chain?: ChainKey;
    address?: string;
  }>;
  diagnoseEndpoint?(opts: {
    url: string;
    method?: "GET" | "POST";
  }): Promise<Record<string, unknown>>;
  close(): Promise<void>;
}
