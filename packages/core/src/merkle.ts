import type { ChainKey } from "@fiderail/spec";
import { hashJcs, type MerkleInclusionProof } from "@fiderail/zk-types";
import type { AgentTrustProfile, TrustTier } from "./types.js";

export interface TrustProfileLeafPayload {
  chain: ChainKey;
  address: string;
  creditScore: number;
  confidence: number | null;
  tier: TrustTier;
  riskFlags: string[];
}

export interface TrustMerkleProofResult {
  leafPayload: TrustProfileLeafPayload;
  proof: MerkleInclusionProof;
}

export function buildTrustProfileLeafPayload(
  profile: Pick<
    AgentTrustProfile,
    "chain" | "address" | "creditScore" | "confidence" | "tier" | "riskFlags"
  >
): TrustProfileLeafPayload {
  return {
    chain: profile.chain,
    address: profile.address,
    creditScore: profile.creditScore,
    confidence: profile.confidence ?? null,
    tier: profile.tier,
    riskFlags: [...(profile.riskFlags || [])].sort(),
  };
}

/**
 * Deterministic RFC 8785 JCS SHA-256 leaf commitment for an agent trust profile.
 */
export function hashTrustProfileLeaf(
  profile: Pick<
    AgentTrustProfile,
    "chain" | "address" | "creditScore" | "confidence" | "tier" | "riskFlags"
  >
): string {
  return hashJcs(buildTrustProfileLeafPayload(profile));
}
