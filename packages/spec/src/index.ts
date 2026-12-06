import {
  FIDERAIL_MANIFEST,
  type AssetSymbol,
  type ChainKey,
  type ChainSpec,
  type ChainVm,
  type ConstitutionalRedLine,
  type FiatPeg,
  type FideRailManifest,
  type McpToolSpec,
  type RailStatus,
  type RestEndpointSpec,
  type StablecoinAssetSpec,
} from "./manifest.js";

export {
  FIDERAIL_MANIFEST,
  type AssetSymbol,
  type ChainKey,
  type ChainSpec,
  type ChainVm,
  type ConstitutionalRedLine,
  type FiatPeg,
  type FideRailManifest,
  type McpToolSpec,
  type RailStatus,
  type RestEndpointSpec,
  type StablecoinAssetSpec,
};

export const ALL_CHAIN_KEYS: readonly ChainKey[] = Object.freeze([
  "base",
  "solana",
  "arbitrum",
  "polygon",
]);

export const EVM_CHAIN_KEYS: readonly ChainKey[] = Object.freeze(["base", "arbitrum", "polygon"]);

export const DEFAULT_EUR_USD_RATE = 1.08;

const EVM_ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const SOL_ADDR_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;

export const CHAIN_REGISTRY: Readonly<Record<ChainKey, ChainSpec>> = Object.freeze(
  Object.fromEntries(FIDERAIL_MANIFEST.networkBoundary.chains.map((c) => [c.key, c])) as Record<
    ChainKey,
    ChainSpec
  >
);

export const VERIFIED_X402_CHANNELS: ReadonlySet<string> = new Set([
  "base_x402_permit2",
  "base_x402_eip3009",
  "solana_x402_payai",
  "solana_x402_cdp",
  "solana_x402_dexter",
  "solana_x402_daydreams",
  "solana_x402_facilitator",
  "solana_x402_round1",
  "arbitrum_x402_allowlist",
  "arbitrum_x402_permit2",
  "polygon_x402_allowlist",
  "polygon_x402_permit2",
]);

export function isVerifiedX402Channels(channels: readonly string[] = []): boolean {
  return Array.isArray(channels) && channels.some((ch) => VERIFIED_X402_CHANNELS.has(ch));
}

export function normalizeChainName(chain: unknown): ChainKey | null {
  if (!chain || typeof chain !== "string") return null;
  const c = chain.trim().toLowerCase();
  if (c === "base" || c === "base-mainnet" || c === "eip155:8453" || c === "8453") {
    return "base";
  }
  if (
    c === "solana" ||
    c === "solana-mainnet" ||
    c === "solana-mainnet-beta" ||
    c === "sol" ||
    c === "solana:5eykt4usfv8p8njdtrepy1vzqkqzkvdp"
  ) {
    return "solana";
  }
  if (
    c === "arbitrum" ||
    c === "arbitrum-one" ||
    c === "arb" ||
    c === "eip155:42161" ||
    c === "42161"
  ) {
    return "arbitrum";
  }
  if (
    c === "polygon" ||
    c === "polygon-mainnet" ||
    c === "polygon-pos" ||
    c === "matic" ||
    c === "eip155:137" ||
    c === "137"
  ) {
    return "polygon";
  }
  return null;
}

export function isEvmChain(chain: ChainKey): boolean {
  return CHAIN_REGISTRY[chain].vm === "evm";
}

export function normalizeChainAddress(chain: ChainKey, address: unknown): string {
  if (!address || typeof address !== "string") return "";
  const trimmed = address.trim();
  return isEvmChain(chain) ? trimmed.toLowerCase() : trimmed;
}

export function isValidAddress(chainInput: unknown, address: unknown): boolean {
  const chain = normalizeChainName(chainInput);
  if (!chain || !address || typeof address !== "string") return false;
  const trimmed = address.trim();
  if (isEvmChain(chain)) return EVM_ADDR_RE.test(trimmed);
  return SOL_ADDR_RE.test(trimmed);
}

export function getChainSpec(chain: ChainKey): ChainSpec {
  return CHAIN_REGISTRY[chain];
}

export function getActiveChains(): readonly ChainSpec[] {
  return FIDERAIL_MANIFEST.networkBoundary.chains.filter((c) => c.status === "ACTIVE");
}

export function getPrimaryAsset(chain: ChainKey): StablecoinAssetSpec {
  const spec = CHAIN_REGISTRY[chain];
  return spec.assets.find((a) => a.isPrimaryDefault) || spec.assets[0];
}

export function getPrimaryAssetContract(chain: ChainKey): string {
  return getPrimaryAsset(chain).contract;
}

export function getAssetSpec(
  chain: ChainKey,
  contractOrSymbol: string | null | undefined
): StablecoinAssetSpec | null {
  if (!contractOrSymbol || typeof contractOrSymbol !== "string") return null;
  const spec = CHAIN_REGISTRY[chain];
  const raw = contractOrSymbol.trim();
  const upper = raw.toUpperCase().replace("USD₮0", "USDT0");
  const normContract = isEvmChain(chain) ? raw.toLowerCase() : raw;

  for (const asset of spec.assets) {
    if (asset.symbol === upper) return asset;
    const assetContract = isEvmChain(chain) ? asset.contract.toLowerCase() : asset.contract;
    if (assetContract === normContract) return asset;
  }
  return null;
}

export function rawAmountToDecimal(amountRaw: bigint | string | number, decimals = 6): number {
  const rawBig = typeof amountRaw === "bigint" ? amountRaw : BigInt(String(amountRaw || "0"));
  if (rawBig <= 0n) return 0;
  const scale = 10 ** decimals;
  return Number((Number(rawBig) / scale).toFixed(decimals));
}

export function decimalToRawAmount(amount: number | string, decimals = 6): string {
  const num = Number(amount);
  if (!Number.isFinite(num) || num <= 0) return "0";
  const scaled = Math.round(num * 10 ** decimals);
  return BigInt(scaled).toString();
}

export function toUsdAmount(
  amountDecimal: number,
  fiatPeg: FiatPeg = "USD",
  eurUsdRate = DEFAULT_EUR_USD_RATE
): number {
  if (!Number.isFinite(amountDecimal) || amountDecimal <= 0) return 0;
  const rate = fiatPeg === "EUR" ? eurUsdRate : 1;
  return Number((amountDecimal * rate).toFixed(6));
}
