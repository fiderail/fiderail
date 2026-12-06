# @fiderail/spec

Single Source of Truth (SSOT) manifest, locked 4-chain x 2-stablecoin registry, CAIP-2 chain normalizers, address validators, and stablecoin amount converters for [FideRail](https://fiderail.com).

## Install

```bash
npm install @fiderail/spec
```

## Quick Usage

```ts
import {
  FIDERAIL_MANIFEST,
  normalizeChainName,
  isValidAddress,
  getPrimaryAsset,
  rawAmountToDecimal,
} from "@fiderail/spec";

const chain = normalizeChainName("eip155:8453"); // "base"
const asset = getPrimaryAsset(chain!); // { symbol: "USDC", decimals: 6, ... }
const valid = isValidAddress("base", "0x7284d41b5b852f2bd4c99bdf95043d84452d299c");
const usdc = rawAmountToDecimal("50000", asset.decimals); // 0.05

console.log(FIDERAIL_MANIFEST.project.currentRelease, valid, usdc);
```

## Key Exports

- **Manifest & Registries**: `FIDERAIL_MANIFEST`, `CHAIN_REGISTRY`, `ALL_CHAIN_KEYS`, `EVM_CHAIN_KEYS`, `VERIFIED_X402_CHANNELS`, `DEFAULT_EUR_USD_RATE`
- **Chain & Address Validation**: `normalizeChainName`, `normalizeChainAddress`, `isValidAddress`, `isEvmChain`, `isVerifiedX402Channels`
- **Asset Lookup**: `getChainSpec`, `getActiveChains`, `getPrimaryAsset`, `getPrimaryAssetContract`, `getAssetSpec`
- **Amount Conversion**: `rawAmountToDecimal`, `decimalToRawAmount`, `toUsdAmount`

Supported network boundary (4 chains x 2 stablecoins): Base (`USDC`, `EURC`), Solana (`USDC`, `USDT`), Arbitrum (`USDC`, `USDT0`), and Polygon (`USDC`, `USDT`).

## Runtime Requirements

Runtime-agnostic ESM with **zero dependencies** and **zero `node:*` imports**. Works in Node.js, Bun, Deno, Cloudflare Workers, and browsers.

## Links

- Portal: [https://fiderail.com](https://fiderail.com)
- Documentation: [https://fiderail.com/docs](https://fiderail.com/docs)
- Source (GitHub): [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- Mirror (GitLab): [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

## License

[`Apache-2.0`](./LICENSE) · [`NOTICE`](./NOTICE)
