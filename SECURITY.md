# Security Policy & Deterministic Verification Boundary

> **SSOT Reference**: [`spec/fiderail.manifest.json`](./spec/fiderail.manifest.json) · [`docs/01-scope-and-boundaries.md`](./docs/01-scope-and-boundaries.md)  
> **Source Repositories**: [GitHub (Primary)](https://github.com/fiderail/fiderail) · [GitLab (Mirror)](https://gitlab.com/fiderail/fiderail) · **License**: [`Apache-2.0`](./LICENSE)

## Constitutional Security Boundaries
1. **100% Non-Custodial (`ZERO_CUSTODY`)**: FideRail **never holds, custodies, or accesses** user private keys, session keys, or funds, never operates as a centralized custodial facilitator, lending pool, or underwriting pool, and never charges a percentage take rate on agent payments. All signing executes strictly inside the caller's own environment.
2. **No Platform Token (`ZERO_TOKEN`)**: FideRail never issues a token or requires token holdings.
3. **Zero Human Arbitration (`ZERO_HUMAN_ARBITRATION` / `CODE_IS_LAW`)**: Maintainers never manually adjudicate payment disputes or hand-edit individual wallet scores. Local edge guardrails are 100% open-source (`Apache-2.0`) and deterministic, cloud anti-sybil risk intelligence runs closed-source to prevent white-box gaming, and every cloud snapshot output is cryptographically committed via `modelHash` and Ed25519-signed Merkle `stateRoot` proofs (`/.well-known/fiderail-keys.json`).

## Reporting a Security Vulnerability
If you discover a security vulnerability in FideRail's firewall logic, capability mandate validation, outbound secret scrubber, SDKs, MCP server, or public API (`https://api.fiderail.com`), please report it privately before public disclosure:

- **Security Contact**: `security@fiderail.com`
- **Website**: `https://fiderail.com`
- **Primary Source Repository (GitHub, Apache-2.0)**: [https://github.com/fiderail/fiderail](https://github.com/fiderail/fiderail)
- **Mirror Repository (GitLab, Apache-2.0)**: [https://gitlab.com/fiderail/fiderail](https://gitlab.com/fiderail/fiderail)

Please include reproduction steps, affected files or endpoints, and potential impact. We aim to acknowledge reports within 48 hours.

## Reproducible Model Bug Reports & Flagging Reviews
Because FideRail enforces **zero manual score overrides**, maintainers will not manually whitelist a wallet or edit its score. However, if you believe a counterparty classification, endpoint grade, or deterministic edge guardrail contains a software bug:

1. Verify the endpoint locally with `POST /v1/diagnose` (or `diagnose_x402_endpoint`) and inspect the returned `GET /v1/history/{chain}/{address}` Merkle inclusion proof and `/.well-known/fiderail-keys.json` signature;
2. Submit a reproducible technical report to **`security@fiderail.com`** (or open a public issue on [GitHub Issues](https://github.com/fiderail/fiderail/issues); mirror repository: [GitLab](https://gitlab.com/fiderail/fiderail)) containing chain, address, and verifiable transaction/endpoint evidence so any verified flaw can be corrected uniformly for the entire network.

## Outbound Secret Scrubber Threat Model
`scanOutboundSecrets()` (enabled by default in `@fiderail/guard` and Python `guarded_x402_request`) uses deterministic regular expressions to catch **accidental plaintext leakage** of common credential formats (API keys, PEM private keys, JWTs, and labeled seed phrases) in outbound URLs, headers, and request bodies before transmission.

- **Scope**: It is an **accidental-leakage guardrail**, NOT an adversarial exfiltration sandbox.
- **Limitation**: Deterministic pattern matching cannot stop an active prompt-injection attack that instructs an LLM to encode, reverse, split, or obfuscate credentials already present in its prompt context.
- **Required Hygiene**: Never pass high-privilege API keys, wallet private keys, or seed phrases into an untrusted LLM's context window; keep signing keys strictly isolated in local edge processes outside model visibility.
