# Demo 02 · Zero-Dependency Python Buyer Agent

Runs on **Python `>= 3.9` standard library** (`sqlite3`, `urllib.request`, `hashlib`, `secrets`) with zero pip installations or private keys:

1. Enforces immutable host policy clamping against LLM prompt injection;
2. Blocks outbound GitHub/OpenAI/AWS credential leaks before network dispatch;
3. Executes a guarded `$0.05 USDC` x402 payment with a `SPECIFIED` mandate, auto-revokes on completion, verifies `fiderail-sar-v2`, and submits anonymous L2 telemetry;
4. Demonstrates `fail-closed` protection during cloud oracle outages.

## Run

```bash
npm run demo:buyer:py
# or directly:
python3 examples/02-buyer-agent-python/demo.py
```
