# TrapTest Verity — Telegraph miner

A deterministic, keyless, Python-standard-library-only miner for eleven registered
[Telegraph](https://anjoman.ai/docs/miners/yaml-config) intents, built for
**Telegraph Season II Part 2** (Miners track). Every answer is read from
public sources at request time and cross-checked across independent sources
where possible. Nothing is fabricated: when the sources cannot support an
answer, the miner refuses honestly (see *Refusal semantics*) instead of
guessing.

- **Live endpoint:** https://traptest-verity.vercel.app
  (`GET /health`, `GET /miner.yaml`, `GET /evidence.json`)
- **Registration:** Ethereum **Sepolia testnet**, registrationId **6496**,
  slug `traptest-verity`, bond **2.01 test USDC held** (freely mintable testnet
  token; zero real cost). `registerMiner` tx
  `0x509479d7b66908a375fffa1537b94a8ae8e42f73f800041656e9ab8fb3c2c2e5`
  (block 12365743); widened from 10 to 14 intents by `updateMiner`
  (block 12365834), then narrowed on 19 Dec 2026 to 12 intents
  (`CURRENCY_EXCHANGE_CONVERT` and `CRYPTO_PRICE_USD` dropped) and then
  to **11 intents** (`WEATHER_CHECK_TEMPERATURE` dropped after
  coin-flipping 2/2, 1/2, 2/2, 1/2 across validation rounds — a
  stale-reference tolerance failure), even though all three endpoints
  remain implemented in the code. The hosted `miner.yaml` in this repo
  is the current 11-intent declaration.
- **Validation / activation state (20 Dec 2026):** **active and
  routable** — all 11 intents approved in judgment validation
  (TX 3/4, WALLET 4/5, GAS/DNS/EMAIL/TOKEN 5/5, CVE/SSL/FX 1/1;
  TOKEN last at 5/5, activated 06:52 UTC), present in the live
  catalogue for every registered intent. Direct Ask self-purchase
  on frozen-style traps: **11/11 pass**, latencies 2.5–7.4s,
  counted spend $0.11 test escrow (rivals 9/14, 3.1–10.2s).
  This is a testnet Part 2 entry, not a production service.
- **Evidence:** [`EVIDENCE.md`](EVIDENCE.md) summarises the measurements;
  raw rows are in [`evidence.json`](evidence.json) and live at
  https://traptest-verity.vercel.app/evidence.json
- **Parent project:** TrapTest — frozen-trap evaluations of exactly this
  class of provider answer: https://github.com/OlsOls4/traptest ·
  leaderboard https://olsols4.github.io/traptest/docs/leaderboard/

## Registered intents (11)

| Intent | Endpoint | Sources |
|---|---|---|
| `ONCHAIN_TX_LOOKUP_GENERAL` | `GET /v1/tx?tx_hash=&chain=` | 2–4 public RPCs/chain in parallel + Blockscout fallback for pruned txs |
| `WALLET_BALANCE_CHECK_GENERAL` | `GET /v1/wallet-balance?address=&chain=&token=` | Pinned-block balance from 2 RPCs; ENS resolution; ERC-20 by contract or known symbol (on-chain `symbol()` verified) |
| `GAS_PRICE_GENERAL` | `GET /v1/gas?chain=` | Median `eth_gasPrice` (3 RPCs), `eth_feeHistory` base fee, native price for transfer fee |
| `CVE_LOOKUP_CVSS` | `GET /v1/cve?cve_id=` | NVD API 2.0, CVE Services fallback; 24h CDN cache |
| `DNS_RECORD_LOOKUP_GENERAL` | `GET /v1/dns?name=&record_type=` | Cloudflare + Google DNS-over-HTTPS |
| `EMAIL_SECURITY_GENERAL` | `GET /v1/email-security?domain=&record_type=` | Cloudflare + Google DoH; `lookup_ok` = DNS status 0 |
| `SSL_VERIFICATION_CERT` | `GET /v1/ssl?host=` | Direct TLS handshake, full verification; verified-HTTPS fallback |
| `FX_NOW_EUR` | `GET /v1/fx?currency=EUR` | Median of Coinbase, Frankfurter (ECB), ExchangeRate-API |
| `FX_NOW_CAD` | `GET /v1/fx?currency=CAD` | Median of Coinbase, Frankfurter (ECB), ExchangeRate-API |
| `FX_NOW_SEK` | `GET /v1/fx?currency=SEK` | Median of Coinbase, Frankfurter (ECB), ExchangeRate-API |
| ~~`CURRENCY_EXCHANGE_CONVERT`~~ (dropped 19 Dec, endpoint retained) | `GET /v1/fx-convert?from_currency=&to_currency=&amount=` | Cross rate of median USD FX readings |
| ~~`WEATHER_CHECK_TEMPERATURE`~~ (dropped 19 Dec, endpoint retained) | `GET /v1/weather?location=` | Median of wttr.in, Open-Meteo, MET Norway |
| `TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL` | `GET /v1/token-supply?token=` | On-chain `totalSupply()`/`decimals()`, symbol verified |
| ~~`CRYPTO_PRICE_USD`~~ (dropped 19 Dec, endpoint retained) | `GET /v1/crypto-price?symbol=` | Median of Coinbase, Kraken, Bitstamp |

Chains: ethereum, base, arbitrum, optimism, polygon, bsc, avalanche,
ethereum-sepolia, base-sepolia (aliases + numeric ids accepted; unknown
chain on tx lookup triggers a search across supported chains).

## Architecture

- `verity.py` — all logic, stdlib only, no API keys. Multi-source reads in
  parallel with a 3s upstream timeout: several public RPCs per EVM chain,
  Cloudflare + Google DoH for DNS/email-security, a direct verified TLS
  handshake for certificates, and medians across independent public feeds
  for FX/crypto/weather. Where sources disagree beyond tolerance the
  answer is refused rather than averaged into a wrong number.
- `api/miner.py` — a **single** Vercel serverless function for every route
  (`vercel.json` rewrites `/v1/*` and `/health` to it with a `__route`
  parameter). One function, deliberately: an earlier per-route layout hit
  Vercel Hobby's 12-function cap. There are no per-route `api/*.py` files.
- `miner.yaml` — the Telegraph miner declaration, served statically at
  `/miner.yaml`; the node verifies the hosted bytes against the on-chain
  SHA-256, so edit-and-redeploy before any `updateMiner`.
- `server.py` — local development server with the same routes.
- `scripts/register.py` — Sepolia registration/update (dry-run by default;
  sends only with `--send --i-confirm-register`; key read from
  `--key-file`, never printed). `scripts/validate_yaml.py` — offline YAML
  checks.
- `tests/` — offline unit tests with faked upstreams, plus a live
  read-only smoke test.

## Refusal semantics (honest negatives)

- Definitive negative answers are **HTTP 200 answers** with the scored
  field set: tx `status: not_found`, DNS `has_record: false`, TLS
  `certificate_valid: false`.
- Unsupported chains/inputs are refused with a **4xx** error body.
- **5xx only when no upstream source answered at all** — never as a
  disguised "don't know", and a guessed value is never returned.

## Latency evidence

Direct 14-endpoint sample against the live deployment (18 Dec 2026,
including client proxy overhead): **median 1.49s, max 1.69s**, all HTTP
200 — inside a <2s p95 target on this sample. Raw per-endpoint rows:
[`evidence.json`](evidence.json). For comparison, rival miners bought via
Telegraph Direct Ask escrow on frozen-style traps answered in 3.1–10.2s
and passed 9/14 (see `EVIDENCE.md`).

## Run locally

No dependencies to install (Python 3 standard library only).

```bash
python3 server.py 8787
curl 'http://127.0.0.1:8787/v1/tx?tx_hash=0xd47a090fee50ae43d3af7dcb03eced0be6c98a48b3aa92dc21a8c4d9d784ae96&chain=base-sepolia'
curl 'http://127.0.0.1:8787/health'
```

## Tests

```bash
python3 -m unittest discover -s tests -v   # offline, faked upstreams (29 tests)
python3 tests/live_smoke.py                # live, read-only, ~1 min
python3 scripts/validate_yaml.py miner.yaml
```

## Deploy (Vercel, no build step, no dependencies)

The deployment root is this directory. `vercel.json` routes `/v1/*` and
`/health` to the single function in `api/miner.py` (with `verity.py`
included) and serves `miner.yaml` statically. After deploying, confirm the
production URL matches `base_url` in `miner.yaml` **before** registering
or updating: the node verifies the hosted YAML bytes against the on-chain
SHA-256.

## Register (Ethereum Sepolia, test USDC bond)

```bash
python3 scripts/register.py \
  --yaml-url https://traptest-verity.vercel.app/miner.yaml
# dry-run: balances, bond quote, canonical checks, slug check, simulation
# add --send --i-confirm-register to approve the bond and register
# fix a rejected YAML with --update-id <id> (same id/slug), never by
# re-registering the slug
```

Bond is priced per intent (14 intents = 2.15 test USDC at the widening;
the current 11-intent registration followed the drops described above);
`minPriceUsdc` is 10000 ($0.01, the protocol floor). Activation takes
~10–15 minutes, then the node grades validation questions per intent.
Scoring epochs are 3 hours; two consecutive unreachable epochs disqualify
an intent, so the deployment must stay up through judging.

## Licence

MIT — see [`LICENSE`](LICENSE).
