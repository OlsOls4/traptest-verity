# Evidence summary — TrapTest Verity (reg 6496)

Raw data: [`evidence.json`](evidence.json), also live at
https://traptest-verity.vercel.app/evidence.json
All figures below are from 18–19 Dec 2026; this is a Sepolia **testnet**
entry for Telegraph Season II Part 2.

## Registration & validation

- Registered 18 Dec 2026 on Ethereum Sepolia: registrationId **6496**,
  slug `traptest-verity`, `registerMiner` tx
  `0x509479d7b66908a375fffa1537b94a8ae8e42f73f800041656e9ab8fb3c2c2e5`
  (block 12365743), initial bond 1.87 test USDC for 10 intents.
- Widened to 14 intents via `updateMiner` (block 12365834); bond topped
  up to **2.15 test USDC**. Test USDC is freely mintable — zero real cost.
- First validation round: **7/14 intents approved** (all deterministic
  intents: `SSL_VERIFICATION_CERT` 3/3, `FX_NOW_EUR` 1/1, `FX_NOW_CAD`
  1/1, `FX_NOW_SEK` 1/1, `CURRENCY_EXCHANGE_CONVERT` 2/2,
  `WEATHER_CHECK_TEMPERATURE` 1/1, `CRYPTO_PRICE_USD` 4/4).
- Subsequent activation rounds (19 Dec) were **rejected**, repeatedly on
  `CURRENCY_EXCHANGE_CONVERT` (1/2) and `CRYPTO_PRICE_USD` tolerance
  despite median/ECB-primary/no-store fixes. Both intents were therefore
  **dropped on 19 Dec 2026, leaving 12 registered intents** (endpoints
  retained in code, removed from `miner.yaml`/registration).
- **Current state (19 Dec 2026): activation pending judgment validation, not yet routable**
  in the catalogue at last check, so no Direct Ask self-purchase rows
  exist yet — direct-endpoint rows are published instead, labelled as
  such in `evidence.json`.

## Latency (direct endpoint sample)

14 endpoints, one call each against https://traptest-verity.vercel.app
(18 Dec 2026 ~23:15 UTC, including client proxy overhead): all HTTP 200,
**median 1.49s, max 1.69s**. Per-endpoint rows with response bodies are in
`evidence.json` under `direct_endpoint_sample`.

## Rival self-evaluation (Direct Ask escrow)

Method: one frozen-style trap per intent bought via Telegraph Direct Ask
escrow from the first catalogue rival miner per intent (rotation is
random); counted spend $0.14. Rivals passed **9/14** with latencies
3.1–10.2s. Failures included a `sources_disagree` 502 on tx lookup, two
`no_compatible_miner` 503s (wallet balance, CVE), a 502 on DNS, and an
empty SSL value. One rival answered USDC total supply as ~171.06B; the
on-chain `totalSupply()` reading is ~46.59B, which is what this miner
returns. Full rows: `evidence.json` under `self_evaluation.rival_rows`.

## Tests

- 29/29 offline unit tests (`python3 -m unittest discover -s tests`),
  upstreams faked.
- Current `miner.yaml` (synced from the live deployment) passes the
  offline validator: **12 intents, 10 endpoints**, 6 warnings (the six
  judgment/hybrid intents intentionally have no `intent_mapping`; the
  parser model reads their summaries).
