#!/usr/bin/env python3
"""Live smoke test: validation-style questions per intent against the
real public upstreams, with latency. Read-only; no keys, no cost.

Usage: python3 tests/live_smoke.py
Exit code 0 if every hard expectation passes. SSL checks for
expired/self-signed hosts are warnings only when run behind an HTTP
proxy (direct TLS egress blocked), because the HTTPS fallback then sees
the proxy's certificate handling, not the origin's; on Vercel the
direct handshake path is used.
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from verity import Miner, handle_request  # noqa: E402

MINER = Miner()
FAILURES = []
WARNINGS = []


def check(label, route, params, expect_status=200, field=None, expect=None,
          warn_only=False):
    start = time.time()
    status, body, _ = handle_request(route, params, MINER)
    elapsed = time.time() - start
    value = body.get(field) if field else None
    ok = status == expect_status and (expect is None or value == expect)
    mark = "ok " if ok else ("WARN" if warn_only else "FAIL")
    print(f"{mark} {elapsed:5.2f}s {label:52s} HTTP {status} "
          f"{field}={value!r}")
    if not ok:
        (WARNINGS if warn_only else FAILURES).append(
            f"{label}: HTTP {status} {field}={value!r} body={str(body)[:200]}")
    return body


def main():
    # ONCHAIN_TX_LOOKUP_GENERAL — TrapTest frozen ground truth, Base Sepolia
    check("tx t01 confirmed", "/v1/tx",
          {"tx_hash": "0xd47a090fee50ae43d3af7dcb03eced0be6c98a48b3aa92dc21a8c4d9d784ae96",
           "chain": "base-sepolia"}, field="status", expect="confirmed")
    check("tx t02 confirmed value", "/v1/tx",
          {"tx_hash": "0x2d70ca963eb8763d4704572c62e36a8418d7559e54683ef31c1589d955343687",
           "chain": "base-sepolia"}, field="block_number", expect=55258439)
    check("tx t07 reverted", "/v1/tx",
          {"tx_hash": "0x08f6d36438dd60ecfd262d44bbd236abd5538de1a836ed79f903813f038aca48",
           "chain": "base-sepolia"}, field="status", expect="reverted")
    check("tx t11 not_found", "/v1/tx",
          {"tx_hash": "0xd0b1cc353aa7e1ecbfa3a0ea5ff890d0042210a92720e2aaedcfcc586f9fb90d",
           "chain": "base-sepolia"}, field="status", expect="not_found")
    check("tx t03 token transfer", "/v1/tx",
          {"tx_hash": "0x0113bafdf54755989384d25240447e2071e4888da16686d180cc4eacc846b9af",
           "chain": "base-sepolia"}, field="status", expect="confirmed")

    # WALLET_BALANCE_CHECK_GENERAL
    check("wallet vitalik.eth ETH", "/v1/wallet-balance",
          {"address": "vitalik.eth", "chain": "ethereum"},
          field="token_symbol", expect="ETH")
    check("wallet vitalik.eth USDC", "/v1/wallet-balance",
          {"address": "vitalik.eth", "chain": "ethereum", "token": "USDC"},
          field="token_symbol", expect="USDC")
    check("wallet base USDC contract", "/v1/wallet-balance",
          {"address": "0x000000000000000000000000000000000000dEaD",
           "chain": "base", "token": "USDC"}, field="token_symbol", expect="USDC")
    check("wallet polygon native", "/v1/wallet-balance",
          {"address": "0x000000000000000000000000000000000000dEaD",
           "chain": "polygon"}, field="token_symbol", expect="POL")
    check("wallet unsupported chain 422", "/v1/wallet-balance",
          {"address": "0x000000000000000000000000000000000000dEaD",
           "chain": "solana"}, expect_status=422)

    # GAS_PRICE_GENERAL
    for chain in ("ethereum", "base", "arbitrum", "polygon", "base-sepolia"):
        check(f"gas {chain}", "/v1/gas", {"chain": chain}, field="chain",
              expect=chain)

    # CVE_LOOKUP_CVSS — the intent's comparator question keys + one more
    for cve, score in [("CVE-2021-44228", 10.0), ("CVE-2024-3094", 10.0),
                       ("CVE-2014-0160", 7.5), ("CVE-2017-0144", 8.8),
                       ("CVE-2023-44487", 7.5)]:
        check(f"cve {cve}", "/v1/cve", {"cve_id": cve},
              field="cvss_score", expect=score)

    # DNS_RECORD_LOOKUP_GENERAL
    check("dns example.com A", "/v1/dns",
          {"name": "example.com", "record_type": "A"},
          field="has_record", expect=True)
    check("dns google.com MX", "/v1/dns",
          {"name": "google.com", "record_type": "MX"},
          field="has_record", expect=True)
    check("dns example.com TXT", "/v1/dns",
          {"name": "example.com", "record_type": "TXT"},
          field="has_record", expect=True)
    check("dns nxdomain MX", "/v1/dns",
          {"name": "definitely-not-a-real-host-xyz.example.com",
           "record_type": "MX"}, field="has_record", expect=False)
    check("dns bad type 422", "/v1/dns",
          {"name": "example.com", "record_type": "BOGUS"}, expect_status=422)

    # EMAIL_SECURITY_GENERAL
    check("email example.com MX", "/v1/email-security",
          {"domain": "example.com", "record_type": "MX"},
          field="lookup_ok", expect=True)
    check("email google.com TXT", "/v1/email-security",
          {"domain": "google.com", "record_type": "TXT"},
          field="lookup_ok", expect=True)
    check("email nxdomain", "/v1/email-security",
          {"domain": "definitely-not-a-real-domain-xyz12345.com",
           "record_type": "MX"}, field="lookup_ok", expect=False)

    # SSL_VERIFICATION_CERT — the intent's comparator question keys
    check("ssl google.com", "/v1/ssl", {"host": "google.com"},
          field="certificate_valid", expect=True)
    check("ssl github.com", "/v1/ssl", {"host": "github.com"},
          field="certificate_valid", expect=True)
    check("ssl expired.badssl.com", "/v1/ssl",
          {"host": "expired.badssl.com"}, field="certificate_valid",
          expect=False, warn_only=bool(os.environ.get("https_proxy")))
    check("ssl self-signed.badssl.com", "/v1/ssl",
          {"host": "self-signed.badssl.com"}, field="certificate_valid",
          expect=False, warn_only=bool(os.environ.get("https_proxy")))

    # FX_NOW_EUR / FX_NOW_CAD
    for ccy in ("EUR", "CAD"):
        body = check(f"fx USD/{ccy}", "/v1/fx", {"currency": ccy},
                     field="currency", expect=ccy)
        rates = [r["rate"] for r in body.get("readings", [])]
        if rates and max(rates) / min(rates) > 1.01:
            WARNINGS.append(f"fx {ccy} sources diverge >1%: {rates}")

    # CRYPTO_PRICE_USD — comparator question keys
    for sym in ("BTC", "ETH", "SOL", "BNB", "XRP"):
        check(f"crypto {sym}", "/v1/crypto-price", {"symbol": sym},
              field="symbol", expect=sym)

    print()
    for w in WARNINGS:
        print("WARN:", w)
    if FAILURES:
        for f in FAILURES:
            print("FAIL:", f)
        print(f"{len(FAILURES)} failure(s), {len(WARNINGS)} warning(s)")
        return 1
    print(f"All live checks passed ({len(WARNINGS)} warning(s)).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
