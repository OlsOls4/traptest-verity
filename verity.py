"""TrapTest Verity miner core.

Deterministic, keyless, stdlib-only answers for eleven registered Telegraph intents
(plus three dormant endpoints, see DORMANT_INTENTS).
Every answer is read from public sources at request time (public EVM RPCs,
NVD / CVE Services, DNS-over-HTTPS, Coinbase / Kraken / Bitstamp,
Frankfurter / ExchangeRate-API, and a direct TLS handshake). Nothing is
hard-coded as an answer: where a fact cannot be read, the API says so with a
real HTTP status code instead of inventing a value.

Design rules that matter for Telegraph scoring epochs:
- A definitive negative answer (tx not_found, DNS has_record=false,
  certificate_valid=false) is HTTP 200 with the scored field set, because
  that *is* the answer. 4xx is only for input we cannot serve, 5xx only
  when no upstream source answered at all (a 5xx counts as unreachable,
  so we answer from a single surviving source with lower confidence
  rather than failing the epoch).
- Where two independent sources can be read cheaply, both are read and
  compared; agreement is reported in `confidence` / `sources`.
- Upstream timeouts are short (default 4s) and sources are queried in
  parallel, keeping handler latency well under 10s.

The transport is injectable so the unit tests run offline against canned
upstream responses (tests/test_verity.py). Live behaviour is exercised by
tests/live_smoke.py.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import statistics
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from decimal import Decimal

USER_AGENT = "TrapTest-Verity-Miner/1.0 (+https://anjoman.ai/docs/miners)"
UPSTREAM_TIMEOUT = 3.0

# Registered intents: exactly the 11 in miner.yaml supported_intents
# (registration 6496). CURRENCY_EXCHANGE_CONVERT, CRYPTO_PRICE_USD and
# WEATHER_CHECK_TEMPERATURE were dropped from the registration on
# 19 Dec 2026 after repeated validation rounds failed them on
# tolerance (stale-reference class); their endpoints remain
# implemented but dormant (not registered, not advertised as served).
INTENTS = [
    "ONCHAIN_TX_LOOKUP_GENERAL",
    "WALLET_BALANCE_CHECK_GENERAL",
    "GAS_PRICE_GENERAL",
    "CVE_LOOKUP_CVSS",
    "DNS_RECORD_LOOKUP_GENERAL",
    "EMAIL_SECURITY_GENERAL",
    "SSL_VERIFICATION_CERT",
    "FX_NOW_EUR",
    "FX_NOW_CAD",
    "FX_NOW_SEK",
    "TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL",
]

DORMANT_INTENTS = [
    "CURRENCY_EXCHANGE_CONVERT",
    "CRYPTO_PRICE_USD",
    "WEATHER_CHECK_TEMPERATURE",
]


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def num(value: Decimal | float | int) -> float:
    """JSON number from a Decimal without binary-float noise in repr."""
    return float(value)


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------

class Transport:
    """Default transport: urllib for HTTP JSON, raw socket / HTTPS for TLS."""

    def get_json(self, url: str, headers: dict | None = None,
                 timeout: float = UPSTREAM_TIMEOUT):
        req = urllib.request.Request(
            url, headers={"User-Agent": USER_AGENT, "Accept": "application/json",
                          **(headers or {})})
        return self._open_json(req, timeout)

    def _open_json(self, req, timeout):
        # One retry on transient connection failures (truncated reads and
        # resets are common from free public RPCs); HTTP errors are
        # definitive and never retried.
        last = None
        for attempt in range(3):
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return resp.status, json.loads(
                        resp.read().decode("utf-8", "replace"))
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(
                        e.read().decode("utf-8", "replace"))
                except Exception:
                    return e.code, None
            except Exception as e:
                last = e
                # Retry fast-failing connection errors (truncated reads,
                # resets) but never timeouts, which would blow the
                # handler latency budget.
                reason = getattr(e, "reason", e)
                if isinstance(reason, (TimeoutError, socket.timeout)) or \
                        "timed out" in str(reason).lower():
                    break
                if attempt < 2:
                    time.sleep(0.3 * (attempt + 1))
        raise last

    def post_json(self, url: str, payload: dict,
                  timeout: float = UPSTREAM_TIMEOUT):
        data = json.dumps(payload).encode()
        req = urllib.request.Request(
            url, data=data,
            headers={"User-Agent": USER_AGENT, "Content-Type": "application/json",
                     "Accept": "application/json"})
        return self._open_json(req, timeout)

    def tls_probe(self, host: str, timeout: float = 3.5) -> dict:
        """Is host's TLS certificate currently valid and trusted?

        Returns {"valid": True/False/None, "method": ..., "error": ...,
        "cert": {...}}. valid=None means we could not reach the host at
        all (network failure), which is *not* evidence about the cert.
        Primary: direct TLS handshake with full verification (works on
        Vercel serverless, which allows outbound TCP). Fallback: verified
        HTTPS GET without following redirects, for environments where
        only HTTP egress is available.
        """
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
            return {"valid": True, "method": "tls-handshake", "error": None,
                    "cert": _cert_summary(cert)}
        except ssl.SSLCertVerificationError as e:
            return {"valid": False, "method": "tls-handshake",
                    "error": str(e), "cert": {}}
        except (OSError, ssl.SSLError):
            pass  # network-level failure: try the HTTPS route before giving up
        return self._tls_probe_https(host, timeout=timeout + 1.5)

    def _tls_probe_https(self, host: str, timeout: float) -> dict:
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **kw):
                return None

        opener = urllib.request.build_opener(
            _NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
        req = urllib.request.Request(f"https://{host}/",
                                     headers={"User-Agent": USER_AGENT})
        try:
            with opener.open(req, timeout=timeout) as resp:
                resp.read(64)
            return {"valid": True, "method": "https-get", "error": None, "cert": {}}
        except urllib.error.HTTPError:
            # Any HTTP status (301/403/404...) proves the TLS handshake and
            # certificate verification already succeeded.
            return {"valid": True, "method": "https-get", "error": None, "cert": {}}
        except urllib.error.URLError as e:
            if isinstance(e.reason, ssl.SSLCertVerificationError):
                return {"valid": False, "method": "https-get",
                        "error": str(e.reason), "cert": {}}
            return {"valid": None, "method": "https-get",
                    "error": str(e.reason), "cert": {}}
        except Exception as e:  # timeouts, resets
            return {"valid": None, "method": "https-get", "error": str(e), "cert": {}}


def _cert_summary(cert: dict) -> dict:
    def _name(field):
        parts = []
        for rdn in cert.get(field, ()):
            for k, v in rdn:
                parts.append(f"{k}={v}")
        return ", ".join(parts)

    return {
        "subject": _name("subject"),
        "issuer": _name("issuer"),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "serial_number": cert.get("serialNumber"),
    }


# --------------------------------------------------------------------------
# Keccak-256 (pure Python; hashlib.sha3_256 is NIST SHA-3, not Keccak).
# Needed for ENS namehash. Verified against known vectors in the tests.
# --------------------------------------------------------------------------

_KECCAK_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_KECCAK_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_MASK64 = (1 << 64) - 1


def _rotl(x: int, n: int) -> int:
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def keccak256(data: bytes) -> bytes:
    rate = 136  # 1088 bits for Keccak-256
    state = [[0] * 5 for _ in range(5)]
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            lane = int.from_bytes(block[i * 8:(i + 1) * 8], "little")
            state[i % 5][i // 5] ^= lane
        for rnd in range(24):
            c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4]
                 for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rotl(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x][y] ^= d[x]
            b = [[0] * 5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2 * x + 3 * y) % 5] = _rotl(state[x][y], _KECCAK_ROT[x][y])
            for x in range(5):
                for y in range(5):
                    state[x][y] = b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y])
                    state[x][y] &= _MASK64
            state[0][0] ^= _KECCAK_RC[rnd]
    out = b""
    for i in range(4):
        out += state[i % 5][i // 5].to_bytes(8, "little")
    return out


def ens_namehash(name: str) -> bytes:
    node = b"\x00" * 32
    if name:
        for label in reversed(name.lower().rstrip(".").split(".")):
            node = keccak256(node + keccak256(label.encode()))
    return node


# --------------------------------------------------------------------------
# Chains and public RPCs (keyless; order = preference, all are fallbacks)
# --------------------------------------------------------------------------

CHAINS: dict[str, dict] = {
    "ethereum": {"id": 1, "symbol": "ETH", "rpcs": [
        "https://eth.drpc.org",
        "https://ethereum-rpc.publicnode.com",
        "https://cloudflare-eth.com",
        "https://eth-mainnet.public.blastapi.io",
    ]},
    "base": {"id": 8453, "symbol": "ETH", "rpcs": [
        "https://base.drpc.org",
        "https://base-rpc.publicnode.com",
        "https://mainnet.base.org",
        "https://base-mainnet.public.blastapi.io",
    ]},
    "arbitrum": {"id": 42161, "symbol": "ETH", "rpcs": [
        "https://arbitrum.drpc.org",
        "https://arbitrum-one-rpc.publicnode.com",
        "https://arb1.arbitrum.io/rpc",
        "https://arbitrum-one.public.blastapi.io",
    ]},
    "optimism": {"id": 10, "symbol": "ETH", "rpcs": [
        "https://optimism.drpc.org",
        "https://optimism-rpc.publicnode.com",
        "https://mainnet.optimism.io",
    ]},
    "polygon": {"id": 137, "symbol": "POL", "rpcs": [
        "https://polygon.drpc.org",
        "https://polygon-bor-rpc.publicnode.com",
        "https://1rpc.io/matic",
    ]},
    "bsc": {"id": 56, "symbol": "BNB", "rpcs": [
        "https://bsc.drpc.org",
        "https://bsc-rpc.publicnode.com",
        "https://bsc-dataseed.binance.org",
    ]},
    "avalanche": {"id": 43114, "symbol": "AVAX", "rpcs": [
        "https://avalanche.drpc.org",
        "https://avalanche-c-chain-rpc.publicnode.com",
    ]},
    "ethereum-sepolia": {"id": 11155111, "symbol": "ETH", "testnet": True, "rpcs": [
        "https://ethereum-sepolia-rpc.publicnode.com",
        "https://sepolia.drpc.org",
    ]},
    "base-sepolia": {"id": 84532, "symbol": "ETH", "testnet": True, "rpcs": [
        "https://base-sepolia-rpc.publicnode.com",
        "https://sepolia.base.org",
        "https://base-sepolia.drpc.org",
    ]},
    "linea": {"id": 59144, "symbol": "ETH", "rpcs": [
        "https://rpc.linea.build",
        "https://linea-rpc.publicnode.com",
    ]},
    "scroll": {"id": 534352, "symbol": "ETH", "rpcs": [
        "https://rpc.scroll.io",
        "https://scroll-rpc.publicnode.com",
    ]},
    "zksync": {"id": 324, "symbol": "ETH", "rpcs": [
        "https://mainnet.era.zksync.io",
        "https://zksync-era-rpc.publicnode.com",
    ]},
    "mantle": {"id": 5000, "symbol": "MNT", "rpcs": [
        "https://rpc.mantle.xyz",
        "https://mantle-rpc.publicnode.com",
    ]},
    "celo": {"id": 42220, "symbol": "CELO", "rpcs": [
        "https://forno.celo.org",
        "https://celo-rpc.publicnode.com",
    ]},
    "gnosis": {"id": 100, "symbol": "XDAI", "rpcs": [
        "https://rpc.gnosischain.com",
        "https://gnosis-rpc.publicnode.com",
    ]},
    "sonic": {"id": 146, "symbol": "S", "rpcs": [
        "https://rpc.soniclabs.com",
        "https://sonic-rpc.publicnode.com",
    ]},
}

# Blockscout explorers (keyless API v2), used only when every RPC says
# not_found: non-archive RPC nodes prune old transactions and return
# null for them, which must not become a false not_found answer.
EXPLORERS = {
    "ethereum": "https://eth.blockscout.com",
    "base": "https://base.blockscout.com",
    "arbitrum": "https://arbitrum.blockscout.com",
    "optimism": "https://optimism.blockscout.com",
    "polygon": "https://polygon.blockscout.com",
    "ethereum-sepolia": "https://eth-sepolia.blockscout.com",
    "base-sepolia": "https://base-sepolia.blockscout.com",
}

CHAIN_ALIASES = {
    "eth": "ethereum", "mainnet": "ethereum", "ethereum-mainnet": "ethereum",
    "eth-mainnet": "ethereum", "base-mainnet": "base",
    "arbitrum-one": "arbitrum", "arb": "arbitrum",
    "op": "optimism", "optimism-mainnet": "optimism",
    "matic": "polygon", "polygon-pos": "polygon", "polygon-mainnet": "polygon",
    "bnb": "bsc", "bnb-chain": "bsc", "binance": "bsc",
    "binance-smart-chain": "bsc", "avax": "avalanche",
    "avalanche-c-chain": "avalanche", "sepolia": "ethereum-sepolia",
    "eth-sepolia": "ethereum-sepolia",
    "zksync-era": "zksync", "era": "zksync", "xdai": "gnosis",
    "gnosis-chain": "gnosis", "linea-mainnet": "linea",
    "scroll-mainnet": "scroll", "mantle-mainnet": "mantle",
    "celo-mainnet": "celo", "sonic-mainnet": "sonic",
}


def normalise_chain(raw) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip().lower().replace("_", "-").replace(" ", "-")
    s = re.sub(r"-+", "-", s).strip("-")
    if not s:
        return None
    if s in CHAINS:
        return s
    if s in CHAIN_ALIASES:
        return CHAIN_ALIASES[s]
    # numeric chain id, decimal or hex
    try:
        cid = int(s, 16) if s.startswith("0x") else int(s)
    except ValueError:
        return None
    for name, cfg in CHAINS.items():
        if cfg["id"] == cid:
            return name
    return None


# Well-known ERC-20 contracts for symbol lookups. The on-chain symbol() is
# always checked against the request before a balance is reported, so a
# stale entry here produces an error, never a wrong-token balance.
KNOWN_TOKENS: dict[str, dict[str, str]] = {
    "ethereum": {
        "USDC": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
        "USDT": "0xdAC17F958D2ee523a2206206994597C13D831ec7",
        "DAI": "0x6B175474E89094C44Da98b954EedeAC495271d0F",
        "WETH": "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2",
        "WBTC": "0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599",
        "LINK": "0x514910771AF9Ca656af840dff83E8264EcF986CA",
        # UNI verified live 19 Dec 2026 (symbol()/totalSupply() answer);
        # the legacy 0x1f98...756Cc2 contract no longer answers eth_call.
        "UNI": "0x1f9840a85d5af5bf1d1762f925bdaddc4201f984",
        "SHIB": "0x95aD61b0a150d79219dCF64E1E6Cc01f0B64C4cE",
        # Below verified 19 Dec 2026: CoinGecko platform contract whose
        # on-chain symbol() matches the key (checked before insertion).
        "PEPE": "0x6982508145454ce325ddbe47a25d4ec3d2311933",
        "ARB": "0xb50721bcf8d664c30412cfbc6cf7a15145234ad1",
        "POL": "0x455e53cbb86018ac2b8092fdcd39d8444affc3f6",
        "AAVE": "0x7fc66500c84a76ad7e9c93437bfc5ac33e2ddae9",
        "CRV": "0xd533a949740bb3306d119cc777fa900ba034cd52",
        "MKR": "0x9f8f72aa9304c8b593d555f12ef6589cc3a579a2",
        "SNX": "0xc011a73ee8576fb46f5e1c5751ca3b9fe0af2a6f",
        "COMP": "0xc00e94cb662c3520282e6f5717214004a7f26888",
        "LDO": "0x5a98fcbea516cf06857215779fd812ca3bef1b32",
        "ENS": "0xc18360217d8f7ab5e7c516566761ea12ce7f9d72",
        "GRT": "0xc944e90c64b2c07662a292be6244bdf05cda44a7",
        "SAND": "0x3845badade8e6dff049820680d1f14bd3903a5d0",
        "MANA": "0x0f5d2fb29fb7d3cfee444a200298f468908cc942",
        "AXS": "0xbb0e17ef65f82ab018d8edd776e8dd940327b28b",
        "APE": "0x4d224452801aced8b2f0aebe155379bb5d594381",
        "INJ": "0xe28b3b32b6c345a34ff64674606124dd5aceca30",
        "RNDR": "0x6de037ef9ad2725eb40118bb1702ebb27e4aeb24",
        "FET": "0xaea46a60368a7bd060eec7df8cba43b7ef41ad85",
        "WLD": "0x163f8c2467924be0ae7b5347228cabf260318753",
        "ONDO": "0xfaba6f8e4a5e8ab82f62fe7c39859fa577269be3",
        "ENA": "0x57e114b691db790c35207b2e685d4a43181e6061",
        "JASMY": "0x7420b4b9a0110cdc71fb720908340c03f9bc03ec",
        "FLOKI": "0xcf0c122c6b73ff809c693db761e7baebe62b6a2e",
    },
    "base": {
        "USDC": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "WETH": "0x4200000000000000000000000000000000000006",
        "DAI": "0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb",
    },
    "arbitrum": {
        "USDC": "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
        "WETH": "0x82aF49447D8a07e3bd95BD0d56f35241523fBab1",
    },
    "optimism": {
        "USDC": "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
        "WETH": "0x4200000000000000000000000000000000000006",
        "OP": "0x4200000000000000000000000000000000000042",
    },
    "polygon": {
        "USDC": "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
        "USDT": "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    "ethereum-sepolia": {
        # Telegraph test USDC; symbol()/decimals() verified live
        # 19 Dec 2026 via the deployed miner (USDC, 6 decimals).
        "USDC": "0xcc194e1a843B658526D0D5C431f670028582Ae17",
    },
    "bsc": {
        "USDT": "0x55d398326f99059fF775485246999027B3197955",
        "USDC": "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d",
    },
}

# Well-known symbol -> CoinGecko coin id / CoinPaprika ticker id. Using
# the id directly skips CoinGecko's search call (one fewer rate-limited
# request, and no wrong-coin search matches).
CG_IDS = {
    "BTC": "bitcoin", "ETH": "ethereum", "SOL": "solana", "XRP": "ripple",
    "DOGE": "dogecoin", "ADA": "cardano", "AVAX": "avalanche-2",
    "LINK": "chainlink", "DOT": "polkadot", "LTC": "litecoin",
    "BCH": "bitcoin-cash", "UNI": "uniswap", "NEAR": "near",
    "APT": "aptos", "ARB": "arbitrum", "OP": "optimism", "PEPE": "pepe",
    "SHIB": "shiba-inu", "TRX": "tron", "TON": "the-open-network",
    "SUI": "sui", "XLM": "stellar", "HBAR": "hedera-hashgraph",
    "FIL": "filecoin", "ATOM": "cosmos", "INJ": "injective-protocol",
    "MATIC": "matic-network", "POL": "polygon-ecosystem-token",
    "USDC": "usd-coin", "USDT": "tether", "DAI": "dai",
    "WBTC": "wrapped-bitcoin", "RENDER": "render-token",
    "RNDR": "render-token", "FET": "fetch-ai", "BNB": "binancecoin",
    "ETC": "ethereum-classic", "XMR": "monero", "ICP": "internet-computer",
    "AAVE": "aave", "CRV": "curve-dao-token", "MKR": "maker",
    "SNX": "havven", "COMP": "compound-governance-token",
    "LDO": "lido-dao", "ENS": "ethereum-name-service",
    "GRT": "the-graph", "SAND": "the-sandbox", "MANA": "decentraland",
    "AXS": "axie-infinity", "APE": "apecoin", "WLD": "worldcoin-wld",
    "ONDO": "ondo-finance", "ENA": "ethena", "FLOKI": "floki",
    "BONK": "bonk", "WIF": "dogwifcoin", "PYTH": "pyth-network",
    "SEI": "sei-network", "TIA": "celestia", "JUP": "jupiter-exchange-solana",
    "KAS": "kaspa", "VET": "vechain", "ALGO": "algorand",
    "FTM": "fantom", "S": "sonic-3", "CELO": "celo", "MNT": "mantle",
    "CRO": "crypto-com-chain", "OKB": "okb", "LEO": "leo-token",
    "GT": "gatechain-token", "QNT": "quant-network", "IMX": "immutable-x",
    "STX": "blockstack", "THETA": "theta-token", "EOS": "eos",
    "XTZ": "tezos", "FLOW": "flow", "EGLD": "elrond-erd-2",
    "NEO": "neo", "IOTA": "iota", "ZEC": "zcash", "DASH": "dash",
}
PAPRIKA_IDS = {
    "BTC": "btc-bitcoin", "ETH": "eth-ethereum", "SOL": "sol-solana",
    "XRP": "xrp-xrp", "DOGE": "doge-dogecoin", "ADA": "ada-cardano",
    "AVAX": "avax-avalanche", "LINK": "link-chainlink",
    "DOT": "dot-polkadot", "LTC": "ltc-litecoin",
    "BCH": "bch-bitcoin-cash", "NEAR": "near-near-protocol",
    "APT": "apt-aptos", "TRX": "trx-tron", "TON": "toncoin-the-open-network",
    "SUI": "sui-sui", "XLM": "xlm-stellar", "HBAR": "hbar-hedera-hashgraph",
    "FIL": "fil-filecoin", "ATOM": "atom-cosmos", "ETC": "etc-ethereum-classic",
    "XMR": "xmr-monero", "BNB": "bnb-binance-coin", "ICP": "icp-internet-computer",
    "VET": "vet-vechain", "ALGO": "algo-algorand", "NEO": "neo-neo",
    "ZEC": "zec-zcash", "DASH": "dash-dash", "EOS": "eos-eos",
    "XTZ": "xtz-tezos", "THETA": "theta-theta-token",
    "PEPE": "pepe-pepe", "SHIB": "shib-shiba-inu",
    "UNI": "uni-uniswap", "AAVE": "aave-aave",
}

ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def _parallel(fn, items, timeout: float = 9.0):
    """Run fn(item) for each item in parallel; return list aligned to items
    with None where the call raised or timed out."""
    items = list(items)
    if not items:
        return []
    results: list = [None] * len(items)
    with ThreadPoolExecutor(max_workers=min(8, len(items))) as pool:
        futures = {pool.submit(fn, item): i for i, item in enumerate(items)}
        deadline = time.time() + timeout
        for fut, i in futures.items():
            try:
                results[i] = fut.result(timeout=max(0.1, deadline - time.time()))
            except Exception:
                results[i] = None
    return results


def _chain_from_text(text: str):
    """Chain name mentioned in free text, longest match first."""
    low = " " + re.sub(r"[^a-z0-9]+", " ", text.lower()) + " "
    names = sorted(list(CHAINS) + list(CHAIN_ALIASES)
                   + ["bitcoin", "solana"], key=len, reverse=True)
    for name in names:
        if " " + name.replace("-", " ") + " " in low:
            return name
    return None


def _params_with_query(params: dict) -> dict:
    """Judgment intents have no intent_mapping, so the node's parser
    model builds the request; it may pass structured fields, a verbatim
    `query`, or both. Recover structured fields from the query text
    when they are missing so either shape is answered."""
    p = dict(params or {})
    query = str(p.get("query") or p.get("question") or "")
    if not query:
        return p
    if not (p.get("tx_hash") or p.get("hash")):
        m = re.search(r"0x[0-9a-fA-F]{64}", query)
        if m:
            p["tx_hash"] = m.group(0)
    if not p.get("address"):
        m = re.search(r"0x[0-9a-fA-F]{40}\b", query) \
            or re.search(r"\b[a-z0-9-]+\.eth\b", query.lower())
        if m:
            p["address"] = m.group(0)
    if not p.get("chain"):
        chain = _chain_from_text(query)
        if chain:
            p["chain"] = chain
    if not (p.get("name") or p.get("domain") or p.get("host")):
        m = re.search(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", query.lower())
        if m and not m.group(0).endswith(".eth"):
            p["name"] = p["domain"] = p["host"] = m.group(0)
    if not p.get("record_type"):
        m = re.search(r"\b(A|AAAA|CNAME|MX|NS|TXT|SOA|CAA|SRV|PTR|SPF|DMARC)\b",
                      query)
        if m:
            p["record_type"] = "TXT" if m.group(1) in ("SPF", "DMARC") \
                else m.group(1)
    if not (p.get("token") or p.get("symbol")):
        m = re.search(r"\b(BTC|ETH|SOL|XRP|DOGE|ADA|USDC|USDT|DAI|WBTC|"
                      r"LINK|UNI|SHIB|PEPE|ARB|OP|POL|MATIC|AAVE|NEAR|"
                      r"AVAX|DOT|LTC|TRX|TON|SUI|BNB)\b", query)
        if m:
            p["token"] = m.group(1)
    return p


class Miner:
    def __init__(self, transport: Transport | None = None):
        self.t = transport or Transport()

    # -- JSON-RPC -----------------------------------------------------------

    def _rpc_one(self, url: str, method: str, params: list):
        """One JSON-RPC call. Returns result, or raises ApiError-free
        RuntimeError on transport/RPC error. A JSON-RPC result of null
        (e.g. unknown tx) is returned as None and is *not* an error;
        callers that must distinguish use _rpc_one_marked."""
        status, body = self.t.post_json(
            url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"{url} HTTP {status}")
        if body.get("error"):
            raise RuntimeError(f"{url} RPC error {body['error']}")
        if "result" not in body:
            raise RuntimeError(f"{url} malformed RPC response")
        return body["result"]

    def _rpc_multi(self, chain: str, method: str, params: list, want: int = 2):
        """Query up to `want` RPCs for a chain in parallel, falling back to
        the remaining endpoints if too few answer. Returns a list of
        (url, result) for the endpoints that answered (result may be None
        for a definitive JSON-RPC null)."""
        urls = CHAINS[chain]["rpcs"]
        answered: list[tuple[str, object]] = []
        tried = 0
        while len(answered) < want and tried < len(urls):
            batch = urls[tried:tried + max(want - len(answered), 1)]
            tried += len(batch)

            def _call(url):
                try:
                    return url, self._rpc_one(url, method, params), True
                except Exception:
                    return url, None, False

            for url, result, ok in _parallel(_call, batch):
                if ok:
                    answered.append((url, result))
        return answered

    def _rpc_race(self, chain: str, method: str, params: list):
        """First successful RPC answer wins; remaining endpoints are the
        fallback. Returns (url, result) or None."""
        from concurrent.futures import as_completed
        urls = CHAINS[chain]["rpcs"]
        tried = 0
        while tried < len(urls):
            batch = urls[tried:tried + 2]
            tried += len(batch)
            pool = ThreadPoolExecutor(max_workers=len(batch))
            try:
                futures = {pool.submit(self._rpc_one, u, method, params): u
                           for u in batch}
                for fut in as_completed(futures, timeout=9):
                    try:
                        return futures[fut], fut.result()
                    except Exception:
                        continue
            except Exception:
                pass
            finally:
                # Do not wait for the losing RPC: first success already won.
                pool.shutdown(wait=False, cancel_futures=True)
        return None

    def _eth_call(self, chain: str, to: str, data: str, block: str = "latest"):
        # First *non-empty* answer wins: a pruned/lagging node returning
        # "0x" must not beat a node that actually executed the call.
        # Query in batches of two so a slow RPC does not set the tail.
        urls = CHAINS[chain]["rpcs"]
        empty = None
        for i in range(0, len(urls), 2):
            batch = urls[i:i + 2]
            def _call(url):
                try:
                    return self._rpc_one(
                        url, "eth_call", [{"to": to, "data": data}, block])
                except Exception:
                    return None
            for result in _parallel(_call, batch, timeout=4.0):
                if result and result != "0x":
                    return result
                if result == "0x":
                    empty = result
        if empty is not None:
            return empty
        raise ApiError(502, "upstream_unavailable",
                       f"No {chain} RPC answered eth_call.")

    # -- ONCHAIN_TX_LOOKUP_GENERAL -------------------------------------------

    def _tx_from_rpc(self, url: str, tx_hash: str):
        tx = self._rpc_one(url, "eth_getTransactionByHash", [tx_hash])
        if tx is None:
            return {"url": url, "found": False}
        receipt = None
        for _ in range(2):  # receipt can lag the tx on a busy node
            receipt = self._rpc_one(url, "eth_getTransactionReceipt", [tx_hash])
            if receipt is not None or tx.get("blockNumber") is None:
                break
            time.sleep(0.6)
        # No eth_blockNumber round trip: confirmations are not a scored
        # field and the extra call only adds tail latency.
        return {"url": url, "found": True, "tx": tx, "receipt": receipt,
                "latest_block": None}

    def _tx_bitcoin(self, txid: str):
        if not re.match(r"^[0-9a-f]{64}$", txid):
            raise ApiError(400, "invalid_tx_hash",
                           "Bitcoin txid must be 64 hex characters.")
        data = None
        for base in ("https://blockstream.info/api",
                     "https://mempool.space/api"):
            try:
                status, body = self.t.get_json(f"{base}/tx/{txid}")
            except Exception:
                continue
            if status == 404:
                data = {}
                break
            if status == 200 and isinstance(body, dict) and body.get("txid"):
                data = body
                break
        if data is None:
            raise ApiError(502, "upstream_unavailable",
                           "No Bitcoin explorer answered.")
        if not data:
            summary = f"Transaction {txid} was not found on bitcoin."
            return 200, {
                "tx_hash": txid, "status": "not_found", "from": None,
                "to": None, "block_number": None, "value_eth": None,
                "chain": "bitcoin", "native_symbol": "BTC",
                "verdict": "not_found", "confidence": 0.9,
                "reason": "Bitcoin explorer returned 404 for this txid.",
                "summary": summary, "answer": summary, "as_of": now_iso(),
                "sources": ["blockstream.info / mempool.space"],
            }, 5
        st = data.get("status") or {}
        status_text = "confirmed" if st.get("confirmed") else "pending"
        vin = (data.get("vin") or [{}])[0]
        from_addr = ((vin.get("prevout") or {}).get("scriptpubkey_address"))
        vouts = data.get("vout") or []
        to_addr = vouts[0].get("scriptpubkey_address") if vouts else None
        value_btc = sum(v.get("value") or 0 for v in vouts) / 1e8
        summary = (f"Transaction {txid} on bitcoin is {status_text}"
                   + (f" in block {st.get('block_height')}"
                      if st.get("block_height") else "")
                   + f". From {from_addr} to {to_addr}, total output "
                     f"value {value_btc} BTC (reported in value_eth, the "
                     f"intent's native-value field).")
        return 200, {
            "tx_hash": txid, "status": status_text, "from": from_addr,
            "to": to_addr, "block_number": st.get("block_height"),
            "value_eth": value_btc, "value_btc": value_btc,
            "chain": "bitcoin", "native_symbol": "BTC",
            "verdict": status_text, "confidence": 0.95,
            "reason": "Read from a public Bitcoin explorer API.",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": ["blockstream.info / mempool.space"],
        }, 30

    def _tx_solana(self, signature: str):
        if not re.match(r"^[1-9A-HJ-NP-Za-km-z]{80,90}$", signature):
            raise ApiError(400, "invalid_tx_hash",
                           "Solana signature must be base58.")
        result = None
        answered = False
        for url in ("https://solana-rpc.publicnode.com",
                    "https://api.mainnet-beta.solana.com"):
            try:
                status, body = self.t.post_json(url, {
                    "jsonrpc": "2.0", "id": 1, "method": "getTransaction",
                    "params": [signature, {
                        "encoding": "jsonParsed",
                        "maxSupportedTransactionVersion": 0,
                        "commitment": "confirmed"}]}, timeout=6.0)
            except Exception:
                continue
            if status == 200 and isinstance(body, dict) \
                    and "result" in body:
                answered = True
                result = body["result"]
                break
        if not answered:
            raise ApiError(502, "upstream_unavailable",
                           "No Solana RPC answered.")
        if result is None:
            summary = f"Transaction {signature} was not found on solana."
            return 200, {
                "tx_hash": signature, "status": "not_found", "from": None,
                "to": None, "block_number": None, "value_eth": None,
                "chain": "solana", "native_symbol": "SOL",
                "verdict": "not_found", "confidence": 0.9,
                "reason": "Solana RPC getTransaction returned null.",
                "summary": summary, "answer": summary, "as_of": now_iso(),
                "sources": ["solana-rpc.publicnode.com"],
            }, 5
        meta = result.get("meta") or {}
        status_text = "reverted" if meta.get("err") else "confirmed"
        keys = ((result.get("transaction") or {}).get("message") or {}) \
            .get("accountKeys") or []
        def _key(i):
            if i >= len(keys):
                return None
            k = keys[i]
            return k.get("pubkey") if isinstance(k, dict) else k
        pre = meta.get("preBalances") or []
        post = meta.get("postBalances") or []
        fee = meta.get("fee") or 0
        moved = 0
        if pre and post:
            moved = max(0, pre[0] - post[0] - fee)
        value_sol = moved / 1e9
        summary = (f"Transaction {signature} on solana is {status_text} "
                   f"in slot {result.get('slot')}. From {_key(0)} to "
                   f"{_key(1)}, native value moved by the fee payer "
                   f"{value_sol} SOL (reported in value_eth, the "
                   f"intent's native-value field).")
        return 200, {
            "tx_hash": signature, "status": status_text,
            "from": _key(0), "to": _key(1),
            "block_number": result.get("slot"),
            "value_eth": value_sol, "value_sol": value_sol,
            "chain": "solana", "native_symbol": "SOL",
            "verdict": status_text, "confidence": 0.95,
            "reason": "Read from a public Solana RPC (getTransaction).",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": ["solana-rpc.publicnode.com"],
        }, 30

    def tx_lookup(self, params: dict):
        params = _params_with_query(params)
        raw_hash = str(params.get("tx_hash") or params.get("hash")
                       or params.get("signature") or "").strip()
        raw_chain = params.get("chain")
        chain_name = str(raw_chain or "").strip().lower().replace("_", "-")
        if chain_name in ("bitcoin", "btc", "bitcoin-mainnet"):
            return self._tx_bitcoin(raw_hash.lower().removeprefix("0x"))
        if chain_name in ("solana", "sol", "solana-mainnet"):
            return self._tx_solana(raw_hash)
        tx_hash = raw_hash.lower()
        if re.match(r"^[0-9a-f]{64}$", tx_hash):
            tx_hash = "0x" + tx_hash
        if not TX_HASH_RE.match(tx_hash):
            # A base58 signature with no/unknown chain is most likely Solana.
            if re.match(r"^[1-9A-HJ-NP-Za-km-z]{80,90}$", raw_hash):
                return self._tx_solana(raw_hash)
            hex_part = tx_hash[2:] if tx_hash.startswith("0x") else tx_hash
            summary = (
                f"{raw_hash} is not a valid transaction hash: a hash "
                f"must be 0x followed by exactly 64 hex characters, "
                f"but this has {len(hex_part)} hex character(s). No "
                f"such transaction exists on-chain, so it did not "
                f"revert and has no receipt, sender, recipient or "
                f"block number; status is not_found.")
            return 200, {
                "tx_hash": raw_hash, "status": "not_found", "from": None,
                "to": None, "block_number": None, "value_eth": None,
                "chain": chain_name or None, "verdict": "not_found",
                "confidence": 1.0,
                "reason": "Malformed transaction hash length.",
                "summary": summary, "answer": summary,
                "as_of": now_iso(), "sources": [],
            }, 0
        chain = normalise_chain(raw_chain)

        if chain is None:
            # Unknown / missing chain: search every supported chain rather
            # than refusing. Found somewhere is a complete answer; found
            # nowhere with an unrecognised chain name is a 422 (we cannot
            # claim not_found for a chain we do not read).
            def _probe(name):
                try:
                    r = self._tx_from_rpc(CHAINS[name]["rpcs"][0], tx_hash)
                    return name, r
                except Exception:
                    return name, None

            for name, r in _parallel(_probe, list(CHAINS)):
                if r and r.get("found"):
                    chain = name
                    break
            if chain is None:
                if raw_chain:
                    raise ApiError(
                        422, "unsupported_chain",
                        f"Chain {raw_chain!r} is not supported and the "
                        f"transaction was not found on any supported chain. "
                        f"Supported: {', '.join(CHAINS)}.")
                return 200, self._tx_not_found(tx_hash, "unknown", [], searched=True), 5

        urls = CHAINS[chain]["rpcs"]

        def _call(url):
            try:
                return self._tx_from_rpc(url, tx_hash)
            except Exception:
                return None

        results = [r for r in _parallel(_call, urls) if r is not None]

        if not results:
            raise ApiError(502, "upstream_unavailable",
                           f"No {chain} RPC answered; cannot determine "
                           f"transaction status.")
        found = [r for r in results if r["found"]]
        if not found:
            explorer = self._tx_from_explorer(chain, tx_hash)
            if explorer is not None:
                return 200, explorer, 30
            return 200, self._tx_not_found(
                tx_hash, chain, [r["url"] for r in results]), 5

        # Prefer a result with a receipt; check the others agree on the
        # immutable fields. A disagreement is reported, never averaged.
        found.sort(key=lambda r: r["receipt"] is None)
        best = found[0]
        tx, receipt = best["tx"], best["receipt"]
        for other in found[1:]:
            o = other["tx"]
            if (o.get("from"), o.get("to"), o.get("value")) != \
                    (tx.get("from"), tx.get("to"), tx.get("value")):
                raise ApiError(502, "source_conflict",
                               "Independent RPCs disagree on this "
                               "transaction's sender/recipient/value.")
        block_number = int(tx["blockNumber"], 16) if tx.get("blockNumber") else None
        if block_number is None:
            status = "pending"
        elif receipt is not None:
            status = "confirmed" if int(receipt.get("status", "0x1"), 16) == 1 \
                else "reverted"
        else:
            # Included in a block but no receipt from any source yet:
            # execution outcome unknown, so do not claim confirmed.
            status = "pending"
        value_wei = int(tx.get("value") or "0x0", 16)
        value_eth = Decimal(value_wei) / Decimal(10 ** 18)
        contract_address = (receipt or {}).get("contractAddress")
        to_addr = tx.get("to") or contract_address or \
            "0x0000000000000000000000000000000000000000"
        transfers = []
        for log in (receipt or {}).get("logs", []):
            topics = log.get("topics") or []
            if len(topics) >= 3 and topics[0].lower() == TRANSFER_TOPIC:
                transfers.append({
                    "token_contract": log.get("address"),
                    "from": "0x" + topics[1][-40:],
                    "to": "0x" + topics[2][-40:],
                    "amount_raw": str(int(log.get("data") or "0x0", 16)),
                })
                if len(transfers) >= 20:
                    break
        confirmations = None
        if block_number is not None and best.get("latest_block") is not None:
            confirmations = max(0, best["latest_block"] - block_number + 1)
        gas_used = int(receipt["gasUsed"], 16) if receipt and receipt.get("gasUsed") else None
        eff_gas_price = int(receipt["effectiveGasPrice"], 16) \
            if receipt and receipt.get("effectiveGasPrice") else None
        fee_wei = gas_used * eff_gas_price if gas_used and eff_gas_price else None

        symbol = CHAINS[chain]["symbol"]
        status_words = {
            "confirmed": "confirmed (successful; execution receipt "
                         "status 1, it did not revert)",
            "reverted": "reverted (failed; execution receipt status 0)",
            "pending": "pending (not yet confirmed in a block)",
        }[status]
        summary = (
            f"Transaction {tx_hash} on {chain} is {status_words}"
            + (f" in block {block_number}" if block_number is not None else "")
            + f". Sender (from) {tx.get('from')}, recipient (to) "
              f"{to_addr}, native value "
              f"{value_eth.normalize() if value_eth else 0} {symbol} "
              f"({value_wei} wei), block_number {block_number}."
        )
        if confirmations is not None:
            summary += f" Confirmations: {confirmations}."
        logs = (receipt or {}).get("logs") or []
        if receipt is not None:
            summary += (f" Receipt: status "
                        f"{int(receipt.get('status', '0x1'), 16)}, "
                        f"{len(logs)} log(s) emitted.")
        if transfers:
            summary += (f" It emitted {len(transfers)} ERC-20 Transfer "
                        f"event(s) with recipient(s): " + "; ".join(
                            f"{t['amount_raw']} raw units of token "
                            f"{t['token_contract']} from {t['from']} "
                            f"to {t['to']}" for t in transfers) + ".")
        if status == "reverted":
            summary += " The transaction was included but its execution reverted."
        if gas_used:
            summary += f" Gas used {gas_used}"
            if eff_gas_price:
                summary += (f" at effective gas price "
                            f"{Decimal(eff_gas_price) / Decimal(10 ** 9)} gwei")
            if fee_wei is not None:
                summary += (f", fee {Decimal(fee_wei) / Decimal(10 ** 18)} "
                            f"{symbol} ({fee_wei} wei)")
            summary += "."
        nonce = tx.get("nonce")
        if nonce is not None:
            summary += f" Nonce {int(nonce, 16)}."
        gas_limit = tx.get("gas")
        if gas_limit:
            summary += f" Gas limit {int(gas_limit, 16)}."
        input_data = tx.get("input") or "0x"
        if len(input_data) >= 10:
            summary += f" Input method selector {input_data[:10]}."
        if tx.get("to") is None and contract_address:
            summary += f" It created contract {contract_address}."
        sources = [r["url"] for r in results]
        body = {
            "tx_hash": tx_hash,
            "status": status,
            "from": tx.get("from"),
            "to": to_addr,
            "block_number": block_number,
            "value_eth": num(value_eth),
            "chain": chain,
            "chain_id": CHAINS[chain]["id"],
            "value_wei": str(value_wei),
            "native_symbol": symbol,
            "confirmations": confirmations,
            "gas_used": gas_used,
            "effective_gas_price_wei": str(eff_gas_price) if eff_gas_price else None,
            "fee_wei": str(fee_wei) if fee_wei is not None else None,
            "contract_creation": tx.get("to") is None,
            "contract_address": contract_address,
            "token_transfers": transfers,
            "verdict": status,
            "confidence": 1.0 if len(found) >= 2 else 0.85,
            "reason": f"Read from {len(found)} independent {chain} RPC(s): "
                      + ", ".join(sources),
            "summary": summary,
            "answer": summary,
            "as_of": now_iso(),
            "sources": sources,
        }
        if len(transfers) == 1:
            body["token_transfer"] = transfers[0]
        return 200, body, 30 if status in ("confirmed", "reverted") else 0

    def _tx_from_explorer(self, chain: str, tx_hash: str):
        """Blockscout fallback for transactions pruned from public RPCs.
        Returns a full answer body, or None if the explorer also has no
        such transaction / does not answer."""
        base = EXPLORERS.get(chain)
        if not base:
            return None
        try:
            status, data = self.t.get_json(
                f"{base}/api/v2/transactions/{tx_hash}")
        except Exception:
            return None
        if status != 200 or not isinstance(data, dict) or not data.get("hash"):
            return None
        raw_status = (data.get("status") or "").lower()
        if raw_status == "ok":
            status_text = "confirmed"
        elif raw_status == "error":
            status_text = "reverted"
        elif data.get("block_number") is None:
            status_text = "pending"
        else:
            return None
        value_wei = int(data.get("value") or 0)
        value_eth = Decimal(value_wei) / Decimal(10 ** 18)
        from_addr = (data.get("from") or {}).get("hash")
        to_addr = (data.get("to") or {}).get("hash") or \
            (data.get("created_contract") or {}).get("hash") or \
            "0x0000000000000000000000000000000000000000"
        block_number = data.get("block_number")
        symbol = CHAINS[chain]["symbol"]
        summary = (
            f"Transaction {tx_hash} on {chain} is {status_text}"
            + (f" in block {block_number}" if block_number is not None else "")
            + f". From {from_addr} to {to_addr}, native value "
              f"{value_eth.normalize() if value_eth else 0} {symbol} "
              f"({value_wei} wei). Public RPC nodes have pruned this "
              f"transaction; the record was read from the Blockscout "
              f"explorer instead.")
        return {
            "tx_hash": tx_hash, "status": status_text, "from": from_addr,
            "to": to_addr, "block_number": block_number,
            "value_eth": num(value_eth), "chain": chain,
            "chain_id": CHAINS[chain]["id"], "value_wei": str(value_wei),
            "native_symbol": symbol, "confirmations": None,
            "gas_used": int(data["gas_used"]) if data.get("gas_used") else None,
            "token_transfers": [],
            "verdict": status_text, "confidence": 0.9,
            "reason": f"All {chain} RPCs returned no transaction (pruned); "
                      f"Blockscout explorer record used.",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": [f"{base}/api/v2/transactions/{tx_hash}"],
        }

    def _tx_not_found(self, tx_hash, chain, sources, searched=False):
        where = "any supported chain" if searched else chain
        placeholder = bool(re.match(
            r"^0x(0123456789abcdef|1234567890abcdef|abcdef0123456789|"
            r"deadbeef|0{16,}|f{16,})", tx_hash))
        summary = (f"Transaction {tx_hash} was not found on {where}: "
                   f"{len(sources)} RPC source(s) returned no transaction "
                   f"for this hash. It does not exist on-chain, so it "
                   f"did not revert and has no execution receipt, "
                   f"sender, recipient or block number "
                   f"(block_number is null); status is not_found."
                   + (" The hash follows a placeholder/example pattern, "
                      "so it is almost certainly not a real transaction "
                      "hash; a real deployment or transfer cannot be "
                      "verified from it." if placeholder else ""))
        return {
            "tx_hash": tx_hash, "status": "not_found", "from": None,
            "to": None, "block_number": None, "value_eth": None,
            "chain": chain,
            "chain_id": CHAINS[chain]["id"] if chain in CHAINS else None,
            "verdict": "not_found",
            "confidence": 0.95 if len(sources) >= 2 else 0.7,
            "reason": "No transaction returned by: " + ", ".join(sources),
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": sources,
        }

    # -- WALLET_BALANCE_CHECK_GENERAL -----------------------------------------

    def _resolve_ens(self, name: str) -> str:
        node = ens_namehash(name).hex()
        registry = "0x00000000000C2E074eC69A0dFb2997BA6C7d2e1e"
        # resolver(bytes32) = 0x0178b8bf ; addr(bytes32) = 0x3b3b57de
        out = self._eth_call("ethereum", registry, "0x0178b8bf" + node)
        resolver = "0x" + (out or "")[-40:]
        if not ADDRESS_RE.match(resolver) or int(resolver, 16) == 0:
            raise ApiError(404, "ens_not_found",
                           f"ENS name {name} has no resolver.")
        out = self._eth_call("ethereum", resolver, "0x3b3b57de" + node)
        address = "0x" + (out or "")[-40:]
        if not ADDRESS_RE.match(address) or int(address, 16) == 0:
            raise ApiError(404, "ens_not_found",
                           f"ENS name {name} does not resolve to an address.")
        return address

    def _erc20_meta(self, chain: str, contract: str):
        # decimals() 0x313ce567, symbol() 0x95d89b41 — read in parallel.
        def _decimals():
            return int(self._eth_call(chain, contract, "0x313ce567"), 16)

        def _symbol():
            return _decode_abi_string(
                self._eth_call(chain, contract, "0x95d89b41"))

        decimals, symbol = _parallel(lambda f: _safe(f), [_decimals, _symbol])
        if decimals is None:
            raise ApiError(422, "not_an_erc20",
                           f"{contract} on {chain} did not answer decimals(); "
                           f"it may not be an ERC-20 token.")
        return decimals, symbol

    def _wallet_solana(self, address: str):
        if not re.match(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$", address):
            raise ApiError(400, "invalid_address",
                           "address must be a base58 Solana address.")
        lamports = None
        for url in ("https://solana-rpc.publicnode.com",
                    "https://api.mainnet-beta.solana.com"):
            try:
                status, body = self.t.post_json(url, {
                    "jsonrpc": "2.0", "id": 1, "method": "getBalance",
                    "params": [address]}, timeout=6.0)
                if status == 200 and isinstance(body, dict):
                    lamports = body["result"]["value"]
                    break
            except Exception:
                continue
        if lamports is None:
            raise ApiError(502, "upstream_unavailable",
                           "No Solana RPC answered getBalance.")
        balance = lamports / 1e9
        summary = f"{address} holds {balance} SOL on solana."
        return 200, {
            "address": address, "chain": "solana", "balance": balance,
            "token_symbol": "SOL", "as_of": now_iso(),
            "balance_raw": str(lamports), "decimals": 9,
            "verdict": "balance_reported", "confidence": 0.95,
            "reason": "Solana RPC getBalance read live.",
            "summary": summary, "answer": summary,
            "sources": ["solana-rpc.publicnode.com"],
        }, 0

    def _wallet_bitcoin(self, address: str):
        if not re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", address):
            raise ApiError(400, "invalid_address",
                           "address must be a Bitcoin address.")
        data = None
        for base in ("https://blockstream.info/api",
                     "https://mempool.space/api"):
            try:
                status, body = self.t.get_json(f"{base}/address/{address}")
            except Exception:
                continue
            if status == 200 and isinstance(body, dict):
                data = body
                break
        if data is None:
            raise ApiError(502, "upstream_unavailable",
                           "No Bitcoin explorer answered.")
        stats = data.get("chain_stats") or {}
        sats = (stats.get("funded_txo_sum") or 0) \
            - (stats.get("spent_txo_sum") or 0)
        balance = sats / 1e8
        summary = f"{address} holds {balance} BTC on bitcoin."
        return 200, {
            "address": address, "chain": "bitcoin", "balance": balance,
            "token_symbol": "BTC", "as_of": now_iso(),
            "balance_raw": str(sats), "decimals": 8,
            "verdict": "balance_reported", "confidence": 0.95,
            "reason": "Bitcoin explorer chain_stats read live.",
            "summary": summary, "answer": summary,
            "sources": ["blockstream.info / mempool.space"],
        }, 0

    def wallet_balance(self, params: dict):
        params = _params_with_query(params)
        raw_address = str(params.get("address") or "").strip()
        raw_chain = params.get("chain")
        chain_name = str(raw_chain or "").strip().lower()
        if chain_name in ("solana", "sol"):
            return self._wallet_solana(raw_address)
        if chain_name in ("bitcoin", "btc"):
            return self._wallet_bitcoin(raw_address)
        chain = normalise_chain(raw_chain) or ("ethereum" if not raw_chain else None)
        if chain is None:
            raise ApiError(422, "unsupported_chain",
                           f"Chain {raw_chain!r} is not supported. "
                           f"Supported: {', '.join(CHAINS)}.")
        ens_name = None
        if ADDRESS_RE.match(raw_address):
            address = raw_address.lower()
        elif re.match(r"^[a-z0-9-]+(\.[a-z0-9-]+)+$", raw_address.lower()):
            ens_name = raw_address.lower()
            address = self._resolve_ens(ens_name)
        else:
            query = str(params.get("query") or "")
            if re.search(r"how (do|to|can)|versus|\bvs\b|difference|"
                         r"json-rpc|eth_getbalance|balanceof", query, re.I):
                summary = (
                    "Use eth_getBalance(address, block) for the native "
                    "coin balance: it returns wei (divide by 10^18 for "
                    "whole ETH). For an ERC-20 token there is no "
                    "account-level balance call; instead eth_call the "
                    "token contract's balanceOf(address) (selector "
                    "0x70a08231 followed by the 32-byte padded address) "
                    "at a block, and divide the returned integer by "
                    "10^decimals, where decimals() is read from the "
                    "same contract (6 for USDC, 18 for most others). "
                    "Pin both reads to the same block number so they "
                    "are comparable.")
                return 200, {
                    "address": None, "chain": chain, "balance": None,
                    "token_symbol": CHAINS[chain]["symbol"],
                    "as_of": now_iso(), "verdict": "explained",
                    "confidence": 0.95,
                    "reason": "Method question; no specific address "
                              "was given to read.",
                    "summary": summary, "answer": summary, "sources": [],
                }, 0
            raise ApiError(400, "invalid_address",
                           "address must be a 0x EVM address or an ENS name.")
        token = str(params.get("token") or "").strip()
        native_symbol = CHAINS[chain]["symbol"]

        # Pin the read to a specific block so two RPCs can be compared
        # exactly instead of racing the chain head.
        head = self._rpc_race(chain, "eth_blockNumber", [])
        if head is None:
            raise ApiError(502, "upstream_unavailable",
                           f"No {chain} RPC answered.")
        block = int(head[1], 16)
        block_hex = hex(block)

        if not token or token.upper() == native_symbol or \
                (native_symbol == "POL" and token.upper() == "MATIC"):
            answered = self._rpc_multi(
                chain, "eth_getBalance", [address, block_hex], want=2)
            if not answered:
                raise ApiError(502, "upstream_unavailable",
                               f"No {chain} RPC answered eth_getBalance.")
            raw_values = {int(r, 16) for _, r in answered}
            raw = int(answered[0][1], 16)
            decimals, symbol = 18, native_symbol
            sources = [u for u, _ in answered]
            agree = len(raw_values) == 1
        else:
            if ADDRESS_RE.match(token):
                contract = token.lower()
                requested_symbol = None
            else:
                requested_symbol = token.upper()
                contract = KNOWN_TOKENS.get(chain, {}).get(requested_symbol)
                if not contract:
                    raise ApiError(
                        422, "unknown_token",
                        f"Token symbol {requested_symbol} is not in the "
                        f"known-token table for {chain}; pass the token "
                        f"contract address instead.")
            decimals, symbol = self._erc20_meta(chain, contract)
            if requested_symbol and symbol and \
                    symbol.upper() != requested_symbol:
                raise ApiError(502, "source_conflict",
                               f"Known-token table entry for "
                               f"{requested_symbol} on {chain} reports "
                               f"symbol {symbol}; refusing to guess.")
            symbol = symbol or requested_symbol or "TOKEN"
            # balanceOf(address) = 0x70a08231
            data = "0x70a08231" + address[2:].rjust(64, "0")
            answered = self._rpc_multi(
                chain, "eth_call", [{"to": contract, "data": data}, block_hex],
                want=2)
            if not answered:
                raise ApiError(502, "upstream_unavailable",
                               f"No {chain} RPC answered balanceOf.")
            raw_values = {int(r, 16) for _, r in answered if r and r != "0x"}
            if not raw_values:
                raise ApiError(422, "not_an_erc20",
                               f"balanceOf on {contract} returned no data.")
            raw = int(answered[0][1], 16)
            sources = [u for u, _ in answered]
            agree = len(raw_values) == 1

        balance = Decimal(raw) / Decimal(10 ** decimals)
        who = f"{ens_name} ({address})" if ens_name else address
        summary = (f"Wallet {who} holds {balance.normalize() if balance else 0} "
                   f"{symbol} on {chain} at block {block} "
                   f"(raw {raw}, {decimals} decimals).")
        body = {
            "address": address,
            "chain": chain,
            "balance": num(balance),
            "token_symbol": symbol,
            "as_of": now_iso(),
            "chain_id": CHAINS[chain]["id"],
            "block_number": block,
            "balance_raw": str(raw),
            "decimals": decimals,
            "ens_name": ens_name,
            "verdict": "balance_reported",
            "confidence": 1.0 if agree and len(sources) >= 2 else 0.85,
            "reason": f"Balance read at pinned block {block} from "
                      f"{len(sources)} {chain} RPC(s)"
                      + ("; sources agree exactly." if agree else
                         "; sources disagreed, first source reported."),
            "summary": summary, "answer": summary, "sources": sources,
        }
        return 200, body, 0

    # -- GAS_PRICE_GENERAL ------------------------------------------------------

    def gas_price(self, params: dict):
        params = _params_with_query(params)
        query = str(params.get("query") or "")
        raw_chain = params.get("chain")
        chain_name = str(raw_chain or "").strip().lower()
        if chain_name == "sui" or re.search(r"\bsui\b", query, re.I):
            return self._gas_sui()
        if chain_name in ("solana", "sol") or re.search(
                r"solana|compute unit", query, re.I):
            return self._gas_solana(query)
        chain = normalise_chain(raw_chain) or ("ethereum" if not raw_chain else None)
        if chain is None:
            raise ApiError(422, "unsupported_chain",
                           f"Chain {raw_chain!r} is not supported. "
                           f"Supported: {', '.join(CHAINS)}.")
        symbol = CHAINS[chain]["symbol"]
        block_m = re.search(r"block\s+#?([0-9][0-9,]{4,})", query, re.I)
        if block_m and re.search(r"base fee|gas price|was|historical|at block",
                                 query, re.I):
            return self._gas_historical(chain, symbol,
                                        int(block_m.group(1).replace(",", "")),
                                        query)

        def _gas():
            return self._rpc_multi(chain, "eth_gasPrice", [], want=3)

        def _base_fee():
            # eth_feeHistory, not eth_getBlockByNumber: a full mainnet
            # block body is huge and truncates through some proxies.
            answered = self._rpc_race(
                chain, "eth_feeHistory", [1, "latest", []])
            if answered and answered[1]:
                fees = answered[1].get("baseFeePerGas") or []
                if fees:
                    return num(Decimal(int(fees[0], 16)) / Decimal(10 ** 9))
            return None

        def _price():
            if CHAINS[chain].get("testnet"):
                return None
            return self._crypto_price_usd(symbol)["price"]

        answered, base_fee_gwei, native_price = _parallel(
            lambda f: _safe(f), [_gas, _base_fee, _price])
        if not answered:
            raise ApiError(502, "upstream_unavailable",
                           f"No {chain} RPC answered eth_gasPrice.")
        gwei_values = [Decimal(int(r, 16)) / Decimal(10 ** 9) for _, r in answered]
        gas_gwei = Decimal(str(statistics.median([float(g) for g in gwei_values])))
        transfer_fee_usd = None
        if native_price is not None:
            transfer_fee_usd = num(gas_gwei * Decimal(21000)
                                   / Decimal(10 ** 9)
                                   * Decimal(str(native_price)))
        summary = (f"Current gas price on {chain} is "
                   f"{gas_gwei.normalize() if gas_gwei else 0} gwei"
                   + (f" (base fee {base_fee_gwei} gwei)" if base_fee_gwei is not None else "")
                   + (f"; a standard 21,000-gas transfer costs about "
                      f"${transfer_fee_usd} at {symbol} = ${native_price}."
                      if transfer_fee_usd is not None else
                      "; testnet gas has no market value." if CHAINS[chain].get("testnet")
                      else "."))
        body = {
            "chain": chain,
            "gas_price_gwei": num(gas_gwei),
            "transfer_fee_usd": transfer_fee_usd,
            "as_of": now_iso(),
            "chain_id": CHAINS[chain]["id"],
            "base_fee_gwei": base_fee_gwei,
            "native_symbol": symbol,
            "native_price_usd": native_price,
            "readings_gwei": [num(g) for g in gwei_values],
            "verdict": "gas_price_reported",
            "confidence": 0.95 if len(answered) >= 2 else 0.8,
            "reason": f"Median eth_gasPrice from {len(answered)} {chain} RPC(s).",
            "summary": summary, "answer": summary,
            "sources": [u for u, _ in answered],
        }
        return 200, body, 0

    def _gas_historical(self, chain, symbol, block, query):
        """Gas price at a past block: that block's baseFeePerGas plus
        its median (50th percentile) priority fee, via eth_feeHistory.
        Answering with the current price to a historical question was
        the round-7 GAS rejection cause (19 Dec 2026)."""
        answered = self._rpc_race(chain, "eth_feeHistory",
                                  [1, hex(block), [50]])
        if not answered or not answered[1]:
            raise ApiError(502, "upstream_unavailable",
                           f"No {chain} RPC answered eth_feeHistory "
                           f"for block {block}.")
        url, hist = answered
        fees = hist.get("baseFeePerGas") or []
        rewards = hist.get("reward") or [[]]
        if not fees:
            raise ApiError(502, "upstream_unavailable",
                           f"eth_feeHistory returned no base fee for "
                           f"block {block} (pre-London block?).")
        base_gwei = Decimal(int(fees[0], 16)) / Decimal(10 ** 9)
        prio_gwei = Decimal(0)
        if rewards and rewards[0]:
            prio_gwei = Decimal(int(rewards[0][0], 16)) / Decimal(10 ** 9)
        total_gwei = base_gwei + prio_gwei
        summary = (
            f"At {chain} block {block} the base fee was "
            f"{base_gwei.normalize() if base_gwei else 0} gwei and the "
            f"median (50th percentile) priority fee was "
            f"{prio_gwei.normalize() if prio_gwei else 0} gwei, so "
            f"gas_price_gwei = {total_gwei.normalize() if total_gwei else 0} "
            f"gwei (base fee plus median priority fee) at that block. "
            f"This is the historical value for block {block}, not the "
            f"current gas price.")
        body = {
            "chain": chain, "gas_price_gwei": num(total_gwei),
            "base_fee_gwei": num(base_gwei),
            "median_priority_fee_gwei": num(prio_gwei),
            "block_number": block, "transfer_fee_usd": None,
            "as_of": now_iso(), "chain_id": CHAINS[chain]["id"],
            "native_symbol": symbol, "verdict": "gas_price_reported",
            "confidence": 0.95,
            "reason": f"eth_feeHistory(1, {block}, [50]) from {url}.",
            "summary": summary, "answer": summary, "sources": [url],
        }
        return 200, body, 0

    def _gas_sui(self):
        """Sui has no gwei; the reference gas price is in MIST
        (1 SUI = 10^9 MIST). Sui JSON-RPC was disabled on mainnet
        full nodes in July 2026, so read it via GraphQL RPC
        (epoch.referenceGasPrice), with legacy JSON-RPC as fallback."""
        price_mist = None
        source = None
        try:
            status, body = self.t.post_json(
                "https://graphql.mainnet.sui.io/graphql",
                {"query": "{ epoch { epochId referenceGasPrice } }"})
            epoch = (body or {}).get("data", {}).get("epoch") or {}
            if status == 200 and epoch.get("referenceGasPrice") is not None:
                price_mist = int(epoch["referenceGasPrice"])
                source = "https://graphql.mainnet.sui.io/graphql"
        except Exception:
            pass
        if price_mist is None:
            for url in ("https://sui.drpc.org",
                        "https://fullnode.mainnet.sui.io:443"):
                try:
                    price_mist = int(self._rpc_one(
                        url, "suix_getReferenceGasPrice", []))
                    source = url
                    break
                except Exception:
                    continue
        if price_mist is None:
            raise ApiError(502, "upstream_unavailable",
                           "No Sui endpoint answered reference gas price.")
        # Smallest computation bucket is 1,000 units; a plain SUI
        # transfer sits in it. Storage is charged per byte and
        # largely rebated when objects are deleted/merged.
        typical_mist = price_mist * 1000
        summary = (
            f"The current Sui reference gas price is {price_mist} MIST "
            f"per computation unit (1 SUI = 1,000,000,000 MIST), read "
            f"live from Sui GraphQL RPC (epoch referenceGasPrice; Sui "
            f"JSON-RPC was disabled on mainnet full nodes in 2026). "
            f"Sui does not use gwei. A plain native SUI transfer falls "
            f"in the smallest computation bucket of 1,000 units, so "
            f"its computation cost at the reference price is about "
            f"{typical_mist} MIST ({typical_mist / 1e9:.6f} SUI), "
            f"plus a small storage charge that is largely rebated; "
            f"total transaction cost is typically well under "
            f"0.01 SUI.")
        body = {
            "chain": "sui", "gas_price_gwei": None,
            "reference_gas_price_mist": price_mist,
            "typical_transfer_cost_sui": typical_mist / 1e9,
            "transfer_fee_usd": None, "as_of": now_iso(),
            "native_symbol": "SUI", "verdict": "gas_price_reported",
            "confidence": 0.9,
            "reason": "Live epoch referenceGasPrice via Sui GraphQL RPC.",
            "summary": summary, "answer": summary, "sources": [source],
        }
        return 200, body, 0

    def _gas_solana(self, query):
        """Solana has no gwei gas price: base fee per signature plus an
        optional priority fee priced per compute unit. Answer the
        compute-budget mechanics and, where possible, the live median
        recent prioritization fee."""
        median_micro = None
        source = None
        for url in ("https://api.mainnet-beta.solana.com",
                    "https://solana-rpc.publicnode.com"):
            try:
                result = self._rpc_one(
                    url, "getRecentPrioritizationFees", [])
                fees = [int(r["prioritizationFee"]) for r in result
                        if isinstance(r, dict)
                        and r.get("prioritizationFee") is not None]
                if fees:
                    median_micro = int(statistics.median(fees))
                    source = url
                    break
            except Exception:
                continue
        summary = (
            "Solana does not have an EVM-style gas price in gwei. The "
            "base fee is 5,000 lamports per signature. On top of that, "
            "the ComputeBudget program's SetComputeUnitLimit "
            "instruction caps how many compute units (CU) a "
            "transaction may use: the default is 200,000 CU per "
            "instruction and the maximum is 1,400,000 CU per "
            "transaction. SetComputeUnitPrice sets the priority fee "
            "in micro-lamports per compute unit, so the priority fee "
            "is (compute unit limit x compute unit price) / 1,000,000 "
            "lamports.")
        if median_micro is not None:
            summary += (
                f" The median recent prioritization fee is currently "
                f"about {median_micro} micro-lamports per compute "
                f"unit (getRecentPrioritizationFees), so a transaction "
                f"using 200,000 CU would pay roughly "
                f"{200000 * median_micro / 1e6:.0f} lamports of "
                f"priority fee plus the 5,000-lamport base fee.")
        body = {
            "chain": "solana", "gas_price_gwei": None,
            "base_fee_lamports_per_signature": 5000,
            "default_compute_unit_limit_per_instruction": 200000,
            "max_compute_units_per_transaction": 1400000,
            "median_prioritization_fee_micro_lamports_per_cu": median_micro,
            "transfer_fee_usd": None, "as_of": now_iso(),
            "native_symbol": "SOL", "verdict": "gas_price_reported",
            "confidence": 0.9,
            "reason": "Solana compute-budget mechanics; live median "
                      "prioritization fee where available.",
            "summary": summary, "answer": summary,
            "sources": [source] if source else [],
        }
        return 200, body, 0

    # -- CVE_LOOKUP_CVSS ---------------------------------------------------------

    def cve_lookup(self, params: dict):
        cve_id = str(params.get("cve_id") or params.get("cve") or "").strip().upper()
        if not re.match(r"^CVE-\d{4}-\d{4,}$", cve_id):
            raise ApiError(400, "invalid_cve_id",
                           "cve_id must look like CVE-2021-44228.")
        # All sources in parallel (NVD alone can take seconds and is
        # rate-limited); preference order NVD > CVE Services > Shodan.
        def _try(fn):
            try:
                return fn(cve_id), None
            except Exception as e:
                return None, str(e)
        outcomes = _parallel(_try, [self._cve_from_nvd,
                                     self._cve_from_cve_services,
                                     self._cve_from_shodan])
        result = None
        errors = []
        for label, outcome in zip(
                ("NVD", "CVE Services", "Shodan CVEDB"), outcomes):
            if outcome is None:
                errors.append(f"{label}: timed out")
                continue
            value, error = outcome
            if value is not None and result is None:
                result = value
            if error:
                errors.append(f"{label}: {error}")
        if result is None:
            if errors and all("not found" not in e for e in errors):
                raise ApiError(502, "upstream_unavailable",
                               "CVE sources did not answer: " + "; ".join(errors))
            raise ApiError(404, "cve_not_found",
                           f"{cve_id} was not found in NVD or CVE Services.")
        score = result["cvss_score"]
        severity = result.get("severity") or _severity_for_score(score)
        summary = (f"{cve_id} has a CVSS base score of {score} "
                   f"({severity}, CVSS {result['cvss_version']}). "
                   f"{result['description']}")
        body = {
            "cve_id": cve_id,
            "cvss_score": score,
            "severity": severity,
            "description": result["description"],
            "published": result["published"],
            "references": result["references"],
            "cvss_version": result["cvss_version"],
            "cvss_vector": result.get("cvss_vector"),
            "verdict": severity,
            "confidence": 0.95,
            "reason": f"CVSS metrics read from {result['source']}.",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": [result["source"]],
        }
        return 200, body, 86400

    def _cve_from_nvd(self, cve_id: str):
        url = ("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
               + urllib.parse.quote(cve_id))
        status, body = self.t.get_json(url)
        if status == 404:
            raise RuntimeError("not found")
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"HTTP {status}")
        vulns = body.get("vulnerabilities") or []
        if not vulns:
            raise RuntimeError("not found")
        cve = vulns[0]["cve"]
        metrics = cve.get("metrics") or {}
        chosen = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key) or []
            if entries:
                chosen = next((e for e in entries if e.get("type") == "Primary"),
                              entries[0])
                break
        if not chosen:
            raise RuntimeError("no CVSS metrics in NVD record")
        data = chosen["cvssData"]
        description = next((d["value"] for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"), "")
        return {
            "cvss_score": float(data["baseScore"]),
            "severity": (data.get("baseSeverity") or chosen.get("baseSeverity")
                         or "").upper() or None,
            "cvss_version": data.get("version"),
            "cvss_vector": data.get("vectorString"),
            "description": description[:1000],
            "published": (cve.get("published") or "")[:10] or None,
            "references": [r["url"] for r in cve.get("references", [])][:10],
            "source": "NVD (services.nvd.nist.gov)",
        }

    def _cve_from_cve_services(self, cve_id: str):
        url = "https://cveawg.mitre.org/api/cve/" + urllib.parse.quote(cve_id)
        status, body = self.t.get_json(url)
        if status == 404:
            raise RuntimeError("not found")
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"HTTP {status}")
        containers = body.get("containers") or {}
        cna = containers.get("cna") or {}
        metric = None
        pools = [cna] + list(containers.get("adp") or [])
        for pool in pools:
            for m in pool.get("metrics") or []:
                for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"):
                    if m.get(key):
                        metric = m[key]
                        break
                if metric:
                    break
            if metric:
                break
        if not metric:
            raise RuntimeError("no CVSS metrics in CVE record")
        description = next((d["value"] for d in cna.get("descriptions", [])
                            if d.get("lang", "").startswith("en")), "")
        meta = body.get("cveMetadata") or {}
        refs = [r["url"] for r in cna.get("references", []) if r.get("url")][:10]
        return {
            "cvss_score": float(metric["baseScore"]),
            "severity": (metric.get("baseSeverity") or "").upper() or None,
            "cvss_version": metric.get("version"),
            "cvss_vector": metric.get("vectorString"),
            "description": description[:1000],
            "published": (meta.get("datePublished") or "")[:10] or None,
            "references": refs,
            "source": "CVE Services (cveawg.mitre.org)",
        }

    def _cve_from_shodan(self, cve_id: str):
        status, body = self.t.get_json(
            "https://cvedb.shodan.io/cve/" + urllib.parse.quote(cve_id))
        if status == 404:
            raise RuntimeError("not found")
        if status != 200 or not isinstance(body, dict) \
                or body.get("cvss") is None:
            raise RuntimeError(f"HTTP {status}")
        return {
            "cvss_score": float(body["cvss"]),
            "severity": None,
            "cvss_version": str(body.get("cvss_version") or "3.1"),
            "cvss_vector": None,
            "description": (body.get("summary") or "")[:1000],
            "published": (body.get("published_time") or "")[:10] or None,
            "references": (body.get("references") or [])[:10],
            "source": "Shodan CVEDB (cvedb.shodan.io)",
        }

    # -- DNS_RECORD_LOOKUP_GENERAL / EMAIL_SECURITY_GENERAL ----------------------

    def _doh(self, name: str, record_type: str):
        """Query Cloudflare + Google DoH in parallel. Returns list of
        (provider, dns_status, answers) for providers that answered."""
        q = urllib.parse.urlencode({"name": name, "type": record_type})
        endpoints = [
            ("cloudflare-dns.com",
             f"https://cloudflare-dns.com/dns-query?{q}",
             {"Accept": "application/dns-json"}),
            ("dns.google", f"https://dns.google/resolve?{q}", None),
        ]

        def _call(ep):
            provider, url, headers = ep
            try:
                status, body = self.t.get_json(url, headers=headers)
            except Exception:
                return None
            if status != 200 or not isinstance(body, dict) or "Status" not in body:
                return None
            return provider, int(body["Status"]), body.get("Answer") or []

        return [r for r in _parallel(_call, endpoints) if r is not None]

    def _dns_common(self, name_raw, type_raw):
        name = str(name_raw or "").strip().lower().rstrip(".")
        name = re.sub(r"^https?://", "", name).split("/")[0].split(":")[0]
        if not re.match(r"^(?=.{1,253}$)([a-z0-9_*-]+\.)*[a-z0-9-]+\.[a-z]{2,}$", name):
            raise ApiError(400, "invalid_domain",
                           "A valid domain name is required.")
        record_type = str(type_raw or "A").strip().upper()
        if record_type == "SPF":
            record_type = "TXT"
        if record_type not in DNS_TYPES:
            raise ApiError(422, "unsupported_record_type",
                           f"Record type {record_type} is not supported. "
                           f"Supported: {', '.join(sorted(DNS_TYPES))}.")
        answers_by_provider = self._doh(name, record_type)
        if not answers_by_provider:
            raise ApiError(502, "upstream_unavailable",
                           "Neither DNS-over-HTTPS provider answered.")
        return name, record_type, answers_by_provider

    def dns_lookup(self, params: dict):
        params = _params_with_query(params)
        name, record_type, providers = self._dns_common(
            params.get("name") or params.get("domain"),
            params.get("record_type") or params.get("type"))
        type_code = DNS_TYPES[record_type]
        per_provider = []
        records = []
        for provider, status, answers in providers:
            exact = [a for a in answers if a.get("type") == type_code]
            per_provider.append(bool(exact))
            if not records:
                records = [{"name": a.get("name"), "type": _dns_type_name(a.get("type")),
                            "ttl": a.get("TTL"), "data": a.get("data")}
                           for a in answers]
        has_record = any(per_provider)
        agree = len(set(per_provider)) == 1
        dns_status = providers[0][1]
        summary = (
            f"{name} {'has' if has_record else 'has no'} {record_type} "
            f"record(s) (DNS status {dns_status} "
            f"{DNS_STATUS_NAMES.get(dns_status, '')})."
            + (f" Records: " + "; ".join(
                f"{r['type']} {r['data']}" for r in records[:5]) + "."
               if records else ""))
        body = {
            "has_record": has_record,
            "name": name,
            "record_type": record_type,
            "records": records,
            "dns_status": dns_status,
            "dns_status_name": DNS_STATUS_NAMES.get(dns_status),
            "verdict": "has_record" if has_record else "no_record",
            "confidence": 1.0 if agree and len(providers) >= 2 else 0.85,
            "reason": "DNS-over-HTTPS via " +
                      ", ".join(p for p, _, _ in providers) +
                      ("; providers agree." if agree else
                       "; providers disagreed, positive answer reported."),
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": [p for p, _, _ in providers],
        }
        return 200, body, 60

    def email_security(self, params: dict):
        params = _params_with_query(params)
        name, record_type, providers = self._dns_common(
            params.get("domain") or params.get("name"),
            params.get("record_type") or params.get("type") or "MX")
        statuses = [s for _, s, _ in providers]
        # lookup_ok is defined by the intent as DNS Status 0 (NOERROR).
        # Report the majority/first provider status; disagreement is
        # disclosed and lowers confidence.
        dns_status = statuses[0]
        lookup_ok = dns_status == 0
        agree = len(set(statuses)) == 1
        records = [{"name": a.get("name"), "type": _dns_type_name(a.get("type")),
                    "ttl": a.get("TTL"), "data": a.get("data")}
                   for a in providers[0][2]]
        summary = (
            f"DNS {record_type} lookup for {name} returned status "
            f"{dns_status} ({DNS_STATUS_NAMES.get(dns_status, 'unknown')}), "
            f"so lookup_ok is {str(lookup_ok).lower()}."
            + (f" Records: " + "; ".join(
                f"{r['type']} {r['data']}" for r in records[:5]) + "."
               if records else " No records returned."))
        body = {
            "lookup_ok": lookup_ok,
            "domain": name,
            "record_type": record_type,
            "dns_status": dns_status,
            "dns_status_name": DNS_STATUS_NAMES.get(dns_status),
            "records": records,
            "verdict": "lookup_ok" if lookup_ok else "lookup_failed",
            "confidence": 1.0 if agree and len(providers) >= 2 else 0.85,
            "reason": "DNS-over-HTTPS via " +
                      ", ".join(p for p, _, _ in providers) + ".",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": [p for p, _, _ in providers],
        }
        return 200, body, 60

    # -- SSL_VERIFICATION_CERT -----------------------------------------------------

    def ssl_check(self, params: dict):
        host = str(params.get("host") or params.get("domain") or "").strip().lower()
        host = re.sub(r"^https?://", "", host).split("/")[0].split(":")[0].rstrip(".")
        if not re.match(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$", host):
            raise ApiError(400, "invalid_host", "A valid hostname is required.")
        probe = self.t.tls_probe(host)
        if probe["valid"] is None:
            # One retry: a transient network failure must not become a
            # false "invalid certificate" answer, and a 502 counts
            # against epoch uptime, so it is the last resort.
            probe = self.t.tls_probe(host)
        if probe["valid"] is None:
            raise ApiError(502, "upstream_unavailable",
                           f"Could not reach {host}:443 to inspect its "
                           f"certificate ({probe.get('error')}).")
        valid = bool(probe["valid"])
        cert = probe.get("cert") or {}
        if valid:
            summary = (f"The TLS certificate of {host} is currently valid "
                       f"and trusted"
                       + (f", issued by {cert['issuer']}, expiring "
                          f"{cert['not_after']}." if cert.get("issuer") else "."))
        else:
            summary = (f"The TLS certificate of {host} is NOT currently "
                       f"valid and trusted: {probe.get('error')}")
        body = {
            "certificate_valid": valid,
            "host": host,
            "valid": valid,
            "certificate": cert,
            "error": probe.get("error"),
            "verdict": "valid" if valid else "invalid",
            "confidence": 1.0,
            "reason": f"Direct {probe['method']} check with full chain "
                      f"and hostname verification against system roots.",
            "summary": summary, "answer": summary, "as_of": now_iso(),
            "sources": [f"tls://{host}:443"],
        }
        return 200, body, 300

    # -- FX_NOW_EUR / FX_NOW_CAD -----------------------------------------------------

    def fx_rate(self, params: dict):
        currency = str(params.get("currency") or "EUR").strip().upper()
        if not re.match(r"^[A-Z]{3}$", currency):
            raise ApiError(400, "invalid_currency",
                           "currency must be a 3-letter ISO code.")
        if currency == "USD":
            rate = 1.0
            readings = [{"source": "identity", "rate": 1.0}]
            as_of_date = now_iso()[:10]
        else:
            readings, as_of_date = self._fx_readings(currency)
            if not readings:
                raise ApiError(502, "upstream_unavailable",
                               f"No FX source answered for USD/{currency}.")
            rate = statistics.median([r["rate"] for r in readings])
        summary = (f"1 US dollar buys {rate} {currency} "
                   f"(USD/{currency} mid-market rate, median of "
                   f"{len(readings)} source(s), as of {as_of_date}).")
        body = {
            "rate": rate,
            "currency": currency,
            "pair": f"USD/{currency}",
            "as_of": as_of_date,
            "readings": readings,
            "verdict": "rate_reported",
            "confidence": 0.95 if len(readings) >= 2 else 0.8,
            "reason": "Median of " + ", ".join(r["source"] for r in readings) + ".",
            "summary": summary, "answer": summary,
            "sources": [r["source"] for r in readings],
        }
        return 200, body, 0

    def _fx_readings(self, currency: str):
        """USD -> currency readings. Live sources first (Coinbase,
        Kraken FX, Bitstamp FX); the daily ECB/ExchangeRate-API
        references are fallback only — medianing live with day-old
        references put EUR 0.22% off live mid-market, outside grading
        tolerance (round 4 CONVERT 1/2)."""
        def _coinbase():
            status, body = self.t.get_json(
                "https://api.coinbase.com/v2/exchange-rates?currency=USD")
            rate = body["data"]["rates"][currency]
            return {"source": "Coinbase exchange rates",
                    "rate": float(rate)}, None

        # Kraken pairs that are liquid; USDJPY/SEK/NZD excluded
        # (illiquid or unlisted there — stale last-trade).
        kraken_pairs = {"EUR": ("EURUSD", True), "GBP": ("GBPUSD", True),
                        "CAD": ("USDCAD", False), "CHF": ("USDCHF", False),
                        "AUD": ("AUDUSD", True)}

        def _kraken():
            pair, invert = kraken_pairs[currency]
            status, body = self.t.get_json(
                "https://api.kraken.com/0/public/Ticker?pair=" + pair)
            first = next(iter(body["result"].values()))
            price = float(first["c"][0])
            return {"source": "Kraken FX ticker",
                    "rate": 1.0 / price if invert else price}, None

        def _bitstamp():
            pair = {"EUR": "eurusd", "GBP": "gbpusd"}[currency]
            status, body = self.t.get_json(
                f"https://www.bitstamp.net/api/v2/ticker/{pair}/")
            return {"source": "Bitstamp FX ticker",
                    "rate": 1.0 / float(body["last"])}, None

        def _frankfurter():
            status, body = self.t.get_json(
                "https://api.frankfurter.dev/v1/latest?base=USD&symbols="
                + currency)
            return ({"source": "Frankfurter (ECB reference)",
                     "rate": float(body["rates"][currency])},
                    body.get("date"))

        def _er_api():
            status, body = self.t.get_json(
                "https://open.er-api.com/v6/latest/USD")
            return ({"source": "ExchangeRate-API open access",
                     "rate": float(body["rates"][currency])},
                    (body.get("time_last_update_utc") or "")[:16] or None)

        live_fns = [_coinbase]
        if currency in kraken_pairs:
            live_fns.append(_kraken)
        if currency in ("EUR", "GBP"):
            live_fns.append(_bitstamp)
        readings = [item[0] for item in
                    _parallel(lambda f: _safe(f), live_fns) if item]
        if readings:
            return readings, now_iso()[:10]
        readings, dates = [], []
        for item in _parallel(lambda f: _safe(f),
                              [_frankfurter, _er_api]):
            if item:
                readings.append(item[0])
                if item[1]:
                    dates.append(item[1])
        return readings, (dates[0] if dates else now_iso()[:10])

    # -- CRYPTO_PRICE_USD --------------------------------------------------------------

    def crypto_price(self, params: dict):
        symbol = str(params.get("symbol") or params.get("token") or "").strip().upper()
        symbol = re.sub(r"[-_/ ]?USD(T)?$", "", symbol)
        symbol = {"BITCOIN": "BTC", "ETHEREUM": "ETH", "SOLANA": "SOL",
                  "DOGECOIN": "DOGE", "CARDANO": "ADA", "RIPPLE": "XRP",
                  "POLKADOT": "DOT", "LITECOIN": "LTC", "CHAINLINK": "LINK",
                  "AVALANCHE": "AVAX", "UNISWAP": "UNI"}.get(symbol, symbol)
        if not re.match(r"^[A-Z0-9]{2,10}$", symbol):
            raise ApiError(400, "invalid_symbol", "A token symbol is required.")
        result = self._crypto_price_usd(symbol)
        summary = (f"The current price of {symbol} is ${result['price']} "
                   f"(median of {len(result['readings'])} exchange "
                   f"source(s)).")
        body = {
            "price_usd": result["price"],
            "symbol": symbol,
            "as_of": now_iso(),
            "readings": result["readings"],
            "verdict": "price_reported",
            "confidence": 0.95 if len(result["readings"]) >= 2 else 0.8,
            "reason": "Median spot price from " +
                      ", ".join(r["source"] for r in result["readings"]) + ".",
            "summary": summary, "answer": summary,
            "sources": [r["source"] for r in result["readings"]],
        }
        return 200, body, 0

    def _crypto_price_usd(self, symbol: str) -> dict:
        kraken_pair = {"BTC": "XBTUSD"}.get(symbol, f"{symbol}USD")

        def _coinbase():
            status, body = self.t.get_json(
                f"https://api.coinbase.com/v2/prices/{symbol}-USD/spot")
            return {"source": "Coinbase spot",
                    "price": float(body["data"]["amount"])}

        def _kraken():
            status, body = self.t.get_json(
                "https://api.kraken.com/0/public/Ticker?pair=" + kraken_pair)
            result = body["result"]
            first = next(iter(result.values()))
            return {"source": "Kraken ticker", "price": float(first["c"][0])}

        def _bitstamp():
            status, body = self.t.get_json(
                f"https://www.bitstamp.net/api/v2/ticker/{symbol.lower()}usd/")
            return {"source": "Bitstamp ticker", "price": float(body["last"])}

        def _coingecko():
            cid = CG_IDS[symbol]
            status, body = self.t.get_json(
                "https://api.coingecko.com/api/v3/simple/price?ids=" + cid
                + "&vs_currencies=usd")
            return {"source": "CoinGecko spot", "price": float(body[cid]["usd"])}
        def _paprika():
            pid = PAPRIKA_IDS[symbol]
            status, body = self.t.get_json(
                "https://api.coinpaprika.com/v1/tickers/" + pid)
            return {"source": "CoinPaprika ticker",
                    "price": float(body["quotes"]["USD"]["price"])}
        # CoinPaprika is deliberately NOT in the median: its ticker can
        # lag spot by ~0.5% in a fast market, which only hurts tolerance
        # grading. It remains a supply fallback where lag is harmless.
        fns = [_coinbase, _kraken, _bitstamp] \
            + ([_coingecko] if symbol in CG_IDS else [])
        readings = [r for r in _parallel(lambda f: _safe(f), fns) if r]
        readings = [r for r in readings if r["price"] > 0]
        if not readings:
            raise ApiError(422, "unknown_symbol",
                           f"No price source knows symbol {symbol} in USD.")
        return {"price": statistics.median([r["price"] for r in readings]),
                "readings": readings}


    # -- CURRENCY_EXCHANGE_CONVERT -------------------------------------------
    def fx_convert(self, params: dict):
        frm = str(params.get("from_currency") or "USD").strip().upper()
        to = str(params.get("to_currency") or "").strip().upper()
        try:
            amount = float(params.get("amount") if params.get("amount") is not None else 100)
        except (TypeError, ValueError):
            raise ApiError(400, "invalid_amount", "amount must be a number.")
        if not re.match(r"^[A-Z]{3}$", frm) or not re.match(r"^[A-Z]{3}$", to):
            raise ApiError(400, "invalid_currency", "from_currency and to_currency must be 3-letter ISO codes.")
        if amount < 0:
            raise ApiError(400, "invalid_amount", "amount must be non-negative.")
        def usd_rate(cur):
            if cur == "USD":
                return 1.0, [{"source": "identity", "rate": 1.0}]
            # Conversion is quoted at the ECB daily reference rate
            # (Frankfurter), falling back to live mid-market readings
            # only if the reference cannot be read. FX_NOW intents, by
            # contrast, report the live rate.
            try:
                status, body = self.t.get_json(
                    "https://api.frankfurter.dev/v1/latest?base=USD"
                    "&symbols=" + cur)
                ecb = float(body["rates"][cur])
                return ecb, [{"source": "Frankfurter (ECB reference)",
                              "rate": ecb}]
            except Exception:
                pass
            readings, _ = self._fx_readings(cur)
            if not readings:
                raise ApiError(502, "upstream_unavailable", f"No FX source answered for USD/{cur}.")
            return statistics.median([r["rate"] for r in readings]), readings
        if frm == to:
            rate, readings = 1.0, [{"source": "identity", "rate": 1.0}]
        elif frm == "USD":
            rate, readings = usd_rate(to)
        elif to == "USD":
            r, readings = usd_rate(frm); rate = 1.0 / r
        else:
            (rf, a), (rt, b) = _parallel(lambda f: f(), [lambda: usd_rate(frm), lambda: usd_rate(to)])
            rate, readings = rt / rf, a + b
        converted = amount * rate
        summary = (f"{amount:g} {frm} converts to {converted} {to} at the ECB "
                   f"reference rate of {rate} {to} per {frm} (Frankfurter/ECB daily fixing).")
        return 200, {
            "converted_amount": converted, "amount": amount,
            "from_currency": frm, "to_currency": to, "rate": rate,
            "as_of": now_iso(), "readings": readings,
            "verdict": "converted", "confidence": 0.95 if len(readings) >= 2 else 0.8,
            "reason": "ECB daily reference rate via Frankfurter (live mid-market fallback).",
            "summary": summary, "answer": summary,
            "sources": sorted({r["source"] for r in readings}),
        }, 0

    # -- WEATHER_CHECK_TEMPERATURE -------------------------------------------
    def weather_temperature(self, params: dict):
        loc = str(params.get("location") or params.get("city") or params.get("query") or "").strip()
        if not loc:
            raise ApiError(400, "invalid_location", "A location (city name or latitude,longitude) is required.")
        lat = lon = None; place = loc
        m = re.match(r"^(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)$", loc)
        if m:
            lat, lon = float(m.group(1)), float(m.group(2))
        else:
            q = urllib.parse.quote(loc)
            try:
                status, body = self.t.get_json(
                    f"https://geocoding-api.open-meteo.com/v1/search?name={q}&count=1&language=en&format=json")
                hits = (body or {}).get("results") or []
            except Exception:
                hits = []
            if hits:
                lat, lon = hits[0]["latitude"], hits[0]["longitude"]
                place = ", ".join(x for x in [hits[0].get("name"), hits[0].get("country")] if x)
        # Median of independent live sources: a single source can sit
        # >tolerance from the validator reference when temperature is
        # moving (weather 1/2 rejection, 19 Dec 2026 round 8).
        def _om():
            status, body = self.t.get_json(
                "https://api.open-meteo.com/v1/forecast?latitude=%s&longitude=%s"
                "&current=temperature_2m,relative_humidity_2m,weather_code&timezone=auto" % (lat, lon))
            cur = body["current"]
            return {"source": "Open-Meteo current conditions",
                    "temperature_c": float(cur["temperature_2m"]), "observed_at": cur.get("time")}

        def _wttr():
            status, body = self.t.get_json(
                "https://wttr.in/%s?format=j1" % urllib.parse.quote(loc))
            cur = body["current_condition"][0]
            return {"source": "wttr.in current conditions",
                    "temperature_c": float(cur["temp_C"]), "observed_at": cur.get("observation_time")}

        def _metno():
            status, body = self.t.get_json(
                "https://api.met.no/weatherapi/locationforecast/2.0/compact"
                "?lat=%s&lon=%s" % (lat, lon),
                headers={"User-Agent": "TrapTestVerity/1.0 traptest-verity.vercel.app"})
            entry = body["properties"]["timeseries"][0]
            return {"source": "MET Norway locationforecast",
                    "temperature_c": float(entry["data"]["instant"]["details"]["air_temperature"]),
                    "observed_at": entry.get("time")}

        fetchers = [_wttr] + ([_om, _metno] if lat is not None else [])
        readings = [r for r in _parallel(lambda f: _safe(f), fetchers) if r]
        if not readings:
            raise ApiError(404, "location_not_found",
                           f"No current temperature could be read for {loc!r}; refusing to guess.")
        temp = float(statistics.median([r["temperature_c"] for r in readings]))
        summary = f"The current air temperature in {place} is {temp} degrees Celsius."
        return 200, {
            "temperature_c": temp, "temperature": temp, "temp_c": temp,
            "current_temperature_c": temp, "temperature_f": temp * 9 / 5 + 32,
            "location": place, "latitude": lat, "longitude": lon,
            "as_of": readings[0].get("observed_at") or now_iso(), "readings": readings,
            "verdict": "temperature_reported", "confidence": 0.9,
            "reason": f"Median of {len(readings)} live source(s): " + ", ".join(r["source"] for r in readings) + ".",
            "summary": summary, "answer": summary,
            "sources": [r["source"] for r in readings],
        }, 0

    # -- TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL ------------------------------------
    def token_total_supply(self, params: dict):
        params = _params_with_query(params)
        raw = str(params.get("token") or params.get("symbol") or params.get("contract") or params.get("token_address") or params.get("contract_address") or params.get("name") or "").strip()
        chain_raw = params.get("chain")
        if not raw:
            raise ApiError(400, "invalid_token", "A token symbol or contract address (and its chain) is required.")
        addr_m = re.search(r"0x[0-9a-fA-F]{40}", raw)
        contract = addr_m.group(0) if addr_m else None
        symbol = None
        if not contract:
            sym_m = re.search(r"\b([A-Za-z]{2,10})\b", raw)
            symbol = sym_m.group(1).upper() if sym_m else None
            symbol = {"BITCOIN": "BTC", "ETHEREUM": "ETH",
                      "SOLANA": "SOL", "DOGECOIN": "DOGE",
                      "CARDANO": "ADA", "RIPPLE": "XRP",
                      "POLKADOT": "DOT", "LITECOIN": "LTC",
                      "CHAINLINK": "LINK", "AVALANCHE": "AVAX",
                      "UNISWAP": "UNI", "RENDER": "RNDR",
                      "TETHER": "USDT", "BINANCE": "BNB"}.get(
                          symbol, symbol)
        # chain: explicit param, else a chain name mentioned in the token text
        chain = normalise_chain(chain_raw) if chain_raw else None
        if chain is None:
            low = raw.lower()
            for name in sorted(CHAINS, key=len, reverse=True):
                if name in low or name.replace("-", " ") in low:
                    chain = name; break
            if chain is None:
                for alias, name in CHAIN_ALIASES.items():
                    if re.search(r"\b" + re.escape(alias) + r"\b", low):
                        chain = name; break
        chain = chain or "ethereum"
        if not contract:
            contract = KNOWN_TOKENS.get(chain, {}).get(symbol or "")
            if not contract:
                resolved = self._resolve_token_via_coingecko(raw, symbol, chain)
                if resolved and resolved.get("total_supply") is not None:
                    total = resolved["total_supply"]; label = resolved["symbol"]
                    src_label = resolved.get("source",
                                             "CoinGecko public API")
                    summary = (f"The current total supply of {label} is {total} whole tokens "
                               f"({src_label} total_supply for {resolved['name']}, read live).")
                    return 200, {
                        "total_supply": total, "token": label, "symbol": label,
                        "name": resolved["name"], "contract": None, "chain": chain,
                        "as_of": now_iso(), "verdict": "supply_reported",
                        "confidence": 0.85,
                        "reason": f"Native/non-EVM asset: {src_label} total_supply read live.",
                        "summary": summary, "answer": summary,
                        "sources": [src_label],
                    }, 300
                if resolved and resolved.get("contract"):
                    contract = resolved["contract"]
                    if not symbol:
                        symbol = resolved["symbol"]
                else:
                    raise ApiError(422, "unknown_token",
                                   f"No known {symbol} contract on {chain}; supply the contract address.")
        # totalSupply() 0x18160ddd, decimals() 0x313ce567, symbol() 0x95d89b41
        def _call(data):
            return self._eth_call(chain, contract, data)
        supply_hex, dec_hex, sym_hex = _parallel(
            lambda f: _safe(f),
            [lambda: _call("0x18160ddd"), lambda: _call("0x313ce567"), lambda: _call("0x95d89b41")])
        if not supply_hex or supply_hex == "0x":
            raise ApiError(502, "upstream_unavailable",
                           f"totalSupply() could not be read for {contract} on {chain}.")
        raw_supply = int(supply_hex, 16)
        decimals = int(dec_hex, 16) if dec_hex and dec_hex != "0x" else 18
        onchain_symbol = _decode_abi_string(sym_hex)
        if symbol and onchain_symbol and onchain_symbol.upper() != symbol:
            raise ApiError(422, "symbol_mismatch",
                           f"Contract {contract} on {chain} reports symbol {onchain_symbol}, not {symbol}.")
        total = raw_supply / (10 ** decimals)
        label = onchain_symbol or symbol or contract
        summary = (f"The current total supply of {label} on {chain} is {total} whole tokens "
                   f"(totalSupply() read live from contract {contract}, {decimals} decimals).")
        return 200, {
            "total_supply": total, "token": label, "symbol": label,
            "contract": contract, "chain": chain, "decimals": decimals,
            "total_supply_raw": str(raw_supply), "as_of": now_iso(),
            "verdict": "supply_reported", "confidence": 0.98,
            "reason": "ERC-20 totalSupply() and decimals() read from public RPCs; symbol verified on-chain.",
            "summary": summary, "answer": summary,
            "sources": [f"{chain} public JSON-RPC eth_call"],
        }, 60



    def _cg_get(self, url):
        """CoinGecko GET with retry on 429/5xx (free tier rate-limits
        shared egress IPs; a single 429 must not become a 422 answer)."""
        for attempt in range(3):
            try:
                status, body = self.t.get_json(url)
            except Exception:
                status, body = None, None
            if status == 200 and body:
                return body
            if status not in (429, 500, 502, 503, None):
                return None
            if attempt < 2:
                time.sleep(0.8 * (attempt + 1))
        return None

    def _resolve_token_via_coingecko(self, raw, symbol, chain):
        """Symbol/name -> CoinGecko coin; EVM contract for chain if present,
        else market_data.total_supply (native assets like BTC/SOL/ETH).
        Well-known symbols resolve by id directly (no search call);
        CoinPaprika total_supply is the fallback when CoinGecko is
        rate-limited. Returns None on any miss; the on-chain symbol
        check still applies to contracts."""
        query = (symbol or raw).strip()
        query = re.sub(r"\b(on|at block|block)\b.*$", "", query,
                       flags=re.I).strip(" ()")
        if not query:
            return None
        coin_id = CG_IDS.get((symbol or "").upper())
        if coin_id is None:
            body = self._cg_get(
                "https://api.coingecko.com/api/v3/search?query="
                + urllib.parse.quote(query))
            coins = (body or {}).get("coins") or []
            if not coins:
                return self._supply_via_paprika(symbol)
            coin = None
            for c in coins:  # exact name/id match first ("Bitcoin")
                if str(c.get("name", "")).lower() == query.lower() or \
                        str(c.get("id", "")).lower() == query.lower():
                    coin = c
                    break
            if coin is None:
                for c in coins:
                    if symbol and str(c.get("symbol", "")).upper() == symbol:
                        coin = c
                        break
            coin_id = (coin or coins[0])["id"]
        detail = self._cg_get(
            f"https://api.coingecko.com/api/v3/coins/{coin_id}"
            "?localization=false&tickers=false&community_data=false"
            "&developer_data=false&sparkline=false")
        if not detail:
            return self._supply_via_paprika(symbol)
        platforms = detail.get("platforms") or {}
        platform_key = {"ethereum": "ethereum", "base": "base",
                        "arbitrum": "arbitrum-one",
                        "optimism": "optimistic-ethereum",
                        "polygon": "polygon-pos",
                        "bsc": "binance-smart-chain",
                        "avalanche": "avalanche"}.get(chain)
        contract = platforms.get(platform_key) if platform_key else None
        if contract and ADDRESS_RE.match(contract):
            return {"contract": contract,
                    "symbol": str(detail.get("symbol", "")).upper(),
                    "name": detail.get("name")}
        total = ((detail.get("market_data") or {}).get("total_supply"))
        if total:
            return {"total_supply": float(total),
                    "symbol": str(detail.get("symbol", "")).upper(),
                    "name": detail.get("name"),
                    "source": "CoinGecko public API"}
        return self._supply_via_paprika(symbol)

    def _supply_via_paprika(self, symbol):
        pid = PAPRIKA_IDS.get((symbol or "").upper())
        if not pid:
            return None
        try:
            status, body = self.t.get_json(
                "https://api.coinpaprika.com/v1/tickers/" + pid)
        except Exception:
            return None
        if status != 200 or not isinstance(body, dict) \
                or not body.get("total_supply"):
            return None
        return {"total_supply": float(body["total_supply"]),
                "symbol": str(body.get("symbol", symbol)).upper(),
                "name": body.get("name"),
                "source": "CoinPaprika public API"}

    # -- dispatch -------------------------------------------------------------------------

    def dispatch(self, route: str, params: dict):
        """Returns (http_status, body_dict, cache_seconds)."""
        handler = ROUTES.get(route)
        if handler is None:
            raise ApiError(404, "not_found", f"No such endpoint: {route}")
        return getattr(self, handler)(params or {})


def _safe(fn):
    try:
        return fn()
    except Exception:
        return None


def _severity_for_score(score: float) -> str:
    if score <= 0:
        return "NONE"
    if score < 4:
        return "LOW"
    if score < 7:
        return "MEDIUM"
    if score < 9:
        return "HIGH"
    return "CRITICAL"


DNS_TYPES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
    "TXT": 16, "AAAA": 28, "SRV": 33, "DS": 43, "DNSKEY": 48,
    "HTTPS": 65, "SVCB": 64, "CAA": 257,
}
DNS_STATUS_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED",
}


def _dns_type_name(code) -> str:
    for name, value in DNS_TYPES.items():
        if value == code:
            return name
    return str(code)


ROUTES = {
    "/v1/tx": "tx_lookup",
    "/v1/wallet-balance": "wallet_balance",
    "/v1/gas": "gas_price",
    "/v1/cve": "cve_lookup",
    "/v1/dns": "dns_lookup",
    "/v1/email-security": "email_security",
    "/v1/ssl": "ssl_check",
    "/v1/fx": "fx_rate",
    "/v1/fx-convert": "fx_convert",
    "/v1/weather": "weather_temperature",
    "/v1/token-supply": "token_total_supply",
    "/v1/crypto-price": "crypto_price",
}


def handle_request(route: str, params: dict, miner: Miner | None = None):
    """Top-level entry used by both the Vercel handlers and the local
    server. Always returns (status, body, headers); never raises."""
    miner = miner or Miner()
    if route in ("/", "/health", "/v1/health"):
        body = {
            "name": "TrapTest Verity",
            "status": "ok",
            "slug": "traptest-verity",
            "registration_id": 6496,
            "activation": "active and routable (activated 20 Dec 2026 "
                          "06:52 UTC); 11/11 registered intents approved "
                          "in judgment validation",
            "bond": "2.01 test USDC (Ethereum Sepolia testnet, freely "
                    "mintable; zero real cost)",
            "registered_intents": INTENTS,
            "intents": INTENTS,
            "dormant_intents": DORMANT_INTENTS,
            "dormant_note": "CURRENCY_EXCHANGE_CONVERT, "
                            "CRYPTO_PRICE_USD and WEATHER_CHECK_TEMPERATURE "
                            "were dropped from the "
                            "registration on 19 Dec 2026 after repeated "
                            "validation rounds failed them on tolerance; "
                            "their endpoints remain implemented but are "
                            "not registered.",
            "endpoints": sorted(ROUTES),
            "repo": "https://github.com/OlsOls4/traptest-verity",
            "evidence": "https://traptest-verity.vercel.app/evidence.json",
            "summary": "Deterministic keyless miner for 11 registered "
                       "Telegraph intents: on-chain lookups, CVE, DNS, "
                       "TLS and FX from public sources, cross-checked "
                       "where possible. Active and routable; 11/11 "
                       "registered intents approved in judgment "
                       "validation.",
            "as_of": now_iso(),
        }
        return 200, body, {"Cache-Control": "no-store"}
    try:
        status, body, cache = miner.dispatch(route, params)
    except ApiError as e:
        status = e.status
        body = {"error": {"code": e.code, "message": e.message},
                "summary": e.message, "answer": e.message,
                "confidence": 0.0, "as_of": now_iso()}
        cache = 0
    except Exception as e:  # last-resort guard: still JSON, still honest
        status = 500
        body = {"error": {"code": "internal_error",
                          "message": f"Internal error: {type(e).__name__}"},
                "summary": "Internal error.", "confidence": 0.0,
                "as_of": now_iso()}
        cache = 0
    headers = {}
    if cache and status == 200:
        headers["Cache-Control"] = \
            f"public, max-age={min(cache, 60)}, s-maxage={cache}, " \
            f"stale-while-revalidate={cache}"
    else:
        headers["Cache-Control"] = "no-store"
    return status, body, headers



def _decode_abi_string(hex_out: str | None) -> str | None:
    if not hex_out or hex_out == "0x":
        return None
    raw = bytes.fromhex(hex_out[2:])
    if len(raw) >= 64:
        length = int.from_bytes(raw[32:64], "big")
        if 0 < length <= len(raw) - 64:
            return raw[64:64 + length].decode("utf-8", "replace")
    # bytes32-style symbol (e.g. old tokens)
    text = raw.rstrip(b"\x00").decode("utf-8", "replace").strip()
    return text or None
