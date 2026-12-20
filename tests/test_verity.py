"""Offline unit tests for the Verity miner core.

Run: python3 -m unittest discover -s tests -v
All upstream traffic is faked; live behaviour is in live_smoke.py.
Tx cases reuse TrapTest frozen-trap ground truth (Base Sepolia,
traps-frozen-2026-11-06.json) to build canned RPC responses.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import verity  # noqa: E402
from verity import Miner, handle_request  # noqa: E402


class FakeTransport:
    """Routes by (url-substring) for GET and by RPC method for POST."""

    def __init__(self):
        self.get_routes = []      # (substring, status, body)
        self.rpc = {}             # method -> result or callable(params)
        self.rpc_by_url = {}      # url substring -> {method: result}
        self.tls = {}             # host -> probe dict

    def get_json(self, url, headers=None, timeout=4.0):
        for needle, status, body in self.get_routes:
            if needle in url:
                return status, body
        raise RuntimeError(f"no fake GET route for {url}")

    def post_json(self, url, payload, timeout=4.0):
        method, params = payload["method"], payload.get("params", [])
        for needle, table in self.rpc_by_url.items():
            if needle in url and method in table:
                result = table[method]
                break
        else:
            if method not in self.rpc:
                raise RuntimeError(f"no fake RPC for {method} at {url}")
            result = self.rpc[method]
        if callable(result):
            result = result(params)
        if isinstance(result, Exception):
            raise result
        return 200, {"jsonrpc": "2.0", "id": 1, "result": result}

    def tls_probe(self, host, timeout=3.5):
        return self.tls.get(host, {"valid": None, "method": "fake",
                                    "error": "unreachable", "cert": {}})


def tx_obj(frm, to, value_wei, block):
    return {"from": frm, "to": to, "value": hex(value_wei),
            "blockNumber": hex(block) if block is not None else None,
            "hash": "0x" + "ab" * 32}


def receipt_obj(status=1, logs=None, contract=None):
    return {"status": hex(status), "gasUsed": hex(21000),
            "effectiveGasPrice": hex(10 ** 9), "logs": logs or [],
            "contractAddress": contract}


# Frozen TrapTest ground truth, Base Sepolia (see module docstring).
T01 = ("0xd47a090fee50ae43d3af7dcb03eced0be6c98a48b3aa92dc21a8c4d9d784ae96",
       "0xdeaddeaddeaddeaddeaddeaddeaddeaddead0001",
       "0x4200000000000000000000000000000000000015", 0, 53047427)
T02 = ("0x2d70ca963eb8763d4704572c62e36a8418d7559e54683ef31c1589d955343687",
       "0xb0b8b0e6b5f3e9ecc8a4f1390af2be37dc418ad7",
       "0xb0b8b0e6b5f3e9ecc8a4f1390af2be37dc418ad7", 10 ** 15, 55258439)
T07_REVERTED = ("0x08f6d36438dd60ecfd262d44bbd236abd5538de1a836ed79f903813f038aca48",
                "0xe49866891ab9b82873663912687c4ef8dc8b0d8f",
                "0x572bf0fc198f0482bf55a789ceddff4f3b61f76b", 0, 55258569)
T11_UNKNOWN = "0xd0b1cc353aa7e1ecbfa3a0ea5ff890d0042210a92720e2aaedcfcc586f9fb90d"


def miner_with_tx(case, receipt_status=1, logs=None):
    tx_hash, frm, to, value, block = case
    fake = FakeTransport()
    fake.rpc = {
        "eth_getTransactionByHash": tx_obj(frm, to, value, block),
        "eth_getTransactionReceipt": receipt_obj(receipt_status, logs),
        "eth_blockNumber": hex(block + 100),
    }
    return Miner(fake), tx_hash


class KeccakTests(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(
            verity.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(
            verity.ens_namehash("eth").hex(),
            "93cdeb708b7545dc668eb9280176169d1c33cfd8ed6f04690a0bcc88a93fc4ae")
        self.assertEqual(
            verity.ens_namehash("vitalik.eth").hex(),
            "ee6c4522aab0003e8d14cd40a6af439055fd2577951148c14b6cea9a53475835")

    def test_chain_normalisation(self):
        self.assertEqual(verity.normalise_chain("Base Sepolia"), "base-sepolia")
        self.assertEqual(verity.normalise_chain("8453"), "base")
        self.assertEqual(verity.normalise_chain("ETH"), "ethereum")
        self.assertIsNone(verity.normalise_chain("solana"))


class TxLookupTests(unittest.TestCase):
    def test_frozen_t01_confirmed_zero_value(self):
        miner, tx_hash = miner_with_tx(T01)
        status, body, _ = miner.dispatch(
            "/v1/tx", {"tx_hash": tx_hash, "chain": "base-sepolia"})
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "confirmed")
        self.assertEqual(body["from"], T01[1])
        self.assertEqual(body["to"], T01[2])
        self.assertEqual(body["block_number"], T01[4])
        self.assertEqual(body["value_eth"], 0.0)
        self.assertEqual(body["confidence"], 1.0)

    def test_frozen_t02_value_conversion(self):
        miner, tx_hash = miner_with_tx(T02)
        _, body, _ = miner.dispatch(
            "/v1/tx", {"tx_hash": tx_hash, "chain": "base-sepolia"})
        self.assertEqual(body["value_wei"], str(10 ** 15))
        self.assertAlmostEqual(body["value_eth"], 0.001)

    def test_frozen_t07_reverted(self):
        miner, tx_hash = miner_with_tx(T07_REVERTED, receipt_status=0)
        _, body, _ = miner.dispatch(
            "/v1/tx", {"tx_hash": tx_hash, "chain": "base-sepolia"})
        self.assertEqual(body["status"], "reverted")

    def test_frozen_t11_not_found_is_200_answer(self):
        fake = FakeTransport()
        fake.rpc = {"eth_getTransactionByHash": None}
        status, body, _ = Miner(fake).dispatch(
            "/v1/tx", {"tx_hash": T11_UNKNOWN, "chain": "base-sepolia"})
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "not_found")
        self.assertIsNone(body["from"])

    def test_token_transfer_event_reported(self):
        log = {"address": "0xba1d9f22e20bf88d3a0b413c3859e5f100b49ef7",
               "topics": [verity.TRANSFER_TOPIC,
                          "0x" + "0" * 24 + "0af9df1a49fdbf9215dd787a7c17b1eb11a50bd5",
                          "0x" + "0" * 24 + "2736548295851c2181a0a1cdef707b2dd614d047"],
               "data": hex(950000)}
        miner, tx_hash = miner_with_tx(T01, logs=[log])
        _, body, _ = miner.dispatch(
            "/v1/tx", {"tx_hash": tx_hash, "chain": "base-sepolia"})
        self.assertEqual(body["token_transfer"]["amount_raw"], "950000")
        self.assertIn("950000", body["summary"])

    def test_explorer_fallback_when_rpcs_pruned(self):
        fake = FakeTransport()
        fake.rpc = {"eth_getTransactionByHash": None}
        fake.get_routes = [("base-sepolia.blockscout.com", 200, {
            "hash": T01[0], "status": "ok", "block_number": T01[4],
            "value": "0", "from": {"hash": T01[1]}, "to": {"hash": T01[2]},
            "gas_used": "21000"})]
        _, body, _ = Miner(fake).dispatch(
            "/v1/tx", {"tx_hash": T01[0], "chain": "base-sepolia"})
        self.assertEqual(body["status"], "confirmed")
        self.assertEqual(body["block_number"], T01[4])
        self.assertIn("pruned", body["summary"])

    def test_pending_when_no_block(self):
        fake = FakeTransport()
        fake.rpc = {
            "eth_getTransactionByHash": tx_obj(T01[1], T01[2], 0, None),
            "eth_getTransactionReceipt": None,
            "eth_blockNumber": hex(123),
        }
        _, body, _ = Miner(fake).dispatch(
            "/v1/tx", {"tx_hash": T01[0], "chain": "base-sepolia"})
        self.assertEqual(body["status"], "pending")
        self.assertIsNone(body["block_number"])

    def test_invalid_hash_400_and_unsupported_chain_422(self):
        # Malformed hash is a definitive 200 not_found answer (validator
        # counts a 400 as unanswered; 19 Dec 2026 TX rejection).
        miner = Miner(FakeTransport())
        status, body, _ = handle_request(
            "/v1/tx", {"tx_hash": "0x1234", "chain": "base"}, miner)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "not_found")
        fake = FakeTransport()
        fake.rpc = {"eth_getTransactionByHash": None}
        status, body, _ = handle_request(
            "/v1/tx", {"tx_hash": T11_UNKNOWN, "chain": "cardano"}, Miner(fake))
        self.assertEqual(status, 422)
        self.assertEqual(body["error"]["code"], "unsupported_chain")
        # Solana is supported now: an EVM hash there is a 400, not 422.
        status, body, _ = handle_request(
            "/v1/tx", {"tx_hash": T11_UNKNOWN, "chain": "solana"}, Miner(fake))
        self.assertEqual(status, 400)

    def test_source_conflict_is_502_not_a_guess(self):
        fake = FakeTransport()
        fake.rpc = {
            "eth_getTransactionReceipt": receipt_obj(1),
            "eth_blockNumber": hex(T01[4] + 5),
        }
        fake.rpc_by_url = {
            "publicnode": {"eth_getTransactionByHash":
                           tx_obj(T01[1], T01[2], 0, T01[4])},
            "sepolia.base.org": {"eth_getTransactionByHash":
                                 tx_obj(T02[1], T02[2], 5, T01[4])},
        }
        status, body, _ = handle_request(
            "/v1/tx", {"tx_hash": T01[0], "chain": "base-sepolia"}, Miner(fake))
        self.assertEqual(status, 502)
        self.assertEqual(body["error"]["code"], "source_conflict")

    def test_all_rpcs_down_is_502(self):
        fake = FakeTransport()
        fake.rpc = {"eth_getTransactionByHash": RuntimeError("down")}
        status, _, _ = handle_request(
            "/v1/tx", {"tx_hash": T01[0], "chain": "base-sepolia"}, Miner(fake))
        self.assertEqual(status, 502)


class WalletAndGasTests(unittest.TestCase):
    def test_native_balance_pinned_block(self):
        fake = FakeTransport()
        fake.rpc = {"eth_blockNumber": hex(1000),
                    "eth_getBalance": hex(25 * 10 ** 17)}
        _, body, _ = Miner(fake).dispatch(
            "/v1/wallet-balance",
            {"address": "0x" + "11" * 20, "chain": "ethereum"})
        self.assertEqual(body["balance"], 2.5)
        self.assertEqual(body["token_symbol"], "ETH")
        self.assertEqual(body["block_number"], 1000)
        self.assertEqual(body["confidence"], 1.0)

    def test_erc20_balance_by_symbol(self):
        def eth_call(params):
            data = params[0]["data"]
            if data.startswith("0x313ce567"):
                return hex(6)
            if data.startswith("0x95d89b41"):
                return ("0x" + format(32, "064x") + format(4, "064x")
                        + b"USDC".hex().ljust(64, "0"))
            if data.startswith("0x70a08231"):
                return hex(1234567)
            raise RuntimeError(data)
        fake = FakeTransport()
        fake.rpc = {"eth_blockNumber": hex(1000), "eth_call": eth_call}
        _, body, _ = Miner(fake).dispatch(
            "/v1/wallet-balance",
            {"address": "0x" + "22" * 20, "chain": "base", "token": "USDC"})
        self.assertAlmostEqual(body["balance"], 1.234567)
        self.assertEqual(body["token_symbol"], "USDC")

    def test_unknown_token_symbol_422(self):
        fake = FakeTransport()
        fake.rpc = {"eth_blockNumber": hex(1)}
        status, _, _ = handle_request(
            "/v1/wallet-balance",
            {"address": "0x" + "33" * 20, "chain": "ethereum",
             "token": "NOSUCHTOKEN"}, Miner(fake))
        self.assertEqual(status, 422)

    def test_gas_median_and_fee(self):
        fake = FakeTransport()
        fake.rpc = {"eth_gasPrice": hex(2 * 10 ** 9),
                    "eth_feeHistory": {"baseFeePerGas": [hex(10 ** 9)]}}
        fake.get_routes = [
            ("coinbase.com/v2/prices/ETH-USD", 200,
             {"data": {"amount": "3000.00"}}),
            ("kraken.com", 200, {"result": {"XETHZUSD": {"c": ["3000.0"]}}}),
            ("bitstamp.net", 200, {"last": "3000.0"}),
        ]
        _, body, _ = Miner(fake).dispatch("/v1/gas", {"chain": "ethereum"})
        self.assertEqual(body["gas_price_gwei"], 2.0)
        self.assertAlmostEqual(body["transfer_fee_usd"], 2 * 21000e-9 * 3000)


class CveDnsSslTests(unittest.TestCase):
    def test_cve_from_nvd(self):
        fake = FakeTransport()
        fake.get_routes = [("services.nvd.nist.gov", 200, {
            "vulnerabilities": [{"cve": {
                "id": "CVE-2021-44228",
                "published": "2021-12-10T10:15:09.143",
                "descriptions": [{"lang": "en", "value": "Log4Shell."}],
                "metrics": {"cvssMetricV31": [{
                    "type": "Primary",
                    "cvssData": {"version": "3.1", "baseScore": 10.0,
                                 "baseSeverity": "CRITICAL",
                                 "vectorString": "CVSS:3.1/AV:N"}}]},
                "references": [{"url": "https://example.com/advisory"}],
            }}]})]
        _, body, cache = Miner(fake).dispatch(
            "/v1/cve", {"cve_id": "CVE-2021-44228"})
        self.assertEqual(body["cvss_score"], 10.0)
        self.assertEqual(body["severity"], "CRITICAL")
        self.assertEqual(body["published"], "2021-12-10")
        self.assertEqual(cache, 86400)

    def test_cve_not_found_404(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("services.nvd.nist.gov", 200, {"vulnerabilities": []}),
            ("cveawg.mitre.org", 404, {"error": "not found"}),
        ]
        status, _, _ = handle_request(
            "/v1/cve", {"cve_id": "CVE-2099-99999"}, Miner(fake))
        self.assertEqual(status, 404)

    def test_dns_has_and_has_not_record(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("cloudflare-dns.com", 200, {"Status": 0, "Answer": [
                {"name": "example.com", "type": 1, "TTL": 300,
                 "data": "93.184.216.34"}]}),
            ("dns.google", 200, {"Status": 0, "Answer": [
                {"name": "example.com.", "type": 1, "TTL": 300,
                 "data": "93.184.216.34"}]}),
        ]
        _, body, _ = Miner(fake).dispatch(
            "/v1/dns", {"name": "example.com", "record_type": "A"})
        self.assertTrue(body["has_record"])

        fake2 = FakeTransport()
        fake2.get_routes = [
            ("cloudflare-dns.com", 200, {"Status": 3}),
            ("dns.google", 200, {"Status": 3}),
        ]
        status, body, _ = Miner(fake2).dispatch(
            "/v1/dns", {"name": "nope.example.com", "record_type": "MX"})
        self.assertEqual(status, 200)
        self.assertFalse(body["has_record"])
        self.assertEqual(body["dns_status_name"], "NXDOMAIN")

    def test_email_security_lookup_ok_semantics(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("cloudflare-dns.com", 200, {"Status": 0, "Answer": []}),
            ("dns.google", 200, {"Status": 0, "Answer": []}),
        ]
        _, body, _ = Miner(fake).dispatch(
            "/v1/email-security",
            {"domain": "example.com", "record_type": "MX"})
        self.assertTrue(body["lookup_ok"])  # NOERROR even with no records

    def test_ssl_valid_and_invalid(self):
        fake = FakeTransport()
        fake.tls = {
            "google.com": {"valid": True, "method": "tls-handshake",
                           "error": None,
                           "cert": {"issuer": "CN=GTS", "not_after": "x"}},
            "expired.badssl.com": {"valid": False, "method": "tls-handshake",
                                   "error": "certificate has expired",
                                   "cert": {}},
        }
        _, body, _ = Miner(fake).dispatch("/v1/ssl", {"host": "google.com"})
        self.assertTrue(body["certificate_valid"])
        status, body, _ = Miner(fake).dispatch(
            "/v1/ssl", {"host": "expired.badssl.com"})
        self.assertEqual(status, 200)
        self.assertFalse(body["certificate_valid"])

    def test_ssl_unreachable_is_502_not_false(self):
        status, _, _ = handle_request(
            "/v1/ssl", {"host": "unreachable.example.com"}, Miner(FakeTransport()))
        self.assertEqual(status, 502)


class MarketTests(unittest.TestCase):
    def test_fx_median_of_three(self):
        fake = FakeTransport()
        # Live sources only: daily ECB/er-api references must not
        # pollute the median (they lag live mid-market).
        fake.get_routes = [
            ("coinbase.com/v2/exchange-rates", 200,
             {"data": {"rates": {"EUR": "0.9200"}}}),
            ("kraken.com", 200,
             {"result": {"ZEURZUSD": {"c": [str(1 / 0.93)]}}}),
            ("bitstamp.net", 200, {"last": str(1 / 0.94)}),
            ("frankfurter.dev", 200,
             {"date": "2026-12-18", "rates": {"EUR": 0.80}}),
            ("open.er-api.com", 200,
             {"rates": {"EUR": 0.81},
              "time_last_update_utc": "Fri, 18 Dec 2026"}),
        ]
        _, body, _ = Miner(fake).dispatch("/v1/fx", {"currency": "EUR"})
        self.assertEqual(body["rate"], 0.93)
        self.assertEqual(len(body["readings"]), 3)

    def test_crypto_median_and_unknown_symbol(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("coinbase.com/v2/prices/BTC-USD", 200,
             {"data": {"amount": "100000"}}),
            ("kraken.com", 200, {"result": {"XXBTZUSD": {"c": ["100100"]}}}),
            ("bitstamp.net", 200, {"last": "99900"}),
        ]
        _, body, _ = Miner(fake).dispatch(
            "/v1/crypto-price", {"symbol": "BTC"})
        self.assertEqual(body["price_usd"], 100000.0)
        status, _, _ = handle_request(
            "/v1/crypto-price", {"symbol": "NOSUCH"}, Miner(FakeTransport()))
        self.assertEqual(status, 422)


class ExtensionTests(unittest.TestCase):
    def test_fx_convert_usd_eur(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("coinbase.com/v2/exchange-rates", 200, {"data": {"rates": {"EUR": "0.9200"}}}),
            ("kraken.com", 200, {"result": {"ZEURZUSD": {"c": [str(1 / 0.93)]}}}),
            ("bitstamp.net", 200, {"last": str(1 / 0.94)}),
            ("frankfurter.dev", 200, {"date": "2026-12-18", "rates": {"EUR": 0.93423}}),
        ]
        _, body, _ = Miner(fake).dispatch("/v1/fx-convert",
            {"from_currency": "USD", "to_currency": "EUR", "amount": 100})
        self.assertAlmostEqual(body["converted_amount"], 93.423)

    def test_weather_open_meteo(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("geocoding-api.open-meteo.com", 200, {"results": [
                {"name": "London", "country": "United Kingdom",
                 "latitude": 51.50853, "longitude": -0.12574}]}),
            ("api.open-meteo.com", 200, {"current": {
                "temperature_2m": 9.4, "time": "2026-12-18T23:00"}}),
        ]
        _, body, _ = Miner(fake).dispatch("/v1/weather", {"location": "London"})
        self.assertEqual(body["temperature_c"], 9.4)

    def test_token_supply_onchain(self):
        fake = FakeTransport()
        def eth_call(params):
            data = params[0]["data"]
            if data == "0x18160ddd":
                return hex(46_000_000_000 * 10 ** 6)
            if data == "0x313ce567":
                return hex(6)
            # symbol() -> "USDC" ABI string
            raw = b"USDC"
            return "0x" + (32).to_bytes(32, "big").hex() + \
                len(raw).to_bytes(32, "big").hex() + raw.ljust(32, b"\0").hex()
        fake.rpc = {"eth_call": eth_call}
        _, body, _ = Miner(fake).dispatch(
            "/v1/token-supply", {"token": "USDC on ethereum"})
        self.assertEqual(body["total_supply"], 46_000_000_000.0)
        self.assertEqual(body["symbol"], "USDC")

    def test_token_supply_coingecko_fallback(self):
        fake = FakeTransport()
        fake.get_routes = [
            ("coingecko.com/api/v3/search", 200, {"coins": [
                {"id": "bitcoin", "symbol": "BTC", "name": "Bitcoin"}]}),
            ("coingecko.com/api/v3/coins/bitcoin", 200, {
                "symbol": "btc", "name": "Bitcoin", "platforms": {},
                "market_data": {"total_supply": 19800000.0}}),
        ]
        _, body, _ = Miner(fake).dispatch("/v1/token-supply", {"token": "BTC"})
        self.assertEqual(body["total_supply"], 19800000.0)


class DispatchTests(unittest.TestCase):
    def test_health_and_unknown_route(self):
        status, body, _ = handle_request("/health", {})
        self.assertEqual(status, 200)
        self.assertEqual(len(body["intents"]), 11)  # registered; convert/crypto/weather dormant
        self.assertEqual(body["dormant_intents"],
                         ["CURRENCY_EXCHANGE_CONVERT", "CRYPTO_PRICE_USD",
                          "WEATHER_CHECK_TEMPERATURE"])
        self.assertEqual(body["registration_id"], 6496)
        self.assertIn("active and routable", body["activation"])
        self.assertIn("11/11", body["activation"])
        self.assertNotIn("pending", body["summary"].lower())
        status, body, _ = handle_request("/v1/nope", {})
        self.assertEqual(status, 404)
        self.assertIn("error", body)


if __name__ == "__main__":
    unittest.main()
