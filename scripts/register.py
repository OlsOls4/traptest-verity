#!/usr/bin/env python3
"""Register / update the TrapTest Verity miner on Ethereum Sepolia.

Dry-run by default: reads balances, bond quote, canonical-intent checks
and slug availability, computes the YAML SHA-256, and eth_call-simulates
registerMiner. It sends nothing unless BOTH --send and
--i-confirm-register are passed.

Sequence with --send (all testnet, zero real cost):
  1. mint test USDC if the wallet is short of the bond (anyone-can-mint)
  2. approve(Diamond, exact bond shortfall) on test USDC
  3. eth_call dry-run registerMiner (returns predicted registrationId)
  4. registerMiner(yamlUrl, sha256, feeAddress, 10000, intents)
  5. print tx hash + predicted id; verify via
     GET https://devnode.telegraphprotocol.com/api/miners/{id}
     (activation ~10-15 min, then validation questions per intent)

With --update-id N it calls updateMiner(N, ...) instead (same id/slug;
use this to fix a rejected YAML, never re-register the slug).

The private key is read from --key-file and never printed or logged.
Requires eth-account + eth-abi:
  PYTHONPATH=$HOME/.local/lib/python3.12/site-packages python3 scripts/register.py ...
"""
import argparse
import hashlib
import json
import os
import sys
import time
import urllib.request

DIAMOND = "0x72a70e949362670Bf8bceAd24eFC5b8f950aa08b"
USDC = "0xcc194e1a843B658526D0D5C431f670028582Ae17"
CHAIN_ID = 11155111
RPCS = ["https://ethereum-sepolia-rpc.publicnode.com",
        "https://sepolia.drpc.org"]
INTENTS = [
    "ONCHAIN_TX_LOOKUP_GENERAL", "WALLET_BALANCE_CHECK_GENERAL",
    "GAS_PRICE_GENERAL", "CVE_LOOKUP_CVSS", "DNS_RECORD_LOOKUP_GENERAL",
    "EMAIL_SECURITY_GENERAL", "SSL_VERIFICATION_CERT", "FX_NOW_EUR",
    "FX_NOW_CAD", "FX_NOW_SEK", "CURRENCY_EXCHANGE_CONVERT",
    "WEATHER_CHECK_TEMPERATURE", "TOKEN_TOTAL_SUPPLY_VERIFY_GENERAL",
    "CRYPTO_PRICE_USD",
]
MIN_PRICE_USDC = 10000  # $0.01, the protocol floor


def rpc(method, params):
    # curl transport: urllib POSTs intermittently fail from this VM.
    import subprocess
    last = None
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method,
                          "params": params})
    for attempt in range(3):
        for url in RPCS:
            try:
                r = subprocess.run(
                    ["curl", "-s", "-m", "20", "-A", "TrapTest/1.0",
                     "-H", "Content-Type: application/json",
                     "-d", payload, url],
                    capture_output=True, text=True, timeout=30)
                body = json.loads(r.stdout)
                if body.get("error"):
                    raise RuntimeError(f"RPC error: {body['error']}")
                return body["result"]
            except Exception as e:
                last = e
        time.sleep(2)
    raise last


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--yaml-file", default="miner.yaml")
    ap.add_argument("--yaml-url", required=True,
                    help="hosted YAML URL, e.g. https://traptest-verity.vercel.app/miner.yaml")
    ap.add_argument("--key-file",
                    default=os.path.expanduser(
                        "~/.traptest-burner.key"))
    ap.add_argument("--fee-address", default=None,
                    help="default: the registering wallet")
    ap.add_argument("--update-id", type=int, default=None)
    ap.add_argument("--send", action="store_true")
    ap.add_argument("--i-confirm-register", action="store_true")
    args = ap.parse_args()

    try:
        from eth_abi import encode as abi_encode
        from eth_account import Account
        from eth_hash.auto import keccak
    except ImportError:
        sys.exit("eth-account/eth-abi missing; run with "
                 "PYTHONPATH=$HOME/.local/lib/python3.12/site-packages")

    def selector(sig):
        return keccak(sig.encode())[:4]

    def call(to, sig, types, values, sender=None):
        data = "0x" + (selector(sig) + abi_encode(types, values)).hex()
        tx = {"to": to, "data": data}
        if sender:
            tx["from"] = sender
        return rpc("eth_call", [tx, "latest"])

    yaml_bytes = open(args.yaml_file, "rb").read()
    yaml_hash = hashlib.sha256(yaml_bytes).digest()
    print(f"YAML {args.yaml_file}: {len(yaml_bytes)} bytes "
          f"sha256=0x{yaml_hash.hex()}")
    if args.yaml_url.startswith("https://"):
        try:
            req = urllib.request.Request(
                args.yaml_url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=15) as resp:
                hosted = resp.read()
            match = hashlib.sha256(hosted).digest() == yaml_hash
            print(f"Hosted YAML at {args.yaml_url}: "
                  f"{'hash matches' if match else 'HASH MISMATCH'} "
                  f"({len(hosted)} bytes)")
            if not match:
                sys.exit("Hosted YAML bytes differ from local file; "
                         "redeploy or fix base_url before registering.")
        except SystemExit:
            raise
        except Exception as e:
            print(f"WARNING: could not fetch hosted YAML ({e}); "
                  f"node will fail to load it if unreachable.")

    key = open(args.key_file).read().strip()
    account = Account.from_key(key if key.startswith("0x") else "0x" + key)
    del key
    address = account.address
    fee_address = args.fee_address or address
    print(f"Registering wallet: {address}")
    print(f"Fee address:        {fee_address}")

    eth_balance = int(rpc("eth_getBalance", [address, "latest"]), 16)
    usdc_balance = int(call(USDC, "balanceOf(address)", ["address"],
                            [address]), 16)
    bond = call(DIAMOND, "minerBondOf(address)", ["address"], [address])
    bond_intents, bond_usd, bond_usdc = (
        int(bond[2 + i * 64:2 + (i + 1) * 64], 16) for i in range(3))
    quote = call(DIAMOND, "quoteMinerBond(uint256)", ["uint256"],
                 [bond_intents + len(INTENTS) if not args.update_id
                  else len(INTENTS)])
    quote_usdc = int(quote[2 + 64:2 + 128], 16)
    shortfall = max(0, quote_usdc - bond_usdc)
    print(f"Sepolia ETH: {eth_balance / 1e18:.6f}   "
          f"test USDC: {usdc_balance / 1e6:.2f}")
    print(f"Current bond: {bond_intents} intents, {bond_usdc / 1e6:.2f} USDC held")
    print(f"Bond for {len(INTENTS)} intents: {quote_usdc / 1e6:.2f} USDC "
          f"(shortfall {shortfall / 1e6:.2f})")
    for intent in INTENTS:
        ok = int(call(DIAMOND, "isCanonicalIntent(string)", ["string"],
                      [intent]), 16)
        print(f"  canonical {intent}: {bool(ok)}")
        if not ok:
            sys.exit(f"{intent} is not canonical; aborting.")
    try:
        req = urllib.request.Request(
            "https://devnode.telegraphprotocol.com/engine/validator/v1/"
            "miners/traptest-verity", headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            print(f"Slug check: HTTP {resp.status} (slug may be taken)")
    except urllib.error.HTTPError as e:
        print(f"Slug check: HTTP {e.code} "
              f"({'free' if e.code == 404 else 'unexpected'})")
    except Exception as e:
        print(f"Slug check failed: {e}")

    if args.update_id:
        sig = "updateMiner(uint256,string,bytes32,address,uint256,string[])"
        types = ["uint256", "string", "bytes32", "address", "uint256",
                 "string[]"]
        values = [args.update_id, args.yaml_url, yaml_hash, fee_address,
                  MIN_PRICE_USDC, INTENTS]
    else:
        sig = "registerMiner(string,bytes32,address,uint256,string[])"
        types = ["string", "bytes32", "address", "uint256", "string[]"]
        values = [args.yaml_url, yaml_hash, fee_address, MIN_PRICE_USDC,
                  INTENTS]
    register_data = "0x" + (selector(sig) + abi_encode(types, values)).hex()

    def dry_run():
        result = rpc("eth_call", [{"from": address, "to": DIAMOND,
                                   "data": register_data}, "latest"])
        return int(result, 16)

    if not (args.send and args.i_confirm_register):
        try:
            predicted = dry_run()
            print(f"Dry-run OK: predicted registrationId {predicted}")
        except Exception as e:
            print(f"Dry-run reverted (expected before approve if allowance "
                  f"is 0): {e}")
        print("Dry-run only; nothing sent. Re-run with --send "
              "--i-confirm-register to register.")
        return 0

    def send_tx(to, data, label):
        nonce = int(rpc("eth_getTransactionCount", [address, "pending"]), 16)
        gas_price = int(rpc("eth_gasPrice", []), 16)
        try:
            gas = int(rpc("eth_estimateGas",
                          [{"from": address, "to": to, "data": data}]), 16)
            gas = int(gas * 1.3)
        except Exception:
            gas = 600000
        tx = {"to": to, "value": 0, "gas": gas, "gasPrice": gas_price,
              "nonce": nonce, "chainId": CHAIN_ID, "data": data}
        signed = account.sign_transaction(tx)
        tx_hash = rpc("eth_sendRawTransaction",
                      ["0x" + signed.raw_transaction.hex()])
        print(f"{label}: tx {tx_hash}")
        for _ in range(60):
            receipt = rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt:
                status = int(receipt["status"], 16)
                print(f"{label}: mined in block "
                      f"{int(receipt['blockNumber'], 16)}, status {status}")
                if status != 1:
                    sys.exit(f"{label} reverted on-chain.")
                return receipt
            time.sleep(3)
        sys.exit(f"{label}: no receipt after 180s; check {tx_hash} manually.")

    if usdc_balance < shortfall:
        mint_amount = shortfall - usdc_balance + 5_000_000
        data = "0x" + (selector("mint(address,uint256)") + abi_encode(
            ["address", "uint256"], [address, mint_amount])).hex()
        send_tx(USDC, data, f"mint {mint_amount / 1e6:.2f} test USDC")
    if shortfall > 0:
        data = "0x" + (selector("approve(address,uint256)") + abi_encode(
            ["address", "uint256"], [DIAMOND, shortfall])).hex()
        send_tx(USDC, data, f"approve bond {shortfall / 1e6:.2f} USDC")
    predicted = dry_run()
    print(f"Dry-run OK: predicted registrationId {predicted}")
    send_tx(DIAMOND, register_data,
            "updateMiner" if args.update_id else "registerMiner")
    print(f"Registered. registrationId (predicted): {predicted}")
    print("Verify (activation ~10-15 min, then validation):")
    print(f"  curl -s https://devnode.telegraphprotocol.com/api/miners/{predicted}")
    print(f"  curl -s https://devnode.telegraphprotocol.com/api/miners/{predicted}/validation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
