#!/usr/bin/env python3
"""Offline validation of miner.yaml against the documented closed schema
(anjoman.ai/docs/miners/yaml-config, read 2026-12-18) and the intent
request/response fields from GET /engine/v1/intents/{intent} (fetched
2026-12-18). This cannot replace node validation, but it catches the
documented rejection classes before registration gas is spent.

Usage: python3 scripts/validate_yaml.py [path/to/miner.yaml]
Requires PyYAML (dev-only; the miner itself is stdlib-only).
"""
import re
import sys

import yaml

TOP_LEVEL = {
    "version", "kind", "id", "slug", "protocol", "name", "description",
    "base_url", "docs", "limitations", "errors", "auth", "endpoints",
    "semantics", "input_schema", "output_schema", "intent_mapping",
    "polling", "cache_ttl_sec", "rate_limit_per_sec", "circuit_threshold",
    "circuit_cooldown_seconds", "on_chain",
}
ENDPOINT_KEYS = {
    "path", "external_path", "method", "description", "intents", "params",
    "endpoint_base_url", "content_type", "multipart_fields", "param_map",
}
AUTH_KEYS = {"type", "env_var", "header_name", "value_prefix", "inject"}
SIGNAL_KEYS = {"confidence_field", "label_field", "reason_field"}
PARAM_KEYS = {"name", "type", "intents", "description", "accepted_fields"}
PARAM_TYPES = {"string", "integer", "number", "boolean", "array", "object"}
PARAM_LOCATIONS = {"body", "query", "path", "header", "multipart"}

# Intent response fields (catalogue, 2026-12-18). intent_mapping output
# keys must be a subset; missing fields are reported "missing" by the node.
INTENT_FIELDS = {
    "ONCHAIN_TX_LOOKUP_GENERAL": ["tx_hash", "status", "from", "to",
                                  "block_number", "value_eth"],
    "WALLET_BALANCE_CHECK_GENERAL": ["address", "chain", "balance",
                                      "token_symbol", "as_of"],
    "GAS_PRICE_GENERAL": ["chain", "gas_price_gwei", "transfer_fee_usd",
                           "as_of"],
    "CVE_LOOKUP_CVSS": ["cve_id", "cvss_score", "severity", "description",
                         "published", "references"],
    "DNS_RECORD_LOOKUP_GENERAL": ["has_record"],
    "EMAIL_SECURITY_GENERAL": ["lookup_ok"],
    "SSL_VERIFICATION_CERT": ["certificate_valid"],
    "FX_NOW_EUR": ["rate"],
    "FX_NOW_CAD": ["rate"],
    "CRYPTO_PRICE_USD": ["price_usd"],
}


def main(path="miner.yaml"):
    doc = yaml.safe_load(open(path))
    errors, warnings = [], []

    def err(msg):
        errors.append(msg)

    unknown = set(doc) - TOP_LEVEL
    if unknown:
        err(f"(root): Additional property {sorted(unknown)} is not allowed")
    for field in ("version", "kind", "slug", "name", "base_url"):
        if field not in doc:
            err(f"missing required top-level field: {field}")
    if str(doc.get("version")) != "1":
        err('version must be "1"')
    if doc.get("kind") != "miner":
        err('kind must be "miner"')
    slug = doc.get("slug", "")
    if not re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", slug) or not re.search(r"[a-z]", slug):
        err(f"slug {slug!r} is not kebab-case with at least one letter")
    if not str(doc.get("base_url", "")).startswith(("http://", "https://")):
        err("base_url must start with http:// or https://")
    if doc.get("protocol") not in (None, "bittensor", "generic"):
        err("protocol must be bittensor or generic")
    if "auth" in doc:
        unknown = set(doc["auth"]) - AUTH_KEYS
        if unknown:
            err(f"auth: Additional property {sorted(unknown)} is not allowed")
        if doc["auth"].get("type") not in ("bearer", "header", "none"):
            err("auth.type must be bearer, header or none")

    semantics = doc.get("semantics") or {}
    supported = semantics.get("supported_intents") or []
    if not supported:
        err("semantics.supported_intents is empty")
    if len(supported) != len(set(supported)):
        err("duplicate intent in supported_intents")
    signal = semantics.get("signal_mapping") or {}
    unknown = set(signal) - SIGNAL_KEYS
    if unknown:
        err(f"semantics.signal_mapping: Additional property {sorted(unknown)}")

    endpoints = doc.get("endpoints") or []
    endpoint_intents = []
    paths = set()
    for i, ep in enumerate(endpoints):
        unknown = set(ep) - ENDPOINT_KEYS
        if unknown:
            err(f"endpoints.{i}: Additional property {sorted(unknown)} is not allowed")
        for field in ("path", "external_path", "method", "description"):
            if not ep.get(field):
                err(f"endpoint {ep.get('path', i)} has no {field}")
        if ep.get("method") not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            err(f"endpoint {ep.get('path')} method invalid")
        paths.add(ep.get("path"))
        intents = ep.get("intents") or []
        if not intents:
            warnings.append(f"endpoint {ep.get('path')} declares no intents")
        for intent in intents:
            endpoint_intents.append(intent)
            if intent not in supported:
                err(f"endpoint {ep.get('path')} declares intent {intent} not "
                    f"listed in semantics.supported_intents")
        params = ep.get("params")
        if not params:
            warnings.append(f"endpoint {ep.get('path')} declares no params")
            continue
        for location, groups in params.items():
            if location not in PARAM_LOCATIONS:
                err(f"endpoint {ep.get('path')} params location {location} invalid")
            for group in ("required", "optional"):
                for p in (groups or {}).get(group) or []:
                    unknown = set(p) - PARAM_KEYS
                    if unknown:
                        err(f"param {p.get('name')}: Additional property {sorted(unknown)}")
                    if not p.get("name") or p.get("type") not in PARAM_TYPES:
                        err(f"param {p} needs name and valid type")
                    if not p.get("intents"):
                        err(f"param {p.get('name')} needs intents")
    if not endpoint_intents:
        err("no endpoint declares any intents")
    for intent in supported:
        if intent not in endpoint_intents:
            err(f"supported intent {intent} is not declared by any endpoint")

    mapping = doc.get("intent_mapping") or {}
    for intent, m in mapping.items():
        if intent not in supported:
            err(f"intent_mapping for unsupported intent {intent}")
        if m.get("endpoint") not in paths:
            err(f"intent_mapping {intent} endpoint {m.get('endpoint')} not declared")
        for field, spec in (m.get("output") or {}).items():
            if intent in INTENT_FIELDS and field not in INTENT_FIELDS[intent]:
                err(f"intent_mapping {intent} output field {field} is not a "
                    f"response field of the intent")
            if "formula" in spec:
                warnings.append(f"intent_mapping {intent}.{field} uses formula")
        missing = [f for f in INTENT_FIELDS.get(intent, [])
                   if f not in (m.get("output") or {})]
        if missing:
            warnings.append(f"intent_mapping {intent} does not map {missing} "
                            f"(node will report them missing)")
    for intent in supported:
        if intent not in mapping:
            warnings.append(f"no intent_mapping for {intent} (parser model reads it)")

    for w in warnings:
        print("WARN:", w)
    if errors:
        for e in errors:
            print("ERROR:", e)
        print(f"FAIL: {len(errors)} error(s), {len(warnings)} warning(s)")
        return 1
    print(f"OK: {path} passes documented-schema checks "
          f"({len(supported)} intents, {len(endpoints)} endpoints, "
          f"{len(warnings)} warning(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "miner.yaml"))
