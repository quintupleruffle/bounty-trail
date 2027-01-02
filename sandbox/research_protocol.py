"""The small request and comparison formats shared by research and evidence."""

import hashlib
import json
from urllib.parse import urlsplit, urlunsplit

from agent_protocol import ProtocolError, validate_action


def request(value):
    if not isinstance(value, dict) or set(value) != {"method", "url"}:
        raise ProtocolError("A comparison needs one method and URL per request")
    validate_action({"action": "request", **value})
    raw = value["url"]
    try:
        parsed = urlsplit(raw)
        host, port = parsed.hostname, parsed.port
        if parsed.scheme not in ("https", "http") or not host or port == 0 or \
                parsed.username is not None or parsed.password is not None or \
                any(ch in raw for ch in ("?", "#", "%", "\\")) or \
                any(ch not in "abcdefghijklmnopqrstuvwxyz0123456789.-" for ch in host) or \
                host.endswith(".") or "//" in parsed.path or \
                any(part in (".", "..") for part in parsed.path.split("/")):
            raise ValueError("Unsupported comparison URL")
        default = 443 if parsed.scheme == "https" else 80
        origin = (parsed.scheme, host, port or default)
        authority = host + (f":{port}" if port and port != default else "")
        canonical = urlunsplit((parsed.scheme, authority, parsed.path or "/", "", ""))
    except ValueError as error:
        raise ProtocolError("Use an unambiguous URL without queries or credentials") from error
    return {"method": value["method"], "url": canonical}, origin


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def digest(value):
    return hashlib.sha256(canonical_json(value).encode()).hexdigest()


def metric(plan):
    return "body" if plan["expected"] in ("same_body", "different_body") else "status"


def pair_key(plan):
    base, _ = request(plan["baseline"])
    control, _ = request(plan["control"])
    return digest([base["method"], sorted([base["url"], control["url"]]), metric(plan)])


def compare(plan, observations, mode, evidence_ids=None):
    statuses = [item.get("http_status") for item in observations]
    result = {"reviewed": False, "http_statuses": statuses, "outcome": "inconclusive",
              "security_finding": False, "evidence_ids": evidence_ids or []}
    if mode == "simulated":
        result["reason"] = "Simulation only; no target HTTP response exists"
    elif len(observations) != 3 or any(type(s) is not int or not 100 <= s <= 599 for s in statuses):
        result["reason"] = "A completed HTTP status is missing"
    elif statuses[0] != statuses[2]:
        result["reason"] = "Baseline status changed; do not attribute the difference to the control"
    elif metric(plan) == "body":
        hashes = [item.get("body_sha256") for item in observations]
        if any(item.get("truncated") is not False for item in observations) or any(h is None for h in hashes):
            result["reason"] = "Complete bounded body evidence is missing or truncated"
        elif hashes[0] != hashes[2]:
            result["reason"] = "Baseline body changed; the control is inconclusive"
        else:
            relation = "same_body" if hashes[0] == hashes[1] else "different_body"
            result.update(observed=relation, body_sha256s=hashes,
                          outcome="expected" if relation == plan["expected"] else "unexpected",
                          reason="Bounded body comparison only; impact is unverified")
    else:
        relation = "same_status" if statuses[0] == statuses[1] else "different_status"
        result.update(observed=relation, outcome="expected" if relation == plan["expected"] else "unexpected",
                      reason="HTTP status comparison only; impact is unverified")
    return result
