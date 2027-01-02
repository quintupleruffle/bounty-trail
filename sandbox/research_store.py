"""Private evidence and reviewed observations. Nothing here sends requests."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import sqlite3
import uuid

from agent_protocol import ProtocolError, printable
from private_storage import private_file
from offline_worker import broker_response_state
from research_protocol import canonical_json, compare, digest, metric, pair_key, request


def utc_now():
    return datetime.now(timezone.utc)


def scope_of(binding):
    return {key: binding[key] for key in
            ("program", "policy_version", "policy_fingerprint", "execution_mode", "principal")}


def checked_binding(binding):
    required = {"journal_id", "run_id", "program", "assignment_id", "worker", "policy_version",
                "policy_fingerprint", "execution_mode", "principal"}
    if not isinstance(binding, dict) or set(binding) != required or \
            any(not isinstance(binding[key], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", binding[key])
                for key in ("journal_id", "run_id", "program", "worker")) or \
            any(type(binding[key]) is not int or binding[key] < 1 for key in ("assignment_id", "policy_version")) or \
            not isinstance(binding["policy_fingerprint"], str) or \
            not re.fullmatch(r"[0-9a-f]{64}", binding["policy_fingerprint"]) or \
            binding["execution_mode"] not in ("simulated", "live") or binding["principal"] != "anonymous":
        raise ProtocolError("Invalid evidence identity or policy context")
    return dict(binding)


def checked_receipt(value):
    keys = {"id", "manifest_sha256", "body_sha256", "body_bytes", "truncated", "http_status", "expires_at"}
    if not isinstance(value, dict) or set(value) != keys or \
            not isinstance(value["id"], str) or not re.fullmatch(r"E[0-9a-f]{64}", value["id"]) or \
            not isinstance(value["manifest_sha256"], str) or not re.fullmatch(r"[0-9a-f]{64}", value["manifest_sha256"]):
        raise ProtocolError("Invalid evidence receipt")
    if value["body_sha256"] is not None and (not isinstance(value["body_sha256"], str) or
            not re.fullmatch(r"[0-9a-f]{64}", value["body_sha256"])):
        raise ProtocolError("Invalid body digest")
    for key, maximum in (("body_bytes", 4096), ("http_status", 999)):
        if value[key] is not None and (type(value[key]) is not int or not 0 <= value[key] <= maximum):
            raise ProtocolError("Invalid captured response metadata")
    if value["truncated"] is not None and type(value["truncated"]) is not bool:
        raise ProtocolError("Invalid truncation marker")
    if not isinstance(value["expires_at"], str) or len(value["expires_at"]) > 40:
        raise ProtocolError("Invalid evidence expiry")
    return dict(value)


class ResearchStore:
    def __init__(self, path, *, capture_previews=False, review_reference="", retain_days=7,
                 redactions=(), now=utc_now):
        if type(capture_previews) is not bool or type(retain_days) is not int or not 1 <= retain_days <= 30 or \
                not isinstance(review_reference, str) or len(review_reference) > 500 or \
                (capture_previews and not printable(review_reference, 500)) or \
                not isinstance(redactions, (tuple, list)) or len(redactions) > 32 or \
                any(not isinstance(s, str) or not 1 <= len(s) <= 512 for s in redactions):
            raise ProtocolError("Invalid evidence retention or preview approval")
        self.path, self.now = Path(path), now
        self.capture_previews, self.retain_days = capture_previews, retain_days
        self.review_reference = review_reference
        try:
            self.redactions = sorted({s.encode("utf-8") for s in redactions}, key=len, reverse=True)
        except UnicodeError as error:
            raise ProtocolError("Invalid redaction text") from error
        private_file(self.path, "Research store")
        self.db = sqlite3.connect(self.path, isolation_level=None, timeout=5)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
            PRAGMA secure_delete=ON;
            CREATE TABLE IF NOT EXISTS store_meta(id INTEGER PRIMARY KEY CHECK(id=1), uuid TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS evidence (
                id TEXT PRIMARY KEY, journal_id TEXT NOT NULL, run_id TEXT NOT NULL, step_id INTEGER NOT NULL,
                payload TEXT NOT NULL, manifest_sha256 TEXT, preview BLOB,
                state TEXT NOT NULL CHECK(state IN ('prepared','complete')),
                UNIQUE(journal_id,run_id,step_id));
            CREATE TABLE IF NOT EXISTS memories (
                id INTEGER PRIMARY KEY, program TEXT NOT NULL, scope_key TEXT NOT NULL, scope TEXT NOT NULL, pair_key TEXT NOT NULL,
                source_key TEXT NOT NULL UNIQUE, payload TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'unreviewed', review_reference TEXT NOT NULL DEFAULT '',
                review_summary TEXT NOT NULL DEFAULT '', invalidated INTEGER NOT NULL DEFAULT 0,
                created TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS memory_lookup ON memories(scope_key,pair_key,id);
            CREATE TABLE IF NOT EXISTS memory_events (
                id INTEGER PRIMARY KEY, memory_id INTEGER NOT NULL REFERENCES memories(id),
                decision TEXT NOT NULL, reference TEXT NOT NULL, summary TEXT NOT NULL,
                evidence_id TEXT REFERENCES evidence(id), created TEXT NOT NULL);
        """)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(memories)")}
        if "program" not in columns:
            self.db.execute("ALTER TABLE memories ADD COLUMN program TEXT NOT NULL DEFAULT ''")
            for row in self.db.execute("SELECT id,scope FROM memories").fetchall():
                self.db.execute("UPDATE memories SET program=? WHERE id=?", (json.loads(row[1])["program"], row[0]))
        if "invalidated" not in columns:
            self.db.execute("ALTER TABLE memories ADD COLUMN invalidated INTEGER NOT NULL DEFAULT 0")
        self.db.execute("CREATE INDEX IF NOT EXISTS memory_by_program ON memories(program,id)")
        self.db.execute("INSERT OR IGNORE INTO store_meta(id,uuid) VALUES(1,?)", (uuid.uuid4().hex,))
        self.identifier = self.db.execute("SELECT uuid FROM store_meta WHERE id=1").fetchone()[0]
        self.pruned_on_open = self.prune()

    def close(self):
        self.db.close()

    def policy(self):
        return {"store_id": self.identifier, "capture_previews": self.capture_previews,
                "retain_days": self.retain_days, "review_reference": self.review_reference,
                "redactions_sha256": digest([s.hex() for s in self.redactions])}

    def _time(self):
        return self.now().astimezone(timezone.utc).isoformat(timespec="seconds")

    def prepare(self, binding, step_id, action):
        binding = checked_binding(binding)
        if type(step_id) is not int or step_id < 1 or action.get("action") != "request":
            raise ProtocolError("Invalid evidence request step")
        req, _ = request({key: action[key] for key in ("method", "url")})
        identifier = "E" + digest([binding["journal_id"], binding["run_id"], step_id])
        now = self.now().astimezone(timezone.utc)
        payload = {"id": identifier, "binding": binding, "step_id": step_id, "request": req,
                   "created": now.isoformat(timespec="seconds"),
                   "expires_at": (now+timedelta(days=self.retain_days)).isoformat(timespec="seconds"),
                   "capture_policy": self.policy(), "response": None}
        existing = self.db.execute("SELECT payload FROM evidence WHERE id=?", (identifier,)).fetchone()
        if existing:
            old = json.loads(existing[0])
            if old["binding"] != binding or old["request"] != req or old["capture_policy"] != self.policy():
                raise ProtocolError("Evidence step already has different settings")
        else:
            self.db.execute("INSERT INTO evidence(id,journal_id,run_id,step_id,payload,state) "
                "VALUES(?,?,?,?,?,'prepared')", (identifier, binding["journal_id"], binding["run_id"],
                                              step_id, canonical_json(payload)))
        return identifier

    def complete(self, identifier, response):
        row = self.db.execute("SELECT * FROM evidence WHERE id=?", (identifier,)).fetchone()
        if row is None or row["state"] != "prepared":
            raise ProtocolError("Evidence intent is missing or already completed")
        payload = json.loads(row["payload"])
        broker = response.get("broker", {})
        mode = payload["binding"]["execution_mode"]
        if not isinstance(broker, dict) or type(broker.get("allowed")) is not bool or \
                broker.get("execution_mode", "simulated") != mode:
            raise ProtocolError("Evidence response does not match its request")
        broker_response_state(mode, {"action": "request"}, broker)
        raw, preview = None, None
        if mode == "live" and broker.get("allowed") and broker.get("transport_status") == "completed" and \
                "body_base64" in broker:
            encoded = broker["body_base64"]
            if not isinstance(encoded, str) or len(encoded) > 5464:
                raise ProtocolError("Response preview is too large")
            try:
                raw = base64.b64decode(encoded, validate=True)
            except (ValueError, UnicodeError) as error:
                raise ProtocolError("Invalid response preview encoding") from error
            if len(raw) > 4096 or type(broker.get("body_bytes")) is not int or \
                    broker.get("body_bytes") != len(raw) or type(broker.get("truncated")) is not bool:
                raise ProtocolError("Response preview metadata does not match")
            if self.capture_previews:
                pattern = b"|".join(re.escape(literal) for literal in self.redactions)
                preview = re.sub(pattern, b"[redacted]", raw) if pattern else raw
        capture_truncated = preview is not None and len(preview) > 4096
        if preview is not None:
            preview = preview[:4096]
        peer = broker.get("peer_ip")
        try:
            peer = str(ipaddress.ip_address(peer)) if isinstance(peer, str) else None
        except ValueError:
            peer = None
        status = broker.get("http_status")
        if status is not None and (type(status) is not int or not 100 <= status <= 999):
            raise ProtocolError("Invalid captured HTTP status")
        transport = broker.get("transport_status", "simulated" if mode == "simulated" else "unknown")
        if transport not in ("simulated", "completed", "failed", "not_run", "unknown"):
            raise ProtocolError("Invalid transport outcome")
        content_type = broker.get("content_type")
        payload["response"] = {"allowed": broker["allowed"], "transport_status": transport,
            "network_request_sent": broker.get("network_request_sent"), "http_status": status,
            "audit_id": broker.get("audit_id") if type(broker.get("audit_id")) is int else None,
            "peer_ip": peer, "content_type": content_type if printable(content_type, 128) else None,
            "body_bytes": len(raw) if raw is not None else None,
            "body_sha256": hashlib.sha256(raw).hexdigest() if raw is not None else None,
            "truncated": broker.get("truncated") if raw is not None else None,
            "captured_sha256": hashlib.sha256(preview).hexdigest() if preview is not None else None,
            "capture_truncated": capture_truncated,
            "redacted": raw != preview if preview is not None else None}
        checksum = digest(payload)
        self.db.execute("UPDATE evidence SET payload=?,manifest_sha256=?,preview=?,state='complete' "
                        "WHERE id=? AND state='prepared'", (canonical_json(payload), checksum, preview, identifier))
        if self.db.execute("SELECT changes()").fetchone()[0] != 1:
            raise ProtocolError("Evidence changed while saving its receipt")
        return self.receipt(identifier)

    def evidence(self, identifier, *, include_preview=False):
        row = self.db.execute("SELECT * FROM evidence WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ProtocolError("Evidence was not found")
        payload = json.loads(row["payload"])
        if row["state"] == "complete" and digest(payload) != row["manifest_sha256"]:
            raise ProtocolError("Evidence checksum does not match")
        if row["preview"] is not None and hashlib.sha256(row["preview"]).hexdigest() != payload["response"]["captured_sha256"]:
            raise ProtocolError("Captured preview checksum does not match")
        result = {"id": identifier, "state": row["state"], "manifest": payload,
                  "manifest_sha256": row["manifest_sha256"],
                  "expired": payload["expires_at"] <= self._time()}
        if include_preview and not result["expired"] and row["preview"] is not None:
            result["preview_base64"] = base64.b64encode(row["preview"]).decode()
        return result

    def receipt(self, identifier):
        value = self.evidence(identifier)
        if value["state"] != "complete":
            raise ProtocolError("Evidence receipt is incomplete")
        response = value["manifest"]["response"]
        return checked_receipt({"id": identifier, "manifest_sha256": value["manifest_sha256"],
            "body_sha256": response["body_sha256"], "body_bytes": response["body_bytes"],
            "truncated": response["truncated"], "http_status": response["http_status"],
            "expires_at": value["manifest"]["expires_at"]})

    def prune(self):
        rows = self.db.execute("SELECT id,payload FROM evidence WHERE preview IS NOT NULL").fetchall()
        expired = [row["id"] for row in rows if json.loads(row["payload"])["expires_at"] <= self._time()]
        with self.db:
            for identifier in expired:
                self.db.execute("UPDATE evidence SET preview=NULL WHERE id=?", (identifier,))
        return len(expired)

    def run_evidence(self, run_id):
        return [self.evidence(row[0]) for row in self.db.execute(
            "SELECT id FROM evidence WHERE run_id=? ORDER BY step_id", (run_id,))]

    def _comparison(self, plan, evidence_ids):
        from research_loop import validate_decision
        plan = validate_decision(plan)
        if plan["action"] != "compare" or len(evidence_ids) != 3 or len(set(evidence_ids)) != 3:
            raise ProtocolError("A comparison needs three distinct evidence records")
        records = [self.evidence(identifier) for identifier in evidence_ids]
        if any(record["state"] != "complete" for record in records):
            raise ProtocolError("Comparison evidence is incomplete")
        binding = records[0]["manifest"]["binding"]
        requests = [plan["baseline"], plan["control"], plan["baseline"]]
        for record, req in zip(records, requests):
            manifest = record["manifest"]
            if manifest["binding"] != binding or manifest["request"] != req or not manifest["response"]["allowed"]:
                raise ProtocolError("Comparison evidence has different targets or identities")
        steps = [record["manifest"]["step_id"] for record in records]
        if steps != sorted(steps):
            raise ProtocolError("Comparison evidence is out of order")
        result = compare(plan, [record["manifest"]["response"] for record in records],
                         binding["execution_mode"], evidence_ids)
        return scope_of(binding), result, records

    def remember(self, plan, result, evidence_ids):
        scope, measured, _ = self._comparison(plan, evidence_ids)
        if result != measured:
            raise ProtocolError("Research result does not match its captured evidence")
        payload = {"plan": plan, "result": result, "evidence_ids": evidence_ids}
        source = digest(evidence_ids)
        self.db.execute("INSERT OR IGNORE INTO memories(program,scope_key,scope,pair_key,source_key,payload,"
            "payload_sha256,created) VALUES(?,?,?,?,?,?,?,?)", (scope["program"], digest(scope), canonical_json(scope), pair_key(plan),
            source, canonical_json(payload), digest(payload), self._time()))
        row = self.db.execute("SELECT id,payload_sha256 FROM memories WHERE source_key=?", (source,)).fetchone()
        if row[1] != digest(payload):
            raise ProtocolError("That evidence already has a different observation")
        return row[0]

    def memory(self, identifier):
        row = self.db.execute("SELECT * FROM memories WHERE id=?", (identifier,)).fetchone()
        if row is None:
            raise ProtocolError("Research memory was not found")
        payload = json.loads(row["payload"])
        if digest(payload) != row["payload_sha256"]:
            raise ProtocolError("Research memory checksum does not match")
        scope, result, records = self._comparison(payload["plan"], payload["evidence_ids"])
        if canonical_json(scope) != row["scope"] or result != payload["result"]:
            raise ProtocolError("Research memory has inconsistent provenance")
        fresh_until = min(min(record["manifest"]["expires_at"],
            (datetime.fromisoformat(record["manifest"]["created"])+timedelta(days=7)).isoformat(timespec="seconds"))
            for record in records)
        return {"id": identifier, "scope": scope, **payload, "state": row["state"],
                "review_reference": row["review_reference"], "review_summary": row["review_summary"],
                "invalidated": bool(row["invalidated"]),
                "expired": fresh_until <= self._time(), "fresh_until": fresh_until, "created": row["created"],
                "reviews": [dict(event) for event in self.db.execute(
                    "SELECT decision,reference,summary,evidence_id,created FROM memory_events "
                    "WHERE memory_id=? ORDER BY id DESC LIMIT 20", (identifier,))]}

    def search(self, program, query="", limit=20):
        if not isinstance(program, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", program) or \
                not isinstance(query, str) or len(query) > 200 or type(limit) is not int or not 1 <= limit <= 50:
            raise ProtocolError("Invalid memory search")
        return [self.memory(row[0]) for row in self.db.execute("SELECT id FROM memories WHERE program=? AND "
            "instr(lower(payload || review_summary),lower(?))>0 ORDER BY id DESC LIMIT ?", (program, query, limit))]

    def recall(self, scope, query="", limit=10):
        if not isinstance(query, str) or len(query) > 200 or type(limit) is not int or not 1 <= limit <= 50:
            raise ProtocolError("Invalid memory search")
        rows = self.db.execute("SELECT id FROM memories WHERE scope_key=? AND "
            "instr(lower(payload || review_summary),lower(?))>0 ORDER BY id DESC LIMIT ?",
            (digest(scope), query, limit)).fetchall()
        return [self.memory(row[0]) for row in rows]

    def reusable(self, scope, plan):
        rows = self.db.execute("SELECT id FROM memories WHERE scope_key=? AND pair_key=? "
            "AND state='closed' AND invalidated=0 ORDER BY id DESC", (digest(scope), pair_key(plan))).fetchall()
        for row in rows:
            memory = self.memory(row[0])
            if not memory["expired"]:
                return memory
        return None

    def review(self, identifier, decision, reference, summary):
        if decision not in ("close", "keep_open", "reject") or not printable(reference, 500) or not printable(summary, 500):
            raise ProtocolError("Invalid memory review")
        memory = self.memory(identifier)
        if decision == "keep_open" and memory["state"] == "closed":
            raise ProtocolError("Use new evidence to reopen a closed comparison")
        if decision == "close" and (memory["invalidated"] or memory["expired"] or (memory["scope"]["execution_mode"] == "live" and
                memory["result"]["outcome"] == "inconclusive")):
            raise ProtocolError("Expired or inconclusive live evidence cannot suppress a retest")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            if decision == "close":
                self.db.execute("UPDATE memories SET state='superseded' WHERE scope_key=? AND pair_key=? "
                    "AND state='closed' AND id<>?", (digest(memory["scope"]), pair_key(memory["plan"]), identifier))
            self.db.execute("UPDATE memories SET state=?,review_reference=?,review_summary=? WHERE id=?",
                ({"close": "closed", "keep_open": "open", "reject": "rejected"}[decision], reference, summary, identifier))
            self.db.execute("INSERT INTO memory_events(memory_id,decision,reference,summary,created) VALUES(?,?,?,?,?)",
                            (identifier, decision, reference, summary, self._time()))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return self.memory(identifier)

    def reopen(self, identifier, new_evidence, reference, summary):
        if not printable(reference, 500) or not printable(summary, 500):
            raise ProtocolError("A reopening needs a review reference and summary")
        memory, evidence = self.memory(identifier), self.evidence(new_evidence)
        if memory["state"] != "closed" or memory["invalidated"]:
            raise ProtocolError("Only a current closed comparison can be reopened")
        if evidence["state"] != "complete" or evidence["expired"] or new_evidence in memory["evidence_ids"] or \
                scope_of(evidence["manifest"]["binding"]) != memory["scope"]:
            raise ProtocolError("Reopening needs fresh evidence from the same policy, mode, and identity")
        new = evidence["manifest"]
        candidates = [self.evidence(e)["manifest"] for e in memory["evidence_ids"]
                      if self.evidence(e)["manifest"]["request"] == new["request"]]
        key = "body_sha256" if metric(memory["plan"]) == "body" else "http_status"
        if not candidates or new["response"].get(key) is None or \
                (key == "body_sha256" and new["response"].get("truncated") is not False) or \
                all(old["response"].get(key) == new["response"].get(key) for old in candidates):
            raise ProtocolError("The new evidence does not show a changed comparison condition")
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE memories SET state='reopened',invalidated=1 WHERE scope_key=? AND pair_key=?",
                            (digest(memory["scope"]), pair_key(memory["plan"])))
            self.db.execute("INSERT INTO memory_events(memory_id,decision,reference,summary,evidence_id,created) "
                "VALUES(?,'reopen',?,?,?,?)", (identifier, reference, summary, new_evidence, self._time()))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return self.memory(identifier)

    def export(self, identifier, *, include_previews=False):
        memory = self.memory(identifier)
        payload = {"schema": "bounty-trail-evidence-v1", "scope": memory["scope"],
            "plan": memory["plan"], "result": memory["result"],
            "review": {key: memory[key] for key in ("state", "review_reference", "review_summary", "invalidated")},
            "records": [{**self.evidence(e, include_preview=include_previews), "role": role} for e, role in
                        zip(memory["evidence_ids"], ("baseline", "control", "baseline_repeat"))]}
        return {"payload": payload, "sha256": digest(payload)}


def _verify_bundle(bundle):
    if not isinstance(bundle, dict) or set(bundle) != {"payload", "sha256"} or digest(bundle["payload"]) != bundle["sha256"]:
        raise ProtocolError("Bundle checksum does not match")
    payload = bundle["payload"]
    if not isinstance(payload, dict) or payload.get("schema") != "bounty-trail-evidence-v1" or \
            len(payload.get("records", [])) != 3:
        raise ProtocolError("Unsupported or incomplete evidence bundle")
    from research_loop import validate_decision
    plan = validate_decision(payload["plan"])
    if plan["action"] != "compare":
        raise ProtocolError("A bundle needs a comparison plan")
    requests = [plan["baseline"], plan["control"], plan["baseline"]]
    records = payload["records"]
    binding = checked_binding(records[0]["manifest"]["binding"])
    for record, req, role in zip(records, requests, ("baseline", "control", "baseline_repeat")):
        manifest = record["manifest"]
        if record.get("role") != role or record["state"] != "complete" or digest(manifest) != record["manifest_sha256"] or \
                manifest["binding"] != binding or manifest["request"] != req or \
                record["id"] != manifest["id"] or not manifest["response"]["allowed"]:
            raise ProtocolError("Bundle evidence is inconsistent")
        if "preview_base64" in record:
            try:
                preview = base64.b64decode(record["preview_base64"], validate=True)
            except (ValueError, UnicodeError) as error:
                raise ProtocolError("Invalid exported preview") from error
            if len(preview) > 16384 or hashlib.sha256(preview).hexdigest() != manifest["response"]["captured_sha256"]:
                raise ProtocolError("Exported preview checksum does not match")
    identifiers = [r["id"] for r in records]
    steps = [r["manifest"]["step_id"] for r in records]
    measured = compare(plan, [r["manifest"]["response"] for r in records], binding["execution_mode"], identifiers)
    if len(set(identifiers)) != 3 or steps != sorted(set(steps)) or scope_of(binding) != payload["scope"] or measured != payload["result"]:
        raise ProtocolError("Bundle comparison does not match its recorded evidence")
    return {"verified": True, "check": "offline evidence consistency", "network_requests_sent": 0,
            "execution_mode": binding["execution_mode"], "result": measured,
            "security_finding": False}


def verify_bundle(bundle):
    try:
        return _verify_bundle(bundle)
    except (KeyError, IndexError, TypeError, ValueError, RecursionError) as error:
        raise ProtocolError("Malformed evidence bundle") from error
