"""My durable run journal; uncertain actions require review rather than replay."""

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import uuid
from urllib.parse import urlsplit, urlunsplit

from agent_controller import run_agent
from agent_protocol import ProtocolError, validate_action
from offline_worker import broker_response_state
from private_storage import private_file
from research_protocol import digest
from research_store import checked_receipt


class RunCancelled(ProtocolError):
    pass


class ModelLimitReached(ProtocolError):
    pass


def checked_model_settings(model):
    settings = model.supervision_settings() if hasattr(model, "supervision_settings") else None
    if settings is None:
        return None
    allowed = {"provider", "model", "effort", "cli_version", "cli_sha256", "max_calls",
               "timeout", "max_reported_tokens", "protocol"}
    if not isinstance(settings, dict) or set(settings) - allowed or \
            any(not isinstance(settings.get(key), str) or not settings[key]
                for key in ("provider", "model")) or \
            type(settings.get("max_calls")) is not int or not 1 <= settings["max_calls"] <= 20 or \
            type(settings.get("max_reported_tokens")) is not int or \
            not 1 <= settings["max_reported_tokens"] <= 100000:
        raise ProtocolError("Invalid supervised model settings")
    # The model supplies only these accounting settings through trusted host
    # code. Task content cannot add environment variables, credentials, or tools.
    return deepcopy(settings)


def action_summary(action):
    summary = deepcopy(validate_action(action))
    if summary["action"] == "request":
        try:
            parts = urlsplit(summary["url"])
            if parts.scheme not in ("http", "https") or not parts.hostname or \
                    parts.username is not None or parts.password is not None or \
                    "\\" in summary["url"]:
                raise ValueError("Unsupported target")
            summary["url"] = urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
        except ValueError:
            summary["url"] = "<invalid>"
    return summary


def result_summary(response):
    if response.get("stopped") is True:
        return {"stopped": True}
    broker = response.get("broker")
    if not isinstance(broker, dict) or type(broker.get("network_request_sent")) is not bool:
        raise ProtocolError("Action outcome is uncertain; review its broker audit before continuing")
    keys = ("allowed", "saved", "report_id", "reason", "policy_version", "rule_id", "execution_mode",
            "transport_status", "http_status", "network_request_sent", "fake_transport_called",
            "body_bytes", "truncated")
    safe = {key: broker[key] for key in keys if key in broker}
    result = {"broker": safe, "response_content_untrusted": True,
              "response_preview_omitted": True}
    if "evidence" in response:
        result["evidence"] = checked_receipt(response["evidence"])
    return result


class RunJournal:
    def __init__(self, path):
        self.path = Path(path)
        private_file(self.path)
        self.db = sqlite3.connect(self.path, timeout=3, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
            CREATE TABLE IF NOT EXISTS journal_meta(id INTEGER PRIMARY KEY CHECK(id=1), uuid TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS runs (
                id TEXT PRIMARY KEY, program TEXT NOT NULL, assignment_id INTEGER NOT NULL,
                packet_hash TEXT NOT NULL, execution_mode TEXT NOT NULL,
                context_reference TEXT NOT NULL DEFAULT '',
                state TEXT NOT NULL, owner_pid INTEGER NOT NULL,
                pending INTEGER NOT NULL DEFAULT 0, generation INTEGER NOT NULL DEFAULT 1,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE UNIQUE INDEX IF NOT EXISTS active_run_per_assignment
                ON runs(program,assignment_id) WHERE state IN ('running','cancel_requested') OR pending=1;
            CREATE TABLE IF NOT EXISTS run_steps (
                id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                action TEXT NOT NULL, result TEXT,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS model_attempts (
                id INTEGER PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(id),
                generation INTEGER NOT NULL, state TEXT NOT NULL,
                input_tokens INTEGER, output_tokens INTEGER,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                finished TEXT);
            CREATE UNIQUE INDEX IF NOT EXISTS unresolved_run_per_assignment
                ON runs(program,assignment_id) WHERE pending=1;
        """)
        self.db.execute("INSERT OR IGNORE INTO journal_meta(id,uuid) VALUES(1,?)", (uuid.uuid4().hex,))
        self.identifier = self.db.execute("SELECT uuid FROM journal_meta WHERE id=1").fetchone()[0]
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(runs)")}
        if "context_reference" not in columns:
            self.db.execute("ALTER TABLE runs ADD COLUMN context_reference TEXT NOT NULL DEFAULT ''")
        if "model_spec" not in columns:
            self.db.execute("ALTER TABLE runs ADD COLUMN model_spec TEXT NOT NULL DEFAULT ''")

    def close(self):
        self.db.close()

    def status(self, run_id):
        row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
        if row is None:
            raise ProtocolError("Run was not found")
        return dict(row)

    def history(self, run_id):
        return [{"action": json.loads(row[0]), "result": json.loads(row[1])}
                for row in self.db.execute(
                    "SELECT action,result FROM run_steps WHERE run_id=? AND result IS NOT NULL ORDER BY id",
                    (run_id,))]

    def claim(self, run_id, program, assignment_id, task, resume, context_reference="", model_spec=None):
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", program) or \
                type(assignment_id) is not int or assignment_id < 1:
            raise ProtocolError("Invalid run assignment")
        packet = task.get("packet", {})
        if packet.get("assignment_id") != assignment_id or \
                type(packet.get("policy_version")) is not int or \
                not isinstance(packet.get("worker"), str):
            raise ProtocolError("Run task does not match the assignment")
        mode = task.get("execution_mode")
        if mode not in ("simulated", "live"):
            raise ProtocolError("Invalid run execution mode")
        digest = hashlib.sha256(json.dumps(task, sort_keys=True,
                                           separators=(",", ":")).encode()).hexdigest()
        spec_text = json.dumps(model_spec, sort_keys=True, separators=(",", ":")) if model_spec else ""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                if resume:
                    raise ProtocolError("Run was not found")
                self.db.execute("INSERT INTO runs(id,program,assignment_id,packet_hash,execution_mode,"
                                "context_reference,model_spec,state,owner_pid) VALUES(?,?,?,?,?,?,?,'running',?)",
                                (run_id, program, assignment_id, digest, mode, context_reference,
                                 spec_text, os.getpid()))
            else:
                if not resume or row["state"] not in ("step_limit", "failed", "interrupted", "cancelled"):
                    raise ProtocolError("Run is active or terminal; it cannot be resumed")
                if row["pending"]:
                    raise ProtocolError("Run has an uncertain action requiring manual review")
                if row["program"] != program or row["assignment_id"] != assignment_id or \
                        row["packet_hash"] != digest or row["execution_mode"] != mode:
                    raise ProtocolError("Run packet changed; create and review a new assignment")
                if row["context_reference"] != context_reference:
                    raise ProtocolError("Run context-review reference changed")
                if row["model_spec"] != spec_text:
                    raise ProtocolError("Run model settings or limits changed")
                self.db.execute("UPDATE model_attempts SET state='interrupted',finished=CURRENT_TIMESTAMP "
                                "WHERE run_id=? AND state='started'", (run_id,))
                self.db.execute("UPDATE runs SET state='running',owner_pid=?,generation=generation+1,"
                                "updated=CURRENT_TIMESTAMP WHERE id=?", (os.getpid(), run_id))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def check_cancelled(self, run_id):
        if self.status(run_id)["state"] == "cancel_requested":
            raise RunCancelled("Run cancellation requested")

    def model_usage(self, run_id):
        self.status(run_id)
        row = self.db.execute("SELECT count(*),COALESCE(sum(input_tokens),0),"
                              "COALESCE(sum(output_tokens),0),"
                              "COALESCE(sum(input_tokens IS NULL OR output_tokens IS NULL),0) "
                              "FROM model_attempts WHERE run_id=?", (run_id,)).fetchone()
        return {"attempts": row[0], "input_tokens": row[1], "output_tokens": row[2],
                "unknown_usage_attempts": row[3]}

    def before_model(self, run_id):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.check_cancelled(run_id)
            row = self.status(run_id)
            if row["state"] != "running" or row["owner_pid"] != os.getpid() or row["pending"]:
                raise ProtocolError("Run is not ready for inference")
            spec = json.loads(row["model_spec"])
            usage = self.model_usage(run_id)
            if usage["attempts"] >= spec["max_calls"] or \
                    usage["input_tokens"] + usage["output_tokens"] >= spec["max_reported_tokens"]:
                raise ModelLimitReached("Durable model-call or reported-token limit reached")
            self.db.execute("INSERT INTO model_attempts(run_id,generation,state) VALUES(?,?,'started')",
                            (run_id, row["generation"]))
            attempt = self.db.execute("SELECT last_insert_rowid()").fetchone()[0]
            self.db.execute("COMMIT")
            return attempt
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def after_model(self, run_id, attempt, usage, succeeded):
        tokens = (None, None)
        if isinstance(usage, dict) and all(type(usage.get(key)) is int and usage[key] >= 0
                                          for key in ("input_tokens", "output_tokens")):
            tokens = (usage["input_tokens"], usage["output_tokens"])
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.status(run_id)
            self.db.execute("UPDATE model_attempts SET state=?,input_tokens=?,output_tokens=?,"
                            "finished=CURRENT_TIMESTAMP WHERE id=? AND run_id=? AND generation=? "
                            "AND state='started'", ("completed" if succeeded else "failed", *tokens,
                                                   attempt, run_id, row["generation"]))
            if self.db.execute("SELECT changes()").fetchone()[0] != 1:
                raise ProtocolError("Model attempt receipt is missing or stale")
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def before_action(self, run_id, action):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.check_cancelled(run_id)
            row = self.status(run_id)
            if row["state"] != "running" or row["pending"]:
                raise ProtocolError("Run is not ready for another action")
            self.db.execute("INSERT INTO run_steps(run_id,action) VALUES(?,?)",
                            (run_id, json.dumps(action_summary(action))))
            step_id = self.db.execute("SELECT last_insert_rowid()").fetchone()[0]
            self.db.execute("UPDATE runs SET pending=1,updated=CURRENT_TIMESTAMP WHERE id=?", (run_id,))
            self.db.execute("COMMIT")
            return step_id
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def after_action(self, run_id, response):
        summary = result_summary(response)  # A missing outcome keeps pending=1.
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE run_steps SET result=? WHERE id=(SELECT max(id) FROM run_steps "
                            "WHERE run_id=? AND result IS NULL)", (json.dumps(summary), run_id))
            if self.db.execute("SELECT changes()").fetchone()[0] != 1:
                raise ProtocolError("Run action receipt is missing")
            self.db.execute("UPDATE runs SET pending=0,updated=CURRENT_TIMESTAMP WHERE id=?", (run_id,))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def finish(self, run_id, state):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.status(run_id)
            if row["pending"]:
                state = "needs_review"
            elif row["state"] == "cancel_requested":
                state = "cancelled"
            self.db.execute("UPDATE runs SET state=?,updated=CURRENT_TIMESTAMP WHERE id=?", (state, run_id))
            self.db.execute("COMMIT")
            return state
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def cancel(self, run_id):
        self.db.execute("UPDATE runs SET state='cancel_requested',updated=CURRENT_TIMESTAMP "
                        "WHERE id=? AND state='running'", (run_id,))
        return self.status(run_id)

    def recover(self, run_id):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.status(run_id)
            if row["state"] not in ("running", "cancel_requested"):
                raise ProtocolError("Only an abandoned active run needs recovery")
            try:
                os.kill(row["owner_pid"], 0)
            except ProcessLookupError:
                pass
            else:
                raise ProtocolError("Run owner still exists; request cancellation first")
            state = "needs_review" if row["pending"] else "interrupted"
            self.db.execute("UPDATE model_attempts SET state='interrupted',finished=CURRENT_TIMESTAMP "
                            "WHERE run_id=? AND state='started'", (run_id,))
            self.db.execute("UPDATE runs SET state=?,updated=CURRENT_TIMESTAMP WHERE id=?", (state, run_id))
            self.db.execute("COMMIT")
            return self.status(run_id)
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


def supervise(worker, model, journal, program, assignment_id, *,
              run_id=None, resume=False, max_steps=10, expected_mode="simulated", context_reference="",
              evidence_store=None):
    run_id = run_id or uuid.uuid4().hex
    claimed = False
    previous = []
    model_spec = None
    evidence_context = None

    class TrackedWorker:
        def read(self, **kwargs):
            nonlocal claimed, previous, evidence_context
            task = worker.read(**kwargs)
            if task.get("execution_mode") != expected_mode:
                raise ProtocolError("Run mode does not match the requested mode")
            if evidence_store is not None:
                task = {**task, "evidence_policy_fingerprint": digest(evidence_store.policy())}
            journal.claim(run_id, program, assignment_id, task, resume, context_reference, model_spec)
            claimed = True
            previous = journal.history(run_id)
            if evidence_store is not None:
                packet = task["packet"]
                evidence_context = {"journal_id": journal.identifier, "run_id": run_id,
                    "program": program, "assignment_id": assignment_id, "worker": packet["worker"],
                    "policy_version": packet["policy_version"],
                    "policy_fingerprint": digest(packet.get("scope_rules", [])),
                    "execution_mode": expected_mode, "principal": "anonymous"}
                task = {**task, "evidence_context": deepcopy(evidence_context)}
            return task

        def action(self, action):
            step_id = journal.before_action(run_id, action)
            evidence_id = evidence_store.prepare(evidence_context, step_id, action) \
                if evidence_store is not None and action["action"] == "request" else None
            response = worker.action(action)
            if action["action"] == "stop":
                if response.get("stopped") is not True:
                    raise ProtocolError("Worker stop outcome is uncertain")
            else:
                broker_response_state(expected_mode, action, response.get("broker"))
            if evidence_id:
                response = {**response, "evidence": evidence_store.complete(evidence_id, response)}
            journal.after_action(run_id, response)
            return response

        def close(self):
            worker.close()

    def tracked_model(context):
        journal.check_cancelled(run_id)
        context["steps"] = deepcopy(previous) + context["steps"]
        if previous:
            context["task"]["recovered_history_sanitized"] = True
        infer = model_spec is not None
        if infer and hasattr(model, "needs_inference"):
            infer = model.needs_inference(context)
            if type(infer) is not bool:
                raise ProtocolError("Invalid model inference schedule")
        attempt = journal.before_model(run_id) if infer else None
        usage_count = len(model.usage) if infer else 0
        try:
            action = model(context)
        except BaseException:
            if attempt is not None:
                usage = model.usage[-1] if len(model.usage) > usage_count else None
                journal.after_model(run_id, attempt, usage, False)
            raise
        if attempt is not None:
            usage = model.usage[-1] if len(model.usage) > usage_count else None
            journal.after_model(run_id, attempt, usage, True)
        journal.check_cancelled(run_id)
        return action

    try:
        model_spec = checked_model_settings(model)
        result = run_agent(TrackedWorker(), tracked_model, max_steps=max_steps,
                           expected_mode=expected_mode)
        result["run_id"] = run_id
        result["state"] = journal.finish(run_id, result["state"])
        if model_spec:
            result["model_usage"] = journal.model_usage(run_id)
        return result
    except RunCancelled:
        return {"run_id": run_id, "state": journal.finish(run_id, "cancelled")}
    except ModelLimitReached:
        return {"run_id": run_id, "state": journal.finish(run_id, "model_limit"),
                "model_usage": journal.model_usage(run_id)}
    except BaseException:
        if claimed:
            journal.finish(run_id, "failed")
        else:
            worker.close()
        raise


def main():
    parser = argparse.ArgumentParser(description="Inspect or stop my durable Bounty Trail runs")
    parser.add_argument("command", choices=("start", "status", "cancel", "recover"))
    parser.add_argument("identifier", help="Program for start, run ID for other commands")
    parser.add_argument("assignment", nargs="?")
    parser.add_argument("image", nargs="?")
    parser.add_argument("--journal", type=Path, default=Path(".data/runs.db"))
    parser.add_argument("--resume", metavar="RUN_ID")
    parser.add_argument("--model")
    parser.add_argument("--context-review", help="My reference for approving this context to the model")
    parser.add_argument("--max-steps", type=int, default=3)
    parser.add_argument("--max-model-calls", type=int, default=3)
    parser.add_argument("--max-reported-tokens", type=int, default=12000)
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    if args.command == "start":
        if not args.assignment or not re.fullmatch(r"A[1-9][0-9]{0,8}", args.assignment) or \
                not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.identifier) or not args.image or \
                not args.model or not args.context_review or not args.context_review.strip() or \
                not 1 <= len(args.context_review) <= 500 or \
                any(ord(ch) < 32 or ord(ch) > 126 for ch in args.context_review) or \
                not 1 <= args.max_steps <= 20:
            parser.error("start needs program A-id pinned-image --model MODEL --context-review REFERENCE; max steps 1..20")
    journal = RunJournal(args.journal)
    try:
        if args.command != "start":
            record = getattr(journal, args.command)(args.identifier)
            record["model_usage"] = journal.model_usage(args.identifier)
            specification = record.pop("model_spec")
            record["model_settings"] = json.loads(specification) if specification else None
            if args.command == "status" and journal.db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='research_experiments'").fetchone():
                columns = {row[1] for row in journal.db.execute("PRAGMA table_info(research_experiments)")}
                memory_column = "memory_id" if "memory_id" in columns else "NULL"
                record["research"] = {"results_unreviewed": True, "experiments": [
                    {"number": row[0], "plan": json.loads(row[1]),
                     "result": json.loads(row[2]) if row[2] else None, "memory_id": row[3]}
                    for row in journal.db.execute("SELECT ordinal,plan,result," + memory_column + " FROM research_experiments "
                        "WHERE run_id=? ORDER BY ordinal", (args.identifier,))]}
            print(json.dumps(record))
            return
        # This operator entry point deliberately supports the tested simulated
        # Codex adapter only. The library can supervise separately authorized
        # live workers; no general-purpose live model is enabled here.
        from agent_controller import DockerWorker
        from codex_model import CodexModel
        root = args.project_root.resolve()
        packet = root / ".data" / "packets" / f"{args.identifier}-{args.assignment}.json"
        model = CodexModel(args.model, max_calls=args.max_model_calls,
                           max_reported_tokens=args.max_reported_tokens)
        run_id = args.resume or uuid.uuid4().hex
        print(json.dumps({"run_id": run_id, "state": "starting"}), flush=True)
        result = supervise(DockerWorker(root, args.image, packet), model, journal,
                           args.identifier, int(args.assignment[1:]), run_id=run_id,
                           resume=bool(args.resume), max_steps=args.max_steps,
                           context_reference=args.context_review)
        print(json.dumps({"run_id": run_id, "state": result["state"], "model_calls_this_session": model.calls,
                          "model_usage": journal.model_usage(run_id)}), flush=True)
    finally:
        journal.close()


if __name__ == "__main__":
    main()
