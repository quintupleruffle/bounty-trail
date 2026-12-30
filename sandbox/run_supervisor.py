"""My durable run journal; uncertain actions require review rather than replay."""

import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import uuid
from urllib.parse import urlsplit, urlunsplit

from agent_controller import run_agent
from agent_protocol import ProtocolError, validate_action
from offline_worker import broker_response_state


class RunCancelled(ProtocolError):
    pass


def private_file(path):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    directory = path.parent.lstat()
    if not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.getuid() or \
            stat.S_IMODE(directory.st_mode) != 0o700:
        raise ProtocolError("Run journal directory must be private and owned by this user")
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        os.close(descriptor)
    except FileExistsError:
        pass
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or \
            stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise ProtocolError("Run journal must be a private regular file")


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
    keys = ("allowed", "saved", "reason", "policy_version", "rule_id", "execution_mode",
            "transport_status", "http_status", "network_request_sent", "fake_transport_called",
            "body_bytes", "truncated")
    safe = {key: broker[key] for key in keys if key in broker}
    return {"broker": safe, "response_content_untrusted": True,
            "response_preview_omitted": True}


class RunJournal:
    def __init__(self, path):
        self.path = Path(path)
        private_file(self.path)
        self.db = sqlite3.connect(self.path, timeout=3, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            PRAGMA foreign_keys=ON;
            PRAGMA trusted_schema=OFF;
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
        """)
        columns = {row[1] for row in self.db.execute("PRAGMA table_info(runs)")}
        if "context_reference" not in columns:
            self.db.execute("ALTER TABLE runs ADD COLUMN context_reference TEXT NOT NULL DEFAULT ''")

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

    def claim(self, run_id, program, assignment_id, task, resume, context_reference=""):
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
        self.db.execute("BEGIN IMMEDIATE")
        try:
            row = self.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
            if row is None:
                if resume:
                    raise ProtocolError("Run was not found")
                self.db.execute("INSERT INTO runs(id,program,assignment_id,packet_hash,execution_mode,"
                                "context_reference,state,owner_pid) VALUES(?,?,?,?,?,?,'running',?)",
                                (run_id, program, assignment_id, digest, mode, context_reference, os.getpid()))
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
                self.db.execute("UPDATE runs SET state='running',owner_pid=?,generation=generation+1,"
                                "updated=CURRENT_TIMESTAMP WHERE id=?", (os.getpid(), run_id))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def check_cancelled(self, run_id):
        if self.status(run_id)["state"] == "cancel_requested":
            raise RunCancelled("Run cancellation requested")

    def before_action(self, run_id, action):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.check_cancelled(run_id)
            row = self.status(run_id)
            if row["state"] != "running" or row["pending"]:
                raise ProtocolError("Run is not ready for another action")
            self.db.execute("INSERT INTO run_steps(run_id,action) VALUES(?,?)",
                            (run_id, json.dumps(action_summary(action))))
            self.db.execute("UPDATE runs SET pending=1,updated=CURRENT_TIMESTAMP WHERE id=?", (run_id,))
            self.db.execute("COMMIT")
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
            self.db.execute("UPDATE runs SET state=?,updated=CURRENT_TIMESTAMP WHERE id=?", (state, run_id))
            self.db.execute("COMMIT")
            return self.status(run_id)
        except BaseException:
            self.db.execute("ROLLBACK")
            raise


def supervise(worker, model, journal, program, assignment_id, *,
              run_id=None, resume=False, max_steps=10, expected_mode="simulated", context_reference=""):
    run_id = run_id or uuid.uuid4().hex
    claimed = False
    previous = []

    class TrackedWorker:
        def read(self, **kwargs):
            nonlocal claimed, previous
            task = worker.read(**kwargs)
            if task.get("execution_mode") != expected_mode:
                raise ProtocolError("Run mode does not match the requested mode")
            journal.claim(run_id, program, assignment_id, task, resume, context_reference)
            claimed = True
            previous = journal.history(run_id)
            return task

        def action(self, action):
            journal.before_action(run_id, action)
            response = worker.action(action)
            if action["action"] == "stop":
                if response.get("stopped") is not True:
                    raise ProtocolError("Worker stop outcome is uncertain")
            else:
                broker_response_state(expected_mode, action, response.get("broker"))
            journal.after_action(run_id, response)
            return response

        def close(self):
            worker.close()

    def tracked_model(context):
        journal.check_cancelled(run_id)
        context["steps"] = deepcopy(previous) + context["steps"]
        if previous:
            context["task"]["recovered_history_sanitized"] = True
        action = model(context)
        journal.check_cancelled(run_id)
        return action

    try:
        result = run_agent(TrackedWorker(), tracked_model, max_steps=max_steps,
                           expected_mode=expected_mode)
        result["run_id"] = run_id
        result["state"] = journal.finish(run_id, result["state"])
        return result
    except RunCancelled:
        return {"run_id": run_id, "state": journal.finish(run_id, "cancelled")}
    except BaseException:
        if claimed:
            journal.finish(run_id, "failed")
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
            print(json.dumps(getattr(journal, args.command)(args.identifier)))
            return
        # This operator entry point deliberately supports the tested simulated
        # Codex adapter only. The library can supervise separately authorized
        # live workers; no general-purpose live model is enabled here.
        from agent_controller import DockerWorker
        from codex_model import CodexModel
        root = Path(__file__).resolve().parent.parent
        packet = root / ".data" / "packets" / f"{args.identifier}-{args.assignment}.json"
        model = CodexModel(args.model, max_calls=args.max_steps)
        run_id = args.resume or uuid.uuid4().hex
        print(json.dumps({"run_id": run_id, "state": "starting"}), flush=True)
        result = supervise(DockerWorker(root, args.image, packet), model, journal,
                           args.identifier, int(args.assignment[1:]), run_id=run_id,
                           resume=bool(args.resume), max_steps=args.max_steps,
                           context_reference=args.context_review)
        print(json.dumps({"run_id": run_id, "state": result["state"], "model_calls": model.calls,
                          "model_usage": model.usage}), flush=True)
    finally:
        journal.close()


if __name__ == "__main__":
    main()
