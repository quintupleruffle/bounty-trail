"""Dispatch one simulated research job, then leave its follow-up for review."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
import uuid

from agent_controller import DockerWorker
from agent_protocol import ProtocolError, decode, printable
from offline_worker import load_packet
from research_loop import ResearchLoop, ResearchModel
from research_store import ResearchStore
from run_supervisor import RunJournal, private_file, supervise


@contextmanager
def program_lock(root, program):
    path = root / ".data" / "orchestration" / f"{program}.lock"
    private_file(path)
    descriptor = os.open(path, os.O_RDWR | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ProtocolError("Another orchestrator owns this program") from error
        yield
    finally:
        os.close(descriptor)


class BrokerProcess:
    def __init__(self, root, program):
        self.root, self.program = root, program
        self.process = None
        self.socket = root / ".data/broker_socket/bounty-trail-broker.sock"
        self.socket_inode = None

    def __enter__(self):
        if self.socket.exists() or self.socket.is_symlink():
            raise ProtocolError("A broker socket already exists; review the existing broker first")
        self.process = subprocess.Popen([str(self.root / "bounty-trail"), "broker-serve",
            self.program, "100", "120"], cwd=self.root, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(150):
                if self.process.poll() is not None:
                    raise ProtocolError("The simulated broker could not start")
                if self.socket.exists():
                    self.socket_inode = self.socket.lstat().st_ino
                    return self
                time.sleep(0.02)
            raise ProtocolError("The simulated broker did not become ready")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
        if self.socket_inode is not None and self.socket.exists() and \
                self.socket.lstat().st_ino == self.socket_inode:
            self.socket.unlink()


class ResearchRunner:
    def __init__(self, root, journal, store=None):
        self.root, self.journal = Path(root).resolve(), journal
        self.store = store or ResearchStore(self.root / ".data/research.db")
        self.owns_store = store is None
        journal.db.execute("""CREATE TABLE IF NOT EXISTS orchestration_jobs (
            id TEXT PRIMARY KEY, program TEXT NOT NULL, worker TEXT NOT NULL,
            config TEXT NOT NULL, assignment_id INTEGER, phase TEXT NOT NULL,
            updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")

    def close(self):
        if self.owns_store:
            self.store.close()

    def command(self, command, program, *args):
        result = subprocess.run([str(self.root / "bounty-trail"), command, program,
            *map(str, args)], cwd=self.root, stdin=subprocess.DEVNULL,
            capture_output=True, timeout=15, check=False)
        if result.returncode != 0 or len(result.stdout) > 65536:
            # Keep task content out of exceptions and terminal diagnostics.
            raise ProtocolError(f"{command} failed; review the local program state")
        return result.stdout.decode().strip()

    def phase(self, run_id, phase):
        self.journal.db.execute("UPDATE orchestration_jobs SET phase=?,updated=CURRENT_TIMESTAMP WHERE id=?",
                                (phase, run_id))

    def run(self, program, worker, image, model, *, context_reference, available_accounts=0,
            max_experiments=2, max_requests=6, per_minute=6, run_id=None, resume=False,
            max_steps=None, worker_factory=DockerWorker):
        run_id = run_id or uuid.uuid4().hex
        if any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value)
               for value in (program, worker, run_id)) or not printable(context_reference, 500):
            raise ProtocolError("Invalid program, worker, run ID, or context review")
        for value, low, high in ((available_accounts, 0, 2), (max_experiments, 1, 5),
                                 (max_requests, 1, 10000), (per_minute, 1, 120)):
            if type(value) is not int or not low <= value <= high:
                raise ProtocolError("Invalid research limit")
        if not isinstance(image, str) or not re.fullmatch(
                r"(?:sha256:|[A-Za-z0-9][A-Za-z0-9._/:-]*@sha256:)[0-9a-f]{64}", image):
            raise ProtocolError("Use a pinned worker image")
        if max_steps is not None and (type(max_steps) is not int or not 1 <= max_steps <= 3*max_experiments+2):
            raise ProtocolError("Invalid research step limit")
        with program_lock(self.root, program):
            policy = decode(self.command("scope-status", program))
            if policy.get("current") is not True or policy.get("rule_count", 0) < 1:
                raise ProtocolError("Review the current program policy first")
            config = json.dumps({"available_accounts": available_accounts, "image": image,
                "max_experiments": max_experiments, "max_requests": max_requests,
                "per_minute": per_minute, "context_reference": context_reference,
                "policy_version": policy["policy_version"],
                "evidence_policy": self.store.policy(),
                "cli_sha256": hashlib.sha256((self.root / "bounty-trail").read_bytes()).hexdigest()}, sort_keys=True)
            job = self.journal.db.execute("SELECT * FROM orchestration_jobs WHERE id=?", (run_id,)).fetchone()
            if job is None:
                if resume:
                    raise ProtocolError("Research job was not found")
                self.journal.db.execute("INSERT INTO orchestration_jobs(id,program,worker,config,phase) "
                    "VALUES(?,?,?,?,'dispatching')", (run_id, program, worker, config))
            elif not resume or (job["program"], job["worker"], job["config"]) != (program, worker, config):
                raise ProtocolError("Research job exists or its settings changed")
            try:
                assignment = self.command("dispatch", program, worker, available_accounts, run_id).split()[0]
                if not re.fullmatch(r"A[1-9][0-9]*", assignment):
                    raise ProtocolError("Invalid dispatch receipt")
                assignment_id = int(assignment[1:])
                self.journal.db.execute("UPDATE orchestration_jobs SET assignment_id=?,phase='setup',"
                    "updated=CURRENT_TIMESTAMP WHERE id=?", (assignment_id, run_id))
                record = self.journal.db.execute("SELECT * FROM runs WHERE id=?", (run_id,)).fetchone()
                loop = ResearchLoop(model, self.journal, run_id, max_experiments, self.store)
                if record is not None and record["pending"]:
                    self.phase(run_id, "needs_review")
                    return {"run_id": run_id, "assignment": assignment, "state": "needs_review"}
                if record is None or record["state"] in (
                        "running", "cancel_requested", "step_limit", "failed", "interrupted", "cancelled"):
                    if record is not None and record["state"] in ("running", "cancel_requested"):
                        self.journal.recover(run_id)
                    status = decode(self.command("broker-status", program, assignment))
                    if not status["assignment_active"]:
                        raise ProtocolError("Research assignment is no longer active")
                    budget = status["budget"]
                    if not budget["configured"]:
                        self.command("broker-budget", program, assignment, max_requests, per_minute)
                    elif (budget["max_requests"], budget["per_minute"], budget["policy_version"]) != \
                            (max_requests, per_minute, policy["policy_version"]):
                        raise ProtocolError("Assignment budget does not match the research job")
                    packet = self.root / ".data/packets" / f"{program}-{assignment}.json"
                    if not packet.exists():
                        if record is not None:
                            raise ProtocolError("The original research packet is missing")
                        self.command("broker-packet", program, assignment)
                    loaded = load_packet(packet)
                    if (loaded["assignment_id"], loaded["worker"], loaded["policy_version"],
                        loaded["execution_mode"]) != (assignment_id, worker, policy["policy_version"], "simulated"):
                        raise ProtocolError("Research packet does not match this simulated job")
                    self.phase(run_id, "running")
                    with BrokerProcess(self.root, program):
                        supervise(worker_factory(self.root, image, packet), loop, self.journal,
                            program, assignment_id, run_id=run_id, resume=record is not None,
                            context_reference=context_reference, max_steps=max_steps or 3*max_experiments+2,
                            evidence_store=self.store)
                state = self.journal.status(run_id)["state"]
                if state in ("step_limit", "cancelled", "interrupted", "failed", "needs_review"):
                    self.phase(run_id, state)
                    return {"run_id": run_id, "assignment": assignment, "state": state}
                status = decode(self.command("broker-status", program, assignment))
                if status["assignment_active"]:
                    self.command("finish", program, assignment, "review",
                        f"Research run {run_id} ended {state}; observations need review", f"run:{run_id}")
                finish = loop.finish_decision()
                proposal = None
                if state == "stopped" and finish and finish["follow_up"]:
                    notes = [step for step in self.journal.history(run_id) if step["action"]["action"] == "note"]
                    if not notes or type(notes[-1]["result"]["broker"].get("report_id")) is not int:
                        raise ProtocolError("A saved report receipt is required for the follow-up")
                    followup = finish["follow_up"]
                    proposal = self.command("followup-propose", program,
                        f'P{notes[-1]["result"]["broker"]["report_id"]}', followup["question"],
                        followup["task"], followup["why"], followup["accounts_needed"]).split()[0]
                self.phase(run_id, "review")
                return {"run_id": run_id, "assignment": assignment, "state": "review",
                        "run_state": state, "followup": proposal, "experiments": loop.experiments()}
            except BaseException:
                self.phase(run_id, "failed")
                raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program")
    parser.add_argument("worker")
    parser.add_argument("image")
    parser.add_argument("--model", required=True)
    parser.add_argument("--context-review", required=True)
    parser.add_argument("--available-accounts", type=int, default=0)
    parser.add_argument("--max-experiments", type=int, default=2)
    parser.add_argument("--max-requests", type=int, default=6)
    parser.add_argument("--per-minute", type=int, default=6)
    parser.add_argument("--max-model-calls", type=int, default=3)
    parser.add_argument("--max-reported-tokens", type=int, default=12000)
    parser.add_argument("--max-steps", type=int)
    parser.add_argument("--resume")
    parser.add_argument("--capture-previews", action="store_true", help="Keep bounded response previews after my review")
    parser.add_argument("--evidence-review", default="", help="My approval reference for retaining previews")
    parser.add_argument("--retain-evidence-days", type=int, default=7)
    parser.add_argument("--redact-file", type=Path, help="Private JSON list of literal strings to redact")
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parent.parent)
    args = parser.parse_args()
    root = args.project_root.resolve()
    run_id = args.resume or uuid.uuid4().hex
    model = ResearchModel(args.model, max_calls=args.max_model_calls,
                          max_reported_tokens=args.max_reported_tokens)
    redactions = []
    if args.redact_file:
        info = args.redact_file.lstat()
        if args.redact_file.is_symlink() or not args.redact_file.is_file() or info.st_uid != os.getuid() or \
                (info.st_mode & 0o777) != 0o600 or info.st_size > 16384:
            raise ProtocolError("Use a private regular redaction file, up to 16 KB")
        redactions = decode(args.redact_file.read_bytes())
    store = ResearchStore(root / ".data/research.db", capture_previews=args.capture_previews,
        review_reference=args.evidence_review, retain_days=args.retain_evidence_days, redactions=redactions)
    journal = RunJournal(root / ".data/runs.db")
    try:
        print(json.dumps({"run_id": run_id, "state": "starting"}), flush=True)
        result = ResearchRunner(root, journal, store).run(args.program, args.worker, args.image, model,
            context_reference=args.context_review, available_accounts=args.available_accounts,
            max_experiments=args.max_experiments, max_requests=args.max_requests,
            per_minute=args.per_minute, max_steps=args.max_steps, run_id=run_id, resume=bool(args.resume))
        # The detailed plans stay in private storage, just like the task records.
        print(json.dumps({key: value for key, value in result.items() if key != "experiments"}), flush=True)
    finally:
        journal.close()
        store.close()


if __name__ == "__main__":
    main()
