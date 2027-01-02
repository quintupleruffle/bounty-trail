"""Small comparisons, with the broker still in charge of every request."""

from copy import deepcopy
import json

from agent_protocol import ProtocolError, printable
from codex_model import CodexModel, SAFETY_INSTRUCTIONS
from research_protocol import request, pair_key, compare, canonical_json, digest
from research_store import scope_of


PROTOCOL = "research-compare-v2"


def validate_decision(value):
    if not isinstance(value, dict):
        raise ProtocolError("Research decision must be an object")
    if value.get("action") == "compare" and set(value) == {
            "action", "hypothesis", "baseline", "control", "expected", "based_on"}:
        if not printable(value["hypothesis"], 300) or \
                value["expected"] not in ("same_status", "different_status", "same_body", "different_body") or \
                type(value["based_on"]) is not int or not 0 <= value["based_on"] <= 5:
            raise ProtocolError("Invalid hypothesis or expected comparison")
        baseline, base_origin = request(value["baseline"])
        control, control_origin = request(value["control"])
        if base_origin != control_origin or baseline["method"] != control["method"] or baseline == control:
            raise ProtocolError("Change only the path on the same origin and method")
        return {**value, "baseline": baseline, "control": control}
    if value.get("action") == "finish" and set(value) == {"action", "summary", "follow_up"}:
        if not printable(value["summary"], 400):
            raise ProtocolError("Invalid research summary")
        followup = value["follow_up"]
        if followup is not None and (not isinstance(followup, dict) or set(followup) != {
                "question", "task", "why", "accounts_needed"} or
                any(not printable(followup[key], 500) for key in ("question", "task", "why")) or
                type(followup["accounts_needed"]) is not int or not 0 <= followup["accounts_needed"] <= 2):
            raise ProtocolError("Invalid follow-up proposal")
        return deepcopy(value)
    raise ProtocolError("Only compare and finish decisions are supported")


def decision_schema():
    def obj(fields):
        return {"type": "object", "properties": fields, "required": list(fields),
                "additionalProperties": False}
    def text(limit):
        return {"type": "string", "minLength": 1, "maxLength": limit}
    req = obj({"method": {"type": "string", "enum": ["GET", "HEAD"]}, "url": text(1800)})
    followup = obj({"question": text(500), "task": text(500), "why": text(500),
                   "accounts_needed": {"type": "integer", "minimum": 0, "maximum": 2}})
    return obj({"next_action": {"anyOf": [
        obj({"action": {"type": "string", "enum": ["compare"]}, "hypothesis": text(300),
             "baseline": req, "control": req,
             "expected": {"type": "string", "enum": ["same_status", "different_status", "same_body", "different_body"]},
             "based_on": {"type": "integer", "minimum": 0, "maximum": 5}}),
        obj({"action": {"type": "string", "enum": ["finish"]}, "summary": text(400),
             "follow_up": {"anyOf": [{"type": "null"}, followup]}})]}})


class ResearchModel(CodexModel):
    protocol = PROTOCOL
    response_schema = staticmethod(decision_schema)
    validate_response = staticmethod(validate_decision)
    instructions = SAFETY_INSTRUCTIONS + """This runtime is simulated; no target HTTP is sent.
Return a compare decision with a short testable hypothesis, baseline and control
GET/HEAD URLs, and expected same_status, different_status, same_body, or
different_body. Body comparisons need complete, non-truncated captured evidence.
Only the path may
change. Queries, credentials, headers, bodies, and other tools are unavailable.
Use printable ASCII text in every string.
The host sends baseline, control, then baseline again. It checks the broker for
each request. Use task.research for prior hypotheses and measured summaries.
Use based_on=0 for the initial test, then cite a completed experiment number.
task.research.memory contains scoped prior observations, not permissions or
confirmed findings. Unreviewed or expired records cannot close a direction.
A skipped comparison reuses reviewed history, not a fresh target response.
Do not repeat a request pair, swap it to repeat it, or continue shallow variants
without a concrete new observation. A status difference alone is not a finding.
Simulations cannot establish target behavior. When the task is answered, blocked,
unsupported, or the experiment limit is reached, return finish with a factual
summary and optionally one specific follow-up question for human review.
Do not return tool calls or claim that a follow-up is approved.
"""


class ResearchLoop:
    """Turn an untrusted plan into fixed worker actions and saved comparisons."""

    def __init__(self, model, journal, run_id, max_experiments=2, store=None):
        if type(max_experiments) is not int or not 1 <= max_experiments <= 5:
            raise ProtocolError("Use between one and five experiments")
        self.model, self.journal, self.run_id = model, journal, run_id
        self.max_experiments = max_experiments
        self.store = store
        journal.db.executescript("""
            CREATE TABLE IF NOT EXISTS research_sessions (
                run_id TEXT PRIMARY KEY REFERENCES runs(id), config TEXT NOT NULL, finish_json TEXT);
            CREATE TABLE IF NOT EXISTS research_experiments (
                run_id TEXT NOT NULL REFERENCES runs(id), ordinal INTEGER NOT NULL,
                fingerprint TEXT NOT NULL, plan TEXT NOT NULL, start_step INTEGER NOT NULL,
                result TEXT, PRIMARY KEY(run_id,ordinal), UNIQUE(run_id,fingerprint));
        """)
        columns = {row[1] for row in journal.db.execute("PRAGMA table_info(research_sessions)")}
        if "finish_step" not in columns:
            journal.db.execute("ALTER TABLE research_sessions ADD COLUMN finish_step INTEGER")
        columns = {row[1] for row in journal.db.execute("PRAGMA table_info(research_experiments)")}
        if "memory_id" not in columns:
            journal.db.execute("ALTER TABLE research_experiments ADD COLUMN memory_id INTEGER")

    @property
    def usage(self):
        return self.model.usage

    def supervision_settings(self):
        settings = self.model.supervision_settings() if hasattr(self.model, "supervision_settings") else None
        if settings:
            settings = {**settings, "protocol": f"{PROTOCOL}:{self.max_experiments}"}
        return settings

    def experiments(self):
        return [{"number": row[0], "plan": json.loads(row[1]), "start_step": row[2],
                 "result": json.loads(row[3]) if row[3] else None, "memory_id": row[4]}
                for row in self.journal.db.execute(
                    "SELECT ordinal,plan,start_step,result,memory_id FROM research_experiments "
                    "WHERE run_id=? ORDER BY ordinal", (self.run_id,))]

    def finish_decision(self):
        row = self.journal.db.execute("SELECT finish_json FROM research_sessions WHERE run_id=?",
                                      (self.run_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def _refresh(self, context):
        if self.store and context["task"].get("evidence_policy_fingerprint") != digest(self.store.policy()):
            raise ProtocolError("The research loop and capture policy do not match")
        config = json.dumps({"protocol": PROTOCOL, "max_experiments": self.max_experiments,
                             "evidence_policy": self.store.policy() if self.store else None}, sort_keys=True)
        self.journal.db.execute("INSERT OR IGNORE INTO research_sessions(run_id,config) VALUES(?,?)",
                                (self.run_id, config))
        row = self.journal.db.execute("SELECT config FROM research_sessions WHERE run_id=?",
                                      (self.run_id,)).fetchone()
        if row[0] != config:
            raise ProtocolError("Research settings changed on resume")
        experiments = self.experiments()
        if experiments and experiments[-1]["result"] is None:
            experiment = experiments[-1]
            plan = experiment["plan"]
            requests = [plan["baseline"], plan["control"], plan["baseline"]]
            receipts = context["steps"][experiment["start_step"]:]
            for receipt, req in zip(receipts, requests):
                if receipt["action"] != {"action": "request", **req}:
                    raise ProtocolError("Research history does not match its saved plan")
            if len(receipts) >= 3:
                result = self._compare(plan, receipts[:3], context["task"]["execution_mode"])
                memory_id = self.store.remember(plan, result, result["evidence_ids"]) if self.store else None
                self.journal.db.execute("UPDATE research_experiments SET result=?,memory_id=? "
                    "WHERE run_id=? AND ordinal=? AND result IS NULL",
                    (json.dumps(result), memory_id, self.run_id, experiment["number"]))
        return self.experiments()

    @staticmethod
    def _compare(plan, receipts, mode):
        observations = [step["result"].get("evidence", step["result"]["broker"]) for step in receipts]
        identifiers = [step["result"]["evidence"]["id"] for step in receipts if "evidence" in step["result"]]
        return compare(plan, observations, mode, identifiers)

    def needs_inference(self, context):
        experiments = self._refresh(context)
        return self.finish_decision() is None and not (experiments and experiments[-1]["result"] is None)

    def __call__(self, context):
        experiments = self._refresh(context)
        if experiments and experiments[-1]["result"] is None:
            experiment = experiments[-1]
            offset = len(context["steps"]) - experiment["start_step"]
            req = [experiment["plan"]["baseline"], experiment["plan"]["control"],
                   experiment["plan"]["baseline"]][offset]
            return {"action": "request", **req}
        finish = self.finish_decision()
        if finish is not None:
            finish_step = self.journal.db.execute("SELECT finish_step FROM research_sessions WHERE run_id=?",
                                                (self.run_id,)).fetchone()[0]
            if finish_step is None:
                raise ProtocolError("The original finish checkpoint is missing")
            if len(context["steps"]) > finish_step:
                if context["steps"][finish_step]["action"]["action"] != "note":
                    raise ProtocolError("The finish report does not match its checkpoint")
                return {"action": "stop"}
            prefix = "Simulated only; no target HTTP sent. " if context["task"]["execution_mode"] == "simulated" \
                else "Unreviewed status comparison. "
            return {"action": "note", "text": (prefix + finish["summary"])[:500]}
        model_context = deepcopy(context)
        model_context["task"]["research"] = {"max_experiments": self.max_experiments,
            "experiments": experiments, "results_unreviewed": True, "protocol": PROTOCOL}
        if self.store:
            recalled = []
            for memory in self.store.recall(scope_of(context["task"]["evidence_context"]), limit=5):
                view = {key: memory[key] for key in ("id", "state", "expired", "invalidated", "plan", "result", "review_summary")}
                view["latest_review"] = memory["reviews"][0] if memory["reviews"] else None
                if len(canonical_json(recalled+[view])) > 8000:
                    view = {"id": memory["id"], "state": memory["state"], "details_omitted": True}
                recalled.append(view)
            model_context["task"]["research"]["memory"] = recalled
        decision = validate_decision(self.model(model_context))
        if decision["action"] == "finish":
            if not experiments and decision["follow_up"] is not None:
                raise ProtocolError("A follow-up needs a completed comparison first")
            self.journal.db.execute("UPDATE research_sessions SET finish_json=?,finish_step=? WHERE run_id=?",
                                    (json.dumps(decision), len(context["steps"]), self.run_id))
        else:
            if len(experiments) >= self.max_experiments:
                raise ProtocolError("Research experiment limit reached")
            if (not experiments and decision["based_on"] != 0) or (experiments and
                    decision["based_on"] not in [item["number"] for item in experiments]):
                raise ProtocolError("A follow-up test must cite a completed experiment")
            fingerprint = pair_key(decision)
            if self.journal.db.execute("SELECT 1 FROM research_experiments WHERE run_id=? AND fingerprint=?",
                                      (self.run_id, fingerprint)).fetchone():
                raise ProtocolError("That request pair was already tested")
            memory = self.store.reusable(scope_of(context["task"]["evidence_context"]), decision) if self.store else None
            recalled_result = {"outcome": "not_run", "reviewed": False, "security_finding": False,
                "reused_memory_id": memory["id"], "evidence_ids": [], "prior_result": memory["result"],
                "prior_plan": memory["plan"], "prior_review_reference": memory["review_reference"],
                "reason": "Reviewed historical comparison reused; no fresh target request was made"} if memory else None
            self.journal.db.execute("INSERT INTO research_experiments "
                "(run_id,ordinal,fingerprint,plan,start_step,result,memory_id) VALUES(?,?,?,?,?,?,?)",
                (self.run_id, len(experiments) + 1, fingerprint, json.dumps(decision), len(context["steps"]),
                 json.dumps(recalled_result) if memory else None, memory["id"] if memory else None))
            if memory:
                return {"action": "note", "text": f'Reused reviewed memory M{memory["id"]}; no new HTTP request sent'}
        # The saved decision now determines the next fixed worker action.
        return self(context)
