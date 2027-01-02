"""Small status comparisons, with the broker still in charge of every request."""

from copy import deepcopy
import hashlib
import json
from urllib.parse import urlsplit, urlunsplit

from agent_protocol import ProtocolError, printable, validate_action
from codex_model import CodexModel, SAFETY_INSTRUCTIONS


PROTOCOL = "research-compare-v1"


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


def validate_decision(value):
    if not isinstance(value, dict):
        raise ProtocolError("Research decision must be an object")
    if value.get("action") == "compare" and set(value) == {
            "action", "hypothesis", "baseline", "control", "expected", "based_on"}:
        if not printable(value["hypothesis"], 300) or \
                value["expected"] not in ("same_status", "different_status") or \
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
             "expected": {"type": "string", "enum": ["same_status", "different_status"]},
             "based_on": {"type": "integer", "minimum": 0, "maximum": 5}}),
        obj({"action": {"type": "string", "enum": ["finish"]}, "summary": text(400),
             "follow_up": {"anyOf": [{"type": "null"}, followup]}})]}})


class ResearchModel(CodexModel):
    protocol = PROTOCOL
    response_schema = staticmethod(decision_schema)
    validate_response = staticmethod(validate_decision)
    instructions = SAFETY_INSTRUCTIONS + """This runtime is simulated; no target HTTP is sent.
Return a compare decision with a short testable hypothesis, baseline and control
GET/HEAD URLs, and expected same_status or different_status. Only the path may
change. Queries, credentials, headers, bodies, and other tools are unavailable.
Use printable ASCII text in every string.
The host sends baseline, control, then baseline again. It checks the broker for
each request. Use task.research for prior hypotheses and measured summaries.
Use based_on=0 for the initial test, then cite a completed experiment number.
Do not repeat a request pair, swap it to repeat it, or continue shallow variants
without a concrete new observation. A status difference alone is not a finding.
Simulations cannot establish target behavior. When the task is answered, blocked,
unsupported, or the experiment limit is reached, return finish with a factual
summary and optionally one specific follow-up question for human review.
Do not return tool calls or claim that a follow-up is approved.
"""


class ResearchLoop:
    """Turn an untrusted plan into fixed worker actions and saved comparisons."""

    def __init__(self, model, journal, run_id, max_experiments=2):
        if type(max_experiments) is not int or not 1 <= max_experiments <= 5:
            raise ProtocolError("Use between one and five experiments")
        self.model, self.journal, self.run_id = model, journal, run_id
        self.max_experiments = max_experiments
        journal.db.executescript("""
            CREATE TABLE IF NOT EXISTS research_sessions (
                run_id TEXT PRIMARY KEY REFERENCES runs(id), config TEXT NOT NULL, finish_json TEXT);
            CREATE TABLE IF NOT EXISTS research_experiments (
                run_id TEXT NOT NULL REFERENCES runs(id), ordinal INTEGER NOT NULL,
                fingerprint TEXT NOT NULL, plan TEXT NOT NULL, start_step INTEGER NOT NULL,
                result TEXT, PRIMARY KEY(run_id,ordinal), UNIQUE(run_id,fingerprint));
        """)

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
                 "result": json.loads(row[3]) if row[3] else None}
                for row in self.journal.db.execute(
                    "SELECT ordinal,plan,start_step,result FROM research_experiments "
                    "WHERE run_id=? ORDER BY ordinal", (self.run_id,))]

    def finish_decision(self):
        row = self.journal.db.execute("SELECT finish_json FROM research_sessions WHERE run_id=?",
                                      (self.run_id,)).fetchone()
        return json.loads(row[0]) if row and row[0] else None

    def _refresh(self, context):
        config = json.dumps({"protocol": PROTOCOL, "max_experiments": self.max_experiments}, sort_keys=True)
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
                self.journal.db.execute("UPDATE research_experiments SET result=? "
                    "WHERE run_id=? AND ordinal=? AND result IS NULL",
                    (json.dumps(result), self.run_id, experiment["number"]))
        return self.experiments()

    @staticmethod
    def _compare(plan, receipts, mode):
        statuses = [step["result"]["broker"].get("http_status") for step in receipts]
        result = {"reviewed": False, "http_statuses": statuses, "outcome": "inconclusive",
                  "security_finding": False}
        if mode == "simulated":
            result["reason"] = "Simulation only; no target HTTP response exists"
        elif any(type(status) is not int or not 100 <= status <= 599 for status in statuses):
            result["reason"] = "A completed HTTP status is missing"
        elif statuses[0] != statuses[2]:
            result["reason"] = "Baseline status changed; do not attribute the difference to the control"
        else:
            relation = "same_status" if statuses[0] == statuses[1] else "different_status"
            result.update(observed=relation, outcome="expected" if relation == plan["expected"] else "unexpected",
                          reason="HTTP status comparison only; impact is unverified")
        return result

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
            if context["steps"] and context["steps"][-1]["action"]["action"] == "note":
                return {"action": "stop"}
            prefix = "Simulated only; no target HTTP sent. " if context["task"]["execution_mode"] == "simulated" \
                else "Unreviewed status comparison. "
            return {"action": "note", "text": (prefix + finish["summary"])[:500]}
        model_context = deepcopy(context)
        model_context["task"]["research"] = {"max_experiments": self.max_experiments,
            "experiments": experiments, "results_unreviewed": True, "protocol": PROTOCOL}
        decision = validate_decision(self.model(model_context))
        if decision["action"] == "finish":
            if not experiments and decision["follow_up"] is not None:
                raise ProtocolError("A follow-up needs a completed comparison first")
            self.journal.db.execute("UPDATE research_sessions SET finish_json=? WHERE run_id=?",
                                    (json.dumps(decision), self.run_id))
        else:
            if len(experiments) >= self.max_experiments:
                raise ProtocolError("Research experiment limit reached")
            if (not experiments and decision["based_on"] != 0) or (experiments and
                    decision["based_on"] not in [item["number"] for item in experiments]):
                raise ProtocolError("A follow-up test must cite a completed experiment")
            fingerprint = hashlib.sha256(json.dumps([decision["baseline"]["method"], sorted([
                decision["baseline"]["url"], decision["control"]["url"]])]).encode()).hexdigest()
            if self.journal.db.execute("SELECT 1 FROM research_experiments WHERE run_id=? AND fingerprint=?",
                                      (self.run_id, fingerprint)).fetchone():
                raise ProtocolError("That request pair was already tested")
            self.journal.db.execute("INSERT INTO research_experiments "
                "(run_id,ordinal,fingerprint,plan,start_step) VALUES(?,?,?,?,?)",
                (self.run_id, len(experiments) + 1, fingerprint, json.dumps(decision), len(context["steps"])))
        # The saved decision now determines the next fixed worker action.
        return self(context)
