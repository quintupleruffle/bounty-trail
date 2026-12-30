"""The only actions my synthetic controller can send to its offline worker."""

import json


class ProtocolError(ValueError):
    pass


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ProtocolError("Duplicate JSON field")
        result[key] = value
    return result


def decode(line):
    try:
        return json.loads(line, object_pairs_hook=unique_object,
                          parse_constant=lambda _: (_ for _ in ()).throw(
                              ProtocolError("Invalid JSON constant")))
    except (ValueError, UnicodeError, RecursionError) as error:
        raise ProtocolError("Invalid JSON message") from error


def printable(value, limit, spaces=True):
    return isinstance(value, str) and 1 <= len(value) <= limit and all(
        (32 if spaces else 33) <= ord(ch) <= 126 for ch in value)


def validate_action(action):
    if not isinstance(action, dict):
        raise ProtocolError("Action must be an object")
    kind = action.get("action")
    if kind == "request" and set(action) == {"action", "method", "url"}:
        if action["method"] in ("GET", "HEAD") and printable(action["url"], 2048, False):
            return action
    elif kind == "note" and set(action) == {"action", "text"}:
        if printable(action["text"], 500):
            return action
    elif kind == "stop" and set(action) == {"action"}:
        return action
    raise ProtocolError("Only request, note, and stop actions are supported")
