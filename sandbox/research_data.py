"""Look through evidence, review memory, or check a bundle without networking."""

import argparse
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

from agent_protocol import ProtocolError, decode
from research_protocol import canonical_json
from research_store import ResearchStore, verify_bundle


def memory_id(value):
    if not re.fullmatch(r"M[1-9][0-9]{0,9}", value):
        raise ProtocolError("Use a memory ID like M1")
    return int(value[1:])


def write_bundle(path, bundle):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(canonical_json(bundle)+"\n")
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path(__file__).resolve().parent.parent)
    commands = parser.add_subparsers(dest="command", required=True)
    recall = commands.add_parser("memory", help="Search one program's research memory")
    recall.add_argument("program")
    recall.add_argument("--query", default="")
    recall.add_argument("--limit", type=int, default=20)
    review = commands.add_parser("review", help="Record my review of an exact comparison")
    review.add_argument("memory")
    review.add_argument("decision", choices=("close", "keep_open", "reject"))
    review.add_argument("reference")
    review.add_argument("summary")
    reopen = commands.add_parser("reopen", help="Reopen a comparison using changed evidence")
    reopen.add_argument("memory")
    reopen.add_argument("evidence")
    reopen.add_argument("reference")
    reopen.add_argument("summary")
    evidence = commands.add_parser("evidence", help="Read the captured steps for a run")
    evidence.add_argument("run")
    evidence.add_argument("--include-previews", action="store_true")
    export = commands.add_parser("export", help="Write a private bundle; existing files are left alone")
    export.add_argument("memory")
    export.add_argument("output", type=Path)
    export.add_argument("--include-previews", action="store_true")
    verify = commands.add_parser("verify", help="Check bundle integrity and recompute its comparison offline")
    verify.add_argument("file", type=Path)
    commands.add_parser("prune", help="Remove expired captured previews from the local store")
    args = parser.parse_args()
    if args.command == "verify":
        with args.file.open("rb") as stream:
            raw = stream.read(2*1024*1024+1)
        if len(raw) > 2*1024*1024:
            raise ProtocolError("Evidence bundle exceeds 2 MB")
        print(json.dumps(verify_bundle(decode(raw))))
        return
    store = ResearchStore(args.project_root.resolve() / ".data/research.db")
    try:
        if args.command == "memory":
            result = store.search(args.program, args.query, args.limit)
        elif args.command == "review":
            result = store.review(memory_id(args.memory), args.decision, args.reference, args.summary)
        elif args.command == "reopen":
            result = store.reopen(memory_id(args.memory), args.evidence, args.reference, args.summary)
        elif args.command == "evidence":
            result = [store.evidence(row["id"], include_preview=args.include_previews)
                      for row in store.run_evidence(args.run)]
        elif args.command == "export":
            bundle = store.export(memory_id(args.memory), include_previews=args.include_previews)
            write_bundle(args.output, bundle)
            result = {"saved": str(args.output), "sha256": bundle["sha256"], "network_requests_sent": 0}
        else:
            result = {"expired_previews_removed": store.pruned_on_open + store.prune()}
        print(json.dumps(result))
    finally:
        store.close()


if __name__ == "__main__":
    try:
        main()
    except (ProtocolError, OSError, sqlite3.Error, ValueError) as error:
        print(json.dumps({"error": str(error)}), file=sys.stderr)
        sys.exit(1)
