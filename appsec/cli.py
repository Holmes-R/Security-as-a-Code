import argparse
import json
import sys
from pathlib import Path

from .core import (
    CONTROL,
    InputError,
    ToolError,
    canonical,
    digest,
    evaluate,
    policy,
    read_evidence,
    target,
)
from .scanner import scan


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == 'policy':
        from .policy_cli import main as policy_main
        return policy_main(argv[1:])
    if argv and argv[0] in {'catalog','effective-policy','decide','replay','collect-django','collect-semgrep','import-semgrep','migrate','ingest','history-replay'}:
        from .cli2 import main as main2
        return main2(argv)
    parser = argparse.ArgumentParser(prog="appsec")
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("validate", "audit", "evaluate"):
        p = sub.add_parser(name)
        p.add_argument("--policy", default="appsec.yaml")
        p.add_argument("--format", choices=("human", "json"), default="human")
        if name != "validate":
            p.add_argument("--repository-id", required=True)
            p.add_argument("--commit", required=True)
            p.add_argument("--opa", default="opa")
            p.add_argument("--out", help="directory for sanitized evidence.json and run.json")
        if name == "audit":
            p.add_argument("--repo", default=".")
            p.add_argument("--gitleaks", default="gitleaks")
        if name == "evaluate":
            p.add_argument("--evidence", required=True)
    args = parser.parse_args(argv)
    try:
        p = policy(args.policy)
        if args.command == "validate":
            result = {"valid": True}
            code = 0
        else:
            t = target(args.repository_id, args.commit)
            e = scan(args.repo, args.commit, args.repository_id, args.gitleaks) if args.command == "audit" else read_evidence(args.evidence)
            try:
                result = evaluate(p, t, e, args.opa)
                code = 0 if result["decision"] == "pass" else 1
            except ToolError:
                result = {"control_id": CONTROL, "decision": "unknown",
                          "reason": "evaluation unavailable: OPA execution failed or tool missing",
                          "evidence_ref": "sha256:" + digest(canonical(e)) if e is not None else "unavailable"}
                code = 2
            # Operational failures are errors, but still carry an explained unknown result.
            if args.command == "audit" and e["status"] in ("error", "interrupted"):
                code = 2
            if args.out:
                out = Path(args.out)
                out.mkdir(parents=True, exist_ok=True)
                (out / "evidence.json").write_bytes(canonical(e) + b"\n")
                (out / "run.json").write_bytes(canonical({"version": 1, "policy": p, "target": t, "evidence": e, "result": result}) + b"\n")
        if args.format == "json":
            print(json.dumps(result, sort_keys=True))
        elif args.command == "validate":
            print("Policy valid: secrets.no_findings is mandatory (committed-tree)")
        else:
            print(f"{result['control_id']}: {result['decision'].upper()} — {result['reason']}\nScope: committed-tree\nEvidence: {result['evidence_ref']}")
        return code
    except (InputError, ToolError) as exc:
        result = {"error": str(exc)}
    except (OSError, ValueError, TypeError, RecursionError):
        result = {"error": "input/output error; details suppressed"}
    print(json.dumps(result) if args.format == "json" else result["error"], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
