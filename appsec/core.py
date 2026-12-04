"""Strict inputs and the single OPA evaluation boundary. Never log input values."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import yaml

ROOT = Path(__file__).parent
SCANNER_VERSION = "8.24.2"
SCOPE = "committed-tree"
CONTROL = "secrets.no_findings"


class InputError(Exception):
    pass


class ToolError(Exception):
    pass


def digest(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class UniqueLoader(yaml.SafeLoader):
    pass


def mapping(loader, node, deep=False):
    result = {}
    for key, value in node.value:
        k = loader.construct_object(key, deep=deep)
        if not isinstance(k, str) or k in result:
            # Locations use schema paths, never attacker-controlled keys/values.
            raise InputError("policy: duplicate or non-string key at line " + str(key.start_mark.line + 1))
        result[k] = loader.construct_object(value, deep=deep)
    return result


UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, mapping)


def fields(value, names, path):
    if type(value) is not dict or set(value) != set(names):
        raise InputError(f"{path}: expected exactly the documented fields")


def policy(path):
    try:
        text = Path(path).read_text()
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        def check(n, field="policy", ancestors=()):
            if id(n) in ancestors:
                raise InputError(field + ": recursive YAML is unsupported")
            if isinstance(n, yaml.MappingNode):
                seen = set()
                for key, val in n.value:
                    if not isinstance(key, yaml.ScalarNode) or key.tag != "tag:yaml.org,2002:str":
                        raise InputError(field + ": expected string keys")
                    safe = key.value if key.value in {"version", "application", "controls", CONTROL, "mandatory", "scope"} else "[unknown]"
                    child = field + "." + safe
                    if key.value in seen:
                        raise InputError(child + ": duplicate YAML key")
                    seen.add(key.value)
                    check(val, child, (*ancestors, id(n)))
            elif isinstance(n, yaml.SequenceNode):
                for val in n.value:
                    check(val, field + "[]", (*ancestors, id(n)))
        check(node)
        value = yaml.load(text, Loader=UniqueLoader)
    except InputError:
        raise
    except (OSError, ValueError, yaml.YAMLError):
        raise InputError("policy: unreadable or invalid YAML") from None
    fields(value, ["version", "application", "controls"], "policy")
    if type(value["version"]) is not int or value["version"] != 1:
        raise InputError("policy.version: expected integer 1")
    if type(value["application"]) is not str or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,100}", value["application"]):
        raise InputError("policy.application: expected application identifier")
    fields(value["controls"], [CONTROL], "policy.controls")
    c = value["controls"][CONTROL]
    fields(c, ["mandatory", "scope"], "policy.controls.secrets.no_findings")
    if c["mandatory"] is not True:
        raise InputError("policy.controls.secrets.no_findings.mandatory: expected true")
    if c["scope"] != SCOPE:
        raise InputError("policy.controls.secrets.no_findings.scope: expected committed-tree")
    return value


def target(repository, commit):
    if type(repository) is not str or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,250}", repository):
        raise InputError("target.repository: expected identifier without credentials")
    if type(commit) is not str or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit):
        raise InputError("target.commit: expected full lowercase commit SHA")
    return {"repository": repository, "commit": commit, "scope": SCOPE,
            "scanner_version": SCANNER_VERSION, "ruleset_version": digest((ROOT / "gitleaks.toml").read_bytes())}


def evidence(value):
    fields(value, ["version", "repository", "commit", "scope", "scanner", "status", "findings"], "evidence")
    if type(value["version"]) is not int or value["version"] != 1:
        raise InputError("evidence.version: unsupported")
    target(value["repository"], value["commit"])
    if value["scope"] != SCOPE or value["status"] not in ("complete", "interrupted", "error"):
        raise InputError("evidence.status: invalid status or scope")
    fields(value["scanner"], ["name", "version", "ruleset_version"], "evidence.scanner")
    s = value["scanner"]
    if s["name"] != "gitleaks" or type(s["version"]) is not str or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", s["version"]) or type(s["ruleset_version"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", s["ruleset_version"]):
        raise InputError("evidence.scanner: invalid identity")
    if type(value["findings"]) is not list:
        raise InputError("evidence.findings: expected list")
    for f in value["findings"]:
        fields(f, ["path_sha256", "start_line", "end_line"], "evidence.findings[]")
        if type(f["path_sha256"]) is not str or not re.fullmatch(r"[0-9a-f]{64}", f["path_sha256"]):
            raise InputError("evidence.findings[].path_sha256: invalid digest")
        if any(type(f[k]) is not int or f[k] < 1 for k in ("start_line", "end_line")) or f["end_line"] < f["start_line"]:
            raise InputError("evidence.findings[].start_line: invalid range")
    return value


def read_evidence(path):
    try:
        def unique(pairs):
            d = {}
            for k, v in pairs:
                if k in d:
                    raise ValueError()
                d[k] = v
            return d
        return evidence(json.loads(Path(path).read_text(), object_pairs_hook=unique))
    except (OSError, ValueError, TypeError, InputError, RecursionError):
        return None


def evaluate(p, t, e, opa="opa"):
    ref = "sha256:" + digest(canonical(e)) if e is not None else "unavailable"
    data = {"policy": p, "target": t, "evidence": e, "evidence_ref": ref}
    try:
        proc = subprocess.run([opa, "eval", "--format=json", "--stdin-input", "--data", str(ROOT / "policy.rego"), "data.appsec.result"], input=canonical(data), capture_output=True, timeout=30)
        if proc.returncode:
            raise ToolError("OPA execution failed; output suppressed")
        result = json.loads(proc.stdout)["result"][0]["expressions"][0]["value"]
        if result["decision"] not in ("pass", "fail", "unknown"):
            raise ValueError()
        return result
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, IndexError, TypeError):
        raise ToolError("OPA unavailable or returned an invalid result; output suppressed") from None
