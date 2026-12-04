"""Materialize Git blobs, never execute checkout hooks, filters or PR code."""
import os
import re
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from .core import ROOT, SCANNER_VERSION, SCOPE, InputError, ToolError, digest, evidence


def git(repo, *args):
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], check=False,capture_output=True, timeout=60)
        if p.returncode:
            raise ToolError("Git operation failed; output suppressed")
        return p.stdout
    except (OSError, subprocess.TimeoutExpired):
        raise ToolError("Git unavailable or operation timed out") from None


def scan(repo, revision, repository, gitleaks="gitleaks"):
    import json
    sha = git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}").decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
        raise ToolError("Git returned invalid revision")
    e = {"version": 1, "repository": repository, "commit": sha, "scope": SCOPE,
         "scanner": {"name": "gitleaks", "version": SCANNER_VERSION,
                     "ruleset_version": digest((ROOT / "gitleaks.toml").read_bytes())},
         "status": "error", "findings": []}
    with tempfile.TemporaryDirectory(prefix="appsec-") as tmp:
        root = Path(tmp)
        tree = root / "tree"
        tree.mkdir()
        # ls-tree + cat-file ignores export-ignore, attributes, filters and working-tree changes.
        for record in git(repo, "ls-tree", "-rz", "--full-tree", sha).split(b"\0"):
            if not record:
                continue
            metadata, name = record.split(b"\t", 1)
            mode, _kind, oid = metadata.split()
            if mode not in (b"100644", b"100755"):
                continue  # Defined scope excludes symlinks and submodule gitlinks.
            path = PurePosixPath(os.fsdecode(name))
            if path.is_absolute() or ".." in path.parts:
                raise ToolError("Unsafe committed path")
            dest = tree / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(git(repo, "cat-file", "blob", oid.decode()))
        ignore = root / "empty-ignore"
        ignore.write_text("")
        # Environment cannot substitute scanner config; never emit subprocess output.
        env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
        try:
            v = subprocess.run([gitleaks, "version"], check=False,capture_output=True, timeout=10, env=env)
            if v.returncode or v.stdout.decode().strip().removeprefix("v") != SCANNER_VERSION:
                return e
            # Gitleaks may omit an empty JSON report when stdout is a pipe.
            # An anonymous RAM-backed regular file keeps native data off disk.
            if not hasattr(os,'memfd_create'):return e
            with os.fdopen(os.memfd_create('appsec-redacted-report',os.MFD_CLOEXEC),'w+b') as native_report:
                p = subprocess.run([gitleaks, "dir", str(tree), "--config", str(ROOT / "gitleaks.toml"),
                                "--exit-code", "42", "--redact=100", "--no-banner", "--ignore-gitleaks-allow",
                                "--gitleaks-ignore-path", str(ignore), "--report-format", "json",
                                "--report-path", "/proc/self/fd/"+str(native_report.fileno())], check=False, cwd=root, env=env, stdout=native_report, stderr=subprocess.PIPE, pass_fds=(native_report.fileno(),), timeout=120)
                native_report.seek(0)
                report_bytes=p.stdout if isinstance(p.stdout,bytes) else native_report.read()
            if p.returncode not in (0, 42):
                return e
            raw = json.loads(report_bytes)
            if type(raw) is not list or (p.returncode == 42) != bool(raw):
                return e
            findings = []
            for f in raw:
                name = f["File"]
                if type(name) is not str:
                    return e
                path = Path(name)
                if path.is_absolute():
                    path = path.relative_to(tree)
                # Hash filenames too: filenames themselves can contain matched values.
                findings.append({"path_sha256": digest(os.fsencode(path.as_posix())),
                                 "start_line": f["StartLine"], "end_line": f["EndLine"]})
            candidate = {**e, "status": "complete", "findings": findings}
            return evidence(candidate)
        except subprocess.TimeoutExpired:
            e["status"] = "interrupted"
            return e
        except (OSError, ValueError, KeyError, TypeError, UnicodeError, InputError):
            return e
