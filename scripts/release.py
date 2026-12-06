#!/usr/bin/env python3
"""Release engineering helpers: version checks, changelog and SBOM generation.

Stdlib only. Never publishes artifacts or contacts a network.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
import tomllib
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist" / "release"


def version():
    return (ROOT / "VERSION").read_text().strip()


def pyproject_version():
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def web_version():
    return json.loads((ROOT / "web/package.json").read_text())["version"]


def chart_version():
    text = (ROOT / "deploy/helm/appsec/Chart.yaml").read_text()
    match = re.search(r"^version:\s*(\S+)\s*$", text, re.MULTILINE)
    if not match:
        raise SystemExit("Chart.yaml version missing")
    return match.group(1).strip('"')


def latest_migration():
    versions = [
        int(p.name[:3]) for p in (ROOT / "appsec/migrations").glob("[0-9][0-9][0-9]_*.sql")
    ]
    return max(versions)


def check():
    expected = version()
    actual = {
        "pyproject.toml": pyproject_version(),
        "web/package.json": web_version(),
        "deploy/helm/appsec/Chart.yaml": chart_version(),
    }
    failures = [f"{path}: {value} != {expected}" for path, value in actual.items() if value != expected]
    for path in ["appsec/migrations", "requirements/build.lock", "requirements/production.lock"]:
        if not (ROOT / path).exists():
            failures.append(f"missing {path}")
    if failures:
        print("release check failed:", file=sys.stderr)
        for failure in failures:
            print("  " + failure, file=sys.stderr)
        return 1
    print(f"release check passed: {expected}, latest migration {latest_migration():03d}")
    return 0


def git_log(limit=200):
    try:
        out = subprocess.run(
            ["git", "log", f"-{limit}", "--pretty=format:%h%x09%s"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError):
        return []
    rows = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        sha, subject = line.split("\t", 1)
        kind = re.match(r"^(\w+)(\([^)]*\))?!?:", subject)
        rows.append((sha, kind.group(1).lower() if kind else "other", subject))
    return rows


SECTIONS = {
    "feat": "Features",
    "fix": "Fixes",
    "perf": "Performance",
    "refactor": "Refactoring",
    "test": "Tests",
    "docs": "Documentation",
    "build": "Build and release",
    "ci": "Build and release",
    "chore": "Maintenance",
    "other": "Other changes",
}


def changelog(limit=200):
    rows = git_log(limit)
    lines = ["# Changelog", "", f"Version {version()} — {datetime.now(UTC).date()}", ""]
    grouped: dict[str, list[str]] = {}
    for sha, kind, subject in rows:
        grouped.setdefault(kind, []).append(f"- {subject} ({sha})")
    for kind, title in SECTIONS.items():
        if grouped.get(kind):
            lines += [f"## {title}", "", *grouped[kind], ""]
    DIST.mkdir(parents=True, exist_ok=True)
    target = DIST / "CHANGELOG.md"
    target.write_text("\n".join(lines).rstrip() + "\n")
    print(f"wrote {target.relative_to(ROOT)}")


def _python_components():
    components = []
    for lock in sorted((ROOT / "requirements").glob("*.lock")):
        for line in lock.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "==" not in line:
                continue
            name, _, ver = line.partition("==")
            name = name.split("[")[0].strip()
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": ver.strip(),
                    "purl": f"pkg:pypi/{name.lower()}@{ver.strip()}",
                    "properties": [{"name": "appsec:lockfile", "value": lock.name}],
                }
            )
    return components


def _npm_components():
    lock = ROOT / "web/package-lock.json"
    if not lock.exists():
        return []
    data = json.loads(lock.read_text())
    components = []
    for path, meta in sorted(data.get("packages", {}).items()):
        if not path or path == "" or not meta.get("version"):
            continue
        name = meta.get("name") or path.split("node_modules/")[-1]
        if meta.get("dev") is True:
            continue
        components.append(
            {
                "type": "library",
                "name": name,
                "version": meta["version"],
                "purl": f"pkg:npm/{name.replace('@', '%40')}@{meta['version']}",
                "properties": [{"name": "appsec:scope", "value": "web"}],
            }
        )
    return components


def sbom():
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        commit = "unknown"
    components = _python_components() + _npm_components()
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {
                "type": "application",
                "name": "security-as-code",
                "version": version(),
                "purl": f"pkg:generic/security-as-code@{version()}",
            },
            "properties": [
                {"name": "appsec:commit", "value": commit},
                {"name": "appsec:latest_migration", "value": f"{latest_migration():03d}"},
            ],
        },
        "components": components,
    }
    DIST.mkdir(parents=True, exist_ok=True)
    target = DIST / "sbom.cdx.json"
    target.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"wrote {target.relative_to(ROOT)} ({len(components)} components)")


def checksums(directory):
    base = Path(directory)
    if not base.is_absolute():
        base = ROOT / base
    if not base.is_dir():
        raise SystemExit(f"not a directory: {base}")
    lines = []
    for path in sorted(p for p in base.rglob("*") if p.is_file()):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.relative_to(base)}")
    if not lines:
        raise SystemExit("no files to checksum")
    out = base / "SHA256SUMS"
    out.write_text("\n".join(lines) + "\n")
    print(f"wrote {out.relative_to(ROOT)} ({len(lines)} files)")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("version")
    sub.add_parser("check")
    change = sub.add_parser("changelog")
    change.add_argument("--limit", type=int, default=200)
    sub.add_parser("sbom")
    sums = sub.add_parser("checksums")
    sums.add_argument("directory")
    prepare = sub.add_parser("prepare")
    prepare.add_argument("--limit", type=int, default=200)
    args = parser.parse_args()
    if args.command == "version":
        print(version())
        return 0
    if args.command == "check":
        return check()
    if args.command == "changelog":
        changelog(args.limit)
        return 0
    if args.command == "sbom":
        sbom()
        return 0
    if args.command == "checksums":
        checksums(args.directory)
        return 0
    if args.command == "prepare":
        status = check()
        if status:
            return status
        changelog(args.limit)
        sbom()
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
