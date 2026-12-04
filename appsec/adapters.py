"""Static observations only; no policy thresholds here."""
import ast

from .core import digest
from .scanner import git


def envelope(kind, t, version, rules, status, data):
    return {'version':2,'type':kind,'repository':t['repository'],'commit':t['commit'],'scope':t['scope'],'scanner':{'version':version,'ruleset_version':rules},'status':status,'data':data}


def semgrep_report(raw, t, scanner_version, ruleset_version, exit_code):
    """Import a trusted collector's native report. Never retain messages or snippets."""
    severities = []
    status = 'incomplete'
    try:
        if exit_code == 0 and raw['errors'] == [] and type(raw['results']) is list and not raw.get('paths', {}).get('skipped'):
            status = 'complete'
        for finding in raw['results']:
            s = finding['extra']['severity']
            severity = {'INFO':'info','WARNING':'warning','ERROR':'error'}.get(s)
            if severity is None: status = 'incomplete'
            else: severities.append(severity)
    except (KeyError, TypeError, AttributeError): status = 'incomplete'
    return envelope('semgrep.v2',t,scanner_version,ruleset_version,status,{'severities':severities})


def django_source(source, settings_path, t):
    value = None
    try:
        tree = ast.parse(source)
        # Reject all constructs capable of changing namespace indirectly.
        for stmt in tree.body:
            if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str): continue
            if not isinstance(stmt, (ast.Assign, ast.AnnAssign)): raise TypeError()
            targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
            if any(not isinstance(n, ast.Name) for n in targets): raise TypeError()
            # Even unrelated calls may mutate globals; accept literal-only modules.
            ast.literal_eval(stmt.value)
            if any(n.id == 'SECURE_HSTS_SECONDS' for n in targets):
                if not isinstance(stmt.value, ast.Constant) or type(stmt.value.value) is not int or stmt.value.value < 0: raise ValueError()
                value = stmt.value.value
        status = 'complete' if value is not None else 'incomplete'
    except (SyntaxError, ValueError, TypeError): status = 'incomplete'; value = None
    return envelope('django-static.v2',t,'1',digest(b'django-static-literal-v1'),status,{'settings_path':settings_path,'seconds':value})


def django_git(repo, settings_path, t):
    try: source = git(repo,'show',t['commit']+':'+settings_path).decode()
    except Exception: source = ''  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
    return django_source(source,settings_path,t)


def semgrep_git(repo, config, t, executable='semgrep'):
    """Trusted executable/config, candidate regular blobs only, offline rules."""
    import json
    import os
    import subprocess
    import tempfile
    from pathlib import Path, PurePosixPath
    rules = Path(config).read_bytes()
    sha = git(repo,'rev-parse','--verify','--end-of-options',t['commit']+'^{commit}').decode().strip()
    if sha != t['commit']: raise ValueError('revision mismatch')
    with tempfile.TemporaryDirectory(prefix='appsec-semgrep-') as tmp:
        root=Path(tmp); tree=root/'tree';tree.mkdir()
        for record in git(repo,'ls-tree','-rz','--full-tree',sha).split(b'\0'):
            if not record: continue
            meta,name=record.split(b'\t',1); mode,_kind,oid=meta.split()
            if mode not in (b'100644',b'100755'): continue
            path=PurePosixPath(os.fsdecode(name))
            if path.is_absolute() or '..' in path.parts: raise ValueError('unsafe path')
            dest=tree/path;dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_bytes(git(repo,'cat-file','blob',oid.decode()))
        trusted=root/'rules.yaml';trusted.write_bytes(rules)
        try:
            env={k:v for k,v in os.environ.items() if not k.startswith('SEMGREP_')}
            version=subprocess.run([executable,'--version'],check=False,capture_output=True,timeout=15,env=env).stdout.decode().strip()
            result=subprocess.run([executable,'scan','--json','--config',str(trusted),'--metrics=off','--disable-version-check','--no-git-ignore',str(tree)],cwd=root,check=False,capture_output=True,timeout=180,env=env)
            return semgrep_report(json.loads(result.stdout),t,version,digest(rules),result.returncode)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return envelope('semgrep.v2',t,'unavailable',digest(rules),'incomplete',{'severities':[]})
