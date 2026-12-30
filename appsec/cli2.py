"""Additive v2 CLI surface; v1 commands continue through cli.py."""
import argparse
import json
import os
from pathlib import Path

from .catalog import CATALOG
from .core import InputError, target
from .milestone2 import load, make_run, resolve
from .milestone2 import replay as legacy_replay


def replay(run):
    if run.get('version') == 3:
        from .receipts import replay as replay_receipt
        return replay_receipt(run)
    return legacy_replay(run)


def main(argv):
    p = argparse.ArgumentParser(prog='appsec')
    sub = p.add_subparsers(dest='command',required=True)
    sub.add_parser('catalog')
    for name in ['effective-policy','decide']:
        c = sub.add_parser(name)
        c.add_argument('--baseline',required=True); c.add_argument('--policy',required=True)
        if name == 'decide':
            for key in ['repository-id','commit','evidence','exceptions','at','run-id','out']: c.add_argument('--'+key,required=True)
    c = sub.add_parser('replay'); c.add_argument('--run',required=True)
    c = sub.add_parser('collect-django')
    for key in ['repo','repository-id','commit','settings-path','out']: c.add_argument('--'+key,required=True)
    c = sub.add_parser('collect-semgrep')
    for key in ['repo','repository-id','commit','config','out']: c.add_argument('--'+key,required=True)
    c = sub.add_parser('import-semgrep')
    for key in ['report','repository-id','commit','scanner-version','ruleset-version','out']: c.add_argument('--'+key,required=True)
    c.add_argument('--exit-code',type=int,required=True)
    for name in ['migrate','ingest','history-replay']:
        c = sub.add_parser(name)
        if name == 'ingest': c.add_argument('--run',required=True)
        if name == 'history-replay': c.add_argument('--run-id',required=True)
    a = p.parse_args(argv)
    try:
        code = 0
        if a.command == 'catalog': result = CATALOG
        elif a.command == 'effective-policy': result = resolve(load(a.baseline),load(a.policy))
        elif a.command == 'decide':
            result = make_run(a.run_id,resolve(load(a.baseline),load(a.policy)),target(a.repository_id,a.commit),load(a.evidence),load(a.exceptions),a.at)
            Path(a.out).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n'); code = int(result['decision']['gate']=='block')
        elif a.command == 'replay': result = replay(load(a.run)); code = int(result['gate']=='block')
        elif a.command in ['collect-django','collect-semgrep','import-semgrep']:
            from .adapters import django_git, semgrep_git, semgrep_report
            t = target(a.repository_id,a.commit)
            if a.command == 'collect-semgrep':
                result = semgrep_git(a.repo,a.config,t)
            else: result = django_git(a.repo,a.settings_path,t) if a.command == 'collect-django' else semgrep_report(load(a.report),t,a.scanner_version,a.ruleset_version,a.exit_code)
            Path(a.out).write_text(json.dumps(result)+'\n')
        else:
            from .history import connect, ingest, migrate
            with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
                if a.command == 'migrate': migrate(conn); result = {'migrated':True}
                elif a.command == 'ingest': ingest(conn,load(a.run)); result = {'ingested':True}
                else:
                    row = conn.execute('SELECT body FROM appsec_runs WHERE id=%s',(a.run_id,)).fetchone()
                    if not row: raise InputError('history.run_id: unavailable')
                    result = replay(row[0]); code = int(result['gate']=='block')
        print(json.dumps(result,sort_keys=True)); return code
    except Exception as exc:  # noqa: BLE001 -- Trust boundary: arbitrary provider failures are sanitized and fail closed.
        print(json.dumps({'error':str(exc) if isinstance(exc,InputError) else 'operation failed; details suppressed'})); return 2
