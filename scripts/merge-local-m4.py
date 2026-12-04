"""Operator-only merge of the disposable local provider PR. Does not close findings."""
import os

from appsec.git_provider import LocalGit
from appsec.history import connect

with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
    rows=conn.execute("SELECT state FROM posture_schedules WHERE integration='local-demo' AND environment='staging'").fetchall()
    plans=[p for (s,) in rows for p in s['plans'].values() if p['status']=='pr_open']
    if len(plans)!=1:raise SystemExit('Expected exactly one open local-demo PR')
    revision=LocalGit('/repos/demo').merge(plans[0]['pr'])
print('Local PR merged at '+revision+'; finding remains open until verification.')
