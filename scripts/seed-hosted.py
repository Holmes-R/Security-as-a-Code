"""Explicit local-only bootstrap. Production grants must use real IdP subject IDs."""
import os
import uuid
from appsec.history import connect
from appsec.hosted import hosted_migrate

ORG_A='20000000-0000-0000-0000-000000000001'
ORG_B='20000000-0000-0000-0000-000000000002'
with connect(os.environ['APPSEC_DATABASE_URL']) as conn:
    hosted_migrate(conn)
    for org,name in [(ORG_A,'Example organization'),(ORG_B,'Other organization')]:
        conn.execute('INSERT INTO organizations VALUES (%s,%s) ON CONFLICT DO NOTHING',(org,name))
    for suffix,org,role in [(1,ORG_A,'admin'),(2,ORG_A,'developer'),(3,ORG_A,'approver'),(4,ORG_B,'admin')]:
        sub='10000000-0000-0000-0000-'+str(suffix).zfill(12)
        conn.execute('INSERT INTO memberships VALUES (%s,%s,%s) ON CONFLICT DO NOTHING',(org,sub,role))
print('Local memberships seeded. Sign in and register an application.')
