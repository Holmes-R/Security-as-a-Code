"""Trusted-checkout Gitleaks collection and pinned receipt; candidate code never runs."""
import json
import os
from datetime import UTC, datetime
from pathlib import Path

from appsec.core import canonical, target
from appsec.milestone2 import make_run
from appsec.receipts import create, verify_policy
from appsec.scanner import scan

root=Path(__file__).resolve().parents[1]
pin=(root/'.github/appsec-policy.pin').read_text().strip()
bundle=json.loads((root/'.github/appsec-policy.json').read_text())
inner,_=verify_policy(bundle,pin)
revision=os.environ['CANDIDATE_SHA']
repository=os.environ['REPOSITORY_ID']
evidence=scan('../candidate',revision,repository,'gitleaks')
at=datetime.now(UTC).isoformat()
source=make_run('ci-'+revision,inner['resolved']['effective'],target(repository,revision),{'secrets.no_findings':evidence},{'version':1,'exceptions':[]},at)
receipt=create(source,bundle,pin,at)
out=Path(os.environ['APPSEC_RECEIPT_OUT']);out.mkdir(parents=True,exist_ok=True)
(out/'run.json').write_bytes(canonical(receipt)+b'\n')
print(json.dumps(receipt['decision'],indent=2))
raise SystemExit(1 if receipt['decision']['gate']=='block' else 0)
