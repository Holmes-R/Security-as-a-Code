"""Synthetic, offline explanation of one shared evidence record mapped to two frameworks."""
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

from appsec.compliance import REFERENCES, coverage, digest, outcome

at=datetime(2026,12,5,tzinfo=UTC)
artifact=b'example sanitized Django HSTS inspection: SECURE_HSTS_SECONDS=7200'
evidence={'id':'synthetic-evidence-1','type':'automated','control_id':'django.hsts','digest':digest(artifact),'collected_at':at.isoformat(),'expires_at':(at+timedelta(days=90)).isoformat(),'status':'approved'}
result=[]
for name,reference in [('SOC 2','CC6.1'),('ISO 27001','A.8.9')]:
    result.append({'framework':name,'edition':REFERENCES[name][1],'requirement_reference':reference,'source_url':REFERENCES[name][2],'mapping':'partial','evidence_id':evidence['id'],'technical_result':'pass','manual_judgment':'partially_satisfied','outcome':outcome('partially_satisfied',[{'status':'approved','expires_at':at+timedelta(days=90)}],at)})
body={'application':'example','evidence':evidence,'assessments':result,'coverage':coverage([{'outcome':r['outcome']} for r in result]),'certification_status':'not_determined'}
Path('runs').mkdir(exist_ok=True);Path('runs/compliance-demo.json').write_text(json.dumps(body,indent=2)+'\n')
print(json.dumps(body,indent=2))
