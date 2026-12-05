"""All connectors exercised through an in-memory mock; no external resources or messages."""
import json

from appsec.enterprise import CATALOG, Connector, MockTransport

results=[]
for kind,capabilities in CATALOG.items():
    provider=Connector(kind,MockTransport(),'synthetic/resource')
    operation='notify' if 'notify' in capabilities else 'repository' if 'repository' in capabilities else 'groups' if 'groups' in capabilities else 'issue'
    payload={'event':'evaluation.failed','reference':'synthetic-finding'}
    first=provider.execute(operation,payload,'synthetic-event')
    assert provider.execute(operation,payload,'synthetic-event')==first
    results.append({'provider':kind,'operation':operation,'duplicate_safe_in_mock':True})
print(json.dumps({'mode':'mock','external_calls':0,'results':results},indent=2))
