"""Upload a saved v2 run later, without changing local evaluation behavior."""
import json
import os
from pathlib import Path
import sys
import urllib.request
import urllib.error

payload=Path(sys.argv[1]).read_bytes()
url=os.environ['APPSEC_API_URL'].rstrip('/')+'/api/v1/ci/runs'
request=urllib.request.Request(url,data=payload,headers={'Content-Type':'application/json','Authorization':'Bearer '+os.environ['APPSEC_CI_TOKEN']},method='POST')
try:
    with urllib.request.urlopen(request,timeout=30) as response:
        result=json.load(response)
        print(json.dumps({'uploaded':True,'run_id':result['run_id'],'gate':result['gate']}))
except urllib.error.HTTPError as exc:
    print(json.dumps({'uploaded':False,'status':exc.code}),file=sys.stderr);sys.exit(2)
except (OSError,ValueError,KeyError):
    print('{"uploaded":false,"error":"upload unavailable; retain the saved run and retry later"}',file=sys.stderr);sys.exit(2)
