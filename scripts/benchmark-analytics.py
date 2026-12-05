"""Generated computation benchmark. Does not claim database or network latency."""
import json
import statistics
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from appsec.analytics import summarize
from appsec.analytics_api import export

start=datetime(2026,1,1,tzinfo=UTC)
apps=[{'id':str(i),'assigned':i%2==0} for i in range(3000)]
runs=[{'id':str(i),'application_id':str(i%3000),'at':(start+timedelta(hours=i%720)).isoformat(),'results':[{'control_id':'django.hsts','decision':['pass','fail','unknown'][i%3],'evidence_ref':'synthetic' if i%3!=2 else 'unavailable'}]} for i in range(30000)]
times=[]
for _ in range(5):
    at=time.perf_counter();result=summarize(apps,runs,start,start+timedelta(days=30));times.append((time.perf_counter()-at)*1000)
assert result['metrics']['control_pass_rate']['numerator']==10000
assert result['metrics']['policy_adoption_rate']['value']==.5
at=time.perf_counter();report=export(result,'csv');elapsed=(time.perf_counter()-at)*1000
out={'applications':3000,'evaluations':30000,'compute_median_ms':statistics.median(times),'compute_max_ms':max(times),'csv_ms':elapsed,'csv_bytes':len(report.body),'database_latency':'not measured','http_dashboard_latency':'not measured'}
Path('runs').mkdir(exist_ok=True);Path('runs/analytics-performance.json').write_text(json.dumps(out,indent=2)+'\n');print(json.dumps(out,indent=2))
