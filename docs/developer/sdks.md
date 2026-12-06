# SDKs

Python requires 3.11+. TypeScript targets ESM Node.js 18+ and browsers with fetch, AbortController and readable streams. Neither SDK adds runtime dependencies. They use JSON APIs, finite request timeouts, response-size bounds, redirect refusal, structured exceptions and conservative retries.

Build locally:
~~~bash
bash scripts/check-developer.sh
~~~

Install the built Python wheel:
~~~bash
.venv/bin/python -m pip install --no-deps dist/packages/appsec_sdk-0.1.0-py3-none-any.whl
~~~

Install the npm tarball in an example project:
~~~bash
npm install /ABSOLUTE/PATH/dist/packages/appsec-sdk-0.1.0.tgz
~~~

Python:
~~~python
from appsec_sdk import Client, APIError
client = Client("http://localhost:4180", token, timeout=15, retries=2)
for organization in client.organizations()["items"]:
    for app in client.iter_applications(organization["id"]):
        print(app["id"], app["name"])
draft = client.create_policy_draft(org, source_yaml, key="draft-request-001")
~~~

TypeScript:
~~~typescript
import {Client, APIError} from '@appsec/sdk';
const client = new Client('http://localhost:4180', {token, timeoutMs:15000, retries:2});
for await (const app of client.iterApplications(org)) console.log(app.id, app.name);
const draft = await client.createPolicyDraft(org, sourceYaml, 'draft-request-001');
~~~

Matching operations cover organizations, applications, policies/policy versions, sanitized run evidence submission, evaluations, exception requests/history, compliance frameworks, saved reports and exact-digest remediation reviews. submit_evidence / submitEvidence uses a repository service credential; create a separate client from the user client. Review methods do not publish a pull request or close a finding.

Application and policy-version metadata have explicit Python TypedDict/TypeScript interfaces. Legacy extensible run/evidence/report bodies remain typed JSON records rather than pretending every nested historical version has one fixed structure. TypeScript additionally exports generated OpenAPI component types. Python ships py.typed; Python static type checking beyond annotations/compilation is not configured in this repository.

Generic iter_pages (Python client module) and iterPages (TypeScript) consume facade page functions, reject nonadvancing offsets, and propagate authorization errors. Exceptions/evaluations/frameworks/reports use their existing list contracts; the application iterator is the first dedicated resource iterator.

Examples: examples/sdk/read.py and read.mjs. Read-only verification against an already-running local stack:
~~~bash
export APPSEC_SDK_TOKEN='LOCAL_OIDC_ACCESS_TOKEN'
PYTHONPATH=sdk/python .venv/bin/python scripts/sdk-hosted-smoke.py
~~~
The script refuses non-localhost hosts, performs no writes and prints counts only. The token is not logged. A synthetic handler-contract test is not a substitute for this full hosted test.

SDK retry delays are bounded exponential backoff; numeric Retry-After is capped at 30 seconds. There is no automatic token refresh, background retry queue or cross-origin browser CORS configuration. Supply refreshed credentials from the host application's identity integration.
