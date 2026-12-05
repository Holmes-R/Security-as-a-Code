"""Capability-negotiated enterprise connectors with injected transport and sanitized errors."""
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, urlparse

from .config import secret
from .core import canonical, digest

EVENTS={'policy.published','evaluation.failed','drift.detected','approval.requested','exception.expiring','evidence.expiring','remediation.verified','report.ready'}
CATALOG={
 'github':{'repository','status','issue','assignment','close'},
 'gitlab':{'repository','status'},'bitbucket':{'repository','status'},'azure-devops':{'repository','status'},
 'jira':{'issue','assignment','close'},'github-issues':{'issue','assignment','close'},'servicenow':{'issue','assignment','close'},
 'slack':{'notify'},'teams':{'notify'},'email':{'notify'},'webhook':{'notify'},
 'keycloak':{'groups'},'scim':{'groups'},
}


class ProviderError(Exception):
    def __init__(self,code,retryable=False):
        self.code,self.retryable=code,retryable
        super().__init__(code)


class Transport(Protocol):
    def request(self,method:str,path:str,body:dict|None=None,headers:dict|None=None)->dict: ...


class HTTPTransport:
    """Only operator registry URLs are accepted. Redirects never forward credentials."""
    def __init__(self,url,credential_reference):
        parsed=urlparse(url)
        if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError('operator endpoint must be credential-free HTTPS')
        self.url=url.rstrip('/');self.reference=credential_reference

    def request(self,method,path,body=None,headers=None):
        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kwargs):raise ProviderError('redirect_refused')
        token=secret(self.reference)
        if not token:raise ProviderError('credential_unavailable')
        request=urllib.request.Request(self.url+path,data=canonical(body) if body is not None else None,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json',**(headers or {})},method=method)
        try:
            with urllib.request.build_opener(NoRedirect()).open(request,timeout=15) as response:
                data=response.read(1048577)
                if len(data)>1048576:raise ProviderError('response_too_large')
                return json.loads(data) if data else {}
        except urllib.error.HTTPError as exc:
            raise ProviderError('authorization_revoked' if exc.code in (401,403) else 'provider_http_error',exc.code==429 or exc.code>=500) from None
        except (OSError,ValueError):raise ProviderError('provider_unavailable',True) from None


class MockTransport:
    """No network; persistent caller-owned dictionary enables duplicate/retry contracts."""
    def __init__(self,state=None,failure=None):self.state=state if state is not None else {};self.failure=failure;self.calls=[]
    def request(self,method,path,body=None,headers=None):
        self.calls.append((method,path,body))
        if self.failure:raise self.failure
        key=(headers or {}).get('Idempotency-Key',digest(canonical([method,path,body])))
        return self.state.setdefault(key,{'id':digest(key.encode())[:20],'status':'accepted'})


@dataclass(frozen=True)
class Connector:
    kind:str
    transport:Transport
    resource:str

    @property
    def capabilities(self):return sorted(CATALOG[self.kind])

    def execute(self,operation,payload,key):
        if operation not in CATALOG[self.kind]:raise ProviderError('capability_unavailable')
        q=quote(self.resource,safe='')
        if operation=='repository':
            path={'github':'/repos/'+self.resource,'gitlab':'/projects/'+q,'bitbucket':'/repositories/'+self.resource,'azure-devops':'/_apis/git/repositories/'+q+'?api-version=7.1'}[self.kind]
            return self.transport.request('GET',path)
        if operation=='groups':
            return self.transport.request('GET','/Groups' if self.kind=='scim' else '/groups')
        if operation=='close' and payload.get('verification')!='pass':raise ProviderError('verified_closure_required')
        # Payload fields are reconstructed; caller text, snippets, diffs and scanner matches never leave here.
        title='Security-as-Code '+payload.get('event','finding')
        reference=payload['reference']
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,160}',reference):raise ProviderError('invalid_reference')
        message=title+' ['+reference+']'
        headers={'Idempotency-Key':key}
        if operation=='notify':
            if self.kind=='slack':path='/chat.postMessage';body={'channel':self.resource,'text':message}
            elif self.kind=='teams':path='';body={'text':message}
            elif self.kind=='email':path='/messages';body={'recipient_reference':self.resource,'subject':title,'text':message}
            else:path='';body={'version':1,'event':payload['event'],'reference':reference,'delivery_id':key}
        elif operation=='status':
            sha=payload.get('commit','')
            if not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',sha):raise ProviderError('invalid_commit')
            passed=payload.get('gate')=='allow'
            if self.kind=='github':path=f'/repos/{self.resource}/statuses/{sha}';body={'state':'success' if passed else 'failure','context':'appsec','description':message}
            elif self.kind=='gitlab':path=f'/projects/{q}/statuses/{sha}';body={'state':'success' if passed else 'failed','name':'appsec'}
            elif self.kind=='bitbucket':path=f'/repositories/{self.resource}/commit/{sha}/statuses/build';body={'state':'SUCCESSFUL' if passed else 'FAILED','key':'appsec','name':'appsec','url':'https://example.invalid/appsec'}
            else:path=f'/_apis/git/repositories/{q}/commits/{sha}/statuses?api-version=7.1';body={'state':'succeeded' if passed else 'failed','description':message,'context':{'name':'appsec','genre':'security'}}
        else:
            ticket=payload.get('ticket')
            if operation!='issue' and (not ticket or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',ticket)):raise ProviderError('ticket_required')
            if self.kind in ('github','github-issues'):
                path=f'/repos/{self.resource}/issues'+('/'+ticket if ticket else '');body={'title':title,'body':message} if operation=='issue' else {'state':'closed'} if operation=='close' else {'assignees':[self.resource]}
            elif self.kind=='jira':
                path='/rest/api/3/issue'+('/'+ticket if ticket else '')
                body={'fields':{'project':{'key':self.resource},'summary':message,'issuetype':{'name':'Task'}}} if operation=='issue' else {'fields':{'assignee':{'id':self.resource}}}
                if operation=='close':raise ProviderError('jira_transition_mapping_required')
            else:path='/api/now/table/incident'+('/'+ticket if ticket else '');body={'short_description':message} if operation=='issue' else {'state':'6','close_notes':message} if operation=='close' else {'assigned_to':self.resource}
        method='POST' if operation not in ('assignment','close') else 'PATCH'
        if self.kind=='jira' and operation=='assignment':method='PUT'
        result=self.transport.request(method,path,body,headers)
        identity=result.get('id',result.get('number',result.get('ts',result.get('result',{}).get('sys_id'))))
        return {'remote_id':str(identity)[:100] if identity is not None else None,'status':'delivered'}
