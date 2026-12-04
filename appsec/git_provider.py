"""Narrow repository integration. Local provider and GitHub share the same contract."""
import base64
import fcntl
import json
import os
import re
import subprocess
import tempfile
import urllib.error
import urllib.request
from contextlib import contextmanager
from pathlib import Path

from .config import current_settings, secret
from .core import InputError, digest
from .telemetry import outbound_headers


def sha(value):
    if type(value) is not str or not re.fullmatch(r'[0-9a-f]{40}|[0-9a-f]{64}',value):raise InputError('provider: invalid commit SHA')
    return value


class LocalGit:
    """Disposable local Git provider; does not execute hooks, checkout filters or source."""
    def __init__(self,path,branch='main'):
        self.path=Path(path).resolve();self.branch=branch
        if not re.fullmatch(r'[A-Za-z0-9_-]+',branch):raise InputError('integration.branch: unsupported')
        self.meta=Path(self.git('rev-parse','--absolute-git-dir').decode().strip())/'appsec-provider'
        self.meta.mkdir(exist_ok=True)

    def git(self,*args,data=None,env=None):
        p=subprocess.run(['git','-c','core.hooksPath=/dev/null','-C',str(self.path),*args],input=data,check=False,capture_output=True,timeout=30,env=env)
        if p.returncode:raise InputError('local provider operation failed; output suppressed')
        return p.stdout

    def head(self):return sha(self.git('rev-parse','refs/heads/'+self.branch).decode().strip())

    def read(self,revision,path):
        sha(revision)
        mode=self.git('ls-tree',revision,'--',path).split(b' ',1)[0]
        if mode not in (b'100644',b'100755'):raise InputError('provider: regular committed settings file required')
        return self.git('show',revision+':'+path).decode()

    def commit_file(self,base,path,content,message='AppSec HSTS remediation'):
        sha(base)
        # Index lives outside the candidate checkout and no working tree is changed.
        with tempfile.TemporaryDirectory() as tmp:
            env=dict(os.environ,GIT_INDEX_FILE=tmp+'/index',GIT_AUTHOR_NAME='AppSec',GIT_AUTHOR_EMAIL='appsec@example.invalid',GIT_COMMITTER_NAME='AppSec',GIT_COMMITTER_EMAIL='appsec@example.invalid')
            self.git('read-tree',base,env=env)
            mode=self.git('ls-tree',base,'--',path).split(b' ',1)[0].decode()
            if mode not in ('100644','100755'):raise InputError('provider: regular file required')
            oid=self.git('hash-object','-w','--stdin',data=content.encode()).decode().strip()
            self.git('update-index','--add','--cacheinfo',mode,oid,path,env=env)
            tree=self.git('write-tree',env=env).decode().strip()
            return self.git('commit-tree',tree,'-p',base,data=(message+'\n').encode(),env=env).decode().strip()

    @contextmanager
    def lock(self):
        with (self.meta/'lock').open('a') as f:
            fcntl.flock(f,fcntl.LOCK_EX);yield

    def open_pr(self,plan,updated):
        pid=plan['digest'];c=plan['content'];file=self.meta/(pid+'.json')
        with self.lock():
            if file.exists():return json.loads(file.read_text())['ref']
            branch='refs/heads/appsec/'+pid
            existing=self.git('for-each-ref','--format=%(objectname)',branch).decode().strip()
            if existing:
                expected=self.commit_file(c['base_commit'],c['file'],updated)
                if self.git('rev-parse',existing+'^{tree}')!=self.git('rev-parse',expected+'^{tree}'):raise InputError('provider branch contains unapproved changes')
                if digest(self.read(existing,c['file']).encode())!=c['after_sha256']:raise InputError('provider branch conflict')
                head=existing
            else:
                if self.head()!=c['base_commit']:raise InputError('provider base changed')
                head=self.commit_file(c['base_commit'],c['file'],updated)
                self.git('update-ref','--stdin',data=f'verify refs/heads/{self.branch} {c["base_commit"]}\ncreate {branch} {head}\n'.encode())
            ref={'id':pid,'url':'local-pr:'+pid,'head':head}
            self.save(file,{'ref':ref,'base':c['base_commit'],'merged':None})
            return ref

    def save(self,file,data):
        temp=file.with_suffix('.tmp');temp.write_text(json.dumps(data));temp.replace(file)

    def merge(self,pr,override=None):
        """Operator/test action only. Never called by the remediation workflow."""
        with self.lock():
            file=self.meta/(pr['id']+'.json');data=json.loads(file.read_text())
            if data['merged']:return data['merged']
            if self.head()!=data['base']:raise InputError('local PR base changed')
            revision=override or data['ref']['head']
            self.git('update-ref','refs/heads/'+self.branch,sha(revision),data['base'])
            data['merged']=revision;self.save(file,data);return revision

    def merged(self,pr):return json.loads((self.meta/(pr['id']+'.json')).read_text())['merged']


class GitHub:
    """Single-repository GitHub REST integration; token loaded only from a secret environment variable."""
    def __init__(self,repository,token_env,branch='main'):
        if not re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+',repository) or not re.fullmatch(r'[A-Za-z0-9_-]+',branch):raise InputError('integration: unsupported repository or branch')
        self.repository=repository;self.branch=branch;self.token_env=token_env

    def request(self,method,path,body=None,missing=False):
        url='https://api.github.com/repos/'+self.repository+path
        token=secret(self.token_env)
        req=urllib.request.Request(url,method=method,data=json.dumps(body).encode() if body is not None else None,headers={**outbound_headers(),'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','Content-Type':'application/json','X-GitHub-Api-Version':'2022-11-28'})
        try:
            with urllib.request.urlopen(req,timeout=30) as r:return json.load(r)
        except urllib.error.HTTPError as exc:
            if missing and exc.code==404:return None
            raise InputError('GitHub operation failed; output suppressed') from None
        except (OSError,ValueError):raise InputError('GitHub unavailable; output suppressed') from None

    def head(self):return sha(self.request('GET','/git/ref/heads/'+self.branch)['object']['sha'])

    def read(self,revision,path):
        commit=self.request('GET','/git/commits/'+sha(revision))
        tree=self.request('GET','/git/trees/'+commit['tree']['sha']+'?recursive=1')
        if tree.get('truncated'):raise InputError('provider tree truncated')
        entry=next((e for e in tree['tree'] if e['path']==path),None)
        if not entry or entry['mode'] not in ('100644','100755'):raise InputError('provider: regular committed file required')
        blob=self.request('GET','/git/blobs/'+entry['sha'])
        if blob.get('encoding')!='base64' or blob.get('size',0)>1_000_000:raise InputError('provider file unsupported')
        return base64.b64decode(blob['content']).decode()

    def open_pr(self,plan,updated):
        c=plan['content'];branch='appsec/'+plan['digest'];owner=self.repository.split('/')[0]
        # Reconcile external writes before retrying. Search all states, including closed/merged.
        existing=self.request('GET','/pulls?state=all&head='+owner+':'+branch+'&base='+self.branch)
        if existing:
            pr=existing[0]
            self.check_change(c,pr['head']['sha'])
            return {'id':pr['number'],'url':pr['html_url'],'head':pr['head']['sha']}
        ref=self.request('GET','/git/ref/heads/'+branch,missing=True)
        if ref:
            head=ref['object']['sha']
            self.check_change(c,head)
        else:
            if self.head()!=c['base_commit']:raise InputError('provider base changed')
            base=self.request('GET','/git/commits/'+c['base_commit'])
            # Preserve original executable mode while changing exactly one blob.
            tree=self.request('GET','/git/trees/'+base['tree']['sha']+'?recursive=1')
            if tree.get('truncated'):raise InputError('provider tree truncated')
            entry=next((e for e in tree['tree'] if e['path']==c['file']),None)
            if not entry or entry['mode'] not in ('100644','100755'):raise InputError('provider: regular file required')
            blob=self.request('POST','/git/blobs',{'content':updated,'encoding':'utf-8'})
            newtree=self.request('POST','/git/trees',{'base_tree':base['tree']['sha'],'tree':[{'path':c['file'],'mode':entry['mode'],'type':'blob','sha':blob['sha']}]})
            commit=self.request('POST','/git/commits',{'message':'AppSec: satisfy static Django HSTS requirement','tree':newtree['sha'],'parents':[c['base_commit']]})
            head=commit['sha']
            if self.head()!=c['base_commit']:raise InputError('provider base changed before branch write')
            self.request('POST','/git/refs',{'ref':'refs/heads/'+branch,'sha':head})
        if self.head()!=c['base_commit']:raise InputError('provider base changed before PR write')
        pr=self.request('POST','/pulls',{'title':'AppSec: Django HSTS configuration','head':branch,'base':self.branch,'body':'Approved plan '+plan['digest']+'; finding '+c['finding']+'. Review static-setting scope and verify after merge.'})
        return {'id':pr['number'],'url':pr['html_url'],'head':head}

    def check_change(self,content,head):
        comparison=self.request('GET','/compare/'+content['base_commit']+'...'+sha(head))
        files=comparison.get('files',[])
        if comparison.get('merge_base_commit',{}).get('sha')!=content['base_commit'] or len(files)!=1 or files[0].get('filename')!=content['file'] or files[0].get('status')!='modified':raise InputError('provider branch contains unapproved changes')
        if digest(self.read(head,content['file']).encode())!=content['after_sha256']:raise InputError('provider branch conflict')

    def merged(self,pr):
        actual=self.request('GET','/pulls/'+str(pr['id']))
        return sha(actual['merge_commit_sha']) if actual.get('merged') else None


def configured(name,repository):
    registry=json.loads(Path(current_settings().integrations_file).read_text())
    spec=registry[name]
    if spec['repository']!=repository:raise InputError('integration repository mismatch')
    if spec['provider']=='local':
        if current_settings().environment in ('staging','production'):raise InputError('local provider disabled outside development')
        provider=LocalGit(spec['path'],spec.get('branch','main'))
    elif spec['provider']=='github':provider=GitHub(repository,spec['token_env'],spec.get('branch','main'))
    else:raise InputError('integration provider unsupported')
    provider.configuration_digest=digest(json.dumps(spec,sort_keys=True).encode())
    return provider
