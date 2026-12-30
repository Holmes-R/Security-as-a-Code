import {Developer} from './Developer';
import {CustomerPortal, PlatformPortal, Welcome} from './SaaS';
import {Cloud} from './Cloud';
import {AIAssistant} from './AIAssistant';
import {Integrations} from './Integrations';
import {Analytics} from './Analytics';
import {Compliance} from './Compliance';
import {PolicyWorkspace} from './PolicyWorkspace';
import {api} from './api';
import {Administration, Invitations, Onboarding, ServiceIdentities, ApplicationAccess} from './Administration';
import React, {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import {Posture} from './Posture';
type Obj = Record<string, any>;
function App(){
  const [identity,setIdentity]=useState<Obj|null>(null),[org,setOrg]=useState(''),[screen,setScreen]=useState('applications'),[repo,setRepo]=useState(''),[runId,setRunId]=useState('');
  const [page,setPage]=useState(0),[gate,setGate]=useState('');
  const [result,setResult]=useState<{key:string,value:any}|null>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
  const [text,setText]=useState(''),[name,setName]=useState(''),[repoName,setRepoName]=useState('');
  const key=JSON.stringify([org,repo,screen,runId,page,gate,refresh]);
  const data=result?.key===key ? result.value : null;
  function openRun(id:string){setRunId(id);setScreen('detail')}
  useEffect(()=>{if(identity)return; api('/me').then(x=>{setIdentity(x);setOrg(x.organizations[0]?.id||'')}).catch(e=>setError(e.message))},[refresh,identity]);
  const role=identity?.organizations.find((o:Obj)=>o.id===org)?.role;
  const manage=['admin','manager','organization_admin','security_engineer','platform_admin'].includes(role),approve=['admin','approver','organization_admin','security_engineer','platform_admin'].includes(role);
  useEffect(()=>{
    if(!org)return; let active=true;setBusy(true);setError('');setResult(null);
    const path=screen==='applications'?`/orgs/${org}/applications`:screen==='history'?`/repositories/${repo}/runs?limit=21&offset=${page*20}${gate?'&gate='+gate:''}`:screen==='detail'?`/repositories/${repo}/runs/${encodeURIComponent(runId)}`:`/orgs/${org}/policies`;
    const request=['posture','administration','audit','jobs','policy-workspace','compliance','analytics','integrations','cloud','developer','saas','platform'].includes(screen)?Promise.resolve(true):screen==='management'?Promise.all([api(path),repo?api(`/repositories/${repo}/exceptions`):Promise.resolve([])]):api(path);
    request.then(x=>{if(active)setResult({key,value:x})}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setBusy(false)});return()=>{active=false};
  },[key]);
  async function act(action:()=>Promise<unknown>){setError('');setNotice('');try{await action();setNotice('Saved.');setRefresh(x=>x+1)}catch(e){setError(e instanceof Error?e.message:'Invalid input.')}}
  function history(id:string){setPage(0);setGate('');setRepo(id);setScreen('history')}
  return <><header><strong>Security-as-Code</strong><a href="/oauth2/sign_out">Sign out</a></header><main>
    <label>Organization <select value={org} onChange={e=>{setText('');setNotice('');setName('');setRepoName('');setOrg(e.target.value);setRepo('');setScreen('applications')}}>{identity?.organizations.map((o:Obj)=><option key={o.id} value={o.id}>{o.name} · {o.role}</option>)}</select></label>
    <Invitations/><Onboarding/><Welcome/><nav><button onClick={()=>setScreen('applications')}>Applications</button>{repo&&<button onClick={()=>setScreen('history')}>Run history</button>}{repo&&<button onClick={()=>setScreen('posture')}>Posture & remediation</button>}<button onClick={()=>setScreen('management')}>Policies & exceptions</button><button onClick={()=>setScreen('policy-workspace')}>Policy workspace</button><button onClick={()=>setScreen('compliance')}>Compliance</button><button onClick={()=>setScreen('analytics')}>Analytics</button><button onClick={()=>setScreen('integrations')}>Integrations</button><button onClick={()=>setScreen('cloud')}>Cloud governance</button><button onClick={()=>setScreen('developer')}>Developer platform</button><button onClick={()=>setScreen('audit')}>Audit log</button>{manage&&<button onClick={()=>setScreen('jobs')}>Background jobs</button>}{['admin','organization_admin','platform_admin'].includes(role)&&<button onClick={()=>setScreen('administration')}>Administration</button>}{['admin','organization_admin','platform_admin'].includes(role)&&<button onClick={()=>setScreen('saas')}>Customer portal</button>}{role==='platform_admin'&&<button onClick={()=>setScreen('platform')}>Platform admin</button>}</nav>
    {error&&<div role="alert">{error} <a href="/oauth2/start?rd=/">Sign in</a><button onClick={()=>setRefresh(x=>x+1)}>Retry</button></div>}{notice&&<p role="status">{notice}</p>}
    {!org&&identity&&<p>No organization membership. Ask an administrator to grant access, or use the welcome panel to create a SaaS organization when enabled.</p>}{busy&&<p role="status">Loading…</p>}
    {!busy&&data&&screen==='applications'&&<><h1>Applications</h1>{!data.length&&<p>No registered applications.</p>}{data.map((a:Obj)=><article key={a.repository_id||a.id}><h2>{a.name}</h2><p>{a.repository} · {a.run_count} runs</p>{a.repository_id&&<button onClick={()=>history(a.repository_id)}>View runs for {a.name}</button>}</article>)}{manage&&<form onSubmit={e=>{e.preventDefault();act(()=>api(`/orgs/${org}/applications`,'POST',{name,repository:repoName}))}}><h2>Register application</h2><label>Name<input required value={name} onChange={e=>setName(e.target.value)}/></label><label>Repository identity<input required placeholder="owner/repo" value={repoName} onChange={e=>setRepoName(e.target.value)}/></label><button>Register</button></form>}</>}
    {!busy&&data&&screen==='history'&&<><h1>Run history</h1>
      <label>Gate filter<select value={gate} onChange={e=>{setPage(0);setGate(e.target.value)}}>
        <option value="">All decisions</option><option value="allow">Allowed</option><option value="block">Blocked</option>
      </select></label>
      {!data.length&&<p>{gate?'No runs match this gate.':'No runs uploaded. Save a CLI run and upload it when CI can reach the API.'}</p>}
      <div className="table-scroll"><table><thead><tr><th>Run</th><th>Commit</th><th>Gate</th><th>Evaluated</th></tr></thead><tbody>{data.slice(0,20).map((r:Obj)=><tr key={r.run_id}><td><button onClick={()=>openRun(r.run_id)}>{r.run_id}</button></td><td><code>{r.commit}</code></td><td>{r.gate}</td><td>{r.evaluated_at}</td></tr>)}</tbody></table></div>
      {(page>0||data.length>20)&&<nav aria-label="Run pages">
        <button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button>
        <span>Page {page+1}</span>
        <button disabled={data.length<=20} onClick={()=>setPage(page+1)}>Next</button>
      </nav>}</>}
    {!busy&&data&&screen==='detail'&&<><h1>Run {data.run_id}</h1>{data.receipt&&<section aria-label="Trusted decision receipt"><h2>Pinned policy decision</h2><p>Policy pin: <code>{data.receipt.policy_pin}</code></p><p>Evaluator: {data.receipt.evaluator}</p><p>Evidence observed: {data.receipt.evidence_observed_at}</p><pre>{JSON.stringify(data.receipt.evidence_refs,null,2)}</pre></section>}<h2>What happened?</h2><p className={data.decision.gate}>Gate: {data.decision.gate.toUpperCase()}</p><p>Repository: {data.target.repository}</p><p>Commit: <code>{data.target.commit}</code></p><p>Evaluated: {data.evaluated_at}</p>{data.decision.results.map((r:Obj)=><article key={r.control_id}><h2>{r.control_id}: {r.decision.toUpperCase()}</h2><p>{r.reason}</p><p>Control gate: {r.gate}. Exception changed gate: {String(r.exception_changed_gate)}.</p><p>Exception IDs: {r.exception_ids.join(', ')||'None'}</p><h3>Evidence</h3><p>Reference: <code>{r.evidence_ref}</code></p><pre>{JSON.stringify(data.evidence[r.control_id]??"Evidence unavailable",null,2)}</pre><h3>What next?</h3><p>{r.decision==='unknown'?'Collect a complete scan for this exact commit, then rerun evaluation.':r.decision==='fail'?'Investigate the sanitized finding locations or inspected setting, remediate, and rerun CI. Request a reviewed exception only when remediation must be deferred.':'This inspected control passed. Review its scope before drawing broader conclusions.'}</p></article>)}<details><summary>Effective policy and sources</summary><pre>{JSON.stringify(data.effective,null,2)}</pre></details><details><summary>Exception snapshot</summary><pre>{JSON.stringify(data.exceptions,null,2)}</pre></details><p>Evaluator bundle: <code>{data.bundle_version}</code></p><a href={`/api/v1/repositories/${repo}/runs/${encodeURIComponent(runId)}/export`}>Export sanitized run</a></>}
    {!busy&&data&&screen==='posture'&&<Posture openRun={openRun} repo={repo} manage={manage} approve={approve} subject={identity?.subject||''} api={api}/>}
    {!busy&&data&&screen==='management'&&<><h1>Policies & exception review</h1><p>Your role: {role}. {manage?'You may publish policy versions.':'Policy publication requires manager access.'} {approve?'You may review another user’s requests.':'Approval requires approver access.'}</p><h2>Policy versions</h2>{!data[0].length&&<p>No hosted policy versions.</p>}{data[0].map((p:Obj)=><details key={p.id}><summary>{p.id} · {p.created_at}</summary><pre>{JSON.stringify(p.policy,null,2)}</pre></details>)}
      <label>{manage?'Policy JSON or exception request JSON':'Exception request JSON'}<textarea rows={12} value={text} onChange={e=>setText(e.target.value)} placeholder="Paste a version 2 policy or exception request"/></label>
      {manage&&<button onClick={()=>act(()=>api(`/orgs/${org}/policies`,'POST',JSON.parse(text)))}>Publish policy</button>}
      {repo?<>{role!=='auditor'&&<button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions`,'POST',JSON.parse(text)))}>Request exception</button>}<h2>Exception requests</h2>{!data[1].length&&<p>No exception requests.</p>}{data[1].map((x:Obj)=><article key={x.id}><h3>{x.exception.id} · {x.status}</h3><pre>{JSON.stringify(x.exception,null,2)}</pre>{approve&&x.status==='pending'&&x.requested_by!==identity?.subject&&<><button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions/${x.id}/review`,'POST',{approve:true}))}>Approve exception</button><button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions/${x.id}/review`,'POST',{approve:false}))}>Reject exception</button></>}</article>)}</>:<p>Select a repository from Applications → View runs to manage its exceptions.</p>}
    </>}
    {org&&['administration','audit','jobs'].includes(screen)&&<Administration key={org+repo+screen} org={org} repo={repo} admin={['admin','organization_admin','platform_admin'].includes(role)} manage={manage} view={screen}/>}
    {screen==='administration'&&org&&['admin','organization_admin','platform_admin'].includes(role)&&<ApplicationAccess key={org} org={org}/>}
    {screen==='administration'&&repo&&manage&&<ServiceIdentities key={repo} repo={repo}/>}
    {org&&screen==='policy-workspace'&&<PolicyWorkspace key={org} org={org} repo={repo} subject={identity?.subject||''} manage={manage} approve={approve} canAuthor={role!=='auditor'}/>}
    {org&&screen==='compliance'&&<Compliance org={org} repo={repo} manage={manage} approve={approve}/>}
    {org&&screen==='analytics'&&<Analytics key={org} org={org}/>}
    {org&&screen==='developer'&&<Developer key={org} org={org} manage={manage} approve={approve} canRequest={role!=='auditor'}/>}
    {org&&screen==='cloud'&&<Cloud key={org} org={org} manage={manage} approve={approve} canRequest={role!=='auditor'}/>}
    {org&&screen==='integrations'&&<Integrations key={org} org={org} manage={manage}/>}
    {org&&screen==='saas'&&<CustomerPortal key={org} org={org} admin={['admin','organization_admin','platform_admin'].includes(role)}/>}
    {screen==='platform'&&<PlatformPortal key={org} org={org}/>}
    {org&&['policy-workspace','detail','compliance','analytics'].includes(screen)&&<AIAssistant key={org} org={org} repo={repo} runId={runId} screen={screen}/>}
  </main></>
}
createRoot(document.getElementById('root')!).render(<App/>);
