import React, {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import './style.css';
import {Posture} from './Posture';
type Obj = Record<string, any>;
async function api(path:string, method='GET', body?:unknown) {
  const response = await fetch('/api/v1'+path,{method,headers:{'Content-Type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
  if(!response.ok) throw new Error(response.status===401?'Sign in required.':response.status===403?'You are not authorized for this action.':`Request failed (${response.status}).`);
  return response.json();
}
function App(){
  const [identity,setIdentity]=useState<Obj|null>(null),[org,setOrg]=useState(''),[screen,setScreen]=useState('applications'),[repo,setRepo]=useState(''),[runId,setRunId]=useState('');
  const [data,setData]=useState<any>(null),[error,setError]=useState(''),[busy,setBusy]=useState(false),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
  const [text,setText]=useState(''),[name,setName]=useState(''),[repoName,setRepoName]=useState('');
  useEffect(()=>{api('/me').then(x=>{setIdentity(x);setOrg(x.organizations[0]?.id||'')}).catch(e=>setError(e.message))},[]);
  const role=identity?.organizations.find((o:Obj)=>o.id===org)?.role;
  const manage=['admin','manager'].includes(role),approve=['admin','approver'].includes(role);
  useEffect(()=>{
    if(!org)return; let active=true;setBusy(true);setError('');setData(null);
    const path=screen==='applications'?`/orgs/${org}/applications`:screen==='history'?`/repositories/${repo}/runs`:screen==='detail'?`/repositories/${repo}/runs/${encodeURIComponent(runId)}`:screen==='posture'?`/repositories/${repo}/posture`:`/orgs/${org}/policies`;
    const request=screen==='management'?Promise.all([api(path),repo?api(`/repositories/${repo}/exceptions`):Promise.resolve([])]):api(path);
    request.then(x=>{if(active)setData(x)}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setBusy(false)});return()=>{active=false};
  },[org,repo,runId,screen,refresh]);
  async function act(action:()=>Promise<unknown>){setError('');setNotice('');try{await action();setNotice('Saved.');setRefresh(x=>x+1)}catch(e){setError(e instanceof Error?e.message:'Invalid input.')}}
  function history(id:string){setRepo(id);setScreen('history')}
  return <><header><strong>Security-as-Code</strong><a href="/oauth2/sign_out">Sign out</a></header><main>
    <label>Organization <select value={org} onChange={e=>{setOrg(e.target.value);setRepo('');setScreen('applications')}}>{identity?.organizations.map((o:Obj)=><option key={o.id} value={o.id}>{o.name} · {o.role}</option>)}</select></label>
    <nav><button onClick={()=>setScreen('applications')}>Applications</button>{repo&&<button onClick={()=>setScreen('history')}>Run history</button>}{repo&&<button onClick={()=>setScreen('posture')}>Posture & remediation</button>}<button onClick={()=>setScreen('management')}>Policies & exceptions</button></nav>
    {error&&<div role="alert">{error} <a href="/oauth2/start?rd=/">Sign in</a><button onClick={()=>setRefresh(x=>x+1)}>Retry</button></div>}{notice&&<p role="status">{notice}</p>}
    {!org&&identity&&<p>No organization membership. Ask an administrator to grant access.</p>}{busy&&<p role="status">Loading…</p>}
    {!busy&&data&&screen==='applications'&&<><h1>Applications</h1>{!data.length&&<p>No registered applications.</p>}{data.map((a:Obj)=><article key={a.id}><h2>{a.name}</h2><p>{a.repository}</p>{a.repository_id&&<button onClick={()=>history(a.repository_id)}>View runs for {a.name}</button>}</article>)}{manage&&<form onSubmit={e=>{e.preventDefault();act(()=>api(`/orgs/${org}/applications`,'POST',{name,repository:repoName}))}}><h2>Register application</h2><label>Name<input required value={name} onChange={e=>setName(e.target.value)}/></label><label>Repository identity<input required placeholder="owner/repo" value={repoName} onChange={e=>setRepoName(e.target.value)}/></label><button>Register</button></form>}</>}
    {!busy&&data&&screen==='history'&&<><h1>Run history</h1>{!data.length&&<p>No runs uploaded. Save a CLI run and upload it when CI can reach the API.</p>}<table><thead><tr><th>Run</th><th>Commit</th><th>Gate</th><th>Evaluated</th></tr></thead><tbody>{data.map((r:Obj)=><tr key={r.run_id}><td><button onClick={()=>{setRunId(r.run_id);setScreen('detail')}}>{r.run_id}</button></td><td><code>{r.commit}</code></td><td>{r.gate}</td><td>{r.evaluated_at}</td></tr>)}</tbody></table></>}
    {!busy&&data&&screen==='detail'&&<><h1>Run {data.run_id}</h1><h2>What happened?</h2><p className={data.decision.gate}>Gate: {data.decision.gate.toUpperCase()}</p><p>Repository: {data.target.repository}</p><p>Commit: <code>{data.target.commit}</code></p><p>Evaluated: {data.evaluated_at}</p>{data.decision.results.map((r:Obj)=><article key={r.control_id}><h2>{r.control_id}: {r.decision.toUpperCase()}</h2><p>{r.reason}</p><p>Control gate: {r.gate}. Exception changed gate: {String(r.exception_changed_gate)}.</p><p>Exception IDs: {r.exception_ids.join(', ')||'None'}</p><h3>Evidence</h3><p>Reference: <code>{r.evidence_ref}</code></p><pre>{JSON.stringify(data.evidence[r.control_id],null,2)}</pre><h3>What next?</h3><p>{r.decision==='unknown'?'Collect a complete scan for this exact commit, then rerun evaluation.':r.decision==='fail'?'Investigate the sanitized finding locations or inspected setting, remediate, and rerun CI. Request a reviewed exception only when remediation must be deferred.':'This inspected control passed. Review its scope before drawing broader conclusions.'}</p></article>)}<details><summary>Effective policy and sources</summary><pre>{JSON.stringify(data.effective,null,2)}</pre></details><details><summary>Exception snapshot</summary><pre>{JSON.stringify(data.exceptions,null,2)}</pre></details><p>Evaluator bundle: <code>{data.bundle_version}</code></p><a href={`/api/v1/repositories/${repo}/runs/${encodeURIComponent(runId)}/export`}>Export sanitized run</a></>}
    {!busy&&data&&screen==='posture'&&<Posture repo={repo} manage={manage} approve={approve} subject={identity?.subject||''} api={api}/>}
    {!busy&&data&&screen==='management'&&<><h1>Policies & exception review</h1><p>Your role: {role}. {manage?'You may publish policy versions.':'Policy publication requires manager access.'} {approve?'You may review another user’s requests.':'Approval requires approver access.'}</p><h2>Policy versions</h2>{!data[0].length&&<p>No hosted policy versions.</p>}{data[0].map((p:Obj)=><details key={p.id}><summary>{p.id} · {p.created_at}</summary><pre>{JSON.stringify(p.policy,null,2)}</pre></details>)}
      <label>{manage?'Policy JSON or exception request JSON':'Exception request JSON'}<textarea rows={12} value={text} onChange={e=>setText(e.target.value)} placeholder="Paste a version 2 policy or exception request"/></label>
      {manage&&<button onClick={()=>act(()=>api(`/orgs/${org}/policies`,'POST',JSON.parse(text)))}>Publish policy</button>}
      {repo?<><button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions`,'POST',JSON.parse(text)))}>Request exception</button><h2>Exception requests</h2>{!data[1].length&&<p>No exception requests.</p>}{data[1].map((x:Obj)=><article key={x.id}><h3>{x.exception.id} · {x.status}</h3><pre>{JSON.stringify(x.exception,null,2)}</pre>{approve&&x.status==='pending'&&x.requested_by!==identity?.subject&&<><button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions/${x.id}/review`,'POST',{approve:true}))}>Approve exception</button><button onClick={()=>act(()=>api(`/repositories/${repo}/exceptions/${x.id}/review`,'POST',{approve:false}))}>Reject exception</button></>}</article>)}</>:<p>Select a repository from Applications → View runs to manage its exceptions.</p>}
    </>}
  </main></>
}
createRoot(document.getElementById('root')!).render(<App/>);
