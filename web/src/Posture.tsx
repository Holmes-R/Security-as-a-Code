import React,{useEffect,useState} from 'react';
type Obj=Record<string,any>;
type Props={openRun:(id:string)=>void;repo:string;manage:boolean;approve:boolean;subject:string;api:(path:string,method?:string,body?:unknown)=>Promise<any>};
export function Posture({openRun,repo,manage,approve,subject,api}:Props){
  const [environment,setEnvironment]=useState('staging'),[state,setState]=useState<Obj|null>(null),[error,setError]=useState(''),[loading,setLoading]=useState(false),[revision,setRevision]=useState(0),[config,setConfig]=useState('{"policy_id":"","integration":"local-demo","interval":3600}'),[names,setNames]=useState<string[]>([]);
  const root=`/repositories/${repo}/posture`,path=`${root}/${encodeURIComponent(environment)}`;
  useEffect(()=>{let active=true;setError('');setLoading(true);setState(null);
    api(root).then(async schedules=>{
      if(!active)return;
      const environments=schedules.map((r:Obj)=>r.environment);
      setNames(environments);
      if(environments.includes(environment)){
        const detail=await api(path);
        if(active)setState(detail);
      }
    }).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setLoading(false)});
    return()=>{active=false};
  },[repo,environment,revision]);
  async function act(url:string,body?:unknown,method='POST'){setError('');try{await api(url,method,body);setRevision(x=>x+1)}catch(e){setError(e instanceof Error?e.message:'Operation failed')}}
  return <section><h1>Security posture & remediation</h1><p>Scheduled HSTS inspection and approved pull requests. A merge alone never closes a finding.</p>
    <label>Environment<input value={environment} onChange={e=>setEnvironment(e.target.value)}/></label><p>Configured environments: {names.join(', ')||'None'}</p>
    {loading&&<p role="status">Loading posture…</p>}{error&&<p role="alert">{error} <button onClick={()=>setRevision(x=>x+1)}>Retry</button></p>}
    {!loading&&!error&&!state&&<p>No schedule for this environment.</p>}
    {manage&&<details><summary>Configure schedule</summary><p>Supply an organization policy version and an operator-registered integration name. Paths and credentials cannot be supplied here.</p><label>Schedule JSON<textarea value={config} onChange={e=>setConfig(e.target.value)} rows={5}/></label><button onClick={()=>{try{act(path,JSON.parse(config),'PUT')}catch{setError('Invalid schedule JSON')}}}>Save schedule</button></details>}
    {state&&<><p>Application: {state.application} · Repository: {state.repository} · Interval: {state.interval}s</p>{manage&&<button onClick={()=>act(path+'/evaluate')}>Evaluate due schedule</button>}<h2>Findings</h2>{!state.findings.length&&<p>No findings recorded.</p>}{state.findings.map((f:Obj)=><article key={f.id}><h3>{f.control} · {f.status}</h3><p>{f.reason}</p><p>Finding: <code>{f.id}</code></p><p>Drift: {f.drift.kind}</p>
        <button onClick={()=>openRun('scheduled-'+f.last_run)}>View finding evidence</button>
        {f.closed_by_verification&&<button onClick={()=>openRun('scheduled-'+f.closed_by_verification)}>View verification evidence</button>}{f.status==='open'&&manage&&<button onClick={()=>act(path+'/plans',{finding_id:f.id})}>Propose HSTS fix</button>}</article>)}
      <h2>Reviewable plans</h2>{!Object.keys(state.plans).length&&<p>No plans. Dynamic or ambiguous settings require manual action.</p>}{Object.values(state.plans).map((value:any)=>{const p=value as Obj;return <article key={p.digest}><h3>Plan · {p.status}</h3><p>Digest: <code>{p.digest}</code></p><p>Base commit: <code>{p.content.base_commit}</code></p><p>File: {p.content.file} · Control: {p.content.control}</p><p>Policy version: <code>{p.content.policy_version}</code></p><p>Expected outcome: {p.content.expected.decision}; minimum HSTS seconds: {p.content.expected.minimum_seconds}</p><pre aria-label="Proposed diff">{p.content.diff}</pre>{p.approval&&<p>Review: {p.approval.actor} · {p.approval.approved?'approved':'declined'} · {p.approval.at} · digest {p.approval.digest}</p>}
        {approve&&p.status==='proposed'&&p.proposed_by!==subject&&<><button onClick={()=>act(path+`/plans/${p.digest}/approve`,{digest:p.digest,approved:true})}>Approve exact plan</button><button onClick={()=>act(path+`/plans/${p.digest}/approve`,{digest:p.digest,approved:false})}>Decline plan</button></>}
        {manage&&['approved','failed'].includes(p.status)&&<button onClick={()=>act(path+`/plans/${p.digest}/publish`)}>Open or reconcile pull request</button>}
        {p.pr&&<p>Pull request: {p.pr.url.startsWith('https://github.com/')?<a href={p.pr.url} target="_blank" rel="noreferrer">{p.pr.url}</a>:p.pr.url}</p>}
        {manage&&['pr_open','verification_failed'].includes(p.status)&&<button onClick={()=>act(path+`/plans/${p.digest}/verify`,{event_id:'dashboard:'+Date.now()})}>Verify actual merged revision</button>}
        {p.verification&&<details><summary>Post-merge verification: {p.verification.decision}</summary><pre>{JSON.stringify(p.verification,null,2)}</pre></details>}
      </article>})}<h2>Audit timeline</h2><ol>{state.timeline.map((e:Obj)=><li key={e.sequence}><strong>{e.event}</strong> · {e.at}<pre>{JSON.stringify(e,null,2)}</pre></li>)}</ol>
    </>}
  </section>;
}
