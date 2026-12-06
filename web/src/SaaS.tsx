import React, {useCallback, useEffect, useState} from 'react';
import {api, idempotencyKey} from './api';

type Obj = Record<string, any>;
const plans = ['community', 'professional', 'business', 'enterprise'];
const sections = ['applications', 'memberships', 'policies', 'runs', 'evidence', 'assessments', 'audit', 'usage'];

function ErrorBox({error, retry}:{error:string; retry:()=>void}){
  return <div role="alert">{error} <button onClick={retry}>Retry</button></div>
}

export function Welcome(){
  const [open,setOpen]=useState(false),[name,setName]=useState(''),[workspace,setWorkspace]=useState('default'),[plan,setPlan]=useState('professional');
  const [status,setStatus]=useState(''),[error,setError]=useState(''),[busy,setBusy]=useState(false);
  const [enabled,setEnabled]=useState<boolean|null>(null);
  useEffect(()=>{api('/saas/plans').then(x=>setEnabled(Boolean(x.enabled))).catch(()=>setEnabled(false))},[]);
  if(enabled===false) return null;
  async function submit(e:React.FormEvent){
    e.preventDefault();setBusy(true);setError('');setStatus('');
    try{
      const result=await api('/saas/signup','POST',{name,workspace,plan},{'Idempotency-Key':idempotencyKey()});
      setStatus(result.duplicate?'This organization already exists for your account.':'Organization created. Reload to open its workspace.');
      setTimeout(()=>window.location.reload(),900);
    }catch(err){setError(err instanceof Error?err.message:'Signup failed.')}
    finally{setBusy(false)}
  }
  return <section aria-label="Create a SaaS organization">
    <h2>Start a workspace</h2>
    <p>Create an isolated organization with a trial or community plan. You become its organization administrator. Billing is sandbox-only in this environment.</p>
    {!open?<button onClick={()=>setOpen(true)}>Create an organization</button>:
    <form onSubmit={submit}>
      {error&&<p role="alert">{error}</p>}{status&&<p role="status">{status}</p>}
      <label>Organization name<input required pattern="[A-Za-z0-9_. -]+" value={name} onChange={e=>setName(e.target.value)}/></label>
      <label>Workspace name<input required pattern="[A-Za-z0-9_.-]+" value={workspace} onChange={e=>setWorkspace(e.target.value)}/></label>
      <label>Plan<select value={plan} onChange={e=>setPlan(e.target.value)}>{plans.map(p=><option key={p}>{p}</option>)}</select></label>
      <button disabled={busy}>{busy?'Creating…':'Create organization'}</button>
    </form>}
  </section>
}

export function CustomerPortal({org, admin}:{org:string; admin:boolean}){
  const [tab,setTab]=useState('overview');
  const [profile,setProfile]=useState<Obj|null>(null),[usage,setUsage]=useState<Obj|null>(null),[invoices,setInvoices]=useState<Obj[]>([]);
  const [cases,setCases]=useState<Obj[]>([]),[catalog,setCatalog]=useState<Obj[]>([]);
  const [history,setHistory]=useState<Obj[]>([]),[historyOffset,setHistoryOffset]=useState(0),[historyNext,setHistoryNext]=useState<number|null>(null);
  const [error,setError]=useState(''),[busy,setBusy]=useState(true),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
  const [display,setDisplay]=useState(''),[retention,setRetention]=useState(30),[contact,setContact]=useState('');
  const [targetPlan,setTargetPlan]=useState('community'),[cancel,setCancel]=useState(false);
  const [message,setMessage]=useState(''),[category,setCategory]=useState('support');
  const [section,setSection]=useState('applications'),[exportRows,setExportRows]=useState<Obj[]|null>(null),[exportNext,setExportNext]=useState<number|null>(null);
  const load=useCallback(()=>{
    let active=true;setBusy(true);setError('');
    Promise.all([
      api(`/saas/orgs/${org}`),api(`/saas/orgs/${org}/usage`),api(`/saas/orgs/${org}/invoices?offset=0`),
      api(`/saas/orgs/${org}/support?offset=0`),api('/saas/catalog'),
      api(`/saas/orgs/${org}/usage/history?offset=${historyOffset}`),
    ]).then(([p,u,i,s,c,h])=>{
      if(!active)return;setProfile(p);setUsage(u);setInvoices(i.items);setCases(s.items);setCatalog(c);
      setHistory(h.items);setHistoryNext(h.next_offset);setDisplay(p.name);setRetention(p.retention_days);setContact(p.settings?.support_contact||'');
    }).catch(err=>{if(active)setError(err.message)}).finally(()=>{if(active)setBusy(false)});
    return()=>{active=false};
  },[org,historyOffset,refresh]);
  useEffect(()=>{if(admin)return load()},[load,admin]);
  async function act(fn:()=>Promise<unknown>, success='Saved.'){
    setError('');setNotice('');try{await fn();setNotice(success);setRefresh(x=>x+1)}catch(err){setError(err instanceof Error?err.message:'Request failed.')}
  }
  if(!admin) return <section><h1>Customer administration</h1><p role="alert">Organization administrator access is required.</p></section>;
  if(busy) return <section><h1>Customer administration</h1><p role="status">Loading…</p></section>;
  if(error) return <section><h1>Customer administration</h1><ErrorBox error={error} retry={()=>setRefresh(x=>x+1)}/></section>;
  if(!profile) return <section><h1>Customer administration</h1><p>This organization is not provisioned for SaaS. Ask a platform administrator to enroll it.</p></section>;
  const counters:Obj = usage?.counters||{};
  return <section>
    <h1>Customer administration</h1>
    {notice&&<p role="status">{notice}</p>}{error&&<p role="alert">{error}</p>}
    <nav aria-label="Customer administration sections">
      {['overview','usage','billing','settings','support','export'].map(t=><button key={t} aria-pressed={tab===t} onClick={()=>setTab(t)}>{t[0].toUpperCase()+t.slice(1)}</button>)}
    </nav>
    {tab==='overview'&&<>
      <h2>{profile.name}</h2>
      <p>Plan: <strong>{profile.plan}</strong> (revision {profile.plan_revision}) · Lifecycle: {profile.lifecycle} · Payment: {profile.payment_status}{profile.trial_end?` · Trial ends ${profile.trial_end}`:''}</p>
      {profile.closure_requested_at&&<p role="status">Closure requested {profile.closure_requested_at}. Export your data before the platform completes closure.</p>}
      <h3>Onboarding</h3>
      <ol>
        <li>{profile.onboarding.application_registered?'✅':'⬜'} Register the first application</li>
        <li>{profile.onboarding.policy_created?'✅':'⬜'} Create the first policy draft</li>
        <li>{profile.onboarding.evaluation_submitted?'✅':'⬜'} Submit the first evaluation</li>
      </ol>
      <h3>Entitlements</h3>
      <div className="table-scroll"><table><thead><tr><th>Entitlement</th><th>Limit</th></tr></thead><tbody>
        {Object.entries(profile.entitlements).map(([k,v])=><tr key={k}><td>{k}</td><td>{String(v)}</td></tr>)}
      </tbody></table></div>
      <h3>Workspaces</h3>
      {!profile.workspaces.length?<p>No workspaces.</p>:<ul>{profile.workspaces.map((w:Obj)=><li key={w.id}>{w.name}</li>)}</ul>}
      <WorkspaceForm org={org} act={act}/>
    </>}
    {tab==='usage'&&<>
      <h2>Usage · {usage?.period}</h2>
      <p>Period definition: {usage?.period_definition}. Notifications fire at 80% of a quota.</p>
      {usage?.notifications?.length?<p role="status">Near quota: {usage.notifications.map((n:Obj)=>n.metric).join(', ')}</p>:null}
      <div className="table-scroll"><table><thead><tr><th>Counter</th><th>Used</th><th>Limit</th></tr></thead><tbody>
        {Object.entries(counters).map(([k,v])=><tr key={k}><td>{k}</td><td>{String(v)}</td><td>{String(profile.entitlements[k])}</td></tr>)}
        {Object.entries(usage?.current_gauges||{}).map(([k,v])=><tr key={k}><td>{k} (current)</td><td>{String(v)}</td><td>{String(profile.entitlements[k])}</td></tr>)}
      </tbody></table></div>
      <h3>Usage history</h3>
      {!history.length?<p>No usage events recorded.</p>:<div className="table-scroll"><table><thead><tr><th>Metric</th><th>Amount</th><th>Period</th><th>At</th></tr></thead><tbody>
        {history.map((h:Obj,i:number)=><tr key={`${h.metric}-${h.event_key}-${i}`}><td>{h.metric}</td><td>{h.amount}</td><td>{h.period}</td><td>{h.at}</td></tr>)}
      </tbody></table></div>}
      <nav aria-label="Usage history pages"><button disabled={historyOffset===0} onClick={()=>setHistoryOffset(Math.max(0,historyOffset-100))}>Previous</button><button disabled={historyNext===null} onClick={()=>setHistoryOffset(historyNext!)}>Next</button></nav>
    </>}
    {tab==='billing'&&<>
      <h2>Subscription</h2>
      <p>Billing is sandbox-only. No real payment is processed. Changing a plan updates entitlements transactionally after the mock provider accepts the idempotent command.</p>
      <label>Plan<select value={targetPlan} onChange={e=>setTargetPlan(e.target.value)}>{plans.map(p=><option key={p}>{p}</option>)}</select></label>
      <label><input type="checkbox" checked={cancel} onChange={e=>setCancel(e.target.checked)}/> Cancel subscription</label>
      <button onClick={()=>act(()=>api(`/saas/orgs/${org}/subscription`,'POST',{plan:targetPlan,cancel},{'Idempotency-Key':idempotencyKey()}),'Subscription updated; refresh to see entitlements.')}>Apply subscription change</button>
      <h3>Invoices</h3>
      {!invoices.length?<p>No sandbox invoices yet.</p>:<div className="table-scroll"><table><thead><tr><th>Invoice</th><th>Status</th><th>Amount</th><th>Updated</th></tr></thead><tbody>
        {invoices.map(i=><tr key={i.id}><td>{i.id}</td><td>{i.status}</td><td>{i.amount_minor} {i.currency}</td><td>{i.at}</td></tr>)}
      </tbody></table></div>}
      <h3>Plan catalog</h3>
      <div className="table-scroll"><table><thead><tr><th>Plan</th><th>Revision</th><th>Trial days</th></tr></thead><tbody>
        {catalog.map(p=><tr key={`${p.key}-${p.revision}`}><td>{p.title}</td><td>{p.revision}</td><td>{p.trial_days}</td></tr>)}
      </tbody></table></div>
    </>}
    {tab==='settings'&&<>
      <h2>Organization settings</h2>
      <form onSubmit={e=>{e.preventDefault();act(()=>api(`/saas/orgs/${org}/settings`,'PUT',{display_name:display,retention_days:Number(retention),support_contact:contact}))}}>
        <label>Display name<input required value={display} onChange={e=>setDisplay(e.target.value)}/></label>
        <label>Retention (days, max {profile.entitlements.retention_days})<input type="number" min={1} max={profile.entitlements.retention_days} value={retention} onChange={e=>setRetention(Number(e.target.value))}/></label>
        <label>Support contact<input value={contact} onChange={e=>setContact(e.target.value)}/></label>
        <button>Save settings</button>
      </form>
      <h3>Data retention note</h3>
      <p>Retention applies to future evidence submissions. Existing immutable records require operator retention processing.</p>
      <h3>Account closure</h3>
      <p>Requesting closure makes the tenant read-only. A platform administrator completes closure after retention and legal review; no data is deleted immediately.</p>
      <button onClick={()=>act(()=>api(`/saas/orgs/${org}/closure`,'POST'),'Closure requested.')}>Request account closure</button>
    </>}
    {tab==='support'&&<>
      <h2>Support</h2>
      <form onSubmit={e=>{e.preventDefault();act(()=>api(`/saas/orgs/${org}/support`,'POST',{category,message}),'Support case created.');setMessage('')}}>
        <label>Category<select value={category} onChange={e=>setCategory(e.target.value)}>{['support','billing','security','closure'].map(c=><option key={c}>{c}</option>)}</select></label>
        <label>Message<textarea required value={message} onChange={e=>setMessage(e.target.value)}/></label>
        <button>Create support case</button>
      </form>
      <h3>Cases</h3>
      {!cases.length?<p>No support cases.</p>:cases.map(c=><article key={c.id}><h3>{c.category} · {c.status}</h3><p>{c.message}</p>{c.response&&<p><strong>Response:</strong> {c.response}</p>}</article>)}
    </>}
    {tab==='export'&&<>
      <h2>Data export</h2>
      <p>Exports exclude credentials and object bodies. Approved evidence remains available through the existing evidence export API.</p>
      <label>Section<select value={section} onChange={e=>setSection(e.target.value)}>{sections.map(s=><option key={s}>{s}</option>)}</select></label>
      <button onClick={()=>act(async()=>{const r=await api(`/saas/orgs/${org}/export?section=${section}&offset=0`);setExportRows(r.items);setExportNext(r.next_offset)},'Export prepared.')}>Export section</button>
      <a href={`/api/v1/saas/orgs/${org}/export?section=${section}&offset=0`}>Download as JSON</a>
      {exportRows&&<><h3>{section}</h3>{!exportRows.length?<p>No records.</p>:<pre>{JSON.stringify(exportRows,null,2)}</pre>}{exportNext!==null&&<button onClick={()=>act(async()=>{const r=await api(`/saas/orgs/${org}/export?section=${section}&offset=${exportNext}`);setExportRows(r.items);setExportNext(r.next_offset)})}>Next page</button>}</>}
    </>}
  </section>
}

function WorkspaceForm({org, act}:{org:string; act:(fn:()=>Promise<unknown>,success?:string)=>void}){
  const [name,setName]=useState('');
  return <form onSubmit={e=>{e.preventDefault();act(()=>api(`/saas/orgs/${org}/workspaces`,'POST',{name}),'Workspace created.');setName('')}}>
    <label>New workspace name<input required pattern="[A-Za-z0-9_.-]+" value={name} onChange={e=>setName(e.target.value)}/></label>
    <button>Create workspace</button>
  </form>
}

export function PlatformPortal({org}:{org:string}){
  const [tab,setTab]=useState('overview');
  const [overview,setOverview]=useState<Obj|null>(null),[tenants,setTenants]=useState<Obj[]>([]),[offset,setOffset]=useState(0),[next,setNext]=useState<number|null>(null);
  const [detail,setDetail]=useState<Obj|null>(null),[detailOrg,setDetailOrg]=useState('');
  const [aggregate,setAggregate]=useState<Obj|null>(null),[jobs,setJobs]=useState<Obj[]>([]),[incidents,setIncidents]=useState<Obj[]>([]);
  const [reason,setReason]=useState(''),[lifecycle,setLifecycle]=useState('active');
  const [planBody,setPlanBody]=useState(''),[incidentTitle,setIncidentTitle]=useState(''),[incidentStatus,setIncidentStatus]=useState('investigating');
  const [caseId,setCaseId]=useState(''),[caseStatus,setCaseStatus]=useState('closed'),[caseResponse,setCaseResponse]=useState('');
  const [error,setError]=useState(''),[busy,setBusy]=useState(true),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
  useEffect(()=>{
    let active=true;setBusy(true);setError('');
    Promise.all([api(`/saas/platform?offset=${offset}`),api('/saas/platform/usage'),api('/saas/platform/jobs?offset=0'),api('/saas/platform/incidents')])
      .then(([o,u,j,i])=>{if(!active)return;setOverview(o);setTenants(o.tenants);setNext(o.next_offset);setAggregate(u);setJobs(j.items);setIncidents(i)})
      .catch(err=>{if(active)setError(err.message)}).finally(()=>{if(active)setBusy(false)});
    return()=>{active=false};
  },[offset,refresh]);
  async function act(fn:()=>Promise<unknown>, success='Saved.'){
    setError('');setNotice('');try{await fn();setNotice(success);setRefresh(x=>x+1)}catch(err){setError(err instanceof Error?err.message:'Request failed.')}
  }
  async function openTenant(id:string){
    setError('');try{setDetail(await api(`/saas/platform/tenants/${id}`));setDetailOrg(id);setLifecycle('active')}catch(err){setError(err instanceof Error?err.message:'Unable to load tenant.')}
  }
  if(busy) return <section><h1>Platform administration</h1><p role="status">Loading…</p></section>;
  if(error) return <section><h1>Platform administration</h1><ErrorBox error={error} retry={()=>setRefresh(x=>x+1)}/></section>;
  return <section>
    <h1>Platform administration</h1>
    {notice&&<p role="status">{notice}</p>}{error&&<p role="alert">{error}</p>}
    <nav aria-label="Platform administration sections">
      {['overview','tenants','usage','jobs','support','incidents','plans'].map(t=><button key={t} aria-pressed={tab===t} onClick={()=>setTab(t)}>{t[0].toUpperCase()+t.slice(1)}</button>)}
    </nav>
    {tab==='overview'&&<>
      <h2>Platform health</h2>
      <p>Database: <strong>{overview?.database}</strong></p>
      <h3>Tenants</h3>
      <p>{tenants.length} shown on this page.</p>
      <h3>Jobs by status</h3>
      {!overview?.jobs?.length?<p>No durable jobs.</p>:<ul>{overview.jobs.map((j:Obj)=><li key={j.status}>{j.status}: {j.count}</li>)}</ul>}
      <h3>Open support</h3>
      {!overview?.support?.length?<p>No open cases.</p>:<ul>{overview.support.map((s:Obj)=><li key={s.id}>{s.category} · {s.status} · {s.org}</li>)}</ul>}
      <h3>Incidents</h3>
      {!overview?.incidents?.length?<p>No incidents.</p>:<ul>{overview.incidents.map((i:Obj)=><li key={i.id}>{i.title} · {i.status}</li>)}</ul>}
      <h3>Current usage</h3>
      {!overview?.usage?.length?<p>No usage this period.</p>:<ul>{overview.usage.map((u:Obj)=><li key={u.metric}>{u.metric}: {u.amount}</li>)}</ul>}
    </>}
    {tab==='tenants'&&<>
      <h2>Tenant lifecycle</h2>
      {!tenants.length?<p>No tenants provisioned.</p>:<div className="table-scroll"><table><thead><tr><th>Name</th><th>Lifecycle</th><th>Plan</th><th>Payment</th><th></th></tr></thead><tbody>
        {tenants.map(t=><tr key={t.id}><td>{t.name}</td><td>{t.lifecycle}</td><td>{t.plan}</td><td>{t.payment_status}</td><td><button onClick={()=>openTenant(t.id)}>Inspect</button></td></tr>)}
      </tbody></table></div>}
      <nav aria-label="Tenant pages"><button disabled={offset===0} onClick={()=>setOffset(Math.max(0,offset-100))}>Previous</button><button disabled={next===null} onClick={()=>setOffset(next!)}>Next</button></nav>
      {detail&&<article>
        <h3>{detail.name} · {detail.lifecycle}</h3>
        <p>Plan: {detail.plan} r{detail.plan_revision} · Payment: {detail.payment_status} · Retention: {detail.retention_days} days</p>
        <p>Usage {detail.usage.period}: {Object.entries(detail.usage.counters).map(([k,v])=>`${k}=${v}`).join(', ')||'none'}</p>
        <p>Open support cases: {detail.support_open}</p>
        <label>New lifecycle<select value={lifecycle} onChange={e=>setLifecycle(e.target.value)}>{['active','suspended','closed'].map(l=><option key={l}>{l}</option>)}</select></label>
        <label>Reason (audited)<input required value={reason} onChange={e=>setReason(e.target.value)}/></label>
        <button onClick={()=>act(()=>api(`/saas/platform/tenants/${detailOrg}`,'PUT',{lifecycle,reason}),'Tenant lifecycle updated.')}>Apply lifecycle</button>
        <h4>Entitlements</h4>
        <div className="table-scroll"><table><thead><tr><th>Entitlement</th><th>Limit</th></tr></thead><tbody>{Object.entries(detail.entitlements).map(([k,v])=><tr key={k}><td>{k}</td><td>{String(v)}</td></tr>)}</tbody></table></div>
        <h4>Invoices</h4>
        {!detail.invoices.length?<p>No invoices.</p>:<ul>{detail.invoices.map((i:Obj)=><li key={i.id}>{i.id} · {i.status} · {i.amount_minor} {i.currency}</li>)}</ul>}
      </article>}
    </>}
    {tab==='usage'&&<>
      <h2>Aggregate usage · {aggregate?.period}</h2>
      {!aggregate?.metrics?.length?<p>No usage recorded this period.</p>:<div className="table-scroll"><table><thead><tr><th>Metric</th><th>Amount</th><th>Organizations</th></tr></thead><tbody>
        {aggregate.metrics.map((m:Obj)=><tr key={m.metric}><td>{m.metric}</td><td>{m.amount}</td><td>{m.organizations}</td></tr>)}
      </tbody></table></div>}
      <h3>Tenants by plan</h3>
      {!aggregate?.tenants_by_plan?.length?<p>No tenants.</p>:<ul>{aggregate.tenants_by_plan.map((t:Obj)=><li key={t.plan}>{t.plan}: {t.count}</li>)}</ul>}
    </>}
    {tab==='jobs'&&<>
      <h2>Background jobs</h2>
      <p>Durable job lifecycle across all repositories. Use the organization background-jobs screen for per-repository operations.</p>
      {!jobs.length?<p>No durable jobs.</p>:<div className="table-scroll"><table><thead><tr><th>ID</th><th>Status</th><th>Attempt</th><th>Environment</th><th>Error</th></tr></thead><tbody>
        {jobs.map((j:Obj)=><tr key={j.id}><td><code>{j.id}</code></td><td>{j.status}</td><td>{j.attempts}/{j.max_attempts}</td><td>{j.environment}</td><td>{j.error_code||'—'}</td></tr>)}
      </tbody></table></div>}
    </>}
    {tab==='support'&&<>
      <h2>Support case review</h2>
      <form onSubmit={e=>{e.preventDefault();act(()=>api(`/saas/platform/support/${caseId}`,'PUT',{status:caseStatus,response:caseResponse}),'Case updated.');setCaseId('');setCaseResponse('')}}>
        <label>Case ID<input required value={caseId} onChange={e=>setCaseId(e.target.value)}/></label>
        <label>Status<select value={caseStatus} onChange={e=>setCaseStatus(e.target.value)}>{['open','investigating','closed'].map(s=><option key={s}>{s}</option>)}</select></label>
        <label>Response<textarea required value={caseResponse} onChange={e=>setCaseResponse(e.target.value)}/></label>
        <button>Update case</button>
      </form>
      <p>No external communication is sent; responses are stored for the customer portal.</p>
    </>}
    {tab==='incidents'&&<>
      <h2>Operational incidents</h2>
      <form onSubmit={e=>{e.preventDefault();act(()=>api('/saas/platform/incidents','POST',{title:incidentTitle,status:incidentStatus}),'Incident recorded.');setIncidentTitle('')}}>
        <label>Title<input required value={incidentTitle} onChange={e=>setIncidentTitle(e.target.value)}/></label>
        <label>Status<select value={incidentStatus} onChange={e=>setIncidentStatus(e.target.value)}>{['investigating','identified','resolved'].map(s=><option key={s}>{s}</option>)}</select></label>
        <button>Record incident</button>
      </form>
      {!incidents.length?<p>No incidents.</p>:<ul>{incidents.map(i=><li key={i.id}>{i.title} · {i.status} · {i.created_at}</li>)}</ul>}
    </>}
    {tab==='plans'&&<>
      <h2>Publish plan revision</h2>
      <p>Plan definitions are versioned and immutable. Existing subscriptions keep their pinned revision until an explicit change. Paste a strict plan document.</p>
      <label>Plan JSON<textarea rows={12} value={planBody} onChange={e=>setPlanBody(e.target.value)} placeholder='{"key":"professional","revision":2,...}'/></label>
      <button onClick={()=>act(()=>api('/saas/platform/plans','POST',JSON.parse(planBody)),'Plan revision published.')}>Publish plan</button>
    </>}
    {org&&<p><small>Selected organization context: {org}</small></p>}
  </section>
}
