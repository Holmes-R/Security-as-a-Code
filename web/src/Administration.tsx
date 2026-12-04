import React, {useEffect, useState} from 'react';
import {api} from './api';

type Member={subject:string;role:string};
type Event={id:number;event:string;actor:string;resource:string;at:string;outcome:string;previous_ref:string|null;new_ref:string|null};
type Job={id:string;status:string;attempts:number;max_attempts:number;environment:string;error_code:string|null};
const roles=['organization_admin','security_engineer','developer','approver','auditor'];
export function Administration({org,repo,admin,manage,view}:{org:string;repo:string;admin:boolean;manage:boolean;view:string}){
 const [members,setMembers]=useState<Member[]>([]),[events,setEvents]=useState<Event[]>([]),[jobs,setJobs]=useState<Job[]>([]);
 const [error,setError]=useState(''),[busy,setBusy]=useState(true),[refresh,setRefresh]=useState(0),[notice,setNotice]=useState('');
 const [subject,setSubject]=useState(''),[role,setRole]=useState('developer'),[expires,setExpires]=useState(''),[filter,setFilter]=useState(''),[after,setAfter]=useState(0),[next,setNext]=useState<number|null>(null),[page,setPage]=useState(0);
 useEffect(()=>{let active=true;setBusy(true);setError('');
 const request=view==='audit'?api(`/orgs/${org}/audit?after=${after}${filter?'&event='+encodeURIComponent(filter):''}`):view==='jobs'?(repo?api(`/repositories/${repo}/jobs?limit=50&offset=${page*50}`):Promise.resolve([])):admin?api(`/orgs/${org}/members?offset=${page*100}`):Promise.reject(new Error('You are not authorized for membership administration.'));
 request.then(data=>{if(!active)return;if(view==='audit'){setEvents(data.items);setNext(data.next)}else if(view==='jobs')setJobs(data);else setMembers(data)}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setBusy(false)});return()=>{active=false};
 },[org,repo,view,refresh,after,filter,page,admin]);
 async function act(fn:()=>Promise<unknown>){setError('');setNotice('');try{await fn();setNotice('Saved.');setRefresh(x=>x+1)}catch(e){setError(e instanceof Error?e.message:'Request failed.')}}
 return <section><h1>{view==='audit'?'Audit history':view==='jobs'?'Background jobs':'Organization administration'}</h1>
 {error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}<button onClick={()=>setRefresh(x=>x+1)}>Refresh</button>
 {view==='audit'&&<><label>Exact action filter<input value={filter} placeholder="membership.changed" onChange={e=>{setAfter(0);setFilter(e.target.value)}}/></label><a href={`/api/v1/orgs/${org}/audit/export?after=${after}${filter?'&event='+encodeURIComponent(filter):''}`}>Export this audit page</a></>}
 {busy?<p role="status">Loading…</p>:!error&&<>
 {view==='audit'&&<>{!events.length&&<p>No matching audit events.</p>}{events.map(e=><article key={e.id}><h2>{e.event}</h2><p>{e.at} · {e.outcome} · Actor: {e.actor}</p><p>Resource: {e.resource}</p><p>Previous: {e.previous_ref||'Unavailable'} → New: {e.new_ref||'Unavailable'}</p></article>)}<button disabled={!after} onClick={()=>setAfter(0)}>First page</button><button disabled={next===null} onClick={()=>setAfter(next!)}>Next page</button></>}
 {view==='jobs'&&<>{!jobs.length&&<p>{repo?'No background jobs.':'Select a repository from Applications first.'}</p>}{jobs.map(j=><article key={j.id}><h2>{j.environment} · {j.status}</h2><p>{j.id} · Attempt {j.attempts}/{j.max_attempts}</p><p>{j.error_code||'No execution error recorded.'}</p>{manage&&<>{['queued','running','retry'].includes(j.status)&&<button onClick={()=>act(()=>api(`/repositories/${repo}/jobs/${j.id}/cancel`,'POST'))}>Cancel job</button>}{['dead','cancelled'].includes(j.status)&&<button onClick={()=>act(()=>api(`/repositories/${repo}/jobs/${j.id}/retry`,'POST'))}>Retry job</button>}</>}</article>)}</>}
 {view==='administration'&&admin&&<>{!members.length&&<p>No members.</p>}{members.map(m=><article key={m.subject}><strong>{m.subject}</strong><p>{m.role}</p><button onClick={()=>{setSubject(m.subject);setRole(m.role)}}>Edit role</button></article>)}<form onSubmit={e=>{e.preventDefault();act(()=>api(`/orgs/${org}/memberships`,'PUT',{subject,role}))}}><h2>Assign role or invite user</h2><label>Verified Keycloak subject<input required value={subject} onChange={e=>setSubject(e.target.value)}/></label><label>Role<select value={role} onChange={e=>setRole(e.target.value)}>{roles.map(r=><option key={r}>{r}</option>)}</select></label><button>Assign membership</button><label>Invitation expires (UTC)<input type="datetime-local" value={expires} onChange={e=>setExpires(e.target.value)}/></label><button type="button" disabled={!subject||!expires} onClick={()=>act(()=>api(`/orgs/${org}/invitations`,'POST',{subject,role,expires_at:expires+':00Z'}))}>Create invitation</button></form></>}
 {view!=='audit'&&<nav aria-label="Administration pages"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button><span>Page {page+1}</span><button disabled={(view==='jobs'?jobs.length:members.length)<(view==='jobs'?50:100)} onClick={()=>setPage(page+1)}>Next</button></nav>}
 </>}
 </section>
}
export function Invitations(){
 const [items,setItems]=useState<{id:string;organization:string;role:string}[]>([]),[error,setError]=useState('');
 useEffect(()=>{api('/invitations').then(setItems).catch(e=>setError(e.message))},[]);
 return <section aria-label="Invitations">{error&&<p role="alert">{error}</p>}{items.map(i=><article key={i.id}>Invitation to {i.organization} as {i.role}<button onClick={()=>api(`/invitations/${i.id}/accept`,'POST').then(()=>window.location.reload()).catch(e=>setError(e.message))}>Accept invitation</button></article>)}</section>
}

export function Onboarding(){
 const [name,setName]=useState(''),[error,setError]=useState('');
 return <details><summary>Create organization</summary><form onSubmit={e=>{e.preventDefault();api('/orgs','POST',{name}).then(()=>window.location.reload()).catch(e=>setError(e.message))}}><p>Production onboarding requires platform administrator access.</p>{error&&<p role="alert">{error}</p>}<label>Organization name<input required pattern="[A-Za-z0-9_.-]+" value={name} onChange={e=>setName(e.target.value)}/></label><button>Create organization</button></form></details>
}

export function ServiceIdentities({repo}:{repo:string}){
 const [items,setItems]=useState<{id:string;name:string;revoked:boolean;expires_at:string|null}[]>([]),[error,setError]=useState(''),[busy,setBusy]=useState(true),[token,setToken]=useState(''),[name,setName]=useState(''),[expiry,setExpiry]=useState(''),[refresh,setRefresh]=useState(0);
 useEffect(()=>{let active=true;setBusy(true);api(`/repositories/${repo}/service-identities`).then(x=>{if(active)setItems(x)}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setBusy(false)});return()=>{active=false}},[repo,refresh]);
 async function act(path:string,method:string,body?:unknown){setError('');setToken('');try{const result=await api(path,method,body);setToken(result.token||'');setRefresh(x=>x+1)}catch(e){setError(e instanceof Error?e.message:'Request failed.')}}
 return <section><h2>Repository service identities</h2>{error&&<p role="alert">{error}</p>}{busy?<p role="status">Loading…</p>:!items.length?<p>No service identities.</p>:items.map(i=><article key={i.id}><strong>{i.name}</strong><p>{i.revoked?'Revoked':'Active'} · Expires: {i.expires_at||'No expiry (legacy)'}</p>{!i.revoked&&<><button onClick={()=>act(`/repositories/${repo}/credentials/${i.id}`,'DELETE')}>Revoke {i.name}</button><button onClick={()=>act(`/repositories/${repo}/credentials/${i.id}/rotate`,'POST')}>Rotate {i.name}</button></>}</article>)}{token&&<p role="status">Copy this credential now; it is shown once: <code>{token}</code><button onClick={()=>setToken('')}>Hide credential</button></p>}<form onSubmit={e=>{e.preventDefault();act(`/repositories/${repo}/service-identities`,'POST',{name,expires_at:expiry+':00Z'})}}><label>Service identity name<input required value={name} onChange={e=>setName(e.target.value)}/></label><label>Credential expiry (UTC)<input required type="datetime-local" value={expiry} onChange={e=>setExpiry(e.target.value)}/></label><button>Create service identity</button></form></section>
}

export function ApplicationAccess({org}:{org:string}){
 const [app,setApp]=useState(''),[subject,setSubject]=useState(''),[permissions,setPermissions]=useState(['read']),[message,setMessage]=useState(''),[error,setError]=useState('');
 return <form onSubmit={e=>{e.preventDefault();setError('');setMessage('');api(`/orgs/${org}/applications/${app}/permissions`,'PUT',{subject,permissions}).then(()=>setMessage('Application restriction saved.')).catch(e=>setError(e.message))}}><h2>Application access restriction</h2><p>Permissions intersect the member’s organization role. Administrators retain access. An empty selection denies all application access.</p>{error&&<p role="alert">{error}</p>}{message&&<p role="status">{message}</p>}<label>Application ID<input required value={app} onChange={e=>setApp(e.target.value)}/></label><label>Member subject<input required value={subject} onChange={e=>setSubject(e.target.value)}/></label><fieldset><legend>Allowed permissions</legend>{['read','request','manage','approve'].map(p=><label key={p}><input type="checkbox" checked={permissions.includes(p)} onChange={e=>setPermissions(e.target.checked?[...permissions,p]:permissions.filter(x=>x!==p))}/>{p}</label>)}</fieldset><button>Save application restriction</button></form>
}
