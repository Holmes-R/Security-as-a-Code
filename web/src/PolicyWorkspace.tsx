import React,{useEffect,useRef,useState} from 'react';
import {api} from './api';

type Schema={properties?:Record<string,Schema>};
function schemaKeys(schema:Schema):string[]{return [...new Set(Object.entries(schema.properties||{}).flatMap(([key,value])=>[key,...schemaKeys(value)]))]}
type Policy={version:number;id:string;revision:number;level:string;metadata:{description:string;owner:string;tags:string[]};controls:Record<string,{mandatory:boolean;scope:string;parameters:Record<string,string|number>;evidence:unknown}>};
type Diagnostic={path:string;message:string;line:number;column:number};
type Version={id:string;policy_id:string;revision:number;state:string;edit_version:number;author:string};
type Detail={id:string;source:string;body:Policy;state:string;edit_version:number;author:string;reviews:{actor:string;action:string;comment:string;at:string}[]};
type Template={name:string;available:boolean;source:string;required_sources:string[]};
type Control={id:string;title:string;description:string;lifecycle:string;evidence_type:string;remediation:string[]};
function Highlight({source}:{source:string}){
 return <pre className="policy-highlight" aria-hidden="true">{source.split('\n').map((line,i)=><React.Fragment key={i}><span className="line-number">{i+1}</span>{line.split(/(#[^\n]*|^[\s\w.-]+:|\btrue\b|\bfalse\b)/g).map((token,j)=><span key={j} className={token.startsWith('#')?'yaml-comment':token.endsWith(':')?'yaml-key':/^(true|false)$/.test(token)?'yaml-value':''}>{token}</span>)}{'\n'}</React.Fragment>)}</pre>
}
export function PolicyWorkspace({org,repo,subject,manage,approve,canAuthor}:{org:string;repo:string;subject:string;manage:boolean;approve:boolean;canAuthor:boolean}){
 const base=`/orgs/${org}/policy-workspace`;
 const [source,updateSource]=useState(''),[validation,setValidation]=useState<{source:string;policy:Policy|null;diagnostics:Diagnostic[]}|null>(null),[versions,setVersions]=useState<Version[]>([]),[detail,setDetail]=useState<Detail|null>(null);
 const [templates,setTemplates]=useState<Template[]>([]),[catalog,setCatalog]=useState<Control[]>([]),[keys,setKeys]=useState<string[]>([]),[completion,setCompletion]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(''),[notice,setNotice]=useState(''),[output,setOutput]=useState<unknown>(null);
 const [application,setApplication]=useState('example'),[environment,setEnvironment]=useState('production'),[unit,setUnit]=useState('default'),[team,setTeam]=useState('default'),[comment,setComment]=useState(''),[at,setAt]=useState(''),[run,setRun]=useState(''),[page,setPage]=useState(0),[refresh,setRefresh]=useState(0),[sources,setSources]=useState<string[]>([]);
 const editor=useRef<HTMLTextAreaElement>(null);
 const context={applications:application,environments:environment,business_units:unit,teams:team};
 useEffect(()=>{let active=true;setBusy(true);setError('');Promise.all([api(base+`/versions?offset=${page*50}`),api(base+'/catalog'),api(base+'/schema'),api(base+'/templates'+(sources.length?'?'+sources.map(s=>'sources='+encodeURIComponent(s)).join('&'):''))]).then(([v,c,s,t])=>{if(active){setVersions(v);setCatalog(c);setKeys(schemaKeys(s));setTemplates(t)}}).catch(e=>{if(active)setError(e.message)}).finally(()=>{if(active)setBusy(false)});return()=>{active=false}},[org,page,refresh,sources.join(',')]);
 const currentSource=useRef('');
 const revision=useRef(0);
 const mounted=useRef(true);
 useEffect(()=>()=>{mounted.current=false},[]);
 function setSource(value:string){revision.current++;currentSource.current=value;updateSource(value);setValidation(null);setError('')}
 const policy=validation?.source===source?validation.policy:null;
 const diagnostics=validation?.source===source?validation.diagnostics:[];
 const validating=!!source&&validation?.source!==source;
 useEffect(()=>{
  let active=true;
  if(!source){setValidation(null);return}
  const timer=setTimeout(()=>{
   api(base+'/validate','POST',{source}).then(r=>{
    if(active)setValidation({source,policy:r.valid?r.policy:null,diagnostics:r.diagnostics});
   }).catch(e=>{if(active){setValidation({source,policy:null,diagnostics:[]});setError(e.message)}});
  },250);
  return()=>{active=false;clearTimeout(timer)};
 },[org,source]);
 const editable=canAuthor&&(!detail||(detail.state==='draft'&&detail.author===subject));
 const clean=detail?.source===source;
 async function act(fn:()=>Promise<unknown>){setBusy(true);setError('');setNotice('');try{const result=await fn();setNotice('Operation completed.');setRefresh(x=>x+1);return result}catch(e){setError(e instanceof Error?e.message:'Operation failed.')}finally{setBusy(false)}}
 async function open(id:string){const d=await api(base+'/versions/'+id);setDetail(d);setSource(d.source);setOutput(null)}
 async function scalar(path:string[],value:string|number|boolean){const expected=revision.current;const r=await act(()=>api(base+'/patch','POST',{source,path,value}));if(r&&mounted.current&&revision.current===expected&&currentSource.current===source)setSource((r as {source:string}).source)}
 async function transition(action:string){if(!detail)return;await act(async()=>{await api(base+`/versions/${detail.id}/transition`,'POST',{action,edit_version:detail.edit_version,comment,publication_at:action==='publish'&&at?at+':00Z':null});await open(detail.id)})}
 function complete(){const input=editor.current;if(!input||!completion)return;const pos=input.selectionStart;setSource(source.slice(0,pos)+completion+': '+source.slice(input.selectionEnd));input.focus()}
 return <section><h1>Policy workspace</h1><p>Policies are reviewed independently before publication. Simulation preserves original run decisions.</p>{error&&<p role="alert">{error}</p>}{notice&&<p role="status">{notice}</p>}{busy&&<p role="status">Loading…</p>}
 <details><summary>Control catalog and evidence sources</summary>{catalog.map(c=><article key={c.id}><h3>{c.title} · {c.lifecycle}</h3><code>{c.id}</code><p>{c.description}</p><p>Evidence: {c.evidence_type}. Remediation: {c.remediation.join(', ')||'Manual'}.</p>{c.lifecycle!=='unavailable'&&<label><input type="checkbox" checked={sources.includes(c.evidence_type)} onChange={e=>setSources(e.target.checked?[...sources,c.evidence_type]:sources.filter(x=>x!==c.evidence_type))}/>Configured evidence source available</label>}</article>)}</details>
 {canAuthor&&<label>Start from template<select defaultValue="" onChange={e=>{const t=templates.find(t=>t.name===e.target.value);if(t){setDetail(null);setSource(t.source);setOutput(null)}}}><option value="" disabled>Choose a template</option>{templates.map(t=><option key={t.name} value={t.name} disabled={!t.available}>{t.name}{t.available?'':' — configure evidence sources first'}</option>)}</select></label>}
 <div className="policy-grid"><div><h2>YAML source</h2><label htmlFor="policy-source">Policy YAML</label><textarea id="policy-source" ref={editor} rows={22} spellCheck={false} disabled={!editable} value={source} onChange={e=>setSource(e.target.value)} aria-describedby="policy-validation"/>
 <details open={!!source}><summary>Syntax-highlighted source</summary><Highlight source={source}/></details>
 {editable&&<><label>Schema completion<input list="policy-schema-fields" value={completion} onChange={e=>setCompletion(e.target.value)} placeholder="Start typing a schema field"/><datalist id="policy-schema-fields">{keys.map(k=><option key={k} value={k}/>)}</datalist></label><button disabled={!keys.includes(completion)} onClick={complete}>Insert field at cursor</button></>}
 <div id="policy-validation" aria-live="polite">{validating?<p>Validating…</p>:diagnostics.length?diagnostics.map((d,i)=><p role="alert" key={i}>Line {d.line}, column {d.column}: {d.path} — {d.message} <button onClick={()=>{const offset=source.split('\n').slice(0,d.line-1).reduce((n,line)=>n+line.length+1,0)+d.column-1;editor.current?.focus();editor.current?.setSelectionRange(offset,offset)}}>Go to error</button></p>):policy&&<p>Policy is valid.</p>}</div>
 </div><div><h2>Visual editor</h2>{!policy?<p>Enter valid YAML or choose a configured template.</p>:<><p>{policy.id} · revision {policy.revision} · {policy.level}</p>{(['owner','description'] as const).map(field=><label key={field}>{field}<input key={source+field} disabled={!editable} defaultValue={policy.metadata[field]} onBlur={e=>{if(e.target.value!==policy.metadata[field])scalar(['metadata',field],e.target.value)}}/></label>)}{Object.entries(policy.controls).map(([id,c])=><fieldset key={id}><legend>{id}</legend><label><input type="checkbox" disabled={!editable} checked={c.mandatory} onChange={e=>scalar(['controls',id,'mandatory'],e.target.checked)}/>Mandatory</label>{Object.entries(c.parameters).map(([key,value])=><label key={key}>{key}<input key={source+key} disabled={!editable} defaultValue={value} type={typeof value==='number'?'number':'text'} onBlur={e=>{const v=typeof value==='number'?Number(e.target.value):e.target.value;if(v!==value)scalar(['controls',id,'parameters',key],v)}}/></label>)}</fieldset>)}<p>Scalar edits retain unrelated formatting and comments. Use YAML to add controls and edit selector lists.</p></>}
 {editable&&<button disabled={!policy||validating||busy} onClick={()=>act(async()=>{if(detail){await api(base+'/versions/'+detail.id,'PUT',{source,edit_version:detail.edit_version});await open(detail.id)}else{const r=await api(base+'/versions','POST',{source});await open(r.id)}})}>Save draft</button>}
 {detail&&<><p>Lifecycle: {detail.state}</p><label>Review comment / rejection reason<textarea value={comment} onChange={e=>setComment(e.target.value)}/></label>{clean&&detail.state==='draft'&&detail.author===subject&&<button onClick={()=>transition('request_review')}>Request review</button>}{clean&&detail.state==='pending_review'&&approve&&detail.author!==subject&&<><button onClick={()=>transition('approve')}>Approve exact version</button><button disabled={!comment.trim()} onClick={()=>transition('reject')}>Reject with reason</button></>}{detail.state==='approved'&&manage&&<><label>Schedule publication (UTC, blank for now)<input type="datetime-local" value={at} onChange={e=>setAt(e.target.value)}/></label><button onClick={()=>transition('publish')}>Publish approved version</button></>}{manage&&detail.state==='published'&&<button onClick={()=>transition('deprecate')}>Deprecate</button>}{manage&&detail.state==='deprecated'&&<button onClick={()=>transition('archive')}>Archive</button>}{canAuthor&&['published','deprecated','archived'].includes(detail.state)&&<button onClick={()=>act(async()=>{const r=await api(base+`/versions/${detail.id}/rollback`,'POST');await open(r.id)})}>Rollback through new draft</button>}<h3>Approval history</h3>{!detail.reviews.length&&<p>No reviews yet.</p>}{detail.reviews.map((r,i)=><p key={i}>{r.at} · {r.actor} · {r.action}: {r.comment}</p>)}</>}
 </div></div>
 <h2>Effective policy and simulation</h2><div className="policy-grid"><label>Application selector<input value={application} onChange={e=>setApplication(e.target.value)}/></label><label>Environment<input value={environment} onChange={e=>setEnvironment(e.target.value)}/></label><label>Business unit<input value={unit} onChange={e=>setUnit(e.target.value)}/></label><label>Team<input value={team} onChange={e=>setTeam(e.target.value)}/></label></div>
 <button disabled={!policy||validating} onClick={()=>act(async()=>setOutput(await api(base+'/preview','POST',{context,source})))}>Preview effective policy</button>
 <label>Saved run ID (selected repository)<input value={run} onChange={e=>setRun(e.target.value)}/></label><button disabled={!repo||!run||!policy||validating} onClick={()=>act(async()=>setOutput(await api(base+'/simulate','POST',{context,source,repository_id:repo,run_ids:[run],evaluated_at:new Date().toISOString()})))}>Simulate proposed policy</button>
 <button onClick={()=>act(async()=>setOutput(await api(base+'/bundle','POST',context)))}>Export published bundle and pin</button>{output!==null&&<pre aria-label="Policy preview result">{JSON.stringify(output,null,2)}</pre>}
 <h2>Version history</h2>{!busy&&!versions.length&&<p>No policy drafts or versions.</p>}{versions.map(v=><article key={v.id}><button onClick={()=>act(()=>open(v.id))}>{v.policy_id} v{v.revision}</button><p>{v.state} · author {v.author}</p></article>)}<nav aria-label="Policy version pages"><button disabled={!page} onClick={()=>setPage(page-1)}>Previous</button><span>Page {page+1}</span><button disabled={versions.length<50} onClick={()=>setPage(page+1)}>Next</button></nav>
 </section>
}
