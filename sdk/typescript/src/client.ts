export type JSONValue=null|boolean|number|string|JSONValue[]|{[key:string]:JSONValue};
export type RecordValue={ [key:string]:JSONValue };
export interface Organization{id:string;name:string;role:string}
export interface Application{id:string;name:string;repository_id:string|null;repository:string|null;run_count:number}
export interface PolicyVersion{id:string;policy_id:string;revision:number;state:string;edit_version:number;author:string;created_at:string}
export interface Page<T>{items:T[];next_offset:number|null;limit:number}
export class APIError extends Error{
 constructor(public status:number,public code:string,public requestId?:string){super('Security-as-Code request failed: '+code+' (HTTP '+status+')');this.name='APIError'}
}
const segment=(v:string)=>{if(!v||v==='.'||v==='..')throw new Error('Invalid resource identifier');return encodeURIComponent(v)};
export class Client{
 private origin:string;private token:string;private timeout:number;private retries:number;private send:typeof fetch;
 constructor(origin:string,options:{token?:string;timeoutMs?:number;retries?:number;fetch?:typeof fetch}={}){
  const u=new URL(origin);
  if((u.protocol!=='https:'&&!(u.protocol==='http:'&&['localhost','127.0.0.1','[::1]'].includes(u.hostname)))||u.username||u.password||u.search||u.hash||u.pathname!=='/')throw new Error('Credential-free HTTPS origin required except localhost');
  this.origin=u.origin;this.token=options.token??'';this.timeout=options.timeoutMs??15000;this.retries=options.retries??2;this.send=options.fetch??globalThis.fetch;
  if(!Number.isFinite(this.timeout)||this.timeout<=0||!Number.isInteger(this.retries)||this.retries<0||this.retries>5)throw new Error('Invalid timeout/retries');
 }
 async request<T>(method:string,path:string,body?:unknown,key?:string):Promise<T>{
  if(!path.startsWith('/api/v1/')||path.includes('://'))throw new Error('Only relative API v1 paths are accepted');
  const safe=method==='GET'||path==='/api/v1/ci/runs'||(!!key&&path.endsWith('/commands'));
  for(let attempt=0;;attempt++){
   const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),this.timeout);
   let failure:APIError;let retryAfter:number|undefined;
   try{
    const response=await this.send(this.origin+path,{method,headers:{Accept:'application/json',...(this.token?{Authorization:'Bearer '+this.token}:{}),...(body===undefined?{}:{'Content-Type':'application/json'}),...(key?{'Idempotency-Key':key}:{})},body:body===undefined?undefined:JSON.stringify(body),redirect:'error',credentials:'same-origin',signal:controller.signal});
    const reader=response.body?.getReader();let total=0;let text='';const decoder=new TextDecoder();
    if(reader){while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>2*1024*1024){await reader.cancel();throw new APIError(response.status,'response_too_large')}text+=decoder.decode(value,{stream:true})}text+=decoder.decode()}
    let data:any;try{data=text?JSON.parse(text):null}catch{throw new APIError(response.status,'invalid_json')}
    if(response.ok)return data as T;
    failure=new APIError(response.status,data?.error?.code??'request_failed',data?.error?.request_id??response.headers.get('x-request-id')??undefined);
    const value=response.headers.get('retry-after');if(value&&/^\d+$/.test(value))retryAfter=Math.min(Number(value)*1000,30000);
   }catch(error){failure=error instanceof APIError?error:new APIError(0,'transport_unavailable')}
   finally{clearTimeout(timer)}
   if(!safe||attempt>=this.retries||![0,429,502,503,504].includes(failure.status))throw failure;
   await new Promise(resolve=>setTimeout(resolve,retryAfter??Math.min(250*2**attempt,4000)));
  }
 }
 organizations(offset=0,limit=50){return this.request<Page<Organization>>('GET','/api/v1/developer/organizations?'+new URLSearchParams({offset:String(offset),limit:String(limit)}))}
 applications(org:string,offset=0,limit=50,name?:string){return this.request<Page<Application>>('GET','/api/v1/developer/orgs/'+segment(org)+'/applications?'+new URLSearchParams({offset:String(offset),limit:String(limit),...(name?{name}:{})}))}
 async *iterApplications(org:string,name?:string):AsyncGenerator<Application>{let offset=0;for(;;){const page=await this.applications(org,offset,50,name);yield* page.items;if(page.next_offset===null)return;if(page.next_offset<=offset)throw new APIError(0,'invalid_pagination');offset=page.next_offset}}
 policies(org:string,offset=0){return this.policyVersions(org,offset)}
 policyVersions(org:string,offset=0,state?:string){return this.request<Page<PolicyVersion>>('GET','/api/v1/developer/orgs/'+segment(org)+'/policy-versions?'+new URLSearchParams({offset:String(offset),...(state?{state}:{})}))}
 policyVersion(org:string,version:string){return this.request<RecordValue>('GET','/api/v1/orgs/'+segment(org)+'/policy-workspace/versions/'+segment(version))}
 createPolicyDraft(org:string,source:string,key:string){return this.request<{id:string}>('POST','/api/v1/developer/orgs/'+segment(org)+'/commands',{operation:'policy_draft',payload:{source}},key)}
 registerApplication(org:string,name:string,repository:string,key:string){return this.request<{id:string;repository_id:string}>('POST','/api/v1/developer/orgs/'+segment(org)+'/commands',{operation:'application_register',payload:{name,repository}},key)}
 submitEvidence(run:RecordValue){return this.request<RecordValue>('POST','/api/v1/ci/runs',run)}
 evaluations(repo:string,offset=0,gate?:'allow'|'block'){return this.request<RecordValue[]>('GET','/api/v1/repositories/'+segment(repo)+'/runs?'+new URLSearchParams({offset:String(offset),limit:'50',...(gate?{gate}:{})}))}
 evaluation(repo:string,id:string){return this.request<RecordValue>('GET','/api/v1/repositories/'+segment(repo)+'/runs/'+segment(id))}
 serviceEvaluations(repo:string,offset=0){return this.request<Page<RecordValue>>('GET','/api/v1/developer/repositories/'+segment(repo)+'/service-runs?offset='+offset)}
 exceptions(repo:string){return this.request<RecordValue[]>('GET','/api/v1/repositories/'+segment(repo)+'/exceptions')}
 requestException(repo:string,exception:RecordValue){return this.request<RecordValue>('POST','/api/v1/repositories/'+segment(repo)+'/exceptions',exception)}
 compliance(org:string,offset=0){return this.request<RecordValue[]>('GET','/api/v1/orgs/'+segment(org)+'/compliance/frameworks?offset='+offset+'&limit=50')}
 reports(org:string,offset=0){return this.request<RecordValue[]>('GET','/api/v1/orgs/'+segment(org)+'/analytics/reports?offset='+offset)}
 report(org:string,id:string){return this.request<RecordValue>('GET','/api/v1/orgs/'+segment(org)+'/analytics/reports/'+segment(id)+'?format=json')}
 reviewRemediation(repo:string,environment:string,plan:string,digest:string,approved:boolean){return this.request<RecordValue>('POST','/api/v1/repositories/'+segment(repo)+'/posture/'+segment(environment)+'/plans/'+segment(plan)+'/approve',{digest,approved})}
}
export type {components} from './generated.js';
export async function* iterPages<T>(fetchPage:(offset:number)=>Promise<Page<T>>):AsyncGenerator<T>{
 let offset=0;for(;;){const page=await fetchPage(offset);yield* page.items;if(page.next_offset===null)return;if(page.next_offset<=offset)throw new APIError(0,'invalid_pagination');offset=page.next_offset}
}
