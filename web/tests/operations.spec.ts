import {test,expect} from '@playwright/test';
import {contract,policyRoutes,policySource} from './policy-contract';

test('administration, audit filtering, loading and errors with synthetic API contracts',async({page})=>{
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  const value=path.endsWith('/me')?{subject:'admin',organizations:[{id:'org',name:'Synthetic',role:'organization_admin'}]}:
   path.endsWith('/invitations')?[]:path.endsWith('/applications')?[]:
   path.endsWith('/members')?[{subject:'developer-subject',role:'developer'}]:
   path.endsWith('/audit')?{items:[{id:1,event:'membership.changed',actor:'admin',resource:'developer-subject',at:'2026-12-04T00:00:00Z',outcome:'success',previous_ref:'auditor',new_ref:'developer'}],next:null}:{};
  await route.fulfill({json:value});
 });
 await page.goto('/');
 await page.getByRole('button',{name:'Administration',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Organization administration'})).toBeVisible();
 await page.getByRole('button',{name:'Edit role'}).click();
 await expect(page.getByLabel('Verified Keycloak subject')).toHaveValue('developer-subject');
 await page.getByRole('button',{name:'Audit log'}).click();
 await page.getByLabel('Exact action filter').fill('membership.changed');
 await expect(page.getByRole('heading',{name:'membership.changed'})).toBeVisible();
 await expect(page.getByRole('link',{name:'Export this audit page'})).toHaveAttribute('href',/event=membership.changed/);
 await page.route('**/api/v1/orgs/org/audit*',route=>route.fulfill({status:403,json:{detail:'forbidden'}}));
 await page.getByRole('button',{name:'Refresh',exact:true}).click();
 await expect(page.getByRole('alert')).toContainText('not authorized');
});

test('auditor has audit access and no administration mutations',async({page})=>{
 await page.route('**/api/v1/**',route=>route.fulfill({json:route.request().url().endsWith('/me')?{subject:'auditor',organizations:[{id:'org',name:'Synthetic',role:'auditor'}]}:[]}));
 await page.goto('/');
 await expect(page.getByRole('heading',{name:'Applications',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'Administration',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Background jobs',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Audit log'})).toBeVisible();
});

test('policy YAML and visual scalar editor stay synchronized',async({page})=>{
 await policyRoutes(page,true);
 await page.goto('/');await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 await page.getByLabel('Policy YAML',{exact:true}).fill(policySource);
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
 await page.getByLabel('min_seconds',{exact:true}).fill('7200');await page.getByLabel('min_seconds',{exact:true}).press('Tab');
 await expect(page.getByLabel('Policy YAML',{exact:true})).toHaveValue(policySource.replace('3600','7200'));
 await expect(page.getByRole('button',{name:'Save draft',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'Approve exact version'})).toHaveCount(0);
});

test('AI advisory shows grounded unknown and records feedback without changing decisions',async({page})=>{
 let feedback=false;
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  if(path.endsWith('/feedback'))feedback=true;
  const value=path.endsWith('/me')?{subject:'developer',organizations:[{id:'org',name:'Synthetic',role:'developer'}]}:
   path.endsWith('/ai/settings')?{enabled:true}:
   path.endsWith('/ai/assist')?{id:'answer',label:'AI-assisted advisory; human review required',model_version:'mock-governance-1',template_version:'governance-assistant-1',summary:'The cited decision remains unknown.',content:{claims:[{source:'policy:one',field:'decision',value:'unknown'}],recommendations:['collect_evidence'],unsupported:[],mappings:[],policy:null},references:[]}:
   path.endsWith('/catalog')?[]:path.endsWith('/templates')?[]:path.endsWith('/versions')?[]:[];
  await route.fulfill({json:value});
 });
 await page.goto('/');
 await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 await page.getByRole('button',{name:'AI assistant · advisory'}).click();
 await page.getByLabel('Authorized record ID').fill('one');
 await page.getByRole('button',{name:'Ask assistant',exact:true}).click();
 await expect(page.getByText('The cited decision remains unknown.')).toBeVisible();
 await page.getByRole('button',{name:'inaccurate',exact:true}).click();
 await expect(page.getByRole('status')).toContainText('Feedback recorded');
 expect(feedback).toBeTruthy();
});

test('cloud inventory drills into sanitized evidence with explicit coverage denominators',async({page})=>{
 await page.route('**/api/v1/**',async route=>{
  const url=new URL(route.request().url()),path=url.pathname;
  let value:unknown=[];
  if(path.endsWith('/me'))value={subject:'auditor',organizations:[{id:'org',name:'Synthetic',role:'auditor'}]};
  else if(path.endsWith('/cloud/accounts'))value={items:[{id:'account',provider:'aws',account:'synthetic-aws',owner:'security-team',environment:'production',region:'approved-region',status:'complete',last_sync:'2026-12-05T10:00:00Z'}],next:null};
  else if(path.endsWith('/cloud/overview'))value={accounts:1,configured_policy_accounts:1,policy_adoption_denominator:1,fresh_complete_accounts:1,freshness_denominator:1,historical_passing_pairs:9,historical_evaluated_pairs:10,outstanding_actions:1};
  else if(path.endsWith('/history'))value={items:url.searchParams.get('kind')==='evaluations'?[{id:'evaluation',body:{outcome:'unsatisfied',at:'2026-12-05T12:00:00Z',coverage:{passing:9,denominator:10},results:[{resource:'synthetic/resource',category:'encryption',decision:'fail',basis:'configuration',reason:'inspected_configuration'}]}}]:[],next:null};
  await route.fulfill({json:value});
 });
 await page.goto('/');
 await page.getByRole('button',{name:'Cloud governance',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Multi-cloud governance'})).toBeVisible();
 await expect(page.getByText(/policy adoption 1\/1/)).toBeVisible();
 await page.getByRole('button',{name:'aws / synthetic-aws'}).click();
 await page.getByRole('button',{name:'evaluations',exact:true}).click();
 await expect(page.getByRole('cell',{name:'encryption',exact:true})).toBeVisible();
 await expect(page.getByRole('cell',{name:'fail',exact:true})).toBeVisible();
 await expect(page.getByRole('button',{name:'Approve change review',exact:true})).toHaveCount(0);
});

test('developer registry keeps pending plugins disabled and auditor read-only',async({page})=>{
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  const value=path.endsWith('/me')?{subject:'auditor',organizations:[{id:'org',name:'Synthetic',role:'auditor'}]}:
   path.endsWith('/plugins')?{items:[{id:'plugin',name:'sample-notification',version:'1.0.0',state:'pending',enabled:false}],next_offset:null,limit:50}:
   path.endsWith('/plugins/plugin')?{manifest:{name:'sample-notification',required_capabilities:['notification:local']},state:'pending',enabled:false,compatible:true}:[];
  await route.fulfill({json:value});
 });
 await page.goto('/');
 await page.getByRole('button',{name:'Developer platform',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Organization plugin registry'})).toBeVisible();
 await expect(page.getByText('pending · Disabled')).toBeVisible();
 await page.getByRole('button',{name:'Inspect sample-notification'}).click();
 await expect(page.getByRole('heading',{name:'Selected plugin'})).toBeVisible();
 await expect(page.getByRole('button',{name:'Register disabled plugin'})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Record exact-version review'})).toHaveCount(0);
});

test('policy initial load, invalid YAML, clearing and organization switch',async({page})=>{
 await policyRoutes(page,true);
 await page.goto('/');
 await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 const editor=page.getByLabel('Policy YAML',{exact:true});
 await expect(editor).toHaveValue('');
 await expect(page.getByText('Policy is valid.',{exact:true})).toHaveCount(0);
 await editor.fill(policySource);
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
 await editor.fill('metadata: [');
 await expect(page.getByRole('alert')).toContainText('Line');
 await expect(page.getByLabel('min_seconds',{exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Save draft',exact:true})).toBeDisabled();
 await editor.fill('');
 await expect(page.getByText('Validating…',{exact:true})).toHaveCount(0);
 await expect(page.getByRole('alert')).toHaveCount(0);
 await editor.fill(policySource);
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
 await page.getByLabel('Organization',{exact:true}).selectOption('second');
 await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 await expect(editor).toHaveValue('');
 await expect(page.getByLabel('min_seconds',{exact:true})).toHaveCount(0);
});

test('rapid YAML edits ignore stale validation and visual patch responses',async({page})=>{
 await policyRoutes(page);
 let release!:()=>void;
 const held=new Promise<void>(r=>{release=r});
 await page.route('**/policy-workspace/validate',async route=>{
  const body=route.request().postDataJSON();
  if(body.source.includes('3600'))await held;
  await route.fulfill({json:contract('validate',body)});
 });
 await page.goto('/');await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 const editor=page.getByLabel('Policy YAML',{exact:true});
 const first=page.waitForRequest('**/policy-workspace/validate');
 await editor.fill(policySource);await first;
 await editor.fill(policySource.replace('3600','7200'));
 await expect(page.getByLabel('min_seconds',{exact:true})).toHaveValue('7200');
 release();
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
 let finish!:()=>void;
 const patchHeld=new Promise<void>(r=>{finish=r});
 await page.route('**/policy-workspace/patch',async route=>{
  const body=route.request().postDataJSON();await patchHeld;
  await route.fulfill({json:contract('patch',body)});
 });
 const pending=page.waitForRequest('**/policy-workspace/patch');
 await page.getByLabel('min_seconds',{exact:true}).fill('9000');
 await page.getByLabel('min_seconds',{exact:true}).press('Tab');await pending;
 await editor.fill(policySource.replace('3600','10000'));
 const response=page.waitForResponse('**/policy-workspace/patch');finish();await response;
 await expect(page.getByLabel('min_seconds',{exact:true})).toHaveValue('10000');
 await expect(editor).toHaveValue(policySource.replace('3600','10000'));
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
});

test('run detail shows the pinned stale-evidence block',async({page})=>{
 const {readFileSync}=await import('node:fs');
 const receipt=JSON.parse(readFileSync('../examples/receipts/receipt.json','utf8'));
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  const value=path.endsWith('/me')?{subject:'developer',organizations:[{id:'org',name:'Synthetic',role:'developer'}]}:
   path.endsWith('/applications')?[{id:'app',repository_id:'repo',name:'Receipt app',repository:'synthetic/receipt',run_count:1}]:
   path.endsWith('/runs')?[{run_id:receipt.run_id,commit:receipt.target.commit,gate:'block',evaluated_at:receipt.evaluated_at}]:
   path.endsWith('/runs/'+receipt.run_id)?receipt:{};
  await route.fulfill({json:value});
 });
 await page.goto('/');
 await page.getByRole('button',{name:'View runs for Receipt app'}).click();
 await page.getByRole('button',{name:receipt.run_id,exact:true}).click();
 await expect(page.getByText('Gate: BLOCK',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Trusted decision receipt')).toContainText(receipt.receipt.policy_pin);
 await expect(page.getByText('evidence stale: trusted maximum age exceeded',{exact:true})).toBeVisible();
});
