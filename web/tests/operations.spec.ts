import {test,expect} from '@playwright/test';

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
 const policy={version:3,id:'example-policy',revision:1,level:'organization',metadata:{owner:'team',description:'Synthetic policy',tags:[]},controls:{'django.hsts':{mandatory:true,scope:'committed-tree',parameters:{min_seconds:3600,settings_path:'settings.py'},evidence:{}}}};
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  let value:unknown=[];
  if(path.endsWith('/me'))value={subject:'author',organizations:[{id:'org',name:'Synthetic',role:'developer'}]};
  else if(path.endsWith('/schema'))value={properties:{metadata:{properties:{owner:{}}},controls:{}}};
  else if(path.endsWith('/validate')){const body=route.request().postDataJSON();value={valid:true,policy:{...policy,controls:{'django.hsts':{...policy.controls['django.hsts'],parameters:{min_seconds:body.source.includes('7200')?7200:3600,settings_path:'settings.py'}}}},diagnostics:[]}}
  else if(path.endsWith('/patch')){const body=route.request().postDataJSON();value={source:body.source.replace('3600','7200'),policy}}
  await route.fulfill({json:value});
 });
 await page.goto('/');await page.getByRole('button',{name:'Policy workspace',exact:true}).click();
 await page.getByLabel('Policy YAML',{exact:true}).fill('# Preserve this comment\nmin_seconds: 3600\n');
 await expect(page.getByText('Policy is valid.',{exact:true})).toBeVisible();
 await page.getByLabel('min_seconds',{exact:true}).fill('7200');await page.getByLabel('min_seconds',{exact:true}).press('Tab');
 await expect(page.getByLabel('Policy YAML',{exact:true})).toHaveValue('# Preserve this comment\nmin_seconds: 7200\n');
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
