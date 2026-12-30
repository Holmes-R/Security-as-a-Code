// Exercise the production parser and scalar patcher without a hosted database.
import {execFileSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import type {Page} from '@playwright/test';
const root=resolve(import.meta.dirname,'../..');
export const policySource='# Preserve this comment\n'+readFileSync(resolve(root,'examples/policies/organization.yaml'),'utf8');
export function contract(action:string,body:unknown){
 return JSON.parse(execFileSync(process.env.APPSEC_TEST_PYTHON||resolve(root,'.venv/bin/python'),['-c',`
import json,sys
from appsec.policy_management import parse,PolicyError
from appsec.policy_editor import patch_source
request=json.load(sys.stdin)
try:
 result=patch_source(**request['body']) if request['action']=='patch' else {'valid':True,'policy':parse(request['body']['source']),'diagnostics':[]}
except PolicyError as exc:
 result={'valid':False,'policy':None,'diagnostics':[exc.diagnostic]}
print(json.dumps(result))
`],{cwd:root,input:JSON.stringify({action,body}),encoding:'utf8'}));
}
export async function policyRoutes(page:Page,delayIdentity=false){
 await page.route('**/api/v1/**',async route=>{
  const path=new URL(route.request().url()).pathname;
  let value:unknown=[];
  if(path.endsWith('/me')){
   if(delayIdentity)await new Promise(r=>setTimeout(r,250));
   value={subject:'author',organizations:[{id:'org',name:'Synthetic',role:'developer'},{id:'second',name:'Second',role:'developer'}]};
  }else if(path.endsWith('/schema'))value={properties:{metadata:{properties:{owner:{}}},controls:{}}};
  else if(path.endsWith('/validate')||path.endsWith('/patch'))value=contract(path.endsWith('/patch')?'patch':'validate',route.request().postDataJSON());
  await route.fulfill({json:value});
 });
}
