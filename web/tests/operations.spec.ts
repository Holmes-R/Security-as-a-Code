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
