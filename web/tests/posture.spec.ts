import {test,expect,Page} from '@playwright/test';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
async function login(page:Page,user:string){
  await page.context().clearCookies();await page.goto('/oauth2/start?rd=/');
  await page.locator('#username').fill(user);await page.locator('#password').fill('local-'+user);await page.locator('#kc-login').click();
  await page.getByRole('button',{name:'View runs for posture-demo'}).click();
  await page.getByRole('button',{name:'Posture & remediation'}).click();
  await expect(page.getByRole('heading',{name:'Security posture & remediation'})).toBeVisible();
}
// Requires the explicitly disposable Compose seed from scripts/seed-m4-hosted.py.
test.skip(process.env.APPSEC_POSTURE_E2E!=='1','Enable only against the explicitly seeded disposable posture stack');
test('review exact diff, approve separately, merge locally and inspect verification timeline',async({page})=>{
  await login(page,'admin');
  await expect(page.getByText('Drift: observed_configuration_change')).toBeVisible();
  await page.getByRole('button',{name:'View finding evidence'}).click();
  await expect(page.getByRole('heading',{name:'django.hsts: FAIL'})).toBeVisible();
  await expect(page.getByText('Reference:',{exact:false})).toBeVisible();
  await page.getByRole('button',{name:'Posture & remediation'}).click();
  await page.getByRole('button',{name:'Propose HSTS fix'}).click();
  await expect(page.getByLabel('Proposed diff')).toContainText('+SECURE_HSTS_SECONDS = 7200');
  await expect(page.getByRole('button',{name:'Approve exact plan'})).toHaveCount(0);
  await login(page,'developer');
  await expect(page.getByRole('button',{name:'Propose HSTS fix'})).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Approve exact plan'})).toHaveCount(0);
  await login(page,'approver');
  await page.getByRole('button',{name:'Approve exact plan'}).click();
  await expect(page.getByRole('heading',{name:'Plan · approved'})).toBeVisible();
  await login(page,'admin');
  await page.getByRole('button',{name:'Open or reconcile pull request'}).click();
  await expect(page.getByRole('heading',{name:'Plan · pr_open'})).toBeVisible();
  execFileSync('docker',['compose','exec','-T','api','python','-'],{cwd:'..',input:fs.readFileSync('../scripts/merge-local-m4.py')});
  await page.getByRole('button',{name:'Verify actual merged revision'}).click();
  await expect(page.getByRole('heading',{name:'Plan · verified'})).toBeVisible();
  await expect(page.getByRole('heading',{name:'django.hsts · closed'})).toBeVisible();
  await expect(page.getByRole('heading',{name:'Audit timeline'})).toBeVisible();
  await expect(page.getByText('verification_passed',{exact:true})).toBeVisible();
});
