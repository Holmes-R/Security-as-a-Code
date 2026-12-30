import {defineConfig} from '@playwright/test';
export default defineConfig({testDir:'./tests',testIgnore:'operations.spec.ts',use:{baseURL:process.env.APPSEC_BROWSER_BASE_URL||'http://localhost:4180'},timeout:60000,workers:1,reporter:'list'});
