import {test} from 'node:test';
import assert from 'node:assert/strict';
import {Client,APIError} from '../dist/client.js';
test('typed pagination and bearer contract',async()=>{
 const calls=[];
 const client=new Client('http://localhost:4180',{token:'synthetic',fetch:async(url,options)=>{
  calls.push([url,options]);const offset=new URL(url).searchParams.get('offset');
  return Response.json({items:[{id:offset,name:'app'}],next_offset:offset==='0'?50:null,limit:50});
 }});
 const rows=[];for await(const app of client.iterApplications('org','my app'))rows.push(app);
 assert.equal(rows.length,2);assert.equal(calls[0][1].headers.Authorization,'Bearer synthetic');
 assert.equal(new URL(calls[0][0]).searchParams.get('name'),'my app');
});
test('retries idempotent commands, not unsafe review writes',async()=>{
 let count=0;const send=async()=>{count++;return count===1?Response.json({error:{code:'unavailable'}},{status:503,headers:{'Retry-After':'0'}}):Response.json({id:'draft'})};
 const client=new Client('http://localhost:4180',{fetch:send});
 assert.equal((await client.createPolicyDraft('org','version: 3','unique-key')).id,'draft');
 count=0;await assert.rejects(()=>client.reviewRemediation('r','prod','p','digest',true),APIError);
 assert.equal(count,1);
});
test('structured errors and invalid origin rejection',async()=>{
 assert.throws(()=>new Client('https://user:password@example.invalid'));
 const client=new Client('http://localhost',{fetch:async()=>Response.json({detail:'untrusted-secret',error:{code:'forbidden',request_id:'trace'}},{status:403})});
 await assert.rejects(client.organizations(),error=>error instanceof APIError&&error.requestId==='trace'&&!error.message.includes('untrusted-secret'));
});
test('requests carry cancellation and redirect refusal',async()=>{
 const client=new Client('http://localhost',{timeoutMs:50,retries:0,fetch:async(_url,options)=>{
  assert.equal(options.redirect,'error');assert.ok(options.signal instanceof AbortSignal);
  throw new Error('private-transport-text');
 }});
 await assert.rejects(client.organizations(),error=>error.code==='transport_unavailable'&&!error.message.includes('private'));
});
