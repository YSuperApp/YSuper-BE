import test from 'node:test';
import assert from 'node:assert/strict';
import {INBOX,ACCOUNTS,freshMessage,parseProof,makeMailbox} from './mailbox.mjs';
const now=Date.parse('2026-12-30T09:00:00Z');
const row={id:9,inbox_id:INBOX,to_email:ACCOUNTS[0],subject:'YSuper DEV - Reset password',sent_at:new Date(now).toISOString()};
test('fresh message: exact recipient, inbox, subject, timestamp and never previous IDs',()=>{
  assert.equal(freshMessage([row],new Set(),ACCOUNTS[0],now,now),row);
  for(const rejected of [{...row,to_email:ACCOUNTS[1]},{...row,inbox_id:INBOX+1},{...row,subject:'Other'},{...row,sent_at:'2020-01-01T00:00:00Z'},{...row,id:'../other'}]){
    assert.equal(freshMessage([rejected],new Set(),ACCOUNTS[0],now,now),null);
  }
  assert.equal(freshMessage([row],new Set(['9']),ACCOUNTS[0],now,now),null);
  assert.throws(()=>freshMessage([row,{...row,id:10}],new Set(),ACCOUNTS[0],now,now));
  assert.throws(()=>freshMessage([row],new Set(),'real@example.com',now,now));
});
const body='DEV synthetic account only.\nChallenge ID: 00000000-0000-4000-8000-000000000000\nVerification code: '+'a'.repeat(64)+'\nExpires (UTC): 2026-12-30T09:10:00Z\n';
test('proof requires the exact format, one proof, unexpired bounded TTL',()=>{
  assert.equal(parseProof(body,now).secret.length,64);
  assert.throws(()=>parseProof(body,now+11*60000));
  assert.throws(()=>parseProof(body.replace('DEV synthetic','real user'),now));
  assert.throws(()=>parseProof(body.replace('09:10','10:10'),now));
  assert.throws(()=>parseProof(body+'Challenge ID: 00000000-0000-4000-8000-000000000000\n',now));
});
test('sandbox requests are read-only, exact inbox, no redirects and credentials required', async()=>{
  const urls=[];const box=makeMailbox({account:'10',token:'fixture-only-token-12345',fetcher:async(url,options)=>{
    urls.push(url);assert.equal(options.redirect,'error');assert.equal(options.method,undefined);assert.equal(options.headers['Api-Token'],'fixture-only-token-12345');return new Response('[]');
  }});
  assert.deepEqual(await box.baseline(),new Set());
  assert.deepEqual(urls,['https://mailtrap.io/api/accounts/10/inboxes/5123209/messages']);
  assert.throws(()=>makeMailbox({account:'10/other',token:'fixture-only-token-12345'}));
});
