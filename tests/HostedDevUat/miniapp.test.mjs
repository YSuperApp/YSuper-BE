import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {validateLease,validateCallback,preflight,leaseStatus,openYmo,HOST,HOST_BE,YMO,YMO_BE} from './miniapp.mjs';
const handle=()=>randomBytes(32).toString('base64url');
const now=Date.now();
const grant=()=>({accessToken:handle(),tokenType:'Bearer',expiresAt:new Date(now+90000).toISOString(),identity:{issuer:HOST_BE+'/',subject:'12345678-1234-1234-1234-123456789abc'}});
test('lease must be distinct opaque handle, bounded expiry, exact subject and issuer',()=>{
 const g=grant();assert.equal(validateLease(g,now),true);
 for(const bad of [{...g,accessToken:'a.b.c'},{...g,expiresAt:new Date(now+300001).toISOString()},
  {...g,expiresAt:new Date(now).toISOString()},{...g,identity:{...g.identity,issuer:YMO_BE+'/'}},
  {...g,identity:{...g.identity,subject:'00000000-0000-0000-0000-000000000000'}}])assert.equal(validateLease(bad,now),false);
});
test('callback admits only exact origin and code/state, not tokens, duplicated fields nor external redirects',()=>{
 const u=YMO+'/api/superapp/callback?code='+handle()+'&state='+handle();
 assert.equal(validateCallback(u),true);
 for(const bad of [u+'&access_token='+handle(),u+'&state='+handle(),u+'#x',u.replace(YMO,HOST),u.replace('/callback','/start')])assert.equal(validateCallback(bad),false);
});
const response=(status,data,headers={})=>new Response(data===null?null:JSON.stringify(data),{status,headers:{'Content-Type':'application/json',...headers}});
const base=(url)=> {
 if(url===HOST_BE+'/api/mini-apps')return response(200,[{slug:'ymo',displayName:'YMo',enabled:true}],{'Cache-Control':'no-store'});
 if(url===HOST+'/api/miniapp-ymo-availability')return response(200,{enabled:true});
 if(url===YMO_BE+'/api/customer/identity')return response(401,null);
 if(url===YMO+'/api/superapp/callback?code=invalid&state=invalid')return response(400,null);
 return response(401,null);
};
test('preflight requires both enabled signals and anonymous/confidential denial; exact DEV only',async()=>{
 const seen=[];
 await preflight(async(url,opts)=>{seen.push(url);assert.equal(opts.redirect,'manual');assert.ok([HOST,HOST_BE,YMO,YMO_BE].includes(new URL(url).origin));return base(url);});
 assert.equal(seen.length,7);
 await assert.rejects(preflight(async(url)=>url===HOST+'/api/miniapp-ymo-availability'?response(200,{enabled:false}):base(url)));
 await assert.rejects(preflight(async(url)=>url.endsWith('/exchange')?response(200,{}):base(url)));
});
test('lease identity lookup does not redirect or use cookies and never accepts a success from a different origin',async()=>{
 const g=grant();
 const r=await leaseStatus(g,async(url,o)=>{assert.equal(url,YMO_BE+'/api/customer/identity');assert.equal(o.redirect,'error');assert.deepEqual(o.headers,{Authorization:'Bearer '+g.accessToken});return response(200,g.identity);});
 assert.deepEqual(r,{status:200,identity:g.identity});
 assert.deepEqual(await leaseStatus(g,async()=>response(401,null)),{status:401});
});

function launchFixture(overrides={}){
 const g=grant();
 const cbUrl=YMO+'/api/superapp/callback?code='+handle()+'&state='+handle();
 const replies=[
  {url:()=>cbUrl,status:()=>303},
  {ok:()=>true,json:async()=>g},
  {ok:()=>true,json:async()=>overrides.identity??g.identity}
 ];
 let idx=0;
 const page={
  goto:async()=>{},
  getByText:()=>({first:()=>({waitFor:async()=>{},click:async()=>{}})}),
  waitForResponse:()=>{const i=idx++;return i===2&&overrides.identityTimeout?Promise.reject(Error('private diagnostic must not appear')):Promise.resolve(replies[i]);},
  url:()=>overrides.destination??YMO+'/',
  evaluate:async()=>overrides.bootstrapReplayStatus??401
 };
 const context={
  cookies:async()=>overrides.cookies??[],
  request:{get:async(url,opts)=>{assert.equal(url,cbUrl);assert.equal(opts.maxRedirects,0);return {status:()=>overrides.callbackReplayStatus??400,headers:()=>({})};}}
 };
 return {record:{page,context,original:'fixture'},g};
}
test('G4 launch preserves exact callback, identity, cookie, URL and replay checks for a valid fixture',async()=>{
 const {record,g}=launchFixture();assert.deepEqual(await openYmo(record),g);assert.equal(record.ymoGrant,g);assert.equal(record.ymoPage,record.page);
});
test('G4 launch reports only fixed checkpoints and retains lease for cleanup on post-bootstrap failure',async(t)=>{
 const cases=[
  [{identityTimeout:true},'identity response'],
  [{identity:{issuer:HOST_BE+'/',subject:'99999999-9999-9999-9999-999999999999'}},'identity binding'],
  [{cookies:[{name:'__Host-ymo-d012-bootstrap'}]},'transient cookie clearance'],
  [{destination:YMO+'/?superapp=resume'},'clean destination'],
  [{callbackReplayStatus:303},'callback replay denial'],
  [{bootstrapReplayStatus:200},'bootstrap replay denial']
 ];
 const reported=[];t.mock.method(console,'error',m=>reported.push(m));
 for(const [options,checkpoint] of cases){
  const {record,g}=launchFixture(options);
  await assert.rejects(openYmo(record),{message:'G4 launch checkpoint failed: '+checkpoint});
  assert.equal(record.ymoGrant,g);assert.equal(record.ymoPage,record.page);
  assert.equal(reported.pop(),'FAIL G4 launch checkpoint: '+checkpoint);
 }
 assert.deepEqual(reported,[]);
});
