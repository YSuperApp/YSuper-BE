import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {validateLease,validateCallback,preflight,leaseStatus,HOST,HOST_BE,YMO,YMO_BE} from './miniapp.mjs';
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
