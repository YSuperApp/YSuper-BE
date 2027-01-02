import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {EventEmitter} from 'node:events';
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
const base=(url,opts={})=> {
 if(url===HOST_BE+'/api/mini-apps')return response(200,[{slug:'ymo',displayName:'YMo',enabled:true}],{'Cache-Control':'no-store'});
 if(url===HOST+'/api/miniapp-ymo-availability')return response(200,{enabled:true});
 if(url===YMO_BE+'/api/customer/identity'&&opts.method==='OPTIONS')return response(204,null,{
   'Access-Control-Allow-Origin':YMO,'Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'Authorization',
 });
 if(url===YMO_BE+'/api/customer/identity')return response(401,null);
 if(url===YMO+'/api/superapp/callback?code=invalid&state=invalid')return response(400,null);
 return response(401,null);
};
test('preflight requires both enabled signals and anonymous/confidential denial; exact DEV only',async()=>{
 const seen=[];
 await preflight(async(url,opts)=>{seen.push(url);assert.equal(opts.redirect,'manual');assert.ok([HOST,HOST_BE,YMO,YMO_BE].includes(new URL(url).origin));return base(url,opts);});
 assert.equal(seen.length,8);
 await assert.rejects(preflight(async(url,opts)=>url===HOST+'/api/miniapp-ymo-availability'?response(200,{enabled:false}):base(url,opts)));
 await assert.rejects(preflight(async(url,opts)=>url.endsWith('/exchange')?response(200,{}):base(url,opts)));
 for(const result of [
   response(502,null),
   response(204,null,{'Access-Control-Allow-Origin':'*','Access-Control-Allow-Methods':'GET','Access-Control-Allow-Headers':'authorization'}),
   response(204,null,{'Access-Control-Allow-Origin':YMO,'Access-Control-Allow-Methods':'GET'}),
 ]){
   const checkpoints=[];
   await assert.rejects(preflight(async(url,opts)=>{
     if(url===YMO_BE+'/api/customer/identity'&&opts.method==='OPTIONS'){
       assert.equal(opts.headers.Origin,YMO);
       assert.equal(opts.headers['Access-Control-Request-Method'],'GET');
       assert.equal(opts.headers['Access-Control-Request-Headers'],'authorization');
       return result;
     }
     return base(url,opts);
   },checkpoint=>checkpoints.push(checkpoint)),/YMo identity CORS preflight failed/);
   assert.equal(checkpoints.at(-1),'YMo identity CORS (HTTP '+result.status+')');
 }
});
test('lease identity lookup does not redirect or use cookies and never accepts a success from a different origin',async()=>{
 const g=grant();
 const r=await leaseStatus(g,async(url,o)=>{assert.equal(url,YMO_BE+'/api/customer/identity');assert.equal(o.redirect,'error');assert.deepEqual(o.headers,{Authorization:'Bearer '+g.accessToken});return response(200,g.identity);});
 assert.deepEqual(r,{status:200,identity:g.identity});
 assert.deepEqual(await leaseStatus(g,async()=>response(401,null)),{status:401});
});

test('launch failure reports a fixed checkpoint and observed HTTP statuses only',async()=>{
  let observe;
  const reports=[];
  const marker=new Error('unreported browser error');
  const signal=(url,method,status)=>observe({url:()=>url,request:()=>({method:()=>method}),status:()=>status});
  const page={
    on(event,listener){assert.equal(event,'response');observe=listener;},
    off(event,listener){assert.equal(event,'response');assert.equal(listener,observe);observe=undefined;},
    async goto(){
      signal(HOST+'/api/auth?action=miniapp-launch','POST',200);
      signal(HOST+'/api/auth?action=profile','POST',200);
      signal(YMO+'/api/superapp/callback?code=fixture-code&state=fixture-state','GET',401);
      signal(YMO_BE+'/api/customer/identity','OPTIONS',204);
      signal(YMO_BE+'/api/customer/identity','GET',503);
      throw marker;
    },
  };
  await assert.rejects(openYmo({page},(...values)=>reports.push(values)),error=>error===marker);
  assert.deepEqual(reports,[['open YSuper home',{'host launch':200,'YMo callback':401,'YMo identity':503}]]);
  assert.equal(observe,undefined);
});

test('an irrecoverable YMo response identifies the failed hop without waiting for later responses',async()=>{
  for(const scenario of [
    {failed:'validate YMo callback',callback:401,bootstrap:null},
    {failed:'validate YMo bootstrap response',callback:303,bootstrap:503},
    {failed:'validate YMo bootstrap lease',callback:303,bootstrap:200},
    {failed:'wait for YMo callback, bootstrap and identity',callback:303,bootstrap:200,lease:grant()},
  ]){
    const page=new EventEmitter();
    page.goto=async()=>{};
    let waits=0, rejectIdentity;
    page.waitForResponse=predicate=>new Promise((resolve,reject)=>{
      if(++waits===3)rejectIdentity=reject;
      const listener=response=>{if(predicate(response)){page.off('response',listener);resolve(response);}};
      page.on('response',listener);
    });
    const emit=(url,method,status)=>page.emit('response',{
      url:()=>url,request:()=>({method:()=>method}),status:()=>status,ok:()=>status>=200&&status<300,json:async()=>scenario.lease??{},
    });
    page.getByText=(text,{exact})=>({first:()=>({
      waitFor:async()=>{assert.equal(text,'Fixture A');assert.equal(exact,false);},
      async click(){
        assert.equal(text,'Đặt xe');assert.equal(exact,true);
        emit(YMO+'/api/superapp/callback?code='+handle()+'&state='+handle(),'GET',scenario.callback);
        if(scenario.bootstrap!==null)emit(YMO+'/api/superapp/bootstrap','POST',scenario.bootstrap);
        if(scenario.lease)queueMicrotask(()=>rejectIdentity(new Error('fixture identity timeout')));
      },
    })});
    const reports=[];
    const record={page,original:'Fixture A'};
    const result=openYmo(record,(...report)=>reports.push(report));
    const outcome=await Promise.race([result.then(()=>null,()=> 'failed'),new Promise(resolve=>setImmediate(resolve,'waiting'))]);
    assert.equal(outcome,'failed');
    assert.equal(reports[0][0],scenario.failed);
    assert.equal(reports[0][1]['YMo callback'],scenario.callback);
    if(scenario.bootstrap!==null)assert.equal(reports[0][1]['YMo bootstrap'],scenario.bootstrap);
    assert.equal(record.ymoGrant,scenario.lease);
  }
});
