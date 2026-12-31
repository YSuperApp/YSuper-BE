// Hosted G4: only exact DEV origins, synthetic sessions from the existing UAT.
// Never print credentials, raw URLs, response bodies or subjects.
export const HOST='https://ysuper-fe-dev.vercel.app';
export const HOST_BE='https://ysuper-be-dev.onrender.com';
export const YMO='https://ymo-fe-user.vercel.app';
export const YMO_BE='https://ymo-be-devt.onrender.com';
export const DEV_ORIGINS=Object.freeze([HOST,HOST_BE,YMO,YMO_BE]);
const issuer=HOST_BE+'/';
const opaque=v=>typeof v==='string'&&/^[\w-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const subject=v=>typeof v==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
const assert=v=>{if(!v)throw Error('G4 assertion failed');};
const endpoint=(url,o,p)=>{const u=new URL(url);return u.origin===o&&u.pathname===p;};
export const denyStatus=s=>s===401||s===403||s===404;
export function validateLease(g,now=Date.now()){
  return !!g&&opaque(g.accessToken)&&g.tokenType==='Bearer'&&g.identity?.issuer===issuer&&subject(g.identity.subject)&&
    typeof g.expiresAt==='string'&&Date.parse(g.expiresAt)>now&&Date.parse(g.expiresAt)<=now+300000;
}
export function validateCallback(url){
 const u=new URL(url);return endpoint(url,YMO,'/api/superapp/callback')&&!u.hash&&
  [...u.searchParams.keys()].sort().join(',')==='code,state'&&opaque(u.searchParams.get('code'))&&opaque(u.searchParams.get('state'));
}
export async function preflight(fetcher=fetch){
 const call=(url,opts={})=>fetcher(url,{...opts,redirect:'manual',cache:'no-store',signal:AbortSignal.timeout(20000)});
 const catalog=await call(HOST_BE+'/api/mini-apps');assert(catalog.ok&&/no-store/i.test(catalog.headers.get('cache-control')??''));
 const apps=await catalog.json();assert(Array.isArray(apps)&&apps.length===1&&apps[0].slug==='ymo'&&apps[0].enabled===true);
 const available=await call(HOST+'/api/miniapp-ymo-availability');assert(available.ok&&(await available.json())?.enabled===true);
 const noIdentity=await call(YMO_BE+'/api/customer/identity');assert(denyStatus(noIdentity.status));
 const invalid=await call(YMO+'/api/superapp/callback?code=invalid&state=invalid');assert(invalid.status===400&&!invalid.headers.has('location'));
 // No service credentials supplied: exchange and introspection must never succeed.
 for(const url of [HOST_BE+'/api/mini-apps/ymo/exchange',HOST_BE+'/api/mini-apps/ymo/introspect',YMO_BE+'/api/customer/superapp/exchange']){
   const response=await call(url,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
   assert(!response.ok&&!response.headers.has('location')&&[400,401,403,404].includes(response.status));
 }
}
const postBff=(page,action,body)=>page.evaluate(async({action,body})=>{
 const res=await fetch('/api/superapp/'+action,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
  headers:{'X-YMo-Bff':'1',...(body?{'Content-Type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})});return res.status;
},{action,body});
export async function leaseStatus(grant,fetcher=fetch){
 const r=await fetcher(YMO_BE+'/api/customer/identity',{headers:{Authorization:'Bearer '+grant.accessToken},redirect:'error',cache:'no-store',signal:AbortSignal.timeout(15000)});
 if(!r.ok)return {status:r.status};
 return {status:r.status,identity:await r.json()};
}
const same=(a,b)=>a?.issuer===b?.issuer&&a?.subject===b?.subject;
export async function openYmo(record){
 const page=record.page;
 // Fixed, non-secret checkpoints: never print the exception, URL, token, response or subject.
 let checkpoint='host home';
 try{
  await page.goto(HOST+'/',{waitUntil:'domcontentloaded'});
  await page.getByText(record.original,{exact:false}).first().waitFor({timeout:30000});
  const cb=page.waitForResponse(r=>endpoint(r.url(),YMO,'/api/superapp/callback'),{timeout:45000});
  const boot=page.waitForResponse(r=>endpoint(r.url(),YMO,'/api/superapp/bootstrap')&&r.request().method()==='POST',{timeout:45000});
  const identity=page.waitForResponse(r=>endpoint(r.url(),YMO_BE,'/api/customer/identity')&&r.request().method()==='GET'&&r.status()===200,{timeout:45000});
  const pending=Promise.all([cb,boot]);pending.catch(()=>{});identity.catch(()=>{});
  checkpoint='launch click';
  await page.getByText('Đặt xe',{exact:true}).first().click();
  checkpoint='callback and bootstrap responses';
  const [callback,bootstrap]=await pending;
  checkpoint='callback contract';
  assert(validateCallback(callback.url())&&callback.status()===303);
  checkpoint='bootstrap response';
  assert(bootstrap.ok());
  checkpoint='bootstrap lease contract';
  const grant=await bootstrap.json();assert(validateLease(grant));
  // Preserve the validated lease for existing revoke cleanup even if identity fails or times out.
  record.ymoGrant=grant;record.ymoPage=page;
  checkpoint='identity response';
  const verified=await identity;assert(verified.ok());
  checkpoint='identity binding';
  assert(same(grant.identity,await verified.json()));
  checkpoint='transient cookie clearance';
  const browserCookies=await record.context.cookies(YMO);
  assert(!browserCookies.some(c=>c.name==='__Host-ymo-d012-tx'||c.name==='__Host-ymo-d012-bootstrap'));
  checkpoint='clean destination';
  const here=new URL(page.url());assert(here.origin===YMO&&here.pathname==='/'&&!here.search&&!here.hash);
  checkpoint='callback replay denial';
  const replay=await record.context.request.get(callback.url(),{maxRedirects:0,timeout:15000});
  assert(replay.status()===400&&!replay.headers()['location']);
  checkpoint='bootstrap replay denial';
  assert(await postBff(page,'bootstrap',null)===401);
  return grant;
 }catch{
  console.error('FAIL G4 launch checkpoint: '+checkpoint);
  throw Error('G4 launch checkpoint failed: '+checkpoint);
 }
}
export async function revokeLocal(record){
 assert(record.ymoGrant&&record.ymoPage);
 assert(await postBff(record.ymoPage,'revoke',{lease:record.ymoGrant.accessToken})===200);
 const r=await leaseStatus(record.ymoGrant);assert(r.status===401||r.status===403);
}
export async function verifyIndependent(a,b,{signout,status}){
 assert(a.ymoGrant&&b.ymoGrant&&a.ymoGrant.accessToken!==b.ymoGrant.accessToken&&!same(a.ymoGrant.identity,b.ymoGrant.identity));
 let r=await leaseStatus(a.ymoGrant);assert(r.status===200&&same(r.identity,a.ymoGrant.identity));
 r=await leaseStatus(b.ymoGrant);assert(r.status===200&&same(r.identity,b.ymoGrant.identity));
 // Host pages share the host cookie only within their isolated context.
 a.page=await a.context.newPage();await a.page.goto(HOST+'/profile',{waitUntil:'domcontentloaded'});
 b.page=await b.context.newPage();await b.page.goto(HOST+'/profile',{waitUntil:'domcontentloaded'});
 await revokeLocal(a);delete a.ymoGrant;
 assert((await status(a.page)).status==='signed_in');
 r=await leaseStatus(b.ymoGrant);assert(r.status===200&&same(r.identity,b.ymoGrant.identity));
 await signout(b.page);b.loggedIn=false;
 r=await leaseStatus(b.ymoGrant);assert(r.status===401||r.status===403);delete b.ymoGrant;
 assert((await status(a.page)).status==='signed_in');
 await signout(a.page);a.loggedIn=false;
}
