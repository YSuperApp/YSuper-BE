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
export async function preflight(fetcher=fetch,reportCheckpoint=()=>{}){
 const call=async(label,url,opts={})=>{
   reportCheckpoint(label);
   const response=await fetcher(url,{...opts,redirect:'manual',cache:'no-store',signal:AbortSignal.timeout(20000)});
   reportCheckpoint(label+' (HTTP '+response.status+')');
   return response;
 };
 const catalog=await call('YSuper catalog',HOST_BE+'/api/mini-apps');assert(catalog.ok&&/no-store/i.test(catalog.headers.get('cache-control')??''));
 const apps=await catalog.json();assert(Array.isArray(apps)&&apps.length===1&&apps[0].slug==='ymo'&&apps[0].enabled===true);
 const available=await call('YSuper web availability',HOST+'/api/miniapp-ymo-availability');assert(available.ok&&(await available.json())?.enabled===true);
 const identityUrl=YMO_BE+'/api/customer/identity';
 const cors=await call('YMo identity CORS',identityUrl,{method:'OPTIONS',headers:{
   Origin:YMO,'Access-Control-Request-Method':'GET','Access-Control-Request-Headers':'authorization',
 }});
 const allows=(header,value)=>(cors.headers.get(header)??'').split(',').some(item=>item.trim().toLowerCase()===value);
 if(!cors.ok||cors.headers.get('access-control-allow-origin')!==YMO||
    !allows('access-control-allow-methods','get')||!allows('access-control-allow-headers','authorization')){
   throw Error('YMo identity CORS preflight failed');
 }
 const noIdentity=await call('YMo anonymous identity',identityUrl);assert(denyStatus(noIdentity.status));
 const invalid=await call('YMo invalid callback',YMO+'/api/superapp/callback?code=invalid&state=invalid');
 assert(invalid.status===400&&!invalid.headers.has('location'));
 // No service credentials supplied: exchange and introspection must never succeed.
 for(const [label,url] of [
   ['YSuper anonymous exchange',HOST_BE+'/api/mini-apps/ymo/exchange'],
   ['YSuper anonymous introspection',HOST_BE+'/api/mini-apps/ymo/introspect'],
   ['YMo anonymous exchange',YMO_BE+'/api/customer/superapp/exchange'],
 ]){
   const response=await call(label,url,{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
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
const launchResponses=[
  {label:'host launch',origin:HOST,path:'/api/auth',method:'POST',search:'?action=miniapp-launch'},
  {label:'YMo start',origin:YMO,path:'/api/superapp/start',method:'GET'},
  {label:'host handshake',origin:HOST,path:'/api/miniapp-ymo',method:'GET'},
  {label:'host authorize',origin:HOST,path:'/api/auth',method:'POST',search:'?action=miniapp-ymo'},
  {label:'YMo callback',origin:YMO,path:'/api/superapp/callback',method:'GET'},
  {label:'YMo bootstrap',origin:YMO,path:'/api/superapp/bootstrap',method:'POST'},
  {label:'YMo identity',origin:YMO_BE,path:'/api/customer/identity',method:'GET'},
];
export async function openYmo(record,reportFailure){
  const page=record.page;
  const statuses=new Map();
  let checkpoint='open YSuper home';
  let rejectedCheckpoint;
  const requireResponse=(response,isValid,step)=>{
    if(!isValid(response)){
      rejectedCheckpoint??=step;
      throw Error('G4 response rejected');
    }
    return response;
  };
  const observe=response=>{
    const url=new URL(response.url());
    const method=response.request().method();
    const match=launchResponses.find(item=>item.origin===url.origin&&item.path===url.pathname&&item.method===method&&
      (item.search===undefined||item.search===url.search));
    if(match&&!statuses.has(match.label))statuses.set(match.label,response.status());
  };
  page.on('response',observe);
  try{
    await page.goto(HOST+'/',{waitUntil:'domcontentloaded'});
    checkpoint='wait for signed-in YSuper home';
    await page.getByText(record.original,{exact:false}).first().waitFor({timeout:30000});
    // Watch only exact endpoint responses; all values stay in process memory.
    const cb=page.waitForResponse(r=>endpoint(r.url(),YMO,'/api/superapp/callback')&&r.request().method()==='GET',{timeout:45000})
      .then(r=>requireResponse(r,r=>r.status()===303&&validateCallback(r.url()),'validate YMo callback'));
    const boot=page.waitForResponse(r=>endpoint(r.url(),YMO,'/api/superapp/bootstrap')&&r.request().method()==='POST',{timeout:45000})
      .then(async r=>{
        requireResponse(r,r=>r.ok(),'validate YMo bootstrap response');
        let grant;
        try{grant=await r.json();}catch{
          rejectedCheckpoint??='parse YMo bootstrap lease';
          throw Error('G4 response rejected');
        }
        requireResponse(grant,validateLease,'validate YMo bootstrap lease');
        // Retain a valid lease for cleanup even if the separate identity request fails.
        record.ymoGrant=grant;record.ymoPage=page;
        return grant;
      });
    const identity=page.waitForResponse(r=>endpoint(r.url(),YMO_BE,'/api/customer/identity')&&r.request().method()==='GET'&&r.status()===200,{timeout:45000});
    const pending=Promise.all([cb,boot,identity]);pending.catch(()=>{});
    checkpoint='click the ride service';
    await page.getByText('Đặt xe',{exact:true}).first().click();
    checkpoint='wait for YMo callback, bootstrap and identity';
    const [callback,grant,verified]=await pending;
    checkpoint='match YMo REST identity to lease identity';
    assert(same(grant.identity,await verified.json()));
    checkpoint='confirm YMo bridge cookies were cleared';
    const browserCookies=await record.context.cookies(YMO);
    assert(!browserCookies.some(c=>c.name==='__Host-ymo-d012-tx'||c.name==='__Host-ymo-d012-bootstrap'));
    checkpoint='confirm YMo landed on a clean home URL';
    const here=new URL(page.url());assert(here.origin===YMO&&here.pathname==='/'&&!here.search&&!here.hash);
    // A replay must fail without using any raw lease in a URL.
    checkpoint='reject YMo callback replay';
    const replay=await record.context.request.get(callback.url(),{maxRedirects:0,timeout:15000});
    assert(replay.status()===400&&!replay.headers()['location']);
    checkpoint='reject YMo bootstrap replay';
    assert(await postBff(page,'bootstrap',null)===401);
    return grant;
  }catch(error){
    reportFailure(rejectedCheckpoint??checkpoint,Object.fromEntries(statuses));
    throw error;
  }finally{
    page.off('response',observe);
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
