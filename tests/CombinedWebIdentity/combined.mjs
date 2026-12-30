// CI-only executable. Imports the exact checked-out YSuper-FE server modules.
// No live requests, DNS, secrets from deployment, or TLS relaxation.
import { readFile } from 'node:fs/promises';
import { createHash, randomBytes } from 'node:crypto';
import https from 'node:https';
import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';
import { resolve, sep } from 'node:path';

if(process.env.GITHUB_ACTIONS!=='true'||process.env.YSUPER_COMBINED_FIXTURE!=='isolated')
  throw Error('Combined CI fixture only.');
const fe=pathToFileURL(resolve(process.env.FIXTURE_FE_DIR)+sep);
const {makeBff, FE_ORIGIN, ISSUER, CLIENT, CALLBACK, SCOPE}=await import(new URL('server/identity-bff.mjs',fe));
const pg=createRequire(new URL('package.json',fe))('pg');
class FixtureCheck extends Error {}
const check=(condition,label)=>{if(!condition)throw new FixtureCheck(label);};
const issuer=new URL(ISSUER);
check(ISSUER==='https://ysuper-be-dev.onrender.com/'&&FE_ORIGIN==='https://ysuper-fe-dev.vercel.app'&&
  CALLBACK===FE_ORIGIN+'/api/auth-callback'&&CLIENT==='ysuper-web-dev'&&SCOPE==='openid offline_access profile.read profile.write','exact pinned origins and client');
const ca=await readFile(process.env.FIXTURE_CA);
const base={host:'127.0.0.1',port:5432,database:'ysuper_combined_ci',ssl:false,connectionTimeoutMillis:3000,query_timeout:5000};
const admin=new pg.Pool({...base,user:'ysuper_ci',password:'fixture_only_password'});
const env={YSUPER_BFF_ENABLED:'true',YSUPER_BFF_COOKIE_KEY:randomBytes(32).toString('base64url'),
  YSUPER_BFF_SERVICE_KEY:process.env.FIXTURE_SERVICE_KEY};
check(/^[A-Za-z0-9_-]{43}$/.test(env.YSUPER_BFF_SERVICE_KEY),'fixture service credential');
const VAULT=ISSUER+'identity/web-vault/v1/';
const SESSION='__Host-ysuper-web-session',BROWSER='__Host-ysuper-web-browser',TX='__Host-ysuper-oidc-tx';

// Only the exact pinned https authority is accepted. Socket target is literal
// loopback; SNI and Host remain canonical and Node validates SAN + fixture CA.
// Never use fetch/global agent, a proxy, DNS, or follow redirects.
function wire(url,opts={},serverName=issuer.hostname) {
  const u=new URL(url);
  check(u.origin===issuer.origin&&!u.username&&!u.password&&!u.hash,'local peer authority');
  return new Promise((resolve,reject)=>{
    const body=opts.body===undefined||opts.body===null?null:Buffer.from(String(opts.body));
    const headers=new Headers(opts.headers);
    headers.set('host',issuer.host);
    const method=opts.method||'GET';
    if(body!==null||method==='POST')headers.set('content-length',String(body?.length??0));
    const req=https.request({hostname:'127.0.0.1',port:5297,servername:serverName,ca,rejectUnauthorized:true,
      agent:false,method,path:u.pathname+u.search,headers:Object.fromEntries(headers),
      signal:opts.signal??AbortSignal.timeout(10000)},res=>{
      const parts=[];let bytes=0;
      res.on('data',chunk=>{bytes+=chunk.length;if(bytes>131072)req.destroy(Error('Fixture response too large'));else parts.push(chunk);});
      res.on('error',reject);
      res.on('end',()=>{
        const out=new Headers();
        for(let i=0;i<res.rawHeaders.length;i+=2)out.append(res.rawHeaders[i],res.rawHeaders[i+1]);
        const status=res.statusCode;
        resolve(new Response([204,205,304].includes(status)?null:Buffer.concat(parts),{status,headers:out}));
      });
    });
    req.on('error',reject);req.end(body??undefined);
  });
}
let stage='startup', tokenCalls=0,refreshCalls=0,revokeCalls=0, lastToken, holdRefresh;
const diagnostics=[];
const fetcher=async(url,opts)=>{
  check(opts.redirect==='error'&&opts.credentials==='omit','BFF request boundary');
  const refresh=url===ISSUER+'connect/token'&&opts.body?.get('grant_type')==='refresh_token';
  if(refresh){refreshCalls++;if(holdRefresh){holdRefresh.entered();await holdRefresh.resume;}}
  const response=await wire(url,opts);
  diagnostics.push(new URL(url).pathname+':'+response.status);
  if(url===ISSUER+'connect/token') {
    tokenCalls++;
    if(response.ok) lastToken=await response.clone().json(); // in memory only, never print
  }
  if(url===ISSUER+'api/v1/me/revoke-web-session')revokeCalls++;
  return response;
};
const vaultFetcher=async(url,opts)=>{
  check(url.startsWith(VAULT)&&opts.method==='POST'&&opts.redirect==='error'&&opts.credentials==='omit'&&
    new Headers(opts.headers).get('authorization')==='YSuper-Web-Bff '+env.YSUPER_BFF_SERVICE_KEY,'authenticated HTTPS vault transport');
  const response=await wire(url,opts);
  diagnostics.push(new URL(url).pathname+':'+response.status);
  return response;
};
const bffs=[0,1].map(()=>makeBff({env,fetcher,vaultFetcher}));
const readAuth=(bff,cookies='')=>bff.auth(new Request(FE_ORIGIN+'/api/auth',{headers: cookies?{cookie:cookies}:{}}));
const post=(bff,action,cookies='',origin=FE_ORIGIN,header='1')=>bff.auth(new Request(FE_ORIGIN+'/api/auth?action='+action,
  {method:'POST',headers:{origin,'x-ysuper-bff':header,...(cookies?{cookie:cookies}:{})}}));
const cb=(bff,url,cookies)=>bff.callback(new Request(url,{headers:{cookie:cookies}}));
const cookie=(response,name)=>response.headers.getSetCookie().find(c=>c.startsWith(name+'='))?.split(';')[0];
const sha=value=>createHash('sha256').update(value).digest('hex');
const json=async r=>{check(r.ok,'expected successful response');return r.json();};
const status=async(r,expected)=>check((await json(r)).status===expected,'BFF status '+expected);
function browser(){
  const jar=new Map();
  return async (url,opts={})=>{
    const headers=new Headers(opts.headers);
    if(jar.size)headers.set('cookie',[...jar.values()].join('; '));
    const response=await wire(url,{...opts,headers});
    for(const c of response.headers.getSetCookie()){
      const pair=c.split(';')[0],name=pair.split('=')[0];
      if(!pair.slice(name.length+1)||/;\s*max-age=0(?:;|$)/i.test(c))jar.delete(name);else jar.set(name,pair);
    }
    return response;
  };
}
const unescapeHTML=v=>v.replace(/&(#x[\da-f]+|#\d+|amp|quot|lt|gt|apos);/gi,(_,s)=>{
  if(s[0]==='#')return String.fromCodePoint(s[1].toLowerCase()==='x'?parseInt(s.slice(2),16):Number(s.slice(1)));
  return {amp:'&',quot:'"',lt:'<',gt:'>',apos:"'"}[s.toLowerCase()];
});
function codeLocation(response){
  const loc=response.headers.get('location');
  if(!loc)return null;
  const u=new URL(loc,ISSUER);
  return u.origin===FE_ORIGIN&&u.pathname==='/api/auth-callback'&&u.searchParams.has('code')?u:null;
}
async function login(bff,email,password,display,negative) {
  stage='BFF start '+display;
  const start=await post(bff,'start'); const payload=await json(start);
  const authorize=new URL(payload.authorize);
  check(authorize.origin===issuer.origin&&authorize.pathname==='/connect/authorize'&&
    authorize.searchParams.get('redirect_uri')===CALLBACK&&authorize.searchParams.get('client_id')===CLIENT&&
    authorize.searchParams.get('code_challenge_method')==='S256'&&!authorize.searchParams.has('code_verifier'),'real PKCE request');
  const bid=cookie(start,BROWSER),tx=cookie(start,TX);
  check(bid&&tx,'browser and transaction cookies');
  const csrfCookies=bid+'; '+tx;
  const visit=browser();
  stage='hosted login '+display;
  let loginPage=await visit(authorize.href,{headers:{accept:'text/html'}});
  check(loginPage.ok&&(await loginPage.text()).includes('id="login"'),'actual hosted login page');
  const csrf=await json(await visit(ISSUER+'identity/csrf'));
  const identityLogin=await visit(ISSUER+'identity/login',{method:'POST',headers:{origin:issuer.origin,'x-csrf-token':csrf.csrf,
    'content-type':'application/json'},body:JSON.stringify({email,password})});
  check(identityLogin.status===204,'actual credential sign-in');
  stage='native consent '+display;
  const consent=await visit(authorize.href,{headers:{accept:'text/html'}});
  const html=await consent.text();
  check(consent.ok&&html.includes('value="approve"')&&html.includes('value="deny"')&&consent.headers.has('content-security-policy'),'actual consent UI');
  // A real HTML form POST needs its exact Origin. The old no-referrer policy yields null.
  check(consent.headers.get('referrer-policy')==='strict-origin','native consent sends origin only, no path/query');
  const fields=new URLSearchParams();
  for(const m of html.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)">/g))fields.append(unescapeHTML(m[1]),unescapeHTML(m[2]));
  for(const [k,v] of authorize.searchParams)check(fields.get(k)===v,'consent exact request parameter '+k);
  check(fields.has('__RequestVerificationToken')&&fields.has('ysuper_consent'),'bound CSRF, consent proof');
  fields.set('ysuper_decision','approve');
  const submit=(f,origin=issuer.origin)=>visit(ISSUER+'connect/authorize',{method:'POST',headers:{origin,'content-type':'application/x-www-form-urlencoded'},body:f});
  if(negative){
    check(!codeLocation(await submit(fields,'https://wrong.example.invalid')),'cross-origin consent denied');
    check(!codeLocation(await submit(fields,'null')),'opaque-origin consent denied');
    const wrong=new URLSearchParams(fields);wrong.set('nonce','changed-nonce');
    check(!codeLocation(await submit(wrong)),'changed consent nonce denied');
  }
  const accepted=codeLocation(await submit(fields));
  check(accepted&&accepted.searchParams.get('state')===authorize.searchParams.get('state'),'actual authorization code');
  stage='BFF callback '+display;
  if(negative){
    const wrong=new URL(accepted);wrong.searchParams.set('state','invalid');
    const before=tokenCalls;
    check((await cb(bff,wrong,csrfCookies)).headers.get('location')===FE_ORIGIN+'/profile?identity=failed'&&tokenCalls===before,'wrong-state rejected before token exchange');
  }
  const returned=await cb(bff,accepted,csrfCookies);
  check(returned.headers.get('location')===FE_ORIGIN+'/profile','actual provider callback succeeds');
  const session=cookie(returned,SESSION),issued=lastToken;
  check(session&&/=[A-Za-z0-9_-]{43}$/.test(session)&&returned.headers.getSetCookie().every(x=>/Secure; HttpOnly; SameSite=Strict/.test(x)),
    'opaque secure session cookie');
  check(issued?.access_token&&issued?.refresh_token&&issued?.id_token&&issued.expires_in<=900,'real grant token shape');
  check(!returned.headers.getSetCookie().join(';').includes(issued.access_token),'no token exposed in browser cookie');
  const cookies=bid+'; '+session;
  const profile=await json(await readAuth(bff,cookies));
  check(profile.status==='signed_in'&&profile.profile.displayName===display&&Object.keys(profile.profile).sort().join(',')==='displayName,version','actual profile minimal response');
  if(negative){
    const before=tokenCalls;check((await cb(bffs[1],accepted,csrfCookies)).headers.get('location')===FE_ORIGIN+'/profile?identity=failed'&&tokenCalls===before,'one-time callback across BFF instances');
  }
  return {cookies,bid,session,issued,handle:session.split('=')[1]};
}
const provider=(access)=>wire(ISSUER+'api/v1/me',{headers:{authorization:'Bearer '+access,accept:'application/json'}});
const querySession=async handle=>(await admin.query('SELECT expires_at,state,ciphertext,revocation_ciphertext FROM public."IdentityWebSessions" WHERE id_digest=$1',[sha(handle)])).rows[0];

try{
  let wrongTls=false;
  try{await wire(ISSUER+'.well-known/openid-configuration',{},'wrong.example.invalid');}catch{wrongTls=true;}
  check(wrongTls,'wrong TLS name fails');
  check((await wire(ISSUER+'.well-known/openid-configuration')).ok,'canonical HTTPS CA/SAN accepted');
  stage='database boundaries';
  const grants=(await admin.query(`SELECT
    has_table_privilege('ysuper_runtime','public."IdentityWebSessions"','SELECT') AS read_sessions,
    has_table_privilege('ysuper_runtime','public."IdentityWebBrowsers"','SELECT') AS read_browsers,
    has_column_privilege('ysuper_runtime','public."IdentityWebSessions"','ciphertext','UPDATE') AS write_cipher,
    has_table_privilege('ysuper_runtime','public."IdentityWebSessions"','DELETE') AS delete_sessions,
    has_table_privilege('ysuper_runtime','public."IdentityWebBrowsers"','DELETE') AS delete_browsers,
    has_column_privilege('ysuper_runtime','public."IdentityWebSessions"','expires_at','UPDATE') AS rewrite_deadline,
    has_schema_privilege('ysuper_runtime','public','CREATE') AS create_schema,
    EXISTS(SELECT 1 FROM pg_roles WHERE rolname='ysuper_web_bff') AS frontend_role`)).rows[0];
  check(grants.read_sessions&&grants.read_browsers&&grants.write_cipher&&!grants.delete_sessions&&!grants.delete_browsers&&
    !grants.rewrite_deadline&&!grants.create_schema&&!grants.frontend_role,'runtime-only restricted vault grants');
  const gateway=(headers={},path='status')=>wire(VAULT+path,{method:'POST',headers:{
    'content-type':'application/json',...headers},body:JSON.stringify({browser:randomBytes(32).toString('base64url')})});
  const authorized={authorization:'YSuper-Web-Bff '+env.YSUPER_BFF_SERVICE_KEY};
  check((await gateway()).status===401,'missing service credential denied');
  check((await gateway({authorization:'YSuper-Web-Bff '+randomBytes(32).toString('base64url')})).status===401,'wrong service credential denied');
  check((await gateway({...authorized,origin:FE_ORIGIN})).status===400,'browser Origin denied');
  check((await gateway({...authorized,cookie:'fixture=1'})).status===400,'browser Cookie denied');
  check((await gateway(authorized,'status?fixture=1')).status===400,'query denied');
  check((await json(await gateway(authorized))).status==='signed_out','authenticated gateway bounded response');
  console.log('PASS runtime-only vault grants and authenticated HTTPS gateway boundary');
  check((await post(bffs[0],'start','','https://wrong.example.invalid')).status===400,'BFF cross-origin start denied');
  const a=await login(bffs[0],'combined-a@example.invalid',process.env.FIXTURE_PASSWORD_A,'Combined A',true);
  const b=await login(bffs[1],'combined-b@example.invalid',process.env.FIXTURE_PASSWORD_B,'Combined B',false);
  console.log('PASS actual HTTPS login, consent, PKCE callback, minimal profiles and wrong-state/replay denial');
  stage='browser ownership';
  check((await json(await readAuth(bffs[0],a.bid+'; '+b.session))).status!=='signed_in','cross-browser session denied');
  check((await json(await readAuth(bffs[1],a.cookies))).profile.displayName==='Combined A','shared vault across instances');
  stage='limited own-profile write';
  const edit=(cookies,body,origin=FE_ORIGIN)=>bffs[0].auth(new Request(FE_ORIGIN+'/api/auth?action=profile',{
    method:'POST',headers:{origin,'x-ysuper-bff':'1','content-type':'application/json',cookie:cookies},body:JSON.stringify(body)}));
  const ap=(await json(await readAuth(bffs[0],a.cookies))).profile;
  const bp=(await json(await readAuth(bffs[1],b.cookies))).profile;
  const input={displayName:'Combined A updated',version:ap.version};
  check((await edit(a.cookies,input,'https://wrong.example.invalid')).status===400,'cross-origin profile rejected');
  check((await edit(a.cookies,{...input,subject:'other'})).status===400,'subject override rejected');
  check((await edit(a.cookies,{...input,version:bp.version})).status===409,'different account version rejected');
  await status(await edit(a.cookies,input),'updated');
  check((await edit(a.cookies,input)).status===409,'stale edit rejected');
  const current=(await json(await readAuth(bffs[1],a.cookies))).profile;
  check(current.displayName==='Combined A updated'&&current.version!==ap.version,'actual BE update and new version visible across BFF instances');
  check((await json(await readAuth(bffs[1],b.cookies))).profile.displayName==='Combined B','other profile unchanged');
  await status(await edit(a.cookies,{displayName:'Combined A',version:current.version}),'updated');
  console.log('PASS actual HTTPS scoped own profile write, CSRF, subject override, stale version, cross-account isolation and restore');
  const saved=await querySession(a.handle);
  check(saved.state==='active'&&saved.ciphertext&&saved.revocation_ciphertext&&
    !saved.ciphertext.includes(a.issued.access_token)&&!saved.ciphertext.includes(a.issued.refresh_token),'encrypted vault and proof');
  stage='actual rotation';
  await admin.query('UPDATE public."IdentityWebSessions" SET access_expires_at=statement_timestamp()-interval \'1 second\' WHERE id_digest=$1',[sha(a.handle)]);
  await status(await readAuth(bffs[0],a.cookies),'refresh_due');
  check(refreshCalls===0,'GET never refreshes');
  check((await post(bffs[0],'refresh',a.cookies,FE_ORIGIN,'invalid')).status===400,'refresh CSRF denied');
  let enter,release;const entered=new Promise(r=>{enter=r;}),resume=new Promise(r=>{release=r;});
  holdRefresh={entered:enter,resume};
  const pending=post(bffs[0],'refresh',a.cookies);
  try{
    await Promise.race([entered,new Promise((_,reject)=>{const t=setTimeout(()=>reject(Error('No actual refresh')),15000);t.unref();})]);
    await status(await post(bffs[1],'refresh',a.cookies),'refreshing');
  }finally{release();holdRefresh=null;}
  await status(await pending,'refreshed');
  const rotated=lastToken,after=await querySession(a.handle);
  check(refreshCalls===1&&rotated.refresh_token!==a.issued.refresh_token&&rotated.access_token!==a.issued.access_token&&
    after.expires_at.getTime()===saved.expires_at.getTime(),'one actual provider rotation, absolute vault deadline unchanged');
  check((await provider(rotated.access_token)).ok,'rotated actual access accepted');
  check((await json(await readAuth(bffs[1],a.cookies))).profile.displayName==='Combined A','profile after refresh');
  console.log('PASS explicit serialized refresh, actual provider rotation, fixed vault deadline and profile');
  stage='actual family logout';
  check((await post(bffs[0],'logout',a.cookies,'https://wrong.example.invalid')).status===400,'logout CSRF denied');
  await status(await post(bffs[1],'logout',a.cookies),'signed_out');
  check(revokeCalls===1,'family revocation sent once');
  check([401,403].includes((await provider(rotated.access_token)).status),'revoked actual access denied');
  const reuse=await wire(ISSUER+'connect/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},
    body:new URLSearchParams({grant_type:'refresh_token',client_id:CLIENT,refresh_token:rotated.refresh_token})});
  check(reuse.status===400,'revoked actual refresh denied');
  await status(await readAuth(bffs[0],a.cookies),'signed_out');
  check((await json(await readAuth(bffs[0],b.cookies))).profile.displayName==='Combined B'&&(await provider(b.issued.access_token)).ok,'second account unaffected');
  await status(await post(bffs[0],'logout',b.cookies),'signed_out');
  console.log('PASS actual provider family logout, revoked access and refresh rejection, sibling account unaffected');
}catch(e){
  // No error objects, HTTP bodies, URLs, tokens, proofs, cookies or credentials in log.
  console.error('FAIL combined fixture at '+stage+(e instanceof FixtureCheck?' — '+e.message:''));
  console.error('Fixture HTTP status (paths only): '+diagnostics.slice(-12).join(', '));
  process.exitCode=1;
}finally{
  await admin.end();
}
