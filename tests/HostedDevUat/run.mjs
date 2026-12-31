// One-shot, real deployed DEV UAT. Not included in application runtime.
// Only synthetic accounts; passwords generated and kept in process memory.
import {randomBytes} from 'node:crypto';
import {createRequire} from 'node:module';
import {resolve} from 'node:path';
import {ACCOUNTS,makeMailbox} from './mailbox.mjs';
import {DEV_ORIGINS,preflight,openYmo,verifyIndependent,revokeLocal} from './miniapp.mjs';
import {verifyG6,G6_SCOPE} from './notifications.mjs';
const g4=process.env.YSUPER_DEV_UAT_G4==='true';
const g6=process.env.YSUPER_DEV_UAT_G6==='true';
const BE='https://ysuper-be-dev.onrender.com',FE='https://ysuper-fe-dev.vercel.app';
const sha=process.env.GITHUB_SHA, revision=/^[0-9a-f]{40}$/;
if(process.env.GITHUB_ACTIONS!=='true'||process.env.GITHUB_REPOSITORY!=='YSuperApp/YSuper-BE'||
   process.env.GITHUB_EVENT_NAME!=='push'||process.env.GITHUB_REF!=='refs/heads/dev'||
   process.env.GITHUB_REF_PROTECTED!=='true'||process.env.YSUPER_DEV_UAT!=='true'||!revision.test(sha??'')||(g4&&g6)||(g6&&process.env.YSUPER_DEV_UAT_G6_APPROVED!=='true')){
  console.error('DENIED: protected YSuper-BE DEV job only');process.exit(2);
}
let stage='preflight',browser;
let failed=false;
const sessions=[];
const check=(v)=>{if(!v)throw Error('assertion failed');};
function exact(page,origin,path){const u=new URL(page.url());check(u.origin===origin&&u.pathname===path);}
async function status(page){
  const data=await page.evaluate(async()=>{const r=await fetch('/api/auth',{cache:'no-store',redirect:'error'});return r.json();});
  check(data&&typeof data.status==='string');return data;
}
async function signout(page){
  await page.goto(FE+'/profile',{waitUntil:'domcontentloaded'});
  const button=page.getByRole('button',{name:'Đăng xuất',exact:true}).last();
  await page.getByText(/Bạn đang đăng nhập trên thiết bị này|Đăng nhập để sử dụng tài khoản YSuper|Phiên truy cập cần được làm mới|Phiên không còn hợp lệ/).first().waitFor({timeout:30000});
  if(await button.isVisible()){
    await button.click();await page.getByText('Đăng nhập để sử dụng tài khoản YSuper.',{exact:true}).waitFor({timeout:30000});
  }
  check((await status(page)).status==='signed_out');
}
async function layout(page){
  for(const width of [320,390,768,1024,1440]){
    await page.setViewportSize({width,height:900});
    await page.evaluate(()=>new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r))));
    check(await page.evaluate(()=>document.documentElement.scrollWidth<=document.documentElement.clientWidth+1));
  }
  await page.setViewportSize({width:390,height:844});
}
async function recoverAndLogin(email,mailbox){
  const context=await browser.newContext({viewport:{width:390,height:844},serviceWorkers:'block',ignoreHTTPSErrors:false});
  await context.route('**/*',route=>{
    const target=new URL(route.request().url());
    return (g4?DEV_ORIGINS:[BE,FE]).includes(target.origin)?route.continue():route.abort();
  });
  const page=await context.newPage();
  page.setDefaultTimeout(45000);page.setDefaultNavigationTimeout(45000);
  const record={context,page,original:null,loggedIn:false,needsRestore:false};sessions.push(record);
  stage='recovery request '+(email===ACCOUNTS[0]?'A':'B');
  const baseline=await mailbox.baseline();
  await page.goto(BE+'/identity/account?flow=recovery',{waitUntil:'domcontentloaded'});exact(page,BE,'/identity/account');
  const when=Date.now();
  await page.locator('#recovery-email').fill(email);
  await page.locator('#recovery button[type=submit]').click();
  await page.locator('#recovery [role=status]').filter({hasText:'Yêu cầu được tiếp nhận.'}).waitFor({timeout:45000});
  stage='fresh sandbox proof '+(email===ACCOUNTS[0]?'A':'B');
  const proof=await mailbox.proof(baseline,email,when);
  const password=randomBytes(24).toString('base64url');
  stage='reset synthetic password '+(email===ACCOUNTS[0]?'A':'B');
  await page.locator('#reset-id').fill(proof.challengeId);await page.locator('#reset-secret').fill(proof.secret);
  await page.locator('#reset-password').fill(password);await page.locator('#reset button[type=submit]').click();
  await page.locator('#reset [role=status]').filter({hasText:'Đã đặt lại mật khẩu.'}).waitFor({timeout:45000});
  delete proof.challengeId;delete proof.secret;
  stage='hosted guest UI';
  await page.goto(FE+'/profile',{waitUntil:'domcontentloaded'});exact(page,FE,'/profile');
  await page.getByText('Đăng nhập để sử dụng tài khoản YSuper.',{exact:true}).waitFor({timeout:45000});
  check((await status(page)).status==='signed_out');await layout(page);
  stage='real OIDC login';
  await page.getByRole('button',{name:'Đăng nhập',exact:true}).last().click();
  await page.waitForURL(u=>u.origin===BE&&u.pathname==='/connect/authorize');
  const u=new URL(page.url());
  check(u.searchParams.get('client_id')==='ysuper-web-dev'&&u.searchParams.get('redirect_uri')===FE+'/api/auth-callback'&&
    u.searchParams.get('code_challenge_method')==='S256'&&u.searchParams.get('scope')===(g6?G6_SCOPE:'openid offline_access profile.read profile.write'));
  await page.locator('#email').fill(email);await page.locator('#password').fill(password);
  await page.getByRole('button',{name:'Đăng nhập',exact:true}).click();
  const consent=page.getByRole('button',{name:'Đồng ý và tiếp tục',exact:true});
  await consent.waitFor({timeout:45000});exact(page,BE,'/connect/authorize');record.loggedIn=true;await consent.click();
  await page.waitForURL(u=>u.origin===FE&&u.pathname==='/profile'&&!u.searchParams.has('identity'),{timeout:45000});
  await page.getByText('Bạn đang đăng nhập trên thiết bị này.',{exact:true}).waitFor({timeout:45000});
  record.loggedIn=true;
  const auth=await status(page);check(auth.status==='signed_in'&&Object.keys(auth.profile).sort().join(',')==='displayName,version');
  const session=(await context.cookies(FE)).find(c=>c.name==='__Host-ysuper-web-session');
  check(session?.secure&&session.httpOnly&&session.sameSite==='Strict'&&/^[\w-]{43}$/.test(session.value));
  record.original=auth.profile.displayName;check(typeof record.original==='string'&&record.original.length>0);
  await layout(page);
  console.log('PASS synthetic recovery, real browser OIDC consent/PKCE, opaque secure session and responsive profile');
  return record;
}
async function edit(record,value){
  const p=record.page;
  await p.getByLabel('Tên hiển thị',{exact:true}).fill(value);
  await p.getByRole('button',{name:'Lưu tên hiển thị',exact:true}).click();
  // Input can match before request resolves: observe persisted profile via same-origin API after reload.
  const deadline=Date.now()+30000;
  while(Date.now()<deadline){
    const result=await status(p);
    if(result.status==='signed_in'&&result.profile.displayName===value)break;
    await new Promise(r=>setTimeout(r,700));
  }
  await p.reload({waitUntil:'domcontentloaded'});
  await p.getByText('Bạn đang đăng nhập trên thiết bị này.',{exact:true}).waitFor({timeout:30000});
  check((await status(p)).profile?.displayName===value);
}
try{
  const ready=await fetch(BE+'/health/ready',{redirect:'error',signal:AbortSignal.timeout(30000)});
  check(ready.ok&&ready.headers.get('X-YSuper-Revision')===sha);
  if(g4){stage='G4 exact enabled DEV preflight';await preflight();}
  if(g6){
    stage='G6 read-only enabled FE preflight';
    const guest=await fetch(FE+'/api/auth?action=notification-list',{method:'POST',redirect:'error',signal:AbortSignal.timeout(30000),headers:{Origin:FE,'Content-Type':'application/json','X-YSuper-BFF':'1'},body:'{"after":null}'});
    check(guest.status===401); // No recovery if FE notification gate is OFF.
  }
  stage='read-only sandbox access';
  const mailbox=makeMailbox({account:process.env.YSUPER_MAILTRAP_ACCOUNT,token:process.env.YSUPER_MAILTRAP_VIEWER_TOKEN});
  await mailbox.baseline(); // access must be proven before mutating either test account
  stage='Chromium launch';
  const require=createRequire(resolve(process.env.YSUPER_UAT_BROWSER_DIR,'package.json'));
  const {chromium}=require('playwright');
  browser=await chromium.launch({headless:true});
  const a=await recoverAndLogin(ACCOUNTS[0],mailbox);
  const b=await recoverAndLogin(ACCOUNTS[1],mailbox);
  stage='account isolation';check(a.original!==b.original);
  if(g6){
    stage='G6 actual owner/read/preference/negative browser checks';
    await verifyG6(a.page,b.page);
    console.log('PASS G6 hosted browser: fixed event once for A, B isolated, read idempotent, preference restored; separate outbox replay proof required');
    stage='G6 independent logout';await signout(a.page);a.loggedIn=false;
    check((await status(b.page)).status==='signed_in');await signout(b.page);b.loggedIn=false;
  }else if(g4){
    stage='G4 real launch A';await openYmo(a);
    stage='G4 real launch B';await openYmo(b);
    stage='G4 independent local and parent revocation';await verifyIndependent(a,b,{signout,status});
    console.log('PASS G4 hosted DEV: two real PKCE launches, one-time callback/bootstrap, distinct opaque leases, identity gate, independent local and parent revocation');
  }else{
  const marker='G3 UAT '+randomBytes(5).toString('hex');a.needsRestore=true;
  stage='profile edit A';await edit(a,marker);
  await a.page.goto(FE+'/',{waitUntil:'domcontentloaded'});
  await a.page.getByText(marker,{exact:false}).first().waitFor({timeout:30000});
  await a.page.goto(FE+'/profile',{waitUntil:'domcontentloaded'});
  await a.page.getByText('Bạn đang đăng nhập trên thiết bị này.',{exact:true}).waitFor({timeout:30000});
  await b.page.reload({waitUntil:'domcontentloaded'});
  await b.page.getByText('Bạn đang đăng nhập trên thiết bị này.',{exact:true}).waitFor({timeout:30000});
  check((await status(b.page)).profile?.displayName===b.original);
  stage='restore A';await edit(a,a.original);a.needsRestore=false;
  stage='logout A independent B';await signout(a.page);a.loggedIn=false;
  check((await status(b.page)).status==='signed_in'&&(await status(b.page)).profile?.displayName===b.original);
  stage='logout B';await signout(b.page);b.loggedIn=false;
  }
  stage='final exact revision';const final=await fetch(BE+'/health/ready',{redirect:'error',signal:AbortSignal.timeout(20000)});
  check(final.ok&&final.headers.get('X-YSuper-Revision')===sha);
  if(g6)console.log('PASS G6 exact BE revision after browser checks; gate requires separate operator proof');
  else if(!g4)console.log('PASS G3 hosted DEV: A edit persisted and restored, home/profile, B unaffected, independent logout, exact BE revision');
  else console.log('PASS G4 exact BE revision after hosted checks');
}catch{
  failed=true;console.error('FAIL hosted DEV UAT at '+stage);
}finally{
  for(const s of sessions){
    if(s.ymoGrant&&s.ymoPage){try{await revokeLocal(s);}catch{failed=true;console.error('FAIL cleanup: synthetic YMo lease revoke requires review');}delete s.ymoGrant;}
    if(g4&&s.loggedIn&&new URL(s.page.url()).origin!==FE){s.page=await s.context.newPage();}
    if(s.needsRestore&&s.loggedIn&&s.original){
      try{await s.page.goto(FE+'/profile',{waitUntil:'domcontentloaded'});await edit(s,s.original);s.needsRestore=false;}
      catch{failed=true;console.error('FAIL cleanup: synthetic profile restore requires review');}
    }
    if(s.loggedIn){try{await signout(s.page);}catch{failed=true;console.error('FAIL cleanup: synthetic session logout requires review');}}
    await s.context.close().catch(()=>{});
  }
  if(browser)await browser.close().catch(()=>{});
}
if(failed)process.exitCode=1;
