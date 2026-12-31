// G6 is deliberately separate from G3/G4. One fixed synthetic event, no booking or credential.
export const G6_EVENT='a61d6de7-5bec-4cc8-91cb-54bef786b720';
export const G6_SCOPE='openid offline_access profile.read profile.write notifications.read notifications.write';
const assert=(value)=>{if(!value)throw Error('G6 assertion failed');};
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
export async function callNotification(page,action,body){
 const r=await page.evaluate(async ({action,body})=>{
  const response=await fetch('/api/auth?action=notification-'+action,{
   method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',
   headers:{'Content-Type':'application/json','X-YSuper-BFF':'1'},body:JSON.stringify(body)});
  return {code:response.status,data:await response.json()};
 },{action,body});
 return r;
}
async function list(call,page){
 let after=null, first, items=[];
 for(let n=0;n<10;n++){
  const r=await call(page,'list',{after});assert(r.code===200);
  const v=r.data;assert(v&&Array.isArray(v.items)&&v.items.length<=20&&typeof v.tripUpdatesEnabled==='boolean'&&Number.isSafeInteger(v.unread)&&v.unread>=0);
  first??=v;items.push(...v.items);
  if(v.nextCursor===null){assert(new Set(items.map(i=>i.id)).size===items.length);return {items,unread:first.unread,enabled:first.tripUpdatesEnabled};}
  assert(typeof v.nextCursor==='string'&&v.nextCursor!==after);after=v.nextCursor;
 }
 throw Error('G6 pagination bound exceeded');
}
export async function verifyG6(a,b,{call=callNotification,wait=delay,attempts=30}={}){
 let ap,bp; // Wait only for existing seed and worker; never insert or send another event.
 for(let n=0;n<attempts;n++){
  ap=await list(call,a);bp=await list(call,b);
  if(ap.items.some(i=>i.id===G6_EVENT))break;
  if(n+1<attempts)await wait(2000);
 }
 assert(ap.items.filter(i=>i.id===G6_EVENT).length===1&&ap.items.find(i=>i.id===G6_EVENT).type==='trip.completed');
 assert(!bp.items.some(i=>i.id===G6_EVENT));
 assert((await call(b,'read',{id:G6_EVENT})).code===404);
 const original=bp.enabled;
 // Preference mutation is only on the second approved synthetic subject. Always restore.
 try{
  assert((await call(b,'preferences',{tripUpdatesEnabled:false})).code===200);
  assert((await list(call,b)).enabled===false);
  const before=await list(call,a);const alreadyRead=before.items.find(i=>i.id===G6_EVENT).read;
  assert((await call(a,'read',{id:G6_EVENT})).code===200);
  assert((await call(a,'read',{id:G6_EVENT})).code===200);
  const after=await list(call,a);
  assert(after.items.filter(i=>i.id===G6_EVENT).length===1&&after.items.find(i=>i.id===G6_EVENT).read===true);
  assert(after.unread===before.unread-(alreadyRead?0:1));
  assert(!(await list(call,b)).items.some(i=>i.id===G6_EVENT));
 }finally{
  assert((await call(b,'preferences',{tripUpdatesEnabled:original})).code===200);
  assert((await list(call,b)).enabled===original);
 }
}
