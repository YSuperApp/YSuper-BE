// Exercise exact embedded JS without a live site, actual user data or browser credentials.
import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { readFile } from 'node:fs/promises';
const source = await readFile(new URL('../Modules/Identity/Endpoints/IdentityInteractionPage.cs',import.meta.url),'utf8');
const script = source.split('public static IResult AccountScript()=>Results.Content("""')[1].split('""","text/javascript')[0];
const specs={register:['email','password','displayName'],verify:['challengeId','secret','password'],resend:['email'],recovery:['email'],reset:['challengeId','secret','password']};
function setup({status=202,fail=false,csrfOk=true,csrfPause}={}) {
  let pagehide;const requests=[];const forms={};
  for(const [name,fields] of Object.entries(specs)){
    const fieldset={disabled:true},feedback={textContent:''},elements=Object.fromEntries(fields.map(k=>[k,{value:`synthetic-${k}`} ]));
    forms[name]={elements,fieldset,feedback,reset(){for(const element of Object.values(elements))element.value='';},
      querySelector(k){return k==='fieldset'?fieldset:feedback},addEventListener(event,fn){assert.equal(event,'submit');this.submit=fn;}};
  }
  vm.runInNewContext(script,{document:{getElementById:id=>forms[id],forms:Object.values(forms)},window:{addEventListener(event,fn){assert.equal(event,'pagehide');pagehide=fn;}},
    fetch:async(url,opts)=>{requests.push({url,opts});if(url==='/identity/csrf'){if(csrfPause)await csrfPause;return {ok:csrfOk,json:async()=>({csrf:'synthetic-csrf'})}};
      if(fail)throw Error('synthetic-secret-not-for-ui');return {status};}});
  for(const form of Object.values(forms))assert.equal(form.fieldset.disabled,false);
  const submit=name=>forms[name].submit({preventDefault(){}});
  return {forms,requests,submit,pagehide};
}
for(const [name,fields] of Object.entries(specs))test(`${name}: strict own-origin action, allowlisted payload, no residual secret`,async()=>{
  const f=setup({status:['verify','reset'].includes(name)?204:202});await f.submit(name);
  assert.equal(f.requests.length,2);assert.equal(f.requests[0].url,'/identity/csrf');assert.equal(f.requests[1].url,`/identity/${name}`);
  const opts=f.requests[1].opts;assert.equal(opts.method,'POST');assert.equal(opts.credentials,'same-origin');assert.equal(opts.redirect,'error');assert.equal(opts.cache,'no-store');
  assert.equal(opts.headers['X-CSRF-TOKEN'],'synthetic-csrf');assert.deepEqual(Object.keys(JSON.parse(opts.body)).sort(),[...fields].sort());
  assert.equal(f.forms[name].fieldset.disabled,false);for(const key of fields)assert.equal(f.forms[name].elements[key].value,'');
  assert.match(f.forms[name].feedback.textContent,/tiếp nhận|Đã xác minh|Đã đặt lại/);
});
test('network failure, rejected CSRF and rate limiting are generic; no secrets remain',async()=>{
  const first=setup({fail:true});await first.submit('reset');assert.equal(first.requests.length,2);assert.doesNotMatch(first.forms.reset.feedback.textContent,/synthetic|secret/);
  for(const name of ['challengeId','secret','password'])assert.equal(first.forms.reset.elements[name].value,'');
  const csrf=setup({csrfOk:false});await csrf.submit('register');assert.equal(csrf.requests.length,1);assert.equal(csrf.forms.register.elements.password.value,'');
  const limited=setup({status:429});await limited.submit('verify');assert.match(limited.forms.verify.feedback.textContent,/chờ/);assert.equal(limited.forms.verify.elements.secret.value,'');
});
test('one action in flight, no duplicate send, pagehide scrubs pending private codes',async()=>{
  let release;const f=setup({csrfPause:new Promise(r=>{release=r})});const pending=f.submit('register');await f.submit('recovery');assert.equal(f.requests.length,1);release();await pending;assert.equal(f.requests.length,2);
  f.pagehide();for(const form of Object.values(f.forms))for(const k of ['password','secret','challengeId'])if(form.elements[k])assert.equal(form.elements[k].value,'');
});
