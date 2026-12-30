// Read-only sandbox helper. Fixed inbox, exact synthetic recipients and fresh IDs.
export const INBOX=5123209;
export const ACCOUNTS=Object.freeze(['phase2-a@example.invalid','phase2-b@example.invalid']);
const SUBJECT='YSuper DEV - Reset password';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const digits=/^[1-9][0-9]{0,14}$/;
export function freshMessage(messages,baseline,email,notBefore,now=Date.now()) {
  if(!ACCOUNTS.includes(email)||!Array.isArray(messages))throw Error('mailbox contract');
  const candidates=messages.filter(m=>m&&digits.test(String(m.id))&&Number(m.inbox_id)===INBOX&&
    !baseline.has(String(m.id))&&m.to_email===email&&m.subject===SUBJECT&&
    Number.isFinite(Date.parse(m.sent_at))&&Date.parse(m.sent_at)>=notBefore-10000&&Date.parse(m.sent_at)<=now+10000);
  if(candidates.length>1)throw Error('ambiguous new recovery mail');
  return candidates[0]??null;
}
export function parseProof(body,now=Date.now()){
  if(typeof body!=='string'||body.length>16384||!body.includes('DEV synthetic account only.'))throw Error('mailbox proof contract');
  const field=(re)=>{const matches=[...body.matchAll(re)];if(matches.length!==1)throw Error('mailbox proof field');return matches[0][1];};
  const challengeId=field(/^Challenge ID:[ \t]*([^\r\n]+)[ \t]*\r?$/gm).trim();
  const secret=field(/^Verification code:[ \t]*([^\r\n]+)[ \t]*\r?$/gm).trim();
  const expires=Date.parse(field(/^Expires \(UTC\):[ \t]*([^\r\n]+)[ \t]*\r?$/gm).trim());
  if(!uuid.test(challengeId)||!/^[A-Fa-f0-9]{64}$/.test(secret)||!Number.isFinite(expires)||expires<=now+30000||expires>now+16*60*1000)throw Error('mailbox proof invalid or expired');
  return {challengeId,secret};
}
export function makeMailbox({account,token,fetcher=fetch}){
  if(!digits.test(account??'')||typeof token!=='string'||token.length<16||token.length>512||/\s/.test(token))throw Error('sandbox viewer secret missing');
  const base='https://mailtrap.io/api/accounts/'+account+'/inboxes/'+INBOX+'/messages';
  async function get(suffix=''){
    const response=await fetcher(base+suffix,{headers:{'Api-Token':token,accept:suffix?'text/plain':'application/json'},redirect:'error',signal:AbortSignal.timeout(12000)});
    if(!response.ok)throw Error('sandbox read failed');
    const body=await response.text();if(body.length>524288)throw Error('sandbox response exceeds limit');return body;
  }
  const list=async()=>{const rows=JSON.parse(await get());if(!Array.isArray(rows)||rows.length>200)throw Error('sandbox list contract');return rows;};
  return {
    baseline:async()=>new Set((await list()).map(m=>String(m.id))),
    async proof(baseline,email,when){
      const deadline=Date.now()+90000;
      while(Date.now()<deadline){
        const row=freshMessage(await list(),baseline,email,when);
        if(row)return parseProof(await get('/'+String(row.id)+'/body.txt'));
        await new Promise(resolve=>setTimeout(resolve,3000));
      }
      throw Error('fresh synthetic recovery mail not received');
    }
  };
}
